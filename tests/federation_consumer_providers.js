// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_consumer_providers.js
//
// ===========================================================================
// CONSUMER AND SOCIAL PROVIDERS AS FEDERATION RELATIONSHIPS (#565).
//
// The three first profiles — Google (OpenID Connect), Discord (OAuth 2.0 with
// one profile endpoint) and GitHub (OAuth 2.0 with the address on a second
// one) — each driven through a REAL federated sign-in, over HTTP, in one
// process: this service is the relying party in a trust realm of this
// file's own, and a small server in the same child plays the three providers
// — each the SHAPE of its provider, not a copy of it: the authorization
// endpoint answers at once with a code, the token endpoint checks the PKCE
// verifier and the client authentication the profile says the provider
// takes, and the profile endpoints answer what the provider's documentation
// says they answer. No provider is dialled.
//
// What is held, section by section:
//
//   A. the catalogue and the profile written onto the entry at creation —
//      the endpoints, the issuer, the scope, the token authentication, the
//      consumer defaults (jit-namespaced, auto-create on), no encryption key;
//   B. the realm switch, at every door: creation refused, enabling refused,
//      a relationship written while it was on refusing at the login
//      endpoint once it is off — and enterprise relationships untouched;
//   C. the reading of a sign-in, without HTTP: `readPath()`, `extract()`,
//      a named claim authoritative even when it finds nothing, the address
//      unverified unless the provider says so;
//   D. a Discord sign-in: the subject is `id`, a newcomer's entry is
//      `<relationship>~<id>`, `verified` is the address's statement, and
//      client_secret_basic reached the token endpoint;
//   E. a GitHub sign-in: client_secret_post, the address from /user/emails'
//      primary verified one and NOT /user's public one, and the sign-in
//      standing without an address when /user/emails fails;
//   F. a Google sign-in: a signed ID Token verified against the provider's
//      keys, `accounts.google.com` accepted beside `https://…` and nothing
//      else, `email_verified` honoured;
//   G. COLLISION: a provider's person whose name and address are an
//      existing local person's lands on an entry of their own and never on
//      the local one, which is left exactly as it was; any-existing refused
//      on a consumer relationship;
//   H. the provider's MFA claim satisfying nothing, and the credential
//      fingerprint on the risk input being the relationship;
//   N. rcbj's decisions on #729: a consumer newcomer asked for exactly what
//      the attribute policy requires and the provider did not send, then
//      created (the token, the browser, a bad value, five tries, a typed
//      address unverified); a step-up's session ended when the federated
//      finish is refused; the portal's disconnect refusing the only way in.
//      A11 holds decision 1, the default fedProvisionCap.
//
// WHY A CHILD PROCESS: it loads the whole protocol stack, serves it on a
// loopback port, creates a realm and flips settings.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'federation_consumer_providers',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.FCP_ROOT;
  const OUT = process.env.FCP_OUT;
  const http = require('http');
  const crypto = require('crypto');
  const jwt = require('jsonwebtoken');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const federation = require(ROOT + '/federation/federation');
    const links = require(ROOT + '/federation/federation_links');
    const consumer = require(ROOT + '/federation/consumer_providers');
    const authn = require(ROOT + '/authn/authn');
    const credentials = require(ROOT + '/common/credentials');
    const totp = require(ROOT + '/common/totp');
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    // A browser's User-Agent, so risk scoring sees a person rather than an
    // automated client (a key signal, which would ask for a security key).
    const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, ' +
               'like Gecko) Chrome/130.0.0.0 Safari/537.36';
    const base = 'http://127.0.0.1:' + port;

    // --- THE PROVIDERS ------------------------------------------------------
    // One server, three providers under three path prefixes. `people` is
    // who the next sign-in at each provider is; `seen` is what each token
    // endpoint was sent, for the client-authentication checks.
    const people = {};
    const seen = { discord: [], github: [], google: [], x: [], tiktok: [],
                   twitch: [], apple: [], gitlab: [], bitbucket: [],
                   patreon: [], roblox: [], battlenet: [], epic: [],
                   paypal: [], dropbox: [], box: [], codeberg: [],
                   huggingface: [], asana: [], atlassian: [], replit: [],
                   mastodon: [], sourceforge: [], stackoverflow: [],
                   oschina: [], gitea: [] };
    // Discourse and Bluesky (#746): the secret one shares, and what a Bluesky
    // server was sent and says.
    const DISCOURSE_SECRET = 'shared-discourse-secret';
    const discourse = { fields: null, forge: false, nonce: '' };
    const atp = { did: 'did:plc:' + 'abcdefghijklmnopqrstuvwx', issuer: '',
                  serverTrusted: true, par: [], token: [], sub: '',
                  dpopNonce: 'server-nonce', codes: {} };
    // Steam (#746): the assertion the next sign-in comes back with, what its
    // endpoint was asked, and whether it confirms what it is asked about.
    const steam = { params: null, asked: [], confirms: true, seenLogin: null,
                    nonce: 0, summaryKey: '' };
    // Roblox signs with ES256, unlike the others here.
    const robloxKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const robloxJwk = Object.assign(robloxKey.publicKey.export({ format: 'jwk' }),
                                    { kid: 'fake-roblox-1', alg: 'ES256',
                                      use: 'sig' });
    // Sign in with Apple's developer key (the .p8), which signs the client
    // secret this service mints.
    const appleKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const authorizeSeen = { tiktok: [], twitch: [] };
    const failEmails = { on: false };
    const codes = {};
    const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const googleJwk = Object.assign(signing.publicKey.export({ format: 'jwk' }),
                                    { kid: 'fake-google-1', alg: 'RS256',
                                      use: 'sig' });
    let googleIssuer = '';
    const provider = http.createServer(function (req, res) {
      const url = new URL(req.url, 'http://127.0.0.1');
      const parts = url.pathname.split('/').filter(Boolean);
      const who = parts[0];
      const what = parts.slice(1).join('/');
      let body = '';
      req.on('data', function (c) { body += c; });
      req.on('end', function () {
        const json = function (status, value) {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(JSON.stringify(value));
        };
        // STEAM (#746): OpenID 2.0 at one endpoint, GET to sign in and POST to
        // check, and neither carries a bearer token.
        if (who === 'steam' && what === 'login' && req.method === 'GET') {
          steam.seenLogin = Object.fromEntries(url.searchParams.entries());
          steam.nonce += 1;
          const back = url.searchParams.get('openid.return_to');
          const id = 'https://steamcommunity.com/openid/id/76561197960435530';
          const signedNames = 'signed,op_endpoint,claimed_id,identity,' +
                              'return_to,response_nonce,assoc_handle';
          const fields = Object.assign({
            'openid.ns': 'http://specs.openid.net/auth/2.0',
            'openid.mode': 'id_res',
            'openid.op_endpoint': pbase + '/steam/login',
            'openid.claimed_id': id, 'openid.identity': id,
            'openid.return_to': back,
            'openid.response_nonce': '2026-11-05T00:00:00Z' + steam.nonce,
            'openid.assoc_handle': 'handle', 'openid.signed': signedNames,
            'openid.sig': 'c2lnbmF0dXJl' }, steam.params || {});
          if (steam.replay) {
            fields['openid.response_nonce'] = steam.replay;
          }
          const target = new URL(back);
          Object.keys(fields).forEach(function (name) {
            target.searchParams.set(name, fields[name]);
          });
          res.writeHead(HttpStatus.FOUND, { location: target.toString() });
          res.end();
          return;
        }
        if (who === 'steam' && what === 'login') {
          steam.asked.push(Object.fromEntries(
            new URLSearchParams(body).entries()));
          res.writeHead(HttpStatus.OK, { 'content-type': 'text/plain' });
          res.end('ns:http://specs.openid.net/auth/2.0\nis_valid:' +
                  (steam.confirms ? 'true' : 'false') + '\n');
          return;
        }
        if (who === 'steam' && what === 'summary') {
          steam.summaryKey = url.searchParams.get('key');
          json(200, { response: { players: [{
            steamid: url.searchParams.get('steamids'),
            personaname: 'Gabe', profileurl: 'https://steamcommunity.com/id/g/',
            avatarfull: 'https://avatars.example/g.jpg' }] } });
          return;
        }
        // DISCOURSE (#746): a signed payload out, a signed payload back.
        if (who === 'discourse' && what === 'session/sso_provider') {
          const sent = url.searchParams.get('sso') || '';
          const expected = crypto.createHmac('sha256', DISCOURSE_SECRET)
            .update(sent).digest('hex');
          const opened = new URLSearchParams(
            Buffer.from(sent, 'base64').toString('utf8'));
          if (expected !== url.searchParams.get('sig')) {
            json(403, { error: 'bad signature' });
            return;
          }
          discourse.nonce = opened.get('nonce');
          const payload = Buffer.from(new URLSearchParams(Object.assign({
            nonce: opened.get('nonce'), external_id: '321',
            username: 'dee', name: 'Dee Course', email: 'dee@example.com'
          }, discourse.fields || {})).toString()).toString('base64');
          const back = new URL(opened.get('return_sso_url'));
          back.searchParams.set('sso', payload);
          back.searchParams.set('sig', crypto.createHmac('sha256',
            discourse.forge ? 'not-the-secret' : DISCOURSE_SECRET)
            .update(payload).digest('hex'));
          res.writeHead(HttpStatus.FOUND, { location: back.toString() });
          res.end();
          return;
        }
        // BLUESKY (#746): RFC 8414, PAR and DPoP with a server nonce, then the
        // public directory, data server and profile.
        const atpOwn = pbase + '/atp';
        if (who === 'atp' && what === '.well-known/oauth-authorization-server') {
          json(200, { issuer: atp.issuer || atpOwn,
            pushed_authorization_request_endpoint: atpOwn + '/par',
            authorization_endpoint: atpOwn + '/authz',
            token_endpoint: atpOwn + '/tok' });
          return;
        }
        if (who === 'atp' && (what === 'par' || what === 'tok')) {
          const form = Object.fromEntries(new URLSearchParams(body).entries());
          const proof = String(req.headers.dpop || '');
          const header = proof ? JSON.parse(Buffer.from(proof.split('.')[0],
            'base64url').toString()) : {};
          let claims = null;
          try {
            claims = jwt.verify(proof, crypto.createPublicKey({
              key: header.jwk, format: 'jwk' }), { algorithms: ['ES256'] });
          } catch {
            // A signature that does not verify is the answer, not an error.
            claims = null;
          }
          (what === 'par' ? atp.par : atp.token).push({ form: form,
            header: header, claims: claims });
          if (!claims || header.typ !== 'dpop+jwt' || claims.htm !== 'POST' ||
              claims.htu !== atpOwn + '/' + what) {
            json(400, { error: 'invalid_dpop_proof' });
            return;
          }
          if (claims.nonce !== atp.dpopNonce) {
            res.writeHead(HttpStatus.BAD_REQUEST, { 'content-type':
                          'application/json',
                                 'dpop-nonce': atp.dpopNonce });
            res.end(JSON.stringify({ error: 'use_dpop_nonce' }));
            return;
          }
          if (what === 'par') {
            atp.codes['urn:par:1'] = form;
            json(201, { request_uri: 'urn:par:1', expires_in: 60 });
            return;
          }
          const digest = crypto.createHash('sha256')
            .update(String(form.code_verifier)).digest('base64url');
          if (digest !== atp.codes['urn:par:1'].code_challenge) {
            json(400, { error: 'invalid_grant' });
            return;
          }
          json(200, { access_token: 'atp-at', token_type: 'DPoP',
                      scope: 'atproto', sub: atp.sub || atp.did });
          return;
        }
        if (who === 'atp' && what === 'authz') {
          const held = atp.codes[url.searchParams.get('request_uri')];
          const back = new URL(held.redirect_uri);
          back.searchParams.set('code', 'atp-code');
          back.searchParams.set('state', held.state);
          back.searchParams.set('iss', atp.answerIss || atpOwn);
          res.writeHead(HttpStatus.FOUND, { location: back.toString() });
          res.end();
          return;
        }
        if (who === 'plc') {
          json(200, { id: parts.slice(1).join('/'), service: [{
            id: '#atproto_pds', type: 'AtprotoPersonalDataServer',
            serviceEndpoint: pbase + '/pds' }] });
          return;
        }
        if (who === 'pds') {
          json(200, { authorization_servers:
            [atp.serverTrusted ? atpOwn : 'https://elsewhere.example'] });
          return;
        }
        if (who === 'atp' && what === 'profile') {
          json(200, { did: url.searchParams.get('actor'),
                      handle: 'blue.example', displayName: 'Blue Sky',
                      avatar: 'https://b.example/a.jpg' });
          return;
        }
        // THE TOKEN ON THE QUERY (#746), compressed as Stack Exchange's always
        // is, and a bearer header not read.
        if ((who === 'stackoverflow' || who === 'oschina') && what === 'me') {
          const granted = codes['at:' + url.searchParams.get('access_token')];
          const answer = JSON.stringify(granted ? granted.person.profile
                                                : { error: 'no token' });
          res.writeHead(granted ? HttpStatus.OK : HttpStatus.UNAUTHORIZED,
                        { 'content-type': 'application/json' });
          res.end(who === 'stackoverflow'
            ? require('zlib').gzipSync(answer) : answer);
          return;
        }
        if (what === 'authorize' && who === 'apple') {
          // FORM POST (Apple requires it for a name or an address): what
          // the browser would POST back, answered as data for the test.
          const code = 'apple-' + crypto.randomBytes(8).toString('hex');
          codes[code] = { who: who,
            challenge: url.searchParams.get('code_challenge'),
            nonce: url.searchParams.get('nonce') || '',
            clientId: url.searchParams.get('client_id'),
            mode: url.searchParams.get('response_mode'),
            person: people[who] };
          json(200, { action: url.searchParams.get('redirect_uri'),
                      mode: url.searchParams.get('response_mode'),
                      fields: { code: code,
                                state: url.searchParams.get('state'),
                                user: people[who].user || '' } });
          return;
        }
        if (what === 'authorize') {
          if (authorizeSeen[who]) {
            authorizeSeen[who].push(Object.fromEntries(
              url.searchParams.entries()));
          }
          const code = who + '-' + crypto.randomBytes(8).toString('hex');
          codes[code] = { who: who,
            challenge: url.searchParams.get('code_challenge'),
            nonce: url.searchParams.get('nonce') || '',
            clientId: url.searchParams.get('client_id') ||
                      url.searchParams.get('client_key'),
            person: people[who] };
          const back = new URL(url.searchParams.get('redirect_uri'));
          back.searchParams.set('code', code);
          back.searchParams.set('state', url.searchParams.get('state'));
          res.writeHead(HttpStatus.FOUND, { location: back.toString() });
          res.end();
          return;
        }
        if (what === 'token') {
          const form = new URLSearchParams(body);
          seen[who].push({ authorization: req.headers.authorization || '',
                           form: Object.fromEntries(form.entries()) });
          const grant = codes[form.get('code')];
          delete codes[form.get('code')];
          const verifier = form.get('code_verifier') || '';
          const digest = crypto.createHash('sha256').update(verifier)
            .digest('base64url');
          if (!grant || grant.challenge !== digest) {
            json(400, { error: 'invalid_grant' });
            return;
          }
          const token = 'at-' + crypto.randomBytes(8).toString('hex');
          codes['at:' + token] = grant;
          const answer = { access_token: token, token_type: 'Bearer' };
          if (who === 'tiktok') {
            answer.open_id = grant.person.openId;
          }
          if (who === 'apple') {
            let verified = null;
            try {
              verified = jwt.verify(form.get('client_secret') || '',
                                    appleKey.publicKey,
                                    { algorithms: ['ES256'] });
            } catch {
              // A signature that does not verify is the answer, not an error.
              verified = null;
            }
            grant.appleSecret = verified;
            if (!verified || verified.iss !== 'TEAM123456' ||
                verified.sub !== grant.clientId ||
                verified.aud !== 'https://appleid.apple.com') {
              json(400, { error: 'invalid_client' });
              return;
            }
            answer.id_token = jwt.sign(Object.assign({
              iss: pbase + '/apple', aud: grant.clientId,
              nonce: grant.nonce }, grant.person.claims),
            signing.privateKey, { algorithm: 'RS256', expiresIn: 300,
                                  keyid: 'fake-google-1' });
          }
          if (['gitlab', 'battlenet', 'epic', 'dropbox', 'codeberg', 'gitea',
               'huggingface', 'asana', 'replit'].indexOf(who) >= 0) {
            answer.id_token = jwt.sign(Object.assign({
              iss: pbase + '/' + who, aud: grant.clientId,
              nonce: grant.nonce }, grant.person.claims),
            signing.privateKey, { algorithm: 'RS256', expiresIn: 300,
                                  keyid: 'fake-google-1' });
          }
          if (who === 'roblox') {
            // Roblox's issuer ends in a slash, and it signs with ES256.
            answer.id_token = jwt.sign(Object.assign({
              iss: pbase + '/roblox/', aud: grant.clientId,
              nonce: grant.nonce }, grant.person.claims),
            robloxKey.privateKey, { algorithm: 'ES256', expiresIn: 300,
                                    keyid: 'fake-roblox-1' });
          }
          if (who === 'google') {
            answer.id_token = jwt.sign(Object.assign({
              iss: grant.person.iss || googleIssuer, aud: grant.clientId,
              nonce: grant.nonce }, grant.person.claims),
            signing.privateKey, { algorithm: 'RS256', expiresIn: 300,
                                  keyid: 'fake-google-1' });
          }
          json(200, answer);
          return;
        }
        if (what === 'jwks') {
          json(200, { keys: [googleJwk, robloxJwk] });
          return;
        }
        const bearer = String(req.headers.authorization || '')
          .replace(/^Bearer /, '');
        const grant = codes['at:' + bearer];
        if (!grant) {
          json(401, { message: 'Bad credentials' });
          return;
        }
        if (what === 'users/@me' || what === 'user' ||
            what === '2/users/me' || what === 'v2/user/info' ||
            what === 'userinfo' || what === 'identity' ||
            what === 'users/me' || what === 'me' || what === 'rest/user') {
          json(200, grant.person.profile);
          return;
        }
        if (what === 'user/emails') {
          if (failEmails.on) {
            json(500, { message: 'down' });
            return;
          }
          json(200, grant.person.emails);
          return;
        }
        json(404, { message: 'Not Found' });
      });
    });
    await new Promise(function (r) { provider.listen(0, '127.0.0.1', r); });
    const pbase = 'http://127.0.0.1:' + provider.address().port;
    googleIssuer = pbase + '/google';

    // --- a cookie jar, and a request that keeps it --------------------------
    let jar = {};
    function cookieHeader() {
      return Object.keys(jar).map(function (k) {
        return k + '=' + jar[k];
      }).join('; ');
    }
    function request(method, target, opts) {
      const o = opts || {};
      const url = new URL(target, base);
      const remote = url.origin !== base;
      return new Promise(function (resolve) {
        const body = o.form ? new URLSearchParams(o.form).toString() : '';
        const headers = Object.assign(remote ? {} : { cookie: cookieHeader(),
                                                      'user-agent': UA },
                                      o.headers || {});
        if (method !== 'GET') {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({ host: url.hostname, port: url.port,
          path: url.pathname + url.search, method: method, headers: headers },
        function (res) {
          if (!remote) {
            [].concat(res.headers['set-cookie'] || []).forEach(function (l) {
              const pair = String(l).split(';')[0];
              const i = pair.indexOf('=');
              if (i > 0) {
                const value = pair.slice(i + 1).trim();
                if (value) {
                  jar[pair.slice(0, i).trim()] = value;
                } else {
                  delete jar[pair.slice(0, i).trim()];
                }
              }
            });
          }
          let text = '';
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text, path: url.pathname });
          });
        });
        req.end(body);
      });
    }
    // The whole sign-in, redirect by redirect, to the service provider's
    // answer: its signed-in page or its refusal.
    async function signIn(rel) {
      jar = {};
      let r = await request('GET', '/realm/' + SP + '/federation/login/' +
                                   rel);
      for (let hop = 0; hop < 12; hop += 1) {
        const at = String(r.headers.location || '');
        if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && at) {
          r = await request('GET', new URL(at, base).toString());
          continue;
        }
        return r;
      }
      return r;
    }

    const SP = 'fcpsp';
    realms.create({ id: SP });
    function inSp(fn) {
      return realms.run(realms.get(SP), fn);
    }
    function entryOf(name) {
      return inSp(function () {
        return ldap.existingUserEntry(name) || null;
      });
    }
    function attr(entry, name) {
      return entry ? (entry.attributes[name.toLowerCase()] || []) : [];
    }
    config.setOverride('federation.outboundAllowHttp', 'true');

    // ===== A. THE CATALOGUE AND WHAT CREATION WRITES ========================
    const ids = consumer.ids();
    note(['google', 'discord', 'github'].every(function (one) {
      return ids.indexOf(one) >= 0;
    }), 'A1. the catalogue holds Google, Discord and GitHub', ids.join(', '));
    note(ids.indexOf('discord') >= 0 && ids.indexOf('discord') < 3,
         'A2. Discord is among the first three profiles', ids.join(', '));

    inSp(function () {
      config.setOverride('federation.consumerProviders', 'true');
    });
    const made = inSp(function () {
      return { discord: federation.create({ fedId: 'cp-discord',
                                             fedProvider: 'discord' }),
               github: federation.create({ fedId: 'cp-github',
                                           fedProvider: 'github' }),
               google: federation.create({ fedId: 'cp-google',
                                           fedProvider: 'google' }) };
    });
    const d0 = made.discord.relationship || {};
    note(made.discord.ok && d0.fedRole === 'service-provider' &&
         d0.fedProtocol === 'oauth2' && d0.fedProvider === 'discord',
         'A3. a provider alone says the role and the protocol',
         JSON.stringify(made.discord.errors || [d0.fedRole, d0.fedProtocol]));
    note(d0.fedSsoUrl === 'https://discord.com/oauth2/authorize' &&
         d0.fedTokenUrl === 'https://discord.com/api/oauth2/token' &&
         d0.fedUserinfoUrl === 'https://discord.com/api/users/@me' &&
         d0.fedPeer === 'https://discord.com' &&
         d0.fedScope === 'identify email',
         'A4. the profile\'s endpoints, issuer and scope are ON THE ENTRY',
         [d0.fedSsoUrl, d0.fedTokenUrl, d0.fedUserinfoUrl, d0.fedPeer,
          d0.fedScope].join(' | '));
    const g0 = (made.github.relationship || {});
    note(g0.fedEmailsUrl === 'https://api.github.com/user/emails' &&
         g0.fedTokenAuth === 'client_secret_post',
         'A5. GitHub\'s second endpoint and client_secret_post are written',
         g0.fedEmailsUrl + ' ' + g0.fedTokenAuth);
    note(d0.fedSubjectPolicy === 'jit-namespaced' &&
         federation.boolOf(d0.fedAutocreateUsers, false) &&
         !federation.boolOf(d0.fedEnabled, true),
         'A6. created disabled, jit-namespaced, auto-create on',
         [d0.fedSubjectPolicy, d0.fedAutocreateUsers, d0.fedEnabled]
           .join(' '));
    // A11. NEVER UNLIMITED BY DEFAULT (rcbj's decision 1 on #729): the
    // realm's federation.consumerProvisionCap is written onto the entry, and
    // a consumer relationship's empty cap means it; an enterprise one's
    // empty cap is still unlimited.
    const capOf = inSp(function () {
      const blank = Object.assign({}, federation.get('cp-discord'),
                                  { fedProvisionCap: '' });
      return { written: d0.fedProvisionCap,
               blank: federation.provisionCapOf(blank),
               enterprise: federation.provisionCapOf({ fedProvisionCap: '' }),
               zero: federation.provisionCapOf(Object.assign({}, blank,
                 { fedProvisionCap: '0' })) };
    });
    note(capOf.written === '10000' && capOf.blank === 10000 &&
         capOf.enterprise === 0 && capOf.zero === 0,
         'A11. a consumer relationship is created with ' +
         'federation.consumerProvisionCap (10000), its empty cap means that ' +
         'setting, 0 is unlimited, and an enterprise partner is untouched',
         JSON.stringify(capOf));
    const go = made.google.relationship || {};
    note(made.google.ok && go.fedProtocol === 'oidc' &&
         !federation.encrypts(go) && !go.fedEncryptionKeyType,
         'A7. a Google relationship is OIDC and is given no encryption key',
         go.fedProtocol + ' ' + go.fedEncryptionKeyType);
    const wrong = inSp(function () {
      return { proto: federation.create({ fedId: 'cp-bad1',
                 fedProvider: 'discord', fedProtocol: 'oidc' }),
               role: federation.create({ fedId: 'cp-bad2',
                 fedProvider: 'discord', fedRole: 'identity-provider' }),
               unknown: federation.create({ fedId: 'cp-bad3',
                 fedProvider: 'myspace' }) };
    });
    note(!wrong.proto.ok && !wrong.role.ok && !wrong.unknown.ok,
         'A8. another protocol, the other role, an unknown provider refused',
         JSON.stringify([wrong.proto.ok, wrong.role.ok, wrong.unknown.ok]));
    note(inSp(function () {
      return federation.categoryOf(federation.get('cp-discord'));
    }) === 'consumer' && consumer.categoryOf({}) === 'enterprise',
         'A9. the category is derived from fedProvider');
    const notReady = inSp(function () {
      return federation.readinessOf(federation.get('cp-discord')).missing;
    });
    note(notReady.indexOf('fedClientId') >= 0 &&
         notReady.indexOf('fedClientSecret') >= 0,
         'A10. a new provider relationship names the client credentials ' +
         'it still needs', notReady.join(', '));

    // ===== C. THE READING, WITHOUT HTTP ====================================
    note(consumer.readPath({ data: { id: '7' } }, 'data.id') === '7' &&
         consumer.readPath([{ email: 'a', primary: false },
                            { email: 'b', primary: true }],
                           '@primary.email') === 'b' &&
         consumer.readPath({}, '__proto__') === undefined &&
         consumer.readPath([1, 2], '1') === 2,
         'C1. readPath(): dotted, @primary, an index, own members only');
    const ghProfile = consumer.profileFor('github');
    const read = consumer.extract(ghProfile, {
      userinfo: { id: 42, login: 'octo', email: 'public@example.com' },
      emails: undefined }, { login: 'octo', email: 'public@example.com',
                             company: 'acme' });
    note(read.subject === '42' && read.bag.preferred_username === 'octo' &&
         read.bag.email === undefined && read.bag.company === 'acme' &&
         read.bag.email_verified === false,
         'C2. a named claim is authoritative when it finds nothing: no ' +
         'public address, the raw member kept, unverified',
         JSON.stringify(read));
    const dc = consumer.extract(consumer.profileFor('discord'),
      { userinfo: { id: '9', email: 'x@example.com', verified: 'yes' } }, {});
    note(dc.bag.email_verified === false,
         'C3. a verification statement that is not true is unverified');
    note(consumer.pathProblem('data.id') === null &&
         !!consumer.pathProblem('a..b') &&
         !!consumer.pathProblem('constructor'),
         'C4. pathProblem() takes a dotted path and refuses prototype names');

    // C5. MICROSOFT, ANY TENANT: the token's tid SELECTS the issuer the
    // signature check demands, only for a tenant the relationship lists.
    const tokenFor = function (tid) {
      return 'e30.' + Buffer.from(JSON.stringify({ tid: tid }))
        .toString('base64url') + '.sig';
    };
    const multi = { fedProvider: 'microsoft-any',
      fedPeer: 'https://login.microsoftonline.com/{tenantid}/v2.0',
      fedAllowedTenants: ['9188040d-6c67-4c5b-b112-36a304b66dad'] };
    note(consumer.issuersFor(multi,
           tokenFor('9188040d-6c67-4c5b-b112-36a304b66dad')) ===
         'https://login.microsoftonline.com/' +
         '9188040d-6c67-4c5b-b112-36a304b66dad/v2.0' &&
         consumer.issuersFor(multi,
           tokenFor('72f988bf-86f1-41af-91ab-2d7cd011db47')) ===
         'urn:sts:federation:tenant-not-allowed' &&
         consumer.issuersFor(multi, 'not.a.token') ===
         'urn:sts:federation:tenant-not-allowed',
         'C5. microsoft-any: the issuer of an allowed tenant, and one no ' +
         'token can carry for any other');

    // Fill in the three relationships against the fake providers.
    const point = function (id, who, extra) {
      return inSp(function () {
        const set = function (field, value) {
          return federation.update(id, { field: field, value: value });
        };
        const out = [];
        out.push(set('fedSsoUrl', pbase + '/' + who + '/authorize'));
        out.push(set('fedTokenUrl', pbase + '/' + who + '/token'));
        out.push(set('fedClientId', 'client-' + who));
        out.push(set('fedClientSecret', 'secret-' + who));
        Object.keys(extra || {}).forEach(function (f) {
          out.push(set(f, extra[f]));
        });
        out.push(set('fedEnabled', 'TRUE'));
        return out;
      });
    };
    const pointed = [
      point('cp-discord', 'discord',
            { fedUserinfoUrl: pbase + '/discord/users/@me' }),
      point('cp-github', 'github',
            { fedUserinfoUrl: pbase + '/github/user',
              fedEmailsUrl: pbase + '/github/user/emails' }),
      point('cp-google', 'google',
            { fedJwksUri: pbase + '/google/jwks', fedPeer: googleIssuer })
    ];
    note(pointed.every(function (list) {
      return list.every(function (one) { return one.ok; });
    }), 'A11. the three relationships configured and enabled',
         JSON.stringify(pointed.map(function (list) {
           return list.filter(function (one) { return !one.ok; })
             .map(function (one) { return one.errors; });
         })));

    // ===== D. DISCORD =======================================================
    people.discord = { profile: { id: '80351110224678912',
      username: 'nelly', global_name: 'Nelly', email: 'nelly@example.com',
      verified: true, locale: 'en-US', mfa_enabled: true } };
    const dr = await signIn('cp-discord');
    const dName = inSp(function () {
      return links.provisionedName('cp-discord', '80351110224678912');
    });
    const dEntry = entryOf(dName);
    note(dr.status === HttpStatus.OK && !!dEntry,
         'D1. a Discord sign-in creates the namespaced entry ' + dName,
         dr.status + ' ' + dr.text.slice(0, 300));
    note(attr(dEntry, 'mail')[0] === 'nelly@example.com' &&
         attr(dEntry, 'cn')[0] === 'Nelly',
         'D2. the profile\'s claims reached the entry',
         JSON.stringify(dEntry && dEntry.attributes));
    const dBasic = (seen.discord[0] || {}).authorization || '';
    note(/^Basic /.test(dBasic) &&
         Buffer.from(dBasic.slice(6), 'base64').toString() ===
           'client-discord:secret-discord' &&
         !(seen.discord[0] || { form: {} }).form.client_secret,
         'D3. client_secret_basic reached Discord\'s token endpoint', dBasic);
    const dLinks = attr(dEntry, 'federationLink');
    note(dLinks.some(function (one) {
      return one === 'cp-discord https://discord.com 80351110224678912';
    }), 'D4. the link is the relationship, the issuer and the id',
         dLinks.join(' | '));
    // A SOCIAL PROVIDER'S NEWCOMER IS STAMPED as an enterprise partner's
    // is (2026-10-20): the same funnel, so the same line.
    note(attr(dEntry, 'stsProvisionedBy').join('|') ===
           'federation:cp-discord',
         'D5. the Discord newcomer carries stsProvisionedBy ' +
         'federation:cp-discord', JSON.stringify(dEntry && dEntry.attributes));

    // ===== E. GITHUB ========================================================
    people.github = { profile: { id: 583231, login: 'octocat',
      name: 'The Octocat', email: 'public-octo@example.com',
      avatar_url: 'https://avatars.example/583231',
      html_url: 'https://github.com/octocat', company: 'GitHub' },
      emails: [{ email: 'old@example.com', primary: false, verified: true },
               { email: 'octo@example.com', primary: true, verified: true }] };
    const gr = await signIn('cp-github');
    const gName = inSp(function () {
      return links.provisionedName('cp-github', '583231');
    });
    const gEntry = entryOf(gName);
    note(gr.status === HttpStatus.OK && attr(gEntry,
                                             'mail')[0] === 'octo@example.com',
         'E1. GitHub: the primary verified address, not /user\'s public one',
         gr.status + ' ' + JSON.stringify(gEntry && gEntry.attributes.mail));
    const gForm = (seen.github[0] || { form: {} }).form;
    note(gForm.client_secret === 'secret-github' &&
         gForm.client_id === 'client-github' &&
         !(seen.github[0] || {}).authorization,
         'E2. client_secret_post: the secret in the body, no Basic header',
         JSON.stringify(Object.keys(gForm)));
    note(!!gForm.code_verifier,
         'E3. PKCE is sent to a plain OAuth 2.0 provider too');
    people.github = { profile: { id: 99, login: 'nomail',
                                 email: 'public-nomail@example.com' },
                      emails: [] };
    failEmails.on = true;
    const gr2 = await signIn('cp-github');
    failEmails.on = false;
    const g2 = entryOf(inSp(function () {
      return links.provisionedName('cp-github', '99');
    }));
    // Development mode invents a persona's address for a person who
    // arrives with none (`mode.inventsClaimValues()`), so what is held is
    // that the PUBLIC address /user carried is never the one written.
    note(gr2.status === HttpStatus.OK && !!g2 &&
         attr(g2, 'mail').indexOf('public-nomail@example.com') < 0,
         'E4. /user/emails failing costs the address, never the sign-in, ' +
         'and /user\'s public address is not used instead',
         gr2.status + ' ' + JSON.stringify(g2 && g2.attributes.mail));
    // The service provider's audit log: a realm's rows are its own.
    const spRows = inSp(function () {
      return audit.list();
    });
    note(spRows.some(function (row) {
      return row.errorCode === 'STS-FED-0176';
    }), 'E5. and the failure is audited STS-FED-0176 in the realm',
         JSON.stringify(spRows.filter(function (row) {
           return String(row.target || '') === 'cp-github';
         }).slice(0, 3)));

    // ===== F. GOOGLE ========================================================
    people.google = { claims: { sub: '110169484474386276334',
      email: 'gina@example.com', email_verified: true, name: 'Gina' } };
    const fr = await signIn('cp-google');
    const fEntry = entryOf(inSp(function () {
      return links.provisionedName('cp-google', '110169484474386276334');
    }));
    note(fr.status === HttpStatus.OK && attr(fEntry,
                                             'mail')[0] === 'gina@example.com',
         'F1. a Google sign-in on a verified ID Token',
         fr.status + ' ' + fr.text.slice(0, 300));
    people.google = { iss: 'accounts.google.com',
      claims: { sub: '2', email: 'b@example.com', email_verified: true } };
    const aliasRefused = await signIn('cp-google');
    note(aliasRefused.status !== HttpStatus.OK,
         'F2. the bare-host alias is Google\'s, so it is NOT accepted for a ' +
         'peer that is not accounts.google.com', aliasRefused.status);
    people.google = { iss: 'https://evil.example',
      claims: { sub: '3', email: 'c@example.com' } };
    const evil = await signIn('cp-google');
    note(evil.status === HttpStatus.UNAUTHORIZED,
         'F3. an ID Token naming another issuer is refused', evil.status);
    note(JSON.stringify(consumer.issuersFor({ fedProvider: 'google',
      fedPeer: 'https://accounts.google.com' })) ===
         JSON.stringify(['https://accounts.google.com',
                         'accounts.google.com']),
         'F4. issuersFor(): Google\'s two spellings, and only for Google');

    // ===== J. X AND TIKTOK: A NESTED PROFILE, AND THE TOKEN RESPONSE =======
    const pointedMore = inSp(function () {
      const out = [];
      ['x', 'tiktok'].forEach(function (who) {
        out.push(federation.create({ fedId: 'cp-' + who, fedProvider: who }));
        const set = function (field, value) {
          out.push(federation.update('cp-' + who, { field: field,
                                                    value: value }));
        };
        set('fedSsoUrl', pbase + '/' + who + '/authorize');
        set('fedTokenUrl', pbase + '/' + who + '/token');
        set('fedUserinfoUrl', pbase + '/' + who +
            (who === 'x' ? '/2/users/me' : '/v2/user/info'));
        set('fedClientId', 'client-' + who);
        set('fedClientSecret', 'secret-' + who);
        set('fedEnabled', 'TRUE');
      });
      return out;
    });
    note(pointedMore.every(function (one) { return one.ok; }),
         'J1. X and TikTok relationships made from their profiles',
         JSON.stringify(pointedMore.filter(function (one) {
           return !one.ok;
         }).map(function (one) { return one.errors; })));
    people.x = { profile: { data: { id: '2244994945', username: 'xdev',
                                    name: 'X Dev' } } };
    const xr = await signIn('cp-x');
    const xEntry = entryOf(inSp(function () {
      return links.provisionedName('cp-x', '2244994945');
    }));
    note(xr.status === HttpStatus.OK && attr(xEntry, 'cn')[0] === 'X Dev',
         'J2. X: the subject and the name come out of data.*',
         xr.status + ' ' + JSON.stringify(xEntry && xEntry.attributes.cn));
    people.tiktok = { openId: '-000OQ1lmxtaeNpsWw8MQXpDdSkM',
      profile: { data: { user: { display_name: 'Tik Tok',
                                 open_id: '-000OQ1lmxtaeNpsWw8MQXpDdSkM' } },
                 error: { code: 'ok' } } };
    const tr = await signIn('cp-tiktok');
    const tEntry = entryOf(inSp(function () {
      return links.provisionedName('cp-tiktok',
                                   '-000OQ1lmxtaeNpsWw8MQXpDdSkM');
    }));
    note(tr.status === HttpStatus.OK && !!tEntry,
         'J3. TikTok: the person is the token response\'s open_id',
         tr.status + ' ' + tr.text.slice(0, 200));
    const tAuth = authorizeSeen.tiktok[0] || {};
    const tToken = (seen.tiktok[0] || { form: {} }).form;
    note(tAuth.client_key === 'client-tiktok' && !tAuth.client_id &&
         tToken.client_key === 'client-tiktok' &&
         tToken.client_secret === 'secret-tiktok' && !tToken.client_id,
         'J4. the client-key adapter: client_key in the authorization and ' +
         'token requests, and no client_id', JSON.stringify([tAuth,
                                                              tToken]));
    const twitch = inSp(function () {
      return federation.create({ fedId: 'cp-twitch', fedProvider: 'twitch' });
    });
    note(twitch.ok && JSON.stringify((twitch.relationship || {})
      .fedAuthorizeParams).indexOf('claims=') >= 0,
         'J5. Twitch is given its claims request as an extra authorization ' +
         'parameter', JSON.stringify((twitch.relationship || {})
           .fedAuthorizeParams));
    const reserved = inSp(function () {
      return federation.update('cp-twitch', { field: 'fedAuthorizeParams',
                                              value: 'state=forged',
                                              mode: 'add' });
    });
    note(!reserved.ok, 'J6. fedAuthorizeParams refuses a parameter this ' +
         'service sets itself', JSON.stringify(reserved.errors));

    // ===== G. COLLISION =====================================================
    // A local person named and addressed exactly as the provider's person.
    const local = inSp(function () {
      ldap.createUser('nelly2', { invent: false, attributes: {
        givenName: 'Local', sn: 'Nelly', cn: 'Local Nelly',
        mail: 'nelly2@example.com' } });
      return ldap.existingUserEntry('nelly2');
    });
    if (local) {
      people.discord = { profile: { id: '5555', username: 'nelly2',
        global_name: 'Imposter', email: 'nelly2@example.com',
        verified: true } };
      await signIn('cp-discord');
      const after = entryOf('nelly2');
      note(attr(after, 'cn')[0] === 'Local Nelly' &&
           !attr(after, 'federationLink').length,
           'G1. a provider\'s person matching a local name and address ' +
           'never lands on the local entry',
           JSON.stringify(after && after.attributes));
      const own = entryOf(inSp(function () {
        return links.provisionedName('cp-discord', '5555');
      }));
      note(!!own, 'G2. they get an entry of their own');
      note(!attr(after, 'stsProvisionedBy').length &&
           attr(own, 'stsProvisionedBy').join('|') ===
             'federation:cp-discord',
           'G2-ii. the local person stays unstamped (native); the ' +
           'provider\'s own entry is stamped',
           JSON.stringify([attr(after, 'stsProvisionedBy'),
                           attr(own, 'stsProvisionedBy')]));
    } else {
      note(false, 'G1. a local person could be created for the collision ' +
           'case', 'ldap.createUser made nobody');
    }
    const anyExisting = inSp(function () {
      return federation.update('cp-discord', { field: 'fedSubjectPolicy',
                                               value: 'any-existing' });
    });
    note(!anyExisting.ok, 'G3. any-existing refused on a consumer ' +
         'relationship', JSON.stringify(anyExisting.errors));

    // ===== H. MFA AND THE RISK INPUT ========================================
    people.google = { claims: { sub: '4', email: 'm@example.com',
      email_verified: true, amr: ['mfa', 'hwk'], acr: 'mfa' } };
    const assessed = [];
    const started = [];
    const realAssess = authn.assessSignIn;
    const realStart = authn.startSession;
    authn.assessSignIn = function (req, username, via, detail) {
      assessed.push(detail || {});
      return realAssess.apply(this, arguments);
    };
    authn.startSession = function (res, username, amr, acr) {
      started.push({ amr: amr, acr: acr });
      return realStart.apply(this, arguments);
    };
    const hr = await signIn('cp-google');
    authn.assessSignIn = realAssess;
    authn.startSession = realStart;
    const hEntry = entryOf(inSp(function () {
      return links.provisionedName('cp-google', '4');
    }));
    note(hr.status === HttpStatus.OK && !!hEntry,
         'H1. a Google sign-in claiming MFA',
         hr.status);
    note(assessed.some(function (one) {
      return one.credential && one.credential.kind === 'federation' &&
             one.credential.id === 'cp-google' &&
             one.credential.relationship === 'cp-google';
    }), 'H2. the risk input names the relationship as the credential',
         JSON.stringify(assessed.map(function (one) {
           return one.credential;
         })));
    const last = started[started.length - 1] || {};
    note(last.acr === '' && JSON.stringify(last.amr) === '["federated"]',
         'H3. the provider\'s amr and acr satisfy nothing: the session is ' +
         'federated, and no more', JSON.stringify(last));
    note(attr(hEntry, 'mail')[0] === 'm@example.com',
         'H4. and the sign-in itself stands');

    // ===== I. RISK: THE SIGNALS AND THE STEP-UP =============================
    // A sign-in through the federation door, following a second-factor step
    // where one is asked for: the step's page opened as the surface opens
    // it, answered with a one-time code, and its redirect followed.
    async function signInStepping(rel, secret) {
      jar = {};
      const trail = { steps: 0 };
      let r = await request('GET', '/realm/' + SP + '/federation/login/' +
                                   rel);
      for (let hop = 0; hop < 16; hop += 1) {
        const at = String(r.headers.location || r.location || '');
        if (/\/authn\/totp\?/.test(at)) {
          trail.steps += 1;
          const opened = await authnScreen.openStep({ port: port, jar: jar,
            userAgent: UA,
            at: new URL(at, base).pathname + new URL(at, base).search });
          if (!secret) {
            return { r: opened, trail: trail };
          }
          r = await authnScreen.stepAct({ port: port, jar: jar,
            userAgent: UA, opened: opened, op: 'totp',
            body: { code: totp.codeAt(secret) } });
          continue;
        }
        if (at && ((r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST) ||
                   r.next === 'redirect')) {
          r = await request('GET', new URL(at, base).toString());
          continue;
        }
        return { r: r, trail: trail };
      }
      return { r: r, trail: trail };
    }
    const assessments = [];
    authn.assessSignIn = function () {
      const p = realAssess.apply(this, arguments);
      return Promise.resolve(p).then(function (one) {
        assessments.push(one);
        return one;
      });
    };
    const signalsOf = function (one) {
      return JSON.stringify(one || {});
    };
    // I1. NETWORK-SIGNUPS: several accounts were created from this loopback
    // network above; a threshold of two puts the signal on the next one.
    inSp(function () {
      config.setOverride('risk.networkSignupThreshold', '2');
    });
    people.discord = { profile: { id: '6001', username: 'six',
      email: 'six@example.com', verified: true } };
    assessments.length = 0;
    await signIn('cp-discord');
    note(assessments.some(function (one) {
      return /network-signups/.test(signalsOf(one));
    }), 'I1. network-signups: the accounts this network created count',
         signalsOf(assessments[0]).slice(0, 600));
    inSp(function () {
      config.setOverride('risk.networkSignupThreshold', '1000000');
    });
    // An existing person linked to two relationships, holding a TOTP here,
    // and one holding nothing.
    const PAT = 'fcp-pat';
    const QUINN = 'fcp-quinn';
    const secret = inSp(function () {
      ldap.createUser(PAT, { invent: false, attributes: {
        givenName: 'Pat', sn: 'Local', mail: 'pat@sp.example' } });
      ldap.createUser(QUINN, { invent: false, attributes: {
        givenName: 'Quinn', sn: 'Local', mail: 'quinn@sp.example' } });
      federation.writeFederationLink(PAT,
        'cp-discord https://discord.com 7001', true, {});
      federation.writeFederationLink(PAT,
        'cp-github https://github.com 7002', true, {});
      federation.writeFederationLink(QUINN,
        'cp-discord https://discord.com 7003', true, {});
      const begun = credentials.beginTotpEnrolment(PAT, {});
      const confirmed = credentials.confirmTotpEnrolment(PAT,
        totp.codeAt(begun.secret, Date.now() - 30000));
      return confirmed && confirmed.ok ? begun.secret : '';
    });
    note(!!secret, 'I2. a linked local person holding a TOTP');
    inSp(function () {
      config.setOverride('risk.minimumHistory', '1');
    });
    people.discord = { profile: { id: '7001', username: 'pat',
      email: 'pat@example.com', verified: true } };
    const patFirst = await signIn('cp-discord');
    people.discord = { profile: { id: '7003', username: 'quinn',
      email: 'quinn@example.com', verified: true } };
    await signIn('cp-discord');
    people.github = { profile: { id: 7002, login: 'pat' },
      emails: [{ email: 'pat@example.com', primary: true, verified: true }] };
    assessments.length = 0;
    const patGithub = await signIn('cp-github');
    note(patFirst.status === HttpStatus.OK && patGithub
      .status === HttpStatus.OK &&
         assessments.some(function (one) {
           return /new-federated-provider/.test(signalsOf(one));
         }),
         'I3. new-federated-provider: a person\'s first sign-in through a ' +
         'relationship they never used', signalsOf(assessments[0])
           .slice(0, 600));
    // I4. A STEP-UP ON RISK: every scored sign-in MEDIUM, and enforced.
    inSp(function () {
      config.setOverride('risk.enforceInDevelopment', 'true');
      config.setOverride('risk.mediumScorePercent', '1');
      config.setOverride('risk.highScorePercent', '1000000');
    });
    people.discord = { profile: { id: '7001', username: 'pat',
      email: 'pat@example.com', verified: true } };
    started.length = 0;
    authn.startSession = function (res, username, amr, acr) {
      started.push({ username: username, amr: amr, acr: acr });
      return realStart.apply(this, arguments);
    };
    const stepped = await signInStepping('cp-discord', secret);
    const patSession = started.filter(function (one) {
      return one.username === PAT && acrIsMfa(one);
    });
    function acrIsMfa(one) {
      return one.acr === 'mfa';
    }
    note(stepped.trail.steps === 1 && stepped.r.status === HttpStatus.OK,
         'I4. a MEDIUM federated sign-in is stepped up with a one-time code ' +
         'held here, and finishes', stepped.trail.steps + ' ' +
         stepped.r.status + ' ' + String(stepped.r.text || '').slice(0, 200));
    note(patSession.some(function (one) {
      return JSON.stringify(one.amr) === '["federated","otp"]';
    }), 'I5. the federated session is federated + otp, acr mfa',
         JSON.stringify(started));
    people.discord = { profile: { id: '7003', username: 'quinn',
      email: 'quinn@example.com', verified: true } };
    const refused = await signInStepping('cp-discord', '');
    note(refused.r.status === HttpStatus.FORBIDDEN && refused.trail.steps === 0,
         'I6. a person holding no second factor here is refused, never ' +
         'offered enrolment or a password', refused.r.status + ' ' +
         refused.trail.steps);
    // I7. A NEWCOMER ON EVIDENCE: with network-signups' threshold met and
    // risk enforced, a sign-in that would CREATE somebody is refused —
    // and nobody is created. A newcomer is assessed under a provisional
    // subject, since there is no entry to assess them as.
    inSp(function () {
      config.setOverride('risk.networkSignupThreshold', '2');
    });
    people.discord = { profile: { id: '8008', username: 'bot',
      email: 'bot@example.com', verified: true } };
    const botTry = await signIn('cp-discord');
    const botName = inSp(function () {
      return links.provisionedName('cp-discord', '8008');
    });
    note(botTry.status === HttpStatus.FORBIDDEN && !entryOf(botName),
         'I7. a newcomer on evidence (network-signups), risk enforced: ' +
         'refused, and nobody created', botTry.status + ' ' +
         JSON.stringify(entryOf(botName) && entryOf(botName).dn));
    authn.startSession = realStart;
    authn.assessSignIn = realAssess;
    inSp(function () {
      ['risk.enforceInDevelopment', 'risk.mediumScorePercent',
       'risk.highScorePercent', 'risk.minimumHistory',
       'risk.networkSignupThreshold'].forEach(function (k) {
        config.clearOverride(k);
      });
    });

    // ===== K. CONNECTED ACCOUNTS, FROM THE PORTAL ===========================
    const portalSignin = require(ROOT + '/tests/protocol/portal_signin');
    const RAE = 'fcp-rae';
    const RAE_PASSWORD = 'Fcp-Rae-' + process.pid + '-Passw0rd!';
    inSp(function () {
      ldap.createUser(RAE, { invent: false, attributes: {
        givenName: 'Rae', sn: 'Local', mail: 'rae@sp.example' } });
      credentials.setPassword(RAE, RAE_PASSWORD);
    });
    const spBase = base + '/realm/' + SP;
    const rae = await portalSignin.signInToThePortal(spBase, RAE, null,
                                                     { password: RAE_PASSWORD });
    note(!!rae.token, 'K1. a local person signs in to the portal');
    // A connect, followed through the provider and back.
    async function connect(id, withCookie) {
      const asked = await rae.api('POST', '/account-api/connected-accounts',
                                  { action: 'connect', id: id });
      const location = asked.json && asked.json.location;
      const set = asked.headers && asked.headers.getSetCookie
        ? asked.headers.getSetCookie() : [];
      jar = {};
      if (withCookie) {
        set.forEach(function (line) {
          const pair = String(line).split(';')[0];
          const at = pair.indexOf('=');
          if (at > 0) {
            jar[pair.slice(0, at)] = pair.slice(at + 1);
          }
        });
      }
      if (!location) {
        return { asked: asked, back: '' };
      }
      let r = await request('GET', location);
      for (let hop = 0; hop < 6; hop += 1) {
        const at = String(r.headers.location || '');
        if (/\/portal\/connected-accounts/.test(at)) {
          return { asked: asked, back: at };
        }
        if (!(r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && at)) {
          break;
        }
        r = await request('GET', new URL(at, base).toString());
      }
      return { asked: asked, back: '', last: r };
    }
    people.discord = { profile: { id: '9100', username: 'rae-at-discord',
      email: 'rae@discord.example', verified: true } };
    const linked = await connect('cp-discord', true);
    const raeEntry = entryOf(RAE);
    note(/done=/.test(linked.back) && attr(raeEntry, 'federationLink')
      .indexOf('cp-discord https://discord.com 9100') >= 0,
         'K2. Connect: the provider\'s subject becomes a link on the ' +
         'person\'s own entry, and the portal is told done', linked.back +
         ' ' + JSON.stringify(attr(raeEntry, 'federationLink')) + ' ' +
         JSON.stringify(linked.asked && linked.asked.json));
    note(attr(raeEntry, 'mail')[0] === 'rae@sp.example',
         'K3. connecting writes nothing else onto the entry');
    started.length = 0;
    authn.startSession = function (res, username, amr, acr) {
      started.push({ username: username, amr: amr, acr: acr });
      return realStart.apply(this, arguments);
    };
    await signIn('cp-discord');
    authn.startSession = realStart;
    note(started.some(function (one) {
      return String(one.username).toLowerCase() === RAE;
    }), 'K4. a sign-in through the connected provider is the person',
         JSON.stringify(started));
    const viewed = await rae.api('GET', '/account-api/connected-accounts');
    note(viewed.status === HttpStatus.OK && (viewed.json.providers || []).some(
      function (p) { return p.id === 'cp-discord' && p.connected; }),
         'K5. the page lists the provider as connected',
         JSON.stringify(viewed.json));
    people.discord = { profile: { id: '9200', username: 'rae-other',
      email: 'other@discord.example', verified: true } };
    const csrf = await connect('cp-github', false);
    note(!/done=/.test(csrf.back) &&
         !attr(entryOf(RAE), 'federationLink').some(function (v) {
           return /^cp-github /.test(v);
         }),
         'K6. a connect finished in a browser without its binding cookie ' +
         'links nothing (the account-linking CSRF)', csrf.back);
    people.discord = { profile: { id: '80351110224678912', username: 'n',
      email: 'n@example.com', verified: true } };
    const taken = await connect('cp-discord', true);
    note(/problem=/.test(taken.back),
         'K7. a provider account already connected to somebody else is ' +
         'refused', taken.back);
    const dropped = await rae.api('POST', '/account-api/connected-accounts',
                                  { action: 'disconnect', id: 'cp-discord' });
    note(dropped.status === HttpStatus.OK && !attr(entryOf(RAE),
                                                           'federationLink')
      .some(function (v) { return /^cp-discord /.test(v); }),
         'K8. Disconnect removes the connection', dropped.status + ' ' +
         JSON.stringify(attr(entryOf(RAE), 'federationLink')));
    // An ENTERPRISE partner's link is an administrator's, never the
    // person's to remove from the portal.
    const enterprise = inSp(function () {
      const made = federation.create({ fedId: 'ent-oidc',
        fedRole: 'service-provider', fedProtocol: 'oidc' });
      const linkedEnt = federation.writeFederationLink(RAE,
        'ent-oidc https://idp.example 4401', true, {});
      return { made: made, linked: linkedEnt };
    });
    const kept = await rae.api('POST', '/account-api/connected-accounts',
                               { action: 'disconnect', id: 'ent-oidc' });
    note(enterprise.made.ok && kept.status === HttpStatus.BAD_REQUEST &&
         attr(entryOf(RAE), 'federationLink').some(function (v) {
           return /^ent-oidc /.test(v);
         }),
         'K9. Disconnect refuses an enterprise partner\'s link, which an ' +
         'administrator made', kept.status + ' ' +
         JSON.stringify(attr(entryOf(RAE), 'federationLink')) + ' ' +
         JSON.stringify(enterprise));

    // ===== L. SIGN IN WITH APPLE ============================================
    const appleMade = inSp(function () {
      const out = [federation.create({ fedId: 'cp-apple',
                                       fedProvider: 'apple' })];
      const set = function (field, value) {
        out.push(federation.update('cp-apple', { field: field,
                                                 value: value }));
      };
      set('fedSsoUrl', pbase + '/apple/authorize');
      set('fedTokenUrl', pbase + '/apple/token');
      set('fedJwksUri', pbase + '/apple/jwks');
      set('fedPeer', pbase + '/apple');
      set('fedClientId', 'com.example.web');
      set('fedTeamId', 'TEAM123456');
      set('fedKeyId', 'KEY1234567');
      set('fedClientSigningKey', appleKey.privateKey.export(
        { format: 'pem', type: 'pkcs8' }).toString());
      set('fedEnabled', 'TRUE');
      return { out: out, record: federation.get('cp-apple') };
    });
    note(appleMade.out.every(function (one) { return one.ok; }) &&
         appleMade.record.fedResponseMode === 'form_post',
         'L1. an Apple relationship: form_post, its team id, key id and key',
         JSON.stringify(appleMade.out.filter(function (one) {
           return !one.ok;
         }).map(function (one) { return one.errors; })));
    // The browser's part of form_post: the provider's answer POSTed to the
    // assertion consumer service.
    async function appleSignIn() {
      jar = {};
      let r = await request('GET', '/realm/' + SP +
                                   '/federation/login/cp-apple');
      const at = String(r.headers.location || '');
      const answered = await request('GET', at);
      let posted = null;
      try {
        posted = JSON.parse(answered.text);
      } catch {
        // Not JSON: the fallback below is what is read.
        posted = null;
      }
      if (!posted || !posted.action) {
        return { r: answered, posted: posted };
      }
      r = await request('POST', posted.action, { form: posted.fields });
      for (let hop = 0; hop < 6; hop += 1) {
        const next = String(r.headers.location || '');
        if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && next) {
          r = await request('GET', new URL(next, base).toString());
          continue;
        }
        break;
      }
      return { r: r, posted: posted };
    }
    people.apple = { claims: { sub: '001234.abcdef0123456789.0123',
      email: 'x7q2@privaterelay.appleid.com', email_verified: 'true',
      is_private_email: 'true' },
      user: JSON.stringify({ name: { firstName: 'Ada', lastName: 'Byron' },
                             email: 'x7q2@privaterelay.appleid.com' }) };
    const ar = await appleSignIn();
    const aName = inSp(function () {
      return links.provisionedName('cp-apple',
                                   '001234.abcdef0123456789.0123');
    });
    const aEntry = entryOf(aName);
    note(ar.posted && ar.posted.mode === 'form_post' &&
         ar.r.status === HttpStatus.OK && !!aEntry,
         'L2. Apple: the code by form_post, redeemed with a client secret ' +
         'this service signed', ar.r.status + ' ' +
         JSON.stringify(ar.posted && ar.posted.mode) + ' ' +
         String(ar.r.text || '').slice(0, 200));
    note(attr(aEntry, 'givenName')[0] === 'Ada' &&
         attr(aEntry, 'sn')[0] === 'Byron' &&
         attr(aEntry, 'mail')[0] === 'x7q2@privaterelay.appleid.com',
         'L3. the name from the one-time user field, the relay address from ' +
         'the ID Token', JSON.stringify(aEntry && aEntry.attributes));
    const view = inSp(function () {
      const views = require(ROOT + '/admin-core/admin_views');
      return views.federationJson({ query: { relationship: 'cp-apple' } });
    });
    note(view && view.fields && view.fields.fedClientSigningKey ===
         '(set — not returned)',
         'L4. the signing key is never returned by the console\'s view',
         JSON.stringify(view && view.fields &&
                        view.fields.fedClientSigningKey));
    // The server-to-server notification: consent revoked, then replayed.
    const notice = function (jti, type) {
      return jwt.sign({ iss: pbase + '/apple', aud: 'com.example.web',
        jti: jti, events: JSON.stringify({ type: type,
          sub: '001234.abcdef0123456789.0123',
          event_time: Date.now() }) },
      signing.privateKey, { algorithm: 'RS256', expiresIn: 300,
                            keyid: 'fake-google-1' });
    };
    const revoked = await request('POST', '/realm/' + SP +
      '/federation/notifications/cp-apple',
      { form: { payload: notice('n-1', 'consent-revoked') } });
    note(revoked.status === HttpStatus.OK && !attr(entryOf(aName),
                                         'federationLink').length,
         'L5. consent-revoked removes the subject\'s link, and the entry ' +
         'stays', revoked.status + ' ' + JSON.stringify(entryOf(aName) &&
           entryOf(aName).attributes.federationlink));
    const replayed = await request('POST', '/realm/' + SP +
      '/federation/notifications/cp-apple',
      { form: { payload: notice('n-1', 'consent-revoked') } });
    const forged = await request('POST', '/realm/' + SP +
      '/federation/notifications/cp-apple',
      { form: { payload: jwt.sign({ iss: pbase + '/apple',
        aud: 'com.example.web', jti: 'n-2',
        events: JSON.stringify({ type: 'account-delete', sub: 'x' }) },
      'not-the-key', { algorithm: 'HS256' }) } });
    note(replayed.status === HttpStatus.BAD_REQUEST && forged
      .status === HttpStatus.BAD_REQUEST,
         'L6. a replayed notification and one not signed by the provider ' +
         'are refused', replayed.status + ' ' + forged.status);
    // Apple's notification carries iat and no exp: iat bounds it, so a
    // captured one cannot come back once its history row is purged.
    const undated = function (jti, iat) {
      return jwt.sign({ iss: pbase + '/apple', aud: 'com.example.web',
        jti: jti, iat: iat, events: JSON.stringify({
          type: 'email-disabled', sub: '001234.abcdef0123456789.0123' }) },
      // No `noTimestamp`: jsonwebtoken DELETES a payload's `iat` under it,
      // and this one is the notification's only bound. Without it the
      // given `iat` is kept and no `exp` is added.
      signing.privateKey, { algorithm: 'RS256', keyid: 'fake-google-1' });
    };
    const nowS = Math.floor(Date.now() / 1000);
    const freshNoExp = await request('POST', '/realm/' + SP +
      '/federation/notifications/cp-apple',
      { form: { payload: undated('n-3', nowS) } });
    const staleNoExp = await request('POST', '/realm/' + SP +
      '/federation/notifications/cp-apple',
      { form: { payload: undated('n-4', nowS - 3 * 86400) } });
    note(freshNoExp.status === HttpStatus.OK && staleNoExp
      .status === HttpStatus.BAD_REQUEST,
         'L7. a notification with no exp is accepted while its iat is ' +
         'recent, and refused once it is days old',
         freshNoExp.status + ' ' + staleNoExp.status);

    // ===== M. A NOTIFICATION IN A SERVICE DEPLOYED AS CELLS (#727) =========
    // Two cells, this one `cac1`; the channel to the peer stubbed. The link
    // is put back first: L5 removed it.
    const cellsModule = require(ROOT + '/common/cells');
    const channelModule = require(ROOT + '/common/cell_channel');
    const sp = require(ROOT + '/federation/federation_sp');
    const swap = function (target, replacements) {
      const saved = {};
      Object.keys(replacements).forEach(function (k) {
        saved[k] = target[k];
        target[k] = replacements[k];
      });
      return function () {
        Object.keys(saved).forEach(function (k) {
          target[k] = saved[k];
        });
      };
    };
    const appleValue = 'cp-apple ' + pbase + '/apple ' +
                       '001234.abcdef0123456789.0123';
    const relink = function () {
      return inSp(function () {
        return federation.writeFederationLink(aName, appleValue, true, {});
      });
    };
    const calls = [];
    let peerAnswer = function () {
      return Promise.resolve({ people: 1, unlinked: 1 });
    };
    const restoreCells = swap(cellsModule, {
      isMulti: function () { return true; },
      id: function () { return 'cac1'; },
      peers: function () {
        return [{ id: 'usw2', url: 'https://usw2:8446' }];
      }
    });
    const restoreChannel = swap(channelModule, {
      call: function (cellId, name, body) {
        calls.push({ cellId: cellId, name: name, body: body });
        return peerAnswer();
      }
    });
    const notifyAt = '/realm/' + SP + '/federation/notifications/cp-apple';
    try {
      relink();
      const fanned = await request('POST', notifyAt,
        { form: { payload: notice('n-10', 'consent-revoked') } });
      const asked = calls[0] || {};
      note(fanned.status === HttpStatus.OK &&
           asked.name === 'federation-provider-notification' &&
           asked.cellId === 'usw2' && asked.body &&
           asked.body.realm === SP && asked.body.relationship === 'cp-apple' &&
           asked.body.type === 'consent-revoked' &&
           asked.body.sub === '001234.abcdef0123456789.0123' &&
           !attr(entryOf(aName), 'federationLink').length,
           'M1. a notification is applied here and fanned out to every ' +
           'peer, the relationship and the subject as data',
           fanned.status + ' ' + JSON.stringify(calls));
      relink();
      calls.length = 0;
      peerAnswer = function () {
        return Promise.reject(new Error('unreachable'));
      };
      const partial = await request('POST', notifyAt,
        { form: { payload: notice('n-11', 'consent-revoked') } });
      note(partial.status === HttpStatus.SERVICE_UNAVAILABLE,
           'M2. a peer that cannot be reached makes the answer 503',
           partial.status);
      relink();
      peerAnswer = function () {
        return Promise.resolve({ people: 0, unlinked: 0 });
      };
      const retried = await request('POST', notifyAt,
        { form: { payload: notice('n-11', 'consent-revoked') } });
      note(retried.status === HttpStatus.OK &&
           !attr(entryOf(aName), 'federationLink').length,
           'M3. and its claim was released: the provider\'s retry is ' +
           'accepted and applied', retried.status);
      const again = await request('POST', notifyAt,
        { form: { payload: notice('n-11', 'consent-revoked') } });
      note(again.status === HttpStatus.BAD_REQUEST,
           'M4. once accepted, the same notification is refused', again.status);
    } finally {
      restoreChannel();
      restoreCells();
    }
    // The peer's half, as the inter-cell operation calls it.
    relink();
    const peerHalf = sp.notificationForPeer({ realm: SP,
      relationship: 'cp-apple', type: 'account-delete',
      sub: '001234.abcdef0123456789.0123' }, 'usw2');
    note(peerHalf.people === 1 && peerHalf.unlinked === 1 &&
         !attr(entryOf(aName), 'federationLink').length && !!entryOf(aName),
         'M5. a peer removes the link it holds, and never the entry',
         JSON.stringify(peerHalf));
    relink();
    const recorded = sp.notificationForPeer({ realm: SP,
      relationship: 'cp-apple', type: 'email-disabled',
      sub: '001234.abcdef0123456789.0123' }, 'usw2');
    const elsewhere = sp.notificationForPeer({ realm: SP,
      relationship: 'cp-discord', type: 'account-delete',
      sub: '001234.abcdef0123456789.0123' }, 'usw2');
    note(recorded.people === 1 && recorded.unlinked === 0 &&
         elsewhere.people === 0 &&
         attr(entryOf(aName), 'federationLink').indexOf(appleValue) >= 0,
         'M6. email-disabled removes nothing, and a relationship that takes ' +
         'no notifications is not acted on', JSON.stringify([recorded,
                                                            elsewhere]));
    note(channelModule.opNames().indexOf('federation-provider-notification') >=
         0, 'M7. the inter-cell operation is registered');

    // ===== N. RCBJ'S #729 DECISIONS 2, 3 AND 4 ==============================
    // In a block of its own: its names are its own.
    {
      // N1-N8 (decision 2): a consumer newcomer missing what the realm's
      // attribute policy requires is asked for exactly that, and then created.
      // Enforcement and invention are product mode's, stubbed on `mode` (the
      // policy and the directory ask it at each call), so the rest of this
      // child stays in development mode.
      const modeLib = require(ROOT + '/common/mode');
      const realIncomplete = modeLib.createsIncompletePeople;
      const realInvents = modeLib.inventsClaimValues;
      modeLib.createsIncompletePeople = function () { return false; };
      modeLib.inventsClaimValues = function () { return false; };
      function stateOf(r) {
        const m = /data-sts-state="([^"]*)"/.exec(String((r && r.text) || ''));
        if (!m) {
          return null;
        }
        const text = m[1].replace(/&quot;/g, '"').replace(/&#39;/g, "'")
          .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
        try {
          return JSON.parse(text).view;
        } catch {
          // Not JSON: the fallback below is what is read.
          return null;
        }
      }
      async function follow(r) {
        for (let hop = 0; hop < 12; hop += 1) {
          const at = String(r.headers.location || '');
          if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
            .status < HttpStatus.BAD_REQUEST && at) {
            r = await request('GET', new URL(at, base).toString());
            continue;
          }
          return r;
        }
        return r;
      }
      const prefix = '/realm/' + SP;
      people.discord = { profile: { id: '9500', username: 'nosurname',
        email: 'ns@example.com', verified: true } };
      const newcomer = inSp(function () {
        return links.provisionedName('cp-discord', '9500');
      });
      const asked = await signIn('cp-discord');
      const form = stateOf(asked);
      const names = form ? form.fields.map(function (f) {
        return f.name;
      }).sort().join(',') : '';
      note(asked.status === HttpStatus.OK &&
           /\/federation\/profile\/fed-/.test(asked.path) && form &&
           form.kind === 'profile' && names === 'givenName,sn' &&
           !entryOf(newcomer),
           'N1. a newcomer whose provider sent no names is sent to ' +
           '/federation/profile and asked for exactly givenName and sn; ' +
           'nobody is created yet', asked.status + ' ' + asked.path + ' ' +
           names + ' ' + JSON.stringify(entryOf(newcomer) &&
                                        entryOf(newcomer).dn));
      const csp = String(asked.headers['content-security-policy'] || '');
      note(/script-src 'nonce-[\w-]+'( 'sha384-[\w+\/=]+')+/.test(csp) && /frame-ancestors/.test(csp) &&
           /federation\/pages\.js/.test(asked.text) &&
           /<noscript>/.test(asked.text),
           'N2. the form is the federation surface\'s shell: script-src ' +
           '\'self\', frame-ancestors kept, script required', csp);
      const forged = await request('POST', prefix + form.action,
        { form: { csrf: 'not-the-token', givenName: 'Nora', sn: 'Surname' } });
      const replay = await request('POST', prefix + form.action,
        { form: { csrf: form.csrf, givenName: 'Nora', sn: 'Surname' } });
      note(forged.status === HttpStatus.FORBIDDEN && replay
        .status === HttpStatus.BAD_REQUEST &&
           !entryOf(newcomer),
           'N3. a submission without the step\'s token is refused, the ' +
           'handle is spent, and nobody is created (STS-FED-0189)',
           forged.status + ' ' + replay.status);
      const again = await signIn('cp-discord');
      const form2 = stateOf(again);
      const savedJar = Object.assign({}, jar);
      jar = {};
      const otherBrowser = await request('POST', prefix + form2.action,
        { form: { csrf: form2.csrf, givenName: 'Nora', sn: 'Surname' } });
      note(otherBrowser.status === HttpStatus.FORBIDDEN && !entryOf(newcomer),
           'N4. a submission from a browser without the step\'s cookie is ' +
           'refused (STS-FED-0111)', otherBrowser.status);
      jar = savedJar;
      const form3 = stateOf(await signIn('cp-discord'));
      const empty = await request('POST', prefix + form3.action,
        { form: { csrf: form3.csrf, givenName: 'Nora', sn: '  ' } });
      const redrawn = stateOf(empty);
      note(empty.status === HttpStatus.BAD_REQUEST && redrawn && redrawn
        .kind === 'profile' &&
           /required/.test(redrawn.problem) &&
           redrawn.action !== form3.action && !entryOf(newcomer),
           'N5. an empty value draws the form again under a new handle and ' +
           'creates nobody (STS-FED-0190)', empty.status + ' ' +
           JSON.stringify(redrawn && redrawn.problem));
      const done = await follow(await request('POST', prefix + redrawn.action,
        { form: { csrf: redrawn.csrf, givenName: 'Nora', sn: 'Surname',
                  mail: 'smuggled@example.com', title: 'Admin' } }));
      const created = entryOf(newcomer);
      note(done.status === HttpStatus.OK && !!created &&
           attr(created, 'givenName')[0] === 'Nora' &&
           attr(created, 'sn')[0] === 'Surname' &&
           attr(created, 'mail')[0] === 'ns@example.com' &&
           !attr(created, 'title').length && attr(created, 'cn').length > 0,
           'N6. the values given finish the sign-in: the account is created ' +
           'with them beside the provider\'s address, a cn made of the ' +
           'names, and nothing the form was not asking for',
           done.status + ' ' + JSON.stringify(created && created.attributes));
      people.discord = { profile: { id: '9501', username: 'noaddress' } };
      const noMail = inSp(function () {
        return links.provisionedName('cp-discord', '9501');
      });
      const form4 = stateOf(await signIn('cp-discord'));
      const names4 = form4 ? form4.fields.map(function (f) {
        return f.name;
      }).sort().join(',') : '';
      const bad = await request('POST', prefix + form4.action,
        { form: { csrf: form4.csrf, givenName: 'Ada', sn: 'Mailless',
                  mail: 'not an address' } });
      const form5 = stateOf(bad);
      const done5 = await follow(await request('POST', prefix + form5.action,
        { form: { csrf: form5.csrf, givenName: 'Ada', sn: 'Mailless',
                  mail: 'ada@typed.example' } }));
      const typed = entryOf(noMail);
      note(names4 === 'givenName,mail,sn' && bad
        .status === HttpStatus.BAD_REQUEST &&
           done5.status === HttpStatus.OK && !!typed &&
           attr(typed, 'mail')[0] === 'ada@typed.example' &&
           !attr(typed, 'stsMailVerified').length,
           'N7. an address the provider did not send is asked for, held to ' +
           'an address\'s shape, and recorded UNVERIFIED',
           names4 + ' ' + bad.status + ' ' + done5.status + ' ' +
           JSON.stringify(typed && typed.attributes));
      people.discord = { profile: { id: '9502', username: 'stubborn' } };
      let tries = stateOf(await signIn('cp-discord'));
      let last = null;
      for (let i = 0; i < 5 && tries; i += 1) {
        last = await request('POST', prefix + tries.action,
          { form: { csrf: tries.csrf, givenName: '', sn: '', mail: '' } });
        tries = stateOf(last);
        if (tries && tries.kind !== 'profile') {
          break;
        }
      }
      note(last && last.status === HttpStatus.BAD_REQUEST && tries && tries
        .kind === 'refused' &&
           !entryOf(inSp(function () {
             return links.provisionedName('cp-discord', '9502');
           })),
           'N8. five submissions without the values end the step and create ' +
           'nobody (STS-FED-0191)', last && last.status + ' ' +
           JSON.stringify(tries));
      modeLib.createsIncompletePeople = realIncomplete;
      modeLib.inventsClaimValues = realInvents;

      // N9-N10 (decision 3): a federated finish refused after its step-up
      // ends the session the step's second factor started. Pat is stepped up
      // as in I4, and the relationship is disabled before the browser returns
      // to /federation/stepup.
      inSp(function () {
        config.setOverride('risk.enforceInDevelopment', 'true');
        config.setOverride('risk.mediumScorePercent', '1');
        config.setOverride('risk.highScorePercent', '1000000');
        config.setOverride('risk.minimumHistory', '1');
      });
      people.discord = { profile: { id: '7001', username: 'pat',
        email: 'pat@example.com', verified: true } };
      jar = {};
      let stepCookie = '';
      let stepLive = false;
      let sr = await request('GET', prefix + '/federation/login/cp-discord');
      const trail = [];
      for (let hop = 0; hop < 16; hop += 1) {
        const at = String((sr.headers && sr.headers.location) ||
                          sr.location || '');
        trail.push(sr.status + ' ' + at.split('?')[0]);
        if (/\/authn\/totp\?/.test(at)) {
          const opened = await authnScreen.openStep({ port: port, jar: jar,
            userAgent: UA,
            at: new URL(at, base).pathname + new URL(at, base).search });
          sr = await authnScreen.stepAct({ port: port, jar: jar,
            userAgent: UA, opened: opened, op: 'totp',
            // The next time step's code: I4 spent this one's.
            body: { code: totp.codeAt(secret, Date.now() + 30000) } });
          continue;
        }
        if (/\/federation\/stepup\//.test(at) && !stepCookie) {
          stepCookie = String(jar.sts_session || '');
          stepLive = !!inSp(function () {
            return authn.sessionOf({ headers: {
              cookie: 'sts_session=' + stepCookie, 'user-agent': UA } }, true);
          });
          inSp(function () {
            federation.update('cp-discord', { field: 'fedEnabled',
                                              value: 'FALSE' });
          });
        }
        if (at && ((sr.status >= HttpStatus.MULTIPLE_CHOICES && sr
          .status < HttpStatus.BAD_REQUEST) ||
                   sr.next === 'redirect')) {
          sr = await request('GET', new URL(at, base).toString());
          continue;
        }
        break;
      }
      const stepAfter = stepCookie ? inSp(function () {
        return authn.sessionOf({ headers: {
          cookie: 'sts_session=' + stepCookie, 'user-agent': UA } }, true);
      }) : 'no cookie';
      note(!!stepCookie && stepLive,
           'N9. the step-up\'s second factor started a session before the ' +
           'browser returned', (stepCookie ? 'live=' + stepLive
                                             : 'no cookie') + ' ' +
           trail.join(' > '));
      note(sr.status === HttpStatus.FORBIDDEN && stepAfter === null && !jar
        .sts_session,
           'N10. the federated finish refused (the relationship disabled), ' +
           'the session the step started is ended and its cookie cleared ' +
           '(STS-FED-0192)', sr.status + ' ' + JSON.stringify(stepAfter &&
                                                             stepAfter.id) +
           ' ' + JSON.stringify(jar));
      inSp(function () {
        federation.update('cp-discord', { field: 'fedEnabled', value: 'TRUE' });
        ['risk.enforceInDevelopment', 'risk.mediumScorePercent',
         'risk.highScorePercent', 'risk.minimumHistory'].forEach(function (k) {
          config.clearOverride(k);
        });
      });

      // N11-N13 (decision 4): the portal's disconnect refuses the only way in.
      const pca = require(ROOT + '/portal/portal_connected_accounts');
      const page = new pca.PortalConnectedAccounts(
        pca.PortalConnectedAccounts.defaultDeps());
      const stubCtx = {
        translatorFor: function () {
          return { text: function (k) { return k; } };
        },
        refuse: function (res, status, code, message) {
          return { status: status, code: code, message: message };
        },
        json: function (res, status, value) {
          return { status: status, value: value };
        }
      };
      const onlyWay = inSp(function () {
        return page.act(stubCtx, {}, {}, { username: newcomer },
                        { action: 'disconnect', id: 'cp-discord' });
      });
      note(onlyWay.status === HttpStatus.CONFLICT && onlyWay
        .code === 'STS-PORTAL-0614' &&
           onlyWay.message === 'portalConnectedAccounts.onlyWayIn' &&
           attr(entryOf(newcomer), 'federationLink').some(function (v) {
             return /^cp-discord /.test(v);
           }),
           'N11. disconnecting the provider that is a newcomer\'s only way ' +
           'in is refused, the person told to add another way, and the ' +
           'link kept',
           JSON.stringify(onlyWay));
      const withSecond = inSp(function () {
        federation.writeFederationLink(newcomer,
          'cp-github https://github.com 9599', true, {});
        return page.otherWayIn(newcomer, 'cp-discord');
      });
      const withPassword = inSp(function () {
        return page.otherWayIn(RAE, 'cp-discord');
      });
      note(withSecond === true && withPassword === true,
           'N12. another connection, or a password, is another way in',
           withSecond + ' ' + withPassword);
      const nowAllowed = inSp(function () {
        return page.act(stubCtx, {}, {}, { username: newcomer },
                        { action: 'disconnect', id: 'cp-discord' });
      });
      note(nowAllowed.status === HttpStatus.OK &&
           !attr(entryOf(newcomer), 'federationLink').some(function (v) {
             return /^cp-discord /.test(v);
           }),
           'N13. with another way in, the disconnect is made',
           JSON.stringify(nowAllowed));
    }

    // ===== O. #746's GLOBAL PROVIDERS =======================================
    // Each one's shape against a server that behaves as its documentation
    // says. None of this is the provider itself:
    // docs/v1.2.0/federation-consumer-providers.md says which have met a
    // live one, and the answer is none.
    // After the sections above, because this many sign-ins from one address
    // raise its risk, which K's connecting an account would be refused for.
    const GLOBAL = {
      gitlab: { oidc: true, info: 'userinfo' },
      bitbucket: { info: 'user', emails: 'user/emails' },
      patreon: { info: 'identity' },
      roblox: { oidc: true, peer: '/roblox/' },
      battlenet: { oidc: true, info: 'userinfo' },
      epic: { oidc: true, info: 'userinfo' },
      paypal: { info: 'userinfo' },
      dropbox: { oidc: true },
      box: { info: 'users/me' }
    };
    const pointGlobal = inSp(function () {
      const out = [];
      Object.keys(GLOBAL).forEach(function (who) {
        const row = GLOBAL[who];
        out.push(federation.create({ fedId: 'cp-' + who, fedProvider: who }));
        const set = function (field, value) {
          out.push(federation.update('cp-' + who, { field: field,
                                                    value: value }));
        };
        set('fedSsoUrl', pbase + '/' + who + '/authorize');
        set('fedTokenUrl', pbase + '/' + who + '/token');
        if (row.oidc) {
          set('fedJwksUri', pbase + '/' + who + '/jwks');
          set('fedPeer', pbase + (row.peer || '/' + who));
        }
        if (row.info) {
          set('fedUserinfoUrl', pbase + '/' + who + '/' + row.info);
        }
        if (row.emails) {
          set('fedEmailsUrl', pbase + '/' + who + '/' + row.emails);
        }
        set('fedClientId', 'client-' + who);
        set('fedClientSecret', 'secret-' + who);
        set('fedEnabled', 'TRUE');
      });
      return out;
    });
    note(pointGlobal.every(function (one) { return one.ok; }),
         'O1. a relationship is made from each global provider\'s profile',
         JSON.stringify(pointGlobal.filter(function (one) {
           return !one.ok;
         }).map(function (one) { return one.errors; })));
    const entryFor = function (rel, subject) {
      return entryOf(inSp(function () {
        return links.provisionedName(rel, subject);
      }));
    };
    const authHeader = function (who) {
      return (seen[who][seen[who].length - 1] || {}).authorization || '';
    };

    people.gitlab = { claims: { sub: '4242' },
      profile: { sub: '4242', name: 'Gil Lab', nickname: 'gil',
                 preferred_username: 'gil', email: 'gil@example.com',
                 email_verified: true,
                 picture: 'https://gitlab.example/a.png' } };
    const glr = await signIn('cp-gitlab');
    const gle = entryFor('cp-gitlab', '4242');
    note(glr.status === HttpStatus.OK && attr(gle, 'cn')[0] === 'Gil Lab' &&
         attr(gle, 'mail')[0] === 'gil@example.com' &&
         attr(gle, 'stsMailVerified')[0] === 'gil@example.com' &&
         attr(gle, 'pictureUrl')[0] === 'https://gitlab.example/a.png' &&
         /^Basic /.test(authHeader('gitlab')),
         'O2. GitLab: the ID Token names the person, UserInfo describes them, ' +
         'and an address it says is verified counts as verified',
         glr.status + ' ' + JSON.stringify(gle && gle.attributes));
    people.gitlab = { claims: { sub: '4243' },
      profile: { sub: '4243', name: 'Ann Other', email: 'ann@example.com',
                 email_verified: false } };
    await signIn('cp-gitlab');
    const gle2 = entryFor('cp-gitlab', '4243');
    note(attr(gle2, 'mail')[0] === 'ann@example.com' &&
         !attr(gle2, 'stsMailVerified').length,
         'O3. and one it does not is written and stays unverified',
         JSON.stringify(gle2 && gle2.attributes.stsmailverified));

    const self = inSp(function () {
      return federation.create({ fedId: 'cp-gl-self',
                                 fedProvider: 'gitlab-self-managed' });
    });
    note(self.ok && !(self.relationship || {}).fedSsoUrl &&
         !(self.relationship || {}).fedPeer,
         'O4. a self-managed GitLab gets no gitlab.com address by default',
         JSON.stringify(self.errors || (self.relationship || {}).fedPeer));

    people.bitbucket = { profile: { uuid: '{b-uuid}', display_name: 'Bit Bucket',
                                    nickname: 'bb', links: { avatar: {
                                      href: 'https://bb.example/a.png' } } },
      emails: { values: [
        { email: 'other@example.com', is_primary: false, is_confirmed: true },
        { email: 'bb@example.com', is_primary: true, is_confirmed: true }] } };
    const bbr = await signIn('cp-bitbucket');
    const bbe = entryFor('cp-bitbucket', '{b-uuid}');
    note(bbr.status === HttpStatus.OK && attr(bbe,
                                              'mail')[0] === 'bb@example.com' &&
         attr(bbe, 'stsMailVerified')[0] === 'bb@example.com' &&
         attr(bbe, 'pictureUrl')[0] === 'https://bb.example/a.png',
         'O5. Bitbucket: the uuid names the person, and the is_primary address ' +
         'in values[] is the one taken', bbr.status + ' ' +
         JSON.stringify(bbe && bbe.attributes.mail));

    people.patreon = { profile: { data: { id: '998', type: 'user', attributes: {
      full_name: 'Pat Reon', first_name: 'Pat', last_name: 'Reon',
      vanity: 'patr', email: 'pat@example.com', is_email_verified: true,
      image_url: 'https://p.example/a.png' } } } };
    const par = await signIn('cp-patreon');
    const pae = entryFor('cp-patreon', '998');
    note(par.status === HttpStatus.OK && attr(pae, 'cn')[0] === 'Pat Reon' &&
         attr(pae, 'stsMailVerified')[0] === 'pat@example.com',
         'O6. Patreon: a nested answer, and its own verification statement',
         par.status + ' ' + JSON.stringify(pae && pae.attributes.cn));
    const paAsked = inSp(function () {
      return federation.get('cp-patreon').fedScope;
    });
    note(paAsked === 'identity identity[email]',
         'O7. and its bracketed scope survives being stored', paAsked);

    people.roblox = { claims: { sub: '7777', name: 'Rob Lox',
                                nickname: 'rob', preferred_username: 'roblox1',
                                picture: 'https://r.example/a.png' } };
    const ror = await signIn('cp-roblox');
    const roe = entryFor('cp-roblox', '7777');
    note(ror.status === HttpStatus.OK && attr(roe, 'cn')[0] === 'Rob Lox' &&
         attr(roe, 'federationAttribute').indexOf('mail') < 0,
         'O8. Roblox: an ES256 ID Token, an issuer ending in a slash, no address',
         ror.status + ' ' + ror.text.slice(0, 240));

    people.battlenet = { claims: { sub: '1234' },
      profile: { sub: '1234', id: 1234, battletag: 'Tag#1234' } };
    const bnr = await signIn('cp-battlenet');
    note(bnr.status === HttpStatus.OK && !!entryFor('cp-battlenet', '1234'),
         'O9. Battle.net: the ID Token\'s sub, not the changeable BattleTag',
         bnr.status + ' ' + bnr.text.slice(0, 200));

    people.epic = { claims: { sub: 'epic-acct' },
      profile: { sub: 'epic-acct', preferred_username: 'epicname' } };
    const epr = await signIn('cp-epic');
    note(epr.status === HttpStatus.OK && !!entryFor('cp-epic', 'epic-acct'),
         'O10. Epic Games: the ID Token\'s sub', epr.status);

    people.paypal = { profile: { sub: 'pp-sub', name: 'Pay Pal',
                                 given_name: 'Pay', family_name: 'Pal',
                                 email: 'pp@example.com',
                                 email_verified: true } };
    const ppr = await signIn('cp-paypal');
    const ppe = entryFor('cp-paypal', 'pp-sub');
    const ppAsked = inSp(function () {
      return String(federation.get('cp-paypal').fedScope);
    });
    note(ppr.status === HttpStatus.OK && attr(ppe, 'cn')[0] === 'Pay Pal' &&
         /^Basic /.test(authHeader('paypal')) &&
         !/payment|sendmoney|checkout/i.test(ppAsked),
         'O11. PayPal: its identity API names the person, and no payment ' +
         'scope is asked for', ppr.status + ' ' + ppAsked);

    people.dropbox = { claims: { sub: 'dbid:abc', given_name: 'Drop',
                                 family_name: 'Box', email: 'd@example.com',
                                 email_verified: true } };
    const dbr = await signIn('cp-dropbox');
    const dbe = entryFor('cp-dropbox', 'dbid:abc');
    note(dbr.status === HttpStatus.OK && attr(dbe,
                                              'mail')[0] === 'd@example.com' &&
         attr(dbe, 'stsMailVerified')[0] === 'd@example.com',
         'O12. Dropbox: everything from the ID Token, with no UserInfo call',
         dbr.status + ' ' + dbr.text.slice(0, 200));

    people.box = { profile: { id: '11446498', name: 'Bo X',
                              login: 'box@example.com',
                              avatar_url: 'https://b.example/a' } };
    const bxr = await signIn('cp-box');
    const bxe = entryFor('cp-box', '11446498');
    const bxForm = (seen.box[seen.box.length - 1] || { form: {} }).form;
    note(bxr.status === HttpStatus.OK && attr(bxe,
                                              'mail')[0] === 'box@example.com' &&
         !attr(bxe, 'stsMailVerified').length &&
         bxForm.client_secret === 'secret-box',
         'O13. Box: its login is the address, unverified, and the secret ' +
         'goes in the body', bxr.status + ' ' + JSON.stringify(bxForm));

    // ----- STEAM: OPENID 2.0 -----------------------------------------------
    const pointSteam = inSp(function () {
      const out = [federation.create({ fedId: 'cp-steam',
                                       fedProvider: 'steam' })];
      const set = function (field, value) {
        out.push(federation.update('cp-steam', { field: field, value: value }));
      };
      set('fedSsoUrl', pbase + '/steam/login');
      set('fedTokenUrl', pbase + '/steam/login');
      set('fedUserinfoUrl', pbase + '/steam/summary');
      set('fedEnabled', 'TRUE');
      return out;
    });
    note(pointSteam.every(function (one) { return one.ok; }),
         'O14. a Steam relationship needs no client id or secret of anybody\'s',
         JSON.stringify(pointSteam.map(function (one) { return one.errors; })));
    const STEAM_ID = '76561197960435530';
    const noKey = await signIn('cp-steam');
    const stNoKey = entryFor('cp-steam', STEAM_ID);
    const firstCheck = steam.asked[steam.asked.length - 1] || {};
    note(noKey.status === HttpStatus.OK && !!stNoKey &&
         attr(stNoKey, 'federationAttribute').indexOf('mail') < 0 &&
         !steam.summaryKey,
         'O15. Steam signs a person in as their SteamID, with no key and no ' +
         'summary call', noKey.status + ' ' + noKey.text.slice(0, 240));
    note(steam.seenLogin['openid.mode'] === 'checkid_setup' &&
         !steam.seenLogin.client_id && !steam.seenLogin.code_challenge &&
         /\?state=/.test(steam.seenLogin['openid.return_to']),
         'O16. what it sends is OpenID 2.0, with the sign-in\'s state on the ' +
         'return address and nothing of OAuth', JSON.stringify(steam.seenLogin));
    note(firstCheck['openid.mode'] === 'check_authentication' &&
         firstCheck['openid.sig'] === 'c2lnbmF0dXJl',
         'O17. and it asks the endpoint about the same assertion',
         JSON.stringify(firstCheck));
    inSp(function () {
      return federation.update('cp-steam', { field: 'fedClientSecret',
                                             value: 'steam-web-api-key' });
    });
    const withKey = await signIn('cp-steam');
    const stKey = entryFor('cp-steam', STEAM_ID);
    note(withKey.status === HttpStatus.OK && steam
      .summaryKey === 'steam-web-api-key' &&
         attr(stKey, 'cn')[0] === 'Gabe',
         'O18. with a Web API key the summary gives a name',
         withKey.status + ' ' + JSON.stringify(stKey && stKey.attributes.cn));
    const refusedWith = async function (over) {
      steam.params = over;
      const asked = steam.asked.length;
      const answer = await signIn('cp-steam');
      steam.params = null;
      return { status: answer.status, dialled: steam.asked.length > asked,
               text: answer.text };
    };
    const claimedElsewhere = 'https://steamcommunity.com.evil.example/openid/' +
                             'id/76561197960435530';
    const cases = [
      ['a claimed identifier on another host',
       { 'openid.claimed_id': claimedElsewhere,
         'openid.identity': claimedElsewhere }],
      ['an identity that differs from the claimed identifier',
       { 'openid.identity': 'https://steamcommunity.com/openid/id/' +
                            '76561197960435531' }],
      ['another endpoint', { 'openid.op_endpoint': 'https://evil.example/op' }],
      ['a claimed identifier outside the signature',
       { 'openid.signed': 'signed,op_endpoint,return_to,response_nonce,' +
                          'assoc_handle,identity' }],
      ['no nonce', { 'openid.response_nonce': '' }]
    ];
    for (let i = 0; i < cases.length; i += 1) {
      const got = await refusedWith(cases[i][1]);
      note(got.status === HttpStatus.UNAUTHORIZED && !got.dialled,
           'O19. ' + cases[i][0] + ' is refused before the endpoint is asked',
           got.status + ' dialled=' + got.dialled);
    }
    const cancelled = await refusedWith({ 'openid.mode': 'cancel' });
    note(cancelled.status === HttpStatus.BAD_REQUEST && !cancelled.dialled,
         'O20. a person cancelling at Steam is not an assertion',
         String(cancelled.status));
    steam.confirms = false;
    const unconfirmed = await refusedWith(null);
    steam.confirms = true;
    note(unconfirmed.status === HttpStatus.UNAUTHORIZED && unconfirmed.dialled,
         'O21. an assertion the endpoint will not confirm is refused',
         String(unconfirmed.status));
    steam.replay = 'replayed-nonce-' + process.pid + '-' + Date.now();
    const once = await refusedWith(null);
    const twice = await refusedWith(null);
    delete steam.replay;
    note(once.status === HttpStatus.OK && twice
      .status === HttpStatus.UNAUTHORIZED,
         'O22. a nonce is accepted once',
         once.status + ' then ' + twice.status);

    // ===== P. #746's TIER 2 ==================================================
    // A block of its own, so its many short names collide with nothing above.
    {
    const TIER2 = {
      codeberg: { oidc: true, info: 'userinfo' },
      gitea: { oidc: true, info: 'userinfo' },
      huggingface: { oidc: true, info: 'userinfo' },
      asana: { oidc: true, info: 'userinfo' },
      replit: { oidc: true, info: 'userinfo' },
      atlassian: { info: 'me' },
      mastodon: { info: 'userinfo' },
      sourceforge: { info: 'rest/user' },
      stackoverflow: { info: 'me?site=stackoverflow&key=k' },
      oschina: { info: 'me?dataType=json' }
    };
    const pointTier2 = inSp(function () {
      const out = [];
      Object.keys(TIER2).forEach(function (who) {
        const row = TIER2[who];
        out.push(federation.create({ fedId: 'cp-' + who, fedProvider: who }));
        const set = function (field, value) {
          out.push(federation.update('cp-' + who, { field: field,
                                                    value: value }));
        };
        set('fedSsoUrl', pbase + '/' + who + '/authorize');
        set('fedTokenUrl', pbase + '/' + who + '/token');
        if (row.oidc) {
          set('fedJwksUri', pbase + '/' + who + '/jwks');
        }
        set('fedPeer', pbase + '/' + who);
        set('fedUserinfoUrl', pbase + '/' + who + '/' + row.info);
        set('fedClientId', 'client-' + who);
        set('fedClientSecret', 'secret-' + who);
        set('fedEnabled', 'TRUE');
      });
      return out;
    });
    note(pointTier2.every(function (one) { return one.ok; }),
         'P1. a relationship is made from each Tier 2 profile',
         JSON.stringify(pointTier2.filter(function (one) {
           return !one.ok;
         }).map(function (one) { return one.errors; })));
    const namedFrom = async function (who, subject, person, field, want) {
      people[who] = person;
      const got = await signIn('cp-' + who);
      const entry = entryFor('cp-' + who, subject);
      return { ok: got.status === HttpStatus.OK && attr(entry,
                                                        field)[0] === want,
               detail: got.status + ' ' + JSON.stringify(
                 entry && entry.attributes[field.toLowerCase()]),
               entry: entry };
    };
    const forge = await namedFrom('codeberg', '99', { claims: { sub: '99' },
      profile: { sub: '99', name: 'Code Berg', email: 'c@example.com',
                 email_verified: true } }, 'stsMailVerified', 'c@example.com');
    note(forge.ok, 'P2. Codeberg: Forgejo\'s ID Token and UserInfo', forge.detail);
    const instance = await namedFrom('gitea', '7', { claims: { sub: '7' },
      profile: { sub: '7', name: 'Gi Tea' } }, 'cn', 'Gi Tea');
    note(instance.ok, 'P3. a Gitea instance, at the addresses it was given',
         instance.detail);
    const hf = await namedFrom('huggingface', 'hf1', { claims: { sub: 'hf1' },
      profile: { sub: 'hf1', name: 'Hug Face', email: 'h@example.com',
                 email_verified: true } }, 'stsMailVerified', 'h@example.com');
    note(hf.ok, 'P4. Hugging Face', hf.detail);
    const as = await namedFrom('asana', 'a1', { claims: { sub: 'a1' },
      profile: { sub: 'a1', name: 'As Ana', email: 'a@example.com',
                 email_verified: true } }, 'mail', 'a@example.com');
    note(as.ok && !attr(as.entry, 'stsMailVerified').length,
         'P5. Asana: an address, which its profile does not call verified',
         as.detail);
    const rp = await namedFrom('replit', 'r1', { claims: { sub: 'r1' },
      profile: { sub: 'r1', name: 'Rep Lit' } }, 'cn', 'Rep Lit');
    note(rp.ok, 'P6. Replit', rp.detail);
    const at = await namedFrom('atlassian', 'acct-1', { profile: {
      account_id: 'acct-1', name: 'At Lassian', email: 'at@example.com',
      email_verified: true } }, 'stsMailVerified', 'at@example.com');
    note(at.ok, 'P7. Atlassian: the account_id from /me', at.detail);
    const defaults = inSp(function () {
      return federation.create({ fedId: 'cp-atl-defaults',
                                 fedProvider: 'atlassian' });
    });
    note(JSON.stringify((defaults.relationship || {}).fedAuthorizeParams)
      .indexOf('audience=api.atlassian.com') >= 0,
         'P8. and its authorization request carries the audience it requires',
         JSON.stringify((defaults.relationship || {}).fedAuthorizeParams));
    const ms = await namedFrom('mastodon', 'https://m.example/@me',
      { profile: { sub: 'https://m.example/@me', name: 'Mast Odon',
                   preferred_username: 'me' } }, 'cn', 'Mast Odon');
    note(ms.ok, 'P9. a Mastodon instance: the account URL names the person',
         ms.detail);
    const sf = await namedFrom('sourceforge', 'sfuser', { profile: {
      username: 'sfuser', name: 'Source Forge' } }, 'cn', 'Source Forge');
    note(sf.ok, 'P10. SourceForge', sf.detail);
    const so = await namedFrom('stackoverflow', '12345', { profile: { items: [{
      account_id: 12345, display_name: 'Stack Over',
      link: 'https://stackoverflow.com/u/1' }] } }, 'cn', 'Stack Over');
    note(so.ok, 'P11. Stack Overflow: the token on the query, the answer ' +
         'compressed and nested', so.detail);
    const osc = await namedFrom('oschina', '555', { profile: { id: 555,
      name: 'O S', email: 'o@example.com' } }, 'cn', 'O S');
    note(osc.ok, 'P12. OSChina: the token on the query', osc.detail);
    people.stackoverflow = { profile: { items: [] } };
    const named = await signIn('cp-stackoverflow');
    note(named.status === HttpStatus.BAD_GATEWAY,
         'P13. an answer with no person in it names nobody', String(named.status));

    // ----- DISCOURSE --------------------------------------------------------
    const pointDiscourse = inSp(function () {
      const out = [federation.create({ fedId: 'cp-discourse',
                                       fedProvider: 'discourse' })];
      const set = function (field, value) {
        out.push(federation.update('cp-discourse', { field: field,
                                                     value: value }));
      };
      set('fedSsoUrl', pbase + '/discourse/session/sso_provider');
      set('fedPeer', pbase + '/discourse');
      set('fedClientSecret', DISCOURSE_SECRET);
      set('fedEnabled', 'TRUE');
      return out;
    });
    note(pointDiscourse.every(function (one) { return one.ok; }),
         'P14. a Discourse relationship needs no token endpoint',
         JSON.stringify(pointDiscourse.map(function (one) {
           return one.errors;
         })));
    const dc = await signIn('cp-discourse');
    const dce = entryFor('cp-discourse', '321');
    note(dc.status === HttpStatus.OK && attr(dce, 'cn')[0] === 'Dee Course' &&
         attr(dce, 'mail')[0] === 'dee@example.com' &&
         !attr(dce, 'stsMailVerified').length,
         'P15. Discourse signs a person in over a signed payload, and its ' +
         'address stays unverified', dc.status + ' ' +
         JSON.stringify(dce && dce.attributes.cn));
    discourse.forge = true;
    const forged = await signIn('cp-discourse');
    discourse.forge = false;
    note(forged.status === HttpStatus.UNAUTHORIZED,
         'P16. an answer signed with another secret is ' +
         'refused', String(forged.status));
    discourse.fields = { nonce: 'another-sign-ins-nonce' };
    const stale = await signIn('cp-discourse');
    discourse.fields = null;
    note(stale.status === HttpStatus.UNAUTHORIZED,
         'P17. an answer for another nonce is refused',
         String(stale.status));

    // ----- BLUESKY ----------------------------------------------------------
    config.setOverride('federation.atprotoPlcDirectory', pbase + '/plc');
    const pointAtp = inSp(function () {
      const out = [federation.create({ fedId: 'cp-bluesky',
                                       fedProvider: 'bluesky' })];
      const set = function (field, value) {
        out.push(federation.update('cp-bluesky', { field: field,
                                                   value: value }));
      };
      set('fedPeer', pbase + '/atp');
      set('fedUserinfoUrl', pbase + '/atp/profile');
      set('fedEnabled', 'TRUE');
      return out;
    });
    note(pointAtp.every(function (one) { return one.ok; }),
         'P18. a Bluesky relationship needs no client of anybody\'s',
         JSON.stringify(pointAtp.map(function (one) { return one.errors; })));
    const metadata = await request('GET',
      '/realm/' + SP + '/federation/atproto/client/cp-bluesky');
    const clientDoc = JSON.parse(metadata.text);
    note(metadata.status === HttpStatus.OK &&
         clientDoc.client_id === base + '/realm/' + SP +
                                 '/federation/atproto/client/cp-bluesky' &&
         clientDoc.dpop_bound_access_tokens === true &&
         clientDoc.token_endpoint_auth_method === 'none',
         'P19. its client id is the address of the document it serves',
         metadata.text.slice(0, 240));
    const notBlue = await request('GET',
      '/realm/' + SP + '/federation/atproto/client/cp-discourse');
    note(notBlue.status === HttpStatus.NOT_FOUND,
         'P20. and another relationship has no such ' +
         'document', String(notBlue.status));
    const bl = await signIn('cp-bluesky');
    const ble = entryFor('cp-bluesky', atp.did);
    note(bl.status === HttpStatus.OK && attr(ble, 'cn')[0] === 'Blue Sky' &&
         attr(ble, 'federationAttribute').indexOf('mail') < 0,
         'P21. Bluesky signs a person in as their DID, with a public profile',
         bl.status + ' ' + bl.text.replace(/<style[\s\S]*?<\/style>/g, '')
           .replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 300));
    const parFirst = atp.par[0] || {};
    const parLast = atp.par[atp.par.length - 1] || { form: {}, claims: {} };
    const keyOf = function (row) {
      return JSON.stringify((row.header || {}).jwk);
    };
    note(atp.par.length === 2 && !(parFirst.claims || {}).nonce &&
         (parLast.claims || {}).nonce === atp.dpopNonce,
         'P22. a server\'s DPoP nonce is answered once',
         JSON.stringify(atp.par.map(function (r) {
           return (r.claims || {}).nonce || '';
         })));
    note(parLast.form.code_challenge_method === 'S256' &&
         parLast.form.client_id === clientDoc.client_id &&
         !/"d"/.test(keyOf(parLast)),
         'P23. the push carries PKCE and the client id, and no proof carries ' +
         'the private half', JSON.stringify(parLast.form));
    const tokLast = atp.token[atp.token.length - 1] || {};
    note(keyOf(tokLast) === keyOf(parLast),
         'P24. the token request proves the same key as the push');
    atp.serverTrusted = false;
    const untrusted = await signIn('cp-bluesky');
    atp.serverTrusted = true;
    note(untrusted.status === HttpStatus.UNAUTHORIZED,
         'P25. a DID whose data server does not name this issuer is refused: ' +
         'an authorization server cannot name just anybody',
         String(untrusted.status));
    atp.sub = 'did:web:evil.example';
    const webDid = await signIn('cp-bluesky');
    atp.sub = '';
    note(webDid.status === HttpStatus.UNAUTHORIZED, 'P26. a did:web is refused',
         String(webDid.status));
    atp.answerIss = 'https://elsewhere.example';
    const mixUp = await signIn('cp-bluesky');
    delete atp.answerIss;
    note(mixUp.status === HttpStatus.UNAUTHORIZED,
         'P27. an answer naming another issuer is refused',
         String(mixUp.status));
    atp.issuer = 'https://elsewhere.example';
    const wrongDoc = await signIn('cp-bluesky');
    atp.issuer = '';
    note(wrongDoc.status === HttpStatus.BAD_GATEWAY,
         'P28. metadata naming another issuer starts ' +
         'nothing', String(wrongDoc.status));
    }

    // ----- WHAT A HELD ANSWER RESTED ON, ASKED AGAIN ------------------------
    // Through the newcomer's profile form, the step that holds an answer: a
    // change while the person is on the form stops that answer, and with no
    // change the same steps finish. And an empty secret verifies nothing.
    {
      const modeLib = require(ROOT + '/common/mode');
      const realIncomplete = modeLib.createsIncompletePeople;
      const realInvents = modeLib.inventsClaimValues;
      modeLib.createsIncompletePeople = function () { return false; };
      modeLib.inventsClaimValues = function () { return false; };
      const formOf = function (r) {
        const m = /data-sts-state="([^"]*)"/.exec(String((r && r.text) || ''));
        return m ? JSON.parse(m[1].replace(/&quot;/g, '"')
          .replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
          .replace(/&amp;/g, '&')).view : null;
      };
      const submit = function (form) {
        const values = { csrf: form.csrf };
        form.fields.forEach(function (field) {
          values[field.name] = field.name === 'mail' ? 'held@example.com'
                                                     : 'Held';
        });
        return request('POST', '/realm/' + SP + form.action, { form: values });
      };
      const setSecret = function (value) {
        return inSp(function () {
          return federation.update('cp-discourse', { field: 'fedClientSecret',
                                                     value: value });
        });
      };
      discourse.fields = { external_id: '654', name: '', username: 'held',
                           email: 'held@example.com' };
      const secretForm = formOf(await signIn('cp-discourse'));
      setSecret('a-replacement-secret');
      const secretGone = await submit(secretForm);
      setSecret(DISCOURSE_SECRET);
      note(!!secretForm && secretForm.kind === 'profile' &&
           secretGone.status === HttpStatus.UNAUTHORIZED &&
             /replaced/.test(secretGone.text) &&
           !entryFor('cp-discourse', '654'),
           'HA1. a Discourse answer held across a replaced secret is ' +
           'refused, and nobody is created', secretGone.status + ' ' +
           JSON.stringify(secretForm && secretForm.kind));
      const secretKept = await submit(formOf(await signIn('cp-discourse')));
      note(secretKept.status < HttpStatus.BAD_REQUEST &&
           !!entryFor('cp-discourse', '654'),
           'HA2. and with the secret unchanged the same steps finish',
           String(secretKept.status));
      discourse.fields = null;

      atp.sub = 'did:plc:' + 'h'.repeat(24);
      const didForm = formOf(await signIn('cp-bluesky'));
      atp.serverTrusted = false;
      const didGone = await submit(didForm);
      atp.serverTrusted = true;
      note(!!didForm && didForm.kind === 'profile' && didGone
        .status === HttpStatus.UNAUTHORIZED &&
           /no longer believed/.test(didGone.text) &&
           !entryFor('cp-bluesky', atp.sub),
           'HA3. a Bluesky answer held while its data server stops naming ' +
           'this issuer is refused, and nobody is created', didGone.status + ' ' +
           JSON.stringify(didForm && didForm.kind));
      const didKept = await submit(formOf(await signIn('cp-bluesky')));
      note(didKept.status < HttpStatus.BAD_REQUEST && !!entryFor('cp-bluesky',
        atp.sub),
           'HA4. and with the data server unchanged the same steps finish',
           String(didKept.status));
      atp.sub = '';
      modeLib.createsIncompletePeople = realIncomplete;
      modeLib.inventsClaimValues = realInvents;

      // A sealed secret that will not open reads as ''. The nonce is off the
      // attacker's own redirect, and an HMAC under an empty key needs nothing.
      const realSecretOf = federation.clientSecretOf;
      federation.clientSecretOf = function () { return ''; };
      const started = await request('GET', '/realm/' + SP +
                                           '/federation/login/cp-discourse');
      const sentSso = new URL(String(started.headers.location), base)
        .searchParams.get('sso');
      const sentBack = new URLSearchParams(
        Buffer.from(String(sentSso), 'base64').toString('utf8'));
      const forgedSso = Buffer.from(new URLSearchParams({
        nonce: String(sentBack.get('nonce')), external_id: '777',
        username: 'forged' }).toString()).toString('base64');
      const forgedAt = new URL(String(sentBack.get('return_sso_url')), base);
      forgedAt.searchParams.set('sso', forgedSso);
      forgedAt.searchParams.set('sig', crypto.createHmac('sha256', '')
        .update(forgedSso).digest('hex'));
      const noSecret = await request('GET', forgedAt.toString());
      federation.clientSecretOf = realSecretOf;
      note(noSecret.status === HttpStatus.UNAUTHORIZED &&
           !entryFor('cp-discourse', '777'),
           'HA5. with no usable secret an answer under an empty key is refused',
           String(noSecret.status));
    }

    // ===== B. THE REALM SWITCH ==============================================
    inSp(function () {
      config.setOverride('federation.consumerProviders', 'false');
    });
    const offCreate = inSp(function () {
      return federation.create({ fedId: 'cp-off', fedProvider: 'google' });
    });
    note(!offCreate.ok, 'B1. off: a provider relationship cannot be created',
         JSON.stringify(offCreate.errors));
    const offLogin = await request('GET', '/realm/' + SP +
                                          '/federation/login/cp-discord');
    note(offLogin.status === HttpStatus.FORBIDDEN,
         'B2. off: an existing provider relationship refuses at the login ' +
         'endpoint', offLogin.status);
    const offReady = inSp(function () {
      return federation.readinessOf(federation.get('cp-discord'));
    });
    note(!offReady.ready && offReady.missing.some(function (one) {
      return /federation\.consumerProviders/.test(one);
    }), 'B3. off: readiness names the switch, so every door that asks ' +
         'readiness refuses', offReady.missing.join(', '));
    const offOptions = inSp(function () {
      return federation.signInOptions();
    });
    note(!offOptions.some(function (one) {
      return one.category === 'consumer';
    }), 'B4. off: no consumer provider is offered at the sign-in screen');
    const ent = inSp(function () {
      const c = federation.create({ fedId: 'cp-enterprise',
        fedRole: 'service-provider', fedProtocol: 'oauth2' });
      const e = federation.update('cp-enterprise',
                                  { field: 'fedEnabled', value: 'TRUE' });
      return { c: c, e: e, cat: federation.categoryOf(
        federation.get('cp-enterprise')) };
    });
    note(ent.c.ok && ent.e.ok && ent.cat === 'enterprise',
         'B5. off: an enterprise relationship is created and enabled as ' +
         'always', JSON.stringify([ent.c.errors, ent.e.errors]));
    const offEnable = inSp(function () {
      federation.update('cp-github', { field: 'fedEnabled', value: 'FALSE' });
      return federation.update('cp-github', { field: 'fedEnabled',
                                              value: 'TRUE' });
    });
    note(!offEnable.ok, 'B6. off: a provider relationship cannot be enabled',
         JSON.stringify(offEnable.errors));
    const claimOnOidc = inSp(function () {
      return federation.update('cp-google', { field: 'fedSubjectClaim',
                                              value: 'id' });
    });
    const claimOnEnt = inSp(function () {
      return federation.update('cp-enterprise', { field: 'fedSubjectClaim',
                                                  value: 'data.id' });
    });
    note(!claimOnOidc.ok && claimOnEnt.ok,
         'B7. fedSubjectClaim: a plain OAuth 2.0 enterprise relationship ' +
         'only', JSON.stringify([claimOnOidc.errors, claimOnEnt.errors]));

    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child threw', e && e.stack);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

/**
 * Runs the child and checks each of its findings.
 *
 * @param t - the test context
 */
function run(t) {
  log.debug("Entering run().");
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'fcp-')),
                        'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (k) {
    if (!/^(STS_|OAUTH2_|LDAP_|SAML_|KRB5_|ADMIN_|SCIM_)/.test(k)) {
      clean[k] = process.env[k];
    }
  });
  const child = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'],
    { env: Object.assign(clean, { LOG_LEVEL: 'fatal', FCP_ROOT: ROOT,
                                  FCP_OUT: out }),
      encoding: 'utf8', timeout: 300000, maxBuffer: 64 * 1024 * 1024 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.check(false, 'the child wrote its findings',
            String(child.stderr || '').slice(-2000));
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'federation_consumer_providers',
  describe: 'consumer and social providers (#565): Google, Discord and ' +
            'GitHub profiles written at creation and read at sign-in, ' +
            'each driven through a real federated sign-in against a ' +
            'provider-shaped server; the realm switch at every door; ' +
            'collisions landing on entries of their own',
  run: run
};
