// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
// ---------------------------------------------------------------------------
// AN APPLICATION WHOSE REGISTRATION IS WITHDRAWN HAS TO REGISTER AGAIN (#3426).
//
// Three clients that registered themselves: through RFC 7591, and through an
// OpenID Federation automatically and explicitly. Each is served at every
// endpoint that asks for a registered client, has its registration withdrawn
// (`revoke-registration`), and is asked about again at each of them. The whole
// stack answers over HTTP, in product mode, in a throwaway realm of a child
// process; the default realm is the Trust Anchor.
//
//   A  each kind, before and after: the token endpoint (client credentials, a
//      code and a refresh token issued before), PAR, the authorization
//      endpoint, introspection, device authorization and CIBA refuse, and
//      revocation answers;
//   B  a value that only a client's own federation registration writes counts
//      only while `appRegistered` is TRUE, and an administrator's always;
//   C  the way back: a Trust Chain registers the client again, automatically
//      and explicitly, and two requests at once make one entry;
//   D  an entry an administrator made is not replaced through a Trust Chain;
//   E  development mode: a withdrawn client and one a sighting filed register
//      with a proof, and are answered as before without one;
//   F  what the act answers names the kind and the way back;
//   G  a client_id that an administrator's entry lists as well: that entry
//      answers for it once the client's own registration is withdrawn, with
//      its own credentials and no others, whichever entry was used last;
//   H  what a Trust Chain writes on an entry nobody registered, and what an
//      administrator set there stays;
//   I  what was issued or under way: an access token ends, and a device code,
//      a CIBA request and the other grants are refused, and a sign-out
//      returns nobody to the client's address;
//   J  a withdrawn client that goes on asking: one resolution and one audit row
//      in a while, and another when that has passed;
//   K  a sighting another process filed on a copy from before the withdrawal
//      brings nothing back;
//   L  with two entries listing a client_id, the required role, the sign-in
//      policy, the partner, the start address and the name shown are the ones
//      of the entry that answers for it; an entry that lists only other
//      client_ids does not answer for its own name while another lists it,
//      and SAML and WS-Federation read the entry of the name they ask for;
//   M  every question put to the issuance gate about an application, and every
//      sign-in started for one, says whether the name is a client_id.
//   N  what a client held when its registration was withdrawn or its entry
//      deleted ends — a refresh token, a code, an access token at
//      introspection — and stays ended once it registers again under the same
//      client_id; a token the act's revocation did not reach is refused at
//      use; development mode the same; refreshes racing the withdrawal leave
//      nothing usable; a renewal ends nothing.
//   O  nor is it carried on: a token exchange of an access token, an ID Token
//      or an actor_token from before the end, a resource server, a device
//      code, a CIBA request or a pushed request made before it; what an
//      exchange, a device code and a CIBA request mint descends from what
//      they came from; with two entries listing one client_id the end holds
//      through either; the record of an end is swept once nothing it ended
//      can be good.
//   P  what another client was issued from such a token ends with it: an
//      exchange of the client's token, and a chain of them, ends when its
//      registration is withdrawn and stays ended once it registers again;
//      a grant of the other client's own does not, nor what it was issued
//      from a token of the new registration; a Native SSO exchange of the
//      client's ID Token the same; both modes.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
// The child's table of status codes (`spawn()` puts it in the program).
const HttpStatus = require('../common/http_status');

// The child's program: data, run by `node -e`.
function childMain() {
  const ROOT = process.env.WR_ROOT;
  const OUT = process.env.WR_OUT;
  const fs = require('fs');
  const http = require('http');
  const crypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: typeof detail === 'string' ? detail : JSON.stringify(detail) });
  };
  const finish = function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  };
  const errorCodes = require(ROOT + '/common/error_codes');
  const issuerNames = require(ROOT + '/common/issuer_names');
  const helpers = require(ROOT + '/common/helpers');
  let marks = [];
  const mark = errorCodes.mark;
  errorCodes.mark = function (res, code) {
    marks.push(code);
    return mark.apply(errorCodes, arguments);
  };
  let port = 0;
  let jar = {};
  const request = function (method, at, o) {
    const given = o || {};
    marks = [];
    return new Promise(function (resolve, reject) {
      const body = given.body !== undefined ? given.body
        : given.form ? new URLSearchParams(given.form).toString() : '';
      const headers = Object.assign({}, given.headers || {});
      if (given.cookies && Object.keys(jar).length) {
        headers.cookie = Object.keys(jar).map(function (k) {
          return k + '=' + jar[k];
        }).join('; ');
      }
      if (method !== 'GET') {
        headers['content-type'] = headers['content-type'] ||
          'application/x-www-form-urlencoded';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: at,
        method: method, headers: headers }, function (res) {
        let text = '';
        (res.headers['set-cookie'] || []).forEach(function (line) {
          const pair = line.split(';')[0];
          const eq = pair.indexOf('=');
          jar[pair.slice(0, eq)] = pair.slice(eq + 1);
        });
        res.on('data', function (c) {
          text += c;
        });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch (e) {
            // A page or a redirect: the caller reads the status.
            helpers.log.debug("Caught in request(): " +
              ((e && e.message) || e));
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers,
                    text: text, json: json || {}, codes: marks.slice() });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  };
  const brief = function (r) {
    return !r ? 'none' : r.status + ' ' + (r.json.error || '') + ' [' +
      r.codes.join(',') + ']' + (r.json.error_description
        ? ' ' + String(r.json.error_description).slice(0, 120) : '');
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const stsCrypto = require(ROOT + '/common/crypto');
    const applications = require(ROOT + '/common/applications');
    const credentials = require(ROOT + '/common/credentials');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const oidfed = require(ROOT + '/oidfed/oidfed');
    const registration = require(ROOT + '/oidfed/oidfed_registration');
    const EntityStatement = require(ROOT + '/oidfed/entity_statement');
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    const server = http.createServer(app);
    await new Promise(function (resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
    port = server.address().port;
    const RUN = Date.now().toString(36);
    const REALM = 'withdrawn-' + RUN;
    const P = '/realm/' + REALM;
    const made = realms.create({ id: REALM, name: REALM });
    if (!made.ok) {
      throw new Error(JSON.stringify(made));
    }
    const inRealm = function (fn) {
      return realms.run(realms.get(REALM), fn);
    };
    // A REGISTER WRITTEN BEFORE #3586. A name two applications answer to
    // is refused at every writer since then; what this file proves is what
    // the service does with one already there, so those writes are made with
    // the lookup that refusal asks stubbed, for the write only.
    const beforeNames = function (fn) {
      const real = { name: applications.everyForName,
                     client: applications.everyForClientId };
      applications.everyForName = function () {
        return [];
      };
      applications.everyForClientId = function () {
        return [];
      };
      try {
        return fn();
      } finally {
        applications.everyForName = real.name;
        applications.everyForClientId = real.client;
      }
    };
    const PERSON = 'wr-person';
    const PASSWORD = 'correct-horse-battery-staple-wr-7!';
    config.setOverride('global.publicBaseUrl', 'https://sts.test');
    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('oauth2.ciba', true);
    config.setOverride('oauth2.deviceAuthorization', true);
    // One person answers for every client here.
    config.setOverride('oauth2.cibaMaxPendingPerPerson', 100);
    config.setOverride('authn.allowOptionalSecondFactor', 'true');
    config.setOverride('authn.allowOptionalAttestedHardware', 'true');
    inRealm(function () {
      ldap.createUser(PERSON, { invent: false });
      credentials.setPassword(PERSON, PASSWORD);
    });
    const product = function (on) {
      if (on) {
        config.setOverride('global.mode', 'product');
      } else {
        config.clearOverride('global.mode');
      }
    };

    const req = { protocol: 'https', headers: { host: 'sts.test' },
      query: {}, get: function (n) {
        return String(n).toLowerCase() === 'host' ? 'sts.test' : '';
      } };
    const nowS = function () {
      return Math.floor(Date.now() / 1000);
    };
    const anchorId = oidfed.entityId(req);
    const opId = inRealm(function () {
      return oidfed.entityId(req);
    });
    const anchorEc = await oidfed.configuration(req);
    const ecKey = function () {
      const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = pair.publicKey.export({ format: 'jwk' });
      jwk.kid = stsCrypto.jwkThumbprint(jwk);
      jwk.alg = 'ES256';
      jwk.use = 'sig';
      return { privateKey: pair.privateKey, jwk: jwk };
    };
    const jws = function (header, payload, key) {
      const part = function (o) {
        return Buffer.from(JSON.stringify(o)).toString('base64url');
      };
      const input = part(Object.assign({ alg: 'ES256' }, header)) + '.' +
        part(payload);
      return input + '.' + crypto.sign('sha256', Buffer.from(input),
        { key: key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    };
    const SCOPE = 'openid offline_access';
    const metaOf = function (c) {
      return { redirect_uris: [c.redirect], response_types: ['code'],
        grant_types: ['authorization_code', 'refresh_token',
          'client_credentials', 'urn:openid:params:grant-type:ciba',
          'urn:ietf:params:oauth:grant-type:device_code']
          .concat(c.grants || []),
        backchannel_token_delivery_mode: 'poll',
        client_name: 'wr ' + c.kind, scope: c.scope || SCOPE,
        token_endpoint_auth_method: 'private_key_jwt',
        post_logout_redirect_uris: [c.redirect + '/out'],
        jwks: { keys: [c.key.jwk] } };
    };
    const authed = function (c, form) {
      return Object.assign({ client_id: c.id, client_assertion_type:
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: jws({ typ: 'JWT', kid: c.key.jwk.kid },
          { iss: c.id, sub: c.id, aud: opId, jti: crypto.randomUUID(),
            iat: nowS(), exp: nowS() + 240 }, c.key.privateKey) }, form);
    };
    const chainOf = async function (c, claims) {
      const statement = await oidfed.subordinateStatement(req, c.id);
      const ec = EntityStatement.sign(Object.assign({ iss: c.id, sub: c.id,
        iat: nowS(), exp: nowS() + 3600, jwks: { keys: [c.fed.jwk] },
        authority_hints: [anchorId],
        metadata: { openid_relying_party: metaOf(c) } }, claims || {}),
        'entity-statement+jwt',
        { key: c.fed.privateKey, alg: 'ES256', kid: c.fed.jwk.kid });
      return [ec, statement.jwt, anchorEc.jwt];
    };
    const requestObject = function (c, params, chain) {
      return jws(Object.assign({ typ: 'oauth-authz-req+jwt',
        kid: c.key.jwk.kid }, chain ? { trust_chain: chain } : {}),
        Object.assign({ iss: c.id, client_id: c.id, aud: opId,
          jti: crypto.randomUUID(), iat: nowS(), exp: nowS() + 300 },
          params), c.key.privateKey);
    };
    const paramsOf = function (c) {
      const verifier = crypto.randomBytes(32).toString('base64url');
      return { verifier: verifier, q: { response_type: 'code',
        client_id: c.id, redirect_uri: c.redirect, scope: c.scope || SCOPE,
        state: 'st', nonce: crypto.randomBytes(9).toString('hex'),
        code_challenge: crypto.createHash('sha256').update(verifier)
          .digest('base64url'), code_challenge_method: 'S256' } };
    };
    const token = function (c, form) {
      return request('POST', P + '/oauth2/token', { form: authed(c, form) });
    };
    // A plain authorization request: no request object, so nothing to
    // register with.
    const authorize = function (c, params) {
      jar = {};
      return request('GET', P + '/oauth2/authorize?' +
        new URLSearchParams(params.q), { cookies: true });
    };
    const codeFor = async function (c) {
      const params = paramsOf(c);
      let done = await authorize(c, params);
      const at = String(done.headers.location || '');
      if (/\/authn\/login/.test(at)) {
        const sent = await authnScreen.submit({ port: port, jar: jar, at: at,
          fields: { action: 'login', username: PERSON,
                    password: PASSWORD } });
        done = await request('GET', String(sent.location || '/')
          .replace(/^https?:\/\/[^/]+/, ''), { cookies: true });
      }
      let code = '';
      try {
        code = new URL(done.headers.location).searchParams.get('code') || '';
      } catch (e) {
        // No redirect: there is no code, which the caller's row says.
        helpers.log.debug("Caught in codeFor(): " +
          ((e && e.message) || e));
        code = '';
      }
      return { code: code, verifier: params.verifier };
    };
    const redeem = function (c, got) {
      return token(c, { grant_type: 'authorization_code', code: got.code,
        redirect_uri: c.redirect, code_verifier: got.verifier });
    };
    // What a client holds: an access and a refresh token, and an unused code.
    const hold = async function (c) {
      const first = await redeem(c, await codeFor(c));
      const second = await codeFor(c);
      return { access: first.json.access_token || '',
               refresh: first.json.refresh_token || '', code: second };
    };
    // Every endpoint that asks for a registered client, and revocation.
    const DOORS = {
      'the token endpoint, client credentials': function (c) {
        return token(c, { grant_type: 'client_credentials' });
      },
      'the token endpoint, a code': function (c, held) {
        return redeem(c, held.code);
      },
      'the token endpoint, a refresh token': function (c, held) {
        return token(c, { grant_type: 'refresh_token',
                          refresh_token: held.refresh });
      },
      'PAR': function (c) {
        return request('POST', P + '/oauth2/par',
                       { form: authed(c, paramsOf(c).q) });
      },
      'the authorization endpoint': function (c) {
        return authorize(c, paramsOf(c));
      },
      'introspection': function (c, held) {
        return request('POST', P + '/oauth2/introspect',
                       { form: authed(c, { token: held.access }) });
      },
      'device authorization': function (c) {
        return request('POST', P + '/oauth2/device_authorization',
                       { form: authed(c, { scope: 'openid' }) });
      },
      'CIBA': function (c) {
        return request('POST', P + '/oauth2/bc-authorize', { form: authed(c, {
          scope: 'openid', login_hint: PERSON }) });
      }
    };
    const NO_CHAIN = 'STS-OIDFED-0027';
    const NOT_REGISTERED = ['STS-OAUTH-0947', 'STS-OAUTH-0949'];
    // A federated client at PAR carries a proof, so its answer there is the
    // Trust Chain's: none can be fetched for a name that does not resolve.
    const refused = function (c, name, r) {
      const codes = name === 'PAR' && c.fed ? [NO_CHAIN] : NOT_REGISTERED;
      return r.status >= HttpStatus.BAD_REQUEST &&
        r.status < HttpStatus.INTERNAL_SERVER_ERROR &&
        r.codes.some(function (x) {
        return codes.indexOf(x) >= 0;
      });
    };
    const throughDoors = async function (c, held, row, wantRefused) {
      for (const name of Object.keys(DOORS)) {
        const r = await DOORS[name](c, held);
        const no = refused(c, name, r);
        note(wantRefused ? no : !no && r.status < HttpStatus.BAD_REQUEST,
             row + ' ' + c.kind + ': ' + name + ' ' +
             (wantRefused ? 'refuses' : 'serves') + ' it', brief(r));
      }
      const r = await request('POST', P + '/oauth2/revoke',
                              { form: authed(c, { token: held.access }) });
      note(r.status === HttpStatus.OK,
           row + ' ' + c.kind + ': revocation answers it',
           brief(r));
    };
    const stateOf = function (c) {
      return inRealm(function () {
        const one = applications.get(c.id);
        return { entry: !!one, by: one ? one.registeredBy : null,
          registered: !!(one && one.registered),
          type: applications.federationRegistrationTypeOf(c.id),
          standing: applications.federationStandingOf(c.id) };
      });
    };
    const entriesNamed = function (c) {
      return inRealm(function () {
        return applications.list().filter(function (one) {
          return one.identifier === c.id;
        }).length;
      });
    };
    const act = function (action, c, more) {
      return inRealm(function () {
        return actions.applicationsAction(Object.assign({ action: action,
          application: c.id }, more || {}), []);
      });
    };
    const automatic = async function (c) {
      const chain = await chainOf(c);
      return request('POST', P + '/oauth2/par', { form: authed(c, {
        request: requestObject(c, paramsOf(c).q, chain) }) });
    };
    const explicit = async function (c) {
      return request('POST', P + '/oidfed/register', {
        body: JSON.stringify(await chainOf(c, { aud: opId })),
        headers: { 'content-type': 'application/trust-chain+json' } });
    };
    const subordinates = [];
    const federated = async function (kind, grants) {
      const c = { kind: kind, key: ecKey(), fed: ecKey(), grants: grants,
        id: 'https://wr-' + kind.replace(/\W+/g, '-') + '-' + RUN +
            '.test' };
      c.redirect = c.id + '/cb';
      const added = await oidfed.act({ action: 'add-subordinate',
        entityId: c.id, jwks: JSON.stringify({ keys: [c.fed.jwk] }),
        entityTypes: 'openid_relying_party' }, { req: req });
      if (!added.ok) {
        throw new Error(JSON.stringify(added.errors));
      }
      subordinates.push(c.id);
      return c;
    };

    // The clients.
    const dynamic = { kind: 'rfc7591', key: ecKey(),
                      redirect: 'https://wr-dynamic.test/cb' };
    const answered = await request('POST', P + '/oauth2/register', {
      body: JSON.stringify(metaOf(dynamic)),
      headers: { 'content-type': 'application/json' } });
    dynamic.id = answered.json.client_id;
    const auto = await federated('automatic');
    const expl = await federated('explicit');
    const autoOld = await federated('automatic, flag FALSE');
    const explOld = await federated('explicit, flag FALSE');
    product(true);
    await automatic(auto);
    await explicit(expl);
    await automatic(autoOld);
    await explicit(explOld);

    // I. What a client had under way, and the other grants.
    const watcher = { kind: 'watcher', key: ecKey(),
                      redirect: 'https://wr-watcher.test/cb' };
    product(false);
    const watching = await request('POST', P + '/oauth2/register', {
      body: JSON.stringify(metaOf(watcher)),
      headers: { 'content-type': 'application/json' } });
    watcher.id = watching.json.client_id;
    product(true);
    const start = async function (c) {
      const device = await DOORS['device authorization'](c);
      const ciba = await DOORS.CIBA(c);
      return { device: device.json.device_code || '',
               ciba: ciba.json.auth_req_id || '' };
    };
    const GRANT = 'urn:ietf:params:oauth:grant-type:';
    const UNDER_WAY = {
      'a device code': (held) => ({ grant_type: GRANT + 'device_code',
                                    device_code: held.device }),
      'a CIBA request': (held) => ({ auth_req_id: held.ciba,
        grant_type: 'urn:openid:params:grant-type:ciba' }),
      'a token exchange': (held) => ({ subject_token: held.access,
        grant_type: GRANT + 'token-exchange', subject_token_type:
          'urn:ietf:params:oauth:token-type:access_token' }),
      'a JWT bearer assertion': (held) => ({ assertion: held.access,
        grant_type: GRANT + 'jwt-bearer' })
    };
    const signOut = function (c) {
      jar = {};
      return request('GET', P + '/oauth2/logout?' + new URLSearchParams({
        client_id: c.id, post_logout_redirect_uri: c.redirect + '/out' }));
    };
    const underWay = async function (c, held, wantRefused) {
      const row = 'I. ' + (wantRefused ? 'after, ' : 'before, ') + c.kind;
      for (const name of Object.keys(UNDER_WAY)) {
        const r = await token(c, UNDER_WAY[name](held));
        const no = refused(c, name, r);
        note(no === wantRefused && r.status < HttpStatus.INTERNAL_SERVER_ERROR,
             row + ': ' + name +
             (wantRefused ? ' is refused' : ' is considered'), brief(r));
      }
      const info = await request('GET', P + '/oauth2/userinfo', { headers: {
        authorization: 'Bearer ' + held.access } });
      const seenBy = await request('POST', P + '/oauth2/introspect',
        { form: authed(watcher, { token: held.access }) });
      note(wantRefused
        ? info.status === HttpStatus.UNAUTHORIZED &&
          seenBy.status === HttpStatus.OK &&
          seenBy.json.active === false
        : info.status === HttpStatus.OK && seenBy.json.active === true, row +
           ': its access token is ' + (wantRefused ? 'ended' : 'good'),
           [brief(info), brief(seenBy)]);
      const out = await signOut(c);
      const to = String(out.headers.location || '');
      note(wantRefused
        ? out.codes.indexOf('STS-OAUTH-0947') >= 0 && !to
        : out.status === HttpStatus.FOUND && to === c.redirect + '/out',
           row + ': a sign-out ' + (wantRefused ? 'does not return'
             : 'returns') + ' to its address',
           out.status + ' ' + out.codes.join() + ' ' + to);
    };

    // A. Each kind, before and after, and F, what the act answers.
    const WAY_BACK = { rfc7591: /RFC 7591 .*new client_id/,
      automatic: /automatic OpenID Federation .*subordinate.*Trust Anchor/,
      explicit: /explicit OpenID Federation .*subordinate.*Trust Anchor/ };
    for (const c of [dynamic, auto, expl]) {
      const was = stateOf(c);
      note(was.registered && was.by === (c.fed ? 'oidfed-' + c.kind
                                               : 'rfc7591'),
           'A. ' + c.kind + ': it is registered', was);
      await throughDoors(c, await hold(c), 'A. before,', false);
      const held = await hold(c);
      Object.assign(held, await start(c));
      note(held.access && held.refresh && held.code.code && held.device &&
           held.ciba, 'A. ' + c.kind + ': it holds a code, tokens, a device ' +
           'code and a CIBA request', '');
      await underWay(c, held, false);
      const gone = act('revoke-registration', c);
      note(gone.ok && WAY_BACK[c.kind].test(gone.message),
           'F. ' + c.kind + ': the answer names the kind and the way back',
           gone);
      const now = stateOf(c);
      note(now.entry && !now.registered && now.by === '' && now.type === '' &&
           now.standing === 'unregistered',
           'A. ' + c.kind + ': the entry stays and nobody registered it',
           now);
      await underWay(c, held, true);
      await throughDoors(c, held, 'A. after,', true);
      note(act('revoke-registration', c).ok === false,
           'A. ' + c.kind + ': there is nothing left to withdraw', '');
    }

    // B. A federation's value counts only while `appRegistered` is TRUE.
    for (const c of [autoOld, explOld]) {
      const held = await hold(c);
      const stored = inRealm(function () {
        const store = applications.directoryInstalled();
        store.writeApplication(c.id, { appRegistered: ['FALSE'] },
          { owned: ['appRegistered', 'appRegistrationJson',
                    'oauthClientSecret'] });
        const entry = store.readApplication(c.id);
        return { by: entry.attributes.appRegisteredBy,
                 registered: entry.attributes.appRegistered };
      });
      note(/^oidfed-/.test(String(stored.by)) &&
           String(stored.registered) === 'FALSE',
           'B. ' + c.kind + ': the entry has a federation\'s value and ' +
           'appRegistered FALSE', stored);
      await throughDoors(c, held, 'B.', true);
    }

    // J. A withdrawn client that goes on asking.
    const audit = require(ROOT + '/common/audit');
    const record = audit.record;
    const chainResolver = oidfed.chainResolver;
    const count = { rows: 0, resolved: 0 };
    audit.record = function (row) {
      count.rows += row && row.action === 'oidfed.registration-refused' &&
        row.target === expl.id ? 1 : 0;
      return record.apply(audit, arguments);
    };
    oidfed.chainResolver = function () {
      count.resolved += 1;
      return chainResolver.apply(oidfed, arguments);
    };
    const realNow = Date.now;
    const answers = [];
    const asks = async function () {
      count.rows = 0;
      count.resolved = 0;
      for (let i = 0; i < 5; i += 1) {
        const r = await DOORS.PAR(expl);
        answers.push(r.status + ' ' + r.json.error + ' ' + r.codes.join());
      }
      return count.rows + ' ' + count.resolved;
    };
    const counted = [];
    try {
      // Whatever the rows above left behind is past.
      Date.now = () => realNow() + 31000;
      counted.push(await asks());
      Date.now = () => realNow() + 62000;
      counted.push(await asks());
      // Three whose chains are resolved at one time: none of them finds a
      // refusal to be answered with. The first two wait for the third.
      Date.now = () => realNow() + 93000;
      count.rows = 0;
      let arrived = 0;
      let open = null;
      const met = new Promise(function (resolve) {
        open = resolve;
      });
      oidfed.chainResolver = function () {
        const resolver = chainResolver.apply(oidfed, arguments);
        const resolve = resolver.resolve;
        resolver.resolve = async function () {
          arrived += 1;
          if (arrived === 3) {
            open();
          }
          await met;
          return resolve.apply(resolver, arguments);
        };
        return resolver;
      };
      await Promise.all([1, 2, 3].map(() => DOORS.PAR(expl)));
      counted.push(arrived + ' ' + count.rows);
    } finally {
      Date.now = realNow;
      audit.record = record;
      oidfed.chainResolver = chainResolver;
    }
    note(counted.join('|') === '1 1|1 1|3 1' && new Set(answers).size === 1,
         'J. five requests of a withdrawn client are one resolution and one ' +
         'audit row, and again half a minute later', [counted, answers]);

    // C. The way back.
    inRealm(function () {
      applications.directoryInstalled().writeApplication(explOld.id,
        { appFederationExpiresAt: [String(nowS() - 60)] },
        { owned: ['appFederationExpiresAt'] });
    });
    const swept = await inRealm(function () {
      return registration.expireRegistrations();
    });
    note(stateOf(auto).entry && stateOf(expl).entry && stateOf(explOld).entry,
         'C. the expiry job leaves an entry whose registration was withdrawn',
         swept);
    const both = await Promise.all([automatic(auto), automatic(auto)]);
    note(both.every(function (r) {
      return r.status === HttpStatus.CREATED;
    }) && entriesNamed(auto) === 1 && stateOf(auto).by === 'oidfed-automatic',
         'C. automatic: two requests at once register it again, as one entry',
         both.map(brief).concat([JSON.stringify(stateOf(auto))]));
    const twice = await Promise.all([explicit(expl), explicit(expl)]);
    note(twice.every(function (r) {
      return r.status === HttpStatus.OK;
    }) && entriesNamed(expl) === 1 && stateOf(expl).by === 'oidfed-explicit',
         'C. explicit: two requests at once register it again, as one entry',
         twice.map(brief).concat([JSON.stringify(stateOf(expl))]));
    const older = await automatic(autoOld);
    note(older.status === HttpStatus.CREATED &&
         stateOf(autoOld).by === 'oidfed-automatic' &&
         stateOf(autoOld).registered,
         'C. and so does an entry whose flag was FALSE', brief(older));
    for (const c of [auto, expl, autoOld]) {
      await throughDoors(c, await hold(c), 'C. registered again,', false);
    }

    // D. An entry an administrator made.
    const owned = await federated('administrator');
    const created = inRealm(function () {
      return applications.createApplication({ identifier: owned.id,
        protocols: ['oauth2', 'oidc'], fields: { oauthRedirectUri:
          ['https://wr-owned.test/cb'] } });
    });
    note(created.ok && stateOf(owned).by === 'administrator' &&
         stateOf(owned).standing === 'other',
         'D. an administrator made an entry for an Entity Identifier',
         created.errors || stateOf(owned));
    note(!stateOf(owned).registered && inRealm(function () {
      return issuerNames.registeredApplication(owned.id) === owned.id;
    }), 'B. an administrator\'s value counts with appRegistered FALSE',
         stateOf(owned));
    for (const mode of ['product', 'development']) {
      product(mode === 'product');
      const a = await automatic(owned);
      note(a.status >= HttpStatus.BAD_REQUEST &&
           stateOf(owned).by === 'administrator',
           'D. ' + mode + ': a Trust Chain at PAR does not replace it',
           brief(a));
      const e = await explicit(owned);
      note(e.status === HttpStatus.BAD_REQUEST &&
           e.codes.indexOf('STS-OIDFED-0068') >= 0 &&
           stateOf(owned).by === 'administrator' &&
           !stateOf(owned).registered,
           'D. ' + mode + ': an explicit registration does not replace it',
           brief(e));
    }
    // One registered while its chain was resolved is found at the write.
    const written = inRealm(function () {
      return applications.register(owned.id, { client_id: owned.id,
        redirect_uris: ['https://wr-late.test/cb'] }, { federation: {
        type: 'automatic', trustAnchor: 'https://wr-anchor.test',
        expiresAt: Math.floor(Date.now() / 1000) + 600 } });
    });
    note(written === null && stateOf(owned).by === 'administrator',
         'D. nor does the write of a registration already under way',
         stateOf(owned));
    const kept = inRealm(function () {
      return applications.clientConfigOf(owned.id).redirect_uris;
    });
    note(JSON.stringify(kept) === '["https://wr-owned.test/cb"]',
         'D. and its redirect URIs are what the administrator wrote', kept);

    // E. Development mode.
    const seen = await federated('sighted');
    inRealm(function () {
      applications.seen({ identifier: seen.id, kind: 'oauth2-client',
        protocol: 'OAuth 2.0', fields: { oauthClientId: seen.id } });
    });
    act('revoke-registration', auto);
    for (const c of [seen, auto]) {
      note(stateOf(c).standing === 'unregistered',
           'E. ' + c.kind + ': an entry nobody registered', stateOf(c));
      const plain = await authorize(c, paramsOf(c));
      note(plain.codes.indexOf('STS-OIDFED-0054') < 0 &&
           plain.status < HttpStatus.INTERNAL_SERVER_ERROR &&
           stateOf(c).standing === 'unregistered',
           'E. ' + c.kind + ': a request with no proof is answered as any ' +
           'client with no registration', brief(plain));
      const back = await automatic(c);
      note(back.status === HttpStatus.CREATED &&
           stateOf(c).by === 'oidfed-automatic',
           'E. ' + c.kind + ': a request with a proof registers it',
           brief(back));
    }

    // G. A client_id that two entries list.
    product(true);
    const pair = await federated('listed twice');
    await automatic(pair);
    const secret = crypto.randomBytes(24).toString('base64url');
    const LISTING = 'wr-listing-' + RUN;
    const listing = inRealm(function () {
      return beforeNames(() => applications.createApplication({
        identifier: LISTING,
        protocols: ['oauth2', 'oidc'], fields: {
          oauthClientId: [pair.id], oauthClientSecret: secret,
          oauthTokenEndpointAuthMethod: ['client_secret_basic'],
          oauthGrantType: ['client_credentials'],
          oauthRedirectUri: ['https://wr-listing.test/cb'] } }));
    });
    const answersFor = function () {
      return inRealm(function () {
        return applications.forClientId(pair.id).identifier;
      });
    };
    const used = function (identifier) {
      inRealm(function () {
        applications.seen({ identifier: identifier, kind: 'oauth2-client',
                            protocol: 'OAuth 2.0' });
      });
    };
    const whoever = function () {
      const said = [];
      [LISTING, pair.id, LISTING].forEach(function (identifier) {
        used(identifier);
        said.push(answersFor());
      });
      return Array.from(new Set(said)).join();
    };
    note(listing.ok && whoever() === pair.id,
         'G. while both are registered, the entry named like the client_id ' +
         'answers for it', [listing.errors, whoever()]);
    const own = await token(pair, { grant_type: 'client_credentials' });
    note(own.status === HttpStatus.OK, 'G. with its own key', brief(own));
    const ended = act('revoke-registration', pair);
    note(ended.ok && ended.message.indexOf('"' + LISTING + '"') > 0 &&
         /still registered/.test(ended.message),
         'G. the withdrawal\'s answer names the entry that still lists it',
         ended);
    note(whoever() === LISTING, 'G. then the administrator\'s entry answers ' +
         'for it, whichever was used last', whoever());
    const basic = function (path, form) {
      return request('POST', P + path, { form: form, headers: {
        authorization: 'Basic ' + Buffer.from(encodeURIComponent(pair.id) +
          ':' + encodeURIComponent(secret)).toString('base64') } });
    };
    const G_FORM = { grant_type: 'client_credentials' };
    const byKey = await token(pair, G_FORM);
    const bySecret = await basic('/oauth2/token', G_FORM);
    note(byKey.status === HttpStatus.UNAUTHORIZED && !byKey.json.access_token,
         'G. the key of the withdrawn registration does not authenticate it',
         brief(byKey));
    note(bySecret.status === HttpStatus.OK && !!bySecret.json.access_token,
         'G. the secret on the administrator\'s entry does',
         brief(bySecret));
    const asked = { token: bySecret.json.access_token || '' };
    const keyAsks = await request('POST', P + '/oauth2/introspect',
                                  { form: authed(pair, asked) });
    const secretAsks = await basic('/oauth2/introspect', asked);
    note(keyAsks.status === HttpStatus.UNAUTHORIZED &&
         secretAsks.status === HttpStatus.OK,
         'G. nor at introspection', [brief(keyAsks), brief(secretAsks)]);
    const elsewhere = await authorize(pair, paramsOf(pair));
    note(elsewhere.status === HttpStatus.BAD_REQUEST &&
         !elsewhere.headers.location,
         'G. and its redirect address is not one of the client\'s',
         brief(elsewhere));
    const again = [await automatic(pair), await explicit(pair)];
    note(again.every(function (r) {
      return r.status >= HttpStatus.BAD_REQUEST;
    }) && stateOf(pair).standing === 'other' && !stateOf(pair).registered &&
         whoever() === LISTING, 'G. a Trust Chain does not take the ' +
         'client_id from it', [again.map(brief), stateOf(pair)]);
    const read = inRealm(function () {
      const consent = require(ROOT + '/common/consent');
      const set = function (identifier, attribute, mode, value) {
        const out = applications.updateApplication(identifier,
          { attribute: attribute, mode: mode, value: value });
        return out.ok ? '' : attribute + ' ' + JSON.stringify(out.errors);
      };
      const lifetime = 'oauth2.accessTokenTtlS';
      const count = applications.get(pair.id).authentications;
      const out = [set(pair.id, 'oauthAccessTokenTtlS', 'set', '60'),
        set(pair.id, 'oauthGlobalConsent', 'add', 'wr.pair'),
        set(LISTING, 'oauthAccessTokenTtlS', 'set', '90'),
        set(LISTING, 'oauthGlobalConsent', 'add', 'wr.listing')]
        .filter(Boolean);
      out.push(applications.settingForClient(pair.id, lifetime, config));
      out.push(consent.globalConsentsOf(pair.id).join());
      const warn = helpers.log.warn;
      let lines = 0;
      helpers.log.warn = function (line) {
        lines += /STS-REG-0026/.test(String(line)) ? 1 : 0;
      };
      try {
        for (let i = 0; i < 5; i += 1) {
          applications.clientConfigOf(pair.id);
        }
      } finally {
        helpers.log.warn = warn;
      }
      used(pair.id);
      out.push(lines <= 1, applications.get(pair.id).authentications - count);
      return out;
    });
    note(JSON.stringify(read) === '[90,"wr.listing",true,0]',
         'G. its settings and consents are read, a sighting is its own, and ' +
         'the log says that two list it once a minute', read);
    // L. What the entry that answers requires of a person, and of a client.
    const rolesAct = function (body) {
      return inRealm(function () {
        return actions.rolesAction(body, { actor: 'test', via: 'test' });
      });
    };
    // `shares`: the value is a name another application answers to, as it
    // could be before #3586 (`beforeNames()`).
    const setOn = function (identifier, attribute, value, mode, shares) {
      const write = function () {
        return applications.updateApplication(identifier,
          { attribute: attribute, mode: mode || 'set', value: value });
      };
      const out = inRealm(function () {
        return shares ? beforeNames(write) : write();
      });
      return out.ok ? '' : attribute + ' ' + JSON.stringify(out.errors);
    };
    const listed = { id: pair.id, kind: 'listed twice',
                    redirect: 'https://wr-listing.test/cb' };
    const POLICIES = { key: 'wr-key-' + RUN, totp: 'wr-totp-' + RUN };
    const authnPolicy = require(ROOT + '/common/authn_policy');
    const roles = require(ROOT + '/common/roles');
    const prepared = [
      setOn(LISTING, 'oauthGrantType', 'authorization_code', 'add'),
      setOn(LISTING, 'oauthResponseType', 'code', 'add'),
      setOn(LISTING, 'appRequiredRole', 'reader', 'add'),
      setOn(pair.id, 'appRequiredRole', 'wr-other-role', 'add')
    ].concat([rolesAct({ action: 'create-role', role: 'reader',
                         application: LISTING })].map(function (one) {
      return one.ok ? '' : JSON.stringify(one.errors);
    })).concat(inRealm(function () {
      return [
        authnPolicy.saveNamed(POLICIES.key, { mechanisms: ['webauthn'],
          secondFactors: [], precedence: 50 }),
        authnPolicy.saveNamed(POLICIES.totp, { mechanisms: [],
          secondFactors: ['totp'], precedence: 50 })];
    }).map(function (one) {
      return one.ok ? '' : JSON.stringify(one.errors);
    })).filter(Boolean);
    note(!prepared.length, 'L. the two entries require different roles',
         prepared);
    const codeAt = async function () {
      const params = paramsOf(listed);
      params.q.scope = 'openid';
      const first = await authorize(listed, params);
      const at = String(first.headers.location || '');
      if (!/\/authn\/login/.test(at)) {
        return { first: first, at: at, code: '' };
      }
      const sent = await authnScreen.submit({ port: port, jar: jar, at: at,
        fields: { action: 'login', username: PERSON, password: PASSWORD } });
      const done = await request('GET', String(sent.location || '/')
        .replace(/^https?:\/\/[^/]+/, ''), { cookies: true });
      const back = String(done.headers.location || '');
      return { at: at, back: back, codes: done.codes, sent: sent.errors,
               code: (/[?&]code=([^&]+)/.exec(back) || [])[1] || '' };
    };
    const lacking = [await basic('/oauth2/token', G_FORM), await codeAt()];
    note(lacking[0].status >= HttpStatus.BAD_REQUEST &&
         !lacking[0].json.access_token &&
         /\/authn\/login/.test(lacking[1].at) && !lacking[1].code,
         'L. the role the administrator\'s entry requires is asked of the ' +
         'client at the token endpoint and of the person at the ' +
         'authorization endpoint', [brief(lacking[0]), lacking[1]]);
    // What each sees, as docs/ states it under the client ID: at the sign-in
    // screen, in a session another application started, and as a client.
    await codeFor(expl);
    const late0 = paramsOf(listed);
    late0.q.scope = 'openid';
    const inSession = await request('GET', P + '/oauth2/authorize?' +
      new URLSearchParams(late0.q), { cookies: true });
    const seenBack = new URL(inSession.headers.location ||
      'https://none.test/', 'https://none.test/');
    note(lacking[0].status === HttpStatus.BAD_REQUEST &&
         lacking[0].json.error === 'access_denied' &&
         (lacking[1].sent || []).some(function (one) {
           return /requires reader/.test(String(one));
         }) && seenBack.host === 'wr-listing.test' &&
         seenBack.searchParams.get('error') === 'access_denied',
         'L. the sign-in screen says which role is required, and in a ' +
         'session already open, or for a client itself, the application is ' +
         'answered access_denied', [brief(lacking[0]), lacking[1],
                                    String(seenBack)]);
    const members = [['application', pair.id], ['user', PERSON]]
      .map(function (one) {
        const out = rolesAct({ action: 'add-member',
          role: 'reader@' + LISTING, kind: one[0], member: one[1] });
        return out.ok ? '' : JSON.stringify(out.errors);
      }).filter(Boolean);
    const holding = [await basic('/oauth2/token', G_FORM), await codeAt()];
    note(!members.length && holding[0].status === HttpStatus.OK &&
         !!holding[1].code,
         'L. and one who holds that entry\'s own role is served',
         [members, brief(holding[0]), holding[1]]);

    // The sign-in: the policy and the partner the entry names.
    const gate = require(ROOT + '/common/issuance_gate');
    const Authn = require(ROOT + '/authn/authn').Authn;
    const gateSays = function (event) {
      return inRealm(function () {
        const said = gate.check({ application: pair.id,
          presentsClientId: true,
          kind: gate.ISSUANCE.SESSION, claims: null, rolesWaived: true,
          deviceDeferred: true, subject: { kind: 'user', name: PERSON,
            authenticated: true }, authenticationEvent: event });
        return said.allowed;
      });
    };
    const byPassword = { amr: ['pwd'], acr: '1', authenticated: true,
      authority: { kind: 'local' }, context: {} };
    const byKeyToo = { amr: ['pwd', 'hwk'], acr: 'mfa', authenticated: true,
      authority: { kind: 'local' },
      context: { credential: { kind: 'webauthn' } } };
    const offered = async function () {
      const first = await authorize(listed, paramsOf(listed));
      const at = String(first.headers.location || '');
      const opened = /\/authn\/login/.test(at)
        ? await authnScreen.open({ port: port, jar: jar, at: at }) : null;
      return { at: at, view: JSON.stringify(opened && opened.view) };
    };
    const open0 = [await offered(), gateSays(byPassword), gateSays(byKeyToo)];
    const keyed = setOn(LISTING, 'appAuthnPolicy', POLICIES.key);
    const open1 = [await offered(), gateSays(byPassword), await codeAt()];
    note(!keyed && open0[1] === true && open1[1] === false && !open1[2].code,
         'L. the authentication policy the entry names decides which ' +
         'mechanism signs a person in', [keyed, open0[1], open1[1], open1[2]]);
    const strip = (one) => one.view.replace(/authn=[^&"]*/g, '')
      .replace(/"(id|csrf|expires[A-Za-z]*)":("[^"]*"|\d+)/g, '');
    note(/"password":true/.test(open0[0].view) !==
         /"password":true/.test(open1[0].view) ||
         strip(open0[0]) !== strip(open1[0]),
         'L. and which the sign-in screen offers', [open0[0].view,
                                                    open1[0].view]);
    const factored = setOn(LISTING, 'appAuthnPolicy', POLICIES.totp);
    const factors = [];
    const plainAllowed = Authn.prototype.mfaAllowedFor;
    Authn.prototype.mfaAllowedFor = function (name) {
      const said = plainAllowed.apply(this, arguments);
      factors.push(name + ' ' + said.join());
      return said;
    };
    try {
      await codeAt();
    } finally {
      Authn.prototype.mfaAllowedFor = plainAllowed;
    }
    note(!factored && open0[2] === true && gateSays(byKeyToo) === false,
         'L. the second factors it allows are the ones the issuance policy ' +
         'accepts', [factored, open0[2], gateSays(byKeyToo)]);
    note(factors.length > 0 && factors.every(function (one) {
      return one === pair.id + ' totp';
    }), 'L. and the ones the sign-in asks for', factors);
    const federation = require(ROOT + '/federation/federation');
    const PARTNER = 'wr-partner-' + RUN;
    config.setOverride('federation.enabled', 'true');
    const partnered = inRealm(function () {
      const base = 'https://wr-op.test/';
      const all = { fedClientId: 'wr-client', fedSsoUrl: base + 'authorize',
        fedTokenUrl: base + 'token', fedJwksUri: base + 'jwks',
        fedScope: 'openid' };
      return [federation.create({ fedId: PARTNER,
        fedRole: 'service-provider', fedProtocol: 'oidc', fedPeer: base })]
        .concat(Object.keys(all).map(function (field) {
          return federation.update(PARTNER, { field: field,
                                              value: all[field] });
        }));
    }).filter(function (one) {
      return !one || !one.ok;
    }).map((one) => JSON.stringify(one));
    const named = [setOn(LISTING, 'appAuthnPolicy', 'default'),
      setOn(LISTING, 'appFederationRelationship', PARTNER, 'add')]
      .filter(Boolean);
    const partner = await offered();
    note(!partnered.length && !named.length && inRealm(function () {
      return federation.applicationConfiguredFor(pair.id, PARTNER).configured;
    }) && (partner.at + partner.view).indexOf(PARTNER) >= 0,
         'L. the partner it names is where the sign-in goes',
         [partnered, named, partner]);

    // The start of a sign-in here (#426).
    const starts = [
      setOn(LISTING, 'oauthThirdPartyInitiatedLogin', 'TRUE'),
      setOn(LISTING, 'oauthInitiateLoginUri', 'https://wr-listing.test/start'),
      setOn(pair.id, 'appAllowedProtocol', 'oidc', 'add'),
      setOn(pair.id, 'oauthInitiateLoginUri', 'https://wr-pair.test/start')
    ].filter(Boolean);
    const launched = [];
    for (const target of ['https://wr-pair.test/start',
      'https://wr-listing.test/start']) {
      const r = await request('GET', P + '/launch/' +
        encodeURIComponent(pair.id) + '?protocol=oidc&target=' +
        encodeURIComponent(target));
      launched.push(r.status + r.codes.join());
    }
    note(!starts.length && launched.join() === '400STS-LAUNCH-0007,303',
         'L. a sign-in started here goes to the addresses of the entry ' +
         'whose settings allow it', [starts, launched]);

    // The search the documentation gives for the applications whose client ID
    // is not their identifier, by who asks: a person who holds Admin Read in
    // the realm, and one who does not.
    product(false);
    const ASKING = { reads: 'wr-reads-' + RUN, plain: PERSON };
    const granted = inRealm(function () {
      ldap.createUser(ASKING.reads, { invent: false });
      credentials.setPassword(ASKING.reads, PASSWORD);
      return require(ROOT + '/admin-ui/admin_rbac').grant(ASKING.reads,
        'read', { via: 'test', realm: REALM });
    });
    const page = fs.readdirSync(ROOT + '/docs').map(function (one) {
      return ROOT + '/docs/' + one + '/applications.md';
    }).filter(function (one) {
      return fs.existsSync(one);
    }).map(function (one) {
      return /"(\(oauthClientId=\*\)[^"]*)"/.exec(
        fs.readFileSync(one, 'utf8'));
    }).filter(Boolean).map(function (one) {
      return one[1];
    });
    const filter = page[0] || '(appIdentifier=none)';
    inRealm(function () {
      applications.createApplication({ identifier: 'wr-plain-' + RUN,
        protocols: ['oauth2'], fields: {
          oauthClientId: ['wr-plain-client-' + RUN] } });
    });
    const ready = await ldap.listen().whenReady;
    const base = inRealm(function () {
      return ldap.applicationsDn();
    });
    const searchAs = (who) => new Promise(function (resolve, reject) {
      const client = require('ldapjs').createClient({ reconnect: false,
        url: 'ldaps://127.0.0.1:' + ready.ldapsPort, tlsOptions: { ca:
          require(ROOT + '/tls/tls_server').trustAnchorPems() } });
      client.on('error', reject);
      client.bind('uid=' + who + ',' + inRealm(function () {
        return ldap.usersDn();
      }), PASSWORD, function (e) {
        if (e) {
          reject(e);
          return;
        }
        client.search(base, { scope: 'sub', filter: filter,
          attributes: ['appIdentifier', 'oauthClientId'] },
        function (failed, res) {
          if (failed) {
            reject(failed);
            return;
          }
          const got = [];
          res.on('searchEntry', function (entry) {
            const row = {};
            ((entry.pojo || entry).attributes || []).forEach(function (one) {
              row[String(one.type).toLowerCase()] = [].concat(one.values ||
                                                              one.vals);
            });
            got.push(row);
          });
          res.on('error', reject);
          res.on('end', function () {
            client.unbind(function () {});
            resolve(got);
          });
        });
      });
    });
    product(true);
    // The listener's certificate was made in development, with its key.
    config.setOverride('keys.peerRsaMinBits', 2048);
    const rows = await searchAs(ASKING.reads);
    const unseen = await searchAs(ASKING.plain);
    config.clearOverride('keys.peerRsaMinBits');
    const differing = rows.filter(function (row) {
      return (row.oauthclientid || []).some(function (one) {
        return one !== (row.appidentifier || [])[0];
      });
    }).map(function (row) {
      return row.appidentifier[0];
    });
    note(granted.ok !== false && new Set(page).size === 1 &&
         differing.sort().join() === [LISTING, 'wr-plain-' + RUN].sort()
           .join(),
         'L. the documented search, bound with Admin Read, finds the ' +
         'applications whose client ID is not their identifier',
         [page, granted, differing, rows]);
    note(!unseen.length, 'L. and answers nothing to a person who does not ' +
         'hold it', unseen);

    // The other readers of the entry on these paths.
    const readers = inRealm(function () {
      const answers = applications.clientIdentifierOf(pair.id);
      const held = function (name) {
        return require(ROOT + '/conditional-access/ca_facts').subject({
          application: name, applicationEntry: answers,
          subject: { kind: 'user', name: PERSON,
            authenticated: true } }).roles.indexOf('reader') >= 0;
      };
      const cert = function (name) {
        return require(ROOT + '/oauth-oidc/assertion_grant')
          .certificateNamesParty({ subjectKind: 'application',
                                   subjectName: name }, pair.id);
      };
      const claims = require(ROOT + '/common/admin_stats')
        .jwtClaims('id_token', { username: PERSON, audience: pair.id,
                                 client_id: pair.id }).roles || [];
      return { requires: applications.requiredRolesOf(answers).join(),
        families: applications.declaredFamiliesFor(answers).join() ===
          applications.declaredFamiliesFor(LISTING).join(),
        eligibility: require(ROOT + '/xacml/role_eligibility')
          .applicationOf(answers),
        delegation: require(ROOT + '/common/delegation_policy')
          .partyFacts('urn:sts:client:' + pair.id, '', true).id,
        party: require(ROOT + '/common/delegation_policy')
          .partyFacts(pair.id, '', true).id,
        conditional: held(pair.id), claim: claims.indexOf('reader') >= 0,
        claimsOf: (require(ROOT + '/common/admin_stats')
          .claimApplicationOf('id_token', { client_id: pair.id }) || {})
          .identifier,
        certificates: [cert(pair.id), cert(LISTING)].join(),
        managed: applications.registrationOf(pair.id),
        roles: !!roles.read('reader@' + LISTING) };
    });
    note(JSON.stringify(readers) === JSON.stringify({ requires: 'reader',
      families: true, eligibility: LISTING, delegation: LISTING,
      party: LISTING, conditional: true, claim: true, claimsOf: LISTING,
      certificates: 'false,true', managed: null, roles: true }),
         'L. every other reader names the same entry, a certificate issued ' +
         'to the withdrawn one is not the client\'s, and there is no ' +
         'registration of its own to manage', readers);

    // The name a person is shown on the device and CIBA pages.
    const twiceNamed = await federated('named twice');
    await automatic(twiceNamed);
    const NAMED = 'wr-named-' + RUN;
    inRealm(function () {
      applications.register(NAMED, { client_id: NAMED,
        client_name: 'wr the registered name', client_secret: secret,
        redirect_uris: ['https://wr-named.test/cb'], scope: SCOPE,
        response_types: ['code'], grant_types: metaOf(twiceNamed).grant_types,
        backchannel_token_delivery_mode: 'poll',
        token_endpoint_auth_method: 'client_secret_basic' });
    });
    const listsIt = setOn(NAMED, 'oauthClientId', twiceNamed.id, 'add',
                          true);
    act('revoke-registration', twiceNamed);
    const asNamed = function (path, form) {
      return request('POST', P + path, { form: form, headers: {
        authorization: 'Basic ' + Buffer.from(
          encodeURIComponent(twiceNamed.id) + ':' +
          encodeURIComponent(secret)).toString('base64') } });
    };
    const device = await asNamed('/oauth2/device_authorization',
                                 { scope: 'openid' });
    const backchannel = await asNamed('/oauth2/bc-authorize',
      { scope: 'openid', login_hint: PERSON });
    const shown = inRealm(function () {
      const d = require(ROOT + '/oauth-oidc/device_authorization')
        .byUserCode(device.json.user_code || '');
      const c = require(ROOT + '/oauth-oidc/ciba')
        .get(backchannel.json.auth_req_id || '');
      return [d && d.clientName, c && c.clientName];
    });
    note(!listsIt && shown.join('|') === 'wr the registered name|' +
         'wr the registered name', 'L. and the device and CIBA pages show ' +
         'the name it registered', [listsIt, brief(device),
                                    brief(backchannel), shown]);

    const others = inRealm(function () {
      ['b', 'a'].forEach(function (one) {
        beforeNames(() => applications.createApplication({
          identifier: LISTING + one,
          protocols: ['oauth2'], fields: { oauthClientId: [pair.id] } }));
        applications.seen({ identifier: LISTING + one, kind: 'oauth2-client',
                            protocol: 'OAuth 2.0' });
      });
      return applications.everyForClientId(pair.id).map(function (one) {
        return one.identifier;
      });
    });
    note(others.join() === [LISTING, LISTING + 'a', LISTING + 'b', pair.id]
      .join(), 'G. several are in one fixed order, a registered one first',
         others);

    // One name in two protocols: the entry of that identifier, which lists
    // another client_id, and then a second entry that lists the name.
    product(false);
    const TWO = { name: 'wr-name-' + RUN, lists: 'wr-lists-name-' + RUN,
                  elsewhere: 'wr-elsewhere-' + RUN };
    const secretOf = { [TWO.name]: crypto.randomBytes(24)
      .toString('base64url'), [TWO.lists]: crypto.randomBytes(24)
      .toString('base64url') };
    const entryNamed = function (identifier, clientId) {
      helpers.log.debug("Entering entryNamed().");
      const out = inRealm(function () {
        return beforeNames(() => applications.createApplication({
          identifier: identifier,
          protocols: ['oauth2', 'saml2', 'wsfed'], fields: {
            oauthClientId: [clientId],
            oauthClientSecret: secretOf[identifier],
            oauthTokenEndpointAuthMethod: ['client_secret_basic'],
            oauthGrantType: ['client_credentials'],
            samlAssertionConsumerService: ['https://wr-sp.test/acs'],
            wsfedRealm: [identifier],
            wsfedReplyUrl: ['https://wr-sp.test/wsfed'] } }));
      });
      helpers.log.debug("Leaving entryNamed().");
      return [out.ok ? '' : JSON.stringify(out.errors)].concat(
        ['role-of-' + identifier].map(function (role) {
          const said = rolesAct({ action: 'create-role', role: role,
                                  application: identifier });
          return said.ok ? '' : JSON.stringify(said.errors);
        }), setOn(identifier, 'appRequiredRole', 'role-of-' + identifier,
                  'add')).filter(Boolean);
    };
    const giveRole = function (identifier, kind, member) {
      helpers.log.debug("Entering giveRole().");
      const out = rolesAct({ action: 'add-member', kind: kind, member: member,
        role: 'role-of-' + identifier + '@' + identifier });
      helpers.log.debug("Leaving giveRole().");
      return out.ok ? '' : JSON.stringify(out.errors);
    };
    // In product mode, where the secret is checked.
    const asksAs = async function (identifier) {
      helpers.log.debug("Entering asksAs().");
      product(true);
      const r = await request('POST', P + '/oauth2/token', { form: G_FORM,
        headers: { authorization: 'Basic ' + Buffer.from(TWO.name + ':' +
          secretOf[identifier]).toString('base64') } });
      product(false);
      helpers.log.debug("Leaving asksAs().");
      return r.status === HttpStatus.OK ? 'served'
        : (r.json.error || r.status) + '';
    };
    const asksSaml = async function () {
      helpers.log.debug("Entering asksSaml().");
      let r = await request('POST', P + '/saml2/sso', { cookies: true,
        form: { SAMLRequest: Buffer.from('<samlp:AuthnRequest xmlns:samlp=' +
          '"urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:' +
          'names:tc:SAML:2.0:assertion" ID="_' + crypto.randomUUID() +
          '" Version="2.0" IssueInstant="' + new Date().toISOString() +
          '" AssertionConsumerServiceURL="https://wr-sp.test/acs">' +
          '<saml:Issuer>' + TWO.name + '</saml:Issuer>' +
          '</samlp:AuthnRequest>').toString('base64') } });
      if (r.status === HttpStatus.SEE_OTHER) {
        r = await request('GET', String(r.headers.location), {
          cookies: true });
      }
      const sent = /name="SAMLResponse"[^>]*value="([^"]+)"/.exec(r.text);
      const xml = sent ? Buffer.from(sent[1], 'base64').toString() : '';
      helpers.log.debug("Leaving asksSaml().");
      return /status:Success/.test(xml) ? 'served'
        : (/status:RequestDenied/.test(xml) ||
           r.status === HttpStatus.FORBIDDEN ? 'denied'
          : brief(r) + ' ' + r.text.slice(0, 200) + xml.slice(0, 600));
    };
    const asksWsfed = async function () {
      helpers.log.debug("Entering asksWsfed().");
      const r = await request('GET', P + '/wsfed?' + new URLSearchParams({
        wa: 'wsignin1.0', wtrealm: TWO.name,
        wreply: 'https://wr-sp.test/wsfed' }), { cookies: true });
      helpers.log.debug("Leaving asksWsfed().");
      return /name="wresult"/.test(r.text) ? 'served'
        : (r.status === HttpStatus.FORBIDDEN ? 'denied' : brief(r) + ' ' +
          String(r.headers.location || '') + r.text.slice(0, 300));
    };
    const answering = function () {
      helpers.log.debug("Entering answering().");
      helpers.log.debug("Leaving answering().");
      return inRealm(function () {
        return applications.clientIdentifierOf(TWO.name);
      });
    };
    await codeFor(expl);
    const set1 = entryNamed(TWO.name, TWO.elsewhere);
    const alone = [answering(), await asksAs(TWO.name), await asksSaml(),
                   await asksWsfed()];
    note(!set1.length && alone.join() === [TWO.name, 'access_denied',
      'denied', 'denied'].join(),
         'L. an entry that lists another client_id answers for its own name ' +
         'while no other lists it, and the role it requires is asked in ' +
         'OAuth, SAML and WS-Federation', [set1, alone]);
    const given1 = giveRole(TWO.name, 'user', PERSON);
    const samlHeld = [await asksSaml(), await asksWsfed()];
    note(!given1 && samlHeld.join() === 'served,served',
         'L. and one who holds it is served', [given1, samlHeld]);
    const set2 = entryNamed(TWO.lists, TWO.name);
    const both2 = [answering(), await asksAs(TWO.name), await asksAs(TWO.lists),
                   await asksSaml(), await asksWsfed()];
    note(!set2.length && both2.join() === [TWO.lists, 'invalid_client',
      'access_denied', 'served', 'served'].join(),
         'L. once another entry lists the name, that one answers for the ' +
         'client_id with its secret and its role, and SAML and ' +
         'WS-Federation go on asking for the role of the first',
         [set2, both2]);
    const taken = rolesAct({ action: 'remove-member', kind: 'user',
      member: PERSON, role: 'role-of-' + TWO.name + '@' + TWO.name });
    const given2 = [giveRole(TWO.lists, 'user', PERSON),
                    giveRole(TWO.lists, 'application', TWO.name)];
    const swapped = [await asksAs(TWO.lists), await asksSaml(),
                     await asksWsfed()];
    note(taken.ok && !given2.filter(Boolean).length &&
         swapped.join() === 'served,denied,denied',
         'L. and the role of the second is the client\'s and not theirs',
         [taken, given2, swapped]);

    // M. Every caller says what the name it gives is.
    const SOURCES = [];
    const walk = function (dir) {
      fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
        const at = dir + '/' + one.name;
        if (one.isDirectory()) {
          if (!/^(node_modules|tests|docs|embedded|node-ldapjs|\..*)$/
            .test(one.name)) {
            walk(at);
          }
        } else if (/\.js$/.test(one.name)) {
          SOURCES.push(at);
        }
      });
    };
    walk(ROOT);
    const blockAt = function (text, from) {
      let depth = 0;
      for (let i = from; i < text.length; i += 1) {
        const c = text[i];
        if (c === "'" || c === '"') {
          for (i += 1; text[i] !== c; i += text[i] === '\\' ? 2 : 1);
        } else if (c === '/' && text[i + 1] === '/') {
          i = text.indexOf('\n', i);
        } else if ('({['.indexOf(c) >= 0) {
          depth += 1;
        } else if (')}]'.indexOf(c) >= 0) {
          depth -= 1;
          if (!depth) {
            return text.slice(from, i + 1);
          }
        }
      }
      return '';
    };
    const asking = { gate: 0, start: 0, said: 0 };
    const silent = [];
    const PLACES = {
      gate: /\.check\((?:Object\.assign\()?\{/g,
      start: /beginAuthentication\)?\(\{/g,
      said: /const (?:said|anonymousSaid) = \{/g };
    SOURCES.forEach(function (file) {
      const text = fs.readFileSync(file, 'utf8');
      Object.keys(PLACES).forEach(function (kind) {
        if (kind === 'said' && !/\/authn\/authn\.js$/.test(file)) {
          return;
        }
        for (const m of text.matchAll(PLACES[kind])) {
          const block = blockAt(text, m.index + m[0].length - 1);
          if (!/\bapplication:(?! *'')/.test(block) ||
              (kind === 'gate' && !/\bkind:/.test(block)) ||
              /\bresource:/.test(block)) {
            continue;
          }
          asking[kind] += 1;
          if (!/\bpresentsClientId:/.test(block)) {
            silent.push(kind + ' ' + file.slice(ROOT.length) + ':' +
              text.slice(0, m.index).split('\n').length);
          }
        }
      });
    });
    note(!silent.length && asking.gate >= 20 && asking.start >= 15 &&
         asking.said >= 12, 'M. every one that asks the issuance gate about ' +
         'an application, or starts a sign-in for one, says whether the ' +
         'name is a client_id', [asking, silent]);
    product(true);

    // H. A Trust Chain, and an entry nobody registered.
    const storedOf = function (c) {
      return inRealm(function () {
        const held = applications.directoryInstalled()
          .readApplication(c.id).attributes;
        const out = {};
        Object.keys(held).filter(function (name) {
          return /^(oauth|app)/i.test(name);
        }).forEach(function (name) {
          out[name] = [].concat(held[name]).map(String).sort();
        });
        return out;
      });
    };
    const fresh = await federated('fresh');
    const edited = await federated('edited');
    product(false);
    inRealm(function () {
      applications.seen({ identifier: edited.id, kind: 'oauth2-client',
        protocol: 'OAuth 2.0', fields: { oauthClientId: edited.id } });
    });
    product(true);
    const SETTINGS = [['appAllowedProtocol', 'add', 'oauth2'],
      ['oauthAccessTokenTtlS', 'set', '61'],
      ['appNotDelegated', 'set', 'TRUE'],
      ['appRequiredRole', 'add', 'WR_ROLE'],
      ['oauthTokenExchangeRefreshToken', 'set', 'TRUE'],
      ['oauthRequireSignedRequestObject', 'set', 'TRUE'],
      ['oauthAllowedScope', 'add', 'wr.admin'],
      ['oauthGrantType', 'add', 'password'],
      ['oauthResponseType', 'add', 'token'],
      ['oauthRedirectUri', 'add', 'https://wr-admin.test/cb'],
      ['oauthPostLogoutRedirectUri', 'add', 'https://wr-admin.test/out'],
      ['oauthFrontchannelLogoutUri', 'set', 'https://wr-admin.test/fc'],
      ['oauthBackchannelLogoutUri', 'set', 'https://wr-admin.test/bc'],
      ['oauthTokenEndpointAuthMethod', 'add', 'client_secret_basic'],
      ['oauthTlsClientCertificateThumbprint', 'set', 'a'.repeat(43)],
      ['oauthJwksUri', 'set', 'https://wr-admin.test/jwks'],
      ['appHomePageUrl', 'set', 'https://wr-admin.test/']];
    const set = SETTINGS.map(function (row) {
      return inRealm(function () {
        const out = applications.updateApplication(edited.id,
          { attribute: row[0], mode: row[1], value: row[2] });
        return out.ok ? '' : row[0] + ' ' + JSON.stringify(out.errors);
      });
    }).filter(Boolean);
    const was = storedOf(edited);
    const chained = [await automatic(fresh), await automatic(edited)];
    const now = [storedOf(fresh), storedOf(edited)];
    // The two were made at two moments, which their times say.
    const TIMES = ['appFirstSeen', 'appLastSeen', 'appFederationExpiresAt'];
    const differs = Array.from(new Set(Object.keys(now[0])
      .concat(Object.keys(now[1])))).filter(function (name) {
      if (TIMES.indexOf(name) >= 0) {
        return false;
      }
      const plain = (values, c) => JSON.stringify(values || [])
        .split(c.id).join('ID');
      return plain(now[0][name], fresh) !== plain(now[1][name], edited);
    });
    note(!set.length && chained.every(function (r) {
      return r.status === HttpStatus.CREATED;
    }), 'H. a Trust Chain registers a new entry, and one an administrator ' +
        'edited and nobody registered', [set, chained.map(brief)]);
    // What the edited one has besides: counts, its name, and what only an
    // administrator sets.
    note(differs.slice().sort().join() === ['appAllowedProtocol',
      'appAuthentications', 'appName', 'appNotDelegated',
      'appRegistrationJson', 'appRequiredRole', 'oauthAccessTokenTtlS',
      'oauthJwks', 'oauthTlsClientCertificateThumbprint',
      'oauthTokenExchangeRefreshToken'].join(),
         'H. what client metadata carries is the same on both', differs);
    const KEPT = ['appNotDelegated', 'appRequiredRole', 'oauthAccessTokenTtlS',
      'oauthTlsClientCertificateThumbprint', 'oauthTokenExchangeRefreshToken'];
    note(KEPT.every(function (name) {
      return !!was[name] && JSON.stringify(was[name]) ===
        JSON.stringify(now[1][name]);
    }), 'H. and what only an administrator sets stays', KEPT.map((name) =>
      [name, now[1][name]]));

    // K. A copy from before the withdrawal, written after it.
    const merge = require(ROOT + '/persistence/directory_merge');
    const late = await federated('copied');
    await automatic(late);
    const LISTED = ['appregisteredby', 'appfederationregistration',
      'appfederationexpiresat', 'appfederationtrustanchor'];
    const rowOf = function (c) {
      const entry = applications.directoryInstalled().readApplication(c.id);
      const attributes = {};
      Object.keys(entry.attributes).forEach(function (name) {
        attributes[name.toLowerCase()] = [].concat(entry.attributes[name])
          .map(String);
      });
      return { dn: entry.dn, attributes: attributes };
    };
    for (const c of [watcher, late]) {
      const back = inRealm(function () {
        const base = rowOf(c);
        applications.seen({ identifier: c.id, kind: 'oauth2-client',
          protocol: 'OAuth 2.0', user: 'wr-other', sessionId: 'wr-1' });
        const mine = rowOf(c);
        applications.directoryInstalled().writeApplication(c.id,
          base.attributes, {});
        applications.forgetRegistration(c.id);
        const theirs = rowOf(c);
        const merged = merge.mergeEntry(base, mine, theirs).entry.attributes;
        return { had: base.attributes.appregisteredby,
          kept: Object.keys(merged).filter(function (name) {
            return LISTED.concat(['appregistrationjson', 'oauthclientsecret',
              'appregistrationaccesstoken']).indexOf(name) >= 0;
          }), registered: merged.appregistered.join(),
          user: (merged.applastuser || []).join() };
      });
      note(back.had && !back.kept.length && back.registered === 'FALSE' &&
           back.user === 'wr-other', 'K. ' + c.kind + ': a sighting on a ' +
           'copy from before the withdrawal adds its counts and nothing ' +
           'that was withdrawn', back);
    }

    // N. What a withdrawn or deleted client held ends, and a renewal ends
    // nothing.
    product(true);
    const statsN = require(ROOT + '/common/admin_stats');
    const sealedN = require(ROOT + '/oauth-oidc/refresh_token_crypto');
    const jtiOf = function (refresh) {
      helpers.log.debug("Entering jtiOf().");
      let out = '';
      try {
        out = String(helpers.verifyOwnJws(sealedN.open(refresh)).jti || '');
      } catch (e) {
        // Not a refresh token of this realm: the row that asks says so.
        helpers.log.debug("Caught in jtiOf(): " + ((e && e.message) || e));
        out = '';
      }
      helpers.log.debug("Leaving jtiOf().");
      return out;
    };
    const refreshWith = function (c, refresh) {
      helpers.log.debug("Entering refreshWith().");
      helpers.log.debug("Leaving refreshWith().");
      return token(c, { grant_type: 'refresh_token', refresh_token: refresh });
    };
    // A registered client that introspects: the watcher's registration was
    // withdrawn in K.
    const asker = { kind: 'asker', key: ecKey(),
                    redirect: 'https://wr-asker.test/cb' };
    product(false);
    asker.id = (await request('POST', P + '/oauth2/register', {
      body: JSON.stringify(metaOf(asker)),
      headers: { 'content-type': 'application/json' } })).json.client_id;
    product(true);
    const activeOf = async function (access) {
      helpers.log.debug("Entering activeOf().");
      const r = await request('POST', P + '/oauth2/introspect',
        { form: authed(asker, { token: access }) });
      if (r.status !== HttpStatus.OK) {
        throw new Error('introspection did not answer: ' + brief(r));
      }
      helpers.log.debug("Leaving activeOf().");
      return r.json.active === true;
    };
    // An ended refresh token, code or access token, in the words of a row.
    const ENDED = ['STS-OAUTH-0214', 'STS-OAUTH-1060'];
    const endedNow = async function (c, held) {
      helpers.log.debug("Entering endedNow().");
      const refresh = await refreshWith(c, held.refresh);
      const code = await redeem(c, held.code);
      const active = await activeOf(held.access);
      helpers.log.debug("Leaving endedNow().");
      return { refresh: refresh.status === HttpStatus.BAD_REQUEST &&
                 refresh.codes.some((x) => ENDED.indexOf(x) >= 0),
               code: code.status === HttpStatus.BAD_REQUEST &&
                 code.codes.indexOf('STS-OAUTH-1060') >= 0,
               inactive: !active,
               said: [brief(refresh), brief(code), active] };
    };
    const allEnded = function (got) {
      return got.refresh && got.code && got.inactive;
    };

    // N1. Withdrawn, then registered again under the same client_id.
    const reAgain = await federated('withdrawn and again');
    await automatic(reAgain);
    const heldAgain = await hold(reAgain);
    const withdrewN = act('revoke-registration', reAgain);
    const reRegistered = await automatic(reAgain);
    const afterAgain = await endedNow(reAgain, heldAgain);
    note(withdrewN.ok && reRegistered.status === HttpStatus.CREATED &&
         allEnded(afterAgain),
         'N1. a refresh token, a code and an access token from before a ' +
         'withdrawal stay ended after the client registers again under the ' +
         'same client_id', [brief(reRegistered), afterAgain.said]);
    const freshN = await redeem(reAgain, await codeFor(reAgain));
    const freshRefresh = await refreshWith(reAgain, freshN.json.refresh_token);
    note(freshN.status === HttpStatus.OK &&
         freshRefresh.status === HttpStatus.OK &&
         await activeOf(freshRefresh.json.access_token || ''),
         'N1. and a grant made after it registered again is its own',
         [brief(freshN), brief(freshRefresh)]);

    // N2. The check at use, for a token the act's revocation did not reach.
    const unreached = await federated('not reached');
    await automatic(unreached);
    const heldUnreached = await hold(unreached);
    act('revoke-registration', unreached);
    const putBack = inRealm(function () {
      return [jtiOf(heldUnreached.refresh),
              String(helpers.verifyOwnJws(heldUnreached.access).jti || '')]
        .map(function (jti) {
          statsN.restore(jti);
          return jti && !statsN.isRevoked(jti);
        });
    });
    await automatic(unreached);
    const afterUnreached = await refreshWith(unreached,
                                             heldUnreached.refresh);
    note(putBack.join() === 'true,true' &&
         afterUnreached.status === HttpStatus.BAD_REQUEST &&
         afterUnreached.codes.indexOf('STS-OAUTH-1060') >= 0 &&
         !(await activeOf(heldUnreached.access)),
         'N2. a refresh token and an access token the revocation did not ' +
         'reach are refused where they are used', [putBack,
                                                    brief(afterUnreached)]);

    // N3. Deleted, then made again by a Trust Chain.
    const deletedN = await federated('deleted');
    await automatic(deletedN);
    const heldDeleted = await hold(deletedN);
    const goneN = inRealm(function () {
      return applications.deleteApplication(deletedN.id);
    });
    const madeAgain = await automatic(deletedN);
    const afterDeleted = await endedNow(deletedN, heldDeleted);
    note(goneN.ok && madeAgain.status === HttpStatus.CREATED &&
         allEnded(afterDeleted),
         'N3. what a deleted client held stays ended once its entry is made ' +
         'again', [goneN.errors, brief(madeAgain), afterDeleted.said]);

    // N4. A renewal ends nothing: registered again through its Trust Chain
    // while it is still registered.
    const renewedN = await federated('renewed');
    await explicit(renewedN);
    const heldRenewed = await hold(renewedN);
    const renewalN = await explicit(renewedN);
    const accessGood = await activeOf(heldRenewed.access);
    const renewedRefresh = await refreshWith(renewedN, heldRenewed.refresh);
    const renewedCode = await redeem(renewedN, heldRenewed.code);
    note(renewalN.status < HttpStatus.MULTIPLE_CHOICES && accessGood &&
         renewedRefresh.status === HttpStatus.OK &&
         renewedCode.status === HttpStatus.OK,
         'N4. a renewal of a registration ends nothing',
         [brief(renewalN), accessGood, brief(renewedRefresh),
          brief(renewedCode)]);

    // N5. Development mode, where a withdrawn client is still served as one
    // only seen: what it held is refused all the same.
    const devClient = await federated('development');
    await automatic(devClient);
    const heldDev = await hold(devClient);
    product(false);
    act('revoke-registration', devClient);
    const afterDev = await endedNow(devClient, heldDev);
    note(allEnded(afterDev), 'N5. in development mode too',
         afterDev.said);
    product(true);

    // N6. Refreshes racing the withdrawal: whatever they were issued is
    // ended once it is done, and after the client registers again.
    const racingN = await federated('racing');
    await automatic(racingN);
    const grantsN = [];
    for (let i = 0; i < 4; i += 1) {
      grantsN.push(await hold(racingN));
    }
    const racedN = grantsN.map(function (held) {
      return refreshWith(racingN, held.refresh);
    });
    const withdrawing = new Promise(function (resolve) {
      setImmediate(function () {
        resolve(act('revoke-registration', racingN));
      });
    });
    const answersN = await Promise.all(racedN);
    const raceAct = await withdrawing;
    await automatic(racingN);
    const leftN = [];
    for (let i = 0; i < grantsN.length; i += 1) {
      const issued = answersN[i].json;
      const old = await refreshWith(racingN, grantsN[i].refresh);
      const next = issued.refresh_token
        ? await refreshWith(racingN, issued.refresh_token) : null;
      const live = issued.access_token
        ? await activeOf(issued.access_token) : false;
      if (old.status === HttpStatus.OK ||
          (next && next.status === HttpStatus.OK) || live ||
          await activeOf(grantsN[i].access)) {
        leftN.push([brief(answersN[i]), brief(old), next && brief(next),
                    live]);
      }
    }
    note(raceAct.ok && !leftN.length,
         'N6. refreshes racing a withdrawal leave nothing usable, whatever ' +
         'they were answered', [answersN.map(brief), leftN]);
    const twiceN = [act('revoke-registration', racingN),
                   act('revoke-registration', racingN)];
    note(twiceN[0].ok && !twiceN[1].ok,
         'N6. two withdrawals one after the other: the second has nothing ' +
         'to withdraw', twiceN.map(function (one) {
           return one.ok;
         }));

    // O. What else a withdrawn client's grants could be carried on by: a
    // token exchange, the resource servers, a device code, a CIBA request
    // and a pushed request made before the end; a name another entry
    // answers for; and the sweep of what is recorded.
    const TYPE = 'urn:ietf:params:oauth:token-type:';
    const EXCHANGE = GRANT + 'token-exchange';
    const proved = { acr: '1', amr: ['pwd'],
                     authTime: Math.floor(Date.now() / 1000) };
    const deviceN = require(ROOT + '/oauth-oidc/device_authorization');
    const cibaN = require(ROOT + '/oauth-oidc/ciba');
    const openRefresh = function (refresh) {
      helpers.log.debug("Entering openRefresh().");
      let out = {};
      try {
        out = inRealm(function () {
          return helpers.verifyOwnJws(sealedN.open(refresh));
        }) || {};
      } catch (e) {
        // Not a refresh token of this realm: the row that asks says so.
        helpers.log.debug("Caught in openRefresh(): " +
          ((e && e.message) || e));
        out = {};
      }
      helpers.log.debug("Leaving openRefresh().");
      return out;
    };
    // The jti of an access token put back, as one the act's revocation did
    // not reach, so what answers is the check at use.
    const unrevoke = function (access) {
      helpers.log.debug("Entering unrevoke().");
      const jti = inRealm(function () {
        const one = String(helpers.verifyOwnJws(access).jti || '');
        statsN.restore(one);
        return one && !statsN.isRevoked(one) ? one : '';
      });
      helpers.log.debug("Leaving unrevoke().");
      return !!jti;
    };
    const endedAs = function (r, status) {
      helpers.log.debug("Entering endedAs().");
      helpers.log.debug("Leaving endedAs().");
      return r.status === status && r.codes.indexOf('STS-OAUTH-1060') >= 0;
    };

    // O1. A token exchange: an access token, an ID Token (which names its
    // client by `aud` and `azp` only) and an actor_token from before the
    // end, after the client registered again; and what an exchange mints
    // carries the subject's instant.
    const exchanger = await federated('exchanging', [EXCHANGE]);
    await automatic(exchanger);
    const exGot = await redeem(exchanger, await codeFor(exchanger));
    const exAccess = exGot.json.access_token || '';
    const exId = exGot.json.id_token || '';
    const exMinted = await token(exchanger, { grant_type: EXCHANGE,
      subject_token: exAccess, subject_token_type: TYPE + 'access_token',
      requested_token_type: TYPE + 'refresh_token' });
    const exIat = Number(inRealm(function () {
      return helpers.verifyOwnJws(exAccess).iat;
    })) * 1000 + 999;
    const exOrigin = openRefresh(exMinted.json.refresh_token || '');
    note(exMinted.status === HttpStatus.OK &&
         Number(exOrigin.origin_at) === exIat,
         'O1. what an exchange of a client\'s own token mints descends from ' +
         'the subject\'s grant', [brief(exMinted), exOrigin.origin_at,
                                  exIat]);
    act('revoke-registration', exchanger);
    await automatic(exchanger);
    const exPut = unrevoke(exAccess);
    const exFresh = await redeem(exchanger, await codeFor(exchanger));
    const exAsSubject = await token(exchanger, { grant_type: EXCHANGE,
      subject_token: exAccess, subject_token_type: TYPE + 'access_token' });
    const exAsId = await token(exchanger, { grant_type: EXCHANGE,
      subject_token: exId, subject_token_type: TYPE + 'id_token' });
    const exAsActor = await token(exchanger, { grant_type: EXCHANGE,
      subject_token: exFresh.json.access_token || '',
      subject_token_type: TYPE + 'access_token',
      actor_token: exAccess, actor_token_type: TYPE + 'access_token' });
    const exNow = await token(exchanger, { grant_type: EXCHANGE,
      subject_token: exFresh.json.access_token || '',
      subject_token_type: TYPE + 'access_token' });
    note(exPut && endedAs(exAsSubject, 400) && endedAs(exAsId, 400),
         'O1. an access token and an ID Token from before the end are not ' +
         'exchanged after the client registers again',
         [exPut, brief(exAsSubject), brief(exAsId)]);
    note(endedAs(exAsActor, 400) && exNow.status === HttpStatus.OK,
         'O1. nor is one an actor_token, and a token of the new registration ' +
         'is', [brief(exAsActor), brief(exNow)]);

    // O2. Every resource server asks, through the check they share: an
    // access token from before the end, after the client registered again.
    const reader = await federated('reading');
    await automatic(reader);
    const readerHeld = await hold(reader);
    act('revoke-registration', reader);
    await automatic(reader);
    const readerPut = unrevoke(readerHeld.access);
    const RESOURCES = { 'UserInfo': '/oauth2/userinfo',
      'the groups endpoint': '/oauth2/groups', 'SCIM': '/scim/v2/Users',
      'Shared Signals': '/ssf/status' };
    for (const name of Object.keys(RESOURCES)) {
      const r = await request('GET', P + RESOURCES[name], { headers: {
        authorization: 'Bearer ' + readerHeld.access } });
      note(readerPut && endedAs(r, 401), 'O2. ' + name + ' refuses an ' +
           'access token from before the end', brief(r));
    }
    // And the Shared Signals endpoints honour a revocation.
    const revokedHeld = await hold(reader);
    const revokedSaid = await request('POST', P + '/oauth2/revoke',
      { form: authed(reader, { token: revokedHeld.access }) });
    const revokedAt = await request('GET', P + '/ssf/status', { headers: {
      authorization: 'Bearer ' + revokedHeld.access } });
    note(revokedSaid.status === HttpStatus.OK &&
         revokedAt.status === HttpStatus.UNAUTHORIZED &&
         revokedAt.codes.indexOf('STS-SSF-0178') >= 0,
         'O2. the Shared Signals endpoints refuse a revoked access token',
         [brief(revokedSaid), brief(revokedAt)]);

    // O3. A device code, a CIBA request and a pushed request made before
    // the end, answered by the person, and used after the client registered
    // again; and what a device code and a CIBA request mint descends from
    // when they were made.
    const polling = await federated('polling');
    await automatic(polling);
    const begin = async function (sessionId) {
      const facts = Object.assign({}, proved,
                                  sessionId ? { sessionId: sessionId } : {});
      helpers.log.debug("Entering begin().");
      const device = await request('POST', P + '/oauth2/device_authorization',
                                   { form: authed(polling, { scope: SCOPE }) });
      const ciba = await request('POST', P + '/oauth2/bc-authorize', {
        form: authed(polling, { scope: SCOPE, login_hint: PERSON }) });
      const said = await inRealm(async function () {
        // Read before the answer: an answered code is not found by it.
        const made = deviceN.byUserCode(device.json.user_code || '');
        const asked = cibaN.get(ciba.json.auth_req_id || '');
        const d = await deviceN.answer(device.json.user_code || '', PERSON,
                                       true, facts);
        const c = await cibaN.answer(ciba.json.auth_req_id || '', PERSON,
                                     true, facts);
        return { ok: !!(d && d.ok !== false && c && c.ok !== false),
                 deviceAt: made && made.createdAt,
                 cibaAt: asked && asked.createdAt };
      });
      helpers.log.debug("Leaving begin().");
      return Object.assign({ device: device.json.device_code || '',
                             ciba: ciba.json.auth_req_id || '' }, said);
    };
    const pollWith = function (held) {
      helpers.log.debug("Entering pollWith().");
      helpers.log.debug("Leaving pollWith().");
      return Promise.all([
        token(polling, { grant_type: GRANT + 'device_code',
                         device_code: held.device }),
        token(polling, { grant_type: 'urn:openid:params:grant-type:ciba',
                         auth_req_id: held.ciba })]);
    };
    const firstPolls = await begin();
    const firstGot = await pollWith(firstPolls);
    const origins = firstGot.map(function (r) {
      return Number(openRefresh(r.json.refresh_token || '').origin_at);
    });
    note(firstPolls.ok && firstGot[0].status === HttpStatus.OK &&
         firstGot[1].status === HttpStatus.OK &&
         origins[0] === firstPolls.deviceAt &&
         origins[1] === firstPolls.cibaAt,
         'O3. what a device code and a CIBA request mint descends from when ' +
         'they were made', [firstGot.map(brief), origins,
                            firstPolls.deviceAt, firstPolls.cibaAt]);
    const laterPolls = await begin();
    const pushed = await request('POST', P + '/oauth2/par',
      { form: authed(polling, paramsOf(polling).q) });
    act('revoke-registration', polling);
    await automatic(polling);
    const laterGot = await pollWith(laterPolls);
    jar = {};
    const fromPush = await request('GET', P + '/oauth2/authorize?' +
      new URLSearchParams({ client_id: polling.id,
                            request_uri: pushed.json.request_uri || '' }));
    note(laterPolls.ok && endedAs(laterGot[0], 400) &&
         endedAs(laterGot[1], 400),
         'O3. a device code and a CIBA request made before the end are ' +
         'refused after the client registers again', laterGot.map(brief));
    note(pushed.status === HttpStatus.CREATED &&
         fromPush.status >= HttpStatus.MULTIPLE_CHOICES &&
         fromPush.codes.indexOf('STS-OAUTH-1060') >= 0,
         'O3. and so is a request_uri pushed before it',
         [brief(pushed), fromPush.status, fromPush.codes.join()]);

    // O3b. GRANTED ON A SESSION THAT ENDED WITH EVERY OTHER: a code, a
    // device code and a CIBA request held from before the act are refused
    // after it, and a grant made after it is not.
    const heldCode = await codeFor(polling);
    const heldPolls = await begin('a-session-of-wr');
    const looseP = await begin('');
    await new Promise(function (resolve) {
      setTimeout(resolve, 5);
    });
    inRealm(function () {
      config.setOverride('authn.sessionsEndedBefore', String(Date.now()));
    });
    const afterAct = [await redeem(polling, heldCode)]
      .concat(await pollWith(heldPolls));
    note(!!heldCode.code && heldPolls.ok && afterAct.every(function (r) {
      return r.status === HttpStatus.BAD_REQUEST &&
        r.json.error === 'invalid_grant' &&
        r.codes.indexOf('STS-OAUTH-1135') >= 0;
    }), 'O3b. a code, a device code and a CIBA request granted before every ' +
         'session ended are refused', afterAct.map(brief));
    const freshGot = [await redeem(polling, await codeFor(polling))]
      .concat(await pollWith(await begin('a-later-session-of-wr')))
      .concat(await pollWith(looseP));
    note(freshGot.every(function (r) {
      return r.status === HttpStatus.OK;
    }), 'O3b. one granted after it is redeemed, and so is an approval that ' +
         'was made on no session', freshGot.map(brief));
    inRealm(function () {
      config.clearOverride('authn.sessionsEndedBefore');
    });

    // O4. Two entries list one client_id, and the end holds through either:
    // the withdrawal of the entry that lists it ends it, and so does the
    // deletion of the entry that is named by it, whichever of them answers
    // for it. A token issued under it after the margin is good. Asked of the
    // record of ends, which is what every door reads.
    const SHARED = 'wr-shared-' + RUN;
    const sharer = await federated('sharing');
    await automatic(sharer);
    const sharerHeld = await hold(sharer);
    const sharedMade = inRealm(function () {
      return !!applications.register(SHARED, { client_id: SHARED,
        client_name: 'wr shared',
        client_secret: crypto.randomBytes(24).toString('base64url'),
        redirect_uris: ['https://wr-shared.test/cb'], scope: SCOPE,
        response_types: ['code'], grant_types: ['client_credentials'],
        token_endpoint_auth_method: 'client_secret_basic' });
    });
    const sharedListed = setOn(sharer.id, 'oauthClientId', SHARED, 'add',
                               true);
    const sharedAnswers = inRealm(function () {
      return applications.clientIdentifierOf(SHARED);
    });
    act('revoke-registration', sharer);
    const endsOf = inRealm(function () {
      return [applications.tokensEnded(SHARED, 1),
              applications.tokensEnded(sharer.id, 1),
              applications.tokensEnded(SHARED, Date.now() + 61000)];
    });
    const sharerActive = await activeOf(sharerHeld.access);
    // The other way round: the entry named by the client_id is deleted
    // while the withdrawn one still lists it.
    const LISTED_NAME = 'wr-named-' + RUN;
    const namedMade = inRealm(function () {
      return !!applications.register(LISTED_NAME, { client_id: LISTED_NAME,
        client_name: 'wr named',
        client_secret: crypto.randomBytes(24).toString('base64url'),
        redirect_uris: ['https://wr-named.test/cb'], scope: SCOPE,
        response_types: ['code'], grant_types: ['client_credentials'],
        token_endpoint_auth_method: 'client_secret_basic' });
    });
    const namedListed = setOn(sharer.id, 'oauthClientId', LISTED_NAME, 'add',
                              true);
    const namedGone = inRealm(function () {
      const gone = applications.deleteApplication(LISTED_NAME);
      return !!gone && gone.ok !== false;
    });
    const namedEnded = inRealm(function () {
      return applications.tokensEnded(LISTED_NAME, 1);
    });
    note(sharedMade && !sharedListed && sharedAnswers === SHARED &&
         endsOf[0] && endsOf[1] && !endsOf[2] && !sharerActive &&
         namedMade && !namedListed && namedGone && namedEnded,
         'O4. with two entries listing one client_id the end holds through ' +
         'either: the withdrawal of the entry that lists it and the deletion ' +
         'of the entry it names both end it, and a token after the margin is ' +
         'good', [sharedMade, sharedListed, sharedAnswers, endsOf, sharerActive,
                  namedMade, namedListed, namedGone, namedEnded]);

    // O5. The record of an end is removed by its scheduler job once nothing
    // issued before it can be good, and not before.
    const sweptNow = inRealm(function () {
      return applications.sweepTokenEnds(Date.now());
    });
    const keptNow = inRealm(function () {
      return applications.tokensEnded(polling.id, 1);
    });
    const sweptLater = inRealm(function () {
      return applications.sweepTokenEnds(Date.now() +
                                         applications.tokenEndKeepMs() +
                                         1000);
    });
    const keptLater = inRealm(function () {
      return applications.tokensEnded(polling.id, 1);
    });
    const job = require(ROOT + '/cluster/scheduler')
      .job('applications.token-ends-sweep');
    note(sweptNow.removed === 0 && keptNow && sweptLater.removed > 0 &&
         !keptLater && !!job &&
         applications.tokenEndKeepMs() > 30 * 24 * 3600 * 1000,
         'O5. the sweep keeps what could still be good and removes the rest, ' +
         'on the scheduler', [sweptNow, keptNow, sweptLater, keptLater,
                              !!job, applications.tokenEndKeepMs()]);

    // P. What another client was issued FROM a withdrawn client's token
    // ends with it (rcbj, 2026-12-28): B's exchange of A's token, and C's of
    // B's, end when A's registration is withdrawn, and stay ended once A
    // registers again; B's own grant does not, and nor does an exchange of
    // a token A was issued after it registered again. In both modes.
    // Whether introspection, asked by the client the token is for, calls
    // it active.
    const activeFor = async function (c, access) {
      helpers.log.debug("Entering activeFor().");
      const r = await request('POST', P + '/oauth2/introspect',
                              { form: authed(c, { token: access }) });
      helpers.log.debug("Leaving activeFor().");
      return { active: r.status === HttpStatus.OK &&
                       !!(r.json && r.json.active),
               said: brief(r) };
    };
    const originsOf = function (access) {
      helpers.log.debug("Entering originsOf().");
      let out = [];
      try {
        out = inRealm(function () {
          // Read as every door reads it (`TokenOrigins.of()`).
          return require(ROOT + '/oauth-oidc/token_origins')
            .of(helpers.verifyOwnJws(access));
        }) || [];
      } catch (e) {
        // Not a token of this realm: the row that asks says so.
        helpers.log.debug("Caught in originsOf(): " +
          ((e && e.message) || e));
        out = [];
      }
      helpers.log.debug("Leaving originsOf().");
      return out.map(function (one) {
        return one.client_id;
      });
    };
    const exchangeOf = function (c, access) {
      helpers.log.debug("Entering exchangeOf().");
      helpers.log.debug("Leaving exchangeOf().");
      // Another client's exchange names its target: the exchanging client.
      return token(c, { grant_type: EXCHANGE, subject_token: access,
        subject_token_type: TYPE + 'access_token', audience: c.id,
        requested_token_type: TYPE + 'refresh_token' });
    };
    // The audience a Native SSO exchange names: this realm's issuer.
    const issuer = (await request('GET', P +
      '/.well-known/openid-configuration')).json.issuer || '';
    // In both modes, and with the list sealed (`oauth2.sealOriginClients`,
    // rcbj 2026-12-28) and plain: the end applies whichever form it is in.
    for (const mode of ['product', 'development', 'product, sealed',
                        'development, sealed']) {
      const inProduct = mode.indexOf('product') === 0;
      const sealed = / sealed$/.test(mode);
      if (sealed) {
        config.setOverride('oauth2.sealOriginClients', true);
      } else {
        config.clearOverride('oauth2.sealOriginClients');
      }
      product(true);
      const chainA = await federated('chain a ' + mode, [EXCHANGE]);
      const chainB = await federated('chain b ' + mode, [EXCHANGE]);
      const chainC = await federated('chain c ' + mode, [EXCHANGE]);
      await automatic(chainA);
      await automatic(chainB);
      await automatic(chainC);
      // The delegation policy, enforced in product: A's token may be
      // exchanged by B for B, and B's by C for C.
      const allowed = inRealm(function () {
        return [[chainA, 'appAllowedToDelegateTo', chainB],
                [chainB, 'appAllowedToDelegateTo', chainC]]
          .map(function (one) {
            const done = applications.updateApplication(one[0].id, {
              mode: 'add', attribute: one[1], value: one[2].id,
              actor: 'wr' });
            return !!done && done.ok !== false;
          });
      });
      product(inProduct);
      const fromA = await hold(chainA);
      const toB = await exchangeOf(chainB, fromA.access);
      const toC = await exchangeOf(chainC, toB.json.access_token || '');
      const ownB = await hold(chainB);
      const bSays = originsOf(toB.json.access_token || '');
      const cSays = originsOf(toC.json.access_token || '');
      const bBefore = await activeFor(chainB, toB.json.access_token || '');
      const cBefore = await activeFor(chainC, toC.json.access_token || '');
      // The form the list is in: sealed, `sts_oc` and no plain claim;
      // plain, the claim and no `sts_oc`.
      const formOf = function (access) {
        helpers.log.debug("Entering formOf().");
        let claims = {};
        try {
          claims = inRealm(function () {
            return helpers.verifyOwnJws(access);
          }) || {};
        } catch (e) {
          // Not a token of this realm: the row that asks says so.
          helpers.log.debug("Caught in formOf(): " + ((e && e.message) || e));
          claims = {};
        }
        helpers.log.debug("Leaving formOf().");
        return sealed
          ? typeof claims.sts_oc === 'string' &&
            claims.sts_origin_clients === undefined
          : Array.isArray(claims.sts_origin_clients) &&
            claims.sts_oc === undefined;
      };
      const formed = [formOf(toB.json.access_token || ''),
                      formOf(toC.json.access_token || '')];
      note(formed[0] && formed[1],
           'P0. ' + mode + ': the list is ' + (sealed
             ? 'sealed as sts_oc, with no plain claim'
             : 'the plain claim sts_origin_clients, with no sts_oc'),
           formed);
      note(allowed.every(Boolean) && toB.status === HttpStatus.OK &&
           toC.status === HttpStatus.OK &&
           bSays.indexOf(chainA.id) >= 0 && cSays.indexOf(chainA.id) >= 0 &&
           cSays.indexOf(chainB.id) >= 0 && bBefore.active &&
           cBefore.active,
           'P1. ' + mode + ': what B exchanges A\'s token for, and C B\'s, ' +
           'names the clients it descends from and is served',
           [allowed, brief(toB), brief(toC), bSays, cSays, bBefore,
            cBefore]);
      // The end is asked with the setting the OTHER way round: a list
      // issued sealed is read with it off, and a plain one with it on.
      if (sealed) {
        config.clearOverride('oauth2.sealOriginClients');
      } else {
        config.setOverride('oauth2.sealOriginClients', true);
      }
      product(true);
      act('revoke-registration', chainA);
      await automatic(chainA);
      product(inProduct);
      const bAfter = await activeFor(chainB, toB.json.access_token || '');
      const bRenewed = await token(chainB, { grant_type: 'refresh_token',
        refresh_token: toB.json.refresh_token || '' });
      const cAfter = await activeFor(chainC, toC.json.access_token || '');
      const cRenewed = await token(chainC, { grant_type: 'refresh_token',
        refresh_token: toC.json.refresh_token || '' });
      note(!bAfter.active && endedAs(bRenewed, 400),
           'P2. ' + mode + ': B\'s access and refresh tokens from an ' +
           'exchange of A\'s token end when A\'s registration is withdrawn, ' +
           'and stay ended once A registers again',
           [bAfter, brief(bRenewed)]);
      note(!cAfter.active && endedAs(cRenewed, 400),
           'P3. ' + mode + ': a chain A to B to C ends at A, with the ' +
           'list read ' + (sealed ? 'once sealing is off' :
             'once sealing is on'),
           [cAfter, brief(cRenewed)]);
      if (sealed) {
        config.setOverride('oauth2.sealOriginClients', true);
      } else {
        config.clearOverride('oauth2.sealOriginClients');
      }
      const ownView = await activeFor(chainB, ownB.access);
      const ownRenewed = await token(chainB, { grant_type: 'refresh_token',
        refresh_token: ownB.refresh });
      note(ownView.active && ownRenewed.status === HttpStatus.OK,
           'P4. ' + mode + ': B\'s tokens from its own grant are not ' +
           'affected', [ownView, brief(ownRenewed)]);
      const fromNewA = await hold(chainA);
      const toBAgain = await exchangeOf(chainB, fromNewA.access);
      const againView = await activeFor(chainB,
                                        toBAgain.json.access_token || '');
      const againRenewed = await token(chainB, { grant_type: 'refresh_token',
        refresh_token: toBAgain.json.refresh_token || '' });
      note(toBAgain.status === HttpStatus.OK && againView.active &&
           againRenewed.status === HttpStatus.OK,
           'P5. ' + mode + ': what B gets by exchanging a token A was issued ' +
           'after it registered again is served',
           [brief(toBAgain), againView, brief(againRenewed)]);

      // P6, P7. A NATIVE SSO exchange of A's ID Token: B's tokens end with A.
      const nativeA = await federated('nsso a ' + mode, [EXCHANGE]);
      const nativeB = await federated('nsso b ' + mode, [EXCHANGE]);
      nativeA.scope = SCOPE + ' device_sso';
      nativeB.scope = SCOPE + ' device_sso';
      product(true);
      await automatic(nativeA);
      await automatic(nativeB);
      // Native SSO is an OpenID Connect profile: the entry says so first.
      const grouped = [nativeA, nativeB].map(function (c) {
        return setOn(c.id, 'appAllowedProtocol', 'oauth2', 'add') +
               setOn(c.id, 'appAllowedProtocol', 'oidc', 'add') +
               setOn(c.id, 'oauthNativeSso', 'TRUE') +
               setOn(c.id, 'oauthNativeSsoGroup', 'wr.nsso');
      }).join('');
      product(inProduct);
      const signedIn = await redeem(nativeA, await codeFor(nativeA));
      const native = await token(nativeB, { grant_type: EXCHANGE,
        subject_token: signedIn.json.id_token || '',
        subject_token_type: TYPE + 'id_token',
        actor_token: signedIn.json.device_secret || '',
        actor_token_type: 'urn:openid:params:token-type:device-secret',
        audience: issuer, scope: SCOPE });
      const nativeSays = originsOf(native.json.access_token || '');
      const nativeBefore = await activeFor(nativeB,
                                           native.json.access_token || '');
      note(grouped === '' && !!signedIn.json.device_secret &&
           native.status === HttpStatus.OK &&
           nativeSays.indexOf(nativeA.id) >= 0 &&
           nativeBefore.active,
           'P6. ' + mode + ': what B is issued by a Native SSO exchange of ' +
           'A\'s ID Token names A and is served',
           [grouped, brief(signedIn), brief(native), nativeSays,
            nativeBefore]);
      product(true);
      act('revoke-registration', nativeA);
      await automatic(nativeA);
      product(inProduct);
      const nativeAfter = await activeFor(nativeB,
                                          native.json.access_token || '');
      const nativeRenewed = await token(nativeB, {
        grant_type: 'refresh_token',
        refresh_token: native.json.refresh_token || '' });
      note(!!native.json.refresh_token && !nativeAfter.active &&
           endedAs(nativeRenewed, 400),
           'P7. ' + mode + ': B\'s access and refresh tokens from a Native ' +
           'SSO exchange of A\'s ID Token end when A\'s registration is ' +
           'withdrawn, and stay ended once A registers again',
           [nativeAfter, brief(nativeRenewed)]);
    }
    config.clearOverride('oauth2.sealOriginClients');
    product(true);

    // P8. A SEALED LIST THAT DOES NOT OPEN FAILS CLOSED: read as ended, and
    // nothing is issued from it.
    const tampered = inRealm(function () {
      const origins = require(ROOT + '/oauth-oidc/token_origins');
      config.setOverride('oauth2.sealOriginClients', true);
      const payload = {};
      origins.stamp(payload, [{ client_id: 'wr-sealed-' + RUN,
                                at: Date.now() }]);
      config.clearOverride('oauth2.sealOriginClients');
      const sealedList = String(payload.sts_oc || '');
      const parts = sealedList.split('.');
      const flip = parts[3] ? (parts[3][0] === 'A' ? 'B' : 'A') +
        parts[3].slice(1) : '';
      parts[3] = flip;
      const altered = { sts_oc: parts.join('.') };
      const none = { ended: function () {
        return false;
      }, tokensEnded: function () {
        return false;
      } };
      return [parts.length === 5,
              origins.of({ sts_oc: sealedList }).length === 1,
              origins.ended({ sts_oc: sealedList }, none) === false,
              origins.ended(altered, none) === true,
              origins.from([{ claims: altered }]) === null,
              origins.ended({ sts_oc: 'not.a.sealed.list.x' }, none) ===
                true];
    });
    note(tampered.every(Boolean),
         'P8. an altered sts_oc is read as ended and nothing is issued ' +
         'from it; an unaltered one opens with the setting off',
         tampered);

    // L, the low finding: an entry registered for other client_ids answers
    // for its own name while the only other entry that lists the name is
    // not registered.
    const OWN = 'wr-own-lists-' + RUN;
    const ownAnswers = inRealm(function () {
      const mine = applications.createApplication({ identifier: OWN,
        protocols: ['oauth2'], fields: { oauthClientId: ['wr-other-' + RUN] }
      });
      // An entry that lists the name and that nobody registered.
      const other = beforeNames(() => applications.createApplication({
        identifier: OWN + '-sighted', protocols: ['oauth2'],
        fields: { oauthClientId: [OWN] } }));
      applications.directoryInstalled().writeApplication(OWN + '-sighted',
        {}, { owned: ['appRegisteredBy'] });
      const sighted = other.ok && applications.get(OWN + '-sighted');
      return { made: mine.ok, sighted: !!sighted && !sighted.registeredBy,
               lists: applications.everyForClientId(OWN).map(function (one) {
                 return one.identifier;
               }), answers: applications.clientIdentifierOf(OWN) };
    });
    note(ownAnswers.made && ownAnswers.sighted &&
         ownAnswers.lists.indexOf(OWN + '-sighted') >= 0 &&
         ownAnswers.answers === OWN,
         'L. an entry that lists other client_ids answers for its own name ' +
         'while the only other entry listing it is not registered',
         ownAnswers);

    for (const id of subordinates) {
      await oidfed.act({ action: 'remove-subordinate', entityId: id },
                       { req: req });
    }
    if (findings.every(function (one) {
      return one.ok;
    })) {
      realms.remove(REALM);
    }
    finish();
  })().catch(function (e) {
    note(false, 'the child ran to the end', String((e && e.stack) || e));
    finish();
  });
}

async function run(t) {
  const out = path.join(os.tmpdir(), 'withdrawn-' + process.pid + '.json');
  const ran = childProcess.spawnSync(process.execPath,
    // The child's program is data, so the table it names is required
    // into it as this file requires it.
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign({}, process.env, { STS_LOG_LEVEL: 'error',
        STS_HOST: '127.0.0.1', LDAP_PORT: '0', LDAPS_PORT: '0',
        WR_ROOT: ROOT, WR_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    t.bad('the child reported what it found', ((e && e.message) || e) + ' ' +
          ran.status + ' ' + String(ran.stderr).slice(-1500) +
          String(ran.stdout).slice(-1500));
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
}

module.exports = {
  name: 'withdrawn_registrations',
  describe: 'an application whose registration is withdrawn has to ' +
            'register again',
  run: run
};
