// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: workload_grant_misuse.js
//
// ===========================================================================
// A WORKLOAD AUTHORIZATION GRANT IS ISSUED ONLY AS ASKED FOR PROPERLY, AND IS
// GOOD FOR ONE THING (#3627).
//
// A child process runs the protocol stack on an http listener of its own, and
// everything here is asked over HTTP: `workload_grant_issue.js` and
// `workload_grant_refusals.js` ask the two modules. Only the fixtures are
// written in process.
//
// 1. Asking for one: a request that is short of something, repeats
//    something, or shows a token that is not the agent's own or is not good
//    now; and a client or a listing that is gone.
// 2. A grant is no access token, at any door that takes one, and none of the
//    other things a JWT may be sent as.
// 3. Redeeming one: a request that is malformed, by another key, or one of
//    many with the same grant. A refused request spends nothing.
//
// EVERY REFUSAL is held to the exact OAuth error, to carrying no token and no
// code of this service, and to `Cache-Control: no-store`. Beside each group is
// a request that differs in one thing and is answered.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const http = require('http');
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const HttpStatus = w.load('common/http_status');
      const applications = w.load('common/applications');
      const audit = w.load('common/audit');
      const BAD = HttpStatus.BAD_REQUEST;
      const T = 'urn:ietf:params:oauth:token-type:';
      const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
      const THERE = 'https://as.wgn.example/' + w.stamp;
      const server = http.createServer(w.load('common/app'));
      await new Promise(function (r) {
        server.listen(0, '127.0.0.1', r);
      });
      const port = server.address().port;
      const HERE = 'http://127.0.0.1:' + port;
      const TOKEN = HERE + '/oauth2/token';
      // `form` is an object, or pairs where a parameter is repeated.
      const send = function (method, where, form, headers) {
        return new Promise(function (resolve, reject) {
          const body = new URLSearchParams(form || {}).toString();
          const req = http.request({ host: '127.0.0.1', port: port,
            path: where, method: method, headers: Object.assign(
              { Accept: 'application/json' }, method === 'POST' ? {
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': Buffer.byteLength(body) } : {},
              headers || {}) }, function (res) {
            let text = '';
            res.on('data', function (d) {
              text += d;
            });
            res.on('end', function () {
              let json = null;
              try {
                json = JSON.parse(text);
              } catch {
                // Not JSON; the finding reports the text.
                json = null;
              }
              resolve({ status: res.statusCode, text: text,
                        json: json || {}, headers: res.headers });
            });
          });
          req.on('error', reject);
          req.end(method === 'POST' ? body : undefined);
        });
      };
      const token = function (form, headers) {
        return send('POST', '/oauth2/token', form, headers);
      };
      const coded = function (code) {
        return audit.list().filter(function (one) {
          return one.errorCode === code;
        }).length;
      };
      const quiet = function (r) {
        return !r.json.access_token && !r.json.refresh_token &&
          r.text.indexOf('STS-') < 0;
      };
      // One refusal. `code` is what the audit log says of it, or '' where
      // another module's own test holds that.
      const refused = async function (what, status, error, code, asking) {
        const before = code ? coded(code) : 0;
        const r = await asking();
        note(r.status === status && r.json.error === error && quiet(r) &&
          /no-store/.test(String(r.headers['cache-control'])) &&
          (!code || coded(code) === before + 1), what + ' is refused ' +
          status + ' ' + error, 'wanted ' + code + ', got ' + r.status +
          ' ' + r.text.slice(0, 300) + ' ' + JSON.stringify(audit.list()
          .slice(-3).map(function (one) {
            return one.errorCode;
          })));
        return r;
      };
      const issued = function (what, r) {
        note(r.status === HttpStatus.OK && !!r.json.access_token &&
          /no-store/.test(String(r.headers['cache-control'])), what,
        r.status + ' ' + r.text.slice(0, 400));
        return r.json.access_token || '';
      };

      const client = function (name) {
        const id = 'wgn-' + name + '-' + w.stamp;
        w.must(applications.createApplication({ identifier: id,
          protocols: ['oauth2'], fields: { oauthClientId: [id],
            oauthClientSecret: 'secret-' + id,
            oauthTokenEndpointAuthMethod: 'client_secret_post',
            oauthAllowedScope: [w.READ, w.WRITE] } }), 'the client ' + name);
        return id;
      };
      const agentOf = function (name) {
        const id = client(name);
        const made = w.must(w.agents.act('create', {
          owner: 'alice-' + w.stamp, sponsor: 'alice-' + w.stamp,
          purpose: name }, 'wgn'), 'the agent ' + name).agent.id;
        w.must(w.agents.act('activate', { id: made }, 'wgn'), 'active');
        const held = w.must(w.agents.act('issueCredential', { id: made,
          kind: 'oauth-client', ref: id }, 'wgn'), 'its client').agent
          .credentials[0];
        const host = w.must(w.hosts.create({ administrator: true,
          name: 'wgn', realm: 'example' }, { displayName: name,
          owners: [w.alice], clientId: id }), 'its host').host.id;
        return { id: made, urn: 'urn:uuid:' + made, client: id, host: host,
                 credential: held.id };
      };
      const as = function (id, form, headers) {
        const proof = [['client_id', id], ['client_secret', 'secret-' + id]];
        return token(proof.concat(Array.isArray(form) ? form
          : Object.entries(form)), headers);
      };
      const listing = function (id, mode) {
        return w.must(applications.updateApplication(id, { mode: mode,
          attribute: 'oauthWorkloadGrantAudience', value: THERE,
          actor: 'wgn' }), 'the listing is ' + mode);
      };

      // --- 1. Asking for one.
      const desk = agentOf('desk');
      listing(desk.client, 'add');
      const ownOf = async function (one) {
        return issued('1. fixture: the own token of ' + one.client,
          await as(one.client, { grant_type: 'client_credentials' }));
      };
      const own = await ownOf(desk);
      const asked = function (changed) {
        const out = Object.assign({ grant_type: EXCHANGE,
          requested_token_type: T + 'wag', subject_token: own,
          subject_token_type: T + 'access_token', audience: THERE },
        changed || {});
        Object.keys(out).forEach(function (name) {
          if (out[name] === undefined) {
            delete out[name];
          }
        });
        return out;
      };
      const ask = function (changed, by) {
        return as(by || desk.client, asked(changed));
      };
      const usual = async function (what) {
        const r = await ask();
        const got = issued(what, r);
        note(r.json.issued_token_type === T + 'wag' &&
          r.json.token_type === 'N_A' && !r.json.refresh_token &&
          r.json.expires_in > 0 && r.json.expires_in <= 300,
        what + ', for five minutes at the most, with no refresh token',
        r.text.slice(0, 300));
        return got;
      };
      await usual('1. an agent is issued a grant');
      const other = agentOf('other');
      listing(other.client, 'add');
      const others = await ownOf(other);
      const plain = client('plain');
      listing(plain, 'add');
      const broken = own.split('.');
      const changed = Buffer.from(broken[2], 'base64url');
      changed[10] ^= 1;
      const short = {
        'no audience': [{ audience: undefined }, 'invalid_target', '0971'],
        'an empty audience': [{ audience: '' }, 'invalid_target', '0971'],
        'an audience nobody listed': [{ audience: THERE + '/x' },
          'invalid_target', '0972'],
        'this server as the audience': [{ audience: HERE },
          'invalid_target', '0972'],
        'an actor_token': [{ actor_token: own,
          actor_token_type: T + 'access_token' }, 'invalid_request',
        '0976'],
        'another agent\'s token': [{ subject_token: others },
          'invalid_request', '0974'],
        'an altered token': [{ subject_token: [broken[0], broken[1],
          changed.toString('base64url')].join('.') }, 'invalid_request',
        '0974'],
        'a word for a token': [{ subject_token: 'wgn' }, 'invalid_request',
          '0974'],
        'its own token as an ID Token': [{
          subject_token_type: T + 'id_token' }, 'invalid_request', '0974'],
        'its own token as a refresh token': [{
          subject_token_type: T + 'refresh_token' }, 'invalid_request',
        '0974'] };
      for (const what of Object.keys(short)) {
        const [changes, error, code] = short[what];
        await refused('1. asking with ' + what, BAD, error,
          'STS-AGENT-' + code, function () {
            return ask(changes);
          });
      }
      for (const what of ['subject_token', 'subject_token_type']) {
        await refused('1. asking with no ' + what, BAD, 'invalid_request',
          '', function () {
            return ask({ [what]: undefined });
          });
      }
      await refused('1. asking for two servers', BAD, 'invalid_target',
        'STS-AGENT-0971', function () {
          return as(desk.client, Object.entries(asked()).concat([
            ['audience', 'https://as2.wgn.example']]));
        });
      await refused('1. an ordinary client asking', BAD,
        'unauthorized_client', 'STS-AGENT-0973', function () {
          return ask({}, plain);
        });
      for (const what of ['a wrong secret', 'no secret']) {
        const r = await token(Object.assign({ client_id: desk.client },
          what === 'no secret' ? {} : { client_secret: 'wgn' }, asked()));
        note(r.status === HttpStatus.UNAUTHORIZED &&
          r.json.error === 'invalid_client' && quiet(r), '1. asking with ' +
          what + ' is refused 401 invalid_client', r.status + ' ' +
          r.text.slice(0, 300));
      }
      const chained = await usual('1. and it is still issued one');
      for (const type of ['access_token', 'jwt', 'wag']) {
        const r = await ask({ subject_token: chained,
                              subject_token_type: T + type });
        note(r.status === BAD && r.json.error === 'invalid_request' &&
          quiet(r), '1. a grant is not traded for another, as a ' + type,
        r.status + ' ' + r.text.slice(0, 300));
      }

      // What is taken away takes the grant with it.
      w.must(applications.updateApplication(desk.client, { mode: 'remove',
        attribute: 'oauthWorkloadGrantAudience', value: THERE,
        actor: 'wgn' }), 'the listing is withdrawn');
      await refused('1. asking once the listing is withdrawn', BAD,
        'invalid_target', 'STS-AGENT-0972', ask);
      listing(desk.client, 'add');
      await usual('1. listed again, it is issued one');
      const ending = await ownOf(desk);
      const revoked = await send('POST', '/oauth2/revoke', {
        token: ending, client_id: desk.client,
        client_secret: 'secret-' + desk.client });
      note(revoked.status === HttpStatus.OK, '1. fixture: the token is ' +
        'revoked', revoked.text.slice(0, 200));
      await refused('1. asking with a revoked token', BAD,
        'invalid_request', 'STS-AGENT-0974', function () {
          return ask({ subject_token: ending });
        });
      w.must(w.agents.act('suspend', { id: other.id }, 'wgn'),
        'a suspended agent');
      const stopped = await ask({ subject_token: others }, other.client);
      note(stopped.status >= BAD && stopped.status <
        HttpStatus.INTERNAL_SERVER_ERROR && quiet(stopped) &&
        !!stopped.json.error, '1. a suspended agent is issued none',
      stopped.status + ' ' + stopped.text.slice(0, 300));
      const brief = agentOf('brief');
      listing(brief.client, 'add');
      const briefly = await ownOf(brief);
      issued('1. a client that is there is issued one',
        await ask({ subject_token: briefly }, brief.client));
      w.must(applications.deleteApplication(brief.client),
        'a deleted client');
      const absent = await ask({ subject_token: briefly }, brief.client);
      note([BAD, HttpStatus.UNAUTHORIZED].indexOf(absent.status) >= 0 &&
        !!absent.json.error && quiet(absent), '1. and one that was ' +
        'deleted is not', absent.status + ' ' + absent.text.slice(0, 300));

      // --- 2. Good for one thing.
      const night = agentOf('night');
      const platform = w.outside.issuer('https://platform.wgn.test/' +
        w.stamp);
      const SUB = 'worker/wgn-9';
      const row = w.register({ name: 'Night', profile: 'wag',
        issuer: platform.issuer, jwks: JSON.stringify(platform.jwks),
        sponsor: 'alice-' + w.stamp, host: night.host });
      w.must(w.agents.act('issueCredential', { id: night.id,
        kind: 'workload', issuer: platform.issuer, subject: SUB }, 'wgn'),
      'its workload');
      w.delegate(w.alice, night);
      const holder = w.outside.issuer('wgn-holder');
      const thief = w.outside.issuer('wgn-thief');
      const wag = function (claims, header) {
        return platform.sign(Object.assign({ sub: SUB, aud: HERE },
          claims || {}), Object.assign({ typ: w.outside.WAG }, header ||
          {}));
      };
      const redeem = function (assertion, changes, key) {
        const form = Array.isArray(changes) ? changes : Object.entries(
          Object.assign({ grant_type: w.outside.GRANT,
            assertion: assertion, scope: w.READ, resource: w.AUDIENCE },
          changes || {})).filter(function (one) {
          return one[1] !== undefined;
        });
        return token(form, key === null ? {}
          : { DPoP: (key || holder).proof(TOKEN) });
      };
      const real = await redeem(wag());
      const good = issued('2. a platform\'s grant is redeemed', real);
      const said = good ? JSON.parse(Buffer.from(good.split('.')[1],
        'base64url')) : {};
      note(said.sts_agent === night.urn && !real.json.refresh_token &&
        real.json.expires_in > 0 && real.json.expires_in <= 120 &&
        said.cnf && said.cnf.jkt === holder.jkt, '2. for the agent\'s ' +
        'token, bound to its key, with no refresh token and no longer life ' +
        'than the grant', JSON.stringify([real.json.expires_in, said]));
      const grants = { 'one this realm issued': await usual('2. a grant'),
                       'a platform\'s': wag() };
      for (const whose of Object.keys(grants)) {
        const grant = grants[whose];
        for (const door of ['/oauth2/userinfo', '/scim/v2/Users',
          '/admin-api/agents', '/account-api/overview']) {
          for (const scheme of ['Bearer', 'DPoP']) {
            const r = await send('GET', door, null, Object.assign({
              Authorization: scheme + ' ' + grant }, scheme === 'DPoP'
              ? { DPoP: holder.proof(HERE + door) } : {}));
            note([HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN, BAD]
              .indexOf(r.status) >= 0 && r.text.indexOf('STS-') < 0,
            '2. ' + whose + ' is no ' + scheme + ' token at ' + door,
            r.status + ' ' + r.text.slice(0, 200));
          }
        }
        const seen = await send('POST', '/oauth2/introspect', {
          token: grant, client_id: plain,
          client_secret: 'secret-' + plain });
        note(seen.status === HttpStatus.OK && seen.text ===
          '{"active":false}', '2. ' + whose + ' is no active token, and ' +
          'nothing is said of it', seen.status + ' ' + seen.text);
        const sent = {
          'a refresh token': [plain, { grant_type: 'refresh_token',
            refresh_token: grant }],
          'an authorization code': [plain, {
            grant_type: 'authorization_code', code: grant,
            redirect_uri: 'https://client.example/cb' }],
          'a subject_token': [plain, { grant_type: EXCHANGE,
            subject_token: grant, subject_token_type: T + 'jwt',
            resource: w.AUDIENCE }],
          'a subject_token said to be an access token': [plain, {
            grant_type: EXCHANGE, subject_token: grant,
            subject_token_type: T + 'access_token',
            resource: w.AUDIENCE }],
          'a subject_token of its own type': [plain, {
            grant_type: EXCHANGE, subject_token: grant,
            subject_token_type: T + 'wag', resource: w.AUDIENCE }],
          'an actor_token': [desk.client, { grant_type: EXCHANGE,
            subject_token: own, subject_token_type: T + 'access_token',
            actor_token: grant, actor_token_type: T + 'jwt',
            resource: w.AUDIENCE }],
          'a SAML assertion': [plain, {
            grant_type: 'urn:ietf:params:oauth:grant-type:saml2-bearer',
            assertion: grant, resource: w.AUDIENCE }] };
        for (const what of Object.keys(sent)) {
          const [by, form] = sent[what];
          const r = await as(by, form);
          note(r.status === BAD && ['invalid_grant', 'invalid_request']
            .indexOf(r.json.error) >= 0 && quiet(r), '2. ' + whose +
            ' is not ' + what, r.status + ' ' + r.text.slice(0, 300));
        }
        const asClient = await token({ grant_type: 'client_credentials',
          client_assertion_type: 'urn:ietf:params:oauth:' +
            'client-assertion-type:jwt-bearer', client_assertion: grant,
          client_id: desk.client });
        note([BAD, HttpStatus.UNAUTHORIZED].indexOf(asClient.status) >= 0 &&
          asClient.json.error === 'invalid_client' && quiet(asClient),
        '2. ' + whose + ' authenticates no client', asClient.status + ' ' +
          asClient.text.slice(0, 300));
      }
      await refused('2. a grant this realm issued, redeemed here,', BAD,
        'invalid_grant', 'STS-AGENT-0600', function () {
          return redeem(grants['one this realm issued']);
        });
      issued('2. and the platform\'s is still good, after all that',
        await redeem(grants['a platform\'s']));

      // --- 3. Redeeming one.
      const spare = wag();
      const pairs = [['grant_type', w.outside.GRANT], ['assertion', spare],
        ['scope', w.READ], ['resource', w.AUDIENCE]];
      const wrong = {
        'no assertion': [{ assertion: undefined }],
        'an empty assertion': [{ assertion: '' }],
        'two resources': [pairs.concat([['resource', w.AUDIENCE + '/x']]),
          'invalid_target'],
        'no key': [{}, 'invalid_grant', null],
        'the grant for a SAML assertion': [{ grant_type:
          'urn:ietf:params:oauth:grant-type:saml2-bearer' }],
        'the grant type in capitals': [{ grant_type:
          w.outside.GRANT.toUpperCase() }],
        'the grant for a bound assertion': [{ grant_type:
          w.outside.DPOP_GRANT }],
        'a scope nobody delegated': [{ scope: w.WRITE }, 'invalid_scope'],
        'a resource nobody delegated': [{
          resource: 'https://wgn.example' }, 'invalid_target'],
        'authorization_details': [{ authorization_details:
          '[{"type":"wgn"}]' }] };
      for (const what of Object.keys(wrong)) {
        const [changes, error, key] = wrong[what];
        const r = await redeem(spare, changes, key);
        note(r.status === BAD && (error ? r.json.error === error
          : /^(invalid_|unsupported_)/.test(String(r.json.error))) &&
          quiet(r) && /no-store/.test(String(r.headers['cache-control'])),
        '3. a request with ' + what + ' is refused', r.status + ' ' +
          r.text.slice(0, 300));
      }
      // Development keeps the last of a repeated parameter, and product and
      // OAuth 2.1 mode refuse it (docs, oauth-oidc.md).
      const twice = pairs.concat([['assertion', wag()]]);
      const mode = w.load('common/mode');
      const refuses = mode.refusesRepeatedTokenParameters;
      mode.refusesRepeatedTokenParameters = function () {
        return true;
      };
      await refused('3. two assertions, where a repeated parameter is ' +
        'refused,', BAD, 'invalid_request', 'STS-OAUTH-0285', function () {
          return redeem('', twice);
        });
      issued('3. and one is answered there', await redeem(wag()));
      mode.refusesRepeatedTokenParameters = refuses;
      const last = await redeem('', twice);
      issued('3. where it is not, the last of two is the one', last);
      const inQuery = await send('POST', '/oauth2/token?' +
        new URLSearchParams(pairs).toString(), {},
      { DPoP: holder.proof(TOKEN) });
      note(inQuery.status === BAD && quiet(inQuery), '3. and one with all ' +
        'of it in the address', inQuery.status + ' ' +
        inQuery.text.slice(0, 300));
      const bound = wag({ cnf: { jkt: holder.jkt } });
      await refused('3. a thief\'s request with a grant that names a key',
        BAD, 'invalid_grant', 'STS-AGENT-0617', function () {
          return redeem(bound, {}, thief);
        });
      const pointed = await redeem(wag({ aud: THERE }));
      note(pointed.status === BAD && pointed.json.error ===
        'invalid_grant' && quiet(pointed) &&
        /^https:\/\/.+#when-a-workload-grant-is-refused$/.test(
          pointed.json.error_uri) && String(
          pointed.json.error_description).indexOf('platform') > 0,
      '3. a grant for another server is refused, saying who has to act and ' +
        'where to read on', pointed.text.slice(0, 400));
      issued('3. the holder\'s, with the same grant, is answered',
        await redeem(bound));
      const many = await Promise.all(Array.from({ length: 12 },
        function () {
          return redeem(spare);
        }));
      note(many.filter(function (r) {
        return r.status === HttpStatus.OK && !!r.json.access_token;
      }).length === 1 && many.filter(function (r) {
        return r.status === BAD && r.json.error === 'invalid_grant' &&
          quiet(r);
      }).length === 11, '3. no refusal spent the other grant: of twelve ' +
        'requests with it together, one is answered',
      JSON.stringify(many.map(function (r) {
        return r.status + ' ' + (r.json.error || 'ok');
      })));
      await refused('3. and a later one', BAD, 'invalid_grant',
        'STS-AGENT-0618', function () {
          return redeem(spare);
        });
      w.must(w.platforms.act('suspend', { id: row.id }, 'wgn'),
        'the platform is suspended');
      await refused('3. with the platform suspended, any grant of its', BAD,
        'invalid_grant', 'STS-AGENT-0600', function () {
          return redeem(wag());
        });
      const about = await send('GET',
        '/.well-known/oauth-authorization-server');
      note(JSON.stringify(about.json.authorization_grant_profiles_supported
        || []).indexOf('grant-profile:wag') < 0, '3. and the metadata ' +
        'does not say one is taken', about.text.slice(0, 200));
      w.must(w.platforms.act('resume', { id: row.id }, 'wgn'),
        'the platform is resumed');
      issued('3. resumed, a grant is redeemed', await redeem(wag()));
      const again = await send('GET',
        '/.well-known/oauth-authorization-server');
      note(JSON.stringify(again.json.authorization_grant_profiles_supported
        || []).indexOf('grant-profile:wag') > 0 &&
        (again.json.grant_types_supported || []).indexOf(
          w.outside.GRANT) >= 0, '3. and the metadata says so, with the ' +
        'grant type', again.text.slice(0, 200));
      server.close();
    });
}

module.exports = {
  name: 'workload_grant_misuse',
  describe: 'A workload authorization grant is issued only as asked for ' +
    'properly, and is good for one thing, over HTTP (#3627)',
  run: kit.child(childMain, 'agk-wgm', 100)
};
