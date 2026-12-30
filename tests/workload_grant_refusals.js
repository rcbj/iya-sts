// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: workload_grant_refusals.js
//
// ===========================================================================
// A WORKLOAD AUTHORIZATION GRANT THAT IS WRONG IN ONE THING IS REFUSED
// (#3627). `AgentPlatformGrant.redeem()` in process, beside what
// `workload_grant.js` asks.
//
// 1. What is not a grant at all, and the media types that are one.
// 2. The signature: over other bytes, by another registered platform's key,
//    by a key that is not for it, and by one the platform has replaced. A
//    key location in the header is never fetched.
// 3. The required claims, each with a value that is not one.
// 4. The issuer and the audience, compared character for character.
// 5. The times, on both sides of the allowed skew and of the longest life.
// 6. A confirmation that cannot be read, or names one key more than was
//    proven.
// 7. One `jti` is good once for one registration, whatever else the grants
//    say, and a refused grant spends nothing.
// 8. Whom it is about: the issuer and the subject, never the subject alone.
// 9. Scopes and resources that are not the ones allowed.
// 10. A nickname, and every claim that says who an agent is, decides
//    nothing. A rule's claim is compared as text.
// 11. An issuer's metadata that cannot be believed.
//
// BESIDE EACH GROUP IS A GRANT THAT DIFFERS IN THAT ONE THING AND IS
// ACCEPTED, so that a refusal is for the reason it names.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const nodeCrypto = require('crypto');
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const HttpStatus = w.load('common/http_status');
      const WAG = w.outside.WAG;
      const SUB = 'worker/wgn-7';
      const now = Math.floor(Date.now() / 1000);
      const b64u = function (text) {
        return Buffer.from(text).toString('base64url');
      };
      // An issuer whose key the test holds, for what the kit's cannot sign.
      const keyed = function (name) {
        const pair = nodeCrypto.generateKeyPairSync('ec',
          { namedCurve: 'P-256' });
        const kid = 'wgn-' + nodeCrypto.randomBytes(6).toString('hex');
        const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
          { kid: kid, alg: 'ES256', use: 'sig' });
        const signed = function (header, payload) {
          const input = b64u(typeof header === 'string' ? header
            : JSON.stringify(header)) + '.' + b64u(typeof payload ===
            'string' ? payload : JSON.stringify(payload));
          return input + '.' + nodeCrypto.sign('sha256', Buffer.from(input),
            { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })
            .toString('base64url');
        };
        const claims = function (extra) {
          return Object.assign({ iss: name, sub: SUB, aud: w.ISSUER,
            iat: now, exp: now + 120, jti: nodeCrypto.randomUUID() },
          extra || {});
        };
        const header = function (extra) {
          return Object.assign({ alg: 'ES256', typ: WAG, kid: kid },
            extra || {});
        };
        return { issuer: name, kid: kid, jwk: jwk, signed: signed,
                 claims: claims, header: header,
                 grant: function (more, head) {
                   return signed(header(head), claims(more));
                 } };
      };
      const registered = function (name, from, agent, extra) {
        const row = w.register(Object.assign({ name: name, profile: 'wag',
          issuer: from.issuer, jwks: JSON.stringify({ keys: [from.jwk] }),
          sponsor: 'alice-' + w.stamp, host: agent.host }, extra || {}));
        const credential = w.must(w.agents.act('issueCredential', {
          id: agent.id, kind: 'workload', issuer: from.issuer,
          subject: SUB }, 'wgn'), 'the workload of ' + name).agent
          .credentials.filter(function (one) {
            return one.kind === 'workload';
          })[0];
        return { platform: row, credential: credential.id };
      };
      // One refusal: its code, its error, its status, and nothing issued.
      const refused = async function (what, code, assertion, extra, error) {
        const got = await w.refusedFor(what, code, assertion, extra);
        note(got.error === (error || 'invalid_grant') &&
          got.status === HttpStatus.BAD_REQUEST && got.grant === undefined,
        what + ' as ' + (error || 'invalid_grant'),
        JSON.stringify(got).slice(0, 300));
        return got;
      };

      const main = keyed('https://main.wgn.test/' + w.stamp);
      const night = w.agent('wgn-night');
      const held = registered('Main', main, night);
      w.delegate(w.alice, night);
      const update = function (id, body) {
        return w.must(w.platforms.act('update', Object.assign({ id: id },
          body), 'wgn'), 'a changed registration').platform;
      };
      const fine = function (what, claims, header, extra) {
        return w.accepted(what, main.grant(claims, header), extra);
      };

      // --- 1. What is not a grant.
      const whole = main.grant().split('.');
      const notOne = {
        'nothing': '',
        'a word': 'grant',
        'a header alone': whole[0],
        'a payload that is null': main.signed(main.header(), 'null'),
        'a payload that is a list': main.signed(main.header(), '[]'),
        'a payload that is text': main.signed(main.header(), '"wgn"'),
        'a payload that is no JSON': main.signed(main.header(), '{iss:'),
        'a header that is no JSON': main.signed('{typ:', main.claims()),
        'a header with no typ': main.grant({}, { typ: undefined }),
        'a typ that is a list': main.grant({}, { typ: [WAG] }),
        'a typ with a parameter': main.grant({}, { typ: WAG + '; v=1' }),
        'a typ that begins as it does': main.grant({}, { typ: WAG + '2' }),
        'a typ without its suffix': main.grant({}, { typ: 'oauth-wag' }),
        'another media type\'s name': main.grant({},
          { typ: 'text/' + WAG }),
        'its typ in the payload': main.grant({ typ: WAG }, { typ: 'JWT' })
      };
      for (const what of Object.keys(notOne)) {
        await refused('1. ' + what, 'STS-AGENT-0600', notOne[what]);
      }
      for (const typ of [WAG, WAG.toUpperCase(), 'application/' + WAG]) {
        await fine('1. and the typ "' + typ + '" is one', {}, { typ: typ });
      }

      // --- 2. The signature.
      const parts = main.grant().split('.');
      const flipped = Buffer.from(parts[2], 'base64url');
      flipped[40] ^= 1;
      const other = main.grant({ sub: 'worker/wgn-8' }).split('.');
      const wide = keyed(main.issuer);
      const altered = {
        'one altered bit in the signature': [parts[0], parts[1],
          flipped.toString('base64url')],
        'half a signature': [parts[0], parts[1], parts[2].slice(0, 43)],
        'an empty signature': [parts[0], parts[1], ''],
        'no signature part': parts.slice(0, 2),
        'another grant\'s signature': [parts[0], parts[1], other[2]],
        'another grant\'s payload': [parts[0], other[1], parts[2]],
        'a header changed after signing': [b64u(JSON.stringify(
          main.header({ wgn: 1 }))), parts[1], parts[2]],
        'an algorithm of another curve': [b64u(JSON.stringify(
          main.header({ alg: 'ES384' }))), parts[1], parts[2]],
        'a part too many': parts.concat(parts[2])
      };
      for (const what of Object.keys(altered)) {
        await refused('2. ' + what, 'STS-AGENT-0614',
          altered[what].join('.'));
      }
      await w.accepted('2. and the same grant unaltered is valid',
        parts.join('.'));
      await refused('2. an algorithm that is no text', 'STS-AGENT-0613',
        main.grant({}, { alg: ['ES256'] }));
      await refused('2. a kid the platform does not have', 'STS-AGENT-0614',
        main.grant({}, { kid: 'wgn-nobody' }));
      const second = keyed('https://second.wgn.test/' + w.stamp);
      const day = w.agent('wgn-day');
      const heldToo = registered('Second', second, day);
      w.delegate(w.alice, day);
      await refused('2. one platform\'s grant signed by another registered ' +
        'platform', 'STS-AGENT-0614', second.signed(second.header(),
        main.claims()));
      await refused('2. and under the first one\'s kid', 'STS-AGENT-0614',
        second.signed(main.header(), main.claims()));
      const mine = await w.accepted('2. while each is valid as its own',
        second.grant());
      note(mine && mine.sts_agent === day.urn, '2. for its own agent',
        JSON.stringify(mine));

      // A place the header names is never asked.
      const http = w.load('federation/federation_http');
      const jwks = w.load('oauth-oidc/client_jwks');
      const real = [http.fetchPublished, jwks.ensure];
      let asked = [];
      http.fetchPublished = function (url) {
        asked.push(url);
        return Promise.resolve({ ok: false, why: 'wgn' });
      };
      jwks.ensure = function (url) {
        asked.push(url);
        return Promise.resolve({ jwks: { keys: [wide.jwk] } });
      };
      for (const at of ['jku', 'x5u']) {
        await refused('2. a key at an address in ' + at, 'STS-AGENT-0614',
          wide.grant({}, { [at]: 'https://keys.wgn.test/' + at }));
      }
      note(asked.length === 0, '2. and nobody is asked for it',
        JSON.stringify(asked));

      const keysOf = function (one) {
        return { jwks: JSON.stringify({ keys: [].concat(one) }) };
      };
      update(held.platform.id, keysOf([Object.assign({}, main.jwk,
        { use: 'enc' }), wide.jwk]));
      await refused('2. one signed with a key that is for encryption',
        'STS-AGENT-0614', main.grant());
      update(held.platform.id, keysOf([Object.assign({}, main.jwk,
        { alg: 'ES384' }), wide.jwk]));
      await refused('2. one signed with a key that is for another ' +
        'algorithm', 'STS-AGENT-0614', main.grant());
      update(held.platform.id, keysOf(wide.jwk));
      await refused('2. one signed with a key the platform replaced',
        'STS-AGENT-0614', main.grant());
      await w.accepted('2. and with the new one it is valid', wide.grant());
      update(held.platform.id, keysOf(main.jwk));
      await fine('2. and with the first put back, the first\'s');

      // --- 3. The required claims.
      const LONG = 'x'.repeat(1025);
      for (const claim of ['sub', 'jti']) {
        for (const bad of [null, '', 7, true, {}, [], LONG]) {
          await refused('3. a ' + claim + ' of ' + JSON.stringify(bad)
            .slice(0, 12), 'STS-AGENT-0613', main.grant({ [claim]: bad }));
        }
      }
      await fine('3. a jti of the longest length is one',
        { jti: nodeCrypto.randomUUID() + 'x'.repeat(1024 - 36) });
      for (const bad of [null, 7, {}, true]) {
        await refused('3. a scope of ' + JSON.stringify(bad),
          'STS-AGENT-0613', main.grant({ scope: bad }));
      }
      for (const bad of [null, '', 7, {}, [w.AUDIENCE, ''], [[w.AUDIENCE]],
        LONG]) {
        await refused('3. a resource of ' + JSON.stringify(bad)
          .slice(0, 24), 'STS-AGENT-0613', main.grant({ resource: bad }));
      }
      await fine('3. and a scope and a resource that are text are read',
        { scope: w.READ, resource: w.AUDIENCE });

      // --- 4. Character for character.
      const issuers = { 'no issuer': undefined, 'an issuer that is null':
        null, 'an issuer in a list': [main.issuer],
      'the issuer with a slash': main.issuer + '/',
      'the issuer in capitals': main.issuer.replace('main', 'MAIN'),
      'the issuer with its port': main.issuer.replace('.test/',
        '.test:443/'),
      'the issuer at http': main.issuer.replace('https', 'http'),
      'the issuer with a query': main.issuer + '?a=1',
      'the start of the issuer': main.issuer.slice(0, -1) };
      for (const what of Object.keys(issuers)) {
        await refused('4. ' + what, 'STS-AGENT-0600',
          main.grant({ iss: issuers[what] }));
      }
      const audiences = { 'an audience that is null': null,
        'an empty audience': '',
        'an empty list of audiences': [],
        'an audience that is a number': 7,
        'an audience that is an object': { [w.ISSUER]: true },
        'an audience in two lists': [[w.ISSUER]],
        'this issuer twice': [w.ISSUER, w.ISSUER],
        'this issuer in capitals': w.ISSUER.toUpperCase(),
        'this issuer and a space': w.ISSUER + ' ',
        'another realm of this service': w.ISSUER + '/realm/wgn' };
      for (const what of Object.keys(audiences)) {
        await refused('4. ' + what, 'STS-AGENT-0615',
          main.grant({ aud: audiences[what] }));
      }
      await fine('4. and this issuer in a list of its own is one audience',
        { aud: [w.ISSUER] });

      // --- 5. The times.
      const config = w.load('common/config');
      const skew = Number(config.value('oauth2.clientAssertionSkewS'));
      const longest = Number(config.value('oauth2.jwtBearerMaxLifetimeS'));
      note(skew === 60 && longest === 300, '5. fixture: the skew and the ' +
        'longest life are the usual ones', skew + ' ' + longest);
      const times = {
        'one that ended before the skew': { iat: now - 200,
          exp: now - skew - 30 },
        'one issued after the skew': { iat: now + skew + 30,
          exp: now + skew + 90 },
        'one not good until after the skew': { nbf: now + skew + 30 },
        'one second more than the longest life': { exp: now + longest + 1 },
        'an expiry that is null': { exp: null },
        'an expiry that is true': { exp: true },
        'an expiry in a list': { exp: [now + 60] },
        'an expiry before the epoch': { iat: -120, exp: -60 },
        'an issue time that is null': { iat: null },
        'an issue time that is text': { iat: String(now) },
        'a not-before that is text': { nbf: String(now) },
        'milliseconds for seconds': { iat: now * 1000,
          exp: now * 1000 + 60 } };
      for (const what of Object.keys(times)) {
        await refused('5. ' + what, 'STS-AGENT-0616',
          main.grant(times[what]));
      }
      await fine('5. one that ended within the skew is valid',
        { iat: now - 100, exp: now - 10 });
      await fine('5. and one issued within it',
        { iat: now + 20, nbf: now + 20, exp: now + 80 });
      await fine('5. and one of just the longest life',
        { exp: now + longest });
      config.setOverride('oauth2.jwtBearerMaxLifetimeS', 100);
      await refused('5. a life the realm has made too long',
        'STS-AGENT-0616', main.grant());
      config.clearOverride('oauth2.jwtBearerMaxLifetimeS');
      await fine('5. and put back, it is not');

      // --- 6. The confirmation.
      const X5T = 'C'.repeat(43);
      const BOTH_KEYS = { jkt: w.JKT, x5t: X5T };
      const keys = {
        'a confirmation that is null': { cnf: null },
        'a confirmation that is text': { cnf: w.JKT },
        'a confirmation in a list': { cnf: [{ jkt: w.JKT }] },
        'a thumbprint in a list': { cnf: { jkt: [w.JKT] } },
        'an empty thumbprint': { cnf: { jkt: '' } },
        'a thumbprint in small letters': { cnf: { jkt:
          w.JKT.toLowerCase() } },
        'a certificate where a key is proven': { cnf: { 'x5t#S256': X5T } },
        'a key and a certificate that is not proven': { cnf: {
          jkt: w.JKT, 'x5t#S256': X5T } },
        'the proven key itself': { cnf: { jwk: main.jwk } },
        'a member every object has': { cnf: { constructor: 'x' } } };
      for (const what of Object.keys(keys)) {
        await refused('6. ' + what, 'STS-AGENT-0617',
          main.grant(keys[what]));
      }
      const two = { cnf: { jkt: w.JKT, 'x5t#S256': X5T } };
      await fine('6. and a key and a certificate that are both proven are ' +
        'enough', two, {}, BOTH_KEYS);
      await refused('6. a key and another certificate than the proven one',
        'STS-AGENT-0617', main.grant(two),
        { jkt: w.JKT, x5t: 'D'.repeat(43) });
      update(held.platform.id, { binding: 'none' });
      await refused('6. an empty thumbprint, with no key proven, where ' +
        'none is needed', 'STS-AGENT-0617', main.grant({ cnf: { jkt: '' } }),
      { jkt: '' });
      await fine('6. and one that names none is valid there', {}, {},
        { jkt: '' });
      update(held.platform.id, { binding: 'request' });

      // --- 7. Once.
      const jti = nodeCrypto.randomUUID();
      const many = await Promise.all(Array.from({ length: 12 },
        function (_one, n) {
          // Twelve grants that differ, with one `jti`.
          return w.ask(main.grant({ jti: jti, exp: now + 100 + n }));
        }));
      const answered = many.filter(function (one) {
        return one.ok === true;
      }).length;
      note(answered === 1 && many.filter(function (one) {
        return one.code === 'STS-AGENT-0618' &&
          one.error === 'invalid_grant' && one.grant === undefined;
      }).length === 11, '7. of twelve grants with one jti, sent together, ' +
        'one is answered', JSON.stringify(many.map(function (one) {
        return one.code || 'ok';
      })));
      await refused('7. and another with it later', 'STS-AGENT-0618',
        main.grant({ jti: jti, scope: w.READ }));
      await w.accepted('7. the same jti from another platform is another',
        second.grant({ jti: jti }));
      const spared = main.grant();
      const missed = {
        'no proven key': ['STS-AGENT-0617', { jkt: '' }],
        'two resources': ['STS-AGENT-0624', { resources: [w.AUDIENCE,
          'https://wgn.example'] }, 'invalid_target'],
        'a client that did not authenticate': ['STS-AGENT-0621',
          { clientId: 'agk-tool-' + w.stamp }] };
      for (const what of Object.keys(missed)) {
        const [code, extra, error] = missed[what];
        await refused('7. a request with ' + what, code, spared, extra,
          error);
      }
      await w.accepted('7. spends nothing: the grant is still good', spared);
      await refused('7. once', 'STS-AGENT-0618', spared);

      // --- 8. Whom it is about.
      const third = keyed('https://third.wgn.test/' + w.stamp);
      w.register({ name: 'Third', profile: 'wag', issuer: third.issuer,
        jwks: JSON.stringify({ keys: [third.jwk] }),
        sponsor: 'alice-' + w.stamp, host: night.host });
      await refused('8. a subject known at another platform, from one that ' +
        'has nobody of that name,', 'STS-AGENT-0625', third.grant());
      const nick = await fine('8. a nickname that is another agent\'s name ' +
        'is read past', { nickname: 'wgn-day' });
      note(nick && nick.sts_agent === night.urn, '8. and it is the ' +
        'subject\'s agent', JSON.stringify(nick));
      for (const odd of [7, null, ['x'], { a: 1 }, 'n'.repeat(4000)]) {
        await fine('8. as is one of ' + JSON.stringify(odd).slice(0, 12),
          { nickname: odd });
      }
      w.must(w.agents.act('revokeCredential', { id: day.id,
        credential: heldToo.credential }, 'wgn'), 'a revoked workload');
      const gone = await w.ask(second.grant());
      note(gone.ok === false && gone.error === 'access_denied' &&
        /^STS-AGENT-06(25|26)$/.test(gone.code),
      '8. a workload whose credential was revoked is refused',
      JSON.stringify(gone).slice(0, 300));
      w.must(w.agents.act('revoke', { id: day.id }, 'wgn'),
        'a revoked agent');
      const ended = await w.ask(second.grant());
      note(ended.ok === false && ended.error === 'access_denied' &&
        ended.grant === undefined, '8. and one whose agent was',
      JSON.stringify(ended).slice(0, 300));
      w.must(w.platforms.act('remove', { id: heldToo.platform.id }, 'wgn'),
        'a removed registration');
      await refused('8. and any at all once the platform is removed',
        'STS-AGENT-0600', second.grant());
      await fine('8. which is nothing to another platform\'s');

      // --- 9. What is asked for.
      const wants = {
        'a scope in capitals': [{ scope: w.READ.toUpperCase() }, {},
          'STS-AGENT-0106', 'invalid_scope'],
        'a scope the grant is issued with, and names none': [{},
          { scope: '' }, 'STS-AGENT-0106', 'invalid_scope'],
        'two resources': [{ resources: [w.AUDIENCE, w.AUDIENCE + '/a'] },
          {}, 'STS-AGENT-0624', 'invalid_target'],
        'the resource with a slash': [{ resources: [w.AUDIENCE + '/'] },
          {}, 'STS-AGENT-0106', 'invalid_target'],
        'no resource, of a grant with two': [{ resources: [] },
          { resource: [w.AUDIENCE, w.AUDIENCE + '/a'] }, 'STS-AGENT-0624',
          'invalid_target'],
        'a resource of a grant for another': [{},
          { resource: 'https://wgn.example' }, 'STS-AGENT-0106',
          'invalid_target'] };
      for (const what of Object.keys(wants)) {
        const [extra, claims, code, error] = wants[what];
        await refused('9. ' + what, code, main.grant(claims), extra, error);
      }
      const one9 = await fine('9. one of the grant\'s two resources is one',
        { resource: [w.AUDIENCE, 'https://wgn.example'] });
      note(one9 && one9.audience === w.AUDIENCE && one9.scope === w.READ,
        '9. and the token is for it alone', JSON.stringify(one9));

      // --- 10. What decides nothing.
      const rule = function (more) {
        return { rules: [Object.assign({ claim: 'roles', value: 'reader',
          scopes: [w.READ] }, more || {})] };
      };
      for (const claim of ['iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti',
        'scope', 'cnf', 'act', 'client_id', 'nickname', 'resource']) {
        const no = w.platforms.act('update', Object.assign({
          id: held.platform.id }, rule({ claim: claim })), 'wgn');
        const nor = w.platforms.act('register', { name: 'By ' + claim,
          profile: 'wag', issuer: 'https://by.wgn.test/' + claim,
          jwks: JSON.stringify({ keys: [main.jwk] }), tenantClaim: claim,
          tenantValue: 'x', sponsor: 'alice-' + w.stamp, host: night.host,
          scopes: [w.READ], audiences: [w.AUDIENCE] }, 'wgn');
        const codeOf = w.load('common/error_codes').codeOf;
        note(no.ok === false && codeOf(no) === 'STS-AGENT-0605' &&
          nor.ok === false && codeOf(nor) === 'STS-AGENT-0605',
        '10. no rule and no tenant is read from ' + claim,
        JSON.stringify([no, nor]).slice(0, 300));
      }
      update(held.platform.id, rule());
      for (const roles of ['reader ', 'READER', 'readers', '', null, true,
        { reader: true }, [['reader']], ['x'], 'x reader']) {
        await refused('10. roles of ' + JSON.stringify(roles) +
          ', by a rule for "reader",', 'STS-AGENT-0978',
        main.grant({ roles: roles }), {}, 'access_denied');
      }
      await refused('10. a nickname of "reader"', 'STS-AGENT-0978',
        main.grant({ nickname: 'reader' }), {}, 'access_denied');
      await fine('10. and roles of "reader" are', { roles: ['reader'] });
      update(held.platform.id, rule({ claim: 'level', value: '2' }));
      await refused('10. a number where the rule says text',
        'STS-AGENT-0978', main.grant({ level: 2 }), {}, 'access_denied');
      await fine('10. and the text is', { level: '2' });
      update(held.platform.id, rule({ claim: 'constructor',
        value: 'reader' }));
      await refused('10. a claim the grant does not make, though every ' +
        'object has one,', 'STS-AGENT-0978', main.grant(), {},
      'access_denied');
      update(held.platform.id, { rules: [] });

      // --- 11. The issuer's metadata.
      const Metadata = w.load('oauth-oidc/issuer_metadata');
      for (const bad of ['http://far.wgn.test', 'https://far.wgn.test?a=1',
        'https://far.wgn.test#a', 'https://u:p@far.wgn.test', 'far.wgn.test',
        '', null]) {
        note(Metadata.addresses(bad).length === 0, '11. an issuer of "' +
          bad + '" has no metadata address', JSON.stringify(
          Metadata.addresses(bad)));
      }
      const far = keyed('https://far.wgn.test/' + w.stamp);
      const distant = w.agent('wgn-far');
      registered('Far', far, distant, { jwks: '', issuerMetadata: true });
      w.delegate(w.alice, distant);
      const KEYS = 'https://far.wgn.test/keys';
      const good = { issuer: far.issuer, jwks_uri: KEYS };
      let answer = null;
      http.fetchPublished = function (url) {
        asked.push(url);
        return typeof answer === 'function' ? answer(url)
          : Promise.resolve(Object.assign({ ok: true, why: '',
            status: HttpStatus.OK, body: Buffer.from('') }, answer));
      };
      jwks.ensure = function (url) {
        asked.push(url);
        return Promise.resolve({ jwks: url === KEYS ? { keys: [far.jwk] }
          : { keys: [wide.jwk] } });
      };
      const serve = function (what) {
        Metadata.forget(far.issuer);
        asked = [];
        answer = what;
      };
      const says = function (document) {
        return { body: Buffer.from(typeof document === 'string' ? document
          : JSON.stringify(document)) };
      };
      const useless = {
        'a redirect': { status: HttpStatus.FOUND, body: says(good).body },
        'an error with a document in it': {
          status: HttpStatus.INTERNAL_SERVER_ERROR, body: says(good).body },
        'a list': says([good]),
        'nothing': says(''),
        'an issuer in a list': says({ issuer: [far.issuer],
                                      jwks_uri: KEYS }),
        'the issuer in capitals': says({ issuer: far.issuer.replace('far',
          'FAR'), jwks_uri: KEYS }),
        'the registered issuer of another': says({ issuer: main.issuer,
                                                   jwks_uri: KEYS }),
        'its keys written in it': says({ issuer: far.issuer,
          jwks: { keys: [far.jwk] } }),
        'its keys\' address in a list': says({ issuer: far.issuer,
                                                jwks_uri: [KEYS] }),
        'its keys at a file': says({ issuer: far.issuer,
                                     jwks_uri: 'file:///etc/wgn' }),
        'a fetch that throws': function () {
          return Promise.reject(new Error('wgn'));
        } };
      for (const what of Object.keys(useless)) {
        serve(useless[what]);
        const got = await w.refusedFor('11. a grant whose issuer answers ' +
          what, 'STS-AGENT-0980', far.grant());
        note(got.status === HttpStatus.SERVICE_UNAVAILABLE &&
          got.error === 'temporarily_unavailable' &&
          asked.indexOf(KEYS) < 0, '11. and no key is fetched for it',
        JSON.stringify([got, asked]).slice(0, 300));
      }
      serve(says(good));
      const believed = await w.accepted('11. and one whose issuer names ' +
        'itself and its keys is valid', far.grant());
      note(believed && believed.sts_agent === distant.urn, '11. for its ' +
        'agent', JSON.stringify(believed));
      jwks.ensure = function () {
        return Promise.resolve(null);
      };
      const keyless = await w.refusedFor('11. one whose keys cannot be ' +
        'fetched', 'STS-AGENT-0620', far.grant());
      note(keyless.status === HttpStatus.SERVICE_UNAVAILABLE,
        '11. as something to ask again', JSON.stringify(keyless));
      [http.fetchPublished, jwks.ensure] = real;
    });
}

module.exports = {
  name: 'workload_grant_refusals',
  describe: 'A workload authorization grant that is wrong in one thing is ' +
    'refused, beside one that is not and is accepted (#3627)',
  run: kit.child(childMain, 'agk-wgn', 200)
};
