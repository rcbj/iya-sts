// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: assertion_issuer_trust.js
//
// ===========================================================================
// WHICH ISSUERS AN AUTHORIZATION SERVER BELIEVES, AS A POLICY (#3513): the
// OAuth Trust Framework for JWT Authorization Grants (-01), and its two
// methods, domain_authorized_issuer (-01) and openid_federation.
//
// In process. What is outside this service is played here, one level below
// the code under test: the resolver, the policy host and the suffix list
// answer at `fetchPublished()`, and a federation's chain at `resolve()`,
// whose own rules `tests/oidfed_*.js` hold.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const kit = require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js');
  kit.inChild(async function (w) {
    const note = w.note;
    const config = w.load('common/config');
    const HttpStatus = w.load('common/http_status');
    const Dns = w.load('common/dns_over_https');
    const Strict = w.load('common/strict_json');
    const Suffix = w.load('common/public_suffix');
    const Policy = w.load('oauth-oidc/issuer_authorization_policy');
    const Method = w.load('oauth-oidc/domain_authorized_issuer');
    const Trust = w.load('oauth-oidc/assertion_issuer_trust');
    const servers = w.load('oauth-oidc/authorization_servers');
    const http = w.load('federation/federation_http');
    const oidfed = w.load('oidfed/oidfed');
    const links = w.load('federation/federation_links');
    const S = w.stamp;

    // --- The network.
    const RESOLVER = 'https://resolver.example/dns-query';
    const LIST = 'https://lists.example/psl.dat';
    const PSL = '// a list\ncom\norg\nexample\ntest\nuk\nco.uk\n*.ck\n' +
      '!www.ck\nblogspot.com\n';
    const zone = {};
    const web = {};
    const asked = [];
    // A DNS response, as RFC 1035 has it on the wire.
    const response = function (name, row) {
      const u16 = function (n) {
        return Buffer.from([(n >> 8) & 255, n & 255]);
      };
      const u32 = function (n) {
        return Buffer.concat([u16(n >>> 16), u16(n & 0xffff)]);
      };
      const question = Dns.query(name).subarray(12, 12 + name.length + 6);
      const record = function (type, ttl, data) {
        return Buffer.concat([Buffer.from([0xc0, 12]), u16(type), u16(1),
          u32(ttl), u16(data.length), data]);
      };
      const texts = (row.texts || []).map(function (text) {
        const pieces = [].concat(text).map(function (one) {
          return Buffer.concat([Buffer.from([one.length]),
                                Buffer.from(one, 'latin1')]);
        });
        return record(16, row.ttl === undefined ? 600 : row.ttl,
          Buffer.concat(pieces));
      });
      const soa = texts.length ? [] : [record(6, 900, Buffer.concat([
        Buffer.from([0, 0]), u32(1), u32(1), u32(1), u32(1), u32(120)]))];
      return Buffer.concat([u16(0), u16(0x8180 | (row.ad ? 0x20 : 0) |
        (row.tc ? 0x200 : 0) | (row.code || 0)), u16(1), u16(texts.length),
      u16(soa.length), u16(0), question].concat(texts, soa));
    };
    http.fetchPublished = async function (url, options) {
      const at = new URL(url);
      const answer = function (row) {
        const status = row.status || HttpStatus.OK;
        return { ok: status === HttpStatus.OK, status: status,
                 why: '', kind: '',
          body: Buffer.from(row.body || ''),
          contentType: row.type || 'application/json',
          headers: row.headers || {}, url: url };
      };
      if (at.origin + at.pathname === RESOLVER) {
        const query = Buffer.from(at.searchParams.get('dns'), 'base64url');
        const labels = [];
        for (let i = 12; query[i]; i += query[i] + 1) {
          labels.push(query.toString('latin1', i + 1, i + 1 + query[i]));
        }
        const name = labels.join('.');
        asked.push(name);
        const row = zone[name] || { code: 3 };
        return row.down ? { ok: false, status: 0, why: 'down', kind: 'network',
          body: Buffer.alloc(0), contentType: '', headers: {} }
          : answer({ body: response(name, row),
            type: 'application/dns-message', headers: row.headers });
      }
      asked.push(url);
      // As the real one does while a token request is open (#1590).
      if ((options || {}).method && !options.exchange) {
        return { ok: false, status: 0, why: 'inside a unit', kind: 'in-unit',
          body: Buffer.alloc(0), contentType: '', headers: {} };
      }
      if (url === LIST) {
        return answer({ body: PSL, type: 'text/plain' });
      }
      const page = web[url];
      const row = typeof page === 'function' ? page(options || {}) : page;
      return row ? answer(row) : answer({ status: HttpStatus.NOT_FOUND });
    };
    config.setOverride('oauth2.trustPolicyResolver', RESOLVER);
    config.setOverride('oauth2.publicSuffixListUrl', LIST);
    config.setOverride('oauth2.identityAssertionTrustPolicy', '01');

    // --- 1. Reading.
    [['{"a":1,"b":{"a":2}}', true], ['{"a":1,"a":2}', false],
     ['{"a":1,"\\u0061":2}', false], ['[{"a":1},{"a":2}]', true],
     ['{"a":"\\"a\\":{","b":["a","a"]}', true], ['{"a":', false],
     ['[[[[1]]]]', false]].forEach(function (one) {
      note((Strict.parse(one[0], 3) !== undefined) === one[1],
        '1. ' + one[0] + (one[1] ? ' is read' : ' is not'));
    });
    const rules = Suffix.rules(PSL);
    [['a.b.example.com', 'example.com'], ['com', ''], ['example.co.uk',
      'example.co.uk'], ['co.uk', ''], ['a.b.ck', 'a.b.ck'], ['b.ck', ''],
     ['www.ck', 'www.ck'], ['x.www.ck', 'www.ck'], ['me.blogspot.com',
      'me.blogspot.com'], ['a.unknown', '']].forEach(function (one) {
      note(Suffix.under(rules, one[0]) === one[1], '1. ' + one[0] +
        ' is registered as "' + one[1] + '"', Suffix.under(rules, one[0]));
    });
    note(Suffix.rules('<html>com</html>') === null, '1. a page is no list');
    const authority = async function (email, verified) {
      const got = await Trust.authorityOf({ email: email,
        email_verified: verified === undefined ? true : verified });
      return got.authority ? got.authority + ' ' + got.address : got.why;
    };
    for (const one of [
      ['alice@sales.example.com', 'example.com alice@sales.example.com'],
      ['Al@EXAMPLE.com.', 'example.com Al@example.com'],
      ['a@bücher.example.com', 'example.com a@xn--bcher-kva.example.com'],
      ['a@b@example.com', 'invalid'], ['@example.com', 'invalid'],
      ['"a"@example.com', 'invalid'], ['a@', 'invalid'],
      ['a@co.uk', 'invalid'], ['a@host.unknown', 'invalid'],
      ['a@%65xample.com', 'invalid'], ['a@-x.example.com', 'invalid'],
      ['a@ab--c.example.com', 'invalid'], ['a@127.0.0.1', 'invalid'],
      ['a@example.com/x', 'invalid'], ['a@exa_mple.com', 'invalid']]) {
      note(await authority(one[0]) === one[1], '1. ' + one[0] + ' is ' +
        one[1], await authority(one[0]));
    }
    note(await authority('a@example.com', 'true') === 'invalid' &&
      await authority('a@example.com', false) === 'invalid',
    '1. an address that is not verified is nobody\'s');

    // --- 2. The records.
    const V = 'v=oauth-issuer-policy1;';
    const A = 'authority=acme.example;';
    const kinds = [
      [['v=spf1 -all'], 'none'], [[], 'none'],
      [['v=oauth-issuer-policy2;' + A + 'issuer=https://i.example'], 'none'],
      [[V + A + 'issuer=https://i.example'], 'good'],
      [[' ' + V + ' Authority=ACME.example ; ISSUER=https://i.example ; '],
        'good'],
      [[V + A + 'issuer=https://i.example;other=1'], 'good'],
      [[V + A + 'uri=https://p.example/x;issuer=https://i.example'], 'good'],
      [['v=oauth-issuer-policy1 issuer=https://i.example'], 'malformed'],
      [[V + 'issuer=https://i.example'], 'malformed'],
      [[V + A + A + 'issuer=https://i.example'], 'malformed'],
      [[V + A], 'malformed'],
      [[V + A + ';issuer=https://i.example'], 'malformed'],
      [[V + A + 'v=1;issuer=https://i.example'], 'malformed'],
      [[V + A + 'issuer=http://i.example'], 'malformed'],
      [[V + A + 'issuer=https://i.example?x'], 'malformed'],
      [[V + A + 'uri=http://p.example/'], 'malformed'],
      [[V + A + 'uri=https://u@p.example/'], 'malformed'],
      [[V + A + 'uri=https://p.example/#x'], 'malformed'],
      [[V + A + 'uri=https://p.example/', V + A + 'uri=https://q.example/'],
        'malformed'],
      [[V + 'authority=other.example;issuer=https://i.example'],
        'malformed'],
      [[V + 'authority=other.example;issuer=bad', V + A +
        'issuer=https://i.example'], 'good'],
      [[V + A + 'key=abc;issuer=bad'], 'key'],
      [[V + 'authority=other.example;key=abc;issuer=https://i.example',
        V + A + 'issuer=https://i.example'], 'good']];
    kinds.forEach(function (one) {
      note(Policy.records(one[0], 'acme.example').kind === one[1], '2. ' +
        JSON.stringify(one[0]) + ' is ' + one[1],
      JSON.stringify(Policy.records(one[0], 'acme.example')));
    });
    const doc = function (extra, entry) {
      return JSON.stringify(Object.assign({
        subject_authority: 'acme.example', authorized_issuers: [
          Object.assign({ issuer: 'https://i.example' }, entry || {})] },
      extra || {}));
    };
    [[doc(), true], [doc({ note: 1 }), true],
     [doc({ last_updated: '2026-05-01t00:00:00z' }), true],
     [doc({ last_updated: 'yesterday' }), false],
     [doc({ last_updated: '2026-02-30T00:00:00Z' }), false],
     [doc({ crit: ['last_updated'] }), true], [doc({ crit: [] }), false],
     [doc({ crit: ['crit'] }), false], [doc({ crit: ['later'] }), false],
     [doc({ subject_authority: 'other.example' }), false],
     [doc({ authorized_issuers: 'x' }), false],
     [doc({ authorized_issuers: [] }), true],
     [doc({}, { issuer: 'http://i.example' }), false],
     [doc({}, { tenant: '' }), false],
     [doc({}, { subject_identifier_formats: [] }), false],
     [doc({}, { valid_from: '2027-01-01T00:00:00Z',
       valid_until: '2027-01-01T00:00:00Z' }), false],
     [doc().replace('{', '{"subject_authority":"acme.example",'), false]]
      .forEach(function (one) {
        note(!!Policy.document(one[0], 'acme.example') === one[1], '2. ' +
          one[0].slice(0, 150) + (one[1] ? ' is' : ' is not') +
          ' a policy');
      });
    const at = function (ms) {
      return new Date(Date.now() + ms).toISOString();
    };
    const allows = function (entry, said) {
      return Policy.allows(JSON.parse(doc({}, entry)), Object.assign({
        iss: 'https://i.example', tenant: undefined, format: 'email' },
      said || {}));
    };
    note(allows() && !allows({}, { iss: 'https://i.example/' }) &&
      !allows({ tenant: 't' }) && !allows({}, { tenant: 't' }) &&
      allows({ tenant: 't' }, { tenant: 't' }) &&
      !allows({ subject_identifier_formats: ['phone_number'] }) &&
      !allows({}, { format: 'phone_number' }),
    '2. an entry matches by issuer, tenant and format, exactly');
    note(allows({ valid_from: at(240000) }) &&
      !allows({ valid_from: at(360000) }) &&
      !allows({ valid_until: at(-1000) }) &&
      allows({ valid_until: at(60000) }),
    '2. five minutes are allowed before it begins, and none after its end');

    // --- 3. The lookup.
    const NAME = function (domain) {
      return '_oauth-issuer-policy.' + domain;
    };
    const HOME = function (domain) {
      return 'https://oauth-issuer-policy.' + domain +
        '/.well-known/oauth-issuer-policy';
    };
    let n = 0;
    const fresh = function (row) {
      n += 1;
      const domain = 'd' + n + '.example';
      zone[NAME(domain)] = Object.assign({}, row, {
        texts: (row.texts || []).map(function (one) {
          return [].concat(one).map(function (text) {
            return text.replace(/\$A/g, 'authority=' + domain)
              .replace(/\$H/g, HOME(domain));
          });
        }) });
      return domain;
    };
    const I = 'https://i.example';
    const verdict = function (domain, lookup, budget) {
      return Method.authorizes(Object.assign({ method:
        'domain_authorized_issuer' }, lookup ? { lookup: 'https_only' } : {}),
      domain, { iss: I, format: 'email' }, budget || { left: 20 });
    };
    const page = function (domain, extra) {
      return Object.assign({ body: JSON.stringify({ subject_authority: domain,
        authorized_issuers: [{ issuer: I }] }) }, extra || {});
    };
    let d = fresh({ texts: [V + '$A;issuer=' + I] });
    note(await verdict(d) === 'yes', '3. an inline issuer is authorized');
    const before = asked.length;
    note(await verdict(d) === 'yes' && asked.length === before,
      '3. and the answer is held');
    note(await verdict(d, true) === 'no', '3. inline records do not opt in ' +
      'to HTTPS only');
    d = fresh({ texts: [[V + '$A;iss', 'uer=' + I]] });
    note(await verdict(d) === 'yes', '3. a record\'s strings are joined');
    note(await verdict('nothing.example') === 'no',
      '3. a domain that publishes nothing authorizes nobody');
    for (const row of [{ code: 2 }, { code: 5 }, { down: true },
      { tc: true, texts: [V + '$A;issuer=' + I] },
      { texts: [V + '$A;key=1;issuer=' + I] }, { texts: [V + '$A'] }]) {
      note(await verdict(fresh(row)) === 'unknown', '3. ' +
        JSON.stringify(row) + ' says nothing');
    }
    d = fresh({ texts: [V + '$A;uri=$H'] });
    note(await verdict(d) === 'unknown', '3. a policy host that has no ' +
      'policy says nothing');
    d = fresh({ texts: [V + '$A;uri=$H;issuer=' + I] });
    note(await verdict(d) === 'unknown', '3. and the inline issuers beside ' +
      'a pointer are not used instead');
    d = fresh({ texts: [V + '$A;uri=$H'] });
    web[HOME(d)] = page(d);
    note(await verdict(d) === 'yes' && await verdict(d, true) === 'yes',
      '3. the dedicated host serves both ways of asking');
    d = fresh({ texts: [V + '$A;uri=https://p.example/$A'] });
    web['https://p.example/authority=' + d] = page(d, {
      type: 'application/policy+json; charset=utf-8' });
    note(await verdict(d) === 'yes' && await verdict(d, true) === 'no',
      '3. and another host only one of them');
    for (const extra of [{ type: 'text/html' }, { status: HttpStatus.CREATED },
      { status: HttpStatus.GONE }, { body: '{}' }]) {
      d = fresh({ texts: [V + '$A;uri=$H'] });
      web[HOME(d)] = page(d, extra);
      note(await verdict(d) === 'unknown', '3. a policy answered with ' +
        JSON.stringify(extra) + ' is none');
    }
    note(await verdict(fresh({ texts: [V + '$A;issuer=' + I] }), false,
      { left: 1 }) === 'unknown', '3. a request that has fetched enough ' +
        'fetches no more');

    // --- 4. How long it is held.
    const rule = function (headers) {
      const got = Method.freshness(headers);
      return [got.ms / 1000, got.store, got.strict].join(' ');
    };
    [[{}, '3600 true false'], [{ 'cache-control': 'max-age=90', age: '30' },
      '60 true false'], [{ 'cache-control': 'no-store' },
      '3600 false false'], [{ 'cache-control': 'no-cache, max-age=9' },
      '0 true true'], [{ 'cache-control': 'max-age=9, must-revalidate' },
      '9 true true'], [{ expires: '0' }, '0 true false'],
     [{ 'cache-control': 'max-age=x' }, '0 true false']]
      .forEach(function (one) {
        if (one[0].expires) {
          note(Method.freshness(one[0]).ms === 0, '4. a bad Expires is past');
          return;
        }
        note(rule(one[0]) === one[1], '4. ' + JSON.stringify(one[0]) +
          ' is ' + one[1], rule(one[0]));
      });
    const realNow = Date.now;
    let ahead = 0;
    Date.now = function () {
      return realNow() + ahead;
    };
    const MIN = 60000;
    d = fresh({ ttl: 1200, texts: [V + '$A;uri=$H'] });
    let conditional = 0;
    web[HOME(d)] = function (options) {
      if ((options.headers || {})['If-None-Match'] === '"1"') {
        conditional += 1;
        return { status: HttpStatus.NOT_MODIFIED,
                 headers: { etag: '"1"' } };
      }
      return page(d, { headers: { etag: '"1"' } });
    };
    note(await verdict(d) === 'yes', '4. a policy with a validator');
    ahead = 21 * MIN;
    note(await verdict(d) === 'yes' && conditional === 1,
      '4. is asked about, not fetched, once it is old');
    const zoneRow = zone[NAME(d)];
    zone[NAME(d)] = { down: true };
    ahead = 60 * MIN;
    note(await verdict(d) === 'yes', '4. and used while DNS cannot be asked');
    ahead = 110 * MIN;
    note(await verdict(d) === 'unknown', '4. for an hour, and no more');
    zone[NAME(d)] = zoneRow;
    ahead = 112 * MIN;
    note(await verdict(d) === 'yes', '4. until it is fetched again');
    zone[NAME(d)] = { code: 2 };
    ahead = 134 * MIN;
    note(await verdict(d) === 'unknown', '4. a SERVFAIL is not bridged: it ' +
      'may be a signature that failed');
    zone[NAME(d)] = zoneRow;
    ahead = 137 * MIN;
    await verdict(d);
    zone[NAME(d)] = { texts: [V + 'authority=' + d + ';uri=https://q.example/' +
      d] };
    ahead = 160 * MIN;
    note(await verdict(d) === 'unknown', '4. nor is a pointer that moved ' +
      'to a host with nothing');
    zone[NAME(d)] = { code: 3 };
    ahead = 165 * MIN;
    note(await verdict(d) === 'no', '4. and one that is withdrawn is gone');
    ahead = 0;
    d = fresh({ ttl: 86400, texts: [V + '$A;issuer=' + I] });
    await verdict(d);
    zone[NAME(d)] = { code: 3 };
    ahead = 59 * MIN;
    note(await verdict(d) === 'yes', '4. an answer from a domain that is ' +
      'not signed is held');
    ahead = 61 * MIN;
    note(await verdict(d) === 'no', '4. for an hour at most');
    ahead = 200 * MIN;
    d = fresh({ ad: true, ttl: 172800, texts: [V + '$A;issuer=' + I] });
    await verdict(d);
    zone[NAME(d)] = { down: true };
    ahead += 23 * 60 * MIN;
    note(await verdict(d) === 'yes', '4. a signed one is held for longer');
    ahead += 2 * 60 * MIN;
    note(await verdict(d) === 'unknown', '4. and never past a day');
    Date.now = realNow;
    const busy = fresh({ ttl: 0, down: true });
    const answers = [];
    zone[NAME(busy)] = { ttl: 0, texts: [V + 'authority=' + busy +
      ';issuer=' + I] };
    ahead = 0;
    Date.now = function () {
      return realNow() + ahead;
    };
    note(await verdict(busy) === 'yes', '4. a short life is made a minute');
    Date.now = realNow;
    for (let i = 0; i < 11; i++) {
      answers.push(Method.within('of x', 10));
    }
    note(answers.indexOf(false) === 10, '4. one domain is looked up ten ' +
      'times a minute at most');

    // --- 5. The policy a server stores and publishes.
    const DAI = { method: 'domain_authorized_issuer' };
    const FED = { method: 'openid_federation',
                  trust_anchors: ['https://anchor.example'] };
    const fedId = 'ait-' + S;
    const listed = w.outside.issuer('https://listed.' + S + '.example');
    const other = w.outside.issuer('https://other.' + S + '.example');
    w.must(w.federation.create({ fedId: fedId, fedRole: 'service-provider',
      fedProtocol: 'oidc', fedPeer: listed.issuer }), 'the federation');
    w.register({ name: 'Listed', profile: 'id-jag', issuer: listed.issuer,
      jwks: JSON.stringify(listed.jwks), federation: fedId });
    w.must(servers.create({ id: servers.DEFAULT_ID }), 'the server');
    const store = function (policy, extra) {
      return servers.setMember(servers.DEFAULT_ID, 'resource_authorization',
        { issuers: [Object.assign({ issuer: listed.issuer,
          federation: fedId }, extra || {})],
        ...(policy ? { trustPolicy: policy } : {}) });
    };
    [{}, { methods: [] }, { methods: [{ method: 'other' }] },
     { methods: [DAI, DAI] }, { methods: [DAI], colour: 1 },
     { methods: [Object.assign({ lookup: 'dns' }, DAI)] },
     { methods: [{ method: 'openid_federation' }] },
     { methods: [Object.assign({ trust_marks: [] }, FED)] },
     { methods: [Object.assign({ trust_marks: [{ issuer: 'https://a' }] },
       FED)] }, { methods: [DAI], formats: ['phone_number'] },
     { methods: [DAI], unlisted: { federation: fedId } },
     { methods: [FED], unlisted: { colour: 1 } }].forEach(function (one) {
      note(store(one).ok === false, '5. ' + JSON.stringify(one) +
        ' is not stored');
    });
    note(store({ methods: [FED, DAI], formats: ['email'], unlisted: {
      federation: fedId, email: true } }, { domains: ['acme.example'] })
      .ok === true, '5. a whole policy is');
    const as = function () {
      return servers.resourceAuthorization(servers.DEFAULT_ID);
    };
    const published = Trust.document(as(), w.ISSUER);
    note(published.resource_authorization_server === w.ISSUER &&
      JSON.stringify(published.issuer_trust_methods) ===
        JSON.stringify([FED, DAI]) &&
      JSON.stringify(published).indexOf(listed.issuer) < 0 &&
      JSON.stringify(published).indexOf('unlisted') < 0,
    '5. and what it asks is published, not whom it lists',
    JSON.stringify(published));
    note(Trust.metadata(as(), 'https://a.example')
      .grant_issuer_trust_policy_uri === 'https://a.example/oauth2/' +
        'trust-policy' && Object.keys(Trust.metadata(as(),
      'http://a.example')).length === 0 && Object.keys(Trust.metadata(null,
      'https://a.example')).length === 0,
    '5. at an https address, or nowhere');

    // --- 6. Redemption.
    const desk = w.agent('desk');
    w.delegate(w.alice, desk);
    const alice = 'alice-' + S;
    const mailed = alice + '@' + fresh({ texts: [V + '$A;issuer=' +
      listed.issuer + ';issuer=' + other.issuer] });
    const domain = mailed.split('@')[1];
    const people = w.load('federation/federation');
    const byMail = people.peopleByMail;
    people.peopleByMail = function (address) {
      return address === mailed ? [people.federatedPerson(alice)]
        : byMail(address);
    };
    w.federation.writeFederationLink(alice,
      links.linkValue(fedId, listed.issuer, 'p-1'), true);
    const jag = function (by, claims) {
      return by.sign(Object.assign({ sub: 'p-1', aud: w.ISSUER,
        client_id: desk.client, email: mailed, email_verified: true },
      claims || {}), { typ: w.outside.ID_JAG });
    };
    const request = function () {
      return { clientId: desk.client, clientAuthenticated: true,
               resourceAs: as() };
    };
    const good = async function (what, assertion) {
      const got = await w.accepted('6. ' + what, assertion, request());
      note(got && got.user.username === alice, '6. ' + what +
        ', and it is that person\'s', JSON.stringify(got && got.user));
    };
    const bad = async function (what, code, assertion) {
      const got = await w.refusedFor('6. ' + what, code, assertion,
                                     request());
      note(got.error === 'invalid_grant' && String(got.sentence).indexOf(
        domain) < 0, '6. ' + what + ' is refused in the one way',
      JSON.stringify(got));
    };
    store(null);
    await good('with no policy, a listed issuer', jag(listed));
    store({ methods: [DAI] });
    await good('an issuer its domain lets speak', jag(listed));
    await bad('an address that is not verified', 'STS-AGENT-0968',
      jag(listed, { email_verified: false }));
    await bad('no address', 'STS-AGENT-0968', jag(listed,
      { email: undefined }));
    await bad('an address of a domain that publishes nothing',
      'STS-AGENT-0969', jag(listed, { email: 'a@silent.example' }));
    await bad('a tenant its domain did not name', 'STS-AGENT-0969',
      jag(listed, { tenant: 't' }));
    await bad('a domain nobody can ask about', 'STS-AGENT-0990', jag(listed,
      { email: 'a@' + fresh({ down: true }) }));
    await bad('an issuer nobody registered', 'STS-AGENT-0600', jag(other));
    store({ methods: [DAI], formats: ['email'] }, { email: true });
    await good('a person found by the address', jag(listed,
      { sub: 'new-' + S }));
    store(null, { email: true });
    await w.refusedFor('6. the same with no policy', 'STS-AGENT-0622',
      jag(listed, { sub: 'new-' + S }), request());

    // A federation, whose chain is resolved.
    let chain = null;
    let marker = null;
    oidfed.resolve = async function (_req, sub, anchors) {
      if (marker && sub === marker.sub) {
        return marker.answer;
      }
      return chain && sub === chain.sub && anchors[0] === FED.trust_anchors[0]
        ? chain.answer : { ok: false };
    };
    oidfed.entityId = function () {
      return w.ISSUER;
    };
    const member = function (by, metadata, marks, anchor) {
      const anchorSays = Object.assign({ iss: FED.trust_anchors[0],
        sub: FED.trust_anchors[0] }, anchor || {});
      chain = { sub: by.issuer, answer: { ok: true, anchor: {
        entityId: FED.trust_anchors[0] }, marks: marks || [], resolved: {
        metadata: metadata || { openid_provider: { jwks: by.jwks } },
        chain: [{ iss: by.issuer, sub: by.issuer }, { iss:
          FED.trust_anchors[0], sub: by.issuer }, anchorSays] } } };
    };
    store({ methods: [FED] }, { domains: [domain], email: true });
    await bad('an issuer in no federation', 'STS-AGENT-0992', jag(listed));
    member(listed);
    await good('one in it', jag(listed));
    await good('one believed about its own domains', jag(listed,
      { sub: 'new2-' + S }));
    member(listed, { openid_provider: { jwks: other.jwks } });
    await bad('one its federation has other keys for', 'STS-AGENT-0991',
      jag(listed));
    member(listed, { federation_entity: {} });
    await bad('a member that is no identity provider', 'STS-AGENT-0991',
      jag(listed));
    member(listed, { openid_provider: {} });
    await bad('one whose federation has no keys', 'STS-AGENT-0992',
      jag(listed));
    member(listed, { openid_provider: { jwks_uri: 'https://keys.example/' },
      oauth_authorization_server: { jwks: listed.jwks } });
    await good('one whose second role has the key', jag(listed));
    const TYPE = 'https://anchor.example/mark';
    const mark = function (issuer, extra) {
      return { trust_mark_type: TYPE, trust_mark: 'e30.' + Buffer.from(
        JSON.stringify(Object.assign({ iss: issuer, trust_mark_type: TYPE,
          exp: Math.floor(Date.now() / 1000) + 600 }, extra || {})))
        .toString('base64url') + '.x' };
    };
    const M = 'https://marks.example';
    store({ methods: [Object.assign({ trust_marks: [{ trust_mark_type:
      TYPE }] }, FED)] });
    member(listed, null, [mark(M)], { trust_mark_issuers: { [TYPE]: [M] } });
    await good('one with the mark', jag(listed));
    member(listed, null, [mark(M)], { trust_mark_issuers: { [TYPE]: [] } });
    await bad('a mark whose issuers the anchor does not name',
      'STS-AGENT-0991', jag(listed));
    member(listed, null, [], { trust_mark_issuers: { [TYPE]: [M] } });
    await bad('no mark', 'STS-AGENT-0991', jag(listed));
    store({ methods: [Object.assign({ trust_marks: [{ trust_mark_type: TYPE,
      issuer: M }] }, FED)] });
    member(listed, null, [mark('https://else.example')]);
    await bad('another issuer\'s mark', 'STS-AGENT-0991', jag(listed));
    member(listed, null, [mark(M, { exp: undefined })]);
    await bad('a mark with no end, whose issuer cannot be asked',
      'STS-AGENT-0992', jag(listed));
    // OpenID Federation 1.1 section 8.4: its issuer says whether it stands.
    const Statement = w.load('oidfed/entity_statement');
    const pair = require('crypto').generateKeyPairSync('ec',
      { namedCurve: 'P-256' });
    const STATUS = M + '/status';
    const says = function (status, about) {
      member(listed, null, [mark(M, { exp: undefined })]);
      const held = chain.answer.marks[0].trust_mark;
      web[STATUS] = function (options) {
        note(options.method === 'POST' && options.body === 'trust_mark=' +
          encodeURIComponent(held), '6. the issuer is asked about the mark');
        return { type: 'application/' + Statement.TYP.TRUST_MARK_STATUS,
          body: Statement.sign({ iss: M, iat: Math.floor(Date.now() / 1000),
            trust_mark: about || held, status: status },
          Statement.TYP.TRUST_MARK_STATUS, { key: pair.privateKey.export(
            { type: 'pkcs8', format: 'pem' }), alg: 'ES256', kid: 'm' }) };
      };
    };
    marker = { sub: M, answer: { ok: true, resolved: {
      metadata: { federation_entity: {
        federation_trust_mark_status_endpoint: STATUS } },
      chain: [{ iss: M, sub: M }, { iss: FED.trust_anchors[0], sub: M,
        jwks: { keys: [Object.assign(pair.publicKey.export(
          { format: 'jwk' }), { kid: 'm', alg: 'ES256', use: 'sig' })] } }]
    } } };
    says('active');
    await good('a mark its issuer says is active', jag(listed));
    says('revoked');
    await bad('a mark its issuer revoked', 'STS-AGENT-0991', jag(listed));
    says('active', 'another');
    await bad('an answer about another mark', 'STS-AGENT-0992', jag(listed));
    delete web[STATUS];
    await bad('no answer about the mark', 'STS-AGENT-0992', jag(listed));
    marker = null;

    // An issuer nobody listed.
    store({ methods: [FED, DAI], unlisted: { federation: fedId,
                                             email: true } });
    member(other);
    await good('an issuer nobody listed, in both', jag(other,
      { sub: 'o-1' }));
    const twice = jag(other, { sub: 'o-1' });
    await good('its assertion', twice);
    await bad('its assertion again', 'STS-AGENT-0618', twice);
    await bad('one signed by somebody else', 'STS-AGENT-0991', jag(
      w.outside.issuer(other.issuer), { sub: 'o-1' }));
    await bad('its tenant', 'STS-AGENT-0993', jag(other, { tenant: 't' }));
    await bad('another client\'s', 'STS-AGENT-0621', jag(other,
      { client_id: 'another' }));
    await bad('another audience\'s', 'STS-AGENT-0615', jag(other,
      { aud: 'https://else.example' }));
    chain = null;
    await bad('one its federation dropped', 'STS-AGENT-0992', jag(other,
      { sub: 'o-1' }));
    member(other);
    store({ methods: [FED, DAI] });
    await bad('one where nobody unlisted is accepted', 'STS-AGENT-0600',
      jag(other, { sub: 'o-1' }));
    config.clearOverride('oauth2.identityAssertionTrustPolicy');
    await bad('with policies turned off, anything at such a server',
      'STS-AGENT-0967', jag(listed));
    note(Trust.document(as(), w.ISSUER) === null, '6. and none is published');
  });
}

module.exports = {
  name: 'assertion_issuer_trust',
  describe: 'An identity assertion is accepted from an issuer that its ' +
    'federation and its people\'s domain vouch for, where a server\'s trust ' +
    'policy asks that (#3513)',
  run: kit.child(childMain, 'agk-ait', 90)
};
