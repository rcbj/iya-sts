// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: a2a_agent_cards.js
//
// ===========================================================================
// A2A AGENT CARDS (#3721): the card, its signature, who is shown it, and the
// registry. The register, the policies, the token check, the keys and the
// routes are the real ones, over a socket.
//
// 1. The specification's own worked example (A2A 1.0 section 8.4.1) gives
//    its canonical text; what a card may hold is judged by member.
// 2. A signature of each algorithm verifies, and a changed card, another
//    key and a `crit` header do not. A key a card names is never fetched.
// 3. The card key is in the card key set and in no other of the realm. Two
//    rotations take a key out.
// 4. A card is shown to nobody until somebody says so; then to whom they
//    said. Every other answer is the same 404.
// 5. A card that names no security is given this realm's, and each skill
//    the permission of its name. One that names some is left as it is.
// 6. A suspended agent's card is not shown.
// 7. The registry finds by skill, tag and words, by page, and shows a caller
//    the policy does not admit nothing.
// 8. The check of a card from elsewhere uses a registered platform's keys.
// 9. A card written past the register is not published.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function main() {
  const root = process.env.AGK_ROOT;
  const http = require('http');
  require(root + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const AgentCard = w.load('a2a/agent_card');
    const cards = w.load('a2a/agent_cards');
    const helpers = w.load('common/helpers');
    const signers = w.load('common/credential_signer');
    const config = w.load('common/config');
    const codes = w.load('common/error_codes');
    const applications = w.load('common/applications');
    const stsCrypto = w.load('common/crypto');
    const note = w.note;
    const same = function (a, b, what) {
      note(JSON.stringify(a) === JSON.stringify(b), what,
        JSON.stringify(a) + ' / ' + JSON.stringify(b));
    };

    // --- 1.
    const example = { name: 'Example Agent',
      description: 'An example agent that echoes messages.',
      supportedInterfaces: [{ url: 'https://example.com/a2a/v1',
        protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
      version: '1.0.0', capabilities: { streaming: false,
        pushNotifications: false, extensions: [] },
      defaultInputModes: ['text/plain'], defaultOutputModes: ['text/plain'],
      skills: [{ id: 'echo', name: 'Echo', description: 'Echoes the input.',
                 tags: ['echo'], examples: [] }] };
    same(AgentCard.canonical(example), '{"capabilities":{"pushNotification' +
      's":false,"streaming":false},"defaultInputModes":["text/plain"],"def' +
      'aultOutputModes":["text/plain"],"description":"An example agent tha' +
      't echoes messages.","name":"Example Agent","skills":[{"description"' +
      ':"Echoes the input.","id":"echo","name":"Echo","tags":["echo"]}],"s' +
      'upportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion"' +
      ':"1.0","url":"https://example.com/a2a/v1"}],"version":"1.0.0"}',
    '1. the specification\'s example is canonical as it says');
    const but = function (change) {
      return Object.assign(JSON.parse(JSON.stringify(example)), change);
    };
    note(AgentCard.check(example).ok, '1. the example is a card',
      AgentCard.check(example).errors);
    [['no name', { name: undefined }], ['an unknown member', { url: 'x' }],
      ['a name that is no text', { name: 5 }],
      ['no skills list', { skills: 'echo' }],
      ['an address in the clear', { supportedInterfaces: [{
        url: 'http://example.com/a2a', protocolBinding: 'JSONRPC',
        protocolVersion: '1.0' }] }],
      ['more than is kept', { description: 'x'.repeat(70000) }]
    ].forEach(function (one) {
      const said = AgentCard.check(but(one[1]));
      note(!said.ok && said.errors.length > 0, '1. ' + one[0] + ' is refused',
        JSON.stringify(said));
    });
    note([null, [], 'x', 5].every((one) => !AgentCard.check(one).ok),
      '1. what is no object is refused');

    // --- 2.
    const keysOf = function (jwks) {
      return w.load('oauth-oidc/assertion_grant').keysFrom({ keys: jwks }).keys;
    };
    const keys = helpers.stsKeysFor();
    for (const alg of ['ES256', 'ML-DSA-65']) {
      const signer = await signers.cardSignerForAsync(keys, alg,
        helpers.CURVE_KEY_SPECS);
      const signed = Object.assign({}, example, { signatures: [
        await AgentCard.sign(example, signer, 'https://sts.test/jwks')] });
      const set = keysOf(signers.cardPublicJwks(keys));
      const found = await AgentCard.verify(signed, set);
      note(found && found.alg === alg && found.kid === signer.kid,
        '2. ' + alg + ' verifies', JSON.stringify(found));
      note(!(await AgentCard.verify(Object.assign({}, signed,
        { name: 'Another' }), set)), '2. ' + alg + ': a changed card does not');
      note(!(await AgentCard.verify(signed, [])),
        '2. ' + alg + ': nor with no key, whatever its jku says');
      const header = JSON.parse(Buffer.from(signed.signatures[0].protected,
        'base64url'));
      note(header.alg === alg && header.kid === signer.kid &&
        header.jku === 'https://sts.test/jwks' && !signed.signatures[0].payload,
      '2. ' + alg + ': the protected header', JSON.stringify(header));
      header.crit = ['x'];
      note(!(await AgentCard.verify(Object.assign({}, signed, { signatures: [
        Object.assign({}, signed.signatures[0], { protected: Buffer.from(
          JSON.stringify(header)).toString('base64url') })] }), set)),
      '2. ' + alg + ': nor with a header it must understand and does not');
    }

    // --- the routes
    const server = http.createServer(w.load('common/app'));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const get = function (path, headers) {
      return new Promise(function (resolve, reject) {
        http.get({ host: '127.0.0.1', port: server.address().port,
          path: path, headers: headers || {} }, function (res) {
          let text = '';
          res.on('data', (part) => { text += part; });
          res.on('end', function () {
            let body = null;
            try {
              body = JSON.parse(text);
            } catch (e) {
              body = { unread: text + String(e && e.message) };
            }
            resolve({ status: res.statusCode, headers: res.headers,
                      body: body });
          });
        }).on('error', reject);
      });
    };

    // --- 3.
    const mine = (await get('/a2a/jwks'));
    note(mine.status === 200 && mine.headers['cache-control'] === 'no-store' &&
      mine.body.keys.length === 2 && mine.body.keys.every((one) => !one.d &&
        !one.priv), '3. the key set', JSON.stringify(mine).slice(0, 400));
    const kids = mine.body.keys.map((one) => one.kid);
    for (const path of ['/oauth2/jwks', '/.well-known/jwt-vc-issuer']) {
      const other = JSON.stringify((await get(path)).body);
      note(kids.every((kid) => other.indexOf(kid) < 0),
        '3. no card key at ' + path, other.slice(0, 200));
    }

    const before = kids.filter((kid) => /es256/i.test(kid))[0];
    const turned = [];
    for (let i = 0; i < 2; i += 1) {
      await signers.rotateFamilyAsync(helpers.stsKeysFor(),
        'agent-card:ES256', helpers.CURVE_KEY_SPECS);
      turned.push((await get('/a2a/jwks')).body.keys.map((one) => one.kid)
        .filter((kid) => /es256/i.test(kid)));
    }
    note(turned[0].length === 2 && turned[0].indexOf(before) >= 0 &&
      turned[1].length === 2 && turned[1].indexOf(before) < 0,
    '3. a second rotation takes a key out', before + ' ' +
      JSON.stringify(turned));

    // --- 4.
    const a = w.agent('carded');
    const url = '/a2a/agents/' + a.id + '/agent-card.json';
    const act = function (name, form) {
      return w.agents.act(name, Object.assign({ id: a.id }, form), 'agk');
    };
    const token = function (client, more) {
      const now = Math.floor(Date.now() / 1000);
      const base = 'http://127.0.0.1:' + server.address().port;
      return { authorization: 'Bearer ' + helpers.signJwt(Object.assign({
        iss: base, sub: client, client_id: client, typ: 'Bearer',
        aud: base + '/resource', iat: now,
        exp: now + 600, jti: 'a2a-' + Math.random() }, more),
      { grant: 'client_credentials' }, { header: { typ: 'at+jwt' } }) };
    };
    const reader = 'a2a-reader-' + w.stamp;
    w.must(applications.createApplication({ identifier: reader,
      protocols: ['oauth2'], fields: { oauthClientId: [reader] } }), reader);
    const none = await get('/a2a/agents/' + w.stamp + '/agent-card.json');
    const hidden = async function (what, headers) {
      const got = await get(url, headers);
      note(got.status === 404 && got.headers['cache-control'] === 'no-store' &&
        JSON.stringify(got.body) === JSON.stringify(none.body),
      '4. ' + what + ' is the same 404', got.status + ' ' +
        JSON.stringify(got.body));
    };
    await hidden('an agent without a card');
    const bad = act('setCard', { card: { name: 'x' } });
    note(!bad.ok && codes.codeOf(bad) === 'STS-A2A-0001',
      '4. a card that is none is refused', JSON.stringify(bad));
    const odd = act('setCard', { card: example, visibility: 'friends' });
    note(!odd.ok && codes.codeOf(odd) === 'STS-A2A-0002',
      '4. so is another visibility', JSON.stringify(odd));
    w.must(act('setCard', { card: JSON.stringify(Object.assign({}, example,
      { signatures: [{ protected: 'e30', signature: 'AA' }] })) }),
    'a card as text');
    note(!/signatures/.test(w.agents.one(a.id).card),
      '4. somebody else\'s signature is not kept');
    await hidden('a card shown to nobody');
    await hidden('the same with a token', token(reader));
    w.must(act('setCard', { visibility: 'registry' }), 'in the registry');
    await hidden('a card of the registry without a token');
    const inRegistry = await get(url, token(reader));
    note(inRegistry.status === 200 &&
      /^private/.test(inRegistry.headers['cache-control']) &&
      /authorization/i.test(inRegistry.headers.vary || ''),
    '4. with a token it is shown', JSON.stringify(inRegistry.body)
      .slice(0, 500));
    const forged = await get(url, { authorization: 'Bearer x.y.z' });
    const forgedNone = await get('/a2a/agents/' + require('crypto')
      .randomUUID() + '/agent-card.json', { authorization: 'Bearer x.y.z' });
    note(forged.status === 401 && JSON.stringify(forged.body) ===
      JSON.stringify(forgedNone.body), '4. a token that is none is refused ' +
      'the same whether there is a card or not', JSON.stringify([forged.body,
      forgedNone.body]));
    w.must(act('setCard', { visibility: 'everybody' }), 'for everybody');
    const open = await get(url);
    note(open.status === 200 && open.headers['cache-control'] ===
      'public, max-age=300' && /^W\//.test(open.headers.etag),
    '4. a card for everybody needs no token', JSON.stringify(open.body));
    const again = await get(url, { 'if-none-match': open.headers.etag });
    note(again.status === 304, '4. unchanged, it is a 304', again.status);
    const checked = await AgentCard.verify(open.body,
      keysOf((await get('/a2a/jwks')).body.keys));
    note(!!checked && checked.alg === 'ES256',
      '4. its signature verifies with the published keys',
      JSON.stringify(checked));

    // --- 5.
    const oauth = open.body.securitySchemes.oauth2.oauth2SecurityScheme;
    note(/\/\.well-known\/oauth-authorization-server$/
      .test(oauth.oauth2MetadataUrl) &&
      oauth.flows.authorizationCode.pkceRequired === true &&
      Object.keys(open.body.securitySchemes).length === 3 &&
      open.body.securityRequirements.length === 3 &&
      !open.body.skills[0].securityRequirements,
    '5. the realm\'s authorization server', JSON.stringify(open.body)
      .slice(0, 900));
    const early = act('importCardSkills');
    note(!early.ok && codes.codeOf(early) === 'STS-A2A-0004',
      '5. no permission without a base URI', JSON.stringify(early));
    w.must(applications.updateApplication(a.client, {
      attribute: 'oauthPermissionBaseUri', mode: 'set',
      value: 'api://a2a-' + w.stamp + '/' }),
    'a base URI');
    w.must(act('importCardSkills'), 'the skills are permissions');
    const twice = act('importCardSkills');
    note(twice.ok && applications.permissionsOf(applications.get(a.client))
      .filter((one) => one.name === 'echo').length === 1,
    '5. and only once', JSON.stringify(twice).slice(0, 300));
    const scoped = await get(url);
    const scope = 'api://a2a-' + w.stamp + '/echo';
    note(scoped.body.skills[0].securityRequirements.some((one) => one.schemes
      .oauth2 && one.schemes.oauth2.list[0] === scope) &&
      scoped.headers.etag !== open.headers.etag && AgentCard.check(
      scoped.body).ok, '5. the skill asks for its scope, in a valid card',
    JSON.stringify(scoped.body.skills) + AgentCard.check(scoped.body).errors);
    const own = but({ securitySchemes: { key: { apiKeySecurityScheme: {
      location: 'header', name: 'X-Key' } } } });
    w.must(act('setCard', { card: own }), 'a card with its own security');
    same((await get(url)).body.securitySchemes, own.securitySchemes,
      '5. a card that names its security is left as it is');

    // --- 6.
    w.must(act('suspend', { reason: 'test' }), 'suspend');
    await hidden('a suspended agent\'s card');
    w.must(act('resume'), 'resume');

    // --- 7.
    const others = [];
    for (let i = 0; i < 3; i += 1) {
      const one = w.agent('more' + i);
      others.push(one);
      w.must(w.agents.act('setCard', { id: one.id, visibility: 'registry',
        card: but({ name: 'Ledger ' + i, skills: [{ id: 'Post-' + i,
          name: 'Post entry', description: 'x', tags: ['Books'] }] }) },
      'agk'), 'card ' + i);
    }
    const search = async function (query, who) {
      return get('/a2a/registry/agents' + query, token(who || reader));
    };
    const ids = (got) => (got.body.agents || []).map((one) => one.id).sort();
    const tagged = await search('?tag=books');
    same(ids(tagged), others.map((one) => one.id).sort(), '7. by tag');
    same(ids(await search('?skill=post-1')), [others[1].id], '7. by skill');
    same(ids(await search('?q=LEDGER%202')), [others[2].id], '7. by words');
    same(ids(await search('?tag=books&q=zebra')), [], '7. every filter holds');
    const row = (tagged.body.agents || [])[0] || {};
    note(row.url && (await get(new URL(row.url).pathname,
      token(reader))).status === 200, '7. a row links to its card', row.url);
    const seen = [];
    let next = '';
    let turns = 0;
    do {
      const page = await search('?tag=books&limit=1' +
        (next ? '&cursor=' + next : ''));
      seen.push(...ids(page));
      next = page.body.next;
      turns += 1;
    } while (next && turns < 9);
    note(turns === 3 && new Set(seen).size === 3, '7. a page at a time',
      turns + ' ' + seen.join(' '));
    for (const query of ['?limit=0', '?limit=51', '?cursor=x',
                         '?tag=a&tag=b']) {
      note((await search(query)).status === 400, '7. ' + query +
        ' is refused');
    }
    note((await get('/a2a/registry/agents')).status === 401,
      '7. nobody without a token');
    const everybodys = await search('?skill=echo');
    same(ids(everybodys), [a.id], '7. a card for everybody is there too');
    w.must(w.agents.act('setCard', { id: others[0].id, card: '' }, 'agk'),
      'card 0 is taken away');
    note(ids(await search('?tag=books')).indexOf(others[0].id) < 0 &&
      !w.agents.one(others[0].id).cardVisibility,
    '7. a card that was taken away is gone');
    const template = w.load('xacml/xacml_templates');
    const stored = function (params) {
      const built = template.build('access-control', params,
        { name: 'access-control' });
      return w.load('xacml/xacml_store').write('access-control',
        w.load('xacml/xacml_xml').writePolicy(built.policy),
        { enabled: true, isRoot: false });
    };
    w.must(stored({ agentCardReaders: 'agent' }), 'only agents read');
    const barred = await search('?tag=books');
    note(barred.status === 200 && !ids(barred).length,
      '7. an application the policy does not admit is shown nothing',
      JSON.stringify(barred.body));
    // An agent's token is a real one: a token that says it is an agent's is
    // judged by what the token endpoint recorded of it.
    const base = 'http://127.0.0.1:' + server.address().port;
    const issued = await (await fetch(base + '/oauth2/token', {
      method: 'POST', body: new URLSearchParams({
        grant_type: 'client_credentials', client_id: others[1].client,
        client_secret: 'x', scope: w.READ,
        resource: base + '/resource' }) })).json();
    note(issued.access_token, 'fixture: the agent has a token',
      JSON.stringify(issued));
    const agentReads = await get('/a2a/registry/agents?tag=books',
      { authorization: 'Bearer ' + issued.access_token });
    note(JSON.stringify(ids(agentReads)) === JSON.stringify(others.slice(1)
      .map((one) => one.id).sort()), '7. and an agent is shown them',
    agentReads.status + ' ' + JSON.stringify(agentReads.body));

    // --- 8.
    const pair = stsCrypto.generateKeyPairSync
      ? stsCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : require('crypto').generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
      { kid: 'outside-1', alg: 'ES256', use: 'sig' });
    const platform = w.register({ name: 'a2a-' + w.stamp, profile: 'wag',
      sponsor: 'alice-' + w.stamp, host: a.host, operations: ['read'],
      firstUse: true, agentLimit: 5,
      issuer: 'https://agents.example/' + w.stamp,
      jwks: JSON.stringify({ keys: [jwk] }) });
    const outside = Object.assign({}, example, { signatures: [
      await AgentCard.sign(example, { alg: 'ES256', key: pair.privateKey,
                                      kid: 'outside-1' }, '')] });
    const good = await cards.verify(outside, platform.id);
    note(good.ok && good.verified && good.kid === 'outside-1' &&
      good.conforms, '8. a platform\'s card verifies', JSON.stringify(good));
    const ours = await cards.verify(outside, '');
    note(ours.ok && !ours.verified, '8. and not with this realm\'s keys',
      JSON.stringify(ours));
    const own8 = await cards.verify((await get(url)).body, '');
    note(own8.ok && own8.verified, '8. this realm\'s own does',
      JSON.stringify(own8));
    const nowhere = await cards.verify(outside, 'none');
    note(!nowhere.ok && codes.codeOf(nowhere) === 'STS-A2A-0007',
      '8. a platform that is not registered', JSON.stringify(nowhere));

    // --- 9.
    const credentials = w.load('common/credentials');
    const entry = credentials.agentStore('listAgentEntries', [])
      .filter((one) => String(one.attributes.cn) === a.id)[0].attributes;
    credentials.agentStore('writeAgentEntry', [a.id, Object.assign({}, entry,
      { stsAgentCard: ['{"name":"half"}'] })]);
    await hidden('a card that was written past the register');

    // --- off
    config.setOverride('a2a.enabled', 'false');
    note((await get('/a2a/jwks')).status === 404 &&
      (await search('')).status === 404, 'off, the routes answer 404');
    server.close();
  });
}

module.exports = {
  name: 'a2a_agent_cards',
  describe: 'A2A Agent Cards: the card, its signature, who is shown it, and ' +
            'the registry (#3721)',
  run: kit.child(main, 'a2a-agent-cards', 60)
};
