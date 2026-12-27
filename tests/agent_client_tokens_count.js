// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_client_tokens_count.js
//
// ===========================================================================
// WHAT RECORDING A CLIENT FOR AN AGENT WOULD REVOKE, SAID BEFOREHAND (#3028).
//
// The directory, the token register, the revocation and the policy are the
// real modules, and so is the console's code that asks.
//
// 1. The number is the number the binding then revokes, under every name of
//    the application, and the people are counted once each. An ID token, one
//    revoked, one expired and another client's are not in it. It revokes
//    nothing.
// 2. A client that agent records already, and a credential that is no client,
//    have nothing to lose.
// 3. An owner who may not record a client is told what they are told of one
//    that does not exist, and so is anybody of one that is bound.
// 4. Tokens that cannot be read are an error, never none. Of a client with
//    more rows than are read, the answer says there are more.
// 5. The console asks for a client and for a rotation and for nothing else.
//    It says how many, or that it does not know; declining sends nothing.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function main() {
  const root = process.env.AGK_ROOT;
  require(root + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const stats = w.load('common/admin_stats');
    const helpers = w.load('common/helpers');
    const realms = w.load('common/realms');
    const applications = w.load('common/applications');
    const audit = w.load('common/audit');
    const codes = w.load('common/error_codes');
    const properties = w.load('oauth-oidc/properties');
    const i18n = w.load('common/i18n');
    const Page = w.load('admin-ui/web_agents');
    const Runtime = w.load('admin-ui/web_runtime');
    let made = 0;
    const client = function (name, more) {
      const id = 'acc-' + name + '-' + w.stamp;
      w.must(applications.createApplication({ identifier: id,
        protocols: ['oauth2'], fields: {
          oauthClientId: [id].concat(more || []) } }), name);
      return id;
    };
    const mint = function (clientId, typ, who, extra) {
      made += 1;
      const now = Math.floor(Date.now() / 1000);
      const claims = Object.assign({ iss: w.ISSUER, sub: who || clientId,
        client_id: clientId, typ: typ, aud: w.AUDIENCE, iat: now,
        exp: now + 3600, jti: 'acc-' + made + '-' + w.stamp },
      who ? { username: who } : {}, extra);
      // An ID token has no `typ`: its issuer names the kind.
      helpers.signJwt(claims, Object.assign({ grant: who ?
        'authorization_code' : 'client_credentials' },
      typ ? {} : { kind: 'id_token' }));
      return claims.jti;
    };
    const agent = function (name) {
      const id = w.must(w.agents.act('create', { owner: 'alice-' + w.stamp,
        sponsor: 'alice-' + w.stamp, purpose: name }, 'acc'), name).agent.id;
      w.must(w.agents.act('activate', { id: id }, 'acc'), name);
      return id;
    };
    const bind = function (id, ref) {
      return w.agents.act('issueCredential',
        { id: id, kind: 'oauth-client', ref: ref }, 'acc');
    };
    const stake = async function (form, who) {
      const said = await w.agents.clientTokensAtStake(form, who || 'acc');
      return said.ok === true ?
        [said.tokens, said.people, said.more].join(' ') :
        codes.codeOf(said) + ' ' + said.errors.join(' ');
    };

    // 1.
    const second = 'acc-second-' + w.stamp;
    const one = client('one', [second]);
    const other = client('other');
    const id = agent('one');
    w.note(await stake({ id: id, ref: one }) === '0 0 false',
      '1. a client with no token has none to lose');
    const mine = [mint(one, 'Bearer', 'pat'), mint(one, 'Refresh', 'pat'),
      mint(second, 'Bearer', 'sam'), mint(one, 'Bearer')];
    mint(one, undefined, 'kim');
    mint(one, 'Bearer', 'lee', { exp: Math.floor(Date.now() / 1000) - 60 });
    stats.revoke(mint(one, 'Bearer', 'max'), 'test', {});
    mint(other, 'Bearer', 'pat');
    const said = await stake({ id: id, ref: one });
    w.note(said === '4 2 false', '1. the live ones are counted, and the ' +
      'people once each', said);
    w.note(await stake({ id: id, ref: second }) === said,
      '1. by any name of the application');
    w.note(!mine.some(function (jti) {
      return stats.isRevoked(jti);
    }), '1. counting revokes nothing');
    w.must(bind(id, one), 'its client');
    const row = audit.list().filter(function (r) {
      return r.action === 'oauth2.authorization-change-revoked';
    })[0] || {};
    w.note(String((row.detail || {}).revoked) === '4',
      '1. and the binding revokes that number', JSON.stringify(row));

    // 2.
    mint(one, 'Bearer', '', { sts_agent: 'urn:uuid:' + id });
    const cards = function (of) {
      return w.agents.list({ agent: of }).agent.credentials;
    };
    const card = cards(id)[0].id;
    w.note(await stake({ id: id, credential: card, ref: one }) ===
      '0 0 false', '2. the client it has already loses nothing');
    w.must(w.agents.act('issueCredential', { id: id, kind: 'spiffe',
      ref: 'spiffe://example.org/acc-' + w.stamp }, 'acc'), 'a SPIFFE ID');
    const svid = cards(id).filter(function (c) {
      return c.kind === 'spiffe';
    })[0].id;
    w.note(await stake({ id: id, credential: svid, ref: 'x' }) ===
      '0 0 false', '2. nor does a credential that is no client');
    w.note(/^STS-AGENT-0013 /.test(await stake({ id: id, credential: 'none',
      ref: other })), '2. a credential nobody has is refused');

    // 3.
    const next = agent('next');
    const owner = { name: 'alice-' + w.stamp, steward: true };
    const none = await stake({ id: next, ref: 'acc-nobody-' + w.stamp },
                             owner);
    w.note(/^STS-AGENT-0830 /.test(none), '3. an unknown client', none);
    w.note(await stake({ id: next, ref: other }, owner) === none,
      '3. one the owner does not own is answered the same',
      await stake({ id: next, ref: other }, owner));
    w.note(codes.codeOf(w.agents.act('issueCredential', { id: next,
      kind: 'oauth-client', ref: other }, owner)) !== '',
    '3. and the act refuses it to them');
    w.note(await stake({ id: next, ref: one }) === none,
      '3. one that is an agent\'s is answered the same');
    w.note(await stake({ id: next, ref: other }) === '1 1 false',
      '3. an administrator is told', await stake({ id: next, ref: other }));

    // 4.
    const limit = properties.HELD_ROWS_MAX;
    properties.HELD_ROWS_MAX = 2;
    const many = client('many');
    ['ann', 'bob', 'cat'].forEach(function (who) {
      mint(many, 'Bearer', who);
    });
    const part = await stake({ id: next, ref: many });
    properties.HELD_ROWS_MAX = limit;
    w.note(part === '2 2 true', '4. more rows than are read is said', part);
    // The register on demand, and its store gone.
    const reader = { read: function () {
      return { present: false };
    }, active: function (handle) {
      return handle === 'admin_stats.tokens';
    }, journalled: function () {
      return false;
    }, digestOf: function () {
      return null;
    }, byIndex: function () {
      return [];
    }, byIndexAsync: function () {
      return Promise.reject(new Error('the store went away'));
    } };
    realms.setOnDemandReader(reader);
    let failed = '';
    try {
      failed = 'answered ' + await stake({ id: next, ref: many });
    } catch (e) {
      failed = e.message;
    }
    w.note(failed === 'the store went away',
      '4. tokens that cannot be read are not none', failed);
    const Api = w.load('mgmt-api/agents_api').AgentsApi;
    const deps = Api.defaultDeps();
    deps.administration = function () {
      return { fromManagement: function () {
        return 'acc';
      } };
    };
    const route = new Api(deps).buildRoutes().filter(function (r) {
      return r.operationId === 'countAgentClientTokens';
    })[0];
    const get = async function (query) {
      const res = { locals: {}, status: function (n) {
        res.sent = n;
        return res;
      }, type: function () {
        return res;
      }, set: function () {
        return res;
      }, send: function (text) {
        res.body = text;
        return res;
      } };
      await route.handler({ headers: {
        'content-type': 'application/json' }, body: JSON.stringify({
        id: query.agent, ref: query.client }) }, res);
      return res;
    };
    const gone = await get({ agent: next, client: many });
    realms.setOnDemandReader(null);
    w.note(gone.sent === 503 && !/tokens"|STS-/.test(gone.body),
      '4. the operation answers 503 and no number', gone.sent + gone.body);
    const fine = await get({ agent: next, client: many });
    w.note(fine.sent === 200 && Object.keys(JSON.parse(fine.body)).sort()
      .join() === 'more,ok,people,tokens', '4. and only numbers otherwise',
    fine.sent + fine.body);
    w.note((await get({ agent: next, client: one })).sent === 404 &&
      (await get({ agent: 'none', client: one })).sent === 404,
    '4. a client that cannot be recorded, and no such agent, are 404');

    // 5.
    const t = i18n.translator(['en']);
    const issue = { action: 'issueCredential', id: 'a', kind: 'oauth-client',
                    ref: 'b&c' };
    const body = function (fields) {
      return JSON.stringify(Page.asksFirst(fields));
    };
    w.note(body(issue) === '{"id":"a","ref":"b&c"}' &&
      body({ action: 'rotateCredential', id: 'a', ref: 'b',
        credential: 'd' }) === '{"id":"a","ref":"b","credential":"d"}' &&
      ['certificate', 'spiffe', 'workload'].every(function (kind) {
        return Page.asksFirst(Object.assign({}, issue, { kind: kind })) === null;
      }) && Page.asksFirst({ action: 'suspend', id: 'a' }) === null,
    '5. a client and a rotation are asked about, and nothing else');
    const submitted = async function (answer, agreed) {
      const shown = [];
      const sent = await Runtime.prototype.tokensAccepted.call({ t: t,
        env: { window: { confirm: function (text) {
          shown.push(text);
          return agreed;
        } } },
        api: function () {
          return answer instanceof Error ? Promise.reject(answer) :
            Promise.resolve(answer && { status: answer[0],
              json: function () {
                return Promise.resolve(answer[1]);
              } });
        } }, issue);
      return { sent: sent, asked: shown.join('|') };
    };
    const held = { ok: true, tokens: 1234, people: 3, more: false };
    const yes = await submitted([200, held], true);
    const no = await submitted([200, held], false);
    w.note(yes.sent && !no.sent && /1,?234/.test(yes.asked) &&
      /: 3\b/.test(yes.asked) && !/at least/.test(yes.asked),
    '5. the numbers are shown, and the answer decides', yes.asked);
    const least = await submitted([200, Object.assign({}, held,
      { more: true })], false);
    w.note(!least.sent && /at least 1,?234/.test(least.asked),
      '5. a part of them is "at least"', least.asked);
    const empty = await submitted([200, { ok: true, tokens: 0, people: 0,
      more: false }], false);
    const barred = await submitted([404, { ok: false, errors: [] }], false);
    w.note(empty.sent && !empty.asked && barred.sent && !barred.asked,
      '5. no token, or a client the act will refuse, is not asked about');
    const unknown = [];
    for (const answer of [[503, { ok: false, errors: ['x'] }], [200, null],
                          [200, { ok: true }], new Error('no network'),
                          [200, { ok: true, tokens: 0, people: 0,
                                  more: true }]]) {
      unknown.push(await submitted(answer, false));
    }
    w.note(unknown.every(function (u) {
      return !u.sent && /could not be counted/.test(u.asked);
    }), '5. not knowing is said, and still asked', JSON.stringify(unknown));
    const left = await submitted(null, true);
    w.note(!left.sent && !left.asked,
      '5. a sign-in that took over sends nothing');
  });
}

module.exports = {
  name: 'agent_client_tokens_count',
  describe: 'How many tokens recording an OAuth client for an agent would ' +
            'revoke, and what the console asks first (#3028)',
  run: kit.child(main, 'agent-client-tokens-count', 30)
};
