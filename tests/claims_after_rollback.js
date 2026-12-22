// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: claims_after_rollback.js
//
// ===========================================================================
// AN ACT THAT WAS ROLLED BACK CAN BE MADE AGAIN, ON ANY NODE (#1590).
//
// Answering a GNAP grant, continuing it, answering a device authorization or
// a CIBA request (#2845) and redeeming either each take a claim across the
// cluster, so that two nodes cannot both
// act. The claim is in a table of its own, so undoing the operation's rows
// left it taken: the grant waited again and nobody could answer it.
//
// Each act here is the real one, reached as its caller reaches it. For each:
//
//   A  made in an operation that is rolled back, it is made again here, rolled
//      back again, and then made at another node
//   B  made in an operation that stands, it is refused at a node that has not
//      heard of it: a claim is given back for a rollback and nothing else
//
// and then, for both at once:
//
//   C  CONCURRENCY: of five attempts at one act after a rollback, one wins
//   D  with no operation open the claim is kept, as it always was
//
// ANOTHER NODE is the rows as they were before the act, as a node that has
// not heard of it holds them, and the claims in a table both share
// (`cluster_single_use_credentials.js`'s, with postgres's semantics).
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
const persistence = require('../persistence/persistence');
const scope = require('../persistence/write_scope');
const claims = require('../cluster/cluster_claims');

const log = require('bunyan').createLogger({ name: 'claims_after_rollback',
  level: process.env.LOG_LEVEL || 'info' });

const OWNER = 'claims-owner';

// The GNAP pages' handlers, by path, over the real store and engine. What
// stands in front of them is not what is tested: the session, the binding of
// the request and its transaction identifier.
function pages() {
  log.debug("Entering pages().");
  const { GnapInteract } = require('../gnap/gnap_interact');
  const real = GnapInteract.defaultDeps();
  const page = new GnapInteract(Object.assign({}, real, {
    parseBody: function (req) { return req.fields; },
    authn: Object.assign({}, real.authn, {
      hintAccount: function () {},
      sessionOf: function () { return session(); } }),
    websecurity: Object.assign({}, real.websecurity, {
      attemptShared: function () { return Promise.resolve({ ok: true }); },
      succeededShared: function () { return Promise.resolve(); } })
  }));
  page.bound = function () { return true; };
  page.redeemAct = function () { return Promise.resolve(true); };
  const routes = new Map();
  const add = function (method) {
    return function (path, handler) {
      routes.set(method + ' ' + path, handler);
    };
  };
  page.registerRoutes({ get: add('GET'), post: add('POST') });
  log.debug("Leaving pages().");
  return routes;
}

function session() {
  log.debug("Entering session().");
  log.debug("Leaving session().");
  return { id: 'sess-claims', user: { username: OWNER }, acr: '1',
           amr: ['pwd'], authTime: Math.floor(Date.now() / 1000) };
}

// Runs one handler; resolves to true when it was answered as a success.
function visit(handler, params, fields) {
  log.debug("Entering visit().");
  log.debug("Leaving visit().");
  return new Promise(function (resolve, reject) {
    const res = { locals: {}, headersSent: false, code: 200 };
    const done = function () {
      resolve(res.code < 400);
      return res;
    };
    const chain = function () { return res; };
    Object.assign(res, { set: chain, type: chain, setHeader: chain,
      getHeader: function () { return undefined; }, vary: chain,
      status: function (code) { res.code = code; return res; },
      json: done, send: done, end: done,
      redirect: function (code) { res.code = code; return done(); } });
    const req = { method: 'POST', params: params, query: {}, headers: {},
                  fields: fields, res: res, protocol: 'https',
                  get: function () { return ''; } };
    res.req = req;
    Promise.resolve().then(function () {
      return handler(req, res, reject);
    }).catch(reject);
  });
}

// The acts on a grant. `make` answers what `act` needs; both name the grant.
function grantActs() {
  log.debug("Entering grantActs().");
  const store = require('../gnap/gnap_store');
  const routes = pages();
  const approval = require('../gnap/gnap_approval');
  const engine = require('./gnap_grant_ends').engineOver({ minting: null });
  engine.deps.proof.readBody = function (req) {
    return { ok: true, json: req.json || {}, hadContent: !!req.json };
  };
  // The client has no application entry.
  engine.deps.revocation.grantProblem = function () { return null; };
  const jwk = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .publicKey.export({ format: 'jwk' });
  const now = function () { return Math.floor(Date.now() / 1000); };
  const grantOf = function (interaction) {
    const grant = store.newGrant({ state: 'pending', decision: null,
      request: { tokens: [], multiple: false, subject: null },
      client: { identifier: 'claims-app', display: { name: 'app' },
                key: { proof: 'httpsig',
                       jwk: Object.assign({}, jwk, { alg: 'ES256',
                                                     kid: 'k' }) } },
      grantEndpoint: 'https://sts.test/gnap', expiresAt: now() + 600,
      interaction: interaction ? Object.assign({ modes: {}, finish: null,
        expiresAt: now() + 600, started: null, decided: false,
        approvalId: store.handle(18) }, interaction) : null });
    return grant;
  };
  const saved = function (grant) {
    return store.saveGrant(grant, 'made by the test');
  };
  const continued = function (made, json) {
    return engine.continueGrant({ method: 'POST', headers: {}, json: json,
      token: made.token, get: function () { return ''; } }, made.id)
      .then(function (out) { return out.ok; });
  };
  const rows = {
    read: function (made) {
      return structuredClone(store.exportGrant(store.getGrant(made.id)));
    },
    put: function (_made, before) {
      store.importGrant(structuredClone(before));
    }
  };
  log.debug("Leaving grantActs().");
  return [{
    name: 'following a GNAP interaction link',
    make: function () {
      const id = store.handle(18);
      const grant = grantOf({ modes: { redirect: { id: id, used: false } } });
      store.putInteraction('redirect:' + id, grant.id);
      return { id: saved(grant).id, link: id };
    },
    act: function (made) {
      return visit(routes.get('GET /gnap/interact/:id'), { id: made.link });
    }
  }, {
    name: 'entering a GNAP user code',
    make: function () {
      const code = engine.newUserCode();
      const grant = grantOf({ modes: { user_code: { code: code,
                                                    used: false } } });
      store.putUserCode(code, grant.id);
      return { id: saved(grant).id, code: code };
    },
    act: function (made) {
      return visit(routes.get('POST /gnap-api/code'), {},
                   { code: made.code });
    }
  }, {
    name: 'answering a GNAP request on its page',
    make: function () {
      const grant = grantOf({ started: 'redirect' });
      store.putInteraction('approve:' + grant.interaction.approvalId,
                           grant.id);
      return { id: saved(grant).id, page: grant.interaction.approvalId };
    },
    act: function (made) {
      return visit(routes.get('POST /gnap-api/approve/:id'),
                   { id: made.page }, { action: 'deny' });
    }
  }, {
    name: 'answering a GNAP request on the portal',
    make: function () {
      const grant = grantOf(null);
      grant.ownerApproval = { id: store.handle(18), username: OWNER,
        requestedAt: now(), expiresAt: now() + 600, answered: false };
      return { id: saved(grant).id, row: grant.ownerApproval.id };
    },
    act: function (made) {
      return approval.answer(OWNER, session(), made.row, { approve: false })
        .then(function (out) { return out.ok; });
    }
  }, {
    name: 'continuing a GNAP grant',
    make: function () {
      const grant = grantOf(null);
      const token = store.issueContinuation(grant);
      return { id: saved(grant).id, token: token };
    },
    act: function (made) { return continued(made, null); }
  }, {
    name: 'presenting a GNAP interaction reference',
    make: function () {
      const grant = grantOf({ decided: true, interactRef: store.handle(18),
                              started: 'redirect',
                              finish: { method: 'redirect', uri: 'https://c',
                                        nonce: 'n' } });
      const token = store.issueContinuation(grant);
      store.decide(grant, { approved: true, subject: false, tokens: [{
        bearer: true, access: [{ type: 'photos', actions: ['read'] }] }] });
      return { id: saved(grant).id, token: token,
               ref: grant.interaction.interactRef };
    },
    act: function (made) {
      return continued(made, { interact_ref: made.ref });
    }
  }].map(function (one) { return Object.assign(one, rows); });
}

// The redemptions: what is made is the record the token endpoint is handed.
function redemptions() {
  log.debug("Entering redemptions().");
  const ciba = require('../oauth-oidc/ciba');
  const device = require('../oauth-oidc/device_authorization');
  const kind = function (name, module, make) {
    return {
      name: name,
      make: async function () { return { record: await make() }; },
      act: function (made) {
        return module.redeem(made.record).then(Boolean);
      },
      read: function (made) { return structuredClone(made.record); },
      put: function (made, before) { made.record = structuredClone(before); }
    };
  };
  log.debug("Leaving redemptions().");
  return [
    kind('redeeming a CIBA request', ciba, async function () {
      const r = ciba.create({ clientId: 'app', username: OWNER,
                              scope: 'openid', mode: 'poll' }).record;
      await ciba.answer(r.key, OWNER, true, { acr: 'x' });
      return ciba.get(r.key);
    }),
    kind('redeeming a device code', device, async function () {
      const r = device.create('app', 'App', 'openid', '');
      await device.answer(r.userCode, OWNER, true, { acr: 'x' });
      return device.poll(r.deviceCode, 'app').record;
    })
  ];
}

// The person's answers (#2845): each is claimed once across the cluster.
// What is made is the request; ANOTHER NODE holds it still pending, and a
// device code's user-code pointer with it.
function answers() {
  log.debug("Entering answers().");
  const ciba = require('../oauth-oidc/ciba');
  const device = require('../oauth-oidc/device_authorization');
  const realms = require('../common/realms');
  const codes = realms.handleFor('oauth2.deviceCodes');
  log.debug("Leaving answers().");
  return [{
    name: 'answering a CIBA request',
    make: function () {
      const r = ciba.create({ clientId: 'app', username: OWNER,
                              scope: 'openid', mode: 'poll' }).record;
      return { key: r.key };
    },
    act: function (made) {
      return ciba.answer(made.key, OWNER, false, { acr: 'x' })
        .then(function (out) { return out.ok; });
    },
    read: function (made) { return structuredClone(ciba.get(made.key)); },
    put: function (made, before) {
      Object.assign(ciba.get(made.key), structuredClone(before));
    }
  }, {
    name: 'answering a device authorization',
    make: function () {
      const r = device.create('app', 'App', 'openid', '');
      return { deviceCode: r.deviceCode, userCode: r.userCode,
               deviceKey: r.deviceKey, userCodeKey: r.userCodeKey };
    },
    act: function (made) {
      return device.answer(made.userCode, OWNER, false, { acr: 'x' })
        .then(function (out) { return out.ok; });
    },
    read: function (made) {
      return structuredClone(device.poll(made.deviceCode, 'app').record);
    },
    put: function (made, before) {
      codes.restore(realms.currentId(), 'd|' + made.deviceKey,
                    structuredClone(before));
      codes.restore(realms.currentId(), 'u|' + made.userCodeKey,
                    made.deviceKey);
    }
  }];
}

// `fn` in an operation that ends as `how`, and the claims it gives back
// settled, each on a later turn.
async function within(how, fn) {
  log.debug("Entering within(). " + how);
  const unit = scope.begin('claims_after_rollback', null);
  const out = await scope.run(unit, fn);
  scope.end(unit, how, 'the test');
  for (let i = 0; i < 4; i += 1) {
    await new Promise(function (resolve) { setImmediate(resolve); });
  }
  log.debug("Leaving within().");
  return out;
}

async function check(t, one) {
  log.debug("Entering check(). " + one.name);
  const act = function (made) {
    return function () { return one.act(made); };
  };
  // A.
  const made = await one.make();
  const before = one.read(made);
  const first = await within('abort', act(made));
  const again = await within('abort', act(made));
  claims.reset();
  one.put(made, before);
  const elsewhere = await within('commit', act(made));
  t.equal([first, again, elsewhere].join(' '), 'true true true',
          'A. ' + one.name + ', rolled back, can be done again here and at ' +
          'another node');
  // B.
  claims.reset();
  one.put(made, before);
  t.equal(await within('commit', act(made)), false,
          'B. ' + one.name + ' that stood is refused at a node that has not ' +
          'heard of it');
  // C.
  const many = await one.make();
  const held = one.read(many);
  await within('abort', act(many));
  const won = await Promise.all(Array.from({ length: 5 }, function () {
    const copy = Object.assign({}, many);
    one.put(copy, held);
    return within('commit', act(copy));
  }));
  t.equal(won.filter(Boolean).length, 1,
          'C. of five at once after a rollback, one succeeds: ' + one.name);
  // D.
  const bare = await one.make();
  const was = one.read(bare);
  const alone = await one.act(bare);
  one.put(bare, was);
  t.equal(alone + ' ' + await one.act(bare), 'true false',
          'D. with no operation open its claim is kept: ' + one.name);
  log.debug("Leaving check().");
}

async function run(t) {
  log.debug("Entering run().");
  const shared = require('./cluster_single_use_credentials').sharedStore();
  const real = persistence.clusterStore;
  const set = [['gnap.enabled', true], ['gnap.ownerApproval', true],
               ['gnap.continueWaitS', 0], ['oauth2.ciba', true],
               ['oauth2.cibaMaxPendingPerPerson', 100],
               ['oauth2.deviceAuthorization', true]];
  require('../ldap/ldap_server').createUser(OWNER, { invent: false });
  set.forEach(function (pair) { config.setOverride(pair[0], pair[1]); });
  persistence.clusterStore = function () { return shared; };
  claims.reset();
  try {
    for (const one of grantActs().concat(redemptions(), answers())) {
      await check(t, one);
    }
  } finally {
    persistence.clusterStore = real;
    claims.reset();
    set.forEach(function (pair) { config.clearOverride(pair[0]); });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'claims_after_rollback',
  describe: 'a GNAP answer or continuation, and a device or CIBA answer ' +
            'or redemption, ' +
            'that is rolled back can be made again on any node, and one that ' +
            'stands cannot (#1590)',
  run: run
};
