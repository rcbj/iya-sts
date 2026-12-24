// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/oidfed-entity-vectors.js
//
// ---------------------------------------------------------------------------
// A REALM AS A FEDERATION ENTITY, AS NODE ANSWERS (#444): the vectors
// `rust/crates/sts-oidfed/tests/oidfed_entity.rs` reads, run by
// `crypto-vectors.js` (`oidfed-entity-node.json`).
//
// One service with three realms, a clock that moves only when a step moves
// it, and a foreign federation served by a stub of `fetchPublished()`. A
// script of acts and requests runs through it, and each is recorded with
// what it was asked, what it answered, and the realms' registers:
//
//   states     each realm's register and settings, as a step found them;
//   steps      an act, a request to an endpoint, the console's view, a crawl,
//              a registration — in order, by the state each found and left;
//   documents  what each realm's other protocols publish about it;
//   web        the foreign documents, by URL;
//   parties    this service as a relying party.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');
const nodeCrypto = require('crypto');
const parts = require('./oidfed-vectors.js');

const START = 1796126400000;
const RealDate = Date;
let now = START;

class SteppedDate extends RealDate {
  constructor(...args) {
    if (args.length) {
      super(...args);
    } else {
      super(now);
    }
  }

  static now() {
    return now;
  }
}

const clone = parts.clone;
const REALMS = ['default', 'acme', 'beta'];
const HOST = 'sts.test';
const MARK = 'https://marks.test/member';

function request(more) {
  return Object.assign({
    protocol: 'https', headers: { host: HOST }, query: {}, method: 'GET',
    get: function (name) {
      const at = String(name).toLowerCase();
      return at === 'host' ? HOST : this.headers[at] || '';
    }
  }, more);
}

function response(errorCodes) {
  const res = { statusCode: 200, headers: {}, locals: {} };
  res.status = function (code) {
    res.statusCode = code;
    return res;
  };
  res.set = function (name, value) {
    res.headers[String(name).toLowerCase()] = value;
    return res;
  };
  res.type = function (value) {
    return res.set('content-type', value);
  };
  res.done = new Promise(function (resolve) {
    res.send = function (body) {
      resolve({ status: res.statusCode, headers: res.headers,
                body: String(body), code: errorCodes.codeOf(res) });
      return res;
    };
  });
  return res;
}

function values(value) {
  return (Array.isArray(value) ? value : [value]).map(String);
}

// The foreign federation: `int` beneath the default realm with `leaf`, `rp`
// and one that answers nobody beneath it, and `stray`, whom nobody vouches
// for.
function web(stsCrypto, anchorId) {
  const nowS = Math.floor(START / 1000);
  const id = {};
  const keys = {};
  ['int', 'leaf', 'rp', 'stray', 'gone', 'rpkey'].forEach(function (name) {
    id[name] = 'https://' + name + '.test';
    keys[name] = parts.entityKey(stsCrypto, name === 'rpkey' ? 'ES256' : '');
  });
  const docs = {};
  const put = function (url, type, body, more) {
    docs[url] = Object.assign({ ok: true, status: 200, body: body,
                                contentType: type, why: '' }, more);
  };
  const statement = function (url, who, claims, header) {
    put(url, 'application/entity-statement+jwt',
        parts.forged(keys[who], header, claims));
  };
  const own = function (who, hints, metadata, more) {
    statement(id[who] + parts.WELL_KNOWN, who, Object.assign({
      iss: id[who], sub: id[who], iat: nowS - 10, exp: nowS + 90000,
      jwks: keys[who].jwks, authority_hints: hints, metadata: metadata },
      more));
  };
  own('int', [anchorId], { federation_entity: {
    federation_fetch_endpoint: id.int + '/fetch',
    federation_list_endpoint: id.int + '/list',
    organization_name: 'Intermediate', logo_uri: 'https://int.test/l.png' } });
  const rpMetadata = { redirect_uris: [id.rp + '/cb'],
    response_types: ['code'], grant_types: ['authorization_code'],
    client_name: 'Federated RP', 'client_name#de': 'RP',
    contacts: ['ops@rp.test'], jwks: { keys: [Object.assign(
      { alg: 'ES256', use: 'sig' }, keys.rpkey.jwk)] } };
  own('leaf', [id.int], { openid_relying_party: {
    client_name: 'Leaf', 'client_name#de': 'Blatt',
    logo_uri: 'https://leaf.test/logo.png',
    policy_uri: 'https://leaf.test/policy',
    redirect_uris: [id.leaf + '/cb'], jwks: keys.rpkey.jwks },
    openid_provider: { issuer: id.leaf,
      authorization_endpoint: id.leaf + '/authorize',
      token_endpoint: id.leaf + '/token',
      userinfo_endpoint: id.leaf + '/userinfo',
      client_registration_types_supported: ['automatic'],
      signed_jwks_uri: id.leaf + '/jwks' } });
  put(id.leaf + '/jwks', 'application/jwk-set+jwt',
      parts.forged(keys.leaf, { typ: 'jwk-set+jwt' },
                   { iss: id.leaf, sub: id.leaf, iat: nowS,
                     keys: keys.rpkey.jwks.keys }));
  own('rp', [id.int], { openid_relying_party: rpMetadata });
  own('stray', [id.gone], { openid_relying_party: rpMetadata });
  ['leaf', 'rp'].forEach(function (who) {
    statement(id.int + '/fetch?sub=' + encodeURIComponent(id[who]), 'int',
              { iss: id.int, sub: id[who], iat: nowS - 10,
                exp: nowS + 80000, jwks: keys[who].jwks });
  });
  put(id.int + '/list', 'application/json',
      JSON.stringify([id.leaf, id.rp, id.gone, 'http://x', 1]));
  return { id: id, keys: keys, docs: docs, rpMetadata: rpMetadata };
}

async function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const config = at('common/config');
  const realms = at('common/realms');
  const stsCrypto = at('common/crypto');
  const errorCodes = at('common/error_codes');
  const credentials = at('common/credentials');
  const helpers = at('common/helpers');
  at('ldap/ldap_server');
  const oauth2 = at('oauth-oidc/oauth2');
  const oidfed = at('oidfed/oidfed');
  const store = at('oidfed/oidfed_store');
  const registration = at('oidfed/oidfed_registration');
  const relying = at('oidfed/oidfed_rp');
  const collection = at('oidfed/entity_collection');
  const verifier = at('oid4vc/vc_verifier');
  const http = at('federation/federation_http');
  const audit = at('common/audit');
  const secrets = at('cluster/cluster_secrets');
  const keyOf = Object.keys(config.SETTINGS[0] || {}).indexOf('key') >= 0
    ? config.SETTINGS.map(function (row) {
      return row.key;
    }) : Object.keys(config.SETTINGS);
  const watched = keyOf.filter(function (key) {
    return key.indexOf('oidfed.') === 0;
  });

  global.Date = SteppedDate;
  try {
    config.setOverride('oidfed.signingAlg', 'EdDSA');
    config.setOverride('oidfed.collectionCacheS', 0);
    realms.create({ id: 'acme', name: 'Acme' });
    now += 2000;
    realms.create({ id: 'beta', name: 'Beta' });
    now += 2000;

    const within = function (realm, act) {
      return realms.run(realms.get(realm), act);
    };
    const ids = {};
    REALMS.forEach(function (realm) {
      ids[realm] = within(realm, function () {
        return oidfed.entityId(request());
      });
    });
    const foreign = web(stsCrypto, ids.default);
    let dialled = [];
    http.fetchPublished = async function (url) {
      dialled.push(url);
      return foreign.docs[url] || { ok: false, status: 0, body: '',
                                    contentType: '',
                                    why: 'nobody answers' };
    };
    let told = [];
    audit.record = function (row) {
      told.push({ category: row.category, action: row.action,
                  actor: row.actor, target: row.target,
                  outcome: row.outcome, errorCode: row.errorCode || '',
                  summary: row.summary });
    };
    const registered = [];
    let refusal = null;
    oauth2.registerFederatedClient = async function (req, clientId, doc,
                                                     federation, options) {
      registered.push(clone({ clientId: clientId, doc: doc,
                              federation: federation,
                              secret: !!(options && options.secret) }));
      return refusal || { ok: true, record: Object.assign(
        { client_id: clientId, client_id_issued_at: 1, nothing: null },
        doc) };
    };

    const documents = {};
    for (const realm of REALMS) {
      documents[realm] = await within(realm, async function () {
        await verifier.prepareRequestSigner();
        const out = clone(oauth2.federationMetadata(request()));
        const rp = relying.relyingPartyMetadata(request());
        if (rp) {
          out.openid_relying_party = rp;
        }
        out.openid_credential_verifier =
          clone(verifier.federationVerifierMetadata(request()));
        helpers.withoutPqSigningAlgs(out);
        stsCrypto.signaturePolicy.narrowAcceptedLists(out,
          ['id_token_signing_alg_values_supported',
           'userinfo_signing_alg_values_supported',
           'introspection_signing_alg_values_supported',
           'authorization_signing_alg_values_supported']);
        return out;
      });
    }

    const states = [];
    const seen = {};
    const state = function () {
      const registers = {};
      const settings = {};
      REALMS.forEach(function (realm) {
        if (!realms.get(realm)) {
          return;
        }
        within(realm, function () {
          registers[realm] = (credentials.oidfedStore('listOidfedEntries',
                                                      []) || [])
            .map(function (one) {
              const held = {};
              const a = one.attributes || {};
              Object.keys(a).forEach(function (name) {
                held[name.toLowerCase()] = values(a[name]);
              });
              return { cn: (/^cn=([^,]+),/i.exec(String(one.dn)) || [])[1],
                       created: store.timeOf(held.createtimestamp),
                       updated: store.timeOf(held.modifytimestamp),
                       values: held };
            });
          settings[realm] = {};
          watched.forEach(function (key) {
            settings[realm][key] = config.value(key);
          });
        });
      });
      const whole = { registers: registers, settings: settings,
                      realms: realms.list().map(function (realm) {
                        return { id: String(realm.id),
                                 created: Number(new RealDate(
                                   realm.createdAt || 0)) };
                      }) };
      const text = JSON.stringify(whole);
      if (seen[text] === undefined) {
        seen[text] = states.length;
        states.push(clone(whole));
      }
      return seen[text];
    };

    const steps = [];
    const step = async function (kind, realm, asked, run) {
      told = [];
      dialled = [];
      registered.length = 0;
      const generation = within(realm, function () {
        return oidfed.instance().generation();
      });
      const before = state();
      const out = await within(realm, run);
      steps.push(clone({ kind: kind, realm: realm, now: now, asked: asked,
        before: before, out: out, code: errorCodes.codeOf(out),
        after: state(), audit: told, dialled: dialled,
        registered: registered,
        forgot: generation !== within(realm, function () {
          return oidfed.instance().generation();
        }) }));
      now += 1000;
      return out;
    };
    const act = function (realm, body) {
      return step('act', realm, body, function () {
        return oidfed.act(body, { req: request(), via: 'console',
                                  actor: 'admin' });
      });
    };
    const routes = {};
    const route = function (method) {
      return function (where, handler) {
        routes[method + ' ' + where] = handler;
      };
    };
    oidfed.instance().registerRoutes({ get: route('GET'),
                                       post: route('POST') });
    const ask = function (realm, where, query, more) {
      const m = more || {};
      const asked = { method: m.method || 'GET', path: where,
                      query: query || {}, body: m.body || '',
                      contentType: m.contentType || '' };
      return step('ask', realm, asked, function () {
        const res = response(errorCodes);
        const headers = { host: HOST };
        if (asked.contentType) {
          headers['content-type'] = asked.contentType;
        }
        const req = request({ query: asked.query, body: asked.body,
                              method: asked.method, headers: headers });
        res.req = req;
        routes[asked.method + ' ' + where](req, res);
        return res.done;
      });
    };
    const FORM = 'application/x-www-form-urlencoded';
    const post = function (realm, where, body, type) {
      return ask(realm, where, {}, { method: 'POST', body: body,
                                     contentType: type || FORM });
    };
    const view = function (realm) {
      return step('view', realm, {}, function () {
        return oidfed.view(request());
      });
    };
    // Every question there is, of a realm in whatever state it is in.
    const battery = async function (realm) {
      const every = Object.keys(ids).map(function (name) {
        return ids[name];
      }).concat([foreign.id.int, foreign.id.leaf]);
      await ask(realm, '/.well-known/openid-federation');
      for (const sub of every.concat(['', 'x'])) {
        await ask(realm, '/oidfed/fetch', sub ? { sub: sub } : {});
        await ask(realm, '/oidfed/subordinate-events',
                  sub ? { sub: sub } : {});
      }
      for (const query of [{}, { entity_type: 'openid_provider' },
        { entity_type: ['openid_provider', 'federation_entity'] },
        { entity_type: 'openid_relying_party' }, { entity_type: 'none' },
        { intermediate: 'true' }, { intermediate: 'false' },
        { intermediate: 'x' }, { trust_marked: 'true' },
        { trust_marked: 'false' }, { trust_marked: '' },
        { trust_mark_type: MARK }, { trust_mark_type: 'none' }]) {
        await ask(realm, '/oidfed/list', query);
        await ask(realm, '/oidfed/extended-list', query);
      }
      const now0 = String(Math.floor(START / 1000) + 4);
      const wide = [{ limit: '1' }, { limit: '0' }, { limit: 'x' },
        { limit: '100000' }, { from_entity_id: ids.beta },
        { from: 'nonsense' }, { claims: 'jwks' }, { claims: ['jwks', 'x'] },
        { claims: 'subordinate_statement' }, { claims: 'trust_marks' },
        { claims: 'metadata,jwks' }, { claims: ['metadata', 'constraints'] },
        { claims: 'authority_hints' }, { audit_timestamps: 'true' },
        { audit_timestamps: 'false' }, { audit_timestamps: 'x' },
        { updated_after: now0 }, { updated_before: now0 },
        { registered_after: now0 }, { updated_after: 'x' },
        { updated_after: now0, audit_timestamps: 'true' }];
      for (const query of wide) {
        const got = await ask(realm, '/oidfed/extended-list', query);
        const next = got.status === 200
          ? JSON.parse(got.body).next_entity_id || JSON.parse(got.body).next
          : null;
        if (next) {
          await ask(realm, '/oidfed/extended-list',
                    { limit: '1', from: next, from_entity_id: next });
        }
      }
      for (const query of [{}, { trust_anchor: ids[realm] },
        { trust_anchor: 'https://elsewhere.test' },
        { entity_type: 'openid_provider' },
        { entity_type: ['openid_relying_party', 'federation_entity'] },
        { trust_mark_type: MARK }, { query: 'leaf' }, { query: 'ACME' },
        { entity_claims: 'entity_types' },
        { entity_claims: ['entity_types', 'ui_infos'] },
        { entity_claims: 'trust_marks' }, { entity_claims: 'secret' },
        { ui_claims: 'display_name' }, { ui_claims: ['logo_uri'] },
        { ui_claims: 'color' }, { limit: '1' }, { limit: 'x' },
        { from: 'nonsense' }]) {
        const got = await ask(realm, '/oidfed/collection', query);
        const next = got.status === 200 ? JSON.parse(got.body).next : null;
        if (next) {
          await ask(realm, '/oidfed/collection', { limit: '1', from: next });
        }
      }
      await post(realm, '/oidfed/collection',
                 'entity_type=openid_provider&limit=1');
      await ask(realm, '/oidfed/historical-keys');
      for (const query of [{}, { sub: ids.acme }, { trust_mark_type: MARK },
        { trust_mark_type: MARK, sub: ids.acme },
        { trust_mark_type: MARK, sub: foreign.id.int },
        { trust_mark_type: 'none', sub: ids.acme }]) {
        await ask(realm, '/oidfed/trust-mark', query);
        await ask(realm, '/oidfed/trust-mark-list', query);
      }
      for (const query of [{}, { sub: ids.acme },
        { trust_anchor: ids.default }, { sub: 'x', trust_anchor: ids.default },
        { sub: ids.acme, trust_anchor: ids.default },
        { sub: ids.acme, trust_anchor: ids.default,
          entity_type: 'openid_provider' },
        { sub: ids.beta, trust_anchor: [ids.beta, ids.default] },
        { sub: foreign.id.leaf, trust_anchor: ids.default },
        { sub: ids.acme, trust_anchor: 'https://elsewhere.test' }]) {
        await ask(realm, '/oidfed/resolve', query);
      }
      await view(realm);
    };

    // -- The realms as they are created ------------------------------------
    for (const realm of REALMS) {
      await ask(realm, '/.well-known/openid-federation');
    }
    await battery('default');
    await battery('acme');

    // -- The subordinates and the anchors ----------------------------------
    const jwksOf = function (name) {
      return JSON.stringify(foreign.keys[name].jwks);
    };
    const add = function (more) {
      return Object.assign({ action: 'add-subordinate',
                             entityId: foreign.id.int,
                             jwks: jwksOf('int') }, more);
    };
    for (const body of [
      {}, { action: 'x' }, add({ entityId: 'http://x' }), add({ jwks: '{' }),
      add({ jwks: '{}' }), add({ jwks: '' }), add({ entityId: ids.default }),
      add({ metadata: '[]' }), add({ metadata: '{"a":{"b":null}}' }),
      add({ metadataPolicy: '{"a":{"b":{"value":1,"add":[1]}}}' }),
      add({ metadataPolicyCrit: 'value' }),
      add({ constraints: '{"max_path_length":-1}' }),
      add({ informationUri: 'javascript:x' }),
      add({ entityId: foreign.id.gone, fetchJwks: true, jwks: '' }),
      add({ intermediate: 'true', entityTypes: 'federation_entity',
            eventDescription: 'onboarded',
            informationUri: 'https://sts.test/policy' }),
      add({ intermediate: 'on', entityTypes: ['federation_entity'] }),
      add({ jwks: jwksOf('leaf'), intermediate: true,
            metadata: '{"federation_entity":{"organization_name":"I"}}',
            metadataPolicy: '{"openid_relying_party":{"contacts":' +
                            '{"add":["ops@ta.test"]}}}',
            metadataPolicyCrit: 'odd, other',
            constraints: '{"max_path_length":1}' }),
      add({ fetchJwks: 'on', jwks: '' }),
      { action: 'add-trust-anchor', entityId: foreign.id.stray,
        jwks: jwksOf('stray') },
      { action: 'add-trust-anchor', entityId: foreign.id.stray,
        fetchJwks: true },
      { action: 'add-trust-anchor', entityId: 'x', jwks: jwksOf('stray') },
      { action: 'remove-trust-anchor', entityId: 'https://no.test' },
      { action: 'remove-subordinate', entityId: 'https://no.test' },
      { action: 'suspend-subordinate', entityId: 'https://no.test' },
      { action: 'reinstate-subordinate', entityId: ids.beta },
      { action: 'suspend-subordinate', entityId: ids.beta,
        reason: ' under review ', informationUri: 'https://sts.test/r' },
      { action: 'suspend-subordinate', entityId: ids.beta }
    ]) {
      await act('default', body);
    }
    await battery('default');

    // -- The Trust Marks ---------------------------------------------------
    const markType = function (more) {
      return Object.assign({ action: 'add-mark-type', type: MARK }, more);
    };
    for (const body of [
      markType({ type: 'x' }), markType({ lifetimeS: '59' }),
      markType({ lifetimeS: 'x' }), markType({ delegation: 'x' }),
      markType({ lifetimeS: '3600', logoUri: 'https://m.test/l.png',
                 ref: 'https://m.test/ref' }),
      { action: 'issue-trust-mark', type: 'https://no.test',
        sub: ids.acme },
      { action: 'issue-trust-mark', type: MARK, sub: 'x' },
      { action: 'set-mark-policy', type: '' },
      { action: 'set-mark-policy', type: MARK, issuers: 'x' },
      { action: 'set-mark-policy', type: MARK, ownerSub: 'x' },
      { action: 'set-mark-policy', type: MARK,
        issuers: ids.default + ' ' + foreign.id.int },
      { action: 'set-mark-policy', type: 'https://marks.test/owned',
        ownerSub: foreign.id.stray, ownerJwks: jwksOf('stray') }
    ]) {
      await act('default', body);
    }
    const issued = await act('default', { action: 'issue-trust-mark',
                                          type: MARK, sub: ids.acme });
    const other = await act('default', { action: 'issue-trust-mark',
                                         type: MARK, sub: foreign.id.int });
    for (const mark of [issued.trustMark, other.trustMark, '', 'x',
                        issued.trustMark + 'A']) {
      await post('default', '/oidfed/trust-mark-status',
                 'trust_mark=' + encodeURIComponent(mark));
    }
    await battery('default');
    await battery('acme');
    await act('default', { action: 'resolve', sub: ids.acme,
                           trustAnchor: ids.default });
    await act('default', { action: 'resolve', sub: foreign.id.leaf });
    await act('default', { action: 'resolve', sub: foreign.id.stray });
    await act('default', { action: 'resolve', sub: foreign.id.gone });
    await act('default', { action: 'resolve', sub: 'x' });
    await ask('default', '/oidfed/resolve',
              { sub: foreign.id.leaf, trust_anchor: ids.default });
    await act('default', { action: 'crawl-collection' });
    await battery('default');
    for (const body of [
      { action: 'revoke-trust-mark', id: 'x' },
      { action: 'revoke-trust-mark', id: issued.id, reason: 'left' },
      { action: 'revoke-trust-mark', id: other.id }
    ]) {
      await act('default', body);
    }
    await post('default', '/oidfed/trust-mark-status',
               'trust_mark=' + encodeURIComponent(issued.trustMark));
    for (const jwt of ['x', other.trustMark, issued.trustMark]) {
      await act('acme', { action: 'add-held-mark', trustMark: jwt });
    }
    await act('acme', { action: 'remove-held-mark', id: 'x' });
    const held = within('acme', function () {
      return oidfed.instance().heldMarks()[0];
    });
    await act('acme', { action: 'remove-held-mark', id: held.id });

    // -- A relying party registers -----------------------------------------
    const nowS = function () {
      return Math.floor(now / 1000);
    };
    const rp = foreign.id.rp;
    const chain = [foreign.docs[rp + parts.WELL_KNOWN].body,
      foreign.docs[foreign.id.int + '/fetch?sub=' +
                   encodeURIComponent(rp)].body];
    const above = await ask('default', '/oidfed/fetch',
                            { sub: foreign.id.int });
    const top = await ask('default', '/.well-known/openid-federation');
    chain.push(above.body, top.body);
    const proof = function (claims, header, key) {
      return parts.forged(key || foreign.keys.rpkey, Object.assign(
        { typ: 'oauth-authz-req+jwt' }, header), Object.assign({
          iss: rp, client_id: rp, aud: ids.acme, jti: 'j' + now,
          iat: nowS(), exp: nowS() + 300, response_type: 'code' }, claims));
    };
    const automatic = function (how, clientId) {
      const id = clientId || rp;
      return step('automatic', 'acme', { clientId: id, proof: how },
        async function () {
          return { wanted: registration.wants(request(), id),
                   got: await registration.automatic(request(), id, how) };
        });
    };
    await automatic({});
    await automatic({ request: proof() });
    await automatic({ request: proof({}, { trust_chain: chain }) });
    await automatic({ request: proof({}, { trust_chain: chain.slice(1) }) });
    await automatic({ request: proof({}, { trust_chain: ['x'] }) });
    await automatic({ request: proof({ aud: [ids.acme] }) });
    await automatic({ request: 'x' });
    for (const claims of [{ aud: ids.default }, { aud: [ids.acme, rp] },
      { iss: 'x' }, { client_id: 'x' }, { sub: rp }, { jti: undefined },
      { jti: '' }, { exp: undefined }, { exp: nowS() - 100 }]) {
      await automatic({ request: proof(claims) });
    }
    await automatic({ request: proof({}, { alg: 'HS256' }) });
    await automatic({ request: proof({}, { kid: 'x' }) });
    await automatic({ request: proof({}, { kid: undefined }) });
    await automatic({ request: proof({}, { kid: undefined },
                                     foreign.keys.rp) });
    await automatic({ clientAssertion: proof({ sub: rp,
                                               client_id: undefined }) });
    await automatic({ clientAssertion: proof() });
    await automatic({ request: proof({ iss: foreign.id.gone,
                                       client_id: foreign.id.gone }) },
                    foreign.id.gone);
    await automatic({ request: proof({ iss: foreign.id.int,
                                       client_id: foreign.id.int }) },
                    foreign.id.int);
    refusal = { ok: false, code: 'STS-REG-0070',
                error: 'invalid_redirect_uri', description: 'refused here' };
    await automatic({ request: proof() });
    refusal = null;

    const EC = 'application/entity-statement+jwt';
    const TC = 'application/trust-chain+json';
    const configured = function (claims, metadata, header) {
      return parts.forged(foreign.keys.rp, header, Object.assign({
        iss: rp, sub: rp, iat: nowS() - 1, exp: nowS() + 3600,
        aud: ids.acme, jwks: foreign.keys.rp.jwks,
        authority_hints: [foreign.id.int], metadata: {
          openid_relying_party: Object.assign({}, foreign.rpMetadata,
                                              metadata) } }, claims));
    };
    const register = function (body, type) {
      return post('acme', '/oidfed/register', body, type || EC);
    };
    await register(configured());
    await register(configured(), EC + '; charset=utf-8');
    await register(configured(), 'application/json');
    await register(configured({ aud: ids.default }));
    await register(configured({ aud: undefined }));
    await register(configured({ authority_hints: undefined }));
    await register(configured({ metadata: { openid_provider: {} } }));
    await register(configured({ sub: ids.acme }));
    await register(configured({ exp: nowS() - 100 }));
    await register('x');
    await register('');
    await register('{', TC);
    await register('[]', TC);
    await register('[1]', TC);
    await register(JSON.stringify([configured()].concat(chain.slice(1))),
                   TC);
    await register(JSON.stringify(chain), TC);
    await register(configured({}, {}, { trust_chain: chain }));
    await register(configured({}, {}, { peer_trust_chain: chain }));
    for (const method of ['client_secret_basic', 'private_key_jwt', 'none',
                          'tls_client_auth']) {
      await register(configured({},
                                { token_endpoint_auth_method: method }));
    }
    await register(configured({}, { jwks: undefined }));
    await register(configured({}, { jwks: undefined,
                                    jwks_uri: 'https://rp.test/jwks' }));
    await register(configured({}, { jwks: undefined,
                                    signed_jwks_uri: 'https://rp.test/s' }));
    await register(configured({}, { jwks: { keys: [] } }));
    refusal = { ok: false, code: 'STS-REG-0070',
                error: 'invalid_client_metadata',
                description: 'refused here' };
    await register(configured());
    refusal = null;
    config.setOverride('oidfed.clientRegistrationTypes', 'automatic');
    await register(configured());
    config.setOverride('oidfed.clientRegistrationTypes', 'explicit');
    await automatic({ request: proof() });
    config.clearOverride('oidfed.clientRegistrationTypes');

    // -- The keys, and what is taken away ----------------------------------
    await act('default', { action: 'revoke-key', kid: 'x' });
    await act('default', { action: 'rotate-key', emergency: true });
    for (const body of [
      { action: 'remove-mark-type', type: 'x' },
      { action: 'remove-mark-type', type: MARK },
      { action: 'remove-mark-policy', type: MARK },
      { action: 'reinstate-subordinate', entityId: ids.beta },
      { action: 'suspend-subordinate', entityId: foreign.id.int,
        reason: 'r' },
      { action: 'remove-subordinate', entityId: foreign.id.int,
        informationUri: 'x' },
      { action: 'remove-subordinate', entityId: foreign.id.int,
        reason: 'no longer operated' },
      { action: 'remove-trust-anchor', entityId: foreign.id.stray }
    ]) {
      await act('default', body);
    }
    now += 3600000;
    await battery('default');
    config.setOverride('oidfed.realmsAreSubordinates', 'false');
    config.setOverride('oidfed.organizationName', 'The Anchor');
    config.setOverride('oidfed.contacts', 'a@sts.test,b@sts.test');
    config.setOverride('oidfed.authorityHints', foreign.id.int);
    await battery('default');
    await battery('acme');

    return {
      ids: ids, foreign: foreign.id, web: foreign.docs,
      documents: documents, states: states, steps: steps,
      secrets: secrets.texts('oidfed-page'), jobs: collection.CRAWL_JOB,
      parties: await parties(relying, foreign, oidfed, http),
      nonce: nodeCrypto.randomBytes(8).toString('hex')
    };
  } finally {
    global.Date = RealDate;
  }
}

// This service as a relying party: which relationships are the federation's,
// the metadata, and an OP's resolved metadata read into a relationship.
async function parties(relying, foreign, oidfed, http) {
  const OURS = 'https://ours.test';
  const OP = foreign.id.leaf;
  const rel = function (more) {
    return Object.assign({ fedId: 'one', fedRole: 'service-provider',
                           fedProtocol: 'oidc', fedPeer: OP,
                           fedTrustAnchor: OURS, fedScope: 'openid email',
                           fedClientSecret: 's' }, more);
  };
  const op = { issuer: OP, authorization_endpoint: OP + '/a',
               token_endpoint: OP + '/t', userinfo_endpoint: OP + '/u',
               client_registration_types_supported: ['automatic'],
               jwks: foreign.keys.rpkey.jwks };
  const over = function (metadata) {
    const deps = Object.assign({}, relying.OidfedRp.defaultDeps(), {
      signJwtAsAsync: async function (payload) {
        return JSON.stringify(payload);
      },
      baseUrlOf: function () {
        return OURS;
      },
      signingKeys: function () {
        return [{ alg: 'ES256', publicJwk: { kty: 'EC', crv: 'P-256',
                                             x: 'x', y: 'y', kid: 'k1' } }];
      },
      publishedKidFor: function (kid) {
        return kid;
      },
      fedHttp: function () {
        return http;
      },
      oidfed: function () {
        return {
          resolve: async function () {
            return metadata === null
              ? { ok: false, why: 'nothing' }
              : { ok: true, resolved: { metadata: metadata, chain:
                  [{ jwks: foreign.keys.leaf.jwks }] } };
          },
          entityId: function () {
            return OURS;
          }
        };
      }
    });
    return new relying.OidfedRp(deps);
  };
  const effective = [];
  const without = function (names) {
    const out = Object.assign({}, op);
    names.forEach(function (name) {
      delete out[name];
    });
    return out;
  };
  for (const metadata of [null, {}, { openid_provider: op },
    { openid_provider: without(['issuer']) },
    { openid_provider: Object.assign({}, op, { issuer: null }) },
    { openid_provider: Object.assign({}, op, { issuer: 'https://x.test' }) },
    { openid_provider: Object.assign({}, op, { token_endpoint: 'x' }) },
    { openid_provider: without(['authorization_endpoint']) },
    { openid_provider: without(['client_registration_types_supported']) },
    { openid_provider: without(['jwks']) },
    { openid_provider: Object.assign(without(['jwks']),
                                     { jwks_uri: OP + '/j' }) },
    { openid_provider: Object.assign(without(['jwks']),
                                     { signed_jwks_uri: OP + '/jwks' }) },
    { openid_provider: Object.assign(without(['jwks']),
                                     { signed_jwks_uri: OP + '/none' }) }]) {
    const rp = over(metadata);
    const got = clone(await rp.effectiveRecord(request(), rel()));
    const one = { metadata: metadata, out: got };
    if (got.ok) {
      const params = new URLSearchParams({ client_id: OURS,
        response_type: 'code', scope: 'openid', state: 'a b' });
      one.url = await rp.authorizationRequestUrl(got.record, params);
      one.assertion = JSON.parse(await rp.clientAssertion(got.record));
    }
    effective.push(one);
  }
  const lists = [[], [rel()], [rel({ fedId: 'a', fedScope: 'openid phone' }),
    rel({ fedId: 'b', fedScope: '' }), rel({ fedScope: ' x  openid ' })]]
    .map(function (records) {
      const rp = over(null);
      rp.deps.federation = function () {
        return { list: function () {
          return records;
        }, isEnabled: function () {
          return true;
        } };
      };
      rp.deps.federationSp = function () {
        return { acsUrl: function (base, r) {
          return base + '/federation/acs/' + r.fedId;
        } };
      };
      return { records: records, base: OURS, jwk: rp.publicJwk(),
               out: rp.relyingPartyMetadata(request()) };
    });
  const which = [null, {}, rel(), rel({ fedRole: 'identity-provider' }),
                 rel({ fedProtocol: 'saml2' }), rel({ fedTrustAnchor: ' ' }),
                 rel({ fedTrustAnchor: undefined })].map(function (record) {
    return { record: record, federated: over(null).isFederated(record) };
  });
  return clone({ ours: OURS, now: now, relationship: rel(),
                 keys: foreign.keys.leaf.jwks, effective: effective,
                 lists: lists, which: which });
}

module.exports = { build: build };
