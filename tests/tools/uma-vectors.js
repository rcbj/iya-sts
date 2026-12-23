// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: uma-vectors.js
//
// ---------------------------------------------------------------------------
// USER-MANAGED ACCESS WITHOUT A SOCKET (#444, `sts-uma`): how a resource
// description and a permission request are read, which claims are gathered,
// what a client's own scope adds to a ticket, the share a form asks for, and
// the document a resource owner's shares are written as — as `uma/uma.ts`,
// `uma/uma_grant.ts`, `uma/uma_claims.ts` and `uma/uma_owner_policy.ts`
// answer them. Written by `tests/tools/crypto-vectors.js` as `uma-node.json`
// (`STS_ONLY=uma`); read by `rust/crates/sts-uma/tests/uma_vectors.rs`.
//
// THE MODULES ARE THE REAL ONES. The store, the clock, the random ids and
// the directory a share is resolved against are this file's own, and are
// recorded beside the answers. Every person and resource is invented here.
//
// It needs the compiled tree: run it in the tests image.
// ---------------------------------------------------------------------------

const path = require('path');

const NOW = Date.parse('2026-12-23T12:00:00Z');
const OWNER = 'urn:uuid:11111111-1111-4111-8111-111111111111';
const PEOPLE = { olive: OWNER,
                 bob: 'urn:uuid:22222222-2222-4222-8222-222222222222' };
const GROUPS = { family: 'cn=family,ou=groups,dc=example,dc=com',
                 'smith & co': 'cn=smith & co,ou=groups,dc=example,dc=com' };
const RESOURCES = {
  photo: { _id: 'photo', owner: OWNER,
           resource_scopes: ['view', 'print', 'https://a.example/s?x=1&y=2'] },
  album: { _id: 'album', owner: OWNER, resource_scopes: ['view', 'add'] },
  other: { _id: 'other', owner: PEOPLE.bob, resource_scopes: ['view'] }
};

function clone(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

function descriptions() {
  const scopes = { resource_scopes: ['view'] };
  const withed = function (extra) {
    return Object.assign({}, scopes, extra);
  };
  const long = function (n) {
    return new Array(n + 1).join('x');
  };
  const many = function (n) {
    return Array.from({ length: n }, function (_, i) {
      return 's' + i;
    });
  };
  return [null, 'text', 7, [], [scopes], {}, scopes,
    { resource_scopes: [] }, { resource_scopes: 'view' },
    { resource_scopes: ['view', 'view', 'print'] },
    { resource_scopes: ['view', 7] }, { resource_scopes: [''] },
    { resource_scopes: ['two words'] }, { resource_scopes: ['caf\u00e9'] },
    { resource_scopes: ['https://a.example/s?x=1'] },
    { resource_scopes: [long(256)] }, { resource_scopes: [long(257)] },
    { resource_scopes: [long(2048)] }, { resource_scopes: [long(2049)] },
    { resource_scopes: ['a"b'] }, { resource_scopes: ['a\\b'] },
    { resource_scopes: many(50) }, { resource_scopes: many(51) },
    withed({ name: 'A photo', type: 'https://a.example/photo',
             description: 'One\nof many', icon_uri: 'https://a.example/i' }),
    withed({ name: '' }), withed({ name: null }), withed({ name: 7 }),
    withed({ name: long(256) }), withed({ name: long(257) }),
    withed({ name: long(5000) }), withed({ name: 'bell\u0007' }),
    withed({ name: '\ud83d\ude00' }), withed({ description: long(4096) }),
    withed({ description: long(4097) }), withed({ type: ' ' }),
    withed({ icon_uri: 'http://a.example/i' }),
    withed({ icon_uri: 'https://u:p@a.example/i' }),
    withed({ icon_uri: 'https://u@a.example/i' }),
    withed({ icon_uri: 'nothing' }), withed({ icon_uri: 'https://' }),
    withed({ _id: 'mine', owner: 'x', unknown: true })];
}

function permissionRequests() {
  const one = function (id, scopes) {
    return { resource_id: id, resource_scopes: scopes };
  };
  const full = [];
  for (let i = 0; i < 101; i += 1) {
    full.push(one('photo', ['view']));
  }
  return [null, [], {}, 'photo', [null], one('photo', ['view']),
    [one('photo', ['view'])], one('photo', []), one('', ['view']),
    one(7, ['view']), one('photo', 'view'), one('photo', ['view', 7]),
    one('photo', ['']), one('none', ['view']), one('other', ['view']),
    one('photo', ['erase']), one('photo', ['view', 'view']),
    [one('photo', ['view']), one('album', ['add', 'view']),
     one('photo', ['print', 'view'])],
    [one('photo', ['view']), one('none', ['view'])],
    [one('photo', ['view']), []], full.slice(0, 20), full.slice(0, 21),
    full.slice(0, 100), full];
}

function tokens() {
  return [null, {},
    { iss: 'i', sub: 's', aud: 'a', exp: 1, iat: 1, nbf: 1, jti: 'j',
      nonce: 'n', acr: 'a', amr: ['pwd'], azp: 'z', auth_time: 1,
      at_hash: 'h', c_hash: 'h', s_hash: 'h', sid: 's', cnf: {}, typ: 't',
      email: 'bob@a.example' },
    { email: 'a', email_verified: true, age: 7, height: 1.5, vip: false,
      nothing: null, nested: { a: 1 }, groups: ['a', 2, true, null, {}],
      empty: [], hollow: [null], text: '' },
    { 'bad name': 'x', 'https://a.example/claim': 'x', 'urn:x:y': 'z',
      'a.b-c_d': 'x', '': 'x' }];
}

function clientScopes() {
  const held = [{ resource_id: 'photo', resource_scopes: ['view'] },
                { resource_id: 'album', resource_scopes: ['view'] }];
  return ['', 'view', 'print', 'print  add', 'print print', 'erase',
          'print erase', ' add ', 'print\tadd'].map(function (scope) {
    return { held: held, scope: scope };
  });
}

// A day no month has is not here: Node rolls it into the next month, and the
// crate refuses it.
function forms() {
  const base = { resource: 'photo', scopes: ['view'],
                 recipientKind: 'person', recipient: 'bob' };
  const f = function (extra) {
    return Object.assign({}, base, extra);
  };
  const claim = function (extra) {
    return f(Object.assign({ recipientKind: 'claim', claim: 'email',
                             recipient: 'bob@a.example' }, extra));
  };
  return [null, {}, base, f({ resource: 'none' }), f({ resource: 'other' }),
    f({ scopes: [] }), f({ scopes: 'view' }), f({ scopes: ['erase'] }),
    f({ scopes: ['print', 'view', 'view'] }), f({ scopes: ['view', ''] }),
    f({ recipientKind: '' }), f({ recipientKind: 'everybody' }),
    f({ recipient: '' }), f({ recipient: ' bob ' }), f({ recipient: 'zed' }),
    f({ recipient: 'olive' }),
    f({ recipientKind: 'group', recipient: 'family' }),
    f({ recipientKind: 'group', recipient: 'smith & co' }),
    f({ recipientKind: 'group', recipient: 'none' }),
    f({ recipientKind: 'group', recipient: '' }),
    f({ recipientKind: 'realm', recipient: 'ignored' }),
    claim({}), claim({ claim: 'two words' }), claim({ claim: '' }),
    claim({ recipient: '' }), claim({ recipient: 'a\u0007' }),
    claim({ recipient: '<b> & "c"' }), claim({ recipient: 'caf\u00e9' }),
    f({ expires: '2027-01-31' }), f({ expires: '2026-12-23' }),
    f({ expires: '2026-12-22' }), f({ expires: '2027-01-31T10:00:00Z' }),
    f({ expires: '2027-01-31T10:00:00.123Z' }),
    f({ expires: '2027-01-31T10:00:00+02:00' }), f({ expires: 'soon' }),
    f({ expires: '' }),
    f({ acr: 'urn:x:strong' }), f({ acr: 'two words' }), f({ acr: ' 1 ' }),
    f({ askMe: true }), f({ askMe: 'on' }), f({ askMe: 'yes' }),
    f({ askMe: 'no' }), f({ askMe: 'false' }), f({ askMe: false }),
    f({ scopes: RESOURCES.photo.resource_scopes, acr: '1', askMe: '1',
        expires: '2027-01-31', recipientKind: 'realm' })];
}

function build(ROOT) {
  const uma = require(path.join(ROOT, 'uma', 'uma'));
  const grant = require(path.join(ROOT, 'uma', 'uma_grant'));
  const claims = require(path.join(ROOT, 'uma', 'uma_claims'));
  const owners = require(path.join(ROOT, 'uma', 'uma_owner_policy'));
  const config = require(path.join(ROOT, 'common', 'config'));

  const resourceOf = function (id) {
    return RESOURCES[id] || null;
  };

  // The surface, reading over this file's resources.
  const surface = new uma.UmaSurface(uma.UmaSurface.defaultDeps());
  surface.ownResource = function (caller, id) {
    const row = resourceOf(id);
    return row && row.owner === caller.owner ? row : null;
  };
  const refused = function (read) {
    return { status: read.status, code: read.code, error: read.error,
             why: read.why };
  };

  // The owner's documents, over a store of one row for each owner.
  const held = {};
  let ids = 0;
  const policy = new owners.UmaOwnerPolicy(Object.assign(
    owners.UmaOwnerPolicy.defaultDeps(), {
      store: {
        resource: resourceOf,
        ownerPolicy: function (owner) {
          return held[owner] || null;
        },
        saveOwnerPolicy: function (owner, document, more) {
          held[owner] = { document: document, version: more.version,
                          rules: more.rules, updatedAt: 1 };
          return { ok: true, row: held[owner] };
        },
        rptsBy: function () {
          return [];
        },
        revokeRpts: function () {
          return 0;
        }
      },
      randomId: function () {
        ids += 1;
        return 'id' + ids;
      },
      now: function () {
        return NOW;
      },
      loadDirectory: function () {
        return {
          groupDnFor: function (name) {
            return GROUPS[name] || '';
          },
          locateEntry: function (dn) {
            return { stored: Boolean(dn) };
          },
          normalizeDn: function (dn) {
            return dn;
          }
        };
      },
      subjectForName: function (name) {
        return PEOPLE[name] || '';
      },
      nameForSubject: function (sub) {
        return Object.keys(PEOPLE).filter(function (name) {
          return PEOPLE[name] === sub;
        })[0] || '';
      }
    }));

  const out = {
    now: NOW, owner: OWNER, people: PEOPLE, groups: GROUPS,
    resources: RESOURCES,
    mostScopes: Number(config.value('uma.maxResourceScopes')),
    descriptions: descriptions().map(function (body) {
      const read = surface.readDescription(body);
      const kept = read.description || read.row || read.value;
      return { body: clone(body), read: clone(read),
               refusal: read.code ? refused(read) : null,
               described: kept ? clone(uma.UmaSurface.describe(
                 Object.assign({ _id: 'r1' }, kept))) : null };
    }),
    permissions: permissionRequests().map(function (body) {
      const read = surface.readPermissions(body, { owner: OWNER });
      return { body: clone(body),
               refusal: read.permissions ? null : refused(read),
               permissions: clone(read.permissions || null) };
    }),
    claims: tokens().map(function (token) {
      return { token: clone(token),
               claims: clone(claims.UmaClaims.claimsFrom(token)) };
    }),
    clientScopes: clientScopes().map(function (one) {
      const read = grant.UmaGrant.requested(one.held, one.scope, resourceOf);
      return { held: one.held, scope: one.scope,
               permissions: clone(read.permissions), stray: read.stray };
    }),
    shares: [], documents: []
  };

  const starting = policy.documentOf(OWNER);
  const xml = require(path.join(ROOT, 'xacml', 'xacml_xml'));
  out.starting = String(xml.writePolicy(starting.policy));

  forms().forEach(function (given) {
    delete held[OWNER];
    const before = ids;
    const read = policy.readShare(OWNER, given);
    const row = { given: clone(given), id: 'id' + (before + 1),
                  refusal: read.code ? { code: read.code, why: read.why }
                                     : null, spec: null };
    if (read.spec) {
      row.spec = clone(read.spec);
      row.description = owners.UmaOwnerPolicy.describe(read.spec);
      ids = before;
      const shared = policy.share(OWNER, given);
      if (!shared.ok) {
        throw new Error('a share that reads is refused: ' + shared.why);
      }
      row.document = held[OWNER].document;
      row.version = held[OWNER].version;
      row.rules = held[OWNER].rules;
      row.readBack = clone(policy.view(OWNER).shares);
    }
    out.shares.push(row);
  });

  // One document grown by every share that can be read, then an approval,
  // then one share withdrawn: the order of its rules and its versions.
  delete held[OWNER];
  const steps = [];
  const step = function (act, more) {
    steps.push(Object.assign({ act: act, document: held[OWNER].document,
                               version: held[OWNER].version,
                               rules: held[OWNER].rules }, more));
  };
  forms().forEach(function (given) {
    const id = 'id' + (ids + 1);
    if (policy.share(OWNER, given).ok) {
      step('share', { given: clone(given), id: id });
    }
  });
  const pending = { requestingParty: PEOPLE.bob, permissions: [
    { resource_id: 'photo', resource_scopes: ['view', 'print'] },
    { resource_id: 'album', resource_scopes: ['add'] }] };
  const until = '2027-01-01T00:00:00Z';
  const first = ids + 1;
  if (!policy.approve(OWNER, pending, until).ok) {
    throw new Error('the approval was not written');
  }
  step('approve', { pending: pending, until: until,
                    ids: ['id' + first, 'id' + (first + 1)] });
  const gone = steps[1].id;
  if (!policy.unshare(OWNER, gone).ok) {
    throw new Error('the share was not withdrawn');
  }
  step('unshare', { id: gone });
  out.documents = steps;
  return out;
}

module.exports = { build: build };
