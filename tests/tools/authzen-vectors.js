// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/authzen-vectors.js
//
// ---------------------------------------------------------------------------
// AUTHZEN'S READING OF A REQUEST, AS NODE DOES IT (#444, the `authzen`
// slice): the vectors `rust/crates/sts-authzen/tests/authzen_vectors.rs`
// reads, run by `crypto-vectors.js` (`authzen-node.json`).
//
//   reads      authzen_model.read(): every request of the model, whole and
//              with one member at a time taken away or made another type;
//   rows       authzen_catalogue.parse() over good and bad rows;
//   maps       authzen_map.read(): an evaluation under a catalogue;
//   contexts   the token-exchange binding's context, read and taken off;
//   plans      which tuple of a batch is which;
//   urls, batches, answers
//              the external PDP: what is dialled, what is asked, and what
//              an answer makes of the exchange;
//   requests   the access requests, `authzen-request-vectors.js`'s.
//
// What the XACML request of an evaluation holds is `xacml-vectors.js`'s. A
// builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');
const requestVectors = require('./authzen-request-vectors');

// The values a member is made in turn.
const ODD = [null, true, 7, 1.5, '', ' ', 'text', 'x'.repeat(3000), [],
             ['a'], [1], {}, { a: 1 }];

const EVALUATION = {
  subject: { type: 'user', id: 'alice@example.com',
             properties: { department: 'Sales', level: 3, ratio: 1.5,
                           active: true, groups: ['a', 'b'],
                           nested: { deep: { er: 'x' } } } },
  action: { name: 'can_read', properties: { method: 'GET' } },
  resource: { type: 'document', id: '123',
              properties: { owner: 'bob', tags: [] } },
  context: { application: 'app-1', time: '2026-01-01T00:00:00Z',
             supported_obligations: ['urn:x:one'],
             approval: { id: 'a-1' } }
};

const EVALUATIONS = Object.assign({}, EVALUATION, {
  evaluations: [{ resource: { type: 'document', id: '1' } },
                { action: { name: 'can_write' } }],
  options: { evaluations_semantic: 'deny_on_first_deny' }
});

const REQUESTS = {
  'evaluation': EVALUATION,
  'evaluations': EVALUATIONS,
  'search-subject': Object.assign({}, EVALUATION, {
    subject: { type: 'user' }, page: { token: 'abc', limit: 5 } }),
  'search-resource': Object.assign({}, EVALUATION, {
    resource: { type: 'document' }, page: { limit: 0 } }),
  'search-action': { subject: EVALUATION.subject,
                     resource: EVALUATION.resource, page: { token: '' } }
};

const ROWS = [
  { object: 'subject', property: 'department', attributeId: 'urn:x:dept' },
  { object: 'subject', property: 'level', attributeId: 'urn:x:level',
    dataType: 'integer' },
  { object: 'subject', property: 'ratio', attributeId: 'urn:x:ratio',
    dataType: 'double' },
  { object: 'subject', property: 'active', attributeId: 'urn:x:active',
    dataType: 'boolean', multiplicity: 'single' },
  { object: 'subject', property: 'groups', attributeId: 'urn:x:groups',
    multiplicity: 'bag', description: 'The groups.' },
  { object: 'subject', property: 'nested.deep.er', attributeId: 'urn:x:er',
    category: 'environment' },
  { object: 'action', property: 'method', attributeId: 'urn:x:method' },
  { object: 'resource', property: 'tags', attributeId: 'urn:x:tags',
    multiplicity: 'bag' },
  { object: 'context', property: 'time', attributeId: 'urn:x:time',
    dataType: 'dateTime' }
];

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

function copy(value) {
  return JSON.parse(JSON.stringify(value));
}

// Every path into a value, a list's items among them.
function pathsOf(value, at) {
  if (!value || typeof value !== 'object') {
    return [];
  }
  return Object.keys(value).reduce(function (all, key) {
    const here = at.concat([key]);
    return all.concat([here], pathsOf(value[key], here));
  }, []);
}

// The value with one member changed, or taken away where `to` is undefined.
function changed(value, at, to) {
  const out = copy(value);
  let held = out;
  at.slice(0, -1).forEach(function (key) {
    held = held[key];
  });
  const last = at[at.length - 1];
  if (to !== undefined) {
    held[last] = to;
  } else if (Array.isArray(held)) {
    held.splice(Number(last), 1);
  } else {
    delete held[last];
  }
  return out;
}

// The value whole, and every variation of one member of it.
function variations(value) {
  const out = [value];
  pathsOf(value, []).forEach(function (at) {
    out.push(changed(value, at, undefined));
    ODD.forEach(function (odd) {
      out.push(changed(value, at, odd));
    });
  });
  return out;
}

function reads(model) {
  const out = [];
  Object.keys(REQUESTS).forEach(function (id) {
    ODD.concat(variations(REQUESTS[id])).forEach(function (body) {
      out.push({ id: id, body: body, refusal: model.read(id, body) || null });
    });
  });
  return out;
}

function rowCases(catalogue) {
  const bad = [
    { object: 'subject', property: 'a..b', attributeId: 'urn:x' },
    { object: 'subject', property: '__proto__', attributeId: 'urn:x' },
    { object: 'subject', property: 'a.b.c.d.e.f.g.h.i', attributeId: 'u' },
    { object: 'context', property: 'application', attributeId: 'urn:x' },
    { object: 'context', property: 'approval.id', attributeId: 'urn:x' },
    { object: 'context', property: 'client_id', attributeId: 'urn:x' },
    { object: 'context', property: 'act.sub', attributeId: 'urn:x' },
    { object: 'subject', property: 'x', attributeId: 'with space' },
    { object: 'subject', property: 'x',
      attributeId: 'urn:oasis:names:tc:xacml:1.0:subject:subject-id' },
    { object: 'subject', property: 'x', attributeId: 'urn:sts:xacml:role' },
    { object: 'subject', property: 'x', attributeId: 'u', extra: 1 },
    { object: 'subject', property: 'x', attributeId: 'u', dataType: 'no' },
    { object: 'subject', property: 'x', attributeId: 'u', category: 'no' },
    { object: 'subject', property: 'x', attributeId: 'u',
      description: 'd'.repeat(2000) },
    { object: 'subject', property: 'x', attributeId: 'u',
      description: 'STS-PKI-0001 is named' }
  ];
  const all = ROWS.reduce(function (held, row) {
    return held.concat(variations(row));
  }, []).concat(bad, ODD.filter(function (one) {
    // What is not JSON is told in the parser's own words.
    return typeof one !== 'string';
  }));
  return all.concat(ROWS.map(function (row) {
    return JSON.stringify(row);
  })).map(function (value) {
    return { value: value, parsed: catalogue.parse(value) };
  });
}

function maps(map, catalogue) {
  const rows = catalogue.rowsOf(ROWS.map(function (row) {
    return JSON.stringify(row);
  })).rows;
  const more = [
    { subject: { type: 'user', id: 'a', properties: { a: 1, b: { c: 2 } } },
      action: { name: 'x' }, resource: { type: 't', id: 'i' },
      context: { 'odd key': 1, 'dotted.key': 2 } },
    changed(EVALUATION, ['subject', 'properties', 'groups'],
            ['a', 'a', 'é', '中']),
    changed(EVALUATION, ['context', 'time'], 'yesterday'),
    changed(EVALUATION, ['subject', 'properties', 'level'], 1e21),
    changed(EVALUATION, ['subject', 'properties', 'level'],
            9007199254740991),
    changed(EVALUATION, ['subject', 'properties', 'ratio'], 1e-7)
  ];
  return { rows: ROWS,
           cases: variations(EVALUATION).concat(more).map(function (body) {
             return { body: body, read: map.read(body, rows) };
           }) };
}

function contexts(exchange) {
  const context = {
    client_id: 'c-1', subject_token_type: 'urn:x:access_token',
    actor_token_type: 'urn:x:jwt',
    subject_token: { aud: ['a'], client_id: 'c', scope: 'read write',
                     exp: 4102444800,
                     authorization_details: [{ type: 't' }] },
    act: { sub: 'actor', act: { sub: 'before' } }, may_act: { sub: 'who' },
    acr: '1', amr: ['pwd'], auth_time: 1, cnf: { jkt: 'x' }, jti: 'j',
    time: 'a member of the policy\'s'
  };
  let deep = { sub: 'x' };
  for (let i = 0; i < 40; i += 1) {
    deep = { sub: 'x', act: deep };
  }
  const bodies = variations({ context: context }).concat([
    { context: { act: deep } }, {}, { context: { client_id: 'only' } }]);
  return bodies.map(function (body) {
    return { body: body,
             read: exchange.AuthzenTokenExchange.readContext(body),
             stray: exchange.AuthzenTokenExchange.strayContext(body, true) };
  });
}

function plans(exchange) {
  const Exchange = exchange.AuthzenTokenExchange;
  const planner = new Exchange(Object.assign(Exchange.defaultDeps(), {
    config: { value: function (key) {
      return key === 'authzen.tokenExchange';
    } },
    loadAuthorizationDetails: function () {
      return { declaredTypes: function () {
        return { payment: { type: 'payment' } };
      } };
    }
  }));
  const gate = function (who, target, type) {
    return { subject: { type: 'user', id: who },
             action: { name: 'issue:' + type + ':' + 'token_exchange' },
             resource: { type: exchange.GATE_RESOURCE, id: target } };
  };
  const scope = function (who, name) {
    return { subject: { type: 'user', id: who }, action: { name: name },
             resource: { type: exchange.SCOPE_RESOURCE, id: 'api' } };
  };
  const detail = function (who, type) {
    return { subject: { type: 'user', id: who }, action: { name: 'pay' },
             resource: { type: type, id: '1' } };
  };
  const batches = [
    [gate('a', 'api', 'access_token')],
    [gate('a', 'api', 'access_token'), gate('b', 'api', 'access_token'),
     gate('a', 'api', 'access_token'), gate('c', 'api', 'access_token'),
     scope('a', 'read'), scope('b', 'read'), scope('d', 'read')],
    [gate('a', 'api', 'txn_token'), gate('b', 'api', 'txn_token'),
     scope('b', 'read'), scope('a', 'read')],
    [gate('a', 'api', 'access_token'), gate('a', 'two', 'access_token'),
     gate('a', 'api', 'id_token'), gate('b', 'two', 'id_token')],
    [scope('a', 'read'), detail('a', 'payment')],
    [detail('a', 'payment'), gate('a', 'api', 'access_token'),
     detail('b', 'payment'), detail('a', 'unknown')],
    [gate('a', 'api', 'nothing_known'), gate('a', 'api', 'constructor')],
    [Object.assign(gate('a', 'api', 'access_token'),
                   { action: { name: 'issue:access_token:' +
                                     TOKEN_EXCHANGE } }),
     Object.assign(gate('a', 'api', 'access_token'),
                   { action: { name: 'issue:access_token:refresh_token' } }),
     Object.assign(gate('a', 'api', 'access_token'),
                   { action: { name: 'read' } })],
    [{}, { subject: {}, action: {}, resource: {} }]
  ];
  return batches.map(function (bodies) {
    return { bodies: bodies,
             entries: planner.plan(bodies).entries.map(function (entry) {
               return { kind: entry.kind, tokenType: entry.tokenType };
             }) };
  });
}

function external(pdp) {
  const Pdp = pdp.AuthzenExternalPdp;
  const urls = ['', 'no', 'http://a/', 'https://a/b', 'https://u@a/',
                'https://u:p@a/', 'https://a/?q=1', 'https://a/?',
                'https://a/#f', 'https://a/#', 'ftp://a/',
                'https://[::1]:9/x'];
  const user = { type: 'user', id: 'alice' };
  const inputs = [
    {},
    { subject: user, party: user, audiences: [], defaultTarget: 'https://as',
      scopes: ['read'], clientId: 'c' },
    { subject: user, party: { type: 'client', id: 'c' },
      audiences: ['one', 'two'], scopes: ['read', 'write'], clientId: 'c',
      subjectTokenType: 'urn:x:at', actorTokenType: 'urn:x:jwt',
      subjectClaims: { aud: ['x'], client_id: 'c', azp: 'z',
                       scope: 'read write', exp: 4102444800, acr: '1',
                       amr: ['pwd'], auth_time: 5, cnf: { jkt: 'k' },
                       jti: 'j', email: 'not@sent.example' },
      act: { sub: 'before' }, mayAct: { sub: 'c' } },
    { subject: user, audiences: ['one'], scopes: ['', 'a'],
      subjectClaims: { aud: '', exp: 'soon', acr: 1, amr: [], jti: '' },
      act: ['no'], mayAct: { iss: 'no sub' } }
  ];
  const batches = inputs.map(function (input) {
    return { input: input, body: Pdp.batchOf(input).body };
  });
  const yes = { decision: true };
  const no = { decision: false };
  const issued = function (issuance, decision) {
    return { decision: decision !== false,
             context: { issuance: issuance } };
  };
  // Asked of the second input: the subject's gate, then `read`.
  const one = [
    [yes, yes], [no, yes], [yes, no], [yes], [yes, yes, yes], [],
    [issued({ token_lifetime: 60 }), yes],
    [issued({ token_lifetime: 0 }), yes],
    [issued({ token_lifetime: 1.5 }), yes],
    [issued({ token_lifetime: '60' }), yes],
    [issued({ granted_scope: 'write' }), yes],
    [issued({ granted_scope: '' }), yes],
    [issued({ granted_scope: 'read write' }), yes],
    [issued({ granted_scope: ['read'] }), yes],
    [issued({ granted_scope: 5 }), yes],
    [issued([]), yes],
    [{ decision: 'true' }, yes], [{}, yes], [null, yes], [[true], yes],
    [{ decision: true, context: { error: { status: 500 } } }, yes],
    [{ decision: true, context: { error: 'no' } }, yes]
  ].map(function (evaluations) {
    return { of: 1, answer: { evaluations: evaluations } };
  });
  // And of the third: two targets, a party, two scopes at each.
  const two = [
    [yes, yes, yes, yes, yes, yes, yes, yes],
    [yes, no, yes, yes, yes, yes, yes, yes],
    [yes, yes, yes, no, yes, yes, no, yes],
    [issued({ token_lifetime: 60 }), yes, yes, yes,
     issued({ token_lifetime: 30, granted_scope: 'read' }), yes, yes, yes]
  ].map(function (evaluations) {
    return { of: 2, answer: { evaluations: evaluations } };
  });
  const odd = ['', 'no', 'null', '5', '"x"', '[]', '{}',
               '{"evaluations":{}}'].map(function (text) {
    return { of: 1, text: text };
  });
  const asking = new Pdp(Object.assign(Pdp.defaultDeps(), {
    log: { debug: function () {}, info: function () {},
           error: function () {} } }));
  const answers = one.concat(two, odd).map(function (row) {
    const text = row.text === undefined ? JSON.stringify(row.answer)
                                        : row.text;
    const outcome = asking.outcomeOf(
      { ok: true, status: 200, body: text, kind: '', why: '' },
      Pdp.batchOf(inputs[row.of]).items);
    return { input: inputs[row.of], text: text, outcome: outcome };
  });
  return { urls: urls.map(function (url) {
    return { url: url, problem: Pdp.urlProblem(url) };
  }), batches: batches, answers: answers };
}

function build(root) {
  const load = function (name) {
    return require(path.join(root, 'authzen', name));
  };
  const catalogue = load('authzen_catalogue');
  const exchange = load('authzen_exchange');
  return Object.assign({
    reads: reads(load('authzen_model')),
    rows: rowCases(catalogue),
    maps: maps(load('authzen_map'), catalogue),
    contexts: contexts(exchange),
    plans: plans(exchange),
    requests: requestVectors.build(root)
  }, external(load('authzen_external_pdp')));
}

module.exports = { build: build };
