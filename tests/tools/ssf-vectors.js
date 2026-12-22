// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/ssf-vectors.js
//
// ---------------------------------------------------------------------------
// SHARED SIGNALS, CAEP AND RISC, AS NODE ANSWERS THEM (#444, phase 9, the
// `ssf` slice): the vectors `rust/crates/sts-ssf/tests/ssf_vectors.rs`
// reads, run by `crypto-vectors.js` (`ssf-node.json`) in a child of its own.
//
//   subjects    every format, good, hostile and malformed, held, keyed and
//               described, and a person in each format;
//   events      every type's payload, written and held, and the types a
//               transmitter offers;
//   sets        the claims, a signature under the realm's key, a SET read
//               and one verified;
//   documents   the ten documents against the model;
//   caep, risc  runs of the two registers: a sequence of acts chosen by a
//               seeded generator, each with its answer, its audit rows and
//               the whole register after it;
//   claims      token-claims-change's claims;
//   merges      two nodes' copies of one account's row;
//   streams     `ssf-stream-vectors.js`;
//   auth        `ssf-auth-vectors.js`;
//   receive     `ssf-receive-vectors.js`;
//   raised      `ssf-raised-vectors.js`.
//
// The service is the real one. What is replaced is what holds state beside
// the registers (names, the clock) and the settings of a case. A builder is
// a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');
const streamVectors = require('./ssf-stream-vectors');
const authVectors = require('./ssf-auth-vectors');
const receiveVectors = require('./ssf-receive-vectors');
const raisedVectors = require('./ssf-raised-vectors');

const NOW = Date.parse('2026-12-01T12:00:00.000Z');
const ISSUER = 'https://idp.vectors.example:8443';
const HOUR = 3600 * 1000;

// The clock, which a case moves.
const RealDate = Date;
let now = NOW;
class HeldDate extends RealDate {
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

// The same clock, for `ssf-stream-vectors.js`.
const CLOCK = {
  count: 0,
  now: function () {
    return now;
  },
  move: function (ms) {
    now += ms;
  },
  restart: function (seed) {
    now = NOW + seed * 1000;
    CLOCK.count = 0;
  }
};

function plain(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

// A generator with a seed: the same run every time.
function chooser(seed) {
  let state = seed >>> 0;
  const next = function (n) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 4294967296) * n);
  };
  return { int: next, of: function (list) {
    return list[next(list.length)];
  } };
}

// The service, with names and settings a case chooses.
function bench(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const state = { over: {}, inForce: {}, invents: false, audit: [] };
  const helpers = at('common/helpers');
  const names = { alice: 'urn:uuid:0a', bob: 'urn:uuid:0b' };
  helpers.subjectForName = function (name) {
    return names[name] || '';
  };
  helpers.nameForSubject = function (sub) {
    return Object.keys(names).filter(function (name) {
      return names[name] === String(sub).toLowerCase();
    })[0] || '';
  };
  const mode = at('common/mode');
  mode.inventsClaimValues = function () {
    return state.invents;
  };
  const realInForce = mode.valueInForce;
  mode.valueInForce = function (key) {
    if (!/^(ssf|caep|risc)\./.test(key)) {
      return realInForce.apply(mode, arguments);
    }
    return key in state.inForce ? state.inForce[key] : false;
  };
  const config = at('common/config');
  const realValue = config.value;
  config.value = function (key) {
    return key in state.over ? state.over[key]
      : realValue.apply(config, arguments);
  };
  const realms = at('common/realms');
  realms.inventedMailOf = function (name) {
    return name + '@invented.example';
  };
  const maps = {};
  const realMap = realms.map;
  realms.map = function (options) {
    const made = realMap.apply(realms, arguments);
    if (options && options.persist) {
      maps[options.persist] = made;
    }
    return made;
  };
  const audit = at('common/audit');
  audit.audit = function (row) {
    state.audit.push(plain({ action: row.action, protocol: row.protocol,
                             target: row.target, summary: row.summary,
                             detail: row.detail || {},
                             code: row.errorCode || '' }));
  };
  audit.failure = function (code, row) {
    return audit.audit(Object.assign({ action: 'protocol.failure' }, row,
                                     { errorCode: code }));
  };
  const b = { at: at, state: state, helpers: helpers, maps: maps,
              names: names, config: config, realValue: realValue,
              events: at('ssf/ssf_events'), subjects: at('ssf/ssf_subjects'),
              model: at('ssf/ssf_model'), caep: at('ssf/caep'),
              risc: at('ssf/risc'), DomainMap: at('common/domain_map') };
  // Runs `act` under a case's settings.
  b.under = function (how, act) {
    state.over = how.over || {};
    state.inForce = how.inForce || {};
    state.invents = !!how.invents;
    state.audit = [];
    try {
      return act();
    } finally {
      state.over = {};
      state.inForce = {};
      state.invents = false;
    }
  };
  return b;
}

// Every setting of the family, as a deployment starts with it.
function settings(b) {
  const out = {};
  b.config.SETTINGS.forEach(function (row) {
    if (/^(ssf|caep|risc|roles|gnap)\./.test(row.key)) {
      out[row.key] = b.config.value(row.key);
    }
  });
  return plain(out);
}

// ---- subjects -------------------------------------------------------------

function subjectList() {
  const iss = { format: 'iss_sub', iss: ISSUER, sub: 'alice' };
  const good = [
    { format: 'account', uri: 'acct:alice@example.com' }, iss,
    { format: 'email', email: 'alice@example.com' },
    { format: 'opaque', id: '11112222333344445555' },
    { format: 'phone_number', phone_number: '+12065550100' },
    { format: 'did', url: 'did:example:123456' },
    { format: 'did', url: 'did:web:example.com#key/1?x=y' },
    { format: 'uri', uri: 'https://user.example.com/x' },
    { format: 'uri', uri: 'urn:uuid:4e851e98-83c4-4743-a5da-150ecb53042f' },
    { format: 'aliases', identifiers: [iss,
      { format: 'email', email: 'B@example.com' }] },
    { format: 'jwt_id', iss: ISSUER, jti: 'B70BA622' },
    { format: 'saml_assertion_id', issuer: ISSUER, assertion_id: '_8e' },
    { format: 'ip-addresses', 'ip-addresses': ['10.29.37.75',
      '2001:db8::1', 'fe80::1%eth0', '::ffff:1.2.3.4'] },
    { format: 'complex', user: iss, session: { format: 'opaque', id: 's' } },
    { format: 'complex', session: { format: 'opaque', id: 's' }, user: iss },
    { format: 'complex', application: { format: 'opaque', id: 'app-1' } },
    { format: 'complex', 'x-extra.one_2': iss, tenant: iss, group: iss },
    { format: 'complex' }
  ];
  const texts = ['', ' ', 'x', 'a@b', 'a@b@c', '@b', 'a@', 'a b@c', 'a@b c',
                 'a@b\u00a0c', 'acct:', 'acct:a', 'acct:a@b', 'ACCT:a@b',
                 'did:', 'did:x', 'did:x:', 'did:X:y', 'did:x1:y z',
                 'http:', 'http:/', '1http:x', 'h+-.1:x', 'h_1:x', ':x',
                 'urn:a b', '+1', '+12', '+02', '+1234567890123456',
                 '+123456789012345', '+1 2', '12', '\u0661', 'é:x',
                 '\ufeffx:y', 'a:\ufeff', 'null', '__proto__'];
  const values = texts.concat([null, 0, 1, true, false, [], ['a'], {},
                               { format: 'email' }]);
  const out = good.concat([null, 1, 'x', true, {}, { format: null },
    { format: 3 }, { format: '' }, { format: 'nope', x: 1, a: 'b' },
    { user: iss },
    { format: 'aliases' }, { format: 'aliases', identifiers: [] },
    { format: 'aliases', identifiers: 'x' },
    { format: 'aliases', identifiers: [null, 1, {}, { format: 'aliases',
      identifiers: [iss] }, { format: 'complex' }, { format: 'email' }] },
    { format: 'aliases', identifiers: [iss], extra: 1 },
    { format: 'complex', user: null }, { format: 'complex', user: 'x' },
    { format: 'complex', user: { format: 'complex', user: iss } },
    { format: 'complex', '1bad': iss }, { format: 'complex', '': iss },
    { format: 'complex', 'bad name\n"': iss },
    { format: 'complex', ['a'.repeat(64)]: iss },
    { format: 'complex', ['a'.repeat(65)]: iss }]);
  const formats = { account: 'uri', iss_sub: 'iss', email: 'email',
                    opaque: 'id', phone_number: 'phone_number', did: 'url',
                    uri: 'uri', jwt_id: 'iss', saml_assertion_id: 'issuer' };
  Object.keys(formats).forEach(function (format) {
    values.forEach(function (value) {
      const one = { format: format };
      one[formats[format]] = value;
      out.push(one);
    });
  });
  ['1.2.3', '1.2.3.4', '01.2.3.4', '256.1.1.1', '1.2.3.4 ', '::', ':::',
   '1::2::3', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::', 'fe80::1%', '%x',
   'fe80::1%a b', '::1.2.3.4', '1.2.3.4%x', '[::1]', 'g::1', '12345::'
  ].concat([null, 4]).forEach(function (one) {
    out.push({ format: 'ip-addresses', 'ip-addresses': [one, '::1'] });
  });
  [[], 'x', null].forEach(function (one) {
    out.push({ format: 'ip-addresses', 'ip-addresses': one });
  });
  return out;
}

function subjectVectors(b) {
  const subjects = b.subjects;
  const users = [];
  const facts = [{}, { mail: 'a@real.example' }, { mail: ' ' },
                 { phone: ' +12065550100 ' }, { did: 'did:web:x' },
                 { subject: 'urn:uuid:known', mail: ' m@x ' }];
  [false, true].forEach(function (invents) {
    ['alice', 'carol', 'dave@home.example', '@odd', ''].forEach(
      function (name) {
        subjects.FORMAT_NAMES.concat(['complex', '', 'nope']).forEach(
          function (format) {
            facts.forEach(function (one) {
              users.push({ invents: invents, name: name, format: format,
                           facts: one, subject: b.under(
                             { invents: invents }, function () {
                               return plain(subjects.subjectForUser(
                                 name, format, ISSUER, one));
                             }) });
            });
          });
      });
  });
  return {
    formats: subjects.FORMAT_NAMES, person: subjects.PERSON_FORMATS,
    held: subjectList().map(function (one) {
      const whole = subjects.validateSubjectId(one);
      const critical = subjects.validateSubjectId(one, {
        path: 'x', criticalMembers: ['user', 'tenant'] });
      const simple = subjects.validateSubject(one, 'subject');
      return { subject: one, ok: whole.ok, complex: !!whole.complex,
               format: whole.format || '',
               errors: whole.errors, critical: critical.errors,
               simple: simple.errors, simpleFormat: simple.format || '',
               key: subjects.subjectKey(one),
               described: String(subjects.describeSubject(one) || ''),
               application: subjects.applicationIdOf(one) };
    }),
    users: users,
    applications: [['a', 's'], ['a', ''], ['', 's']].map(function (one) {
      return { id: one[0], session: one[1],
               application: subjects.applicationSubject(one[0], one[1]),
               workload: subjects.workloadComplexSubject(one[0], one[1]) };
    })
  };
}

// ---- events ---------------------------------------------------------------

// Values for a member of a type: right, wrong and odd.
function memberValues(member) {
  return (member.values || []).concat(['', 'x', 'LOW', 0, 1.5, null, true,
    [], ['a', 2], ['b'], {}, { en: 'x' }, { 'en-GB': 1 }, { 'e': 'x' },
    { 'en-': 'x', 'english-toolongtag': 'y' }]);
}

function eventVectors(b) {
  const generated = [];
  const held = [];
  b.events.EVENTS.forEach(function (row) {
    const all = {};
    row.members.forEach(function (member) {
      all[member.name] = (member.values || ['v'])[0];
      memberValues(member).forEach(function (value) {
        const one = {};
        one[member.name] = value;
        generated.push([row.uri, one]);
      });
    });
    generated.push([row.uri, {}], [row.uri, all]);
    const base = b.events.EVENT_BY_URI[row.uri].generate(all);
    [base, {}, null, 'x', [], { extra: 1 }, { new_value: 'a', 'new-value':
      'b' }, { credential_type: 'x' }, { 'credential-type': 'x' }
    ].forEach(function (one) {
      held.push([row.uri, one]);
    });
    row.members.forEach(function (member) {
      memberValues(member).forEach(function (value) {
        const one = Object.assign({}, base);
        one[member.name] = value;
        held.push([row.uri, one]);
      });
    });
  });
  const P = b.events.CAEP_PREFIX;
  const R = b.events.RISC_PREFIX;
  const S = b.events.STS_PREFIX;
  [[P + 'session-established', { amr: ['pwd', 'otp'], acr: 'mfa',
                                 fp_ua: 'x', ext_id: 'y' }],
   [P + 'token-claims-change', { claims: { a: null } }],
   [P + 'token-claims-change', { claims: [1] }],
   [P + 'assurance-level-change', { previous_level: 'a', namespace: 'n',
                                    current_level: 'b',
                                    change_direction: 'sideways' }],
   [P + 'risk-level-change', { current_level: 'HIGH', previous_level: 'NO',
                               principal: 'USER', risk_reason: 'r' }],
   [S + 'pep-policies-changed', { pep: 'p', changed: ['catalogue', 'x',
                                                      'policies'] }],
   [S + 'announcement', { message: 'm', surfaces: [1, 'a'], realm: 0 }],
   [S + 'kerberos-tickets-invalidated', { kvno: '7' }],
   [S + 'kerberos-tickets-invalidated', { kvno: 'x',
                                          event_timestamp: '5' }],
   ['urn:none', {}], ['', {}]].forEach(function (one) {
    generated.push(one);
  });
  const lists = ['', 'session-revoked', 'session-revoked,session-revoked',
                 'nope', ' account-disabled , ' + R + 'account-enabled',
                 P + 'session-revoked', ['session-revoked', 'x'],
                 'account-purged,verification', 0, null];
  const offered = [];
  [[true, true], [false, true], [true, false]].forEach(function (on) {
    lists.forEach(function (one) {
      const over = { 'caep.enabled': on[0], 'risc.enabled': on[1],
                     'ssf.eventsSupported': one, 'caep.eventsSupported': one,
                     'risc.eventsSupported': one };
      offered.push({ over: over, uris: b.under({ over: over }, function () {
        return b.events.supportedEventUris();
      }) });
    });
  });
  const advice = [];
  b.events.EVENTS.concat([{ uri: 'urn:none' }]).forEach(function (row) {
    [null, {}, { format: 'email', email: 'a@b' }, { format: 'complex' },
     { format: 'iss_sub' }, { subject_type: 'email' }].forEach(
      function (one) {
        advice.push({ uri: row.uri, subject: one,
                      advice: b.events.subjectAdvice(row.uri, one) });
      });
  });
  return {
    catalogue: b.events.EVENTS.map(function (row) {
      return { uri: row.uri, name: row.name, family: row.family,
               subject: row.subject || '' };
    }),
    generated: generated.map(function (one) {
      const row = b.events.EVENT_BY_URI[one[0]];
      const how = { over: { 'caep.assuranceNamespace': 'NIST-IAL',
                            'caep.defaultRiskLevel': 'LOW' } };
      return { uri: one[0], values: one[1], over: how.over,
               payload: row ? b.under(how, function () {
                 return plain(row.generate(one[1]));
               }) : {} };
    }),
    held: held.concat([['urn:none', {}], ['', null]]).map(function (one) {
      const verdict = b.events.validateEvent(one[0], one[1]);
      return { uri: one[0], payload: one[1], ok: verdict.ok,
               errors: verdict.errors, warnings: verdict.warnings };
    }),
    offered: offered, advice: advice
  };
}

// ---- SETs -----------------------------------------------------------------

async function setVectors(b) {
  const uri = b.events.CAEP_PREFIX + 'session-revoked';
  const said = [
    { issuer: ISSUER, audience: 'https://rp.example', uri: uri,
      payload: { event_timestamp: 1 },
      subject: { format: 'iss_sub', iss: ISSUER, sub: 'alice' } },
    { issuer: ISSUER, audience: ['a', 'b'], uri: uri, payload: {},
      txn: 't1', toe: 1700000000.5 },
    { issuer: '', audience: '', uri: 'urn:x', payload: {}, toe: 0,
      subject: { format: 'complex', sub: { format: 'opaque', id: 'x' } } }
  ];
  const built = [];
  [false, true].forEach(function (legacy) {
    said.forEach(function (one) {
      const how = { inForce: { 'ssf.legacySubClaim': legacy } };
      const claims = b.under(how, function () {
        return plain(b.events.buildSet(one));
      });
      built.push({ said: one, inForce: how.inForce, claims: claims,
                   described: b.events.describeSet(claims) });
    });
  });
  const signed = [];
  const algs = ['', 'RS256', 'PS256', 'ES256', 'ES384', 'RS512'];
  for (const alg of algs) {
    const token = await b.events.signSet(built[0].claims,
                                         { algorithm: alg });
    const header = b.events.readSet(token).header;
    const found = b.events.publicKeyForHeader(header);
    signed.push({ alg: alg, token: token, header: header,
                  key: found.key.export({ type: 'spki', format: 'pem' }),
                  verified: b.events.verifySet(token, header) });
  }
  // The control is read when the signature comes back.
  b.state.inForce = { 'ssf.breakSetSignature': true };
  const broken = [];
  for (const one of signed.slice(1, 2)) {
    const token = await b.events.signSet(built[0].claims,
                                         { algorithm: one.alg });
    broken.push({ token: one.token, broken: token,
                  verified: b.events.verifySet(token, one.header) });
  }
  b.state.inForce = {};
  const good = signed[1].token;
  const b64 = function (text) {
    return Buffer.from(text).toString('base64url');
  };
  const reads = ['', 'a', 'a.b', 'a.b.c', 'a.b.c.d', good, '..',
                 b64('{"alg":"none"}') + '.' + b64('{"a":1}') + '.',
                 b64('{"alg":"none"}') + '.' + b64('{bad') + '.x',
                 b64('[1]') + '.' + b64('"x"') + '.x',
                 b64('{"alg":"RS256","kid":"no"}') + '.' + b64('{}') + '.x',
                 b64('null') + '.' + b64('null') + '.x'].map(
    function (token) {
      const read = b.events.readSet(token);
      return { token: token, header: read.header, claims: read.claims,
               problem: read.problem,
               verified: b.events.verifySet(token, read.header) };
    });
  return { built: built, signed: signed, broken: broken, reads: reads,
           described: [null, {}, { events: {} }, { events: { 'urn:x': {} } },
                       { jti: 3, iat: 'x', aud: ['a'], iss: null,
                         sub_id: 'x' }].map(function (claims) {
             return { claims: claims,
                      described: b.events.describeSet(claims) };
           }) };
}

// ---- the documents --------------------------------------------------------

function documentVectors(b) {
  const out = [];
  const values = [null, 'x', '', 1, 1.5, true, [], ['a'], {}, { a: 1 }];
  const table = b.at('models/generated/ssf.json');
  table.members.forEach(function (doc) {
    const full = {};
    doc.list.forEach(function (member) {
      full[member.name] = { string: 's', array: [], object: {}, integer: 1,
                            number: 1, boolean: true, any: 'x' }[
        member.types[0]];
    });
    const cases = [full, {}, null, [], 'x', { extra: 1 }];
    doc.list.forEach(function (member) {
      values.forEach(function (value) {
        cases.push(Object.assign({}, full, { [member.name]: value }));
      });
      const less = Object.assign({}, full);
      delete less[member.name];
      cases.push(less);
    });
    cases.forEach(function (one) {
      [{}, { open: true }, { partial: true }, { supplier: 'receiver' }
      ].forEach(function (how) {
        out.push({ id: doc.id, value: one, how: how,
                   problems: b.model.undeclared(doc.id, one, how) });
      });
    });
  });
  return { held: out,
           supplied: { transmitter: b.model.supplied('transmitter'),
                       receiver: b.model.supplied('receiver') },
           errors: ['invalid_request', 'invalid_key', 'jwtIss', 'nope', '',
                    'authentication_failed', 'access_denied'].map(
             function (code) {
               return { code: code, unknown: b.model.unknownError(code) };
             }) };
}

// ---- the registers --------------------------------------------------------

function snapshot(map) {
  const out = [];
  map.forEach(function (row, id) {
    out.push([id, plain(row)]);
  });
  return out;
}

// One run: each step at its own instant and under its own settings.
function runOf(b, map, how, steps) {
  map.clear();
  const out = [];
  steps.forEach(function (step) {
    now += step.wait || 1000;
    const answer = b.under(Object.assign({}, how, step.how || {}),
                           function () {
                             return step.act();
                           });
    out.push({ op: step.op, args: plain(step.args), now: now,
               how: Object.assign({}, how, step.how || {}),
               answer: plain(answer), audit: b.state.audit.slice(0),
               rows: snapshot(map) });
  });
  return out;
}

function dueOf(due) {
  return { uri: due.uri, payload: due.payload,
           subject: due.subject || null };
}

function caepSteps(b, pick, length) {
  const steps = [];
  const caep = b.caep;
  const kinds = Object.keys(caep.AUTO_ACTS).concat(['nope']);
  const types = b.events.CAEP_EVENTS;
  for (let i = 0; i < length; i += 1) {
    const id = pick.of(['s1', 's2', 's3', 's4', '']);
    const turn = pick.int(12);
    if (turn < 6) {
      const username = pick.of(['alice', 'bob', 'svc', 'wl', '']);
      const args = {
        kind: pick.of(kinds), id: id, sub: 'u-' + username,
        username: username, acr: pick.of(['', '0', '1', 'mfa', 'gold']),
        amr: pick.of([['pwd'], ['pwd', 'otp'], [], null]),
        device: pick.of(['', '', 'dev-1']),
        previousAcr: pick.of(['', '1', 'mfa', 'gold']),
        issuer: pick.of(['', ISSUER]), via: pick.of(['', 'the portal']),
        userAgent: pick.of(['', 'Mozilla/5.0 é']),
        byAdmin: pick.int(2) === 1, expired: pick.int(2) === 1,
        initiatingEntity: pick.of(['', 'policy', 'system', 'nobody']),
        reason: pick.of(['', 'Because.']) };
      steps.push({ op: 'observe', args: args, act: function () {
        const session = { id: args.id, user: { sub: args.sub,
                                               username: args.username },
                          acr: args.acr, amr: args.amr,
                          events: args.device ? [{ registeredDevice: {
                            id: args.device } }] : [] };
        const due = caep.observe(b.caepNotice(args, session));
        return due ? Object.assign(dueOf(due),
                                   { sessionId: due.row.sessionId }) : null;
      } });
    } else if (turn < 10) {
      const type = pick.of(types);
      const payload = {};
      type.members.forEach(function (member) {
        const held = memberValues(member);
        if (pick.int(3)) {
          payload[member.name] = member.values && pick.int(4)
            ? pick.of(member.values) : pick.of(held);
          // A list is no claims object, and nothing sends one.
          if (member.name === 'claims' &&
              Array.isArray(payload.claims)) {
            payload.claims = { groups: payload.claims };
          }
        }
      });
      const events = {};
      events[pick.int(12) ? type.uri : 'urn:other'] = payload;
      const claims = { jti: 'j' + i, iss: ISSUER, events: events,
                       sub_id: { format: 'complex',
                                 user: { format: 'iss_sub', iss: ISSUER,
                                         sub: 'alice' },
                                 session: { format: 'opaque', id: id } } };
      const stream = pick.of(['st-1', 'st-2', '']);
      steps.push({ op: 'transmitted', args: { claims: claims,
                                              stream: stream },
                   act: function () {
                     const made = caep.noteTransmitted(
                       { stream_id: stream }, claims);
                     return made ? { warnings: made.events[0].warnings }
                       : null;
                   } });
    } else if (turn === 10) {
      steps.push({ op: 'reset', args: { id: id }, act: function () {
        return !!caep.reset(id);
      } });
    } else if (pick.int(4) === 0) {
      steps.push({ op: 'clear', args: {}, act: function () {
        return caep.clear();
      } });
    }
  }
  return steps;
}

const CAEP_HOWS = [
  {}, { over: { 'caep.maxSessionsTracked': 2, 'caep.eventsPerSession': 2,
                'caep.historyPerSession': 1 } },
  { over: { 'caep.autoEmit': false } }, { over: { 'caep.enabled': false } },
  { over: { 'caep.autoEmitTypes': 'session-revoked, nope,' +
              'assurance-level-change' } },
  { over: { 'caep.includeReasons': true, 'caep.reasonLanguage': 'fr',
            'caep.omitEventTimestamp': true } },
  { over: { 'caep.includeReasons': true, 'caep.autoEmitTypes': [
    'session-established', 'session-presented', 'session-revoked',
    'assurance-level-change', 'credential-change', 'token-claims-change'] } }
];

function entries() {
  const uuid = function (n) {
    return ['0000000' + n + '-AAAA-4000-8000-000000000000'];
  };
  return [
    {}, { mail: ['a@x.example'], entryuuid: uuid(1) },
    { mail: ['A@X.example', 'b@x.example'], entryuuid: uuid(1),
      telephonenumber: ['+1200'] },
    { mail: ['b@x.example'], mobile: ['+1200', '+1300'],
      entryuuid: uuid(1), stsmailverified: ['B@x.example'] },
    { mail: ['b@x.example'], entryuuid: uuid(2),
      pwdaccountlockedtime: ['000001010000Z'] },
    { mail: [' c@x.example ', ''], telephonenumber: ['+1300'],
      entryuuid: uuid(2) },
    { telephonenumber: ['+1200', '+1400'], mobile: ['+1500'] },
    { uid: ['x'], pwdaccountlockedtime: ['20260101000000Z'] },
    { mail: ['svc@x.example'], entryuuid: uuid(3),
      stsserviceaccount: ['TRUE'] }
  ];
}

function riscSteps(b, pick, length) {
  const steps = [];
  const risc = b.risc;
  const people = ['alice', 'bob', 'dave@home.example', 'eve', ''];
  const pool = entries();
  const acts = Object.keys(risc.AUTO_ACTS).concat(['nope']);
  const iss = function (sub) {
    return { format: 'iss_sub', iss: ISSUER, sub: sub };
  };
  const subjects = [iss('alice'), iss('urn:uuid:0A'), iss('eve'), iss(''),
    { format: 'email', email: 'b@x.example' },
    { subject_type: 'email', email: 'a@x.example' },
    { format: 'phone_number', phone_number: '+1200' },
    { format: 'opaque', id: 'bob' }, { format: 'opaque', id: 'nobody' },
    { format: 'account', uri: 'acct:a@x.example' },
    { format: 'uri', uri: ISSUER + '/users/alice' },
    { format: 'did', url: 'did:x:y' }, null, 'alice',
    { format: 'complex', user: iss('bob') },
    { format: 'complex', user: 'alice' },
    { format: 'complex', application: { format: 'opaque', id: 'app-1' } },
    { format: 'complex', application: { format: 'opaque', id: 'app-9' } }];
  const context = function () {
    return { reason: pick.of(['', 'hijacking', 'bulk-account', 'x']),
             reasonAdmin: pick.of(['', 'An operator said so.']),
             initiatingEntity: pick.of(['', 'admin']),
             deviceSubject: pick.of([null, null, iss('dev-1')]) };
  };
  let last = [];
  for (let i = 0; i < length; i += 1) {
    const wait = pick.of([1000, 1000, HOUR / 4, HOUR, 30 * HOUR,
                          40 * 24 * HOUR]);
    const name = pick.of(people);
    const turn = pick.int(20);
    const push = function (op, args, act) {
      steps.push({ op: op, args: args, act: act, wait: wait });
    };
    if (turn < 8) {
      const kind = pick.of(['created', 'updated', 'updated', 'updated',
                            'deleted']);
      const args = Object.assign({ kind: kind, username: name,
        before: kind === 'created' ? {} : pick.of(pool),
        after: kind === 'deleted' ? {} : pick.of(pool),
        dn: pick.of(['', 'uid=' + name]), realm: 'default',
        issuer: pick.of(['', ISSUER]) }, context());
      push('observe', args, function () {
        last = risc.observe(Object.assign({}, args, {
          kind: kind === 'deleted' ? 'deleted:' + name : kind }));
        return last.map(function (due) {
          return Object.assign(dueOf(due), { act: due.act,
            account: due.row.accountId,
            entity: due.initiatingEntity });
        });
      });
    } else if (turn < 13) {
      const args = Object.assign({ act: pick.of(acts), username: name,
        application: pick.int(5) ? '' : 'app-1',
        dn: pick.of(['', 'uid=' + name]), realm: '', issuer: ISSUER,
        email: pick.of(['', 'a@x.example']), phone: pick.of(['', '+1200']),
        serviceAccount: pick.of([null, null, true, false]),
        values: pick.of([{}, { credential_type: 'pin' },
                         { 'new-value': 'z@x.example' }]) }, context());
      push('act', args, function () {
        last = risc.observeAct(Object.assign({}, args));
        return last.map(function (due) {
          return Object.assign(dueOf(due), { act: due.act,
            account: due.row.accountId,
            entity: due.initiatingEntity });
        });
      });
    } else if (turn < 14) {
      push('count', {}, function () {
        last.forEach(function (due) {
          risc.countOptMove(due);
        });
        return null;
      });
    } else if (turn < 15) {
      push('apply', {}, function () {
        last.forEach(function (due) {
          risc.applyDue(due);
        });
        return null;
      });
    } else if (turn < 17) {
      const type = pick.of(b.events.RISC_EVENTS);
      const payload = {};
      type.members.forEach(function (member) {
        if (pick.int(2)) {
          payload[member.name] = member.name === 'new-value' ? 'n@x.example'
            : pick.of(memberValues(member));
        }
      });
      const claims = { jti: 'j' + i, iss: ISSUER, events: {},
                       sub_id: pick.of(subjects) };
      claims.events[pick.int(15) ? type.uri : 'urn:x'] = payload;
      push('transmitted', { claims: claims, stream: pick.of(['st-1', ''])
      }, null);
      const step = steps[steps.length - 1];
      step.act = function () {
        const row = risc.noteTransmitted({ stream_id: step.args.stream },
                                         claims);
        return row ? { warnings: row.events[0].warnings } : null;
      };
    } else if (turn < 18) {
      push('due', {}, function () {
        return risc.optOutsDue();
      });
    } else if (turn < 19) {
      push('purge', {}, function () {
        return risc.purgeMarkers();
      });
    } else if (pick.int(3)) {
      push('reset', { id: name }, function () {
        return !!risc.reset(name);
      });
    } else if (pick.int(3) === 0) {
      push('clear', {}, function () {
        return risc.clear();
      });
    }
    if (pick.int(4) === 0) {
      push('own', { id: name, txn: 'tx' + i }, function () {
        risc.noteOwnAct(risc.get(name), 'tx' + i);
        return null;
      });
    }
    // What the register answers a reader, whatever the last step was.
    push('read', { subjects: subjects }, function () {
      return { ids: subjects.map(function (one) {
        return risc.accountIdOf(one);
      }), own: subjects.map(function (one) {
        return risc.ownAct(one, 'tx' + (i - 1));
      }), optOut: people.concat(['application:app-1']).map(function (one) {
        const out = risc.optOutOf(one);
        return { id: one, state: out.state, since: out.since,
                 next: out.moves[0] || null, why: out.why,
                 allowed: risc.optOutMoveAllowed(one, 'optIn') };
      }), gates: risc.list().map(function (row) {
        const uri = pick.of(b.events.RISC_EVENTS).uri;
        const gate = risc.gate(row, uri);
        return { id: row.accountId, uri: uri, send: gate.send,
                 why: gate.why, notApplicable: gate.notApplicable || '',
                 refused: risc.refusals(row, uri),
                 subject: risc.subjectFor(row, uri) };
      }) };
    });
  }
  return steps;
}

const RISC_HOWS = [
  {}, { invents: true },
  { over: { 'risc.maxAccountsTracked': 2, 'risc.eventsPerAccount': 2,
            'risc.historyPerAccount': 1 } },
  { over: { 'risc.autoEmit': false, 'risc.maxAccountsTracked': 1 } },
  { over: { 'risc.enabled': false } },
  { over: { 'risc.honourOptOut': false, 'risc.subjectFormat': 'email',
            'risc.includeReasons': true } },
  { over: { 'risc.autoEmitTypes': 'account-disabled,opt-out-initiated,' +
              'identifier-changed,nope,sessions-revoked',
            'risc.subjectFormat': 'phone_number' } },
  { inForce: { 'risc.googleSubjectType': true },
    over: { 'risc.recycleWindowDays': 0, 'risc.optOutDelayHours': 0,
            'risc.omitEventTimestamp': true } }
];

function registerRuns(b, map, hows, steps, runs, length) {
  const out = [];
  for (let seed = 1; seed <= runs; seed += 1) {
    now = NOW + seed * 1000;
    out.push(runOf(b, map, hows[seed % hows.length],
                   steps(b, chooser(seed * 7919), length)));
  }
  map.clear();
  return out;
}

// What the directory's model reads in each entry the runs use.
function entryFacts(b) {
  return entries().map(function (attributes) {
    return { attributes: attributes,
             uuid: String(b.DomainMap.fieldOf('DirectoryEntry', 'entryUuid',
                                              attributes) || ''),
             locked: b.DomainMap.fieldOf('Credential', 'lockedSince',
                                         attributes) !== undefined,
             service: b.risc.serviceAccountIn(attributes) };
  });
}

function mergeVectors(b, runs) {
  const rows = [];
  runs.forEach(function (run) {
    run.forEach(function (step) {
      step.rows.forEach(function (row) {
        rows.push(row[1]);
      });
    });
  });
  const pick = chooser(4242);
  const out = [];
  for (let i = 0; i < 1500; i += 1) {
    const mine = plain(pick.of(rows));
    const theirs = pick.int(3) ? plain(pick.of(rows))
      : Object.assign(plain(mine), { optOut: 'opt-out',
                                     optGen: pick.int(4),
                                     optBy: pick.of(['job', undefined]) });
    out.push({ mine: mine, theirs: plain(theirs),
               merged: plain(b.risc.RiscRegister.mergeRows(
                 plain(mine), plain(theirs))) });
  }
  return out;
}

// ---- token-claims-change --------------------------------------------------

function claimVectors(b) {
  const Classes = b.at('common/domain_classes');
  const CaepRegister = b.caep.CaepRegister;
  const deps = CaepRegister.defaultDeps();
  const catalogue = [
    { ldap: 'mail', claim: ['email'] }, { ldap: 'givenName',
                                          claim: ['given_name'] },
    { ldap: 'l', claim: ['address', 'locality'] },
    { ldap: 'st', claim: ['address', 'region'] }];
  const configured = [
    { attribute: 'departmentNumber', name: 'department', multi: false },
    { attribute: 'x-Tag', name: 'tags', multi: true }];
  let groups = null;
  let roles = null;
  const caep = new CaepRegister(Object.assign({}, deps, {
    claimAttributes: { rowsInRealm: function () {
      return catalogue;
    } },
    stats: { attributeClaimRows: function () {
      return configured;
    } },
    groupClaims: { groupsOf: function () {
      return groups;
    } },
    roles: { claimFor: function () {
      return roles;
    } }
  }));
  const maps = [{}, { mail: ['a@x'], stsmailverified: ['A@x'] },
    { mail: ['a@x'] }, { mail: ['b@x', 'c@x'], l: ['Paris'] },
    { l: ['Rome'], st: ['RM', ''], departmentnumber: ['', '7', '8'] },
    { 'x-tag': ['a', ''], givenname: [1, true],
      memberof: ['cn=a,ou=groups,dc=x'] },
    { memberof: ['cn=a,ou=groups,dc=x', 'cn=b,ou=groups,dc=x'],
      departmentnumber: [''] }];
  const facts = maps.map(function (map) {
    const mail = Classes.User.fromEntry(map).email;
    return { attributes: map,
             memberOf: Classes.DirectoryEntry.fromEntry(map).memberOf || [],
             email: mail === undefined ? null : mail,
             verified: String(Classes.PersonRecord.fromEntry(map)
               .mailVerified || '') };
  });
  const moved = [{ kind: 'claims', claims: { a: 1 } },
                 { kind: 'claims', claims: {} }, { kind: 'membership' },
                 { kind: 'membership', rolesMoved: true }, { kind: 'roles' }];
  maps.forEach(function (before) {
    maps.forEach(function (after) {
      moved.push({ kind: 'updated', before: before, after: after });
    });
  });
  const cases = [];
  [null, { claim: 'groups', values: ['g1'], enabled: true },
   { claim: 'roles', values: [], enabled: true },
   { claim: 'groups', values: ['g'], enabled: false },
   { claim: '', values: ['g'], enabled: true }].forEach(function (one) {
    [null, { roles: ['r1'] }, { grants: ['r2'] }].forEach(function (held) {
      [{}, { 'roles.claim': false }, { 'roles.claimName': 'grants' }
      ].forEach(function (over) {
        moved.forEach(function (notice) {
          ['alice', ''].forEach(function (name) {
            groups = one;
            roles = held;
            const claim = over['roles.claimName'] || 'roles';
            const answer = b.under({ over: over }, function () {
              return caep.claimsChangeFor(Object.assign(
                { username: name }, notice));
            });
            cases.push({ groups: one, roles: held && held[claim]
              ? held[claim] : null, how: { over: over }, notice: notice,
                         username: name,
                         claims: answer ? plain(answer.claims) : null });
          });
        });
      });
    });
  });
  return { catalogue: catalogue, configured: configured, facts: facts,
           cases: cases };
}

async function build(ROOT) {
  const b = bench(ROOT);
  b.caepNotice = function (args, session) {
    return { kind: args.kind, via: args.via, issuer: args.issuer,
             session: session, previous: { acr: args.previousAcr },
             req: { headers: { 'user-agent': args.userAgent } },
             byAdmin: args.byAdmin,
             expired: args.expired,
             initiatingEntity: args.initiatingEntity,
             reason: args.reason,
             classifyPrincipal: function (username) {
               return username === 'svc' ? { application: 'app-1' }
                 : username === 'wl' ? { workload: 'spiffe://x/y' } : null;
             } };
  };
  const signing = await setVectors(b);
  global.Date = HeldDate;
  try {
    const caep = registerRuns(b, b.maps['caep.register'], CAEP_HOWS,
                              caepSteps, 42, 40);
    const risc = registerRuns(b, b.maps['risc.register'], RISC_HOWS,
                              riscSteps, 64, 40);
    now = NOW;
    const out = { now: NOW, issuer: ISSUER, names: b.names,
             settings: settings(b), subjects: subjectVectors(b),
             events: eventVectors(b), sets: signing,
             documents: documentVectors(b), caep: caep, risc: risc,
             entries: entryFacts(b), merges: mergeVectors(b, risc),
             claims: claimVectors(b) };
    out.receive = await receiveVectors.build(b, CLOCK, chooser);
    out.raised = await raisedVectors.build(b, CLOCK, chooser);
    now = NOW;
    const made = await streamVectors.build(b, CLOCK, chooser);
    global.Date = RealDate;
    out.streams = made.vectors;
    out.auth = authVectors.build(b);
    out.streams.answers = await streamVectors.answered(b, made.bench);
    return out;
  } finally {
    global.Date = RealDate;
  }
}

module.exports = { build: build };
