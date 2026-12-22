// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/gnap-vectors.js
//
// ---------------------------------------------------------------------------
// GNAP, AS NODE READS AND JUDGES IT (#444, phase 8, the `gnap` slice): the
// vectors `rust/crates/sts-gnap/tests/gnap_vectors.rs` reads, run by
// `crypto-vectors.js` (`gnap-node.json`).
//
//   model     what each member set says of values that fit it and do not,
//             and every registry's names;
//   requests  the six documents, whole and changed one place at a time —
//             every member removed, and replaced with each of a list of
//             hostile values — and what the reader answers;
//   access    the token model changed the same way, the matcher over made
//             rights, the actor chain, the confirmation, and a presentation
//             with each of its parts wrong;
//   limits    the amounts, dates, durations, intervals and their periods,
//             a set of limits changed one place at a time, and pairs of
//             sets for what is raised;
//   rights    the judge over a catalogue and verdicts made here, with the
//             question it put to the policy;
//   merge     pairs of copies of one grant;
//   fields    structured field values, well formed and mangled;
//   digests   Content-Digest fields over a body;
//   keys      the key a member presents, changed one place at a time, over
//             every algorithm, as a JWK, a certificate, a thumbprint and a
//             reference;
//   proofs    requests proved by every method and algorithm, then altered,
//             and the two halves of a key rotation;
//   bindings  a certificate and the application it is held to;
//   pushes    addresses a push finish names, under each setting;
//   tokens    the five access token formats (gnap-token-vectors.js);
//   flows     whole grants, from the request to the end
//             (gnap-flow-vectors.js).
//
// The keys are made for each run and only their public halves are written.
//
// What is random is drawn from a seeded generator, so two runs write the
// same file. A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const LONG = 'x'.repeat(300);
// What each place of a document is replaced with, one at a time.
const HOSTILE = [null, true, false, 0, 1, -1, 1.5, '', 'x', ' ', 'a b',
  'a\u0000b', 'caf\u00e9', '\ud83d\ude00', LONG, 'https://as.example/a#f',
  'https://as.example/a', 'not a uri', 'data:image/png;base64,AA',
  'acct:a@example.com', [], [''], ['x'], ['x', 'x'], [1], [[]], [{}], {},
  { a: 1 }, { type: 'x' }, { constructor: 1 }];

// mulberry32: small, seeded, and the same on every machine.
function generator(seed) {
  let state = seed >>> 0;
  const next = function () {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const upto = function (n) {
    return Math.floor(next() * n);
  };
  return {
    upto: upto,
    chance: function (p) {
      return next() < p;
    },
    pick: function (list) {
      return list[upto(list.length)];
    },
    some: function (list) {
      return list.filter(function () {
        return next() < 0.5;
      });
    }
  };
}

function copy(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

// Every place in a document, as the list of steps to it.
function places(value, at) {
  let out = at.length ? [at] : [];
  if (value && typeof value === 'object') {
    Object.keys(value).forEach(function (key) {
      out = out.concat(places(value[key], at.concat([key])));
    });
  }
  return out;
}

function edited(value, at, change) {
  const out = copy(value);
  let node = out;
  at.slice(0, -1).forEach(function (step) {
    node = node[step];
  });
  change(node, at[at.length - 1]);
  return out;
}

// A document, and it changed one place at a time.
function variants(whole) {
  const out = [whole];
  places(whole, []).forEach(function (at) {
    out.push(edited(whole, at, function (node, key) {
      if (Array.isArray(node)) {
        node.splice(Number(key), 1);
      } else {
        delete node[key];
      }
    }));
    HOSTILE.forEach(function (value) {
      out.push(edited(whole, at, function (node, key) {
        node[key] = copy(value);
      }));
    });
  });
  // A member nobody described, in every object.
  [[]].concat(places(whole, [])).forEach(function (at) {
    const target = at.reduce(function (node, step) {
      return node[step];
    }, whole);
    if (target && typeof target === 'object' && !Array.isArray(target)) {
      out.push(edited({ v: whole }, ['v'].concat(at), function (node, key) {
        node[key]['x~/y'] = 'extra';
      }).v);
    }
  });
  return out;
}

function answers(errorCodes) {
  return function (value) {
    const code = value ? errorCodes.codeOf(value) : '';
    if (code) {
      return { code: code, why: value.why, error: value.gnapError,
               status: value.status };
    }
    return { value: value === undefined ? null : value };
  };
}

// ---------------------------------------------------------------------------

function modelVectors(at) {
  const GnapModel = at('gnap/gnap_model');
  const table = require(path.join(at.root, 'models/generated/gnap.json'));
  const sample = function (member) {
    if (member.values) {
      return member.values[0];
    }
    return { any: 'x', array: [], object: {}, integer: 1, string: 'x',
             number: 1.5, boolean: true }[member.types[0]];
  };
  const undeclared = [];
  table.members.forEach(function (set) {
    const whole = {};
    set.list.forEach(function (member) {
      whole[member.name] = sample(member);
      if (member.sets) {
        whole[member.name] = member.types[0] === 'array'
          ? [{ stray: 1 }, 1] : { stray: 1 };
      }
    });
    const cases = [whole, {}, null, [], 'x', Object.assign({ z: 1, 7: 2 },
                                                          whole)];
    set.list.forEach(function (member) {
      const less = Object.assign({}, whole);
      delete less[member.name];
      cases.push(less);
      [null, 1, 1.5, 'zzz', true, [], [1], {}].forEach(function (value) {
        const one = Object.assign({}, whole);
        one[member.name] = value;
        cases.push(one);
      });
    });
    cases.forEach(function (value) {
      undeclared.push({ id: set.id, value: value,
                        problems: GnapModel.undeclared(set.id, value) });
    });
  });
  return {
    undeclared: undeclared,
    registries: Object.keys(table.registries).map(function (id) {
      const values = GnapModel.registry(id);
      return { id: id, values: Array.isArray(values) ? values
                                                     : Object.keys(values) };
    }),
    errors: table.errors.map(function (one) {
      return one.code;
    })
  };
}

const ACCESS = [{ type: 'photo-api', actions: ['read', 'write'],
                  locations: ['https://rs.example/'],
                  datatypes: ['metadata'], identifier: 'a-1',
                  privileges: ['admin'],
                  limits: { amount: '10', currency: 'EUR' } }, 'dolphin'];
const INTERACT = { start: ['redirect', { mode: 'app' }, 'redirect'],
                   finish: { method: 'redirect', nonce: 'LKLTI25DK82FX4T4',
                             uri: 'https://client.example/cb',
                             hash_method: 'sha-512' },
                   hints: { ui_locales: ['en-US', 'fr'] },
                   acr: ['phr', 'phrh gold'] };
const SUBJECT = { sub_id_formats: ['iss_sub', 'opaque'],
                  assertion_formats: ['id_token'],
                  sub_ids: [{ format: 'aliases', identifiers: [
                    { format: 'opaque', id: 'J2G8G8O4AZ' },
                    { format: 'phone_number', phone_number: '+12065550100' },
                    { format: 'account', uri: 'acct:a@example.com' }] },
                            { format: 'iss_sub', iss: 'https://as.example',
                              sub: '1' }] };
const DOCUMENTS = {
  parseGrantRequest: {
    access_token: [{ label: 'one', access: ACCESS, flags: ['bearer'] },
                   { label: 'two', access: ['dolphin'] }],
    subject: SUBJECT,
    client: { key: { proof: 'httpsig', jwk: { kty: 'EC' } },
              class_id: 'web', display: {
                name: 'A client', uri: 'https://client.example/',
                logo_uri: 'data:image/png;base64,AAAA' } },
    user: { sub_ids: [{ format: 'email', email: 'a@example.com' }],
            assertions: [{ format: 'id_token', value: 'eyJ' }] },
    interact: INTERACT,
    existing_access_token: 'OS9M2PMHKUR64TB8N6BW7OZB8CDFONP219RP1LT0'
  },
  parseContinuation: { interact_ref: '4IFWWIKYBC2PQ6U56NL1' },
  parseModification: {
    access_token: { access: ACCESS, flags: ['bearer'] },
    subject: { sub_id_formats: ['opaque'] }, user: 'user-ref',
    interact: INTERACT
  },
  parseRotation: { key: { proof: 'httpsig', jwk: { kty: 'OKP' } } },
  parseIntrospection: { access_token: 'OS9M2PMH', proof: 'httpsig',
                        resource_server: { key: { proof: 'mtls' } },
                        access: ACCESS },
  parseRegistration: { access: ACCESS, resource_server: 'rs-1',
                       token_formats_supported: ['jwt-signed'],
                       token_introspection_required: true,
                       resource_owners: { 'a-1': 'alice' } }
};

function nested(depth) {
  let out = 'x';
  for (let i = 0; i < depth; i++) {
    out = { a: out };
  }
  return out;
}

function requestVectors(at) {
  const request = at('gnap/gnap_request');
  const read = answers(at('common/error_codes'));
  const out = [];
  Object.keys(DOCUMENTS).forEach(function (name) {
    const whole = DOCUMENTS[name];
    const cases = variants(whole).concat([null, [], 'x', 1, true, {}]);
    [11, 12, 13].forEach(function (depth) {
      cases.push(Object.assign({}, whole, { z: nested(depth) }));
    });
    cases.push(Object.assign({}, whole, {
      z: new Array(2100).fill(0).map(function (_unused, i) {
        return { a: i };
      })
    }));
    cases.push(JSON.parse('{"__proto__":{"a":1}}'));
    if (name === 'parseGrantRequest') {
      ['sub-ref', '', { sub_ids: [] }].forEach(function (user) {
        cases.push(Object.assign({}, whole, { user: user }));
      });
      cases.push(Object.assign({}, whole, { client: 'instance-1' }));
      cases.push(Object.assign({}, whole, { interact_ref: 'x' }));
      cases.push(Object.assign({}, whole, { access_token: [
        { label: 'a', access: ['x'] }, { label: 'a', access: ['x'] }] }));
      ['bearer', 'durable', 'split', 'made-up'].forEach(function (flag) {
        cases.push(Object.assign({}, whole, {
          access_token: { access: ['x'], flags: [flag, 'bearer'] } }));
      });
      Object.keys(request.HASH_METHODS).concat(['md5', 'SHA-256'])
        .forEach(function (method) {
          const one = copy(whole);
          one.interact.finish.hash_method = method;
          cases.push(one);
        });
      Object.keys(request.SUB_ID_FORMATS).forEach(function (format) {
        const one = copy(whole);
        const id = { format: format };
        request.SUB_ID_FORMATS[format].forEach(function (member) {
          id[member] = 'x';
        });
        one.subject.sub_ids = [id];
        cases.push(one);
      });
    }
    cases.forEach(function (body) {
      out.push({ parse: name, body: body,
                 answer: read(request[name](body, true)) });
    });
  });
  const acr = [undefined, null, '', 'phr', 'phrh', 'phr phrh', ['phrh'],
               ['phr', 'phrh gold'], 'a,b\u00a0c\ufeffd', [null, 1, 'x'], 5,
               ['phrh', 'phrh']]
    .map(function (value) {
      const found = request.interactAcrDemand(value);
      return { value: value, missing: value === undefined, answer: found };
    });
  return { cases: out, acr: acr, hashMethods: request.HASH_METHODS };
}

// ---------------------------------------------------------------------------

const TOKEN = { jti: 'j-1', iss: 'https://as.example', sub: 'alice',
                aud: ['https://rs.example/', 'rs-2'], instanceId: 'i-1',
                access: ACCESS, flags: ['durable'],
                cnf: { jkt: 'A'.repeat(43) }, iat: 1000, nbf: 1000,
                exp: 2000, label: 'one',
                act: { sub: 'bob', iss: 'https://as.example',
                       act: { sub: 'carol' } }, grant: 'g-1' };

function madeRight(random) {
  if (random.chance(0.2)) {
    return random.pick(['dolphin', 'whale']);
  }
  const out = { type: random.pick(['photo', 'photo', 'pay']) };
  const values = { actions: ['read', 'write', 'delete'],
                   locations: ['https://a', 'https://b'],
                   datatypes: ['x', 'y'], privileges: ['admin'] };
  Object.keys(values).forEach(function (dim) {
    if (random.chance(0.4)) {
      out[dim] = random.some(values[dim]);
    }
  });
  if (random.chance(0.3)) {
    out.identifier = random.pick(['1', '2']);
  }
  if (random.chance(0.2)) {
    out.custom = random.pick([{ b: 1, a: [2] }, { a: [2], b: 1 }, 1, 1.0,
                              'z']);
  }
  return out;
}

function accessVectors(at) {
  const access = at('gnap/gnap_access');
  const read = answers(at('common/error_codes'));
  const random = generator(9635);
  const models = variants(TOKEN).concat([
    null, [], Object.assign({}, TOKEN, { flags: ['bearer'], cnf: null }),
    Object.assign({}, TOKEN, { cnf: { 'x5t#S256': 'B'.repeat(43) } }),
    Object.assign({}, TOKEN, { cnf: { kid: 'k-1' } }),
    Object.assign({}, TOKEN, { cnf: { kid: 'k-1', jkt: 'A'.repeat(43) } }),
    Object.assign({}, TOKEN, { exp: 253402300799 }),
    Object.assign({}, TOKEN, { exp: 253402300800 }),
    Object.assign({}, TOKEN, { act: [16, 17].map(function (n) {
      return nested(n);
    })[0] })
  ]).concat([16, 17].map(function (n) {
    let act = null;
    for (let i = 0; i < n; i++) {
      act = act ? { sub: 's' + i, act: act } : { sub: 's' + i };
    }
    return Object.assign({}, TOKEN, { act: act });
  })).map(function (model) {
    return { model: model, answer: read(access.validateModel(model)) };
  });
  const lists = function () {
    const out = [];
    for (let n = random.upto(4); n > 0; n--) {
      out.push(madeRight(random));
    }
    return out;
  };
  const covers = [];
  for (let i = 0; i < 3000; i++) {
    const granted = lists();
    const required = random.chance(0.05) ? random.pick([null, 'x', {}, [{}],
                                                       [1]]) : lists();
    covers.push({ granted: granted, required: required,
                  covers: access.accessCovers(granted, required),
                  union: Array.isArray(required)
                    ? access.union(granted, required) : null,
                  intersect: Array.isArray(required)
                    ? access.intersect(granted, required) : null });
  }
  const many = function (n) {
    return new Array(n).fill(0).map(function (_unused, i) {
      return 'v' + i;
    });
  };
  const wide = { type: 'photo', actions: many(40), locations: many(40),
                 datatypes: [] };
  [[wide], [Object.assign({}, wide, { actions: many(20) }),
            Object.assign({}, wide, { actions: many(40).slice(20) })]]
    .forEach(function (granted) {
      covers.push({ granted: granted, required: [wide],
                    covers: access.accessCovers(granted, [wide]) });
    });
  const cnf = ['jkt:' + 'A'.repeat(43), 'x5t:' + 'A'.repeat(43),
               'jkt:' + 'A'.repeat(42), 'kid:a', 'kid:', 'kid:a:b',
               'kid:a\nb', 'kid:a\u2028b', 'foo:a', '', ':a', 'jkt',
               'x5t#S256:' + 'A'.repeat(43), 'jkt:' + 'A'.repeat(42) + '=']
    .map(function (text) {
      const found = access.cnfFromString(text);
      return { text: text, cnf: found,
               back: found ? access.cnfToString(found) : null };
    });
  const presentations = [];
  const key = { jkt: 'A'.repeat(43) };
  const contexts = [];
  [1500, 999, 1000, 1999, 2000].forEach(function (now) {
    contexts.push({ now: now, audience: 'rs-2', presentedKey: key });
  });
  ['rs-2', 'rs-3', null].forEach(function (audience) {
    [key, null, { jkt: 'B'.repeat(43) }, { kid: 'A'.repeat(43) }]
      .forEach(function (presented) {
        [undefined, null, [], ['dolphin'], ['whale'], 'x',
         [{ type: 'photo-api', actions: ['read'] }]]
          .forEach(function (needed) {
            contexts.push({ now: 1500, audience: audience,
                            presentedKey: presented,
                            requiredAccess: needed });
          });
      });
  });
  const narrowed = [undefined, { exp: 1400 }, { nbf: 1600 },
                    { audience: [[], ['rs-2']] },
                    { audience: [['rs-2'], ['rs-9']] },
                    { access: [ACCESS, ['dolphin']] }];
  [TOKEN, Object.assign({}, TOKEN, { aud: [], cnf: null, nbf: null,
                                     flags: ['bearer'] })]
    .forEach(function (model) {
      contexts.forEach(function (context) {
        narrowed.forEach(function (lists) {
          presentations.push({ model: model, context: context, lists: lists,
            answer: read(access.checkPresentation(model, context, lists)) });
        });
      });
    });
  return { models: models, covers: covers, cnf: cnf,
           presentations: presentations };
}

// ---------------------------------------------------------------------------

const LIMITS = { amount: '100.50', currency: 'EUR', count: 5,
                 receiver: ['a', 'b'],
                 interval: 'R12/2026-01-31T00:00:00Z/P1M',
                 window: { notBefore: '2026-01-01T00:00:00Z',
                           notAfter: '2026-12-31T00:00:00Z' },
                 custom: { a: 1, b: [2] } };

const SWAPS = {
  amount: ['0', '100.5', '100.500001', '99', 100.5, 1e21, 1e-7, '-1', '1.',
           '1.0000001', '9'.repeat(18), '9'.repeat(19), '.5', '1e2', 5e-324],
  currency: ['EUR', 'USD', 'eur', 'EURO'],
  count: [0, 4, 5, 6, 1.5, -1, '4', 9007199254740991, 9007199254740992],
  receiver: ['a', 'c', ['a'], ['a', 'c'], [], [''], new Array(65).fill('a'),
             'x'.repeat(512), 'x'.repeat(513), 'a\u0007'],
  interval: ['R12/2026-01-31T00:00:00Z/P1M', 'R/2026-01-31T00:00:00Z/P1M',
             'R13/2026-01-31T00:00:00Z/P1M', 'R1/2026-01-31T00:00:00Z/P2M',
             'R1/2026-01-31T00:00:00Z/P30D', 'R1/2026-02-01T00:00:00Z/P1M',
             'R0/2026-01-31T00:00:00Z/P1M', 'P1M'],
  window: [{}, { notBefore: '2026-01-01T00:00:00Z' },
           { notAfter: '2026-12-31T00:00:00Z' },
           { notBefore: '2026-02-01T00:00:00+01:00',
             notAfter: '2026-03-01T00:00:00Z' },
           { notBefore: '2025-02-01T00:00:00Z',
             notAfter: '2026-03-01T00:00:00Z' },
           { notBefore: '2026-03-01T00:00:00Z',
             notAfter: '2026-03-01T00:00:00Z' },
           { notBefore: '2026-01-01T00:00:00Z', other: 1 }],
  custom: [{ b: [2], a: 1 }, { a: 1 }, 'x']
};

const DATES = ['2026-01-31T00:00:00Z', '2026-02-30T00:00:00Z',
  '2026-02-32T00:00:00Z', '2024-02-29T23:59:59.999999999Z',
  '2026-01-31T24:00:00Z', '2026-01-31T24:00:01Z', '2026-01-31T23:60:00Z',
  '2016-12-31T23:59:60Z', '2026-13-01T00:00:00Z', '2026-00-01T00:00:00Z',
  '2026-01-00T00:00:00Z', '0000-01-01T00:00:00Z', '9999-12-31T23:59:59Z',
  '2026-01-31T00:00:00+14:00', '2026-01-31T00:00:00-23:59',
  '2026-01-31T00:00:00+24:00', '2026-01-31T00:00:00+23:60',
  '2026-01-31T00:00:00-00:00', '1969-12-31T23:59:59.5Z',
  '2026-01-31t00:00:00Z', '2026-01-31T00:00:00z', '2026-01-31 00:00:00Z',
  '2026-01-31', '2026-01-31T00:00Z', '2026-01-31T00:00:00.Z',
  '2026-01-31T00:00:00.1234567890Z', '2026-01-31T00:00:00Z\n',
  '\u0662026-01-31T00:00:00Z', '2026-01-31T25:00:00Z',
  '2026-01-31T00:00:00+99:99', ''];

const DURATIONS = ['P1Y', 'P1M', 'P1W', 'P1D', 'PT1H', 'PT1M', 'PT1S', 'P',
  'PT', 'P1DT', 'P0D', 'P1Y2M3W4DT5H6M7S', 'P1.5D', '-P1D', 'P1M1Y',
  'P9999999Y', 'P10000000Y', 'PT999999999S', 'P1D ', 'p1d', 'P1S', ''];

function limitVectors(at) {
  const AccessLimits = at('common/access_limits');
  const shapes = variants(LIMITS).concat([null, [], 'x', {}]);
  Object.keys(SWAPS).forEach(function (member) {
    SWAPS[member].forEach(function (value) {
      shapes.push(Object.assign({}, LIMITS, { [member]: value }));
      shapes.push({ [member]: value });
    });
  });
  const pairs = [];
  const well = shapes.filter(function (one) {
    return one && typeof one === 'object' && !Array.isArray(one) &&
      !AccessLimits.problem(one);
  });
  well.concat([undefined, null]).forEach(function (was, i) {
    shapes.forEach(function (now, j) {
      if (i % 9 === 0 || j % 17 === 0 || was === undefined || was === null) {
        pairs.push([was, now]);
      }
    });
    pairs.push([was, undefined]);
    pairs.push([LIMITS, was]);
  });
  const units = SWAPS.amount.concat([1, 0.1, '007', 'x', null, true, ' 1',
                                     '1,5', 123456789.123456])
    .map(function (value) {
      const found = AccessLimits.units(value);
      return { value: value, units: found === null ? null : String(found),
               decimal: found === null ? null
                 : [AccessLimits.decimal(found), AccessLimits.decimal(-found)]
      };
    });
  const intervals = [];
  ['R/', 'R3/', 'R1/', 'R0/', 'R12345678/', ''].forEach(function (head) {
    DATES.slice(0, 5).forEach(function (date) {
      ['P1M', 'P1Y1D', 'PT1H', 'P2W', 'P9999999Y', 'P0D'].forEach(
        function (duration) {
          intervals.push(head + date + '/' + duration);
        });
    });
  });
  const periods = [];
  intervals.forEach(function (text) {
    const start = AccessLimits.timeOf(text.split('/')[1]) || 1769817600;
    [-1, 0, 1, 3599, 3600, 86400, 2419200, 2629746, 31536000, 31622400,
     94608000, 1e9, 1e11].forEach(function (after) {
      const now = start + after;
      periods.push({ interval: text, now: now,
                     answer: AccessLimits.periodAt(text, now) });
    });
  });
  return {
    units: units,
    times: DATES.map(function (text) {
      return { text: text, time: AccessLimits.timeOf(text) };
    }),
    durations: DURATIONS.map(function (text) {
      return { text: text, duration: AccessLimits.durationOf(text) };
    }),
    periods: periods,
    shapes: shapes.map(function (one) {
      return { limits: one, problem: AccessLimits.problem(one),
               rows: AccessLimits.rows(one) };
    }),
    raised: pairs.map(function (pair) {
      return { was: pair[0], now: pair[1],
               raised: AccessLimits.raised(pair[0], pair[1]) };
    })
  };
}

// ---------------------------------------------------------------------------

const CATALOGUE = {
  photo: { identifier: 'https://rs.example', bearer: false,
           maxLifetimeS: 600, acr: ['gold'], interaction: 'always',
           consentActions: ['write'], derivableFrom: ['pay'],
           introspectionClaims: ['sub'],
           identifiers: ['https://a', 'https://b'],
           actions: ['read', 'write', 'delete'], datatypes: ['x', 'y'] },
  pay: { identifier: 'https://pay.example', bearer: null, acr: [],
         interaction: '' },
  ssf: { identifier: '', builtIn: true },
  whale: { identifier: 'https://rs.example' }
};

const VERDICT_CODES = ['STS-GNAP-0111', 'STS-GNAP-0112', 'STS-GNAP-0719',
  'STS-GNAP-0810', 'STS-GNAP-0811', 'STS-GNAP-0816', 'STS-GNAP-0861',
  'STS-GNAP-0863', 'STS-GNAP-0817', ''];

function rightsVectors(at) {
  const errorCodes = at('common/error_codes');
  const helpers = at('common/helpers');
  const applications = at('common/applications');
  const Rights = at('gnap/gnap_rights');
  const ssfScopes = at('common/ssf_scopes');
  const read = answers(errorCodes);
  const random = generator(9767);
  const out = [];
  const kinds = ['definition', 'location', 'limits-undeclared', 'limits',
                 'limits-value'];
  for (let i = 0; i < 1500; i++) {
    const seen = { question: null, leftOut: [] };
    const said = [];
    const fields = {
      gnapAllowedAccess: random.some(['photo', 'dolphin', 'ssf']),
      gnapClassId: random.chance(0.3) ? 'web' : undefined,
      gnapBearerTokens: random.pick([undefined, 'TRUE', 'FALSE'])
    };
    const DomainMap = at('common/domain_map');
    const app = { identifier: 'client-' + random.upto(3), fields: fields };
    const field = function (name) {
      const value = DomainMap.fieldOf('GnapClient', name, app.fields);
      return value === undefined || value === null || value === '' ? []
        : (Array.isArray(value) ? value : [value]).map(String);
    };
    const broken = random.chance(0.1) ? random.pick(kinds) : '';
    const deps = Object.assign(Rights.GnapRights.defaultDeps(), {
      log: helpers.log,
      config: { value: function () {
        return undefined;
      } },
      applications: applications,
      audit: { failure: function (code, row) {
        seen.leftOut.push({ code: code, target: row.target,
                            summary: row.summary, detail: row.detail });
      } },
      gate: { checkGnapRights: function (asked) {
        seen.question = copy({ subject: asked.subject, stage: asked.stage,
                               rights: asked.rights });
        asked.rights.forEach(function () {
          const verdict = random.pick(['grant', 'grant', 'grant', 'narrow',
                                       'refuse']);
          said.push({ verdict: verdict,
                      code: verdict === 'grant' ? ''
                        : random.pick(VERDICT_CODES),
                      drop: { actions: random.some(['read', 'write',
                                                    'delete']),
                              locations: random.some(['https://a']) },
                      interaction: random.pick(['none', 'none', 'skippable',
                                                'always']),
                      acr: random.some(['gold', 'silver']),
                      maxLifetimeS: random.pick([null, 60, 600, 30.5]) });
        });
        if (random.chance(0.03)) {
          said.pop();
        }
        return { verdicts: said };
      } },
      scopePolicy: {
        isProtected: function (name) {
          return name === 'dolphin' || name === 'pay';
        },
        declares: function (_client, name) {
          return name === 'pay';
        }
      },
      catalogue: {
        typeOf: function (name) {
          return Object.prototype.hasOwnProperty.call(CATALOGUE, name)
            ? CATALOGUE[name] : null;
        },
        conformance: function (right, _entry, where) {
          return broken && right.type === 'photo'
            ? { kind: broken, problem: where + ' ' + JSON.stringify(right) }
            : { kind: '', problem: '' };
        }
      },
      store: { resourceByReference: function (name) {
        return name === 'whale' ? {} : null;
      } },
      ownership: { facts: function (right, targets, approver) {
        return { known: true, type: right.type, targets: targets,
                 approver: approver };
      } },
      stepUp: { meets: function (one, session) {
        return session.acr === one;
      } }
    });
    const rights = new Rights.GnapRights(deps);
    const tokens = [];
    for (let n = random.upto(3); n >= 0; n--) {
      const one = { access: [] };
      if (random.chance(0.5)) {
        one.label = 'l' + n;
      }
      one.bearer = random.chance(0.3);
      for (let m = random.upto(4); m > 0; m--) {
        const right = random.chance(0.1)
          ? { type: 'ssf', actions: random.pick([undefined, [], ['read'],
                                                 ['write', 'x']]) }
          : madeRight(random);
        if (typeof right === 'object' && random.chance(0.3)) {
          right.limits = random.pick([LIMITS, { count: 1 }, 'x', null,
                                      { amount: 5, currency: 'EUR' }]);
        }
        one.access.push(copy(right));
      }
      tokens.push(one);
    }
    const context = {
      app: app,
      approver: random.pick(['', 'alice']),
      approval: random.pick([undefined, 'approved', 'skipped',
                             'remembered']),
      session: random.pick([undefined, {}, { acr: 'gold', amr: ['pwd'] },
                            { acr: 'silver', amr: 'x' }]),
      risk: random.pick([undefined, {}, { level: 'high', signals: ['a'] }]),
      device: random.pick([undefined, {}, {
        status: 'suspended', compliance: 'compliant', attestation: 'tpm',
        ownerKind: 'person', ownerName: 'alice' }]),
      targetsOf: function (access) {
        return ['rs-' + access.length];
      },
      formatOf: function (access, targets) {
        return access.length + targets[0];
      }
    };
    const stage = random.pick(['request', 'issue']);
    const conforms = rights.conformanceRefusal(tokens);
    const answer = rights.judge(tokens, context, stage);
    const code = errorCodes.codeOf(answer);
    out.push({
      tokens: tokens, context: copy(context), stage: stage, broken: broken,
      client: { allowed: field('allowedAccess'),
                classId: field('classId')[0] || '',
                bearerRefused: field('bearerTokens')[0] === 'FALSE' },
      conforms: conforms ? read(conforms) : null,
      question: seen.question, verdicts: said, leftOut: seen.leftOut,
      answer: code ? read(answer) : { value: {
        tokens: answer.tokens, narrowed: answer.narrowed,
        dropped: answer.dropped, requirement: answer.requirement } }
    });
  }
  const raised = [];
  const forLimits = new Rights.GnapRights(Rights.GnapRights.defaultDeps());
  const some = function () {
    const list = [];
    for (let n = random.upto(4); n > 0; n--) {
      const right = { type: random.pick(['photo', 'pay']) };
      if (random.chance(0.4)) {
        right.identifier = random.pick(['1', '2']);
      }
      if (random.chance(0.8)) {
        right.limits = { count: random.upto(4) };
      }
      list.push(random.chance(0.1) ? 'dolphin' : right);
    }
    return list;
  };
  for (let i = 0; i < 1000; i++) {
    const granted = some();
    const requested = some();
    raised.push({ granted: granted, requested: requested,
                  raised: forLimits.limitsRaised(granted, requested) });
  }
  return { catalogue: CATALOGUE, judged: out, raised: raised,
           ssf: { read: ssfScopes.configuredRead(),
                  write: ssfScopes.configuredWrite() } };
}

// ---------------------------------------------------------------------------

function mergeVectors(at) {
  const GrantMerge = at('gnap/grant_merge');
  const random = generator(1669);
  const grant = function () {
    const out = { id: 'g', rev: random.upto(4), updatedAt: random.upto(4),
                  polls: random.upto(9), continuationSeq: random.upto(3),
                  continuationHash: 'h' + random.upto(9),
                  tokens: random.some(['a', 'b', 'c']),
                  state: random.pick(['pending', 'approved', 'finalized']) };
    const maybe = { continueNotBefore: random.upto(9),
                    decision: random.pick([null, { approved: true },
                                           { approved: false }]),
                    decisionSeq: random.upto(3), ro: 'r' + random.upto(3),
                    expiresAt: random.upto(9), lastDenial: null,
                    finalization: random.pick([null, { reason: 'revoked',
                      at: random.upto(3) }, { reason: 'done',
                      at: random.upto(3) }]) };
    Object.keys(maybe).forEach(function (name) {
      if (random.chance(0.6)) {
        out[name] = maybe[name];
      }
    });
    if (random.chance(0.9)) {
      out.history = new Array(random.upto(30)).fill(0).map(function () {
        return { at: random.upto(20), what: random.pick(['x', 'y']) };
      });
    }
    if (random.chance(0.05)) {
      delete out.tokens;
    }
    return out;
  };
  const cases = [[null, { a: 1 }], [{ a: 1 }, null], [null, null]];
  for (let i = 0; i < 1500; i++) {
    cases.push([grant(), grant()]);
  }
  return cases.map(function (pair) {
    return { mine: pair[0], theirs: pair[1],
             merged: GrantMerge.merge(pair[0], pair[1]) };
  });
}

// ---------------------------------------------------------------------------
// Client keys and their proofs.
// ---------------------------------------------------------------------------

const NOW = 1790000000;
const BASE = 'https://as.example';
const OCTET = Buffer.from('0123456789abcdef0123456789abcdef');

function b64u(value) {
  return Buffer.from(value).toString('base64url');
}

function fieldVectors(at) {
  const sf = at('common/structured_fields');
  const random = generator(8941);
  const seeds = ['a, b;c, (d "e");f=1', 'sha-256=:AAEC:, x', '1.5, -2, ?0',
    '"a\\"b\\\\c";x="y"', 'sig1=("@method" "@target-uri";req);created=1;' +
      'keyid="k"', 'a=1, a=2, b;q=0.500', '(  )', '()', '( a b )', '(a b',
    '(a"b")', ':AA==:', ':AA:', ':A:', ':AAA==:', ':A=A:', ':AB CD:', '?1',
    '?2', '?', '-', '--1', '1.', '1.2345', '1234567890123456',
    '123456789012345', '1234567890123.1', '123456789012.125', '0.5', '-0.0',
    '00012', '"abc', '"a\\', '"a\\n"', '"\u00e9"', 'caf\u00e9',
    'a,', 'a ,b', 'a\t,\tb', 'a b', 'A', 'a.b/c:d', '*a', '*a=1', 'a=',
    'a;;b', 'a; b=1', 'a;b =1', 'a;B', '_a', '', ' ', '  a  ', ',', ';a',
    '1;a;a=2', 'a=(1 2);x, b=?1;y', '9.9995', '-1.0005'];
  const alphabet = 'ab1 .-"\\:?=;,()*A/+\t_'.split('');
  const inputs = seeds.slice();
  for (let i = 0; i < 6000; i++) {
    const letters = random.pick(seeds).split('');
    for (let k = random.upto(3); k >= 0; k--) {
      const where = random.upto(letters.length + 1);
      letters.splice(where, random.upto(2), random.pick(alphabet));
    }
    inputs.push(letters.join(''));
  }
  const kinds = { list: ['parseList', 'serializeList'],
                  dictionary: ['parseDictionary', 'serializeDictionary'],
                  item: ['parseItem', 'serializeItem'] };
  const out = [];
  inputs.forEach(function (input) {
    Object.keys(kinds).forEach(function (kind) {
      const row = { kind: kind, input: input };
      try {
        const read = sf[kinds[kind][0]](input);
        row.text = sf[kinds[kind][1]](read);
      } catch (e) {
        row.why = e.message;
      }
      out.push(row);
    });
  });
  return out;
}

function digestVectors(at) {
  const stsCrypto = at('common/crypto');
  const errorCodes = at('common/error_codes');
  const body = '{"a":1}';
  const right = stsCrypto.contentDigest(body, 'sha-256');
  const long = stsCrypto.contentDigest(body, 'sha-512');
  const values = [undefined, '', ' ', right, long, right + ', ' + long,
    right.replace(/:.{4}/, ':AAAA'), right + ', sha-512=:AAAA:',
    'sha-256=abc', 'sha-256', 'sha-256="x"', 'sha-256=()', 'md5=:AAAA:',
    'sha-256=:AAAA', 'SHA-256=:AAAA:', 'sha-256=:AAAA:, ' + right,
    right + ', sha-256=:AAAA:', right + ';x=1', 'x=1, ' + right];
  const out = [];
  values.forEach(function (value) {
    [['sha-256'], ['sha-512'], ['sha-256', 'sha-512'],
     ['md5']].forEach(function (accepted) {
      const got = stsCrypto.verifyContentDigest(value, Buffer.from(body),
                                                { accepted: accepted });
      out.push({ value: value, body: body, accepted: accepted,
                 out: got.ok ? { ok: true }
                   : { code: errorCodes.codeOf(got), why: got.why } });
    });
  });
  return out;
}

// One DER element.
function der(tag, parts) {
  const content = Buffer.concat([].concat(parts));
  const n = content.length;
  const length = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
  return Buffer.concat([Buffer.from([tag].concat(length)), content]);
}

// A certificate over any key. Its signature is not one: nothing read here
// asks who signed it.
function certificateOver(spki, cn, serial) {
  const oid = function (hex) {
    return der(0x06, Buffer.from(hex, 'hex'));
  };
  const name = der(0x30, der(0x31, der(0x30, [oid('550403'),
                                             der(0x0c, Buffer.from(cn))])));
  const algorithm = der(0x30, oid('2a8648ce3d040302'));
  const time = function (text) {
    return der(0x17, Buffer.from(text));
  };
  const body = der(0x30, [der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.from([serial])), algorithm, name,
    der(0x30, [time('250101000000Z'), time('490101000000Z')]), name, spki]);
  return der(0x30, [body, algorithm,
                    der(0x03, Buffer.concat([Buffer.from([0]),
                                             Buffer.alloc(64, 1)]))]);
}

const CLASSICAL = [
  ['RS256', 'rsa', { modulusLength: 2048 }],
  ['RS512', 'rsa', { modulusLength: 2048 }],
  ['PS256', 'rsa', { modulusLength: 2048 }],
  ['PS512', 'rsa', { modulusLength: 2048 }],
  ['ES256', 'ec', { namedCurve: 'P-256' }],
  ['ES384', 'ec', { namedCurve: 'P-384' }],
  ['ES512', 'ec', { namedCurve: 'P-521' }],
  ['EdDSA', 'ed25519', {}],
  ['EdDSA', 'ed448', {}]
];

// Every kind of client key: how it signs, and the members that name it.
function clientKeys(at) {
  const nodeCrypto = require('crypto');
  const stsCrypto = at('common/crypto');
  const pqJose = at('common/pq_jose');
  const registry = at('common/crypto_impl/algorithm_registry');
  const spkiOf = function (pem) {
    return Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, ''), 'base64');
  };
  let serial = 1;
  const made = CLASSICAL.map(function (row) {
    const pair = nodeCrypto.generateKeyPairSync(row[1], row[2]);
    return { alg: row[0], jwk: pair.publicKey.export({ format: 'jwk' }),
             signer: pair.privateKey,
             spki: pair.publicKey.export({ type: 'spki', format: 'der' }) };
  }).concat(registry.postQuantumJoseNames().map(function (alg) {
    const pair = pqJose.generate(alg);
    return { alg: alg, jwk: { kty: 'AKP', alg: alg, pub: b64u(pair.pub) },
             signer: pair.priv,
             spki: spkiOf(stsCrypto.pqcX509PublicPem(
               String(registry.spelling(alg, 'x509')), pair.pub)) };
  }));
  return made.map(function (one, i) {
    const cert = certificateOver(one.spki, 'client-' + i, serial++);
    return Object.assign(one, { cert: cert, jwk: Object.assign(
      { kid: 'k' + i, alg: one.alg }, one.jwk) });
  });
}

function keyMember(key, proof) {
  return { proof: proof, jwk: key.jwk };
}

function keyVectors(at, made) {
  const errorCodes = at('common/error_codes');
  const keys = at('gnap/gnap_keys');
  const nodeCrypto = require('crypto');
  const stsCrypto = at('common/crypto');
  const answer = answers(errorCodes);
  const rsa = made[0];
  const curve = made[4];
  const pem = function (bytes) {
    return '-----BEGIN CERTIFICATE-----\n' + bytes.toString('base64') +
      '\n-----END CERTIFICATE-----\n';
  };
  const small = nodeCrypto.generateKeyPairSync('ec',
                                               { namedCurve: 'secp256k1' });
  const documents = [];
  made.forEach(function (key) {
    documents.push(keyMember(key, 'httpsig'),
                   { proof: 'mtls', cert: pem(key.cert) },
                   { proof: 'mtls', 'cert#S256':
                       stsCrypto.certificateThumbprint(key.cert) });
    made.forEach(function (other) {
      documents.push({ proof: 'jws', jwk: Object.assign({}, key.jwk,
                                                { alg: other.alg }) });
    });
  });
  [keyMember(curve, 'httpsig'), keyMember(rsa, { method: 'httpsig',
     alg: 'rsa-v1_5-sha256', 'content-digest-alg': 'sha-512' }),
   keyMember(made[7], 'jwsd'), keyMember(made[9], 'jws'),
   { proof: 'mtls', cert: curve.cert.toString('base64') },
   { proof: 'mtls', 'cert#S256': 'A'.repeat(43) }].forEach(function (one) {
    variants(one).forEach(function (variant) {
      documents.push(variant);
    });
  });
  ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'].forEach(
    function (name) {
      documents.push({ proof: 'jws',
                       jwk: Object.assign({}, curve.jwk, { [name]: null }) });
    });
  ['mtls', 'jwsd', 'jws', 'toString', 'constructor'].forEach(
    function (method) {
      documents.push(keyMember(curve, method),
                     keyMember(curve, { method: method, alg: 'x',
                                        'content-digest-alg': 'y' }));
    });
  documents.push(
    { proof: 'httpsig', jwk: curve.jwk, cert: pem(curve.cert) },
    { proof: 'httpsig' }, { proof: 'httpsig', cert: pem(curve.cert) + 'AA' },
    { proof: 'httpsig', cert: pem(curve.cert.subarray(0, 100)) },
    { proof: 'mtls', cert: certificateOver(small.publicKey.export(
      { type: 'spki', format: 'der' }), 'k1', 99).toString('base64') },
    { proof: 'jws', jwk: { kty: 'oct', k: 'AAAA', alg: 'HS256', kid: 'x' } },
    { proof: 'jws', jwk: Object.assign({}, curve.jwk, { alg: 'HS256' }) },
    { proof: 'jws', jwk: Object.assign({}, curve.jwk, { use: 'enc' }) });
  const shown = function (got) {
    if (!got.ok) {
      return answer(got);
    }
    return { value: { method: got.proof.method, params: got.proof.params,
                      format: got.format, identity: got.identity,
                      thumbprint: got.thumbprint, alg: got.alg,
                      reference: got.reference,
                      confirmation: keys.confirmationOf(got) } };
  };
  const out = documents.map(function (key) {
    return { key: key, out: shown(keys.describe(key)) };
  });
  const references = [null, { secret: 's', proof: 'jws' },
    { secret: 's' }, { secret: 's', alg: 'HS512', proof: 'mtls' },
    { secret: 's', proof: 'x' }, { key: keyMember(curve, 'jws') },
    { key: 'another' }, { key: null }, { key: {} }];
  references.forEach(function (resolved) {
    ['ref-1', ''].forEach(function (key) {
      out.push({ key: key, resolved: resolved,
                 out: shown(keys.describe(key, {
                   resolveReference: function () {
                     return resolved;
                   } })) });
    });
  });
  return out;
}

function proofVectors(at, made) {
  const errorCodes = at('common/error_codes');
  const stsCrypto = at('common/crypto');
  const sf = at('common/structured_fields');
  const keys = at('gnap/gnap_keys');
  const GnapProof = at('gnap/gnap_proof').GnapProof;
  const nodeCrypto = require('crypto');
  const out = [];
  const jwsName = { 'hmac-sha256': 'HS256', 'rsa-v1_5-sha256': 'RS256',
    'rsa-pss-sha512': 'PS512', 'ecdsa-p256-sha256': 'ES256',
    'ecdsa-p384-sha384': 'ES384', ed25519: 'EdDSA' };
  const over = function (alg, signer, input) {
    const bytes = Buffer.from(input, 'latin1');
    const name = jwsName[alg] || alg;
    const hash = 'sha' + name.slice(2);
    switch (/^(RS|PS|ES|HS)\d+$/.test(name) ? name.slice(0, 2) : name) {
      case 'HS':
        return nodeCrypto.createHmac(hash, signer).update(bytes).digest();
      case 'RS':
        return nodeCrypto.sign(hash, bytes, signer);
      case 'PS':
        return nodeCrypto.sign(hash, bytes, { key: signer,
          padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: nodeCrypto.constants.RSA_PSS_SALTLEN_DIGEST });
      case 'ES':
        return nodeCrypto.sign(hash, bytes, { key: signer,
                                              dsaEncoding: 'ieee-p1363' });
      case 'EdDSA':
        return nodeCrypto.sign(null, bytes, signer);
      default:
        return stsCrypto.jwsSignatureOver(name, signer, bytes);
    }
  };
  const proofFor = function (peer) {
    return new GnapProof(Object.assign(GnapProof.defaultDeps(), {
      baseUrlOf: function () {
        return BASE;
      },
      nowSec: function () {
        return NOW;
      },
      store: { rememberOutcome: function () {
        return 'new';
      } },
      mtls: {
        peerCertificate: function () {
          return peer ? { raw: Buffer.from(peer.der, 'base64') } : null;
        },
        peerVerified: function () {
          return { verified: peer.verified, error: peer.error, why: peer.why };
        },
        issuedIdentityOf: function () {
          return peer.issued || {};
        }
      }
    }));
  };
  const judge = function (request, how) {
    const row = Object.assign({ request: request }, how);
    const req = { method: request.method, url: request.url,
                  headers: request.headers,
                  rawBody: Buffer.from(request.body, 'base64') };
    const proof = proofFor(how.peer);
    const body = proof.readBody(req);
    row.token = proof.presentedToken(req);
    row.read = body.ok ? { json: body.json, jose: body.jose }
      : answers(errorCodes)(body);
    if (body.ok) {
      const described = function (key) {
        return keys.describe(key, { resolveReference: function () {
          return how.resolved ? { secret: OCTET, alg: how.resolved.alg,
                                  proof: how.resolved.proof } : null;
        } });
      };
      const got = proof.verifyRequest(req, body, described(how.key), {
        accessToken: how.accessToken || null, mtlsTrust: how.trust,
        rotation: how.next ? described(how.next) : null });
      row.out = got.ok ? { ok: true } : answers(errorCodes)(got);
    }
    out.push(row);
  };
  const altered = function (request, change) {
    const next = copy(request);
    change(next);
    return next;
  };
  // A request signed with exactly this Signature-Input member.
  const signedAs = function (request, label, input, alg, signer) {
    return altered(request, function (next) {
      let base = '';
      // A member that is not a list has no base; its signature is over none.
      if (input.startsWith('(')) {
        const got = stsCrypto.httpSignatureBase(
          { method: next.method, targetUri: BASE + next.url,
            headers: next.headers },
          sf.member(sf.parseDictionary('x=' + input), 'x'));
        base = got.ok ? got.base : '';
      }
      const value = ':' + over(alg, signer, base).toString('base64') + ':';
      const add = function (name, text) {
        next.headers[name] = (next.headers[name] ?
          next.headers[name] + ', ' : '') + label + '=' + text;
      };
      add('signature-input', input);
      add('signature', value);
    });
  };
  const plain = function (method, body) {
    const headers = { host: 'as.example' };
    if (body) {
      headers['content-type'] = 'application/json';
      headers['content-digest'] = stsCrypto.contentDigest(body, 'sha-256');
    }
    return { method: method, url: '/gnap/tx?a=1&b=x%20y&a=2',
             headers: headers, body: Buffer.from(body).toString('base64') };
  };
  const BODY = '{"access_token":{"access":["photos"]}}';
  const params = function (kid, tag) {
    return ';created=' + NOW + ';keyid="' + kid + '";nonce="n1";tag="' +
      (tag || 'gnap') + '"';
  };
  const jwsOf = function (header, payload, alg, signer) {
    const input = b64u(typeof header === 'string' ? header
      : JSON.stringify(header)) + '.' + payload;
    return input + '.' + b64u(over(alg, signer, input));
  };
  const headerOf = function (key, typ, method, url) {
    return { typ: typ, alg: key.jwk.alg, kid: key.jwk.kid,
             htm: method || 'POST', uri: BASE + (url || '/gnap/tx'),
             created: NOW };
  };
  const digestOf = function (body) {
    return b64u(nodeCrypto.createHash('sha256').update(body).digest());
  };
  const detachedRequest = function (compact, body, method) {
    const headers = { host: 'as.example', 'detached-jws': compact };
    if (body) {
      headers['content-type'] = 'application/json';
    }
    return { method: method || 'POST', url: '/gnap/tx', headers: headers,
             body: Buffer.from(body).toString('base64') };
  };
  const attachedRequest = function (compact, type) {
    return { method: 'POST', url: '/gnap/tx',
             headers: { 'content-type': type || 'application/jose' },
             body: Buffer.from(compact).toString('base64') };
  };
  const flipped = function (text) {
    const at0 = text.length - 8;
    return text.slice(0, at0) + (text[at0] === 'A' ? 'B' : 'A') +
      text.slice(at0 + 1);
  };

  // Every key, every method, whole and tampered with.
  const COVERED = '("@method" "@target-uri" "content-digest")';
  made.forEach(function (key, i) {
    const alg = key.jwk.alg;
    const again = made.filter(function (one) {
      return one !== key && one.alg === alg;
    })[0] || made[(i + 1) % made.length];
    const stranger = Object.assign({}, again.jwk, { kid: key.jwk.kid });
    const http = signedAs(plain('POST', BODY), 'sig1',
                          COVERED + params(key.jwk.kid), alg, key.signer);
    const compact = jwsOf(headerOf(key, 'gnap-binding-jwsd'), digestOf(BODY),
                          alg, key.signer);
    const detached = detachedRequest(compact, BODY);
    const attached = attachedRequest(jwsOf(headerOf(key, 'gnap-binding-jws'),
                                           b64u(BODY), alg, key.signer));
    [['httpsig', http], ['jwsd', detached], ['jws', attached]].forEach(
      function (pair) {
        const how = { key: keyMember(key, pair[0]) };
        const cert = { key: { proof: pair[0],
                              cert: key.cert.toString('base64') } };
        judge(pair[1], how);
        judge(pair[1], cert);
        judge(pair[1], { key: { proof: pair[0], jwk: stranger } });
        judge(altered(pair[1], function (r) {
          r.method = 'PUT';
        }), how);
        judge(altered(pair[1], function (r) {
          r.url += 'x';
        }), how);
        judge(altered(pair[1], function (r) {
          r.body = Buffer.from('{"a":2}').toString('base64');
        }), how);
        judge(altered(pair[1], function (r) {
          ['signature', 'detached-jws'].forEach(function (name) {
            if (r.headers[name]) {
              r.headers[name] = flipped(r.headers[name]);
            }
          });
          if (pair[0] === 'jws') {
            r.body = Buffer.from(flipped(Buffer.from(r.body, 'base64')
              .toString())).toString('base64');
          }
        }), how);
      });
  });

  // One fast key, and everything a header or a signature may say.
  const key = made[4];
  const other = made[7];
  const kid = key.jwk.kid;
  const member = keyMember(key, 'httpsig');
  const get = plain('GET', '');
  get.headers.authorization = 'GNAP abc.def==';
  const inputs = [];
  ['("@method" "@target-uri")', '("@method" "@target-uri" "authorization")',
   '("@method")', '("@target-uri" "@method" "authorization" "@path" ' +
     '"@query" "@authority" "@scheme" "@request-target")', '()',
   '("@method" "@target-uri" "authorization" "@method")',
   '("@method" "@target-uri" "authorization" "@query-param";name="b")',
   '("@method" "@target-uri" "authorization" "@query-param";name="a")',
   '("@method" "@target-uri" "authorization" "@query-param";name="z")',
   '("@method" "@target-uri" "authorization" "@query-param")',
   '("@method" "@target-uri" "authorization" "@status")',
   '("@method" "@target-uri" "authorization" "@nope")',
   '("@method" "@target-uri" "authorization" "@signature-params")',
   '("@method" "@target-uri" "authorization" "missing")',
   '("@method" "@target-uri" "authorization" "Host")',
   '("@method" "@target-uri" "authorization" "host";req)',
   '("@method" "@target-uri" "authorization" "host";tr)',
   '("@method" "@target-uri" "authorization" "host";bs)',
   '("@method" "@target-uri" "authorization" "host";bs;sf)',
   '("@method" "@target-uri" "authorization" "host";sf)',
   '("@method" "@target-uri" "authorization" "host";key="a")',
   '("@method" "@target-uri" "authorization" "host";x)',
   '("@method" "@target-uri" "authorization" "host";sf=1)',
   '("@method" "@target-uri" "authorization" "priority";sf)',
   '("@method" "@target-uri" "authorization" "priority";key="u")',
   '("@method" "@target-uri" "authorization" "priority";key="v")',
   '("@method" "@target-uri" "authorization" "priority";key=u)',
   '("@method" "@target-uri" "authorization" "cache-status";sf)',
   '("@method" "@target-uri" "authorization" "cache-status";key="a")',
   '("@method" "@target-uri" "authorization" "client-cert";sf)',
   '("@method" "@target-uri" "authorization" "x-odd")',
   '("@method" "@target-uri" "authorization" "x-odd";bs)',
   '("@method";req "@target-uri" "authorization")',
   '("@method" "@target-uri" "authorization";bs)',
   '("@method" "@target-uri" token)', '("@method" 1)', 'token', '"x"'
  ].forEach(function (covered) {
    inputs.push(covered + params(kid));
  });
  const all = '("@method" "@target-uri" "authorization")';
  [NOW - 300, NOW - 301, NOW + 300, NOW + 301, -1, 0, '"x"', '1.5', '?1',
   'abc'].forEach(function (created) {
    inputs.push(all + ';created=' + created + ';keyid="' + kid +
                '";tag="gnap"');
  });
  [';keyid="' + kid + '";tag="gnap"', ';created=' + NOW + ';tag="gnap"',
   ';created=' + NOW + ';keyid="other";tag="gnap"',
   ';created=' + NOW + ';keyid="' + kid + '"',
   ';created=' + NOW + ';keyid="' + kid + '";tag="gnap-rotate"',
   params(kid) + ';alg="ecdsa-p256-sha256"', params(kid) + ';alg=1',
   params(kid) + ';expires=' + NOW, params(kid) + ';expires=' + (NOW + 1),
   params(kid) + ';expires="x"', params(kid) + ';nonce=1',
   params(kid) + ';nonce=""', params(kid) + ';extra=1',
   ';created=' + NOW + ';keyid=' + kid + ';tag="gnap"',
   ';created=' + NOW + ';keyid="' + kid + '";tag=gnap'
  ].forEach(function (text) {
    inputs.push(all + text);
  });
  get.headers.priority = 'u=1,  i';
  get.headers['cache-status'] = 'a; hit, b';
  get.headers['client-cert'] = ':AAEC:';
  get.headers['x-odd'] = '  caf\u00e9 ';
  const use = { key: member, accessToken: 'abc.def==' };
  inputs.forEach(function (input) {
    judge(signedAs(get, 'sig1', input, 'ES256', key.signer), use);
  });
  const good = signedAs(get, 'sig1', all + params(kid), 'ES256', key.signer);
  judge(signedAs(good, 'sig2', all + params(kid), 'ES256', key.signer), use);
  judge(signedAs(get, 'bad', '("@method")' + params(kid), 'ES256',
                 key.signer), use);
  judge(signedAs(signedAs(get, 'bad', '("@method")' + params(kid), 'ES256',
                          key.signer), 'sig1', all + params(kid), 'ES256',
                 key.signer), use);
  judge(signedAs(good, 'sig1', all + params(kid), 'ES256', key.signer), use);
  ['signature', 'signature-input', 'authorization'].forEach(function (name) {
    judge(altered(good, function (r) {
      delete r.headers[name];
    }), use);
    ['', 'x', '(', 'sig1', 'sig1=1', 'sig1=()', 'sig1=:AAAA:', 'sig2=:AAAA:',
     'GNAP x', 'gnap abc.def=='].forEach(function (value) {
      judge(altered(good, function (r) {
        r.headers[name] = value;
      }), use);
    });
  });
  judge(get, use);
  ['GNAP  abc', 'GNAP abc ', 'GNAPabc', 'GNAP a b', 'GNAP =', 'GNAP a=b',
   'Bearer abc', 'GNAP a,b', 'GNAP \tabc=='].forEach(function (value) {
    judge(altered(get, function (r) {
      r.headers.authorization = value;
    }), { key: member });
  });
  // The object form names its own algorithm and digest.
  ['ecdsa-p256-sha256', 'ES256', 'ecdsa-p384-sha384', 'hmac-sha256', 'none',
   'x', 'constructor'].forEach(function (alg) {
    ['sha-256', 'sha-512', 'md5'].forEach(function (digest) {
      const sent = plain('POST', BODY);
      if (digest === 'sha-512') {
        sent.headers['content-digest'] = stsCrypto.contentDigest(BODY, digest);
      }
      judge(signedAs(sent, 'sig1', COVERED + params(kid), 'ES256',
                     key.signer),
            { key: { proof: { method: 'httpsig', alg: alg,
                              'content-digest-alg': digest },
                     jwk: key.jwk } });
    });
  });
  // A shared secret, by reference.
  [undefined, 'HS256', 'HS384', 'RS256'].forEach(function (alg) {
    const named = alg || 'HS256';
    const signs = named === 'RS256' ? 'HS256' : named;
    judge(signedAs(plain('POST', BODY), 'sig1', COVERED + params('any'),
                   signs, OCTET), { key: 'ref', resolved: { alg: alg } });
    judge(detachedRequest(jwsOf(Object.assign(headerOf(key,
      'gnap-binding-jwsd'), { alg: named }), digestOf(BODY), signs, OCTET),
                          BODY),
          { key: 'ref', resolved: { alg: alg, proof: 'jwsd' } });
  });

  // The JOSE header, one member at a time, signed as it stands.
  const headers = variants(Object.assign(headerOf(key, 'gnap-binding-jwsd',
                                                  'GET'),
    { ath: b64u(nodeCrypto.createHash('sha256').update('abc').digest()) }))
    .concat([{ crit: ['x'], x: 1 }, { crit: [] }, { crit: 'x' },
             { crit: ['alg'] }, { crit: [1] }, { crit: ['y'] },
             { crit: ['x', 'x'], x: 1 }, { created: NOW - 300 },
             { created: NOW - 301 }, { created: NOW + 300 },
             { created: NOW + 301 }, { created: NOW + 0.5 },
             { alg: 'none' }, { alg: 'ES384' }, { typ: 'gnap-binding-jws' },
             { created: String(NOW) }].map(function (change) {
      return Object.assign(headerOf(key, 'gnap-binding-jwsd', 'GET'),
        { ath: b64u(nodeCrypto.createHash('sha256').update('abc')
          .digest()) }, change);
    }));
  headers.forEach(function (header) {
    ['jwsd', 'jws'].forEach(function (method) {
      judge(detachedRequest(jwsOf(header, '', 'ES256', key.signer), '',
                            'GET'),
            { key: keyMember(key, method), accessToken: 'abc' });
    });
  });
  ['5', '[]', '"x"', '{', ''].forEach(function (header) {
    judge(detachedRequest(jwsOf(header, '', 'ES256', key.signer), '', 'GET'),
          { key: keyMember(key, 'jwsd') });
  });
  const whole = headerOf(key, 'gnap-binding-jwsd');
  const once = digestOf(BODY);
  [once, b64u(once), '', digestOf('x'), b64u(BODY)].forEach(
    function (payload) {
      const compact = jwsOf(whole, payload, 'ES256', key.signer);
      const parts = compact.split('.');
      judge(detachedRequest(compact, BODY),
            { key: keyMember(key, 'jwsd') });
      judge(detachedRequest(parts[0] + '..' + parts[2], BODY),
            { key: keyMember(key, 'jwsd') });
      judge(detachedRequest(compact, ''), { key: keyMember(key, 'jwsd') });
      judge(detachedRequest(compact, ''), { key: keyMember(key, 'jws') });
    });
  ['a.b', 'a.b.c.d', '', '..'].forEach(function (compact) {
    judge(detachedRequest(compact, BODY), { key: keyMember(key, 'jwsd') });
  });
  // The content of an attached JWS, and what is not one.
  const attachedHeader = headerOf(key, 'gnap-binding-jws');
  [BODY, '"x"', '"a.b.c"', '"a.' + b64u('{"in":1}') + '.c"',
   'a.' + b64u('{"in":2}') + '.c', 'a.b.c', '{', '', 'null'].forEach(
    function (payload) {
      ['application/jose', 'application/jose; x=1', 'application/json',
       'text/plain'].forEach(function (type) {
        judge(attachedRequest(jwsOf(attachedHeader, b64u(payload), 'ES256',
                                    key.signer), type),
              { key: keyMember(key, 'jws') });
      });
    });
  ['{"a":1}', '{', 'null', '1', 'a.b', '  {"a":1} ', 'a.b.c', '\ufeff{}']
    .forEach(function (content) {
      ['application/jose', 'application/json'].forEach(function (type) {
        judge(attachedRequest(content, type), { key: keyMember(key, 'jws') });
      });
    });

  // Rotation: the old key proves the request, and the new key proves it.
  const rotating = function (method, from, to, change) {
    const act = Object.assign({ covers: ' "signature";key="sig1" ' +
      '"signature-input";key="sig1"', innerTyp: 'gnap-binding-rotation-' +
      method, wrap: false, signOld: from, signNew: to }, change);
    const how = { key: keyMember(from, method),
                  next: keyMember(to, act.nextMethod || method) };
    let request;
    if (method === 'httpsig') {
      request = signedAs(plain('POST', BODY), 'sig1',
                         COVERED + params(from.jwk.kid), from.jwk.alg,
                         act.signOld.signer);
      request = signedAs(request, 'sig2', COVERED.slice(0, -1) + act.covers +
                         ')' + params(to.jwk.kid, 'gnap-rotate'), to.jwk.alg,
                         act.signNew.signer);
    } else {
      const inner = jwsOf(headerOf(from, act.innerTyp),
                          method === 'jws' ? b64u(BODY) : digestOf(BODY),
                          from.jwk.alg, act.signOld.signer);
      const outer = jwsOf(headerOf(to, 'gnap-binding-' + method),
                          b64u(act.wrap ? JSON.stringify(inner) : inner),
                          to.jwk.alg, act.signNew.signer);
      request = method === 'jws' ? attachedRequest(outer)
        : detachedRequest(outer, BODY);
    }
    judge(request, how);
  };
  const third = made[5];
  const lattice = made.filter(function (one) {
    return one.jwk.kty === 'AKP';
  })[0];
  ['httpsig', 'jwsd', 'jws'].forEach(function (method) {
    [[key, other], [other, key], [key, lattice], [lattice, key]].forEach(
      function (pair) {
        [{}, { signOld: pair[1].alg === pair[0].alg ? pair[1] : pair[0] },
         { innerTyp: 'gnap-binding-' + method }, { wrap: true },
         { covers: '' }, { covers: ' "signature";key="sig1"' },
         { covers: ' "signature" "signature-input"' },
         { covers: ' "signature-input";key="sig1"' },
         { nextMethod: method === 'jws' ? 'jwsd' : 'jws' },
         { nextMethod: 'mtls' }].forEach(function (change) {
          rotating(method, pair[0], pair[1], change);
        });
      });
    // The new key's proof made by somebody else's key of its kind.
    rotating(method, other, key, { signNew: { signer: nodeCrypto
      .generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey } });
    rotating(method, key, third, { signOld: { signer: nodeCrypto
      .generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey } });
    judge(detachedRequest('a.b.c', BODY),
          { key: keyMember(key, method), next: keyMember(other, method) });
    judge(plain('POST', BODY),
          { key: keyMember(key, method), next: keyMember(other, method) });
  });

  // Mutual TLS.
  made.forEach(function (one, i) {
    const next = made[(i + 1) % made.length];
    [one, next].forEach(function (held) {
      ['pki', 'self-signed'].forEach(function (trust) {
        [true, false].forEach(function (verified) {
          const peer = { der: held.cert.toString('base64'),
                         verified: verified, error: i % 2 ? 'E' + i : '',
                         why: 'nobody signed it' };
          [keyMember(one, 'mtls'),
           { proof: 'mtls', cert: one.cert.toString('base64') },
           { proof: 'mtls', 'cert#S256':
               stsCrypto.certificateThumbprint(one.cert) }]
            .forEach(function (named) {
              judge(plain('POST', BODY), { key: named, peer: peer,
                                           trust: trust });
            });
        });
      });
    });
  });
  judge(plain('POST', BODY), { key: keyMember(key, 'mtls'), trust: 'pki' });
  judge(plain('POST', BODY), { key: { proof: 'httpsig',
                                      'cert#S256': 'A'.repeat(43) } });
  judge(plain('POST', BODY), { key: keyMember(key, 'mtls'), trust: 'pki',
                               next: keyMember(other, 'mtls') });

  // The certificate and the application it is held to.
  const subjects = at('common/certificate_subject');
  const bindings = [];
  const der64 = key.cert.toString('base64');
  const issuedAs = [undefined, {},
    { identity: { issuedHere: true, accepted: true, kind: 'application',
                  username: 'app', serialHex: '0a' }, held: true },
    { identity: { issuedHere: true, accepted: true, kind: 'application',
                  username: 'app', serialHex: '0a' }, held: false },
    { identity: { issuedHere: true, accepted: true, kind: 'person',
                  username: 'app', serialHex: '0a' }, held: true },
    { identity: { issuedHere: true, accepted: true, kind: 'application',
                  username: 'else', serialHex: '0a' }, held: true },
    { identity: { issuedHere: true, accepted: false, kind: 'application',
                  username: 'app', serialHex: '0a' }, held: true }];
  const members = Object.keys(subjects.MEMBERS);
  const registered = [{}].concat(members.map(function (name) {
    return { [name]: 'other' };
  }), [{ [members[0]]: 'CN=client-4' }, { [members[0]]: 'CN=x',
                                         [members[1]]: 'y' }]);
  issuedAs.forEach(function (issued) {
    [null, 'app'].forEach(function (identifier) {
      registered.forEach(function (values) {
        const fields = {};
        Object.keys(values).forEach(function (name) {
          fields[subjects.MEMBERS[name].attribute] = values[name];
        });
        const got = proofFor({ der: der64, issued: issued }).certificateBinding(
          {}, identifier ? { identifier: identifier, fields: fields } : null);
        const list = identifier ? Object.keys(values) : [];
        bindings.push({ der: der64, issued: issued, application: identifier,
          subjects: list.map(function (name) {
            const met = subjects.matches(name, values[name], key.cert);
            return { member: name, value: values[name], ok: met.ok,
                     presented: met.presented };
          }),
          out: got.ok ? { value: got.mapping } : answers(errorCodes)(got) });
      });
    });
  });
  bindings.push({ application: 'app', subjects: [],
    out: answers(errorCodes)(proofFor(null).certificateBinding({}, null)) });
  return { proofs: out, bindings: bindings };
}

function pushVectors(at) {
  const config = at('common/config');
  const GnapHttp = at('gnap/gnap_http');
  const urls = ['https://client.example/push', 'http://client.example/push',
    'http://localhost:9/push', 'http://127.0.0.1/x', 'http://127.1/x',
    'http://[::1]:8/x', 'HTTPS://CLIENT.example/', 'ftp://client.example/',
    'javascript:alert(1)', '/push', '', 'https://', 'https://other.example/',
    'https://u:p@client.example/', 'http://127.0.0.1.example/', 'data:,x'];
  const out = [];
  [true, false].forEach(function (allowHttp) {
    ['', 'client.example', ' Client.Example , localhost'].forEach(
      function (hosts) {
        config.setOverride('gnap.pushAllowHttp', allowHttp);
        config.setOverride('gnap.pushAllowedHosts', hosts);
        urls.forEach(function (url) {
          const got = GnapHttp.urlVerdict(url);
          out.push({ url: url, allowHttp: allowHttp, hosts: hosts,
                     why: got.why, code: got.errorCode });
        });
      });
  });
  config.clearOverride('gnap.pushAllowHttp');
  config.clearOverride('gnap.pushAllowedHosts');
  return out;
}

async function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  at.root = ROOT;
  const config = at('common/config');
  config.setOverride('keys.postQuantumSigning', true);
  try {
    const made = clientKeys(at);
    const proved = proofVectors(at, made);
    return { model: modelVectors(at), requests: requestVectors(at),
             access: accessVectors(at), limits: limitVectors(at),
             rights: rightsVectors(at), merge: mergeVectors(at),
             now: NOW, base: BASE, secret: OCTET.toString('base64'),
             fields: fieldVectors(at), digests: digestVectors(at),
             keys: keyVectors(at, made), proofs: proved.proofs,
             bindings: proved.bindings, pushes: pushVectors(at),
             tokens: await require('./gnap-token-vectors.js').build(at,
               { token: TOKEN, variants: variants }),
             flows: await require('./gnap-flow-vectors.js').build(at,
               { generator: generator, made: made }) };
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
}

module.exports = { build: build };
