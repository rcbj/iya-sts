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
//   merge     pairs of copies of one grant.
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

function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  at.root = ROOT;
  return { model: modelVectors(at), requests: requestVectors(at),
           access: accessVectors(at), limits: limitVectors(at),
           rights: rightsVectors(at), merge: mergeVectors(at) };
}

module.exports = { build: build };
