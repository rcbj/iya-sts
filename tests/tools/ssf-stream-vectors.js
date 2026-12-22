// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/ssf-stream-vectors.js
//
// ---------------------------------------------------------------------------
// STREAMS, AS NODE ANSWERS THEM (#444, phase 9): the part of
// `ssf-vectors.js` that runs `ssf_streams.ts`, `ssf.ts` and `ssf_http.ts`.
//
//   runs        one stream each, made and then acted on by a seeded
//               generator: updates, status, subjects, events with the
//               answers their pushes got, polls, sweeps, probes and
//               maintenance. Each step has its answer, its audit rows and
//               the stream's row, queue and dead letters after it;
//   refused     streams that are not made, and what asks for them;
//   merges      two nodes' copies of one stream's row;
//   covers      whether a stream reaches a subject;
//   endpoints   where a push may go; answers what a real receiver's answer
//               comes to.
//
// The service is the real one, with a held clock, and with its
// applications, its pairwise names, its signer and its push replaced by what
// a case says. A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const http = require('http');

const ISSUER = 'https://idp.vectors.example:8443';
const PUSH = 'urn:ietf:rfc:8935';
const POLL = 'urn:ietf:rfc:8936';

function plain(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

const APPS = {
  'rp-1': { identifier: 'rp-1', values: [], receiverIds: ['urn:rp:1'],
            names: ['rp-1', 'https://rp1.example'], settings: {} },
  'rp-2': { identifier: 'rp-2', values: ['caep', ' RISC ', 'x'],
            receiverIds: ['rp-2', '', 'https://rp2.example'], names: [],
            settings: { 'caep.includeReasons': true,
                        'caep.reasonLanguage': 'de',
                        'ssf.signingAlgorithm': 'ES256',
                        'ssf.maxQueuedEvents': 2,
                        'ssf.inactivityTimeoutS': 50,
                        'ssf.inactivityAction': 'delete',
                        'ssf.verificationEveryS': 30,
                        'ssf.pollMaxEvents': 1 } },
  'rp-3': { identifier: 'app-three', values: ['session-revoked',
              'https://schemas.openid.net/secevent/caep/event-type/' +
              'session-revoked'], receiverIds: ['rp-3'], names: ['three'],
            settings: { 'caep.omitEventTimestamp': true,
                        'ssf.maxSubjectsPerStream': 2,
                        'ssf.pushRetries': 0, 'ssf.pushTimeoutMs': 50,
                        'ssf.minVerificationInterval': 5 } }
};

const HOWS = [
  {}, { 'ssf.maxQueuedEvents': 3, 'ssf.pollMaxEvents': 2,
        'ssf.maxStreamLogEntries': 4 },
  { 'ssf.deadStreamTimeoutS': 20, 'ssf.deadLetterMaxPerStream': 3 },
  { 'ssf.deadStreamTimeoutS': 0, 'ssf.deadLetterRetentionS': 60 },
  { 'ssf.defaultSubjects': 'NONE', 'ssf.inactivityTimeoutS': 60,
    'ssf.verificationEveryS': 40 },
  { 'ssf.streamStatusOnCreate': 'paused', 'ssf.inactivityTimeoutS': 40,
    'ssf.inactivityAction': 'disable', 'ssf.deliveryMethods': 'push' },
  { 'ssf.personStreamsSelfOnly': false, 'ssf.deadStreamTimeoutS': 5,
    'ssf.inactivityTimeoutS': 30, 'ssf.inactivityAction': 'pause' },
  { 'ssf.deadStreamTimeoutS': 10, 'ssf.maxSubjectsPerStream': 1,
    'caep.omitEventTimestamp': true, 'ssf.deadLetterRetentionS': 15 }
];

// A person with no session on the application whose stream it is.
function outOfScope(record, subject) {
  return record.createdBy === 'rp-1' &&
    JSON.stringify(subject).indexOf('outsider') >= 0;
}

// Everything a case replaces, over the real modules.
function streamBench(b, clock) {
  const applications = b.at('common/applications');
  applications.ssfAllowedEventsFor = function (name) {
    return APPS[name] || null;
  };
  applications.ssfSettingFor = function (name, key) {
    const own = (APPS[name] || { settings: {} }).settings;
    return key in own
      ? { value: own[key], source: 'application', application: name }
      : { value: b.config.value(key), source: 'setting', application: '' };
  };
  applications.clientConfigOf = function (name) {
    return { subject_type: name === 'pair' ? 'pairwise' : 'public' };
  };
  const pairwise = b.at('oauth-oidc/pairwise_subjects');
  pairwise.subjectFor = function (client, sub, session) {
    return client === 'pair' ? 'pw:' + sub
      : client === 'rp-2' ? 'eph:' + sub + ':' + session : sub;
  };
  pairwise.localFor = function (sub) {
    return String(sub).indexOf('pw:') === 0 ? String(sub).slice(3) : '';
  };
  pairwise.deviceIdFor = function (client, id) {
    return client === 'rp-2' ? '' : client === 'pair' ? 'pw:' + id : id;
  };
  let drawn = null;
  const random = b.helpers.randomId;
  b.helpers.randomId = function () {
    if (!drawn) {
      return random.apply(b.helpers, arguments);
    }
    drawn.push('rnd-' + (clock.count += 1));
    return drawn[drawn.length - 1];
  };
  // Loaded only now: its wiring listens to the two registers.
  const streams = b.at('ssf/ssf_streams');
  const ssf = b.at('ssf/ssf');
  const transport = b.at('ssf/ssf_http');
  const answers = [];
  const pushed = [];
  const push = function (url, token, options) {
    pushed.push({ url: url, token: token, options: plain(options) });
    return Promise.resolve(answers.length ? answers.shift()
      : { ok: true, status: 202, why: '' });
  };
  transport.pushSetWithRetries = push;
  transport.pushSetGated = push;
  b.events.signSet = function (claims, options) {
    return Promise.resolve([claims.jti, (options || {}).algorithm || '',
                            Object.keys(claims.events)[0]].join('|'));
  };
  const made = new streams.SsfStreams(Object.assign(
    streams.SsfStreams.defaultDeps(), { randomId: b.helpers.randomId }));
  const events = b.events;
  const build = events.buildSet;
  events.buildSet = function (options) {
    const claims = build.call(events, options);
    if (drawn) {
      claims.jti = b.helpers.randomId(16);
    }
    return claims;
  };
  streams.setSubjectScope('application-sessions', function (record, subject) {
    return !outOfScope(record, subject);
  });
  const instance = new ssf.SharedSignals(
    ssf.SharedSignals.defaultDeps());
  return { streams: streams, maker: made, ssf: instance,
           transport: transport, answers: answers, pushed: pushed,
           draws: function (on) {
             const was = drawn;
             drawn = on ? [] : null;
             return was;
           } };
}

async function settled() {
  for (let i = 0; i < 6; i += 1) {
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
  }
}

function subjectsOf() {
  const iss = function (sub) {
    return { format: 'iss_sub', iss: ISSUER, sub: sub };
  };
  return [iss('urn:uuid:0a'), iss('urn:uuid:0b'), iss('outsider'),
    { format: 'email', email: 'alice@invented.example' },
    { format: 'opaque', id: 'rp-1' }, { format: 'opaque', id: 'three' },
    { format: 'opaque', id: 'sess-1' },
    { format: 'complex', user: iss('urn:uuid:0a'),
      session: { format: 'opaque', id: 'sess-1' } },
    { format: 'complex', user: iss('urn:uuid:0b'),
      device: { format: 'iss_sub', iss: ISSUER, sub: 'dev-1' } },
    { format: 'complex', session: { format: 'opaque', id: 'sess-1' } },
    { format: 'complex', application: { format: 'opaque', id: 'rp-1' } },
    { format: 'complex', user: iss('urn:uuid:0a'), tenant: iss('t') },
    { format: 'aliases', identifiers: [iss('urn:uuid:0b'),
                                       iss('urn:uuid:0a')] },
    { format: 'iss_sub', iss: 'https://other.example', sub: 'pw:x' },
    { format: 'email', email: 'nope' }, { format: 'nope' }, null];
}

function asks(b, pick) {
  const C = b.events.CAEP_PREFIX;
  const R = b.events.RISC_PREFIX;
  const S = b.events.SSF_PREFIX;
  const types = [C + 'session-revoked', C + 'credential-change',
                 R + 'account-disabled', S + 'verification', 'urn:x', '',
                 b.events.STS_PREFIX + 'announcement'];
  const list = function () {
    const out = [];
    for (let i = pick.int(5); i > 0; i -= 1) {
      out.push(pick.of(types));
    }
    return pick.int(8) ? out : pick.of(['x', null, [1, null]]);
  };
  const delivery = function () {
    return pick.of([undefined, null, 'x', [], {}, { method: POLL },
      { method: 'push' }, { method: PUSH },
      { method: POLL, endpoint_url: 'https://rp.example/x' },
      { method: PUSH, endpoint_url: 'https://rp.example/push',
        authorization_header: 'Bearer secret-1' },
      { method: PUSH, endpoint_url: 'https://rp.example/push',
        authorization_header: 'Bearer secret-2' },
      { method: PUSH, endpoint_url: 'https://two.example/p?q=1',
        authorization_header: '' }]);
  };
  return function (own) {
    const body = {};
    if (pick.int(4)) {
      body.delivery = own || delivery();
    }
    if (pick.int(2)) {
      body.events_requested = list();
    }
    if (pick.int(4) === 0) {
      body.format = pick.of(['email', 'iss_sub', 'complex', 'nope', '', 3]);
    }
    if (pick.int(4) === 0) {
      body.description = pick.of(['a stream', '', null, 7]);
    }
    return plain(body);
  };
}

// What a push came to.
const RESULTS = [
  { ok: true, status: 202, why: '' },
  { ok: true, status: 200, why: 'it answered 200' },
  { ok: false, status: 500, why: 'it answered 500', retryable: true,
    errorCode: 'STS-SSF-0039' },
  { ok: false, status: 400, why: 'refused', err: 'invalid_request',
    errorCode: 'STS-SSF-0038' },
  { ok: false, status: 0, why: 'no answer' }
];

function unitOf(s, id) {
  const record = s.streams.getStream(id);
  return { record: plain(record || null),
           queue: record ? plain(s.streams.queueOf(record)).map(
             function (one) {
               delete one.order;
               return one;
             }) : [],
           letters: record ? plain(s.streams.deadLettersOf(record)) : [] };
}

const OWNERS = [
  { principal: 'rp-1', owner: { kind: 'client', client: 'rp-1' } },
  { principal: 'rp-2', owner: { kind: 'client', client: 'rp-2' } },
  { principal: 'rp-3', owner: { kind: 'application', name: 'rp-3' } },
  { principal: 'pair', owner: { kind: 'client', client: 'pair' } },
  { principal: 'urn:uuid:0a', owner: { kind: 'person', sub: 'urn:uuid:0a',
                                       client: 'rp-1' } },
  { principal: 'pw:urn:uuid:0a', owner: { kind: 'person',
      sub: 'pw:urn:uuid:0a', client: 'pair' } },
  { principal: 'alice', owner: { kind: 'basic', name: 'alice' } },
  { principal: 'nobody', owner: { kind: 'basic', name: 'nobody' } }
];

function eventOf(b, pick, subjects) {
  const row = pick.of(b.events.EVENTS);
  const values = {};
  row.members.forEach(function (member) {
    values[member.name] = (member.values || ['v'])[0];
  });
  const known = [b.events.CAEP_PREFIX + 'session-revoked',
                 b.events.CAEP_PREFIX + 'session-revoked',
                 b.events.CAEP_PREFIX + 'session-revoked',
                 b.events.RISC_PREFIX + 'account-disabled',
                 b.events.SSF_PREFIX + 'verification', row.uri, 'urn:x'];
  const uri = pick.of(known);
  const type = b.events.EVENT_BY_URI[uri];
  const payload = type && pick.int(12) ? type.generate(
    type === row ? values : {}) : { extra: 1 };
  const out = { uri: uri, payload: payload, subject: pick.of(subjects) };
  if (uri === known[0] && pick.int(2)) {
    out.common = { family: 'caep', eventTimestamp: 1700000000 + pick.int(9),
                   reasonAdmin: pick.of(['', 'policy']),
                   reasonUser: pick.of(['', 'signed out']) };
  }
  if (pick.int(3) === 0) {
    out.txn = 'txn-' + pick.int(9);
  }
  if (pick.int(5) === 0) {
    out.toe = 1700000000;
  }
  return out;
}

// One stream and what is done to it.
async function runOf(b, s, clock, seed, chooser) {
  const pick = chooser(seed * 7919 + 3);
  const how = { over: Object.assign({ 'ssf.issuer': ISSUER },
                                    HOWS[seed % HOWS.length]) };
  const who = OWNERS[Math.floor(seed / 2) % OWNERS.length];
  const internal = seed % 23 === 0;
  const ask = asks(b, pick);
  const subjects = subjectsOf();
  const steps = [];
  let id = '';
  const step = async function (op, args, act) {
    b.state.over = how.over;
    b.state.audit = [];
    s.pushed.length = 0;
    s.draws(true);
    const at = clock.now();
    const answer = plain(await act());
    await settled();
    steps.push({ op: op, args: plain(args), now: at, answer: answer,
                 draws: s.draws(false), audit: b.state.audit.slice(),
                 pushed: s.pushed.slice(), unit: unitOf(s, id) });
  };
  const wanted = seed % 3 === 0 ? { method: POLL }
    : { method: PUSH, endpoint_url: 'https://rp.example/push',
        authorization_header: 'Bearer secret-0' };
  const body = Object.assign(ask(), { delivery: wanted });
  delete body.format;
  if (pick.int(2)) {
    body.events_requested = null;
  }
  const context = { principal: who.principal, owner: who.owner,
                    issuer: pick.int(6) ? ISSUER : 'https://old.example',
                    pepMember: pick.int(4) ? '' : 'pep-1',
                    internalSurface: internal ? 'console' : '',
                    streamId: internal ? 'ssf-internal-x' : '',
                    audience: internal ? 'urn:own' : '' };
  await step('create', { body: body, context: context }, function () {
    const made = s.maker.createStream(plain(body), plain(context));
    id = made.ok ? made.stream.stream_id : '';
    return { ok: made.ok, errors: made.errors };
  });
  for (let i = 0; id && i < 28; i += 1) {
    clock.move(1000 * (1 + pick.int(12)));
    const record = s.streams.getStream(id);
    if (!record) {
      break;
    }
    const turn = pick.int(20);
    if (turn < 2) {
      const mode = pick.of(['replace', 'merge']);
      const asked = ask();
      if (pick.int(4) === 0) {
        const shown = plain(s.streams.streamConfiguration(record, {}));
        const name = pick.of(Object.keys(shown));
        asked[name] = pick.int(2) ? shown[name] : 'other';
        if (name === 'delivery') {
          delete asked.delivery;
        }
      }
      await step('update', { body: asked, mode: mode }, function () {
        const made = s.streams.updateStream(id, plain(asked), mode);
        return { ok: made.ok, errors: made.errors };
      });
    } else if (turn < 5) {
      const to = pick.of(['enabled', 'enabled', 'paused', 'disabled',
                          'gone']);
      const args = { status: to, reason: pick.of(['', 'because']),
                     results: [pick.of(RESULTS), pick.of(RESULTS),
                               pick.of(RESULTS)] };
      s.answers.length = 0;
      args.results.forEach(function (one) {
        s.answers.push(one);
      });
      await step('status', args, async function () {
        const out = await s.ssf.changeStatus(record, to, args.reason);
        return { ok: out.ok, errors: out.errors };
      });
    } else if (turn < 7) {
      const args = { subject: pick.of(subjects), verified: pick.int(2) === 0,
                     critical: pick.int(5) ? [] : ['tenant'] };
      await step('add', args, function () {
        // The route's two checks, in its order.
        const wellFormed = b.subjects.validateSubjectId(plain(args.subject), {
          path: 'subject', criticalMembers: args.critical }).ok;
        const code = !wellFormed ? ''
          : s.streams.ownerPersonCovers(record, args.subject) === false
            ? 'STS-SSF-0131' : outOfScope(record, args.subject)
              ? 'STS-SSF-0164' : '';
        if (code) {
          return { ok: false, errors: [code], added: false };
        }
        const out = s.streams.addSubject(id, plain(args.subject),
          args.verified, { criticalMembers: args.critical });
        return { ok: out.ok, errors: out.errors, added: !!out.added };
      });
    } else if (turn < 8) {
      const args = { subject: record.subjects.length && pick.int(3)
        ? pick.of(record.subjects).subject : pick.of(subjects) };
      await step('remove', args, function () {
        const out = s.streams.removeSubject(id, plain(args.subject));
        return { ok: out.ok, errors: out.errors, removed: !!out.removed };
      });
    } else if (turn < 14) {
      const event = eventOf(b, pick, subjects);
      const results = [pick.of(RESULTS)];
      s.answers.length = 0;
      s.answers.push(results[0]);
      await step('event', { event: event, results: results },
        async function () {
          const payload = Object.assign({}, event.payload);
          if (event.common) {
            Object.defineProperty(payload,
              Symbol.for('sts.ssf.commonSource'), { value: event.common });
          }
          const out = await s.ssf.transmitNow(record,
            Object.assign({}, event, { payload: payload }));
          return { ok: out.ok, delivered: out.delivered, why: out.why,
                   deadLettered: !!out.deadLettered, held: !!out.held };
        });
    } else if (turn < 17) {
      const waiting = s.streams.queueOf(record).map(function (one) {
        return one.jti;
      });
      const some = waiting.filter(function () {
        return pick.int(2) === 0;
      });
      const args = { request: pick.of([
        null, {}, { ack: some }, { ack: some, maxEvents: 1 },
        { ack: ['none', 3], maxEvents: 0 }, { maxEvents: 'x' },
        { setErrs: some.length ? { [some[0]]: { err: 'e',
            description: 'd' }, other: null } : { other: 5 } },
        { ack: some, setErrs: { x: {} }, maxEvents: 2.5 }, [], 'x']) };
      await step('poll', args, function () {
        const out = s.streams.poll(record, plain(args.request));
        return { sets: out.sets, moreAvailable: out.moreAvailable };
      });
    } else if (turn < 18) {
      await step('sweep', {}, function () {
        const out = s.streams.sweepDeadLetters(clock.now());
        return { expired: out.expired, held: out.held };
      });
      if (s.streams.isDead(record) && record.delivery.method === PUSH &&
          !(record.nextProbeAtMs > clock.now())) {
        s.answers.length = 0;
        s.answers.push(pick.of(RESULTS));
        await step('probe', { results: s.answers.slice() }, function () {
          return s.ssf.probeDeadStream(record, clock.now());
        });
      }
    } else if (turn < 19) {
      if (pick.int(3) === 0) {
        clock.move(30000);
      }
      s.answers.length = 0;
      s.answers.push(pick.of(RESULTS));
      await step('maintain', { results: s.answers.slice() }, function () {
        return s.ssf.maintainStreams(Math.floor(clock.now() / 1000));
      });
    } else {
      await step('revive', {}, function () {
        return s.streams.revive(record, pick.of(['', 'by me']));
      });
    }
    const live = s.streams.getStream(id);
    if (live && i % 4 === 0) {
      b.state.over = how.over;
      steps[steps.length - 1].read = {
        configuration: plain(s.streams.streamConfiguration(live, {
          pollEndpoint: 'https://idp.example/ssf/poll' })),
        covers: subjects.map(function (one) {
          return s.streams.streamCoversSubject(live, one);
        })
      };
    }
  }
  b.state.over = {};
  s.streams.listStreams().forEach(function (one) {
    s.streams.removeStream(one.stream_id);
  });
  return { over: how.over, who: who, steps: steps };
}

function refusals(b, s) {
  const out = [];
  const bodies = [null, {}, { aud: 'rp-1' }, { aud: ['urn:rp:1', 'rp-1'] },
    { aud: 'x' }, { aud: [] }, { aud: 3 }, { aud: ['rp-1', 'y', 'z'] },
    { aud: null }, { aud: '' }, { min_verification_interval: 1 },
    { min_verification_interval: '61' }, { min_verification_interval: -1 },
    { format: 'complex', aud: 'q', delivery: { method: 'push' } },
    { delivery: { method: PUSH } }, { delivery: { method: POLL,
      endpoint_url: 'x' } }];
  ['rp-1', 'rp-2', 'rp-3', '', '(unauthenticated)', 'unknown'].forEach(
    function (principal) {
      bodies.forEach(function (body) {
        [{}, { 'ssf.maxStreams': 0 }].forEach(function (over) {
          const made = b.under({ over: over }, function () {
            return s.maker.createStream(plain(body), {
              principal: principal, issuer: ISSUER, owner: {} });
          });
          out.push({ principal: principal, body: body, over: over,
                     ok: made.ok, errors: made.errors,
                     aud: made.ok ? made.stream.aud : null });
          if (made.ok) {
            s.streams.removeStream(made.stream.stream_id);
          }
        });
      });
    });
  return out;
}

function mergeRows(b, runs, pick) {
  const Rows = b.at('ssf/ssf_stream_rows');
  const rows = [];
  runs.forEach(function (run) {
    const own = run.steps.map(function (step) {
      return step.unit.record;
    }).filter(Boolean);
    if (own.length) {
      rows.push(own);
    }
  });
  const out = [];
  for (let i = 0; i < 1500; i += 1) {
    const run = pick.of(rows);
    const mine = plain(pick.of(run));
    const theirs = plain(pick.of(pick.int(6) ? run : pick.of(rows)));
    if (pick.int(4) === 0) {
      theirs.updatedAt = mine.updatedAt;
      theirs.status = pick.of(['enabled', 'paused']);
      delete theirs[pick.of(['marks', 'healthAtMs', 'removedSubjects'])];
    }
    out.push({ mine: mine, theirs: theirs,
               merged: plain(Rows.merge(plain(mine), plain(theirs))) });
  }
  return out;
}

function endpoints(b, s) {
  const mode = b.at('common/mode');
  const urls = ['', ' ', 'x', 'https://rp.example/p', ' https://rp.example ',
    'http://rp.example/p', 'http://localhost/p', 'ftp://rp.example/',
    'HTTPS://RP.example:444/', 'https://user@rp.example/', 'https://',
    'https://other.example/', 'https://xn--e1afmkfd.example/',
    'javascript:alert(1)', 'https://127.0.0.1/'];
  const out = [];
  [{}, { 'ssf.pushAllowHttp': true },
   { 'ssf.pushAllowedHosts': 'rp.example, LOCALHOST' },
   { 'ssf.pushAllowHttp': true, 'ssf.pushAllowedHosts': ['rp.example'] }
  ].forEach(function (over) {
    [true, false].forEach(function (plainHttp) {
      const real = mode.dialsPlainHttpOutbound;
      mode.dialsPlainHttpOutbound = function () {
        return plainHttp;
      };
      urls.forEach(function (url) {
        const verdict = b.under({ over: over }, function () {
          return s.transport.urlVerdict(url);
        });
        out.push({ url: url, over: over, plainHttp: plainHttp,
                   why: verdict.why, code: verdict.errorCode });
      });
      mode.dialsPlainHttpOutbound = real;
    });
  });
  return out;
}

// A receiver that answers what it is told, and what its answer came to.
async function answered(b, s) {
  const replies = [[202, ''], [200, 'ok'], [204, ''], [201, ''],
    [400, '{"err":"invalid_key","description":"no"}'],
    [400, '{"err":"x"}'], [400, 'nope'], [400, ''], [400, '{"err":""}'],
    [401, 'who'], [404, ''], [429, 'slow'], [500, 'a'.repeat(300)],
    [503, ''], [302, '', 'https://elsewhere.example/'], [304, ''],
    [301, 'moved'], [400, '{"err":{"a":1},"description":4}'],
    [202, 'b'.repeat(400)], [400, '[1]'], [400, 'null']];
  const out = [];
  const mode = b.at('common/mode');
  const real = mode.dialsPlainHttpOutbound;
  mode.dialsPlainHttpOutbound = function () {
    return true;
  };
  const over = { 'ssf.pushAllowHttp': true,
                 'ssf.pushMaxResponseBytes': 350 };
  for (const reply of replies) {
    const server = http.createServer(function (req, res) {
      req.resume();
      if (reply[2]) {
        res.setHeader('Location', reply[2]);
      }
      res.statusCode = reply[0];
      res.end(reply[1]);
    });
    await new Promise(function (resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
    b.state.over = over;
    const result = await s.transport.SsfHttp.prototype.dialPush.call(
      new s.transport.SsfHttp(s.transport.SsfHttp.defaultDeps()),
      'http://127.0.0.1:' + server.address().port + '/', 'a.b.c', {}, null);
    b.state.over = {};
    server.close();
    delete result.url;
    out.push({ status: reply[0], body: reply[1], location: reply[2] || null,
               result: plain(result) });
  }
  mode.dialsPlainHttpOutbound = real;
  return { over: over, replies: out };
}

async function build(b, clock, chooser) {
  const s = streamBench(b, clock);
  const runs = [];
  for (let seed = 1; seed <= 160; seed += 1) {
    clock.restart(seed);
    runs.push(await runOf(b, s, clock, seed, chooser));
  }
  clock.restart(0);
  const out = { apps: APPS, runs: runs, refused: refusals(b, s),
                merges: mergeRows(b, runs, chooser(99)),
                endpoints: endpoints(b, s) };
  out.subjects = subjectsOf();
  return { bench: s, vectors: out };
}

module.exports = { build: build, answered: answered };
