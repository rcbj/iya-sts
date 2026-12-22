// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/ssf-receive-vectors.js
//
// ---------------------------------------------------------------------------
// A SECURITY EVENT TOKEN RECEIVED, AS NODE TAKES IT (#444, phase 9, the
// `ssf` slice), for `ssf-vectors.js`:
//
//   partner     `ssf/ssf_transmitters.ts`: the discovery address and
//               document, a stream adopted, and runs of SETs from a
//               federation partner, each with its answer, the arrival it
//               left, what it did and to whom;
//   own         `ssf/ssf_receivers.ts`: the same of the admin console, the
//               portal and the reports application, with their streams moved
//               and widened, the pushes admitted and the announcements read.
//
// Sessions, tokens, accounts, links and the signal-response policy are a
// small world a step chooses, written out with it. A SET is signed for real.
// A builder is a tool and logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');

const CAEP = 'https://schemas.openid.net/secevent/caep/event-type/';
const RISC = 'https://schemas.openid.net/secevent/risc/event-type/';
const SSF = 'https://schemas.openid.net/secevent/ssf/event-type/';
const ANNOUNCEMENT = 'urn:iya:sts:secevent:event-type:announcement';
const PEER = 'https://partner.example';
const SIGNALS = 'https://signals.partner.example/tenant';
const FED = 'fed-1';

function plain(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

function b64(value) {
  return Buffer.from(typeof value === 'string' ? value
    : JSON.stringify(value)).toString('base64url');
}

// ---- a federation partner -------------------------------------------------

const PEOPLE = {
  linked: { [PEER + '|p-alice']: ['alice'], [PEER + '|p-bob']: ['bob'],
            [PEER + '|p-two']: ['alice', 'bob'],
            [SIGNALS + '|p-alice']: ['alice'], '*|o-alice': ['alice'] },
  mail: { 'alice@example.com': ['alice'], 'both@example.com': ['alice',
                                                               'bob'] }
};
const SESSIONS = [
  { id: 's1', username: 'alice', sid: 'ps-1' },
  { id: 's2', username: 'Alice', sid: 'ps-2' },
  { id: 's3', username: 'bob', sid: 'ps-1' },
  { id: 's4', username: 'alice', sid: '' }
];

function subjectsOf() {
  const iss = function (issuer, sub) {
    return { format: 'iss_sub', iss: issuer, sub: sub };
  };
  const alice = iss(PEER, 'p-alice');
  return [alice, alice, alice, iss(PEER, 'p-bob'), iss(PEER, 'p-two'),
    iss(SIGNALS, 'p-alice'), iss('https://other.example', 'p-alice'),
    iss(PEER, 'nobody'), { format: 'opaque', id: 'o-alice' },
    { format: 'email', email: 'alice@example.com' },
    { format: 'email', email: 'both@example.com' },
    { format: 'phone_number', phone_number: '+1' }, null, {}, 'x',
    { format: 'complex', user: alice,
      session: { format: 'opaque', id: 'ps-1' } },
    { format: 'complex', user: alice,
      session: { format: 'iss_sub', iss: PEER, sub: 'ps-2' } },
    { format: 'complex', user: alice,
      session: { format: 'opaque', id: 'ps-9' } },
    { format: 'complex', user: alice,
      device: { format: 'iss_sub', iss: PEER, sub: 'd-1' } },
    { format: 'complex', user: alice, device: { format: 'jkt',
                                                jkt: 'thumb' } },
    { format: 'complex', device: { format: 'iss_sub', iss: PEER,
                                   sub: 'd-9' } }];
}

function eventsOf(verifyState) {
  const one = function (uri, body) {
    return { [uri]: body };
  };
  return [one(CAEP + 'session-revoked', { event_timestamp: 5 }),
    one(CAEP + 'session-revoked', {}),
    one(RISC + 'account-disabled', { reason: 'hijacking' }),
    one(RISC + 'account-enabled', {}), one(RISC + 'account-purged', null),
    one(CAEP + 'credential-change', { change_type: 'revoke' }),
    one(CAEP + 'risk-level-change', { current_level: 'HIGH' }),
    one(CAEP + 'device-compliance-change',
        { current_status: 'not-compliant', reason_admin: { en: 'x' } }),
    one(CAEP + 'device-compliance-change',
        { current_status: 'compliant', reason: 'ok' }),
    one(SSF + 'verification', { state: verifyState }),
    one(SSF + 'verification', { state: 'another' }),
    one(SSF + 'verification', {}),
    one(SSF + 'stream-updated', { status: 'paused', reason: 'r' }),
    one(SSF + 'stream-updated', {}), one(SSF + 'other', {}),
    one('urn:x:something/else', { a: 1 }), {},
    Object.assign(one(CAEP + 'session-revoked', {}),
                  one(RISC + 'account-disabled', {}))];
}

// A world with a memory, whose every act is written to `did`.
function partnerWorld(rel) {
  const w = { ended: {}, disabled: {}, blocked: {}, did: [],
              permitted: [], refuseDisable: false };
  const session = function (one) {
    return { id: one.id, user: { username: one.username },
             fedPartnerSession: { relationship: FED, sid: one.sid } };
  };
  w.deps = {
    federation: function () {
      return {
        signalsIssuerOf: function () {
          return SIGNALS;
        },
        signsIn: function () {
          return rel.signsIn;
        },
        boolOf: function (value) {
          return !!value;
        },
        peopleLinkedBy: function (value) {
          return (PEOPLE.linked[value] || []).map(function (name) {
            return { username: name };
          });
        },
        peopleByMail: function (mail) {
          return (PEOPLE.mail[mail] || []).map(function (name) {
            return { username: name };
          });
        }
      };
    },
    links: function () {
      return { OPAQUE: '*', linkValue: function (_fed, issuer, subject) {
        return issuer + '|' + subject;
      } };
    },
    authn: function () {
      return { sessionsForRelationship: function () {
        return SESSIONS.map(session);
      }, sessionEnded: function (one) {
        return !!w.ended[one.id];
      } };
    },
    logout: function () {
      return {
        endPartnerSession: function (one, how) {
          w.ended[one.id] = true;
          w.did.push(['end', one.id, how.by]);
          return { terminated: [1] };
        },
        revokeGrantsOf: function (username, how) {
          w.did.push(['grants', username, how.sessionIds || null, how.by,
                      how.actor]);
          return { terminated: ['gnap', 'token', 'token', 'code',
            'oauth-grant', 'other'].map(function (family) {
            return { family: family };
          }) };
        },
        terminate: function (username, _list, how) {
          w.did.push(['terminate', username, how.by, how.actor]);
          return { terminated: [1, 2] };
        }
      };
    },
    accountState: function () {
      return {
        disabledState: function (name) {
          return w.disabled[name] ? 'disabled' : 'enabled';
        },
        setDisabled: function (name, on, how) {
          if (w.refuseDisable) {
            return { ok: false, message: 'it may not be' };
          }
          w.disabled[name] = on;
          w.did.push(['disabled', name, on, how.by, how.actor]);
          return { ok: true };
        }
      };
    },
    devices: function () {
      return {
        byId: function (id) {
          return id === 'd-1' ? { id: 'd-1' } : null;
        },
        byKeyThumbprint: function (jkt) {
          return jkt === 'thumb' ? { id: 'd-2' } : null;
        },
        setCompliance: function (id, status, _how, actor, reason) {
          w.did.push(['compliance', id, status, actor, reason]);
        }
      };
    },
    blocks: {
      block: function (_fed, name, how) {
        const fresh = !w.blocked[name];
        w.blocked[name] = true;
        w.did.push(['block', name, how.event, how.jti, how.by]);
        return fresh;
      },
      unblock: function (_fed, name) {
        const held = !!w.blocked[name];
        w.blocked[name] = false;
        w.did.push(['unblock', name]);
        return held;
      }
    }
  };
  return w;
}

const PARTNER_HOWS = [
  { signsIn: true, email: true, refuses: true, observes: false },
  { signsIn: false, email: true, refuses: true, observes: false },
  { signsIn: true, email: false, refuses: false, observes: false },
  { signsIn: true, email: true, refuses: false, observes: true },
  { signsIn: false, email: false, refuses: true, observes: false,
    over: { 'ssf.signalsRevokeGrants': false } }
];

function partnerKeys() {
  const made = ['k1', 'k2', 'stranger'].map(function (kid) {
    const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return { kid: kid, key: pair.privateKey,
             jwk: Object.assign(pair.publicKey.export({ format: 'jwk' }),
                                { kid: kid, alg: 'ES256', use: 'sig' }) };
  });
  const signed = function (header, claims, key) {
    const text = b64(header) + '.' + b64(claims);
    return text + '.' + nodeCrypto.sign('sha256', Buffer.from(text),
      { key: key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  };
  return { published: [made[0].jwk, made[1].jwk], made: made,
           signed: signed };
}

// One SET of a run: mostly good, now and then wrong in one way.
function partnerToken(pick, keys, claims) {
  const key = keys.made[pick.int(2)];
  const header = { alg: 'ES256', typ: 'secevent+jwt', kid: key.kid };
  switch (pick.int(24)) {
    case 0:
      claims.iss = 'https://other.example';
      break;
    case 1:
      claims.aud = 'somebody else';
      break;
    case 2:
      delete claims.aud;
      break;
    case 3:
      header.typ = pick.of(['JWT', undefined, 'dpop+jwt']);
      break;
    case 4:
      return keys.signed(header, claims, keys.made[2].key);
    case 5:
      header.kid = 'unknown';
      break;
    case 6:
      delete header.kid;
      break;
    case 7:
      return b64({ alg: 'none', typ: 'secevent+jwt' }) + '.' + b64(claims) +
        '.';
    case 8:
      return pick.of(['', 'x', 'a.b', 'a.b.c', 'null.null.x',
                      b64('null') + '.' + b64('null') + '.x']);
    case 9:
      delete claims.jti;
      break;
    case 10:
      delete claims.events;
      break;
    case 11:
      header.typ = 'application/SECEVENT+jwt';
      break;
    default:
  }
  return keys.signed(header, claims, key.key);
}

async function partnerRuns(b, clock, chooser) {
  const module_ = b.at('ssf/ssf_transmitters');
  const pep = b.at('xacml/xacml_signal_pep');
  const truststores = b.at('common/truststores');
  b.at('conditional-access/ca_service').noteSignal = function (name, event) {
    current.did.push(['signal', name, event]);
  };
  truststores.keySources = function () {
    return { registered: true, sets: [] };
  };
  const keys = partnerKeys();
  const REACTIONS = Object.keys(pep.RESPONSE).map(function (one) {
    return pep.RESPONSE[one];
  });
  let current = null;
  const streams = b.maps['ssf.relationshipStreams'];
  const inbox = b.maps['ssf.relationshipInbox'];
  const locks = b.maps['ssf.relationshipLocks'];
  const runs = [];
  for (let seed = 1; seed <= 80; seed += 1) {
    clock.restart(seed);
    const pick = chooser(seed);
    const rel = PARTNER_HOWS[seed % PARTNER_HOWS.length];
    const w = partnerWorld(rel);
    current = w;
    [streams, inbox, locks].forEach(function (map) {
      Array.from(map.keys()).forEach(function (key) {
        map.delete(key);
      });
    });
    const over = Object.assign({ 'ssf.foreignInboxMax': 10 },
                               rel.over || {});
    const start = { fedId: FED, state: 'streaming', delivery: 'push',
      streamId: 'st-1', streamAud: ['me', 'also-me'], verifyState: 'v-1',
      config: { issuer: SIGNALS, jwks_uri: SIGNALS + '/jwks' },
      counts: { received: 0, verified: 0, refused: 0, acted: 0 } };
    streams.set(FED, plain(start));
    const decided = [];
    const self = new module_.SsfTransmitters(Object.assign(
      module_.SsfTransmitters.defaultDeps(), w.deps, {
        now: clock.now,
        audit: b.at('common/audit'),
        mode: { refusesUnverifiedSignals: function () {
          return rel.refuses;
        }, observesSignalsOnly: function () {
          return rel.observes;
        } },
        jwks: function () {
          return { ensure: async function () {
            return { ok: true, jwks: { keys: keys.published } };
          } };
        },
        signalPep: function () {
          return { RESPONSE: pep.RESPONSE, decide: function (question) {
            decided.push(plain(question));
            return { reactions: w.permitted };
          } };
        }
      }));
    const record = { fedId: FED, fedPeer: PEER,
                     fedSignalEmailMatch: rel.email };
    const steps = [];
    let taken = '';
    for (let i = 0; i < 14; i += 1) {
      clock.move(1000 * (1 + pick.int(5)));
      w.permitted = REACTIONS.filter(function () {
        return pick.int(3) > 0;
      });
      w.refuseDisable = pick.int(8) === 0;
      w.did = [];
      decided.length = 0;
      const claims = { iss: SIGNALS, aud: pick.of(['me', ['x', 'also-me']]),
        jti: 'j' + i, iat: Math.floor(clock.now() / 1000),
        events: pick.of(eventsOf('v-1')) };
      const subject = pick.of(subjectsOf());
      if (subject !== null) {
        claims.sub_id = subject;
      }
      const again = taken && pick.int(8) === 0;
      const token = again ? taken : partnerToken(pick, keys, claims);
      b.state.over = over;
      b.state.audit = [];
      const answer = await self.receive(record, token, 'push');
      b.state.over = {};
      const jti = String((b.events.readSet(token).claims || {}).jti || '');
      const row = streams.get(FED);
      const arrival = inbox.get(FED + '|' + jti);
      if (answer.ok && arrival && arrival.verified) {
        taken = inbox.size < 10 ? token : '';
      }
      steps.push({ now: clock.now(), token: token, permitted: w.permitted,
        refuseDisable: w.refuseDisable, answer: plain(answer),
        jti: jti, arrival: plain(arrival), keys: Array.from(inbox.keys()),
        stream: { counts: row.counts, verifiedAt: row.verifiedAt || 0,
                  verifyState: row.verifyState,
                  streamStatus: row.streamStatus || '' },
        did: plain(w.did), decided: plain(decided),
        lock: plain(locks.get('alice') || null),
        audit: b.state.audit.slice() });
    }
    runs.push({ rel: rel, over: over, start: start, steps: steps });
  }
  return { peer: PEER, signals: SIGNALS, people: PEOPLE, sessions: SESSIONS,
           keys: keys.published, runs: runs };
}

function discovery(b) {
  const T = b.at('ssf/ssf_transmitters').SsfTransmitters;
  const addresses = [SIGNALS, PEER, PEER + '/', PEER + '/a/b//',
    'https://Partner.Example:443/x', 'https://p.example:8443', '', 'nope',
    'http://p.example/x?y=1#z', 'https://p.example/%7Ea b']
    .map(function (issuer) {
      try {
        return { issuer: issuer, url: T.discoveryUrlFor(issuer) };
      } catch (e) {
        return { issuer: issuer, url: null, threw: String(e && e.message) };
      }
    });
  const adopt = [];
  const streams = [
    { stream_id: 'st-1', aud: 'me', events_requested: ['a'],
      delivery: { method: 'urn:ietf:rfc:8936',
                  endpoint_url: PEER + '/poll',
                  authorization_header: 'Bearer held' } },
    { stream_id: 'st-2', aud: ['me', 7], description: 'd',
      delivery: { method: 'urn:ietf:rfc:8935' } }, {}, { aud: '' },
    { stream_id: '', aud: [] }];
  ['poll', 'push'].forEach(function (delivery) {
    streams.forEach(function (stream) {
      const state = { fedId: FED, streamId: 'before', delivery: delivery,
                      pollEndpoint: 'https://before.example/' };
      const self = new T(T.defaultDeps());
      self.adoptStream(state, plain(stream));
      adopt.push({ delivery: delivery, stream: stream, state: plain(state) });
    });
  });
  return { addresses: addresses, adopt: adopt };
}

// ---- this service's own receivers -----------------------------------------

const SURFACES = [
  { id: 'admin-console', label: 'Admin console',
    audience: 'sts-admin-console', rpSurface: 'admin',
    inboxPath: '/admin/signals', receivePath: '/admin/signals/receive' },
  { id: 'user-portal', label: 'User portal', audience: 'sts-user-portal',
    rpSurface: 'portal', inboxPath: '/portal/signals',
    receivePath: '/portal/signals/receive' },
  { id: 'report', label: 'Reports', audience: 'sts-report',
    rpSurface: 'report', inboxPath: '/report-api/signals',
    receivePath: '/report/signals/receive' }
];

function ownSubjects() {
  const alice = { format: 'iss_sub', iss: 'x', sub: 'urn:uuid:0a' };
  return [alice, alice, { format: 'email', email: ' Alice@example.com ' },
    { format: 'opaque', id: 'ALICE' }, { format: 'opaque', id: '' },
    { format: 'account', uri: 'ACCT:alice' },
    { format: 'account', uri: 'bob' },
    { format: 'uri', uri: 'https://x/users/bob/users/alice' },
    { format: 'uri', uri: 'https://x/alice' },
    { format: 'did', url: 'did:web:x:alice' }, { format: 'did', url: 'bob' },
    { format: 'aliases', identifiers: [{ format: 'opaque', id: 'bob' },
                                       alice] },
    { format: 'aliases', identifiers: 'x' },
    { subject_type: 'email', email: 'alice@invented.example' },
    { format: 'phone_number', phone_number: 'alice' }, null, 'alice',
    { format: 'complex', user: alice,
      session: { format: 'opaque', id: 'sso-1' } },
    { format: 'complex', session: { format: 'opaque', id: 'sso-2' } },
    { format: 'complex', user: { format: 'complex', user: alice } },
    { format: 'complex', tenant: { format: 'opaque', id: 'bob' },
      user: { format: 'email', email: 'nobody@example.com' } }];
}

function ownEvents(at) {
  const one = function (uri, body) {
    return { [uri]: body };
  };
  return [one(CAEP + 'session-revoked', { event_timestamp: at }),
    one(CAEP + 'session-revoked', {}),
    one(CAEP + 'session-revoked', { initiating_entity: 'policy' }),
    one(CAEP + 'credential-change', { initiating_entity: 'user' }),
    one(CAEP + 'credential-change', { change_type: 'create' }),
    one(CAEP + 'credential-change', { change_type: 'revoke' }),
    one(CAEP + 'risk-level-change', { current_level: 'HIGH' }),
    one(RISC + 'account-disabled', {}), one(RISC + 'account-purged', null),
    one(RISC + 'identifier-changed', { 'new-value': 'alice@example.com' }),
    one(RISC + 'identifier-changed', { 'new-value': 7 }),
    one(SSF + 'verification', {}), one('urn:x', { a: 1 }), {},
    one(ANNOUNCEMENT, { message: 'hello', surfaces: ['admin-console',
                                                     'report'] }),
    one(ANNOUNCEMENT, { message: 'no one' }),
    Object.assign(one(CAEP + 'session-revoked', { event_timestamp: 0 }),
                  one(RISC + 'account-disabled', {}))];
}

function ownWorld(at) {
  const who = function (username, sub, email) {
    return { username: username, sub: sub, email: email };
  };
  const alice = who('alice', 'urn:uuid:0a', 'alice@example.com');
  return { sessions: [
    { user: alice, session: { derivedFrom: 'sso-1', authTime: at - 10 } },
    { user: alice, session: { derivedFrom: 'sso-2', authTime: at + 10 } },
    { user: who('Alice', '', ''), session: { derivedFrom: '',
                                             authTime: 0 } },
    { user: who('bob', 'urn:uuid:0b', ''),
      session: { derivedFrom: 'sso-1', authTime: at } }],
           tokens: [
    { client_id: 'sts-admin-console', username: 'alice',
      sub: 'urn:uuid:0a', sessionId: 'sso-1', issuedAt: (at - 5) * 1000 },
    { client_id: 'sts-admin-console', username: 'alice',
      sub: 'urn:uuid:0a', sessionId: 'sso-2', issuedAt: (at + 5) * 1000 },
    { client_id: 'sts-user-portal', username: 'Alice', sub: '',
      sessionId: '', issuedAt: 0 },
    { client_id: 'sts-user-portal', username: 'bob', sub: 'urn:uuid:0b',
      sessionId: 'sso-1', issuedAt: at * 1000 + 999 },
    { client_id: 'other', username: 'alice', sub: 'urn:uuid:0a',
      sessionId: 'sso-1', issuedAt: 0 }] };
}

// A SET this realm signed, or something that is not one.
async function ownToken(b, pick, claims) {
  const typed = function (typ) {
    return b.helpers.signJwtAs(claims, 'RS256', null,
                               { header: { typ: typ } });
  };
  switch (pick.int(20)) {
    case 0:
      claims.iss = pick.of(['https://other.example', undefined]);
      break;
    case 1:
      claims.aud = pick.of(['somebody', [], undefined]);
      break;
    case 2:
      return typed('JWT');
    case 3:
      return typed('application/secevent+jwt');
    case 4: {
      const token = await b.events.signSet(claims, { algorithm: 'RS256' });
      const parts = token.split('.');
      claims.events = {};
      return [parts[0], b64(claims), parts[2]].join('.');
    }
    case 5:
      return b64({ alg: 'none', typ: 'secevent+jwt' }) + '.' + b64(claims) +
        '.';
    case 6:
      return pick.of(['x', 'a.b', b64('{"typ":"secevent+jwt"}') + '.' +
                      b64('{}') + '.x']);
    default:
  }
  return b.events.signSet(claims, { algorithm: 'RS256' });
}

async function ownRuns(b, clock, chooser) {
  const module_ = b.at('ssf/ssf_receivers');
  const pep = b.at('xacml/xacml_signal_pep');
  const authn = b.at('authn/authn');
  const stats = b.at('common/admin_stats');
  const accountState = b.at('common/account_state');
  const risc = b.at('ssf/risc');
  const inbox = b.maps['ssf_receivers.inbox'];
  const announcements = b.maps['ssf_receivers.announcements'];
  let step = null;
  const kept = [[pep, 'decide'], [risc, 'ownAct'],
    [accountState, 'isDisabled'], [authn, 'endRelyingPartySessions'],
    [stats, 'revokeWhere']].map(function (one) {
    return [one[0], one[1], one[0][one[1]]];
  });
  pep.decide = function (question) {
    step.decided.push(plain(question));
    return { reactions: step.permitted };
  };
  risc.ownAct = function () {
    return step.ownAct;
  };
  accountState.isDisabled = function (name) {
    return step.disabled && name.toLowerCase() === 'alice';
  };
  authn.endRelyingPartySessions = function (surface, _realm, which, via) {
    let ended = 0;
    const said = [];
    step.world.sessions.forEach(function (one) {
      const goes = which(one.user, one.session);
      said.push(goes);
      ended += goes ? 1 : 0;
    });
    step.did.push(['sessions', surface, via, said]);
    return ended;
  };
  stats.revokeWhere = function (which, via, _how, keys) {
    let revoked = 0;
    const said = [];
    step.world.tokens.forEach(function (one) {
      const goes = which(one);
      said.push(goes);
      revoked += goes ? 1 : 0;
    });
    step.did.push(['tokens', via, keys, said]);
    return revoked;
  };
  const runs = [];
  const real = module_.SsfReceivers.defaultDeps();
  for (let seed = 1; seed <= 90; seed += 1) {
    clock.restart(seed);
    const pick = chooser(seed * 7);
    const mode = { refuses: seed % 3 !== 0, observes: seed % 5 === 0,
                   invents: seed % 4 === 0 };
    const self = new module_.SsfReceivers(Object.assign({}, real, {
      mode: { refusesUnverifiedSignals: function () {
        return mode.refuses;
      }, observesSignalsOnly: function () {
        return mode.observes;
      }, inventsClaimValues: function () {
        return mode.invents;
      } },
      randomId: function () {
        return 'drawn' + clock.count;
      },
      iso: function () {
        return new Date(clock.now()).toISOString();
      }
    }));
    self.loadedDirectory = function () {
      return { peopleByMail: function (mail) {
        return mail.toLowerCase() === 'alice@example.com'
          ? [{ username: 'Alice' }] : [];
      } };
    };
    [inbox, announcements].forEach(function (map) {
      Array.from(map.keys()).forEach(function (key) {
        map.delete(key);
      });
    });
    const surface = SURFACES[seed % 3];
    const record = { stream_id: 'ssf-internal-x-' + surface.id,
                     iss: 'https://idp.vectors.example:8443',
                     delivery: { method: 'urn:ietf:rfc:8936' } };
    const steps = [];
    for (let i = 0; i < 12; i += 1) {
      clock.move(1000 * (1 + pick.int(9)));
      clock.count += 1;
      const at = Math.floor(clock.now() / 1000);
      const claims = { iss: record.iss, aud: pick.of([surface.audience,
        ['x', surface.audience]]), jti: pick.int(15) ? 'j' + i : undefined,
                       iat: at, events: pick.of(ownEvents(at)) };
      const subject = pick.of(ownSubjects());
      if (subject !== null) {
        claims.sub_id = subject;
      }
      if (pick.int(4) === 0) {
        claims.toe = at - 7;
        claims.txn = 't';
      }
      step = { permitted: pick.of([[], ['signal-end-sessions'],
                                   ['signal-end-sessions'],
                                   ['signal-end-sessions',
                                    'signal-revoke-grants']]),
               disabled: pick.int(2) === 0, ownAct: pick.int(5) === 0,
               world: ownWorld(at), did: [], decided: [] };
      const token = await ownToken(b, pick, claims);
      const how = pick.of([
        { via: 'poll', contentType: 'application/json',
          correctMediaType: true },
        { via: 'push', contentType: 'application/secevent+jwt',
          correctMediaType: true },
        { via: 'push', contentType: 'text/plain', correctMediaType: false }]);
      b.state.over = { 'ssf.maxReceivedEvents': 5 };
      b.state.invents = mode.invents;
      b.state.audit = [];
      const answer = self.take(surface, record, token,
                               Object.assign({ res: null }, how));
      b.state.over = {};
      b.state.invents = false;
      const entry = answer.entry;
      steps.push({ now: clock.now(), token: token, how: how,
        permitted: step.permitted, disabled: step.disabled,
        ownAct: step.ownAct, world: step.world, did: plain(step.did),
        decided: step.decided, status: answer.status,
        body: plain(answer.body), entry: plain(entry),
        random: 'drawn' + clock.count,
        keys: Array.from(inbox.keys()).sort(),
        announcements: plain(Array.from(announcements.entries())),
        audit: b.state.audit.slice() });
    }
    runs.push({ mode: mode, surface: surface.id, record: record,
                steps: steps });
  }
  kept.forEach(function (one) {
    one[0][one[1]] = one[2];
  });
  const rows = [['a|1', 'admin-console', 10], ['a|2', 'admin-console', 5],
    ['b|1', 'report', 8], ['a|3', 'admin-console', 90000],
    ['a|4', 'admin-console', 1]].map(function (one) {
    return [one[0], { surface: one[1], jti: one[0], realm: 'default',
                      atMs: clock.now() - one[2] * 1000,
                      message: 'm ' + one[0] }];
  });
  const self = new module_.SsfReceivers(real);
  const shown = [];
  ['admin-console', 'report', 'x', ''].forEach(function (surface) {
    [0, -1, clock.now() - 7000, clock.now() - 60000].forEach(
      function (since) {
        Array.from(announcements.keys()).forEach(function (key) {
          announcements.delete(key);
        });
        rows.forEach(function (row) {
          announcements.set(row[0], row[1]);
        });
        const answer = b.under({}, function () {
          return self.announcementsFor(surface, since);
        });
        shown.push({ surface: surface, since: since, answer: plain(answer),
                     kept: Array.from(announcements.keys()) });
      });
  });
  return { runs: runs, now: clock.now(), rows: rows, shown: shown };
}

function ownStreams(b) {
  const module_ = b.at('ssf/ssf_receivers');
  const self = new module_.SsfReceivers(module_.SsfReceivers.defaultDeps());
  const streams = b.at('ssf/ssf_streams');
  const out = { moved: [], stray: [], seeded: [], admitted: [],
                now: Date.now() };
  const revised = streams.revised;
  const over = { 'ssf.enabled': true, 'ssf.internalReceivers': true };
  streams.revised = function () {
    return undefined;
  };
  b.state.over = over;
  SURFACES.forEach(function (surface) {
    const endpoint = self.endpointFor(surface);
    const push = { method: 'urn:ietf:rfc:8935', endpoint_url: endpoint,
                   authorization_header: 'Bearer x' };
    [{ delivery: push, status: 'paused', pausedForHealth: true,
       deadSinceMs: 5, deadReason: 'no', nextProbeAtMs: 9 },
     { delivery: push, status: 'paused', deadSinceMs: 5, deadReason: 'no' },
     { delivery: push, status: 'enabled' },
     { delivery: Object.assign({}, push, { endpoint_url: 'https://x/' }) },
     { delivery: { method: 'urn:ietf:rfc:8936' },
       events_requested: ['a'], events_delivered: [ANNOUNCEMENT] },
     { delivery: {}, status: 'disabled' },
     { events_requested: [ANNOUNCEMENT],
       events_delivered: [ANNOUNCEMENT] }].forEach(function (row) {
      const record = Object.assign(plain(row), { log: [] });
      const moved = self.moveToPoll(surface, record);
      const asked = self.askForAnnouncements(surface, record);
      out.moved.push({ surface: surface.id, endpoint: endpoint, before: row,
                       moved: moved, asked: asked, after: plain(record) });
    });
    const keep = self.internalStreamId(surface);
    [keep, 'ssf-internal-other-' + surface.id, 'ssf-internal--' + surface.id,
      'ssf-internal-' + surface.id, 'ssf-1', 'x-' + surface.id]
      .forEach(function (id) {
        out.stray.push({ surface: surface.id, id: id, endpoint: endpoint,
          stray: self.isOtherRealmsReceiver({ stream_id: id }, surface,
                                            keep) });
      });
    let asked = null;
    const real = streams.createStream;
    streams.createStream = function (body, context) {
      asked = { body: plain(body), context: { streamId: context.streamId,
        audience: context.audience, surface: context.internalSurface } };
      return { ok: false, errors: [] };
    };
    const held = module_.SsfReceivers.prototype.streamFor;
    self.streamFor = function (id) {
      return id === surface.id ? null : {};
    };
    self.moveToPoll = function () {
      return false;
    };
    self.askForAnnouncements = self.moveToPoll;
    self.sweepDuplicates = function () {
      return 0;
    };
    self.seedStreams();
    streams.createStream = real;
    ['streamFor', 'moveToPoll', 'askForAnnouncements', 'sweepDuplicates']
      .forEach(function (name) {
        delete self[name];
      });
    module_.SsfReceivers.prototype.streamFor = held;
    out.seeded.push({ surface: surface.id, asked: asked });
  });
  const row = function (delivery) {
    return { stream_id: 'st', delivery: delivery };
  };
  const push = row({ method: 'urn:ietf:rfc:8935',
                     authorization_header: 'Bearer held' });
  [['nope', push, 'Bearer held', 'x', {}],
    ['report', push, 'Bearer held', 'x', { 'ssf.internalReceivers': false }],
    ['report', push, 'Bearer held', 'x', { 'ssf.enabled': false }],
    ['report', null, 'Bearer held', 'x', {}],
    ['report', row({ method: 'urn:ietf:rfc:8936' }), '', 'x', {}],
    ['report', push, 'Bearer other', 'x', {}],
    ['report', push, '', 'x', {}],
    ['report', row({ method: 'urn:ietf:rfc:8935' }), '', 'x', {}],
    ['report', push, 'Bearer held', '  ', {}],
    ['report', push, 'Bearer held', ' a.b.c ', {}]].forEach(function (one) {
    const taken = [];
    self.streamFor = function () {
      return one[1];
    };
    self.take = function (_surface, _record, token) {
      taken.push(token);
      return { status: 202, body: null };
    };
    const how = { over: Object.assign({}, over, one[4]) };
    const answer = b.under(how, function () {
      return self.accept(one[0], { headers: { authorization: one[2] },
                                   body: one[3], res: {} });
    });
    out.admitted.push({ id: one[0], record: one[1], authorization: one[2],
      body: one[3], over: how.over, status: answer.status,
      answer: plain(answer.body), token: taken[0] || null,
      audit: b.state.audit.slice() });
  });
  b.state.over = {};
  streams.revised = revised;
  return out;
}

async function build(b, clock, chooser) {
  return { partner: await partnerRuns(b, clock, chooser),
           discovery: discovery(b),
           own: await ownRuns(b, clock, chooser), streams: ownStreams(b) };
}

module.exports = { build: build };
