// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_owed_signals.js
//
// ===========================================================================
// WHAT IS OWED TO A RECEIVED SIGNAL UNTIL IT IS ANSWERED (#62, #373;
// `ssf/owed_signals.ts` and the two receivers over it).
//
//   A. THE PEP: a policy that cannot be read, does not load or cannot be
//      evaluated names what it left undecided; a DISABLED one has decided.
//   B. THE REGISTER, over claims that can be made to fail and a clock: in
//      order for one subject and no other, one caller at a time, each
//      reaction once even for a caller whose copy is behind, a bound, an
//      end, and nothing answered while the claims cannot be asked.
//   C. A PARTNER'S SIGNAL (`ssf_transmitters.ts`): accepted and owed, by
//      push and by poll; answered on what was there when it arrived; the
//      reactions decided on arrival not taken again; sessions that cannot
//      be read; one that could not be written down not accepted; what is
//      said of an AI agent (C9); gone with its relationship.
//   D. THE SURFACES (`ssf_receivers.ts`): the same through their own poll,
//      and a full register leaves the event at the transmitter.
//
// `tests/protocol/sts_ssf_owed_signals.js` is the same over the wire, on
// every store. In a child process, because it loads the whole stack.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'ssf_owed_signals',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.SOS_ROOT;
  const crypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const config = require(ROOT_DIR + '/common/config');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const HttpStatus = require(ROOT_DIR + '/common/http_status');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const authn = require(ROOT_DIR + '/authn/authn');
    const claims = require(ROOT_DIR + '/cluster/cluster_claims');
    const writeScope = require(ROOT_DIR + '/persistence/write_scope');
    const federation = require(ROOT_DIR + '/federation/federation');
    const fedLinks = require(ROOT_DIR + '/federation/federation_links');
    const fedBlocks = require(ROOT_DIR + '/federation/federation_blocks');
    const transmitters = require(ROOT_DIR + '/ssf/ssf_transmitters');
    const receivers = require(ROOT_DIR + '/ssf/ssf_receivers');
    const events = require(ROOT_DIR + '/ssf/ssf_events');
    const owed = require(ROOT_DIR + '/ssf/owed_signals');
    const pep = require(ROOT_DIR + '/xacml/xacml_signal_pep');
    const store = require(ROOT_DIR + '/xacml/xacml_store');
    const xml = require(ROOT_DIR + '/xacml/xacml_xml');
    const alfa = require(ROOT_DIR + '/xacml/xacml_alfa');
    const SsfProperties = require(ROOT_DIR + '/ssf/properties');
    const ssf = require(ROOT_DIR + '/ssf/ssf');
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    const S = JSON.stringify;
    const realNow = Date.now;

    const policy = function (body) {
      const parsed = alfa.parse('namespace k {\n attribute opinion { ' +
        'category = environmentCat\n id = "urn:test:no"\n type = string }' +
        '\n attribute act { category = actionCat\n id = ' +
        '"urn:oasis:names:tc:xacml:1.0:action:action-id"\n type = string }' +
        '\n policy c {\n id = "urn:test:c"\n' + body + ' }\n}');
      return store.write('signal-response', xml.writePolicy(parsed),
                         { enabled: true });
    };
    const cannotSay = function () {
      policy(' target clause opinion[mustbepresent] == "given"\n' +
             ' apply denyUnlessPermit\n rule all { permit }\n');
    };
    const builtIn = function () {
      store.remove('signal-response');
    };

    // --- A. the PEP ---------------------------------------------------------
    const event = { event: 'session-revoked', family: 'caep',
                    surface: 'admin-console', level: '' };
    const all = Object.keys(pep.RESPONSE).length;
    const plain = pep.decide(event);
    cannotSay();
    const vague = pep.decide(event);
    store.write('signal-response', store.read('signal-response').document,
                { enabled: false });
    const off = pep.decide(event);
    builtIn();
    const unread = new pep.XacmlSignalPep(Object.assign(
      pep.XacmlSignalPep.defaultDeps(), { store: { read: function () {
        throw new Error('no directory');
      } } })).decide(event);
    const broken = new pep.XacmlSignalPep(Object.assign(
      pep.XacmlSignalPep.defaultDeps(), { store: { read: function () {
        return { enabled: true, document: 'x' };
      }, parseDocument: function () {
        throw new Error('not a policy');
      } } })).decide(event);
    note(plain.undecided.length === 0 && plain.reactions.length > 0 &&
         vague.undecided.length === all && vague.why &&
         unread.undecided.length === all && broken.undecided.length === all &&
         off.undecided.length === 0 && off.reactions.length === 0,
         'A1. what the policy could not say is named; a disabled policy ' +
         'has said nothing is to be done',
         S([plain, vague, unread, broken, off]));

    // --- B. the register ----------------------------------------------------
    let clock = 1000000;
    let claimsAnswer = null;
    let failReaction = false;
    const reg = new owed.OwedSignals({
      log: helpers.log, errorCodes: require(ROOT_DIR + '/common/error_codes'),
      now: function () {
        return clock;
      },
      catchUp: function () {
        return Promise.resolve();
      },
      clusterClaims: Object.assign({}, claims, { claim: function (o) {
        return claimsAnswer && (!failReaction || /reaction/.test(o.scope))
          ? Promise.resolve(claimsAnswer) : claims.claim(o);
      } })
    });
    const keep = function (jti, about) {
      clock += 1;
      return reg.keep({ receiver: 'b', jti: jti, claims: {}, about: about,
                        pending: { u: ['r'] }, why: 'w' });
    };
    const took = [];
    let cannot = ['b1'];
    const act = async function (row) {
      if (cannot.indexOf(row.jti) >= 0) {
        return { pending: row.pending, why: 'cannot' };
      }
      const mine = await reg.claim(row, 'u', 'r');
      if (mine.mine) {
        took.push(row.jti);
      }
      return { pending: mine.why ? row.pending : null, why: mine.why };
    };
    keep('b2', ['ann']);
    keep('b1', ['bea']);
    keep('a0', ['bea']);
    keep('b3', ['cid']);
    keep('b4', ['ann']);
    const first = await reg.answer('b', act);
    note(S(took) === S(['b2', 'b3', 'b4']) && first.answered === 3 &&
         first.owed === 2 && reg.has('b', 'a0') &&
         reg.waitingFor('b', ['bea']) && !reg.waitingFor('b', ['ann']),
         'B1. in the order they arrived; one that stays owed holds back ' +
         'the later one about its subject, and no other', S([took, first]));
    cannot = [];
    took.length = 0;
    claimsAnswer = { ok: false, reason: 'store', why: 'down' };
    const down = await reg.answer('b', act);
    failReaction = true;
    const half = await reg.answer('b', act);
    claimsAnswer = null;
    note(!took.length && down.owed === 2 && half.owed === 2,
         'B2. nothing is taken, and nothing forgotten, while the claims ' +
         'cannot be asked', S([took, down, half]));
    const three = await Promise.all([reg.answer('b', act),
      reg.answer('b', act), reg.answer('b', act)]);
    note(S(took) === S(['b1', 'a0']) && !reg.receivers().length,
         'B3. three at once answer each once', S([took, three]));
    keep('b1', ['bea']);
    const stale = await reg.answer('b', act);
    note(took.length === 2 && stale.answered === 1 && !reg.has('b', 'b1'),
         'B4. a caller whose copy is behind takes nothing a second time',
         S([took, stale]));
    took.length = 0;
    keep('z1', ['dee']);
    clock -= 1;
    keep('a1', ['dee']);
    await reg.answer('b', act);
    note(S(took) === S(['z1', 'a1']),
         'B7. two of one millisecond are taken in the order they came',
         S(took));
    // Two workers, each with its own register over the one store, and what
    // they keep within one millisecond.
    const workers = [reg, new owed.OwedSignals(Object.assign(
      owed.OwedSignals.defaultDeps(), { now: function () {
        return clock;
      } }))];
    const takenOf = async function (rows) {
      took.length = 0;
      clock += 1;
      rows.forEach(function (one) {
        const body = { iat: one.iat, events: { u: {} } };
        if (one.when) {
          body.events.u.event_timestamp = one.when;
        }
        workers[one.at].keep({ receiver: 'b', jti: one.jti, claims: body,
          about: ['eve'], pending: { u: ['r'] }, why: 'w' });
      });
      await reg.answer('b', act);
      return S(took);
    };
    const byEvent = await takenOf([
      { jti: 'e-enabled', at: 0, iat: 500, when: 499.9 },
      { jti: 'f-disabled', at: 1, iat: 500, when: 499.2 }]);
    note(byEvent === S(['f-disabled', 'e-enabled']),
         'B8. two workers\' of one millisecond are taken in the order the ' +
         'events say they happened', byEvent);
    const byIssue = await takenOf([{ jti: 'g3', at: 0, iat: 502 },
      { jti: 'h2', at: 1, iat: 501, when: 501 },
      { jti: 'i1', at: 0, iat: 500, when: 500000 }]);
    note(byIssue === S(['i1', 'h2', 'g3']),
         'B9. where one does not say when, or says what cannot be, in the ' +
         'order the tokens were issued', byIssue);
    const apart = JSON.parse(await takenOf([{ jti: 'n4', at: 0, iat: 500 },
      { jti: 'm3', at: 1, iat: 500 }, { jti: 'l2', at: 0, iat: 500 },
      { jti: 'k1', at: 1, iat: 500 }]));
    note(apart.length === 4 && apart.indexOf('n4') < apart.indexOf('l2') &&
         apart.indexOf('m3') < apart.indexOf('k1') &&
         Math.abs(apart.indexOf('n4') - apart.indexOf('l2')) === 1,
         'B10. where nothing says, each worker\'s own stay in the order it ' +
         'kept them, and no count is held against another worker\'s',
         S(apart));
    cannot = ['p-disabled', 'q-enabled'];
    const undecided = await takenOf([
      { jti: 'p-disabled', at: 0, iat: 200, when: 100 },
      { jti: 'q-enabled', at: 1, iat: 150, when: 150 }]);
    cannot = [];
    const turned = await takenOf([{ jti: 'r-other', at: 0, iat: 160 }]);
    note(undecided === S([]) &&
         turned === S(['p-disabled', 'q-enabled', 'r-other']),
         'B11. a third that does not say when does not turn round two that ' +
         'do', S([undecided, turned]));
    took.length = 0;
    keep('b9', ['bea']);
    clock += (SsfProperties.PARTNER_SET_MAX_AGE_S + 1) * 1000;
    await reg.answer('b', act);
    note(!took.length && !reg.has('b', 'b9'),
         'B5. one that waited longer than the reactions are remembered is ' +
         'given up', S(took));
    const most = SsfProperties.OWED_SIGNALS_MAX;
    SsfProperties.OWED_SIGNALS_MAX = 2;
    const bounded = [keep('c1', []), keep('c2', []), keep('c3', []),
                     keep('c1', []), reg.keep({ receiver: 'other', jti: 'x',
                                                claims: {}, pending: {} })];
    SsfProperties.OWED_SIGNALS_MAX = most;
    note(S(bounded) === S([true, true, false, true, true]) &&
         reg.forget('b') === 2 && reg.forget('other', 'x') === 1,
         'B6. a receiver keeps so many and says when it cannot keep one ' +
         'more; another receiver still can', S(bounded));

    // --- C. a partner's signal ----------------------------------------------
    const ISS = 'https://tx.test/realm/partner';
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { kid: 'tx-1', alg: 'ES256', use: 'sig' });
    const sign = function (body) {
      const input = [{ alg: 'ES256', kid: 'tx-1', typ: 'secevent+jwt' }, body]
        .map(function (one) {
          return Buffer.from(S(one)).toString('base64url');
        }).join('.');
      return input + '.' + crypto.sign('sha256', Buffer.from(input),
        { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })
        .toString('base64url');
    };
    const agentSignal = function (level) {
      const body = signal('session-revoked');
      body.sub_id = { format: 'complex', agent: { format: 'uri',
                                                  uri: 'urn:uuid:agent-1' } };
      body.events = {};
      body.events[level ? events.CAEP_PREFIX + 'risk-level-change'
        : 'urn:iya:sts:secevent:event-type:agent-runtime-compromised'] =
        level ? { principal: 'AGENT', current_level: level } : {};
      return body;
    };
    const signal = function (name, sid) {
      const user = { format: 'iss_sub', iss: ISS, sub: 'ext-alice' };
      const body = { iss: ISS, aud: 'realm-receiver',
        iat: Math.floor(Date.now() / 1000),
        jti: crypto.randomBytes(8).toString('hex'),
        sub_id: sid ? { format: 'complex', user: user,
                        session: { format: 'opaque', id: sid } } : user,
        events: {} };
      body.events[(name === 'session-revoked' ? events.CAEP_PREFIX
                                              : events.RISC_PREFIX) +
                  name] = {};
      return body;
    };
    let sessions = [];
    let unreadable = false;
    const ended = [];
    const grants = [];
    const polls = [];
    const asked = [];
    const agentActs = [];
    let agentsUnread = false;
    const deps = Object.assign(
      transmitters.SsfTransmitters.defaultDeps(), {
        jwks: function () {
          return { ensure: function () {
            return Promise.resolve({ ok: true, jwks: { keys: [jwk] },
                                     why: '' });
          }, forget: function () {
            return true;
          } };
        },
        fedHttp: function () {
          return { fetchPublished: function (url, o) {
            const token = /token$/.test(url);
            if (!token) {
              asked.push(JSON.parse(o.body));
            }
            return Promise.resolve({ ok: true, status: HttpStatus.OK,
                                     why: '',
              body: Buffer.from(S(token
                ? { access_token: 't', expires_in: 300 }
                : polls.shift() || { sets: {}, moreAvailable: false })) });
          } };
        },
        authn: function () {
          return { sessionEnded: function (one) {
            return ended.indexOf(one.id) >= 0;
          }, sessionsForRelationship: function () {
            return unreadable ? null : sessions;
          } };
        },
        agents: function () {
          return { compromised: function (id) {
            if (agentsUnread) {
              throw new Error('no directory');
            }
            agentActs.push('stop ' + id);
            return { ok: true, suspended: true };
          }, one: function (id) {
            return { identifier: id };
          } };
        },
        agentFacts: function () {
          return { reported: function (one) {
            agentActs.push(one.level + ' ' + one.subject);
            return { ok: true, changed: true };
          } };
        },
        logout: function () {
          return { endPartnerSession: function (one) {
            ended.push(one.id);
            return { terminated: [one.id] };
          }, revokeGrantsOf: function (who, o) {
            grants.push({ ids: o.sessionIds || null, before: o.before });
            return { terminated: [] };
          } };
        }
      });
    const rx = new transmitters.SsfTransmitters(deps);
    const began = function (id, sid, at) {
      sessions.push({ id: id, startedAt: at, user: { username: 'os-alice' },
        fedPartnerSession: { relationship: 'partner', sid: sid } });
    };
    ldap.createUser('os-alice', { invent: false });
    federation.create({ fedId: 'partner', fedRole: 'service-provider',
                        fedProtocol: 'oidc', fedPeer: ISS });
    [['fedEnabled', 'TRUE'], ['fedSignalsEnabled', 'TRUE'],
     ['fedSignalsTokenUrl', 'https://tx.test/token'],
     ['fedSignalsClientId', 'realm-receiver'],
     ['fedSignalsClientSecret', 'shh']].forEach(function (one) {
      federation.update('partner', { field: one[0], value: one[1] });
    });
    federation.writeFederationLink('os-alice',
      fedLinks.linkValue('partner', ISS, 'ext-alice'), true, {});
    const state = rx.stateOf('partner');
    Object.assign(state, { config: { issuer: ISS,
      jwks_uri: 'https://tx.test/jwks' }, streamId: 's-1', state: 'streaming',
      streamAud: ['realm-receiver'], delivery: 'poll',
      pollEndpoint: 'https://tx.test/poll' });
    rx.save(state);
    const rel = function () {
      return federation.get('partner');
    };
    const push = function (body) {
      return rx.receive(rel(), sign(body), 'push');
    };
    const rowOf = function (body) {
      return rx.report({}).received.filter(function (row) {
        return row.jti === body.jti;
      })[0] || { reactions: [] };
    };
    const waits = function (body) {
      return owed.has('federation:partner', body.jti);
    };
    const blocked = function () {
      return !!fedBlocks.blockOf('partner', 'os-alice');
    };

    cannotSay();
    began('s1', 'sid-1', Date.now() - 5000);
    began('s2', 'sid-2', Date.now() - 5000);
    const polled = signal('session-revoked', 'sid-1');
    const sets = {};
    sets[polled.jti] = sign(polled);
    polls.push({ sets: sets, moreAvailable: false });
    await rx.pollOnce(rel());
    const acked = asked.some(function (one) {
      return (one.ack || []).indexOf(polled.jti) >= 0;
    });
    note(acked && waits(polled) && !ended.length && !grants.length &&
         rowOf(polled).reactions[0].why === 'not decided yet',
         'C1. a polled signal the policy cannot answer is acknowledged and ' +
         'stays owed', S([acked, ended, rowOf(polled)]));
    const copy = await push(polled);
    const early = await rx.answerOwed('partner');
    note(copy.duplicate && early.owed === 1 && !ended.length,
         'C2. another copy is not another signal, and it stays owed while ' +
         'the policy cannot say', S([copy, early]));
    began('s3', 'sid-1', Date.now() + 60000);
    builtIn();
    const late = await Promise.all([rx.answerOwed('partner'),
                                    rx.answerOwed('partner')]);
    note(S(ended) === S(['s1']) && grants.length === 1 &&
         S(grants[0].ids) === S(['s1']) && grants[0].before > 0 &&
         !waits(polled) && rowOf(polled).reactions.every(function (one) {
           return one.done && one.why !== 'not decided yet';
         }),
         'C3. answered once: the session it named ends, not one begun ' +
         'since under the same name, and its row says so',
         S([ended, grants, late, rowOf(polled)]));

    ended.length = 0;
    cannotSay();
    const disabled = signal('account-disabled');
    const enabled = signal('account-enabled');
    await push(disabled);
    builtIn();
    await push(enabled);
    note(!blocked() && !waits(disabled) && !waits(enabled) &&
         S(ended.sort()) === S(['s1', 's2']),
         'C4. an account-enabled waits for the account-disabled before it, ' +
         'and both are answered when it arrives',
         S([blocked(), ended, rowOf(disabled), rowOf(enabled)]));

    // Decided for one reaction, undecided for another.
    ended.length = 0;
    grants.length = 0;
    policy(' apply firstApplicable\n rule g { target clause act == ' +
           '"signal-revoke-grants" permit }\n rule e { target clause act == ' +
           '"signal-end-partner-sessions" and opinion[mustbepresent] == "x"' +
           ' permit }\n rule n { deny }\n');
    const partly = signal('session-revoked', 'sid-2');
    await push(partly);
    const mid = [grants.length, ended.length, waits(partly)];
    builtIn();
    await rx.answerOwed('partner');
    note(S(mid) === S([1, 0, true]) && grants.length === 1 &&
         S(ended) === S(['s2']) && !waits(partly),
         'C5. what was decided on arrival was taken then and only then; the ' +
         'rest is taken later', S([mid, grants, ended]));

    ended.length = 0;
    unreadable = true;
    const noList = signal('account-disabled');
    await push(noList);
    const stood = [blocked(), waits(noList)];
    await rx.answerOwed('partner');
    const stillThere = waits(noList);
    unreadable = false;
    fedBlocks.unblock('partner', 'os-alice');
    sessions = [];
    began('s4', 'sid-4', Date.now() - 5000);
    await rx.answerOwed('partner');
    note(S(stood) === S([true, true]) && stillThere && !waits(noList) &&
         S(ended) === S(['s4']) && !blocked(),
         'C6. while the sessions cannot be read the block stands and their ' +
         'ending stays owed; a block lifted since is not made again', S([stood, stillThere, ended]));
    await push(signal('account-enabled'));

    // What is said of an AI agent (#3028) is owed by the same rules.
    cannotSay();
    const stopped = agentSignal();
    const scored = agentSignal('HIGH');
    await push(stopped);
    await push(scored);
    const undecided = [agentActs.length, waits(stopped), waits(scored),
                       rowOf(stopped).reactions[0].why];
    builtIn();
    agentsUnread = true;
    await rx.answerOwed('partner');
    const unreadAgent = [agentActs.length, waits(stopped)];
    agentsUnread = false;
    await Promise.all([rx.answerOwed('partner'), rx.answerOwed('partner')]);
    note(S(undecided) === S([0, true, true, 'not decided yet']) &&
         S(unreadAgent) === S([0, true]) &&
         S(agentActs) === S(['stop urn:uuid:agent-1', 'HIGH agent-1']) &&
         !waits(stopped) && !waits(scored) &&
         rowOf(stopped).reactions[0].done === true,
         'C9. an agent a partner calls compromised is stopped, and its risk ' +
         'raised, once each, when the policy and the register can be read',
         S([undecided, unreadAgent, agentActs, rowOf(stopped)]));

    cannotSay();
    const outside = writeScope.outside;
    writeScope.outside = function (name, fn) {
      return name === 'ssf.owed-signals'
        ? Promise.reject(new Error('the store refused'))
        : outside(name, fn);
    };
    const unwritten = signal('account-disabled');
    const refused = await push(unwritten);
    asked.length = 0;
    const twice = {};
    twice[unwritten.jti] = sign(unwritten);
    polls.push({ sets: twice, moreAvailable: false });
    await rx.pollOnce(rel());
    writeScope.outside = outside;
    const named = asked.some(function (one) {
      return (one.ack || []).indexOf(unwritten.jti) >= 0 ||
             (one.setErrs || {})[unwritten.jti];
    });
    const before = waits(unwritten);
    const again = await push(unwritten);
    note(!refused.ok && refused.retry && !named && !before && again.ok &&
         !again.duplicate && waits(unwritten),
         'C7. one that could not be written down is not accepted, by push ' +
         'or by poll, and its next copy is looked at whole',
         S([refused, named, before, again]));

    federation.update('partner', { field: 'fedSignalsEnabled',
                                   value: 'FALSE' });
    builtIn();
    await rx.answerOwed('partner');
    const kept = waits(unwritten);
    federation.update('partner', { field: 'fedSignalsEnabled',
                                   value: 'TRUE' });
    await rx.forget(rel(), {});
    note(kept && !waits(unwritten) && !blocked(),
         'C8. it waits while the relationship\'s signals are off, and goes ' +
         'with the relationship', S([kept, blocked()]));

    // --- D. the surfaces ----------------------------------------------------
    receivers.seedStreams();
    const stream = receivers.streamFor('admin-console');
    ldap.createUser('os-erin', { invent: false });
    const erin = String(helpers.subjectForName('os-erin'));
    const signIn = function () {
      return authn.startRelyingPartySession({ res: { headers: {},
        setHeader: function (k, v) {
          this.headers[k] = v;
        } }, username: 'os-erin', claims: { sub: erin,
        preferred_username: 'os-erin' }, surface: 'admin',
      label: 'Admin console', clientId: 'sts-admin-console',
      cookie: 'sts_admin' });
    };
    const own = function () {
      return events.signSetSync(events.buildSet({
        uri: events.CAEP_PREFIX + 'session-revoked', issuer: stream.iss,
        audience: 'sts-admin-console',
        subject: { format: 'iss_sub', iss: stream.iss, sub: erin },
        payload: { event_timestamp: Math.floor(realNow() / 1000) } }));
    };
    const endings = function (reactions) {
      return reactions.reduce(function (n, one) {
        return n + (Number(one.ended) || 0);
      }, 0);
    };
    const rowAt = function (jti) {
      return receivers.listFor('admin-console', {}).filter(function (row) {
        return row.jti === jti;
      })[0] || { reactions: [] };
    };
    signIn();
    cannotSay();
    const token = own();
    const taken = await receivers.acceptPolled('admin-console', token);
    const repeated = await receivers.acceptPolled('admin-console', token);
    builtIn();
    const thirdCopy = await receivers.acceptPolled('admin-console', token);
    const total = await ssf.answerOwedSignals();
    const secondRun = await ssf.answerOwedSignals();
    const shown = rowAt(taken.entry.jti).reactions;
    note(taken.status === HttpStatus.ACCEPTED &&
         repeated.status === HttpStatus.ACCEPTED &&
         endings(thirdCopy.entry.reactions) === 0 && total.answered === 1 &&
         secondRun.answered === 0 && endings(shown) === 1 &&
         shown.length === 1,
         'D1. a surface\'s signal stays owed, and the ssf.owed-signals job ' +
         'answers it once, whatever other copies came',
         S([taken.entry.reactions, thirdCopy.entry.reactions, total,
            secondRun, shown]));

    signIn();
    cannotSay();
    const sent = {};
    const transport = Object.assign({}, require(ROOT_DIR + '/ssf/ssf_http'));
    const wire = [];
    const queue = [own(), own()];
    transport.pollOwn = function (url, body) {
      wire.push(body);
      const out = {};
      queue.forEach(function (one) {
        const jti = events.readSet(one).claims.jti;
        if (!sent[jti] || (body.ack || []).indexOf(jti) < 0) {
          out[jti] = one;
          sent[jti] = true;
        }
      });
      if ((body.ack || []).length || !body.maxEvents) {
        return Promise.resolve({ ok: true, json: { sets: {},
                                                   moreAvailable: false } });
      }
      return Promise.resolve({ ok: true, json: { sets: out,
                                                 moreAvailable: false } });
    };
    const surface = new receivers.SsfReceivers(Object.assign(
      receivers.SsfReceivers.defaultDeps(), { transport: transport }));
    const row = receivers.surfaceOf('admin-console');
    const collect = function () {
      return surface.pollSurface(row, stream, 1,
        { requests: 0, waitMs: 0, sets: 0, takeMs: 0, longestSetMs: 0 },
        function () {
          return true;
        });
    };
    SsfProperties.OWED_SIGNALS_MAX = 1;
    await collect();
    SsfProperties.OWED_SIGNALS_MAX = most;
    const jtis = queue.map(function (one) {
      return events.readSet(one).claims.jti;
    });
    const ackedHere = [].concat.apply([], wire.map(function (one) {
      return one.ack || [];
    }));
    const refusedHere = wire.some(function (one) {
      return one.setErrs;
    });
    note(ackedHere.indexOf(jtis[0]) >= 0 && ackedHere.indexOf(jtis[1]) < 0 &&
         !refusedHere, 'D2. one more than a surface keeps is neither ' +
         'acknowledged nor refused, so the transmitter still has it',
         S([wire, jtis]));
    writeScope.outside = function () {
      return Promise.reject(new Error('the store refused'));
    };
    wire.length = 0;
    const failed = await collect();
    writeScope.outside = outside;
    note(failed.why && !wire.some(function (one) {
      return (one.ack || []).length;
    }), 'D3. nothing is acknowledged that could not be written down',
         S([failed, wire]));

    // D4. what an owed event ends cannot be read when it is answered: its
    // claim is given back, or remembered where the store does not take it.
    builtIn();
    await ssf.answerOwedSignals();
    const stats = require(ROOT_DIR + '/common/admin_stats');
    const revokeUnder = stats.revokeUnderAsync;
    const release = claims.release;
    for (const taken of [true, false]) {
      cannotSay();
      const late = (await receivers.acceptPolled('admin-console', own()))
        .entry.jti;
      builtIn();
      stats.revokeUnderAsync = function () {
        return Promise.reject(Object.assign(new Error('no answer'),
                                            { unread: true }));
      };
      claims.release = function (handle) {
        return taken || !/reaction/.test(handle.scope) ? release(handle)
          : Promise.resolve(false);
      };
      const unanswered = await ssf.answerOwedSignals();
      const still = owed.has('admin-console', late);
      claims.release = release;
      stats.revokeUnderAsync = function () {
        return Promise.resolve(2);
      };
      const answered = await ssf.answerOwedSignals();
      stats.revokeUnderAsync = revokeUnder;
      const said = rowAt(late).reactions;
      note(unanswered.answered === 0 && still && answered.answered === 1 &&
           !owed.has('admin-console', late) && said.length === 1 &&
           said[0].revoked === 2,
           'D4. an owed event whose tokens cannot be read stays owed and is ' +
           'acted on once they can be, ' + (taken ? 'its claim given back'
             : 'also where the claim could not be given back'),
           S([unanswered, still, answered, said]));
    }
  })().then(function () {
    require('fs').writeFileSync(process.env.SOS_OUT, JSON.stringify(findings));
    process.exit(0);
  }, function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: String((e && e.stack) || e) });
    require('fs').writeFileSync(process.env.SOS_OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-sos-'));
  const out = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      cwd: ROOT, encoding: 'utf8', timeout: 240000,
      maxBuffer: 64 * 1024 * 1024,
      env: Object.assign({}, process.env, { SOS_ROOT: ROOT, SOS_OUT: out,
        STS_LOG_LEVEL: 'fatal', LOG_LEVEL: 'fatal' }) });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.check(false, 'the child answered', String(child.stderr || e)
      .slice(-1500));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 20, 'and everything was asked',
          String(findings.length));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_owed_signals',
  describe: 'a received signal the signal-response policy could not answer ' +
            'stays owed (#62, #373): the PEP saying what it left undecided, ' +
            'the register\'s order, claims and bound, and both receivers, ' +
            'by push and by poll, answering it later, once, on what was ' +
            'there when it arrived',
  run: run
};
