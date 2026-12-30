// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_grant_ends.js
//
// ===========================================================================
// A GNAP GRANT THAT HAS ENDED STAYS ENDED (#1590).
//
// A grant is one row, written whole by the client at every continuation and
// by whoever revokes it. Both at once, at two nodes, and the continuation was
// saved over the revocation.
//
//   A  `GrantMerge.merge()`: the same from either side, for every pair of
//      copies, settled after one merge, and never out of an end
//   B  a grant revoked at node A while the client continues it here: revoked
//      in the store and here, and the client's next call is refused
//   C  a grant revoked here, when the row node A's continuation wrote
//      arrives or is already stored
//   D  an owner's decision at node A is not undone by a poll here
//   E  ONE PROCESS: a grant revoked while a continuation mints its token, and
//      while a token is rotated: nothing is handed over, and what was issued
//      is revoked
//   F  a token issued at node A as the grant ended here: refused at once by
//      its grant, and revoked by the expiry job
//   G  CONCURRENCY: twenty grants at once, half of them revoked
//   H  #2802's `decision` and `owner-decision` claims with the merge: who
//      holds the claim decides, and the merge keeps what that side wrote
//   I  #2801: the merge keeps the requirement and the narrowing an approval
//      was given for, over an older undecided copy changed more often
//
// IN A CHILD PROCESS over `cluster_lww_stores.js`'s database double: a
// process has one persistence.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'gnap_grant_ends',
  level: process.env.LOG_LEVEL || 'info' });

const OUT = 'GNAP_GRANT_ENDS_OUT';
const CHILD_TIMEOUT_MS = 120000;
const CHILD_DEADLINE_MS = 100000;
const GRANTS = 'gnap.grants';

// Says whether the grants differ in anything but the order of their members.
function same(one, two) {
  log.debug("Entering same().");
  const flat = function (grant) {
    return JSON.stringify(Object.entries(grant).sort());
  };
  log.debug("Leaving same().");
  return flat(one) === flat(two);
}

function sectionA(t) {
  log.debug("Entering sectionA().");
  const merge = require('../gnap/grant_merge').merge;
  const end = function (reason, at) {
    return { state: 'finalized', finalization: { reason: reason, at: at },
             continuationHash: null };
  };
  // From the copy that stands over every other to the one that stands over
  // none.
  const copies = [
    end('revoked', 5), end('revoked', 6), end('expired', 4),
    end('issued', 5), { state: 'approved', rev: 4 },
    { state: 'pending', rev: 3, decision: { approved: false } },
    { state: 'pending', rev: 3, decision: { approved: true } },
    { state: 'pending', rev: 3 }, { state: 'pending', rev: 2 }
  ].map(function (one, i) {
    return Object.assign({ id: 'g', continuationSeq: i + 1, polls: i,
      continuationHash: 'h' + i, updatedAt: 100, tokens: ['t', 't' + i],
      history: [{ at: i, note: 'n' + i }] }, one);
  });
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      const kept = copies[Math.min(i, j)];
      const latest = Math.max(i, j);
      const other = copies[latest];
      // A decision one of two live copies lacks is kept, with its state.
      const by = !kept.finalization && !kept.decision && other.decision
        ? other : kept;
      if (!same(ab, merge(b, a)) || !same(ab, merge(ab, a)) ||
          !same(ab, merge(b, ab)) || ab.state !== by.state ||
          JSON.stringify(ab.finalization) !==
            JSON.stringify(kept.finalization) ||
          JSON.stringify(ab.decision) !== JSON.stringify(by.decision) ||
          ab.continuationHash !== (kept.finalization ? null
                                                     : 'h' + latest) ||
          [i, j].some(function (n) {
            return ab.tokens.indexOf('t' + n) < 0;
          })) {
        bad.push(i + '/' + j);
      }
    });
  });
  t.check(!bad.length, 'A. an ended grant stays ended, a revocation over any ' +
          'other end; of two live copies the one changed more is kept, with ' +
          'the later continuation token and the tokens of both',
          bad.join(' '));
  t.check(merge(Object.assign({}, copies[0], { state: 'approved' }),
                copies[4]).state === 'finalized',
          'A. a copy whose state a waiting handler set back is ended still');
  log.debug("Leaving sectionA().");
}

// I. #2801: what an approval was GIVEN FOR is part of the decision. A
// grant's `requirement` (the interaction and assurance the policy asked
// for) and `narrowed` (the rights the policy cut, which the page listed)
// are set where the request is judged, and the person approves what that
// page showed. A copy changed more often (a higher `rev`) but decided
// earlier must not bring its own, older values back over the decided
// copy's: until 1.1.x took `DECIDED`'s two names, the merge kept the
// decided copy's `decision` and the undecided copy's `requirement` and
// `narrowed`, so the approval stood for something it was not given for.
function sectionI(t) {
  log.debug("Entering sectionI().");
  const merge = require('../gnap/grant_merge').merge;
  const base = { id: 'g', continuationSeq: 1, polls: 0, updatedAt: 100,
                 tokens: [], history: [] };
  // The older copy, undecided, written more often by the client.
  const older = Object.assign({}, base, { state: 'pending', rev: 5,
    decisionSeq: 1,
    requirement: { always: ['stale'], acr: [] },
    narrowed: [{ type: 'stale', dropped: ['read'] }] });
  // The copy decided last, with what the person was shown.
  const decided = Object.assign({}, base, { state: 'approved', rev: 3,
    decisionSeq: 2, decision: { approved: true, subject: false, tokens: [] },
    requirement: { always: ['photos'], acr: ['mfa'] },
    narrowed: [{ type: 'photos', dropped: ['delete'] }] });
  const wanted = JSON.stringify([decided.decision, decided.requirement,
                                 decided.narrowed]);
  const got = [merge(older, decided), merge(decided, older)]
    .map(function (one) {
      return JSON.stringify([one.decision, one.requirement, one.narrowed]);
    });
  t.check(got[0] === wanted && got[1] === wanted,
          'I1. a merged grant keeps the requirement and narrowing its ' +
          'approval was given for, from either side, over an older ' +
          'undecided copy changed more often', got.join(' | '));
  // Decided with nothing narrowed: the older copy's narrowing is not kept.
  const plain = Object.assign({}, decided);
  delete plain.narrowed;
  const none = [merge(older, plain), merge(plain, older)];
  t.check(none.every(function (one) {
    return !('narrowed' in one) &&
      JSON.stringify(one.requirement) === JSON.stringify(plain.requirement);
  }), 'I2. a decision made with nothing narrowed does not take the older ' +
      'copy\'s narrowing', JSON.stringify(none.map(function (one) {
    return [one.requirement, one.narrowed];
  })));
  log.debug("Leaving sectionI().");
}

async function arm(dir) {
  log.debug("Entering arm().");
  const keystore = require('../common/keystore');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  Object.assign(process.env, { STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kekFile,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true' });
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  log.debug("Leaving arm().");
  return keystore;
}

// The real grant engine, with what a signature, a policy and a token format
// would answer stood in for. `box.minting`, when set, runs while a token is
// being minted.
function engineOver(box) {
  log.debug("Entering engineOver().");
  const Grants = require('../gnap/gnap_grants').GnapGrants;
  const real = Grants.defaultDeps();
  const deps = Object.assign({}, real, {
    gate: Object.assign({}, real.gate, {
      check: function () { return { allowed: true }; } }),
    rights: Object.assign({}, real.rights, {
      owners: function () { return Promise.resolve({}); },
      ownersOf: function () { return []; },
      judge: function (tokens) { return { tokens: tokens }; }
    }),
    // No application entry is made for the client.
    revocation: Object.assign({}, real.revocation, {
      tokenProblem: function () { return null; } }),
    proof: {
      presentedToken: function (req) { return req.token; },
      readBody: function () {
        return { ok: true, json: {}, hadContent: false };
      },
      verifyRequestOnce: function () { return Promise.resolve({ ok: true }); }
    },
    tokens: Object.assign({}, real.tokens, {
      isRevokedJti: function () { return false; },
      mint: async function () {
        await new Promise(function (resolve) { setImmediate(resolve); });
        if (box.minting) {
          box.minting();
        }
        return { value: 'minted-' + nodeCrypto.randomUUID() };
      }
    })
  });
  log.debug("Leaving engineOver().");
  return new Grants(deps);
}

async function body(t, dir) {
  log.debug("Entering body().");
  sectionA(t);
  sectionI(t);
  const db = require('./cluster_lww_stores').fakeDatabase();
  require('./tools/store_double')
    .install(require('./cluster_lww_stores').fakePg(db));
  const keystore = await arm(dir);
  const config = require('../common/config');
  const minted = require('../persistence/persistence_minted');
  [['global.mode', 'product'], ['persistence.minted', true],
   ['gnap.continueWaitS', 0]].forEach(function (pair) {
    config.setOverride(pair[0], pair[1]);
  });
  const store = require('../gnap/gnap_store');
  const merge = require('../gnap/grant_merge').merge;
  const rs = require('../gnap/gnap_rs');
  const box = { minting: null };
  const engine = engineOver(box);
  minted.reset();
  const driver = require('../persistence/persistence_postgres').create({
    url: 'postgres://sts_app@localhost:5432/sts',
    log: { debug: function () {}, info: function () {}, warn: function () {},
           error: function () {} } });
  const rowOf = function (id) {
    return Array.from(db.minted.values()).find(function (row) {
      return row.handle === GRANTS &&
        row.key === minted.keyColumnOf(GRANTS, 'default', id);
    });
  };
  // The double answers only the reads its own sections make.
  driver.readMinted = function (handle, realm, key) {
    const found = Array.from(db.minted.values()).find(function (row) {
      return row.handle === handle && row.key === key;
    });
    return Promise.resolve(found || null);
  };
  minted.setDriver(driver, 'postgres');
  const stored = function (id) {
    return JSON.parse(keystore.open(rowOf(id).body, 'minted-rows'));
  };
  // What node A commits.
  const atA = function (id, fields) {
    rowOf(id).body = keystore.seal(JSON.stringify(
      Object.assign(stored(id), fields)), 'minted-rows');
  };
  const arrives = function (id) {
    return minted.applyChange({ realm: 'default', origin: 'node-a',
      kind: 'minted', key: Buffer.from(GRANTS).toString('base64url') + '.' +
        Buffer.from(id).toString('base64url') });
  };
  const revokedAtA = function () {
    return { state: 'finalized', continuationHash: null,
             finalization: { reason: 'revoked', at: 5, note: '' } };
  };
  const jwk = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .publicKey.export({ format: 'jwk' });
  const key = { proof: 'httpsig',
                jwk: Object.assign(jwk, { alg: 'ES256', kid: 'k' }) };
  const make = function (state, decision) {
    const grant = store.newGrant({ state: state, decision: decision || null,
      request: { tokens: [], multiple: false },
      client: { identifier: 'app', key: key },
      grantEndpoint: 'https://sts.test/gnap' });
    store.issueContinuation(grant);
    return store.saveGrant(grant, 'made');
  };
  const approval = function () {
    return { approved: true, subject: false, tokens: [{ bearer: true,
      access: [{ type: 'photos', actions: ['read'] }] }] };
  };
  const req = { method: 'POST', headers: {}, get: function () { return ''; } };
  // A continuation past its signature and its claim, which the caller holds
  // `grant` for as a real one does.
  const proceed = function (grant) {
    return engine.continueAccepted(req, { grant: grant, body: { json: {},
      hadContent: false } });
  };
  const said = function (answer) {
    return answer.ok ? 'ok' : answer.errorCode || answer.code ||
      JSON.stringify(answer);
  };
  const tokenOf = function (grant) {
    return store.tokenByJti((grant.tokens || []).slice(-1)[0]);
  };

  // B.
  const one = make('approved');
  await minted.flush();
  atA(one.id, revokedAtA());
  const heard = said(await proceed(one));
  await minted.flush();
  t.equal(heard + ' ' + stored(one.id).state, 'ok finalized',
          'B. a continuation here that had not heard of a revocation at ' +
          'node A is answered, and is not saved over it');
  await arrives(one.id);
  t.equal(said(await proceed(one)) + ' ' + store.getGrant(one.id).state,
          'STS-GNAP-0131 finalized', 'B. and the client\'s next call is ' +
          'refused as one about a finalized grant');

  const carried = make('approved');
  const older = structuredClone(carried);
  await minted.flush();
  atA(carried.id, revokedAtA());
  await arrives(carried.id);
  store.saveGrant(older, 'saved by a handler that read it before');
  t.equal(store.getGrant(carried.id).state + ' ' + older.state,
          'finalized finalized', 'B. nor is it reopened here by a request ' +
          'that read it before the revocation arrived');

  // C.
  const two = make('approved');
  await minted.flush();
  atA(two.id, { continuationSeq: 9, continuationHash: 'a', rev: 9 });
  engine.revokeGrantBy(two, { by: 'administrator', actor: 'admin' });
  await arrives(two.id);
  const here = store.getGrant(two.id).state;
  await minted.flush();
  t.equal(here + ' ' + stored(two.id).state, 'finalized finalized',
          'C. a grant revoked here is not reopened by a later save from ' +
          'node A, here or in the store');

  // D.
  const three = make('pending');
  await minted.flush();
  atA(three.id, { rev: three.rev + 1, decision: { approved: false,
                                                  error: 'user_denied' } });
  await proceed(three);
  await minted.flush();
  t.equal(JSON.stringify(stored(three.id).decision),
          '{"approved":false,"error":"user_denied"}',
          'D. an owner\'s decision at node A is not undone by a poll here');

  const answered = make('pending');
  await minted.flush();
  atA(answered.id, { rev: answered.rev + 1, decisionSeq: 1,
                     decision: { approved: false, error: 'user_denied' },
                     approval: 'theirs' });
  store.saveGrant(answered, 'one change here');
  store.saveGrant(answered, 'and another');
  await minted.flush();
  const asked = make('pending', null);
  store.decide(asked, { approved: true, tokens: [] });
  store.saveGrant(asked, 'approved');
  await minted.flush();
  const earlier = structuredClone(asked);
  store.decide(asked, null);
  store.saveGrant(asked, 'the client asked for more');
  const asksMore = merge(asked, earlier);
  t.equal([stored(answered.id).decision.error, stored(answered.id).approval,
           asksMore.decision].join(' '), 'user_denied theirs ',
          'D. nor by any number of changes here, and a client\'s later ' +
          'change still asks for a new one');
  const losing = make('pending');
  losing.approval = 'mine';
  await minted.flush();
  atA(losing.id, Object.assign(revokedAtA(), { approval: undefined }));
  const behind = structuredClone(losing);
  await arrives(losing.id);
  store.saveGrant(behind, 'saved by a handler that read it before');
  t.check(!('approval' in behind) &&
          !('approval' in store.getGrant(losing.id)),
          'D. what only the copy that gave way held is not saved with the ' +
          'other');
  const turned = make('approved');
  const rev = turned.rev;
  const old = store.putToken({ jti: store.handle(16), format: 'macaroon',
    grantId: turned.id, instanceId: 'app', flags: ['bearer'], key: key,
    access: [], iat: 1, exp: Math.floor(Date.now() / 1000) + 600,
    revoked: false }, 'another-token');
  const handle = store.issueManagement(old);
  store.saveToken(old);
  const turnedTo = await engine.manageToken(Object.assign({ token: handle },
                                                          req),
                                            old.manageHandle);
  t.equal(said(turnedTo) + ' ' + (turned.rev - rev) + ' ' +
          turned.tokens.length, 'ok 0 1', 'D. and a token rotated under its ' +
          'own key is no change to the grant');

  // E.
  const live = make('pending', approval());
  const given = await proceed(live);
  t.check(given.ok && given.body && given.body.access_token &&
          rs.liveProblem(tokenOf(live)) === '',
          'E. (the engine here releases a live token when nobody ends the ' +
          'grant)', said(given));
  const four = make('pending', approval());
  box.minting = function () {
    engine.revokeGrantBy(four, { by: 'administrator', actor: 'admin' });
  };
  const late = await proceed(four);
  box.minting = null;
  t.equal([said(late), store.getGrant(four.id).state,
           four.finalization.reason, four.tokens.length,
           tokenOf(four).revoked].join(' '),
          'STS-GNAP-0131 finalized revoked 1 true',
          'E. a grant revoked while its token was being minted stays ' +
          'revoked, the token is revoked too, and nothing is handed over');
  const five = make('approved');
  const before = store.putToken({ jti: store.handle(16), format: 'macaroon',
    grantId: five.id, instanceId: 'app', flags: ['bearer'], key: key,
    access: [], iat: 1, exp: Math.floor(Date.now() / 1000) + 600,
    revoked: false }, 'the-token');
  const manage = store.issueManagement(before);
  store.saveToken(before);
  five.tokens = [before.jti];
  store.saveGrant(five, 'issued');
  box.minting = function () {
    engine.revokeGrantBy(five, { by: 'administrator', actor: 'admin' });
  };
  const rotated = await engine.manageToken(Object.assign({ token: manage },
                                                         req),
                                           before.manageHandle);
  box.minting = null;
  t.equal([said(rotated), store.getGrant(five.id).tokens.length].join(' '),
          'STS-GNAP-0153 1', 'E. a token whose grant was revoked while it ' +
          'was being rotated gets no successor');

  // F.
  const six = make('approved');
  engine.revokeGrantBy(six, { by: 'person', actor: 'alice' });
  await minted.flush();
  const stray = store.putToken({ jti: store.handle(16), format: 'macaroon',
    grantId: six.id, instanceId: 'app', flags: ['bearer'], access: [],
    exp: Math.floor(Date.now() / 1000) + 600, revoked: false }, 'stray');
  atA(six.id, { state: 'approved', finalization: undefined, rev: 9,
                tokens: [stray.jti] });
  await arrives(six.id);
  t.equal(rs.liveProblem(store.tokenByJti(stray.jti)), 'grant finalized',
          'F. a token node A issued as the grant was revoked here is not ' +
          'active');
  engine.expireGrants();
  t.check(store.tokenByJti(stray.jti).revoked === true,
          'F. and the expiry job revokes it');

  // G.
  const many = Array.from({ length: 20 }, function () {
    return make('approved');
  });
  await minted.flush();
  await Promise.all(many.map(async function (grant, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    await proceed(grant);
    if (i % 2) {
      atA(grant.id, revokedAtA());
    }
    await (i % 4 === 1 ? arrives(grant.id) : minted.flush());
    await proceed(grant);
  }));
  await minted.flush();
  await Promise.all(many.map(function (grant) { return arrives(grant.id); }));
  const wrong = many.filter(function (grant, i) {
    const wanted = i % 2 ? 'finalized' : 'approved';
    return stored(grant.id).state !== wanted ||
           store.getGrant(grant.id).state !== wanted;
  });
  t.equal(wrong.length, 0, 'G. of twenty continued at once, the ten node A ' +
          'revoked are ended and the other ten go on');

  // H. #2802's claims with the merge: who holds a grant's `decision` or
  // `owner-decision` claim is the only one who decides, and the merge keeps
  // what that side wrote.
  const askedHere = make('pending');
  await minted.flush();
  const page = askedHere.id + ':page-1';
  const theirs = await store.spend('decision', page, 300, 'STS-GNAP-0717');
  const mine = await store.spend('decision', page, 300, 'STS-GNAP-0717');
  atA(askedHere.id, { rev: askedHere.rev + 1, decision: { approved: true,
    subject: false, tokens: [] }, ownerApproval: { by: 'bob' } });
  await proceed(askedHere);
  await arrives(askedHere.id);
  await minted.flush();
  const kept = stored(askedHere.id);
  t.check(theirs.ok && !mine.ok && kept.decision &&
          kept.decision.approved === true && kept.ownerApproval &&
          kept.ownerApproval.by === 'bob' &&
          store.getGrant(askedHere.id).decision.approved === true,
          'H1. an owner\'s decision under its claim at node A: a second ' +
          'answer here cannot claim it, and a poll here keeps the decision ' +
          'and the owner\'s approval, in the store and here',
          JSON.stringify({ theirs: theirs.ok, mine: mine.ok, kept: kept }));
  await store.unspend(theirs.handle);
  const changed = make('pending');
  await minted.flush();
  const unmodified = stored(changed.id);
  const owner = changed.id + ':owner-1';
  const modifying = await store.spend('owner-decision', owner, 300,
                                      'STS-GNAP-0717');
  const answering = await store.spend('owner-decision', owner, 300,
                                      'STS-GNAP-0717');
  const now = store.getGrant(changed.id);
  now.request = { tokens: [{ bearer: true, access: [{ type: 'photos',
    actions: ['delete'] }] }], multiple: false };
  now.decision = null;
  now.ownerApproval = null;
  store.saveGrant(now, 'modified');
  await minted.flush();
  atA(changed.id, unmodified);
  await arrives(changed.id);
  const heldHere = store.getGrant(changed.id);
  // Node A wrote its copy whole; the next write here puts this one back.
  store.saveGrant(heldHere, 'the next write here');
  await minted.flush();
  t.check(modifying.ok && !answering.ok &&
          heldHere.request.tokens.length === 1 && !heldHere.decision &&
          stored(changed.id).request.tokens.length === 1,
          'H2. a modification under the owner-decision claim: the owner ' +
          'cannot answer at once, and node A\'s older copy does not bring ' +
          'the earlier request back here, nor in the store after the next ' +
          'write', JSON.stringify([modifying.ok,
            answering.ok, stored(changed.id).request]));
  await store.unspend(modifying.handle);
  log.debug("Leaving body().");
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const seen = [];
  const t = {
    check: function (ok, what, detail) {
      seen.push({ ok: !!ok, what: what, detail: detail || '' });
    },
    equal: function (got, wanted, what) {
      t.check(got === wanted, what, 'expected ' + wanted + ', got ' + got);
    }
  };
  const report = function (threw) {
    log.debug("Entering report().");
    fs.writeFileSync(process.env[OUT],
                     JSON.stringify({ seen: seen, threw: threw }));
    log.debug("Leaving report().");
    process.exit(0);
  };
  // Held while the child works, so an await that never settles is reported.
  setTimeout(function () {
    report('stopped waiting; the last check reached was: ' +
           (seen.length ? seen[seen.length - 1].what : 'nothing'));
  }, CHILD_DEADLINE_MS);
  let threw = '';
  try {
    await body(t, path.dirname(process.env[OUT]));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  log.debug("Leaving childMain().");
  report(threw);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-gnap-ends-'));
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal' });
  env[OUT] = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(env[OUT], 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child reported nothing', 'status ' + child.status + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving run(). Nothing.");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length === 20, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving run().");
}

if (require.main === module && process.env[OUT]) {
  childMain();
}

module.exports = {
  name: 'gnap_grant_ends',
  describe: 'a GNAP grant that has ended stays ended, with its tokens, ' +
            'whatever another node or a waiting request saves (#1590)',
  run: run,
  // For `renamed_person_tokens.js`, which drives the same engine.
  engineOver: engineOver
};
