// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_sessions.js
//
// ===========================================================================
// AGENT EXECUTION SESSIONS (#3028, section 8), in process.
//
// The real store, not a stub and not a scan of its source. One
// termination leaves the other session on that delegation. Ended
// sessions stay readable and do not fill the cap. A missing id is
// refused, and an unknown id is not treated as a live session.
// Opening past a store full of ended sessions still succeeds. A
// session opened in one realm is not listed or ended from another,
// and an empty realm id is not the default realm.
// ===========================================================================

delete process.env.CONFIG_FILE;

const sessions = require('../common/agent_sessions');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_sessions',
  level: process.env.LOG_LEVEL || 'info' });

const NAME_AGENT = 'Name the agent.';
const NAME_DELEGATION = 'Name the delegation.';
const NAME_AUDIENCE = 'Name the audience.';
const NAME_SESSION = 'Name the session.';
const NO_SESSION = 'No such session.';
const NOT_LIVE = 'That session is not live.';
const LIVE_CAP = 10000;
const EXPIRED_CAP = 1000;

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function fresh() {
  log.debug('Entering fresh().');
  const store = new sessions.constructor();
  log.debug('Leaving fresh().');
  return store;
}

function openOf(store, label) {
  log.debug('Entering openOf().');
  const opened = store.open({
    agentId: label,
    delegationId: 'delegation-' + label,
    audience: 'https://tools.example/' + label
  });
  log.debug('Leaving openOf().');
  return opened;
}

function fill(store, count, label) {
  log.debug('Entering fill().');
  const ids = [];
  let failed = null;
  for (let i = 0; i < count; i += 1) {
    const opened = openOf(store, label);
    if (!opened || opened.ok !== true || !opened.session ||
        opened.session.live !== true || !opened.session.id) {
      failed = opened;
      break;
    }
    ids.push(opened.session.id);
  }
  log.debug('Leaving fill().');
  return { ids: ids, failed: failed };
}

function liveCount(store) {
  log.debug('Entering liveCount().');
  const listed = store.list();
  let n = 0;
  const rows = (listed && listed.sessions) || [];
  rows.forEach(function (row) {
    if (row && row.live === true) {
      n += 1;
    }
  });
  log.debug('Leaving liveCount().');
  return n;
}

function sibling(t) {
  log.debug('Entering sibling().');
  const one = fresh();
  const other = fresh();
  const first = one.open({
    agentId: 'agent-1',
    delegationId: 'delegation-9',
    audience: 'https://tools.example/one'
  });
  const second = one.open({
    agentId: 'agent-1',
    delegationId: 'delegation-9',
    audience: 'https://tools.example/two'
  });
  t.check(other.list().sessions.length === 0,
    '1a. a second store does not see the first store\'s rows',
    String(other.list().sessions.length));
  const keys = first.ok ? Object.keys(first.session).sort().join(',') : '';
  t.check(first.ok === true && second.ok === true &&
    first.session.id !== second.session.id &&
    first.session.id !== 'agent-1' &&
    first.session.id !== 'delegation-9' &&
    first.session.live === true && second.session.live === true &&
    first.session.delegationId === 'delegation-9' &&
    second.session.delegationId === 'delegation-9' &&
    first.session.audience === 'https://tools.example/one' &&
    keys === 'agentId,audience,delegationId,id,live',
    '1b. two live sessions on one delegation, each with its own id',
    JSON.stringify([first, second]));
  const stopped = one.terminate(first.session.id);
  const siblingRow = one.get(second.session.id);
  const endedRow = one.get(first.session.id);
  const listed = one.list();
  let liveListed = 0;
  let endedListed = 0;
  listed.sessions.forEach(function (row) {
    if (row.live === true) {
      liveListed += 1;
    } else {
      endedListed += 1;
    }
  });
  t.check(stopped.ok === true && stopped.session.live === false &&
    stopped.session.id === first.session.id &&
    siblingRow.ok === true && siblingRow.session.live === true &&
    siblingRow.session.delegationId === 'delegation-9' &&
    siblingRow.session.audience === 'https://tools.example/two' &&
    endedRow.ok === true && endedRow.session.live === false &&
    listed.ok === true && liveListed === 1 && endedListed === 1,
    '1c. terminating one leaves the sibling live and the ended row ' +
      'readable',
    JSON.stringify([stopped, siblingRow, endedRow, listed]));
  if (siblingRow && siblingRow.session) {
    siblingRow.session.live = false;
  }
  const reread = one.get(second.session.id);
  t.check(reread.ok === true && reread.session.live === true,
    '1d. a read cannot end the sibling',
    JSON.stringify(reread));
  expect(t, one.terminate(first.session.id), 'STS-AGENT-0092', NOT_LIVE,
    '1e. terminating a session that is not live is refused');
  log.debug('Leaving sibling().');
}

function missing(t) {
  log.debug('Entering missing().');
  const store = fresh();
  expect(t, store.open(), 'STS-AGENT-0090', NAME_AGENT,
    '2a. opening with no agent is refused');
  expect(t, store.open({}), 'STS-AGENT-0090', NAME_AGENT,
    '2b. an empty body names the agent');
  expect(t, store.open({ agentId: '   ' }), 'STS-AGENT-0090', NAME_AGENT,
    '2c. a blank agent is missing');
  expect(t, store.open({ agentId: 'agent-1' }), 'STS-AGENT-0090',
    NAME_DELEGATION, '2d. a missing delegation is refused');
  expect(t, store.open({
    agentId: 'agent-1',
    delegationId: 'delegation-9'
  }), 'STS-AGENT-0090', NAME_AUDIENCE,
    '2e. a missing audience is refused');
  expect(t, store.open({
    agentId: 'agent-1',
    delegationId: ' ',
    audience: 'https://tools.example/one'
  }), 'STS-AGENT-0090', NAME_DELEGATION,
    '2f. a blank delegation is missing');
  const listed = store.list();
  t.check(listed.ok === true && listed.sessions.length === 0 &&
    liveCount(store) === 0,
    '2g. a refusal never leaves a live session',
    JSON.stringify(listed));
  expect(t, store.get(), 'STS-AGENT-0090', NAME_SESSION,
    '2h. get with no id is refused');
  expect(t, store.get(''), 'STS-AGENT-0090', NAME_SESSION,
    '2i. get with an empty id is refused');
  const unknown = store.get('no-such-session');
  expect(t, unknown, 'STS-AGENT-0091', NO_SESSION,
    '2j. get of an unknown id is refused');
  t.check(unknown !== null && unknown.ok === false &&
    unknown.live !== true &&
    (!unknown.session || unknown.session.live !== true),
    '2k. an unknown id is not a live session',
    JSON.stringify(unknown));
  expect(t, store.terminate(), 'STS-AGENT-0090', NAME_SESSION,
    '2l. terminate with no id is refused');
  expect(t, store.terminate('no-such-session'), 'STS-AGENT-0091',
    NO_SESSION, '2m. terminate of an unknown id is refused');
  log.debug('Leaving missing().');
}

function endedDoNotFill(t) {
  log.debug('Entering endedDoNotFill().');
  const store = fresh();
  const made = fill(store, LIVE_CAP, 'ended');
  t.check(!made.failed && made.ids.length === LIVE_CAP,
    '3 precondition: the live cap was opened',
    made.failed ? JSON.stringify(made.failed) : String(made.ids.length));
  let endOk = true;
  for (let i = 0; i < made.ids.length; i += 1) {
    const done = store.terminate(made.ids[i]);
    if (!done || done.ok !== true || !done.session ||
        done.session.live !== false) {
      endOk = false;
      break;
    }
  }
  const readable = store.get(made.ids[made.ids.length - 1]);
  t.check(endOk && liveCount(store) === 0 &&
    readable && readable.ok === true && readable.session.live === false,
    '3a. ending the cap leaves those sessions readable and not live',
    JSON.stringify(readable));
  const again = fill(store, LIVE_CAP, 'ended-again');
  t.check(!again.failed && again.ids.length === LIVE_CAP &&
    liveCount(store) === LIVE_CAP,
    '3b. ended sessions do not fill the cap',
    again.failed ? JSON.stringify(again.failed) :
      String(again.ids.length) + ' live ' + liveCount(store));
  log.debug('Leaving endedDoNotFill().');
}

function overCap(t) {
  log.debug('Entering overCap().');
  const store = fresh();
  let ended = 0;
  let failed = null;
  for (let i = 0; i < LIVE_CAP + 1; i += 1) {
    const opened = openOf(store, 'over');
    if (!opened || opened.ok !== true || !opened.session) {
      failed = opened;
      break;
    }
    const done = store.terminate(opened.session.id);
    if (!done || done.ok !== true || !done.session ||
        done.session.live !== false) {
      failed = done;
      break;
    }
    ended += 1;
  }
  const extra = openOf(store, 'over-new');
  t.check(!failed && ended === LIVE_CAP + 1 &&
    extra && extra.ok === true && extra.session.live === true,
    '4. more than the cap of ended sessions still allows a new open',
    failed ? JSON.stringify(failed) :
      String(ended) + ' ' + JSON.stringify(extra));
  log.debug('Leaving overCap().');
}

function evictEnded(t) {
  log.debug('Entering evictEnded().');
  const store = fresh();
  const made = fill(store, LIVE_CAP, 'mix');
  t.check(!made.failed && made.ids.length === LIVE_CAP,
    '5 precondition: the live cap was opened',
    made.failed ? JSON.stringify(made.failed) : String(made.ids.length));
  const older = store.terminate(made.ids[100]);
  const newer = store.terminate(made.ids[5000]);
  const held = store.get(made.ids[100]);
  t.check(older.ok === true && newer.ok === true &&
    held.ok === true && held.session.live === false,
    '5a. an ended session stays readable while the store has room',
    JSON.stringify(held));
  const opened = openOf(store, 'mix-new');
  const gone = store.get(made.ids[100]);
  const stays = store.get(made.ids[5000]);
  const oldestLive = store.get(made.ids[0]);
  t.check(opened.ok === true && opened.session.live === true &&
    gone.ok === false &&
    stays.ok === true && stays.session.live === false &&
    oldestLive.ok === true && oldestLive.session.live === true &&
    liveCount(store) === LIVE_CAP - 1,
    '5b. a full store drops the oldest ended session, not a live one',
    JSON.stringify({
      opened: opened && opened.ok,
      gone: gone && gone.ok,
      stays: stays && stays.session && stays.session.live,
      oldest: oldestLive && oldestLive.session &&
        oldestLive.session.live,
      live: liveCount(store)
    }));
  log.debug('Leaving evictEnded().');
}

function evictLive(t) {
  log.debug('Entering evictLive().');
  const store = fresh();
  const made = fill(store, LIVE_CAP, 'live');
  t.check(!made.failed && made.ids.length === LIVE_CAP,
    '6 precondition: the live cap was opened',
    made.failed ? JSON.stringify(made.failed) : String(made.ids.length));
  let extraOk = true;
  let last = null;
  for (let i = 0; i < EXPIRED_CAP + 1; i += 1) {
    last = openOf(store, 'live-new');
    if (!last || last.ok !== true || !last.session ||
        last.session.live !== true) {
      extraOk = false;
      break;
    }
  }
  const dropped = store.get(made.ids[0]);
  const kept = store.get(made.ids[1]);
  const boundary = store.get(made.ids[EXPIRED_CAP]);
  const stillLive = store.get(made.ids[EXPIRED_CAP + 1]);
  t.check(extraOk && liveCount(store) === LIVE_CAP &&
    dropped && dropped.ok === false &&
    kept && kept.ok === true && kept.session.live === false &&
    boundary && boundary.ok === true && boundary.session.live === false &&
    stillLive && stillLive.ok === true && stillLive.session.live === true &&
    last && last.ok === true && last.session.live === true,
    '6. a full live set ends the oldest live row, keeps it until the ' +
      'expired list drops the oldest, and the new open succeeds',
    JSON.stringify({
      extraOk: extraOk,
      live: liveCount(store),
      dropped: dropped && dropped.ok,
      kept: kept && kept.session && kept.session.live,
      boundary: boundary && boundary.session && boundary.session.live,
      stillLive: stillLive && stillLive.session &&
        stillLive.session.live
    }));
  log.debug('Leaving evictLive().');
}

function realmSplit(t) {
  log.debug('Entering realmSplit().');
  const realms = require('../common/realms');
  const store = fresh();
  let opened = null;
  realms.run('sess-a', function () {
    opened = store.open({
      agentId: 'agent-1',
      delegationId: 'delegation-9',
      audience: 'https://tools.example/one'
    });
  });
  t.check(opened && opened.ok === true && opened.session &&
    opened.session.live === true,
    '7 precondition: realm A opened a session',
    JSON.stringify(opened));
  if (!opened || !opened.session) {
    log.debug('Leaving realmSplit(). No session.');
    return;
  }
  let listed = null;
  let fetched = null;
  let stopped = null;
  realms.run('sess-b', function () {
    listed = store.list();
    fetched = store.get(opened.session.id);
    stopped = store.terminate(opened.session.id);
  });
  t.check(listed && listed.ok === true && listed.sessions.length === 0,
    '7a. another realm lists none of these sessions',
    JSON.stringify(listed));
  expect(t, fetched, 'STS-AGENT-0091', NO_SESSION,
    '7b. another realm does not read this session');
  expect(t, stopped, 'STS-AGENT-0091', NO_SESSION,
    '7c. another realm does not terminate this session');
  let siblingRow = null;
  realms.run('sess-a', function () {
    siblingRow = store.open({
      agentId: 'agent-1',
      delegationId: 'delegation-9',
      audience: 'https://tools.example/two'
    });
    stopped = store.terminate(opened.session.id);
  });
  let still = null;
  let ended = null;
  if (siblingRow && siblingRow.session) {
    realms.run('sess-a', function () {
      still = store.get(siblingRow.session.id);
      ended = store.get(opened.session.id);
    });
  }
  t.check(stopped && stopped.ok === true && stopped.session.live === false &&
    still && still.ok === true && still.session.live === true &&
    still.session.delegationId === 'delegation-9' &&
    still.session.audience === 'https://tools.example/two' &&
    ended && ended.ok === true && ended.session.live === false,
    '7d. ending one session in its realm leaves the sibling live',
    JSON.stringify([stopped, still, ended]));
  const home = store.list();
  t.check(home.ok === true && home.sessions.length === 0 &&
    liveCount(store) === 0,
    '7e. the default realm does not list another realm\'s session',
    JSON.stringify(home));
  let blank = null;
  realms.run({ id: '', overrides: {} }, function () {
    blank = store.open({
      agentId: 'agent-1',
      delegationId: 'delegation-9',
      audience: 'https://tools.example/blank'
    });
  });
  const blankId = blank && blank.session && blank.session.id;
  const homeAfter = store.get(blankId);
  let blankStill = null;
  if (blankId) {
    realms.run({ id: '', overrides: {} }, function () {
      blankStill = store.get(blankId);
    });
  }
  t.check(blank && blank.ok === true && blank.session.live === true &&
    homeAfter && homeAfter.ok === false &&
    blankStill && blankStill.ok === true && blankStill.session.live === true,
    '7f. an empty realm id is not the default realm',
    JSON.stringify([homeAfter, blankStill]));
  log.debug('Leaving realmSplit().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. one termination leaves the sibling ===');
  sibling(t);
  t.log.info('=== 2. a missing id is refused ===');
  missing(t);
  t.log.info('=== 3. ended sessions do not fill the cap ===');
  endedDoNotFill(t);
  t.log.info('=== 4. more ended sessions than the cap still open ===');
  overCap(t);
  t.log.info('=== 5. a full store drops the oldest ended session ===');
  evictEnded(t);
  t.log.info('=== 6. a full live set retains then drops expired rows ===');
  evictLive(t);
  t.log.info('=== 7. a session stays in its realm ===');
  realmSplit(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_sessions',
  describe: 'Agent execution sessions (#3028): terminating one leaves ' +
    'its sibling, ended sessions do not fill the cap, and a missing ' +
    'id is refused',
  run: run
};
