// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: whole_reads.js
//
// ---------------------------------------------------------------------------
// WHAT ONE REQUEST READS OF THE AGENT REGISTERS (#3028). Not a test:
// `agent_hot_path_reads.js` is the one that asks.
//
// `measure(fn)` runs `fn` and answers
//
//   whole    the whole-register reads by name: a store's `all()`, a hook that
//            lists a container, an index that was built from its container
//   walked   any walk of `WALK` elements or more over a Map, a Set or an
//            array, with where it was made. It needs no list of names, so a
//            register nobody told this file about is seen as well
//   reads    how many reads of each kind were made. Two runs of one door
//            must agree, whatever the registers hold. `from` has where each
//            read of a store was made
//
// A walk that is there whatever the registers hold (the settings table, a
// list of algorithms) is in every measurement; `added()` answers the ones
// that came with the size.
//
// A DOOR IS ADDED by naming it: `doors['its name'] = async function () {}`,
// answering '' where it did what it is for. An `ou=` container of its own is
// added to HOOKS, and an index that is built from one to INDEXES.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'whole_reads',
  level: process.env.LOG_LEVEL || 'info' });

/** So many elements in one walk are a register, and not one agent's rows. */
const WALK = 400;

const HOOKS = ['listAgentEntries', 'listDelegationEntries'];
const INDEXES = ['ldap.agent-index', 'ldap.delegation-index'];
const STORE_READS = ['get', 'keys', 'count', 'first', 'oldest', 'size'];
const ARRAY_WALKS = ['forEach', 'map', 'filter', 'some', 'every', 'find',
  'findIndex', 'reduce', 'sort', 'slice', 'indexOf', 'concat'];

// Walks that are no register's. The Shared Signals queue holds what waits to
// be delivered, at most `ssf.maxQueuedEvents` a stream, and with a database it
// is asked by stream; this test runs in memory, where it is walked. The
// request phases' window report sorts each route's samples, at most
// `SAMPLES_PER_ROUTE`, when a minute's window closes: whether that falls inside
// a measurement is the clock's doing, not the registers' (#3492's unit run).
const BOUNDED = ['SsfStreams.queuedOn', 'request_phases.js summaryOf',
  'request_phases.js report'];

// The first line of this service's own code on the stack.
function where() {
  // Inside a patched iterator: no Entering/Leaving pair, whose own walks
  // would be measured.
  const kept = Error.stackTraceLimit;
  Error.stackTraceLimit = 30;
  const line = String(new Error().stack).split('\n').filter(function (one) {
    return one.indexOf('whole_reads') < 0 && /\.(js|ts):\d+/.test(one) &&
      one.indexOf('node:') < 0;
  }).slice(0, 6).map(function (one) {
    const at = /([\w-]+\/[\w.-]+\.(?:js|ts)):(\d+)/.exec(one);
    const name = /at (?:async )?([\w.$<>]+) \(/.exec(one);
    return (at ? at[1] : one.trim()) + (name ? ' ' + name[1] : '');
  });
  Error.stackTraceLimit = kept;
  return line.join(' < ');
}

function bump(into, name, by) {
  // Inside a patched iterator, as above.
  into[name] = (into[name] || 0) + (by === undefined ? 1 : by);
}

// Every collection method that can walk, counted until the answer is called.
function patchWalks(seen) {
  log.debug('Entering patchWalks().');
  const undo = [];
  let inside = false;
  const swap = function (proto, name, make) {
    const real = Object.getOwnPropertyDescriptor(proto, name);
    Object.defineProperty(proto, name,
      Object.assign({}, real, { value: make(real.value) }));
    undo.push(function () {
      Object.defineProperty(proto, name, real);
    });
  };
  const walked = function () {
    if (!inside) {
      inside = true;
      const at = where();
      seen[at] = (seen[at] || 0) + 1;
      inside = false;
    }
  };
  [Map.prototype, Set.prototype].forEach(function (proto) {
    swap(proto, 'forEach', function (real) {
      return function () {
        if (this.size >= WALK) {
          walked();
        }
        return real.apply(this, arguments);
      };
    });
    ['entries', 'keys', 'values', Symbol.iterator].forEach(function (name) {
      swap(proto, name, function (real) {
        return function () {
          const it = real.apply(this, arguments);
          if (this.size < WALK) {
            return it;
          }
          // Counted by the step: one that stops after the first is no walk.
          const next = it.next;
          let steps = 0;
          it.next = function () {
            steps += 1;
            if (steps === WALK) {
              walked();
            }
            return next.call(it);
          };
          return it;
        };
      });
    });
  });
  ARRAY_WALKS.forEach(function (name) {
    swap(Array.prototype, name, function (real) {
      return function () {
        if (this.length >= WALK) {
          walked();
        }
        return real.apply(this, arguments);
      };
    });
  });
  log.debug('Leaving patchWalks().');
  return function () {
    undo.reverse().forEach(function (one) {
      one();
    });
  };
}

// How often one index was built from its container.
function builds(name) {
  log.debug('Entering builds(). ' + name);
  const row = require('../../common/cache_registry').report()
    .find(function (one) {
      return one.name === name;
    });
  log.debug('Leaving builds().');
  if (!row) {
    throw new Error('no cache is registered as ' + name);
  }
  return row.misses;
}

// The reads by name: the stores', the directory's hooks and its indexes.
function patchReads(out) {
  log.debug('Entering patchReads().');
  const AgentStore = require('../../common/agent_store');
  const credentials = require('../../common/credentials');
  const proto = AgentStore.prototype;
  const kept = {};
  STORE_READS.concat(['all']).forEach(function (name) {
    const real = proto[name];
    kept[name] = real;
    proto[name] = function () {
      bump(out.reads, 'store.' + name);
      bump(out.from, name + ' < ' + where());
      if (name === 'all') {
        bump(out.whole, 'store.all < ' + where());
      }
      return real.apply(this, arguments);
    };
  });
  const hook = credentials.agentStore;
  credentials.agentStore = function (operation, args) {
    bump(out.reads, operation);
    if (HOOKS.indexOf(operation) >= 0) {
      bump(out.whole, operation + ' < ' + where());
    }
    return hook.call(credentials, operation, args);
  };
  const before = INDEXES.map(builds);
  log.debug('Leaving patchReads().');
  return function () {
    Object.keys(kept).forEach(function (name) {
      proto[name] = kept[name];
    });
    credentials.agentStore = hook;
    INDEXES.forEach(function (name, i) {
      const built = builds(name) - before[i];
      if (built) {
        bump(out.whole, name + ' built', built);
      }
    });
  };
}

/**
 * Runs one act and says what it read.
 *
 * @param fn - the act; what it answers is `answer`
 * @returns `{ answer, whole, walked, reads }`
 */
async function measure(fn) {
  log.debug('Entering measure().');
  const out = { answer: null, whole: {}, walked: {}, reads: {}, from: {} };
  const reads = patchReads(out);
  const walks = patchWalks(out.walked);
  try {
    out.answer = await fn();
  } finally {
    walks();
    reads();
  }
  log.debug('Leaving measure().');
  return out;
}

/**
 * The walks one measurement has and another does not.
 *
 * @param small - measured with little in the registers
 * @param large - measured with much
 * @returns where each was made
 */
function added(small, large) {
  log.debug('Entering added().');
  const out = Object.keys(large.walked).filter(function (at) {
    return !small.walked[at] && !BOUNDED.some(function (one) {
      return at.indexOf(one) >= 0;
    });
  });
  log.debug('Leaving added(). ' + out.length);
  return out;
}

/**
 * Where one measurement read a store more often than another did.
 *
 * @param small - measured with little in the registers
 * @param large - measured with much
 * @returns each place, with both counts
 */
function more(small, large) {
  log.debug('Entering more().');
  const out = Object.keys(large.from).filter(function (at) {
    return large.from[at] > (small.from[at] || 0);
  }).map(function (at) {
    return at + ' ' + (small.from[at] || 0) + '->' + large.from[at];
  });
  log.debug('Leaving more(). ' + out.length);
  return out;
}

module.exports = { WALK: WALK, HOOKS: HOOKS, INDEXES: INDEXES,
                   measure: measure, added: added,
                   more: more };
