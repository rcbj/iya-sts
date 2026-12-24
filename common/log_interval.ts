// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: log_interval.ts
//
// ===========================================================================
// A FAULT THAT REPEATS WITH EVERY REQUEST IS LOGGED ONCE A MINUTE (#3301).
//
// A store that is away fails every read that rests on it, so a line for each
// is a flood in the hour an operator most needs the log. The first is logged
// and the next is a count, kept per error code: `connect_refusal.ts`'s
// arrangement for one line, here for any number of them. No timer: the next
// fault after the minute carries the count. The refusal itself is still
// marked with its code, so each audit row names it.
//
// A leaf: `issuance_gate.js` requires it.
// ===========================================================================

import bunyan = require('bunyan');
import config = require('./config');
import CommonProperties = require('./properties');
const LOG_EVERY_MS = CommonProperties.LOG_EVERY_MS;

const log = bunyan.createLogger({ name: 'sts-log-interval' });
config.registerLogger(log);

interface Held {
  at: number;
  unlogged: number;
}

// One row for each code that asks, which the source fixes.
const held: Map<string, Held> = new Map();

class LogInterval {
  /**
   * Says whether a fault is due a line of its own.
   *
   * @param code - the error code the line carries
   * @param now - the time, for a test
   * @returns null when a line was logged within the minute, and this fault is
   *   counted; else what the line ends with: '' or the count since the last
   */
  static due(code: string, now: number = Date.now()): string | null {
    log.debug("Entering LogInterval.due(). " + code);
    const last = held.get(code);
    if (last && now >= last.at && now - last.at < LOG_EVERY_MS) {
      last.unlogged += 1;
      log.debug("Leaving LogInterval.due(). Counted.");
      return null;
    }
    held.set(code, { at: now, unlogged: 0 });
    log.debug("Leaving LogInterval.due(). Due.");
    return last && last.unlogged
      ? ' (and ' + last.unlogged + ' more since the last such line)' : '';
  }
}

export = LogInterval;
