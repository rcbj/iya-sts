// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_time.ts
//
// ---------------------------------------------------------------------------
// THE CLOCK A WINDOW IS JUDGED ON (#1396).
//
// A time condition names an IANA zone. The PDP's own `current-time` is the
// server's clock, so a window that used it would mean a different hour in
// every region this process happens to run in. The conversion is done here,
// once per decision, and handed to the PDP as three attributes (minutes from
// midnight, day of week, calendar date) in that zone. An invalid zone is
// null — unknown, never the server's local zone, which would be a silent
// pass for a deny-outside-hours policy on a machine set to the wrong place.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');

const log = helpers.log;

const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/**
 * The zone-local clock conditional access compares, and nothing else.
 */
class CaTime {
  /**
   * The zone written into an attribute id: `/` becomes `_`, so the
   * compiler and the context name one attribute.
   *
   * @param zone - the IANA name
   * @returns the suffix
   */
  static zoneKey(zone: string): string {
    log.debug('Entering CaTime.zoneKey().');
    log.debug('Leaving CaTime.zoneKey().');
    return String(zone || '').replace(/\//g, '_');
  }

  /**
   * Whether `zone` is a zone `Intl` will convert.
   *
   * @param zone - the name a policy gave
   * @returns false for an empty or unknown name
   */
  static zoneOk(zone: string): boolean {
    log.debug('Entering CaTime.zoneOk().');
    if (!zone || typeof zone !== 'string') {
      log.debug('Leaving CaTime.zoneOk(). Empty.');
      return false;
    }
    try {
      new Intl.DateTimeFormat('en-US', { timeZone: zone });
      log.debug('Leaving CaTime.zoneOk(). Yes.');
      return true;
    } catch (e) {
      // An unknown zone is not a clock. Callers treat it as unknown
      // rather than falling back to the host zone.
      log.debug('Caught in CaTime.zoneOk(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaTime.zoneOk(). No.');
      return false;
    }
  }

  /**
   * Minutes from midnight, Sunday-based day and `YYYY-MM-DD` in `zone`.
   *
   * @param now - the decision's one instant
   * @param zone - the IANA name
   * @returns the three facts, or null when the zone cannot be applied
   */
  static clock(now: Date, zone: string):
      { minutes: number, dow: number, date: string } | null {
    log.debug('Entering CaTime.clock().');
    if (!(now instanceof Date) || isNaN(now.getTime()) ||
        !CaTime.zoneOk(zone)) {
      log.debug('Leaving CaTime.clock(). No clock.');
      return null;
    }
    let parts: Intl.DateTimeFormatPart[];
    try {
      parts = new Intl.DateTimeFormat('en-US', {
        timeZone: zone,
        hourCycle: 'h23',
        weekday: 'short',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit'
      }).formatToParts(now);
    } catch (e) {
      // zoneOk can still lose a race with a bad instant. Unknown, not
      // the host zone.
      log.debug('Caught in CaTime.clock(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaTime.clock(). Format failed.');
      return null;
    }
    const pick = function (type: string): string {
      const found = parts.filter(function (one) {
        return one.type === type;
      })[0];
      return found ? found.value : '';
    };
    const weekday = WEEKDAYS.indexOf(pick('weekday'));
    let hour = parseInt(pick('hour'), 10);
    const minute = parseInt(pick('minute'), 10);
    const year = pick('year');
    const month = pick('month');
    const day = pick('day');
    // Some engines report midnight as hour 24. It is minute 0 of the
    // same calendar parts they already gave.
    if (hour === 24) {
      hour = 0;
    }
    if (weekday < 0 || !(hour >= 0 && hour <= 23) ||
        !(minute >= 0 && minute <= 59) ||
        !/^\d{4}$/.test(year) || !/^\d{2}$/.test(month) ||
        !/^\d{2}$/.test(day)) {
      log.debug('Leaving CaTime.clock(). Unreadable parts.');
      return null;
    }
    log.debug('Leaving CaTime.clock().');
    return {
      minutes: (hour * 60) + minute,
      dow: weekday,
      date: year + '-' + month + '-' + day
    };
  }

  /**
   * The calendar date of `now` in UTC. A policy's own notBefore and
   * notAfter are compared to this, not to a window's zone.
   *
   * @param now - the decision's instant
   * @returns `YYYY-MM-DD`, or '' when `now` is not a date
   */
  static utcDate(now: Date): string {
    log.debug('Entering CaTime.utcDate().');
    if (!(now instanceof Date) || isNaN(now.getTime())) {
      log.debug('Leaving CaTime.utcDate(). None.');
      return '';
    }
    log.debug('Leaving CaTime.utcDate().');
    return now.toISOString().slice(0, 10);
  }

  /**
   * A window edge as minutes from midnight.
   *
   * Accepts `HH:MM` and a number of minutes. `24:00` is not a minute of
   * the day; a window that means "through the end" uses `00:00` as the
   * other edge, and equal edges mean the whole day.
   *
   * @param value - the edge a document gave
   * @returns minutes in `0..1439`, or null
   */
  static minutesOf(value: unknown): number | null {
    log.debug('Entering CaTime.minutesOf().');
    if (typeof value === 'number' && isFinite(value) &&
        Math.floor(value) === value && value >= 0 && value <= 1439) {
      log.debug('Leaving CaTime.minutesOf(). A number.');
      return value;
    }
    const text = String(value == null ? '' : value);
    const match = /^(\d{1,2}):(\d{2})$/.exec(text);
    if (!match) {
      log.debug('Leaving CaTime.minutesOf(). Not a time.');
      return null;
    }
    const hour = parseInt(match[1], 10);
    const minute = parseInt(match[2], 10);
    if (hour > 23 || minute > 59) {
      log.debug('Leaving CaTime.minutesOf(). Out of range.');
      return null;
    }
    log.debug('Leaving CaTime.minutesOf().');
    return (hour * 60) + minute;
  }
}

export = CaTime;
