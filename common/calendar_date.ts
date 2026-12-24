// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: calendar_date.ts
//
// ---------------------------------------------------------------------------
// WHETHER THE DAY A DATE NAMES EXISTS (2026-12-23).
//
// `Date.parse('2027-02-31')` is no error: the engine answers 3 March. So a
// check that asks only whether a date parses takes a day no calendar has and
// means another one by it: a share an owner ends on 31 February lasted three
// days longer, and an identity document could be recorded as expiring on a
// day that is not one. RFC 3339 section 5.7 limits the day by its month.
//
// Every date a caller or a person writes that decides something is asked
// about here BEFORE it is parsed; a time this service wrote itself is not.
//
// A static utility class (rcbj's rule on #50): no state, no dependencies.
// ---------------------------------------------------------------------------

/**
 * Whether the calendar has the day a written date names.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
export = class CalendarDate {
  static readonly LEADING = /^(\d{4})-(\d{2})-(\d{2})(?!\d)/;

  // A comparison and nothing to log: a leaf that requires no logger, as
  // `csv_cell.ts` is.
  /**
   * Tells whether the full-date a text begins with is a day that exists.
   *
   * @param text - a full-date or a date-time, as RFC 3339 writes them
   * @returns false for a day no calendar has, and for a text that does not
   *   begin with a full-date
   */
  static exists(text: unknown): boolean {
    const match = CalendarDate.LEADING.exec(String(text));
    if (!match) {
      return false;
    }
    const day = new Date(match[0] + 'T00:00:00Z');
    return Number.isFinite(day.getTime()) &&
      day.toISOString().slice(0, 10) === match[0];
  }
};
