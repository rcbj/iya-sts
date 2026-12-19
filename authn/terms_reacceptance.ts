// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: terms_reacceptance.ts
//
// ===========================================================================
// ASKED AGAIN WHEN THE TERMS CHANGE (#1395, rcbj's decision of 2026-12-19).
//
// A registration records the terms and privacy-notice versions a person
// accepted as consent lines on their entry (`<stamp> terms <version>`,
// `<stamp> privacy <version>`; `authn/registration.ts`). When an operator
// raises `selfService.termsVersion` or `selfService.privacyVersion`, a
// person who accepted an older one is asked to accept the new one the next
// time they sign in at the sign-in screen, before the session starts
// (`authn.ts`'s terms step). This file is what decides WHO IS DUE and what
// is WRITTEN; the step, its page and its act are `authn.ts`'s.
//
// * **OFF BY DEFAULT**: `selfService.reacceptance`, and the master switch
//   `selfService.enabled` with it. A version is asked for only while its own
//   requirement is on (`termsAcceptanceRequired`, `privacyConsentRequired`)
//   and set — the same two settings registration asks with.
// * **ONLY A PERSON WHO ACCEPTED AN OLDER VERSION.** A person with no line
//   of that kind (made by an administrator, imported, registered while the
//   requirement was off) is not asked: this is RE-acceptance, and asking
//   everybody would be a different feature with a different population.
// * **THE LATEST LINE COUNTS.** Lines are appended and never removed, so the
//   last line of a kind is what the person has accepted now.
// * **A SIGN-IN RACING A VERSION CHANGE**: the step holds the versions it
//   showed. `record()` re-reads the configured versions and the person's
//   lines under the person's registration lock, and writes nothing when a
//   version due now is not the one the person was shown — the step is drawn
//   again with the new one (`changed`). A version accepted meanwhile in
//   another tab is not written twice: only what is still due is appended.
// * **TWO TABS AT ONCE**: both acts take `RegistrationLock`'s claim, one at
//   a time on every node, and the second re-reads after the first wrote, so
//   it appends nothing (`wrote: 0`) and its sign-in still starts.
//
// A LIBRARY: it registers no route and holds no state. The directory is
// required when asked, as `portal/portal_registration.ts` does, so a require
// of this file closes no cycle.
// ===========================================================================

import helpers = require('../common/helpers');
import RegistrationPolicy = require('../common/registration_policy');
import RegistrationLock = require('../common/registration_lock');
import DomainMap = require('../common/domain_map');

const { log } = helpers;

type Json = any;

/**
 * One document asked for: its version, and where it is published.
 */
interface Asked {
  version: string;
  url: string;
}

/**
 * What a person is due: the terms, the privacy notice, or both.
 */
interface Due {
  terms: Asked | null;
  privacy: Asked | null;
}

/**
 * Who is asked to accept new terms at sign-in, and what is recorded.
 */
class TermsReacceptance {
  /**
   * Whether the feature is on in the ambient realm.
   *
   * @returns whether a sign-in may be asked
   */
  static switchedOn(): boolean {
    log.debug("Entering TermsReacceptance.switchedOn().");
    const on = RegistrationPolicy.flag('selfService.enabled') &&
      RegistrationPolicy.flag('selfService.reacceptance');
    log.debug("Leaving TermsReacceptance.switchedOn(). " + on);
    return on;
  }

  /**
   * The version the person's latest line of a kind names.
   *
   * @param lines - the person's consent lines
   * @param kind - `terms` or `privacy`
   * @returns the version, or '' where no line of the kind is held
   */
  static latest(lines: Json, kind: string): string {
    log.debug("Entering TermsReacceptance.latest(). " + kind);
    let found = '';
    (Array.isArray(lines) ? lines : []).forEach(function (line: Json) {
      const parts = String(line || '').split(' ');
      if (parts.length >= 3 && parts[1] === kind) {
        found = parts.slice(2).join(' ').trim();
      }
    });
    log.debug("Leaving TermsReacceptance.latest().");
    return found;
  }

  /**
   * What the configuration asks of a person holding these lines, now.
   *
   * @param lines - the person's consent lines
   * @returns what is due, or null
   */
  static dueFrom(lines: Json): Due | null {
    log.debug("Entering TermsReacceptance.dueFrom().");
    if (!TermsReacceptance.switchedOn()) {
      log.debug("Leaving TermsReacceptance.dueFrom(). Off.");
      return null;
    }
    const one = function (required: string, versionKey: string,
                          urlKey: string, kind: string): Asked | null {
      log.debug("Entering TermsReacceptance.dueFrom().one(). " + kind);
      const version = RegistrationPolicy.text(versionKey).trim();
      const held = TermsReacceptance.latest(lines, kind);
      const due = RegistrationPolicy.flag(required) && !!version &&
        !!held && held !== version;
      log.debug("Leaving TermsReacceptance.dueFrom().one(). " + due);
      return due
        ? { version: version, url: RegistrationPolicy.text(urlKey) }
        : null;
    };
    const out: Due = {
      terms: one('selfService.termsAcceptanceRequired',
                 'selfService.termsVersion', 'selfService.termsUrl', 'terms'),
      privacy: one('selfService.privacyConsentRequired',
                   'selfService.privacyVersion', 'selfService.privacyUrl',
                   'privacy')
    };
    const due = out.terms || out.privacy ? out : null;
    log.debug("Leaving TermsReacceptance.dueFrom(). " + !!due);
    return due;
  }

  /**
   * The person's consent lines.
   *
   * @param username - the person
   * @returns the lines, or null when the entry cannot be read
   */
  static linesOf(username: string): string[] | null {
    log.debug("Entering TermsReacceptance.linesOf().");
    let lines: string[] | null = null;
    try {
      const entry = require('../ldap/ldap_server').existingUserEntry(
        String(username || ''));
      if (entry) {
        const held = DomainMap.fieldOf('PersonRecord', 'registrationConsent',
          entry.attributes || {}) as Json;
        lines = (Array.isArray(held) ? held : []).map(String);
      }
    } catch (e) {
      // Not read is not due: a sign-in is never held on a directory that
      // could not be asked. `record()` refuses rather than guess.
      log.debug("Caught in TermsReacceptance.linesOf(): " +
        ((e && e.message) || e));
      lines = null;
    }
    log.debug("Leaving TermsReacceptance.linesOf(). " +
      (lines ? lines.length : 'unread'));
    return lines;
  }

  /**
   * What a person is due at this sign-in. Never throws.
   *
   * @param username - the person
   * @returns what is due, or null
   */
  static dueFor(username: string): Due | null {
    log.debug("Entering TermsReacceptance.dueFor().");
    // The cheap question first: every realm, by default, reads no entry.
    if (!username || !TermsReacceptance.switchedOn()) {
      log.debug("Leaving TermsReacceptance.dueFor(). Off.");
      return null;
    }
    const lines = TermsReacceptance.linesOf(username);
    const due = lines ? TermsReacceptance.dueFrom(lines) : null;
    log.debug("Leaving TermsReacceptance.dueFor(). " + !!due);
    return due;
  }

  /**
   * A generalized time, UTC, with no fraction: the stamp every consent
   * line starts with.
   *
   * @param ms - the instant
   * @returns the stamp
   */
  static stamp(ms: number): string {
    log.debug("Entering TermsReacceptance.stamp().");
    const date = new Date(ms);
    const pad = function (value: number, width: number): string {
      return String(value).padStart(width, '0');
    };
    const out = pad(date.getUTCFullYear(), 4) +
      pad(date.getUTCMonth() + 1, 2) + pad(date.getUTCDate(), 2) +
      pad(date.getUTCHours(), 2) + pad(date.getUTCMinutes(), 2) +
      pad(date.getUTCSeconds(), 2) + 'Z';
    log.debug("Leaving TermsReacceptance.stamp().");
    return out;
  }

  /**
   * Whether every version due now is one the person was shown.
   *
   * @param shown - what the step showed
   * @param now - what is due now
   * @returns whether the acceptance answers what is due
   */
  static answers(shown: Json, now: Due): boolean {
    log.debug("Entering TermsReacceptance.answers().");
    const given = shown || {};
    const same = function (kind: 'terms' | 'privacy'): boolean {
      log.debug("Entering TermsReacceptance.answers().same(). " + kind);
      const due = now[kind];
      const was = given[kind];
      const ok = !due || (!!was && String(was.version) === due.version);
      log.debug("Leaving TermsReacceptance.answers().same(). " + ok);
      return ok;
    };
    const ok = same('terms') && same('privacy');
    log.debug("Leaving TermsReacceptance.answers(). " + ok);
    return ok;
  }

  /**
   * Records the person's acceptance of what they were shown, under their
   * registration lock: re-read, compared with what is due now, and only
   * what is still due appended.
   *
   * @param username - the person
   * @param shown - the versions the step showed
   * @returns `{ ok: true, wrote }`; `{ ok: false, changed: true, due }` when
   *   a version due now is not the one shown; `{ ok: false, locked }` when
   *   the lock could not be taken; `{ ok: false, stored: false }` when the
   *   directory could not be read or did not store the lines
   */
  static async record(username: string, shown: Json): Promise<Json> {
    log.debug("Entering TermsReacceptance.record().");
    const who = String(username || '');
    const out = await RegistrationLock.withLock(who,
      async function (): Promise<Json> {
        log.debug("Entering TermsReacceptance.record().locked().");
        const lines = TermsReacceptance.linesOf(who);
        if (lines === null) {
          log.debug("Leaving TermsReacceptance.record().locked(). Unread.");
          return { ok: false, stored: false };
        }
        const now = TermsReacceptance.dueFrom(lines);
        if (!now) {
          // Accepted meanwhile (another tab), or no longer asked.
          log.debug("Leaving TermsReacceptance.record().locked(). " +
            "Nothing due.");
          return { ok: true, wrote: 0 };
        }
        if (!TermsReacceptance.answers(shown, now)) {
          log.debug("Leaving TermsReacceptance.record().locked(). " +
            "Changed.");
          return { ok: false, changed: true, due: now };
        }
        const at = TermsReacceptance.stamp(Date.now());
        const add: string[] = [];
        if (now.terms) {
          add.push(at + ' terms ' + now.terms.version);
        }
        if (now.privacy) {
          add.push(at + ' privacy ' + now.privacy.version);
        }
        let facts: Json = null;
        try {
          facts = require('../ldap/ldap_server').setRegistrationFacts(who,
            { consent: add });
        } catch (e) {
          log.debug("Caught in TermsReacceptance.record(): " +
            ((e && e.message) || e));
          facts = null;
        }
        if (!facts || facts.ok === false) {
          log.debug("Leaving TermsReacceptance.record().locked(). Not " +
            "stored.");
          return { ok: false, stored: false };
        }
        log.debug("Leaving TermsReacceptance.record().locked().");
        return { ok: true, wrote: add.length, lines: add };
      });
    log.debug("Leaving TermsReacceptance.record().");
    return out;
  }
}

export = TermsReacceptance;
