// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/sensitive_values.ts
//
// ===========================================================================
// WHICH DIRECTORY VALUES A USER INTERFACE DRAWS MASKED, AND THE CONSOLE'S
// SHOW (ASVS 5.0.0 14.2.6, 2026-11-30).
//
// ASVS 14.2.6 asks that the complete value of sensitive data be masked in a
// user interface unless the user specifically views it. rcbj: "Yes, but
// there needs to be an override to be able to view the sensitive value."
// The obvious implementation — a mask at every place a page draws a
// telephone number — is hundreds of edits that the next page forgets. So
// the design is ONE MARK, ONE CARRIER AND ONE RENDERER:
//
//   * THE MARK is on the DATA, in one place: `models/directory/names.tsp`'s
//     `masked` list (the defaults — telephone numbers, a home address, a
//     date and place of birth, identity evidence), read here through
//     `ModelTables.names().masked`, and a realm's custom attribute whose
//     definition says `masked` (`common/attribute_policy.ts`,
//     `stsAttributeMasked`). Names, usernames and email addresses are not
//     masked: a console that hid who a person is could not be used.
//   * THE CARRIER is `policy()`, which `GET /admin-api/me` and
//     `GET /account-api/me` answer as `masking` — the two answers each
//     surface reads before it draws anything, per realm. No page answer
//     changed: every API still answers the WHOLE value, because a program
//     reading it needs it. Masking is presentation, decided in the browser.
//   * THE RENDERER is `common/web_mask.ts`, which every renderer that draws
//     a directory value by attribute name goes through.
//
// **THE SHOW IS AUDITED ON THE CONSOLE AND NOT ON THE PORTAL.** An
// administrator revealing a value of somebody ELSE's entry is an access to
// that person's data, so the console posts `reveal()` below (a console form
// helper, `POST /admin-api/console/directory/reveal-value`), which writes
// `directory.value-revealed` naming who, which entry and which attribute —
// never the value. Revealing one's own entry writes nothing, and the portal
// (always one's own data) asks nothing.
//
// **MASKING KEEPS A VALUE OFF THE SCREEN; IT DOES NOT WITHHOLD IT.** The page
// already holds the value (`web_mask.ts` writes it into a hidden element and
// Show flips `hidden`), every API answer and export carries it, and so the
// row records a Show PRESSED in the console, never an ACCESS to the data: a
// missing row does not mean nobody saw the value. What it is for is the
// shoulder-surfer and the screen share. Who may read a value at all is the
// gate's and the roles' question, unchanged here.
//
// **`security.maskSensitiveValues`** (per realm, on by default) is the
// realm-wide override: off, `policy()` answers `on: false` and every value
// is drawn plainly. Exports (LDIF, CSV, reports) are deliberate full-value
// acts and are never masked.
//
// A LIBRARY (rule 3) and a static utility class. It registers nothing;
// `attribute_policy`, the directory and the audit log are reached LAZILY,
// at a request, so where this file sits in the require order moves nothing.
// ===========================================================================

import helpers = require('./helpers');
import config = require('./config');
import errorCodes = require('./error_codes');
import ModelTables = require('./model_tables');

const { log } = helpers;

// The setting: the realm-wide override.
const SWITCH = 'security.maskSensitiveValues';

// What `policy()` answers, and `/me` with it.
interface MaskingPolicy {
  on: boolean;
  attributes: string[];
}

// What the console's Show is handed.
interface RevealContext {
  actor?: string;
  via?: string;
  admin?: { username?: string; sub?: string; realm?: string } | null;
}

/**
 * Which directory values the console and the portal draw masked, and the
 * console's audited Show. A static utility class.
 */
class SensitiveValues {
  static readonly SWITCH = SWITCH;

  /**
   * The model's default list: the attributes every realm draws masked.
   *
   * @returns lower-cased attribute names
   */
  static defaults(): string[] {
    log.debug("Entering SensitiveValues.defaults().");
    let listed: string[] = [];
    try {
      listed = (ModelTables.names().masked || []).map(function (one) {
        return String(one).toLowerCase();
      });
    } catch (e) {
      // A tree whose generated name lists predate the `masked` list (or
      // that has none) masks nothing by default rather than failing a
      // page: the realm's own marks below still apply.
      log.debug("Caught in SensitiveValues.defaults(): " +
                ((e && e.message) || e));
      listed = [];
    }
    log.debug("Leaving SensitiveValues.defaults(). " + listed.length);
    return listed;
  }

  /**
   * Whether the ambient realm masks at all.
   *
   * @returns false where `security.maskSensitiveValues` is off
   */
  static on(): boolean {
    log.debug("Entering SensitiveValues.on().");
    let value: unknown = true;
    try {
      value = config.value(SWITCH);
    } catch (e) {
      // A process whose settings table predates the row masks, which is
      // the default.
      log.debug("Caught in SensitiveValues.on(): " +
                ((e && e.message) || e));
      value = true;
    }
    const on = !(value === false || String(value).toLowerCase() === 'false');
    log.debug("Leaving SensitiveValues.on(). " + on);
    return on;
  }

  /**
   * The ambient realm's custom attributes whose definition says masked.
   *
   * @returns lower-cased attribute names
   */
  static customMasked(): string[] {
    log.debug("Entering SensitiveValues.customMasked().");
    let names: string[] = [];
    try {
      // LAZILY: the attribute policy is the directory's register, built
      // long after the libraries that read this one.
      const attributePolicy = require('./attribute_policy');
      names = (attributePolicy.definitions() || [])
        .filter(function (one) {
          return one && one.masked === true;
        }).map(function (one) {
          return String(one.name).toLowerCase();
        });
    } catch (e) {
      // A register that cannot be read marks nothing more: the defaults
      // still apply.
      log.debug("Caught in SensitiveValues.customMasked(): " +
                ((e && e.message) || e));
      names = [];
    }
    log.debug("Leaving SensitiveValues.customMasked(). " + names.length);
    return names;
  }

  /**
   * Every attribute the ambient realm draws masked, whether or not masking
   * is on: the defaults and the realm's marked custom attributes.
   *
   * @returns lower-cased, sorted, each once
   */
  static maskedNames(): string[] {
    log.debug("Entering SensitiveValues.maskedNames().");
    const seen: Record<string, boolean> = {};
    const out: string[] = [];
    SensitiveValues.defaults().concat(SensitiveValues.customMasked())
      .forEach(function (one) {
        if (one && !seen[one]) {
          seen[one] = true;
          out.push(one);
        }
      });
    out.sort();
    log.debug("Leaving SensitiveValues.maskedNames(). " + out.length);
    return out;
  }

  /**
   * Whether an attribute is one the ambient realm draws masked.
   *
   * @param name - the attribute, any case; `;binary` and other options are
   *   ignored
   * @returns true when it is
   */
  static isMasked(name: unknown): boolean {
    log.debug("Entering SensitiveValues.isMasked().");
    const wanted = String(name == null ? '' : name).trim().toLowerCase()
      .split(';')[0];
    const answer = !!wanted &&
      SensitiveValues.maskedNames().indexOf(wanted) >= 0;
    log.debug("Leaving SensitiveValues.isMasked(). " + answer);
    return answer;
  }

  /**
   * What a surface draws with: whether the realm masks, and which
   * attributes. `GET /admin-api/me` and `GET /account-api/me` answer it as
   * `masking`.
   *
   * @returns `{ on, attributes }`; `attributes` is the list even when off,
   *   so a reader can say what would be masked
   */
  static policy(): MaskingPolicy {
    log.debug("Entering SensitiveValues.policy().");
    const out = { on: SensitiveValues.on(),
                  attributes: SensitiveValues.maskedNames() };
    log.debug("Leaving SensitiveValues.policy(). " + out.on);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE CONSOLE'S SHOW, AUDITED. The value itself is already in the page
  // (every API answers it whole); what this records is that an
  // administrator asked to see it. So it refuses only what would make the
  // row say something false — no entry, an attribute nobody masks, an entry
  // not in this realm — and it never takes or returns a value.
  // -------------------------------------------------------------------------
  /**
   * Records that an administrator revealed a masked value of an entry.
   *
   * @param body - `entry` (a DN, a username or a subject) and `attribute`
   * @param ctx - the caller: `actor`, `via`, and `admin` (the token's person
   *   and the realm that issued it), which decides whether the entry is
   *   their own
   * @returns `{ ok: true, audited }`, or a refusal carrying its code
   */
  static reveal(body: Record<string, unknown> | null | undefined,
                ctx: RevealContext) {
    log.debug("Entering SensitiveValues.reveal().");
    const given = body || {};
    const entry = String(given.entry == null ? '' : given.entry).trim();
    const attribute = String(given.attribute == null ? ''
                                                     : given.attribute).trim();
    if (!entry || !attribute) {
      log.debug("Leaving SensitiveValues.reveal(). Nothing named.");
      return errorCodes.mark({ ok: false, errors: [
        'Name the entry in `entry` and the attribute in `attribute`.'] },
                             'STS-ADMIN-0995');
    }
    if (!SensitiveValues.isMasked(attribute)) {
      log.debug("Leaving SensitiveValues.reveal(). Not masked.");
      return errorCodes.mark({ ok: false, errors: [
        attribute.slice(0, 64) + ' is not drawn masked in this realm, so ' +
        'there is nothing to reveal.'] }, 'STS-ADMIN-0996');
    }
    // LAZILY, and found where the service loaded it: the directory is built
    // at 21 and registers routes when required (rule 1).
    const ldap = require('../ldap/ldap_server');
    const located = ldap.locateEntry(entry);
    const stored = located && located.stored;
    if (!stored) {
      log.debug("Leaving SensitiveValues.reveal(). No such entry.");
      return errorCodes.mark({ ok: false, errors: [
        'This realm\'s directory holds no entry "' + entry.slice(0, 256) +
        '".'] }, 'STS-ADMIN-0997');
    }
    const dn = String(stored.dn);
    const realms = require('./realms');
    const admin = ctx && ctx.admin;
    const sameRealm = !!admin && (!admin.realm ||
                                  String(admin.realm) === realms.currentId());
    let own = false;
    if (sameRealm && admin) {
      const mine = ldap.locateEntry(String(admin.sub || admin.username ||
                                           ''));
      own = !!(mine && mine.stored) &&
        ldap.normalizeDn(String(mine.stored.dn)) === ldap.normalizeDn(dn);
    }
    if (own) {
      log.debug("Leaving SensitiveValues.reveal(). Their own entry.");
      return { ok: true, audited: false, own: true };
    }
    const actor = String((ctx && ctx.actor) || '');
    require('./audit').record({
      category: 'directory', action: 'directory.value-revealed',
      actor: actor, target: dn, outcome: 'success',
      protocol: 'Admin console',
      channel: ctx && ctx.via === 'api' ? 'http' : 'internal',
      summary: (actor || 'somebody') + ' revealed ' + attribute + ' of ' +
               dn,
      detail: { entry: dn, attribute: attribute,
                via: String((ctx && ctx.via) || '') } });
    log.debug("Leaving SensitiveValues.reveal(). Recorded.");
    return { ok: true, audited: true, own: false };
  }
}

export = SensitiveValues;
