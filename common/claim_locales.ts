// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: claim_locales.ts
//
// ===========================================================================
// LANGUAGE-TAGGED CLAIM VALUES (OpenID Connect Core 1.0 section 5.2, #1328).
//
// A claims_locales parameter is a preference list. An unsupported or
// ill-formed tag is skipped, never an error. The values live in ONE
// single-valued JSON attribute, stsLocalizedClaims, on the person's entry:
//
//   { "name": { "fr": "..." }, "address": { "fr": { "locality": "..." } } }
//
// Only eight claims take a language: name, given_name, family_name,
// middle_name, nickname, address (the whole object, Core 5.1.1), profile
// and website. preferred_username, email, phone_number, birthdate, gender,
// zoneinfo, locale, picture and employee_number do not. SCIM, claim mappers
// and attribute sources keep reading and writing the untagged LDAP
// attributes. This module never adds a claim the issuance already omitted.
//
// Selection is a post-process of the assembled claims object, after the
// `did` claim and before the token is signed (and the same place in
// UserInfo). rowsForClaim still puts a 5.5 request for family_name#fr back
// under that name, as a marker that the client asked. This module replaces
// that member with the stored value, or deletes it. The directory default
// is never labelled as the requested tag.
//
// One requested language that is stored replaces the untagged claim and
// adds no # member. Several requested languages set the untagged claim to
// the first stored preference and add claim#tag for each stored requested
// tag. An address tag overlays the stored members onto the directory
// default already in the body; members nobody stored stay. With no
// claims_locales, nothing here adds a # member.
//
// Discovery's claims_locales_supported is the configured offer union the
// tags actually stored. The stored set is a realms.map() (one per realm,
// not persisted): missing means not scanned, null means dirty, and an empty
// array is a finished scan. The entry observer marks it dirty. The scan
// uses eachHolderOfAny, which is already a walk barrier.
//
// THE ENTRY OBSERVER HEARS ONLY THIS PROCESS'S WRITES. A request worker or
// another node that applies a change pulled from the store calls no
// noteAccountChange(), so until #2596 a worker that had answered discovery
// once kept its first scan for good: CI's mariadb mode stored "fr" and
// "ja-Kana-JP" through one worker and read ["en-US"] through another. The
// directory's persistence hooks now call appliedElsewhere() for every entry
// they apply, and the scan keeps the DN keys of the entries it read, so the
// set is marked dirty when the applied entry holds the attribute now or was
// one of the holders the scan found (an attribute removed elsewhere, on an
// entry this process does not hold). Any other entry leaves the set alone.
//
// The directory is a slot (rule 3e). Empty, discovery publishes the offer
// only and does not cache that miss, and a write is refused. oauth2
// requires this module lazily. It is kept off oid4vc/vc_claims.ts's
// VC_ATTRIBUTES so the document does not leak into a credential.
// ===========================================================================

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import config = require('./config');
import i18n = require('./i18n');
import realms = require('./realms');
import entryObserver = require('./entry_observer');

const { log } = helpers;

const CLAIMS = ['name', 'given_name', 'family_name', 'middle_name',
  'nickname', 'address', 'profile', 'website'];

const ADDRESS_MEMBERS = ['formatted', 'street_address', 'locality',
  'region', 'postal_code', 'country'];

const ATTRIBUTE = 'stsLocalizedClaims';

const MAX_VALUE = 4000;

import CommonProperties = require('./properties');
const MAX_LOCALES = CommonProperties.MAX_LOCALES;

const MAX_DOCUMENT = 64 * 1024;

const STORED_KEY = 'tags';

// The DN keys of the entries the last scan found holding the attribute (a
// Set), in the same per-realm map. null is unknown (a directory that named
// no key), which makes every change applied from elsewhere mark the set
// dirty.
const HOLDERS_KEY = 'holders';

// One process-local set of stored tags per realm, and its holders. Not
// persisted: discovery rebuilds it. null is dirty; an empty array is a scan
// that found nothing.
interface TagCache {
  has(key: string): boolean;
  get(key: string): string[] | Set<string> | null | undefined;
  set(key: string, value: string[] | Set<string> | null): void;
  realmMap?(id: string): TagCache;
}

const storedTags: TagCache = realms.map();

type Doc = Record<string, Record<string, unknown>>;

interface Directory {
  read(key: string): string | null;
  write(key: string, json: string | null): boolean;
  eachRaw(fn: (raw: string, key?: string) => void): void;
}

interface Cell {
  claim?: unknown;
  locale?: unknown;
  value?: unknown;
  remove?: unknown;
  formatted?: unknown;
  street_address?: unknown;
  locality?: unknown;
  region?: unknown;
  postal_code?: unknown;
  country?: unknown;
}

interface ReadResult {
  ok: boolean;
  claims?: Doc;
  offered?: string[];
  reason?: string;
  error?: string;
}

let directory: Directory | null = null;

// No Entering/Leaving pair: cellOf() runs once per localizable claim on
// every ID Token and UserInfo response, and the line would drown the log.
function cellOf(doc: Doc, claim: string, tag: string): unknown {
  const bag = doc[claim];
  if (!bag || typeof bag !== 'object') {
    return null;
  }
  if (!Object.prototype.hasOwnProperty.call(bag, tag)) {
    return null;
  }
  const value = bag[tag];
  if (value === undefined || value === null || value === '') {
    return null;
  }
  return value;
}

// No Entering/Leaving pair: overlayAddress() runs once per address claim
// on every ID Token and UserInfo response, and the line would drown the log.
function overlayAddress(base: unknown, stored: unknown):
    Record<string, string> {
  const out: Record<string, string> = {};
  const copy = function (from: unknown): void {
    if (!from || typeof from !== 'object' || Array.isArray(from)) {
      return;
    }
    const row = from as Record<string, unknown>;
    ADDRESS_MEMBERS.forEach(function (member) {
      const value = row[member];
      if (typeof value === 'string' && value) {
        out[member] = value;
      }
    });
  };
  copy(base);
  copy(stored);
  return out;
}

function isHttpUrl(value: string): boolean {
  log.debug("Entering isHttpUrl().");
  const ok = /^https?:\/\/[^\s]+$/i.test(value);
  log.debug("Leaving isHttpUrl(). " + ok);
  return ok;
}

function isRemove(value: unknown): boolean {
  log.debug("Entering isRemove().");
  const text = String(value == null ? '' : value).toLowerCase();
  const ok = text === 'true' || text === 'on' || text === '1';
  log.debug("Leaving isRemove(). " + ok);
  return ok;
}

/**
 * One claim's locale map, or undefined when the cell is not usable. A bad
 * locale is skipped; the caller logs once for the document.
 *
 * @param claim - one of CLAIMS
 * @param cell - the stored value
 * @param skipped - set true when something was dropped
 * @returns the locales worth keeping
 */
function cleanClaim(claim: string, cell: unknown,
                    skipped: { value: boolean }):
    Record<string, unknown> | undefined {
  log.debug("Entering cleanClaim().");
  if (!cell || typeof cell !== 'object' || Array.isArray(cell)) {
    skipped.value = true;
    log.debug("Leaving cleanClaim(). Not a map.");
    return undefined;
  }
  const out: Record<string, unknown> = {};
  const row = cell as Record<string, unknown>;
  // Length and URL caps are the write door's. A value already stored is
  // kept, so a read never hides a language the directory holds.
  Object.keys(row).forEach(function (raw) {
    const tag = i18n.canonical(raw);
    const value = row[raw];
    if (!tag) {
      skipped.value = true;
      return;
    }
    if (claim === 'address') {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        skipped.value = true;
        return;
      }
      const addr: Record<string, string> = {};
      const members = value as Record<string, unknown>;
      ADDRESS_MEMBERS.forEach(function (member) {
        const one = members[member];
        if (typeof one === 'string' && one) {
          addr[member] = one;
        } else if (one !== undefined && one !== '') {
          skipped.value = true;
        }
      });
      if (Object.keys(addr).length) {
        out[tag] = addr;
      }
      return;
    }
    if (typeof value !== 'string' || !value) {
      if (value !== undefined && value !== '') {
        skipped.value = true;
      }
      return;
    }
    out[tag] = value;
  });
  log.debug("Leaving cleanClaim().");
  return out;
}

/**
 * Parses a stored document. Unreadable JSON, or a value that is not an
 * object, is absent (null) and logged under STS-LDAP-0300. A bad cell
 * inside an object is skipped, once per document, and the rest is kept.
 * The text is never logged.
 *
 * @param raw - the attribute value
 * @returns the document, or null when the whole value is absent
 */
function parseStored(raw: string): Doc | null {
  log.debug("Entering parseStored().");
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(raw || ''));
  } catch (e) {
    log.debug("Caught in parseStored(): " +
      ((e && (e as Error).message) || e));
    // Issuance must not throw on a corrupt attribute, and the value is a
    // person's name, so the log names the code and not the text.
    log.error(errorCodes.tag('STS-LDAP-0300') +
      'localized claims: a stored document could not be read and is ' +
      'treated as absent.');
    log.debug("Leaving parseStored(). Unreadable.");
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    log.error(errorCodes.tag('STS-LDAP-0300') +
      'localized claims: a stored document is not an object and is ' +
      'treated as absent.');
    log.debug("Leaving parseStored(). Not an object.");
    return null;
  }
  const doc: Doc = {};
  const skipped = { value: false };
  const row = parsed as Record<string, unknown>;
  CLAIMS.forEach(function (claim) {
    if (!Object.prototype.hasOwnProperty.call(row, claim)) {
      return;
    }
    const clean = cleanClaim(claim, row[claim], skipped);
    if (clean && Object.keys(clean).length) {
      doc[claim] = clean;
    }
  });
  Object.keys(row).forEach(function (key) {
    if (CLAIMS.indexOf(key) < 0) {
      skipped.value = true;
    }
  });
  if (skipped.value) {
    log.error(errorCodes.tag('STS-LDAP-0300') +
      'localized claims: a stored document held a value that is not a ' +
      'language of one of the eight claims; that value was skipped.');
  }
  log.debug("Leaving parseStored().");
  return doc;
}

function tagsIn(doc: Doc, into: string[]): void {
  log.debug("Entering tagsIn().");
  CLAIMS.forEach(function (claim) {
    const bag = doc[claim];
    if (!bag) {
      return;
    }
    Object.keys(bag).forEach(function (tag) {
      if (into.indexOf(tag) < 0) {
        into.push(tag);
      }
    });
  });
  log.debug("Leaving tagsIn().");
}

function cacheOf(realmId: string): TagCache {
  log.debug("Entering cacheOf().");
  const id = String(realmId || '');
  log.debug("Leaving cacheOf().");
  return id && typeof storedTags.realmMap === 'function' ?
    storedTags.realmMap(id) : storedTags;
}

function markDirty(realmId: string): void {
  log.debug("Entering markDirty().");
  cacheOf(realmId).set(STORED_KEY, null);
  log.debug("Leaving markDirty().");
}

// The tags stored in the ambient realm, and the DN keys of the entries
// they were read from: null when the directory named no key for one.
function scanWithHolders():
    { tags: string[]; holders: Set<string> | null } {
  log.debug("Entering scanWithHolders().");
  const tags: string[] = [];
  const holders = new Set<string>();
  let unknown = false;
  if (!directory) {
    log.debug("Leaving scanWithHolders(). No directory.");
    return { tags: tags, holders: holders };
  }
  directory.eachRaw(function (raw, key) {
    if (key) {
      holders.add(String(key));
    } else {
      unknown = true;
    }
    const doc = parseStored(String(raw || ''));
    if (doc) {
      tagsIn(doc, tags);
    }
  });
  log.debug("Leaving scanWithHolders(). " + tags.length);
  return { tags: tags, holders: unknown ? null : holders };
}

function applyCell(doc: Doc, cell: Cell): string {
  log.debug("Entering applyCell().");
  const claim = String(cell.claim == null ? '' : cell.claim);
  if (CLAIMS.indexOf(claim) < 0) {
    log.debug("Leaving applyCell(). Not a claim.");
    return 'Name a claim this service stores a language for.';
  }
  const tag = i18n.canonical(cell.locale);
  if (!tag) {
    log.debug("Leaving applyCell(). Bad tag.");
    return 'That language tag is not well-formed.';
  }
  if (!doc[claim]) {
    doc[claim] = {};
  }
  const bag = doc[claim];
  const drop = function (): string {
    delete bag[tag];
    if (!Object.keys(bag).length) {
      delete doc[claim];
    }
    log.debug("Leaving applyCell(). Removed.");
    return '';
  };
  if (isRemove(cell.remove)) {
    return drop();
  }
  if (claim === 'address') {
    const addr: Record<string, string> = {};
    let tooLong = false;
    ADDRESS_MEMBERS.forEach(function (member) {
      const value = cell[member as keyof Cell] == null ? '' :
        String(cell[member as keyof Cell]);
      if (!value) {
        return;
      }
      if (value.length > MAX_VALUE) {
        tooLong = true;
        return;
      }
      addr[member] = value;
    });
    if (tooLong) {
      log.debug("Leaving applyCell(). Too long.");
      return 'A value may be at most 4000 characters.';
    }
    if (!Object.keys(addr).length) {
      return drop();
    }
    if (!bag[tag] && Object.keys(bag).length >= MAX_LOCALES) {
      log.debug("Leaving applyCell(). Too many languages.");
      return 'A claim may hold at most 32 languages.';
    }
    bag[tag] = addr;
    log.debug("Leaving applyCell().");
    return '';
  }
  const value = cell.value == null ? '' : String(cell.value);
  if (value === '') {
    return drop();
  }
  if (value.length > MAX_VALUE) {
    log.debug("Leaving applyCell(). Too long.");
    return 'A value may be at most 4000 characters.';
  }
  if ((claim === 'profile' || claim === 'website') && !isHttpUrl(value)) {
    log.debug("Leaving applyCell(). Not a URL.");
    return 'A profile or website value must be an http or https URL.';
  }
  if (!bag[tag] && Object.keys(bag).length >= MAX_LOCALES) {
    log.debug("Leaving applyCell(). Too many languages.");
    return 'A claim may hold at most 32 languages.';
  }
  bag[tag] = value;
  log.debug("Leaving applyCell().");
  return '';
}

/**
 * Language-tagged OpenID Connect claims (#1328). A static class: the
 * directory arrives through setDirectory(), filled by ldap_server.js.
 */
class ClaimLocales {
  static readonly CLAIMS = CLAIMS;
  static readonly ADDRESS_MEMBERS = ADDRESS_MEMBERS;
  static readonly ATTRIBUTE = ATTRIBUTE;

  /**
   * Parses a claims_locales parameter the way ui_locales is parsed. A
   * repeated parameter arrives as an array and is joined with a space
   * first, which is what the authorization request does before asking.
   * An ill-formed tag is skipped. Undefined, null and '' are an empty
   * list.
   *
   * @param value - the parameter
   * @returns canonical tags, preference order
   */
  static parseLocales(value: unknown): string[] {
    log.debug("Entering ClaimLocales.parseLocales().");
    const raw = Array.isArray(value) ? value.join(' ') : value;
    const tags = i18n.uiLocales(raw);
    log.debug("Leaving ClaimLocales.parseLocales(). " + tags.length);
    return tags;
  }

  /**
   * The tags the realm offers, from oauth2.claimsLocales. Empty becomes
   * en-US, which is what discovery advertised before this feature.
   *
   * @returns canonical tags
   */
  static offered(): string[] {
    log.debug("Entering ClaimLocales.offered().");
    const raw = config.value('oauth2.claimsLocales');
    const parts = Array.isArray(raw) ? raw :
      String(raw == null ? '' : raw).split(',');
    const out: string[] = [];
    parts.forEach(function (part) {
      const tag = i18n.canonical(String(part).trim());
      if (tag && out.indexOf(tag) < 0) {
        out.push(tag);
      }
    });
    if (!out.length) {
      out.push('en-US');
    }
    log.debug("Leaving ClaimLocales.offered(). " + out.length);
    return out;
  }

  /**
   * claims_locales_supported: the offer, then stored tags not already in
   * it. An empty directory slot publishes the offer and is not cached.
   *
   * @returns canonical tags
   */
  static supported(): string[] {
    log.debug("Entering ClaimLocales.supported().");
    const offer = ClaimLocales.offered();
    if (!directory) {
      log.debug("Leaving ClaimLocales.supported(). No directory.");
      return offer;
    }
    let found: string[] | null = null;
    const held = storedTags.get(STORED_KEY);
    if (Array.isArray(held)) {
      found = held;
    }
    if (found == null) {
      try {
        const scanned = scanWithHolders();
        found = scanned.tags;
        // The scan is synchronous, so nothing applied from elsewhere can
        // land between it and these two sets.
        storedTags.set(HOLDERS_KEY, scanned.holders);
        storedTags.set(STORED_KEY, found);
      } catch (e) {
        log.debug("Caught in ClaimLocales.supported(): " +
          ((e && (e as Error).message) || e));
        // A failed scan is not cached: the next discovery asks again,
        // rather than publishing an empty stored set for the process.
        log.debug("Leaving ClaimLocales.supported(). Scan failed.");
        return offer;
      }
    }
    const out = offer.slice();
    (found || []).forEach(function (tag) {
      if (out.indexOf(tag) < 0) {
        out.push(tag);
      }
    });
    log.debug("Leaving ClaimLocales.supported(). " + out.length);
    return out;
  }

  /**
   * The tags stored on people in the ambient realm.
   *
   * @returns canonical tags
   */
  static scan(): string[] {
    log.debug("Entering ClaimLocales.scan().");
    const tags = scanWithHolders().tags;
    log.debug("Leaving ClaimLocales.scan(). " + tags.length);
    return tags;
  }

  /**
   * Applies section 5.2 to an assembled claims object, in place.
   *
   * @param claims - the object about to be signed or returned
   * @param locales - canonical tags, preference order; empty adds nothing
   * @param doc - the person's stored languages
   */
  static select(claims: Record<string, unknown>, locales: string[],
                doc: Doc): void {
    log.debug("Entering ClaimLocales.select().");
    if (!claims || typeof claims !== 'object') {
      log.debug("Leaving ClaimLocales.select(). No claims.");
      return;
    }
    const stored = doc || {};
    Object.keys(claims).forEach(function (key) {
      const hash = key.indexOf('#');
      if (hash < 1) {
        return;
      }
      const name = key.slice(0, hash);
      if (CLAIMS.indexOf(name) < 0) {
        return;
      }
      const tag = i18n.canonical(key.slice(hash + 1));
      const value = tag ? cellOf(stored, name, tag) : null;
      if (value == null) {
        delete claims[key];
        return;
      }
      if (name === 'address') {
        claims[key] = overlayAddress(claims.address, value);
      } else {
        claims[key] = value;
      }
    });
    const asked = Array.isArray(locales) ? locales : [];
    if (!asked.length) {
      log.debug("Leaving ClaimLocales.select(). No locales.");
      return;
    }
    if (asked.length === 1) {
      const tag = asked[0];
      CLAIMS.forEach(function (name) {
        if (!Object.prototype.hasOwnProperty.call(claims, name)) {
          return;
        }
        const value = cellOf(stored, name, tag);
        if (value == null) {
          return;
        }
        if (name === 'address') {
          claims[name] = overlayAddress(claims[name], value);
        } else {
          claims[name] = value;
        }
      });
      log.debug("Leaving ClaimLocales.select(). One language.");
      return;
    }
    CLAIMS.forEach(function (name) {
      if (!Object.prototype.hasOwnProperty.call(claims, name)) {
        return;
      }
      const original = claims[name];
      const hits: string[] = [];
      asked.forEach(function (tag) {
        if (cellOf(stored, name, tag) != null) {
          hits.push(tag);
        }
      });
      if (!hits.length) {
        return;
      }
      const first = cellOf(stored, name, hits[0]);
      if (name === 'address') {
        claims[name] = overlayAddress(original, first);
        hits.forEach(function (tag) {
          claims[name + '#' + tag] = overlayAddress(original,
            cellOf(stored, name, tag));
        });
      } else {
        claims[name] = first;
        hits.forEach(function (tag) {
          claims[name + '#' + tag] = cellOf(stored, name, tag);
        });
      }
    });
    log.debug("Leaving ClaimLocales.select().");
  }

  /**
   * Reads the person's document and selects. An empty slot or an unreadable
   * document is an empty document, so a tagged echo with nothing stored is
   * deleted. Claim values are not logged.
   *
   * @param claims - the assembled claims
   * @param opts - locales and the person's username
   */
  static applyTo(claims: Record<string, unknown>,
                 opts: { locales?: string[]; username?: string }): void {
    log.debug("Entering ClaimLocales.applyTo().");
    const locales = opts && Array.isArray(opts.locales) ? opts.locales : [];
    let doc: Doc = {};
    if (directory && opts && opts.username) {
      const raw = directory.read(String(opts.username));
      if (raw) {
        doc = parseStored(raw) || {};
      }
    }
    ClaimLocales.select(claims, locales, doc);
    log.debug("Leaving ClaimLocales.applyTo().");
  }

  /**
   * The person's document, for the portal and the console.
   *
   * @param username - the person
   * @returns the document, or why it could not be read
   */
  static read(username: string): ReadResult {
    log.debug("Entering ClaimLocales.read().");
    if (!directory) {
      log.debug("Leaving ClaimLocales.read(). No slot.");
      return { ok: false, reason: 'noslot',
        error: 'Localized claims cannot be read yet.' };
    }
    const raw = directory.read(String(username || ''));
    if (raw === null) {
      log.debug("Leaving ClaimLocales.read(). Nobody.");
      return { ok: false, reason: 'missing',
        error: 'That person is not in this realm.' };
    }
    const doc = raw ? (parseStored(raw) || {}) : {};
    log.debug("Leaving ClaimLocales.read().");
    return { ok: true, claims: doc, offered: ClaimLocales.offered() };
  }

  /**
   * Loads the document, applies one flat cell, and writes the whole
   * document back. A bad cell writes nothing. An empty document deletes
   * the attribute.
   *
   * @param username - the person
   * @param cell - claim, locale, value or the six address members, remove
   * @returns the document now stored, or why it was refused
   */
  static writeCell(username: string, cell: Cell): ReadResult {
    log.debug("Entering ClaimLocales.writeCell().");
    if (!directory) {
      log.error(errorCodes.tag('STS-LDAP-0302') +
        'localized claims: the directory slot is empty, so nothing ' +
        'was written.');
      log.debug("Leaving ClaimLocales.writeCell(). No slot.");
      return { ok: false, reason: 'noslot',
        error: 'Localized claims cannot be written yet.' };
    }
    const name = String(username || '');
    if (!name) {
      log.debug("Leaving ClaimLocales.writeCell(). No person.");
      return { ok: false, reason: 'missing', error: 'Name the person.' };
    }
    const raw = directory.read(name);
    if (raw === null) {
      log.error(errorCodes.tag('STS-LDAP-0301') +
        'localized claims: "' + name + '" has no entry in this realm, ' +
        'so nothing was written.');
      log.debug("Leaving ClaimLocales.writeCell(). Nobody.");
      return { ok: false, reason: 'missing',
        error: 'That person is not in this realm.' };
    }
    const doc = JSON.parse(JSON.stringify(
      raw ? (parseStored(raw) || {}) : {})) as Doc;
    const problem = applyCell(doc, cell || {});
    if (problem) {
      log.debug("Leaving ClaimLocales.writeCell(). Malformed.");
      return { ok: false, reason: 'malformed', error: problem };
    }
    const text = JSON.stringify(doc);
    if (text.length > MAX_DOCUMENT) {
      log.debug("Leaving ClaimLocales.writeCell(). Too large.");
      return { ok: false, reason: 'malformed',
        error: 'The language document may be at most 64 KB.' };
    }
    const wrote = directory.write(name, text === '{}' ? null : text);
    if (!wrote) {
      log.debug("Leaving ClaimLocales.writeCell(). Refused.");
      return { ok: false, reason: 'refused',
        error: 'The directory did not store the language document.' };
    }
    ClaimLocales.invalidate();
    log.debug("Leaving ClaimLocales.writeCell().");
    return { ok: true, claims: doc, offered: ClaimLocales.offered() };
  }

  /**
   * The directory slot (rule 3e).
   *
   * @param dir - read, write and eachRaw
   */
  static setDirectory(dir: Directory | null): void {
    log.debug("Entering ClaimLocales.setDirectory().");
    directory = dir && typeof dir.read === 'function' &&
      typeof dir.write === 'function' && typeof dir.eachRaw === 'function' ?
      dir : null;
    if (!directory) {
      log.warn(errorCodes.tag('STS-LDAP-0302') +
        'localized claims: setDirectory() was given no directory.');
    }
    log.debug("Leaving ClaimLocales.setDirectory(). " + !!directory);
  }

  /**
   * Marks the realm's stored-tag scan dirty.
   *
   * @param realmId - the realm; the ambient realm when omitted
   */
  static invalidate(realmId?: string): void {
    log.debug("Entering ClaimLocales.invalidate().");
    const id = realmId == null ? String(realms.currentId() || '') :
      String(realmId);
    markDirty(id);
    log.debug("Leaving ClaimLocales.invalidate().");
  }

  /**
   * An entry changed by ANOTHER process was applied here (the directory's
   * persistence hooks: a change-log pull, a windowed key forgotten, a
   * restore). The entry observer never hears those, so this is what keeps
   * a request worker's or another node's stored set right. Marks the
   * realm's set dirty when the entry holds the attribute now, or held it
   * before as far as this process knew, or was among the holders the last
   * scan found; otherwise leaves it.
   *
   * @param realmId - the entry's realm
   * @param key - the entry's DN key, as the directory keys it
   * @param holds - whether the entry holds stsLocalizedClaims, before or
   *   after, as far as this process can see
   */
  static appliedElsewhere(realmId: string, key: string,
                          holds: boolean): void {
    log.debug("Entering ClaimLocales.appliedElsewhere().");
    const cache = cacheOf(String(realmId || ''));
    if (!Array.isArray(cache.get(STORED_KEY))) {
      log.debug("Leaving ClaimLocales.appliedElsewhere(). Not scanned.");
      return;
    }
    const holders = cache.get(HOLDERS_KEY);
    if (holds || !(holders instanceof Set) ||
        holders.has(String(key || ''))) {
      markDirty(String(realmId || ''));
      log.debug("Leaving ClaimLocales.appliedElsewhere(). Dirty.");
      return;
    }
    log.debug("Leaving ClaimLocales.appliedElsewhere(). Not a holder.");
  }

  /**
   * The whole realm was replaced from elsewhere: its set is dirty.
   *
   * @param realmId - the realm
   */
  static realmReplaced(realmId: string): void {
    log.debug("Entering ClaimLocales.realmReplaced().");
    markDirty(String(realmId || ''));
    log.debug("Leaving ClaimLocales.realmReplaced().");
  }

  /**
   * Registers the watcher. A second call replaces the first.
   *
   * @returns true when registered
   */
  static watch(): boolean {
    log.debug("Entering ClaimLocales.watch().");
    const ok = entryObserver.watch('common/claim_locales', [ATTRIBUTE], {
      changed: function (change: { realm?: string }): void {
        markDirty(String((change && change.realm) ||
          realms.currentId() || ''));
      }
    });
    log.debug("Leaving ClaimLocales.watch(). " + ok);
    return ok;
  }
}

ClaimLocales.watch();

export = ClaimLocales;
