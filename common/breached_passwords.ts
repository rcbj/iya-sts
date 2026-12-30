// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/breached_passwords.ts
//
// ===========================================================================
// A PASSWORD THAT HAS APPEARED IN A DATA BREACH IS REFUSED (#62 P6,
// 2026-09-22) — NIST SP 800-63B section 3.1.1.2: a verifier SHALL compare a
// prospective memorized secret against a list of values known to be
// compromised, and refuse one that is on it.
//
// **THE LIST IS HAVE I BEEN PWNED'S "PWNED PASSWORDS", ASKED BY K-ANONYMITY,
// NEVER HELD** (rcbj's decision of 2026-09-22 — the range API rather than a
// filter built from the downloadable corpus, whose terms were the open
// question on #62). The password's SHA-1 (`crypto.pwnedPasswordDigest()`) is
// split after five hex characters; only those five go to the range endpoint
// (`risk.breachApiUrl`), which answers every suffix it knows under that
// prefix with a count; the match is made here. Neither the password nor its
// full digest leaves this process, and a prefix names roughly half a million
// passwords.
//
// **THE ONE OUTBOUND REQUEST HERE WHOSE ADDRESS NOBODY SUPPLIED PER
// REQUEST**: the operator's `risk.breachApiUrl`, with a five-character
// path segment computed here. It goes through `federation_http.ts`'s
// `fetchPublished()`, so `federation.outbound` switches it off with every
// other outbound request and product mode verifies its TLS (#171). The root
// CLAUDE.md's list of addresses the service dials names it. Its host is
// admitted for this request by the setting itself (`ownDownload`, #2619),
// never for another caller dialling the same host.
//
// **HOW IT IS USED, WITHOUT MAKING EVERY PASSWORD DOOR ASYNCHRONOUS.**
// `screen(password)` asks (a range answer is cached per prefix for
// `risk.breachCacheMinutes`) and remembers the VERDICT for that
// password for a few minutes; `credentials.preparePassword()` — synchronous,
// and where every door that sets a password ends — reads the verdict with
// `verdictOf()` and refuses a breached password (STS-AUTHN-0222). Each door
// awaits `screen()` before it calls the synchronous code. A door that did not
// screen gets no verdict, and the password is set: an unreachable API is not
// a reason nobody can change their password, and the unscreened door is
// logged (STS-AUTHN-0223) so it is found.
//
// **PRODUCT MODE ONLY**, as the password policy is (`mode.verifiesCredentials()`):
// development checks no password anywhere.
//
// **A BUNDLED LIST OF THE MOST COMMON PASSWORDS IS CHECKED HERE FIRST, AND
// NEEDS NOTHING TO ANSWER** (#3040, rcbj's decision of 2026-12-19, ASVS
// 5.0.0 6.2.4 and 16.5.3). Without it an air-gapped or egress-blocked
// deployment, or an outage of the range API, checked nothing at all. The
// list is `common_passwords.txt` beside this module: SecLists'
// `Passwords/Common-Credentials/10k-most-common.txt` (MIT, Daniel
// Miessler; `REUSE.toml` and `LICENSE.md` record it), the ten thousand
// passwords most often seen, copied byte for byte. It is read once per
// process, on first use, into a set that is never written again — each
// worker thread holds its own copy and nothing is shared. A password is
// matched IN LOWER CASE: the list is mostly lower case, and `Dragon` or
// `PASSWORD` is guessed in the same first thousand tries as `dragon` or
// `password`. A listed password is refused with the breach refusal
// (STS-AUTHN-0222) — it IS on a list people guess from, which is the
// whole of that refusal's meaning — and is never asked about: the API
// would only say the same. `listed()` is also read by
// `credentials.preparePassword()` directly, so a door that did not screen
// still refuses one.
//
// **AND THE COMMON LONG ONES** (#3635, 2026-12-29): `common_passwords_long.txt`,
// the 10,000 best-placed passwords of 12 characters or more, product mode's
// minimum, in SecLists' `Pwdb_top-1000000.txt` and
// `xato-net-10-million-passwords-1000000.txt` (MIT, the same commit), each
// taken at the better of its two places. The ten thousand most common of any
// length are nearly all shorter than the policy accepts, so with the API out
// of reach they alone screened very little. Printable ASCII, lower-cased,
// without the first list's, and without what reads as an address, a site or
// a digest. The two are one set here.
//
// **AN UNANSWERED API SETS THE PASSWORD UNLESS THE OPERATOR SAYS
// OTHERWISE** (#3040): `risk.breachCheckFailClosed`, off by default in
// every mode, refuses a password the range API could not be asked about
// (STS-AUTHN-0646), saying to try again. The verdict an unanswered screen
// leaves is `unanswered`, so `preparePassword()` can tell it from a door
// that never screened (STS-AUTHN-0223), which is a defect in that door
// and not an outage.
// ===========================================================================

import fs = require('fs');
import path = require('path');
import bunyan = require('bunyan');
import config = require('./config');
import stsCrypto = require('./crypto');
import errorCodes = require('./error_codes');
import cacheRegistry = require('./cache_registry');
import InstanceSlot = require('./instance_slot');

const log = bunyan.createLogger({ name: 'sts-breached-passwords' });
config.registerLogger(log);

type Json = any;

// How long a password's verdict stands for `preparePassword()` to read: the
// time between a door screening it and the same request setting it.
import CommonProperties = require('./properties');
const VERDICT_MS = CommonProperties.VERDICT_MS;
// The most verdicts one process holds; the oldest go first.
const MAX_VERDICTS = CommonProperties.MAX_VERDICTS;
const COMMON_PASSWORDS_FILE = CommonProperties.COMMON_PASSWORDS_FILE;
const LONG_PASSWORDS_FILE = CommonProperties.LONG_PASSWORDS_FILE;

// prefix -> { at, counts: Map<suffix, count> }
const ranges = new Map<string, Json>();
// full digest -> { at, breached, count, listed?, unanswered? }
const verdicts = new Map<string, Json>();

const rangesCount = cacheRegistry.register({
  name: 'passwords.breach-ranges',
  title: 'Breached-password ranges',
  description: 'Pwned Passwords range answers, by the five-character SHA-1 ' +
    'prefix asked for (#62 P6): which password digests under it are known ' +
    'to be breached, and how often.',
  owner: 'common/breached_passwords.ts',
  scope: 'process', kind: 'cache', persisted: false,
  hitMeaning: 'a prefix already asked, so no request was made',
  settings: ['risk.breachCacheMinutes', 'risk.breachCacheSize'],
  maxEntries: function (): number {
    return Number(config.value('risk.breachCacheSize'));
  },
  bound: 'Enforced: risk.breachCacheSize prefixes; full, the oldest ' +
    'is dropped and asked again when next needed.',
  lifetime: function (): string {
    return 'risk.breachCacheMinutes after it was fetched.';
  },
  eject: cacheRegistry.mapEjector(ranges,
    function (row: Json, key: unknown, now: number): boolean {
      return !row || now - Number(row.at) >
        Number(config.value('risk.breachCacheMinutes')) * 60000;
    }),
  entries: function (): unknown[] {
    const ttl = Number(config.value('risk.breachCacheMinutes')) * 60000;
    const out: Json[] = [];
    ranges.forEach(function (row: Json, key: string): void {
      out.push({ key: key, validUntil: Number(row.at) + ttl,
                 basis: row.counts.size + ' suffix(es)' });
    });
    return out;
  }
});

const verdictsCount = cacheRegistry.register({
  name: 'passwords.breach-verdicts',
  title: 'Breached-password verdicts',
  description: 'Whether a password a door just screened is breached, for the ' +
    'synchronous password rules to read in the same request (#62 P6). Keyed ' +
    'by a digest of the password, never the password.',
  owner: 'common/breached_passwords.ts',
  scope: 'process', kind: 'cache', persisted: false,
  hitMeaning: 'a verdict found for a password being set',
  settings: [],
  maxEntries: function (): number {
    return MAX_VERDICTS;
  },
  bound: 'Enforced: ' + MAX_VERDICTS + ' verdicts; full, the oldest is ' +
    'dropped.',
  lifetime: function (): string {
    return 'five minutes after the password was screened.';
  },
  eject: cacheRegistry.mapEjector(verdicts,
    function (row: Json, key: unknown, now: number): boolean {
      return !row || now - Number(row.at) > VERDICT_MS;
    }),
  entries: function (): unknown[] {
    const out: Json[] = [];
    verdicts.forEach(function (row: Json, key: string): void {
      out.push({ key: cacheRegistry.digestKey(key),
                 validUntil: Number(row.at) + VERDICT_MS,
                 basis: row.breached ? 'breached'
                   : (row.unanswered ? 'unanswered' : 'not found') });
    });
    return out;
  }
});

// What this process has screened, for Monitoring → Risk Scoring (#62): per
// process and since it started, like every count on that page that is not a
// row in the store.
const tally = { since: Date.now(), screened: 0, breached: 0, unanswered: 0,
                fromCache: 0 };

interface BreachedPasswordsDeps {
  log: { debug(m: string): void; info(m: string): void; warn(m: string): void };
  config: { value(key: string): any };
  now(): number;
  mode(): Json;
  // The outbound request: `federation_http.ts`'s `fetchPublished()`.
  fetch(url: string, opts: Json): Promise<Json>;
  // The bundled list's text (#3040), one password a line.
  readCommonPasswords(): string;
}

/**
 * Screens passwords against Have I Been Pwned's Pwned Passwords by k-anonymity,
 * in product mode.
 *
 * Only the first five hex characters of the password's SHA-1 leave the process;
 * the verdict is remembered for the synchronous `credentials.preparePassword()`
 * to read.
 */
class BreachedPasswords {
  // The bundled list, lower-cased, read on first use and never written
  // again (#3040).
  private common: Set<string> | null = null;

  /**
   * Builds the screener.
   *
   * @param deps - the logger, settings, a clock, the mode module and the
   *   outbound fetch
   */
  constructor(private readonly deps: BreachedPasswordsDeps) {
    deps.log.debug("Entering BreachedPasswords.constructor().");
    deps.log.debug("Leaving BreachedPasswords.constructor().");
  }

  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the module's logger, settings, `Date.now`, `mode.js` (lazily) and
   *   `federation_http.fetchPublished()`
   */
  static defaultDeps(): BreachedPasswordsDeps {
    log.debug("Entering BreachedPasswords.defaultDeps().");
    log.debug("Leaving BreachedPasswords.defaultDeps().");
    return {
      log: log, config: config,
      now: function (): number {
        return Date.now();
      },
      mode: function (): Json {
        return require('./mode');
      },
      fetch: function (url: string, opts: Json): Promise<Json> {
        return require('../federation/federation_http').fetchPublished(url,
                                                                       opts);
      },
      readCommonPasswords: function (): string {
        return [COMMON_PASSWORDS_FILE, LONG_PASSWORDS_FILE]
          .map(function (file: string): string {
            return fs.readFileSync(path.join(__dirname, file), 'utf8');
          }).join('\n');
      }
    };
  }

  // -------------------------------------------------------------------------
  // IS IT ON THE BUNDLED LIST? (#3040) Synchronous, so the password rules
  // can ask it too. The list is read the first time it is asked for; a list
  // that cannot be read is logged (STS-AUTHN-0647) and is empty for the life
  // of the process — the range API still screens, and asking the disk again
  // on every password would only repeat the same line.
  // -------------------------------------------------------------------------
  /**
   * Says whether a password is on the bundled list of the most common
   * passwords, compared in lower case.
   *
   * @param password - the prospective password
   * @returns true when it is listed
   */
  listed(password: string): boolean {
    const { log, readCommonPasswords } = this.deps;
    log.debug("Entering BreachedPasswords.listed().");
    if (!this.common) {
      const words = new Set<string>();
      try {
        String(readCommonPasswords()).split(/\r?\n/)
          .forEach(function (line: string): void {
            if (line) {
              words.add(line.toLowerCase());
            }
          });
      } catch (e) {
        log.debug("Caught in BreachedPasswords.listed(): " +
                  ((e && e.message) || e));
        log.warn(errorCodes.tag('STS-AUTHN-0647') + 'breached passwords: ' +
                 'the bundled lists of common passwords (' +
                 COMMON_PASSWORDS_FILE + ', ' + LONG_PASSWORDS_FILE +
                 ') could not be read (' +
                 String((e && e.message) || e) + '); only the range API ' +
                 'screens passwords in this process.');
      }
      this.common = words;
    }
    const found = !!password && this.common.has(password.toLowerCase());
    log.debug("Leaving BreachedPasswords.listed().");
    return found;
  }

  // The counts above, and whether screening is on.
  /**
   * Returns what this process has screened since it started, for Monitoring >
   * Risk Scoring.
   *
   * @returns whether screening is on, and the counts screened, breached,
   *   unanswered and answered from cache
   */
  metrics(): Json {
    const { log } = this.deps;
    log.debug("Entering BreachedPasswords.metrics().");
    log.debug("Leaving BreachedPasswords.metrics().");
    return Object.assign({ enabled: this.enabled() }, tally);
  }

  // Whether a password is screened at all: the setting, in product mode.
  /**
   * Says whether passwords are screened: `risk.breachCheck` is `on` and the
   * mode verifies credentials.
   *
   * @returns true when screening is on
   */
  enabled(): boolean {
    const { log, config, mode } = this.deps;
    log.debug("Entering BreachedPasswords.enabled().");
    let enforced = false;
    try {
      enforced = !!mode().verifiesCredentials();
    } catch (e) {
      log.debug("Caught in BreachedPasswords.enabled(): " +
                ((e && e.message) || e));
      // No mode module: development's answer, which screens nothing.
      enforced = false;
    }
    log.debug("Leaving BreachedPasswords.enabled().");
    return enforced && config.value('risk.breachCheck') === 'on';
  }

  // -------------------------------------------------------------------------
  // SCREEN ONE PASSWORD. Answers `{ checked, breached, count, why }` and
  // remembers the verdict for `verdictOf()`. Never rejects: an API that
  // cannot answer is `checked: false`, logged, and decides nothing.
  // -------------------------------------------------------------------------
  /**
   * Screens one password and remembers the verdict for `verdictOf()`.
   *
   * Never rejects. A password on the bundled list (#3040) is breached
   * without asking. A range API that does not answer yields `checked:
   * false` and `unanswered: true`, logged under STS-AUTHN-0224; the
   * password is set unscreened unless `risk.breachCheckFailClosed` is on.
   *
   * @param password - the prospective password
   * @returns a promise of `checked`, `breached`, the breach count and `why`
   *   when not checked
   */
  async screen(password: string): Promise<Json> {
    const { log, config, now, fetch } = this.deps;
    log.debug("Entering BreachedPasswords.screen().");
    if (!password || !this.enabled()) {
      log.debug("Leaving BreachedPasswords.screen(). Not screened.");
      return { checked: false, breached: false, count: 0,
               why: 'breached-password screening is off' };
    }
    const digest = stsCrypto.pwnedPasswordDigest(password);
    if (this.listed(password)) {
      this.remember(digest, { at: now(), breached: true, count: 0,
                              listed: true });
      tally.screened++;
      tally.breached++;
      log.debug("Leaving BreachedPasswords.screen(). On the bundled list.");
      return { checked: true, breached: true, count: 0, listed: true,
               why: '' };
    }
    const prefix = digest.slice(0, 5);
    const suffix = digest.slice(5);
    const ttl = Number(config.value('risk.breachCacheMinutes')) * 60000;
    let range = ranges.get(prefix);
    if (range && now() - Number(range.at) <= ttl) {
      rangesCount.hit();
      tally.fromCache++;
    } else {
      rangesCount.miss();
      const base = String(config.value('risk.breachApiUrl') || '');
      let answer: Json = null;
      try {
        // `ownDownload` (#2619): this setting admits its own host for this
        // request, whether or not `security.outboundAllowedHosts` names it;
        // every other rule of `fetchPublished()` still applies.
        answer = await fetch(base + prefix, { accept: 'text/plain',
          timeoutMs: Number(config.value('risk.breachTimeoutMs')),
          ownDownload: 'risk.breachApiUrl' });
      } catch (e) {
        log.debug("Caught in BreachedPasswords.screen(): " +
                  ((e && e.message) || e));
        answer = { ok: false, why: String((e && e.message) || e) };
      }
      if (!answer || !answer.ok) {
        const closed = config.value('risk.breachCheckFailClosed') === true;
        log.warn(errorCodes.tag('STS-AUTHN-0224') + 'breached passwords: ' +
                 'the range API at ' + base + ' did not answer (' +
                 String((answer && answer.why) || 'no answer') + '); the ' +
                 'password ' + (closed ? 'is refused ' +
                 '(risk.breachCheckFailClosed).' : 'is set unscreened.'));
        tally.unanswered++;
        // Remembered, so `preparePassword()` tells an outage from a door
        // that never screened, and applies the operator's choice.
        this.remember(digest, { at: now(), breached: false, count: 0,
                                unanswered: true });
        log.debug("Leaving BreachedPasswords.screen(). No answer.");
        return { checked: false, breached: false, count: 0,
                 unanswered: true,
                 why: 'the breached-password service did not answer' };
      }
      const counts = new Map<string, number>();
      String(answer.body || '').split(/\r?\n/).forEach(function (line) {
        const at = line.indexOf(':');
        if (at > 0) {
          counts.set(line.slice(0, at).trim().toUpperCase(),
                     Number(line.slice(at + 1)) || 0);
        }
      });
      range = { at: now(), counts: counts };
      ranges.delete(prefix);
      cacheRegistry.makeRoom(ranges,
        Number(config.value('risk.breachCacheSize')),
        { name: 'passwords.breach-ranges', counter: rangesCount });
      ranges.set(prefix, range);
    }
    // A padded answer (the API's Add-Padding) lists decoys with a count of
    // zero; a zero is not a breach.
    const count = Number(range.counts.get(suffix) || 0);
    const verdict = { at: now(), breached: count > 0, count: count };
    this.remember(digest, verdict);
    tally.screened++;
    tally.breached += verdict.breached ? 1 : 0;
    log.debug("Leaving BreachedPasswords.screen(). " +
              (verdict.breached ? 'Breached.' : 'Not found.'));
    return { checked: true, breached: verdict.breached, count: count,
             why: '' };
  }

  // One verdict for `verdictOf()`, replacing any earlier one for the same
  // password, within the bound. The map is this process's alone and is
  // read and written on its one thread.
  /**
   * Records a verdict for a password's digest.
   *
   * @param digest - the password's SHA-1, as `pwnedPasswordDigest()` gives it
   * @param verdict - what was decided, and when
   */
  private remember(digest: string, verdict: Json): void {
    const { log } = this.deps;
    log.debug("Entering BreachedPasswords.remember().");
    verdicts.delete(digest);
    cacheRegistry.makeRoom(verdicts, MAX_VERDICTS,
      { name: 'passwords.breach-verdicts', counter: verdictsCount });
    verdicts.set(digest, verdict);
    log.debug("Leaving BreachedPasswords.remember().");
  }

  // Every password a request carries, screened in turn — for a door whose
  // synchronous action takes a body (the console and the management API).
  // Anything that is not a non-empty string is not a password. Never rejects.
  /**
   * Screens every non-empty string in a list in turn, for a door whose
   * synchronous action takes a whole body.
   *
   * @param values - the candidate passwords
   * @returns a promise that settles when all are screened; never rejects
   */
  async screenAll(values: unknown[]): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering BreachedPasswords.screenAll().");
    for (const one of values || []) {
      if (typeof one === 'string' && one) {
        await this.screen(one);
      }
    }
    log.debug("Leaving BreachedPasswords.screenAll().");
  }

  // The verdict a door's `screen()` left for this password, or null — read
  // synchronously by `credentials.preparePassword()`. A hot path's helper:
  // one map read, and no Entering/Leaving pair would add anything.
  /**
   * Returns the verdict a door's `screen()` left for a password, if it is still
   * fresh.
   *
   * @param password - the password being set
   * @returns the verdict (`breached`, `count`, `at`, and `listed` or
   *   `unanswered` when either holds), or null
   */
  verdictOf(password: string): Json | null {
    const { now } = this.deps;
    const row = verdicts.get(stsCrypto.pwnedPasswordDigest(password));
    if (!row || now() - Number(row.at) > VERDICT_MS) {
      verdictsCount.miss();
      return null;
    }
    verdictsCount.hit();
    return row;
  }
}

const slot = new InstanceSlot<BreachedPasswords>(
  'common/breached_passwords',
  () => new BreachedPasswords(BreachedPasswords.defaultDeps()),
  null,
  log);

slot.buildNowUnlessDeferred();

/**
 * Breached-password screening (NIST SP 800-63B section 3.1.1.2) against Pwned
 * Passwords, asked by k-anonymity and never held.
 *
 * Product mode only. The exports forward to the instance the composition root
 * installs.
 *
 * @namespace
 */
export = {
  BreachedPasswords: BreachedPasswords,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: BreachedPasswords): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  enabled: slot.forward('enabled'),
  screen: slot.forward('screen'),
  screenAll: slot.forward('screenAll'),
  listed: slot.forward('listed'),
  verdictOf: slot.forward('verdictOf'),
  metrics: slot.forward('metrics'),
  // For the tests: forget every range and verdict.
  /**
   * Forgets every cached range and verdict; for the tests.
   */
  forget: function (): void {
    log.debug("Entering forget().");
    ranges.clear();
    verdicts.clear();
    log.debug("Leaving forget().");
  }
};
