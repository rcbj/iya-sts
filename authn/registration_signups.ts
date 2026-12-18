// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_signups.ts
//
// ===========================================================================
// THE PENDING SIGN-UPS OF EMAIL-FIRST NATIVE REGISTRATION (#1395, rcbj's
// decision on PR #2754's sixth round).
//
// Step 1 of a native registration names an address and nothing else. A
// free address is mailed a single-use link, and THIS is the record of it:
// not a directory entry, and nothing a listing, an export, SCIM or a count
// of people sees. Step 2 opens the link, and only then is a username chosen
// and a person created (authn/registration.ts).
//
// WHAT A RECORD HOLDS, AND NOTHING ELSE: the link token's digest as its key
// (`crypto.credentialDigest()`, never the token: rcbj's standing rule that a
// one-time value is kept as a hash), the address, the realm, the expiry and
// how many step-2 submits have failed. The token itself exists in the mail
// and in the browser that opens it.
//
// PER REALM AND CELL TIER. The store is a `realms.map()` with `persist`, so
// it is per realm at its declaration (root CLAUDE.md, *Trust realms*), and
// `registration.signups` is a CELL-minted handle in persistence/tiers.js: a
// record names somebody's address. The token is stamped with the cell that
// minted it (`cellLocator.stamp()`), and step 2 is relayed there.
//
// EXPIRY, BOTH HALVES (root CLAUDE.md, *Anything periodic is a scheduler
// job*): the expiry is checked at every read, and the clean-up is the
// scheduler's — the minted-expiry purge for the persisted rows (the
// `expiresAt` field) and the cache registry's per-process ejection job for
// this process's map. Nothing here starts a timer.
//
// THE LIMITS ARE A ONE-HOUR ROLLING WINDOW (rcbj on PR #2754, 2026-12-17:
// "yes, turn it into a rolling window"). A realm admits at most
// `selfService.maxSignupsPerHour` step-1 attempts in any sixty minutes, and
// one client address at most `selfService.maxSignupsPerHourPerClient` of
// them (round seven: 500 junk addresses from one client filled the realm).
// Past either a step 1 is refused before any address is looked at
// (STS-SREG-0036, STS-SREG-0039), so the refusal says nothing about the
// address; nothing is evicted to make room, because evicting would let one
// client cancel everybody else's links.
//
// Until then the limits counted the LIVE records, each living as long as
// its link (`mail.verificationTtlMinutes`, a day by default), which was two
// things at once: a client was shut out for a day, and a record that went
// early (a link spent, a mail not queued, the fourth link to one address)
// gave its place back, so more than the limit could be made in an hour.
// The window counts ATTEMPTS, and an attempt counts for exactly an hour
// whatever becomes of its record.
//
// HOW THE WINDOW IS COUNTED, ACROSS NODES. A limit of N is N PERMITS, each
// a claim (`cluster/cluster_claims.js`, scope `registration.signup-window`)
// on the value "limit, permit number" with a lifetime of one hour. An
// attempt is admitted when it takes a free permit, and a permit is free
// exactly when the attempt that last took it is an hour old. So at most N
// attempts hold a permit in any hour: that is the rolling window, with no
// boundary at which a fixed window would admit N more. The claim is one
// atomic insert on a database store, so two nodes at the edge cannot both
// take the last permit; on any other store it is this process's map, which
// is the whole service. What is stored is the claim layer's keyed digest
// of the value — the client's part of it already a MAC — never an address.
// The rows go with the claims' own scheduler sweep (`cluster.claims-purge`);
// nothing here starts a timer. A permit is looked for from where this
// process last found one, and a limit found full is not asked again until
// its first permit comes free (`windowHints`, both only hints: what decides
// is the claim).
//
// The client's address is a keyed MAC (the `registration-client` cluster
// secret, over the realm and the address), on the record and in the permit,
// never the address itself and never an unsalted digest, which over IPv4 is
// a lookup table. A rotation of that secret starts a client's count again
// (the permits are named by the current key); a rotation is an operator's
// act, rarer than an hour.
//
// EVERY STEP 1 TAKES ITS PERMITS AND A SLOT BEFORE THE ANSWER (round
// eight), whatever the address, so the limits count held and free addresses
// alike: round seven counted only the links free addresses minted, so nine
// junk addresses, a candidate and one more told a held candidate (202) from
// a free one (429) by where the limit began. The slot is a record with no
// address; a free address's slot is given the address (`assign()`) and
// becomes its link, and a held address's, or one whose mail was not queued,
// stays a slot until it expires. A slot is never a link: `open()` refuses a
// record with no address. The store holds at most the realm's hourly limit
// for every hour a link lives (`storeBound()`), the cache registry's bound.
//
// A LIVE LINK IS NEVER KILLED BY A MAIL THAT WAS NOT SENT (round seven).
// One address holds up to `REGISTRATION_SIGNUP_LINKS_PER_ADDRESS` live
// records. A new one is kept only once its mail is QUEUED (`queued()`),
// and only then is the oldest past that number dropped; a mail refused
// (the per-recipient ceiling, a transport down) drops the NEW record
// (`unsent()`) and every link already mailed still works. Until round
// seven a step 1 replaced the address's record before the mail was asked
// for, so six step-1 posts in an hour — past `mail.ratePerCategory` —
// left the address with no working link at all.
//
// THE MAIL'S BODY GOES WITH THE LINK (round seven, rcbj's rule that a
// one-time value is not kept): the outbox row of a sign-up mail holds the
// rendered link while it waits or is captured. When the record is spent,
// dropped or expires, `Mail.withdrawBody()` clears that row's body (and a
// message still waiting is not sent); a sign-up mail that dies keeps no
// body (`Mail.finish()`).
//
// SPENT ONCE, ACROSS NODES. `open()` holds the link under a claim
// (`registration.signup-attempt`) for the length of one submit, so two
// submits of one link — on one node or two — cannot both run; the second
// is told another submit holds it (STS-SREG-0037). A submit that succeeds
// marks the link spent (`registration.signup-spent`, until past its expiry)
// and deletes the record; one that fails gives the hold back and counts the
// failure, and the link can be tried again until it expires or has failed
// `REGISTRATION_SIGNUP_ATTEMPTS` times. Claims are keyed by the digest.
//
// A LIBRARY: it registers no route. authn/registration.ts is the door.
// ===========================================================================

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');
import config = require('../common/config');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import cellLocator = require('../common/cell_locator');
import CommonProperties = require('../common/properties');
import clusterSecrets = require('../cluster/cluster_secrets');
// An attempt's count survives its operation's rollback (#1590 P8).
import writeScope = require('../persistence/write_scope');

const { log } = helpers;

type Json = any;

const ATTEMPT_SCOPE = 'registration.signup-attempt';
const SPENT_SCOPE = 'registration.signup-spent';
const ATTEMPT_MS = CommonProperties.REGISTRATION_SIGNUP_ATTEMPT_MS;
const MAX_ATTEMPTS = CommonProperties.REGISTRATION_SIGNUP_ATTEMPTS;
const SPENT_SLACK_MS = CommonProperties.REGISTRATION_SIGNUP_SPENT_SLACK_MS;
const LINKS_PER_ADDRESS =
  CommonProperties.REGISTRATION_SIGNUP_LINKS_PER_ADDRESS;
// The rolling window's scope and length (see THE LIMITS, above).
const WINDOW_SCOPE = 'registration.signup-window';
const WINDOW_MS = CommonProperties.REGISTRATION_SIGNUP_WINDOW_MS;
// The cluster secret a client's address is MACed under, and the label
// that keeps the MAC to this one use.
const CLIENT_SECRET = 'registration-client';
const CLIENT_LABEL = 'sts-registration-client-v1';

/**
 * Clears the outbox body of the mail that carried a record's link. Never
 * throws: a body not cleared is cleared by the outbox's own retention.
 *
 * @param row - the sign-up record
 * @returns nothing
 */
function withdrawMail(row: Json): void {
  log.debug("Entering withdrawMail().");
  if (!row || !row.messageId) {
    log.debug("Leaving withdrawMail(). No message.");
    return;
  }
  try {
    require('../common/mail').withdrawBody(String(row.messageId),
      String(row.realm || ''));
  } catch (e) {
    log.debug("Caught in withdrawMail(): " + ((e && e.message) || e));
  }
  log.debug("Leaving withdrawMail().");
}

/**
 * Deletes one record, and the body of the mail that carried it.
 *
 * @param digest - the record's key
 * @returns nothing
 */
function drop(digest: string): void {
  log.debug("Entering drop().");
  const row = signups.get(digest);
  signups.delete(digest);
  withdrawMail(row);
  log.debug("Leaving drop().");
}

const signups = realms.map({ persist: 'registration.signups',
                             tombstone: true,
                             // The record's `expiresAt`, in ms.
                             expiresAt: realms.expiryField('expiresAt', 1) });

// THE WINDOW'S HINTS, per realm: for each limit, the permit to try first
// (`next`) and until when it was last found full (`fullUntil`), with the
// limit they were found under. Only hints — a stale one costs claims,
// never a wrong answer, because the claim decides — and BOUNDED at the
// insert: past `HINTS_MAX` rows the oldest goes, which costs that limit a
// longer search and nothing else. Without them a client's k-th attempt in
// an hour searched k permits, and a realm found full searched all of its
// permits on every refusal.
const windowHints = realms.map();
const HINTS_MAX = CommonProperties.REGISTRATION_SIGNUP_WINDOW_HINTS;

/**
 * Records a limit's hint, dropping the oldest past `HINTS_MAX`.
 *
 * @param limit - the limit's name
 * @param hint - `{ next, fullUntil, max }`
 * @returns nothing
 */
function rememberHint(limit: string, hint: Json): void {
  log.debug("Entering rememberHint().");
  windowHints.delete(limit);
  while (windowHints.size >= HINTS_MAX) {
    const oldest = windowHints.keys().next();
    if (oldest.done) {
      break;
    }
    windowHints.delete(oldest.value);
  }
  windowHints.set(limit, hint);
  log.debug("Leaving rememberHint().");
}

/**
 * How many records the ambient realm's store may hold: the hourly limit
 * for every hour a link lives, which the window already enforces.
 *
 * @returns the bound
 */
function storeBound(): number {
  log.debug("Entering storeBound().");
  const perHour = Number(config.value('selfService.maxSignupsPerHour'));
  const minutes = Number(config.value('mail.verificationTtlMinutes'));
  const hours = Math.max(1, Math.ceil((minutes > 0 ? minutes : 1) / 60));
  log.debug("Leaving storeBound().");
  return Math.max(1, perHour) * hours;
}

const signupsCount = cacheRegistry.register({
  name: 'registration.signups',
  title: 'Pending self-registration sign-ups',
  description: 'The links step 1 of a native self-registration mailed to ' +
    'an address nobody holds, each kept as its token\'s digest, the ' +
    'address and an expiry until step 2 creates the account.',
  owner: 'authn/registration_signups.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a sign-up link this realm mailed, so step 2 may go on',
  settings: ['selfService.maxSignupsPerHour', 'mail.verificationTtlMinutes'],
  maxEntries: function (): number {
    return storeBound();
  },
  bound: 'Enforced: selfService.maxSignupsPerHour per realm and ' +
    'selfService.maxSignupsPerHourPerClient per client in any hour, so ' +
    'the hourly limit for every hour a link lives; refused at the insert ' +
    'past that; three per address.',
  lifetime: function (): string {
    return 'mail.verificationTtlMinutes (' +
      Number(config.value('mail.verificationTtlMinutes')) + ' min), or ' +
      'until step 2 creates the account.';
  },
  eject: cacheRegistry.realmMapEjector(realms, signups,
    function (row: Json, key: unknown, now: number): boolean {
      void key;
      const gone = !row || Number(row.expiresAt) <= now;
      if (gone) {
        // The link is dead; so is the body of the mail that carried it.
        withdrawMail(row);
      }
      return gone;
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, signups,
      function (row: Json, key: unknown): object {
        return { key: cacheRegistry.digestKey(key),
                 validUntil: row ? Number(row.expiresAt) : null };
      });
  }
});

/**
 * What step 2 holds while it runs: the record, its digest and the claim.
 */
interface Opened {
  ok: boolean;
  digest?: string;
  row?: Json;
  hold?: Json;
  reason?: string;
  code?: string;
}

/**
 * The pending sign-ups of email-first native registration.
 */
class RegistrationSignups {
  /**
   * The dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): Json {
    log.debug("Entering RegistrationSignups.defaultDeps().");
    log.debug("Leaving RegistrationSignups.defaultDeps().");
    return {
      log: log,
      config: config,
      realms: realms,
      now: function (): number {
        return Date.now();
      },
      claims: function (): Json {
        return require('../cluster/cluster_claims');
      },
      persistence: function (): Json {
        return require('../persistence/persistence');
      }
    };
  }

  /**
   * @param deps - log, config, realms, the clock, the claim registry and
   *   the persistence store (the last two as functions, required late)
   */
  constructor(private readonly deps: Json) {
    log.debug("Entering RegistrationSignups.constructor().");
    log.debug("Leaving RegistrationSignups.constructor().");
  }

  /**
   * A link's lifetime: the one a verification link has.
   *
   * @returns milliseconds, at least a minute
   */
  lifetimeMs(): number {
    log.debug("Entering RegistrationSignups.lifetimeMs().");
    const minutes = Number(this.deps.config.value(
      'mail.verificationTtlMinutes'));
    log.debug("Leaving RegistrationSignups.lifetimeMs().");
    return Math.max(1, minutes > 0 ? minutes : 1) * 60000;
  }

  /**
   * How many unexpired records the ambient realm holds.
   *
   * @returns the count
   */
  count(): number {
    log.debug("Entering RegistrationSignups.count().");
    const now = this.deps.now();
    let n = 0;
    signups.forEach(function (row: Json) {
      if (row && Number(row.expiresAt) > now) {
        n += 1;
      }
    });
    log.debug("Leaving RegistrationSignups.count(). " + n);
    return n;
  }

  /**
   * Whether one more record fits in the store: the backstop behind the
   * window, reached only when the limit was lowered while links live.
   *
   * @returns whether a record may be added
   */
  hasRoom(): boolean {
    log.debug("Entering RegistrationSignups.hasRoom().");
    const room = this.count() < storeBound();
    log.debug("Leaving RegistrationSignups.hasRoom(). " + room);
    return room;
  }

  /**
   * What a client's address is kept as: a MAC under the
   * `registration-client` cluster secret, over the realm and the address
   * (round eight's review). An unsalted digest of an IPv4 address is
   * reversed by trying all 2^32 of them; a keyed MAC is not, without the
   * key, and it is the same on every node.
   *
   * @param client - the client's address, as the request saw it
   * @param key - the key to MAC with; the secret's current value by default
   * @returns the MAC, or empty for no address
   */
  static clientKey(client: string, key?: Buffer): string {
    log.debug("Entering RegistrationSignups.clientKey().");
    const value = String(client || '').trim().toLowerCase();
    if (!value) {
      log.debug("Leaving RegistrationSignups.clientKey(). No address.");
      return '';
    }
    const mac = stsCrypto.hmac('sha256',
      key || clusterSecrets.get(CLIENT_SECRET),
      CLIENT_LABEL + '\n' + String(realms.currentId() || '') + '\n' + value,
      'base64url');
    log.debug("Leaving RegistrationSignups.clientKey().");
    return String(mac).slice(0, 22);
  }

  /**
   * Admits one step 1 under both limits, or refuses it. The realm's
   * permit is taken first and given back when the client's limit refuses,
   * so one client at its limit spends nothing of everybody else's hour.
   * Asked before the address is looked at, the same for every address.
   *
   * @param client - the client's address
   * @returns `{ ok: true }`, or `{ ok: false, code }` — STS-SREG-0036 for
   *   the realm (or a store that could not be asked: fail closed),
   *   STS-SREG-0039 for the client
   */
  async admit(client: string): Promise<Json> {
    log.debug("Entering RegistrationSignups.admit().");
    const realmMax = Number(this.deps.config.value(
      'selfService.maxSignupsPerHour'));
    const realmPermit = await this.permit('realm', realmMax);
    if (!realmPermit.ok) {
      log.debug("Leaving RegistrationSignups.admit(). Realm.");
      return { ok: false, code: 'STS-SREG-0036' };
    }
    const mac = RegistrationSignups.clientKey(String(client || ''));
    const clientMax = Number(this.deps.config.value(
      'selfService.maxSignupsPerHourPerClient'));
    const clientPermit = mac
      ? await this.permit('client\n' + mac, clientMax)
      : { ok: true };
    if (!clientPermit.ok) {
      await this.release(realmPermit.handle);
      log.debug("Leaving RegistrationSignups.admit(). Client.");
      return { ok: false,
               code: clientPermit.reason === 'store' ? 'STS-SREG-0036'
                 : 'STS-SREG-0039' };
    }
    log.debug("Leaving RegistrationSignups.admit().");
    return { ok: true };
  }

  /**
   * Takes one of a limit's permits for an hour, or finds none free. The
   * search starts at the permit after the one this process last took, and
   * a limit found full is not searched again until its first permit comes
   * free; a claim refused as held carries when it does.
   *
   * @param limit - the limit's name: `realm`, or `client` and the MAC
   * @param max - the limit; 0 or less for none
   * @returns `{ ok: true, handle }`, or `{ ok: false, reason: 'full' |
   *   'store' }`
   */
  private async permit(limit: string, max: number): Promise<Json> {
    log.debug("Entering RegistrationSignups.permit().");
    if (!(max > 0)) {
      log.debug("Leaving RegistrationSignups.permit(). No limit.");
      return { ok: true, handle: null };
    }
    const now = this.deps.now();
    const hint = Object.assign({ next: 0, fullUntil: 0, max: max },
      windowHints.get(limit));
    // A limit changed since the window was found full is asked again: a
    // raised limit has room the remembered answer does not know of.
    if (hint.max === max && hint.fullUntil > now) {
      log.debug("Leaving RegistrationSignups.permit(). Full, remembered.");
      return { ok: false, reason: 'full' };
    }
    const claims = this.deps.claims();
    let earliest = 0;
    for (let i = 0; i < max; i++) {
      const n = (Math.floor(Number(hint.next) || 0) + i) % max;
      const got = await claims.claim({ scope: WINDOW_SCOPE,
        value: limit + '\n' + n, ttlMs: WINDOW_MS });
      if (got && got.ok) {
        rememberHint(limit, { next: (n + 1) % max, fullUntil: 0, max: max });
        log.debug("Leaving RegistrationSignups.permit(). Permit " + n + ".");
        return { ok: true, handle: got.handle };
      }
      if (!got || got.reason !== 'used') {
        log.debug("Leaving RegistrationSignups.permit(). Store.");
        return { ok: false, reason: 'store' };
      }
      const until = Number(got.existing && got.existing.expiresAt) || 0;
      if (until > 0 && (!earliest || until < earliest)) {
        earliest = until;
      }
    }
    // Until the first permit comes free; a store that did not say when is
    // asked again in a minute.
    rememberHint(limit, { next: hint.next,
                          fullUntil: earliest || now + 60000, max: max });
    log.debug("Leaving RegistrationSignups.permit(). Full.");
    return { ok: false, reason: 'full' };
  }

  /**
   * Draws a token and stores its digest for one address. Nothing older is
   * touched here: the caller says `queued()` once the mail is queued (and
   * the oldest past `LINKS_PER_ADDRESS` is dropped then) or `unsent()`
   * (and this record goes). The token is answered once, here, for the
   * mail; it is not kept.
   *
   * @param address - the address, as the person typed it
   * @param client - the client's address, kept as a digest
   * @returns `{ ok: true, token, digest, expiresMinutes }`, or
   *   `{ ok: false }` when the realm is at its cap
   */
  mint(address: string, client?: string): Json {
    log.debug("Entering RegistrationSignups.mint().");
    // An empty address is a SLOT (round eight): every step 1 takes one,
    // held address or free, so the caps count the same whatever the
    // address. A slot for a free address is given it by `assign()`; any
    // other stays a slot, a link nobody holds, until it expires.
    const mail = String(address || '').trim();
    if (!this.hasRoom()) {
      signupsCount.refused();
      log.debug("Leaving RegistrationSignups.mint(). Full.");
      return { ok: false };
    }
    const token = cellLocator.stamp(stsCrypto.randomBytes(32)
      .toString('base64url'));
    const digest = stsCrypto.credentialDigest(token);
    const ttl = this.lifetimeMs();
    const now = this.deps.now();
    signups.set(digest, {
      mail: mail,
      realm: String(this.deps.realms.currentId() || ''),
      client: RegistrationSignups.clientKey(String(client || '')),
      mintedAt: now,
      expiresAt: now + ttl,
      attempts: 0
    });
    log.debug("Leaving RegistrationSignups.mint().");
    return { ok: true, token: token, digest: digest,
             expiresMinutes: Math.round(ttl / 60000) };
  }

  /**
   * Gives a slot taken by `mint('')` its address: the link is now the
   * address's, and its mail may be sent.
   *
   * @param digest - the slot's key
   * @param address - the address, as typed
   * @returns whether the slot was still there
   */
  assign(digest: string, address: string): boolean {
    log.debug("Entering RegistrationSignups.assign().");
    const row = signups.get(digest);
    if (!row) {
      log.debug("Leaving RegistrationSignups.assign(). Gone.");
      return false;
    }
    signups.set(digest, Object.assign({}, row,
      { mail: String(address || '').trim() }));
    log.debug("Leaving RegistrationSignups.assign().");
    return true;
  }

  /**
   * The mail carrying a new record's link was queued: the record keeps the
   * message's id (for `withdrawMail()`), and the address's oldest live
   * records past `LINKS_PER_ADDRESS` are dropped.
   *
   * @param digest - the new record's key
   * @param messageId - the outbox id of the mail, or empty
   * @returns how many older records were dropped
   */
  queued(digest: string, messageId: string): number {
    log.debug("Entering RegistrationSignups.queued().");
    const row = signups.get(digest);
    if (!row) {
      log.debug("Leaving RegistrationSignups.queued(). Gone.");
      return 0;
    }
    signups.set(digest, Object.assign({}, row,
      { messageId: String(messageId || '') }));
    const lower = String(row.mail || '').toLowerCase();
    if (!lower) {
      log.debug("Leaving RegistrationSignups.queued(). A slot.");
      return 0;
    }
    const now = this.deps.now();
    const same: Json[] = [];
    signups.forEach(function (one: Json, key: string) {
      if (one && String(one.mail || '').toLowerCase() === lower) {
        same.push({ key: key, mintedAt: Number(one.mintedAt) || 0,
                    live: Number(one.expiresAt) > now });
      }
    });
    same.sort(function (x: Json, y: Json): number {
      return (y.mintedAt - x.mintedAt) ||
        String(x.key).localeCompare(String(y.key));
    });
    let dropped = 0;
    same.forEach(function (one: Json, i: number) {
      if (one.key !== digest && (i >= LINKS_PER_ADDRESS || !one.live)) {
        drop(one.key);
        dropped += 1;
      }
    });
    log.debug("Leaving RegistrationSignups.queued(). " + dropped);
    return dropped;
  }

  /**
   * The mail carrying a new record's link was NOT queued: the record loses
   * its address and stays a slot until it expires (it still counts, as a
   * held address's does), and every link already mailed to the address
   * stays as it was.
   *
   * @param digest - the new record's key
   * @returns nothing
   */
  unsent(digest: string): void {
    log.debug("Entering RegistrationSignups.unsent().");
    const row = signups.get(digest);
    if (row) {
      signups.set(digest, Object.assign({}, row, { mail: '' }));
    }
    log.debug("Leaving RegistrationSignups.unsent().");
  }

  /**
   * The unexpired record of a digest, or null. An expired one is deleted
   * here: the expiry is checked at the read, whenever the job last ran.
   *
   * @param digest - the token's digest
   * @returns the record, or null
   */
  private live(digest: string): Json {
    log.debug("Entering RegistrationSignups.live().");
    const row = signups.get(digest);
    if (!row) {
      log.debug("Leaving RegistrationSignups.live(). None.");
      return null;
    }
    if (!(Number(row.expiresAt) > this.deps.now())) {
      drop(digest);
      log.debug("Leaving RegistrationSignups.live(). Expired.");
      return null;
    }
    log.debug("Leaving RegistrationSignups.live().");
    return row;
  }

  /**
   * Catches up with the store on a cluster, so a record another node
   * minted, changed or deleted is read as it stands. A store that cannot
   * be asked leaves what has replicated so far; the claims still keep two
   * submits apart.
   *
   * @returns nothing
   */
  private async catchUp(): Promise<void> {
    log.debug("Entering RegistrationSignups.catchUp().");
    try {
      const store = this.deps.persistence();
      if (store && typeof store.clusterStore === 'function' &&
          store.clusterStore() && typeof store.syncNow === 'function') {
        await store.syncNow();
      }
    } catch (e) {
      log.debug("Caught in RegistrationSignups.catchUp(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationSignups.catchUp().");
  }

  /**
   * Opens a link for one step-2 submit: the record found, the link held
   * against every other submit across the cluster, and the spent mark
   * asked. The caller ends it with `spend()` or `failed()`.
   *
   * @param token - the token from the link
   * @returns `{ ok: true, digest, row, hold }`, or `{ ok: false, reason:
   *   'invalid' | 'busy' | 'store', code }`
   */
  async open(token: string): Promise<Opened> {
    log.debug("Entering RegistrationSignups.open().");
    const value = String(token || '').trim();
    if (!value) {
      log.debug("Leaving RegistrationSignups.open(). No token.");
      return { ok: false, reason: 'invalid', code: 'STS-SREG-0035' };
    }
    const digest = stsCrypto.credentialDigest(value);
    if (!this.live(digest)) {
      await this.catchUp();
    }
    if (!this.live(digest)) {
      signupsCount.miss();
      log.debug("Leaving RegistrationSignups.open(). Unknown.");
      return { ok: false, reason: 'invalid', code: 'STS-SREG-0035' };
    }
    signupsCount.hit();
    const claims = this.deps.claims();
    const realm = String(this.deps.realms.currentId() || '');
    let held: Json = null;
    try {
      held = await claims.claim({ scope: ATTEMPT_SCOPE, value: digest,
                                  ttlMs: ATTEMPT_MS, realm: realm });
    } catch (e) {
      // claim() does not reject. A throw is a store that was not asked.
      log.debug("Caught in RegistrationSignups.open(): " +
        ((e && e.message) || e));
      held = { ok: false, reason: 'store' };
    }
    if (!held || held.ok !== true) {
      const busy = !!held && held.reason === 'used';
      log.debug("Leaving RegistrationSignups.open(). " +
        (busy ? 'Held by another submit.' : 'No claim store.'));
      return busy
        ? { ok: false, reason: 'busy', code: 'STS-SREG-0037' }
        : { ok: false, reason: 'store', code: 'STS-SREG-0038' };
    }
    let spent = false;
    try {
      spent = await claims.isClaimed({ scope: SPENT_SCOPE, value: digest,
                                       realm: realm });
    } catch (e) {
      // A spent mark that cannot be read is not "unspent".
      log.debug("Caught in RegistrationSignups.open(): " +
        ((e && e.message) || e));
      await this.release(held.handle);
      log.debug("Leaving RegistrationSignups.open(). Spent unknown.");
      return { ok: false, reason: 'store', code: 'STS-SREG-0038' };
    }
    await this.catchUp();
    const row = this.live(digest);
    // A slot (no address) is no link: nobody was mailed its token.
    if (spent || !row || !String(row.mail || '')) {
      await this.release(held.handle);
      log.debug("Leaving RegistrationSignups.open(). Spent or gone.");
      return { ok: false, reason: 'invalid', code: 'STS-SREG-0035' };
    }
    log.debug("Leaving RegistrationSignups.open().");
    return { ok: true, digest: digest, row: row, hold: held.handle };
  }

  /**
   * Ends a submit that created the account: the link marked spent past
   * its expiry, the record deleted, the hold given back.
   *
   * @param opened - what `open()` answered
   * @returns whether the spent mark was written
   */
  async spend(opened: Opened): Promise<boolean> {
    log.debug("Entering RegistrationSignups.spend().");
    const digest = String(opened.digest || '');
    const row = opened.row || {};
    const claims = this.deps.claims();
    let marked = false;
    try {
      const ttl = Math.max(1000, Number(row.expiresAt) - this.deps.now()) +
        SPENT_SLACK_MS;
      const answer = await claims.claim({ scope: SPENT_SCOPE,
        value: digest, ttlMs: ttl,
        realm: String(this.deps.realms.currentId() || '') });
      marked = !!answer && (answer.ok === true || answer.reason === 'used');
    } catch (e) {
      // The record is deleted below, and the hold outlives the
      // replication of that delete; recorded, not a second failure.
      log.debug("Caught in RegistrationSignups.spend(): " +
        ((e && e.message) || e));
    }
    drop(digest);
    // The address has its account now: its other links are moot, and so
    // are the bodies of the mails that carried them.
    const lower = String(row.mail || '').toLowerCase();
    const others: string[] = [];
    signups.forEach(function (one: Json, key: string) {
      if (lower && one && String(one.mail || '').toLowerCase() === lower) {
        others.push(key);
      }
    });
    others.forEach(function (key: string) {
      drop(key);
    });
    if (marked) {
      await this.release(opened.hold);
    }
    log.debug("Leaving RegistrationSignups.spend(). " + marked);
    return marked;
  }

  /**
   * Ends a submit that did not create the account: the failure counted,
   * the record gone at `REGISTRATION_SIGNUP_ATTEMPTS`, the hold given back
   * so the link can be tried again.
   *
   * @param opened - what `open()` answered
   * @returns nothing
   */
  async failed(opened: Opened): Promise<void> {
    log.debug("Entering RegistrationSignups.failed().");
    const digest = String(opened.digest || '');
    const row = this.live(digest);
    if (row) {
      const attempts = Number(row.attempts || 0) + 1;
      // A FAILED ATTEMPT IS SPENT, WHATEVER BECOMES OF ITS OPERATION
      // (#1590 P2's rule, the review of #2933). A registration refused after
      // its entry was written is rolled back whole by its unit
      // (`Registration.compensate()`), and this count, written after the
      // undo in the same request, went with it: a link could be tried for
      // ever. So it is written as writer 0, which a rollback leaves (and
      // which pins the row against the unit's restore).
      writeScope.independent(function () {
        if (attempts >= MAX_ATTEMPTS) {
          drop(digest);
        } else {
          signups.set(digest, Object.assign({}, row, { attempts: attempts }));
        }
      });
    }
    await this.release(opened.hold);
    log.debug("Leaving RegistrationSignups.failed().");
  }

  /**
   * A step 2 refused for a reason that is not the person's (the directory
   * still being indexed, STS-SREG-0041): the hold is given back and the
   * attempt is not counted.
   *
   * @param opened - what `open()` answered
   * @returns nothing
   */
  async notCounted(opened: Opened): Promise<void> {
    log.debug("Entering RegistrationSignups.notCounted().");
    await this.release(opened.hold);
    log.debug("Leaving RegistrationSignups.notCounted().");
  }

  /**
   * Gives a hold back. release() does not reject; a throw leaves the hold
   * until its ttl, which is the registry's own rule.
   *
   * @param handle - the claim's handle
   * @returns nothing
   */
  private async release(handle: Json): Promise<void> {
    log.debug("Entering RegistrationSignups.release().");
    try {
      if (handle) {
        await this.deps.claims().release(handle);
      }
    } catch (e) {
      log.debug("Caught in RegistrationSignups.release(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationSignups.release().");
  }
}

let instance: RegistrationSignups | null = null;

/**
 * The instance, built on first use.
 *
 * @returns the instance
 */
function shared(): RegistrationSignups {
  log.debug("Entering shared().");
  if (!instance) {
    instance = new RegistrationSignups(RegistrationSignups.defaultDeps());
  }
  log.debug("Leaving shared().");
  return instance;
}

/**
 * FOR TESTS: the ambient realm's records as they are stored, key and row,
 * so a test can show that no token is in them. Nothing in the service
 * calls it.
 *
 * @returns `[{ key, row }]`
 */
function testOnlyRows(): Json[] {
  log.debug("Entering testOnlyRows().");
  const rows: Json[] = [];
  signups.forEach(function (row: Json, key: string) {
    rows.push({ key: key, row: row });
  });
  log.debug("Leaving testOnlyRows().");
  return rows;
}

/**
 * FOR TESTS: how many of a limit's first permits are held in the ambient
 * realm, so a test can set a limit relative to what this hour has used.
 * Nothing in the service calls it.
 *
 * @param client - the client's address, or empty for the realm's limit
 * @param upTo - how many permits to look at
 * @returns the count
 */
async function testOnlyWindowHeld(client: string,
                                  upTo: number): Promise<number> {
  log.debug("Entering testOnlyWindowHeld().");
  const claims = require('../cluster/cluster_claims');
  const limit = client
    ? 'client\n' + RegistrationSignups.clientKey(String(client)) : 'realm';
  let n = 0;
  for (let i = 0; i < upTo; i++) {
    if (await claims.isClaimed({ scope: WINDOW_SCOPE,
                                 value: limit + '\n' + i })) {
      n += 1;
    }
  }
  log.debug("Leaving testOnlyWindowHeld(). " + n);
  return n;
}

/**
 * The pending sign-ups (#1395, email-first).
 * @namespace
 */
export = {
  RegistrationSignups: RegistrationSignups,
  shared: shared,
  testOnlyRows: testOnlyRows,
  testOnlyWindowHeld: testOnlyWindowHeld,
  WINDOW_SCOPE: WINDOW_SCOPE,
  WINDOW_MS: WINDOW_MS,
  ATTEMPT_SCOPE: ATTEMPT_SCOPE,
  SPENT_SCOPE: SPENT_SCOPE
};
