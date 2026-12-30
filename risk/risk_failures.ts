// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk/risk_failures.ts
//
// ===========================================================================
// EVERY REFUSED PASSWORD, ATTRIBUTED (#62 P1, 2026-09-22).
//
// Risk scoring needs to know that one account was tried from forty networks
// in an hour, or that one network tried forty accounts — and nothing here
// could say either. The rate limiter's bucket is `{ count, until }`, keyed by
// one door, and CLEARED on a success; a failed sign-in-screen password left
// no audit row naming who it was about; an LDAP bind, the password grant and
// the sign-in screen each counted on their own. An attacker who rotates
// doors is invisible to every one of them.
//
// So every refused password is recorded ONCE, where every door already
// meets: `credentials.verify()` and `verifyAsync()` — the sign-in screen and
// its password factor, the OAuth password grant, an LDAP simple bind,
// WS-Trust's UsernameToken, SCIM and SSF Basic, EST. `common/credentials.ts`
// calls `recordFailure()` with the name as typed, the door (its `via`) and
// the refusal's code; the address is the audit log's ambient one. The KDC
// verifies a password as a KEY and never calls `verify()`, so
// `kerberos/krb5_kdc.js` calls `recordFailure()` itself (door "a Kerberos
// AS-REQ"), for a person of the directory only.
//
// **WHAT IS KEPT, AND WHAT IS NOT** (#62's plan, §7):
//
//   * THE PERSON, as their `sub`, when the name resolves to a directory
//     entry; otherwise a KEYED DIGEST of the name (`keystore.keyedDigest()`),
//     never the name. People type their password into the username field,
//     and a failure log is where that would otherwise end up.
//   * THE NETWORK, as a /24 or /48 prefix SQL can group on, and the address
//     itself only SEALED under the key-encryption key.
//   * THE ASN, from the active dataset, when there is one.
//
// **IN THE DATABASE ONLY WHERE IT CAN BE SEALED.** With no key-encryption key
// — development mode, as a rule — a row is held in this process and says so.
// A record is never the reason a refusal is late or lost: `recordFailure()`
// is not awaited by anybody, and a store failure is logged (STS-RISK-0010)
// and the refusal stands.
//
// The door `via` is `verify()`'s own sentence ("an LDAP simple bind"), kept as
// it is, because that is what an operator reading the page wants to see.
//
// A LIBRARY (rule 3): no route. `credentials.ts` requires it lazily.
// ===========================================================================

import bunyan = require('bunyan');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import riskStore = require('./risk_store');

const log = bunyan.createLogger({ name: 'sts-risk-failures' });
config.registerLogger(log);

type Json = any;

// Deleted per statement by the retention job.
import RiskProperties = require('./properties');
const PURGE_BATCH = RiskProperties.PURGE_BATCH;
// The prefix a row with no address is kept under; see recordFailure().
const NO_ADDRESS = '0.0.0.0/0';
// THE DOOR A REPLAYED ONE-TIME CODE IS RECORDED UNDER (#231). A replay is
// not a refused password — the code was RIGHT, and was refused only because
// its step had already been accepted (RFC 6238 section 5.2) — but it is
// evidence about the person of the same shape: who, from which network,
// when. So it is a row here, kept, sealed and purged as every other, and
// `risk/risk_engine.ts` counts rows under this door as the `totp-replay`
// signal and leaves them OUT of `account-failures` and `network-failures`.
/**
 * The door a replayed one-time code is recorded under, which risk scoring
 * counts as its own signal.
 */
const TOTP_REPLAY_DOOR = 'a replayed one-time code';
// THE DOOR AN ACCOUNT A FEDERATED SIGN-IN CREATED IS RECORDED UNDER (#565).
// Consumer providers make an account cheap to create — anybody with a
// provider account signs up by signing in — so `network-signups` counts how
// many a network made in the hour, in this register's shape: who, from which
// network, when, sealed and purged like every other row. Nothing was
// refused, so `account-failures` and `network-failures` leave the door out.
/**
 * The door an account a federated sign-in created is recorded under, which
 * risk scoring counts as the `network-signups` signal.
 */
const FEDERATED_SIGNUP_DOOR = 'an account a federated sign-in created';
// THE DOOR A REFUSED CREDENTIAL OF AN AGENT IS RECORDED UNDER (#3028). It is
// no person's password: `agent_events.ts` counts it about the agent, and the
// signals about people and their networks leave it out.
/**
 * The door a refused credential of an agent is recorded under.
 */
const AGENT_DOOR = 'an agent\'s credential';

interface RiskFailuresDeps {
  log: { debug(m: string): void; info(m: string): void; warn(m: string): void };
  config: { value(key: string): any };
  store: typeof riskStore;
  now(): number;
  // Each LAZY: this file is required from `credentials.ts`, which loads
  // early, and none of these may be pulled in ahead of the root by it.
  keystore(): Json;
  audit(): Json;
  realms(): Json;
  subjectOf(name: string): string;
  asnOf(address: string, realm: string): Promise<number>;
  // The mail uses, whether the mail channel has a transport, and a
  // person's name from their `sub` (#2162), lazily for the reason above.
  // Optional, so a test's deps built before them tell nobody.
  mailUses?(): Json;
  mailAvailable?(): boolean;
  nameOf?(subject: string): string;
}

/**
 * Every refused password, attributed: to a person's `sub` or a keyed digest
 * of the name, and to a network prefix and ASN.
 *
 * Held in the database only where the address can be sealed under the
 * key-encryption key; otherwise in this process.
 */
class RiskFailures {
  /**
   * Builds the failure recorder over the given dependencies.
   *
   * @param deps - the logger, settings, the risk store, a clock, and lazy
   *   readers of the keystore, audit log, realms, subjects and ASNs
   */
  constructor(private readonly deps: RiskFailuresDeps) {
    deps.log.debug("Entering RiskFailures.constructor().");
    deps.log.debug("Leaving RiskFailures.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): RiskFailuresDeps {
    log.debug("Entering RiskFailures.defaultDeps().");
    log.debug("Leaving RiskFailures.defaultDeps().");
    return {
      log: log,
      config: config,
      store: riskStore,
      now: function (): number {
        return Date.now();
      },
      keystore: function (): Json {
        return require('../common/keystore');
      },
      audit: function (): Json {
        return require('../common/audit');
      },
      realms: function (): Json {
        return require('../common/realms');
      },
      // The person's `sub` (`urn:uuid:<entryUUID>`) where the directory has
      // an entry for the name, and '' where it has none. Asked through
      // `helpers.userFor()`, the one resolver every door uses.
      subjectOf: function (name: string): string {
        log.debug("Entering subjectOf().");
        try {
          const user = require('../common/helpers').userFor(name);
          log.debug("Leaving subjectOf().");
          return String((user && user.sub) || '');
        } catch (e) {
          log.debug("Caught in subjectOf(): " + ((e && e.message) || e));
          // An entry that cannot be read is treated as none: the row is
          // kept under the name's digest, which is still correlatable.
          log.debug("Leaving subjectOf(). Unreadable.");
          return '';
        }
      },
      mailUses: function (): Json {
        return require('../common/mail_uses');
      },
      mailAvailable: function (): boolean {
        return !!require('../common/mail').available();
      },
      nameOf: function (subject: string): string {
        return String(require('../common/helpers').nameForSubject(subject) ||
                      '');
      },
      asnOf: function (address: string, realm: string): Promise<number> {
        log.debug("Entering asnOf().");
        log.debug("Leaving asnOf().");
        return require('./risk_datasets').lookup(address, realm)
          .then(function (found: Json): number {
            return found && found.asn ? Number(found.asn.asn) || 0 : 0;
          });
      }
    };
  }

  // Whether rows go to the database: a database store AND a key to seal
  // under. See the header.
  /**
   * Says whether rows go to the database: a database store and a key to seal
   * under.
   *
   * @returns true when rows are written to the database
   */
  sealing(): boolean {
    const { log, keystore } = this.deps;
    log.debug("Entering RiskFailures.sealing().");
    let sealed = false;
    try {
      sealed = !!keystore().sealed();
    } catch (e) {
      log.debug("Caught in RiskFailures.sealing(): " +
                ((e && e.message) || e));
      // No keystore loaded yet (a process still starting): not sealing.
      sealed = false;
    }
    log.debug("Leaving RiskFailures.sealing(). " + sealed);
    return sealed;
  }

  // -------------------------------------------------------------------------
  // RECORD ONE REFUSED PASSWORD. `name` is what was typed, `door` is
  // `verify()`'s `via`, `code` is the refusal's. Returns a promise nobody has
  // to wait for; it never rejects.
  // -------------------------------------------------------------------------
  /**
   * Records one refused password. Nobody has to wait for it, and it never
   * rejects; a store failure is logged under `STS-RISK-0010`.
   *
   * @param name - the name as typed
   * @param door - `verify()`'s `via`, the door it came through
   * @param code - the refusal's error code
   * @param known - whose credential it was, where the caller knows: an
   *   agent's `urn:uuid:` (#3028)
   * @returns a promise of the recorded row's id, or empty
   */
  recordFailure(name: string, door: string, code: string,
                known?: string): Promise<string> {
    const { log, config, store, now, keystore, audit, realms, subjectOf,
            asnOf } = this.deps;
    log.debug("Entering RiskFailures.recordFailure(). door=" + door);
    if (config.value('risk.recordFailures') === false) {
      log.debug("Leaving RiskFailures.recordFailure(). Switched off.");
      return Promise.resolve('');
    }
    const self = this;
    let realm = '';
    let address = '';
    try {
      realm = String(realms().currentId() || '');
      address = String(audit().currentAddress() || '');
    } catch (e) {
      log.debug("Caught in RiskFailures.recordFailure(): " +
                ((e && e.message) || e));
      // Outside any request: no realm and no address, which the row says.
      realm = realm || '';
    }
    const typed = String(name || '').trim().toLowerCase();
    const subject = known ||
      (typed ? subjectOf(String(name).trim()) : '');
    const sealing = this.sealing();
    let nameHmac = '';
    if (!subject && typed) {
      nameHmac = (sealing && keystore().keyedDigest('risk-name', typed)) ||
        // No key: the row stays in this process (see the header), and a
        // plain digest there is compared, never stored.
        require('../common/crypto').credentialFingerprint('risk-name:' +
                                                          typed);
    }
    // `0.0.0.0/0` is NO ADDRESS: a refusal outside any request, or from a
    // source that named none. A cidr column cannot be empty, and /0 is the
    // one prefix no real address is recorded under.
    const prefix = riskStore.prefixOf(address) || NO_ADDRESS;
    const addressSealed = sealing && address
      ? String(keystore().seal(address, 'risk.address') || '') : '';
    log.debug("Leaving RiskFailures.recordFailure().");
    return asnOf(address, realm).catch(function (e: Json): number {
      // No ASN is a row without one, not a refusal left unrecorded (#355:
      // the reason is logged rather than dropped).
      self.deps.log.debug('Caught in RiskFailures.recordFailure(): ' +
                          ((e && e.message) || e) + '. Recorded with ASN 0.');
      return 0;
    }).then(function (asn: number): Promise<string> {
      return store.recordFailure({
        realm: realm, at: now(), door: String(door || 'unstated'),
        subject: subject, nameHmac: nameHmac, addressSealed: addressSealed,
        addressPrefix: prefix, asn: asn,
        errorCode: String(code || 'STS-AUTHN-0054')
      }, sealing);
    }).then(function (id: string): Promise<string> {
      return self.noteRun(realm, subject, String(door || ''), sealing)
        .then(function (): string {
          return id;
        });
    }).catch(function (e: Json): string {
      self.deps.log.warn(errorCodes.tag('STS-RISK-0010') + 'risk: a refused ' +
                         'password at ' + door + ' could not be recorded: ' +
                         ((e && e.message) || e) + '. The refusal stands.');
      return '';
    });
  }

  // -------------------------------------------------------------------------
  // A RUN OF REFUSED PASSWORDS IS TOLD TO THE PERSON (#2162, ASVS 5.0.0
  // 6.3.5), whether or not anybody then signs in. The numbers are the
  // sign-in limit's own: `security.rateLimitPerIdentity` refusals in
  // `security.rateLimitWindowS`, the point at which the limiter stops
  // listening to that name — counted here, from the rows this register
  // already keeps, so every node counts the same. The mail channel tells it
  // at most once in `mail.signInAlertWindowS` (`refusedAttempts()`). Only a
  // name that is somebody's: a guessed name has nobody to tell. Asked only
  // while the alerts could be sent, so a service without a transport counts
  // nothing extra. Never rejects.
  // -------------------------------------------------------------------------
  private noteRun(realm: string, subject: string, door: string,
                  sealing: boolean): Promise<void> {
    const { log, config, store, now } = this.deps;
    log.debug("Entering RiskFailures.noteRun().");
    if (!subject || door === TOTP_REPLAY_DOOR || door === AGENT_DOOR ||
        door === FEDERATED_SIGNUP_DOOR) {
      log.debug("Leaving RiskFailures.noteRun(). Nobody, or not a " +
                "password.");
      return Promise.resolve();
    }
    let uses: Json = null;
    try {
      uses = this.deps.mailUses ? this.deps.mailUses() : null;
      if (!config.value('mail.signInAlerts') || !uses ||
          !this.deps.mailAvailable || !this.deps.mailAvailable()) {
        log.debug("Leaving RiskFailures.noteRun(). Off.");
        return Promise.resolve();
      }
    } catch (e) {
      log.debug("Caught in RiskFailures.noteRun(): " + ((e && e.message) ||
                                                         e));
      log.debug("Leaving RiskFailures.noteRun(). No mail here.");
      return Promise.resolve();
    }
    const limit = Number(config.value('security.rateLimitPerIdentity'));
    const windowS = Number(config.value('security.rateLimitWindowS'));
    const nameOf = this.deps.nameOf;
    log.debug("Leaving RiskFailures.noteRun(). Counting.");
    return store.listFailures(realm, { since: now() - windowS * 1000,
      subject: subject, limit: 1,
      excludeDoor: [TOTP_REPLAY_DOOR, FEDERATED_SIGNUP_DOOR,
                    AGENT_DOOR] }, sealing)
      .then(function (found: Json): void {
        const total = Number((found && found.total) || 0);
        if (total < limit) {
          return;
        }
        const name = nameOf ? String(nameOf(subject) || '') : '';
        if (name) {
          uses.refusedAttempts(name, { count: total,
                                       minutes: Math.ceil(windowS / 60) });
        }
      }).catch(function (e: Json): void {
        log.debug("Caught in RiskFailures.noteRun(): " +
                  ((e && e.message) || e));
        // The refusal is recorded; only the person's notice is not sent.
      });
  }

  // A page of this realm's failures, newest first, for Monitoring → Risk
  // and GET /admin-api/risk/failures. Rows carry the prefix and never the
  // sealed address.
  /**
   * Returns a page of a realm's failures, newest first; a row carries the
   * network prefix and never the sealed address.
   *
   * @param realm - the realm's id
   * @param opts - the page and filters
   * @returns `{ total, rows }`
   */
  list(realm: string, opts: Json): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering RiskFailures.list(). realm=" + realm);
    log.debug("Leaving RiskFailures.list().");
    return store.listFailures(String(realm || ''), opts || {}, this.sealing())
      .then(function (answer: Json): Json {
        return {
          total: answer.total,
          rows: answer.rows.map(function (row: Json): Json {
            return { id: row.id, at: row.at, door: row.door,
                     subject: row.subject,
                     name: row.subject ? '' : 'digest ' +
                       String(row.nameHmac || '').slice(0, 12),
                     prefix: row.addressPrefix, asn: row.asn,
                     errorCode: row.errorCode };
          })
        };
      });
  }

  // Failures past `risk.failureRetentionDays`, deleted a batch at a time.
  /**
   * Deletes failures past `risk.failureRetentionDays`, a batch at a time.
   *
   * @returns the number deleted
   */
  async purge(): Promise<number> {
    const { log, config, store, now } = this.deps;
    log.debug("Entering RiskFailures.purge().");
    const before = now() -
      Number(config.value('risk.failureRetentionDays')) * 86400000;
    const sealing = this.sealing();
    let total = 0;
    for (;;) {
      const gone = await store.purgeFailures(before, PURGE_BATCH, sealing);
      total += gone;
      if (gone < PURGE_BATCH) {
        break;
      }
    }
    log.debug("Leaving RiskFailures.purge(). " + total + ".");
    return total;
  }

  /**
   * Says whether failures are being recorded and where they are held, and
   * why.
   *
   * @returns `{ recording, database, why }`
   */
  describe(): Json {
    const { log, store } = this.deps;
    log.debug("Entering RiskFailures.describe().");
    const database = store.failuresInDatabase(this.sealing());
    log.debug("Leaving RiskFailures.describe().");
    return {
      recording: this.deps.config.value('risk.recordFailures') !== false,
      database: database,
      why: database
        ? 'Held in the database, the address sealed under the ' +
          'key-encryption key.'
        : 'Held in this process: ' + (store.inDatabase()
          ? 'there is no key-encryption key to seal an address under, so ' +
            'nothing personal is written to the database.'
          : 'the store has no risk tables.')
    };
  }
}

const slot = new InstanceSlot<RiskFailures>(
  'risk/risk_failures',
  () => new RiskFailures(RiskFailures.defaultDeps()),
  null,
  log);

slot.buildNowUnlessDeferred();

/**
 * Every refused password, attributed, for risk scoring.
 *
 * A library with no route; the functions forward to the instance the
 * composition root installs.
 * @namespace
 */
export = {
  RiskFailures: RiskFailures,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: RiskFailures): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  recordFailure: slot.forward('recordFailure'),
  TOTP_REPLAY_DOOR: TOTP_REPLAY_DOOR,
  FEDERATED_SIGNUP_DOOR: FEDERATED_SIGNUP_DOOR,
  AGENT_DOOR: AGENT_DOOR,
  list: slot.forward('list'),
  purge: slot.forward('purge'),
  describe: slot.forward('describe'),
  sealing: slot.forward('sealing')
};
