// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: database_login.ts
//
// ---------------------------------------------------------------------------
// THE SERVICE'S OWN DATABASE LOGIN, ROTATED AS A SERVICE ACCOUNT (#2412,
// ASVS 5.0.0 13.3.4).
//
// rcbj, 2026-12-01: "use the service account password rotation mechanism for
// the database password". The shipped stack's database password never
// rotated; the service only read it again (#2220). Now the login is a
// SERVICE ACCOUNT (#221) whose rotation TARGET is the database:
//
//   * THE IDENTITY is a person entry in the DEFAULT realm, `sts-database-
//     login`, flagged `stsServiceAccount` and carrying `stsRotationTarget:
//     database-login` — owned, governed by a service-account policy profile
//     (`database-login`, made here when absent) and rotated by the hourly
//     `service-accounts.rotate` job and Rotate now, exactly as any other
//     service account. It holds no `userPassword`, so no sign-in door
//     accepts it: the password is the DATABASE's, held by the database (its
//     verifier) and the secret store (its value), never by the directory.
//     That is rcbj's rule that every credential sits on a user or
//     application entry, kept: the identity is the person entry, the write
//     credential is the destination's application entry.
//   * THE DESTINATION is a secret destination `sts-database-password` whose
//     location is EXACTLY where the service reads the password from
//     (`persistence.databasePassword*`, resolved by `secrets.js`'s
//     `databasePasswordLocation()`), so the push and every node's read name
//     one place. Its write credential is
//     `persistence.databasePasswordWriteCredential`, delivered by the
//     deployment (the compose stack's seeder mints a narrow OpenBao token,
//     `openbao/database-password.hcl`) and sealed on the entry.
//
// THE ACT (`service_account_rotation.ts`'s `rotateOne()`, with `commit()`
// below): claim, generate, `prepare()` (the verifier built, MariaDB's login
// plugin asked, and the password the database accepts NOW found by a
// login), PUSH FIRST — to the password's OWN secret, with that accepted
// password beside the new one as `<field>Previous` — and only then THE
// DATABASE: the role changes its own password,
// handed the verifier `common/crypto.js` made (SCRAM-SHA-256 for PostgreSQL,
// `mysql_native_password`'s hash for MariaDB), so the password is in no
// statement the server parses or logs. Then this process reads the password
// again and dials new connections with it.
//
// WHEN THE DATABASE DOES NOT ANSWER YES:
//
//   1. A fresh login with the NEW password is made first. A change whose
//      answer was lost (a dropped connection after the commit) did happen,
//      and the rotation is finished.
//   2. Otherwise the password this process holds — the one the database
//      accepted last — is PUSHED BACK as a new version, so the destination
//      holds what the database accepts again (STS-SVCACCT-0073, counted and
//      retried). Keeping both is not possible: a role has one password.
//   3. A push back that fails too is the one state that is not "nothing
//      changed": the destination holds a password the database does not
//      accept. Alarmed at once (STS-SVCACCT-0074). Open connections keep
//      working; a process that reads the store again is refused; the
//      operator restores the previous version (KV v2 keeps it).
//
// EVERY OTHER NODE: open connections keep their sessions (neither engine
// ends one when the role's password changes), and a NEW connection the
// database refuses for its login reads the password again and is tried once
// more (`persistence/knex_store.js`'s `withLoginRetry()`), so the window
// between the change and a node's next read is never seen by a caller. No
// A/B pair of roles is needed: push-first means the store already holds the
// new value when the database starts asking for it.
//
// EXACTLY ONE NODE ROTATES: the hourly job is a cluster job on the
// scheduler's leader, and the rotation holds a per-account claim.
//
// A LIBRARY (rule 3): no route, no job of its own. Everything it reaches is
// reached lazily, because it is built with the libraries and what it uses
// (the directory, the persistence driver, the destinations) is built or
// opened later.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');

const { log } = helpers;

type Json = any;

/**
 * The database login's service account.
 */
const ACCOUNT = 'sts-database-login';

/**
 * The secret destination it pushes to.
 */
const DESTINATION = 'sts-database-password';

/**
 * The named service-account profile it rotates on.
 */
const PROFILE = 'database-login';

/**
 * The interval the profile is made with: the service-account policy's own
 * default (`rotationIntervalDays`, 30).
 */
import CommonProperties = require('./properties');
const INTERVAL_DAYS = CommonProperties.INTERVAL_DAYS;

/**
 * The providers a database password can be pushed to.
 */
const PUSHABLE = ['vault', 'aws', 'gcp', 'azure'];

interface DatabaseLoginDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  now(): number;
  realms(): Json;
  config(): Json;
  persistence(): Json;
  secrets(): Json;
  serviceAccounts(): Json;
  policy(): Json;
  destinations(): Json | null;
  applications(): Json;
  directory(): Json | null;
  readFile(path: string): string;
  crypto(): Json;
}

/**
 * The service's own database login as a service account whose rotation
 * changes the database's role (#2412).
 */
class DatabaseLogin {
  /**
   * The database login's service account.
   */
  static readonly ACCOUNT = ACCOUNT;
  /**
   * The secret destination it pushes to.
   */
  static readonly DESTINATION = DESTINATION;
  /**
   * The named service-account profile it rotates on.
   */
  static readonly PROFILE = PROFILE;

  /**
   * Builds it over its collaborators.
   *
   * @param deps - the logger, error codes, a clock and lazy reaches
   */
  constructor(private readonly deps: DatabaseLoginDeps) {
    deps.log.debug("Entering DatabaseLogin.constructor().");
    deps.log.debug("Leaving DatabaseLogin.constructor().");
  }

  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the dependencies
   */
  static defaultDeps(): DatabaseLoginDeps {
    log.debug("Entering DatabaseLogin.defaultDeps().");
    const optional = function (path: string): Json | null {
      log.debug("Entering DatabaseLogin optional(). " + path);
      try {
        const mod = require(path);
        log.debug("Leaving DatabaseLogin optional().");
        return mod;
      } catch (e) {
        log.debug("Caught in DatabaseLogin optional(): " +
                  ((e && e.message) || e));
        log.debug("Leaving DatabaseLogin optional(). Absent.");
        return null;
      }
    };
    log.debug("Leaving DatabaseLogin.defaultDeps().");
    return {
      log: log,
      errorCodes: errorCodes,
      now: function (): number {
        return Date.now();
      },
      realms: function (): Json {
        return require('./realms');
      },
      config: function (): Json {
        return require('./config');
      },
      persistence: function (): Json {
        return require('../persistence/persistence');
      },
      secrets: function (): Json {
        return require('./secrets');
      },
      serviceAccounts: function (): Json {
        return require('./service_accounts');
      },
      policy: function (): Json {
        return require('./service_account_policy');
      },
      destinations: function (): Json | null {
        return optional('./secret_destinations');
      },
      applications: function (): Json {
        return require('./applications');
      },
      // THE DIRECTORY, READ OUT OF `require.cache` AND NEVER REQUIRED: it
      // registers routes when it loads (rule 1), and this library is
      // loaded long before it.
      directory: function (): Json | null {
        const key = Object.keys(require.cache).filter(function (one) {
          return /[\\/]ldap[\\/]ldap_server\.js$/.test(one);
        })[0];
        return key && require.cache[key]
          ? (require.cache[key] as Json).exports : null;
      },
      readFile: function (path: string): string {
        return require('fs').readFileSync(path, 'utf8');
      },
      crypto: function (): Json {
        return require('./crypto');
      }
    };
  }

  // The default realm, entered for `fn`.
  private inDefault<T>(fn: () => T): T {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.inDefault().");
    const realms = this.deps.realms();
    log.debug("Leaving DatabaseLogin.inDefault().");
    return realms.run(realms.DEFAULT_REALM, fn);
  }

  /**
   * Says where a pushed database password has to land for every node to
   * read it: the location the service reads it from, as a destination's
   * members — or why there is none.
   *
   * @returns `{ provider, location, secretName, problem }`
   */
  intended(): Json {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.intended().");
    const at = this.deps.secrets().databasePasswordLocation();
    const out: Json = { provider: at.provider, location: null,
                        secretName: '', problem: '' };
    const where = String(at.where || '').trim();
    if (PUSHABLE.indexOf(at.provider) < 0) {
      out.reasonKey = 'consoleSecrets.login.why.noStore';
      out.problem = at.provider === 'none'
        ? 'the database password is in the connection string ' +
          '(persistence.databasePasswordProvider is none), so there is no ' +
          'secret store to push a new one to'
        : 'the database password is read from a ' + at.provider +
          ' provider, which is not a secret store a new one can be pushed ' +
          'to';
    } else if (!where) {
      out.reasonKey = 'consoleSecrets.login.why.noLocation';
      out.problem = 'the database password names no location of its own ' +
                    '(persistence.databasePasswordRef)';
    } else if (at.borrowed ||
               (at.kekWhere && String(at.kekWhere).trim() === where) ||
               (at.previousKekWhere &&
                String(at.previousKekWhere).trim() === where) ||
               (Array.isArray(at.others) && at.others.length > 0)) {
      // A LOCATION SHARED WITH THE KEY-ENCRYPTION KEY IS REFUSED, IN EVERY
      // PROVIDER: the token that writes the password must not be able to
      // rewrite the key, so the password needs a secret of its own. A store
      // seeded before #2412 keeps the shared one and does not rotate until
      // the seeder's root-token run gives it `secret/sts-database`.
      out.problem = 'the database password shares its secret with the ' +
                    'key-encryption key; give it a secret of its own ' +
                    '(persistence.databasePasswordRef — the OpenBao ' +
                    'seeder\'s root-token run moves it to ' +
                    'secret/sts-database)';
      out.reasonKey = 'consoleSecrets.login.why.sharedWithKek';
    } else if (at.provider !== 'vault' && at.field !== 'password') {
      // THE PREVIOUS PASSWORD RIDES IN THE SAME VERSION (#2412, the crash
      // window): AWS, GCP and Azure write a whole secret, so it is the
      // rotation's JSON document — `password`, `passwordPrevious`,
      // `rotatedAt` — and the service must read its `password` member.
      out.problem = 'the database password is read from a ' + at.provider +
                    ' secret as ' + (at.field ? 'its "' + at.field + '" ' +
                    'member' : 'a bare value') + '; a rotation writes a ' +
                    'JSON document there, so read its "password" member ' +
                    '(persistence.databasePasswordField)';
      out.reasonKey = 'consoleSecrets.login.why.notJson';
    } else if (at.provider === 'vault') {
      const i = where.indexOf('/data/');
      if (i <= 0 || !/^https:\/\//i.test(String(at.vault || ''))) {
        out.problem = i <= 0
          ? 'the Vault path "' + where + '" is not a KV version 2 read ' +
            'path (it has no /data/ segment)'
          : 'the Vault holding the database password is not reached over ' +
            'https';
      } else {
        out.secretName = where.slice(i + '/data/'.length);
        out.location = {
          provider: 'vault', payload: 'password',
          endpoint: String(at.vault).replace(/\/+$/, ''),
          mount: where.slice(0, i), field: at.field || '',
          caCertificates: this.caText(at.caPath) };
      }
    } else if (at.provider === 'gcp') {
      const m = /^projects\/([^/]+)\/secrets\/([^/]+)/.exec(where);
      if (!m) {
        out.problem = 'the Secret Manager name "' + where + '" is not ' +
                      'projects/<project>/secrets/<name>';
      } else {
        out.secretName = m[2];
        out.location = { provider: 'gcp', payload: 'json',
                         project: m[1] };
      }
    } else if (at.provider === 'aws') {
      out.secretName = where;
      out.location = { provider: 'aws', payload: 'json',
                       region: at.region || '' };
    } else {
      out.secretName = where;
      out.location = { provider: 'azure', payload: 'json',
                       endpoint: String(at.vault || '').replace(/\/+$/, '') };
    }
    log.debug("Leaving DatabaseLogin.intended(). " +
              (out.problem ? 'None.' : out.provider));
    return out;
  }

  // The CA certificates a Vault is verified against, as PEM; '' for none or
  // one that cannot be read.
  private caText(path: string): string {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.caText().");
    let out = '';
    if (path) {
      try {
        out = this.deps.readFile(path);
      } catch (e) {
        log.debug("Caught in DatabaseLogin.caText(): " +
                  ((e && e.message) || e));
        out = '';
      }
    }
    log.debug("Leaving DatabaseLogin.caText().");
    return /-----BEGIN CERTIFICATE-----/.test(out) ? out : '';
  }

  // Whether a destination row writes where `intended()` says.
  private sameLocation(row: Json, secretName: string, want: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.sameLocation().");
    const have = (row && row.location) || {};
    const trim = function (value: unknown): string {
      log.debug("Entering DatabaseLogin trim().");
      log.debug("Leaving DatabaseLogin trim().");
      return String(value || '').trim().replace(/\/+$/, '');
    };
    const loc = want.location || {};
    let out = !!row && row.provider === want.provider &&
              secretName === want.secretName;
    ['endpoint', 'mount', 'field', 'region', 'project'].forEach(function (k) {
      if (loc[k] !== undefined && trim(have[k]) !== trim(loc[k])) {
        out = false;
      }
    });
    log.debug("Leaving DatabaseLogin.sameLocation(). " + out);
    return out;
  }

  /**
   * Says why the database login named by `facts` cannot be rotated here, or
   * null when it can: the default realm only, a process with a database
   * whose password is read from a secret store, and a destination that is
   * where every node reads it.
   *
   * @param facts - the account's facts (`service_accounts.of()`)
   * @returns `{ code, why }`, or null
   */
  refusal(facts: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.refusal().");
    const realms = this.deps.realms();
    if (String(realms.currentId() || realms.DEFAULT_ID) !== realms.DEFAULT_ID) {
      log.debug("Leaving DatabaseLogin.refusal(). Not the default realm.");
      return { code: 'STS-SVCACCT-0070',
               reasonKey: 'consoleSecrets.login.why.notDefault',
               why: 'the database login is the default realm\'s; a service ' +
                    'account in another realm cannot name it' };
    }
    const db = this.deps.persistence().databaseLoginFacts();
    if (!db.database || !db.canChange) {
      log.debug("Leaving DatabaseLogin.refusal(). No database.");
      return { code: 'STS-SVCACCT-0071',
               reasonKey: 'consoleSecrets.login.why.noDatabase',
               why: 'this process has no database whose password it can ' +
                    'change' };
    }
    // CELLS (#2412, the review): the password is read from one secret every
    // cell shares, and the change reaches only this cell's database, so a
    // rotation would leave every other cell refused. Refused while cells
    // are on, and wherever the global tier's password is read from the
    // same place.
    const cell = String(this.deps.config().value('cells.id') || '').trim();
    if (cell) {
      log.debug("Leaving DatabaseLogin.refusal(). Cells.");
      return { code: 'STS-SVCACCT-0071',
               reasonKey: 'consoleSecrets.login.why.cells',
               why: 'the service runs as cells (cells.id "' + cell + '"), ' +
                    'and a change reaches only this cell\'s database' };
    }
    const want = this.intended();
    if (want.problem) {
      log.debug("Leaving DatabaseLogin.refusal(). Nowhere to push.");
      return { code: 'STS-SVCACCT-0071', why: want.problem,
               reasonKey: want.reasonKey || '' };
    }
    const at = this.deps.secrets().databasePasswordLocation();
    if (at.globalProvider && at.globalProvider !== 'none' &&
        at.globalProvider === at.provider &&
        String(at.globalWhere || '').trim() === String(at.where || '').trim()) {
      log.debug("Leaving DatabaseLogin.refusal(). Shared with the global " +
                "tier.");
      return { code: 'STS-SVCACCT-0072',
               reasonKey: 'consoleSecrets.login.why.globalTier',
               why: 'the global tier\'s database password is read from the ' +
                    'same secret, and a change reaches only this database' };
    }
    const destinations = this.deps.destinations();
    const row = destinations ? destinations.get(facts.destination) : null;
    if (!this.sameLocation(row, String(facts.secretName || ''), want)) {
      log.debug("Leaving DatabaseLogin.refusal(). Another place.");
      return { code: 'STS-SVCACCT-0072',
               reasonKey: 'consoleSecrets.login.why.otherPlace',
               why: 'its destination does not write where the service ' +
                    'reads the database password (' + want.provider + ' ' +
                    want.secretName + '), so a rotated password would ' +
                    'reach no node' };
    }
    log.debug("Leaving DatabaseLogin.refusal(). None.");
    return null;
  }

  /**
   * Checks, before the push, that a rotation to `password` can be made
   * (#2412, the review): the verifier this engine takes is built from it,
   * MariaDB's account logs in with `mysql_native_password` (the hash the
   * change sets would otherwise move it to another plugin), and the
   * password the database accepts NOW is found — the store's, then the
   * previous value beside it, then the one this process holds — so that
   * what goes beside the new one, and back when the change fails, is
   * accepted rather than merely last read. Never throws.
   *
   * @param facts - the account's facts
   * @param password - the new password, not yet pushed
   * @returns `{ ok, accepted }`, or `{ ok: false, code, error }`
   */
  async prepare(facts: Json, password: string): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering DatabaseLogin.prepare().");
    const persistence = this.deps.persistence();
    const db = persistence.databaseLoginFacts();
    try {
      const stsCrypto = this.deps.crypto();
      if (db.engine === 'mariadb') {
        stsCrypto.mysqlNativePasswordHash(password);
      } else {
        stsCrypto.scramSha256Verifier(password);
      }
    } catch (e) {
      log.debug("Caught in DatabaseLogin.prepare(): " +
                ((e && e.message) || e));
      log.debug("Leaving DatabaseLogin.prepare(). No verifier.");
      return errorCodes.mark({ ok: false, code: 'STS-STORE-0184',
        error: 'no verifier could be made for the new password (' +
               String((e && e.message) || e) + ')' }, 'STS-STORE-0184');
    }
    if (db.engine === 'mariadb') {
      let plugin: Json;
      try {
        plugin = await persistence.databaseLoginPlugin();
      } catch (e) {
        log.debug("Caught in DatabaseLogin.prepare(): " +
                  ((e && e.message) || e));
        plugin = { ok: false, error: String((e && e.message) || e) };
      }
      if (!plugin || !plugin.ok || !plugin.native) {
        log.debug("Leaving DatabaseLogin.prepare(). Another plugin.");
        return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0071',
          error: plugin && plugin.ok
            ? 'the MariaDB account logs in with ' +
              (plugin.plugin || 'another plugin') + ', not ' +
              'mysql_native_password, and the change would move it to that ' +
              'one'
            : 'how the MariaDB account logs in could not be asked (' +
              String((plugin && plugin.error) || 'no answer') + ')' },
          'STS-SVCACCT-0071');
      }
    }
    const secrets = this.deps.secrets();
    const read = async function (fn: string): Promise<string> {
      log.debug("Entering DatabaseLogin.prepare()'s read(). " + fn);
      let out = '';
      try {
        out = String((await secrets[fn]()) || '');
      } catch (e) {
        log.debug("Caught in DatabaseLogin.prepare(): " +
                  ((e && e.message) || e));
        out = '';
      }
      log.debug("Leaving DatabaseLogin.prepare()'s read().");
      return out;
    };
    const candidates = [await read('readDatabasePassword'),
                        await read('readDatabasePasswordPrevious'),
                        String(persistence.heldDatabasePassword() || '')];
    let accepted = '';
    for (const candidate of candidates) {
      if (!candidate || accepted) {
        continue;
      }
      let tried: Json;
      try {
        tried = await persistence.tryDatabasePassword(candidate);
      } catch (e) {
        log.debug("Caught in DatabaseLogin.prepare(): " +
                  ((e && e.message) || e));
        tried = { ok: false };
      }
      if (tried && tried.ok) {
        accepted = candidate;
      }
    }
    if (!accepted) {
      log.debug("Leaving DatabaseLogin.prepare(). Nothing accepted.");
      return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0076',
        error: 'the database accepts none of the passwords there are to ' +
               'fall back to (the store\'s, the previous value beside it, ' +
               'the one held), so ' + String(facts.username) + ' is not ' +
               'rotated' }, 'STS-SVCACCT-0076');
    }
    log.debug("Leaving DatabaseLogin.prepare(). Ready.");
    return { ok: true, accepted: accepted };
  }

  /**
   * Changes the database's role to `password`, after the push: verified by
   * a fresh login when the answer was lost, and the held password pushed
   * back when the change did not happen. Never throws.
   *
   * @param facts - the account's facts
   * @param password - the new password, already pushed
   * @param ctx - `rotatedAt`, and `accepted` (from `prepare()`)
   * @returns `{ ok, verified? }`, or `{ ok: false, code, error, restored }`
   */
  async commit(facts: Json, password: string, ctx?: Json): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering DatabaseLogin.commit().");
    const persistence = this.deps.persistence();
    // THE PASSWORD THE DATABASE ACCEPTS, found by `prepare()` with a login
    // before the push: what the store is put back to when the change does
    // not happen. The held one only for a caller that did not prepare.
    const held = String((ctx && ctx.accepted) ||
                        persistence.heldDatabasePassword() || '');
    let changed: Json;
    try {
      changed = await persistence.changeDatabasePassword(password);
    } catch (e) {
      log.debug("Caught in DatabaseLogin.commit(): " +
                ((e && e.message) || e));
      changed = { ok: false, code: 'STS-STORE-0185',
                  error: String((e && e.message) || e) };
    }
    let verified = false;
    if (!changed || !changed.ok) {
      // 1. DID IT HAPPEN ANYWAY? A lost answer is not a refusal.
      let tried: Json;
      try {
        tried = await persistence.tryDatabasePassword(password);
      } catch (e) {
        log.debug("Caught in DatabaseLogin.commit(): " +
                  ((e && e.message) || e));
        tried = { ok: false };
      }
      if (!tried || !tried.ok) {
        const why = 'the database did not take the new password (' +
          String((changed && changed.error) || 'no answer') + ')';
        // 2. PUT THE STORE BACK to what the database accepts.
        const back = await this.pushBack(facts, held, ctx);
        log.debug("Leaving DatabaseLogin.commit(). Not changed.");
        if (back.ok) {
          return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0073',
            restored: true,
            error: why + '; the password it accepts was pushed back to ' +
                   facts.destination + ' (version ' +
                   String(back.version || '?') + ')' }, 'STS-SVCACCT-0073');
        }
        // 3. THE ONE STATE THAT IS NOT "NOTHING CHANGED".
        return errorCodes.mark({ ok: false, code: 'STS-SVCACCT-0074',
          restored: false,
          error: why + ', and pushing back the password it accepts failed ' +
                 'too (' + String(back.error || 'no answer') + '): ' +
                 facts.destination + ' holds a password the database does ' +
                 'not accept. Restore the previous version of ' +
                 facts.secretName + ' there.' }, 'STS-SVCACCT-0074');
      }
      verified = true;
      log.warn('database login: the change of the database password ' +
               'answered no (' + String((changed && changed.error) || '') +
               '), and a login with the new one succeeds, so it was made.');
    }
    // THIS PROCESS DIALS WITH THE NEW ONE AT ONCE. A failed read here is
    // answered by the next refused login, which reads it again.
    try {
      await persistence.readDatabasePasswordAgain(
        'the database password was rotated');
    } catch (e) {
      log.debug("Caught in DatabaseLogin.commit(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving DatabaseLogin.commit(). Changed.");
    return { ok: true, verified: verified };
  }

  // The held password pushed back as a new version; never throws.
  private async pushBack(facts: Json, held: string, ctx?: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.pushBack().");
    const destinations = this.deps.destinations();
    if (!held || !destinations || typeof destinations.push !== 'function') {
      log.debug("Leaving DatabaseLogin.pushBack(). Nothing to push.");
      return { ok: false, error: held ? 'no destination register'
        : 'this process holds no password to push back' };
    }
    const realms = this.deps.realms();
    const out = await destinations.push(facts.destination, facts.secretName,
      { username: facts.username, password: held,
        realm: String(realms.currentId() || realms.DEFAULT_ID),
        rotatedAt: String((ctx && ctx.rotatedAt) ||
                          new Date(this.deps.now()).toISOString()),
        previous: '' },
      { ownSecret: true });
    log.debug("Leaving DatabaseLogin.pushBack(). " + !!(out && out.ok));
    return out || { ok: false };
  }

  /**
   * Makes or brings up to date, in the default realm, the destination, the
   * profile and the service account the database login is rotated through
   * — where the password is read from a secret store and a write credential
   * was delivered. Idempotent and never throws: what cannot be done is
   * logged and said in the answer, and the service starts either way.
   *
   * @param why - what asked, for the log
   * @returns a promise of `{ provisioned, reason?, changed? }`
   */
  async provision(why?: string): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering DatabaseLogin.provision().");
    let out: Json;
    try {
      out = await this.inDefault(() => this.provisionHere());
    } catch (e) {
      log.debug("Caught in DatabaseLogin.provision(): " +
                ((e && e.message) || e));
      out = { provisioned: false, code: 'STS-SVCACCT-0075',
              reason: String((e && e.message) || e) };
    }
    if (out.code) {
      log.warn(errorCodes.tag(out.code) + 'database login: the database ' +
               'password\'s rotation was not set up (' + (why || 'asked') +
               '): ' + out.reason);
    } else if (!out.provisioned) {
      log.info('database login: the database password does not rotate: ' +
               out.reason + '.');
    } else if (out.changed) {
      log.info('database login: the database password rotates as the ' +
               'service account ' + ACCOUNT + ', pushed to ' + DESTINATION +
               ' (' + (why || 'asked') + ').');
    }
    log.debug("Leaving DatabaseLogin.provision().");
    return out;
  }

  // provision(), in the default realm.
  private async provisionHere(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.provisionHere().");
    const credential = String(this.deps.config()
      .value('persistence.databasePasswordWriteCredential') || '').trim();
    const db = this.deps.persistence().databaseLoginFacts();
    const want = this.intended();
    const destinations = this.deps.destinations();
    const directory = this.deps.directory();
    const reason = !db.database ? 'this process has no database'
      : want.problem ? want.problem
      : !credential ? 'no write credential for the secret store was ' +
                      'delivered (persistence.databasePasswordWriteCredential)'
      : !destinations ? 'the secret destinations are not loaded'
      : !directory || typeof directory.createUser !== 'function'
        ? 'the directory is not loaded' : '';
    if (reason) {
      log.debug("Leaving DatabaseLogin.provisionHere(). " + reason);
      return { provisioned: false, reason: reason };
    }
    let changed = false;
    // 1. THE DESTINATION, at the location every node reads.
    const fields = Object.assign({}, want.location);
    let row = destinations.get(DESTINATION);
    if (!row) {
      const added = await destinations.act(Object.assign({
        action: 'add-destination', identifier: DESTINATION,
        name: 'The database password', credential: credential }, fields),
        { actor: 'system', via: 'startup' });
      if (!added.ok) {
        log.debug("Leaving DatabaseLogin.provisionHere(). No destination.");
        return { provisioned: false, code: 'STS-SVCACCT-0075',
                 reason: 'the destination ' + DESTINATION + ' was refused: ' +
                         (added.errors || []).join(' ') };
      }
      changed = true;
    } else {
      // A NEW CREDENTIAL IS WRITTEN; THE SAME ONE IS NOT. Opened here, for
      // this comparison, and held by nothing after it.
      let stored = '';
      try {
        stored = String(this.deps.applications()
          .secretDestinationCredentialOf(row.identifier) || '');
      } catch (e) {
        log.debug("Caught in DatabaseLogin.provisionHere(): " +
                  ((e && e.message) || e));
        stored = '';
      }
      const moved = !this.sameLocation(row, want.secretName, want);
      if (moved || stored !== credential) {
        const updated = await destinations.act(Object.assign({
          action: 'update-destination', id: row.id,
          credential: stored === credential ? '' : credential }, fields),
          { actor: 'system', via: 'startup' });
        if (!updated.ok) {
          log.debug("Leaving DatabaseLogin.provisionHere(). Not updated.");
          return { provisioned: false, code: 'STS-SVCACCT-0075',
                   reason: 'the destination ' + DESTINATION + ' could not ' +
                           'be updated: ' + (updated.errors || []).join(' ') };
        }
        changed = true;
      }
    }
    row = destinations.get(DESTINATION);
    // 2. THE PROFILE, made when absent so an operator's edit stands.
    const policy = this.deps.policy();
    const named = policy.list().some(function (one: Json) {
      return one.name === PROFILE;
    });
    if (!named) {
      const base = policy.read('default');
      const given: Json = {
        description: 'The service\'s own database login (#2412).' };
      policy.FIELDS.forEach(function (field: Json) {
        given[field.key] = base[field.key];
      });
      given.rotationEnabled = true;
      given.rotationIntervalDays = INTERVAL_DAYS;
      const saved = policy.save(PROFILE, given);
      if (!saved.ok) {
        log.debug("Leaving DatabaseLogin.provisionHere(). No profile.");
        return { provisioned: false, code: 'STS-SVCACCT-0075',
                 reason: 'the service-account profile ' + PROFILE +
                         ' was refused: ' + (saved.errors || []).join(' ') };
      }
      changed = true;
    }
    // 3. THE ACCOUNT: a person with no password, then the service account.
    const accounts = this.deps.serviceAccounts();
    if (!accounts.of(ACCOUNT) && !this.personExists(directory)) {
      const made = directory.createUser(ACCOUNT, {
        invent: false, note: 'the database login (#2412)',
        attributes: { cn: 'Database login', sn: 'Database login' } });
      if (!made || !made.ok) {
        log.debug("Leaving DatabaseLogin.provisionHere(). No person.");
        return { provisioned: false, code: 'STS-SVCACCT-0075',
                 reason: 'the person ' + ACCOUNT + ' could not be made: ' +
                         ((made && made.errors) || []).join(' ') };
      }
      changed = true;
    }
    const designated = accounts.designateDatabaseLogin(ACCOUNT, {
      destination: row.id, secretName: want.secretName, policy: PROFILE });
    if (!designated.ok) {
      log.debug("Leaving DatabaseLogin.provisionHere(). Not designated.");
      return { provisioned: false, code: 'STS-SVCACCT-0075',
               reason: designated.error };
    }
    log.debug("Leaving DatabaseLogin.provisionHere(). Provisioned.");
    return { provisioned: true, changed: changed || designated.changed };
  }

  // Whether the account's person entry is there already.
  private personExists(directory: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.personExists().");
    const out = !!(directory && typeof directory.existingUserEntry ===
                   'function' && directory.existingUserEntry(ACCOUNT));
    log.debug("Leaving DatabaseLogin.personExists(). " + out);
    return out;
  }

  /**
   * The database login's rotation as the console's Secret store page and
   * `GET /admin-api/secrets` draw it: whether it is on, why not, the
   * account, its destination, the last rotation and the next due.
   *
   * @returns the view
   */
  view(): Json {
    const { log } = this.deps;
    log.debug("Entering DatabaseLogin.view().");
    const out = this.inDefault(() => {
      const accounts = this.deps.serviceAccounts();
      const facts = accounts.list().filter(function (one: Json) {
        return one.target === 'database-login';
      })[0] || null;
      const db = this.deps.persistence().databaseLoginFacts();
      const want = this.intended();
      const view: Json = {
        on: false, offReason: '', offReasonKey: null,
        account: facts ? facts.username : null,
        destination: facts ? facts.destination || null : null,
        secretName: facts ? facts.secretName || null : null,
        provider: want.provider, engine: db.engine || null,
        rotatedAt: null, nextDueAt: null, intervalDays: null,
        failures: facts ? facts.rotation.failures : 0,
        // WHEN, AND NOT WHICH CODE (the review of #2412): a code is recorded
        // and never sent (root CLAUDE.md), and this answer is no audit
        // page; the failure's code is on its audit row.
        lastAttemptAt: facts && facts.rotation.lastAttempt
          ? new Date(facts.rotation.lastAttempt).toISOString() : null };
      // THE REASON NAMES THE FIX, AND ITS CATALOG KEY TRAVELS WITH IT
      // (#2006): the console draws the key in the page's language, the
      // English sentence is for the API's reader and the log.
      if (!facts) {
        view.offReason = !db.database ? 'this process has no database'
          : want.problem ? want.problem
          : 'no write credential for the secret store was delivered ' +
            '(persistence.databasePasswordWriteCredential); run the OpenBao ' +
            'seeder with the root token (STS_BAO_DATABASE_ROTATION) to ' +
            'deliver one';
        view.offReasonKey = !db.database
          ? 'consoleSecrets.login.why.noDatabase'
          : want.problem ? (want.reasonKey || null)
          : 'consoleSecrets.login.why.noCredential';
        return view;
      }
      const policy = this.deps.policy();
      const rotation = policy.rotation(policy.profileForReference(
        facts.policy || '', facts.username));
      view.intervalDays = Math.round(rotation.intervalMs / 86400000);
      const last = DatabaseLogin.timeOf(facts.rotatedAt);
      view.rotatedAt = last ? new Date(last).toISOString() : null;
      const refused = this.refusal(facts);
      // A DESTINATION THE REFUSAL DID NOT REJECT IS ENOUGH (#2556). The
      // profile's switch does not stop the hourly job, so this view does
      // not say the profile is off while the job would still rotate it.
      if (refused) {
        view.offReason = refused.why;
        view.offReasonKey = refused.reasonKey || null;
      } else {
        view.on = true;
        view.nextDueAt = new Date(last ? last + rotation.intervalMs
                                       : this.deps.now()).toISOString();
      }
      return view;
    });
    log.debug("Leaving DatabaseLogin.view(). on=" + out.on);
    return out;
  }

  /**
   * A stored GeneralizedTime as epoch milliseconds, or 0.
   *
   * @param value - `YYYYMMDDHHMMSS…`
   * @returns the instant, or 0
   */
  static timeOf(value: unknown): number {
    log.debug("Entering DatabaseLogin.timeOf().");
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/
      .exec(String(value || ''));
    log.debug("Leaving DatabaseLogin.timeOf().");
    return m ? Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]),
                        Number(m[4]), Number(m[5]), Number(m[6])) : 0;
  }
}

const slot = new InstanceSlot<DatabaseLogin>(
  'common/database_login',
  () => new DatabaseLogin(DatabaseLogin.defaultDeps()),
  null,
  log);

slot.buildNowUnlessDeferred();

/**
 * The service's own database login, rotated as a service account (#2412).
 * The exports forward to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  DatabaseLogin: DatabaseLogin,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: DatabaseLogin): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  ACCOUNT: DatabaseLogin.ACCOUNT,
  DESTINATION: DatabaseLogin.DESTINATION,
  PROFILE: DatabaseLogin.PROFILE,
  intended: slot.forward('intended'),
  refusal: slot.forward('refusal'),
  commit: slot.forward('commit'),
  provision: slot.forward('provision'),
  view: slot.forward('view')
};
