// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: service_state.ts
//
// ---------------------------------------------------------------------------
// BRINGING THIS PROCESS'S STATE UP, IN THE ONE ORDER THERE IS.
//
// Five asynchronous steps — the store, the signing keys, the minted rows,
// coordination and the certificate authority, with the cluster's settings
// agreement, shared secrets and key settle between them (#46) — and **the
// order between them is a dependency rather than a preference**: each one's
// argument is written out below, where it has always been. It was four until
// the certificate authority joined on 2026-09-11. The sequence lived in
// `server.js` until 2026-09-07 and moved here for the reason
// `protocol_stack.ts` moved: it acquired a second reader.
//
// `server.js` runs it and then binds the sockets. `common/request_worker.ts`
// runs it and binds none of them — and it MUST run it, which is the whole
// reason this file exists. A worker that skipped these steps would come up with
// an empty store, no signing keys, none of what this service minted, and — the
// one that matters for dispatch — **no coordination**, so it would hold its own
// private copy of the directory and never see another process's writes.
//
// A second copy of this sequence would be a second answer to "is this process
// up to date", and the two would disagree in the way that is hardest to see:
// one process coordinating and another quietly not.
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `ServiceState` takes the store, the keystore, the certificate
// authority, the realm registry, `helpers`, the two cluster libraries and the
// logger through its constructor, and `start()` runs the same chain in the
// same order. The module still exports `start` from a TRANSITIONAL instance,
// built from the real modules at the bottom, for `server.js`, which is not
// converted, and `common/request_worker.ts`, a process entry point that
// requires it before any composition root has run; it goes when the
// composition root exists. Requiring it still starts nothing.
// ---------------------------------------------------------------------------

import persistence = require('../persistence/persistence');
// The keystore, for the product-mode key material. A LEAF (rule 3).
import keystore = require('./keystore');
// The certificate authority. A LEAF (rule 3w): it registers no route, so
// requiring it here moves nothing — and it is required AFTER the keystore
// because it is built out of what that module opens.
import pki = require('./pki');
import realms = require('./realms');
// For the key sets `pki.start()` certifies. Required here and NOT from
// `pki.js` — see the `keySetFor` note below.
import helpers = require('./helpers');
// THE CLUSTER (2026-09-14, #46): the settings agreement and the shared secrets,
// both of which need the key-encryption key the keystore opens. Libraries; see
// cluster/cluster.js and cluster/cluster_secrets.ts.
import cluster = require('../cluster/cluster');
import clusterSecrets = require('../cluster/cluster_secrets');

// What a `ServiceState` needs from the rest of the service, each named for
// the module that supplies it today.
interface ServiceStateDeps {
  persistence: typeof persistence;
  keystore: typeof keystore;
  pki: typeof pki;
  realms: typeof realms;
  helpers: typeof helpers;
  cluster: typeof cluster;
  clusterSecrets: typeof clusterSecrets;
  // The service's shared logger.
  log: { debug(message: string): void; info(message: string): void };
}

/**
 * Brings a process's state up in the one order there is: the store, the
 * signing keys, the cluster's agreement and shared secrets, the minted rows,
 * coordination and the certificate authority.
 *
 * Both `server.js` and every request worker run it, so the two cannot
 * disagree about whether a process is up to date.
 */
class ServiceState {
  /**
   * Builds the instance over its dependencies.
   *
   * @param deps - the store, the keystore, the certificate authority, the realm
   *   registry, `helpers`, the two cluster libraries and the logger
   */
  constructor(private readonly deps: ServiceStateDeps) {
    deps.log.debug("Entering ServiceState.constructor().");
    deps.log.debug("Leaving ServiceState.constructor().");
  }

  // ---------------------------------------------------------------------------
  // ONE KEY SET PER REALM BEFORE ANYTHING IS SERVED (2026-09-14, #46 section
  // 1).
  //
  // A realm's signing keys are made inside a PROPERTY READ and written
  // afterwards, and since #46 the write is where the store decides whose set a
  // realm has (`keystore.js`, first writer wins) — so between the generation
  // and the commit a process may hold a set it is about to be told to drop. For
  // a realm made at runtime that window is the one this service always had
  // inside a container. For a COLD START it would be every node's first
  // seconds: N nodes against an empty store, N sets, each node signing with its
  // own until its write lands.
  //
  // So the keys are made — or restored — here, and the writes are AWAITED,
  // after the change log is being followed and before the certificate authority
  // certifies them and the listener binds. Every realm in active-active mode,
  // where another node may be serving any of them; the default realm alone
  // otherwise, which `pki.start()` below makes anyway and which is the one a
  // person waits on. Where nothing arbitrates — development, `ldif`, keys not
  // persisted — nothing is made here that was not made before.
  // ---------------------------------------------------------------------------
  /**
   * Makes or restores the signing keys of every realm (the default realm
   * alone unless active-active) and awaits their writes to the store, so that
   * no node signs with a set the store is about to replace.
   *
   * Does nothing when the keystore does not arbitrate.
   * @returns a promise of the keystore's settle outcomes, or null
   */
  settleSigningKeys(): Promise<any> {
    const { log, keystore, cluster, realms, helpers } = this.deps;
    log.debug("Entering ServiceState.settleSigningKeys().");
    if (typeof keystore.arbitrates !== 'function' || !keystore.arbitrates()) {
      log.debug("Leaving ServiceState.settleSigningKeys(). The store does " +
                "not arbitrate.");
      return Promise.resolve(null);
    }
    const ids = cluster.isActiveActive()
      ? realms.list().map(function (one: any) {
        return one.id === realms.DEFAULT_ID ? '' : one.id;
      })
      : [''];
    if (ids.indexOf('') < 0) {
      ids.unshift('');
    }
    log.debug("Leaving ServiceState.settleSigningKeys(). " + ids.length +
              " realm(s).");
    // **THE SETS A NODE HAS TO MAKE ARE MADE OFF THE EVENT LOOP FIRST**
    // (2026-09-14). This node has JOINED by now and is heartbeating, and a
    // realm with nothing stored — every realm created at runtime and never used
    // — used to be generated here back to back on this thread: twenty of them
    // are longer than `cluster.nodeTtlMs`, and the node lost the membership it
    // had just taken. `helpers.prepareKeySet()` argues it; what the loop below
    // then does is a restore or a map lookup.
    return helpers.prepareKeySets(ids).then(function () {
      ids.forEach(function (id) {
        try {
          helpers.stsKeysFor.of(id);
        } catch (e) {
          // A realm that went between list() and here. Its keys, if it comes
          // back, are made on first use the way a runtime realm's are.
          log.debug("Caught in ServiceState.settleSigningKeys(): " +
                    ((e && e.message) || e));
        }
      });
      return keystore.settleAll();
    }).then(function (outcomes: any[]) {
      const adopted = (outcomes || []).filter(function (one: any) {
        return one && one.adopted;
      }).length;
      log.info('service_state: the signing keys of ' + ids.length +
               ' realm(s) are settled with the store before anything is ' +
               'served' +
               (adopted ? '; ' + adopted + ' set(s) another node had ' +
                          'written first were adopted' : '') + '.');
      return outcomes;
    });
  }

  /**
   * Runs the whole start-up chain in order, before any listener binds.
   *
   * A failure to open the store, read the signing keys, agree the cluster's
   * settings, read the shared secrets or restore minted rows rejects (fatal);
   * coordination and the certificate authority report and carry on.
   * @returns a promise of `{ started, keys, minted, coordinating, pki }`
   */
  // THE BUILT-IN APPLICATIONS AND NATIVE ROLES, SEEDED AGAIN ONCE THE STORE
  // HAS RESTORED THE DIRECTORY (2026-10-10). `ldap_server.js` seeds them when
  // it is required, which is before `persistence.start()`; the restore then
  // REPLACES each realm's directory with what the store holds, so an entry
  // the store never held — the embedded debugger's two applications, on a
  // deployment whose store predates them — was seeded, thrown away and never
  // written down, on every start. Both seeds create only what is missing, so
  // running them again here changes nothing that exists; it comes after the
  // keystore because a seeded registration's access token is sealed, and
  // after coordination so the writes go through the change log like any
  // other. Never fatal: a seed that fails says so and the service starts.
  /**
   * Seeds the built-in applications and native roles again in every realm,
   * after the store has restored the directory.
   */
  reseedAfterRestore(): void {
    const { log, realms } = this.deps;
    log.debug("Entering ServiceState.reseedAfterRestore().");
    try {
      const applications = require('./applications');
      const roles = require('./roles');
      realms.list().forEach(function (realm: any) {
        realms.run(realm, function () {
          applications.seedInternalApplications({
            scope: realm.id === realms.DEFAULT_ID ? 'default' : 'every' });
          roles.seedNativeRoles();
        });
      });
    } catch (e) {
      log.debug("Caught in ServiceState.reseedAfterRestore(): " +
                ((e && e.message) || e));
      helpers.log.warn(require('./error_codes').tag('STS-REG-0002') +
               'applications: the built-in ' +
               'applications could not be seeded again after the store was ' +
               'restored: ' + ((e && e.message) || e));
    }
    log.debug("Leaving ServiceState.reseedAfterRestore().");
  }

  // `opts.beforeMinted(keys)` (2026-10-21): called once the store, the
  // signing keys and the shared secrets are in place and before this
  // process restores what it minted — the point at which the front process
  // may start its request workers, whose own restores then run beside this
  // one (`server.js`). Its return is ignored; a throw is the caller's.
  /**
   * Starts the append-only audit log once the minted state is restored
   * (#1616): this process's stored events back into its ring and, in the
   * front process, the old segments copied and the privileges asked.
   * Never rejects.
   *
   * @returns a promise that settles when it is done
   */
  startAuditLog(): Promise<void> {
    helpers.log.debug("Entering ServiceState.startAuditLog().");
    const front = require('worker_threads').isMainThread;
    const store = require('../persistence/audit_store');
    const errorCodes = require('./error_codes');
    // Retention, a cluster job, registered in every process: a cluster
    // job's body is handed to a worker, which must know it (#408).
    store.registerJobs();
    // ASKED IN EVERY PROCESS, because `/admin/mode` may be answered by any
    // of them; SAID by the front process alone, once.
    const probe = store.privileges(true).then(function (p: any) {
      if (front && p && p.present && p.writable) {
        helpers.log.warn(errorCodes.tag('STS-AUDIT-0019') + 'audit: this ' +
          'service\'s database role can change or delete rows of ' +
          'sts_audit, so the audit log is not append-only here (ASVS 5.0.0 ' +
          '16.4.2): the role owns the table, or holds UPDATE, DELETE or ' +
          'TRUNCATE on it. Run the schema script ' +
          '(postgres/schema.sql or postgres/upgrade-1.1.0.sql, or ' +
          'MariaDB\'s) as the table owner, and connect as the application ' +
          'role it makes. /admin/mode reports it.');
      }
      if (front && p && p.present && p.functions && p.floor === false) {
        helpers.log.warn(errorCodes.tag('STS-AUDIT-0024') + 'audit: ' +
          'the functions rows leave sts_audit through lack the thirty-day ' +
          'floor (#2403) or the database-recorded realm removal time ' +
          '(#2585), so this role could remove audit rows: the store ran an ' +
          'earlier copy of the upgrade script. Run upgrade-1.1.0.sql again ' +
          'as the table owner. /admin/mode reports it.');
      }
      if (front && p && p.present && !p.functions) {
        helpers.log.warn(errorCodes.tag('STS-AUDIT-0022') + 'audit: ' +
          'sts_audit is there and its two functions are not, so retention ' +
          'cannot remove old rows. Run the schema script as the table owner.');
      }
      return p;
    }, function (e: any) {
      helpers.log.debug("Caught in ServiceState.startAuditLog(): " +
                        ((e && e.message) || e));
      return null;
    });
    helpers.log.debug("Leaving ServiceState.startAuditLog().");
    return probe.then(function () {
      return require('./audit').restoreFromStore({ migrate: front });
    }).then(function () {
      return undefined;
    }, function (e: any) {
      helpers.log.debug("Caught in ServiceState.startAuditLog(): " +
                        ((e && e.message) || e));
      return undefined;
    });
  }

  start(opts?: { beforeMinted?: (keys: any) => void }): Promise<any> {
    const { log, persistence, keystore, cluster, clusterSecrets, pki, realms,
            helpers } = this.deps;
    const self = this;
    log.debug("Entering ServiceState.start().");
    log.debug("Leaving ServiceState.start().");
    return persistence.start().then(function (started) {
      // THE SEQUENCE NUMBERS' FIRST BLOCKS (#465), leased the moment the
      // store is open and before anything is recorded on it, so the audit
      // log and the delegation register number their rows uniquely across
      // every process from the first one. NEVER FATAL: without a shared
      // store, or when the lease fails, each keeps its own counter and the
      // allocator says so (common/seq_allocator.ts).
      return require('./seq_allocator').start().then(function () {
        return started;
      });
    }).then(function (started) {
    // THE SIGNING KEYS, AFTER THE STORE AND BEFORE ANYTHING SIGNS.
    //
    // It is a second asynchronous step in the same chain for the same reason
    // the first one is: reading a key-encryption key from AWS, GCP, Azure or
    // Vault is a network call, and `helpers.js` builds a key set inside a
    // PROPERTY READ that cannot await. So everything asynchronous happens here,
    // and what is left is a synchronous map lookup.
    //
    // **A FAILURE HERE IS FATAL AND FALLS INTO THE SAME catch.** A product-mode
    // service that cannot read its signing keys and starts anyway generates new
    // ones, and every token, assertion and signed document it ever issued stops
    // verifying — silently, at somebody else's relying party. Refusing to start
    // is the only honest answer, and it is the same argument persistence makes
    // about its own store one line up.
    return keystore.start().then(function (keys) {
      // -----------------------------------------------------------------------
      // THE CLUSTER'S TWO STEPS THAT NEED THE KEY-ENCRYPTION KEY (2026-09-14,
      // #46), and both are FATAL like the keystore above.
      //
      // AGREEMENT: this node's keyed fingerprint of the settings every node
      // must share is compared with every live node's. A node with a different
      // krbtgt password seals tickets nobody else can open, and it must find
      // that out here rather than from a client.
      //
      // THE SHARED SECRETS: the CSRF key, the ACME nonce key and their siblings
      // are read (or, first, written) before anything is served, so this
      // process's first form is already one every node can verify.
      // -----------------------------------------------------------------------
      return cluster.agree(keystore).then(function () {
        return clusterSecrets.start(keystore);
      }).then(function () {
        return keys;
      });
    }).then(function (keys) {
      // -----------------------------------------------------------------------
      // AND THEN WHAT THIS PROCESS MINTED — A THIRD ASYNCHRONOUS STEP, AND IT
      // CANNOT BE ANYTHING ELSE (2026-09-06).
      //
      // Every persisted minted row is sealed under the key-encryption key, and
      // that key does not exist until the line above has resolved — reading it
      // from AWS, GCP, Azure or Vault is a network call. So this cannot join
      // `persistence.start()`'s chain, where the directory, the realms and the
      // settings are restored: it has to come after the keystore.
      //
      // AND BEFORE `bind()`, which is the half that matters to somebody using
      // the service. The listener opens with the sessions already back, so a
      // browser that was signed in before the restart is signed in on its next
      // request rather than being turned away and let in a moment later.
      //
      // **A FAILURE HERE IS FATAL AND FALLS INTO THE SAME catch**, for the
      // keystore's reason read one step along: a process that was told to
      // persist its sessions and comes up empty while presenting itself as the
      // one that was persisting has lost them, silently, and the only place
      // that would ever show is somebody being signed out for no reason. It
      // does nothing at all in development mode, in memory mode and on an ldif
      // store — see persistence_minted.js, which says which and why.
      // -----------------------------------------------------------------------
      if (opts && typeof opts.beforeMinted === 'function') {
        opts.beforeMinted(keys);
      }
      return persistence.restoreMinted().then(function (mintedResult) {
        // THE APPEND-ONLY AUDIT LOG (#1616), with the minted state back: this
        // process's own newest events into its ring, and — in the front
        // process only, which every worker's start follows — the old ring's
        // segments copied into `sts_audit` once and the role's privileges on
        // it asked, which `/admin/mode` reports (STS-AUDIT-0019). Never
        // fatal: the service starts either way and says what it found.
        return self.startAuditLog().then(function () {
          return mintedResult;
        });
      }).then(function (mintedResult) {
        // ---------------------------------------------------------------------
        // AND THEN COORDINATION, WHICH IS LAST AND HAS TO BE.
        //
        // The follower is armed here, after every restore. The high-water
        // mark it starts from was taken when the store opened, before any
        // of those reads (#619, #804): a change committed during the
        // restore is above that mark and is applied, and applying one the
        // restore already read is the applier reading the current row.
        // Arming the follower any earlier would apply into a store this
        // process had not restored yet. Taking the mark HERE, after the
        // reads, is the gap: a change committed after a table was read and
        // before this call is in neither.
        //
        // **A FAILURE HERE IS NOT FATAL, WHICH IS THE OPPOSITE OF THE TWO STEPS
        // ABOVE**, and the asymmetry is the argument: a process that cannot
        // read its own signing keys is lying about what it issues, and a
        // process that cannot read the change log is simply the process this
        // service was before 2026-09-06 — correct about its own copy, and alone
        // with it. It starts, says so loudly, and keeps trying on its timer.
        // ---------------------------------------------------------------------
        return persistence.coordinate().then(function (coordinating) {
          self.reseedAfterRestore();
          return self.settleSigningKeys().then(function () {
            return coordinating;
          });
        }).then(function (coordinating) {
        // ---------------------------------------------------------------------
        // AND THEN THE CERTIFICATE AUTHORITY — A FIFTH STEP, AFTER THE KEYSTORE
        // AND BEFORE ANYTHING BINDS (2026-09-11).
        //
        // **AFTER, because it is built out of key material the keystore has to
        // have opened first**, and it is written back through that same sealed
        // row family. **BEFORE the listener, because every key pair this
        // service generates is a leaf of it** — a request answered before the
        // tree exists would be answered with a self-signed certificate that a
        // moment later stops being the published one.
        //
        // **A FAILURE HERE IS NOT FATAL, which is the coordination step's
        // asymmetry and not the keystore's.** A service whose certificate
        // authority could not be built answers correctly with self-signed keys
        // — which is exactly what this service did for its whole life until
        // this date — where a service that cannot read its signing keys is
        // lying about what it issues. `pki.start()` says so loudly and returns.
        // ---------------------------------------------------------------------
        // **THE REALM IDS COME FROM `list()` AND THE DEFAULT ONE IS RENAMED.**
        // That function reports the default realm as `default` because it is a
        // LABEL on a page; the realm's actual id is the empty string, and
        // `pki.start()` is addressing a store. Passing `default` through would
        // build a branch for a realm nobody is ever in.
        return pki.start({ realmIds: realms.list().map(function (one: any) {
          return one.id === realms.DEFAULT_ID ? '' : one.id;
        }),
          // **THE KEY SETS ARE HANDED OVER RATHER THAN FETCHED**, because
          // `pki.js` must not require `helpers.js` — that file reaches for this
          // one lazily from inside a property read, and a require the other way
          // at load time would put a certificate authority in front of every
          // in-process caller of helpers. This is the one place that knows
          // both, so this is where they meet.
          keySetFor: function (realmId: string) {
            log.debug("Entering keySetFor().");
            log.debug("Leaving keySetFor().");
            return helpers.stsKeysFor.of(realmId);
          },
          // **AND THE ASK-DO-NOT-TAKE HALF OF IT (2026-09-12).** `.of()` MAKES
          // a key set when this process has none, so the realm watcher in
          // `pki.js` was creating a realm's signing keys in every process that
          // saw the realm appear rather than certifying keys that existed —
          // four processes, four key sets, arbitrated away afterwards.
          // `.existing()` is the cache itself, so this answers the question
          // without filling it. `pki.js`'s watcher carries the measurement.
          keySetHeldFor: function (realmId: string) {
            log.debug("Entering keySetHeldFor().");
            const held = helpers.stsKeysFor.existing();
            log.debug("Leaving keySetHeldFor().");
            return !!(held && typeof held.has === 'function' &&
                      held.has(String(realmId || '')));
          }
        })
            .then(function (pkiResult) {
          // -------------------------------------------------------------------
          // **AND THE LISTENER'S CERTIFICATE IS IN THE STORE BEFORE IT IS
          // SERVED (#162, 2026-10-05).** `pki.start()` certifies this
          // process's listener under the ONE process branch every node
          // shares, and queues the row's write. The certificate names the
          // SERVICE's OCSP address, so the moment this node serves it a
          // relying party may ask ANY node about it — and the answering node
          // can only find the serial in the store once this write has landed
          // (`pki_revocation.js`'s `catchUpWithTheStore()` is the reader's
          // half). Where the row is not merged there is nobody else to tell,
          // and this resolves at once.
          // -------------------------------------------------------------------
          const merges = typeof keystore.mergesPkiRows === 'function' &&
                         keystore.mergesPkiRows();
          const landed = merges && typeof keystore.pkiSettled === 'function'
            ? Promise.resolve(keystore.pkiSettled(pki.PROCESS_SCOPE))
              .catch(function (e: any) {
                // The write's own failure is the keystore's to report and
                // retry; the start carries on, as it does for a PKI failure.
                log.debug("Caught in ServiceState.start(): " +
                          ((e && e.message) || e));
                return null;
              })
            : Promise.resolve(null);
          return landed.then(function () {
            // Block leases a previous life of this origin still holds
            // (#884). The origin is adopted and the node has joined by
            // here, and the sockets bind only after this promise resolves.
            // A failure is logged and does not stop the start.
            return self.reclaimStatusBlocks().then(function () {
              return { started: started, keys: keys, minted: mintedResult,
                       coordinating: coordinating, pki: pkiResult };
            });
          });
        });
        });
      });
    });
    });
  }

  // Releases access-token status-list blocks a previous life of this origin
  // still holds (#884), and registers the reap job. Never rejects: a failure
  // is logged under STS-OAUTH-1008 and the start continues.
  private reclaimStatusBlocks(): Promise<void> {
    const { log, helpers } = this.deps;
    log.debug("Entering ServiceState.reclaimStatusBlocks().");
    log.debug("Leaving ServiceState.reclaimStatusBlocks().");
    return Promise.resolve().then(function () {
      const status = require('../oauth-oidc/access_token_status');
      if (typeof status.ensureReapJob === 'function') {
        status.ensureReapJob();
      }
      if (typeof status.reclaimAbandoned === 'function') {
        return status.reclaimAbandoned({ bareOwn: true });
      }
      return 0;
    }).then(function () {
      return undefined;
    }, function (e: any) {
      // The status list logs its own failure and resolves. This is the
      // start's backstop when the require or the registration throws: the
      // process still serves, and the blocks stay until they expire.
      log.debug("Caught in ServiceState.reclaimStatusBlocks(): " +
                ((e && e.message) || e));
      helpers.log.warn(require('./error_codes').tag('STS-OAUTH-1008') +
               'access-token status: releasing block leases held by a ' +
               'stopped process failed at start: ' +
               ((e && e.message) || e) + '. They stay until they expire.');
    });
  }
}
// THE TRANSITIONAL INSTANCE — see the header. Built from the real modules, as
// the composition root will build one.
const serviceState = new ServiceState({
  persistence: persistence,
  keystore: keystore,
  pki: pki,
  realms: realms,
  helpers: helpers,
  cluster: cluster,
  clusterSecrets: clusterSecrets,
  log: helpers.log
});

/**
 * Bringing this process's state up, in the one order there is.
 *
 * `start` is bound to a transitional instance built from the real modules.
 * @namespace
 */
export = {
  ServiceState: ServiceState,
  start: serviceState.start.bind(serviceState) as ServiceState['start'],
  reseedAfterRestore: serviceState.reseedAfterRestore.bind(serviceState) as
    ServiceState['reseedAfterRestore']
};
