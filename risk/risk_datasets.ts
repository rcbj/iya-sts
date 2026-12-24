// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk/risk_datasets.ts
//
// ===========================================================================
// THE EXTERNAL DATASETS A RISK SCORE READS (#62 P1, 2026-09-22).
//
// Geolocation, the network an address belongs to (its ASN), Tor exits, IP
// reputation, and an operator's own allow and deny lists. `risk/CLAUDE.md`
// argues the design; #62's plan, §6 and §7, is where it was agreed. The rules
// this file enforces, in the order a version meets them:
//
//   1. **THE SERVICE FETCHES NOTHING.** A dataset arrives as a FILE — pulled
//      into the database at install time by `risk_install.ts` (an operator's
//      tool, under the provider terms the operator accepted), uploaded on
//      Monitoring → Risk or `/admin-api/risk`, or dropped in
//      `risk.datasetsDirectory` with a manifest — and is imported before any
//      lookup reads it. This file opens no connection to any provider, and
//      no dataset is ever shipped with iya-sts (`risk_terms.ts`).
//   2. **A VERSION IS VERIFIED BEFORE IT IS ACTIVE.** The file's SHA-256 is
//      checked against the one its manifest names; a version with more than
//      `risk.datasetShrinkLimitPercent` fewer rows than the active one is
//      refused, because that is what a truncated download looks like. A
//      refused version is KEPT with its reason and the active one stays.
//   3. **ONE VERSION IS ACTIVE, AND THE LAST ONE IS KEPT.** Activation names
//      the new version and remembers the one it replaced, so rollback is one
//      action; a superseded version's rows go after
//      `risk.supersededRetentionDays` (GeoLite2's licence says thirty).
//   4. **STALE DATA COUNTS FOR NOTHING, AND NEVER FOR A REFUSAL.** A lookup
//      leaves out any dataset older than its staleness limit and says it did;
//      a missing dataset is simply absent. Neither can stop anybody signing
//      in, and neither can stop this service starting.
//
// Every version is a row in `sts_risk_dataset_versions` with its provider,
// licence, attribution, checksum, row count and state; `risk_store.ts` keeps
// the same shapes in memory where there is no database.
//
// A LIBRARY (rule 3): it registers no route. Its two scheduler jobs are
// registered when its instance is wired, in every process, as the scheduler
// asks (`cluster/CLAUDE.md`).
// ===========================================================================

import bunyan = require('bunyan');
import fs = require('fs');
import path = require('path');
import readline = require('readline');
import config = require('../common/config');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import cacheRegistry = require('../common/cache_registry');
import InstanceSlot = require('../common/instance_slot');
import riskStore = require('./risk_store');
import riskTerms = require('./risk_terms');
// The one expansion path (#215): a gzip or zip file, whichever door it came
// through, is expanded by `risk_expand.ts` as its lines are read.
import RiskExpand = require('./risk_expand');
import truststores = require('../common/truststores');

const log = bunyan.createLogger({ name: 'sts-risk-datasets' });
config.registerLogger(log);

type Json = any;

// ---------------------------------------------------------------------------
// THE DATASETS THIS SERVICE KNOWS, and what each is. `stale` names the
// setting that ages it (`never` for an operator's own list). An operator
// list is per realm; every other dataset is the whole service's.
// ---------------------------------------------------------------------------
/**
 * The datasets this service knows, and what each is: its kind, the setting
 * that ages it, and whether it is per realm.
 */
const CATALOGUE: Record<string, Json> = {
  'geo.city': { kind: 'geo', title: 'Geolocation (city)', stale: 'geo',
    formats: ['dbip-city-csv'],
    what: 'Country, region and city of an address, with coordinates. The ' +
          'city and coordinates are often wrong by tens of kilometres; the ' +
          'country is dependable.' },
  'geo.country': { kind: 'geo', title: 'Geolocation (country)', stale: 'geo',
    formats: ['dbip-country-csv', 'ipinfo-lite-csv'],
    what: 'The country of an address. Used where no city dataset is active.' },
  'asn': { kind: 'asn', title: 'Network (ASN)', stale: 'geo',
    formats: ['dbip-asn-csv', 'ipinfo-lite-csv'],
    what: 'The autonomous system an address is announced by, and who runs ' +
          'it — the signal that stays true behind a VPN or a mobile network ' +
          'when the city does not.' },
  'iplist.tor-exit': { kind: 'iplist', title: 'Tor exit nodes',
    category: 'tor-exit', stale: 'iplist', formats: ['ip-list'],
    provider: 'tor-project',
    what: 'Addresses the Tor Project publishes as exits. Worth little a few ' +
          'hours after it was published.' },
  'iplist.reputation': { kind: 'iplist', title: 'IP reputation',
    category: 'reputation', stale: 'iplist', formats: ['ip-list'],
    provider: 'firehol',
    what: 'A curated reputation list (FireHOL level 1, say). A score input ' +
          'and never a deny list: these lists are built from many sources of ' +
          'uneven quality. Never counted for a private, loopback, ' +
          'link-local or reserved address: FireHOL\'s level 1 lists the ' +
          'bogons.' },
  'iplist.operator-deny': { kind: 'iplist', title: 'Operator deny list',
    category: 'operator-deny', stale: 'never', perRealm: true,
    formats: ['ip-list'], provider: 'operator',
    what: 'Networks this realm\'s operator says are hostile.' },
  'iplist.operator-allow': { kind: 'iplist', title: 'Operator allow list',
    category: 'operator-allow', stale: 'never', perRealm: true,
    formats: ['ip-list'], provider: 'operator',
    what: 'Networks this realm\'s operator vouches for — a corporate egress, ' +
          'a VPN concentrator.' },
  // THE FIDO METADATA SERVICE (#62 P5): every certified authenticator model,
  // by AAGUID, and what is known about it — above all whether it has been
  // REVOKED or its keys reported compromised. One signed BLOB, verified
  // (`pki.verifyFidoMdsBlob()`, then revocation) before anything is kept;
  // only the LATEST is kept, as FIDO's terms require (`latestOnly`), and it
  // is stale past its own `nextUpdate` plus `risk.mdsStaleGraceDays`.
  'fido.mds3': { kind: 'fido', title: 'FIDO authenticator metadata (MDS3)',
    stale: 'fido', formats: ['fido-mds3-jwt'], provider: 'fido-mds3',
    latestOnly: true,
    what: 'Every FIDO-certified authenticator model and its status reports. ' +
          'A security key whose model the metadata reports REVOKED or ' +
          'compromised is a risk signal; the rest is shown, not scored.' },
  // GOOGLE'S ANDROID KEY ATTESTATION STATUS LIST (#256): which attestation
  // certificates Google has REVOKED or SUSPENDED, by serial number. An
  // Android chain is looked up certificate by certificate
  // (`lookupAttestationSerials()`, asked by `common/attestation_revocation.ts`)
  // at a device's registration and at a WebAuthn `android-key` statement.
  // Kept as keyed rows in the table the MDS3 entries use (`rowKind`), the
  // latest list only; stale after `devices.androidStatusStaleHours`.
  'android.attestation-status': { kind: 'android-status', rowKind: 'fido',
    title: 'Android key attestation status (Google)', stale: 'android',
    formats: ['android-attestation-status-json'],
    provider: 'google-android-attestation', latestOnly: true,
    what: 'The Android attestation certificates Google has revoked or ' +
          'suspended — a leaked batch key, a compromised intermediate. An ' +
          'Android chain naming one is not attested.' }
};

// WHO A DATASET COMES FROM, AND ON WHAT TERMS, is `risk_terms.ts`'s: the
// provider table, the licence links a result is credited with, and the
// recorded acceptance without which no provider's data is imported (the two
// licence reviews on #62).
/** The dataset providers and their terms, from `risk_terms.ts`. */
const PROVIDERS = riskTerms.PROVIDERS;

// ---------------------------------------------------------------------------
// THE FORMATS A FILE MAY BE IN, and whose data each one normally carries.
// An IP list names no provider of its own: the dataset says (a Tor list is
// the Tor Project's, a reputation list FireHOL's) and the importer may say
// otherwise.
// ---------------------------------------------------------------------------
/** The formats a dataset file may be in, and whose data each carries. */
// The datasets this service downloads itself, and how (#1157's Reload): the
// setting holding the address, the setting capping the body, what is asked
// for, and whether the text is trimmed — as the scheduled job does, so a
// reload's digest is comparable with the one the job recorded.
const DOWNLOADS: Record<string, Json> = {
  'android.attestation-status': { setting: 'devices.androidStatusUrl',
    cap: 'devices.androidStatusMaxBytes', accept: 'application/json',
    trim: false },
  'fido.mds3': { setting: 'risk.mdsUrl', cap: 'risk.mdsMaxBytes',
    accept: 'application/jwt, application/octet-stream, */*', trim: true }
};

const FORMATS: Record<string, Json> = {
  'dbip-city-csv': { provider: 'dbip-lite',
    what: 'DB-IP Lite "IP to City": start, end, continent, country, region, ' +
          'city, latitude, longitude; no header.' },
  'dbip-country-csv': { provider: 'dbip-lite',
    what: 'DB-IP Lite "IP to Country": start, end, country; no header.' },
  'dbip-asn-csv': { provider: 'dbip-lite',
    what: 'DB-IP Lite "IP to ASN": start, end, ASN, organisation; no header.' },
  'ipinfo-lite-csv': { provider: 'ipinfo-lite',
    what: 'IPinfo Lite, with its header row: network, country, ' +
          'country_code, continent, continent_code, asn, as_name, as_domain.' },
  'fido-mds3-jwt': { provider: 'fido-mds3',
    what: 'The MDS3 BLOB exactly as FIDO publishes it: one signed JWT, whose ' +
          'x5c chain must end at the FIDO root.' },
  'android-attestation-status-json': { provider: 'google-android-attestation',
    what: 'Google\'s attestation status list as it publishes it: a JSON ' +
          'object whose `entries` are keyed by a certificate\'s serial ' +
          'number in lower-case hexadecimal, each with a `status` ' +
          '(REVOKED or SUSPENDED) and a `reason`.' },
  'ip-list': { provider: '',
    what: 'One address, CIDR block or "first - last" range per line; text ' +
          'after # or ; is a comment. The Tor Project\'s exit list and ' +
          'FireHOL\'s netsets are both in this form.' }
};

// Rows written to the store in one statement.
import RiskProperties = require('./properties');
const BATCH_ROWS = RiskProperties.BATCH_ROWS;
// Rows deleted in one statement when a version goes.
const DELETE_BATCH = RiskProperties.DELETE_BATCH;
// How many lookups a process keeps; the oldest go first. Cleared whenever a
// version is activated anywhere.
const MAX_CACHED_LOOKUPS = RiskProperties.MAX_CACHED_LOOKUPS;
// The two scheduler jobs.
/** The id of the dataset-directory import job. */
const DIRECTORY_JOB = 'risk.dataset-directory';
/** The id of the version retention job. */
const RETENTION_JOB = 'risk.retention';
// The FIDO MDS3 download (#105): `risk.mdsUrl`, fetched through the outbound
// rules and imported by `importMds()`. Hourly once the active BLOB is past
// its own nextUpdate.
/** The id of the FIDO MDS3 download job. */
const MDS_JOB = 'risk.mds-refresh';
// BLOB entries made rows between two turns of the loop (#704; importMds()).
const MDS_ENTRY_SLICE = RiskProperties.MDS_ENTRY_SLICE;
const MDS_OVERDUE_EVERY_MS = RiskProperties.MDS_OVERDUE_EVERY_MS;
const RETENTION_EVERY_MS = RiskProperties.RETENTION_EVERY_MS;
// A VERSION LEFT `loading` BY A PROCESS THAT STOPPED (#215): marked refused
// by this cluster job once it has made no progress for
// `risk.importStallMinutes`. See `abandonStalled()`.
/** The id of the job that refuses imports a stopped process left loading. */
const STALLED_JOB = 'risk.stalled-imports';

// ---------------------------------------------------------------------------
// A VERSION NAME, AND THE TEXT AN IMPORT RECORDS (fuzz run #500).
//
// A version is a name this service shows on a page, writes on an audit row
// and keys a store row by, so it has a shape: at most VERSION_MAX
// characters, no control character (C0, DEL or C1) and no half of a
// surrogate pair. Until run #500 any string reached the store:
// `POST /admin-api/risk/activate` with a version holding a NUL was a
// PostgreSQL error ("invalid byte sequence for encoding UTF8: 0x00") and a
// 500, where a version nobody recorded is the caller's fault and a 400. The
// realm and the dataset were already held at the door (risk_admin.ts, the
// fuzz run on d96b74093); the version was not, and this is where it is held,
// so the console, the API, an upload's query and every other caller of
// these methods get the same refusal. The licence, attribution, source and
// SHA-256 an import records or quotes are held only to what a text column can
// store at all (no NUL, no lone surrogate): they are free text and stay so.
// The value is never repeated back.
// ---------------------------------------------------------------------------
const VERSION_MAX = RiskProperties.VERSION_MAX;
const VERSION_FORBIDDEN = new RegExp(
  '[\\u0000-\\u001f\\u007f-\\u009f]|' +
  '[\\uD800-\\uDBFF](?![\\uDC00-\\uDFFF])|' +
  '(?<![\\uD800-\\uDBFF])[\\uDC00-\\uDFFF]');
const UNSTORABLE = new RegExp(
  '\\u0000|[\\uD800-\\uDBFF](?![\\uDC00-\\uDFFF])|' +
  '(?<![\\uD800-\\uDBFF])[\\uDC00-\\uDFFF]');

interface RiskDatasetsDeps {
  log: { debug(m: string): void; info(m: string): void; warn(m: string): void;
         error(m: string): void };
  config: { value(key: string): any };
  store: typeof riskStore;
  now(): number;
  // Lazily, for the audit rows: `audit.js` is a leaf, and requiring it here
  // at load would still be one more thing loaded before the root.
  audit(): { audit(event: Json): unknown };
  scheduler(): Json;
  realms(): Json;
  // The outbound requester every published document is fetched with (#105),
  // lazily for `audit()`'s reason.
  federationHttp(): Json;
}

/**
 * The external datasets a risk score reads: geolocation, ASN, Tor exits, IP
 * reputation, operator lists and the FIDO metadata.
 *
 * The service fetches none of them itself except the operator's FIDO MDS3
 * address; a version is verified before it is active, one version is
 * active and the last one kept, and a stale dataset says nothing.
 */
class RiskDatasets {
  /** The datasets this service knows. */
  static readonly CATALOGUE = CATALOGUE;
  /** The formats a dataset file may be in. */
  static readonly FORMATS = FORMATS;
  /** The dataset providers and their terms. */
  static readonly PROVIDERS = PROVIDERS;
  /** The id of the dataset-directory import job. */
  static readonly DIRECTORY_JOB = DIRECTORY_JOB;
  /** The id of the version retention job. */
  static readonly RETENTION_JOB = RETENTION_JOB;
  /** The id of the FIDO MDS3 download job. */
  static readonly MDS_JOB = MDS_JOB;
  /** The id of the stalled-import job. */
  static readonly STALLED_JOB = STALLED_JOB;
  // When the active BLOB says the next one is due, as the last run of the
  // download job saw it; 0 before one has run. What `everyMs()` reads, since
  // the scheduler asks it synchronously.
  private mdsDueAt = 0;

  // realm + dataset -> { version, publishedAt, kind } for the active version.
  private active: Map<string, Json> | null = null;
  private readonly lookups = new Map<string, Json>();
  private readonly counter: Json;

  /**
   * Builds the dataset service over the given dependencies.
   *
   * @param deps - the logger, settings, the risk store, a clock, and lazy
   *   readers of the audit log, scheduler, realms and outbound requester
   */
  constructor(private readonly deps: RiskDatasetsDeps) {
    deps.log.debug("Entering RiskDatasets.constructor().");
    const self = this;
    // Described to `/admin/caches` (rule 3ap): the lookups this process has
    // answered, keyed by address and realm, dropped whenever any version is
    // activated.
    this.counter = cacheRegistry.register({
      name: 'risk.dataset-lookups',
      title: 'Risk dataset lookups',
      description: 'What the active geolocation, ASN and IP-list datasets ' +
        'said about an address, per realm. Cleared whenever a dataset ' +
        'version is activated on any node.',
      owner: 'risk/risk_datasets.ts',
      scope: 'process',
      maxEntries: function (): number {
        return MAX_CACHED_LOOKUPS;
      },
      bound: 'Enforced: ' + MAX_CACHED_LOOKUPS + ' lookups, the oldest ' +
        'dropped first.',
      lifetime: function (): string {
        return 'Until a dataset version is activated, or the bound drops it.';
      },
      entries: function (): unknown[] {
        const out: unknown[] = [];
        self.lookups.forEach(function (value: Json, key: string): void {
          out.push({ key: key.split('\u0000').join(' in realm '),
                     validUntil: null, basis: 'until-activation' });
        });
        return out;
      }
    });
    deps.log.debug("Leaving RiskDatasets.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): RiskDatasetsDeps {
    log.debug("Entering RiskDatasets.defaultDeps().");
    log.debug("Leaving RiskDatasets.defaultDeps().");
    return {
      log: log,
      config: config,
      store: riskStore,
      now: function (): number {
        return Date.now();
      },
      audit: function (): Json {
        return require('../common/audit');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      realms: function (): Json {
        return require('../common/realms');
      },
      federationHttp: function (): Json {
        return require('../federation/federation_http');
      }
    };
  }

  // The store's activation, here or on another node through the change log,
  // drops what this process cached. Wired once per instance.
  /**
   * Subscribes to the store's activations, here or on another node, so this
   * process drops what it cached.
   */
  listen(): void {
    const { log, store } = this.deps;
    const self = this;
    log.debug("Entering RiskDatasets.listen().");
    store.onActivated(function (): void {
      self.forget();
    });
    log.debug("Leaving RiskDatasets.listen().");
  }

  /**
   * Drops the active versions and lookups this process cached.
   */
  forget(): void {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.forget().");
    this.active = null;
    this.lookups.clear();
    log.debug("Leaving RiskDatasets.forget().");
  }

  // ===== THE CSV AND LIST READERS ==========================================

  // One CSV line into its fields, with RFC 4180 quoting (a city name may hold
  // a comma). A hot path — one call per line of a file of millions — so no
  // Entering/Leaving pair.
  /**
   * Splits one CSV line into its fields, with RFC 4180 quoting.
   *
   * @param line - the line
   * @returns the fields
   */
  static csvFields(line: string): string[] {
    const out = [];
    let field = '';
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (quoted) {
        if (c === '"' && line[i + 1] === '"') {
          field += '"';
          i++;
        } else if (c === '"') {
          quoted = false;
        } else {
          field += c;
        }
      } else if (c === '"') {
        quoted = true;
      } else if (c === ',') {
        out.push(field);
        field = '';
      } else {
        field += c;
      }
    }
    out.push(field);
    return out;
  }

  // A number field, or null. The same hot path as csvFields().
  private static num(text: string): number | null {
    const value = parseFloat(String(text || '').trim());
    return isFinite(value) ? value : null;
  }

  // ---------------------------------------------------------------------------
  // ONE LINE OF A FILE AS A ROW OF A DATASET, or null for a line that is not
  // one (a blank, a comment, a header, garbage — counted, never fatal). The
  // same hot path as csvFields(). `header` is the IPinfo file's column index,
  // filled from its first line.
  // ---------------------------------------------------------------------------
  /**
   * Reads one line of a file as a row of a dataset.
   *
   * @param format - the file's format
   * @param kind - the dataset's kind
   * @param category - the list's category, for an IP list
   * @param line - the line
   * @param header - the IPinfo file's column index, filled from its first line
   * @returns the row, or null for a line that is not one (counted, never
   *   fatal)
   */
  static rowOf(format: string, kind: string, category: string, line: string,
               header: Json): Json | null {
    const text = String(line || '').replace(/\r$/, '');
    if (!text.trim()) {
      return null;
    }
    if (format === 'ip-list') {
      const bare = text.replace(/[#;].*$/, '').trim();
      if (!bare) {
        return null;
      }
      const range = riskStore.rangeOf(bare.split(/\s+/).length > 2 ||
                                      bare.indexOf('-') >= 0
        ? bare : bare.split(/\s+/)[0]);
      return range ? { start: range.start, end: range.end,
                       category: category, note: '' } : null;
    }
    const f = RiskDatasets.csvFields(text);
    let range = null;
    if (format === 'ipinfo-lite-csv') {
      if (!header.index) {
        header.index = {};
        f.forEach(function (name, i) {
          header.index[name.trim().toLowerCase()] = i;
        });
        header.justRead = true;
        return null;
      }
      const at = function (name: string): string {
        const i = header.index[name];
        return i === undefined ? '' : String(f[i] || '').trim();
      };
      range = riskStore.rangeOf(at('network'));
      if (!range) {
        return null;
      }
      if (kind === 'asn') {
        const asn = parseInt(at('asn').replace(/^AS/i, ''), 10);
        return isFinite(asn) ? { start: range.start, end: range.end,
                                 asn: asn, asOrg: at('as_name'),
                                 asDomain: at('as_domain') } : null;
      }
      return { start: range.start, end: range.end,
               country: at('country_code'), continent: at('continent_code') };
    }
    range = riskStore.rangeOf(String(f[0] || '').trim() + ' - ' +
                              String(f[1] || '').trim());
    if (!range) {
      return null;
    }
    if (format === 'dbip-asn-csv') {
      const asn = parseInt(String(f[2] || ''), 10);
      // The organisation is the rest of the line: a name like "Cloudflare,
      // Inc." is not always quoted.
      return isFinite(asn) ? { start: range.start, end: range.end, asn: asn,
                               asOrg: f.slice(3).join(',').trim() } : null;
    }
    if (format === 'dbip-country-csv') {
      return { start: range.start, end: range.end,
               country: String(f[2] || '').trim() };
    }
    if (format === 'dbip-city-csv') {
      return { start: range.start, end: range.end,
               continent: String(f[2] || '').trim(),
               country: String(f[3] || '').trim(),
               subdivision: String(f[4] || '').trim(),
               city: String(f[5] || '').trim(),
               latitude: RiskDatasets.num(f[6]),
               longitude: RiskDatasets.num(f[7]) };
    }
    return null;
  }

  // The lines of the file or the text, one at a time, without holding a
  // file of millions of lines in memory. A file is EXPANDED on the way
  // (#215): gzip and zip by their content, through `risk_expand.ts`, whose
  // stream fails with a coded error on a decompression bomb, an ambiguous
  // archive or a corrupt one — and that error is what the import loop
  // below records on the refused version. The file is released however
  // the loop ends.
  private static async *linesOf(source: Json): AsyncGenerator<string> {
    if (source.path) {
      const opened = await RiskExpand.open(source.path, source.limits);
      try {
        opened.stream.setEncoding('utf8');
        const reader = readline.createInterface({ input: opened.stream,
                                                  crlfDelay: Infinity });
        for await (const line of reader) {
          yield line;
        }
      } finally {
        opened.close();
      }
      return;
    }
    for (const line of String(source.content || '').split('\n')) {
      yield line;
    }
  }

  /**
   * Says what is wrong with a version name, or '' when it is one this
   * service could have recorded: not empty, at most VERSION_MAX characters,
   * no control character and no half of a surrogate pair. The sentence
   * quotes nothing of the value.
   *
   * @param version - the version as the caller named it
   * @returns the reason, or ''
   */
  static versionProblem(version: unknown): string {
    log.debug("Entering RiskDatasets.versionProblem().");
    const text = typeof version === 'string' ? version : '';
    let why = '';
    if (!text) {
      why = 'Name the version.';
    } else if (text.length > VERSION_MAX) {
      why = 'A version is at most ' + VERSION_MAX + ' characters; this one ' +
            'is ' + text.length + ', so no version by that name is recorded.';
    } else if (VERSION_FORBIDDEN.test(text)) {
      why = 'A version holds no control character and no half of a ' +
            'surrogate pair, so no version by that name is recorded.';
    }
    log.debug("Leaving RiskDatasets.versionProblem(). " +
              (why ? 'Refused.' : 'OK.'));
    return why;
  }

  // The version an action names, refused before the store is asked (fuzz
  // run #500). Not audited: the row would carry the very value refused.
  private versionRefusal(version: unknown): Json | null {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.versionRefusal().");
    const why = RiskDatasets.versionProblem(version);
    log.debug("Leaving RiskDatasets.versionRefusal().");
    return why ? errorCodes.mark({ ok: false, errors: [why] },
                                 'STS-RISK-0057') : null;
  }

  // What an import names beyond the dataset, format and realm: a version of
  // the shape above when one is given, and free text a column can store.
  private static importTextProblem(o: Json): string {
    log.debug("Entering RiskDatasets.importTextProblem().");
    let why = '';
    if (o.version !== undefined && o.version !== null && o.version !== '') {
      why = RiskDatasets.versionProblem(String(o.version));
    }
    const fields = ['licence', 'attribution', 'sourceUri', 'sha256',
                    'provider'];
    for (let i = 0; i < fields.length && !why; i++) {
      const value = o[fields[i]];
      if (typeof value === 'string' && UNSTORABLE.test(value)) {
        why = 'The ' + fields[i] + ' holds a NUL or half of a surrogate ' +
              'pair, which no record can store.';
      }
    }
    log.debug("Leaving RiskDatasets.importTextProblem(). " +
              (why ? 'Refused.' : 'OK.'));
    return why;
  }

  // ===== IMPORT ============================================================

  // What an import is asked to do, checked before anything is read: the
  // dataset exists, takes this format, and is per realm or not as it says.
  private refusalOf(o: Json): string {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.refusalOf().");
    const entry = CATALOGUE[o.dataset];
    let why = '';
    if (!entry) {
      why = 'There is no dataset "' + o.dataset + '". The ' +
            Object.keys(CATALOGUE).length + ' are: ' +
            Object.keys(CATALOGUE).join(', ') + '.';
    } else if (entry.formats.indexOf(o.format) < 0) {
      why = 'The dataset "' + o.dataset + '" is not read from "' + o.format +
            '". It takes: ' + entry.formats.join(', ') + '.';
    } else if (entry.perRealm && !o.realm) {
      why = '"' + o.dataset + '" is a list per realm; name the realm.';
    } else if (entry.perRealm && o.realm !== 'default' &&
               !this.deps.realms().get(o.realm)) {
      why = 'There is no realm "' + o.realm + '" to hold this list.';
    } else if (!entry.perRealm && o.realm) {
      why = '"' + o.dataset + '" is the whole service\'s, not a realm\'s.';
    } else if (!o.path && typeof o.content !== 'string') {
      why = 'Nothing to import: give the file\'s content or its path.';
    }
    log.debug("Leaving RiskDatasets.refusalOf(). " + (why ? 'Refused.' : 'OK.'));
    return why;
  }

  // -------------------------------------------------------------------------
  // WHETHER AN IMPORT MAY BEGIN AT ALL: the dataset, format and realm (rule
  // of `refusalOf()`), a provider this service supports, and its current
  // terms accepted. `{ refusal }` — audited and coded — or `{ providerId,
  // provider, acceptance }`. With `record` false nothing is written: an
  // upload asks this BEFORE it reads a byte of the file (#215), and an
  // acceptance the upload carries is recorded when the import runs.
  // -------------------------------------------------------------------------
  private async admission(o: Json, realm: string,
                          record: boolean): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.admission(). " + o.dataset);
    const textProblem = RiskDatasets.importTextProblem(o);
    if (textProblem) {
      log.debug("Leaving RiskDatasets.admission(). Ill-formed text.");
      return { refusal: this.refused('STS-RISK-0057', textProblem, o) };
    }
    const refusal = this.refusalOf(Object.assign({}, o, { realm: realm }));
    if (refusal) {
      log.debug("Leaving RiskDatasets.admission(). Refused.");
      return { refusal: this.refused('STS-RISK-0001', refusal, o) };
    }
    const entry = CATALOGUE[o.dataset];
    // The signature override is for the one signed dataset, and is an
    // administrator's act on an upload: the download job never sets it.
    if (o.overrideSignature && entry.kind !== 'fido') {
      log.debug("Leaving RiskDatasets.admission(). Override.");
      return { refusal: this.refused('STS-RISK-0001', 'The signature ' +
        'override is for the FIDO MDS3 BLOB (fido.mds3) only; ' + o.dataset +
        ' carries no signature to override.', o) };
    }
    const format = FORMATS[o.format];
    // Whose data this is: what the caller named, the dataset's own, or the
    // format's. It must be a provider this service knows and supports, so
    // that its terms and its attribution are the ones recorded and drawn.
    const providerId = String(o.provider || entry.provider || format.provider);
    const provider = PROVIDERS[providerId];
    if (!provider || !provider.supported) {
      log.debug("Leaving RiskDatasets.admission(). Provider.");
      return { refusal: this.refused('STS-RISK-0001', provider
        ? provider.title + ' is not supported yet: ' + provider.terms
        : 'There is no provider "' + providerId + '". The supported ones ' +
          'are: ' + Object.keys(PROVIDERS).filter(function (id) {
            return PROVIDERS[id].supported;
          }).join(', ') + '.', o) };
    }
    // THE PROVIDER'S TERMS MUST BE ACCEPTED (the second licence review on
    // #62). An import may carry the acceptance itself (`acceptTerms`, the
    // console's checkbox and the API's field), recorded for its actor; a
    // directory import may not, and needs one recorded already.
    let acceptance = null;
    if (riskTerms.needsAcceptance(providerId)) {
      acceptance = await riskTerms.currentFor(providerId);
      if (!acceptance && o.acceptTerms === true && !record) {
        // Asked ahead of an upload's bytes: the acceptance it carries is
        // recorded when the import itself runs, not by the question.
        log.debug("Leaving RiskDatasets.admission(). Would accept.");
        return { providerId: providerId, provider: provider,
                 acceptance: null };
      }
      if (!acceptance && o.acceptTerms === true) {
        const accepted = await riskTerms.accept({
          provider: providerId, acceptedBy: String(o.actor || 'unnamed'),
          via: String(o.source || 'upload') });
        acceptance = accepted.ok ? accepted.acceptance : null;
      }
      if (!acceptance) {
        log.debug("Leaving RiskDatasets.admission(). Terms.");
        return { refusal: this.refused('STS-RISK-0014', 'The terms of ' +
          provider.title + ' have not been accepted' +
          ((await riskTerms.status()).providers.some(function (p: Json) {
            return p.provider === providerId && p.changed;
          }) ? ' since they changed' : '') + '. ' + provider.terms +
          ' Accept them on Monitoring → Risk, through POST ' +
          '/admin-api/risk/accept-terms, or with the install-time ' +
          'loader\'s --accept-terms ' + providerId + '.', o) };
      }
    }
    log.debug("Leaving RiskDatasets.admission().");
    return { providerId: providerId, provider: provider,
             acceptance: acceptance };
  }

  // The question above, asked ahead of an upload (#215): null when the
  // import may begin, the refusal otherwise. Records nothing but the
  // refusal's audit row.
  // A VERSION REMOVED IS UPLOADED AGAIN ONLY BY AN ADMINISTRATOR (#1155,
  // rcbj): the console's upload and paste and `/admin-api/risk/import` and
  // `/upload` pass `reloadDeleted`. The scheduled downloads, the dataset
  // directory and the install-time loader do not, so a version an
  // administrator removed is not brought back behind their back.
  /**
   * The `beginVersion()` options an import asks for.
   *
   * @param o - the import's fields
   * @returns `{ reloadDeleted }`
   */
  private reloadOf(o: Json): Json {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.reloadOf().");
    log.debug("Leaving RiskDatasets.reloadOf().");
    return { reloadDeleted: o.reloadDeleted === true };
  }

  /**
   * Asks, ahead of an upload, whether an import may begin: the dataset,
   * format, realm, provider and accepted terms.
   *
   * Records nothing but a refusal's audit row.
   * @param o - the import's fields, as for `importVersion()`
   * @returns null when the import may begin, the refusal otherwise
   */
  async precheck(o: Json): Promise<Json | null> {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.precheck().");
    const admitted = await this.admission(o, String(o.realm || ''), false);
    log.debug("Leaving RiskDatasets.precheck().");
    return admitted.refusal || null;
  }

  // ---------------------------------------------------------------------------
  // IMPORT ONE VERSION OF ONE DATASET.
  //
  // `o`: { dataset, format, realm?, content? | path?, version?, publishedAt?,
  //        provider?, licence?, attribution?, sha256?, source, sourceUri?,
  //        activate?, actor? }.
  //
  // Answers { ok, dataset, version, state, rows, skipped, activated,
  // duplicate?, errors?, errorCode? }. A refusal is `ok: false` with the
  // reason and a code, and a refusal after rows were written deletes them
  // and records the version as refused — rule 2 of the header.
  // ---------------------------------------------------------------------------
  /**
   * Imports one version of one dataset, verifying it before it can be
   * active.
   *
   * A refusal after rows were written deletes them and records the version
   * as refused, and the active version stays.
   * @param o - `dataset`, `format`, `realm`, `content` or `path`, `version`,
   *   `publishedAt`, `provider`, `licence`, `attribution`, `sha256`,
   *   `source`, `sourceUri`, `activate` and `actor`
   * @returns `{ ok, dataset, version, state, rows, skipped, activated, … }`,
   *   or a refusal `{ ok: false, errors }` with its code
   */
  async importVersion(o: Json): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.importVersion(). dataset=" + o.dataset +
              " format=" + o.format);
    const realm = String(o.realm || '');
    const admitted = await this.admission(o, realm, true);
    if (admitted.refusal) {
      log.debug("Leaving RiskDatasets.importVersion(). Not admitted.");
      return admitted.refusal;
    }
    const entry = CATALOGUE[o.dataset];
    const providerId = admitted.providerId;
    const provider = admitted.provider;
    const acceptance = admitted.acceptance;
    // An upload was hashed on its way to disk (#215) and hands the digest in
    // rather than have a file of hundreds of megabytes read twice. It is the
    // digest of the FILE AS DELIVERED — compressed, if it was — which is
    // what a provider publishes a checksum of, and what `sha256` is held to.
    const sha256 = o.path
      ? (/^[0-9a-f]{64}$/.test(String(o.fileSha256 || ''))
        ? String(o.fileSha256) : await stsCrypto.sha256OfFile(o.path, 0))
      : stsCrypto.truncatedSha256Hex(o.content, 64);
    const byteCount = o.path ? fs.statSync(o.path).size
                             : Buffer.byteLength(o.content, 'utf8');
    const version = String(o.version || sha256.slice(0, 16));
    const fetchedAt = now();
    const meta = {
      realm: realm, dataset: o.dataset, version: version, format: o.format,
      provider: providerId,
      licence: String(o.licence || provider.licence),
      // A provider's attribution is its own and cannot be replaced by the
      // caller; only the operator's own list may carry one of its choosing.
      attribution: providerId === 'operator' && o.attribution !== undefined
        ? String(o.attribution) : provider.attribution,
      source: String(o.source || 'upload'),
      sourceUri: String(o.sourceUri || ''),
      sha256: sha256, byteCount: byteCount,
      parameters: { attributionUrl: provider.url,
                    termsAcceptance: acceptance ? String(acceptance.id) : '',
                    termsDigest: acceptance
                      ? String(acceptance.termsDigest) : '' },
      verification: o.sha256 ? 'checksum' : 'none',
      publishedAt: Number(o.publishedAt) || fetchedAt,
      nextUpdateAt: 0, fetchedAt: fetchedAt
    };
    if (entry.kind === 'fido') {
      log.debug("Leaving RiskDatasets.importVersion(). An MDS3 BLOB.");
      return this.importMds(o, meta);
    }
    if (entry.kind === 'android-status') {
      log.debug("Leaving RiskDatasets.importVersion(). Android status.");
      return this.importAndroidStatus(o, meta);
    }
    const began = await store.beginVersion(meta, this.reloadOf(o));
    if (!began) {
      log.debug("Leaving RiskDatasets.importVersion(). Already recorded.");
      return { ok: true, duplicate: true, dataset: o.dataset, version: version,
               message: 'Version ' + version + ' of ' + o.dataset + ' is ' +
                        'already recorded; nothing was loaded again.' };
    }
    // THE VERSION IS RECORDED, `loading` (#215): an upload answers its caller
    // now and the rest of this runs after the answer has gone.
    this.begun(o, { dataset: o.dataset, realm: realm, version: version,
                    sha256: sha256 });
    if (o.sha256 && String(o.sha256).toLowerCase() !== sha256) {
      await store.finishVersion(realm, o.dataset, version, {
        state: 'refused', rowCount: 0, loadedAt: now(),
        refusal: 'SHA-256 ' + sha256 + ' is not the ' + o.sha256 +
                 ' that was named', errorCode: 'STS-RISK-0002' });
      log.debug("Leaving RiskDatasets.importVersion(). Checksum.");
      return this.refused('STS-RISK-0002', 'The file\'s SHA-256 is ' + sha256 +
                          ', not the ' + o.sha256 + ' that was named. ' +
                          'Nothing was loaded.', o, version);
    }
    let rows = 0;
    let skipped = 0;
    const header: Json = {};
    let batch = [];
    try {
      for await (const line of RiskDatasets.linesOf(o)) {
        const row = RiskDatasets.rowOf(o.format, entry.kind,
                                       entry.category || '', line, header);
        if (!row) {
          if (header.justRead) {
            header.justRead = false;
          } else if (String(line).trim() && !/^\s*[#;]/.test(line)) {
            skipped += 1;
          }
          continue;
        }
        batch.push(row);
        if (batch.length >= BATCH_ROWS) {
          rows += await store.insertRows(entry.kind, realm, o.dataset,
                                         version, batch);
          batch = [];
          await this.progress(o, realm, version, rows);
        }
      }
      if (batch.length) {
        rows += await store.insertRows(entry.kind, realm, o.dataset, version,
                                       batch);
      }
      // Once more before the outcome is written: a version the stalled-
      // import job has already refused must not be written `ready` over.
      await this.progress(o, realm, version, rows);
    } catch (e) {
      // The file's own refusals carry their code (#215: a decompression
      // bomb, an ambiguous or corrupt archive, a version marked stalled);
      // anything else failed in the store.
      const code = errorCodes.codeOf(e) || 'STS-RISK-0005';
      const why = (e && e.message) || String(e);
      log.error(errorCodes.tag(code) + 'risk: importing ' + o.dataset + ' ' +
                version + ' failed: ' + why);
      await this.dropRows(entry.kind, realm, o.dataset, version);
      await store.finishVersion(realm, o.dataset, version, {
        state: 'refused', rowCount: 0, loadedAt: now(),
        refusal: code === 'STS-RISK-0005' ? 'the store failed: ' + why : why,
        errorCode: code });
      log.debug("Leaving RiskDatasets.importVersion(). Failed: " + code);
      return this.refused(code, code === 'STS-RISK-0005'
        ? 'The store failed part-way through; nothing of this version is ' +
          'kept. ' + why
        : 'The file was refused part-way through; nothing of this version ' +
          'is kept: ' + why, o, version);
    }
    const counted = { skippedLines: skipped };
    if (!rows) {
      await store.finishVersion(realm, o.dataset, version, {
        state: 'refused', rowCount: 0, loadedAt: now(),
        refusal: 'no line was a row of ' + o.format,
        errorCode: 'STS-RISK-0004', parameters: counted });
      log.debug("Leaving RiskDatasets.importVersion(). Empty.");
      return this.refused('STS-RISK-0004', 'No line of the file was a row of ' +
                          o.format + ' (' + skipped + ' line(s) were not).',
                          o, version);
    }
    // A FILE OF THE WRONG KIND (#1480, ASVS 5.0.0 5.2.2): one line that
    // happens to parse is not a file of this format.
    const tolerated = Number(config.value('risk.maxSkippedLinesPercent'));
    if (skipped * 100 > tolerated * (rows + skipped)) {
      const why = skipped + ' of ' + (rows + skipped) + ' lines are not rows ' +
        'of ' + o.format + ', more than risk.maxSkippedLinesPercent allows';
      await this.dropRows(entry.kind, realm, o.dataset, version);
      await store.finishVersion(realm, o.dataset, version, {
        state: 'refused', rowCount: rows, loadedAt: now(), refusal: why,
        errorCode: 'STS-RISK-0056', parameters: counted });
      log.debug("Leaving RiskDatasets.importVersion(). Not this format.");
      return this.refused('STS-RISK-0056', why + '.', o, version);
    }
    const shrink = await this.shrinkRefusal(realm, o.dataset, rows);
    if (shrink) {
      await this.dropRows(entry.kind, realm, o.dataset, version);
      await store.finishVersion(realm, o.dataset, version, {
        state: 'refused', rowCount: rows, loadedAt: now(), refusal: shrink,
        errorCode: 'STS-RISK-0003', parameters: counted });
      log.debug("Leaving RiskDatasets.importVersion(). Shrunk.");
      return this.refused('STS-RISK-0003', shrink, o, version);
    }
    await store.finishVersion(realm, o.dataset, version, {
      state: 'ready', rowCount: rows, loadedAt: now(), parameters: counted });
    let activated = false;
    if (o.activate !== false) {
      const answer = await store.activate(realm, o.dataset, entry.kind,
                                          version, now());
      activated = !!(answer && answer.activated);
    }
    try {
      await this.trimVersions(realm, o.dataset);
    } catch (e) {
      // The version is loaded. The hourly job trims again; failing the
      // request would report a success as a failure.
      log.debug("Caught in RiskDatasets.importVersion(): " +
                ((e && e.message) || e));
    }
    this.auditRow('risk.dataset.import', o, version, 'success', '',
                  rows + ' row(s) of ' + o.dataset + ' ' + version +
                  ' loaded' + (activated ? ' and activated' : ''));
    log.info('risk: ' + o.dataset + (realm ? ' (realm ' + realm + ')' : '') +
             ' version ' + version + ': ' + rows + ' row(s) loaded, ' +
             skipped + ' line(s) skipped' +
             (activated ? '; it is now active.' : '.'));
    log.debug("Leaving RiskDatasets.importVersion(). Loaded.");
    return { ok: true, dataset: o.dataset, realm: realm, version: version,
             state: activated ? 'active' : 'ready', rows: rows,
             skipped: skipped, activated: activated, sha256: sha256,
             message: rows + ' row(s) of ' + o.dataset + ' loaded as ' +
                      'version ' + version +
                      (activated ? ', now active.' : '.') +
                      (skipped ? ' ' + skipped + ' line(s) were not rows ' +
                                 'and were skipped.' : '') };
  }

  // The caller's `onBegun`, told the version is recorded (#215). What it does
  // with that is its own business, and cannot stop the import.
  private begun(o: Json, what: Json): void {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.begun().");
    if (typeof o.onBegun === 'function') {
      try {
        o.onBegun(what);
      } catch (e) {
        log.debug("Caught in RiskDatasets.begun(): " +
                  ((e && e.message) || e));
        // The caller's answer failed, not the import: it goes on, and its
        // outcome is on the version row whatever the caller managed to say.
      }
    }
    log.debug("Leaving RiskDatasets.begun().");
  }

  // -------------------------------------------------------------------------
  // PROGRESS, AND THE FENCE (#215). Every batch stamps the version's
  // `progressAt` — what `abandonStalled()` reads to tell a slow import from
  // one whose process stopped — and the stamp is conditional on the row
  // still being `loading`: if the stalled-import job has already refused it,
  // this throws (STS-RISK-0035) and the import stops rather than write
  // `ready` over a refusal. `onProgress` is the caller's (an upload keeps its
  // file's modification time fresh with it).
  // -------------------------------------------------------------------------
  private async progress(o: Json, realm: string, version: string,
                         rows: number): Promise<void> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.progress(). " + rows);
    const still = await store.touchVersion(realm, o.dataset, version, now(),
                                           rows);
    if (!still) {
      log.debug("Leaving RiskDatasets.progress(). No longer loading.");
      throw errorCodes.mark(new Error('the version stopped being `loading` ' +
        'while it was being loaded — the ' + STALLED_JOB + ' job took it ' +
        'for one whose process had stopped (no progress for ' +
        'risk.importStallMinutes) and refused it'), 'STS-RISK-0035');
    }
    if (typeof o.onProgress === 'function') {
      try {
        o.onProgress(rows);
      } catch (e) {
        log.debug("Caught in RiskDatasets.progress(): " +
                  ((e && e.message) || e));
        // The caller's bookkeeping, not the import's; the load goes on.
      }
    }
    log.debug("Leaving RiskDatasets.progress().");
  }

  // -------------------------------------------------------------------------
  // THE VERSIONS A STOPPED PROCESS LEFT `loading` (#215), marked refused
  // (STS-RISK-0035) with whatever rows they had written dropped. A version
  // is taken to be abandoned when neither its start nor its last progress
  // stamp is newer than `risk.importStallMinutes`: an import that is alive
  // stamps every batch (`progress()`), so only a process that stopped — a
  // crash, a restart, a request worker recycled mid-load — leaves one that
  // old. The store's update is conditional on the state, so two nodes
  // asking at once refuse each version once.
  // -------------------------------------------------------------------------
  /**
   * Refuses (`STS-RISK-0035`) every version a stopped process left
   * `loading`, dropping the rows it had written.
   *
   * @returns what was refused
   */
  async abandonStalled(): Promise<Json> {
    const { log, config, store, now } = this.deps;
    log.debug("Entering RiskDatasets.abandonStalled().");
    const at = now();
    const before = at -
      Number(config.value('risk.importStallMinutes')) * 60000;
    const why = 'no progress since ' + new Date(before).toISOString() +
      ' (risk.importStallMinutes): the process loading it stopped';
    const gone = await store.abandonStalled(before, at, why,
                                            'STS-RISK-0035');
    let rows = 0;
    for (const v of gone) {
      const entry = CATALOGUE[v.dataset];
      if (entry) {
        rows += await this.dropRows(RiskDatasets.rowKindOf(entry),
                                    String(v.realm || ''),
                                    v.dataset, v.version);
      }
      log.warn(errorCodes.tag('STS-RISK-0035') + 'risk: ' + v.dataset +
               (v.realm ? ' (realm ' + v.realm + ')' : '') + ' version ' +
               v.version + ' was left loading and is refused: ' + why + '.');
      this.auditRow('risk.dataset.import', { dataset: v.dataset,
                                             realm: v.realm,
                                             actor: 'the ' + STALLED_JOB +
                                                    ' job',
                                             source: 'scheduler' },
                    v.version, 'failure', 'STS-RISK-0035',
                    v.dataset + ' version ' + v.version + ' refused: ' + why);
    }
    log.debug("Leaving RiskDatasets.abandonStalled(). " + gone.length + ".");
    return { refused: gone.length, rows: rows };
  }

  // A refusal, audited and coded.
  // -------------------------------------------------------------------------
  // THE FIDO MDS3 BLOB (#62 P5), MDS3 section 3.1.8's steps in order:
  //
  //   1. the signature and the chain to the FIDO root (`pki.js`);
  //   2. every certificate in the chain not revoked — `revocation_status.js`
  //      fetches their CRLs, and the mode's revocation policy decides what an
  //      unknown answer means, as it does for any presented chain;
  //   3. the serial number `no` GREATER than the active BLOB's: an older one
  //      is a rollback and is refused (STS-RISK-0024), whatever it is signed
  //      with;
  //      Under an administrator's SIGNATURE OVERRIDE (`overrideSignature`,
  //      an upload's checkbox, never the download job) a failure of step 1
  //      is recorded rather than refused — the version's `verification` is
  //      `overridden`, its reason is kept in `parameters.signatureOverride`,
  //      the audit row and a warning (STS-RISK-0043) say so — and step 2 is
  //      skipped, because a chain nobody verified has no revocation worth
  //      asking about. Steps 3 and 4 hold unchanged: an overridden BLOB is
  //      still refused if it is a rollback, and the next good one replaces
  //      it as any newer BLOB does;
  //   4. then the entries, one row per key an authenticator model is listed
  //      under (AAGUID, AAID, attestation key identifier), activated — and
  //      every OLDER version's rows deleted at once (`latestOnly`): FIDO's
  //      terms are the latest BLOB and nothing kept to roll back to.
  //
  // A refused BLOB is still recorded as a refused version, with its reason
  // and code, as every dataset's is.
  // -------------------------------------------------------------------------
  private async importMds(o: Json, meta: Json): Promise<Json> {
    const { log, store, now, config } = this.deps;
    log.debug("Entering RiskDatasets.importMds().");
    // A BLOB uploaded compressed is expanded through the same path as every
    // dataset file (#215), bounded by the BLOB's own cap.
    const text = o.path
      ? await RiskExpand.readText(o.path,
                                  Number(config.value('risk.mdsMaxBytes')),
                                  o.limits)
      : String(o.content);
    const refuse = async (code: string, why: string,
                          params?: Json): Promise<Json> => {
      log.debug("Entering refuse(). " + code);
      // A version already recorded keeps its record: it may be the active one.
      if (await store.beginVersion(meta)) {
        await store.finishVersion('', meta.dataset, meta.version, {
          state: 'refused', rowCount: 0, loadedAt: now(), refusal: why,
          errorCode: code, parameters: params || {} });
      }
      log.debug("Leaving refuse().");
      return this.refused(code, why, o, meta.version);
    };
    if (o.sha256 && String(o.sha256).toLowerCase() !== meta.sha256) {
      log.debug("Leaving RiskDatasets.importMds(). Checksum.");
      return refuse('STS-RISK-0002', 'The file\'s SHA-256 is ' + meta.sha256 +
                    ', not the ' + o.sha256 + ' that was named.');
    }
    const pki = require('../common/pki');
    const verified = await pki.verifyFidoMdsBlob(text, {
      anchorsPem: truststores.configuredPems('fido-mds').join('\n'),
      now: now(), overrideSignature: o.overrideSignature === true });
    if (!verified.ok) {
      log.debug("Leaving RiskDatasets.importMds(). Does not verify.");
      return refuse('STS-RISK-0022', 'The BLOB does not verify: ' +
                    verified.reason + '. Nothing was loaded.');
    }
    let overridden = verified.overridden ? String(verified.overridden) : '';
    const verdict = overridden
      ? { status: 'unchecked (signature overridden)' }
      : await require('../common/revocation_status').verdictFor({
        leaf: verified.chainPems[0], chain: verified.chainPems.slice(1),
        // The chain's own CRL and OCSP hosts (#3009): GlobalSign's, which
        // product's outbound list does not name, so every genuine BLOB was
        // "of unknown status" under hard-fail until an operator listed them.
        verified: true }, { external: 'fetch', admitChainHosts: true });
    // Under the override, a chain whose revocation status could not be
    // ESTABLISHED is loaded as an unverifiable signature is — the checkbox
    // says "its signature or signing chain" — and recorded the same way. A
    // chain positively REVOKED is still refused: that is FIDO saying the
    // signing key is not to be trusted, not a gap in what this node can see.
    if (!overridden && o.overrideSignature === true && verdict.refused &&
        verdict.status !== 'revoked') {
      overridden = 'the signing chain\'s revocation status could not be ' +
        'established under the policy (' + String(verdict.policy || '') +
        '): ' + String(verdict.message || verdict.why || '');
    } else if (verdict.refused || verdict.status === 'revoked') {
      log.debug("Leaving RiskDatasets.importMds(). Revocation.");
      return refuse('STS-RISK-0023', 'The BLOB\'s signing chain is ' +
                    (verdict.status === 'revoked' ? 'REVOKED'
                                                  : 'of unknown status') +
                    ', and the revocation policy (' + String(verdict.policy ||
                    '') + ') refuses it: ' + String(verdict.message ||
                    verdict.why || '') + '. Nothing was loaded.',
                    { revocation: String(verdict.status || '') });
    }
    const payload = verified.payload;
    const serial = Number(payload.no);
    const versions = await store.listVersions('', meta.dataset);
    const newest = versions.reduce(function (most: number, v: Json): number {
      const no = Number(v.parameters && v.parameters.mdsNo);
      return (v.state === 'active' || v.state === 'superseded') &&
             isFinite(no) && no > most ? no : most;
    }, -1);
    if (serial <= newest) {
      log.debug("Leaving RiskDatasets.importMds(). Not newer.");
      return refuse('STS-RISK-0024', 'This BLOB\'s serial number is ' +
                    serial + ', and ' + newest + ' has already been ' +
                    'processed. MDS3 section 3.1.8 refuses a BLOB that is ' +
                    'not newer: an older one is a rollback, however well ' +
                    'it is signed.');
    }
    const nextUpdate = Date.parse(String(payload.nextUpdate || ''));
    const staged = Object.assign({}, meta, {
      version: String(o.version || 'no-' + serial),
      verification: overridden ? 'overridden' : 'signature',
      nextUpdateAt: isFinite(nextUpdate) ? nextUpdate : 0,
      parameters: Object.assign({}, meta.parameters, {
        mdsNo: serial, revocation: String(verdict.status || ''),
        legalHeader: String(payload.legalHeader || '').slice(0, 500) },
        overridden ? { signatureOverride: overridden.slice(0, 500),
                       signatureOverrideBy: String(o.actor || '') } : {}) });
    const began = await store.beginVersion(staged, this.reloadOf(o));
    if (!began) {
      log.debug("Leaving RiskDatasets.importMds(). Already recorded.");
      return { ok: true, duplicate: true, dataset: staged.dataset,
               version: staged.version,
               message: 'BLOB ' + serial + ' is already recorded.' };
    }
    this.begun(o, { dataset: staged.dataset, realm: '',
                    version: staged.version, sha256: meta.sha256 });
    // A turn of the loop every MDS_ENTRY_SLICE entries (#704): each entry's
    // rows are built from its whole metadata statement.
    const rows: Json[] = [];
    const listed: Json[] = payload.entries;
    for (let i = 0; i < listed.length; i++) {
      if (i > 0 && i % MDS_ENTRY_SLICE === 0) {
        await new Promise(function (resolve: (v?: unknown) => void): void {
          setImmediate(resolve);
        });
      }
      RiskDatasets.mdsRowsOf(listed[i]).forEach(function (row: Json): void {
        rows.push(row);
      });
    }
    let written = 0;
    for (let i = 0; i < rows.length; i += BATCH_ROWS) {
      written += await store.insertRows('fido', '', staged.dataset,
                                        staged.version,
                                        rows.slice(i, i + BATCH_ROWS));
    }
    if (!written) {
      await store.finishVersion('', staged.dataset, staged.version, {
        state: 'refused', rowCount: 0, loadedAt: now(),
        refusal: 'the BLOB lists no authenticator', errorCode: 'STS-RISK-0004' });
      log.debug("Leaving RiskDatasets.importMds(). Empty.");
      return this.refused('STS-RISK-0004', 'The BLOB lists no authenticator.',
                          o, staged.version);
    }
    await store.finishVersion('', staged.dataset, staged.version, {
      state: 'ready', rowCount: written, loadedAt: now() });
    let activated = false;
    if (o.activate !== false) {
      const answer = await store.activate('', staged.dataset, 'fido',
                                          staged.version, now());
      activated = !!(answer && answer.activated);
    }
    let dropped = 0;
    if (activated) {
      // THE LATEST ONLY: every older BLOB's rows go now, not at the
      // retention job's next pass. Its version row stays, as the record.
      for (const v of await store.listVersions('', staged.dataset)) {
        if (v.version !== staged.version && v.state !== 'refused' &&
            v.rowCount) {
          dropped += await this.dropRows('fido', '', staged.dataset,
                                         v.version);
          await store.markRowsDeleted('', staged.dataset, v.version, now());
        }
      }
    }
    const unverified = overridden
      ? ' WITHOUT A VERIFIED SIGNATURE (overridden by ' +
        String(o.actor || 'an administrator') + ': ' + overridden + ')'
      : '';
    if (overridden) {
      log.warn(errorCodes.tag('STS-RISK-0043') + 'risk: FIDO MDS3 BLOB ' +
               serial + ' loaded' + unverified + '.');
    }
    this.auditRow('risk.dataset.import', o, staged.version, 'success',
                  overridden ? 'STS-RISK-0043' : '',
                  'FIDO MDS3 BLOB ' + serial + unverified + ': ' + written +
                  ' authenticator key(s) loaded' +
                  (activated ? ' and activated' : '') +
                  (dropped ? '; ' + dropped + ' older row(s) deleted' : ''));
    log.info('risk: FIDO MDS3 BLOB ' + serial +
             (overridden ? ' NOT verified (overridden)' : ' verified') +
             ' (revocation ' +
             String(verdict.status || 'unchecked') + '): ' + written +
             ' authenticator key(s)' + (activated ? ', now active' : '') +
             (dropped ? '; the older BLOB\'s ' + dropped + ' row(s) deleted'
                      : '') + '.');
    log.debug("Leaving RiskDatasets.importMds(). Loaded.");
    return { ok: true, dataset: staged.dataset, realm: '',
             version: staged.version, state: activated ? 'active' : 'ready',
             rows: written, skipped: 0, activated: activated,
             sha256: meta.sha256, serial: serial,
             overridden: overridden || undefined,
             message: 'FIDO MDS3 BLOB ' + serial +
                      (overridden ? ' loaded' + unverified
                                  : ' verified') + ': ' + written +
                      ' authenticator key(s) loaded' +
                      (activated ? ', now active' : '') + '.' };
  }

  // The kind of row a dataset is stored as: its own kind, or `rowKind`
  // where it is kept in another kind's table (#256's status list, in the
  // keyed table the MDS3 entries use).
  /**
   * Returns the kind of row a dataset is stored as.
   *
   * @param entry - the catalogue entry
   * @returns `rowKind` where set, else the entry's kind
   */
  static rowKindOf(entry: Json): string {
    log.debug("Entering RiskDatasets.rowKindOf().");
    log.debug("Leaving RiskDatasets.rowKindOf().");
    return String((entry && (entry.rowKind || entry.kind)) || '');
  }

  // A certificate serial as the list keys it (#256): lower-case hexadecimal
  // with no leading zeros, whichever way it was written. `pki.js` reads a
  // certificate's serial in the same form (`certificateSerialHex()`).
  /**
   * Normalises a certificate serial number as Google's list keys it:
   * lower-case hexadecimal, no leading zeros, no separators.
   *
   * @param serial - the serial, hex, with or without colons or `0x`
   * @returns the normalised serial, or '' for one that is not hex
   */
  static androidSerialKey(serial: unknown): string {
    log.debug("Entering RiskDatasets.androidSerialKey().");
    const hex = String(serial == null ? '' : serial).trim().toLowerCase()
      .replace(/^0x/, '').replace(/[:\s]/g, '');
    if (!/^[0-9a-f]+$/.test(hex)) {
      log.debug("Leaving RiskDatasets.androidSerialKey(). Not hex.");
      return '';
    }
    const out = hex.replace(/^0+(?=.)/, '');
    log.debug("Leaving RiskDatasets.androidSerialKey().");
    return out;
  }

  // -------------------------------------------------------------------------
  // GOOGLE'S STATUS LIST AS ROWS (#256): one per entry, keyed by the
  // normalised serial, its status the list's (`REVOKED` or `SUSPENDED`), and
  // `compromised` where the reason says a key or a CA was compromised. The
  // whole entry is kept as its one status report.
  // -------------------------------------------------------------------------
  /**
   * Turns Google's attestation status list into rows, one per listed
   * certificate.
   *
   * @param list - the parsed list: `{ entries: { serial: entry } }`
   * @returns the rows, or null for a document that is not such a list
   */
  static androidStatusRowsOf(list: Json): Json[] | null {
    log.debug("Entering RiskDatasets.androidStatusRowsOf().");
    const entries = list && typeof list === 'object' && !Array.isArray(list)
      ? list.entries : null;
    if (!entries || typeof entries !== 'object' || Array.isArray(entries)) {
      log.debug("Leaving RiskDatasets.androidStatusRowsOf(). Not a list.");
      return null;
    }
    const rows: Json[] = [];
    Object.keys(entries).forEach(function (serial: string): void {
      const key = RiskDatasets.androidSerialKey(serial);
      const e = entries[serial] || {};
      const status = String(e.status || '').toUpperCase();
      if (!key || ['REVOKED', 'SUSPENDED'].indexOf(status) < 0) {
        return;
      }
      const reason = String(e.reason || 'UNSPECIFIED').toUpperCase();
      rows.push({
        keyKind: 'android-serial', key: key,
        description: String(e.comment || '').slice(0, 500),
        latestStatus: status,
        latestStatusAt: Date.parse(String(e.expires || '')) || 0,
        compromised: ['KEY_COMPROMISE', 'CA_COMPROMISE'].indexOf(reason) >= 0,
        statusReports: [{ status: status, reason: reason,
                          expires: String(e.expires || ''),
                          comment: String(e.comment || '').slice(0, 500) }],
        metadataStatement: {}
      });
    });
    log.debug("Leaving RiskDatasets.androidStatusRowsOf(). " + rows.length +
              ".");
    return rows;
  }

  // -------------------------------------------------------------------------
  // ONE VERSION OF GOOGLE'S STATUS LIST (#256), as `importMds()` imports a
  // BLOB: refused whole when it is not a list, the latest only (every older
  // version's rows dropped at activation), and a duplicate of the active
  // list not loaded again. NOT signed — Google serves it over TLS from its
  // own host, and the download's TLS is verified (`fetchPublished()`) — so
  // there is no signature to verify; an upload is believed as the operator
  // who uploaded it. An empty list is a real answer (nothing revoked), so it
  // is loaded rather than refused. Activating one asks
  // `attestation_revocation.ts` to recheck the stored chains.
  // -------------------------------------------------------------------------
  private async importAndroidStatus(o: Json, meta: Json): Promise<Json> {
    const { log, store, now, config } = this.deps;
    log.debug("Entering RiskDatasets.importAndroidStatus().");
    const text = o.path
      ? await RiskExpand.readText(o.path,
          Number(config.value('devices.androidStatusMaxBytes')), o.limits)
      : String(o.content);
    const refuse = async (code: string, why: string): Promise<Json> => {
      log.debug("Entering refuse(). " + code);
      // A version already recorded keeps its record: it may be the active one.
      if (await store.beginVersion(meta)) {
        await store.finishVersion('', meta.dataset, meta.version, {
          state: 'refused', rowCount: 0, loadedAt: now(), refusal: why,
          errorCode: code });
      }
      log.debug("Leaving refuse().");
      return this.refused(code, why, o, meta.version);
    };
    if (o.sha256 && String(o.sha256).toLowerCase() !== meta.sha256) {
      log.debug("Leaving RiskDatasets.importAndroidStatus(). Checksum.");
      return refuse('STS-RISK-0002', 'The file\'s SHA-256 is ' + meta.sha256 +
                    ', not the ' + o.sha256 + ' that was named.');
    }
    let parsed: Json = null;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in RiskDatasets.importAndroidStatus(): " +
                ((e && e.message) || e));
      parsed = null;
    }
    const rows = parsed ? RiskDatasets.androidStatusRowsOf(parsed) : null;
    if (!rows) {
      log.debug("Leaving RiskDatasets.importAndroidStatus(). Not a list.");
      return refuse('STS-RISK-0045', 'This is not Google\'s attestation ' +
                    'status list: a JSON object whose `entries` are keyed ' +
                    'by certificate serial. Nothing was loaded.');
    }
    const staged = Object.assign({}, meta, {
      version: String(o.version || 'sha-' + meta.sha256.slice(0, 16)),
      verification: o.source === 'url' ? 'tls' : meta.verification });
    const began = await store.beginVersion(staged, this.reloadOf(o));
    if (!began) {
      log.debug("Leaving RiskDatasets.importAndroidStatus(). Already " +
                "recorded.");
      return { ok: true, duplicate: true, dataset: staged.dataset,
               version: staged.version,
               message: 'This list (' + staged.version + ') is already ' +
                        'recorded; nothing was loaded again.' };
    }
    this.begun(o, { dataset: staged.dataset, realm: '',
                    version: staged.version, sha256: meta.sha256 });
    let written = 0;
    for (let i = 0; i < rows.length; i += BATCH_ROWS) {
      written += await store.insertRows('fido', '', staged.dataset,
                                        staged.version,
                                        rows.slice(i, i + BATCH_ROWS));
    }
    await store.finishVersion('', staged.dataset, staged.version, {
      state: 'ready', rowCount: written, loadedAt: now() });
    let activated = false;
    if (o.activate !== false) {
      const answer = await store.activate('', staged.dataset, 'fido',
                                          staged.version, now());
      activated = !!(answer && answer.activated);
    }
    let dropped = 0;
    if (activated) {
      for (const v of await store.listVersions('', staged.dataset)) {
        if (v.version !== staged.version && v.state !== 'refused' &&
            v.rowCount) {
          dropped += await this.dropRows('fido', '', staged.dataset,
                                         v.version);
          await store.markRowsDeleted('', staged.dataset, v.version, now());
        }
      }
      this.androidListActivated(staged.version);
    }
    this.auditRow('risk.dataset.import', o, staged.version, 'success', '',
                  'Android attestation status list ' + staged.version + ': ' +
                  written + ' revoked or suspended certificate(s)' +
                  (activated ? ', now active' : '') +
                  (dropped ? '; ' + dropped + ' older row(s) deleted' : ''));
    log.info('risk: Android attestation status list ' + staged.version +
             ': ' + written + ' revoked or suspended certificate(s)' +
             (activated ? ', now active' : '') + '.');
    log.debug("Leaving RiskDatasets.importAndroidStatus(). Loaded.");
    return { ok: true, dataset: staged.dataset, realm: '',
             version: staged.version, state: activated ? 'active' : 'ready',
             rows: written, skipped: 0, activated: activated,
             sha256: meta.sha256,
             message: 'Android attestation status list loaded: ' + written +
                      ' revoked or suspended certificate(s)' +
                      (activated ? ', now active' : '') + '.' };
  }

  // A NEW LIST IS ACTIVE (#256): the chains already stored are rechecked
  // against it, once for the cluster, by `attestation_revocation.ts`'s job.
  // Reached lazily — that module is built after this one — and never into
  // the import, which has already succeeded.
  private androidListActivated(version: string): void {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.androidListActivated().");
    try {
      const revocation = require('../common/attestation_revocation');
      if (typeof revocation.requestRecheck === 'function') {
        revocation.requestRecheck('the list ' + version + ' was activated');
      }
    } catch (e) {
      log.debug("Caught in RiskDatasets.androidListActivated(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-DEVICE-0049') + 'risk: the stored ' +
               'Android chains could not be queued for a recheck against ' +
               'list ' + version + ': ' + ((e && e.message) || e) + '. The ' +
               'daily recheck job will reach them.');
    }
    log.debug("Leaving RiskDatasets.androidListActivated().");
  }

  // -------------------------------------------------------------------------
  // WHAT THE ACTIVE LIST SAYS ABOUT A CHAIN (#256): `checked` false — no
  // active list, or a stale one, with `why` — decides nothing and says so;
  // otherwise `hits`, each listed serial with its status and reason. One
  // lookup per certificate; a chain is a handful.
  // -------------------------------------------------------------------------
  /**
   * Looks the serials of an Android attestation chain up in the active status
   * list.
   *
   * @param serials - the chain's certificate serials, in any hex form
   * @returns `{ checked, version, why, hits: [{ serial, status, reason,
   *   compromised }] }`
   */
  async lookupAttestationSerials(serials: unknown[]): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.lookupAttestationSerials().");
    const id = 'android.attestation-status';
    const active = (await this.activeVersions()).get('\u0000' + id);
    if (!active) {
      log.debug("Leaving RiskDatasets.lookupAttestationSerials(). No list.");
      return { checked: false, version: '', hits: [],
               why: 'no Android attestation status list is loaded' };
    }
    if (this.isStale(CATALOGUE[id], active, now())) {
      log.debug("Leaving RiskDatasets.lookupAttestationSerials(). Stale.");
      return { checked: false, version: active.version, hits: [],
               why: 'the Android attestation status list ' + active.version +
                    ' is stale (devices.androidStatusStaleHours)' };
    }
    const hits: Json[] = [];
    for (const one of serials || []) {
      const key = RiskDatasets.androidSerialKey(one);
      if (!key) {
        continue;
      }
      const row = await store.lookupFido(id, active.version, 'android-serial',
                                         key);
      if (row) {
        const report = (row.statusReports || [])[0] || {};
        hits.push({ serial: key, status: String(row.latestStatus || ''),
                    reason: String(report.reason || ''),
                    compromised: !!row.compromised });
      }
    }
    log.debug("Leaving RiskDatasets.lookupAttestationSerials(). " +
              hits.length + " listed.");
    return { checked: true, version: active.version, hits: hits, why: '' };
  }

  /**
   * Describes the active Android attestation status list for the console and
   * the API: its version, when it was loaded, its size, whether it is stale,
   * the address and the job.
   *
   * @returns the snapshot
   */
  async androidStatusSnapshot(): Promise<Json> {
    const { log, store, now, config } = this.deps;
    log.debug("Entering RiskDatasets.androidStatusSnapshot().");
    const id = 'android.attestation-status';
    const active = (await this.activeVersions()).get('\u0000' + id);
    const out = {
      active: active ? String(active.version) : '',
      loadedAt: active ? Number(active.loadedAt || 0) : 0,
      rows: active ? Number(active.rowCount || 0) : 0,
      stale: active ? this.isStale(CATALOGUE[id], active, now()) : false,
      staleAfterHours: Number(config.value('devices.androidStatusStaleHours')),
      url: String(config.value('devices.androidStatusUrl') || ''),
      required: config.value('devices.androidRevocationRequired') === true,
      job: 'devices.android-status-refresh'
    };
    void store;
    log.debug("Leaving RiskDatasets.androidStatusSnapshot(). active=" +
              out.active);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE LIST, DOWNLOADED (#256), as `refreshMds()` downloads a BLOB: the
  // operator's address (`devices.androidStatusUrl`), which no request can
  // name, through `federation_http.fetchPublished()` — the outbound kill
  // switch, https only, its host admitted for this download by the setting
  // itself (`ownDownload`, #2619) whether or not
  // `security.outboundAllowedHosts` names it, a private address only when
  // the list admits it,
  // pinned in product, a cloud metadata address refused, no redirect,
  // a timeout — with a cap of its own. A list identical to the active one is
  // a duplicate version (the version is its digest) and loads nothing.
  // -------------------------------------------------------------------------
  /**
   * Downloads Google's Android attestation status list and imports it.
   *
   * @returns what was done
   */
  async refreshAndroidStatus(): Promise<Json> {
    const { log, config } = this.deps;
    log.debug("Entering RiskDatasets.refreshAndroidStatus().");
    const url = String(config.value('devices.androidStatusUrl') || '');
    if (!url) {
      log.debug("Leaving RiskDatasets.refreshAndroidStatus(). No address.");
      return { fetched: false, why: 'devices.androidStatusUrl is empty' };
    }
    const fetched = await this.deps.federationHttp().fetchPublished(url, {
      accept: 'application/json',
      maxBytes: Number(config.value('devices.androidStatusMaxBytes')),
      ownDownload: 'devices.androidStatusUrl' });
    if (!fetched.ok) {
      log.warn(errorCodes.tag('STS-RISK-0046') + 'risk: the Android ' +
               'attestation status list could not be downloaded from ' + url +
               ': ' + String(fetched.why || fetched.status) + '.');
      log.debug("Leaving RiskDatasets.refreshAndroidStatus(). Not fetched.");
      throw errorCodes.mark(new Error('the list could not be downloaded: ' +
                                      String(fetched.why || fetched.status)),
                            'STS-RISK-0046');
    }
    const result = await this.importVersion({
      dataset: 'android.attestation-status',
      format: 'android-attestation-status-json',
      content: Buffer.from(fetched.body).toString('utf8'),
      source: 'url', sourceUri: url,
      actor: 'the devices.android-status-refresh job' });
    log.debug("Leaving RiskDatasets.refreshAndroidStatus(). ok=" +
              !!result.ok);
    return { fetched: true, imported: !!result.ok && !result.duplicate,
             duplicate: !!result.duplicate, version: result.version,
             rows: result.rows, errors: result.errors || [] };
  }

  // The statuses MDS3 section 3.1.4 uses to say an authenticator model can
  // no longer be trusted to protect a key.
  /**
   * The MDS3 statuses that say an authenticator model can no longer be
   * trusted to protect a key.
   */
  static readonly MDS_COMPROMISED = ['REVOKED', 'USER_VERIFICATION_BYPASS',
    'ATTESTATION_KEY_COMPROMISE', 'USER_KEY_REMOTE_COMPROMISE',
    'USER_KEY_PHYSICAL_COMPROMISE'];

  // -------------------------------------------------------------------------
  // A BLOB'S SERIAL NUMBER WITHOUT PARSING THE BLOB (#704). `refreshMds()`
  // asks only whether the published BLOB is newer than the active one, and
  // it answered by base64url-decoding and `JSON.parse()`-ing the whole
  // payload — every authenticator's metadata statement, megabytes — on the
  // loop of the process running `risk.mds-refresh`, to read one number.
  // This decodes the payload a growing PREFIX at a time and reads the
  // top-level members in order, skipping each value by its brackets, until
  // `no` is found: FIDO's BLOB carries `legalHeader`, `no` and `nextUpdate`
  // ahead of `entries`, so the first few kilobytes answer. A payload that
  // puts `no` after `entries` is still answered, from a longer prefix, and
  // what is not a JSON object answers NaN, which the import refuses by
  // name, as before. The import itself still parses the BLOB it verifies.
  // -------------------------------------------------------------------------
  /**
   * Reads the serial number `no` of an MDS3 BLOB (a JWT) from as short a
   * prefix of its payload as answers it.
   *
   * @param jwt - the BLOB
   * @returns the serial, or NaN when there is none
   */
  static mdsSerialOf(jwt: string): number {
    log.debug("Entering RiskDatasets.mdsSerialOf().");
    const part = String(jwt || '').split('.')[1] || '';
    // Whole base64 quanta, so every prefix decodes to whole bytes; a UTF-8
    // character cut at the end of one is only ever inside a value not yet
    // reached, and the next prefix is longer.
    let size = 4096;
    for (;;) {
      const end = Math.min(part.length, size);
      const cut = end >= part.length ? end : end - (end % 4);
      const text = Buffer.from(part.slice(0, cut), 'base64url')
                         .toString('utf8');
      const found = RiskDatasets.topLevelNumber(text, 'no');
      if (found !== undefined || end >= part.length) {
        log.debug("Leaving RiskDatasets.mdsSerialOf().");
        return found === undefined || found === null ? NaN : found;
      }
      size *= 4;
    }
  }

  /**
   * Reads one top-level member of a JSON object as a number, skipping every
   * other member's value unparsed.
   *
   * @param text - the object's text, or a prefix of it
   * @param name - the member
   * @returns the number; null when the object has no such number member or
   *   the text is no object; undefined when the prefix ends first
   */
  static topLevelNumber(text: string, name: string): number | null |
    undefined {
    log.debug("Entering RiskDatasets.topLevelNumber().");
    const t = text;
    let i = 0;
    // `ws()` and `pastString()` are hot paths — called per member and per
    // character run of a payload of megabytes — so they carry no
    // Entering/Leaving pair, which would add two log lines a call.
    const ws = function (): void {
      while (i < t.length && ' \t\r\n'.indexOf(t[i]) >= 0) {
        i++;
      }
    };
    // The index just past the string starting at `at`, or -1 when the
    // prefix ends inside it.
    const pastString = function (at: number): number {
      let k = at + 1;
      while (k < t.length) {
        if (t[k] === '\\') {
          k += 2;
          continue;
        }
        if (t[k] === '"') {
          return k + 1;
        }
        k++;
      }
      return -1;
    };
    ws();
    if (i >= t.length) {
      log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
      return undefined;
    }
    if (t[i] !== '{') {
      log.debug("Leaving RiskDatasets.topLevelNumber(). Not an object.");
      return null;
    }
    i++;
    for (;;) {
      ws();
      if (i >= t.length) {
        log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
        return undefined;
      }
      if (t[i] === '}') {
        log.debug("Leaving RiskDatasets.topLevelNumber(). Absent.");
        return null;
      }
      if (t[i] === ',') {
        i++;
        continue;
      }
      if (t[i] !== '"') {
        log.debug("Leaving RiskDatasets.topLevelNumber(). Malformed.");
        return null;
      }
      const keyEnd = pastString(i);
      if (keyEnd < 0) {
        log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
        return undefined;
      }
      let key = '';
      try {
        key = JSON.parse(t.slice(i, keyEnd));
      } catch (e) {
        log.debug("Caught in RiskDatasets.topLevelNumber(): " +
                  ((e && e.message) || e));
        log.debug("Leaving RiskDatasets.topLevelNumber(). Malformed key.");
        return null;
      }
      i = keyEnd;
      ws();
      if (i >= t.length) {
        log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
        return undefined;
      }
      if (t[i] !== ':') {
        log.debug("Leaving RiskDatasets.topLevelNumber(). Malformed.");
        return null;
      }
      i++;
      ws();
      // The value: a string, a bracketed structure skipped by depth, or a
      // literal running to the next comma or brace.
      const start = i;
      if (t[i] === '"') {
        i = pastString(i);
        if (i < 0) {
          log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
          return undefined;
        }
      } else if (t[i] === '{' || t[i] === '[') {
        let depth = 0;
        while (i < t.length) {
          const c = t[i];
          if (c === '"') {
            i = pastString(i);
            if (i < 0) {
              break;
            }
            continue;
          }
          if (c === '{' || c === '[') {
            depth++;
          } else if (c === '}' || c === ']') {
            depth--;
            if (depth === 0) {
              i++;
              break;
            }
          }
          i++;
        }
        if (i < 0 || depth !== 0) {
          log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
          return undefined;
        }
      } else {
        while (i < t.length && ',}'.indexOf(t[i]) < 0) {
          i++;
        }
        if (i >= t.length) {
          log.debug("Leaving RiskDatasets.topLevelNumber(). Too short.");
          return undefined;
        }
      }
      if (key === name) {
        const raw = t.slice(start, i).trim();
        const n = /^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(raw) ? Number(raw)
                                                              : NaN;
        log.debug("Leaving RiskDatasets.topLevelNumber(). Found.");
        return isFinite(n) ? n : null;
      }
    }
  }

  // -------------------------------------------------------------------------
  // ONE MDS3 ENTRY AS ROWS: one per key the model is listed under. The
  // latest status report is the one with the latest effective date; the
  // model is COMPROMISED if any report ever said so (a later "update
  // available" does not recall a key the model already leaked); the
  // certification level is the latest FIDO_CERTIFIED* report's. The metadata
  // statement is kept for the page without its icon, which is an image.
  // -------------------------------------------------------------------------
  /**
   * Turns one MDS3 entry into rows, one per key the model is listed under,
   * with its latest status and whether any report ever said it was
   * compromised.
   *
   * @param entry - the BLOB's entry
   * @returns the rows
   */
  static mdsRowsOf(entry: Json): Json[] {
    log.debug("Entering RiskDatasets.mdsRowsOf().");
    const e = entry || {};
    const reports = (Array.isArray(e.statusReports) ? e.statusReports : [])
      .slice().sort(function (a: Json, b: Json): number {
        return String(a.effectiveDate || '') < String(b.effectiveDate || '')
          ? -1 : 1;
      });
    const latest = reports.length ? reports[reports.length - 1] : {};
    const certified = reports.filter(function (r: Json): boolean {
      return /^FIDO_CERTIFIED/.test(String(r.status || ''));
    });
    const statement = Object.assign({}, e.metadataStatement || {});
    delete statement.icon;
    const base = {
      description: String(statement.description || ''),
      protocolFamily: String(statement.protocolFamily || ''),
      certificationLevel: certified.length
        ? String(certified[certified.length - 1].status) : '',
      latestStatus: String(latest.status || ''),
      latestStatusAt: Date.parse(String(latest.effectiveDate || '')) || 0,
      compromised: reports.some(function (r: Json): boolean {
        return RiskDatasets.MDS_COMPROMISED.indexOf(String(r.status)) >= 0;
      }),
      statusReports: reports.map(function (r: Json): Json {
        return { status: String(r.status || ''),
                 effectiveDate: String(r.effectiveDate || '') };
      }),
      metadataStatement: statement
    };
    const rows: Json[] = [];
    if (e.aaguid) {
      rows.push(Object.assign({ keyKind: 'aaguid',
                                key: String(e.aaguid).toLowerCase() }, base));
    }
    if (e.aaid) {
      rows.push(Object.assign({ keyKind: 'aaid',
                                key: String(e.aaid).toLowerCase() }, base));
    }
    (Array.isArray(e.attestationCertificateKeyIdentifiers)
      ? e.attestationCertificateKeyIdentifiers : [])
      .forEach(function (one: unknown): void {
        rows.push(Object.assign({ keyKind: 'acki',
                                  key: String(one).toLowerCase() }, base));
      });
    log.debug("Leaving RiskDatasets.mdsRowsOf(). " + rows.length + ".");
    return rows;
  }

  // -------------------------------------------------------------------------
  // WHAT THE METADATA SAYS ABOUT ONE AUTHENTICATOR MODEL, by AAGUID (#62
  // P5): `{ model, version }`, or null — no active BLOB, a stale one, the
  // all-zero AAGUID of an authenticator that attests nothing, or a model the
  // BLOB does not list. Null decides nothing: unknown never denies.
  // -------------------------------------------------------------------------
  /**
   * Returns what the FIDO metadata says about an authenticator model, by
   * AAGUID. Null decides nothing.
   *
   * @param aaguid - the AAGUID
   * @returns `{ model, version }`, or null for no fresh BLOB, the all-zero
   *   AAGUID, or an unlisted model
   */
  async lookupAuthenticator(aaguid: string): Promise<Json | null> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.lookupAuthenticator().");
    const key = String(aaguid || '').toLowerCase();
    if (!key || /^[0-]+$/.test(key)) {
      log.debug("Leaving RiskDatasets.lookupAuthenticator(). No AAGUID.");
      return null;
    }
    const active = (await this.activeVersions()).get('\u0000fido.mds3');
    if (!active || this.isStale(CATALOGUE['fido.mds3'], active, now())) {
      log.debug("Leaving RiskDatasets.lookupAuthenticator(). No usable BLOB.");
      return null;
    }
    const model = await store.lookupFido('fido.mds3', active.version,
                                         'aaguid', key);
    log.debug("Leaving RiskDatasets.lookupAuthenticator(). " +
              (model ? 'Listed.' : 'Not listed.'));
    return model ? { model: model, version: active.version } : null;
  }

  // -------------------------------------------------------------------------
  // THE SAME, BY ANY KEY A MODEL IS LISTED UNDER (#105): `aaguid`, `aaid` or
  // `acki` — an attestation certificate key identifier, which is how a
  // fido-u2f authenticator, having no AAGUID, is found. WebAuthn's
  // attestation verifier asks it for the model's attestation root
  // certificates (kept in the row's metadata statement) and its status
  // reports; like the lookup above, null decides nothing.
  // -------------------------------------------------------------------------
  /**
   * Returns what the FIDO metadata says about an authenticator model, by any
   * key it is listed under. Null decides nothing.
   *
   * @param keyKind - `aaguid`, `aaid` or `acki`
   * @param key - the key
   * @returns `{ model, version }`, or null
   */
  async lookupAuthenticatorBy(keyKind: string,
                              key: string): Promise<Json | null> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.lookupAuthenticatorBy(). " + keyKind);
    const wanted = String(key || '').toLowerCase();
    if (keyKind === 'aaguid') {
      log.debug("Leaving RiskDatasets.lookupAuthenticatorBy(). By AAGUID.");
      return this.lookupAuthenticator(wanted);
    }
    if (!wanted || ['aaid', 'acki'].indexOf(keyKind) < 0) {
      log.debug("Leaving RiskDatasets.lookupAuthenticatorBy(). No key.");
      return null;
    }
    const active = (await this.activeVersions()).get('\u0000fido.mds3');
    if (!active || this.isStale(CATALOGUE['fido.mds3'], active, now())) {
      log.debug("Leaving RiskDatasets.lookupAuthenticatorBy(). No usable " +
                "BLOB.");
      return null;
    }
    const model = await store.lookupFido('fido.mds3', active.version,
                                         keyKind, wanted);
    log.debug("Leaving RiskDatasets.lookupAuthenticatorBy(). " +
              (model ? 'Listed.' : 'Not listed.'));
    return model ? { model: model, version: active.version } : null;
  }

  // -------------------------------------------------------------------------
  // WHAT THE METADATA SAYS ABOUT ONE KEY, FOR AN ADMINISTRATOR (#1080):
  // Monitoring → Risk's *Look up an authenticator* and `GET /admin-api/risk
  // ?authenticator=`. The two lookups above answer null for four different
  // reasons, which is right for something that decides — unknown never
  // denies — and useless to a person asking, so this one says which, as a
  // token the page translates (the API stays language-free). **It
  // decides nothing and nothing that decides reads it.**
  //
  // The kind is told by the key's SHAPE, so the form is one box: a UUID is
  // an AAGUID (dashes optional, as some tools print it), `XXXX#XXXX` an AAID,
  // forty hex digits an attestation certificate key identifier (a SHA-1).
  // A STALE BLOB IS STILL ASKED, and the answer says `stale`: the
  // administrator is asking what the loaded metadata says, and the
  // attestation and the score — which ignore a stale BLOB — are unchanged.
  // -------------------------------------------------------------------------
  /**
   * Says what the active FIDO metadata says about one authenticator key, and
   * why it says nothing when it does. Never rejects; decides nothing.
   *
   * @param input - an AAGUID, an AAID or an attestation certificate key
   *   identifier, as typed
   * @returns `{ input, keyKind, key, listed, why, version, stale, model,
   *   attributions }` — `why`, when not listed, one of `not-a-key`,
   *   `all-zero`, `no-blob`, `not-listed`, `unreadable` (with `detail`)
   */
  async describeAuthenticator(input: string): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.describeAuthenticator().");
    const typed = String(input || '').trim();
    const out: Json = { input: typed, keyKind: '', key: '', listed: false,
                        why: '', version: '', stale: false, model: null,
                        attributions: [] };
    const bare = typed.toLowerCase().replace(/^\{|\}$/g, '');
    const hex = bare.replace(/-/g, '');
    if (/^[0-9a-f]{32}$/.test(hex) &&
        (bare === hex || /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
          .test(bare))) {
      out.keyKind = 'aaguid';
      out.key = hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' +
        hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
    } else if (/^[0-9a-f]{4}#[0-9a-f]{4}$/.test(bare)) {
      out.keyKind = 'aaid';
      out.key = bare;
    } else if (/^[0-9a-f]{40}$/.test(bare)) {
      out.keyKind = 'acki';
      out.key = bare;
    } else {
      out.why = 'not-a-key';
      log.debug("Leaving RiskDatasets.describeAuthenticator(). Not a key.");
      return out;
    }
    if (out.keyKind === 'aaguid' && /^[0-]+$/.test(out.key)) {
      out.why = 'all-zero';
      log.debug("Leaving RiskDatasets.describeAuthenticator(). Zero.");
      return out;
    }
    let active: Json = null;
    try {
      active = (await this.activeVersions()).get('\u0000fido.mds3');
    } catch (e) {
      log.debug("Caught in RiskDatasets.describeAuthenticator(): " +
                ((e && e.message) || e));
      // Said, not thrown: the page must still draw.
      out.why = 'unreadable';
      out.detail = String((e && e.message) || e);
      log.debug("Leaving RiskDatasets.describeAuthenticator(). Unread.");
      return out;
    }
    if (!active) {
      out.why = 'no-blob';
      log.debug("Leaving RiskDatasets.describeAuthenticator(). No BLOB.");
      return out;
    }
    out.version = String(active.version || '');
    out.stale = this.isStale(CATALOGUE['fido.mds3'], active, now());
    const credit = riskTerms.attributionOf(active.provider);
    if (credit) {
      out.attributions.push(credit);
    }
    let model: Json = null;
    try {
      model = await store.lookupFido('fido.mds3', active.version, out.keyKind,
                                     out.key);
    } catch (e) {
      log.debug("Caught in RiskDatasets.describeAuthenticator(): " +
                ((e && e.message) || e));
      // As above: a store that cannot answer is said on the page.
      out.why = 'unreadable';
      out.detail = String((e && e.message) || e);
      log.debug("Leaving RiskDatasets.describeAuthenticator(). Failed.");
      return out;
    }
    if (!model) {
      out.why = 'not-listed';
      log.debug("Leaving RiskDatasets.describeAuthenticator(). Unlisted.");
      return out;
    }
    out.listed = true;
    out.model = model;
    log.debug("Leaving RiskDatasets.describeAuthenticator(). Listed.");
    return out;
  }

  // What the FIDO metadata is, for `/admin/webauthn` and its API (#105): the
  // active BLOB's serial, version, nextUpdate and whether it is stale, and
  // where the next one comes from.
  /**
   * Says what the FIDO metadata is: the active BLOB's serial, version,
   * nextUpdate, whether it is stale, and where the next comes from.
   *
   * @returns the state
   */
  async mdsState(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.mdsState().");
    await this.activeVersions();
    log.debug("Leaving RiskDatasets.mdsState().");
    return this.mdsSnapshot();
  }

  // The same, SYNCHRONOUSLY, from what this process holds — a console page's
  // status block is drawn synchronously. Where nothing is held yet (the
  // first draw after a start or an activation) it says so and starts the
  // read, so the next draw has it.
  /**
   * Says what `mdsState()` says, synchronously, from what this process
   * holds; where nothing is held yet it says so and starts the read.
   *
   * @returns the state
   */
  mdsSnapshot(): Json {
    const { log, config, now } = this.deps;
    log.debug("Entering RiskDatasets.mdsSnapshot().");
    const held = this.active;
    if (!held) {
      this.activeVersions().catch(function (e: Json): void {
        log.debug("Caught in RiskDatasets.mdsSnapshot(): " +
                  ((e && e.message) || e));
        // The next draw asks again; this one already says nothing is known.
      });
    }
    const active = held ? held.get('\u0000fido.mds3') : null;
    const out = {
      known: !!held,
      active: !!active,
      version: active ? String(active.version || '') : '',
      serial: active ? Number(active.mdsNo) || 0 : 0,
      nextUpdateAt: active ? Number(active.nextUpdateAt || 0) : 0,
      loadedAt: active ? Number(active.loadedAt || 0) : 0,
      rows: active ? Number(active.rowCount || 0) : 0,
      stale: active ? this.isStale(CATALOGUE['fido.mds3'], active, now())
                    : false,
      url: String(config.value('risk.mdsUrl') || ''),
      job: MDS_JOB
    };
    log.debug("Leaving RiskDatasets.mdsSnapshot(). active=" + out.active);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE BLOB, DOWNLOADED (#105). MDS3 section 3.2: "The FIDO Server MUST be
  // able to download the latest metadata BLOB object from the well-known
  // URL", and its nextUpdate says when at the latest. The address is the
  // OPERATOR's (`risk.mdsUrl`): no request can name it, which is the
  // argument the root CLAUDE.md's "dial a URL a caller supplied" row makes
  // for `saml2.mdqBaseUrl`, and it is dialled through
  // `federation_http.fetchPublished()` — the outbound kill switch, https
  // only, its host admitted for this download by the setting itself
  // (`ownDownload`, #2619) whether or not `security.outboundAllowedHosts`
  // names it, a private address only when the list admits it, pinned in
  // product, a cloud metadata
  // address refused, no redirect, a timeout —
  // with a size cap of its own, since a BLOB is megabytes.
  //
  // What arrives is believed of nothing: `importVersion()` refuses it
  // without a recorded acceptance of `fido-mds3`'s terms (STS-RISK-0014,
  // #62's licence condition) and `importMds()` then verifies it as any
  // upload is. A BLOB whose serial is not above the active one is not
  // imported at all — the ordinary answer on most days, and not a rollback
  // worth an audit row: MDS3 section 3.2's `localCopySerial` exists so a
  // server can say exactly that. The serial is read, unverified, only to
  // decide that NOTHING is done.
  // -------------------------------------------------------------------------
  /**
   * Downloads the FIDO MDS3 BLOB from `risk.mdsUrl` and imports it when its
   * serial is above the active one's.
   *
   * The import still needs an accepted `fido-mds3` terms and verifies the
   * BLOB as any upload is.
   * @returns what was done
   */
  async refreshMds(): Promise<Json> {
    const { log, config, store } = this.deps;
    log.debug("Entering RiskDatasets.refreshMds().");
    const url = String(config.value('risk.mdsUrl') || '');
    if (!url) {
      log.debug("Leaving RiskDatasets.refreshMds(). No address.");
      return { fetched: false, why: 'risk.mdsUrl is empty' };
    }
    const versions = await store.listVersions('', 'fido.mds3');
    const active = versions.filter(function (v: Json): boolean {
      return v.state === 'active';
    })[0];
    const serial = active && active.parameters
      ? Number(active.parameters.mdsNo) || 0 : 0;
    const fetched = await this.deps.federationHttp().fetchPublished(url, {
      accept: 'application/jwt, application/octet-stream, */*',
      maxBytes: Number(config.value('risk.mdsMaxBytes')),
      ownDownload: 'risk.mdsUrl' });
    if (!fetched.ok) {
      log.warn(errorCodes.tag('STS-RISK-0027') + 'risk: the FIDO MDS3 BLOB ' +
               'could not be downloaded from ' + url + ': ' +
               String(fetched.why || fetched.status) + '.');
      log.debug("Leaving RiskDatasets.refreshMds(). Not fetched.");
      throw errorCodes.mark(new Error('the BLOB could not be downloaded: ' +
                                      String(fetched.why || fetched.status)),
                            'STS-RISK-0027');
    }
    const text = Buffer.from(fetched.body).toString('utf8').trim();
    // The serial only, from a prefix of the payload (#704,
    // `mdsSerialOf()`); NaN when there is none, and the import below
    // refuses what is not a BLOB, by name.
    const offered = RiskDatasets.mdsSerialOf(text);
    if (isFinite(offered) && offered <= serial) {
      this.mdsDueAt = active ? Number(active.nextUpdateAt || 0) : 0;
      log.debug("Leaving RiskDatasets.refreshMds(). Not newer.");
      return { fetched: true, imported: false, serial: serial,
               why: 'the published BLOB (' + offered + ') is not newer than ' +
                    'the active one (' + serial + ')' };
    }
    const result = await this.importVersion({
      dataset: 'fido.mds3', format: 'fido-mds3-jwt', content: text,
      source: 'url', sourceUri: url, actor: 'the ' + MDS_JOB + ' job' });
    const state = await this.mdsState();
    this.mdsDueAt = state.nextUpdateAt;
    log.debug("Leaving RiskDatasets.refreshMds(). ok=" + !!result.ok);
    return { fetched: true, imported: !!result.ok, serial: result.serial,
             errors: result.errors || [] };
  }

  private refused(code: string, why: string, o: Json, version?: string): Json {
    const { log } = this.deps;
    log.debug("Entering RiskDatasets.refused(). " + code);
    this.auditRow('risk.dataset.import', o, version || '', 'failure', code,
                  'importing ' + (o.dataset || '?') + ' was refused: ' + why);
    log.debug("Leaving RiskDatasets.refused().");
    return errorCodes.mark({ ok: false, dataset: o.dataset,
                             version: version || '', errors: [why] }, code);
  }

  private auditRow(action: string, o: Json, version: string, outcome: string,
                   code: string, summary: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering RiskDatasets.auditRow(). " + action);
    audit().audit({
      action: action, outcome: outcome, errorCode: code || undefined,
      actor: String(o.actor || ''), protocol: 'Risk scoring',
      channel: String(o.source || 'upload'), target: String(o.dataset || ''),
      summary: summary,
      detail: { version: version, realm: String(o.realm || ''),
                format: String(o.format || '') }
    });
    log.debug("Leaving RiskDatasets.auditRow().");
  }

  // The shrink rule (rule 2): '' when this many rows may replace the active
  // version, and the reason when not.
  private async shrinkRefusal(realm: string, dataset: string,
                              rows: number): Promise<string> {
    const { log, config, store } = this.deps;
    log.debug("Entering RiskDatasets.shrinkRefusal().");
    const versions = await store.listVersions(realm, dataset);
    const active = versions.filter(function (v: Json): boolean {
      return v.state === 'active';
    })[0];
    const limit = Number(config.value('risk.datasetShrinkLimitPercent'));
    if (!active || !active.rowCount || limit >= 100) {
      log.debug("Leaving RiskDatasets.shrinkRefusal(). Nothing to compare.");
      return '';
    }
    const floor = Math.ceil(active.rowCount * (100 - limit) / 100);
    log.debug("Leaving RiskDatasets.shrinkRefusal().");
    return rows >= floor ? ''
      : 'This version has ' + rows + ' row(s) and the active one (' +
        active.version + ') has ' + active.rowCount + '; more than ' + limit +
        '% fewer is refused (risk.datasetShrinkLimitPercent), because that ' +
        'is what a truncated download looks like. The active version stays.';
  }

  // Every row of one version, a batch at a time.
  private async dropRows(kind: string, realm: string, dataset: string,
                         version: string): Promise<number> {
    const { log, store } = this.deps;
    log.debug("Entering RiskDatasets.dropRows(). " + dataset + " " + version);
    let total = 0;
    try {
      for (;;) {
        const gone = await store.deleteRows(kind, realm, dataset, version,
                                            DELETE_BATCH);
        total += gone;
        if (!gone) {
          break;
        }
      }
    } catch (e) {
      log.debug("Caught in RiskDatasets.dropRows(): " +
                ((e && e.message) || e));
      // Rows left behind belong to a version that is refused or deleted, and
      // no lookup reads a version that is not active; the next retention run
      // tries again.
    }
    log.debug("Leaving RiskDatasets.dropRows(). " + total + " row(s).");
    return total;
  }

  // ===== ACTIVATION, ROLLBACK, DELETION ====================================

  /**
   * Makes a version the dataset's active one.
   *
   * @param realm - the realm
   * @param dataset - the dataset
   * @param version - the version
   * @param actor - who did it
   * @returns `{ ok: true, dataset, version, … }`, or a refusal
   */
  async activateVersion(realm: string, dataset: string, version: string,
                        actor: string): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.activateVersion(). " + dataset + " " +
              version);
    const badVersion = this.versionRefusal(version);
    if (badVersion) {
      log.debug("Leaving RiskDatasets.activateVersion(). Ill-formed version.");
      return badVersion;
    }
    const entry = CATALOGUE[dataset];
    if (!entry) {
      log.debug("Leaving RiskDatasets.activateVersion(). No such dataset.");
      return errorCodes.mark({ ok: false, errors: ['There is no dataset "' +
                                                   dataset + '".'] },
                             'STS-RISK-0001');
    }
    const answer = await store.activate(String(realm || ''), dataset,
                                        RiskDatasets.rowKindOf(entry),
                                        version, now());
    if (!answer || !answer.activated) {
      log.debug("Leaving RiskDatasets.activateVersion(). Refused.");
      const why = 'Version "' + version + '" of ' + dataset + ' cannot be ' +
                  'made active: it is ' + ((answer && answer.state) ||
                                           'not recorded') + '.';
      this.auditRow('risk.dataset.activate', { dataset: dataset, realm: realm,
                                               actor: actor, source: 'admin' },
                    version, 'failure', 'STS-RISK-0007', why);
      return errorCodes.mark({ ok: false, errors: [why] }, 'STS-RISK-0007');
    }
    this.auditRow('risk.dataset.activate', { dataset: dataset, realm: realm,
                                             actor: actor, source: 'admin' },
                  version, 'success', '', dataset + ' version ' + version +
                  ' is active' + (answer.previous ? ', replacing ' +
                                  answer.previous : ''));
    try {
      await this.trimVersions(String(realm || ''), dataset);
    } catch (e) {
      log.debug("Caught in RiskDatasets.activateVersion(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving RiskDatasets.activateVersion(). Active.");
    return { ok: true, dataset: dataset, version: version,
             previous: answer.previous || '',
             message: dataset + ' version ' + version + ' is active' +
                      (answer.unchanged ? ' already.' : '.') };
  }

  /**
   * Activates the version the active one replaced.
   *
   * @param realm - the realm
   * @param dataset - the dataset
   * @param actor - who did it
   * @returns what `activateVersion()` answers, or a refusal when there is
   *   nothing to roll back to
   */
  async rollback(realm: string, dataset: string, actor: string): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering RiskDatasets.rollback(). " + dataset);
    const rows = await store.listDatasets();
    const row = rows.filter(function (r: Json): boolean {
      return r.realm === String(realm || '') && r.dataset === dataset;
    })[0];
    if (!row || !row.previousVersion) {
      log.debug("Leaving RiskDatasets.rollback(). Nothing to roll back to.");
      return errorCodes.mark({ ok: false, errors: [
        dataset + ' has no previous version to roll back to.'] },
        'STS-RISK-0007');
    }
    log.debug("Leaving RiskDatasets.rollback().");
    return this.activateVersion(realm, dataset, row.previousVersion, actor);
  }

  /**
   * Deletes a version's rows; never a loading one. THE ACTIVE ONE IS
   * UNLOADED FIRST (#1152, rcbj): the dataset is left with no active version
   * before a row goes, so no lookup reads a half-deleted version, and nothing
   * else is activated in its place — Roll back is offered for that.
   *
   * @param realm - the realm
   * @param dataset - the dataset
   * @param version - the version
   * @param actor - who did it
   * @returns `{ ok: true, dataset, version, rows, … }`, or a refusal
   */
  // ---------------------------------------------------------------------------
  // RELOAD A REMOVED VERSION BY DOWNLOADING IT AGAIN (#1157, rcbj): only a
  // dataset this service itself downloads, from the address it is configured
  // with (the two rows of DOWNLOADS), and only when the version's record
  // names that same address — so an administrator's Reload dials nothing the
  // scheduled job does not (federation/CLAUDE.md's tenth and eighteenth
  // dialled URLs). The file must be the version's: a different SHA-256 is a
  // different version, which the job will load, and is refused here. Every
  // other removed version is uploaded again (#1155). The content is built as
  // the job builds it (the BLOB trimmed, the list as it came), so the digest
  // compared is the one the job's import recorded.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a version may be reloaded by downloading it again: removed,
   * of a dataset this service downloads, from the address configured now.
   *
   * @param dataset - the dataset
   * @param v - the version's record
   * @returns true when Reload applies
   */
  reloadable(dataset: string, v: Json): boolean {
    const { log, config } = this.deps;
    log.debug("Entering RiskDatasets.reloadable().");
    const how = DOWNLOADS[dataset];
    const url = how ? String(config.value(how.setting) || '') : '';
    log.debug("Leaving RiskDatasets.reloadable().");
    return !!how && !!url && v.state === 'deleted' && v.source === 'url' &&
           String(v.sourceUri || '') === url;
  }

  /**
   * Downloads a removed version again and loads it as that version.
   *
   * @param realm - the realm
   * @param dataset - the dataset
   * @param version - the version
   * @param actor - who did it
   * @returns what `importVersion()` answers, or a refusal with its code
   */
  async reloadVersion(realm: string, dataset: string, version: string,
                      actor: string): Promise<Json> {
    const { log, store, config } = this.deps;
    log.debug("Entering RiskDatasets.reloadVersion(). " + dataset + " " +
              version);
    const badVersion = this.versionRefusal(version);
    if (badVersion) {
      log.debug("Leaving RiskDatasets.reloadVersion(). Ill-formed version.");
      return badVersion;
    }
    const how = DOWNLOADS[dataset];
    const versions = CATALOGUE[dataset]
      ? await store.listVersions(String(realm || ''), dataset) : [];
    const row = versions.filter(function (v: Json): boolean {
      return v.version === version;
    })[0];
    if (!row || !this.reloadable(dataset, row)) {
      log.debug("Leaving RiskDatasets.reloadVersion(). Not reloadable.");
      return errorCodes.mark({ ok: false, errors: [
        'Version "' + version + '" of ' + dataset + ' cannot be downloaded ' +
        'again: ' + (!row ? 'it is not recorded.'
          : row.state !== 'deleted' ? 'it is ' + row.state + ', not removed.'
            : 'this service downloads it from no configured address, or ' +
              'not from the one it came from. Upload the file again.')] },
        'STS-RISK-0051');
    }
    const url = String(config.value(how.setting) || '');
    const fetched = await this.deps.federationHttp().fetchPublished(url, {
      accept: how.accept, maxBytes: Number(config.value(how.cap)),
      // The same download from the same setting's URL (`reloadable()`
      // insists on it), so the same admission (#2619).
      ownDownload: how.setting });
    if (!fetched.ok) {
      log.debug("Leaving RiskDatasets.reloadVersion(). Not fetched.");
      return errorCodes.mark({ ok: false, errors: [
        dataset + ' could not be downloaded from ' + url + ': ' +
        String(fetched.why || fetched.status) + '.'] }, 'STS-RISK-0052');
    }
    const text = Buffer.from(fetched.body).toString('utf8');
    const content = how.trim ? text.trim() : text;
    const sha256 = stsCrypto.truncatedSha256Hex(content, 64);
    if (sha256 !== String(row.sha256 || '')) {
      log.debug("Leaving RiskDatasets.reloadVersion(). Changed.");
      return errorCodes.mark({ ok: false, errors: [
        url + ' now serves a different file (SHA-256 ' + sha256 + ', not ' +
        'the removed version\'s ' + row.sha256 + '), which is a new ' +
        'version rather than "' + version + '"; the scheduled download ' +
        'loads it. Nothing was loaded.'] }, 'STS-RISK-0053');
    }
    log.debug("Leaving RiskDatasets.reloadVersion(). Importing.");
    return this.importVersion({
      dataset: dataset, format: row.format, realm: String(realm || ''),
      content: content, version: version, source: 'url', sourceUri: url,
      reloadDeleted: true, actor: actor });
  }

  async deleteVersion(realm: string, dataset: string, version: string,
                      actor: string): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.deleteVersion(). " + dataset + " " +
              version);
    const badVersion = this.versionRefusal(version);
    if (badVersion) {
      log.debug("Leaving RiskDatasets.deleteVersion(). Ill-formed version.");
      return badVersion;
    }
    const entry = CATALOGUE[dataset];
    const versions = entry ? await store.listVersions(String(realm || ''),
                                                      dataset) : [];
    const row = versions.filter(function (v: Json): boolean {
      return v.version === version;
    })[0];
    if (!row || row.state === 'loading') {
      log.debug("Leaving RiskDatasets.deleteVersion(). Refused.");
      return errorCodes.mark({ ok: false, errors: [
        'Version "' + version + '" of ' + dataset + ' cannot be deleted: ' +
        (row ? 'it is ' + row.state + '.' : 'it is not recorded.')] },
        'STS-RISK-0007');
    }
    const wasActive = row.state === 'active';
    if (wasActive) {
      const off = await store.deactivate(String(realm || ''), dataset, version,
                                         now());
      if (!off || !off.deactivated) {
        // Another request activated something else between the read and
        // here; the version asked about is no longer the active one, and
        // what it now is was not what the caller saw.
        log.debug("Leaving RiskDatasets.deleteVersion(). Moved under us.");
        return errorCodes.mark({ ok: false, errors: [
          'Version "' + version + '" of ' + dataset + ' stopped being the ' +
          'active version while it was being removed; look again.'] },
          'STS-RISK-0007');
      }
    }
    const gone = await this.dropRows(RiskDatasets.rowKindOf(entry),
                                     String(realm || ''), dataset, version);
    await store.markRowsDeleted(String(realm || ''), dataset, version, now());
    this.auditRow('risk.dataset.delete', { dataset: dataset, realm: realm,
                                           actor: actor, source: 'admin' },
                  version, 'success', '', gone + ' row(s) of ' + dataset +
                  ' ' + version + ' deleted' +
                  (wasActive ? '; it was the active version, and ' +
                               dataset + ' has none now' : ''));
    log.debug("Leaving RiskDatasets.deleteVersion().");
    return { ok: true, dataset: dataset, version: version, rows: gone,
             unloaded: wasActive,
             message: gone + ' row(s) of ' + dataset + ' version ' + version +
                      ' deleted; its record stays.' +
                      (wasActive ? ' It was the active version, so ' +
                                   dataset + ' has no active version now ' +
                                   'and risk scores stop reading it.' : '') };
  }

  // ===== WHAT IS ACTIVE, AND WHETHER IT IS FRESH ============================

  private staleAfterMs(entry: Json): number {
    const { log, config } = this.deps;
    log.debug("Entering RiskDatasets.staleAfterMs().");
    log.debug("Leaving RiskDatasets.staleAfterMs().");
    if (entry.stale === 'geo') {
      return Number(config.value('risk.geoStaleAfterDays')) * 86400000;
    }
    if (entry.stale === 'iplist') {
      return Number(config.value('risk.ipListStaleAfterHours')) * 3600000;
    }
    if (entry.stale === 'android') {
      // Counted from when THIS DEPLOYMENT loaded it: Google's list carries no
      // date of its own.
      return Number(config.value('devices.androidStatusStaleHours')) *
             3600000;
    }
    return 0;
  }

  // The active version of every dataset in every realm, read once and kept
  // until an activation drops it.
  private async activeVersions(): Promise<Map<string, Json>> {
    const { log, store } = this.deps;
    log.debug("Entering RiskDatasets.activeVersions().");
    if (this.active) {
      log.debug("Leaving RiskDatasets.activeVersions(). Held.");
      return this.active;
    }
    const out = new Map<string, Json>();
    const rows = await store.listDatasets();
    for (const row of rows) {
      if (!row.activeVersion || !CATALOGUE[row.dataset]) {
        continue;
      }
      const versions = await store.listVersions(row.realm, row.dataset);
      const v = versions.filter(function (one: Json): boolean {
        return one.version === row.activeVersion;
      })[0];
      out.set(row.realm + '\u0000' + row.dataset, {
        realm: row.realm, dataset: row.dataset, version: row.activeVersion,
        previousVersion: row.previousVersion,
        publishedAt: v ? v.publishedAt : 0, rowCount: v ? v.rowCount : 0,
        nextUpdateAt: v ? Number(v.nextUpdateAt) || 0 : 0,
        provider: v ? v.provider : '',
        attribution: v ? v.attribution : '',
        attributionUrl: v && v.parameters
          ? String(v.parameters.attributionUrl || '') : '',
        // The MDS3 serial (#105), for `mdsState()`.
        mdsNo: v && v.parameters ? Number(v.parameters.mdsNo) || 0 : 0,
        loadedAt: v ? Number(v.loadedAt) || 0 : 0 });
    }
    this.active = out;
    log.debug("Leaving RiskDatasets.activeVersions(). " + out.size + ".");
    return out;
  }

  private isStale(entry: Json, active: Json, at: number): boolean {
    const { log, config } = this.deps;
    log.debug("Entering RiskDatasets.isStale().");
    if (entry.stale === 'fido') {
      // The BLOB says when the next one is due; past it, and the grace, the
      // metadata is out of date and says nothing (#62 P5).
      const due = Number(active.nextUpdateAt || 0);
      log.debug("Leaving RiskDatasets.isStale(). FIDO.");
      return !due || at > due +
        Number(config.value('risk.mdsStaleGraceDays')) * 86400000;
    }
    const limit = this.staleAfterMs(entry);
    log.debug("Leaving RiskDatasets.isStale().");
    return limit > 0 && at - Number(active.publishedAt || 0) > limit;
  }

  // ---------------------------------------------------------------------------
  // WHAT THE DATASETS SAY ABOUT ONE ADDRESS, for a realm.
  //
  // { address, prefix, geo, asn, lists: [{ dataset, category }], datasets:
  //   { id: version }, stale: [id] }. `geo` is the city dataset's answer, or
  // the country dataset's where no fresh city one is active. A stale dataset
  // is named in `stale` and says nothing (rule 4); `datasets` names every
  // version that did answer, which is what an assessment will record beside
  // the values.
  // ---------------------------------------------------------------------------
  /**
   * Returns what the active datasets say about one address, for a realm. A
   * stale dataset is named in `stale` and says nothing.
   *
   * @param address - the address
   * @param realmId - the realm
   * @returns `{ address, prefix, geo, asn, lists, datasets, stale }`
   */
  async lookup(address: string, realmId: string): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.lookup().");
    const realm = String(realmId || '');
    const cacheKey = String(address) + '\u0000' + realm;
    const held = this.lookups.get(cacheKey);
    if (held) {
      this.counter.hit();
      log.debug("Leaving RiskDatasets.lookup(). Cached.");
      return held;
    }
    this.counter.miss();
    const at = now();
    const actives = await this.activeVersions();
    const out: Json = { address: String(address),
                        prefix: riskStore.prefixOf(address), geo: null,
                        asn: null, lists: [], datasets: {}, stale: [],
                        attributions: [] };
    if (riskStore.addressNumber(address) === null) {
      log.debug("Leaving RiskDatasets.lookup(). Not an address.");
      return out;
    }
    const usable = (id: string, inRealm: string): Json => {
      const active = actives.get(inRealm + '\u0000' + id);
      if (!active) {
        return null;
      }
      if (this.isStale(CATALOGUE[id], active, at)) {
        out.stale.push(id);
        return null;
      }
      return active;
    };
    for (const id of ['geo.city', 'geo.country']) {
      const active = usable(id, '');
      if (!active || out.geo) {
        continue;
      }
      const hit = await store.lookupRange('geo', '', id, active.version,
                                          address);
      out.datasets[id] = active.version;
      if (hit) {
        out.geo = Object.assign({ dataset: id }, hit);
      }
    }
    const asn = usable('asn', '');
    if (asn) {
      out.datasets.asn = asn.version;
      const hit = await store.lookupRange('asn', '', 'asn', asn.version,
                                          address);
      out.asn = hit ? Object.assign({ dataset: 'asn' }, hit) : null;
    }
    for (const id of Object.keys(CATALOGUE)) {
      const entry = CATALOGUE[id];
      if (entry.kind !== 'iplist') {
        continue;
      }
      const inRealm = entry.perRealm ? realm : '';
      if (entry.perRealm && !realm) {
        continue;
      }
      const active = usable(id, inRealm);
      if (!active) {
        continue;
      }
      out.datasets[id] = active.version;
      const hit = await store.lookupRange('iplist', inRealm, id,
                                          active.version, address);
      if (hit) {
        out.lists.push({ dataset: id, category: hit.category });
      }
    }
    // WHOSE DATA ANSWERED, with the link each provider's terms require —
    // DB-IP's on every page that displays or uses its results. Every reader
    // of a lookup gets it with the values, so no page can show one without
    // the other.
    const seen = new Set<string>();
    Object.keys(out.datasets).forEach(function (id: string): void {
      const active = actives.get((CATALOGUE[id].perRealm ? realm : '') +
                                 '\u0000' + id);
      const credit = active ? riskTerms.attributionOf(active.provider)
                            : null;
      if (credit && !seen.has(credit.provider)) {
        seen.add(credit.provider);
        out.attributions.push(credit);
      }
    });
    if (this.lookups.size >= MAX_CACHED_LOOKUPS) {
      const oldest = this.lookups.keys().next().value;
      this.lookups.delete(oldest);
      this.counter.evicted(1);
    }
    this.lookups.set(cacheKey, out);
    log.debug("Leaving RiskDatasets.lookup().");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE REGISTRY, for Monitoring → Risk and GET /admin-api/risk: every
  // dataset in the catalogue — for the service and, for a per-realm list,
  // for the realm asked about — with its active version, whether it is
  // fresh, and every version recorded.
  // ---------------------------------------------------------------------------
  /**
   * Returns every dataset in the catalogue with its active version, whether
   * it is fresh, and every version recorded, for Monitoring → Risk and
   * `GET /admin-api/risk`.
   *
   * @param realmId - the realm asked about, for per-realm lists
   * @returns the registry
   */
  async registry(realmId: string): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskDatasets.registry().");
    const self = this;
    const realm = String(realmId || '');
    const actives = await this.activeVersions();
    // A dataset whose active version was removed (#1152) has no entry in
    // `actives` and still remembers the version it replaced, which is what
    // Roll back offers; so `previousVersion` is read off the dataset rows.
    const previousOf = new Map<string, string>();
    (await store.listDatasets()).forEach(function (d: Json): void {
      previousOf.set(d.realm + '\u0000' + d.dataset,
                     String(d.previousVersion || ''));
    });
    const at = now();
    const rows = [];
    const terms = await riskTerms.status();
    const attributions: Json[] = [];
    actives.forEach(function (active: Json): void {
      const credit = riskTerms.attributionOf(active.provider);
      if (credit && !attributions.some(function (c: Json): boolean {
        return c.provider === credit.provider;
      })) {
        attributions.push(credit);
      }
    });
    for (const id of Object.keys(CATALOGUE)) {
      const entry = CATALOGUE[id];
      const inRealm = entry.perRealm ? realm : '';
      const active = actives.get(inRealm + '\u0000' + id) || null;
      const versions = await store.listVersions(inRealm, id);
      rows.push({
        dataset: id, realm: inRealm, kind: entry.kind, title: entry.title,
        what: entry.what, formats: entry.formats, perRealm: !!entry.perRealm,
        staleAfterMs: this.staleAfterMs(entry),
        state: !active ? 'empty'
          : (this.isStale(entry, active, at) ? 'stale' : 'active'),
        activeVersion: active ? active.version : '',
        previousVersion: active ? active.previousVersion
          : previousOf.get(inRealm + '\u0000' + id) || '',
        publishedAt: active ? active.publishedAt : 0,
        rows: active ? active.rowCount : 0,
        provider: active ? active.provider : entry.provider || '',
        attribution: active ? active.attribution : '',
        attributionUrl: active ? active.attributionUrl : '',
        // `refusal` is what the page draws. The code stays on the stored
        // version and its audit row, and leaves the answer here (#1355).
        versions: versions.map(function (v: Json): Json {
          const shown = Object.assign({}, v,
                                      { reloadable: self.reloadable(id, v) });
          delete shown.errorCode;
          return shown;
        })
      });
    }
    log.debug("Leaving RiskDatasets.registry().");
    return { store: store.describe(), datasets: rows,
             formats: Object.keys(FORMATS).map(function (id: string): Json {
               return Object.assign({ format: id }, FORMATS[id]);
             }),
             providers: terms.providers,
             acceptances: terms.acceptances,
             // Every provider whose data an ACTIVE dataset holds, credited
             // as its licence asks: the page draws these under everything
             // it shows, and the API returns them with every view.
             attributions: attributions,
             redistribution: 'iya-sts distributes no third-party dataset. ' +
               'Every dataset here was supplied by this deployment\'s ' +
               'administrator under its provider\'s terms.',
             directory: String(this.deps.config.value(
               'risk.datasetsDirectory') || '') };
  }

  // ===== THE DATASET DIRECTORY ==============================================

  // ---------------------------------------------------------------------------
  // IMPORT WHAT AN OPERATOR PUT IN `risk.datasetsDirectory`. Each `*.json`
  // there is a manifest: { dataset, format, file, realm?, version?,
  // publishedAt?, provider?, licence?, attribution?, sha256? }, with `file`
  // a name in the same directory. A version already recorded is not loaded
  // again (the store refuses the second `begin`), so this is idempotent and
  // safe on every node — though as a cluster job it runs on one.
  // ---------------------------------------------------------------------------
  /**
   * Imports what an operator put in `risk.datasetsDirectory`: each `*.json`
   * there is a manifest naming a file beside it. Idempotent.
   *
   * @returns what was imported
   */
  async importDirectory(): Promise<Json> {
    const { log, config } = this.deps;
    log.debug("Entering RiskDatasets.importDirectory().");
    const dir = String(config.value('risk.datasetsDirectory') || '');
    const out = { imported: 0, duplicates: 0, refused: 0, skipped: 0 };
    let names = [];
    try {
      names = fs.readdirSync(dir).filter(function (name: string): boolean {
        return /\.json$/i.test(name);
      }).sort();
    } catch (e) {
      log.warn(errorCodes.tag('STS-RISK-0008') + 'risk: the dataset ' +
               'directory ' + dir + ' could not be read: ' +
               ((e && e.message) || e));
      log.debug("Leaving RiskDatasets.importDirectory(). Unreadable.");
      throw e;
    }
    for (const name of names) {
      let manifest = null;
      try {
        manifest = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
      } catch (e) {
        log.debug("Caught in RiskDatasets.importDirectory(): " +
                  ((e && e.message) || e));
        // Reported below with the manifest's name, as every bad one is.
        manifest = null;
      }
      const file = manifest && typeof manifest.file === 'string'
        ? path.join(dir, path.basename(manifest.file)) : '';
      if (!manifest || !manifest.dataset || !manifest.format || !file ||
          !fs.existsSync(file)) {
        log.warn(errorCodes.tag('STS-RISK-0008') + 'risk: the manifest ' +
                 name + ' in ' + dir + ' is not JSON naming a dataset, a ' +
                 'format and a file beside it; skipped.');
        out.skipped += 1;
        continue;
      }
      const result = await this.importVersion({
        dataset: manifest.dataset, format: manifest.format,
        realm: manifest.realm || '', path: file,
        version: manifest.version, publishedAt: manifest.publishedAt
          ? Date.parse(manifest.publishedAt) || Number(manifest.publishedAt)
          : 0,
        provider: manifest.provider, licence: manifest.licence,
        attribution: manifest.attribution, sha256: manifest.sha256,
        source: 'directory', sourceUri: file,
        actor: 'the dataset directory' });
      if (result.duplicate) {
        out.duplicates += 1;
      } else if (result.ok) {
        out.imported += 1;
      } else {
        out.refused += 1;
      }
    }
    log.debug("Leaving RiskDatasets.importDirectory().");
    return out;
  }

  // Keeps the active version, superseded ones and ready ones, up to
  // `risk.maxVersionsKept`. Oldest superseded first, so the version
  // rollback returns to is the last superseded one dropped; then oldest
  // ready. Loading, refused and deleted versions are outside the count.
  // The incoming upload is never the one refused.
  private async trimVersions(realm: string, dataset: string): Promise<void> {
    const { log, config, store, now } = this.deps;
    log.debug("Entering RiskDatasets.trimVersions(). " + dataset);
    const cap = Number(config.value('risk.maxVersionsKept'));
    const entry = CATALOGUE[dataset];
    if (!entry || !(cap > 0)) {
      log.debug("Leaving RiskDatasets.trimVersions(). No cap.");
      return;
    }
    const versions = await store.listVersions(String(realm || ''), dataset);
    const held = versions.filter(function (v: Json): boolean {
      return v.state === 'active' || v.state === 'superseded' ||
             v.state === 'ready';
    });
    if (held.length <= cap) {
      log.debug("Leaving RiskDatasets.trimVersions(). Within the cap.");
      return;
    }
    const superseded = held.filter(function (v: Json): boolean {
      return v.state === 'superseded';
    });
    const ready = held.filter(function (v: Json): boolean {
      return v.state === 'ready';
    });
    // listVersions is newest first. Reverse so the oldest goes first.
    const queue = superseded.slice().reverse().concat(ready.slice().reverse());
    let over = held.length - cap;
    const at = now();
    while (over > 0 && queue.length) {
      const v = queue.shift();
      await this.dropRows(RiskDatasets.rowKindOf(entry), String(realm || ''),
                          dataset, v.version);
      await store.markRowsDeleted(String(realm || ''), dataset, v.version,
                                  at);
      over -= 1;
    }
    log.debug("Leaving RiskDatasets.trimVersions().");
  }

  // ===== RETENTION =========================================================

  // Superseded versions past `risk.supersededRetentionDays` lose their rows
  // (their record stays); refused ones lose whatever rows a failure left.
  // Then each dataset is held to `risk.maxVersionsKept`: active, superseded
  // and ready only, oldest superseded first so rollback's previous version
  // is the last of those to go.
  /**
   * Deletes the rows of superseded versions past
   * `risk.supersededRetentionDays`, and whatever rows a refused one left,
   * then holds each dataset to `risk.maxVersionsKept`.
   *
   * @returns what was deleted
   */
  async retainVersions(): Promise<Json> {
    const { log, config, store, now } = this.deps;
    log.debug("Entering RiskDatasets.retainVersions().");
    const keepMs = Number(config.value('risk.supersededRetentionDays')) *
      86400000;
    const at = now();
    const out = { versions: 0, rows: 0 };
    const realmsSeen = new Set<string>(['']);
    const seenDataset = new Set<string>();
    const rows = await store.listDatasets();
    rows.forEach(function (row: Json): void {
      realmsSeen.add(row.realm);
    });
    for (const realm of realmsSeen) {
      const versions = await store.listVersions(realm, '');
      for (const v of versions) {
        seenDataset.add(realm + '\n' + v.dataset);
        const entry = CATALOGUE[v.dataset];
        const due = (v.state === 'superseded' &&
                     at - Number(v.supersededAt || 0) >= keepMs) ||
                    v.state === 'refused';
        if (!entry || !due) {
          continue;
        }
        out.rows += await this.dropRows(RiskDatasets.rowKindOf(entry), realm,
                                        v.dataset, v.version);
        if (v.state === 'superseded') {
          await store.markRowsDeleted(realm, v.dataset, v.version, at);
          out.versions += 1;
        }
      }
    }
    for (const key of seenDataset) {
      const split = key.indexOf('\n');
      await this.trimVersions(key.slice(0, split), key.slice(split + 1));
    }
    log.debug("Leaving RiskDatasets.retainVersions(). " + out.versions +
              " version(s).");
    return out;
  }

  // ===== THE SCHEDULER =====================================================

  // The two jobs, registered in every process when the instance is wired.
  // Both are cluster jobs: the rows are the whole cluster's, so one node
  // imports and one node deletes.
  /**
   * Registers the dataset cluster jobs with the scheduler.
   *
   * @returns true when they were registered, false when there was nothing
   *   to do
   */
  registerJobs(): boolean {
    const { log, scheduler } = this.deps;
    log.debug("Entering RiskDatasets.registerJobs().");
    const s = scheduler();
    if (!s || typeof s.register !== 'function' || s.job(DIRECTORY_JOB)) {
      log.debug("Leaving RiskDatasets.registerJobs(). Nothing to do.");
      return false;
    }
    const self = this;
    s.register({
      id: DIRECTORY_JOB,
      title: 'Risk dataset directory import',
      describe: 'Imports each dataset an operator put in ' +
                'risk.datasetsDirectory, by its manifest, verifying and ' +
                'activating it; a version already recorded is not loaded ' +
                'again.',
      owner: 'risk/risk_datasets.ts',
      kind: 'cluster',
      everySetting: 'risk.datasetsDirectoryScanS', everySettingUnit: 's',
      manual: true,
      off: function (): string {
        return String(self.deps.config.value('risk.datasetsDirectory') || '')
          ? '' : 'risk.datasetsDirectory is empty';
      },
      run: function (): Promise<Json> {
        return self.importDirectory();
      }
    });
    s.register({
      id: MDS_JOB,
      title: 'FIDO metadata download',
      describe: 'Downloads the FIDO MDS3 BLOB from risk.mdsUrl and imports ' +
                'it when its serial is newer than the active one — verified ' +
                'to the FIDO root, its chain\'s revocation checked, under ' +
                'a recorded acceptance of the fido-mds3 terms. Daily ' +
                '(risk.mdsRefreshS), hourly once the active BLOB is past ' +
                'its own nextUpdate.',
      owner: 'risk/risk_datasets.ts',
      kind: 'cluster',
      everyMs: function (): number {
        const due = self.mdsDueAt;
        return due && Date.now() > due ? MDS_OVERDUE_EVERY_MS
          : Number(self.deps.config.value('risk.mdsRefreshS')) * 1000;
      },
      manual: true,
      off: function (): string {
        return String(self.deps.config.value('risk.mdsUrl') || '')
          ? '' : 'risk.mdsUrl is empty';
      },
      run: function (): Promise<Json> {
        return self.refreshMds();
      }
    });
    s.register({
      id: STALLED_JOB,
      title: 'Stalled risk imports',
      describe: 'Marks refused (STS-RISK-0035) every dataset version left ' +
                'loading with no progress for risk.importStallMinutes — ' +
                'an import whose process stopped part-way — and drops ' +
                'whatever rows it had written.',
      owner: 'risk/risk_datasets.ts',
      kind: 'cluster',
      everySetting: 'risk.uploadSweepS', everySettingUnit: 's',
      manual: true,
      run: function (): Promise<Json> {
        return self.abandonStalled();
      }
    });
    s.register({
      id: RETENTION_JOB,
      title: 'Risk retention',
      describe: 'Deletes the rows of dataset versions superseded more than ' +
                'risk.supersededRetentionDays ago and of refused versions, ' +
                'holds each dataset to risk.maxVersionsKept (oldest ' +
                'superseded first, then oldest ready), the failures older ' +
                'than risk.failureRetentionDays, and the assessments and ' +
                'the model\'s history past risk.assessmentRetentionDays ' +
                'and risk.historyRetentionDays.',
      owner: 'risk/risk_datasets.ts',
      kind: 'cluster',
      everyMs: function (): number {
        return RETENTION_EVERY_MS;
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.retainVersions().then(function (versions: Json): Json {
          return require('./risk_failures').purge().then(
            function (failures: number): Json {
              return require('./risk_engine').purge().then(
                function (history: Json): Json {
                  return { versions: versions.versions, rows: versions.rows,
                           failures: failures, history: history };
                });
            });
        }).catch(function (e: Json): never {
          self.deps.log.warn(errorCodes.tag('STS-RISK-0009') + 'risk: the ' +
                             'retention job failed: ' +
                             ((e && e.message) || e));
          throw e;
        });
      }
    });
    log.debug("Leaving RiskDatasets.registerJobs().");
    return true;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). Wiring it listens
// for activations and registers the two jobs.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<RiskDatasets>(
  'risk/risk_datasets',
  () => new RiskDatasets(RiskDatasets.defaultDeps()),
  function (instance: RiskDatasets): void {
    instance.listen();
    instance.registerJobs();
  },
  log);

slot.buildNowUnlessDeferred();

/**
 * The external datasets a risk score reads, imported by version.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  RiskDatasets: RiskDatasets,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: RiskDatasets): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  CATALOGUE: RiskDatasets.CATALOGUE,
  FORMATS: RiskDatasets.FORMATS,
  PROVIDERS: RiskDatasets.PROVIDERS,
  DIRECTORY_JOB: RiskDatasets.DIRECTORY_JOB,
  RETENTION_JOB: RiskDatasets.RETENTION_JOB,
  csvFields: RiskDatasets.csvFields,
  rowOf: RiskDatasets.rowOf,
  forget: slot.forward('forget'),
  importVersion: slot.forward('importVersion'),
  activateVersion: slot.forward('activateVersion'),
  rollback: slot.forward('rollback'),
  deleteVersion: slot.forward('deleteVersion'),
  reloadVersion: slot.forward('reloadVersion'),
  reloadable: slot.forward('reloadable'),
  lookup: slot.forward('lookup'),
  lookupAuthenticator: slot.forward('lookupAuthenticator'),
  lookupAttestationSerials: slot.forward('lookupAttestationSerials'),
  androidStatusSnapshot: slot.forward('androidStatusSnapshot'),
  refreshAndroidStatus: slot.forward('refreshAndroidStatus'),
  androidSerialKey: RiskDatasets.androidSerialKey,
  androidStatusRowsOf: RiskDatasets.androidStatusRowsOf,
  lookupAuthenticatorBy: slot.forward('lookupAuthenticatorBy'),
  describeAuthenticator: slot.forward('describeAuthenticator'),
  mdsState: slot.forward('mdsState'),
  mdsSnapshot: slot.forward('mdsSnapshot'),
  refreshMds: slot.forward('refreshMds'),
  MDS_JOB: RiskDatasets.MDS_JOB,
  STALLED_JOB: RiskDatasets.STALLED_JOB,
  abandonStalled: slot.forward('abandonStalled'),
  precheck: slot.forward('precheck'),
  mdsRowsOf: RiskDatasets.mdsRowsOf,
  registry: slot.forward('registry'),
  importDirectory: slot.forward('importDirectory'),
  retainVersions: slot.forward('retainVersions'),
  registerJobs: slot.forward('registerJobs')
};
