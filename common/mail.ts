// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mail.ts
//
// ===========================================================================
// THE MAIL CHANNEL (#63, 2026-09-22): the one way this service tells a person
// something at an address, and the one outbound connection it makes to a
// mail relay or a provider.
//
// Until this file the service had NO mail channel, and said so in a dozen
// places — a reset link and an activation link were shown to an
// administrator to pass on by hand, and a person could not start recovery
// themselves. This is the send side: one interface, `send()`, a PERSISTED
// OUTBOX, and five transports (`common/mail_transports.ts`, which nothing
// else requires). What is SENT — reset links, verification links, security
// notices — is `common/mail_uses.ts`, which calls this and nothing below it.
//
// A LIBRARY (rule 3): it registers no route. It requires `common/`
// libraries and `cluster/cluster_claims.js`, none of which requires it back;
// the directory reaches it through a SLOT (`setDirectory()`, filled by
// `ldap/ldap_server.js`), for the portal's reason — this module is loaded long
// before the directory, and a require the other way would load the JavaScript
// directory module and its routes out of order (rule 1, rule 3e).
//
// ---------------------------------------------------------------------------
// EIGHT THINGS ARE WORTH KNOWING BEFORE READING FURTHER.
//
// **1. ONE TRANSPORT FOR THE SERVICE, WHICH A REALM MAY OVERRIDE** (rcbj's
// decision on #63). Every `mail.*` setting is an ordinary realm-overridable
// row, read in the ambient realm, so a realm that sets `mail.transport` sends
// through its own and every other realm through the default realm's. A built
// transport is cached per realm by a FINGERPRINT of the settings it was built
// from, so a changed setting rebuilds it on the next send — and a secret is
// read again then.
//
// **2. `default` IS THE MODE'S, AND CAPTURE NEVER REACHES PRODUCT** (rcbj:
// capture unless configured). Development's `default` is the capture
// transport, which keeps the message and its body on Monitoring → Mail and
// sends nothing; a configured `smtp`, `ses`, `acs` or `gmail` sends in
// development too. **Product's `default` is the transport that is
// CONFIGURED, and `off` only when none is** (rcbj, 2026-11-30: "mail is ON
// if configured, by default"; it was `off` whatever was configured until
// then) — `resolveTransport()`, with the rule per transport and the refusal
// of two at once (STS-MAIL-0248) argued above `configuredTransports()`.
// `capture` is refused on write and at start in product (`common/mode.js`,
// `capturesMail()`). Product also refuses to START when a NAMED transport
// cannot be built (`startupProblem()`, STS-MAIL-0002), because a service
// that cannot send the reset link it just promised is worse than one that
// says so at boot; a transport `default` found configured that cannot be
// built is logged (STS-MAIL-0249) and does not stop the start, for the
// reason given above `startupProblem()`.
//
// **3. EVERY MESSAGE IS A ROW, AND THE ROW IS THE RETRY** — back-channel
// logout's arrangement (`oauth-oidc/backchannel_logout.ts`, rule 3aq), and
// for its reason. `mail.outbox`, per realm, persisted and shared exactly
// where this service persists what it mints, sealed at rest under the
// key-encryption key there. A scheduler job, `mail.deliver` (a CLUSTER job,
// #49), sweeps what is due on the leader; the process that queued a message
// attempts it at once, so the job is the safety net and not the delay. Retries
// back off, a final failure is a DEAD LETTER an administrator can retry, and
// nothing is pending for ever. **There is no timer of this module's own**
// (`tests/no_periodic_timers.js`): a retry waits for the sweep.
//
// **4. EXACTLY ONE PROCESS SENDS EACH ATTEMPT.** A claim with a lease on
// (realm, message, generation, attempt), whose claim time is the row's fence
// — back-channel logout's point 4 unchanged. What cannot be excluded is that
// two processes both handed the message to the relay when one died between
// the hand-over and recording it; the Message-ID is the same in both, which
// is what a receiver deduplicates on.
//
// **5. A RECIPIENT IS A DIRECTORY ENTRY, NEVER AN ADDRESS FROM A REQUEST.**
// `send()` takes a USERNAME, and the address is the `mail` attribute of that
// person's entry in the ambient realm; administrators are the realm's Admin
// Write roster. There is no parameter anywhere that takes an address.
//
// **6. A LINK IS BUILT ON THIS SERVICE'S PINNED ORIGIN, NEVER THE REQUEST'S.**
// A caller hands a PATH; `linkBase()` puts `global.publicBaseUrl` (and the
// realm's prefix) in front of it. With that setting empty, development builds
// the listener's configured address and product refuses to mail a link at
// all (STS-MAIL-0015) — `baseUrlOf(req)` reads the Host header, and a Host
// header choosing where a password reset link points is the classic
// poisoned-reset attack.
//
// **7. A CEILING PER RECIPIENT AND PER CATEGORY, AND ONE MESSAGE PER ACT.**
// Counted from the shared outbox, so the ceiling is the cluster's: a storm of
// risk events or an attacker pressing "forgot password" cannot turn this
// service into a mail cannon. A message that asks for an answer is counted by
// itself: password notices do not use up the ceiling of an approval that
// waits (#3322). What goes over a ceiling is audited once a window for a
// person and a ceiling, not once a message. A message that names what it is about (a
// `dedupKey`) is queued once per `mail.dedupWindowS`, however many doors
// reported the same act. A use that must say something at most once in a
// window of its own (#2162's sign-in alerts) names that window
// (`dedupWindowS`), and a message about several things at once names each
// beside its key (`dedupAlso`), so a later message about any one of them
// finds it (`queuedWithin()`). A person may decline the `notification`
// category;
// `security` and `account` cannot be declined (`common/mail_templates.ts`).
//
// **8. THE AUDIT ROW AND THE LOG LINE NAME THE RECIPIENT, NEVER THE BODY.** A
// sent message keeps no body either: only who, which template, when and what
// became of it. A dead letter keeps its body for the retry, a captured one
// because the body is all it is for, and neither leaves this module except
// to the monitor page's detail view of a captured message in development.
//
// **9. A MESSAGE MAY BE ENCRYPTED TO ITS RECIPIENT (#1955 P6)** — PGP/MIME
// (RFC 3156) to the person's OpenPGP key or S/MIME (RFC 8551) to their
// `userSMIMECertificate`, as they chose on the portal
// (`common/openpgp_keys.ts`). WHAT is decided at the queue, here: the
// person's choice, and the realm's `mail.encryptionRequired`, the templates
// that go only encrypted. **A message is never sent in the clear against
// either**: a required message to somebody who chose nothing is refused
// (STS-MAIL-0240), and so is any message whose chosen encryption cannot be
// honoured now (an expired key, a certificate that can no longer receive;
// STS-MAIL-0241). A refusal is what every use already handles — the
// forgot-password form answers the same sentence, an administrator's mailed
// link says it was not sent and the console offers the link instead, a
// security notice is audited as not sent — so no use grows a second path.
// THE ENCRYPTION ITSELF happens at the attempt, in the transport's
// composer (`mail_transports.ts`), because `send()` is synchronous and
// openpgp.js is not; a key that no longer reads then is a dead letter
// (STS-MAIL-0243). **A key or certificate is used only for an address it
// names** (`openpgp_keys.ts` `encryptionFor()`): to the entry's `mail`, one
// that does not name it is a choice that cannot be honoured (STS-MAIL-0241);
// to another address — the notice to a former address, the link to a
// pending one — it is not used, and that message goes unencrypted even
// where `mail.encryptionRequired` names its template, because a message
// encrypted to a key that address does not hold cannot be read there, and
// refusing it would leave an address change impossible to finish. The
// outer Subject is replaced by a neutral one per category (an encrypted
// message's Subject is not encrypted) and the real one travels inside, as a
// protected header. Nothing new is signed: DKIM already signs the outer
// message.
// ===========================================================================

import os = require('os');
import helpers = require('./helpers');
import Classes = require('./domain_classes');
// The one place this service hashes and draws random values (#453).
import stsCrypto = require('./crypto');
// Which application a mailed link opens, and where it is advertised (#472).
// Two LEAVES.
import hostedApplications = require('./hosted_applications');
import listenerMap = require('./listener_map');
// A LEAF (#1590 P1): the first attempt waits for the queueing operation's
// commit.
import writeScope = require('../persistence/write_scope');
import InstanceSlot = require('./instance_slot');
import config = require('./config');
import realms = require('./realms');
import mode = require('./mode');
import errorCodes = require('./error_codes');
import audit = require('./audit');
import cacheRegistry = require('./cache_registry');
import clusterClaims = require('../cluster/cluster_claims');
import MailTemplates = require('./mail_templates');
// #539: the realm's default language. A leaf over the directory slot.
import localePolicy = require('./locale_policy');
// #539: a value given as a message or an instant is put into words in the
// recipient's language (`resolveValues()`). A leaf: it requires nothing here.
import i18n = require('./i18n');
import mailTransports = require('./mail_transports');
// This thread's identity (#364): a request worker is a thread of this
// process, so the pid alone no longer tells two of them apart.
import WorkerChannel = require('./worker_channel');

type Json = any;

// The states a message passes through: `pending` until it is `sent`,
// `captured` (the capture transport's final state) or `dead` (a final
// failure, until an administrator retries it).
const STATES = ['pending', 'sent', 'captured', 'dead'];

// The transports `mail.transport` may name besides `default` and `off`.
const TRANSPORTS = ['capture', 'smtp', 'ses', 'acs', 'gmail'];

// The claim scope an attempt is spent under.
const ATTEMPT_SCOPE = 'mail.attempt';

// The scheduler job (#49).
const DELIVER_JOB = 'mail.deliver';

// STS-MAIL-0248's claim, once for the cluster (`noteAmbiguity()`): its
// scope, and how long a claim lasts if nobody gives it back.
const AMBIGUITY_SCOPE = 'mail.ambiguity';
const CEILING_SCOPE = 'mail.ceiling';
import CommonProperties = require('./properties');
const AMBIGUITY_CLAIM_MS = CommonProperties.AMBIGUITY_CLAIM_MS;

// How long a build problem of a transport `default` found configured is
// believed before `available()` tries the build again (`configuredBuilds()`).
const PROBE_AGAIN_MS = CommonProperties.PROBE_AGAIN_MS;

// The settings a transport is built from — its fingerprint (header point 1).
const TRANSPORT_KEYS = [
  'mail.transport', 'mail.from', 'mail.smtpPreset', 'mail.smtpHost',
  'mail.smtpPort', 'mail.smtpTls', 'mail.smtpCaFile', 'mail.smtpServerName',
  'mail.smtpAuth', 'mail.smtpUser', 'mail.smtpPasswordProvider',
  'mail.smtpPasswordRef', 'mail.smtpPasswordField',
  'mail.smtpClientCertFile', 'mail.smtpClientKeyFile', 'mail.dkimDomain',
  'mail.dkimSelector', 'mail.dkimAlgorithm', 'mail.dkimKeyProvider',
  'mail.dkimKeyRef', 'mail.dkimKeyField', 'mail.dkimNextSelector',
  'mail.dkimNextKeyField', 'mail.dkimSwitchAt', 'mail.sesRegion',
  'mail.sesConfigurationSet', 'mail.acsEndpoint', 'mail.acsAuth',
  'mail.acsConnectionStringProvider', 'mail.acsConnectionStringRef',
  'mail.acsConnectionStringField', 'mail.gmailSender',
  'mail.gmailKeyProvider', 'mail.gmailKeyRef', 'mail.gmailKeyField',
  'mail.timeoutMs'
];

// A BUILT TRANSPORT IS REBUILT AFTER THIS LONG (#2220), so the secrets it
// was built from — the relay password, the DKIM keys, a connection string, a
// service account key — are read again from the operator's secret store: a
// credential rotated there reaches the transport within the hour, without a
// setting changing or a restart. A check at the send, not a timer. A
// constant: an hour is far inside any rotation's overlap, and one read of
// each secret an hour per process is nothing to a secret store.
const REBUILD_AFTER_MS = CommonProperties.REBUILD_AFTER_MS;

// The known relays `mail.smtpPreset` names.
const PRESETS = {
  'google-workspace-relay': function (): Json {
    return { host: 'smtp-relay.gmail.com', port: 587, tls: 'starttls' };
  },
  'aws-ses-smtp': function (region: string): Json {
    return { host: 'email-smtp.' + (region || 'us-east-1') +
                   '.amazonaws.com', port: 587, tls: 'starttls' };
  }
};

interface Message {
  id: string;
  realm: string;
  username: string;
  to: string;
  category: string;
  template: string;
  lang: string;
  dedup: string;
  // #2162: the other things this message is about, digested as `dedup` is.
  dedupAlso?: string[];
  subject: string;
  text: string;
  html: string;
  from: string;
  fromName: string;
  messageId: string;
  via: string;
  actor: string;
  state: string;
  transport: string;
  generation: number;
  attempts: number;
  inFlight: number;
  fenceAt: number;
  holder: string;
  errorCode: string;
  why: string;
  providerId: string;
  queuedAt: number;
  nextAttemptAt: number;
  lastAttemptAt: number;
  finishedAt: number;
  updatedAt: number;
  // #1955 P6 (header point 9): how the message is encrypted to its
  // recipient, decided at the queue; absent or `kind: 'none'` is not.
  encryption?: Json;
}

interface SendRequest {
  // A person in the ambient realm, by username…
  username?: string;
  // …or the realm's Admin Write roster, each member with an address…
  toAdministrators?: boolean;
  // …or a GROUP of this realm by DN (#989), whose own `mail` attribute is
  // the address. The address comes from the directory, never from the
  // request, so the channel's rule holds.
  groupDn?: string;
  template: string;
  values?: Json;
  // name → a PATH on this service (header point 6).
  links?: Json;
  // What the message is about, for suppression (header point 7).
  dedupKey?: string;
  // #2162: the window the key is held for, in seconds, in place of
  // `mail.dedupWindowS`; and further keys the message is about too.
  dedupWindowS?: number;
  dedupAlso?: string[];
  via?: string;
  actor?: string;
}

interface Directory {
  personEntry: (username: string) => Json;
  personByMail: (address: string) => string;
  // A group of this realm by DN, `{ dn, attributes }`, or null (#989).
  groupEntry?: (dn: string) => Json;
  writeMailFlag: (username: string, name: string, value: unknown) => boolean;
  personExists?: (username: string) => boolean;
  // #64: `mail` itself, by an administrator or a completed change.
  // A promise of `{ ok, code }` (#644). A boolean is what a test stub
  // still returns.
  writeAddress?: (username: string, address: string, source: string) =>
    boolean | Promise<boolean | { ok?: boolean; code?: string }>;
}

interface MailDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  mode: typeof mode;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  claims: typeof clusterClaims;
  transports: Json;
  now: () => number;
  // The realm's Admin Write roster: usernames. Lazy, because the roster is
  // the console's (admin-ui/admin_rbac.ts) and this module is below it.
  administrators: () => string[];
  scheduler: () => Json;
  // #1955 P6: the person's mail encryption choice, lazily — a library that
  // requires nothing here, reached at the queue. Optional, so a test's fake
  // built before it encrypts nothing.
  openpgpKeys?: () => Json;
}

// WHICH OF TWO COPIES OF A ROW IS NEWER — back-channel logout's total order:
// (generation, the attempt the row is at, its fence, final over pending, the
// last update). Ties keep the STORED copy.
function rankOf(row: Json): number[] {
  helpers.log.debug("Entering rankOf().");
  const r = row || {};
  const at = Math.max(Number(r.attempts) || 0, Number(r.inFlight) || 0);
  helpers.log.debug("Leaving rankOf().");
  return [Number(r.generation) || 0, at, Number(r.fenceAt) || 0,
          r.state === 'pending' ? 0 : 1, Number(r.updatedAt) || 0];
}

/**
 * Orders two copies of an outbox row by which is newer: generation, attempt,
 * fence, final over pending, then last update.
 *
 * @param a - one copy
 * @param b - the other
 * @returns -1, 0 or 1, as `a` is older, as new, or newer
 */
function compareRows(a: Json, b: Json): number {
  helpers.log.debug("Entering compareRows().");
  const x = rankOf(a);
  const y = rankOf(b);
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) {
      helpers.log.debug("Leaving compareRows().");
      return x[i] < y[i] ? -1 : 1;
    }
  }
  helpers.log.debug("Leaving compareRows(). Equal.");
  return 0;
}

// THE OUTBOX — per realm at its declaration, persisted, tombstoned (a random
// id is never legitimately written again once retention removed it) and
// merged by rank (header points 3 and 4).
const outbox = realms.map({
  persist: 'mail.outbox',
  tombstone: true,
  mergeRow: function (mine: Json, theirs: Json): Json {
    helpers.log.debug("Entering mergeRow().");
    helpers.log.debug("Leaving mergeRow().");
    return compareRows(mine, theirs) > 0 ? mine : theirs;
  }
});

// A REALM'S OWN WORDING of a message, keyed `<template>:<language>` — the
// subject, the text part and the HTML part, checked when saved.
const templates = realms.map({ persist: 'mail.templates' });

// WHAT A PERSON DECLINED, keyed by username: `{ declined: [category], at }`.
// Only an optional category may be in it.
const preferences = realms.map({ persist: 'mail.preferences' });

// Described to `/admin/caches` (rule 3ap) as the durable queue it is.
cacheRegistry.register({
  name: 'mail.outbox',
  title: 'Mail outbox',
  description: 'One row per message this service sends: its recipient, its ' +
    'state, its attempts, when it is next due — and its body while it is ' +
    'pending, dead or captured, never once it is sent. The durable queue ' +
    'the mail.deliver job sweeps.',
  owner: 'common/mail.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a message suppressed as a duplicate of one already queued ' +
    'for the same act in mail.dedupWindowS',
  settings: ['mail.retentionS', 'mail.maxRows', 'mail.deliverS'],
  maxEntries: function (): number {
    return Number(config.value('mail.maxRows'));
  },
  bound: 'Enforced: mail.maxRows per realm, the oldest FINISHED message ' +
    'dropped first; a pending one is never dropped to make room.',
  lifetime: function (): string {
    return 'Until mail.retentionS after it was queued, the oldest finished ' +
      'first past mail.maxRows per realm.';
  },
  entries: function (): unknown[] {
    const keepS = Number(config.value('mail.retentionS'));
    return cacheRegistry.realmMapRows(realms, outbox,
      function (row: Json, key: unknown): object {
        return { key: String(key) + ' (' + String((row && row.state) || '?') +
                      ')',
                 validUntil: Number(row && row.queuedAt) + keepS * 1000,
                 basis: 'time' };
      });
  }
});

// This process's name on a row it is sending, for the console.
const HOLDER = os.hostname() + ':' + WorkerChannel.processTag();

// THE DIRECTORY (header point 5), filled by `ldap/ldap_server.js`.
let directory: Directory | null = null;

// Per realm, what this process did since its last summary line.
const tallies = new Map<string, Json>();
const lastSummaryAt = new Map<string, number>();

// Attempts in flight in this process.
let inFlightHere = 0;

/**
 * The mail channel: the one way this service tells a person something at an
 * address, through a persisted outbox and one of five transports.
 *
 * A recipient is always a directory entry and a link is always built on this
 * service's pinned origin. Each message is a row retried by the `mail.deliver`
 * job, sent by exactly one process per attempt.
 */
class Mail {
  /**
   * The states a message passes through: `pending`, `sent`, `captured` and
   * `dead`.
   */
  static readonly STATES = STATES;
  /**
   * The transports `mail.transport` may name besides `default` and `off`.
   */
  static readonly TRANSPORTS = TRANSPORTS;
  /**
   * The claim scope an attempt is spent under: `mail.attempt`.
   */
  static readonly ATTEMPT_SCOPE = ATTEMPT_SCOPE;
  /**
   * The scheduler job that sweeps the outbox: `mail.deliver`.
   */
  static readonly DELIVER_JOB = DELIVER_JOB;

  // BUILT TRANSPORTS, per realm, by fingerprint — a socket pool is held by
  // one process and shared by none (root CLAUDE.md, "One front process"), so
  // this is this INSTANCE's and NOT a realm store: every process builds its
  // own from the same settings, and an instance built with other transports
  // (a test's) never answers with another's.
  private readonly built = new Map<string, Json>();

  // The last build failure per realm, for the console.
  private readonly buildProblems = new Map<string, Json>();

  // The last ambiguity logged per realm (STS-MAIL-0248), so the line is
  // written when the state CHANGES and not on every send that asks; and the
  // cluster claim this process won for it, given back when the realm stops
  // being ambiguous (`noteAmbiguity()`).
  private readonly ambiguityNoted = new Map<string, string>();
  private readonly ambiguityHandles = new Map<string, Json>();

  // The builds `available()` started to learn whether a transport `default`
  // found configured can be built, per realm and fingerprint, so one is in
  // flight at a time (`configuredBuilds()`).
  private readonly probing = new Set<string>();

  /**
   * Creates the mail channel.
   *
   * @param deps - its dependencies: the logger, config, realms, mode, the
   * error-code table, the audit log, cluster claims, the transports, a clock,
   * the realm's administrators and the scheduler
   */
  constructor(private readonly deps: MailDeps) {
    deps.log.debug("Entering Mail.constructor().");
    deps.log.debug("Leaving Mail.constructor().");
  }

  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the dependencies
   */
  static defaultDeps(): MailDeps {
    helpers.log.debug("Entering Mail.defaultDeps().");
    helpers.log.debug("Leaving Mail.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      realms: realms,
      mode: mode,
      errorCodes: errorCodes,
      audit: audit,
      claims: clusterClaims,
      transports: new mailTransports.MailTransports(
        mailTransports.MailTransports.defaultDeps()),
      now: function (): number {
        return Date.now();
      },
      administrators: function (): string[] {
        const rbac = require('../admin-ui/admin_rbac');
        const roster = rbac.rosterFor('write');
        return ((roster && roster.members) || []).filter(function (m: Json) {
          return m && m.present && m.username;
        }).map(function (m: Json) {
          return String(m.username);
        });
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      openpgpKeys: function (): Json {
        return require('./openpgp_keys');
      }
    };
  }

  private setting(key: string): any {
    const { log, config } = this.deps;
    log.debug("Entering Mail.setting(). " + key);
    log.debug("Leaving Mail.setting().");
    return config.value(key);
  }

  // -------------------------------------------------------------------------
  // WHICH TRANSPORTS ARE CONFIGURED, in the ambient realm (rcbj,
  // 2026-11-30). Product's `default` sends through the one transport whose
  // settings are configured. "Configured" is read off the settings a
  // transport CANNOT WORK WITHOUT and that no other transport reads, each at
  // a value other than its default — a statement an operator made about
  // that transport and nothing else:
  //
  //   smtp   mail.smtpHost set, or mail.smtpPreset other than `custom`
  //          (a preset fills the host; it is the relay's address).
  //   ses    mail.sesConfigurationSet set, or mail.sesRegion set while
  //          mail.smtpPreset is not `aws-ses-smtp` — that preset reads the
  //          region too, and there it names the SMTP interface's host, not
  //          the SES API. Credentials come from the provider chain and are
  //          never a setting, so a region is the only thing to read.
  //   acs    mail.acsEndpoint set, or mail.acsConnectionStringProvider other
  //          than `none` — one of the two the transport is built from.
  //   gmail  mail.gmailKeyProvider other than `none`: the service account
  //          key, without which nothing can be sent. mail.gmailSender is
  //          NOT read: empty, it is the From address, so setting it says
  //          nothing the transport needs.
  //
  // What is NOT read, and why: mail.from, the DKIM rows, the timeouts and
  // every other shared or defaulted row (they say nothing about which
  // transport), and the environment (AWS_REGION is set on every ECS task,
  // and would make every AWS deployment an SES one).
  //
  // TWO OR MORE CONFIGURED IS REFUSED, NOT RANKED: `default` resolves to
  // `off` (STS-MAIL-0248, logged when the state changes, and shown on
  // Monitoring → Mail with the transports and the settings that made each
  // a candidate). A fixed order would choose a provider for the operator's
  // password reset links by a rule they never read — the half-configured one
  // as likely as the intended one — and naming `mail.transport` settles it
  // in one setting. It sends nothing, which is exactly what `default` did in
  // product until this change, so no install that started yesterday sends
  // through a transport nobody chose.
  // -------------------------------------------------------------------------
  /**
   * Lists the transports whose settings are configured in the ambient realm,
   * each with the settings that say so, in the order smtp, ses, acs, gmail.
   *
   * @returns `[{ transport, settings }]`
   */
  configuredTransports(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Mail.configuredTransports().");
    const text = function (key: string): string {
      log.debug("Entering text(). " + key);
      log.debug("Leaving text().");
      return String(self.setting(key) == null ? ''
                                              : self.setting(key)).trim();
    };
    const out: Json[] = [];
    const add = function (transport: string, settings: string[]): void {
      log.debug("Entering add(). " + transport);
      if (settings.length) {
        out.push({ transport: transport, settings: settings });
      }
      log.debug("Leaving add().");
    };
    const preset = text('mail.smtpPreset') || 'custom';
    add('smtp', [text('mail.smtpHost') ? 'mail.smtpHost' : '',
                 preset !== 'custom' ? 'mail.smtpPreset' : '']
      .filter(Boolean));
    add('ses', [text('mail.sesRegion') && preset !== 'aws-ses-smtp'
                  ? 'mail.sesRegion' : '',
                text('mail.sesConfigurationSet')
                  ? 'mail.sesConfigurationSet' : ''].filter(Boolean));
    add('acs', [text('mail.acsEndpoint') ? 'mail.acsEndpoint' : '',
                (text('mail.acsConnectionStringProvider') || 'none') !==
                  'none' ? 'mail.acsConnectionStringProvider' : '']
      .filter(Boolean));
    add('gmail', [(text('mail.gmailKeyProvider') || 'none') !== 'none'
                    ? 'mail.gmailKeyProvider' : ''].filter(Boolean));
    log.debug("Leaving Mail.configuredTransports(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // WHICH TRANSPORT, in the ambient realm (header points 1 and 2), and WHY.
  // `basis` is `named` (mail.transport names one), `development` (`default`
  // captures there), `configured` (`default`, and exactly one transport is
  // configured — `settings` says by what), `none` (`default`, nothing
  // configured: off) or `ambiguous` (`default`, `candidates` configured:
  // off). Monitoring → Mail and `GET /admin-api/mail` draw it.
  // -------------------------------------------------------------------------
  /**
   * Resolves the transport in force in the ambient realm and the reason.
   *
   * @returns `{ transport, setting, basis, settings, candidates }`
   */
  resolveTransport(): Json {
    const { log, mode, realms } = this.deps;
    log.debug("Entering Mail.resolveTransport().");
    const named = String(this.setting('mail.transport') || 'default');
    const out: Json = { transport: named, setting: named, basis: 'named',
                        settings: [], candidates: [] };
    const realmId = realms.currentId();
    if (named !== 'default') {
      // A named transport ends any ambiguity, so naming one and then going
      // back to `default` with the same candidates is said again.
      this.noteAmbiguity(realmId, '', out);
      log.debug("Leaving Mail.resolveTransport(). Named " + named);
      return out;
    }
    if (mode.capturesMail()) {
      out.transport = 'capture';
      out.basis = 'development';
      this.noteAmbiguity(realmId, '', out);
      log.debug("Leaving Mail.resolveTransport(). Development.");
      return out;
    }
    const found = this.configuredTransports();
    if (found.length === 1) {
      out.transport = found[0].transport;
      out.basis = 'configured';
      out.settings = found[0].settings;
    } else {
      out.transport = 'off';
      out.basis = found.length ? 'ambiguous' : 'none';
      out.candidates = found.map(function (one: Json): string {
        return one.transport;
      });
      out.settings = found.reduce(function (all: string[],
                                            one: Json): string[] {
        return all.concat(one.settings);
      }, []);
    }
    this.noteAmbiguity(realmId, out.basis === 'ambiguous'
      ? out.candidates.join(',') : '', out);
    log.debug("Leaving Mail.resolveTransport(). " + out.basis + " " +
              out.transport);
    return out;
  }

  // -------------------------------------------------------------------------
  // STS-MAIL-0248, ONCE FOR THE CLUSTER (#2363's follow-up). Each process
  // asks `resolveTransport()` on every send, so the line is written only
  // when this process sees the realm's state CHANGE; and of the processes
  // and nodes that see the same change, the one that wins a cluster claim
  // on (realm, candidates) writes it — `cluster_claims.js`, a row of the
  // shared claims table where the store is shared and this process's map
  // otherwise, so "once" is per process on a store that cannot share. The
  // claim lasts `AMBIGUITY_CLAIM_MS`; the winner gives it back when it sees
  // the realm stop being ambiguous (a transport named, or settled), so a
  // later return to the same ambiguity is said again. A process that did
  // not win cannot give it back, and if only such a process sees the
  // change, the same ambiguity is said again only once the claim lapses. A
  // claim the store cannot decide is said anyway: a log line written twice
  // is cheaper than one written by nobody. Nothing here is awaited, so a
  // send never waits for the store.
  // -------------------------------------------------------------------------
  /**
   * Records the realm's ambiguity (`''` for none) and logs STS-MAIL-0248 once
   * for the cluster when it starts.
   *
   * @param realmId - the realm
   * @param noted - the candidates, comma-separated, or ''
   * @param resolved - `resolveTransport()`'s answer, for the sentence
   */
  private noteAmbiguity(realmId: string, noted: string,
                        resolved: Json): void {
    const { log, errorCodes, claims } = this.deps;
    log.debug("Entering Mail.noteAmbiguity().");
    if ((this.ambiguityNoted.get(realmId) || '') === noted) {
      log.debug("Leaving Mail.noteAmbiguity(). Unchanged.");
      return;
    }
    this.ambiguityNoted.set(realmId, noted);
    const held = this.ambiguityHandles.get(realmId);
    if (held) {
      this.ambiguityHandles.delete(realmId);
      Promise.resolve(claims.release(held)).catch(function (e: Json) {
        log.debug("Caught in Mail.noteAmbiguity(): " +
                  ((e && e.message) || e));
      });
    }
    if (!noted) {
      log.debug("Leaving Mail.noteAmbiguity(). Not ambiguous.");
      return;
    }
    const self = this;
    const line = errorCodes.tag('STS-MAIL-0248') + 'mail: mail.transport ' +
      'is "default" in the "' + realmId + '" realm and more than one ' +
      'transport is configured (' + resolved.candidates.join(', ') +
      ', by ' + resolved.settings.join(', ') + '), so nothing is sent ' +
      'until mail.transport names one.';
    Promise.resolve(claims.claim({ scope: AMBIGUITY_SCOPE, value: noted,
                                   ttlMs: AMBIGUITY_CLAIM_MS,
                                   realm: realmId }))
      .then(function (answer: Json): void {
        if (answer && answer.ok) {
          if (self.ambiguityNoted.get(realmId) === noted) {
            self.ambiguityHandles.set(realmId, answer.handle);
          } else {
            Promise.resolve(claims.release(answer.handle))
              .catch(function (e: Json) {
                log.debug("Caught in Mail.noteAmbiguity(): " +
                          ((e && e.message) || e));
              });
          }
          log.warn(line);
        } else if (!answer || answer.reason !== 'used') {
          log.warn(line);
        }
      }, function (e: Json): void {
        log.debug("Caught in Mail.noteAmbiguity(): " +
                  ((e && e.message) || e));
        log.warn(line);
      });
    log.debug("Leaving Mail.noteAmbiguity(). Claimed.");
  }

  /**
   * Returns the transport in force in the ambient realm: `mail.transport`
   * when it names one; for `default`, `capture` in development and in product
   * the one transport configured, or `off` (`resolveTransport()`).
   *
   * @returns `capture`, `smtp`, `ses`, `acs`, `gmail` or `off`
   */
  effectiveTransport(): string {
    const { log } = this.deps;
    log.debug("Entering Mail.effectiveTransport().");
    const out = String(this.resolveTransport().transport);
    log.debug("Leaving Mail.effectiveTransport(). " + out);
    return out;
  }

  // Is there a transport to send through, in the ambient realm? A caller
  // offering something that mails (a "forgot password" link) asks this.
  /**
   * Tells whether there is a transport to send through in the ambient realm.
   *
   * @returns true when mail can be sent
   */
  available(): boolean {
    const { log, mode } = this.deps;
    log.debug("Entering Mail.available().");
    const resolved = this.resolveTransport();
    const t = String(resolved.transport);
    let ok = t !== 'off' && !(t === 'capture' && !mode.capturesMail());
    if (ok && resolved.basis === 'configured') {
      ok = this.configuredBuilds();
    }
    log.debug("Leaving Mail.available(). " + ok);
    return ok;
  }

  // -------------------------------------------------------------------------
  // A TRANSPORT `default` FOUND CONFIGURED IS AVAILABLE ONLY WHILE IT BUILDS
  // (#2363's follow-up). Such a transport that cannot be built does not stop
  // the start (STS-MAIL-0249), and every caller offering something that
  // mails asks `available()` — forgot password, address and pseudonym
  // verification, the emailed factor, post-login reminders, the security
  // notices. Answering yes there offered a person a link that then became a
  // dead letter while they were told it was sent. So: a build problem this
  // process recorded for the SAME fingerprint is no; a transport built for
  // it is yes; and with neither — a process that has not tried, a changed
  // setting — the answer is yes (a security notice must not be skipped on a
  // guess; a failed send records the problem) and a build is started, not
  // awaited, so the next question has an answer. A recorded problem older
  // than `PROBE_AGAIN_MS` is tried again the same way, so a secret store
  // that comes back makes the flows reappear without a restart. A check at
  // the call, not a timer. A NAMED transport is unchanged: product refuses
  // to start with one that cannot be built (STS-MAIL-0002).
  // -------------------------------------------------------------------------
  /**
   * Tells whether the transport `default` found configured in the ambient
   * realm can be built, as far as this process knows.
   *
   * @returns false while a build problem is recorded for its settings
   */
  private configuredBuilds(): boolean {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Mail.configuredBuilds().");
    const realmId = realms.currentId();
    const print = this.fingerprint(this.transportConfig());
    const held = this.built.get(realmId);
    if (held && held.print === print) {
      log.debug("Leaving Mail.configuredBuilds(). Built.");
      return true;
    }
    const problem = this.buildProblems.get(realmId);
    const known = !!problem && problem.print === print;
    const clock = typeof this.deps.now === 'function' ? this.deps.now()
                                                      : Date.now();
    const tryAgain = !known || clock - Number(problem.at) >= PROBE_AGAIN_MS;
    const key = realmId + ' ' + print;
    if (tryAgain && !this.probing.has(key)) {
      this.probing.add(key);
      this.transport().then(function (): void {
        log.debug("Mail.configuredBuilds(): built.");
      }, function (e: Json): void {
        log.debug("Caught in Mail.configuredBuilds(): " +
                  ((e && e.message) || e));
      }).then(function (): void {
        self.probing.delete(key);
      });
    }
    log.debug("Leaving Mail.configuredBuilds(). " + (known ? "Not built."
                                                           : "Not known."));
    return !known;
  }

  /**
   * Waits for the builds `available()` started (a test's hook).
   *
   * @returns a promise that settles when none is in flight
   */
  async settleProbes(): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering Mail.settleProbes().");
    for (let i = 0; i < 200 && this.probing.size; i++) {
      await new Promise(function (done) {
        setImmediate(done);
      });
    }
    log.debug("Leaving Mail.settleProbes().");
  }

  // The settings a transport is built from, resolved: presets applied, the
  // From address defaulted.
  /**
   * Resolves the settings a transport is built from, with presets applied and
   * the From address defaulted.
   *
   * @returns the configuration
   */
  transportConfig(): Json {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Mail.transportConfig().");
    const cfg: Json = { setting: String(this.setting('mail.transport')) };
    TRANSPORT_KEYS.forEach(function (key) {
      cfg[key.replace(/^mail\./, '')] = self.setting(key);
    });
    cfg.transport = this.effectiveTransport();
    cfg.from = this.fromAddress();
    const preset = PRESETS[String(cfg.smtpPreset || 'custom')];
    if (preset && !cfg.smtpHost) {
      const p = preset(String(cfg.sesRegion || ''));
      cfg.smtpHost = p.host;
      cfg.smtpPort = p.port;
      cfg.smtpTls = p.tls;
    }
    cfg.realm = realms.currentId();
    log.debug("Leaving Mail.transportConfig().");
    return cfg;
  }

  /**
   * Digests the settings a transport was built from, so a changed setting
   * rebuilds it.
   *
   * @param cfg - the resolved configuration
   * @returns the fingerprint
   */
  dkimSwitchDue(cfg: Json): boolean {
    const { log, now } = this.deps;
    log.debug("Entering Mail.dkimSwitchDue().");
    const at = Date.parse(String(cfg.dkimSwitchAt || ''));
    const clock = typeof now === 'function' ? now() : Date.now();
    log.debug("Leaving Mail.dkimSwitchDue().");
    return !!cfg.dkimNextSelector && isFinite(at) && clock >= at;
  }

  fingerprint(cfg: Json): string {
    const { log } = this.deps;
    log.debug("Entering Mail.fingerprint().");
    const digest = stsCrypto.digest('sha256',
      JSON.stringify(TRANSPORT_KEYS.map(function (key) {
        return cfg[key.replace(/^mail\./, '')];
      }).concat([cfg.transport, cfg.smtpHost, cfg.smtpPort,
                 // #2220: the moment a DKIM selector switch is due is a
                 // change of what the transport signs with.
                 this.dkimSwitchDue(cfg)])),
      'base64url');
    log.debug("Leaving Mail.fingerprint().");
    return digest;
  }

  // -------------------------------------------------------------------------
  // THE TRANSPORT FOR THE AMBIENT REALM, built (and its secrets read) the
  // first time and again whenever its settings change. Rejects with a coded
  // error; the failure is kept for the console.
  // -------------------------------------------------------------------------
  /**
   * Returns the ambient realm's transport, built and its secrets read the first
   * time and again whenever its settings change.
   *
   * @returns a promise of the transport; rejects with a coded error, which is
   * kept for the console
   */
  async transport(): Promise<Json> {
    const { log, realms, mode, transports } = this.deps;
    log.debug("Entering Mail.transport().");
    const cfg = this.transportConfig();
    const realmId = realms.currentId();
    if (cfg.transport === 'capture' && !mode.capturesMail()) {
      log.debug("Leaving Mail.transport(). Capture in product.");
      throw mailTransports.sendError('mail.transport is "capture", which ' +
        'product mode refuses: a captured message puts its body on the ' +
        'console', 'STS-MAIL-0003', false);
    }
    const print = this.fingerprint(cfg);
    const held = this.built.get(realmId);
    const builtAgo = (typeof this.deps.now === 'function' ? this.deps.now()
                                                          : Date.now()) -
                     Number((held && held.builtAt) || 0);
    if (held && held.print === print && builtAgo < REBUILD_AFTER_MS) {
      log.debug("Leaving Mail.transport(). Cached.");
      return held.transport;
    }
    try {
      const made = await transports.build(cfg);
      if (held && held.transport && typeof held.transport.close ===
          'function') {
        held.transport.close();
      }
      this.built.set(realmId, { print: print, transport: made,
                                builtAt: typeof this.deps.now === 'function'
                                  ? this.deps.now() : Date.now() });
      this.buildProblems.delete(realmId);
      log.debug("Leaving Mail.transport(). Built " + made.name + ".");
      return made;
    } catch (e) {
      log.debug("Caught in Mail.transport(): " + ((e && e.message) || e));
      this.buildProblems.set(realmId, {
        at: typeof this.deps.now === 'function' ? this.deps.now()
                                                : Date.now(),
        print: print, why: String((e && e.message) || e) });
      if (!errorCodes.codeOf(e)) {
        errorCodes.mark(e, 'STS-MAIL-0004');
      }
      log.debug("Leaving Mail.transport(). Not built.");
      throw e;
    }
  }

  // The last reason the ambient realm's transport could not be built, or
  // null.
  /**
   * Returns the last reason the ambient realm's transport could not be built.
   *
   * @returns the problem, or null
   */
  buildProblem(): Json {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.buildProblem().");
    log.debug("Leaving Mail.buildProblem().");
    return this.buildProblems.get(realms.currentId()) || null;
  }

  // The From address: the setting, or `no-reply@` the realm's DNS domain.
  /**
   * Returns the From address: `mail.from`, or `no-reply@` the realm's DNS
   * domain.
   *
   * @returns the address
   */
  fromAddress(): string {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.fromAddress().");
    const set = String(this.setting('mail.from') || '').trim();
    const out = set || 'no-reply@' +
      String(realms.domainOf(realms.current()) || 'localhost');
    log.debug("Leaving Mail.fromAddress(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // WHERE A MAILED LINK POINTS (header point 6): `global.publicBaseUrl` and
  // the realm's prefix; in development with that empty, the listener's
  // configured address; in product with it empty, '' — nothing is mailed.
  // -------------------------------------------------------------------------
  /**
   * Returns where a mailed link points: `global.publicBaseUrl` and the realm's
   * prefix; with that empty, the listener's address in development and '' in
   * product, where nothing is mailed.
   *
   * @returns the base URL, or ''
   */
  linkBase(): string {
    const { log, config, realms, mode } = this.deps;
    log.debug("Entering Mail.linkBase().");
    // The base of every application the mapping does not name (#472's `*`;
    // a realm with a listener of its own, #99, maps it there), or
    // `global.publicBaseUrl`. `linkOn()` moves one link to the base of the
    // application its path belongs to.
    const pinned = helpers.pinnedBaseUrl();
    if (pinned) {
      log.debug("Leaving Mail.linkBase(). Pinned.");
      return pinned + realms.currentPrefix();
    }
    if (!mode.mailsLinksFromListenerAddress()) {
      log.debug("Leaving Mail.linkBase(). Product, unpinned.");
      return '';
    }
    const bound = String(config.value('global.host') || '')
      .replace(/^\[|\]$/g, '');
    const host = (!bound || bound === '0.0.0.0' || bound === '::')
      ? 'localhost' : (bound.indexOf(':') >= 0 ? '[' + bound + ']' : bound);
    const base = (config.value('global.https') ? 'https' : 'http') + '://' +
      host + ':' + Number(config.value('global.port')) +
      realms.currentPrefix();
    log.debug("Leaving Mail.linkBase(). The listener's: " + base);
    return base;
  }

  // ONE MAILED LINK ON THE BASE OF THE APPLICATION IT OPENS (#472): an
  // activation or reset link on the portal's advertised listener, a sign-in
  // link on the sign-in service's — whichever of them an administrator moved
  // — and on `base` (`linkBase()`) where that application is advertised on
  // the main port, which is what every link was before.
  /**
   * Returns one mailed link: the path on its application's advertised base,
   * or on `base` where that is the main port.
   *
   * @param base - `linkBase()`'s answer
   * @param path - the link's root-relative path
   * @returns the URL
   */
  linkOn(base: string, path: string): string {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.linkOn().");
    const app = hostedApplications.classify(path);
    const own = app && app !== hostedApplications.EVERYWHERE
      ? listenerMap.advertisedBase(app) : '';
    log.debug("Leaving Mail.linkOn().");
    return own ? own + realms.currentPrefix() + path : base + path;
  }

  // -------------------------------------------------------------------------
  // THE DIRECTORY, through its slot.
  // -------------------------------------------------------------------------
  /**
   * Returns the directory hooks filled through the slot.
   *
   * @returns the hooks, or null
   */
  directory(): Directory | null {
    const { log } = this.deps;
    log.debug("Entering Mail.directory().");
    log.debug("Leaving Mail.directory().");
    return directory;
  }

  // A person as the mail channel sees them: their address, whether it is
  // verified, the language they prefer. `null` when there is no entry.
  /**
   * Describes a person as the mail channel sees them: their address, whether it
   * is verified, their preferred language.
   *
   * @param username - the person
   * @returns the recipient, or null when there is no entry
   */
  recipient(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering Mail.recipient(). " + username);
    const entry = directory && username
      ? directory.personEntry(String(username)) : null;
    if (!entry) {
      log.debug("Leaving Mail.recipient(). No entry.");
      return null;
    }
    const attrs = entry.attributes || {};
    const user = Classes.User.fromEntry(attrs);
    const record = Classes.PersonRecord.fromEntry(attrs);
    const address = (user.email || '').trim();
    const verified = (record.mailVerified || '').trim();
    log.debug("Leaving Mail.recipient().");
    return {
      username: String(username),
      address: address,
      verified: !!address && verified.toLowerCase() === address.toLowerCase(),
      language: user.preferredLanguage || '',
      name: user.displayName || (user.cn || [])[0] || String(username)
    };
  }

  // -------------------------------------------------------------------------
  // PREFERENCES (header point 7): only an optional category may be declined.
  // -------------------------------------------------------------------------
  /**
   * Lists the optional categories a person has declined.
   *
   * @param username - the person
   * @returns the category ids
   */
  /**
   * A group of this realm as a recipient (#989): its DN as the key, its
   * `mail` attribute as the address, its `cn` as the name. Null where the
   * directory offers no group hook or holds no such group; a group with
   * no address has `address: ''`, which `queueOne()` refuses.
   *
   * @param dn - the group's DN
   * @returns the recipient, or null
   */
  groupRecipient(dn: string): Json {
    const { log } = this.deps;
    log.debug("Entering Mail.groupRecipient().");
    const entry = directory && typeof directory.groupEntry === 'function' &&
      dn ? directory.groupEntry(String(dn)) : null;
    if (!entry) {
      log.debug("Leaving Mail.groupRecipient(). None.");
      return null;
    }
    const attrs = entry.attributes || {};
    const group = Classes.Group.fromEntry(attrs);
    const address = String(group.email || '').trim();
    log.debug("Leaving Mail.groupRecipient().");
    return {
      username: String(dn),
      address: address,
      // A group's address is the operator's to set; there is nothing to
      // verify it against, and a notice is sent to it as given.
      verified: !!address,
      language: '',
      name: group.name || String(dn),
      group: true
    };
  }

  declined(username: string): string[] {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.declined(). " + username);
    const held = preferences.realmMap(realms.currentId()).get(
      String(username || ''));
    log.debug("Leaving Mail.declined().");
    return ((held && held.declined) || []).slice();
  }

  // A DELETED PERSON'S CHOICES GO WITH THEM (2026-11-16, rcbj's rule on
  // #1612). The store is keyed by the NAME, so a person made again under it
  // was never sent what the deleted one had declined. The directory's one
  // person delete (`removePersonEntry()`) calls this; one key, as written
  // and lower-cased (a door may have written either). A re-homing keeps it.
  /**
   * Forgets what a deleted person declined.
   *
   * @param username - the deleted person's name
   * @returns true where a row was held
   */
  forgetPerson(username: string): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.forgetPerson().");
    const store = preferences.realmMap(realms.currentId());
    const name = String(username || '');
    let held = false;
    [name, name.toLowerCase()].forEach(function (key: string) {
      if (key && store.has(key)) {
        held = true;
        store.delete(key);
      }
    });
    log.debug("Leaving Mail.forgetPerson(). " + held);
    return held;
  }

  /**
   * Records whether a person declines a category; only an optional one may be
   * declined.
   *
   * @param username - the person
   * @param category - the category's id
   * @param decline - true to decline it, false to receive it again
   * @param actor - who did it
   * @returns `{ ok, declined }`, or a coded refusal
   */
  setDeclined(username: string, category: string, decline: boolean,
              actor?: string): Json {
    const { log, realms, audit, errorCodes, now } = this.deps;
    log.debug("Entering Mail.setDeclined(). " + username + " " + category +
              " " + decline);
    const cat = MailTemplates.category(String(category || ''));
    if (!cat || !cat.optional) {
      log.debug("Leaving Mail.setDeclined(). Not optional.");
      return errorCodes.mark({ ok: false, errors: [(cat ? cat.label +
        ' cannot be declined: ' + (cat.id === 'security'
          ? 'a person is always told what happened to their account.'
          : 'a link is only sent when somebody asked for it.')
        : 'There is no category "' + String(category || '') + '".')] },
        'STS-MAIL-0034');
    }
    const store = preferences.realmMap(realms.currentId());
    const name = String(username || '');
    const held = store.get(name) || { declined: [] };
    const set = (held.declined || []).filter(function (one: string) {
      return one !== cat.id;
    });
    if (decline) {
      set.push(cat.id);
    }
    store.set(name, { declined: set, at: now() });
    audit.audit({ action: 'mail.preferences', actor: actor || name,
      target: name, protocol: 'Mail', channel: 'http',
      summary: name + (decline ? ' declined ' : ' accepted ') + cat.label,
      detail: { category: cat.id, declined: String(!!decline) } });
    log.debug("Leaving Mail.setDeclined().");
    return { ok: true, declined: set,
             message: (decline ? 'You will not be sent ' : 'You will be ' +
                       'sent ') + cat.label.toLowerCase() + '.' };
  }

  // -------------------------------------------------------------------------
  // A REALM'S TEMPLATES
  // -------------------------------------------------------------------------
  // #539: for each language in order, the realm's own wording, then the
  // BUILT-IN TRANSLATION along that language's catalog chain — and before
  // the built-in, the realm's own wording under any tag of that chain, so a
  // realm that wrote `fr` still wins over the built-in French for a person
  // who asked for `fr-CA` (a realm's words in a language always beat ours in
  // it). `zh-tw` reaches `zh-Hant` here and never `zh`, which `languageOrder()`
  // puts after it and which would be Simplified.
  /**
   * Chooses the wording of a message: for each language in order, the realm's
   * own, then the built-in translation in that language; else the built-in
   * English.
   *
   * @param id - the message's id
   * @param languages - the languages to try, best first
   * @returns `{ spec, parts, lang, own }`, or null for an unknown message
   */
  templateFor(id: string, languages: string[]): Json {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.templateFor(). " + id);
    const spec = MailTemplates.builtIn(id);
    if (!spec) {
      log.debug("Leaving Mail.templateFor(). Unknown.");
      return null;
    }
    const own = templates.realmMap(realms.currentId());
    for (let i = 0; i < languages.length; i++) {
      const held = own.get(id + ':' + languages[i]);
      if (held) {
        log.debug("Leaving Mail.templateFor(). The realm's, " + languages[i]);
        return { spec: spec, parts: held, lang: languages[i], own: true };
      }
      const translated = MailTemplates.builtInFor(id, languages[i]);
      if (translated) {
        const chain = MailTemplates.chainFor(languages[i]);
        for (let j = 0; j < chain.length; j++) {
          const tag = chain[j].toLowerCase();
          const ownInChain = own.get(id + ':' + tag);
          if (ownInChain) {
            log.debug("Leaving Mail.templateFor(). The realm's, " + tag);
            return { spec: spec, parts: ownInChain, lang: tag, own: true };
          }
        }
        log.debug("Leaving Mail.templateFor(). Built-in, " +
                  translated.lang);
        return { spec: spec, parts: translated.parts,
                 lang: translated.lang, own: false };
      }
      if (languages[i] === 'en') {
        log.debug("Leaving Mail.templateFor(). Built-in.");
        return { spec: spec, parts: spec, lang: 'en', own: false };
      }
    }
    log.debug("Leaving Mail.templateFor(). Built-in.");
    return { spec: spec, parts: spec, lang: 'en', own: false };
  }

  // Every message, with the languages this realm has its own wording in.
  /**
   * Lists every message, with the languages the realm has its own wording in.
   *
   * @returns one row per message
   */
  listTemplates(): Json[] {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.listTemplates().");
    const own = templates.realmMap(realms.currentId());
    const out = MailTemplates.BUILT_IN.map(function (spec) {
      const langs: string[] = [];
      own.forEach(function (row: Json, key: string) {
        const at = String(key).indexOf(':');
        if (row && String(key).slice(0, at) === spec.id) {
          langs.push(String(key).slice(at + 1));
        }
      });
      // #539: the catalog tags with a built-in translation, beside the
      // languages the realm has its own wording in.
      return { id: spec.id, title: spec.title, category: spec.category,
               values: MailTemplates.COMMON.concat(spec.values),
               links: spec.links, languages: langs.sort(),
               builtInLanguages: MailTemplates.builtInLanguages(spec.id) };
    });
    log.debug("Leaving Mail.listTemplates().");
    return out;
  }

  // One message in one language: the realm's wording if it has one, else
  // the built-in (English).
  /**
   * Shows one message in one language: the realm's wording if it has one, else
   * the built-in.
   *
   * @param id - the message's id
   * @param lang - the language tag
   * @returns the view
   */
  templateView(id: string, lang: string): Json {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.templateView(). " + id + " " + lang);
    const spec = MailTemplates.builtIn(String(id || ''));
    if (!spec) {
      log.debug("Leaving Mail.templateView(). Unknown.");
      return null;
    }
    const tag = String(lang || 'en').toLowerCase();
    const held = templates.realmMap(realms.currentId()).get(spec.id + ':' +
                                                             tag);
    log.debug("Leaving Mail.templateView().");
    return { id: spec.id, title: spec.title, category: spec.category,
             lang: tag, own: !!held,
             values: MailTemplates.COMMON.concat(spec.values),
             links: spec.links,
             subject: held ? held.subject : spec.subject,
             text: held ? held.text : spec.text,
             html: held ? held.html : spec.html };
  }

  /**
   * Saves the realm's own wording of a message in a language, after
   * `MailTemplates.problem()` has checked it.
   *
   * @param id - the message's id
   * @param lang - the language tag
   * @param parts - `{ subject, text, html }`
   * @param actor - who saved it
   * @returns `{ ok, message }`, or a coded refusal
   */
  saveTemplate(id: string, lang: string, parts: Json, actor?: string): Json {
    const { log, realms, audit, errorCodes, now } = this.deps;
    log.debug("Entering Mail.saveTemplate(). " + id + " " + lang);
    const spec = MailTemplates.builtIn(String(id || ''));
    const tag = String(lang || '').trim().toLowerCase();
    if (!spec) {
      log.debug("Leaving Mail.saveTemplate(). Unknown.");
      return errorCodes.mark({ ok: false, errors: ['There is no message "' +
        String(id || '') + '".'] }, 'STS-MAIL-0017');
    }
    if (!/^[a-z]{1,8}(-[a-z0-9]{1,8})*$/.test(tag)) {
      log.debug("Leaving Mail.saveTemplate(). Bad language.");
      return errorCodes.mark({ ok: false, errors: ['"' + String(lang || '') +
        '" is not a BCP 47 language tag.'] }, 'STS-MAIL-0016');
    }
    const problem = MailTemplates.problem(spec, parts);
    if (problem) {
      log.debug("Leaving Mail.saveTemplate(). " + problem);
      return errorCodes.mark({ ok: false, errors: ['The ' + spec.id + ' (' +
        tag + ') template was not saved: ' + problem + '.'] },
        'STS-MAIL-0016');
    }
    templates.realmMap(realms.currentId()).set(spec.id + ':' + tag, {
      subject: String(parts.subject), text: String(parts.text),
      html: String(parts.html), savedAt: now(), savedBy: actor || '' });
    audit.audit({ action: 'mail.template', actor: actor || '',
      target: spec.id + ':' + tag, protocol: 'Mail', channel: 'http',
      summary: 'the ' + spec.id + ' message was reworded in ' + tag });
    log.debug("Leaving Mail.saveTemplate().");
    return { ok: true, message: 'The ' + spec.id + ' message in ' + tag +
             ' is this realm\'s own wording now.' };
  }

  /**
   * Removes the realm's own wording of a message in a language, putting the
   * built-in back.
   *
   * @param id - the message's id
   * @param lang - the language tag
   * @param actor - who did it
   * @returns `{ ok, message }`, or a coded refusal
   */
  resetTemplate(id: string, lang: string, actor?: string): Json {
    const { log, realms, audit, errorCodes } = this.deps;
    log.debug("Entering Mail.resetTemplate(). " + id + " " + lang);
    const spec = MailTemplates.builtIn(String(id || ''));
    const tag = String(lang || '').trim().toLowerCase();
    const store = templates.realmMap(realms.currentId());
    if (!spec || !store.get(spec.id + ':' + tag)) {
      log.debug("Leaving Mail.resetTemplate(). Nothing to reset.");
      return errorCodes.mark({ ok: false, errors: ['This realm has no ' +
        'wording of its own for "' + String(id || '') + '" in "' + tag +
        '".'] }, 'STS-MAIL-0017');
    }
    store.delete(spec.id + ':' + tag);
    audit.audit({ action: 'mail.template', actor: actor || '',
      target: spec.id + ':' + tag, protocol: 'Mail', channel: 'http',
      summary: 'the ' + spec.id + ' message in ' + tag + ' was put back to ' +
               'the built-in wording' });
    log.debug("Leaving Mail.resetTemplate().");
    return { ok: true, message: 'The ' + spec.id + ' message in ' + tag +
             ' is the built-in wording again.' };
  }

  // -------------------------------------------------------------------------
  // A REFUSAL TO QUEUE, audited with its code (and never with a body).
  // -------------------------------------------------------------------------
  private refuse(req: SendRequest, username: string, code: string,
                 why: string): Json {
    const { log, audit, errorCodes } = this.deps;
    log.debug("Entering Mail.refuse(). " + code);
    // error-code: none — the code is the caller's, passed in as `code`
    audit.audit({ action: 'mail.refused', outcome: 'refused',
      errorCode: code, actor: req.actor || '', target: username,
      protocol: 'Mail', channel: 'internal',
      summary: 'a ' + req.template + ' message for ' + (username || '?') +
               ' was not queued: ' + why,
      detail: { template: req.template, via: String(req.via || '') } });
    log.debug("Leaving Mail.refuse().");
    return errorCodes.mark({ username: username, code: code, why: why },
                           code);
  }

  // Over a ceiling. The caller is told of every message; the audit log is told
  // once a window for a person and a ceiling, in the whole service, because
  // what goes over a ceiling comes in numbers.
  private overCeiling(req: SendRequest, username: string, realmId: string,
                      which: string, why: string): Json {
    const { log, claims, errorCodes } = this.deps;
    log.debug("Entering Mail.overCeiling(). " + which);
    const self = this;
    Promise.resolve(claims.claim({ scope: CEILING_SCOPE,
      value: which + ' ' + username, realm: realmId,
      ttlMs: Number(this.setting('mail.rateWindowS')) * 1000 }))
      .catch(function (e: Json): Json {
        log.debug("Caught in Mail.overCeiling(): " + ((e && e.message) || e));
        return { ok: false, reason: 'store' };
      })
      .then(function (answer: Json): void {
        // Where nobody can say whether it was recorded, it is.
        if (answer.ok || answer.reason !== 'used') {
          self.refuse(req, username, 'STS-MAIL-0010', why + '. More that ' +
            'go over it in this window are not recorded');
        }
      });
    log.debug("Leaving Mail.overCeiling().");
    return errorCodes.mark({ username: username, code: 'STS-MAIL-0010',
                             why: why }, 'STS-MAIL-0010');
  }

  // How many messages this person has been queued in the window, in all and
  // in one category (header point 7). A message that asks for an answer is
  // counted with its own kind, and not with the notices.
  private recentCounts(realmId: string, username: string, spec: Json): Json {
    const { log, now } = this.deps;
    log.debug("Entering Mail.recentCounts().");
    const since = now() - Number(this.setting('mail.rateWindowS')) * 1000;
    const out = { all: 0, category: 0 };
    const kindOf = function (row: Json): string {
      const sent = MailTemplates.builtIn(String(row.template || ''));
      return sent && sent.asks ? 'asks:' + sent.id : row.category;
    };
    const kind = kindOf({ template: spec.id, category: spec.category });
    outbox.realmMap(realmId).forEach(function (row: Json) {
      if (row && row.username === username && Number(row.queuedAt) >= since) {
        out.all++;
        if (kindOf(row) === kind) {
          out.category++;
        }
      }
    });
    log.debug("Leaving Mail.recentCounts(). " + out.all + "/" +
              out.category);
    return out;
  }

  private duplicateOf(realmId: string, dedup: string,
                      windowS?: number): Json {
    const { log, now } = this.deps;
    log.debug("Entering Mail.duplicateOf().");
    const windowMs = (windowS !== undefined && windowS !== null &&
                      Number(windowS) >= 0
      ? Number(windowS) : Number(this.setting('mail.dedupWindowS'))) * 1000;
    if (!dedup || windowMs <= 0) {
      log.debug("Leaving Mail.duplicateOf(). Off.");
      return null;
    }
    const since = now() - windowMs;
    let found: Json = null;
    outbox.realmMap(realmId).forEach(function (row: Json) {
      if (!found && row && (row.dedup === dedup ||
                            (Array.isArray(row.dedupAlso) &&
                             row.dedupAlso.indexOf(dedup) >= 0)) &&
          Number(row.queuedAt) >= since) {
        found = row;
      }
    });
    log.debug("Leaving Mail.duplicateOf(). " + (found ? 'found' : 'none'));
    return found;
  }

  // -------------------------------------------------------------------------
  // SEND: queue the message for each recipient and attempt it at once.
  // Answers `{ ok, queued: [view], refused: [{username, code, why}],
  // duplicates: [view] }` — `ok` when at least one was queued or suppressed
  // as a duplicate of one that was. It never throws: a notice is sent from
  // the middle of something else.
  // -------------------------------------------------------------------------
  /**
   * Queues a message for each recipient and attempts it at once.
   *
   * Recipients are a person by username or the realm's Admin Write roster,
   * never an address. Ceilings, declined categories and duplicates are
   * enforced. Never throws.
   *
   * @param req - `username` or `toAdministrators`, `template`, `values`,
   * `links` (paths on this service), `dedupKey`, `via` and `actor`
   * @returns `{ ok, queued, refused, duplicates }`
   */
  send(req: SendRequest): Json {
    const { log, realms, errorCodes } = this.deps;
    const deps = this.deps;
    const self = this;
    log.debug("Entering Mail.send(). " + (req && req.template));
    const out: Json = { ok: false, queued: [], refused: [], duplicates: [] };
    try {
      const spec = MailTemplates.builtIn(String((req && req.template) || ''));
      // THE LAYOUT (#64) IS A TEMPLATE AND NOT A MESSAGE: it wraps every
      // message, and sent on its own it would be an empty frame.
      if (!spec || spec.id === MailTemplates.LAYOUT_ID) {
        out.refused.push(this.refuse(req || ({} as SendRequest), '',
          'STS-MAIL-0017', 'there is no message "' +
          String((req && req.template) || '') + '"'));
        log.debug("Leaving Mail.send(). Unknown template.");
        return out;
      }
      let names: string[] = [];
      let group: Json = null;
      if (req.toAdministrators) {
        names = deps.administrators();
      } else if (req.groupDn) {
        // THE GROUP IS RESOLVED ONCE, HERE (#989), and queued under its DN
        // as the recipient key, so the dedup window, the ceilings and the
        // outbox rows name the group. A group with no entry or no address
        // is refused with the codes a person's missing entry or address
        // takes; the report channel checks the address first and records
        // its own code, so this is the backstop.
        group = this.groupRecipient(String(req.groupDn));
        names = [String(req.groupDn)];
      } else if (req.username) {
        names = [String(req.username)];
      }
      if (!this.available()) {
        names.forEach(function (name) {
          out.refused.push(self.refuse(req, name, 'STS-MAIL-0001',
            'no mail transport is configured in this realm ' +
            '(mail.transport is "' + self.setting('mail.transport') + '")'));
        });
        out.error = 'no mail transport is configured';
        log.debug("Leaving Mail.send(). No transport.");
        return out;
      }
      const base = spec.links.length ? this.linkBase() : '';
      if (spec.links.length && !base && !spec.linkOptional) {
        names.forEach(function (name) {
          out.refused.push(self.refuse(req, name, 'STS-MAIL-0015',
            'a link is mailed only on global.publicBaseUrl, which is empty ' +
            'here, and product mode never builds one from a request'));
        });
        out.error = 'global.publicBaseUrl is not set';
        log.debug("Leaving Mail.send(). No link base.");
        return out;
      }
      names.forEach(function (name) {
        const one = group
          ? self.queueOne(req, spec, name, base, undefined, group)
          : self.queueOne(req, spec, name, base);
        if (one.refused) {
          out.refused.push(one.refused);
        } else if (one.duplicate) {
          out.duplicates.push(one.duplicate);
        } else {
          out.queued.push(one.queued);
        }
      });
      out.ok = out.queued.length + out.duplicates.length > 0;
      if (!out.ok && out.refused.length) {
        out.error = out.refused[0].why;
      }
      // THE ATTEMPT, AFTER THE ANSWER: non-enumerable, so it never reaches a
      // JSON reply, and there for a test (or a caller) that must wait on it.
      Object.defineProperty(out, 'delivered',
                            { value: this.dispatch(out.queued),
                              enumerable: false });
    } catch (e) {
      log.debug("Caught in Mail.send(): " + ((e && e.message) || e));
      log.error(errorCodes.tag('STS-MAIL-0031') + 'mail: a ' +
                String((req && req.template) || '?') + ' message could not ' +
                'be queued in the "' + realms.currentId() + '" realm: ' +
                ((e && e.message) || e));
      out.error = String((e && e.message) || e);
    }
    log.debug("Leaving Mail.send(). " + out.queued.length + " queued, " +
              out.refused.length + " refused, " + out.duplicates.length +
              " suppressed.");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE ONE MESSAGE NOT SENT TO THE ADDRESS ON THE ENTRY: `address-changed`,
  // to the address the entry HAD. That address is the directory's own value
  // as it was a moment ago — handed in by `ldap/ldap_server.js`'s account
  // observer, never by a request — and nothing but that template may use it.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // THE SECOND MESSAGE NOT SENT TO `mail` AS IT IS (#64): the verification
  // link of an address CHANGE, to the new address a person asked for (rcbj's
  // D5). The address is the ENTRY'S — `stsMailVerifyAddress`, written by the
  // person's own signed-in form a moment ago — and never a request's, so the
  // rule that a recipient is a directory entry holds: this is the entry's
  // pending address, as `sendToFormerAddress()` sends to its former one.
  // One template only, `address-verification`.
  // -------------------------------------------------------------------------
  /**
   * Sends the verification link of an address change to the new address held on
   * the entry; only the `address-verification` template.
   *
   * @param req - as for `send()`, with `username`
   * @returns as for `send()`, or a coded refusal
   */
  sendToPendingAddress(req: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Mail.sendToPendingAddress().");
    const out: Json = { ok: false, queued: [], refused: [], duplicates: [] };
    const spec = MailTemplates.builtIn('address-verification');
    if (!req || req.template !== 'address-verification' ||
        !this.available()) {
      out.error = 'no mail transport is configured';
      log.debug("Leaving Mail.sendToPendingAddress(). Not this template, or " +
                "no transport.");
      return out;
    }
    const base = this.linkBase();
    if (!base) {
      out.error = 'global.publicBaseUrl is not set';
      log.debug("Leaving Mail.sendToPendingAddress(). No link base.");
      return out;
    }
    const entry = directory && req.username
      ? directory.personEntry(String(req.username)) : null;
    const pending = entry
      ? Classes.Credential.fromEntry(entry.attributes).mailVerifyAddress || ''
      : '';
    if (!pending) {
      out.error = 'no address change is pending';
      log.debug("Leaving Mail.sendToPendingAddress(). Nothing pending.");
      return out;
    }
    try {
      const one = this.queueOne(req, spec, String(req.username || ''), base,
                                pending);
      if (one.refused) {
        out.refused.push(one.refused);
        out.error = one.refused.why;
      } else if (one.duplicate) {
        out.duplicates.push(one.duplicate);
      } else {
        out.queued.push(one.queued);
      }
      out.ok = out.queued.length + out.duplicates.length > 0;
      Object.defineProperty(out, 'delivered',
                            { value: this.dispatch(out.queued),
                              enumerable: false });
    } catch (e) {
      log.debug("Caught in Mail.sendToPendingAddress(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-MAIL-0031') + 'mail: an address ' +
               'verification could not be queued: ' +
               ((e && e.message) || e));
      out.error = String((e && e.message) || e);
    }
    log.debug("Leaving Mail.sendToPendingAddress().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE THIRD MESSAGE NOT SENT TO `mail` AS IT IS (#644): the link that makes
  // an email-shaped sign-in name live, to `stsPseudonymVerifyAddress`. One
  // template only, `pseudonym-verification`. The address is the entry's
  // pending name, never a request's.
  // -------------------------------------------------------------------------
  /**
   * Sends the sign-in-name link to the pending address on the entry; only the
   * `pseudonym-verification` template.
   *
   * @param req - as for `send()`, with `username`
   * @returns as for `send()`, or a coded refusal
   */
  sendToPseudonymAddress(req: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Mail.sendToPseudonymAddress().");
    const out: Json = { ok: false, queued: [], refused: [], duplicates: [] };
    const spec = MailTemplates.builtIn('pseudonym-verification');
    if (!req || req.template !== 'pseudonym-verification' ||
        !this.available()) {
      out.error = 'no mail transport is configured';
      log.debug("Leaving Mail.sendToPseudonymAddress(). Not this template, " +
                "or no transport.");
      return out;
    }
    const base = this.linkBase();
    if (!base) {
      out.error = 'global.publicBaseUrl is not set';
      log.debug("Leaving Mail.sendToPseudonymAddress(). No link base.");
      return out;
    }
    const entry = directory && req.username
      ? directory.personEntry(String(req.username)) : null;
    const pending = entry
      ? Classes.Credential.fromEntry(entry.attributes)
        .pseudonymVerifyAddress || ''
      : '';
    if (!pending) {
      out.error = 'no sign-in name is pending';
      log.debug("Leaving Mail.sendToPseudonymAddress(). Nothing pending.");
      return out;
    }
    try {
      const one = this.queueOne(req, spec, String(req.username || ''), base,
                                pending);
      if (one.refused) {
        out.refused.push(one.refused);
        out.error = one.refused.why;
      } else if (one.duplicate) {
        out.duplicates.push(one.duplicate);
      } else {
        out.queued.push(one.queued);
      }
      out.ok = out.queued.length + out.duplicates.length > 0;
      Object.defineProperty(out, 'delivered',
                            { value: this.dispatch(out.queued),
                              enumerable: false });
    } catch (e) {
      log.debug("Caught in Mail.sendToPseudonymAddress(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-MAIL-0031') + 'mail: a sign-in name ' +
               'verification could not be queued: ' +
               ((e && e.message) || e));
      out.error = String((e && e.message) || e);
    }
    log.debug("Leaving Mail.sendToPseudonymAddress().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE ONE MESSAGE SENT TO AN ADDRESS NO ENTRY HOLDS (#1395, email-first
  // native registration): the sign-up link, to the address step 1 named.
  // One template only, `registration-signup`, and only a link this service
  // drew. The recipient key — the dedup window's and the ceilings' — is the
  // address's digest, so a person cannot be mail-bombed under several names
  // and no person's name is borrowed. Nothing is encrypted: there is no
  // entry, and so no key, to encrypt to.
  // -------------------------------------------------------------------------
  /**
   * Sends the sign-up link to an address no entry holds; only the
   * `registration-signup` template.
   *
   * @param req - as for `send()`, with `address`
   * @returns as for `send()`
   */
  sendToSignupAddress(req: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Mail.sendToSignupAddress().");
    const out: Json = { ok: false, queued: [], refused: [], duplicates: [] };
    const spec = MailTemplates.builtIn('registration-signup');
    if (!req || req.template !== 'registration-signup' ||
        !this.available()) {
      out.error = 'no mail transport is configured';
      log.debug("Leaving Mail.sendToSignupAddress(). Not this template, or " +
                "no transport.");
      return out;
    }
    const base = this.linkBase();
    if (!base) {
      out.error = 'global.publicBaseUrl is not set';
      log.debug("Leaving Mail.sendToSignupAddress(). No link base.");
      return out;
    }
    const address = String(req.address || '').trim();
    // THE CEILINGS' KEY IS THE MAILBOX, NOT THE SPELLING (round seven):
    // `bomb+1@`, `bomb+2@` … are one mailbox, so they share one bucket. The
    // message still goes to the address as it was typed.
    const key = 'signup:' + stsCrypto.digest('sha256',
      Mail.mailboxKey(address), 'base64url').slice(0, 22);
    try {
      const one = this.queueOne(req, spec, key, base, undefined,
                                { username: key, address: address,
                                  verified: false, language: '',
                                  name: '', group: false });
      if (one.refused) {
        out.refused.push(one.refused);
        out.error = one.refused.why;
      } else if (one.duplicate) {
        out.duplicates.push(one.duplicate);
      } else {
        out.queued.push(one.queued);
      }
      out.ok = out.queued.length + out.duplicates.length > 0;
      Object.defineProperty(out, 'delivered',
                            { value: this.dispatch(out.queued),
                              enumerable: false });
    } catch (e) {
      log.debug("Caught in Mail.sendToSignupAddress(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-MAIL-0031') + 'mail: a sign-up link ' +
               'could not be queued: ' + ((e && e.message) || e));
      out.error = String((e && e.message) || e);
    }
    log.debug("Leaving Mail.sendToSignupAddress().");
    return out;
  }

  /**
   * The mailbox an address names, for a ceiling's or a limit's key:
   * lower-cased, and the local part's `+tag` dropped. Never the address a
   * message is sent to.
   *
   * @param address - the address as typed
   * @returns the key
   */
  static mailboxKey(address: string): string {
    helpers.log.debug("Entering Mail.mailboxKey().");
    const lower = String(address || '').trim().toLowerCase();
    const at = lower.lastIndexOf('@');
    if (at <= 0) {
      helpers.log.debug("Leaving Mail.mailboxKey(). No domain.");
      return lower;
    }
    const local = lower.slice(0, at);
    const plus = local.indexOf('+');
    helpers.log.debug("Leaving Mail.mailboxKey().");
    return (plus > 0 ? local.slice(0, plus) : local) + lower.slice(at);
  }

  // -------------------------------------------------------------------------
  // A SIGN-UP LINK'S BODY GOES WITH THE LINK (#1395, round seven; rcbj's
  // rule that a one-time value is not kept). The sign-up record calls this
  // when its link is spent, dropped or expires: the outbox row loses its
  // body, and a message still waiting is finished dead (STS-MAIL-0252)
  // rather than sent with a link that no longer works. A row being sent
  // now is left; a sent row has no body already.
  // -------------------------------------------------------------------------
  /**
   * Clears the body of one sign-up mail.
   *
   * @param id - the outbox id
   * @param realmId - the realm the message is in
   * @returns whether a body was cleared
   */
  withdrawBody(id: string, realmId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Mail.withdrawBody(). " + id);
    const held = outbox.realmMap(String(realmId || '')).get(String(id || ''));
    if (!held || held.template !== 'registration-signup' ||
        !(held.text || held.html) || held.inFlight) {
      log.debug("Leaving Mail.withdrawBody(). Nothing to clear.");
      return false;
    }
    const row = Object.assign({}, held) as Message;
    row.text = '';
    row.html = '';
    if (row.state === 'pending') {
      this.finish(row, 'dead', 'STS-MAIL-0252', 'withdrawn: the sign-up ' +
        'link it carried is no longer valid');
    } else {
      this.writeRow(row);
    }
    log.debug("Leaving Mail.withdrawBody().");
    return true;
  }

  /**
   * Sends the `address-changed` notice to the address the entry had, handed in
   * by the directory; only that template.
   *
   * @param req - as for `send()`, with `username` and `formerAddress`
   * @returns as for `send()`, or a coded refusal
   */
  sendToFormerAddress(req: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Mail.sendToFormerAddress().");
    const out: Json = { ok: false, queued: [], refused: [], duplicates: [] };
    const spec = MailTemplates.builtIn('address-changed');
    if (!req || req.template !== 'address-changed' || !this.available()) {
      log.debug("Leaving Mail.sendToFormerAddress(). Not this template, or " +
                "no transport.");
      return out;
    }
    try {
      const one = this.queueOne(req, spec, String(req.username || ''), '',
                                String(req.formerAddress || ''));
      if (one.refused) {
        out.refused.push(one.refused);
      } else if (one.duplicate) {
        out.duplicates.push(one.duplicate);
      } else {
        out.queued.push(one.queued);
      }
      out.ok = out.queued.length + out.duplicates.length > 0;
      Object.defineProperty(out, 'delivered',
                            { value: this.dispatch(out.queued),
                              enumerable: false });
    } catch (e) {
      log.debug("Caught in Mail.sendToFormerAddress(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-MAIL-0031') + 'mail: an address-changed ' +
               'notice could not be queued: ' + ((e && e.message) || e));
    }
    log.debug("Leaving Mail.sendToFormerAddress().");
    return out;
  }

  // -------------------------------------------------------------------------
  // VALUES THAT FOLLOW THE RECIPIENT'S LANGUAGE (#539). A caller that knows
  // only what it wants said — "an administrator", an instant — cannot know
  // the language: that is chosen per RECIPIENT, in `queueOne()`, and an
  // administrator alert goes to several people in several. So such a value
  // is handed over unresolved:
  //
  //   { i18n: 'mailValues.<key>', params: {...} }   a message of the
  //       `mailValues` namespace (common/locales/mailValues/), ICU as every
  //       other; only that namespace, so a caller cannot reach a page's words
  //   { date: <ms or ISO> }                         an instant, in UTC with
  //       the zone named (`Translator.date()`)
  //   { list: [ <value>, ... ] }                    each element resolved as
  //       above (a message, an instant, or data) and the whole joined as a
  //       list in that language (`Intl.ListFormat`), for a notice of several
  //       lines (#2163)
  //
  // Anything else is DATA (a name, an address, a username, a refusal's own
  // English reason) and is left exactly as it was. A message's params are
  // data too, put in as strings. A value that cannot be resolved renders
  // empty rather than as `[object Object]`.
  // -------------------------------------------------------------------------
  /**
   * The digest a message's key is held under: the recipient, the template
   * and the key the caller named.
   *
   * @param username - the recipient key
   * @param template - the template's id
   * @param key - the caller's key
   * @returns the digest
   */
  static dedupDigest(username: string, template: string,
                     key: string): string {
    helpers.log.debug("Entering Mail.dedupDigest().");
    helpers.log.debug("Leaving Mail.dedupDigest().");
    return stsCrypto.digest('sha256', username + '\n' + template + '\n' +
                            key, 'base64url').slice(0, 22);
  }

  /**
   * Whether a message to this person from this template, about this key —
   * its own key or one it named beside it — was queued in the ambient
   * realm in the last `windowS` seconds (#2162). The outbox is the record,
   * so the answer is the cluster's.
   *
   * @param username - the person
   * @param template - the template's id
   * @param key - the key
   * @param windowS - the window, in seconds
   * @returns true when one was
   */
  queuedWithin(username: string, template: string, key: string,
               windowS: number): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.queuedWithin(). " + template);
    const found = this.duplicateOf(realms.currentId(),
      Mail.dedupDigest(String(username || ''), template, key), windowS);
    log.debug("Leaving Mail.queuedWithin(). " + !!found);
    return !!found;
  }

  /**
   * Joins the lines of a list in a language (`Intl.ListFormat`, a
   * conjunction), or with semicolons where that language has no list form.
   *
   * @param parts - the lines, already in words
   * @param lang - the language
   * @returns the list as one value
   */
  static listOf(parts: string[], lang: string): string {
    helpers.log.debug("Entering Mail.listOf(). " + parts.length);
    let out = parts.join('; ');
    try {
      out = new Intl.ListFormat(lang, { style: 'long', type: 'conjunction' })
        .format(parts);
    } catch (e) {
      helpers.log.debug("Caught in Mail.listOf(): " +
                        ((e && e.message) || e));
      // A tag Intl does not know: the plain join above stands.
    }
    helpers.log.debug("Leaving Mail.listOf().");
    return out;
  }

  /**
   * Resolves every value given as a message or an instant into words in one
   * language; every other value is left as it was.
   *
   * @param given - the caller's values
   * @param lang - the language the template was chosen in, or a list,
   * best first, ending with it
   * @returns a new object of the values, each message and instant a string
   */
  resolveValues(given: Json, lang: string | string[]): Json {
    const { log } = this.deps;
    const langs = (Array.isArray(lang) ? lang : [lang])
      .map(function (one: unknown): string {
        return String(one || '');
      }).filter(Boolean);
    log.debug("Entering Mail.resolveValues(). " + langs.join(' '));
    const self = this;
    const out: Json = {};
    let t: Json = null;
    const translator = function (): Json {
      log.debug("Entering translator().");
      if (!t) {
        t = i18n.translator(langs.length ? langs : ['en'], 'en');
      }
      log.debug("Leaving translator().");
      return t;
    };
    Object.keys(given || {}).forEach(function (name: string): void {
      const v = given[name];
      if (!v || typeof v !== 'object' || Array.isArray(v)) {
        out[name] = v;
        return;
      }
      try {
        if (typeof v.i18n === 'string' && /^mailValues\.[A-Za-z0-9_.-]+$/
          .test(v.i18n)) {
          const params: Json = {};
          Object.keys(v.params || {}).forEach(function (p: string): void {
            const one = v.params[p];
            params[p] = one == null ? '' : one;
          });
          // `text()` strips anything shaped like a tag from the WHOLE
          // result, parameters included, so a name such as `<b>x</b>` would
          // lose characters. `mailValues` messages carry no markup, so the
          // HTML form — the message as written, each parameter escaped — is
          // taken and its escaping undone: the parameter arrives exactly as
          // given, and the renderer escapes the whole value once.
          out[name] = Mail.unescapeHtml(translator().html(v.i18n, params));
        } else if (Object.prototype.hasOwnProperty.call(v, 'date') &&
                   (typeof v.date === 'number' ||
                    typeof v.date === 'string')) {
          out[name] = translator().date(v.date);
        } else if (Array.isArray(v.list)) {
          // Each element through this same function, one at a time, so a
          // list holds nothing a single value could not.
          const parts: string[] = [];
          v.list.forEach((one: unknown, i: number): void => {
            const said = self.resolveValues({ ['v' + i]: one }, langs);
            const text = String(said['v' + i] == null ? '' : said['v' + i]);
            if (text) {
              parts.push(text);
            }
          });
          out[name] = Mail.listOf(parts, langs[0] || 'en');
        } else {
          out[name] = '';
        }
      } catch (e) {
        log.debug("Caught in Mail.resolveValues(): " +
                  ((e && e.message) || e));
        // A value that cannot be put into words renders empty: the message
        // still goes, and a fragment of JSON in it would be worse.
        out[name] = '';
      }
    });
    log.debug("Leaving Mail.resolveValues().");
    return out;
  }

  // The inverse of `Html.esc()` (and `I18n.esc()`), `&amp;` last so that
  // an escaped `&lt;` in the original is not undone twice.
  /**
   * Undoes HTML escaping of the five characters `Html.esc()` escapes.
   *
   * @param value - escaped text
   * @returns the text as it was before escaping
   */
  static unescapeHtml(value: string): string {
    helpers.log.debug("Entering Mail.unescapeHtml().");
    helpers.log.debug("Leaving Mail.unescapeHtml().");
    return String(value == null ? '' : value)
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&amp;/g, '&');
  }

  // -------------------------------------------------------------------------
  // HOW ONE MESSAGE IS ENCRYPTED (header point 9): the person's choice, held
  // to the realm's requirement for its template, and to what the transport
  // in force can carry.
  // -------------------------------------------------------------------------
  /**
   * Decides how one message is encrypted to its recipient.
   *
   * @param spec - the template
   * @param username - the person; '' for a group or nobody
   * @param address - the address the message goes to; '' for `mail`
   * @param elsewhere - true when that address is not the entry's `mail`
   *   (a former address, a pending recovery address or sign-in name)
   * @returns `{ kind: 'none' | 'openpgp' | 'smime', ... }`, or `{ refused:
   *   true, code, why }`
   */
  encryptionPlan(spec: Json, username: string, address?: string,
                 elsewhere?: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering Mail.encryptionPlan(). " + spec.id);
    const required = [].concat(this.setting('mail.encryptionRequired') || [])
      .map(function (one: unknown): string {
        return String(one || '').trim();
      }).indexOf(String(spec.id)) >= 0;
    let plan: Json = { kind: 'none' };
    if (username && this.deps.openpgpKeys) {
      plan = this.deps.openpgpKeys().encryptionFor(username,
                                                   String(address || '')) ||
        { kind: 'none' };
    }
    // A KEY IS USED ONLY FOR AN ADDRESS IT NAMES (header point 9). To an
    // address that is not the entry's `mail` — the notice to the former
    // address, a verification link to a pending one — a key that does not
    // name it is not used, and the message goes UNENCRYPTED, even where
    // mail.encryptionRequired names the template: encrypting it to that
    // key would hand the address a message it cannot read, and refusing it
    // would make an address change impossible to complete or to be told
    // of. Those templates carry a notice or a one-time link meant for that
    // address alone. To the entry's own `mail`, a key that does not name
    // it is a choice that cannot be honoured, refused like any other
    // (STS-MAIL-0241), never sent in the clear against the choice.
    if (plan.kind === 'unbound') {
      if (elsewhere) {
        log.info('mail: ' + spec.id + ' to ' + username + '\'s ' +
                 'non-primary address is not encrypted: ' +
                 String(plan.why || 'the key does not name it') + '.');
        log.debug("Leaving Mail.encryptionPlan(). Another address.");
        return { kind: 'none', unbound: true };
      }
      plan = { kind: 'unavailable', chosen: plan.chosen, why: plan.why };
    }
    if (plan.kind === 'unavailable') {
      log.debug("Leaving Mail.encryptionPlan(). The choice cannot be kept.");
      return { refused: true, code: 'STS-MAIL-0241',
               why: username + ' chose ' + (plan.chosen === 'smime'
                 ? 'S/MIME' : 'OpenPGP') + ' for their mail and ' +
                 String(plan.why || 'it cannot be used now') + ', so the ' +
                 'message is not sent in the clear' };
    }
    if (plan.kind === 'none' && required) {
      log.debug("Leaving Mail.encryptionPlan(). Required, and no key.");
      return { refused: true, code: 'STS-MAIL-0240',
               why: 'mail.encryptionRequired names ' + spec.id + ', and ' +
                 (username ? username + ' has chosen no mail encryption'
                           : 'a group has no key') };
    }
    if (plan.kind !== 'none' && this.effectiveTransport() === 'acs') {
      log.debug("Leaving Mail.encryptionPlan(). The transport cannot.");
      return { refused: true, code: 'STS-MAIL-0242',
               why: 'the acs transport sends structured content and cannot ' +
                 'carry an encrypted MIME message' };
    }
    log.debug("Leaving Mail.encryptionPlan(). " + plan.kind);
    return plan;
  }

  // One recipient: every check, then the row. `former` overrides the
  // address on the entry: a former address, a pending recovery address,
  // or a pending sign-in name (#644).
  private queueOne(req: SendRequest, spec: Json, username: string,
                   base: string, former?: string, group?: Json): Json {
    const { log, realms, audit, now } = this.deps;
    log.debug("Entering Mail.queueOne(). " + username);
    const realmId = realms.currentId();
    // A group recipient (#989) arrives resolved; `username` is its DN.
    const found = group || this.recipient(username);
    const who = found && former
      ? Object.assign({}, found, { address: former }) : found;
    if (!who) {
      log.debug("Leaving Mail.queueOne(). No entry.");
      return { refused: this.refuse(req, username, 'STS-MAIL-0012',
        'there is no entry for "' + username + '" in this realm') };
    }
    if (!who.address) {
      log.debug("Leaving Mail.queueOne(). No address.");
      return { refused: this.refuse(req, username, 'STS-MAIL-0011',
        username + '\'s entry has no mail attribute') };
    }
    const bad = mailTransports.addressProblem(who.address);
    if (bad) {
      log.debug("Leaving Mail.queueOne(). Bad address.");
      return { refused: this.refuse(req, username, 'STS-MAIL-0023',
        username + '\'s mail attribute ' + bad) };
    }
    const fromBad = mailTransports.addressProblem(this.fromAddress());
    if (fromBad) {
      log.debug("Leaving Mail.queueOne(). Bad From.");
      return { refused: this.refuse(req, username, 'STS-MAIL-0023',
        'the From address (mail.from) ' + fromBad) };
    }
    const cat = MailTemplates.category(spec.category);
    if (cat && cat.optional &&
        this.declined(username).indexOf(cat.id) >= 0) {
      log.debug("Leaving Mail.queueOne(). Declined.");
      return { refused: this.refuse(req, username, 'STS-MAIL-0013',
        username + ' declined ' + cat.label.toLowerCase()) };
    }
    // ENCRYPTION (header point 9), decided here, before the dedup window and
    // the ceilings count the message.
    const elsewhere = !!(found && former && String(former).trim()
      .toLowerCase() !== String(found.address || '').trim().toLowerCase());
    const encryption = this.encryptionPlan(spec, group ? '' : username,
                                           String(who.address || ''),
                                           elsewhere);
    if (encryption.refused) {
      log.debug("Leaving Mail.queueOne(). Encryption.");
      return { refused: this.refuse(req, username, encryption.code,
                                    encryption.why) };
    }
    const dedup = req.dedupKey
      ? Mail.dedupDigest(username, spec.id, String(req.dedupKey)) : '';
    const dedupAlso = (Array.isArray(req.dedupAlso) ? req.dedupAlso : [])
      .map(function (key: unknown): string {
        return Mail.dedupDigest(username, spec.id, String(key));
      });
    const duplicate = this.duplicateOf(realmId, dedup, req.dedupWindowS);
    if (duplicate) {
      log.debug("Leaving Mail.queueOne(). A duplicate.");
      return { duplicate: this.view(duplicate) };
    }
    // THE OUTBOX'S CAP HOLDS FOR PENDING MESSAGES TOO (#2220). The sweep
    // keeps a realm's outbox to `mail.maxRows` by removing the oldest
    // FINISHED rows, and never a pending one, so a relay that accepted
    // nothing let pending rows grow past the cap without bound. A message
    // that would take the realm's PENDING rows to the cap is now refused
    // here (STS-MAIL-0244), before anything is written, so the caller is
    // told — the same way as a recipient over their ceiling — and nothing
    // already queued is dropped. Counted only when the outbox holds the cap
    // in rows at all, so the ordinary send costs one size comparison.
    const full = this.pendingAtCap(realmId);
    if (full) {
      log.debug("Leaving Mail.queueOne(). The outbox is full.");
      return { refused: this.refuse(req, username, 'STS-MAIL-0244',
        'the outbox already holds ' + full + ' unsent message(s) in this ' +
        'realm, its cap (mail.maxRows); a message is refused until some ' +
        'are sent or dead-lettered') };
    }
    const counts = this.recentCounts(realmId, username, spec);
    const perAll = Number(this.setting('mail.ratePerRecipient'));
    const perCat = Number(this.setting('mail.ratePerCategory'));
    if (counts.all >= perAll || counts.category >= perCat) {
      log.debug("Leaving Mail.queueOne(). Over the ceiling.");
      return { refused: this.overCeiling(req, username, realmId,
        counts.all >= perAll ? 'all' : spec.asks ? spec.id : spec.category,
        username + ' has been sent ' + (counts.all >= perAll
          ? counts.all + ' message(s)' : counts.category + ' ' +
            spec.category + ' message(s)') + ' in the last ' +
        this.setting('mail.rateWindowS') + ' seconds, the ceiling ' +
        '(mail.ratePerRecipient, mail.ratePerCategory)') };
    }
    // The recipient's own language, then the realm's locale policy (#539),
    // which replaced `mail.defaultLanguage`: one default for pages and mail.
    // The policy for the RECIPIENT (#1238): their groups may name a locale
    // profile; a group recipient (#989) is nobody's. A mail is not sent for
    // an application, so none is named.
    const languages = MailTemplates.languageOrder(who.language,
      String(localePolicy.defaultLocaleFor('', group ? '' : username) ||
             'en'));
    const chosen = this.templateFor(spec.id, languages);
    // #539: a value a caller gave as a message (`{ i18n }`) or an instant
    // (`{ date }`) becomes words HERE, in the language the template was
    // chosen in, and only then reaches the renderer — which escapes it as
    // it escapes every other value. What the outbox row keeps is the
    // rendered message, so the console shows what was sent.
    // The recipient's own first preference leads when it is a form of the
    // chosen language — `fr-CA` for a message chosen in `fr` — so a value
    // reads that region's overlay and its date is written the way that
    // region writes one; otherwise the chosen language alone.
    const top = String(languages[0] || '');
    const valueLangs = top && chosen.lang &&
      top.split('-')[0].toLowerCase() ===
        String(chosen.lang).split('-')[0].toLowerCase()
      ? [top, chosen.lang] : [chosen.lang];
    const values: Json = this.resolveValues(req.values || {}, valueLangs);
    values.realm = String((realms.current() && realms.current().name) ||
                          realmId);
    values.service = values.service ||
      String(realms.domainOf(realms.current()) || 'this service');
    const links = req.links || {};
    const self = this;
    spec.links.forEach(function (name: string) {
      const path = String(links[name] || '');
      // A PATH, and nothing that could make it another origin.
      values[name] = /^\/(?!\/)/.test(path) && !/[\s\\]/.test(path)
        ? self.linkOn(base, path) : '';
    });
    // #64: EVERY MESSAGE IS WRAPPED IN THE REALM'S LAYOUT, in the language
    // the message itself was chosen in where the realm has one, the
    // built-in otherwise. `reason` is the category, which is what decides
    // whether the person could have declined it.
    const cat2 = MailTemplates.category(spec.category);
    const layout = this.templateFor(MailTemplates.LAYOUT_ID,
                                    [chosen.lang].concat(languages));
    const body = MailTemplates.render(chosen.parts, values);
    // #539: the reason in the language the LAYOUT went out in, so the
    // sentence that carries it is in one language.
    const rendered = layout
      ? MailTemplates.wrap(layout.parts, body, Object.assign({}, values, {
          reason: cat2 ? MailTemplates.reasonFor(cat2.id, layout.lang)
            : 'a message from this service'
        }))
      : body;
    const at = now();
    const id = stsCrypto.randomBytes(16).toString('base64url');
    const domain = this.fromAddress().split('@').pop();
    const row: Message = {
      id: id, realm: realmId, username: username, to: who.address,
      category: spec.category, template: spec.id, lang: chosen.lang,
      dedup: dedup,
      ...(dedupAlso.length ? { dedupAlso: dedupAlso } : {}),
      subject: rendered.subject, text: rendered.text,
      html: MailTemplates.htmlDocument(rendered.html, chosen.lang),
      from: this.fromAddress(),
      fromName: String(this.setting('mail.fromName') || ''),
      messageId: '<' + id + '@' + domain + '>',
      via: String(req.via || ''), actor: String(req.actor || ''),
      state: 'pending', transport: this.effectiveTransport(),
      generation: 1, attempts: 0, inFlight: 0, fenceAt: 0, holder: '',
      errorCode: '', why: '', providerId: '', queuedAt: at,
      nextAttemptAt: at, lastAttemptAt: 0, finishedAt: 0, updatedAt: at
    };
    if (encryption.kind !== 'none') {
      row.encryption = Object.assign({}, encryption, {
        // THE NEUTRAL SUBJECT (header point 9), in the language the message
        // went out in.
        outerSubject: MailTemplates.encryptedSubjectFor(spec.category,
          chosen.lang, values) });
    }
    this.writeRow(row);
    audit.audit({ action: 'mail.queued', actor: row.actor,
      target: username, protocol: 'Mail', channel: 'internal',
      summary: 'a ' + spec.id + ' message (' + spec.category + ') was ' +
               'queued for ' + username,
      detail: { message: id, template: spec.id, category: spec.category,
                to: who.address, via: row.via, transport: row.transport,
                encryption: encryption.kind } });
    log.debug("Leaving Mail.queueOne(). Queued " + id + ".");
    return { queued: this.view(row) };
  }

  // A row as the store holds it now.
  private liveRow(realmId: string, id: string): Message | null {
    const { log } = this.deps;
    log.debug("Entering Mail.liveRow().");
    const held = outbox.realmMap(realmId).get(id);
    log.debug("Leaving Mail.liveRow(). " + (held ? 'held' : 'gone'));
    return held ? Object.assign({}, held) : null;
  }

  // Write a row unless a newer copy stands; answers the copy that stands.
  private writeRow(row: Message): Message {
    const { log, now } = this.deps;
    log.debug("Entering Mail.writeRow(). " + row.id + " " + row.state);
    const store = outbox.realmMap(row.realm);
    const held = store.get(row.id);
    row.updatedAt = Math.max(now(), (held && Number(held.updatedAt) + 1) || 0);
    if (held && compareRows(row, held) < 0) {
      log.debug("Leaving Mail.writeRow(). A newer copy stands.");
      return Object.assign({}, held);
    }
    store.set(row.id, Object.assign({}, row));
    log.debug("Leaving Mail.writeRow().");
    return row;
  }

  private tally(realmId: string, what: string, code?: string): void {
    const { log } = this.deps;
    log.debug("Entering Mail.tally(). " + what);
    let t = tallies.get(realmId);
    if (!t) {
      t = { sent: 0, captured: 0, retried: 0, takenOver: 0, deferred: 0,
            dead: 0, byCode: {} };
      tallies.set(realmId, t);
    }
    t[what] = (t[what] || 0) + 1;
    if (code) {
      t.byCode[code] = (t.byCode[code] || 0) + 1;
    }
    log.debug("Leaving Mail.tally().");
  }

  // -------------------------------------------------------------------------
  // A MESSAGE REACHES ITS FINAL STATE: one audit row, and a SENT message
  // loses its body (header point 8).
  // -------------------------------------------------------------------------
  private finish(row: Message, state: string, code: string,
                 why: string): Message {
    const { log, audit, now } = this.deps;
    log.debug("Entering Mail.finish(). " + row.id + " -> " + state);
    row.state = state;
    row.errorCode = code || '';
    row.why = why || '';
    row.finishedAt = now();
    row.inFlight = 0;
    row.nextAttemptAt = 0;
    // A SIGN-UP LINK IS NOT KEPT IN A DEAD LETTER either (#1395, round
    // seven): the person asks again, and nobody who reads the outbox can
    // finish their registration with it.
    if (state === 'sent' ||
        (state === 'dead' && row.template === 'registration-signup')) {
      row.text = '';
      row.html = '';
    }
    const written = this.writeRow(row);
    if (written.state !== state || written.updatedAt !== row.updatedAt) {
      log.debug("Leaving Mail.finish(). A newer copy stood.");
      return written;
    }
    this.tally(row.realm, state === 'dead' ? 'dead' : state, code);
    audit.audit({
      action: state === 'dead' ? 'mail.dead' : 'mail.sent',
      outcome: state === 'dead' ? 'error' : 'success',
      errorCode: state === 'dead' ? code : '',
      summarised: true,
      actor: row.actor, target: row.username, protocol: 'Mail',
      channel: 'internal',
      summary: state === 'dead'
        ? 'a ' + row.template + ' message for ' + row.username + ' was not ' +
          'delivered and is a dead letter: ' + why
        : 'a ' + row.template + ' message for ' + row.username + ' was ' +
          (state === 'captured' ? 'captured (development: not sent)'
                                : 'accepted by the ' + row.transport +
                                  ' transport'),
      detail: { message: row.id, template: row.template,
                category: row.category, to: row.to,
                transport: row.transport, attempts: String(row.attempts),
                generation: String(row.generation), state: state,
                providerId: row.providerId || '' }
    });
    log.debug("Leaving Mail.finish().");
    return written;
  }

  // How many messages are pending in a realm when that is at least
  // `mail.maxRows`, and 0 otherwise. The rows are counted only when the
  // realm's outbox holds that many rows in all, so this is one comparison
  // until the outbox is full.
  private pendingAtCap(realmId: string): number {
    const { log } = this.deps;
    log.debug("Entering Mail.pendingAtCap().");
    const cap = Math.max(1, Number(this.setting('mail.maxRows')));
    const store = outbox.realmMap(realmId);
    if (store.size < cap) {
      log.debug("Leaving Mail.pendingAtCap(). Room.");
      return 0;
    }
    let pending = 0;
    store.forEach(function (row: Json) {
      if (row && row.state === 'pending') {
        pending++;
      }
    });
    log.debug("Leaving Mail.pendingAtCap(). " + pending + " pending.");
    return pending >= cap ? pending : 0;
  }

  /**
   * Returns how long an attempt's claim lasts: `mail.leaseMs`, at least the
   * send timeout plus two seconds.
   *
   * @returns the lease, in milliseconds
   */
  leaseMs(): number {
    const { log } = this.deps;
    log.debug("Entering Mail.leaseMs().");
    const lease = Math.max(Number(this.setting('mail.leaseMs')),
                           Number(this.setting('mail.timeoutMs')) + 2000);
    log.debug("Leaving Mail.leaseMs(). " + lease);
    return lease;
  }

  // -------------------------------------------------------------------------
  // ONE ATTEMPT of one message, claimed (header point 4). Resolves `sent`,
  // `captured`, `retry`, `dead`, or a reason nothing was done (`not-due`,
  // `claimed-elsewhere`, `deferred`, `gone`). Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Makes one claimed attempt of one message. Never rejects.
   *
   * @param realmId - the realm
   * @param id - the message's id
   * @returns a promise of `sent`, `captured`, `retry`, `dead`, or why nothing
   * was done (`not-due`, `claimed-elsewhere`, `deferred`, `gone`)
   */
  async attempt(realmId: string, id: string): Promise<string> {
    const { log, claims, realms, errorCodes, now } = this.deps;
    const self = this;
    log.debug("Entering Mail.attempt(). " + id);
    const before = this.liveRow(realmId, id);
    if (!before || before.state !== 'pending') {
      log.debug("Leaving Mail.attempt(). Not pending.");
      return 'gone';
    }
    if (Number(before.nextAttemptAt) > now()) {
      log.debug("Leaving Mail.attempt(). Not due.");
      return 'not-due';
    }
    const n = Number(before.inFlight) || (Number(before.attempts) + 1);
    const lease = this.leaseMs();
    const answer: Json = await claims.claim({
      scope: ATTEMPT_SCOPE,
      value: id + ':' + before.generation + ':' + n,
      ttlMs: lease,
      realm: realmId
    });
    if (!answer.ok) {
      if (answer.reason === 'store') {
        this.tally(realmId, 'deferred', 'STS-MAIL-0020');
      }
      log.debug("Leaving Mail.attempt(). Not claimed (" + answer.reason +
                ").");
      return answer.reason === 'store' ? 'deferred' : 'claimed-elsewhere';
    }
    let row = this.liveRow(realmId, id);
    if (!row || row.state !== 'pending' ||
        row.generation !== before.generation) {
      log.debug("Leaving Mail.attempt(). It changed under the claim.");
      return 'gone';
    }
    if (Number(row.inFlight) === n && Number(row.fenceAt) > 0) {
      this.tally(realmId, 'takenOver');
      log.debug("Mail.attempt(): taking over attempt " + n + " of " + id +
                " from " + (row.holder || 'an unnamed holder') + ".");
    }
    const startedAt = now();
    const claimedFence = Number(answer.claimedAt) || startedAt;
    row.inFlight = n;
    row.fenceAt = claimedFence;
    row.holder = HOLDER;
    row.lastAttemptAt = startedAt;
    row.nextAttemptAt = startedAt + lease;
    row = this.writeRow(row);
    if (row.fenceAt !== claimedFence || row.inFlight !== n) {
      log.debug("Leaving Mail.attempt(). Fenced out before sending.");
      return 'claimed-elsewhere';
    }
    const fence = row.fenceAt;
    // THE TRANSPORT IN THE MESSAGE'S OWN REALM, and the send.
    let failure: Json = null;
    let result: Json = null;
    let transportName = row.transport;
    const open = writeScope.insideUnit('a mail message');
    try {
      if (open) {
        // error-code: none — insideUnit() logged STS-STORE-0212
        throw new Error('the message was not sent: ' + open);
      }
      result = await realms.run(realms.get(realmId) || realms.DEFAULT_REALM,
        async function (): Promise<Json> {
          const transport = await self.transport();
          transportName = transport.name;
          return transport.send({
            from: row.from, fromName: row.fromName, to: row.to,
            subject: row.subject, text: row.text, html: row.html,
            messageId: row.messageId, date: new Date(row.queuedAt),
            lang: row.lang,
            // #1955 P6 (header point 9): encrypted by the composer. The
            // S/MIME content encryption (#2124) is the realm's setting AT
            // THE ATTEMPT, not at the queue, so an operator who returns to
            // CBC for a recipient who cannot read GCM changes the retries
            // of a message already queued too.
            encryption: row.encryption && row.encryption.kind !== 'none'
              ? (row.encryption.kind === 'smime'
                ? Object.assign({}, row.encryption, {
                  contentEncryption: String(
                    self.setting('mail.smimeContentEncryption') || '') })
                : row.encryption)
              : undefined });
        });
    } catch (e) {
      log.debug("Caught in Mail.attempt(): " + ((e && e.message) || e));
      failure = e;
    }
    const current = this.liveRow(realmId, id);
    if (!current || current.fenceAt !== fence ||
        current.generation !== row.generation) {
      log.debug("Leaving Mail.attempt(). Fenced out after sending.");
      return 'claimed-elsewhere';
    }
    current.attempts = n;
    current.inFlight = 0;
    current.transport = transportName;
    if (!failure) {
      current.providerId = String((result && result.providerId) || '');
      const final = transportName === 'capture' ? 'captured' : 'sent';
      this.finish(current, final, '', '');
      log.debug("Leaving Mail.attempt(). " + final);
      return final;
    }
    const code = errorCodes.codeOf(failure) || 'STS-MAIL-0009';
    // A TRANSPORT THAT COULD NOT BE BUILT is worth another attempt: the
    // commonest reason is a setting an operator is correcting.
    const retry = failure.retry !== undefined ? !!failure.retry
      : code === 'STS-MAIL-0004' || code === 'STS-MAIL-0006';
    const worth = retry || code === 'STS-MAIL-0004' ||
                  code === 'STS-MAIL-0006' || code === 'STS-MAIL-0007';
    const attempts = Math.max(1, Number(this.setting('mail.attempts')));
    const why = String((failure && failure.message) || failure);
    if (!worth || n >= attempts) {
      this.finish(current, 'dead', code,
                  why + (n > 1 ? ' (after ' + n + ' attempts)' : ''));
      log.debug("Leaving Mail.attempt(). Dead.");
      return 'dead';
    }
    const backoff = Math.max(1, Number(this.setting('mail.backoffS'))) *
      1000 * Math.pow(2, n - 1);
    current.errorCode = code;
    current.why = why + ' (attempt ' + n + '; trying again)';
    current.nextAttemptAt = now() + backoff;
    this.writeRow(current);
    this.tally(realmId, 'retried', code);
    log.debug("Leaving Mail.attempt(). Retry in " + backoff + "ms.");
    return 'retry';
  }

  // Attempt what was just queued. Returns a promise for a test to wait on;
  // every caller in the service ignores it. Never rejects.
  /**
   * Attempts messages just queued. Never rejects.
   *
   * @param rows - the queued rows
   * @returns a promise for a test to wait on
   */
  // THE FIRST ATTEMPT IS BOUNDED BY `mail.concurrency` TOO (#2220). Until
  // #2220 every message queued was attempted at once, so a send to a group
  // of a thousand opened a thousand SMTP connections while the sweep held
  // itself to four. The attempts made here now share the sweep's count of
  // attempts in flight in this process (`inFlightHere`): as many start as
  // there are free places, one after another as each finishes, and a
  // message that finds none stays pending, due, for the next `mail.deliver`
  // run (every `mail.deliverS`). Nothing is dropped and nothing waits in
  // memory beyond the rows already written.
  //
  // AFTER THE OPERATION THAT QUEUED IT COMMITS (#1590 P1). Inside a unit of
  // work the first attempt waits for `writeScope.afterCommit()`: an
  // operation rolled back takes its queued row with it, and an attempt
  // already under way would have sent the message and written the row back
  // on top of the rollback. With no unit (a job, a test) it starts at once.
  // The promise of an operation rolled back never settles; nothing in the
  // service waits on it.
  dispatch(rows: Json[] | null | undefined): Promise<void> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Mail.dispatch().");
    if (!writeScope.current() && !writeScope.rolledBack()) {
      log.debug("Leaving Mail.dispatch(). No unit; at once.");
      return this.dispatchNow(rows);
    }
    log.debug("Leaving Mail.dispatch(). After the commit.");
    return new Promise(function (resolve) {
      writeScope.afterCommit(function () {
        resolve(self.dispatchNow(rows));
      });
    });
  }

  // The first attempts themselves.
  private dispatchNow(rows: Json[] | null | undefined): Promise<void> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Mail.dispatchNow().");
    const pending = (rows || []).filter(function (row) {
      return row && row.state === 'pending';
    });
    const realmId = realms.currentId();
    const limit = Math.max(1, Number(this.setting('mail.concurrency')));
    const next = function (): Promise<void> {
      log.debug("Entering next().");
      if (!pending.length || inFlightHere >= limit) {
        log.debug("Leaving next(). " + pending.length + " left for the " +
                  "mail.deliver job.");
        return Promise.resolve();
      }
      const row = pending.shift();
      inFlightHere++;
      log.debug("Leaving next().");
      return self.attempt(row.realm || realmId, row.id).catch(function (e) {
        log.debug("Caught in Mail.dispatch(): " + ((e && e.message) || e));
        return 'error';
      }).then(function () {
        inFlightHere--;
        return next();
      });
    };
    const count = pending.length;
    const lanes: Promise<void>[] = [];
    for (let i = 0; i < Math.min(limit, count); i++) {
      lanes.push(next());
    }
    log.debug("Leaving Mail.dispatchNow(). " + count + " to send.");
    return Promise.all(lanes).then(function () {
      return undefined;
    });
  }

  // -------------------------------------------------------------------------
  // AN ADMINISTRATOR'S RETRY OF A DEAD LETTER: a new generation and a fresh
  // attempt budget, the same body and the same Message-ID, to the address the
  // entry holds NOW (the commonest reason to retry is having corrected it).
  // -------------------------------------------------------------------------
  /**
   * Retries a dead letter: a new generation and attempt budget, the same body
   * and Message-ID, to the address the entry holds now.
   *
   * @param id - the message's id
   * @param actor - the administrator
   * @returns `{ ok, row }`, or a coded refusal
   */
  retry(id: string, actor?: string): Json {
    const { log, realms, audit, errorCodes, now } = this.deps;
    log.debug("Entering Mail.retry(). " + id);
    const realmId = realms.currentId();
    const row = this.liveRow(realmId, String(id || ''));
    if (!row) {
      log.debug("Leaving Mail.retry(). Unknown.");
      return errorCodes.mark({ ok: false, errors: ['There is no message "' +
        String(id || '') + '" in this realm\'s outbox; retention may have ' +
        'removed it.'] }, 'STS-MAIL-0018');
    }
    if (row.state !== 'dead') {
      log.debug("Leaving Mail.retry(). Not dead.");
      return errorCodes.mark({ ok: false, errors: ['The message to ' +
        row.username + ' is ' + row.state + ', not a dead letter; only a ' +
        'dead letter is retried by hand.'] }, 'STS-MAIL-0018');
    }
    if (!row.text && !row.html) {
      log.debug("Leaving Mail.retry(). No body.");
      return errorCodes.mark({ ok: false, errors: ['The message to ' +
        row.username + ' kept no body, so it cannot be sent again.'] },
        'STS-MAIL-0018');
    }
    const who = this.recipient(row.username);
    if (!who || !who.address ||
        mailTransports.addressProblem(who.address)) {
      log.debug("Leaving Mail.retry(). No usable address.");
      return errorCodes.mark({ ok: false, errors: [row.username + ' has no ' +
        'usable mail address now, so a retry would fail the same way.'] },
        'STS-MAIL-0018');
    }
    const at = now();
    const fresh: Message = Object.assign(row, {
      to: who.address, state: 'pending', generation: row.generation + 1,
      attempts: 0, inFlight: 0, fenceAt: 0, holder: '', errorCode: '',
      why: 'retried by ' + (actor || 'an administrator'),
      nextAttemptAt: at, finishedAt: 0,
      transport: this.effectiveTransport()
    });
    const written = this.writeRow(fresh);
    audit.audit({ action: 'mail.retry', actor: actor || '',
      target: row.username, protocol: 'Mail', channel: 'http',
      summary: 'a dead ' + row.template + ' message for ' + row.username +
               ' was queued again (generation ' + written.generation + ')',
      detail: { message: row.id, to: who.address } });
    this.dispatch([this.view(written)]);
    log.debug("Leaving Mail.retry().");
    return { ok: true, row: this.view(written),
             message: 'The message to ' + row.username + ' was queued ' +
                      'again; it is sent after this answer, and the outbox ' +
                      'shows where it got to.' };
  }

  // -------------------------------------------------------------------------
  // THE SWEEP (header point 3): every realm, what is due, bounded by
  // `mail.concurrency`; then retention; then the summary. A dead letter or
  // a deferred delivery is a warning; a count with neither is debug while
  // this sweep is a scheduler job. Resolves `{ attempted, removed, dead }`.
  // Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Sweeps every realm's outbox: attempts what is due within
   * `mail.concurrency` and applies retention. A dead letter or a deferred
   * delivery is a warning; a count with neither is debug while this sweep
   * is a scheduler job. Never rejects.
   *
   * @returns a promise of `{ attempted, removed, dead }`
   */
  sweep(): Promise<Json> {
    const { log, realms, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Mail.sweep().");
    const total = { attempted: 0, removed: 0, dead: 0 };
    let chain: Promise<unknown> = Promise.resolve();
    realms.list().forEach(function (realm: Json) {
      chain = chain.then(function () {
        return realms.run(realm, function () {
          return self.sweepRealm(realm.id).then(function (one: Json) {
              total.attempted += one.attempted;
              total.removed += one.removed;
              total.dead += one.dead;
            });
        });
      }).catch(function (e) {
        log.debug("Caught in Mail.sweep(): " + ((e && e.message) || e));
        log.error(errorCodes.tag('STS-MAIL-0029') + 'mail: the outbox sweep ' +
                  'failed in the "' + realm.id + '" realm: ' +
                  ((e && e.message) || e));
      });
    });
    log.debug("Leaving Mail.sweep().");
    return chain.then(function () {
      return total;
    });
  }

  private async sweepRealm(realmId: string): Promise<Json> {
    const { log, now } = this.deps;
    const self = this;
    log.debug("Entering Mail.sweepRealm(). " + realmId);
    const at = now();
    const keepMs = Math.max(1, Number(this.setting('mail.retentionS'))) * 1000;
    const cap = Math.max(1, Number(this.setting('mail.maxRows')));
    const store = outbox.realmMap(realmId);
    const due: string[] = [];
    const finished: Json[] = [];
    const stale: Message[] = [];
    // A SIGN-UP LINK OUTLIVED BY ITS MAIL'S BODY (#1395, round eight): the
    // sign-up record withdraws the body when its link expires in a process
    // that holds the record, but a database store's expiry purge deletes
    // persisted records without reading them. The link cannot outlive
    // mail.verificationTtlMinutes, so a sign-up mail older than that has
    // its body withdrawn here, through the same `withdrawBody()`.
    const linkMs = Math.max(1,
      Number(this.setting('mail.verificationTtlMinutes'))) * 60000;
    const outlived: string[] = [];
    store.forEach(function (row: Json, id: string) {
      if (!row) {
        return;
      }
      if (row.template === 'registration-signup' &&
          (row.text || row.html) && at - Number(row.queuedAt) >= linkMs) {
        outlived.push(id);
        return;
      }
      if (row.state === 'pending') {
        if (at - Number(row.queuedAt) > keepMs) {
          stale.push(Object.assign({}, row));
        } else if (!(Number(row.nextAttemptAt) > at)) {
          due.push(id);
        }
        return;
      }
      finished.push(row);
    });
    outlived.forEach(function (id: string) {
      self.withdrawBody(id, realmId);
    });
    let dead = 0;
    stale.forEach(function (row) {
      self.finish(row, 'dead', 'STS-MAIL-0019', 'still unsent ' +
                  Math.round(keepMs / 1000) + ' seconds after it was queued ' +
                  '(mail.retentionS)');
      dead++;
    });
    let removed = 0;
    finished.sort(function (a, b) {
      return Number(a.queuedAt) - Number(b.queuedAt);
    });
    const over = Math.max(0, store.size - cap);
    finished.forEach(function (row, i) {
      if (at - Number(row.queuedAt) > keepMs || i < over) {
        store.delete(row.id);
        removed++;
      }
    });
    const limit = Math.max(1, Number(this.setting('mail.concurrency')));
    let attempted = 0;
    const next = function (): Promise<void> {
      log.debug("Entering next().");
      const id = due.shift();
      if (id === undefined || inFlightHere >= limit) {
        log.debug("Leaving next(). Nothing more this sweep.");
        return Promise.resolve();
      }
      inFlightHere++;
      attempted++;
      log.debug("Leaving next().");
      return self.attempt(realmId, id).catch(function (e) {
        log.debug("Caught in next(): " + ((e && e.message) || e));
        return 'error';
      }).then(function () {
        inFlightHere--;
        return next();
      });
    };
    const lanes = [];
    for (let i = 0; i < limit; i++) {
      lanes.push(next());
    }
    await Promise.all(lanes);
    this.summarise(realmId);
    log.debug("Leaving Mail.sweepRealm(). " + attempted + " attempted, " +
              removed + " removed.");
    return { attempted: attempted, removed: removed, dead: dead };
  }

  // A dead letter or a deferred delivery is a warning (STS-MAIL-0028). A
  // count with neither is info here and debug while the sweep is a
  // scheduler job. At most one line per realm per mail.deliverS, and only
  // when something happened.
  /**
   * A dead letter or a deferred delivery is a warning (STS-MAIL-0028). A
   * count with neither is info here and debug while the sweep is a
   * scheduler job. At most one line per realm per mail.deliverS, and only
   * when something happened.
   *
   * @param realmId - the realm
   * @param force - true to write it whatever the interval
   * @returns the line, or ''
   */
  summarise(realmId: string, force?: boolean): string {
    const { log, errorCodes, now } = this.deps;
    log.debug("Entering Mail.summarise(). " + realmId);
    const t = tallies.get(realmId);
    const at = now();
    const every = Math.max(60, Number(this.setting('mail.deliverS'))) * 1000;
    if (!t || (!force && at - (lastSummaryAt.get(realmId) || 0) < every)) {
      log.debug("Leaving Mail.summarise(). Not due.");
      return '';
    }
    tallies.delete(realmId);
    lastSummaryAt.set(realmId, at);
    const codes = Object.keys(t.byCode).sort().map(function (code) {
      return code + ' ' + t.byCode[code];
    }).join(', ');
    const line = 'mail in the "' + realmId + '" realm since ' +
      'the last summary: ' + t.sent + ' sent, ' + t.captured + ' captured, ' +
      t.retried + ' retried, ' + t.takenOver + ' taken over from a lapsed ' +
      'lease, ' + t.deferred + ' deferred (claim store unavailable), ' +
      t.dead + ' dead-lettered' + (codes ? ' (' + codes + ')' : '') + '.';
    if (t.dead || t.deferred) {
      log.warn(errorCodes.tag('STS-MAIL-0028') + line + ' Dead letters are ' +
               'listed on /admin/mail/outbox and retried from there.');
    } else {
      log.info(line);
    }
    log.debug("Leaving Mail.summarise().");
    return line;
  }

  // THE SWEEP IS A SCHEDULER JOB (#49): `mail.deliver`, a CLUSTER job — once,
  // on the leader, every `mail.deliverS`. Registered by the wire step.
  /**
   * Registers the `mail.deliver` cluster job with the scheduler.
   */
  scheduleJobs(): void {
    const { log, scheduler } = this.deps;
    const self = this;
    log.debug("Entering Mail.scheduleJobs().");
    const s = scheduler();
    if (!s || typeof s.register !== 'function' || s.job(DELIVER_JOB)) {
      log.debug("Leaving Mail.scheduleJobs(). Registered, or no scheduler.");
      return;
    }
    s.register({
      id: DELIVER_JOB,
      title: 'Mail outbox delivery',
      describe: 'Sends every queued message that is due — a retry whose ' +
                'backoff has passed, a lease that lapsed, a row restored ' +
                'after a restart — dead-letters any still pending past ' +
                'mail.retentionS, and removes finished rows past it.',
      owner: 'common/mail.ts',
      everySetting: 'mail.deliverS', everySettingUnit: 's',
      run: function (): Promise<Json> {
        return self.sweep();
      }
    });
    log.debug("Leaving Mail.scheduleJobs(). On the scheduler.");
  }

  // -------------------------------------------------------------------------
  // PRODUCT REFUSES TO START (header point 2) when a realm's NAMED transport
  // cannot be built — `capture` included. Resolves '' or the reason, with
  // its code at the front. Development answers '' whatever it finds: a
  // transport it cannot build is a dead letter there, not a boot failure.
  //
  // A TRANSPORT `default` FOUND CONFIGURED (rcbj, 2026-11-30) THAT CANNOT
  // BE BUILT DOES NOT STOP THE START, and is not silent either. Until this
  // change `default` was `off` in product whatever was configured, so a
  // service whose relay settings are half there — a preset with no
  // credentials, an ACS endpoint with no SDK — started yesterday and sent
  // nothing; refusing it now would turn an upgrade into an outage for a
  // feature its operator never switched on. So it is logged at error
  // (STS-MAIL-0249) at every start, the build problem is on Monitoring →
  // Mail, and each message is queued and becomes a DEAD LETTER an
  // administrator sees and can retry once the settings are right — never a
  // message dropped with nothing recorded. An operator who wants the old
  // guarantee names the transport, and STS-MAIL-0002 applies again.
  // -------------------------------------------------------------------------
  /**
   * Checks, in product mode, that every realm's configured transport can be
   * built; development answers '' whatever it finds.
   *
   * @returns a promise of '' or the reason, with its code at the front
   */
  startupProblem(): Promise<string> {
    const { log, realms, mode, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Mail.startupProblem().");
    let chain: Promise<string> = Promise.resolve('');
    realms.list().forEach(function (realm: Json) {
      chain = chain.then(function (found: string): Json {
        if (found) {
          return found;
        }
        return realms.run(realm, function (): Json {
          if (!mode.isProduct()) {
            return '';
          }
          const resolved = self.resolveTransport();
          const t = String(resolved.transport);
          if (t === 'off') {
            return '';
          }
          return self.transport().then(function (): string {
            return '';
          }, function (e: Json): string {
            log.debug("Caught in Mail.startupProblem(): " +
                      ((e && e.message) || e));
            if (resolved.basis === 'configured') {
              log.error(errorCodes.tag('STS-MAIL-0249') + 'mail: ' +
                'mail.transport is "default" in the "' + realm.id +
                '" realm and the "' + t + '" transport is configured (' +
                resolved.settings.join(', ') + ') but cannot be built; ' +
                'the service starts, and every message is a dead letter ' +
                'until it can: ' + String((e && e.message) || e));
              return '';
            }
            const code = errorCodes.codeOf(e) === 'STS-MAIL-0003'
              ? 'STS-MAIL-0003' : 'STS-MAIL-0002';
            return errorCodes.tag(code) + 'mail: the "' + t + '" transport ' +
              'configured in the "' + realm.id + '" realm cannot be built, ' +
              'and a product service that cannot send the links it offers ' +
              'does not start: ' + String((e && e.message) || e);
          });
        });
      });
    });
    log.debug("Leaving Mail.startupProblem().");
    return chain;
  }

  // -------------------------------------------------------------------------
  // THE VIEWS
  // -------------------------------------------------------------------------
  /**
   * Presents an outbox row for the console and the API.
   *
   * @param row - the row
   * @param withBody - true to include the body
   * @returns the view
   */
  view(row: Json, withBody?: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering Mail.view().");
    const iso = function (ms: unknown): string {
      log.debug("Entering iso().");
      log.debug("Leaving iso().");
      return Number(ms) ? new Date(Number(ms)).toISOString() : '';
    };
    const out: Json = {
      id: row.id, realm: row.realm, username: row.username, to: row.to,
      category: row.category, template: row.template, lang: row.lang,
      subject: row.subject, from: row.from, messageId: row.messageId,
      via: row.via, actor: row.actor, state: row.state,
      transport: row.transport, generation: row.generation,
      attempts: row.attempts, inFlight: !!row.inFlight,
      holder: row.holder || '', errorCode: row.errorCode, why: row.why,
      providerId: row.providerId || '',
      // WHETHER A BODY IS STILL HELD — a fact, never the body: a dead letter
      // keeps one for its retry, a sent message none (header point 8).
      bodyKept: !!(row.text || row.html),
      queuedAt: iso(row.queuedAt), nextAttemptAt: iso(row.nextAttemptAt),
      lastAttemptAt: iso(row.lastAttemptAt), finishedAt: iso(row.finishedAt)
    };
    // ONLY A CAPTURED MESSAGE'S BODY LEAVES THIS MODULE, and only when asked
    // for (header point 8).
    if (withBody && row.state === 'captured') {
      out.text = row.text;
      out.html = row.html;
    }
    log.debug("Leaving Mail.view().");
    return out;
  }

  // The outbox, newest first; `state` narrows, `q` searches the recipient,
  // the address, the template and the code.
  /**
   * Lists the ambient realm's outbox, newest first.
   *
   * @param options - `state` to narrow, `q` to search the recipient, address,
   * template and code
   * @returns the views
   */
  list(options?: Json): Json[] {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Mail.list().");
    const o = options || {};
    const q = String(o.q || '').toLowerCase();
    const out: Json[] = [];
    outbox.realmMap(realms.currentId()).forEach(function (row: Json) {
      if (!row || (o.state && row.state !== o.state)) {
        return;
      }
      if (o.username && row.username !== o.username) {
        return;
      }
      if (q && [row.username, row.to, row.template, row.errorCode,
                row.subject].join(' ').toLowerCase().indexOf(q) < 0) {
        return;
      }
      out.push(row);
    });
    out.sort(function (a, b) {
      return (Number(b.queuedAt) - Number(a.queuedAt)) ||
             String(a.id).localeCompare(String(b.id));
    });
    log.debug("Leaving Mail.list(). " + out.length + " row(s).");
    return out.map(function (row) {
      return self.view(row);
    });
  }

  // One message, with its body when it was captured.
  /**
   * Returns one message, with its body when it was captured.
   *
   * @param id - the message's id
   * @returns the view, or null
   */
  message(id: string): Json {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.message(). " + id);
    const row = outbox.realmMap(realms.currentId()).get(String(id || ''));
    log.debug("Leaving Mail.message().");
    return row ? this.view(row, true) : null;
  }

  /**
   * Counts the ambient realm's outbox by state.
   *
   * @returns `{ pending, sent, captured, dead }`
   */
  counts(): Json {
    const { log, realms } = this.deps;
    log.debug("Entering Mail.counts().");
    const out = { pending: 0, sent: 0, captured: 0, dead: 0 };
    outbox.realmMap(realms.currentId()).forEach(function (row: Json) {
      if (row && out[row.state] !== undefined) {
        out[row.state]++;
      }
    });
    log.debug("Leaving Mail.counts().");
    return out;
  }

  // What the console and the API show about the channel in this realm. It
  // never carries a secret: only where each one is configured to be.
  /**
   * Describes the channel in the ambient realm for the console and the API;
   * never a secret, only where each is configured to be.
   *
   * @returns the status
   */
  status(): Json {
    const { log, realms, mode } = this.deps;
    log.debug("Entering Mail.status().");
    const cfg = this.transportConfig();
    const problem = this.buildProblem();
    const resolved = this.resolveTransport();
    log.debug("Leaving Mail.status().");
    return {
      realm: realms.currentId(),
      mode: mode.current(),
      setting: cfg.setting,
      transport: cfg.transport,
      // WHY that transport (rcbj, 2026-11-30): `resolveTransport()`'s
      // `basis`, the settings that made a transport configured, and the
      // candidates when more than one was. Language-free; the page words it.
      resolved: { basis: resolved.basis, settings: resolved.settings,
                  candidates: resolved.candidates },
      available: this.available(),
      from: cfg.from,
      linkBase: this.linkBase(),
      linkBasePinned: !!helpers.pinnedBaseUrl(),
      relay: cfg.transport === 'smtp'
        ? { host: cfg.smtpHost, port: cfg.smtpPort, tls: cfg.smtpTls,
            auth: cfg.smtpAuth, dkim: cfg.dkimDomain
              ? cfg.dkimAlgorithm + ' d=' + cfg.dkimDomain + ' s=' +
                cfg.dkimSelector : 'off' }
        : null,
      buildProblem: problem ? { why: problem.why,
                                at: new Date(problem.at).toISOString() }
                            : null,
      counts: this.counts(),
      categories: MailTemplates.CATEGORIES,
      selfServiceReset: !!this.setting('mail.selfServiceReset'),
      securityNotices: !!this.setting('mail.securityNotices')
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). The wire step
// registers the delivery job (#49).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Mail>(
  'common/mail',
  () => new Mail(Mail.defaultDeps()),
  function (instance: Mail): void {
    instance.scheduleJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The mail channel: `send()`, the persisted outbox and its delivery, templates,
 * preferences and status.
 *
 * Exports the class, its constants, the directory slot and facades forwarding
 * to the instance the composition root built.
 *
 * @namespace
 */
export = {
  Mail: Mail,
  installInstance: (instance: Mail): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  STATES: Mail.STATES,
  TRANSPORTS: Mail.TRANSPORTS,
  ATTEMPT_SCOPE: Mail.ATTEMPT_SCOPE,
  DELIVER_JOB: Mail.DELIVER_JOB,
  CATEGORIES: MailTemplates.CATEGORIES,
  compareRows: compareRows,
  // The directory's slot (rule 3e), filled by `ldap/ldap_server.js`. A
  // plain function, not an instance method: the directory fills it at its
  // own require, which may come before the root installs this module.
  /**
   * Fills the directory slot recipients are read through; `ldap/ldap_server.js`
   * fills it.
   *
   * @param d - the directory's hooks
   */
  setDirectory: function (d: Directory): void {
    helpers.log.debug("Entering setDirectory().");
    directory = d || null;
    helpers.log.debug("Leaving setDirectory().");
  },
  effectiveTransport: slot.forward('effectiveTransport'),
  resolveTransport: slot.forward('resolveTransport'),
  configuredTransports: slot.forward('configuredTransports'),
  available: slot.forward('available'),
  settleProbes: slot.forward('settleProbes'),
  transportConfig: slot.forward('transportConfig'),
  transport: slot.forward('transport'),
  buildProblem: slot.forward('buildProblem'),
  fromAddress: slot.forward('fromAddress'),
  linkBase: slot.forward('linkBase'),
  directory: slot.forward('directory'),
  recipient: slot.forward('recipient'),
  declined: slot.forward('declined'),
  setDeclined: slot.forward('setDeclined'),
  forgetPerson: slot.forward('forgetPerson'),
  templateFor: slot.forward('templateFor'),
  listTemplates: slot.forward('listTemplates'),
  templateView: slot.forward('templateView'),
  saveTemplate: slot.forward('saveTemplate'),
  resetTemplate: slot.forward('resetTemplate'),
  send: slot.forward('send'),
  queuedWithin: slot.forward('queuedWithin'),
  sendToFormerAddress: slot.forward('sendToFormerAddress'),
  sendToPendingAddress: slot.forward('sendToPendingAddress'),
  sendToPseudonymAddress: slot.forward('sendToPseudonymAddress'),
  sendToSignupAddress: slot.forward('sendToSignupAddress'),
  withdrawBody: slot.forward('withdrawBody'),
  mailboxKey: Mail.mailboxKey,
  attempt: slot.forward('attempt'),
  dispatch: slot.forward('dispatch'),
  retry: slot.forward('retry'),
  sweep: slot.forward('sweep'),
  summarise: slot.forward('summarise'),
  startupProblem: slot.forward('startupProblem'),
  view: slot.forward('view'),
  list: slot.forward('list'),
  message: slot.forward('message'),
  counts: slot.forward('counts'),
  status: slot.forward('status'),
  leaseMs: slot.forward('leaseMs')
};
