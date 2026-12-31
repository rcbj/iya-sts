// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf.ts
//
// ---------------------------------------------------------------------------
// THE SHARED SIGNALS FRAMEWORK (OpenID SSF 1.0, final 2 September 2025), AND
// THE FOUR IETF SPECIFICATIONS IT IS ASSEMBLED FROM.
//
// The seventeenth protocol family here, and the first one that TALKS BACK.
// Every other family in this service answers a request; this one delivers an
// event nobody asked for, at the moment it happens, to somebody who agreed in
// advance to be told.
//
// THE PROBLEM IT SOLVES, because it is not obvious from the endpoints. SAML
// and OpenID Connect authenticate at ONE INSTANT. After that the relying party
// holds a session or a token that stays good for its lifetime — often hours —
// whatever happens next. Fire somebody at ten and their session works until
// the token expires. Shortening lifetimes trades security for load and
// friction; Shared Signals inverts it, and the identity provider says when
// something changed.
//
// **SSF IS THE PIPE AND NOT THE VOCABULARY**, which is the single most
// important thing to know before reading this file. It defines how two parties
// agree a stream, who the events are about (RFC 9493 subject identifiers), what
// they travel in (RFC 8417 Security Event Tokens) and how they get there (RFC
// 8935 push, RFC 8936 poll) — and it defines exactly TWO events of its own,
// both about the pipe. The vocabularies are CAEP (what happened to a session)
// and RISC (what happened to an account), and they are the second and third
// parts of this work. **Everything in this directory is written so that adding
// one is rows in `ssf_events.js`'s table and nothing else**: the envelope, the
// subject grammar, the delivery, the queues, the stream management and the
// console are all vocabulary-independent, and a design that made any of them
// specific to the two rows there would have to be undone twice.
//
// ---------------------------------------------------------------------------
// THE ENDPOINTS, AND WHY THE PATHS ARE THIS SERVICE'S CHOICE.
//
// SSF publishes every endpoint in its configuration metadata rather than
// fixing a path, so a receiver DISCOVERS them and none of these names is
// normative:
//
//   GET  /.well-known/ssf-configuration   the transmitter's metadata. NEVER
//                                         gated — a receiver has to read what
//                                         the endpoints are before it can
//                                         authenticate to one.
//   GET  /ssf                             a page about this family. Not an
//                                         SSF endpoint; a real transmitter
//                                         publishes nothing like it.
//   POST/GET/PATCH/PUT/DELETE /ssf/stream the stream management API
//   GET/POST /ssf/status                  read and set a stream's status
//   POST /ssf/subjects/add                add a subject
//   POST /ssf/subjects/remove             remove one
//   POST /ssf/verify                      ask for a verification event
//   POST /ssf/poll                        RFC 8936 delivery
//
// `POST /ssf/receive` and `GET /ssf/received` — the roles reversed, a SET
// pushed AT this service so the debugger could be the transmitter — were
// deleted by #593 (2026-10-12): the test peer is that push receiver, and the
// console's and portal's own receivers (`ssf_receivers.ts`) are this
// service's.
//
// **THE SUBJECT PATHS USE A SLASH AND NOT A COLON.** SSF's own examples write
// `/subjects:add`, and express reads `:add` as a ROUTE PARAMETER — so a route
// registered that way matches `/ssf/subjectsANYTHING` and matches the literal
// path only by accident. The metadata publishes what is actually registered,
// which is what a receiver reads, so nothing about this is visible on the
// wire; it is written down because the next person to "fix" the paths will
// reach for the colon.
//
// ---------------------------------------------------------------------------
// WHERE IT SITS IN THE REQUIRE ORDER, WHICH IS A DEPENDENCY AND NOT A
// PREFERENCE.
//
// **After `oauth-oidc/oauth2.ts`**, transitively: `ssf_auth.ts` requires
// `oauth-oidc/dpop.ts` for `presentedAccessToken()`, and although that module
// registers no route it is loaded by oauth2.js anyway — requiring it first
// from here would be harmless, and requiring it first is not what decides the
// line. **After `admin-ui/admin.ts`**, which is what does: the console page
// and the settings block come from that module, exactly as `scim.js`'s do.
// Until #50's R1 requiring it earlier would have dragged every `/admin` route
// ahead of the protocol endpoints; requiring it registers nothing now, and
// the ROUTE half of this constraint is the order of the `register()` calls in
// `common/protocol_stack.ts`, where this module's come after the console's.
// The LOAD half stands: the slots this file fills must exist when it runs.
// **Before `sts_metadata.js`**, which is last for everybody.
//
// It is NOT one of the inverted hooks (rule 3e). Both directions were tested,
// as that rule requires: there is no cycle — `admin.js` knows nothing about
// SSF — and no route moves: `/admin` was already registered by the time this
// file was read, and since #50's R1 no require registers a route of a
// converted module at all. So it is a plain require.
//
// ---------------------------------------------------------------------------
// WHAT THIS FAMILY DELIBERATELY DOES NOT DO.
//
// **IT DOES NOT RETRY A FAILED PUSH BY DEFAULT.** RFC 8935 permits it;
// `ssf_http.ts` argues at length why a mock must not, and `ssf.pushRetries`
// (0 by default) is the deployment's way to ask. A client that answers 500 to
// the first push and 202 to the second would look, from its own logs, like a
// client that works.
//
// ~~IT GENERATES NO EVENT ON ITS OWN.~~ **It does since CAEP (2026-09-03)
// and RISC**: SSF defines no event about a session or an account, so the
// vocabularies are what let this transmitter emit on a sign-in, a sign-out
// or a directory change (`caep.autoEmit`, `risc.autoEmit`). The SSF pipe
// itself still emits only what was asked for — `/ssf/verify`, `/admin/ssf`
// or the management API. `ssf/CLAUDE.md`, *What this family deliberately
// does not do*, has the history.
//
// **IT VERIFIES NOTHING ABOUT A SUBJECT.** A stream may name a person who has
// never been here, and this service will happily transmit about them. That is
// the same posture as everywhere else — see the front page — and it is what a
// receiver's "I do not know this subject" path needs.
//
// **A `verified: true` ON AN ADD SUBJECT REQUEST IS RECORDED AND BELIEVED.**
// SSF lets a receiver say it has already confirmed the subject is one it cares
// about, and a real transmitter may then skip a confirmation step. There is no
// confirmation step here to skip, so the member is kept and shown and refuses
// nothing.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape:
//
//   * **`SharedSignals` TAKES EVERY MODULE IT USES THROUGH ITS CONSTRUCTOR**
//     (`SharedSignalsDeps`): the shared express app, the helpers and the
//     logger, the settings, the realm registry, the registers, the console
//     (for its three slots), `authn` and the directory (for their observers),
//     and the eleven `ssf/` libraries. The family's own libraries are typed as
//     `typeof` their modules, so this file checks the same whether each of them
//     is JavaScript or TypeScript. `cluster/cluster_capabilities.js` arrives as
//     a LOADER, because the original required it part way down the file and
//     the instance still does, at the same point.
//   * **`registerRoutes(app)` HOLDS EVERY ROUTE, IN THE ORIGINAL ORDER**, and
//     `installHooks()` the five things this file hands to other modules at
//     require time — the console's signals, CAEP and RISC slots, `authn`'s
//     session observer and the directory's account observer — in the order the
//     original filled them.
//   * **THE COMPOSITION ROOT BUILDS THE INSTANCE (#50, R2)**:
//     `common/protocol_stack.ts` builds `SharedSignals` from `defaultDeps()`
//     and installs it, and the module's old names are FACADES that forward
//     to it, for the JavaScript callers. The `wire` step runs what loading
//     the module used to do with its instance, in the original's order:
//     schedules the dead-letter sweep, provides `ssf.delivery`, installs the
//     hooks and seeds this service's own two receivers. It does NOT register
//     the routes (#50, R1): the root calls `registerRoutes(app)` at the point
//     in the route order where requiring this module used to register them —
//     so the route order and every other load-time effect are what they
//     were. A process that loads this module without the root builds a
//     default instance, wired the same way, when the module loads.
//   * **THE DEAD-LETTER SWEEP'S TIMER STAYS A MODULE-LEVEL `let`**, as it was:
//     one per process, whatever builds the class.
// ---------------------------------------------------------------------------

import app = require('../common/app');
// `allSigningKeys`, `STS`, node's `crypto` and `common/crypto` left this list
// on 2026-09-10 with the three functions that read a received SET — they are
// `ssf_events.js`'s now, where `buildSet()` and `signSet()` already were.
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import stats = require('../common/admin_stats');
import audit = require('../common/audit');
import applications = require('../common/applications');
import SaidOnce = require('../common/said_once');
import adminConsole = require('../admin-ui/admin');
import authn = require('../authn/authn');
import subjects = require('./ssf_subjects');
import events = require('./ssf_events');
// The CAEP session register. A LIBRARY, and the require goes THIS WAY ONLY:
// that module holds the register and answers what an event WOULD be, and this
// one holds transmit(), the streams and the deliveries and therefore decides
// where it goes. A require the other way would be a cycle. See its header.
import caep = require('./caep');
// The RISC account register, on the same terms and for the same reason: it
// holds the register and answers what an event WOULD be, and this file holds
// transmit(), the streams and the deliveries and therefore decides where it
// goes. See its header.
import risc = require('./risc');
// THE DIRECTORY, for the account observer alone. The require goes in the
// ORDINARY direction — `common/protocol_stack.ts` loads ldap/ldap_server.js
// at 21 and this file at 23b — so it moves no route and closes no cycle, and
// rule 3e's test therefore asks for no slot. `scim/scim.ts` requires it the
// same way. What travels back the other direction is one function: see
// riscAutoEmit().
import directory = require('../ldap/ldap_server');
import streams = require('./ssf_streams');
// AN APPLICATION'S STREAM IS ABOUT THE PEOPLE SIGNED IN TO IT (#2234): the
// subject scope installHooks() registers, the ended-session record the
// session observer keeps, and the Add Subject refusal. A LIBRARY that
// requires nothing here, so the require cannot close a cycle.
import appSessions = require('./application_sessions');
// THIS SERVICE'S OWN TWO RECEIVERS. A LIBRARY (rule 3) — the two receive
// endpoints and the two inbox pages are registered by the SURFACES, because a
// receiver hosts its own endpoint; what this module does with it is SEED the
// streams, which is why the require is here and not only there. A process that
// loaded `admin-ui/admin.ts` and not this file would have an inbox page and no
// stream behind it, and the page says exactly that rather than looking empty.
import receivers = require('./ssf_receivers');
import transport = require('./ssf_http');
// What the dead-letter queues hold, counted, for Monitoring → Shared Signals →
// Dead letters. A LIBRARY (rule 3) that registers nothing; the sweep below
// tells it what each sweep found, and the console slot hands its report out.
import deadLetterReport = require('./ssf_dead_letter_report');
import ssfAuth = require('./ssf_auth');
// SEVERAL NODES (2026-09-14, #46 section 6): one report per stream health
// transition, one prober for the cluster, and a GNAP key proof spent across
// every node before the gate reads it. A LIBRARY; see its header.
import ssfCluster = require('./ssf_cluster');
// The model the answers are held to (#1579): a leaf.
import SsfModel = require('./ssf_model');
// The error-code registry, a LEAF. An HTTP refusal is marked on the response
// (the call-log funnel records it); a refusal with no response of its own — a
// transmission, a console action, an automatic emission — is an audit row.
import SsfProperties = require('./properties');
import errorCodes = require('../common/error_codes');
import mode = require('../common/mode');
// The description page's shell and script (#584).
import DescriptionPages = require('../common/description_pages');
import HttpStatus = require('../common/http_status');
import writeScope = require('../persistence/write_scope');

// A loose JSON-shaped object: the reports, stream records and results this
// file builds and passes on. Their shapes are the libraries' own, and those
// libraries are being typed one at a time (#50), so this stays `any` rather
// than a shape that a newly typed library would then fail to match.
type Json = any;

// The express request and response, as far as this file reads them.
type Req = any;
type Res = any;

// What `transmit()` answers. It never rejects.
interface TransmitReport {
  ok: boolean;
  delivered: boolean;
  jti: string;
  why?: string;
  [member: string]: any;
}

// What every automatic emission answers. It never rejects either.
interface EmitResult {
  sent: number;
  streams: number;
  why?: string;
  [member: string]: any;
}

// The part of `cluster/cluster_capabilities.js` this file uses.
interface Capabilities {
  provide(name: string): void;
}

interface SharedSignalsDeps {
  app: typeof app;
  log: typeof helpers.log;
  helpers: typeof helpers;
  config: typeof config;
  realms: typeof realms;
  // Not read here: required for the order it was always required in.
  stats: typeof stats;
  audit: typeof audit;
  applications: typeof applications;
  adminConsole: typeof adminConsole;
  authn: typeof authn;
  subjects: typeof subjects;
  events: typeof events;
  caep: typeof caep;
  risc: typeof risc;
  directory: typeof directory;
  streams: typeof streams;
  appSessions: typeof appSessions;
  receivers: typeof receivers;
  transport: typeof transport;
  deadLetterReport: typeof deadLetterReport;
  ssfAuth: typeof ssfAuth;
  ssfCluster: typeof ssfCluster;
  errorCodes: typeof errorCodes;
  // `cluster/cluster_capabilities.js`, required when `provideCapability()`
  // runs — which is where the original required it.
  loadCapabilities(): Capabilities;
}

// The dead-letter sweep's scheduler job (#49 P5). See scheduleSweep().
const SWEEP_JOB = 'ssf.dead-letter-sweep';

// The inactivity timeout and transmitter-initiated verification (#144). See
// scheduleMaintenance().
const MAINTENANCE_JOB = 'ssf.stream-maintenance';

// An account holder's RISC opt-out becoming effective after the delay (#146).
// See scheduleOptOuts().
const OPT_OUT_JOB = 'risc.opt-out-effective';

// This service's own console and portal collecting their streams by RFC 8936
// poll (#771). See scheduleInternalPoll().
const INTERNAL_POLL_JOB = 'ssf.internal-poll';
// Received signals nobody could decide on, decided again.
const OWED_SIGNALS_JOB = 'ssf.owed-signals';
const FEDERATION = 'federation:';

/**
 * The Shared Signals Framework transmitter (OpenID SSF 1.0) and its CAEP and
 * RISC emission: the configuration metadata, the stream management, status,
 * subject, verification and poll endpoints, push and poll delivery, and the
 * console's three reports.
 *
 * Automatic emissions are called from sign-in, directory and credential
 * changes, and none of them is awaited or rejects.
 */
class SharedSignals {
  // The well-known suffix RFC 8414's registry carries for this document. It
  // is `ssf-configuration` and NOT `ssf-configuration.json`, and not under
  // `/openid-configuration` either — a receiver fetches this exact path.
  /**
   * The path of the transmitter configuration metadata,
   * `/.well-known/ssf-configuration`.
   */
  static readonly WELL_KNOWN = '/.well-known/ssf-configuration';

  // The six actions of the signals slot; see consoleAction().
  /**
   * The actions of the signals console and `POST /admin-api/ssf/:action`.
   */
  static readonly CONSOLE_ACTIONS: string[] = ['status', 'delete', 'transmit',
    'revive', 'clear-dead-letters', 'verify'];

  // The three actions of the CAEP slot; see caepAction().
  /**
   * The actions of the CAEP console: `emit`, `reset-session` and `clear`.
   */
  static readonly CAEP_CONSOLE_ACTIONS: string[] = ['emit', 'reset-session',
                                                    'clear'];

  // The three actions of the RISC slot; see riscAction().
  /**
   * The actions of the RISC console: `emit`, `reset-account` and `clear`.
   */
  static readonly RISC_CONSOLE_ACTIONS: string[] = ['emit', 'reset-account',
                                                    'clear'];

  // SETs being built, signed or pushed now, per realm (#232): what a realm's
  // removal waits for before its queues are purged. See transmit().
  private readonly inFlight = new Map<string, number>();
  // THE RISC EVENTS OF ONE BURST, told in one line per type (#351) — see
  // riscTally().
  private readonly riscBurst: { open: number, scheduled: boolean,
    byType: Map<string, Json> } = { open: 0, scheduled: false,
                                    byType: new Map() };

  // What `withholdUntyped()` has recorded, by owning client; bounded.
  private readonly untypedNoted = new SaidOnce(SsfProperties.MAX_UNTYPED_NOTED);

  /**
   * Builds the transmitter from its dependencies.
   *
   * @param deps - the modules it reads, from `SharedSignals.defaultDeps()` or
   * the composition root
   */
  constructor(private readonly deps: SharedSignalsDeps) {
    deps.log.debug('Entering SharedSignals.constructor().');
    deps.log.debug('Leaving SharedSignals.constructor().');
  }

  /**
   * Says whether the transmitter is on (`ssf.enabled`, on unless false).
   *
   * @returns true when it is on
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug('Entering SharedSignals.enabled().');
    const on = config.value('ssf.enabled') !== false;
    log.debug('Leaving SharedSignals.enabled(). ' + on);
    return on;
  }

  // The `iss` of this transmitter. Empty configuration means this realm's base
  // URL, which is the right answer almost always — see ssf.issuer.
  //
  // -------------------------------------------------------------------------
  // **THREE FIXES ON 2026-09-12, AND THE FIRST WAS WRONG IN EVERY REALM BUT
  // THE DEFAULT ONE.**
  //
  //   1. `baseUrlOf()` ALREADY carries the realm prefix — that one line is why
  //      eighty call sites are realm-aware — and this appended it again. So in
  //      `acme` the issuer was `…/realm/acme/realm/acme`, as were the
  //      configuration, status, subject and verification endpoints and the
  //      `jwks_uri`: a receiver discovering an acme stream dialled URLs that
  //      do not exist, and matched every SET's `iss` against a string no SET
  //      carried. The default realm's prefix is empty, which is why nothing
  //      noticed.
  //   2. With no request — the CAEP expiry sweep runs on a timer — the base
  //      was `baseUrlOf(null)`, which is `http://localhost:<port>` whatever the
  //      listener speaks. `transport.ownBaseUrl()` is the same base computed
  //      honestly: `global.publicBaseUrl`, or the loopback origin in the right
  //      scheme.
  //   3. **A CONFIGURED `ssf.issuer` IS PER REALM.** It was returned verbatim
  //      in every realm, so two realms of one process transmitted under ONE
  //      issuer — two transmitters claiming one name, which a receiver
  //      matching `iss` against the issuer it discovered is entitled to treat
  //      as one. Now: a value the REALM carries is used as it stands (an
  //      operator who set it there meant exactly that string), and a
  //      PROCESS-WIDE value is given the realm's prefix, the way `baseUrlOf()`
  //      gives it to the base. It is not in `realms.js`'s NAMED_BY_REALM,
  //      which seeds a value when a realm is created: that would miss every
  //      realm created before the setting was pinned, and an issuer is a URL
  //      whose realm form this service already defines — the prefix — so
  //      deriving it here is the one answer that cannot go stale.
  // -------------------------------------------------------------------------
  //
  // The computation is `ssf_http.ts`'s `transmitterIssuer()`, because
  // `ssf_receivers.ts` needs the same answer for a seeded stream and cannot
  // require this file (this file requires it).
  /**
   * This realm's issuer.
   *
   * @param req - the request, or null for this process's own address
   * @returns the issuer
   */
  issuerFor(req: Req): string {
    const { log, transport } = this.deps;
    log.debug('Entering SharedSignals.issuerFor().');
    const value = transport.transmitterIssuer(req);
    log.debug('Leaving SharedSignals.issuerFor(). ' + value);
    return value;
  }

  private ssfBase(req: Req): string {
    const { log } = this.deps;
    const { baseUrlOf } = this.deps.helpers;
    log.debug('Entering SharedSignals.ssfBase().');
    const value = baseUrlOf(req) + '/ssf';
    log.debug('Leaving SharedSignals.ssfBase(). ' + value);
    return value;
  }

  private criticalMembers(): string[] {
    const { log, config, subjects } = this.deps;
    log.debug('Entering SharedSignals.criticalMembers().');
    const asked = config.value('ssf.criticalSubjectMembers');
    const list = Array.isArray(asked) ? asked : String(asked || '').split(',');
    const out = list.map(function (one) {
      return String(one).trim();
    }).filter(function (name) {
      if (!name) {
        return false;
      }
      // The seven SSF 1.0 section 3.3 defines, or an additional name of the
      // shape that section allows. `format` is the discriminator, not a
      // member, and critical-ising it would be meaningless.
      if (subjects.COMPLEX_MEMBER_NAMES.indexOf(name) < 0 &&
          !subjects.MEMBER_NAME.test(name)) {
        log.warn('ssf.criticalSubjectMembers names "' + name + '", which is ' +
                 'not a complex subject member name. It is not published — a ' +
                 'critical member no subject could carry would make every ' +
                 'complex subject refusable.');
        return false;
      }
      if (name === 'format') {
        log.warn('ssf.criticalSubjectMembers names "format", which is a ' +
                 'complex subject\'s discriminator and not a member. It is ' +
                 'not published.');
        return false;
      }
      return true;
    });
    log.debug('Leaving SharedSignals.criticalMembers(). ' + out.length + '.');
    return out;
  }

  // -------------------------------------------------------------------------
  // THE REFUSAL SHAPE.
  //
  // RFC 8935 section 2.4 gives `{err, description}` and this family uses it
  // for every refusal on every endpoint, not only on a push — one document a
  // receiver learns once. The err values are the SET Error Codes registry's:
  // `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`,
  // `authentication_failed`, `access_denied`.
  // -------------------------------------------------------------------------
  // error-code: none — the helper itself; every caller marks its own code.
  private fail(res: Res, status: number, err: string, description: string,
               headers?: Json): void {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.fail(). ' + status + ' ' + err);
    // HELD TO THE MODEL (#1579): every `err` this family sends is declared
    // in `models/ssf/ssf.tsp`. One that is not is recorded, and sent as it
    // was built — the model describes the wire, it does not reshape it.
    if (SsfModel.unknownError(err)) {
      log.error(this.deps.errorCodes.tag('STS-SSF-0160') + 'the err value "' +
                err + '" is not declared in models/ssf/ssf.tsp; it is sent ' +
                'as it is.');
    }
    const extra = headers || {};
    Object.keys(extra).forEach(function (name) {
      res.set(name, extra[name]);
    });
    res.status(status).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify({ err: err, description: description }, null, 2));
    log.debug('Leaving SharedSignals.fail().');
  }

  /**
   * Holds an answer to its document in the model (#1579) and records what
   * the document does not allow, under STS-SSF-0159. The answer is not
   * changed: the model describes the wire and does not reshape it, so a
   * problem here is a model gap. A stream configuration's `delivery` is held
   * to its own document too.
   *
   * @param id - the document's id in `models/ssf/ssf.tsp`
   * @param value - the answer as it is about to be sent
   * @returns the value, unchanged
   */
  holdToModel(id: string, value: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.holdToModel(). ' + id);
    let problems = SsfModel.undeclared(id, value);
    if (id === 'stream-configuration' && value && value.delivery) {
      problems = problems.concat(SsfModel.undeclared('stream-delivery',
                                                     value.delivery));
    }
    if (problems.length > 0) {
      log.error(errorCodes.tag('STS-SSF-0159') + 'the ' + id + ' answer is ' +
                'not the model\'s (models/ssf/ssf.tsp): ' +
                problems.join('; ') + '.');
    }
    log.debug('Leaving SharedSignals.holdToModel().');
    return value;
  }

  // Answers 501 rather than 404 when the family is switched off: the feature
  // is off, the URL is not wrong, and those are different sentences to a
  // client.
  private offCheck(res: Res): boolean {
    const { log, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.offCheck().');
    if (this.enabled()) {
      log.debug('Leaving SharedSignals.offCheck(). On.');
      return false;
    }
    errorCodes.mark(res, 'STS-SSF-0001');
    this.fail(res, HttpStatus.NOT_IMPLEMENTED, 'invalid_request',
      'The Shared Signals Framework is turned off on this service ' +
      '(ssf.enabled). The routes stay registered and answer 501 rather than ' +
      '404, because the feature being off and the URL being wrong are ' +
      'different sentences to a client. ' + SharedSignals.WELL_KNOWN +
      ' still answers, so a receiver can discover that this service speaks ' +
      'SSF and is not currently doing it.');
    log.debug('Leaving SharedSignals.offCheck(). Off.');
    return true;
  }

  // The credential check every protected endpoint makes. Returns the
  // decision, or null having already answered.
  private gate(req: Req, res: Res, need: string): Json | null {
    const { log, ssfAuth, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.gate(). need=' + need);
    const decision: Json = ssfAuth.authenticate(req, need);
    if (decision.ok) {
      log.debug('Leaving SharedSignals.gate(). Allowed.');
      return decision;
    }
    // The code was chosen where the condition was decided, in ssf_auth.ts.
    errorCodes.mark(res, decision.errorCode || 'STS-SSF-0010');
    this.fail(res, decision.status, decision.err, decision.description,
              decision.headers);
    log.debug('Leaving SharedSignals.gate(). Refused.');
    return null;
  }

  private jsonBody(req: Req): Json | null {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.jsonBody().');
    const raw = req.body;
    if (raw && typeof raw === 'object' && !Buffer.isBuffer(raw)) {
      log.debug('Leaving SharedSignals.jsonBody(). Already parsed.');
      return raw;
    }
    const text = Buffer.isBuffer(raw) ? raw.toString('utf8')
      : String(raw == null ? '' : raw);
    if (!text.trim()) {
      log.debug('Leaving SharedSignals.jsonBody(). Empty.');
      return {};
    }
    try {
      const parsed = JSON.parse(text);
      log.debug('Leaving SharedSignals.jsonBody(). Parsed.');
      return (parsed && typeof parsed === 'object') ? parsed : {};
    } catch (e) {
      log.debug("Caught in SharedSignals.jsonBody(): " +
                ((e && e.message) || e));
      // Not JSON. The caller reports it as a refusal naming the body rather
      // than throwing, because a 500 on a malformed body tells a client
      // nothing about what it sent.
      log.debug('Leaving SharedSignals.jsonBody(). Not JSON.');
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // TRANSMIT ONE EVENT ON ONE STREAM.
  //
  // The one path both delivery methods take, which is what makes a failed
  // push recoverable: the SET is built, signed, queued, and only THEN — for a
  // push stream — taken off the queue and posted. A push implementation that
  // signed and posted in one breath would lose the event on the first refused
  // connection with nothing to show for it.
  //
  // Returns a promise of a report; it never rejects, because two of its three
  // callers are answering an HTTP request that must not become a 500 over a
  // receiver being down.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // A TRANSMISSION THAT DID NOT HAPPEN, RECORDED.
  //
  // transmit() answers with a report and never with a response — two of its
  // callers are answering an HTTP request and the third is an automatic
  // emission nobody is waiting on — so the refusal is an AUDIT ROW, one per
  // stream it was refused on, carrying the condition's code. Returns the
  // report unchanged, so a caller's `return` is exactly what it was. The `why`
  // is this service's own sentence about a stream and an event type; it
  // carries no credential and no token.
  // -------------------------------------------------------------------------
  private transmitRefused(code: string, record: Json, uri: string,
                          report: TransmitReport,
                          outcome?: string): TransmitReport {
    const { log, audit, events } = this.deps;
    log.debug('Entering SharedSignals.transmitRefused(). ' + code);
    audit.failure(code, {
      protocol: 'SSF', channel: 'http',
      target: String((record && record.stream_id) || ''),
      outcome: outcome || 'refused',
      summary: 'A ' + ((events.EVENT_BY_URI[uri] || {}).name || 'Security ' +
        'Event Token') + ' was not transmitted on ' +
        String((record && record.stream_id) || 'a stream'),
      detail: { type: String(uri || ''),
                why: String((report || {} as Json).why || '') }
    });
    log.debug('Leaving SharedSignals.transmitRefused().');
    return report;
  }

  // A `txn` (SSF 1.0 section 4.1.9, SHOULD): unique to the underlying event,
  // and the same on every SET that event becomes. A caller emitting one event
  // to several streams makes one and passes it to each transmit().
  /**
   * Returns a new `txn`, the value every SET made from one underlying event
   * shares.
   *
   * @returns the `txn`
   */
  newTxn(): string {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.newTxn().');
    log.debug('Leaving SharedSignals.newTxn().');
    return this.deps.helpers.randomId(16);
  }

  // -------------------------------------------------------------------------
  // THE SUBJECT'S ISSUER IS THE ONE THE RECEIVER DISCOVERED (#154).
  //
  // A person is named `iss_sub`, and a receiver matches that pair against
  // the issuer it discovered — the issuer of the person's ID Tokens, which is
  // the stream's `iss` and the SET's. The doors that raise an event with no
  // request in hand (an administrator's password change, disable and enable
  // through /admin-api, the RISC and CAEP automatic emissions) named the
  // person under `issuerFor(null)`: this process's own address, which behind
  // a published port or a proxy is an address no receiver discovered. The
  // receiver then refused the event as naming an unknown subject — a failure
  // that looks like a bad subject rather than a misconfigured transmitter —
  // and a stream that had ADDED the person under the discovered issuer was
  // not even sent it, the stream's subject key being the pair.
  //
  // So, per stream: an `iss_sub` naming THAT request-less issuer — at the
  // top, or as a complex subject's member — is re-issued under the stream's
  // `iss`. Nothing else is touched: a federation partner's subject keeps its
  // partner's issuer, and one already named under the stream's is as it was.
  // -------------------------------------------------------------------------
  /**
   * Names a subject this transmitter built under its request-less issuer
   * under the stream's issuer instead (#154).
   *
   * @param record - the stream
   * @param subject - the event's subject
   * @returns the subject, re-issued where it named the request-less issuer
   */
  subjectUnderStreamIssuer(record: Json, subject: Json): Json {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.subjectUnderStreamIssuer().');
    const streamIss = String((record && record.iss) || '');
    const ownIss = this.issuerFor(null);
    if (!subject || typeof subject !== 'object' || !streamIss ||
        streamIss === ownIss) {
      log.debug('Leaving SharedSignals.subjectUnderStreamIssuer(). ' +
                'Nothing to re-issue.');
      return subject;
    }
    let changed = 0;
    const reissue = function (one: Json): Json {
      if (one && typeof one === 'object' && one.format === 'iss_sub' &&
          one.iss === ownIss) {
        changed += 1;
        return Object.assign({}, one, { iss: streamIss });
      }
      return one;
    };
    let out = reissue(subject);
    if (out && out.format === 'complex') {
      const copy: Json = Object.assign({}, out);
      Object.keys(copy).forEach(function (member) {
        if (member !== 'format') {
          copy[member] = reissue(copy[member]);
        }
      });
      out = copy;
    }
    log.debug('Leaving SharedSignals.subjectUnderStreamIssuer(). ' + changed +
              ' member(s) re-issued.');
    return changed ? out : subject;
  }

  /**
   * Whether a stream covers a subject, asked under the stream's issuer
   * (#154). Every emitter chooses its candidate streams with this BEFORE it
   * transmits, so a stream that added the person under the issuer it
   * discovered is a candidate at all — `transmitNow()` re-issuing the
   * subject would come too late for a stream never handed the event.
   *
   * @param record - the stream
   * @param subject - the event's subject
   * @returns true when the stream covers it
   */
  coversSubject(record: Json, subject: Json): boolean {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.coversSubject().');
    const covered = streams.streamCoversSubject(record,
      this.subjectUnderStreamIssuer(record, subject));
    log.debug('Leaving SharedSignals.coversSubject(). ' + covered);
    return covered;
  }

  // THE SUBJECT AS THIS RECEIVER KNOWS THE PERSON (#149). A stream's owner
  // is a client, and a client registered for pairwise or ephemeral subjects
  // was never told the person's public `sub`: an event naming it would name
  // somebody that client has never heard of, and an ephemeral one would
  // correlate what the client asked not to. So an `iss_sub` user — the
  // subject itself or a complex subject's `user` — is rewritten to that
  // client's `sub` for the session the event names (rcbj's answer on #149).
  // A public client, and a stream no client owns, get the event unchanged.
  // The `device` member of a complex subject follows the same rule (#164
  // phase 6) — `pairwise_subjects.ts`'s `deviceIdFor()`.
  /**
   * Rewrites an event's subject as a stream's owning client knows the person:
   * an `iss_sub` user (or a complex subject's `user` and `device`) becomes that
   * client's pairwise or ephemeral value. A public client, and a stream no
   * client owns, get the subject unchanged. Null when the client's value
   * cannot be worked out, and the event is then not for sending.
   *
   * @param record - the stream
   * @param subject - the event's subject
   * @returns the subject for this receiver
   */
  subjectForReceiver(record: Json, subject: Json): Json | null {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.subjectForReceiver().');
    const owner = String((record && record.createdBy) || '');
    if (!subject || !owner) {
      log.debug('Leaving SharedSignals.subjectForReceiver(). Unchanged.');
      return subject;
    }
    const copy = JSON.parse(JSON.stringify(subject));
    const user = copy.format === 'complex' ? copy.user : copy;
    if (!user || user.format !== 'iss_sub' || !user.sub) {
      log.debug('Leaving SharedSignals.subjectForReceiver(). No iss_sub.');
      return subject;
    }
    const session = copy.format === 'complex' && copy.session
      ? String(copy.session.id || '') : '';
    try {
      const pairwise = require('../oauth-oidc/pairwise_subjects');
      // `toldSubject()`, which refuses no client over its stored subject type:
      // an event here may be the one that ends the person's access there. One
      // that only announces access was refused before (`untypedReceiver()`).
      user.sub = pairwise.toldSubject(owner, String(user.sub), session);
      // THE PERSON'S DEVICE BY THE SAME RULE (#164 phase 6): the `device_id`
      // this client's tokens carry — the register's id for a public client,
      // a sector-derived one for a pairwise client, and NONE for an
      // ephemeral one, whose events then name the person alone. A device
      // beside a `user` is a person's; an application's device has no user
      // member and never reaches here.
      if (copy.format === 'complex' && copy.device && copy.device.sub) {
        const told = pairwise.deviceIdFor(owner, String(copy.device.sub),
                                          true);
        if (told) {
          copy.device.sub = told;
        } else {
          delete copy.device;
        }
      }
    } catch (e: any) {
      // A pairwise client with no sector (OIDC Core section 8.1), or one
      // whose value could not be derived. It went with the subject it was
      // built with, which is the public `sub` that client registered not to
      // be told; no event is the lesser loss, and the caller records it.
      log.debug('Caught in SharedSignals.subjectForReceiver(): ' +
                ((e && e.message) || e));
      log.warn('ssf: ' + ((e && e.message) || e));
      log.debug('Leaving SharedSignals.subjectForReceiver(). Not known.');
      return null;
    }
    log.debug('Leaving SharedSignals.subjectForReceiver().');
    return copy;
  }

  // NEW ACCESS IS NOT ANNOUNCED TO A CLIENT THAT IS ISSUED NOTHING: one whose
  // stored subject type is not known (`pairwise_subjects.issuanceRefusal()`).
  // Only for the types that can do nothing else
  // (`ssf_events.ANNOUNCES_ACCESS`); every other event may end or reduce
  // access, and is sent.
  /**
   * Whether an event is withheld from a stream because its owning client is
   * issued nothing until its registration is corrected.
   *
   * @param record - the stream
   * @param uri - the event type
   * @returns true where it is withheld
   */
  untypedReceiver(record: Json, uri: string): boolean {
    const { log, events, realms } = this.deps;
    log.debug('Entering SharedSignals.untypedReceiver().');
    const announces = events.ANNOUNCES_ACCESS.indexOf(uri) >= 0;
    const withheld = announces &&
      !!require('../oauth-oidc/pairwise_subjects')
        .issuanceRefusal(record && record.createdBy);
    if (announces && !withheld) {
      // Known (again): the same value later is recorded again, on every
      // stream of the client.
      this.untypedNoted.forget([realms.currentId(),
                                String((record && record.createdBy) || '')]);
    }
    log.debug('Leaving SharedSignals.untypedReceiver(). ' + withheld);
    return withheld;
  }

  // THE RECORD OF AN EVENT WITHHELD SO IS ONE ROW PER STREAM AND VALUE HELD,
  // PER PROCESS, never one per event: `session-presented` may be sent at every
  // use of a session. It is recorded again where the value comes back after
  // the client was read as known (`untypedReceiver()`, `said_once.ts`). It is
  // bounded and has no timer, and past the bound one last line says that no
  // more are recorded. The report is the caller's every time.
  private withholdUntyped(code: string, record: Json, uri: string,
                          report: TransmitReport): TransmitReport {
    const { log, realms, applications, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.withholdUntyped().');
    const most = SsfProperties.MAX_UNTYPED_NOTED;
    const client = String(record.createdBy);
    const due = this.untypedNoted.due([realms.currentId(), client],
      [String(record.stream_id),
       applications.clientConfigOf(client).subject_type_held]);
    if (!due) {
      log.debug('Leaving SharedSignals.withholdUntyped(). Recorded before.');
      return report;
    }
    if (due === 'last') {
      log.warn(errorCodes.tag(code) + 'ssf: events were withheld ' +
               'on more than ' + most + ' streams whose client\'s ' +
               'oauthSubjectType is not a subject type; no more are recorded ' +
               'by this process.');
      log.debug('Leaving SharedSignals.withholdUntyped(). The last.');
      return report;
    }
    log.debug('Leaving SharedSignals.withholdUntyped(). Recorded.');
    return this.transmitRefused(code, record, uri, report);
  }

  // Every SET goes out through here, and while it is being signed and pushed
  // it is counted as IN FLIGHT in its realm (#232), so a realm being removed
  // can wait — bounded — for what it has already said to arrive before the
  // stream and its queue are purged. The work is transmitNow()'s.
  /**
   * Builds, signs, queues and (on a push stream) delivers one SET on a stream,
   * counting it in flight in its realm until it settles.
   *
   * The event is validated, and refused when the stream does not take its type
   * or cover its subject.
   *
   * @param record - the stream
   * @param options - `uri` and `payload` (the event), `subject`, `txn` and
   * `toe`
   * @returns a promise of `{ ok, delivered, jti, why }`; it never rejects
   */
  transmit(record: Json, options?: Json): Promise<TransmitReport> {
    const { log, realms } = this.deps;
    log.debug('Entering SharedSignals.transmit().');
    const realmId = realms.currentId();
    this.inFlight.set(realmId, (this.inFlight.get(realmId) || 0) + 1);
    const settled = (): void => {
      log.debug('Entering settled().');
      this.inFlight.set(realmId,
                        Math.max(0, (this.inFlight.get(realmId) || 0) - 1));
      log.debug('Leaving settled().');
    };
    let answer: Promise<TransmitReport>;
    try {
      answer = Promise.resolve(this.transmitNow(record, options));
    } catch (e) {
      log.debug('Caught in SharedSignals.transmit(): ' +
                ((e && e.message) || e));
      settled();
      log.debug('Leaving SharedSignals.transmit(). Threw.');
      throw e;
    }
    log.debug('Leaving SharedSignals.transmit().');
    return answer.then(function (report) {
      settled();
      return report;
    }, function (e) {
      settled();
      throw e;
    });
  }

  // How many SETs are in flight in one realm now (#232).
  /**
   * Returns how many SETs are being built, signed or pushed in a realm now.
   *
   * @param realmId - the realm id
   * @returns the count
   */
  inFlightIn(realmId: string): number {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.inFlightIn().');
    log.debug('Leaving SharedSignals.inFlightIn().');
    return this.inFlight.get(String(realmId || '')) || 0;
  }

  private transmitNow(record: Json, options?: Json): Promise<TransmitReport> {
    const { log, audit, events, streams, subjects,
            errorCodes } = this.deps;
    const { iso } = this.deps.helpers;
    log.debug('Entering SharedSignals.transmitNow(). ' + record.stream_id);
    // #154: a subject this transmitter named under its request-less issuer is
    // named under the STREAM's — before the coverage check, whose key is the
    // issuer and the subject together. See subjectUnderStreamIssuer().
    const given = options || {};
    const asked = given.subject
      ? Object.assign({}, given,
                      { subject: this.subjectUnderStreamIssuer(record,
                                                               given.subject) })
      : given;
    const uri = String(asked.uri || '');
    // SSF'S OWN TWO EVENTS ARE ABOUT THE PIPE, AND THE SPECIFICATION LETS THE
    // TRANSMITTER SEND THEM WHETHER OR NOT THEY WERE AGREED (#144): a
    // verification event "even if the event is not present in the
    // events_supported, events_requested and / or events_delivered fields"
    // (section 8.1.4), and a stream-updated event the same (section 8.1.5) —
    // which it MUST send when it stops a stream, so refusing it for want of an
    // agreement would make that MUST impossible to keep.
    const pipeEvent = this.isPipeEvent(uri);
    if (!pipeEvent && record.events_delivered.indexOf(uri) < 0) {
      log.debug('Leaving SharedSignals.transmitNow(). Not an agreed type.');
      return Promise.resolve(this.transmitRefused('STS-SSF-0026', record, uri,
        {
          ok: false, delivered: false, jti: '',
          why: 'This stream does not deliver "' + uri + '". It delivers ' +
               (record.events_delivered.length
                 ? record.events_delivered.join(', ')
                 : 'nothing at all') + ' — the intersection of what the ' +
               'receiver requested and what this transmitter supports.' }));
    }
    // THE OWNER'S ENTRY, asked at the moment of delivery rather than only when
    // the stream was agreed — see ssf_streams.ts's allowedEventsFor().
    if (!pipeEvent && !streams.deliversEvent(record, uri)) {
      log.debug('Leaving SharedSignals.transmitNow(). Not allowed by the ' +
                'owning application.');
      return Promise.resolve(this.transmitRefused('STS-SSF-0081', record, uri,
        {
          ok: false, delivered: false, jti: '',
          why: 'The application that owns this stream ("' +
               record.createdBy + '") ' +
               'is not allowed ' +
               '"' + uri + '": ssfAllowedEvents on its entry does not ' +
               'name it or its profile. Add it there, or ask for an event ' +
               'type it does allow.' }));
    }
    const verdict: Json = events.validateEvent(uri, asked.payload);
    if (!verdict.ok) {
      log.debug('Leaving SharedSignals.transmitNow(). The payload is invalid.');
      return Promise.resolve(this.transmitRefused('STS-SSF-0027', record, uri,
        {
          ok: false, delivered: false, jti: '',
          why: verdict.errors.join(' ') }));
    }
    // -----------------------------------------------------------------------
    // AN EVENT WHOSE ROW SAYS IT MUST NAME SOMEBODY, THAT NAMES NOBODY.
    //
    // Every CAEP event is `subject: 'required'` and SSF's own two are
    // `subject: 'none'` — they are about the STREAM, and a receiver that
    // insisted on a subject could not be verified. So this is a check on the
    // ROW rather than a branch naming a vocabulary, which is what keeps
    // `ssf_events.js`'s promise: RISC's rows are `required` too, and adding
    // them did not change this line.
    //
    // It is refused rather than carried because of what the omission MEANS. A
    // session-revoked with no `sub_id` says a session was revoked and does not
    // say whose; a receiver cannot act on it and cannot report anything useful
    // about it, so it is dropped at the far end with no error anybody sees —
    // which is the failure this whole family exists to make visible.
    // -----------------------------------------------------------------------
    const row: Json = events.EVENT_BY_URI[uri];
    if (row && row.subject === 'required' && !asked.subject) {
      log.debug('Leaving SharedSignals.transmitNow(). No subject on an event ' +
                'that needs one.');
      return Promise.resolve(this.transmitRefused('STS-SSF-0028', record, uri,
        {
          ok: false, delivered: false, jti: '',
          why: '"' + uri + '" must carry a subject and this one carries ' +
               'none. A ' + row.name + ' with no sub_id says something ' +
               'happened and does not say to whom, so a receiver drops it ' +
               'with no error anybody sees. CAEP\'s subject is normally ' +
               'SSF\'s COMPLEX one — the person is not revoked, one session ' +
               'of theirs is.' }));
    }
    // AND THE OTHER KIND OF WRONG SUBJECT, WHICH IS A WARNING RATHER THAN A
    // REFUSAL. The refusal above is MECHANICAL — an event with no subject can
    // be matched against no stream, so it goes to nobody or to everybody and
    // neither is what was meant. This one is a CONFORMANCE opinion: RISC's two
    // identifier events say their subject must be an email address or a phone
    // number, and an event carrying an iss_sub pair instead is perfectly
    // deliverable and merely wrong. Refusing to send one would remove the
    // ability to find out what a receiver does with it. See subjectAdvice().
    events.subjectAdvice(uri, asked.subject).forEach(function (note) {
      log.warn('ssf: ' + note);
    });
    if (asked.subject && !streams.streamCoversSubject(record, asked.subject)) {
      log.debug('Leaving SharedSignals.transmitNow(). Not a subject on this ' +
                'stream.');
      return Promise.resolve(this.transmitRefused('STS-SSF-0029', record, uri,
        {
          ok: false, delivered: false, jti: '',
          why: 'This stream names ' + record.subjects.length +
               ' subject(s) and ' +
               subjects.describeSubject(asked.subject) + ' is not one of ' +
               'them. A stream with an EMPTY list is about everybody or ' +
               'nobody depending on ssf.defaultSubjects, which this ' +
               'transmitter publishes as default_subjects.' }));
    }

    if (this.untypedReceiver(record, uri)) {
      log.debug('Leaving SharedSignals.transmitNow(). The owning client is ' +
                'to be corrected.');
      return Promise.resolve(this.withholdUntyped('STS-OAUTH-1133',
        record, uri, {
          ok: false, delivered: false, jti: '',
          why: 'The oauthSubjectType of the client that owns this stream is ' +
               'not a subject type, so nothing about a person is issued to ' +
               'that client and no new access is announced to it. ' +
               'Correct it on /admin/applications.' }));
    }

    // SSF'S OWN TWO EVENTS NAME THE STREAM (#144). Sections 8.1.4.1 and 8.1.5:
    // their top-level sub_id "MUST always be set to have a simple value of type
    // opaque" whose id is the stream_id, and section 3.1 makes a top-level
    // sub_id REQUIRED on every SSF event. They went out with none until
    // 2026-09-22. It is added here, after the subject-list check above,
    // because "the subject that identifies a stream itself is always
    // implicitly added to the stream".
    const told = this.subjectForReceiver(record, asked.subject);
    if (asked.subject && !told) {
      log.debug('Leaving SharedSignals.transmitNow(). No subject this ' +
                'receiver may be told.');
      return Promise.resolve(this.transmitRefused('STS-SSF-0172', record, uri,
        {
          ok: false, delivered: false, jti: '',
          why: 'The client that owns this stream is told a pairwise or ' +
               'ephemeral subject, and the one for this person could not be ' +
               'worked out — usually because it has no redirect URI, or ' +
               'several hosts of them, and names no sector_identifier_uri. ' +
               'The event is ' +
               'not sent with the public subject. Give the client a ' +
               'sector_identifier_uri on /admin/applications.' }));
    }
    const subject = told ||
      (pipeEvent ? { format: 'opaque', id: String(record.stream_id) } : null);
    const claims: Json = events.buildSet({
      issuer: record.iss,
      audience: record.aud,
      uri: uri,
      payload: this.commonClaimsForStream(record, asked.payload || {}),
      subject: subject,
      // Every SET carries one (#144): an automatic emission never set it.
      txn: asked.txn || this.newTxn(),
      toe: typeof asked.toe === 'number' ? asked.toe : undefined
    });

    // -----------------------------------------------------------------------
    // A DEAD PUSH STREAM IS NOT PUSHED TO, AND ITS SET IS NOT EVEN SIGNED
    // (2026-09-14). See ssf_streams.ts's DEAD STREAMS. The SET goes to the
    // stream's dead-letter queue as its claims — signing a document nothing
    // will receive is the cost this exists to stop, and a probe signs it if it
    // is ever pushed. Nothing is logged here: the sweep's summary line is
    // where an undeliverable SET is counted.
    //
    // **A VERIFICATION EVENT IS PUSHED ANYWAY.** A receiver asking to verify
    // its stream is evidence it is listening again, and the push is the probe
    // it asked for — a success revives the stream.
    // -----------------------------------------------------------------------
    if (record.delivery.method === streams.DELIVERY_PUSH &&
        streams.isDead(record) &&
        uri !== events.SSF_PREFIX + 'verification') {
      streams.addDeadLetter(record, { jti: claims.jti, token: '',
        claims: claims, queuedAt: iso() }, {
        why: 'the stream is dead (ssf.deadStreamTimeoutS); it is not pushed ' +
             'to until a probe or an operator revives it',
        errorCode: 'STS-SSF-0096' });
      log.debug('Leaving SharedSignals.transmitNow(). The stream is dead; ' +
                'dead-lettered.');
      return Promise.resolve({ ok: false, delivered: false,
        deadLettered: true, jti: claims.jti, claims: claims,
        why: 'This stream is DEAD — its pushes all failed for ' +
             'ssf.deadStreamTimeoutS — so the event was put on its ' +
             'dead-letter queue and not pushed. Revive it on /admin/ssf or ' +
             'with POST /admin-api/ssf/revive.' });
    }

    log.debug("Leaving SharedSignals.transmitNow().");
    return events.signSet(claims, this.signingOptionsFor(record))
      .then((token): TransmitReport |
                                           Promise<TransmitReport> => {
      // THE OPERATION THAT RAISED IT WAS ROLLED BACK WHILE IT WAS SIGNED
      // (the #2767 review): what it would say did not happen, so it is not
      // counted, queued or pushed. The rest is synchronous, up to the push.
      if (writeScope.rolledBack()) {
        log.debug('Leaving SharedSignals.transmitNow(). Its operation was ' +
                  'rolled back.');
        // error-code: none — the rollback was recorded under its own code
        // (STS-STORE-0201); nothing failed here.
        return { ok: false, delivered: false, jti: claims.jti,
          why: 'Not sent: the operation that raised it was rolled back.' };
      }
      // THE RECORD HELD NOW, AND NOT THE ONE READ BEFORE THE SIGNATURE. Signing
      // may go to libuv's thread pool and take seconds, and in a service whose
      // request workers share the stream store another process's write can
      // REPLACE this record in the meantime — a PATCH, a pause, a poll's
      // counters. Editing the copy read above and writing it back would undo
      // that write; streams.touch() refuses to, so the edit would be lost
      // instead. See ssf_streams.ts's touch().
      record = streams.liveRecord(record);
      // COUNTED HERE, which is after the SET exists and before anybody knows
      // whether it will be delivered — because what /admin/caep-sessions
      // reports is what this transmitter SAID about a session, and a queued
      // event on a poll stream has been said. Whether it arrived is the
      // stream's own counters, three lines down, and conflating the two would
      // make a poll stream look like a transmitter that never says anything.
      // An automatic event whose operation rolls back after this line is
      // withdrawn from the queue and is still counted here (#3295).
      this.deps.caep.noteTransmitted(record, claims);
      // AND THE ACCOUNT REGISTER, on exactly the same terms. Neither call
      // knows about the other and each answers null for an event of the
      // other's vocabulary, which is what keeps this line from being a branch
      // naming a profile — the third vocabulary added a call and changed
      // nothing here.
      this.deps.risc.noteTransmitted(record, claims);
      // AND ON THE STREAM, per type. The line above counts what was said about
      // a SESSION; this counts what was said to a RECEIVER, and neither can be
      // derived from the other — the register keeps the last twenty-five
      // events per session and the stream keeps a total per type. See
      // countEvent().
      streams.countEvent(record, asked.uri);
      const entry = { jti: claims.jti, token: token, claims: claims,
        queuedAt: iso(), deliveredAt: '', counted: false };
      const queued: Json = streams.enqueue(record, entry);
      if (!queued.ok) {
        log.debug('Leaving SharedSignals.transmitNow(). Not queued.');
        return this.transmitRefused('STS-SSF-0030', record, uri, {
          ok: false, delivered: false, jti: claims.jti, token: token,
          claims: claims,
          why: 'The event was built and signed and NOT queued, because ' +
               queued.reason + '. A disabled stream drops what is waiting; ' +
               'a PAUSED one would have kept this.' });
      }
      audit.audit({ action: 'ssf.event.transmit', category: 'signals',
        protocol: 'SSF', channel: 'http', outcome: 'success',
        target: record.stream_id,
        summary: 'Queued ' + (events.EVENT_BY_URI[uri] || {} as Json).name +
          ' on ' + record.stream_id,
        detail: { jti: claims.jti, type: uri,
          subject: asked.subject
            ? subjects.describeSubject(asked.subject) : '' } });
      if (record.delivery.method !== streams.DELIVERY_PUSH) {
        streams.note(record, 'queued', 'Queued ' + claims.jti +
          ' for the receiver to poll.');
        log.debug('Leaving SharedSignals.transmitNow(). Queued for poll.');
        return { ok: true, delivered: false, jti: claims.jti, token: token,
          claims: claims,
          why: 'Queued. This is a poll stream, so nothing is sent until the ' +
               'receiver asks at ' + '/ssf/poll.' };
      }
      // -------------------------------------------------------------------
      // A PAUSED PUSH STREAM HOLDS WHAT IT IS GIVEN (#144, SSF 1.0 section
      // 8.1.2.1): "The Transmitter MUST NOT transmit events over the stream"
      // and "SHOULD hold any events it would have transmitted while paused".
      // Until 2026-09-22 a paused push stream was pushed to exactly like an
      // enabled one — the queue was kept and then POSTed anyway — so a
      // receiver that paused its stream went on receiving. The SET stays on
      // the queue and `drainHeld()` pushes it, in order, when the stream is
      // enabled again.
      //
      // The one exception is a verification event on a stream THIS
      // TRANSMITTER paused because its pushes were failing: that push is the
      // probe that finds out whether the receiver is back (see transmit()'s
      // dead-stream branch above), and holding it would keep the stream
      // paused for ever.
      // -------------------------------------------------------------------
      if (record.status !== 'enabled' &&
          !(record.pausedForHealth &&
            uri === events.SSF_PREFIX + 'verification')) {
        streams.note(record, 'held', 'Held ' + claims.jti + ': the stream ' +
          'is ' + record.status + ', and it is pushed when the stream is ' +
          'enabled again.');
        log.debug('Leaving SharedSignals.transmitNow(). Held on a ' +
                  record.status + ' push stream.');
        return { ok: true, delivered: false, held: true, jti: claims.jti,
          token: token, claims: claims,
          why: 'Held. This push stream is ' + record.status + ', so the ' +
               'event is kept and pushed when the stream is enabled ' +
               'again.' };
      }
      // ---------------------------------------------------------------
      // A SET A BUSINESS OPERATION RAISED IS PUSHED ONCE THAT OPERATION
      // COMMITS (ASVS 5.0.0 2.3.3, #1590 P6). Its queue entry is the
      // operation's write and goes with it if it is rolled back; a push
      // already under way would tell the receiver something that did not
      // happen. So inside a unit the push waits for `afterCommit()`, and
      // the answer says it is queued. An operator's own send (`now`) is
      // the operation, and goes at once.
      // ---------------------------------------------------------------
      if (!(options && options.now) && writeScope.current()) {
        writeScope.afterCommit(() => {
          log.debug('Entering transmitNow()\'s push after the commit.');
          const live: Json = streams.liveRecord(record) || record;
          this.pushEntry(live, entry, true).catch(function (e) {
            log.debug('Caught in transmitNow()\'s push after the commit: ' +
                      ((e && e.message) || e));
          });
          log.debug('Leaving transmitNow()\'s push after the commit.');
        });
        log.debug('Leaving SharedSignals.transmitNow(). Pushed after the ' +
                  'commit.');
        return { ok: true, delivered: false, deferred: true,
          jti: claims.jti, token: token, claims: claims,
          why: 'Queued, and pushed once the operation that raised it has ' +
               'committed.' };
      }
      return this.pushEntry(record, entry);
    }).catch((e): TransmitReport => {
      log.debug('Caught in SharedSignals.transmit(): ' +
                ((e && e.message) || e));
      if (e && e.unitRefused) {
        // NOT A SIGNATURE (the review of #2910): what was written before the
        // push could not be committed, so the push was not made. The event
        // stays queued with the rest of the operation's writes.
        log.warn(errorCodes.tag('STS-SSF-0168') + 'ssf: a Security Event ' +
                 'Token was not pushed, because what was written before ' +
                 'it could not be committed (' + e.message + ').');
        log.debug('Leaving SharedSignals.transmitNow(). Not committed.');
        return this.transmitRefused('STS-SSF-0168', record, uri, {
          ok: false, delivered: false, jti: '',
          why: 'The event was not pushed: what was written before it could ' +
               'not be stored just now. Try again.' }, 'error');
      }
      log.error(errorCodes.tag('STS-SSF-0031') +
                'ssf: a Security Event Token could not be signed: ' +
                e.message);
      log.debug('Leaving SharedSignals.transmitNow(). The signature failed.');
      return this.transmitRefused('STS-SSF-0031', record, uri, {
        ok: false, delivered: false, jti: '',
        why: 'The event could not be signed with ' +
             events.signingAlgorithm() + ': ' + e.message +
             '. Check ssf.signingAlgorithm.' }, 'error');
    });
  }

  // Whether `uri` is one of SSF's own two events. See transmit().
  /**
   * Says whether an event type is one of SSF's own two, `verification` and
   * `stream-updated`.
   *
   * @param uri - the event type URI
   * @returns true when it is
   */
  isPipeEvent(uri: string): boolean {
    const { log, events } = this.deps;
    log.debug('Entering SharedSignals.isPipeEvent().');
    log.debug('Leaving SharedSignals.isPipeEvent().');
    return uri === events.SSF_PREFIX + 'verification' ||
           uri === events.SSF_PREFIX + 'stream-updated';
  }

  // -------------------------------------------------------------------------
  // PUSH ONE QUEUED SET. What transmit() does after queueing, and what
  // drainHeld() does for each SET a paused stream held. The entry is on the
  // queue already; a delivery takes it off, a failure moves it to the
  // dead-letter queue. Never rejects.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // WHAT ONE RECEIVER IS SENT, WHERE ITS APPLICATION SAYS (2026-10-01).
  //
  // A CAEP or RISC payload is built once and fanned out to every stream that
  // takes it. Three of its members are OPTIONAL — `event_timestamp`,
  // `reason_admin` and `reason_user` (CAEP 1.0 section 2; RISC defines the
  // same three on the types that carry them) — so whether each is present,
  // and the language tag the reasons are keyed under, may differ between
  // receivers without either SET leaving the profile. `caep.ts` and
  // `risc.ts` keep what they were built from under a symbol, and a stream
  // whose owner overrides any of the three settings gets its own copy rebuilt
  // from it. A payload with no such record (a hand-built one, a type RISC
  // gives none of them) is sent as it is. Nothing about the SUBJECT or the
  // event's facts changes per stream: only optional members.
  // -------------------------------------------------------------------------
  /**
   * Returns the payload one stream is sent: the shared one, or a copy whose
   * optional common claims follow the owning application's overrides.
   *
   * @param record - the stream
   * @param payload - the payload as built for every stream
   * @returns the payload for this stream
   */
  private commonClaimsForStream(record: Json, payload: Json): Json {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.commonClaimsForStream().');
    const source = payload && payload[Symbol.for('sts.ssf.commonSource')];
    if (!source || (source.family !== 'caep' && source.family !== 'risc')) {
      log.debug('Leaving SharedSignals.commonClaimsForStream(). Shared.');
      return payload;
    }
    const family = source.family;
    const omit = streams.ownerSetting(record, family + '.omitEventTimestamp');
    const include = streams.ownerSetting(record, family + '.includeReasons');
    const tag = streams.ownerSetting(record, family + '.reasonLanguage');
    if (omit.source !== 'application' && include.source !== 'application' &&
        tag.source !== 'application') {
      log.debug('Leaving SharedSignals.commonClaimsForStream(). No ' +
                'override.');
      return payload;
    }
    const copy: Json = Object.assign({}, payload);
    delete copy.event_timestamp;
    delete copy.reason_admin;
    delete copy.reason_user;
    if (!omit.value) {
      copy.event_timestamp = source.eventTimestamp;
    }
    const language = String(tag.value || 'en');
    if (include.value) {
      // Objects keyed by a language tag, never strings — see caep.ts.
      if (source.reasonAdmin) {
        copy.reason_admin = { [language]: source.reasonAdmin };
      }
      if (source.reasonUser) {
        copy.reason_user = { [language]: source.reasonUser };
      }
    }
    log.debug('Leaving SharedSignals.commonClaimsForStream(). Rebuilt for ' +
              (omit.application || include.application || tag.application) +
              '.');
    return copy;
  }

  /**
   * The signing options for one stream's SETs: the algorithm its owning
   * application chose, or none (the setting decides). Every algorithm the
   * setting allows is one this transmitter publishes a key for in its JWKS.
   *
   * @param record - the stream
   * @returns `{ algorithm }`, or `{}`
   */
  private signingOptionsFor(record: Json): Json {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.signingOptionsFor().');
    const answer = streams.ownerSetting(record, 'ssf.signingAlgorithm');
    log.debug('Leaving SharedSignals.signingOptionsFor(). ' + answer.source);
    return answer.source === 'application'
      ? { algorithm: String(answer.value) } : {};
  }

  /**
   * The push options for one stream: its authorization header, and the
   * timeout and retries its owning application may set for it.
   *
   * @param record - the stream
   * @returns the options `ssf_http.ts`'s push doors take
   */
  private pushOptionsFor(record: Json): Json {
    const { log, streams, applications } = this.deps;
    log.debug('Entering SharedSignals.pushOptionsFor().');
    const out: Json = {
      authorizationHeader: record.delivery.authorization_header,
      // A client its own metadata document describes (#3516) names only
      // public addresses, here too.
      publicOnly: [record.createdBy, (record.ownerPerson || {}).client]
        .some(function (one: unknown): boolean {
          return applications.dialsPublicOnly(one);
        })
    };
    [['timeoutMs', 'ssf.pushTimeoutMs'], ['retries', 'ssf.pushRetries'],
     ['retryDelayMs', 'ssf.pushRetryDelayMs']].forEach(function (pair) {
      const answer = streams.ownerSetting(record, pair[1]);
      if (answer.source === 'application') {
        out[pair[0]] = Number(answer.value);
      }
    });
    log.debug('Leaving SharedSignals.pushOptionsFor().');
    return out;
  }

  /**
   * Pushes one queued SET to its stream's receiver.
   *
   * @param record - the stream
   * @param entry - the queue entry
   * @param committed - true when called after the operation that raised
   *   the SET committed: no unit is open, and nothing else is waited for
   * @returns the report
   */
  private pushEntry(record: Json, entry: Json, committed?: boolean):
      Promise<TransmitReport> {
    const { log, streams, transport } = this.deps;
    const { iso } = this.deps.helpers;
    log.debug('Entering SharedSignals.pushEntry(). ' + entry.jti);
    const claims = entry.claims;
    const token = entry.token;
    record.counters.pushCalls += 1;
    log.debug('Leaving SharedSignals.pushEntry().');
    // Through the retrying door, which with `ssf.pushRetries` at its default
    // of 0 is exactly one push — see ssf_http.ts.
    // WITH NO UNIT OPEN (#1590; rcbj, 2026-12-16): an operator's own send,
    // and a held queue pushed on re-enabling, are sent while the request is
    // being answered, because the answer reports the delivery and SSF 1.0
    // section 8.1.5 orders the event against the status change. What was
    // written before the push is committed first, the queued event included,
    // so one that cannot be committed is not sent.
    const send = () => {
      return transport.pushSetWithRetries(record.delivery.endpoint_url, token,
                                          this.pushOptionsFor(record));
    };
    // AFTER ITS OPERATION COMMITTED (the review of #2910): an after-commit
    // callback runs outside every unit, and the operation's own rows were
    // settled by its own commit. `outside()` with no unit waits for
    // everything this process has pending, so one unrelated row the store
    // refused stranded the SET on its queue with nothing to push it again.
    const sent = committed ? Promise.resolve().then(send)
      : writeScope.outside('ssf.push', send);
    return sent.then((result: Json): TransmitReport => {
      // The push was a network round trip, so the same reason as above.
      record = streams.liveRecord(record);
      record.lastPushAt = iso();
      if (result.ok) {
        record.counters.delivered += 1;
        entry.counted = true;
        entry.deliveredAt = iso();
        // Off the queue as ONE ROW'S DELETE — see ssf_streams.ts's `queued`.
        streams.dequeue(record, entry.jti);
        record.lastPushError = '';
        streams.note(record, 'push', 'Delivered ' + claims.jti + ' to ' +
          record.delivery.endpoint_url +
          (result.why ? ' — ' + result.why : ''));
        if (streams.notePushSuccess(record)) {
          this.streamRevived(record, 'a push of ' + claims.jti +
                                     ' was delivered');
        }
        log.debug('SharedSignals.pushEntry(): pushed ' + claims.jti + '.');
        return { ok: true, delivered: true, jti: claims.jti, token: token,
          claims: claims, status: result.status, why: result.why };
      }
      record.counters.failed += 1;
      record.lastPushError = result.why;
      // ---------------------------------------------------------------------
      // UNDELIVERABLE: OFF THE LIVE QUEUE AND ONTO THE DEAD-LETTER QUEUE
      // (2026-09-14), WITH NO LOG LINE AND NO AUDIT ROW OF ITS OWN.
      //
      // It stayed on the live queue "until somebody asks for it again", and
      // nobody did; and every failure wrote an `ssf.event.refused` audit row
      // whose code put a line in the service log — 30,698 of them in one
      // second on the run this was built for, when a sweep of expired
      // sessions revoked 1,398 sessions to twenty dead streams. The dead
      // letter carries the reason, the code and the receiver's status for
      // inspection, and the sweep logs ONE summary line of how many there
      // were. `ssf.pushRetries` has already been spent: a final failure.
      // ---------------------------------------------------------------------
      streams.dequeue(record, entry.jti);
      streams.addDeadLetter(record, entry, { why: result.why,
        errorCode: result.errorCode || 'STS-SSF-0032',
        status: result.status });
      const verdict: Json = streams.notePushFailure(record, result);
      if (verdict.declaredDead) {
        this.streamDeclaredDead(record, verdict.moved);
      }
      log.debug('SharedSignals.pushEntry(): the push of ' + claims.jti +
                ' failed; dead-lettered.');
      return { ok: false, delivered: false, deadLettered: true,
        jti: claims.jti, token: token,
        claims: claims, status: result.status, err: result.err,
        why: result.why };
    });
  }

  // -------------------------------------------------------------------------
  // PUSH WHAT A PAUSED STREAM HELD, IN THE ORDER IT WAS QUEUED (#144).
  //
  // SSF 1.0 section 8.1.2.1: held events are transmitted "in the order of time
  // that they were generated". One at a time, so the order on the wire is the
  // queue's; a failure dead-letters that SET and the rest still go, which is
  // what an individual push does too. Nothing happens on a poll stream — its
  // receiver collects what is waiting — or on a stream that is not enabled or
  // is dead.
  // -------------------------------------------------------------------------
  /**
   * Pushes what a paused push stream held, one at a time in the order it was
   * queued; nothing happens on a poll stream or one that is not enabled or is
   * dead.
   *
   * @param record - the stream
   * @returns a promise of `{ pushed, failed }`
   */
  drainHeld(record: Json): Promise<Json> {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.drainHeld(). ' + record.stream_id);
    const live: Json = streams.liveRecord(record);
    if (live.delivery.method !== streams.DELIVERY_PUSH ||
        live.status !== 'enabled' || streams.isDead(live)) {
      log.debug('Leaving SharedSignals.drainHeld(). Nothing to push.');
      return Promise.resolve({ pushed: 0, failed: 0 });
    }
    const waiting: Json[] = streams.queueOf(live);
    let pushed = 0;
    let failed = 0;
    let chain: Promise<unknown> = Promise.resolve();
    waiting.forEach((entry) => {
      chain = chain.then(() => {
        const now: Json = streams.liveRecord(live);
        if (now.status !== 'enabled' || streams.isDead(now)) {
          return null;
        }
        return this.pushEntry(now, entry).then(function (report) {
          if (report.delivered) {
            pushed += 1;
          } else {
            failed += 1;
          }
        });
      });
    });
    log.debug('Leaving SharedSignals.drainHeld(). ' + waiting.length +
              ' held.');
    return chain.then(function () {
      return { pushed: pushed, failed: failed };
    });
  }

  // A verification event this transmitter decided to send (section 8.1.4),
  // with no state (8.1.4.2). The console's Verify and the scheduler's
  // `ssf.verificationEveryS` both come here. Never rejects.
  /**
   * Sends a transmitter-initiated verification event (SSF 1.0 section 8.1.4)
   * with no state.
   *
   * @param record - the stream
   * @returns a promise of the transmission's report; it never rejects
   */
  transmitterVerification(record: Json): Promise<TransmitReport> {
    const { log, events, streams } = this.deps;
    log.debug('Entering SharedSignals.transmitterVerification(). ' +
              record.stream_id);
    record.lastTransmitterVerificationAt = Math.floor(Date.now() / 1000);
    streams.touchAside(record);
    log.debug('Leaving SharedSignals.transmitterVerification().');
    // An operator's send: the send is the operation, so it goes now and
    // its answer says whether it arrived (#1590 P6).
    return this.transmit(record, { uri: events.SSF_PREFIX + 'verification',
                                   payload: {}, now: true });
  }

  // -------------------------------------------------------------------------
  // CHANGE A STREAM'S STATUS, AND TELL ITS RECEIVER IN THE ORDER SSF 1.0
  // SECTION 8.1.5 REQUIRES (#144, 2026-09-22).
  //
  // "If a Transmitter decides to change the status of an Event Stream from
  // enabled to either paused or disabled, then the Transmitter MUST send this
  // event to the Receiver BEFORE stopping the stream"; from paused or disabled
  // to enabled it "MUST send this event to the Receiver UPON RE-ENABLING the
  // stream". Until this date every path set the status first and transmitted
  // afterwards — so a disable dropped the queue before the event could go, and
  // a pause held (or, on push, wrongly pushed) the event that announced it.
  //
  // So: stopping (to paused or disabled, from whatever it was) transmits first
  // and changes the status once that transmission has settled; enabling
  // changes the status first, then transmits, then
  // pushes what a paused push stream held. Every door that changes a status —
  // the receiver's POST /ssf/status, the console and /admin-api, the
  // inactivity timeout and a dead stream — comes through here, so none of them
  // can get the order wrong. A change to the status the stream already has
  // sends nothing: there is no update to announce.
  //
  // Resolves `{ ok, errors, stream, report }`; never rejects.
  // -------------------------------------------------------------------------
  /**
   * Changes a stream's status and tells its receiver in SSF 1.0 section 8.1.5's
   * order: stopping transmits `stream-updated` first and then changes the
   * status; enabling changes it, transmits, and pushes what a paused stream
   * held. No change sends nothing.
   *
   * @param record - the stream
   * @param status - `enabled`, `paused` or `disabled`
   * @param reason - why, for the event and the stream's log
   * @param options - `forHealth`, for a pause this transmitter made because
   * the receiver is unhealthy
   * @returns a promise of `{ ok, errors, stream, report }`; it never rejects
   */
  changeStatus(record: Json, status: string, reason: string,
               options?: Json): Promise<Json> {
    const { log, events, streams } = this.deps;
    log.debug('Entering SharedSignals.changeStatus(). ' + record.stream_id +
              ' -> ' + status);
    const opts = options || {};
    if (events.STATUSES.indexOf(status) < 0) {
      log.debug('Leaving SharedSignals.changeStatus(). Unknown status.');
      return Promise.resolve({ ok: false, stream: null, report: null,
        errors: ['"' + String(status) + '" is not a stream status. SSF 1.0 ' +
          'section 8.1.2 defines ' + events.STATUSES.join(', ') + '.'] });
    }
    const before = record.status;
    const announce = (stream: Json): Promise<TransmitReport> => {
      log.debug('Entering announce().');
      log.debug('Leaving announce().');
      return this.transmit(stream, {
        uri: events.SSF_PREFIX + 'stream-updated',
        payload: { status: status,
          reason: reason || 'set at ' + this.deps.helpers.iso() },
        // Its answer reports the delivery; see transmitterVerification().
        now: true });
    };
    const apply = (): Json => {
      log.debug('Entering apply().');
      const changed: Json = streams.setStatus(record.stream_id, status,
                                              reason);
      if (changed.ok) {
        changed.stream.pausedForHealth = !!opts.forHealth &&
                                         status !== 'enabled';
        streams.touch(changed.stream);
      }
      log.debug('Leaving apply().');
      return changed;
    };
    if (before === status) {
      const same: Json = apply();
      log.debug('Leaving SharedSignals.changeStatus(). Unchanged.');
      return Promise.resolve({ ok: same.ok, errors: same.errors,
        stream: same.stream, report: null });
    }
    // TOWARDS A STOP — from enabled, which section 8.1.5 requires, and from
    // paused to disabled as well, since a disabled stream queues nothing and
    // could never carry the announcement afterwards.
    if (status !== 'enabled') {
      log.debug('Leaving SharedSignals.changeStatus(). Announcing, then ' +
                'stopping.');
      return announce(record).then(function (report) {
        const changed: Json = apply();
        return { ok: changed.ok, errors: changed.errors,
                 stream: changed.stream, report: report };
      });
    }
    const changed: Json = apply();
    if (!changed.ok) {
      log.debug('Leaving SharedSignals.changeStatus(). Refused.');
      return Promise.resolve({ ok: false, errors: changed.errors,
        stream: null, report: null });
    }
    log.debug('Leaving SharedSignals.changeStatus(). Changed, then ' +
              'announcing.');
    return announce(changed.stream).then((report) => {
      const done = status === 'enabled' ? this.drainHeld(changed.stream)
                                        : Promise.resolve(null);
      return done.then(function () {
        return { ok: true, errors: [], stream: changed.stream,
                 report: report };
      });
    });
  }

  // -------------------------------------------------------------------------
  // A STREAM THIS TRANSMITTER DELETES, TOLD FIRST (#245). SSF 1.0 has no
  // event for a deleted stream, and the receiver did not ask for it — the
  // console, `/admin-api` and `ssf.inactivityAction: delete` are the
  // transmitter's own doors — so the one notice available is sent first:
  // `stream-updated` with status `disabled` and the reason, through
  // `changeStatus()`, which transmits BEFORE it stops the stream (section
  // 8.1.5). Only then is the stream removed. What that notice can reach is
  // the delivery's to decide: a push is attempted and settled before the
  // removal; on a poll stream the SET is queued and leaves with the stream,
  // as it does for every disable, unless the receiver polls in between. A
  // stream already disabled was told when it was disabled, and is removed.
  // The receiver's own `DELETE /ssf/stream` sends nothing: it asked.
  // Resolves when the stream is gone; never rejects.
  // -------------------------------------------------------------------------
  /**
   * Deletes a stream this transmitter decided to remove, after telling its
   * receiver `stream-updated` `disabled` through `changeStatus()`.
   *
   * @param record - the stream
   * @param reason - why
   * @returns a promise that resolves when the stream is gone; it never
   * rejects
   */
  retireStream(record: Json, reason: string): Promise<void> {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.retireStream(). ' +
              (record && record.stream_id));
    if (!record || !record.stream_id) {
      log.debug('Leaving SharedSignals.retireStream(). No stream.');
      return Promise.resolve();
    }
    const id = String(record.stream_id);
    const told = record.status === 'disabled' || streams.isInternal(record)
      ? Promise.resolve(null)
      : this.changeStatus(record, 'disabled', reason);
    log.debug('Leaving SharedSignals.retireStream().');
    return told.then(function (): void {
      streams.removeStream(id);
    }, function (e: Json): void {
      log.debug('Caught in SharedSignals.retireStream(): ' +
                ((e && e.message) || e));
      // The notice failed; the stream goes anyway, which is what was asked.
      streams.removeStream(id);
    });
  }

  // -------------------------------------------------------------------------
  // A STREAM DECLARED DEAD, AND ONE REVIVED (2026-09-14). One audit row and
  // one log line for each — the only per-stream lines this machinery writes.
  // -------------------------------------------------------------------------
  private streamDeclaredDead(record: Json, moved: number): void {
    const { log, realms, ssfCluster } = this.deps;
    log.debug('Entering SharedSignals.streamDeclaredDead(). ' +
              record.stream_id);
    // ONCE FOR THE CLUSTER (2026-09-14, #46): two nodes pushing to one dead
    // receiver both cross the timeout. See ssf_cluster.ts's transitionOnce().
    // What is captured is what the row says NOW, before any await.
    const realmId = realms.currentId();
    const reason = record.deadReason || '?';
    const endpoint = record.delivery.endpoint_url;
    const streamId = record.stream_id;
    ssfCluster.transitionOnce('dead', streamId, () => {
      this.reportStreamDead(streamId, realmId, endpoint, moved, reason);
      // A DEAD STREAM IS PAUSED, AND THE RECEIVER IS TOLD (#144). Its SETs
      // were already going to the dead-letter queue rather than to it, which
      // is this transmitter stopping updates "independently of an update
      // request from a Receiver" — and SSF 1.0 section 8.1.2 says that MUST
      // be announced with a stream-updated event. So it is a status change
      // like any other, through changeStatus(): the announcement is attempted
      // first (and, the stream being dead, lands on the dead-letter queue
      // with the rest), then the stream is paused. `pausedForHealth` says it
      // was this and not the receiver, so a revival enables it again and an
      // operator's or receiver's own pause is never undone by one.
      const live: Json = this.deps.streams.getStream(streamId);
      if (live && live.status === 'enabled') {
        this.changeStatus(live, 'paused', 'The transmitter cannot deliver to ' +
          'this stream: its pushes have all failed for ' +
          this.deps.config.value('ssf.deadStreamTimeoutS') + 's (' + reason +
          ')', { forHealth: true }).then(function (changed: Json) {
          log.debug('SharedSignals.streamDeclaredDead(): ' + streamId +
                    (changed.ok ? ' paused' : ' not paused: ' +
                     changed.errors.join(' ')));
        });
      }
    });
    log.debug('Leaving SharedSignals.streamDeclaredDead().');
  }

  private reportStreamDead(streamId: string, realmId: string,
                           endpoint: string, moved: number,
                           reason: string): void {
    const { log, audit, config } = this.deps;
    log.debug('Entering SharedSignals.reportStreamDead(). ' + streamId);
    // The audit row's code writes the one log line (audit.js's logFailure()).
    audit.audit({ action: 'ssf.stream.dead', category: 'signals',
      protocol: 'SSF', channel: 'http', outcome: 'failure',
      errorCode: 'STS-SSF-0093', target: streamId,
      summary: 'ssf: stream ' + streamId + ' in the "' +
        realmId + '" realm was declared DEAD after ' +
        config.value('ssf.deadStreamTimeoutS') + 's of failed pushes to ' +
        endpoint + '; ' + moved + ' waiting SET(s) moved ' +
        'to its dead-letter queue and nothing more is pushed until a probe ' +
        'or an operator revives it. Last failure: ' + reason,
      detail: { endpoint: endpoint, moved: moved, why: reason } });
    log.debug('Leaving SharedSignals.reportStreamDead().');
  }

  private streamRevived(record: Json, how: string): void {
    const { log, audit, realms, ssfCluster } = this.deps;
    log.debug('Entering SharedSignals.streamRevived(). ' + record.stream_id);
    const streamId = record.stream_id;
    const realmId = realms.currentId();
    // Once for the cluster, for streamDeclaredDead()'s reason.
    ssfCluster.transitionOnce('revived', streamId, () => {
      audit.audit({ action: 'ssf.stream.revived', category: 'signals',
        protocol: 'SSF', channel: 'http', outcome: 'success',
        target: streamId,
        summary: 'The dead stream ' + streamId + ' was revived: ' + how });
      log.info('ssf: stream ' + streamId + ' in the "' + realmId +
               '" realm is alive again (' + how + ') and is pushed to as ' +
               'before.');
      // ENABLED AGAIN, AND ANNOUNCED (section 8.1.5: "MUST send this event to
      // the Receiver upon re-enabling the stream") — but only a stream THIS
      // TRANSMITTER paused for its health. What it held while paused is then
      // pushed, in order.
      const live: Json = this.deps.streams.getStream(streamId);
      if (live && live.status === 'paused' && live.pausedForHealth) {
        this.changeStatus(live, 'enabled', 'The receiver is reachable ' +
          'again (' + how + ')').then(function (changed: Json) {
          log.debug('SharedSignals.streamRevived(): ' + streamId +
                    (changed.ok ? ' enabled' : ' not enabled: ' +
                     changed.errors.join(' ')));
        });
      }
    });
    log.debug('Leaving SharedSignals.streamRevived().');
  }

  // -------------------------------------------------------------------------
  // THE SWEEP (2026-09-14): per process, every `ssf.deadLetterSweepS`, in
  // every realm — delete expired dead letters, probe the dead streams that are
  // due, and log ONE line per realm summarising what was dead-lettered since
  // the last sweep. It is the only place an undeliverable SET is logged.
  //
  // **EVERY PROCESS SWEEPS.** The dead-letter store is shared, so a delete
  // made twice is a no-op; the counts being summarised are each process's
  // own, so four processes log four lines about four different sets of
  // pushes. A probe sets `nextProbeAtMs` on the record before it pushes, which
  // replicates, so processes rarely probe the same stream in the same period
  // — and one extra probe is harmless.
  //
  // **BUT IN ACTIVE-ACTIVE MODE ONE PROCESS PROBES (2026-09-14, #46).**
  // "Rarely" was a replication interval inside one container and became every
  // node at once across several, each probe a signed push at a receiver
  // already known to be down, and each half-open decision a whole-record
  // write the others could revert. `ssfCluster.leadsProbes()` names one front
  // process for the cluster; every other process still sweeps its letters and
  // logs its summary.
  // -------------------------------------------------------------------------
  private probeDeadStream(record: Json, now: number): Promise<boolean> {
    const { log, config, realms, streams, events, transport } = this.deps;
    log.debug('Entering SharedSignals.probeDeadStream(). ' + record.stream_id);
    const timeout = Number(config.value('ssf.deadStreamTimeoutS')) * 1000;
    record.nextProbeAtMs = now + (timeout > 0 ? timeout : 300000);
    record.healthAtMs = now;
    streams.touchAside(record);
    const oldest: Json = streams.deadLettersOf(record)[0];
    if (!oldest) {
      streams.halfOpen(record, now);
      log.info('ssf: stream ' + record.stream_id + ' in the "' +
               realms.currentId() + '" realm is dead with nothing left to ' +
               'probe with; its next SET will be pushed as the probe.');
      log.debug('Leaving SharedSignals.probeDeadStream(). Half-open.');
      return Promise.resolve(false);
    }
    const signed: Promise<string> = oldest.token
      ? Promise.resolve(oldest.token)
      : events.signSet(oldest.claims, this.signingOptionsFor(record));
    log.debug('Leaving SharedSignals.probeDeadStream(). Probing with ' +
              oldest.jti + '.');
    return signed.then((token: string) => {
      return transport.pushSetGated(record.delivery.endpoint_url, token,
                                    this.pushOptionsFor(record));
    }).then((result: Json) => {
      const live: Json = streams.liveRecord(record);
      if (!result.ok) {
        log.debug('SharedSignals.probeDeadStream(): ' + live.stream_id +
                  ' is still dead: ' + result.why);
        return false;
      }
      streams.removeDeadLetter(live, oldest.jti);
      live.counters.delivered += 1;
      if (streams.notePushSuccess(live)) {
        this.streamRevived(live, 'a probe push of the dead letter ' +
                                 oldest.jti + ' was delivered');
      }
      return true;
    }).catch(function (e) {
      log.debug('Caught in SharedSignals.probeDeadStream(): ' +
                ((e && e.message) || e));
      return false;
    });
  }

  private sweepSignalsRealm(now: number): Promise<Json> {
    const { log, realms, streams, errorCodes, ssfCluster,
            deadLetterReport } = this.deps;
    log.debug('Entering SharedSignals.sweepSignalsRealm(). ' +
              realms.currentId());
    const summary: Json = streams.sweepDeadLetters(now);
    const dead = streams.listStreams().filter(function (record) {
      return record.delivery.method === streams.DELIVERY_PUSH &&
             streams.isDead(record);
    });
    if (summary.letters || summary.trimmed) {
      const top = summary.byStream.sort(function (a, b) {
        return b[1] - a[1];
      }).slice(0, 5).map(function (pair) {
        return pair[0] + ' ' + pair[1];
      }).join(', ');
      log.warn(errorCodes.tag('STS-SSF-0094') + 'ssf: ' + summary.letters +
               ' Security Event Token(s) could not be delivered in the "' +
               realms.currentId() + '" realm since the last sweep and are ' +
               'on dead-letter queues (' + summary.byStream.length +
               ' stream(s)' +
               (top ? '; most: ' + top : '') + '; by code: ' +
               summary.byCode.map(function (pair) {
                 return pair[0] + ' ' + pair[1];
               }).join(', ') + '). ' + summary.held + ' dead letter(s) ' +
               'held, ' + summary.expired + ' expired and deleted, ' +
               summary.trimmed + ' deleted over ' +
               'ssf.deadLetterMaxPerStream; ' + dead.length +
               ' dead stream(s). Inspect them on /admin/ssf.');
    } else if (summary.expired || summary.orphaned) {
      // Nothing failed. This count is debug while the sweep is a scheduler
      // job (common/job_log.ts). A delivery failure is the warning above.
      log.info('ssf: ' + summary.expired + ' dead letter(s) older than ' +
               'ssf.deadLetterRetentionS and ' + summary.orphaned + ' of ' +
               'deleted streams were removed in the "' + realms.currentId() +
               '" realm; ' + summary.held + ' held.');
    }
    const due = ssfCluster.leadsProbes() ? dead.filter(function (record) {
      return !(Number(record.nextProbeAtMs) > now);
    }) : [];
    // THE MONITORING PAGE'S SWEEP HISTORY. Noted here and not in
    // `sweepDeadLetters()`, because the dead-stream and probe counts are only
    // known here — and before the probes run, so a probe that throws cannot
    // leave a sweep unrecorded.
    deadLetterReport.noteSweep(summary, { nowMs: now,
                                          deadStreams: dead.length,
                                          probes: due.length });
    log.debug('Leaving SharedSignals.sweepSignalsRealm(). ' + due.length +
              ' probe(s).');
    return Promise.all(due.map((record) => {
      return this.probeDeadStream(record, now);
    })).then(function () {
      return summary;
    });
  }

  /**
   * Runs the dead-letter sweep in every realm, one after another; a realm whose
   * sweep fails is logged and the rest go on.
   *
   * @returns a promise that settles when every realm is swept
   */
  sweepSignals(): Promise<unknown> {
    const { log, realms, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.sweepSignals().');
    const now = Date.now();
    const all = realms.list();
    let chain: Promise<unknown> = Promise.resolve();
    // A TURN OF THE EVENT LOOP BETWEEN REALMS (#704). The chain is
    // promises, which settle in microtasks: a realm whose sweep had no probe
    // to await went straight on to the next, so every realm's walk of its
    // dead letters ran in one turn of the process running the job.
    all.forEach((realm, i) => {
      if (i > 0) {
        chain = chain.then(function (): Promise<void> {
          return new Promise(function (resolve: () => void): void {
            setImmediate(resolve);
          });
        });
      }
      chain = chain.then(() => {
        return realms.run(realm, () => {
          try {
            return this.sweepSignalsRealm(now);
          } catch (e) {
            log.debug('Caught in SharedSignals.sweepSignals(): ' +
                      ((e && e.message) || e));
            log.error(errorCodes.tag('STS-SSF-0097') + 'ssf: the ' +
                      'dead-letter sweep failed in the "' + realm.id +
                      '" realm: ' + ((e && e.message) || e));
            return null;
          }
        });
      });
    });
    log.debug('Leaving SharedSignals.sweepSignals(). ' + all.length +
              ' realm(s).');
    return chain.catch(function (e) {
      log.error(errorCodes.tag('STS-SSF-0097') + 'ssf: the dead-letter ' +
                'sweep failed: ' + ((e && e.message) || e));
    });
  }

  // THE SWEEP IS A SCHEDULER JOB (#49 P5): `ssf.dead-letter-sweep`, a
  // PER-PROCESS job every `ssf.deadLetterSweepS` — each process still sweeps,
  // as it did on a timer of its own, because what it reports is its OWN: the
  // SETs this process dead-lettered since its last sweep, and the monitoring
  // page's sweep history. The part that must happen once — probing a dead
  // stream — was already gated to one node (`ssfCluster.leadsProbes()`), and
  // deleting an expired dead letter is idempotent. Registered by the wire
  // step, once per process.
  /**
   * Registers the per-process `ssf.dead-letter-sweep` scheduler job, once.
   */
  scheduleSweep(): void {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.scheduleSweep().');
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(SWEEP_JOB)) {
      log.debug('Leaving SharedSignals.scheduleSweep(). Registered.');
      return;
    }
    scheduler.register({
      id: SWEEP_JOB,
      title: 'Shared Signals dead-letter sweep',
      describe: 'Deletes this process\'s expired dead letters, probes dead ' +
                'streams that are due (one node only) and logs the summary ' +
                'of what was dead-lettered since the last sweep.',
      owner: 'ssf/ssf.ts',
      kind: 'per-process',
      everySetting: 'ssf.deadLetterSweepS', everySettingUnit: 's',
      run: () => {
        return this.sweepSignals().then(function () {
          return { swept: true };
        });
      }
    });
    log.debug('Leaving SharedSignals.scheduleSweep(). On the scheduler.');
  }


  // -------------------------------------------------------------------------
  // STREAM MAINTENANCE (#144, 2026-09-22): SSF 1.0 section 8.1.1's
  // `inactivity_timeout` and section 8.1.4's transmitter-initiated
  // verification, as ONE scheduler job — rcbj's rule that anything periodic
  // is a job on `cluster/scheduler.ts` and nothing starts a timer of its own.
  //
  // A CLUSTER job, per REALM: a stream is shared by every node, so pausing
  // it or verifying it is done once for the cluster, and each realm's streams
  // are its own. Off while both settings are 0, which is the default — see
  // `ssf.inactivityTimeoutS` for why a timeout is not on by default.
  //
  // This service's own two receiver streams are left alone by both halves:
  // they have no remote receiver whose activity could be observed, and a
  // verification event to one lands in an inbox page as noise.
  // -------------------------------------------------------------------------
  /**
   * Runs stream maintenance in the ambient realm: applies
   * `ssf.inactivityAction` to a stream idle past `ssf.inactivityTimeoutS`, and
   * sends a transmitter verification every `ssf.verificationEveryS`. This
   * service's own receiver streams are left alone.
   *
   * @param nowSecOverride - the current time in seconds, for tests
   * @returns a promise of what was done
   */
  maintainStreams(nowSecOverride?: number): Promise<Json> {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.maintainStreams().');
    const now = typeof nowSecOverride === 'number' ? nowSecOverride
      : Math.floor(Date.now() / 1000);
    const summary: Json = { inactive: 0, verified: 0, streams: 0 };
    const work: Promise<unknown>[] = [];
    streams.listStreams().forEach((record: Json) => {
      if (streams.isInternal(record)) {
        return;
      }
      summary.streams += 1;
      // EACH STREAM'S OWN VALUES (2026-10-01): the owning application may
      // override all three for its streams (`ssfSettingFor()`).
      const timeout = streams.inactivityTimeout(record);
      const everyValue = Number(streams.ownerSetting(record,
        'ssf.verificationEveryS').value);
      const every = Number.isFinite(everyValue) && everyValue > 0
        ? Math.floor(everyValue) : 0;
      // `inactivityAction()` (#1094): a person's poll stream timed out by
      // its own default takes that default's action.
      const action = streams.inactivityAction(record);
      const idle = now - Number(record.lastActivityAt ||
        Math.floor(Date.parse(record.createdAt || '') / 1000) || now);
      if (timeout && idle >= timeout) {
        if (action === 'delete') {
          summary.inactive += 1;
          work.push(this.retireStream(record, 'No activity from the ' +
            'receiver for ' + idle + 's; the stream\'s inactivity_timeout ' +
            'is ' + timeout + 's, and this transmitter deletes such a ' +
            'stream (ssf.inactivityAction)').then(() => {
            this.deps.audit.audit({ action: 'ssf.stream.delete',
              category: 'signals', protocol: 'SSF', channel: 'internal',
              target: record.stream_id,
              summary: 'A Shared Signals stream was deleted after ' + idle +
                's with no activity from its receiver ' +
                '(ssf.inactivityTimeoutS)' });
          }));
          return;
        }
        const target = action === 'disable' ? 'disabled' : 'paused';
        if (record.status === 'enabled' ||
            (target === 'disabled' && record.status !== 'disabled')) {
          summary.inactive += 1;
          work.push(this.changeStatus(record, target, 'No activity from ' +
            'the receiver for ' + idle + 's; the stream\'s ' +
            'inactivity_timeout is ' + timeout + 's').then((changed: Json) => {
            this.deps.audit.audit({ action: 'ssf.stream.status',
              category: 'signals', protocol: 'SSF', channel: 'internal',
              target: record.stream_id,
              summary: 'The stream is now ' + target + ': inactive for ' +
                idle + 's (ssf.inactivityTimeoutS)',
              detail: { ok: changed.ok } });
          }));
        }
        return;
      }
      if (every && record.status === 'enabled') {
        const last = Number(record.lastTransmitterVerificationAt ||
          Math.floor(Date.parse(record.createdAt || '') / 1000) || 0);
        if (now - last >= every) {
          summary.verified += 1;
          work.push(this.transmitterVerification(record));
        }
      }
    });
    log.debug('Leaving SharedSignals.maintainStreams(). ' +
              JSON.stringify(summary));
    return Promise.all(work).then(function () {
      return summary;
    });
  }

  /**
   * Registers the per-realm cluster scheduler job for stream maintenance, once.
   */
  scheduleMaintenance(): void {
    const { log, config } = this.deps;
    log.debug('Entering SharedSignals.scheduleMaintenance().');
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(MAINTENANCE_JOB)) {
      log.debug('Leaving SharedSignals.scheduleMaintenance(). Registered.');
      return;
    }
    scheduler.register({
      id: MAINTENANCE_JOB,
      title: 'Shared Signals stream maintenance',
      describe: 'Pauses, disables or deletes a stream whose receiver has ' +
                'been inactive for ssf.inactivityTimeoutS (SSF 1.0 section ' +
                '8.1.1), announcing a pause or disable with a stream-updated ' +
                'event first, and sends a verification event to every ' +
                'enabled stream that has had none from this transmitter for ' +
                'ssf.verificationEveryS (section 8.1.4).',
      owner: 'ssf/ssf.ts',
      kind: 'cluster',
      scope: 'realm',
      everySetting: 'ssf.streamMaintenanceSweepS', everySettingUnit: 's',
      off: () => {
        // Off only while BOTH are 0 for every stream: an application may
        // turn either on for its own streams when the setting is 0.
        const streams = this.deps.streams;
        // `inactivityTimeout()` and not the setting (#1094), so a person's
        // poll stream under its own default keeps the job on.
        const anyStream = streams.listStreams().some((record: Json) => {
          return !streams.isInternal(record) &&
            (streams.inactivityTimeout(record) > 0 ||
             Number(streams.ownerSetting(record,
               'ssf.verificationEveryS').value) > 0);
        });
        return !anyStream && !Number(config.value('ssf.inactivityTimeoutS')) &&
               !Number(config.value('ssf.verificationEveryS'))
          ? 'ssf.inactivityTimeoutS and ssf.verificationEveryS are both 0, ' +
            'no application sets either for its streams, and no person ' +
            'holds a poll stream'
          : '';
      },
      run: () => {
        return this.maintainStreams();
      }
    });
    log.debug('Leaving SharedSignals.scheduleMaintenance(). On the ' +
              'scheduler.');
  }

  // -------------------------------------------------------------------------
  // RISC SECTION 2.8's DELAY, AS A SCHEDULER JOB (#146). An account holder who
  // opts out on /portal/signals is in opt-out-initiated until
  // risc.optOutDelayHours has passed; this job sends opt-out-effective for
  // each such account, which moves the register to opt-out. A cluster job, per
  // realm: the register is a store every node shares, and one node sending the
  // event is the point. Every five minutes, so the delay is honoured to within
  // that.
  // -------------------------------------------------------------------------
  /**
   * Registers the per-realm cluster scheduler job that makes RISC opt-outs
   * effective after `risc.optOutDelayHours`, once.
   */
  scheduleOptOuts(): void {
    const { log, config } = this.deps;
    log.debug('Entering SharedSignals.scheduleOptOuts().');
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(OPT_OUT_JOB)) {
      log.debug('Leaving SharedSignals.scheduleOptOuts(). Registered.');
      return;
    }
    scheduler.register({
      id: OPT_OUT_JOB,
      title: 'RISC opt-outs becoming effective',
      describe: 'Sends RISC opt-out-effective for every account whose ' +
                'holder opted out on /portal/signals at least ' +
                'risc.optOutDelayHours ago and did not cancel (RISC 1.0 ' +
                'section 2.8), which moves the account to the opt-out ' +
                'state. It first deletes the register\'s day-old markers.',
      owner: 'ssf/ssf.ts',
      kind: 'cluster',
      scope: 'realm',
      everyMs: function () {
        return 5 * 60 * 1000;
      },
      off: function () {
        return config.value('risc.enabled') === false ? 'risc.enabled is off'
                                                      : '';
      },
      run: () => {
        return this.makeOptOutsEffective();
      }
    });
    log.debug('Leaving SharedSignals.scheduleOptOuts(). On the scheduler.');
  }

  // -------------------------------------------------------------------------
  // THIS SERVICE'S OWN TWO RECEIVERS COLLECT BY POLL (#771), AS A SCHEDULER
  // JOB — rcbj's rule that anything periodic is one. `ssf/ssf_receivers.ts`
  // carries the argument for poll; this is only its clock.
  //
  // A CLUSTER job, once for the service: a SET is collected and acknowledged
  // once, and a run that walks every realm itself dials only the streams
  // with something waiting, where a per-realm job would claim a slot per
  // realm every second to find most of them empty. Its body is handed to a
  // request worker (#408), so neither the polls' verification nor what a
  // received signal ends runs on the front process's thread. `nice` 0: it is
  // the latency of a revocation reaching a surface, and a busy worker is
  // exactly when there is most to collect.
  // -------------------------------------------------------------------------
  /**
   * Registers the `ssf.internal-poll` cluster scheduler job, once.
   */
  scheduleInternalPoll(): void {
    const { log, config, receivers } = this.deps;
    log.debug('Entering SharedSignals.scheduleInternalPoll().');
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(INTERNAL_POLL_JOB)) {
      log.debug('Leaving SharedSignals.scheduleInternalPoll(). Registered.');
      return;
    }
    scheduler.register({
      id: INTERNAL_POLL_JOB,
      title: 'Console and portal Shared Signals poll',
      describe: 'This service\'s own admin console and user portal collect ' +
                'the Security Event Tokens waiting on their streams, in ' +
                'every realm, over RFC 8936 poll from /ssf/poll — verified, ' +
                'recorded, acted on and acknowledged (#771).',
      owner: 'ssf/ssf.ts',
      kind: 'cluster',
      everySetting: 'ssf.internalPollMs', everySettingUnit: 'ms',
      nice: 0,
      off: function () {
        return !config.value('ssf.enabled') ? 'ssf.enabled is off'
          : (!config.value('ssf.internalReceivers')
            ? 'ssf.internalReceivers is off' : '');
      },
      run: function (ctx: any) {
        return receivers.pollAll(ctx);
      }
    });
    log.debug('Leaving SharedSignals.scheduleInternalPoll(). On the ' +
              'scheduler.');
  }

  /**
   * Registers the `ssf.owed-signals` cluster scheduler job, once.
   */
  scheduleOwedSignals(): void {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.scheduleOwedSignals().');
    const scheduler = require('../cluster/scheduler');
    if (!scheduler.job(OWED_SIGNALS_JOB)) {
      scheduler.register({
        id: OWED_SIGNALS_JOB,
        title: 'Received signals that are still to be decided on',
        describe: 'Decides again on every Security Event Token this ' +
                  'service received, from itself or from a federation ' +
                  'partner, that the signal-response policy could not ' +
                  'answer when it arrived, and takes each reaction once.',
        owner: 'ssf/ssf.ts',
        kind: 'cluster',
        everyMs: function () {
          return SsfProperties.OWED_SIGNALS_EVERY_MS;
        },
        run: () => {
          return this.answerOwedSignals();
        }
      });
    }
    log.debug('Leaving SharedSignals.scheduleOwedSignals().');
  }

  /**
   * The `ssf.owed-signals` job's body: every receiver something waits for,
   * in every realm.
   *
   * @returns a promise of the totals
   */
  async answerOwedSignals(): Promise<Json> {
    const { log, realms, errorCodes, receivers } = this.deps;
    log.debug('Entering SharedSignals.answerOwedSignals().');
    const total = { answered: 0, owed: 0 };
    for (const realm of realms.list()) {
      await realms.run(realm, async function () {
        for (const receiver of require('./owed_signals').receivers()) {
          try {
            const one = receiver.indexOf(FEDERATION) === 0
              ? await require('./ssf_transmitters')
                .answerOwed(receiver.slice(FEDERATION.length))
              : await receivers.answerOwed(receiver);
            total.answered += one.answered;
            total.owed += one.owed;
          } catch (e) {
            log.error(errorCodes.tag('STS-SSF-0173') + 'ssf: what waits ' +
                      'for ' + receiver + ' could not be decided on: ' +
                      ((e && e.message) || e));
          }
        }
      });
    }
    log.debug('Leaving SharedSignals.answerOwedSignals(). ' +
              JSON.stringify(total));
    return total;
  }

  // The job's body: one opt-out-effective per account that is due.
  /**
   * Sends `opt-out-effective` for each account whose opt-out delay has passed.
   *
   * @returns a promise of what was sent
   */
  makeOptOutsEffective(): Promise<Json> {
    const { log, risc } = this.deps;
    log.debug('Entering SharedSignals.makeOptOutsEffective().');
    // The register's day-old markers go first (#2841).
    const purged = risc.purgeMarkers();
    const due = risc.optOutsDue();
    log.debug('Leaving SharedSignals.makeOptOutsEffective(). ' + due.length +
              ' due.');
    return Promise.all(due.map((username) => {
      return this.emitRiscAccountAct({ username: username,
        act: 'optOutEffective',
        reasonAdmin: 'The opt-out ' + username + ' asked for took effect ' +
                     'after risc.optOutDelayHours.' });
    })).then((results) => {
      return { effective: due.length, markersPurged: purged,
               results: results };
    });
  }

  // -------------------------------------------------------------------------
  // `ssf.delivery` (#46 section 6), AT REQUIRE TIME like every capability —
  // the code being loaded is the capability (cluster/CLAUDE.md). What it
  // stands for, and where each half is: an acknowledged SET is not delivered
  // again by another node (the barrier for a sequential ack then poll, and
  // `ssf_streams.ts`'s poll no longer writing a row back on a shared store for
  // a concurrent one); a session's end emits one event (`authn.js`'s
  // sessionEndOnce()); stream health is reported once and probed by one node,
  // and a GNAP proof on these endpoints is spent across the cluster
  // (`ssf_cluster.ts`). `ssf/CLAUDE.md` argues all four and what stays per
  // process.
  // -------------------------------------------------------------------------
  /**
   * Declares the `ssf.delivery` cluster capability.
   */
  provideCapability(): void {
    const { log, loadCapabilities } = this.deps;
    log.debug('Entering SharedSignals.provideCapability().');
    const capabilities = loadCapabilities();
    capabilities.provide('ssf.delivery');
    log.debug('Leaving SharedSignals.provideCapability().');
  }

  // -------------------------------------------------------------------------
  // THE TRANSMITTER CONFIGURATION METADATA (SSF 1.0 section 6).
  //
  // NEVER GATED. See ssf_auth.ts's header — a transmitter whose discovery
  // document needs a credential is one nothing can bootstrap against.
  //
  // It answers whether or not `ssf.enabled` is on, and that is deliberate: a
  // receiver that finds this document and then a 501 has learned something
  // specific, where a 404 would leave it unable to tell "this service does not
  // speak SSF" from "the path is wrong".
  // -------------------------------------------------------------------------
  /**
   * Builds the transmitter configuration metadata (SSF 1.0 section 6), which is
   * never gated and answers whether or not `ssf.enabled` is on.
   *
   * @param req - the request, for the base URL
   * @returns the metadata document
   */
  metadata(req: Req): Json {
    const { log, config, streams, ssfAuth } = this.deps;
    const { baseUrlOf } = this.deps.helpers;
    log.debug('Entering SharedSignals.metadata().');
    const base = this.ssfBase(req);
    const critical = this.criticalMembers();
    const doc: Json = {
      // SSF 1.0 section 7.1, whose example for the final specification is
      // exactly this. It was '1_0-final' until 2026-09-22, a value no version
      // of the specification uses.
      spec_version: '1_0',
      issuer: this.issuerFor(req),
      // baseUrlOf() carries the realm prefix already; see issuerFor().
      jwks_uri: baseUrlOf(req, 'oauth-oidc') + '/oauth2/jwks',
      delivery_methods_supported: streams.offeredDeliveryMethods(),
      configuration_endpoint: base + '/stream',
      status_endpoint: base + '/status',
      add_subject_endpoint: base + '/subjects/add',
      remove_subject_endpoint: base + '/subjects/remove',
      verification_endpoint: base + '/verify',
      default_subjects: String(config.value('ssf.defaultSubjects') || 'ALL')
        .toUpperCase(),
      authorization_schemes: ssfAuth.schemesForMetadata()
    };
    // OPTIONAL (section 7.1), and ABSENT rather than an empty array when
    // `ssf.criticalSubjectMembers` names none (#187): the OpenID conformance
    // suite's transmitter-metadata module refuses an empty array member, and
    // an empty list says nothing a missing member does not.
    if (critical.length) {
      doc.critical_subject_members = critical;
    }
    log.debug('Leaving SharedSignals.metadata().');
    return doc;
  }

  // -------------------------------------------------------------------------
  // THE STREAM MANAGEMENT API (SSF 1.0 section 7.1.1).
  //
  // One path, five methods, which is the specification's own shape: the
  // `configuration_endpoint` IS the resource. `?stream_id=` selects one on the
  // three methods that need one; a GET without it lists every stream this
  // caller could reach, which is what SSF says a transmitter answers.
  //
  // **PATCH AND PUT ARE NOT THE SAME AND THE DIFFERENCE IS REAL.** PUT
  // replaces — a member the receiver omits goes back to its default — and
  // PATCH merges. A PUT that behaved like a PATCH would let a receiver believe
  // it had cleared `events_requested` when it had not, and the symptom is
  // event types still arriving after they were removed.
  // -------------------------------------------------------------------------
  // A cluster member's name (#1760 phase 3), from `X-Iya-Pep-Name`.
  // Absent is a name of '': the caller is not asking for a member's
  // stream, which is every receiver that is not a cluster member.
  // Present and not a PEP name is refused. Reading that as absent would
  // put the caller on the untagged stream it was trying not to share.
  private pepMemberHeader(req: Req): { ok: boolean; name: string } {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.pepMemberHeader().');
    const raw = req.headers ? req.headers['x-iya-pep-name'] : undefined;
    if (raw === undefined) {
      log.debug('Leaving SharedSignals.pepMemberHeader(). Absent.');
      return { ok: true, name: '' };
    }
    // Several values are one header that cannot be a name: Express
    // joins them with a comma, and a comma is outside the grammar.
    const text = Array.isArray(raw) ? raw.join(',') : String(raw);
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(text)) {
      log.debug('Leaving SharedSignals.pepMemberHeader(). Not a name.');
      return { ok: false, name: '' };
    }
    log.debug('Leaving SharedSignals.pepMemberHeader().');
    return { ok: true, name: text };
  }

  private refuseMemberHeader(res: Res): void {
    const { log, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.refuseMemberHeader().');
    errorCodes.mark(res, 'STS-SSF-0163');
    this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
      'X-Iya-Pep-Name is not a PEP name. It is one token of 1 to 128 ' +
      'letters, digits, ".", "_" or "-", the name this PEP registered ' +
      'as. Omit the header to use the untagged stream.');
    log.debug('Leaving SharedSignals.refuseMemberHeader().');
  }

  private contextOf(req: Req, decision: Json | null): Json {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.contextOf().');
    // `owner` is what KIND of party authenticated (ssf_auth.ts), from the
    // decision and never from the request body, so a person's stream is
    // recorded as theirs (ssf_streams.ts, "A PERSON'S STREAM IS ABOUT THAT
    // PERSON"). `pepMember` is the same kind of fact (#1760 phase 3): the
    // X-Iya-Pep-Name header, when it is a PEP name, and never a body
    // field a caller could use to tag a stream as somebody else's.
    const member = this.pepMemberHeader(req);
    const out = { issuer: this.issuerFor(req),
      principal: String((decision || {}).principal || ''),
      owner: (decision || {}).owner || null,
      pepMember: member.ok && member.name ? member.name : undefined };
    log.debug('Leaving SharedSignals.contextOf().');
    return out;
  }

  private streamView(req: Req, record: Json, decision: Json | null): Json {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.streamView().');
    const view: Json = streams.streamConfiguration(record, {
      pollEndpoint: this.ssfBase(req) + '/poll',
      // The receiver's own authorization_header goes back ONLY to a caller
      // that just wrote it, and never onto a console page or into the
      // management API's listing: it is a credential belonging to somebody
      // else's endpoint.
      includeSecrets: !!(decision && !decision.anonymous)
    });
    log.debug('Leaving SharedSignals.streamView().');
    return this.holdToModel('stream-configuration', view);
  }

  // -------------------------------------------------------------------------
  // THE STREAM THIS CALLER NAMED, IF IT IS THEIRS (#144). Answers the 404 and
  // returns null otherwise — the same 404, word for word, as for a stream that
  // does not exist, because SSF 1.0's own sentence for it is "no Event Stream
  // with the given stream_id FOR THIS EVENT RECEIVER", and two answers would
  // tell a caller which ids exist. A stream that IS theirs has just seen
  // receiver activity (section 8.1.1), which restarts its inactivity timeout.
  // -------------------------------------------------------------------------
  private ownedStream(res: Res, decision: Json, id: string,
                      hint?: string): Json | null {
    const { log, streams, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.ownedStream(). ' + id);
    const record: Json = streams.streamOwnedBy(id, decision.principal);
    if (!record) {
      errorCodes.mark(res, 'STS-SSF-0014');
      this.fail(res, HttpStatus.NOT_FOUND, 'invalid_request',
        'No stream with stream_id "' + id + '" for this receiver.' +
        (hint ? ' ' + hint : ''));
      log.debug('Leaving SharedSignals.ownedStream(). Not theirs, or none.');
      return null;
    }
    streams.noteActivity(record);
    log.debug('Leaving SharedSignals.ownedStream().');
    return record;
  }

  private updateRoute(req: Req, res: Res, mode: string): void {
    const { log, audit, streams, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.updateRoute(). ' + mode);
    if (this.offCheck(res)) {
      log.debug('Leaving SharedSignals.updateRoute(). Off.');
      return;
    }
    const decision = this.gate(req, res, 'write');
    if (!decision) {
      log.debug('Leaving SharedSignals.updateRoute(). Refused.');
      return;
    }
    const body = this.jsonBody(req);
    if (!body) {
      errorCodes.mark(res, 'STS-SSF-0011');
      this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
                'The request body is not JSON.');
      log.debug('Leaving SharedSignals.updateRoute(). Not JSON.');
      return;
    }
    const id = String(body.stream_id || req.query.stream_id || '');
    const record: Json = this.ownedStream(res, decision, id,
      'The id goes in the body as stream_id, or in the query string.');
    if (!record) {
      log.debug('Leaving SharedSignals.updateRoute(). No such stream.');
      return;
    }
    const updated: Json = streams.updateStream(id, body, mode,
                                               this.contextOf(req, decision));
    if (!updated.ok) {
      errorCodes.mark(res, 'STS-SSF-0015');
      this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request', updated.errors
        .join(' '));
      log.debug('Leaving SharedSignals.updateRoute(). Refused.');
      return;
    }
    audit.audit({ action: 'ssf.stream.update', category: 'signals',
      protocol: 'SSF', channel: 'http', actor: decision.principal, target: id,
      summary: 'A Shared Signals stream was ' +
        (mode === 'replace' ? 'replaced' : 'merged'),
      detail: { events: updated.stream.events_delivered } });
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(this.streamView(req, updated.stream, decision),
                            null, 2));
    log.debug('Leaving SharedSignals.updateRoute(). ' + id);
  }

  // -------------------------------------------------------------------------
  // EVERY ROUTE THIS FAMILY REGISTERS, in the order the original file
  // registered them (rule 1). Called by `common/protocol_stack.ts` (#50, R1),
  // not at load. The comments above each are the original's.
  // -------------------------------------------------------------------------
  /**
   * Registers every Shared Signals route on the app, in the family's route
   * order: the metadata, stream management, status, subjects, verification,
   * poll, receive and the `/ssf` pages. Called by `common/protocol_stack.ts`.
   *
   * @param app - the express app
   */
  registerRoutes(app: typeof import('../common/app')): void {
    const { log, config, audit, applications, events, streams, subjects,
            transport, ssfCluster, errorCodes } = this.deps;
    const { nowSec } = this.deps.helpers;
    const WELL_KNOWN = SharedSignals.WELL_KNOWN;
    log.debug('Entering SharedSignals.registerRoutes().');

    app.get(WELL_KNOWN, (req, res) => {
      log.debug('Entering GET ' + WELL_KNOWN + '.');
      res.status(HttpStatus.OK).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(this.holdToModel('transmitter-metadata',
                                               this.metadata(req)), null, 2));
      log.debug('Leaving GET ' + WELL_KNOWN + '.');
    });

    // -----------------------------------------------------------------------
    // THE PATH-INSERTED FORM (#144, SSF 1.0 section 7.2): the document is at
    // the issuer with "/.well-known/ssf-configuration" INSERTED between the
    // host and the path — so a realm's transmitter, whose issuer is
    // `https://host/realm/acme`, is discovered at
    // `/.well-known/ssf-configuration/realm/acme`. Only the other form was
    // served until 2026-09-22, and a receiver following the specification
    // found a 404 for every realm but the default one.
    //
    // WHICH REALM is found by asking each one for its issuer and comparing
    // paths, rather than by parsing `/realm/<id>` out of the URL: an operator
    // may set `ssf.issuer` to a URL with a path of its own, and the document
    // has to be where THAT issuer puts it. Section 7.2.4 then holds by
    // construction — the `issuer` in what is returned is the one whose path
    // was asked for.
    // -----------------------------------------------------------------------
    app.get(WELL_KNOWN + '/*', (req, res) => {
      log.debug('Entering GET ' + WELL_KNOWN + '/* (the inserted-path form).');
      const asked = '/' + String(req.params[0] || '').replace(/^\/+|\/+$/g,
                                                                '');
      const pathOf = (issuer: string): string => {
        log.debug('Entering pathOf().');
        let path = '';
        try {
          path = new URL(issuer).pathname;
        } catch (e) {
          log.debug('Caught in pathOf(): ' + ((e && e.message) || e));
          // Not a URL; it matches nothing.
          path = '';
        }
        log.debug('Leaving pathOf().');
        return path.replace(/\/+$/, '');
      };
      const candidates = this.deps.realms.list();
      let found: Json = null;
      candidates.some((realm: Json) => {
        return this.deps.realms.run(realm, () => {
          const doc: Json = this.metadata(req);
          if (pathOf(doc.issuer) === asked) {
            found = doc;
            return true;
          }
          return false;
        });
      });
      if (!found) {
        errorCodes.mark(res, 'STS-SSF-0103');
        this.fail(res, HttpStatus.NOT_FOUND, 'invalid_request',
          'No transmitter here has an issuer whose path is "' + asked +
          '". The document for an issuer with a path is at ' + WELL_KNOWN +
          ' followed by that path (SSF 1.0 section 7.2); the default ' +
          'realm\'s is ' + WELL_KNOWN + ' itself, and a realm\'s is ' +
          WELL_KNOWN + '/realm/<id>.');
        log.debug('Leaving GET ' + WELL_KNOWN + '/*. No such issuer.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(this.holdToModel('transmitter-metadata',
                                               found), null, 2));
      log.debug('Leaving GET ' + WELL_KNOWN + '/*. ' + found.issuer);
    });

    app.post('/ssf/stream', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering POST /ssf/stream.');
      if (this.offCheck(res)) {
        log.debug('Leaving POST /ssf/stream. Off.');
        return;
      }
      const decision = this.gate(req, res, 'write');
      if (!decision) {
        log.debug('Leaving POST /ssf/stream. Refused.');
        return;
      }
      // BEFORE THE BODY (#1760 phase 3). A header that is not a PEP name
      // creates nothing, including when the body would also be refused:
      // the two failures are different facts, and the header is the one
      // that would otherwise be read as "no header".
      if (!this.pepMemberHeader(req).ok) {
        this.refuseMemberHeader(res);
        log.debug('Leaving POST /ssf/stream. Bad member header.');
        return;
      }
      const body = this.jsonBody(req);
      if (!body) {
        errorCodes.mark(res, 'STS-SSF-0011');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
          'The request body is not JSON. A Stream Configuration is a JSON ' +
          'object; see ' + WELL_KNOWN + ' for what this transmitter ' +
          'supports.');
        log.debug('Leaving POST /ssf/stream. Not JSON.');
        return;
      }
      // The push endpoint is checked HERE as well as at push time, and that
      // is the half that matters to a receiver: a stream whose endpoint can
      // never be dialled is refused when it is created rather than accepted
      // and then silently delivering nothing.
      if (body.delivery && body.delivery.method === streams.DELIVERY_PUSH) {
        // `urlVerdict()` since #171: plain http refused because this realm
        // is in product mode carries its own code (STS-SSF-0108).
        const problem = transport.urlVerdict(body.delivery.endpoint_url);
        if (problem.why) {
          errorCodes.mark(res, problem.errorCode || 'STS-SSF-0012');
          this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
            'delivery.endpoint_url cannot be dialled by this transmitter: ' +
            problem.why + '. It is refused now rather than at delivery time, ' +
            'because a stream that is accepted and then silently delivers ' +
            'nothing is the worst outcome available here.');
          log.debug('Leaving POST /ssf/stream. Undiallable endpoint.');
          return;
        }
      }
      const created: Json = streams.createStream(body,
                                                 this.contextOf(req,
                                                                decision));
      if (!created.ok) {
        // AT THE LIMIT IS A 403 (SSF 1.0 section 8.1.1.1, "if the Event
        // Receiver is not allowed to create a stream"); anything else about
        // the request is the 400 that section gives an unparseable one.
        errorCodes.mark(res, created.limit ? 'STS-SSF-0101' : 'STS-SSF-0013');
        this.fail(res, created.limit ? HttpStatus.FORBIDDEN :
                  HttpStatus.BAD_REQUEST,
                  created.limit ? 'access_denied' : 'invalid_request',
                  created.errors.join(' '));
        log.debug('Leaving POST /ssf/stream. Refused.');
        return;
      }
      // The receiver as an APPLICATION. It is a sighting rather than a
      // declaration — somebody presented an identifier and it was accepted —
      // so it goes through seen() like every other family's, under a kind of
      // its own. What an operator DECLARES about a receiver ahead of time is
      // the `ssf` checkbox and the two fields on /admin/applications/new.
      if (decision.principal) {
        applications.seen({
          identifier: String(decision.principal),
          kind: 'ssf-receiver',
          protocol: 'SSF',
          fields: { ssfReceiverId: String(decision.principal) }
        });
      }
      audit.audit({ action: 'ssf.stream.create', category: 'signals',
        protocol: 'SSF', channel: 'http', actor: decision.principal,
        target: created.stream.stream_id,
        summary: 'A Shared Signals stream was created over ' +
          streams.deliveryName(created.stream.delivery.method),
        detail: { events: created.stream.events_delivered,
          endpoint: created.stream.delivery.endpoint_url } });
      res.status(HttpStatus.CREATED).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(this.streamView(req, created.stream, decision),
                              null, 2));
      log.debug('Leaving POST /ssf/stream. ' + created.stream.stream_id);
    });

    app.get('/ssf/stream', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering GET /ssf/stream.');
      if (this.offCheck(res)) {
        log.debug('Leaving GET /ssf/stream. Off.');
        return;
      }
      const decision = this.gate(req, res, 'read');
      if (!decision) {
        log.debug('Leaving GET /ssf/stream. Refused.');
        return;
      }
      // A bad header is refused on a list AND on a read of one stream.
      // Treating it as absent would answer the untagged list to a caller
      // that sent a name and failed to spell it.
      const member = this.pepMemberHeader(req);
      if (!member.ok) {
        this.refuseMemberHeader(res);
        log.debug('Leaving GET /ssf/stream. Bad member header.');
        return;
      }
      const id = String(req.query.stream_id || '');
      if (!id) {
        // "The stream configurations AVAILABLE TO THIS RECEIVER" (section
        // 8.1.1.2) — its own, and an empty list when it has none. Until #144
        // this was every stream in the realm, each with its
        // authorization_header.
        //
        // A NAME SELECTS THAT MEMBER'S STREAMS (#1760 phase 3), and the
        // filter is BEFORE noteActivity: listing pep-1 must not restart
        // pep-2's inactivity timer. No match is an empty list, so the
        // caller creates a stream of its own rather than being handed
        // the untagged one. A caller that sent no header still sees
        // every stream it owns, tagged and not.
        const owned = streams.streamsOwnedBy(decision.principal);
        const mine = member.name
          ? owned.filter((record) => {
              return String(record.pepMember || '') === member.name;
            })
          : owned;
        const list = mine.map((record) => {
            streams.noteActivity(record);
            return this.streamView(req, record, decision);
          });
        res.status(HttpStatus.OK).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify(list, null, 2));
        log.debug('Leaving GET /ssf/stream. ' + list.length + ' stream(s).');
        return;
      }
      const record: Json = this.ownedStream(res, decision, id,
        'A GET with no stream_id lists every stream this receiver holds.');
      if (!record) {
        log.debug('Leaving GET /ssf/stream. No such stream.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(this.streamView(req, record, decision), null,
                              2));
      log.debug('Leaving GET /ssf/stream. ' + id);
    });

    app.put('/ssf/stream', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering PUT /ssf/stream.');
      this.updateRoute(req, res, 'replace');
      log.debug('Leaving PUT /ssf/stream.');
    });

    app.patch('/ssf/stream', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering PATCH /ssf/stream.');
      this.updateRoute(req, res, 'merge');
      log.debug('Leaving PATCH /ssf/stream.');
    });

    app.delete('/ssf/stream', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering DELETE /ssf/stream.');
      if (this.offCheck(res)) {
        log.debug('Leaving DELETE /ssf/stream. Off.');
        return;
      }
      const decision = this.gate(req, res, 'write');
      if (!decision) {
        log.debug('Leaving DELETE /ssf/stream. Refused.');
        return;
      }
      const body = this.jsonBody(req) || {};
      const id = String(body.stream_id || req.query.stream_id || '');
      if (!this.ownedStream(res, decision, id)) {
        log.debug('Leaving DELETE /ssf/stream. No such stream.');
        return;
      }
      streams.removeStream(id);
      audit.audit({ action: 'ssf.stream.delete', category: 'signals',
        protocol: 'SSF', channel: 'http', actor: decision.principal,
        target: id,
        summary: 'A Shared Signals stream was deleted' });
      res.status(HttpStatus.NO_CONTENT).set('Cache-Control', 'no-store').end();
      log.debug('Leaving DELETE /ssf/stream. ' + id);
    });

    // -----------------------------------------------------------------------
    // THE STATUS ENDPOINT (SSF 1.0 section 7.1.2).
    //
    // The three values and what separates them: a PAUSED stream keeps
    // queueing and delivers nothing, so what happened while it was paused is
    // still there when it is enabled again; a DISABLED one drops it. That is
    // the difference between "I was not listening" and "it did not happen",
    // which is the whole reason a Shared Signals receiver has a pause at all.
    //
    // A change here emits a **stream-updated** event on the stream itself, if
    // the receiver agreed that type — which is the one event a receiver gets
    // without asking for it, and the one whose absence is hardest to notice.
    // -----------------------------------------------------------------------
    app.get('/ssf/status', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering GET /ssf/status.');
      if (this.offCheck(res)) {
        log.debug('Leaving GET /ssf/status. Off.');
        return;
      }
      const decision = this.gate(req, res, 'read');
      if (!decision) {
        log.debug('Leaving GET /ssf/status. Refused.');
        return;
      }
      const id = String(req.query.stream_id || '');
      const record: Json = this.ownedStream(res, decision, id);
      if (!record) {
        log.debug('Leaving GET /ssf/status. No such stream.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(this.holdToModel('stream-status',
           { stream_id: record.stream_id, status: record.status,
             reason: record.statusReason }), null, 2));
      log.debug('Leaving GET /ssf/status. ' + record.status);
    });

    app.post('/ssf/status', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering POST /ssf/status.');
      if (this.offCheck(res)) {
        log.debug('Leaving POST /ssf/status. Off.');
        return;
      }
      const decision = this.gate(req, res, 'write');
      if (!decision) {
        log.debug('Leaving POST /ssf/status. Refused.');
        return;
      }
      const body = this.jsonBody(req);
      if (!body) {
        errorCodes.mark(res, 'STS-SSF-0011');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
                  'The request body is not JSON.');
        log.debug('Leaving POST /ssf/status. Not JSON.');
        return;
      }
      const id = String(body.stream_id || '');
      const record: Json = this.ownedStream(res, decision, id);
      if (!record) {
        log.debug('Leaving POST /ssf/status. No such stream.');
        return;
      }
      // THROUGH changeStatus(), which sends the stream-updated event in the
      // order section 8.1.5 requires: before the stream stops, and after it
      // starts again. The answer waits for that, so what it reports is the
      // status the stream really has.
      this.changeStatus(record, String(body.status || ''),
                        String(body.reason || '')).then((changed: Json) => {
        if (!changed.ok) {
          errorCodes.mark(res, 'STS-SSF-0016');
          this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request', changed
            .errors.join(' '));
          log.debug('Leaving POST /ssf/status. Refused.');
          return;
        }
        audit.audit({ action: 'ssf.stream.status', category: 'signals',
          protocol: 'SSF', channel: 'http', actor: decision.principal,
          target: id,
          summary: 'The stream is now ' + changed.stream.status,
          detail: { reason: changed.stream.statusReason,
            streamUpdated: changed.report
              ? (changed.report.ok ? 'sent' : changed.report.why) : 'none' } });
        res.status(HttpStatus.OK).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify(this.holdToModel('stream-status',
             { stream_id: changed.stream.stream_id,
               status: changed.stream.status,
               reason: changed.stream.statusReason }), null, 2));
        log.debug('Leaving POST /ssf/status. ' + changed.stream.status);
      });
    });

    // -----------------------------------------------------------------------
    // ADD AND REMOVE SUBJECT (SSF 1.0 sections 7.1.3 and 7.1.4).
    //
    // Both answer 204 with no body on success, which is what the
    // specification says and is worth not "improving": a receiver that gets a
    // 200 with a document has been given something to depend on that no
    // transmitter has to send.
    //
    // A REMOVE IS IDEMPOTENT — removing a subject that is not there is a 204
    // and not a 404. That is the specification's own rule and it is the right
    // one: a receiver tidying up after a crash must not have to know what it
    // had already removed.
    // -----------------------------------------------------------------------
    app.post('/ssf/subjects/add', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering POST /ssf/subjects/add.');
      if (this.offCheck(res)) {
        log.debug('Leaving POST /ssf/subjects/add. Off.');
        return;
      }
      const decision = this.gate(req, res, 'write');
      if (!decision) {
        log.debug('Leaving POST /ssf/subjects/add. Refused.');
        return;
      }
      const body = this.jsonBody(req);
      if (!body) {
        errorCodes.mark(res, 'STS-SSF-0011');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
                  'The request body is not JSON.');
        log.debug('Leaving POST /ssf/subjects/add. Not JSON.');
        return;
      }
      const id = String(body.stream_id || '');
      if (!this.ownedStream(res, decision, id)) {
        log.debug('Leaving POST /ssf/subjects/add. No such stream.');
        return;
      }
      // A PERSON MAY NAME ONLY THEMSELVES on a stream they own (#336,
      // 2026-09-28).
      // SSF 1.0 section 8.1.3.2 lets a transmitter refuse an Add Subject; this
      // one says why rather than ignoring it silently, because a receiver
      // that believed it had subscribed to somebody would otherwise wait for
      // events that never come. Delivery refuses the same subjects anyway
      // (`streamCoversSubject()`); this is the answer that says so.
      // A malformed subject is left to addSubject()'s 400 (STS-SSF-0017).
      const wellFormed = subjects.validateSubjectId(body.subject, {
        path: 'subject', criticalMembers: this.criticalMembers() }).ok;
      if (wellFormed && streams.ownerPersonCovers(streams.getStream(id),
                                                  body.subject) === false) {
        errorCodes.mark(res, 'STS-SSF-0131');
        this.fail(res, HttpStatus.FORBIDDEN, 'access_denied',
                  'This stream belongs to a person, who was authenticated ' +
                  'with their own credential, and it carries events only ' +
                  'about that person. The subject names somebody else. A ' +
                  'receiver that is a relying party creates its stream with ' +
                  'its own client credentials token.');
        log.debug('Leaving POST /ssf/subjects/add. Not the owner.');
        return;
      }
      // AN APPLICATION MAY NAME ONLY A PERSON WITH AN ACTIVE SESSION ON IT
      // (#2234), for #336's reason: section 8.1.3.2 lets a transmitter refuse
      // or silently ignore the request, and a receiver that believed it had
      // subscribed would wait for events delivery refuses anyway
      // (`application_sessions.ts`'s scope). The subject stays on the list
      // once added; delivery stops when the session ends.
      if (wellFormed && this.deps.appSessions.scope(streams.getStream(id),
          this.subjectUnderStreamIssuer(streams.getStream(id),
                                        body.subject)) === false) {
        errorCodes.mark(res, 'STS-SSF-0164');
        this.fail(res, HttpStatus.FORBIDDEN, 'access_denied',
                  'This stream belongs to an application, and it carries ' +
                  'events only about people with an active session on that ' +
                  'application (ssf.applicationStreamScope). The subject ' +
                  'names a person who has no live sign-on session this ' +
                  'application is a relying party of, and no live GNAP ' +
                  'grant they approved to it.');
        log.debug('Leaving POST /ssf/subjects/add. No active session.');
        return;
      }
      const added: Json = streams.addSubject(id, body.subject,
        body.verified !== false,
        { criticalMembers: this.criticalMembers() });
      if (!added.ok) {
        errorCodes.mark(res, 'STS-SSF-0017');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request', added.errors
          .join(' '));
        log.debug('Leaving POST /ssf/subjects/add. Refused.');
        return;
      }
      audit.audit({ action: 'ssf.subject.change', category: 'signals',
        protocol: 'SSF', channel: 'http', actor: decision.principal,
        target: id,
        summary: 'A subject was added to ' + id,
        detail: { subject: subjects.describeSubject(body.subject),
          verified: body.verified !== false } });
      // SSF 1.0 section 8.1.3.2: an EMPTY "200 OK" — removal is the one of
      // the two that answers 204 (section 8.1.3.3). It was 204 here too
      // until the OpenID conformance suite's subject-control module said so
      // (#187).
      res.status(HttpStatus.OK).set('Cache-Control', 'no-store').end();
      log.debug('Leaving POST /ssf/subjects/add.');
    });

    app.post('/ssf/subjects/remove', ssfCluster.spendGnapProof,
      (req, res) => {
      log.debug('Entering POST /ssf/subjects/remove.');
      if (this.offCheck(res)) {
        log.debug('Leaving POST /ssf/subjects/remove. Off.');
        return;
      }
      const decision = this.gate(req, res, 'write');
      if (!decision) {
        log.debug('Leaving POST /ssf/subjects/remove. Refused.');
        return;
      }
      const body = this.jsonBody(req);
      if (!body) {
        errorCodes.mark(res, 'STS-SSF-0011');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
                  'The request body is not JSON.');
        log.debug('Leaving POST /ssf/subjects/remove. Not JSON.');
        return;
      }
      const id = String(body.stream_id || '');
      if (!this.ownedStream(res, decision, id)) {
        log.debug('Leaving POST /ssf/subjects/remove. No such stream.');
        return;
      }
      const removed: Json = streams.removeSubject(id, body.subject);
      if (!removed.ok) {
        errorCodes.mark(res, 'STS-SSF-0018');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request', removed.errors
          .join(' '));
        log.debug('Leaving POST /ssf/subjects/remove. Refused.');
        return;
      }
      audit.audit({ action: 'ssf.subject.change', category: 'signals',
        protocol: 'SSF', channel: 'http', actor: decision.principal,
        target: id,
        summary: 'A subject was removed from ' + id,
        detail: { subject: subjects.describeSubject(body.subject),
          wasThere: removed.removed } });
      res.status(HttpStatus.NO_CONTENT).set('Cache-Control', 'no-store').end();
      log.debug('Leaving POST /ssf/subjects/remove. ' + removed.removed);
    });

    // -----------------------------------------------------------------------
    // THE VERIFICATION ENDPOINT (SSF 1.0 section 7.1.5).
    //
    // THE ONLY END-TO-END TEST A STREAM HAS. Everything else a receiver can do
    // — create the stream, read it back, add a subject — exercises the
    // management API and proves nothing about whether an event can actually
    // be delivered.
    //
    // The `state` a receiver sends comes back UNCHANGED in the event, and it
    // is the only thing tying the event to the request: a receiver watching
    // two streams cannot otherwise tell which one just answered.
    //
    // **THE RATE LIMIT IS PUBLISHED AND NOT ENFORCED BY DEFAULT**, which is
    // the pair `ssf.minVerificationInterval` and `ssf.verificationRateLimit`
    // make: a receiver sees a realistic interval in its stream configuration
    // and may verify as often as it likes, and turning the second one on makes
    // the 429 reachable.
    // -----------------------------------------------------------------------
    app.post('/ssf/verify', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering POST /ssf/verify.');
      if (this.offCheck(res)) {
        log.debug('Leaving POST /ssf/verify. Off.');
        return;
      }
      const decision = this.gate(req, res, 'write');
      if (!decision) {
        log.debug('Leaving POST /ssf/verify. Refused.');
        return;
      }
      const body = this.jsonBody(req);
      if (!body) {
        errorCodes.mark(res, 'STS-SSF-0011');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
                  'The request body is not JSON.');
        log.debug('Leaving POST /ssf/verify. Not JSON.');
        return;
      }
      const id = String(body.stream_id || '');
      const record: Json = this.ownedStream(res, decision, id);
      if (!record) {
        log.debug('Leaving POST /ssf/verify. No such stream.');
        return;
      }
      const interval = Number(record.min_verification_interval) || 0;
      const since = nowSec() - Number(record.lastVerificationAt || 0);
      if (config.value('ssf.verificationRateLimit') && interval > 0 &&
          record.lastVerificationAt && since < interval) {
        res.set('Retry-After', String(interval - since));
        errorCodes.mark(res, 'STS-SSF-0019');
        this.fail(res, HttpStatus.TOO_MANY_REQUESTS, 'invalid_request',
          'This stream was verified ' + since + ' second(s) ago and its ' +
          'min_verification_interval is ' + interval + '. That interval is ' +
          'published on every stream configuration and is normally NOT ' +
          'enforced here — ssf.verificationRateLimit turns the refusal on, ' +
          'so that a receiver\'s back-off path is reachable at all.');
        log.debug('Leaving POST /ssf/verify. Too soon.');
        return;
      }
      if (record.status === 'disabled') {
        // The one thing known now: a disabled stream "will not hold" events
        // (section 8.1.2.1), so this request can never be honoured — which is
        // section 8.1.4.2's "otherwise invalid".
        errorCodes.mark(res, 'STS-SSF-0020');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
          'Stream ' + id + ' is disabled, so no verification event can be ' +
          'sent on it. Enable it with POST /ssf/status first.');
        log.debug('Leaving POST /ssf/verify. Disabled.');
        return;
      }
      record.lastVerificationAt = nowSec();
      // Reported to the journal: `ssf.verificationRateLimit` reads it back,
      // and a worker that never learnt of it would let a receiver verify as
      // often as the pool had workers.
      streams.touchAside(record);
      // -------------------------------------------------------------------
      // 204 NOW, AND DELIVERY IS ASYNCHRONOUS (#144, SSF 1.0 section
      // 8.1.4.2): a successful response "does not indicate that the
      // Verification Event was transmitted successfully, only that the Event
      // Transmitter has transmitted the event or will do so at some point in
      // the future", and receivers "MUST NOT depend on the Verification Event
      // being transmitted synchronously". Until 2026-09-22 this waited for
      // the push and answered 400 when it failed, which is a receiver being
      // taught to depend on exactly that. A failure now goes where every
      // other failed push goes — the stream's dead-letter queue, its log and
      // /admin/ssf — and a paused stream holds the event until it is
      // enabled.
      // -------------------------------------------------------------------
      this.transmit(record, {
        uri: events.SSF_PREFIX + 'verification',
        payload: typeof body.state === 'string' && body.state !== ''
          ? { state: body.state } : {}
      }).then(function (report) {
        log.debug('POST /ssf/verify: the verification event was ' +
                  (report.delivered ? 'delivered'
                    : (report.ok ? 'queued' : 'not delivered: ' +
                                              report.why)));
      });
      res.status(HttpStatus.NO_CONTENT).set('Cache-Control', 'no-store').end();
      log.debug('Leaving POST /ssf/verify. Accepted.');
    });

    // -----------------------------------------------------------------------
    // POLL DELIVERY (RFC 8936).
    //
    // The receiver comes HERE, so nothing is dialled and a browser can be a
    // receiver over this method — which is exactly why the debugger's page
    // works with no api behind it on poll and needs one on push.
    //
    // `ack` names what the receiver has stored and `setErrs` what it REFUSED,
    // and both come off the queue. The second one catches people out and is
    // worth the sentence: a receiver that could not process an event will not
    // process it next time either, so redelivering would poll-loop forever.
    // The refusal is recorded on the stream instead, where a person can see
    // it.
    //
    // `returnImmediately` is honoured as "yes" always: this service does not
    // hold a request open. RFC 8936 permits a transmitter to answer
    // immediately in any case, and long-polling a mock would tie up a socket
    // to demonstrate nothing.
    // -----------------------------------------------------------------------
    app.post('/ssf/poll', ssfCluster.spendGnapProof, (req, res) => {
      log.debug('Entering POST /ssf/poll.');
      if (this.offCheck(res)) {
        log.debug('Leaving POST /ssf/poll. Off.');
        return;
      }
      // THIS SERVICE'S OWN TWO RECEIVERS (#771). Their streams are nobody's
      // to manage over these endpoints (#144), so the ordinary gate and
      // ownership would refuse them; what they present instead is the
      // credential `ssf_receivers.ts` derives for each, and nothing else
      // answers for one of those streams. The id is read before the gate for
      // that reason only — every other stream is refused below exactly as
      // before, with the same 404 for one that is not the caller's.
      const early = this.jsonBody(req);
      const earlyId = String((early && early.stream_id) ||
                             req.query.stream_id || '');
      const internal: Json = earlyId ? streams.getStream(earlyId) : null;
      let record: Json = null;
      let body: Json = early;
      if (internal && streams.isInternal(internal)) {
        if (!this.deps.receivers.authorizesPoll(internal,
              (req.headers || {}).authorization)) {
          errorCodes.mark(res, 'STS-SSF-0145');
          this.fail(res, HttpStatus.UNAUTHORIZED, 'access_denied',
            'Stream ' + earlyId + ' is one of this service\'s own receiver ' +
            'streams, and only that receiver holds the credential a poll ' +
            'of it presents.');
          log.debug('Leaving POST /ssf/poll. Not its receiver.');
          return;
        }
        record = internal;
      } else {
        // ACKNOWLEDGING IS A WRITE (rcbj on #695). RFC 8936's `ack` and
        // `setErrs` delete the events they name from the stream's queue, so
        // a poll that carries either changes what this transmitter still
        // holds for the receiver — more than a read scope gives. A poll
        // that only collects stays a read.
        const acks = !!early && typeof early === 'object' &&
          ((Array.isArray(early.ack) && early.ack.length > 0) ||
           (!!early.setErrs && typeof early.setErrs === 'object' &&
            Object.keys(early.setErrs).length > 0));
        const decision = this.gate(req, res, acks ? 'write' : 'read');
        if (!decision) {
          log.debug('Leaving POST /ssf/poll. Refused' +
                    (acks ? ' an acknowledgement.' : '.'));
          return;
        }
        if (!body) {
          errorCodes.mark(res, 'STS-SSF-0011');
          this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
                    'The request body is not JSON.');
          log.debug('Leaving POST /ssf/poll. Not JSON.');
          return;
        }
        const id = String(body.stream_id || req.query.stream_id || '');
        record = this.ownedStream(res, decision, id,
          'RFC 8936 has no stream_id member — a real poll endpoint is per ' +
          'stream, and this transmitter publishes one URL, so the id goes ' +
          'in the body or the query string. The stream configuration says ' +
          'so in delivery.endpoint_url.');
        if (!record) {
          log.debug('Leaving POST /ssf/poll. No such stream.');
          return;
        }
      }
      const id = String(record.stream_id);
      if (record.delivery.method !== streams.DELIVERY_POLL) {
        errorCodes.mark(res, 'STS-SSF-0021');
        this.fail(res, HttpStatus.BAD_REQUEST, 'invalid_request',
          'Stream ' + id + ' is a PUSH stream (' + record.delivery.method +
          '), so its events are POSTed to ' + record.delivery.endpoint_url +
          ' and there is nothing here to collect. Change the delivery ' +
          'method on the stream first.');
        log.debug('Leaving POST /ssf/poll. Not a poll stream.');
        return;
      }
      const result: Json = streams.poll(record, body);
      // This service's own receiver, collecting on the scheduler. A 200
      // is the run row. The audit export would otherwise send one line
      // per poll. A remote receiver's poll is recorded as before.
      if (record === internal) {
        res.locals.auditQuietWhenOk = true;
      }
      res.status(HttpStatus.OK).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(this.holdToModel('poll-response',
           { sets: result.sets, moreAvailable: result.moreAvailable }), null,
                              2));
      log.debug('Leaving POST /ssf/poll. ' + Object.keys(result.sets).length +
                ' set(s).');
    });

    // THE DESCRIPTION PAGE (#584): not an SSF endpoint, as it says, and so
    // a static surface's shell since #584, drawn in the browser
    // (`web_ssf_description.ts`) from the document `?format=json` answers.
    // `/.well-known/ssf-configuration` and the stream endpoints are SSF's
    // and unchanged.
    app.get('/ssf', (req, res) => {
      log.debug('Entering GET /ssf.');
      const info = this.description(req);
      if (DescriptionPages.asksForJson(req,
            String(req.query.format || '').toLowerCase() === 'json')) {
        res.status(HttpStatus.OK).set('Cache-Control', 'no-store').json(info);
        log.debug('Leaving GET /ssf. JSON.');
        return;
      }
      // Each stream's delivery method by its name, which the page drew and
      // the document does not carry.
      const deliveryNames: Json = {};
      info.streams.forEach(function (row: Json): void {
        deliveryNames[row.delivery] = streams.deliveryName(row.delivery);
      });
      DescriptionPages.send(req, res, { base: '/ssf',
        title: 'Shared Signals Framework',
        view: { kind: 'ssf', document: info, deliveryNames: deliveryNames,
                streamsShown: mode.opensTestControls() } });
      log.debug('Leaving GET /ssf.');
    });
    // Its script (#584), on this application's own path (#472).
    app.get(DescriptionPages.scriptPath('/ssf'), (req, res) => {
      log.debug('Entering GET /ssf/description.js.');
      DescriptionPages.script(req, res);
      log.debug('Leaving GET /ssf/description.js.');
    });

    log.debug('Leaving SharedSignals.registerRoutes().');
  }

  // -------------------------------------------------------------------------
  // WHAT THIS SURFACE IS, AS DATA. Shared by the page below and by
  // `?format=json`, so the two cannot disagree — the same reason
  // /admin/sts-metadata reads the router.
  // -------------------------------------------------------------------------
  /**
   * Describes this transmitter as data, for `GET /ssf` and its JSON form: its
   * endpoints, settings, delivery methods, event types and authentication.
   *
   * @param req - the request
   * @param operator - for the console's report, which has every stream and
   *   the allowed hosts in every mode
   * @returns the description
   */
  description(req: Req, operator?: boolean): Json {
    const { log, config, events, streams, subjects, transport,
            ssfAuth } = this.deps;
    const { baseUrlOf } = this.deps.helpers;
    log.debug('Entering SharedSignals.description().');
    const WELL_KNOWN = SharedSignals.WELL_KNOWN;
    const base = this.ssfBase(req);
    const shown = operator === true || mode.opensTestControls();
    const out = {
      enabled: this.enabled(),
      issuer: this.issuerFor(req),
      metadataUrl: baseUrlOf(req) + WELL_KNOWN,
      metadata: this.metadata(req),
      signingAlgorithm: events.signingAlgorithm(),
      delivery: streams.DELIVERY_METHODS.map(function (row) {
        return { method: row.method, name: row.name, what: row.what,
          offered: streams.offeredDeliveryMethods().indexOf(row.method) >= 0 };
      }),
      push: {
        allowed: transport.pushAllowed(),
        // #171: plain http, the certificate check, and the CA file, as they
        // are IN FORCE here — a skip stored in a product realm reads false.
        transport: transport.transportSettings(),
        // The console's report has them in every mode.
        allowedHosts: shown ? transport.allowedHosts() : [],
        retries: config.value('ssf.pushRetries'),
        maxResponseBytes: transport.maxBodyBytes(),
        note: config.value('ssf.pushRetries') > 0
          ? 'A failed push is tried again up to ' +
            config.value('ssf.pushRetries') + ' time(s) (ssf.pushRetries) — ' +
            'only a connection failure, a timeout, a 5xx or a 429, never a ' +
            'receiver\'s 400 refusal.'
          : 'Nothing here retries a failed push by default (ssf.pushRetries ' +
            'is 0): a client that answers 500 to the first and 202 to the ' +
            'second would look, from its own logs, like a client that works.'
      },
      eventTypes: events.EVENTS.map(function (row) {
        return { uri: row.uri, name: row.name, family: row.family,
          subject: row.subject, what: row.what,
          offered: events.supportedEventUris().indexOf(row.uri) >= 0,
          members: row.members.map(function (member) {
            return { name: member.name, required: member.required,
              what: member.what };
          }) };
      }),
      subjectFormats: subjects.FORMATS.map(function (row) {
        return { format: row.format, members: row.members, what: row.what,
          example: row.example };
      }),
      complexSubjectMembers: subjects.COMPLEX_MEMBERS,
      criticalSubjectMembers: this.criticalMembers(),
      authentication: ssfAuth.describe(),
      // THE STREAMS, IN DEVELOPMENT ONLY: this page asks for no credential,
      // and a stream is its receiver's, which `GET /ssf/stream` answers it.
      streams: (shown ? streams.listStreams() : []).map(function (record) {
        return { stream_id: record.stream_id, status: record.status,
          delivery: record.delivery.method,
          events_delivered: record.events_delivered,
          subjects: record.subjects.length,
          queued: streams.queueOf(record).length,
          counters: record.counters, createdAt: record.createdAt,
          lastPushError: record.lastPushError };
      }),
      endpoints: [
        { method: 'GET', path: WELL_KNOWN,
          what: 'The transmitter configuration metadata. NEVER gated — a ' +
                'receiver has to read what the endpoints are before it can ' +
                'authenticate to one.' },
        { method: 'POST', path: base + '/stream',
          what: 'Create a stream. The transmitter mints the stream_id, sets ' +
                'the iss, and answers with events_delivered — the ' +
                'INTERSECTION of what was requested and what is supported.' },
        { method: 'GET', path: base + '/stream',
          what: 'Read one stream (?stream_id=) or list them all.' },
        { method: 'PUT', path: base + '/stream',
          what: 'REPLACE a stream configuration. A member omitted goes back ' +
                'to its default.' },
        { method: 'PATCH', path: base + '/stream',
          what: 'MERGE into a stream configuration. Only what is present ' +
                'changes.' },
        { method: 'DELETE', path: base + '/stream',
          what: 'Delete a stream.' },
        { method: 'GET', path: base + '/status',
          what: 'Read a stream\'s status.' },
        { method: 'POST', path: base + '/status',
          what: 'Set it to enabled, paused or disabled, and emit a ' +
                'stream-updated event on the stream itself.' },
        { method: 'POST', path: base + '/subjects/add',
          what: 'Add a subject. 204, no body. A SLASH and not a colon — ' +
                'SSF\'s examples write subjects:add, and express reads :add ' +
                'as a ' +
                'route parameter.' },
        { method: 'POST', path: base + '/subjects/remove',
          what: 'Remove one. 204, and IDEMPOTENT: removing a subject that is ' +
                'not there is a 204 rather than a 404.' },
        { method: 'POST', path: base + '/verify',
          what: 'Ask for a verification event. The only end-to-end test a ' +
                'stream has.' },
        { method: 'POST', path: base + '/poll',
          what: 'RFC 8936 poll delivery. ack what you stored, setErrs what ' +
                'you refused.' }
      ],
      reachableNegatives: [
        { what: 'Create a stream asking for delivery.method "push"',
          answer: '400 invalid_request — the values are the RFC numbers as ' +
                  'URNs (urn:ietf:rfc:8935), which catches everybody once' },
        { what: 'Add a subject with an extra member',
          answer: '400 invalid_request naming the member. RFC 9493 closes ' +
                  'each format\'s member set' },
        { what: 'Nest an aliases identifier inside another',
          answer: '400 invalid_request — RFC 9493 section 3.2.8 forbids it' },
        { what: 'Poll a PUSH stream',
          answer: '400 invalid_request naming the endpoint its events go to' },
        { what: 'Verify a disabled stream',
          answer: '400 invalid_request — a disabled stream drops what is ' +
                  'queued, so there is nowhere for the event to go' },
        { what: 'Ask for an event type the stream does not deliver',
          answer: '400 invalid_request listing what it does deliver' },
        { what: 'Read a stream with a token carrying only ' +
                ssfAuth.scopeRead() + ', then change it',
          answer: '403 access_denied naming the scope' },
        { what: 'Set ssf.verificationRateLimit and verify twice',
          answer: '429 with Retry-After' },
        { what: 'Set ssf.breakSetSignature (development mode only)',
          answer: 'Every SET is signed and then broken by one character, so ' +
                  'a receiver that does not verify accepts an unsigned ' +
                  'event. A product realm ignores it and refuses setting it' },
        { what: 'Set ssf.legacySubClaim (development mode only)',
          answer: 'A deprecated `sub` claim appears beside `sub_id`. A ' +
                  'product realm ignores it and refuses setting it' }
      ],
      doesNotDo: [
        'It does not retry a failed push unless ssf.pushRetries says to, ' +
          'and that is 0 by default. RFC 8935 permits a retry; a service ' +
          'that ' +
          'retried would make a receiver\'s one-shot failure invisible.',
        'It generates no event on its own. Nothing watches a session — every ' +
          'SET was asked for. SSF defines no event about a session, so a ' +
          'transmitter that invented one would be inventing a vocabulary. ' +
          'That changes with CAEP.',
        'It verifies nothing about a subject. A stream may name somebody who ' +
          'has never been here, which is what a receiver\'s "I do not know ' +
          'this subject" path needs.',
        'A `verified: true` on an Add Subject request is believed. There is ' +
          'no confirmation step here to skip.',
        'It sends nothing when a realm\'s authentication policy is ' +
          'TIGHTENED (Directory → Policies — a second factor required, a ' +
          'mechanism withdrawn). A live session keeps the level it was ' +
          'established at, and CAEP 1.0 has no event for "the level this ' +
          'realm requires went up": assurance-level-change says a ' +
          'subject\'s assurance moved, and it did not (#243).',
        'Streams are in memory and die with the process, like everything ' +
          'else this service mints — the signing key is regenerated on every ' +
          'start, so a restored queue would be tokens nothing can verify.'
      ]
    };
    log.debug('Leaving SharedSignals.description().');
    return out;
  }

  // ---------------------------------------------------------------------------
  // WHAT THE CONSOLE AND THE MANAGEMENT API CALL.
  //
  // `admin-ui/admin.ts` cannot require this module — it is loaded before it,
  // and until #50's R1 a require the other way would have moved every SSF
  // route ahead of the console's own (rule 1); requiring it registers nothing
  // now, and the cycle below is reason enough. So this fills a slot on
  // `admin.js`, exactly as `ldap_server.js` and `crypto_metadata.js` do, and
  // it carries ONE object:
  // the reader and the six actions together, validated whole when it is
  // installed, because a partial one would leave `/admin/ssf` able to list
  // streams and unable to change any of them.
  //
  // Rule 3e's test was applied both ways round, as it requires. A require from
  // `admin.js` to here CLOSES A CYCLE (this file requires that one for the page
  // shell and the gate). A require from here to `admin.js` is what already
  // happens and is fine. So a slot is the answer rather than an indirection
  // added by analogy.
  // ---------------------------------------------------------------------------
  /**
   * Builds `/admin/ssf`'s report: the description plus every stream's detail,
   * its queue, dead letters and log.
   *
   * @param req - the request
   * @returns the report
   */
  consoleReport(req: Req): Json {
    const { log, config, subjects, events, streams, transport } = this.deps;
    log.debug('Entering SharedSignals.consoleReport().');
    const info = this.description(req, true);
    info.streamDetail = streams.listStreams().map((record) => {
      return {
        stream_id: record.stream_id,
        iss: record.iss,
        aud: record.aud,
        status: record.status,
        statusReason: record.statusReason,
        delivery: { method: record.delivery.method,
          // NEVER the authorization_header: it is a credential belonging to
          // somebody else's endpoint, and a console page is the one place it
          // must not appear. streamConfiguration()'s `includeSecrets` is what
          // guards the other direction.
          endpoint_url: record.delivery.endpoint_url },
        events_delivered: record.events_delivered,
        events_requested: record.events_requested,
        format: record.format,
        description: record.description,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
        createdBy: record.createdBy,
        // This service's own receivers belong to no application (#144).
        internal: streams.isInternal(record),
        counters: record.counters,
        lastPushError: record.lastPushError,
        lastPushAt: record.lastPushAt,
        subjects: record.subjects.map((one) => {
          return { text: subjects.describeSubject(one.subject),
            verified: one.verified, addedAt: one.addedAt,
            subject: one.subject };
        }),
        queue: streams.queueOf(record).map((one) => {
          return { jti: one.jti, queuedAt: one.queuedAt,
            deliveredAt: one.deliveredAt,
            summary: events.describeSet(one.claims) };
        }),
        // DEAD OR ALIVE, and what could not be delivered (2026-09-14). The
        // dead letters are newest first and carry no token — a SET is a signed
        // statement about somebody, and a console page is not where it goes.
        dead: streams.isDead(record),
        deadSince: Number(record.deadSinceMs) > 0
          ? new Date(Number(record.deadSinceMs)).toISOString() : '',
        deadReason: record.deadReason || '',
        failingSince: Number(record.failingSinceMs) > 0
          ? new Date(Number(record.failingSinceMs)).toISOString() : '',
        nextProbeAt: Number(record.nextProbeAtMs) > 0
          ? new Date(Number(record.nextProbeAtMs)).toISOString() : '',
        deadLetters: streams.deadLettersOf(record).reverse().map((one) => {
          return { jti: one.jti, queuedAt: one.queuedAt, deadAt: one.deadAt,
            reason: one.reason, errorCode: one.errorCode, status: one.status,
            signed: one.signed,
            summary: one.claims ? events.describeSet(one.claims) : null };
        }),
        log: record.log.slice().reverse()
      };
    });
    info.deadLetters = {
      retentionS: config.value('ssf.deadLetterRetentionS'),
      maxPerStream: config.value('ssf.deadLetterMaxPerStream'),
      deadStreamTimeoutS: config.value('ssf.deadStreamTimeoutS'),
      pushes: transport.pushGateState()
    };
    log.debug('Leaving SharedSignals.consoleReport().');
    return info;
  }

  // ---------------------------------------------------------------------------
  // A CONSOLE OR MANAGEMENT API ACTION THIS FAMILY REFUSED, RECORDED.
  //
  // The action functions below hand a result to the console's responder rather
  // than answering a request themselves, so the code cannot be marked on a
  // response here. It is an audit row instead, and the result — which that
  // responder serialises for /admin-api — is returned untouched and carries no
  // code. The errors are this service's own sentences; no credential is in
  // them.
  // ---------------------------------------------------------------------------
  private actionRefused(code: string, protocol: string, name: string,
                        result: Json): Promise<Json> {
    const { log, audit } = this.deps;
    log.debug('Entering SharedSignals.actionRefused(). ' + code);
    audit.failure(code, {
      protocol: protocol, channel: 'http',
      target: String(name || ''),
      summary: 'The ' + protocol + ' console action "' + String(name || '') +
        '" was refused',
      detail: { why: ((result || {}).errors || []).join(' ') }
    });
    log.debug('Leaving SharedSignals.actionRefused().');
    return Promise.resolve(result);
  }

  // The six actions the console's forms and `POST /admin-api/ssf/:action` share
  // — one function, so the two doors cannot disagree about what happened.
  /**
   * Performs one of `CONSOLE_ACTIONS` for the console and the management API.
   *
   * @param name - the action
   * @param body - its fields; most take a `stream_id`
   * @param _req - the request
   * @returns a promise of `{ ok, errors, ... }`
   */
  consoleAction(name: string, body?: Json, _req?: Req): Promise<Json> {
    const { log, audit, streams } = this.deps;
    const { numberWord } = this.deps.helpers;
    log.debug('Entering SharedSignals.consoleAction(). ' + name);
    const asked = body || {};
    const id = String(asked.stream_id || '');
    if (name === 'delete') {
      if (!streams.getStream(id)) {
        log.debug('Leaving SharedSignals.consoleAction(). No such stream.');
        return this.actionRefused('STS-SSF-0045', 'SSF', name, { ok: false,
          errors: ['No stream with stream_id "' + id + '".'] });
      }
      log.debug('Leaving SharedSignals.consoleAction(). Deleting.');
      return this.retireStream(streams.getStream(id), 'The transmitter\'s ' +
        'administrator deleted this stream').then(function () {
        audit.audit({ action: 'ssf.stream.delete', category: 'signals',
          protocol: 'SSF', channel: 'http', target: id,
          summary: 'A Shared Signals stream was deleted from the console' });
        return { ok: true, message: 'Stream ' + id + ' deleted; its ' +
          'receiver was sent stream-updated (disabled) first.', errors: [] };
      });
    }
    if (name === 'status') {
      const record: Json = streams.getStream(id);
      if (!record) {
        log.debug('Leaving SharedSignals.consoleAction(). No such stream.');
        return this.actionRefused('STS-SSF-0045', 'SSF', name, { ok: false,
          errors: ['No stream with stream_id "' + id + '".'] });
      }
      // A TRANSMITTER-INITIATED CHANGE, which is the case section 8.1.2 says
      // MUST be announced — through changeStatus(), in the order 8.1.5 gives.
      log.debug("Leaving SharedSignals.consoleAction().");
      return this.changeStatus(record, String(asked.status || ''),
        String(asked.reason || '') || 'set by an administrator')
        .then((changed: Json) => {
          if (!changed.ok) {
            log.debug('Leaving SharedSignals.consoleAction(). Refused.');
            return this.actionRefused('STS-SSF-0046', 'SSF', name,
                                      { ok: false, errors: changed.errors });
          }
          audit.audit({ action: 'ssf.stream.status', category: 'signals',
            protocol: 'SSF', channel: 'http', target: id,
            summary: 'The stream is now ' + changed.stream.status });
          const report: Json = changed.report;
          log.debug('Leaving SharedSignals.consoleAction(). Status set.');
          return { ok: true, errors: [],
            message: 'Stream ' + id + ' is now ' + changed.stream.status +
              '. ' + (!report ? 'It already was, so nothing was announced.'
                : report.ok
                  ? 'A stream-updated event was ' + (report.delivered
                    ? 'delivered' + (changed.stream.status === 'enabled'
                      ? '.' : ' before the stream stopped.')
                    : 'queued for the receiver to poll.')
                  : 'No stream-updated event went with it: ' + report.why),
            report: report };
        });
    }
    // A TRANSMITTER-INITIATED VERIFICATION EVENT (#144, SSF 1.0 section
    // 8.1.4: "A Transmitter MAY send a Verification Event at any time"). No
    // state: section 8.1.4.2 says a transmitter-initiated one MUST NOT carry
    // one. `ssf.verificationEveryS` does the same on the scheduler.
    if (name === 'verify') {
      const record: Json = streams.getStream(id);
      if (!record) {
        log.debug('Leaving SharedSignals.consoleAction(). No such stream.');
        return this.actionRefused('STS-SSF-0045', 'SSF', name, { ok: false,
          errors: ['No stream with stream_id "' + id + '".'] });
      }
      log.debug("Leaving SharedSignals.consoleAction().");
      return this.transmitterVerification(record).then((report: Json) => {
        if (!report.ok) {
          log.debug('Leaving SharedSignals.consoleAction(). Not sent.');
          return this.actionRefused('STS-SSF-0102', 'SSF', name,
            { ok: false, errors: [report.why], report: report });
        }
        log.debug('Leaving SharedSignals.consoleAction(). Verified.');
        return { ok: true, errors: [], report: report,
          message: 'A verification event with no state was ' +
            (report.delivered ? 'delivered on ' : report.held
              ? 'held (the stream is paused) on '
              : 'queued for the receiver to poll on ') + id + '.' };
      });
    }
    if (name === 'transmit') {
      const record: Json = streams.getStream(id);
      if (!record) {
        log.debug('Leaving SharedSignals.consoleAction(). No such stream.');
        return this.actionRefused('STS-SSF-0045', 'SSF', name, { ok: false,
          errors: ['No stream with stream_id "' + id + '".'] });
      }
      let payload = asked.payload;
      if (typeof payload === 'string') {
        try {
          payload = JSON.parse(payload || '{}');
        } catch (e) {
          log.debug('Caught in SharedSignals.consoleAction(): ' +
                    ((e && e.message) || e));
          log.debug('Leaving SharedSignals.consoleAction(). ' +
                    'The payload is not JSON.');
          return this.actionRefused('STS-SSF-0047', 'SSF', name, { ok: false,
            errors: ['The event payload is not JSON: ' + e.message] });
        }
      }
      let subject = asked.subject;
      if (typeof subject === 'string' && subject.trim()) {
        try {
          subject = JSON.parse(subject);
        } catch (e) {
          log.debug('Caught in SharedSignals.consoleAction(): ' +
                    ((e && e.message) || e));
          log.debug('Leaving SharedSignals.consoleAction(). ' +
                    'The subject is not JSON.');
          return this.actionRefused('STS-SSF-0048', 'SSF', name, { ok: false,
            errors: ['The subject is not JSON: ' + e.message] });
        }
      } else if (typeof subject === 'string') {
        subject = null;
      }
      log.debug("Leaving SharedSignals.consoleAction().");
      return this.transmit(record, { uri: String(asked.type || ''),
        payload: payload || {}, subject: subject || null,
        txn: String(asked.txn || ''), now: true }).then((report) => {
        log.debug('Leaving SharedSignals.consoleAction(). Transmitted.');
        return { ok: report.ok, errors: report.ok ? [] : [report.why],
          message: report.ok
            ? (report.delivered
              ? 'Delivered ' + report.jti + ' to the receiver.'
              : 'Queued ' + report.jti + ' for the receiver to poll.')
            : report.why,
          report: report };
      });
    }
    // REVIVE A DEAD PUSH STREAM BY HAND (2026-09-14): it is pushed to again at
    // once. Refused for a stream that is not dead, which is a refusal a caller
    // can act on — reviving a live stream would do nothing and report success.
    if (name === 'revive') {
      const record: Json = streams.getStream(id);
      if (!record) {
        log.debug('Leaving SharedSignals.consoleAction(). No such stream.');
        return this.actionRefused('STS-SSF-0045', 'SSF', name, { ok: false,
          errors: ['No stream with stream_id "' + id + '".'] });
      }
      if (!streams.revive(record, String(asked.reason || ''))) {
        log.debug('Leaving SharedSignals.consoleAction(). Not dead.');
        return this.actionRefused('STS-SSF-0095', 'SSF', name, { ok: false,
          errors: ['Stream ' + id + ' is not dead, so there is nothing to ' +
                   'revive. A stream is declared dead when its pushes have ' +
                   'all ' +
                   'failed for ssf.deadStreamTimeoutS.'] });
      }
      this.streamRevived(record, 'revived by hand');
      log.debug('Leaving SharedSignals.consoleAction(). Revived.');
      return Promise.resolve({ ok: true, errors: [],
        message: 'Stream ' + id + ' is alive again and will be pushed to. ' +
                 'Its ' +
                 'dead-letter queue is kept until ssf.deadLetterRetentionS ' +
                 'passes.' });
    }
    // EMPTY A STREAM'S DEAD-LETTER QUEUE BY HAND. What is dropped was already
    // undeliverable; nothing is sent.
    if (name === 'clear-dead-letters') {
      const record: Json = streams.getStream(id);
      if (!record) {
        log.debug('Leaving SharedSignals.consoleAction(). No such stream.');
        return this.actionRefused('STS-SSF-0045', 'SSF', name, { ok: false,
          errors: ['No stream with stream_id "' + id + '".'] });
      }
      const gone = streams.clearDeadLettersFor(id);
      audit.audit({ action: 'ssf.deadletter.clear', category: 'signals',
        protocol: 'SSF', channel: 'http', target: id,
        summary: gone + ' dead letter(s) dropped from ' + id });
      log.debug('Leaving SharedSignals.consoleAction(). Dead letters cleared.');
      return Promise.resolve({ ok: true, errors: [],
        message: gone + ' dead letter(s) dropped from ' + id + '.' });
    }
    // THE REFUSAL IS SPELLED THE WAY EVERY OTHER ACTION HANDLER HERE SPELLS IT,
    // AND IT WAS NOT UNTIL 2026-09-01. It said `"x" is not an action on this
    // resource. The ones that are: …`, which reads perfectly well and is
    // INVISIBLE to the two checks that actually depend on this sentence:
    // `tests/protocol/admin_api.js` requires /unknown action/i before it will
    // parse the list — that is the console/API parity check, so /ssf's four
    // actions were being compared against nothing — and
    // `tests/protocol/sts_admin_api_operations.js` matches `Unknown action "x".
    // <count phrase>: <list>.` across every documented resource, which is what
    // caught it. The lesson is the one `helpers.numberWord()`'s header already
    // states: this sentence is not prose, it is READ, and a handler that writes
    // it its own way turns a check off with nothing failing.
    //
    // The count comes from the LIST rather than from a word typed beside it,
    // for the same reason: `applicationsAction()` said "The six are" over seven
    // for a fortnight.
    log.debug('Leaving SharedSignals.consoleAction(). Unknown action.');
    return this.actionRefused('STS-SSF-0049', 'SSF', name, { ok: false,
      errors: ['Unknown action "' + String(name) + '". The ' +
        numberWord(SharedSignals.CONSOLE_ACTIONS.length) + ' are: ' +
        SharedSignals.CONSOLE_ACTIONS.join(', ') + '.'] });
  }
  // ---------------------------------------------------------------------------
  // AUTOMATIC EMISSION — THE ONE PLACE IN THIS SERVICE WHERE AN ENDPOINT IS NOT
  // WHAT STARTS THE WORK.
  //
  // Every other protocol family here answers a request. This function is called
  // because somebody signed in, presented a session or signed out, and it makes
  // a Security Event Token go out to whoever agreed to be told. That is what
  // CAEP is FOR, and it is the sentence on `GET /ssf`'s *what it deliberately
  // does not do* list that had to change: while the only vocabulary was the
  // pipe's own, "this service generates no event on its own" was honest,
  // because SSF defines no event about a session and a transmitter that
  // invented one would have been inventing a vocabulary. CAEP is that
  // vocabulary.
  //
  // `caep.autoEmit` puts the old behaviour back rather than leaving it only in
  // the history of this file, and `GET /ssf` reads the setting rather than
  // asserting either sentence.
  //
  // **THE DIVISION OF LABOUR.** `caep.ts` decides WHAT the event would be and
  // updates the register whether or not anything is sent; this decides WHERE it
  // goes. That is why the register shows a session with a count of zero — which
  // is the answer to "why did nothing arrive?" nine times out of ten, and the
  // answer is *nobody asked for that type*.
  //
  // **IT RETURNS A PROMISE AND NOBODY AWAITS IT.** `authn.js` calls this from
  // inside a sign-out and does not wait, deliberately: a push delivery takes as
  // long as somebody else's endpoint does, and a sign-out that blocked on a
  // receiver's TCP timeout would be a sign-out that hangs. Every outcome is
  // logged and recorded on the stream, which is where a person looks anyway.
  // ---------------------------------------------------------------------------
  /**
   * Sends the CAEP event a session change calls for, as `caep.observe()`
   * decides it, to every stream that takes its type and covers its subject.
   * Installed as `authn`'s session observer; nobody awaits it.
   *
   * @param notice - the session observer's notice
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  caepAutoEmit(notice?: Json): Promise<EmitResult> {
    const { log, subjects, events, caep, streams, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.caepAutoEmit().');
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.caepAutoEmit(). SSF is off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    // THE PARTIES OF A SESSION THAT IS ENDING ARE KEPT FIRST (#2234), before
    // its session-revoked is built and its candidate streams chosen, so the
    // event that ends a session on an application still reaches that
    // application's stream — and so does a RISC event about the same act,
    // whichever order its door sends the two in. `application_sessions.ts`
    // argues it.
    if (notice && notice.kind === 'revoked' && notice.session) {
      this.deps.appSessions.noteEnded(notice.session);
    }
    // THE ISSUER IS ADDED HERE AND NOT IN `authn.js`, because it is an SSF fact
    // and that module has no business knowing one. It matters more than it
    // looks: the subject names the person by ISSUER and subject, and a receiver
    // matches that `iss` against the issuer it discovered — so an event built
    // with the wrong one names somebody the receiver has never heard of and is
    // refused, which reads at the far end as a bad subject rather than as a
    // misconfigured transmitter.
    const due: Json = caep.observe(Object.assign({}, notice || {},
        { issuer: this.issuerFor((notice || {}).req || null),
          classifyPrincipal: this.principalOfSession.bind(this) }));
    if (!due) {
      log.debug('Leaving SharedSignals.caepAutoEmit(). Nothing is due.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    const candidates = streams.listStreams().filter((record) => {
      return streams.deliversEvent(record, due.uri) &&
             this.coversSubject(record, due.subject);
    });
    if (!candidates.length) {
      // SAID ONCE, AT INFO, AND IT IS THE MOST USEFUL LINE THIS FEATURE
      // PRODUCES. "Nothing arrived" is the commonest report about any Shared
      // Signals deployment and its commonest cause is this: the event happened,
      // the transmitter built it, and no stream had asked for that type or
      // covered that subject. The register carries the same fact for the page.
      log.info('caep: a ' + due.uri.slice(events.CAEP_PREFIX.length) + ' is ' +
               'due for session ' + due.row.sessionId + ' and NO STREAM ' +
               'takes it — ' + streams.listStreams().length + ' stream(s) ' +
               'exist, and none both delivers that type and covers ' +
               subjects.describeSubject(due.subject) + '. The event is ' +
               'recorded on /admin/caep-sessions with nothing sent.');
      due.row.notes.push('A ' + due.uri.slice(events.CAEP_PREFIX.length) +
          ' was due and no stream takes it.');
      due.row.notes = due.row.notes.slice(-5);
      log.debug('Leaving SharedSignals.caepAutoEmit(). No stream takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug("Leaving SharedSignals.caepAutoEmit().");
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record) => {
      return this.transmit(record, { txn: txn, uri: due.uri,
        payload: due.payload,
        subject: due.subject, toe: due.payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      // AT debug (2026-09-21): one line per SESSION EVENT, and every SCIM
      // request is a session — a bulk load wrote ten thousand of these. A
      // stream that stops taking them is reported by the dead-letter summary.
      log.debug('caep: ' + due.uri.slice(events.CAEP_PREFIX.length) + ' for ' +
                'session ' + due.row.sessionId + ' went to ' + sent + ' of ' +
                candidates.length + ' stream(s).');
      log.debug('Leaving SharedSignals.caepAutoEmit(). ' + sent + ' sent.');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.caepAutoEmit(): ' +
                ((e && e.message) || e));
      // Swallowed HERE as well as in authn.js, and not redundantly: that catch
      // covers this function throwing synchronously and this one covers a
      // rejected promise nobody is waiting on, which node reports as an
      // unhandled rejection and — depending on the flags — ends the process.
      log.error(errorCodes.tag('STS-SSF-0056') +
                'caep: automatic emission failed: ' + e.message);
      log.debug('Leaving SharedSignals.caepAutoEmit(). Failed.');
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  // ---------------------------------------------------------------------------
  // WHO A SESSION IS ABOUT, WHEN IT IS NOT A PERSON (#221 P5, rcbj's question 4
  // of 2026-09-27: whether such sessions are announced, and under what).
  //
  // Three families start a session for a caller that need not be a person —
  // a SCIM client (`scim_auth.ts`), a SPIRE Server API caller
  // (`spiffe_grpc.ts`) and a WS-Trust requester (`wstrust.ts`) — and they
  // ARE announced, as they were: a receiver that cares what an application
  // or a workload is doing with this service is owed the same
  // session-established / presented / revoked a person's sign-in gets. What
  // changed is the subject. Until #221 it was a `user` naming "whatever the
  // directory filed that caller under", which for a SCIM client
  // authenticated with its own client credentials was an `iss_sub` whose
  // `sub` was empty or a client_id. Now:
  //
  //   * a SPIFFE ID (`spiffe://...`) is a WORKLOAD — `application` with
  //     format `uri` — even where the directory filed a person entry under
  //     it: what authenticated is the workload's SVID;
  //   * a name that resolves to a PERSON entry (it has a `urn:uuid:` `sub`)
  //     is a person, unchanged — a service account (#221 P1) among them;
  //   * a name that is an APPLICATION entry's identifier is the application
  //     — `application` with format `opaque`;
  //   * anything else is left as it was.
  //
  // Asked once per session, when its CAEP row is made (`caep.observe()`).
  // ---------------------------------------------------------------------------
  /**
   * Says what kind of principal a session's subject is when it is not a
   * person: a SPIFFE workload or an application entry.
   *
   * @param username - the name the session was started for
   * @param sub - the person subject the directory gave it, or ''
   * @returns `{ workload }`, `{ application }`, or null for a person (or a
   * name nothing here recognises)
   */
  principalOfSession(username: string, sub: string): Json {
    const { log, applications } = this.deps;
    log.debug('Entering SharedSignals.principalOfSession().');
    const name = String(username || '');
    if (/^spiffe:\/\//i.test(name)) {
      log.debug('Leaving SharedSignals.principalOfSession(). A workload.');
      return { workload: name };
    }
    if (!name || /^urn:uuid:/i.test(String(sub || ''))) {
      log.debug('Leaving SharedSignals.principalOfSession(). A person.');
      return null;
    }
    let known = false;
    try {
      known = !!applications.get(name);
    } catch (e) {
      log.debug('Caught in SharedSignals.principalOfSession(): ' +
                ((e && e.message) || e));
      known = false;
    }
    log.debug('Leaving SharedSignals.principalOfSession(). ' +
              (known ? 'An application.' : 'Unknown.'));
    return known ? { application: name } : null;
  }

  // ---------------------------------------------------------------------------
  // A REALM'S SIGNING KEYS ROTATED (#42, rcbj's D4) — this service's own event,
  // to every stream that delivers it, from `common/signing_rotation.ts` after
  // the rotation has happened. It has no subject, so every stream that asked
  // for the type gets it. Never throws: the rotation stands whatever happens
  // to the notice of it.
  // ---------------------------------------------------------------------------
  /**
   * Sends this service's `signing-key-rotated` event to every stream of the
   * ambient realm that takes it, after a rotation of the realm's signing keys.
   *
   * @param notice - what rotated
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  signingKeyRotated(notice?: Json): Promise<EmitResult> {
    const { log, events, streams, errorCodes, helpers } = this.deps;
    log.debug('Entering SharedSignals.signingKeyRotated().');
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.signingKeyRotated(). SSF is off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    const n = notice || {};
    const uri = events.SIGNING_KEY_ROTATED;
    let base = '';
    try {
      base = helpers.baseUrlOf(null);
    } catch (e) {
      // No public base URL outside a request: the two links are optional
      // members, and the event goes without them.
      log.debug('Caught in SharedSignals.signingKeyRotated(): ' +
                ((e && e.message) || e));
      base = '';
    }
    const payload = events.EVENT_BY_URI[uri].generate({
      realm: n.realm, reason: n.reason,
      rotated: (n.rotated || []).map(function (r: Json): string {
        return r.unit + ' ' + r.from + ' -> ' + r.to;
      }).join(', '),
      jwks_uri: base ? helpers.rebaseTo(base, 'oauth-oidc') +
                       '/oauth2/jwks' : '',
      crypto_metadata_uri: base ? helpers.rebaseTo(base, 'pki') +
                                  '/crypto/metadata.json' : ''
    });
    const candidates = streams.listStreams().filter((record: Json) => {
      return streams.deliversEvent(record, uri);
    });
    if (!candidates.length) {
      log.debug('Leaving SharedSignals.signingKeyRotated(). No stream ' +
                'takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.signingKeyRotated().');
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record: Json) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        toe: payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.info('ssf: signing-key-rotated for the "' + payload.realm + '" ' +
               'realm went to ' + sent + ' of ' + candidates.length +
               ' stream(s).');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.signingKeyRotated(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0100') + 'ssf: the ' +
                'signing-key-rotated event could not be sent: ' + e.message);
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  /**
   * Tells one person's open portal that something waits for them, or no
   * longer does (#3322): this service's own `attention` event on the user
   * portal's stream and on no other, whoever else asked for its type.
   *
   * @param asked - `sub`, the person's subject; `kind` and `state`, of
   *   `common/attention.ts`
   * @returns a promise of `{ sent, why }`
   */
  async askAttention(asked: Json): Promise<Json> {
    const { log, events, streams, receivers } = this.deps;
    log.debug('Entering SharedSignals.askAttention(). ' + asked.kind);
    if (!this.enabled() || !receivers.enabled()) {
      log.debug('Leaving SharedSignals.askAttention(). Off.');
      return { sent: 0, why: 'Shared Signals or the portal\'s receiver is ' +
                             'off' };
    }
    const record = receivers.streamFor('user-portal');
    if (record) {
      receivers.askForAnnouncements(receivers.surfaceOf('user-portal'),
                                    record, events.ATTENTION);
    }
    if (!record || record.status === 'disabled' ||
        !streams.deliversEvent(record, events.ATTENTION)) {
      log.debug('Leaving SharedSignals.askAttention(). No stream.');
      return { sent: 0, why: 'the portal\'s stream does not take it' };
    }
    const payload = events.EVENT_BY_URI[events.ATTENTION].generate({
      kind: asked.kind, state: asked.state });
    const report: Json = await this.transmit(record, { txn: this.newTxn(),
      uri: events.ATTENTION, payload: payload, toe: payload.event_timestamp,
      subject: { format: 'iss_sub', iss: this.issuerFor(null),
                 sub: String(asked.sub) } });
    log.debug('Leaving SharedSignals.askAttention().');
    return { sent: report && report.ok ? 1 : 0,
             why: (report && report.why) || '' };
  }

  // ---------------------------------------------------------------------------
  // AN ANNOUNCEMENT TO THE PEOPLE SIGNED IN (#1086) — this service's own
  // `announcement` event, from Server configuration → Broadcast Announcement
  // and `POST /admin-api/broadcast/send`. Sent ONLY to this service's own
  // receiver streams (`ssf_receivers.ts`, the streams CAEP and RISC reach the
  // console, the portal and reports on), for the surfaces chosen: it is a
  // message to the people using those three applications, and a remote
  // receiver that asked for every `sts` type has no tab to draw it in. Each
  // surface's receiver collects it over `/ssf/poll`, keeps it, and its open
  // tabs collect it from their own API.
  //
  // `everyRealm` sends it in every realm, each realm's own streams under its
  // own issuer; WHO may ask for that is the caller's to decide (the console
  // and the management API allow it to a service administrator in the
  // default realm). Never throws.
  // ---------------------------------------------------------------------------
  /**
   * Broadcasts an administrator's announcement to the open tabs of this
   * service's own admin console, user portal and reports application.
   *
   * @param asked - `message`, `surfaces` (ids of `receivers.SURFACES`),
   *   `everyRealm`, and `by` (who, for the audit row)
   * @returns a promise of `{ ok, errors?, sent, streams, realms, why? }`;
   *   it never rejects
   */
  async broadcastAnnouncement(asked?: Json): Promise<Json> {
    const { log, events, streams, errorCodes, config, realms, audit,
            receivers } = this.deps;
    log.debug('Entering SharedSignals.broadcastAnnouncement().');
    const a = asked || {};
    const message = String(a.message || '').trim();
    const known = (receivers.SURFACES as Json[]).map(function (one: Json) {
      return String(one.id);
    });
    const chosen = (Array.isArray(a.surfaces) ? a.surfaces
                                              : (a.surfaces ? [a.surfaces]
                                                            : []))
      .map(String).filter(function (one: string, i: number, all: string[]) {
        return one !== '' && all.indexOf(one) === i;
      });
    const max = Number(config.value('ssf.announcementMaxChars'));
    const errors: string[] = [];
    if (!message) {
      errors.push('An announcement needs a message.');
    } else if (message.length > max) {
      errors.push('The message is ' + message.length + ' characters; ' +
                  'ssf.announcementMaxChars allows ' + max + '.');
    }
    if (!chosen.length) {
      errors.push('Choose at least one application to show it in.');
    }
    const unknown = chosen.filter(function (one: string) {
      return known.indexOf(one) < 0;
    });
    if (unknown.length) {
      errors.push('Not an application this service has: ' +
                  unknown.join(', ') + '. The three are: ' +
                  known.join(', ') + '.');
    }
    if (errors.length) {
      log.debug('Leaving SharedSignals.broadcastAnnouncement(). Refused.');
      return errorCodes.mark({ ok: false, errors: errors, sent: 0,
                               streams: 0, realms: [] }, 'STS-SSF-0153');
    }
    const uri = events.ANNOUNCEMENT;
    const targets = a.everyRealm ? realms.list() : [realms.current()];
    const outcome: Json = { ok: true, sent: 0, streams: 0, realms: [] };
    if (!this.enabled() || !receivers.enabled()) {
      outcome.why = !this.enabled() ? 'Shared Signals is off (ssf.enabled).'
        : 'This service\'s own receivers are off (ssf.internalReceivers).';
    } else {
      for (const realm of targets) {
        await realms.run(realm, async () => {
          const here: Json = { realm: realms.currentId(), sent: 0,
                               streams: 0, skipped: [] };
          // EACH SURFACE'S STREAM BY `streamFor()`, NEVER BY THE MARKER
          // ALONE (#1088): `internalSurface` is not an SSF member and is the
          // half of a record a persisted round trip can lose, which is why
          // `streamFor()` asks for the derived id first. Selecting on the
          // marker sent nothing on 8081, whose records came from the store.
          const candidates: Json[] = [];
          chosen.forEach((surfaceId: string) => {
            const record = receivers.streamFor(surfaceId);
            // A STREAM THE STORE CARRIED OVER asks for the event here, once,
            // before it is judged (#1091): seeding's own ask ran before the
            // store's record arrived, and `pollAll()` may not have run yet.
            if (record) {
              receivers.askForAnnouncements(receivers.surfaceOf(surfaceId),
                                            record);
            }
            const why = !record ? 'has no receiver stream in this realm'
              : (record.status === 'disabled' ? 'its stream is disabled'
                : (!streams.deliversEvent(record, uri)
                  ? 'its stream does not take the announcement event'
                  : ''));
            if (why) {
              here.skipped.push(surfaceId + ' ' + why);
            } else if (candidates.indexOf(record) < 0) {
              candidates.push(record);
            }
          });
          here.streams = candidates.length;
          if (candidates.length) {
            const payload = events.EVENT_BY_URI[uri].generate({
              realm: here.realm, message: message, surfaces: chosen });
            // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0
            // section 4.1.9).
            const txn = this.newTxn();
            try {
              const reports = await Promise.all(candidates.map(
                (record: Json) => {
                  return this.transmit(record, { txn: txn, uri: uri,
                    payload: payload, toe: payload.event_timestamp,
                    // The operator's own send, and `sent` is its answer.
                    now: true });
                }));
              here.sent = reports.filter(function (one: Json) {
                return one && one.ok;
              }).length;
            } catch (e) {
              log.debug('Caught in SharedSignals.broadcastAnnouncement(): ' +
                        ((e && e.message) || e));
              log.error(errorCodes.tag('STS-SSF-0155') + 'ssf: an ' +
                        'announcement could not be sent in the "' +
                        here.realm + '" realm: ' + ((e && e.message) || e));
              here.why = String((e && e.message) || e);
            }
          }
          outcome.sent += here.sent;
          outcome.streams += here.streams;
          outcome.realms.push(here);
        });
      }
      if (!outcome.sent) {
        const reasons = [].concat(...outcome.realms.map((one: Json) => {
          return (one.skipped || []).map((what: string) => {
            return what + (outcome.realms.length > 1
              ? ' (realm ' + one.realm + ')' : '');
          });
        }));
        outcome.why = (reasons.length ? reasons.join('; ')
          : 'no receiver stream of the chosen applications took it') +
          '. See /admin/ssf.';
      }
    }
    if (!outcome.sent) {
      log.warn(errorCodes.tag('STS-SSF-0154') + 'ssf: an announcement ' +
               'reached no stream: ' + outcome.why);
    }
    audit.audit({ action: 'ssf.announcement.broadcast', category: 'signals',
      protocol: 'SSF', channel: 'internal',
      outcome: outcome.sent ? 'success' : 'failure',
      errorCode: outcome.sent ? '' : 'STS-SSF-0154',
      target: chosen.join(','),
      summary: 'An announcement was broadcast to ' + chosen.join(', ') +
               (a.everyRealm ? ' in every realm' : '') + ' by ' +
               String(a.by || 'an administrator'),
      detail: { surfaces: chosen, everyRealm: !!a.everyRealm,
                characters: message.length, sent: outcome.sent,
                streams: outcome.streams } });
    // WHAT THE CONSOLE SAYS when the act is done: English, as every answer
    // of the management API is.
    outcome.message = outcome.sent
      ? 'The announcement went to ' + outcome.sent + ' of ' +
        outcome.streams + ' receiver stream(s) in ' +
        outcome.realms.length + ' realm(s); open tabs show it within ' +
        'seconds.'
      : 'Nothing was sent: ' + outcome.why;
    log.info('ssf: an announcement went to ' + outcome.sent + ' of ' +
             outcome.streams + ' receiver stream(s) in ' +
             outcome.realms.length + ' realm(s).');
    log.debug('Leaving SharedSignals.broadcastAnnouncement().');
    return outcome;
  }

  // ---------------------------------------------------------------------------
  // A REALM'S KERBEROS TICKETS WERE INVALIDATED (#169, rcbj's decision 4) —
  // this service's own event, from `kerberos/krb5_krbtgt_rotation.ts` after a
  // "rotate and invalidate" of the krbtgt key: every TGT in the realm is
  // refused from now on. No subject, so every stream that asked for the type
  // gets it. Never throws, for `signingKeyRotated()`'s reason.
  // ---------------------------------------------------------------------------
  /**
   * Sends this service's `kerberos-tickets-invalidated` event to every stream
   * of the ambient realm that takes it, after the krbtgt key was rotated with
   * nothing kept.
   *
   * @param notice - what was rotated
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  kerberosTicketsInvalidated(notice?: Json): Promise<EmitResult> {
    const { log, events, streams, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.kerberosTicketsInvalidated().');
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.kerberosTicketsInvalidated(). SSF is ' +
                'off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    const n = notice || {};
    const uri = events.KERBEROS_TICKETS_INVALIDATED;
    const payload = events.EVENT_BY_URI[uri].generate({
      realm: n.realm, kerberos_realm: n.kerberos_realm, kvno: n.kvno,
      reason: n.reason });
    const candidates = streams.listStreams().filter((record: Json) => {
      return streams.deliversEvent(record, uri);
    });
    if (!candidates.length) {
      log.debug('Leaving SharedSignals.kerberosTicketsInvalidated(). No ' +
                'stream takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.kerberosTicketsInvalidated().');
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record: Json) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        toe: payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.info('ssf: kerberos-tickets-invalidated for the "' + payload.realm +
               '" realm went to ' + sent + ' of ' + candidates.length +
               ' stream(s).');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.kerberosTicketsInvalidated(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0112') + 'ssf: the ' +
                'kerberos-tickets-invalidated event could not be sent: ' +
                e.message);
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  // ---------------------------------------------------------------------------
  // ANOTHER KEY A RELYING PARTY PINS MOVED (#245) — a realm's OpenID
  // Federation entity key, its SPIFFE authorities, or the listener
  // certificate: `federation-key-rotated`, `spiffe-authority-rotated` and
  // `tls-certificate-changed`, this service's own, beside
  // `signingKeyRotated()` and in its shape (`ssf_events.js` argues why they
  // are sibling types rather than more units of that one). To every stream
  // of the AMBIENT realm that delivers the type; `ssf/service_signals.ts`
  // enters the realm, and enters each one in turn for the listener, which is
  // the whole service's. `notice.rotated` is `[{ unit, from, to }]`; the
  // address a receiver fetches again is built here, from the realm's base.
  // Never throws, for `signingKeyRotated()`'s reason.
  // ---------------------------------------------------------------------------
  /**
   * Sends this service's event for a moved key relying parties pin to every
   * stream of the ambient realm that takes it: `federation-key-rotated`,
   * `spiffe-authority-rotated` or `tls-certificate-changed`, naming the address
   * to fetch again.
   *
   * @param kind - `federation`, `spiffe` or `tls`
   * @param notice - `rotated: [{ unit, from, to }]`, the reason, and
   * `bundleChanged` for SPIFFE
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  serviceKeyChanged(kind: string, notice?: Json): Promise<EmitResult> {
    const { log, events, streams, errorCodes, helpers, config } = this.deps;
    log.debug('Entering SharedSignals.serviceKeyChanged(). ' + kind);
    const kinds: Json = {
      federation: { uri: events.FEDERATION_KEY_ROTATED,
                    member: 'entity_configuration_uri',
                    path: '/.well-known/openid-federation' },
      spiffe: { uri: events.SPIFFE_AUTHORITY_ROTATED, member: 'bundle_uri',
                path: String(config.value('spiffe.bundlePath') ||
                             '/spiffe/bundle') },
      tls: { uri: events.TLS_CERTIFICATE_CHANGED, member: 'certificate_uri',
             path: '/tls/server-certificate' }
    };
    const chosen = kinds[kind];
    if (!chosen) {
      log.debug('Leaving SharedSignals.serviceKeyChanged(). Unknown kind.');
      return Promise.resolve({ sent: 0, streams: 0,
                               why: 'no such kind of key: ' + kind });
    }
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.serviceKeyChanged(). SSF is off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    const n = notice || {};
    const uri = chosen.uri;
    let base = '';
    try {
      base = helpers.baseUrlOf(null);
    } catch (e) {
      // No public base URL outside a request: the address is an optional
      // member, and the event goes without it.
      log.debug('Caught in SharedSignals.serviceKeyChanged(): ' +
                ((e && e.message) || e));
      base = '';
    }
    const values: Json = {
      realm: n.realm, reason: n.reason,
      rotated: (n.rotated || []).map(function (r: Json): string {
        return r.unit + ' ' + r.from + ' -> ' + r.to;
      }).join(', '),
      trust_domain: n.trustDomain,
      bundle_changed: n.bundleChanged
    };
    values[chosen.member] = base ? base + chosen.path : '';
    const payload = events.EVENT_BY_URI[uri].generate(values);
    const candidates = streams.listStreams().filter((record: Json) => {
      return streams.deliversEvent(record, uri);
    });
    if (!candidates.length) {
      log.debug('Leaving SharedSignals.serviceKeyChanged(). No stream ' +
                'takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.serviceKeyChanged().');
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record: Json) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        toe: payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.info('ssf: ' + uri.slice(uri.lastIndexOf(':') + 1) + ' for the "' +
               payload.realm + '" realm went to ' + sent + ' of ' +
               candidates.length + ' stream(s).');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.serviceKeyChanged(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0123') + 'ssf: the ' + uri +
                ' event could not be sent: ' + e.message);
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  // ---------------------------------------------------------------------------
  // WHAT AN EMBEDDED REMOTE PEP PULLS MOVED (#2028, part of #1206; rcbj's
  // D4): `pep-policies-changed`, this service's own, about the APPLICATION
  // the PEP is embedded in. `xacml.ts` decides that a PEP's
  // bound-application scope or the AuthZEN catalogue moved, and
  // `ssf/service_signals.ts` hands it here; this builds the payload (the
  // PEP's name, what moved, the new token — never a policy) and sends one SET
  // to every stream of the AMBIENT realm that the application OWNS and that
  // delivers the type, which `deliversEvent()` asks of the owner's
  // `ssfAllowedEvents` like any CAEP or RISC type. The subject is the
  // application's complex subject (`applicationSubject()`). Never throws,
  // for `serviceKeyChanged()`'s reason: it follows a policy deploy that has
  // already happened.
  // ---------------------------------------------------------------------------
  /**
   * Sends `pep-policies-changed` to the streams an application owns, for one
   * remote PEP embedded in it.
   *
   * @param notice - `application`, `pep`, `changed` (`policies` and/or
   *   `catalogue`) and `syncToken`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  pepPoliciesChanged(notice?: Json): Promise<EmitResult> {
    const { log, events, streams, subjects, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.pepPoliciesChanged().');
    const n = notice || {};
    const application = String(n.application || '');
    if (!this.enabled() || !application || !n.pep) {
      log.debug('Leaving SharedSignals.pepPoliciesChanged(). Off, or no ' +
                'application or PEP named.');
      return Promise.resolve({ sent: 0, streams: 0,
                               why: 'not sent: off, or nobody named' });
    }
    const uri = events.PEP_POLICIES_CHANGED;
    let candidates: Json[] = [];
    let payload: Json = null;
    let subject: Json = null;
    try {
      payload = events.EVENT_BY_URI[uri].generate({ pep: n.pep,
        changed: n.changed, sync_token: n.syncToken });
      subject = subjects.applicationSubject(application, '');
      candidates = streams.listStreams().filter((record: Json) => {
        return streams.ownerApplication(record) === application &&
               streams.deliversEvent(record, uri);
      });
    } catch (e) {
      log.debug('Caught in SharedSignals.pepPoliciesChanged(): ' +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-SSF-0166') + 'ssf: pep-policies-changed ' +
               'for "' + String(n.pep) + '" could not be built: ' +
               ((e && e.message) || e));
      return Promise.resolve({ sent: 0, streams: 0,
                               why: String((e && e.message) || e) });
    }
    if (!candidates.length) {
      log.debug('Leaving SharedSignals.pepPoliciesChanged(). No stream of ' +
                'the application takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.pepPoliciesChanged().');
    const txn = this.newTxn();
    return Promise.all(candidates.map((record: Json) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
                                     subject: subject });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.info('ssf: pep-policies-changed (' + payload.changed.join(', ') +
               ') for the remote PEP "' + payload.pep + '" embedded in "' +
               application + '" went to ' + sent + ' of ' +
               candidates.length + ' stream(s).');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.pepPoliciesChanged(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0166') + 'ssf: pep-policies-changed ' +
                'for "' + String(n.pep) + '" could not be sent: ' + e.message);
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  /**
   * Sends `access-request-finished` (#2022) to the streams an application
   * owns: an AuthZEN access request it submitted finished. Never rejects.
   *
   * @param notice - `application`, `taskId`, `status`, `statusEndpoint`
   *   and `finishedAt`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  accessRequestFinished(notice?: Json): Promise<EmitResult> {
    const { log, events, streams, subjects, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.accessRequestFinished().');
    const n = notice || {};
    const application = String(n.application || '');
    if (!this.enabled() || !application || !n.taskId) {
      log.debug('Leaving SharedSignals.accessRequestFinished(). Off, or ' +
                'no application or task named.');
      return Promise.resolve({ sent: 0, streams: 0,
                               why: 'not sent: off, or nobody named' });
    }
    const uri = events.ACCESS_REQUEST_FINISHED;
    let candidates: Json[] = [];
    let payload: Json = null;
    let subject: Json = null;
    try {
      payload = events.EVENT_BY_URI[uri].generate({ task_id: n.taskId,
        status: n.status, status_endpoint: n.statusEndpoint,
        event_timestamp: n.finishedAt });
      subject = subjects.applicationSubject(application, '');
      candidates = streams.listStreams().filter((record: Json) => {
        return streams.ownerApplication(record) === application &&
               streams.deliversEvent(record, uri);
      });
    } catch (e) {
      log.debug('Caught in SharedSignals.accessRequestFinished(): ' +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-SSF-0169') + 'ssf: ' +
               'access-request-finished for "' + String(n.taskId) + '" ' +
               'could not be built: ' + ((e && e.message) || e));
      return Promise.resolve({ sent: 0, streams: 0,
                               why: String((e && e.message) || e) });
    }
    if (!candidates.length) {
      log.debug('Leaving SharedSignals.accessRequestFinished(). No stream ' +
                'of the application takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.accessRequestFinished().');
    const txn = this.newTxn();
    return Promise.all(candidates.map((record: Json) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
                                     subject: subject });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.info('ssf: access-request-finished (' + payload.status + ') for ' +
               payload.task_id + ' went to ' + sent + ' of ' +
               candidates.length + ' stream(s) of "' + application + '".');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.accessRequestFinished(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0169') + 'ssf: ' +
                'access-request-finished for "' + String(n.taskId) + '" ' +
                'could not be sent: ' + e.message);
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  // ---------------------------------------------------------------------------
  // A CAEP EVENT A PROTOCOL FAMILY OBSERVED ABOUT SOMETHING THAT IS NOT A
  // SIGN-ON SESSION.
  //
  // `caepAutoEmit()` above is fed by `authn.js`, and its subject is always a
  // row in the CAEP session register. GNAP (2026-09-12) is the first family
  // whose sessions are not sign-on sessions — a grant is a DELEGATED session
  // between a client instance and a resource owner, with a revocation of its
  // own — so it needs the same delivery without the register.
  // `gnap/gnap_signals.ts` argues why a revoked grant is a `session-revoked` at
  // all.
  //
  // **THE CALLER BUILDS THE SUBJECT AND THIS BUILDS EVERYTHING ELSE**, for
  // `caepAutoEmit()`'s division of labour: the payload through
  // `caep.buildPayload()` so there is one shape for every CAEP event this
  // service sends, and the candidate streams through `streamCoversSubject()` so
  // a family's subject scope (`ssf_streams.setSubjectScope()`) is honoured here
  // exactly as it is for a sign-on session.
  //
  // **IT NEVER REJECTS.** A grant revocation does not wait on somebody else's
  // push endpoint, and a failure is logged, coded and recorded on the stream.
  // ---------------------------------------------------------------------------
  /**
   * Sends a CAEP event a protocol family observed about something that is not a
   * sign-on session, such as a revoked GNAP grant. The caller builds the
   * subject; the payload and the streams are chosen here.
   *
   * @param asked - `protocol`, `type` (the CAEP event type), `subject`,
   * `values`, `initiatingEntity` and the reasons
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  emitProtocolEvent(asked?: Json): Promise<EmitResult> {
    const { log, audit, subjects, events, caep, streams,
            errorCodes } = this.deps;
    log.debug('Entering SharedSignals.emitProtocolEvent().');
    const options = asked || {};
    const protocol = String(options.protocol || 'a protocol');
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.emitProtocolEvent(). SSF is off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    const type = String(options.type || '');
    const uri = type.indexOf(events.CAEP_PREFIX) === 0 ? type :
                events.CAEP_PREFIX + type;
    const row: Json = events.EVENT_BY_URI[uri];
    if (!row || row.family !== 'caep') {
      log.warn(errorCodes.tag('STS-SSF-0073') + 'ssf: ' + protocol + ' asked ' +
          'for a CAEP "' +
               type + '", which is not one of CAEP\'s event types; nothing ' +
                      'was ' +
                      'sent.');
      log.debug('Leaving SharedSignals.emitProtocolEvent(). Not a CAEP type.');
      return Promise.resolve({ sent: 0, streams: 0,
                               why: 'not a CAEP event type' });
    }
    let payload;
    try {
      payload = caep.buildPayload(uri, options.values || {}, {
        initiatingEntity: String(options.initiatingEntity || 'system'),
        reasonAdmin: String(options.reasonAdmin || ''),
        reasonUser: String(options.reasonUser || '')
      });
    } catch (e) {
      log.debug('Caught in SharedSignals.emitProtocolEvent(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0075') + 'ssf: a CAEP ' + row.name +
          ' ' +
          'from ' + protocol +
                ' could not be built: ' + e.message);
      log.debug('Leaving SharedSignals.emitProtocolEvent(). ' +
                'The payload could not be built.');
      return Promise.resolve({ sent: 0, streams: 0, why: e.message });
    }
    const verdict: Json = events.validateEvent(uri, payload);
    if (!verdict.ok) {
      log.warn(errorCodes.tag('STS-SSF-0074') + 'ssf: a CAEP ' + row.name +
          ' ' +
          'from ' + protocol +
               ' is not a valid event and was not sent: ' +
          verdict.errors.join(' '));
      log.debug('Leaving SharedSignals.emitProtocolEvent(). ' +
                'The payload is invalid.');
      return Promise.resolve({ sent: 0, streams: 0,
                               why: verdict.errors.join(' ') });
    }
    const subject = options.subject;
    const candidates = streams.listStreams().filter((record) => {
      return streams.deliversEvent(record, uri) &&
             (!subject || this.coversSubject(record, subject));
    });
    if (!candidates.length) {
      // The same line caepAutoEmit() says, for the same reason: "nothing
      // arrived" is almost always "no stream asked for that type".
      log.info('ssf: a ' + row.name + ' from ' + protocol + ' is due about ' +
               (subject ? subjects.describeSubject(subject) : 'nobody') + ' ' +
                   'and NO STREAM takes it.');
      log.debug('Leaving SharedSignals.emitProtocolEvent(). ' +
                'No stream takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    audit.audit({ action: 'caep.event.emit', category: 'signals',
      protocol: 'CAEP', channel: 'http',
      target: subject && subject.session ? String(subject.session.id || '')
                                         : '',
      summary: 'A CAEP ' + row.name + ' was emitted for ' + protocol,
      detail: { type: uri, streams: candidates.length, via: protocol } });
    log.debug("Leaving SharedSignals.emitProtocolEvent().");
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        subject: subject,
        toe: payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      // AT debug (2026-09-21), for the reason caepAutoEmit() gives.
      log.debug('ssf: ' + row.name + ' from ' + protocol + ' went to ' + sent +
                ' of ' + candidates.length + ' stream(s).');
      log.debug('Leaving SharedSignals.emitProtocolEvent(). ' +
                '' + sent + ' sent.');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.emitProtocolEvent(): ' +
                ((e && e.message) || e));
      // A rejected promise nobody waits on would be an unhandled rejection.
      log.error(errorCodes.tag('STS-SSF-0075') + 'ssf: a CAEP ' + row.name +
          ' ' +
          'from ' + protocol +
                ' could not be delivered: ' + e.message);
      log.debug('Leaving SharedSignals.emitProtocolEvent(). Failed.');
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  // ---------------------------------------------------------------------------
  // ONE OF THIS SERVICE'S OWN EVENT TYPES ABOUT A SUBJECT THE CALLER BUILT
  // (#3028): `emitProtocolEvent()` for what CAEP has no type for. The streams
  // are chosen by the same two questions, so a subject list, a person's own
  // stream and a family's scope hold here as they do there. Never rejects.
  // ---------------------------------------------------------------------------
  /**
   * Sends one of this service's own event types about a subject.
   *
   * @param asked - `protocol`, `type` (the name after the prefix),
   *   `subject` and `values`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  async emitOwnEvent(asked: Json): Promise<EmitResult> {
    const { log, events, streams, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.emitOwnEvent(). ' + asked.type);
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.emitOwnEvent(). SSF is off.');
      return { sent: 0, streams: 0 };
    }
    const uri = events.STS_PREFIX + String(asked.type || '');
    let found = 0;
    try {
      const row: Json = events.EVENT_BY_URI[uri];
      if (!row || !asked.subject) {
        throw new Error('it is no event type of this service, or names ' +
                        'nobody');
      }
      const payload = row.generate(asked.values || {});
      const verdict: Json = events.validateEvent(uri, payload);
      if (!verdict.ok) {
        throw new Error(verdict.errors.join(' '));
      }
      const candidates = streams.listStreams().filter((record: Json) => {
        return streams.deliversEvent(record, uri) &&
               this.coversSubject(record, asked.subject);
      });
      found = candidates.length;
      // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 4.1.9).
      const txn = this.newTxn();
      const reports = await Promise.all(candidates.map((record: Json) => {
        return this.transmit(record, { txn: txn, uri: uri, payload: payload,
          subject: asked.subject, toe: payload.event_timestamp });
      }));
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.debug('Leaving SharedSignals.emitOwnEvent(). ' + sent + ' of ' +
                found + ' stream(s).');
      return { sent: sent, streams: found, reports: reports };
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0562') + 'ssf: a ' + uri +
                ' from ' + asked.protocol + ' was not sent: ' +
                ((e && e.message) || e));
      log.debug('Leaving SharedSignals.emitOwnEvent(). Failed.');
      return { sent: 0, streams: found, why: String((e && e.message) || e) };
    }
  }

  // ---------------------------------------------------------------------------
  // THE CAEP CONSOLE AND MANAGEMENT API.
  //
  // `/admin/caep`, `/admin/caep-sessions` and `/admin-api/caep` reach this
  // directory through `admin.setCaepReporter()`, the NINTH slot, for exactly
  // the reasons the eighth exists: a require from `admin.js` to this file would
  // close a cycle, and one from `mgmt-api/admin_api.ts` would have moved every
  // `/ssf` route ahead of the management API's own — until #50's R1; it would
  // now move this family's LOAD (its stores, hooks and slots) to 19 instead.
  //
  // `action` returns a PROMISE, like the signals slot's and for the same
  // reason: emitting an event signs a JWS — possibly on libuv's thread pool —
  // and then POSTs it to somebody else's endpoint.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // WHAT THIS TRANSMITTER HAS SAID TO EACH RECEIVER, ACROSS EVERY SESSION.
  //
  // The register answers "what has been said about this SESSION" and the
  // streams table answers "what would this stream take". Neither answers the
  // question an operator actually arrives with once more than one receiver
  // exists: **is the receiver I am testing getting anything, and what.**
  //
  // **THE JOIN IS `createdBy` AND NOT `aud`.** A stream's `aud` is assigned by
  // this transmitter from the receiver's identity (#144, `assignAudience()`):
  // the identifier it authenticated as, or another name its application is
  // registered under. The application entry is created from the principal
  // that CREATED the stream, so `createdBy` is the field that names the same
  // thing the registry does. They are usually the same string, and a receiver
  // that chose one of its other names is doing something legitimate that this
  // table then shows: the row carries both.
  //
  // **AN APPLICATION WITH NO STREAM IS A ROW AND NOT AN OMISSION.** It is the
  // commonest state a receiver under test is in — declared here, nothing agreed
  // yet — and a table that showed only receivers with streams would answer
  // "where is my application" with silence. Every count is zero and the row
  // says which of the two states it is in.
  //
  // **A STREAM WITH NO APPLICATION IS COUNTED TOO**, under one row for all of
  // them. That happened while these endpoints could be left unauthenticated
  // (`ssf.authRequired`, removed 2026-09-06): there is no principal, so nothing
  // was recorded in the registry, and the events are real. Dropping them would
  // make the totals here disagree with the totals two tables up.
  // ---------------------------------------------------------------------------
  private caepApplications(): Json[] {
    const { log, applications, events, caep, streams } = this.deps;
    log.debug('Entering SharedSignals.caepApplications().');
    const caepUris = events.CAEP_EVENT_URIS;
    const all = streams.listStreams();

    // sessionId -> the streams anything went out on, so a receiver's session
    // count is the register's own answer rather than a second tally that could
    // drift from it.
    const sessionsByStream = {};
    caep.list().forEach((row) => {
      (row.streams || []).forEach((id) => {
        if (!sessionsByStream[id]) {
          sessionsByStream[id] = {};
        }
        sessionsByStream[id][row.sessionId] = true;
      });
    });

    function blank(identifier, name, registered) {
      log.debug("Entering blank().");
      const counts = {};
      caepUris.forEach((uri) => {
        counts[uri] = 0;
      });
      log.debug("Leaving blank().");
      return { identifier: identifier, name: name, registered: registered,
        dn: '', declared: false, streams: [], streamCount: 0, enabled: 0,
        deliveries: [], audiences: [], takes: [], counts: counts, total: 0,
        sessions: 0, queued: 0, delivered: 0, failed: 0, acknowledged: 0,
        receiverErrors: 0, lastPushAt: '', lastPushError: '' };
    }

    const rows = {};
    const order = [];
    function rowFor(identifier, name, registered) {
      log.debug("Entering rowFor().");
      if (!rows[identifier]) {
        rows[identifier] = blank(identifier, name, registered);
        order.push(identifier);
      }
      log.debug("Leaving rowFor().");
      return rows[identifier];
    }

    // EVERY APPLICATION THAT SUPPORTS CAEP, whether or not it has a stream. It
    // is the Shared Signals family in the registry: declared with the `ssf`
    // checkbox, seen when a stream was created, or holding an `ssfReceiverId`
    // somebody wrote by hand.
    applications.list().forEach((entry) => {
      const declared = (entry.allowedProtocols || []).indexOf('ssf') >= 0;
      const seen = (entry.recordedProtocols || []).indexOf('ssf') >= 0;
      const receiverId =
          ((entry.attributes || {}).ssfReceiverId || [])[0] || '';
      if (!declared && !seen && !receiverId) {
        return;
      }
      const row = rowFor(receiverId || entry.identifier,
                         entry.name || entry.identifier, true);
      row.dn = entry.dn || '';
      row.declared = declared;
      row.endpoints = ((entry.attributes ||
                        {}).ssfDeliveryEndpoint || []).slice();
    });

    const NOBODY = '(no application — the stream was agreed unauthenticated)';
    all.forEach((record) => {
      const who = String(record.createdBy || '');
      const known = who && who !== '(unauthenticated)';
      const row = rowFor(known ? who : NOBODY, known ? who : NOBODY, false);
      row.streams.push(record.stream_id);
      row.streamCount += 1;
      if (record.status === 'enabled') {
        row.enabled += 1;
      }
      const delivery = streams.deliveryName(record.delivery.method);
      if (row.deliveries.indexOf(delivery) < 0) {
        row.deliveries.push(delivery);
      }
      const aud = Array.isArray(record.aud) ? record.aud.join(' ')
                                            : String(record.aud || '');
      if (aud && row.audiences.indexOf(aud) < 0) {
        row.audiences.push(aud);
      }
      caepUris.forEach((uri) => {
        if (streams.deliversEvent(record, uri)) {
          const short = uri.slice(events.CAEP_PREFIX.length);
          if (row.takes.indexOf(short) < 0) {
            row.takes.push(short);
          }
        }
        const n = (record.eventCounts || {})[uri] || 0;
        row.counts[uri] += n;
        row.total += n;
      });
      row.queued += record.counters.queued;
      row.delivered += record.counters.delivered;
      row.failed += record.counters.failed;
      row.acknowledged += record.counters.acknowledged;
      row.receiverErrors += record.counters.receiverErrors;
      if (record.lastPushAt > row.lastPushAt) {
        row.lastPushAt = record.lastPushAt;
      }
      if (record.lastPushError) {
        row.lastPushError = record.lastPushError;
      }
    });

    // DISTINCT SESSIONS, counted across the receiver's streams together — a
    // session an application was told about on two of its streams is one
    // session, and adding per-stream counts would say two.
    order.forEach((identifier) => {
      const row = rows[identifier];
      const seen = {};
      row.streams.forEach((id) => {
        Object.keys(sessionsByStream[id] || {}).forEach((sessionId) => {
          seen[sessionId] = true;
        });
      });
      row.sessions = Object.keys(seen).length;
    });

    // Busiest first, then by name, so the receiver something is happening to is
    // at the top and the order is stable when nothing is happening at all.
    const out = order.map((identifier) => {
      return rows[identifier];
    });
    out.sort((a, b) => {
      if (b.total !== a.total) {
        return b.total - a.total;
      }
      if (b.streamCount !== a.streamCount) {
        return b.streamCount - a.streamCount;
      }
      return String(a.identifier).localeCompare(String(b.identifier));
    });
    log.debug('Leaving SharedSignals.caepApplications(). ' +
              '' + out.length + ' receiver(s).');
    return out;
  }

  /**
   * Builds `/admin/caep-sessions`' report: the CAEP register's, plus the issuer
   * and which streams would take a CAEP event.
   *
   * @param req - the request
   * @returns the report
   */
  caepReport(req?: Req): Json {
    const { log, events, caep, streams } = this.deps;
    log.debug('Entering SharedSignals.caepReport().');
    const report: Json = caep.report();
    report.issuer = this.issuerFor(req);
    report.ssfEnabled = this.enabled();
    // WHICH STREAMS WOULD TAKE A CAEP EVENT AT ALL, computed rather than
    // configured, because it is the question the page exists to answer second:
    // a reader who has seen a session with a count of zero wants to know
    // whether ANY stream would have taken one.
    // PER RECEIVER, ACROSS EVERY SESSION — the section /admin/caep-sessions
    // draws under the streams table. See this.caepApplications().
    report.applications = this.caepApplications();
    report.streams = streams.listStreams().map((record) => {
      const takes = events.CAEP_EVENT_URIS.filter((uri) => {
        return streams.deliversEvent(record, uri);
      });
      return { stream_id: record.stream_id, aud: record.aud,
        status: record.status, delivery: record.delivery.method,
        subjects: record.subjects.length,
        takes: takes.map((uri) => {
          return uri.slice(events.CAEP_PREFIX.length);
        }) };
    });
    log.debug('Leaving SharedSignals.caepReport(). ' +
              '' + report.tracked + ' session(s).');
    return report;
  }

  // Emit one CAEP event BY HAND, about a session this register tracks. Every
  // one of the eight is also emitted automatically now — the last two by
  // risk scoring (#62) and the device register (#164) — so this form exists
  // for what an automatic emission cannot give a receiver under test: any
  // type, any payload, on demand, about a session it chose. The emission IS
  // the operation, and its answer says which receivers took it, so it is
  // pushed at once (`now`) rather than after the commit (#1590).
  private caepEmit(asked: Json): Promise<Json> {
    const { log, audit, subjects, events, caep, streams } = this.deps;
    log.debug('Entering SharedSignals.caepEmit().');
    const uri = String(asked.type || '').indexOf(events.CAEP_PREFIX) === 0
      ? String(asked.type)
      : events.CAEP_PREFIX + String(asked.type || '');
    const row: Json = events.EVENT_BY_URI[uri];
    if (!row || row.family !== 'caep') {
      log.debug('Leaving SharedSignals.caepEmit(). Not a CAEP event type.');
      return this.actionRefused('STS-SSF-0050', 'CAEP', 'emit', { ok: false,
        errors: [
        '"' + String(asked.type || '') + '" is not one of CAEP\'s eight ' +
        'event ' +
        'types. They are: ' + events.CAEP_EVENT_URIS.map((one) => {
          return one.slice(events.CAEP_PREFIX.length);
        }).join(', ') + '.'] });
    }
    const sessionId = String(asked.session_id || '');
    const known: Json = caep.get(sessionId);
    if (!known) {
      log.debug('Leaving SharedSignals.caepEmit(). No such session.');
      return this.actionRefused('STS-SSF-0051', 'CAEP', 'emit', { ok: false,
        errors: [
        'No session "' + sessionId + '" is tracked here. A CAEP event is ' +
        'ABOUT a session — the subject names one — so there is nothing to ' +
        'compose a subject from. Sign somebody in, or pick a row from ' +
        '/admin/caep-sessions.'] });
    }
    let values = asked.payload;
    if (typeof values === 'string' && values.trim()) {
      try {
        values = JSON.parse(values);
      } catch (e) {
        log.debug('Caught in SharedSignals.caepEmit(): ' +
                  ((e && e.message) || e));
        log.debug('Leaving SharedSignals.caepEmit(). The payload is not JSON.');
        return this.actionRefused('STS-SSF-0047', 'CAEP', 'emit', { ok: false,
          errors: ['The event payload is not JSON: ' + e.message] });
      }
    }
    const payload: Json = caep.buildPayload(uri, values || {}, {
      initiatingEntity: String(asked.initiating_entity || 'admin'),
      reasonAdmin: String(asked.reason_admin || '') ||
        'Emitted by hand from the console.',
      reasonUser: String(asked.reason_user || '')
    });
    const verdict: Json = events.validateEvent(uri, payload);
    if (!verdict.ok) {
      log.debug('Leaving SharedSignals.caepEmit(). The payload is invalid.');
      return this.actionRefused('STS-SSF-0052', 'CAEP', 'emit',
                           { ok: false, errors: verdict.errors });
    }
    const subject = caep.subjectFor(known);
    const candidates = streams.listStreams().filter((record) => {
      return streams.deliversEvent(record, uri) &&
             this.coversSubject(record, subject);
    });
    audit.audit({ action: 'caep.event.emit', category: 'signals',
      protocol: 'CAEP', channel: 'http', target: sessionId,
      summary: 'A CAEP ' + row.name + ' was emitted by hand for session ' +
        sessionId,
      detail: { type: uri, streams: candidates.length } });
    if (!candidates.length) {
      // The register is still told, so the page shows the state change even
      // though nothing was sent — which is the honest report and is what makes
      // "nothing arrived" traceable to "nobody asked" rather than to a bug.
      const applied: Json = caep.applyToState(known, uri, payload);
      log.debug('Leaving SharedSignals.caepEmit(). No stream takes it.');
      if (!applied.ok) {
        // The register's one hard rule refused the state change the hand
        // emission would have made; the result below says which.
        audit.failure('STS-SSF-0053', {
          protocol: 'CAEP', channel: 'http',
          target: sessionId,
          summary: 'A hand-emitted CAEP ' + row.name + ' was refused by the ' +
            'session register for session ' + sessionId,
          detail: { type: uri, why: applied.errors.join(' ') } });
      }
      log.debug("Leaving SharedSignals.caepEmit().");
      return Promise.resolve({ ok: applied.ok, errors: applied.errors,
        warnings: applied.warnings,
        message: applied.ok
          ? 'Nothing was sent: no stream both delivers "' +
            uri.slice(events.CAEP_PREFIX.length) + '" and covers ' +
            subjects.describeSubject(subject) + '. The session\'s state was ' +
            'still updated, so the change is on this page.'
          : applied.errors.join(' ') });
    }
    log.debug("Leaving SharedSignals.caepEmit().");
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        subject: subject,
        toe: payload.event_timestamp, now: true });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.debug('Leaving SharedSignals.caepEmit(). ' +
                '' + sent + ' of ' + reports.length + '.');
      return { ok: sent > 0,
        errors: sent > 0 ? [] : reports.map((one) => {
          return one.why;
        }),
        message: sent + ' of ' + reports.length + ' stream(s) took the ' +
          row.name + '.',
        reports: reports };
    });
  }

  /**
   * Performs one of `CAEP_CONSOLE_ACTIONS` for the console and the management
   * API.
   *
   * @param name - `emit`, `reset-session` or `clear`
   * @param body - its fields
   * @returns a promise of the outcome
   */
  caepAction(name: string, body?: Json): Promise<Json> {
    const { log, caep } = this.deps;
    const { numberWord } = this.deps.helpers;
    log.debug('Entering SharedSignals.caepAction(). ' + name);
    const asked = body || {};
    if (name === 'emit') {
      log.debug("Leaving SharedSignals.caepAction().");
      return this.caepEmit(asked);
    }
    if (name === 'reset-session') {
      const row: Json = caep.reset(String(asked.session_id || ''));
      if (!row) {
        log.debug('Leaving SharedSignals.caepAction(). No such session.');
        return this.actionRefused('STS-SSF-0054', 'CAEP', name, { ok: false,
          errors: ['No session "' + String(asked.session_id || '') + '" is ' +
                   'tracked here.'] });
      }
      log.debug('Leaving SharedSignals.caepAction(). Reset.');
      return Promise.resolve({ ok: true, errors: [],
        message: 'The CAEP state of session ' + row.sessionId + ' was reset. ' +
          'The sign-in itself is untouched — this page is about what has ' +
          'been ' +
          'SAID about that session, and nobody has been signed out.' });
    }
    if (name === 'clear') {
      const gone = caep.clear();
      log.debug('Leaving SharedSignals.caepAction(). Cleared.');
      return Promise.resolve({ ok: true, errors: [],
        message: gone + ' session row(s) dropped. Nothing was signed out: ' +
          'this register is a record of what was said, and clearing it ' +
          'forgets the record rather than ending anything.' });
    }
    // Spelled the way every other action handler here spells it, with the count
    // from the list rather than from a word typed beside it. That sentence is
    // READ — `tests/protocol/admin_api.js` requires /unknown action/i before it
    // will parse the list, and `sts_admin_api_operations.js` matches the whole
    // shape — so a handler that writes it its own way turns two checks off with
    // nothing failing.
    log.debug('Leaving SharedSignals.caepAction(). Unknown action.');
    return this.actionRefused('STS-SSF-0055', 'CAEP', name, { ok: false,
      errors: ['Unknown action "' + String(name) + '". The ' +
        numberWord(SharedSignals.CAEP_CONSOLE_ACTIONS.length) + ' are: ' +
        SharedSignals.CAEP_CONSOLE_ACTIONS.join(', ') + '.'] });
  }

  // ---------------------------------------------------------------------------
  // THE SECOND THING THIS SERVICE DOES WITHOUT BEING ASKED, AND IT IS ASKED FOR
  // BY A DIFFERENT EVENT ENTIRELY.
  //
  // CAEP made this service emit because somebody signed in, presented a session
  // or signed out — three acts in the AUTHENTICATION layer, all reached through
  // `authn.startSession()` and its two siblings. RISC makes it emit because its
  // own DIRECTORY changed: a person deleted, an account marked inactive, a mail
  // address moved. Those are acts in the PROVISIONING layer and they reach this
  // service over SCIM, over LDAP and from the console alike, which is why the
  // observer sits on `ldap_server.js`'s store rather than on any one door.
  //
  // **THE DIVISION OF LABOUR IS `caepAutoEmit()`'s EXACTLY**, with one
  // difference that is the specification's rather than this file's: `observe()`
  // answers with a LIST. One directory write can be two RISC events — `active`
  // going false AND an identifier moving — and a version of this that took the
  // first would drop the second silently, which in a protocol with no
  // missing-event error is a transmitter that lies by omission.
  //
  // **IT RETURNS A PROMISE AND NOBODY AWAITS IT**, for the reason the CAEP half
  // gives: `ldap_server.js` calls this from inside a write and does not wait,
  // because a push delivery takes as long as somebody else's endpoint does and
  // an `ldapmodify` that blocked on a receiver's TCP timeout would be a
  // directory whose writes depend on a third party being up.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // WHAT THE DIRECTORY'S ACCOUNT OBSERVER IS HANDED, AND WHO READS IT (#145).
  // A person's own write goes to RISC, which reads it for its account events,
  // as it always did; a MEMBERSHIP change (`ldap_server.js`'s
  // noteMembershipChange()) has no RISC reading and does not go there. Both go
  // to claimsAutoEmit(), which decides whether CAEP's token-claims-change is
  // due. Nothing here is awaited — the rule riscAutoEmit()'s header gives.
  // ---------------------------------------------------------------------------
  /**
   * Handles the directory's account observer notice: a person's own write goes
   * to RISC, and every notice goes to the CAEP token-claims-change check.
   *
   * @param notice - the observer's notice
   */
  directoryChanged(notice?: Json): void {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.directoryChanged().');
    const asked = notice || {};
    // A ROLE's members (#238) are, like a group's, a change to somebody's
    // claims that RISC has no reading of.
    if (SharedSignals.CLAIMS_ONLY_KINDS.indexOf(String(asked.kind)) < 0) {
      this.riscAutoEmit(asked);
    }
    this.claimsAutoEmit(asked);
    log.debug('Leaving SharedSignals.directoryChanged().');
  }

  // ---------------------------------------------------------------------------
  // CAEP token-claims-change FROM A DIRECTORY WRITE (#145, 2026-09-22).
  //
  // The claims in tokens already issued are stale when an attribute that
  // feeds one, or a group, changes. This sends the event to every stream that
  // takes it and covers the person, naming the claims that moved and their
  // new values — and only when the person HOLDS something live that carries
  // them (`admin_stats.holdsLiveIssuance()`): an event about tokens that do
  // not exist is noise every receiver has to discard.
  //
  // **CHEAPEST QUESTION FIRST**, because this is called for every person a
  // bulk group write touches: SSF on, the act chosen in caep.autoEmitTypes, a
  // stream that delivers the type at all — each answered without reading the
  // directory — and only then which claims moved and whether anything live
  // carries them. The work after those checks runs on a promise, so a write
  // that affected a thousand members returns before any of it.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // A PERSON'S RISK LEVEL CHANGED (#62 P4, 2026-09-22) — CAEP
  // risk-level-change, sent when `risk/risk_engine.ts` saw the change and the
  // `risk-response` policy permitted announcing it. `notice`: `username`,
  // `sub`, `previous` and `current` (LOW, MEDIUM, HIGH — CAEP's three; a
  // first assessment has no previous, and UNSCORED is not a level CAEP
  // knows, so it is sent as none), and `reason` — the signals, which is what
  // lets a receiver tell "impossible travel" from "a password being
  // guessed". The subject names the PERSON (`principal` USER): the standing
  // moved, not one session. `claimsAutoEmit()`'s shape, and never rejects.
  // ---------------------------------------------------------------------------
  /**
   * Sends CAEP `risk-level-change` about a person whose risk level changed.
   *
   * @param notice - `username`, `sub`, `previous`, `current` (`LOW`,
   * `MEDIUM` or `HIGH`) and `reason`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  riskAutoEmit(notice?: Json): Promise<EmitResult> {
    const { log, caep, subjects } = this.deps;
    log.debug('Entering SharedSignals.riskAutoEmit().');
    const asked = notice || {};
    const levels = ['LOW', 'MEDIUM', 'HIGH'];
    const current = String(asked.current || '');
    if (!this.enabled() || !asked.sub || levels.indexOf(current) < 0) {
      log.debug('Leaving SharedSignals.riskAutoEmit(). SSF is off, nobody ' +
                'is named, or the level is not one CAEP knows.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    if (caep.autoEmitActs().indexOf('risk') < 0) {
      log.debug('Leaving SharedSignals.riskAutoEmit(). Not an emitted act.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    const values: Json = { principal: 'USER', current_level: current };
    if (levels.indexOf(String(asked.previous || '')) >= 0) {
      values.previous_level = String(asked.previous);
    }
    if (asked.reason) {
      values.risk_reason = String(asked.reason);
    }
    log.debug('Leaving SharedSignals.riskAutoEmit().');
    return this.emitProtocolEvent({
      req: null, protocol: 'Risk scoring', type: 'risk-level-change',
      subject: subjects.complexSubject({ user: { format: 'iss_sub',
        iss: this.issuerFor(null), sub: String(asked.sub) } }),
      values: values, initiatingEntity: 'system',
      reasonAdmin: String(asked.username || 'A person') + '\'s risk level ' +
                   'went from ' + (values.previous_level || 'none') + ' to ' +
                   current + (asked.reason ? ' (' + asked.reason + ')' : '') +
                   '.',
      reasonUser: current === 'HIGH'
        ? 'Sign-ins to your account looked unusually risky, and your ' +
          'sessions have been ended as a precaution.'
        : 'The risk this service sees in your sign-ins changed.' });
  }

  // The observer notices that move claims and nothing RISC reads.
  /**
   * The observer notice kinds that move claims and that RISC does not read:
   * `membership` and `roles`.
   */
  static readonly CLAIMS_ONLY_KINDS = ['membership', 'roles'];

  // How many holders one turn of the event loop takes in a fan-out. See
  // claimsFanOut().
  /**
   * How many holders one turn of the event loop takes in a claims fan-out.
   */
  static readonly FAN_OUT_SLICE = 100;

  // ---------------------------------------------------------------------------
  // CAEP token-claims-change FROM A DOOR THAT IS NOT A DIRECTORY ATTRIBUTE
  // (#238): identity assurance (`verified_claims`), a claims provider unlinked
  // (`_claim_names` / `_claim_sources`). Reached through
  // `ssf/account_signals.ts`'s claimsChanged(), and sent by the same
  // claimsAutoEmit() a directory write goes through — the live issuance is
  // checked first, and `claims` may be a function so that nothing is computed
  // for a person who holds nothing. Never rejects.
  // ---------------------------------------------------------------------------
  /**
   * Sends CAEP `token-claims-change` for a change that is not a directory
   * attribute, when the person holds something live that carries the claims.
   *
   * @param notice - `username`, `claims` (or a function answering them),
   * and optionally `protocol` and the reasons
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  emitClaimsChange(notice?: Json): Promise<EmitResult> {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.emitClaimsChange().');
    log.debug('Leaving SharedSignals.emitClaimsChange().');
    return this.claimsAutoEmit(Object.assign({}, notice || {},
                                             { kind: 'claims' }));
  }

  // ---------------------------------------------------------------------------
  // CAEP token-claims-change TO EVERY HOLDER A CONFIGURATION CHANGE MOVED
  // (#238): an application's permissions or allowed scopes, a claim set, a
  // claim setting, a federation release list. One event PER HOLDER — a CAEP
  // subject names a principal — to each person holding a live artifact
  // `match` accepts (`admin_stats.liveClaimBearers()`, which is the
  // live-issuance check), with the claims `claimsFor(bearer)` answers for
  // their newest such artifact. An application holding a live token of its
  // OWN (client_credentials, no person) is a holder too since #221 P5, and is
  // told under the application subject (`applicationClaimsEmit()`).
  //
  // **IN SLICES, SO A LARGE REALM DOES NOT WEDGE ANYTHING.** FAN_OUT_SLICE
  // holders at a time, each slice's deliveries awaited and the next slice
  // started on a later turn of the event loop — so requests keep being
  // answered between slices, and at most one slice's pushes queue behind the
  // per-process push cap (`ssf.pushConcurrency`) at once. A configuration
  // change touching ten thousand holders is a background walk, not a stall.
  //
  // The cheap questions first, as claimsAutoEmit() asks them: SSF on, the act
  // chosen, a stream that takes the type — none of which reads a register.
  // Never rejects.
  // ---------------------------------------------------------------------------
  /**
   * Sends CAEP `token-claims-change` to every person holding a live artifact a
   * configuration change moved, in slices of `FAN_OUT_SLICE`.
   *
   * @param notice - `match(record)` and `claimsFor(bearer)`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  claimsFanOut(notice?: Json): Promise<EmitResult> {
    const { log, caep, events, streams, stats } = this.deps;
    log.debug('Entering SharedSignals.claimsFanOut().');
    const asked = notice || {};
    if (!this.enabled() || typeof asked.claimsFor !== 'function') {
      log.debug('Leaving SharedSignals.claimsFanOut(). SSF is off, or ' +
                'nothing says what moved.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    if (caep.autoEmitActs().indexOf('claims') < 0) {
      log.debug('Leaving SharedSignals.claimsFanOut(). Not an emitted act.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    const uri = events.CAEP_PREFIX + 'token-claims-change';
    if (!streams.listStreams().some(function (record) {
      return streams.deliversEvent(record, uri);
    })) {
      log.debug('Leaving SharedSignals.claimsFanOut(). No stream takes ' +
                'token-claims-change.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'no stream' });
    }
    const what = String(asked.reasonAdmin || 'A configuration change');
    let sent = 0;
    let people = 0;
    const walk = (bearers: Json[], from: number): Promise<EmitResult> => {
      if (from >= bearers.length) {
        log.info('caep: ' + what + ' — token-claims-change went to ' + sent +
                 ' stream delivery(ies) for ' + people + ' of ' +
                 bearers.length + ' holder(s).');
        return Promise.resolve({ sent: sent, streams: people,
                                 holders: bearers.length });
      }
      const slice = bearers.slice(from, from + SharedSignals.FAN_OUT_SLICE);
      return Promise.all(slice.map((bearer: Json) => {
        // AN APPLICATION'S OWN TOKENS (#221 P5): a client_credentials token
        // is about no person, and is announced under the application.
        if (bearer.application) {
          return this.applicationClaimsEmit(bearer, asked);
        }
        return this.claimsAutoEmit({ kind: 'claims',
          username: bearer.username, liveChecked: true,
          claims: function () {
            return asked.claimsFor(bearer);
          },
          protocol: asked.protocol, initiatingEntity: asked.initiatingEntity,
          reasonAdmin: asked.reasonAdmin, reasonUser: asked.reasonUser });
      })).then((results: EmitResult[]) => {
        results.forEach(function (one) {
          sent += one.sent || 0;
          people += one.sent ? 1 : 0;
        });
        return new Promise(function (resolve) {
          setImmediate(resolve);
        });
      }).then(() => {
        return walk(bearers, from + SharedSignals.FAN_OUT_SLICE);
      });
    };
    log.debug('Leaving SharedSignals.claimsFanOut(). Walking.');
    return Promise.resolve().then(() => {
      return walk(stats.liveClaimBearers(asked.match), 0);
    }).catch((e) => {
      log.debug('Caught in SharedSignals.claimsFanOut(): ' +
                ((e && e.message) || e));
      log.warn('caep: ' + what + ' — the token-claims-change fan-out ' +
               'stopped after ' + sent + ' delivery(ies): ' +
               ((e && e.message) || e));
      return { sent: sent, streams: people,
               why: String((e && e.message) || e) };
    });
  }

  // ---------------------------------------------------------------------------
  // CAEP token-claims-change ABOUT AN APPLICATION'S OWN TOKENS (#221 P5).
  //
  // A client_credentials token names no person: `admin_stats.js` files it
  // under the client, and until #221 the fan-out sent it as an `iss_sub`
  // "person" whose `sub` was the client_id — a receiver told that somebody
  // it had never heard of held changed claims. The holder is the APPLICATION
  // (`ssf_subjects.js`, *A non-human principal's subject*), and it is told
  // exactly what claimsAutoEmit() tells a person: the claims `claimsFor()`
  // answers for its newest live token, through the same act switch
  // (`claims`) and the same streams, with no session (the token is the
  // application's own, from no sign-on). `bearer` is a row
  // `liveClaimBearers()` answered with `application` set, so the live check
  // is already made. Never rejects.
  // ---------------------------------------------------------------------------
  /**
   * Sends CAEP `token-claims-change` about an application's own live token
   * (client_credentials), under the application subject.
   *
   * @param bearer - a `liveClaimBearers()` row with `application` set
   * @param asked - the fan-out's notice: `claimsFor`, `protocol`, the
   * initiating entity and the reasons
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  applicationClaimsEmit(bearer: Json, asked: Json): Promise<EmitResult> {
    const { log, caep, subjects } = this.deps;
    log.debug('Entering SharedSignals.applicationClaimsEmit().');
    const application = String((bearer && bearer.application) || '');
    const notice = asked || {};
    if (!this.enabled() || !application ||
        caep.autoEmitActs().indexOf('claims') < 0) {
      log.debug('Leaving SharedSignals.applicationClaimsEmit(). Off, not an ' +
                'emitted act, or no application named.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    return Promise.resolve().then(() => {
      const given: Json = typeof notice.claimsFor === 'function'
        ? notice.claimsFor(bearer) : null;
      const claims = given && typeof given === 'object' &&
        !Array.isArray(given) ? given : null;
      if (!claims || !Object.keys(claims).length) {
        log.debug('Leaving SharedSignals.applicationClaimsEmit(). No claim ' +
                  'moved.');
        return { sent: 0, streams: 0, why: 'no claim moved' };
      }
      const which = Object.keys(claims).join(', ');
      log.debug('Leaving SharedSignals.applicationClaimsEmit().');
      return this.emitProtocolEvent({
        req: null, protocol: String(notice.protocol || 'Applications'),
        type: 'token-claims-change',
        subject: subjects.applicationSubject(application, ''),
        values: { claims: claims },
        initiatingEntity: String(notice.initiatingEntity || 'admin'),
        reasonAdmin: (notice.reasonAdmin
          ? String(notice.reasonAdmin) : 'A configuration change') +
          ' (the application ' + application + '\'s own token: ' + which +
          ')',
        reasonUser: 'Claims in an access token already issued to this ' +
                    'application changed.' });
    }).catch((e) => {
      log.debug('Caught in SharedSignals.applicationClaimsEmit(): ' +
                ((e && e.message) || e));
      log.warn(this.deps.errorCodes.tag('STS-SSF-0140') + 'caep: a ' +
               'token-claims-change about the application ' + application +
               ' could not be decided: ' + ((e && e.message) || e));
      return { sent: 0, streams: 0, why: String((e && e.message) || e) };
    });
  }

  // ---------------------------------------------------------------------------
  // CAEP assurance-level-change FOR A PERSON'S IDENTITY ASSURANCE (#243).
  //
  // `common/identity_assurance.ts` decides the level and its namespace — its
  // own `urn:sts:ial`, or `NIST-IAL` only where the verification's trust
  // framework is NIST SP 800-63's — and says it here through
  // `ssf/account_signals.ts`'s assuranceChanged(). `notice`: `username`,
  // `namespace`, `current`, and where known `previous` and `direction`. The
  // subject is the PERSON: their identity assurance moved, not a session's.
  // It rides the same act as the `acr` change (`caep.autoEmitTypes` names
  // the TYPE, and both are assurance-level-change). Never rejects.
  // ---------------------------------------------------------------------------
  /**
   * Sends CAEP `assurance-level-change` about a person's identity assurance.
   *
   * @param notice - `username`, `namespace`, `current`, and where known
   * `previous` and `direction`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  emitIdentityAssuranceChange(notice?: Json): Promise<EmitResult> {
    const { log, caep, subjects } = this.deps;
    const { subjectForName } = this.deps.helpers;
    log.debug('Entering SharedSignals.emitIdentityAssuranceChange().');
    const asked = notice || {};
    const username = String(asked.username || '');
    const namespace = String(asked.namespace || '');
    const current = String(asked.current || '');
    if (!this.enabled() || !username || !namespace || !current) {
      log.debug('Leaving SharedSignals.emitIdentityAssuranceChange(). SSF ' +
                'is off, or nobody or no level is named.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    if (caep.autoEmitActs().indexOf('reauthenticated') < 0) {
      log.info('caep: an assurance-level-change about ' + username + ' was ' +
               'NOT emitted: caep.enabled, caep.autoEmit or ' +
               'caep.autoEmitTypes excludes it.');
      log.debug('Leaving SharedSignals.emitIdentityAssuranceChange(). Not ' +
                'an emitted act.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    const values: Json = { namespace: namespace, current_level: current };
    if (asked.previous) {
      values.previous_level = String(asked.previous);
    }
    if (asked.direction === 'increase' || asked.direction === 'decrease') {
      values.change_direction = asked.direction;
    }
    log.debug('Leaving SharedSignals.emitIdentityAssuranceChange().');
    return this.emitProtocolEvent({
      req: null, protocol: 'Identity assurance',
      type: 'assurance-level-change',
      subject: subjects.complexSubject({ user: { format: 'iss_sub',
        iss: this.issuerFor(null),
        sub: subjectForName(username) || username } }),
      values: values,
      initiatingEntity: String(asked.initiatingEntity || 'admin'),
      reasonAdmin: String(asked.reasonAdmin || '') ||
        ('The identity assurance of ' + username + ' went from ' +
         (values.previous_level || 'an unknown level') + ' to ' + current +
         ' (' + namespace + ').'),
      reasonUser: 'The assurance this service holds about your identity ' +
                  'changed.' });
  }

  /**
   * Sends CAEP `token-claims-change` for a directory write that moved a claim,
   * to every stream that takes it and covers the person, only when the person
   * holds something live that carries it. The cheap checks come first.
   *
   * @param notice - the observer's notice, or one naming the moved `claims`
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  claimsAutoEmit(notice?: Json): Promise<EmitResult> {
    const { log, caep, events, streams, stats, subjects } = this.deps;
    const { subjectForName } = this.deps.helpers;
    log.debug('Entering SharedSignals.claimsAutoEmit().');
    const asked = notice || {};
    const username = String(asked.username || '');
    if (!this.enabled() || !username ||
        String(asked.kind || '').indexOf('deleted') === 0) {
      log.debug('Leaving SharedSignals.claimsAutoEmit(). SSF is off, ' +
                'nobody is named, or the person is gone.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    if (caep.autoEmitActs().indexOf('claims') < 0) {
      log.debug('Leaving SharedSignals.claimsAutoEmit(). Not an emitted act.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    const uri = events.CAEP_PREFIX + 'token-claims-change';
    if (!streams.listStreams().some(function (record) {
      return streams.deliversEvent(record, uri);
    })) {
      log.debug('Leaving SharedSignals.claimsAutoEmit(). No stream takes ' +
                'token-claims-change.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'no stream' });
    }
    log.debug('Leaving SharedSignals.claimsAutoEmit(). Deciding.');
    return Promise.resolve().then(async () => {
      // THE REGISTER BEFORE THE DIRECTORY: whether anything live carries the
      // person's claims is a scan of what was issued, while which claims
      // moved can need their groups — and the group index this very write
      // invalidated. A bulk load's people hold nothing, so asking in this
      // order keeps a group write at the cost it had before (#145, measured
      // over 5,000 SCIM memberships: 11.6 ms each without this feature,
      // 21.8 ms with the order reversed, 10.5 ms in this one).
      const sub = subjectForName(username) || username;
      // A fan-out has already listed the person from the same register
      // (claimsFanOut()); asking again would walk it once per holder.
      // The read yields, so the answer is a promise: a promise is never
      // "no", and treating it as the answer would send the event anyway.
      if (asked.liveChecked !== true &&
          !(await stats.holdsLiveIssuance(username, sub))) {
        log.debug('caep: ' + username + ' holds nothing live, so no ' +
                  'token-claims-change is considered.');
        return { sent: 0, streams: 0, why: 'nothing live' };
      }
      const change: Json = caep.claimsChangeFor(asked);
      if (!change) {
        return { sent: 0, streams: 0, why: 'no claim moved' };
      }
      const which = Object.keys(change.claims).join(', ');
      // A door other than the directory (#238) names itself and says why.
      return this.emitProtocolEvent({
        req: null, protocol: String(asked.protocol || 'Directory'),
        type: 'token-claims-change',
        subject: subjects.complexSubject({ user: { format: 'iss_sub',
          iss: this.issuerFor(null), sub: sub } }),
        values: change,
        initiatingEntity: String(asked.initiatingEntity || 'admin'),
        reasonAdmin: asked.reasonAdmin
          ? String(asked.reasonAdmin) + ' (' + username + ': ' + which + ')'
          : 'The directory entry of ' + username + ' changed ' + which +
            ', which tokens already issued carry.',
        reasonUser: String(asked.reasonUser || '') ||
                    'Information about you in tokens already issued ' +
                    'changed.' });
    }).catch((e) => {
      log.debug('Caught in SharedSignals.claimsAutoEmit(): ' +
                ((e && e.message) || e));
      log.warn('caep: a token-claims-change for ' + username + ' could not ' +
               'be decided: ' + ((e && e.message) || e));
      return { sent: 0, streams: 0, why: String((e && e.message) || e) };
    });
  }

  /**
   * Sends every RISC event a directory write calls for, as `risc.observe()`
   * decides them, to every stream that takes the type and covers the subject.
   * Nobody awaits it.
   *
   * @param notice - the directory's account observer notice
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  riscAutoEmit(notice?: Json): Promise<EmitResult> {
    const { log, risc, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.riscAutoEmit().');
    // A NAME TAKEN AGAIN STARTS FRESH IN THE REGISTER whether or not
    // anything is sent (`risc.retireNamesake()`, 2026-11-16).
    try {
      risc.retireNamesake(notice || {});
    } catch (e) {
      log.error(errorCodes.tag('STS-LDAP-0222') + 'ssf: the RISC register ' +
                'row of an account whose name was taken again could not be ' +
                'moved out of it: ' + ((e && e.message) || e));
    }
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.riscAutoEmit(). SSF is off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    // THE ISSUER IS ADDED HERE AND NOT IN `ldap_server.js`, because it is an
    // SSF fact and the directory has no business knowing one. It matters for
    // the same reason it does in the CAEP half: an `iss_sub` subject names the
    // person by ISSUER and subject, and a receiver matches that `iss` against
    // the issuer it discovered.
    const due: Json = risc.observe(Object.assign({}, notice || {},
        { issuer: this.issuerFor(null) }));
    if (!due.length) {
      log.debug('Leaving SharedSignals.riscAutoEmit(). Nothing is due.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug("Leaving SharedSignals.riscAutoEmit().");
    return Promise.all(due.map((one) => {
      return this.sendOneRiscEvent(one);
    })).then((results) => {
      const sent = results.reduce((total, one) => {
        return total + one.sent;
      }, 0);
      log.debug('Leaving SharedSignals.riscAutoEmit(). ' + sent + ' sent.');
      return { sent: sent, streams: results.length, results: results };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.riscAutoEmit(): ' +
                ((e && e.message) || e));
      // Swallowed here as well as in `ldap_server.js`'s noteAccountChange(),
      // and not redundantly: that catch covers this function throwing
      // synchronously and this one covers a rejected promise nobody is waiting
      // on, which node reports as an unhandled rejection and — depending on the
      // flags — ends the process.
      log.error(errorCodes.tag('STS-SSF-0063') +
                'risc: automatic emission failed: ' + e.message);
      log.debug('Leaving SharedSignals.riscAutoEmit(). Failed.');
      return { sent: 0, streams: 0, why: e.message };
    });
  }

  // One due event onto every stream that agreed to the type and covers the
  // account. Split out of riscAutoEmit() because that function now has a list
  // to walk and the body was the same three paragraphs each time round.
  private sendOneRiscEvent(due: Json): Promise<EmitResult> {
    const { log, events, risc, streams } = this.deps;
    log.debug('Entering SharedSignals.sendOneRiscEvent(). ' + due.uri);
    const candidates = streams.listStreams().filter((record) => {
      return streams.deliversEvent(record, due.uri) &&
             this.coversSubject(record, due.subject);
    });
    const type = due.uri.slice(events.RISC_PREFIX.length);
    if (!candidates.length) {
      // SAID ONCE PER BURST, AT INFO, and it is the most useful line this
      // feature produces, for the reason the CAEP half's is: "nothing
      // arrived" is the commonest report about any Shared Signals deployment
      // and its commonest cause is this — the act happened, the transmitter
      // built the event, and no stream had asked for that type or covered
      // that subject. See riscTally() for the burst.
      this.riscTally(type, due, 0, 0, true);
      due.row.notes.push('A ' + type + ' was due and no stream takes it.');
      due.row.notes = due.row.notes.slice(-5);
      // AND THE REGISTER STILL FOLLOWS THE ACT. The ordinary path applies the
      // state on the way back through `noteTransmitted()`, which reads a token
      // that here was never built — so without this line, deleting a person
      // from a service with no RISC stream agreed would leave a row saying the
      // account is still active. Nothing would fail; the page would simply be
      // wrong about it, and being wrong would look exactly like a service where
      // nothing had been deleted. See risc.applyDue().
      risc.applyDue(due);
      log.debug('Leaving SharedSignals.sendOneRiscEvent(). ' +
                'No stream takes it.');
      return Promise.resolve({ sent: 0, streams: 0, uri: due.uri });
    }
    log.debug("Leaving SharedSignals.sendOneRiscEvent().");
    // AN OPT MOVE IS COUNTED HERE, ONCE (#1590), before any SET of it is
    // built; the SETs leave the opt state alone on the way back. See
    // risc.countOptMove().
    risc.countOptMove(due);
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    // AN ACT THE ACCOUNT HOLDER MADE (2026-11-03) is noted on the account's
    // row under this `txn`, before any SET of it is built, so this service's
    // own receivers can leave a person's own report alone — RISC has no
    // `initiating_entity` to say it on the wire. See risc.ts's noteOwnAct().
    if (due.initiatingEntity === 'user') {
      risc.noteOwnAct(due.row, txn);
    }
    this.riscBurst.open += 1;
    return Promise.all(candidates.map((record) => {
      return this.transmit(record, { txn: txn, uri: due.uri,
        payload: due.payload,
        subject: due.subject, toe: due.payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      this.riscBurst.open -= 1;
      this.riscTally(type, due, sent, candidates.length, false);
      log.debug('Leaving SharedSignals.sendOneRiscEvent(). ' + sent + ' sent.');
      return { sent: sent, streams: candidates.length, uri: due.uri,
        reports: reports };
    }, (e) => {
      this.riscBurst.open -= 1;
      this.riscTally(type, due, 0, candidates.length, false);
      throw e;
    });
  }

  // ---------------------------------------------------------------------------
  // ONE LINE PER BURST, NOT ONE PER EVENT (#351, 2026-09-29). A SCIM Bulk of a
  // thousand deletes is a thousand `account-purged` events, and each said
  // "went to N of M stream(s)" at info — a thousand lines saying one thing.
  // Every SET is still built and sent per subject, as SSF requires; what is
  // gathered is only the sentence. An event's outcome is tallied by type, and
  // once nothing is in flight and the event loop has turned, the tally is
  // said: the old sentence, word for word, when the burst was one event, and
  // a count when it was more. /admin/risc-accounts keeps the per-account
  // record either way.
  // ---------------------------------------------------------------------------
  private riscTally(type: string, due: Json, sent: number, streams: number,
                    noStream: boolean): void {
    const { log, streams: registry, subjects } = this.deps;
    log.debug('Entering SharedSignals.riscTally(). ' + type);
    const burst = this.riscBurst;
    const tally = burst.byType.get(type) ||
      { events: 0, sent: 0, streams: 0, noStream: 0, first: null };
    tally.events += 1;
    tally.sent += sent;
    tally.streams += streams;
    tally.noStream += noStream ? 1 : 0;
    if (!tally.first) {
      tally.first = { account: due.row.accountId, sent: sent,
                      streams: streams, noStream: noStream,
                      subject: subjects.describeSubject(due.subject) };
    }
    burst.byType.set(type, tally);
    if (burst.scheduled) {
      log.debug('Leaving SharedSignals.riscTally(). Gathered.');
      return;
    }
    burst.scheduled = true;
    const say = (): void => {
      burst.scheduled = false;
      if (burst.open > 0) {
        // Still sending: the last of them to finish tallies, and schedules
        // this again.
        return;
      }
      const told = burst.byType;
      burst.byType = new Map();
      told.forEach((one: Json, name: string) => {
        if (one.events === 1 && one.first.noStream) {
          log.info('risc: a ' + name + ' is due for account ' +
                   one.first.account + ' and NO STREAM takes it — ' +
                   registry.listStreams().length + ' stream(s) exist, and ' +
                   'none both delivers that type and covers ' +
                   one.first.subject + '. The event is recorded on ' +
                   '/admin/risc-accounts with nothing sent.');
        } else if (one.events === 1) {
          log.info('risc: ' + name + ' for account ' + one.first.account +
                   ' went to ' + one.first.sent + ' of ' +
                   one.first.streams + ' stream(s).');
        } else {
          log.info('risc: ' + one.events + ' ' + name + ' event(s): ' +
                   one.sent + ' of ' + one.streams + ' stream deliveries ' +
                   'went' +
                   (one.noStream
                     ? ', and ' + one.noStream + ' were due with NO STREAM ' +
                       'taking them (' + registry.listStreams().length +
                       ' stream(s) exist; none both delivers that type and ' +
                       'covers the account) — recorded on ' +
                       '/admin/risc-accounts with nothing sent'
                     : '') + '.');
        }
      });
    };
    setImmediate(say);
    log.debug('Leaving SharedSignals.riscTally(). Scheduled.');
  }

  // ---------------------------------------------------------------------------
  // WHAT AN ADMINISTRATOR DID TO SOMEBODY'S CREDENTIALS, SAID OVER RISC AND
  // CAEP (2026-09-13).
  //
  // A password reset, a reset link, a key or an authenticator app taken off,
  // every second factor disabled — performed on a person's /admin/users page or
  // through /admin-api/users, and the password a reset link sets on
  // /portal/reset-password. None of those is a directory write RISC's observer
  // can read a meaning off (a password hash moving says nothing about who
  // required what) and none is a SESSION CAEP's register could hang an event
  // on, so the two functions below are asked by name, through
  // `ssf/account_signals.ts`, by the doors that know what they did.
  //
  // **THEY TAKE THE SAME SWITCHES THE AUTOMATIC EMISSIONS DO.** `caep.autoEmit`
  // and `caep.autoEmitTypes` (the act `credential`), `risc.autoEmit` and
  // `risc.autoEmitTypes` (`credentialChangeRequired`, `recoveryChanged`), the
  // RISC opt-out gate, and every stream's own agreed types and subjects. So
  // "which streams get it" has one answer however the event came about.
  //
  // **THEY NEVER REJECT**, for `riscAutoEmit()`'s reason: the credential change
  // has already happened, and a receiver's push endpoint being down must not
  // turn it into a failure on the page that made it.
  // ---------------------------------------------------------------------------
  /**
   * Sends the RISC events for an act that carries its own meaning (a password
   * reset, recovery, a compromise, an opt-out move, a device's sessions), as
   * `risc.observeAct()` decides them.
   *
   * @param notice - `username`, `act`, and what the act knows
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  emitRiscAccountAct(notice?: Json): Promise<EmitResult> {
    const { log, risc, errorCodes } = this.deps;
    log.debug('Entering SharedSignals.emitRiscAccountAct().');
    if (!this.enabled()) {
      log.debug('Leaving SharedSignals.emitRiscAccountAct(). SSF is off.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    let due;
    try {
      // A DEVICE'S ACT (#164 phase 4) names the device beside the account:
      // `deviceSubject` is built here, where the issuer is known.
      const asked = notice || {};
      due = risc.observeAct(Object.assign({}, asked,
        { issuer: this.issuerFor(null) },
        asked.deviceId
          ? { deviceSubject: this.deviceSubjectOf(String(asked.deviceId)) }
          : {}));
    } catch (e) {
      log.debug('Caught in SharedSignals.emitRiscAccountAct(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0090') + 'risc: an administrator\'s ' +
                'act could not be turned into an event: ' + e.message);
      log.debug('Leaving SharedSignals.emitRiscAccountAct(). Failed.');
      return Promise.resolve({ sent: 0, streams: 0, why: e.message });
    }
    if (!due.length) {
      log.debug('Leaving SharedSignals.emitRiscAccountAct(). Nothing is due.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.emitRiscAccountAct().');
    return Promise.all(due.map((one) => {
      return this.sendOneRiscEvent(one);
    })).then((results) => {
      const sent = results.reduce((total, one) => {
        return total + one.sent;
      }, 0);
      return { sent: sent, streams: results.length, results: results };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.emitRiscAccountAct(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0090') + 'risc: an administrator\'s ' +
                'act could not be delivered: ' + e.message);
      return { sent: 0, streams: 0, why: e.message };
    });
  }

  // CAEP's credential-change, about a PERSON. The subject is SSF's complex one
  // with only `user` in it — the issuer/subject pair a receiver already holds
  // from an ID Token — which is what `caep.ts`'s own subject is minus the
  // session, so a stream that names the person covers it by the member rule in
  // `streamCoversSubject()`, exactly as it covers that person's sessions.
  /**
   * Sends CAEP `credential-change` about a person, with a complex subject
   * naming only the `user`.
   *
   * @param asked - `username`, `credentialType`, `changeType`,
   * `friendlyName`, `initiatingEntity`, the reasons, `via` and CAEP's
   * identifying members
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  emitCredentialChange(asked?: Json): Promise<EmitResult> {
    const { log, audit, subjects, events, caep, streams,
            errorCodes } = this.deps;
    const { subjectForName: helpersSubjectFor } = this.deps.helpers;
    log.debug('Entering SharedSignals.emitCredentialChange().');
    const options = asked || {};
    // WHOSE CREDENTIAL (#221 P5): a person by `username`, an application
    // entry by `application` (its identifier) or a SPIFFE workload by
    // `workload` (its SPIFFE ID). `username` below is the name the log, the
    // audit row and the reasons use for whichever it is.
    const application = String(options.application || '');
    const workload = String(options.workload || '');
    const username = String(options.username || application || workload);
    if (!this.enabled() || !username) {
      log.debug('Leaving SharedSignals.emitCredentialChange(). ' +
                'SSF is off or nobody named.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    if (caep.autoEmitActs().indexOf('credential') < 0) {
      log.info('caep: a credential-change about ' + username + ' was NOT ' +
               'emitted: caep.enabled, caep.autoEmit or caep.autoEmitTypes ' +
               'excludes it.');
      log.debug('Leaving SharedSignals.emitCredentialChange(). ' +
                'Not an emitted act.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    const uri = events.CAEP_PREFIX + 'credential-change';
    let payload;
    try {
      payload = caep.buildPayload(uri, {
        credential_type: String(options.credentialType || 'password'),
        change_type: String(options.changeType || 'update'),
        friendly_name: String(options.friendlyName || ''),
        // #145: the certificate, or the security key's model, where the door
        // that changed it knows — empty is left out by the builder.
        x509_issuer: String(options.x509Issuer || ''),
        x509_serial: String(options.x509Serial || ''),
        fido2_aaguid: String(options.fido2Aaguid || '')
      }, {
        initiatingEntity: String(options.initiatingEntity || 'admin'),
        // #2236: when the change happened, where the door says.
        eventTimestamp: typeof options.eventTimestamp === 'number' &&
          options.eventTimestamp > 0 ? options.eventTimestamp : undefined,
        reasonAdmin: String(options.reasonAdmin || ''),
        reasonUser: String(options.reasonUser || '')
      });
    } catch (e) {
      log.debug('Caught in SharedSignals.emitCredentialChange(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0091') + 'caep: a credential-change ' +
                'about ' + username + ' could not be built: ' + e.message);
      log.debug('Leaving SharedSignals.emitCredentialChange(). Not built.');
      return Promise.resolve({ sent: 0, streams: 0, why: e.message });
    }
    const verdict: Json = events.validateEvent(uri, payload);
    if (!verdict.ok) {
      log.error(errorCodes.tag('STS-SSF-0091') + 'caep: a credential-change ' +
                'about ' + username + ' is not a valid event: ' +
                verdict.errors.join(' '));
      log.debug('Leaving SharedSignals.emitCredentialChange(). Invalid.');
      return Promise.resolve({ sent: 0, streams: 0,
                               why: verdict.errors.join(' ') });
    }
    // The person's own subject, as every token names them (2026-09-14); an
    // application's or a workload's as `ssf_subjects.js` argues (#221 P5).
    const subject = application
      ? subjects.applicationSubject(application, '')
      : workload
        ? subjects.workloadSubject(workload)
        : subjects.complexSubject({ user: { format: 'iss_sub',
            iss: this.issuerFor(null),
            sub: helpersSubjectFor(username) || username } });
    const candidates = streams.listStreams().filter((record) => {
      return streams.deliversEvent(record, uri) &&
             this.coversSubject(record, subject);
    });
    audit.audit({ action: 'caep.event.auto', category: 'signals',
      protocol: 'CAEP', channel: 'http', target: username,
      summary: 'A CAEP credential-change (' + payload.credential_type + ', ' +
        payload.change_type + ') is due for ' + username,
      detail: { type: uri, streams: candidates.length,
                via: String(options.via || '') } });
    if (!candidates.length) {
      log.info('caep: a credential-change about ' + username +
               ' is due and NO ' +
               'STREAM takes it — none both delivers that type and covers ' +
               subjects.describeSubject(subject) + '.');
      log.debug('Leaving SharedSignals.emitCredentialChange(). ' +
                'No stream takes it.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    log.debug('Leaving SharedSignals.emitCredentialChange().');
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        subject: subject,
        toe: payload.event_timestamp });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.info('caep: credential-change (' + payload.credential_type + ', ' +
               payload.change_type + ') about ' + username + ' went to ' +
               sent + ' of ' + candidates.length + ' stream(s).');
      return { sent: sent, streams: candidates.length, reports: reports };
    }).catch((e) => {
      log.debug('Caught in SharedSignals.emitCredentialChange(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SSF-0091') + 'caep: a credential-change ' +
                'about ' + username + ' could not be delivered: ' + e.message);
      return { sent: 0, streams: candidates.length, why: e.message };
    });
  }

  // ---------------------------------------------------------------------------
  // A DEVICE'S CAEP EVENTS (#164 phase 4, 2026-09-26), from the device
  // register's funnel through `ssf/account_signals.ts`: `device-compliance-
  // change` (act `compliance`), `risk-level-change` with principal DEVICE
  // (act `risk`) and `credential-change` about a device key or its Native
  // SSO secret (act `credential`). Each is held to `caep.autoEmitTypes`
  // through its act, and delivered by `emitProtocolEvent()` like GNAP's.
  //
  // **THE SUBJECT IS SSF 1.0 SECTION 3.3's COMPLEX SUBJECT, `device` AND —
  // WHERE THE OWNER IS A PERSON — `user`.** "All members within a Complex
  // Subject MUST represent attributes of the same Subject Principal"
  // (section 3.3.1): the device, and the person it belongs to. The device is
  // named as CAEP section 3.5.2's own example names one, `iss_sub` with the
  // device's id as `sub` and this realm's issuer as `iss` — RFC 9493 section
  // 3.2.3's issuer-scoped identifier, which is what the register's UUID is:
  // unique only within the realm that assigned it. Not `opaque` (the bare
  // UUID says nothing about whose it is, and two realms may hold the same
  // one), and not the `uri` `urn:sts:device:<id>` a device certificate's SAN
  // carries (that URN names no issuer either — it is scoped by the CA that
  // signed the certificate, which the SET does not carry). The session
  // events carry the same `device` member (`caep.subjectFor()`), so a
  // receiver that added the device to its stream sees both.
  //
  // An application's device has no `user`: there is no person, and the
  // device alone is still one principal. (Its owner application is not added
  // as an `application` member: the register names the owner, but a device's
  // events are about the DEVICE, and #221 P5 changed nothing here.)
  // ---------------------------------------------------------------------------
  /**
   * Returns a registered device's subject: `iss_sub` with this realm's issuer
   * and the device's id.
   *
   * @param deviceId - the device's id
   * @returns the subject
   */
  deviceSubjectOf(deviceId: string): Json {
    const { log } = this.deps;
    log.debug('Entering SharedSignals.deviceSubjectOf().');
    log.debug('Leaving SharedSignals.deviceSubjectOf().');
    return { format: 'iss_sub', iss: this.issuerFor(null),
             sub: String(deviceId) };
  }

  /**
   * Sends a CAEP event about a registered device (a compliance change, a risk
   * level change, or a credential change for a device key or secret), with a
   * complex subject naming the device and its owner: a person, or (#221) an
   * application.
   *
   * @param asked - `type`, `act`, `deviceId`, `username`, `values`,
   * `initiatingEntity` and the reasons
   * @returns a promise of `{ sent, streams }`, with `why` when nothing was
   *   sent; it never rejects
   */
  emitDeviceEvent(asked?: Json): Promise<EmitResult> {
    const { log, caep, subjects } = this.deps;
    const { subjectForName } = this.deps.helpers;
    log.debug('Entering SharedSignals.emitDeviceEvent().');
    const o = asked || {};
    const deviceId = String(o.deviceId || '');
    if (!this.enabled() || !deviceId) {
      log.debug('Leaving SharedSignals.emitDeviceEvent(). SSF is off or ' +
                'no device is named.');
      return Promise.resolve({ sent: 0, streams: 0 });
    }
    if (caep.autoEmitActs().indexOf(String(o.act || '')) < 0) {
      log.info('caep: a ' + String(o.type || 'device event') + ' about ' +
               'device ' + deviceId + ' was NOT emitted: caep.enabled, ' +
               'caep.autoEmit or caep.autoEmitTypes excludes it.');
      log.debug('Leaving SharedSignals.emitDeviceEvent(). Not an emitted ' +
                'act.');
      return Promise.resolve({ sent: 0, streams: 0, why: 'not emitted' });
    }
    const username = String(o.username || '');
    // AN APPLICATION'S DEVICE (#221) names the application as the owner,
    // with the `application` member a person's device has as `user`.
    const application = username ? '' : String(o.application || '');
    const subject = subjects.complexSubject({
      user: username ? { format: 'iss_sub', iss: this.issuerFor(null),
                         sub: subjectForName(username) || username } : null,
      application: application ? subjects.applicationMember(application)
                               : null,
      device: this.deviceSubjectOf(deviceId) });
    log.debug('Leaving SharedSignals.emitDeviceEvent().');
    return this.emitProtocolEvent({
      req: null, protocol: 'Device register', type: String(o.type || ''),
      subject: subject, values: o.values || {},
      initiatingEntity: String(o.initiatingEntity || 'system'),
      reasonAdmin: String(o.reasonAdmin || ''),
      reasonUser: String(o.reasonUser || '') });
  }

  // ---------------------------------------------------------------------------
  // THE RISC CONSOLE AND MANAGEMENT API.
  //
  // `/admin/risc`, `/admin/risc-accounts` and `/admin-api/risc` reach this
  // directory through `admin.setRiscReporter()`, the TENTH slot, for exactly
  // the reasons the eighth and ninth exist: a require from `admin.js` to this
  // file would close a cycle, and one from `mgmt-api/admin_api.ts` would have
  // moved every `/ssf` route ahead of the management API's own — until #50's
  // R1; it would now move this family's LOAD to 19 instead.
  // ---------------------------------------------------------------------------

  // WHAT THIS TRANSMITTER HAS SAID TO EACH RECEIVER ABOUT ACCOUNTS. It is
  // `caepApplications()`'s shape and it is a second function rather than a
  // parameter on that one, because the two answer different questions about
  // different registers and a single function taking a vocabulary would be the
  // branch this whole directory is written to avoid.
  private riscApplications(): Json[] {
    const { log, applications, events, risc, streams } = this.deps;
    log.debug('Entering SharedSignals.riscApplications().');
    const riscUris = events.RISC_EVENT_URIS;
    const all = streams.listStreams();

    const accountsByStream = {};
    risc.list().forEach((row) => {
      (row.streams || []).forEach((id) => {
        if (!accountsByStream[id]) {
          accountsByStream[id] = {};
        }
        accountsByStream[id][row.accountId] = true;
      });
    });

    function blank(identifier, name, registered) {
      log.debug("Entering blank().");
      const counts = {};
      riscUris.forEach((uri) => {
        counts[uri] = 0;
      });
      log.debug("Leaving blank().");
      return { identifier: identifier, name: name, registered: registered,
        dn: '', declared: false, streams: [], streamCount: 0, enabled: 0,
        deliveries: [], audiences: [], takes: [], counts: counts, total: 0,
        accounts: 0, queued: 0, delivered: 0, failed: 0, acknowledged: 0,
        receiverErrors: 0, lastPushAt: '', lastPushError: '' };
    }

    const rows = {};
    const order = [];
    function rowFor(identifier, name, registered) {
      log.debug("Entering rowFor().");
      if (!rows[identifier]) {
        rows[identifier] = blank(identifier, name, registered);
        order.push(identifier);
      }
      log.debug("Leaving rowFor().");
      return rows[identifier];
    }

    applications.list().forEach((entry) => {
      const declared = (entry.allowedProtocols || []).indexOf('ssf') >= 0;
      const seen = (entry.recordedProtocols || []).indexOf('ssf') >= 0;
      const receiverId =
          ((entry.attributes || {}).ssfReceiverId || [])[0] || '';
      if (!declared && !seen && !receiverId) {
        return;
      }
      const row = rowFor(receiverId || entry.identifier,
                         entry.name || entry.identifier, true);
      row.dn = entry.dn || '';
      row.declared = declared;
      row.endpoints = ((entry.attributes || {}).ssfDeliveryEndpoint || [])
        .slice();
    });

    const NOBODY = '(no application — the stream was agreed unauthenticated)';
    all.forEach((record) => {
      const who = String(record.createdBy || '');
      const known = who && who !== '(unauthenticated)';
      const row = rowFor(known ? who : NOBODY, known ? who : NOBODY, false);
      row.streams.push(record.stream_id);
      row.streamCount += 1;
      if (record.status === 'enabled') {
        row.enabled += 1;
      }
      const delivery = streams.deliveryName(record.delivery.method);
      if (row.deliveries.indexOf(delivery) < 0) {
        row.deliveries.push(delivery);
      }
      const aud = Array.isArray(record.aud) ? record.aud.join(' ')
                                            : String(record.aud || '');
      if (aud && row.audiences.indexOf(aud) < 0) {
        row.audiences.push(aud);
      }
      riscUris.forEach((uri) => {
        if (streams.deliversEvent(record, uri)) {
          const short = uri.slice(events.RISC_PREFIX.length);
          if (row.takes.indexOf(short) < 0) {
            row.takes.push(short);
          }
        }
        const n = (record.eventCounts || {})[uri] || 0;
        row.counts[uri] += n;
        row.total += n;
      });
      row.queued += record.counters.queued;
      row.delivered += record.counters.delivered;
      row.failed += record.counters.failed;
      row.acknowledged += record.counters.acknowledged;
      row.receiverErrors += record.counters.receiverErrors;
      if (record.lastPushAt > row.lastPushAt) {
        row.lastPushAt = record.lastPushAt;
      }
      if (record.lastPushError) {
        row.lastPushError = record.lastPushError;
      }
    });

    order.forEach((identifier) => {
      const row = rows[identifier];
      const seen = {};
      row.streams.forEach((id) => {
        Object.keys(accountsByStream[id] || {}).forEach((accountId) => {
          seen[accountId] = true;
        });
      });
      row.accounts = Object.keys(seen).length;
    });

    const out = order.map((identifier) => {
      return rows[identifier];
    });
    out.sort((a, b) => {
      if (b.total !== a.total) {
        return b.total - a.total;
      }
      if (b.streamCount !== a.streamCount) {
        return b.streamCount - a.streamCount;
      }
      return String(a.identifier).localeCompare(String(b.identifier));
    });
    log.debug('Leaving SharedSignals.riscApplications(). ' +
              '' + out.length + ' receiver(s).');
    return out;
  }

  /**
   * Builds `/admin/risc-accounts`' report: the RISC register's, plus the
   * issuer, the applications and which streams would take a RISC event.
   *
   * @param req - the request
   * @returns the report
   */
  riscReport(req?: Req): Json {
    const { log, events, risc, streams } = this.deps;
    log.debug('Entering SharedSignals.riscReport().');
    const report: Json = risc.report();
    report.issuer = this.issuerFor(req);
    report.ssfEnabled = this.enabled();
    report.applications = this.riscApplications();
    report.streams = streams.listStreams().map((record) => {
      const takes = events.RISC_EVENT_URIS.filter((uri) => {
        return streams.deliversEvent(record, uri);
      });
      return { stream_id: record.stream_id, aud: record.aud,
        status: record.status, delivery: record.delivery.method,
        subjects: record.subjects.length,
        takes: takes.map((uri) => {
          return uri.slice(events.RISC_PREFIX.length);
        }) };
    });
    log.debug('Leaving SharedSignals.riscReport(). ' +
              '' + report.tracked + ' account(s).');
    return report;
  }

  // ---------------------------------------------------------------------------
  // EMIT ONE RISC EVENT BY HAND.
  //
  // Eight of the fourteen describe things nothing here does — no breach corpus
  // is searched by this service and no recovery flow runs in it — so this is
  // the only way they are produced (the other six are `risc.autoEmitTypes`).
  // **AND FOUR OF THOSE EIGHT CHANGE REAL STATE WHEN THEY GO**: RISC section
  // 2.8 defines each opt-out event as *"the account is in the X state"* rather
  // than as a report that it moved, so emitting one is the transition. That is
  // why `applyToState()` runs on the way out and not only on the way back
  // through `noteTransmitted()`.
  //
  // **AN ACCOUNT THIS SERVICE HAS NEVER HELD IS ACCEPTED**, which is the
  // opposite of what `caepEmit()` does with an unknown session, and the reason
  // is what the two events are ABOUT. A CAEP event names a session, and a
  // session identifier this service never minted is one it can compose no
  // subject from. An account is a person, this service can name any person at
  // all, and a debugger pointed at this transmitter is entitled to ask it to
  // say something about somebody who has never signed in — which is exactly the
  // state a RISC receiver is in most of the time, since RISC is aimed ACROSS
  // providers and the account it warns you about is usually one you have never
  // seen.
  // ---------------------------------------------------------------------------
  private riscEmit(asked: Json, raised?: boolean): Promise<Json> {
    const { log, audit, subjects, events, risc, streams } = this.deps;
    log.debug('Entering SharedSignals.riscEmit().');
    const uri = String(asked.type || '').indexOf(events.RISC_PREFIX) === 0
      ? String(asked.type)
      : events.RISC_PREFIX + String(asked.type || '');
    const row: Json = events.EVENT_BY_URI[uri];
    if (!row || row.family !== 'risc') {
      log.debug('Leaving SharedSignals.riscEmit(). Not a RISC event type.');
      return this.actionRefused('STS-SSF-0057', 'RISC', 'emit', { ok: false,
        errors: [
        '"' + String(asked.type || '') + '" is not one of RISC\'s fourteen ' +
        'event types. They are: ' + events.RISC_EVENT_URIS.map((one) => {
          return one.slice(events.RISC_PREFIX.length);
        }).join(', ') + '.'] });
    }
    const accountId = String(asked.account_id || '');
    if (!accountId) {
      log.debug('Leaving SharedSignals.riscEmit(). No account named.');
      return this.actionRefused('STS-SSF-0058', 'RISC', 'emit', { ok: false,
        errors: [
        'A RISC event is ABOUT an account — the subject names one and, for ' +
        'eleven of the fourteen types, the subject is the entire message — ' +
        'so ' +
        'there is nothing to compose one from. Name an account, or pick a ' +
        'row ' +
        'from /admin/risc-accounts.'] });
    }
    const known: Json = risc.rowFor(accountId, { iss: this.issuerFor(null) });
    let values = asked.payload;
    if (typeof values === 'string' && values.trim()) {
      try {
        values = JSON.parse(values);
      } catch (e) {
        log.debug('Caught in SharedSignals.riscEmit(): ' +
                  ((e && e.message) || e));
        log.debug('Leaving SharedSignals.riscEmit(). The payload is not JSON.');
        return this.actionRefused('STS-SSF-0047', 'RISC', 'emit', { ok: false,
          errors: ['The event payload is not JSON: ' + e.message] });
      }
    }
    const payload: Json = risc.buildPayload(uri, values || {}, {
      reasonAdmin: String(asked.reason_admin || '') ||
        'Emitted by hand from the console.',
      reasonUser: String(asked.reason_user || '')
    });
    const verdict: Json = events.validateEvent(uri, payload);
    if (!verdict.ok) {
      log.debug('Leaving SharedSignals.riscEmit(). The payload is invalid.');
      return this.actionRefused('STS-SSF-0052', 'RISC', 'emit',
                           { ok: false, errors: verdict.errors });
    }
    // THE STATE MACHINE'S ONE HARD RULE, ASKED BEFORE ANYTHING IS BUILT. The
    // register is updated on the way BACK through `noteTransmitted()`, so a
    // refusal enforced only there would fire on an event that has already been
    // signed, queued and delivered — which is not a refusal, it is a note in a
    // log about something a receiver has already acted on. See risc.refusals().
    const hard = risc.refusals(known, uri);
    if (hard.length) {
      log.debug('Leaving SharedSignals.riscEmit(). ' +
                'Refused by the state machine.');
      return this.actionRefused('STS-SSF-0059', 'RISC', 'emit',
                           { ok: false, errors: hard });
    }
    const subject = risc.subjectFor(known, uri);
    const advice = events.subjectAdvice(uri, subject)
      .concat(verdict.warnings || []);
    // THE GATE RUNS BEFORE THE STREAMS ARE LOOKED AT, deliberately: an account
    // that has opted out is one this transmitter has agreed to stop talking
    // about, and "no stream takes it" would be the wrong reason to report.
    //
    // **AND A SUPPRESSED EVENT CHANGES NO STATE HERE, WHERE A SUPPRESSED
    // AUTOMATIC ONE DOES.** That looks inconsistent and is the honest reading
    // of what each path is about. In `risc.observe()` the DIRECTORY really
    // changed — somebody was deleted, `active` really did go false — so the
    // register follows the act whether or not anybody was told, which is the
    // same rule `caep.ts`'s observer follows and the reason a row can show a
    // state nobody received an event about. Here the act IS the emission:
    // nothing happened except that somebody asked this service to say
    // something, and it did not. Applying the state would leave a register
    // asserting that an account was purged on the strength of a message that
    // was never sent.
    const allowed: Json = risc.gate(known, uri);
    if (!allowed.send) {
      known.suppressed += 1;
      log.debug('Leaving SharedSignals.riscEmit(). ' +
                'Suppressed by the opt-out gate.');
      return this.actionRefused('STS-SSF-0060', 'RISC', 'emit',
                           { ok: false, errors: [allowed.why],
                             warnings: advice });
    }
    const candidates = streams.listStreams().filter((record) => {
      return streams.deliversEvent(record, uri) &&
             this.coversSubject(record, subject);
    });
    audit.audit({ action: 'risc.event.emit', category: 'signals',
      protocol: 'RISC', channel: 'http', target: accountId,
      summary: 'A RISC ' + row.name + ' was emitted by hand for account ' +
        accountId,
      detail: { type: uri, streams: candidates.length } });
    if (!candidates.length) {
      // The register is still told, so the page shows the state change even
      // though nothing was sent — which is what makes "nothing arrived"
      // traceable to "nobody asked" rather than to a bug.
      const applied: Json = risc.applyToState(known, uri, payload);
      log.debug('Leaving SharedSignals.riscEmit(). No stream takes it.');
      if (!applied.ok) {
        // The same hard rule risc.refusals() applies above, reached from the
        // register's own copy of it — one condition, one code.
        audit.failure('STS-SSF-0059', {
          protocol: 'RISC', channel: 'http',
          target: accountId,
          summary: 'A hand-emitted RISC ' + row.name + ' was refused by the ' +
            'account register for account ' + accountId,
          detail: { type: uri, why: applied.errors.join(' ') } });
      }
      log.debug("Leaving SharedSignals.riscEmit().");
      return Promise.resolve({ ok: applied.ok, errors: applied.errors,
        warnings: applied.warnings.concat(advice),
        message: applied.ok
          ? 'Nothing was sent: no stream both delivers "' +
            uri.slice(events.RISC_PREFIX.length) + '" and covers ' +
            subjects.describeSubject(subject) + '. The account\'s state was ' +
            'still updated, so the change is on this page.'
          : applied.errors.join(' ') });
    }
    log.debug("Leaving SharedSignals.riscEmit().");
    // ONE `txn` FOR EVERY SET THIS ONE EVENT BECOMES (SSF 1.0 section 4.1.9).
    const txn = this.newTxn();
    return Promise.all(candidates.map((record) => {
      return this.transmit(record, { txn: txn, uri: uri, payload: payload,
        subject: subject,
        toe: payload.event_timestamp, now: !raised });
    })).then((reports) => {
      const sent = reports.filter((one) => {
        return one.ok;
      }).length;
      log.debug('Leaving SharedSignals.riscEmit(). ' +
                '' + sent + ' of ' + reports.length + '.');
      return { ok: sent > 0,
        errors: sent > 0 ? [] : reports.map((one) => {
          return one.why;
        }),
        warnings: advice,
        message: sent + ' of ' + reports.length + ' stream(s) took the ' +
          row.name + '.',
        reports: reports };
    });
  }

  /**
   * Performs one of `RISC_CONSOLE_ACTIONS` for the console and the management
   * API.
   *
   * @param name - `emit`, `reset-account` or `clear`
   * @param body - its fields
   * @param options - `raised: true` when another operation raises the event,
   *   as an emergency key rotation does: a push then waits for that
   *   operation's commit. By hand, it is pushed at once and reported
   * @returns a promise of the outcome
   */
  riscAction(name: string, body?: Json, options?: Json): Promise<Json> {
    const { log, risc } = this.deps;
    const { numberWord } = this.deps.helpers;
    log.debug('Entering SharedSignals.riscAction(). ' + name);
    const asked = body || {};
    if (name === 'emit') {
      log.debug("Leaving SharedSignals.riscAction().");
      return this.riscEmit(asked, !!(options && options.raised));
    }
    if (name === 'reset-account') {
      const row: Json = risc.reset(String(asked.account_id || ''));
      if (!row) {
        log.debug('Leaving SharedSignals.riscAction(). No such account.');
        return this.actionRefused('STS-SSF-0061', 'RISC', name, { ok: false,
          errors: ['No account "' + String(asked.account_id || '') + '" is ' +
                   'tracked here.'] });
      }
      log.debug('Leaving SharedSignals.riscAction(). Reset.');
      return Promise.resolve({ ok: true, errors: [],
        message: 'The RISC state of account ' + row.accountId + ' was reset. ' +
          'The directory entry is untouched — this page is about what has ' +
          'been SAID about that account, and nobody has been disabled or ' +
          'deleted. Its opt state (' + row.optOut + ') is the account ' +
          'holder\'s choice and was kept (RISC section 2.8, #233).' });
    }
    if (name === 'clear') {
      const gone = risc.clear();
      log.debug('Leaving SharedSignals.riscAction(). Cleared.');
      return Promise.resolve({ ok: true, errors: [],
        message: gone + ' account row(s) dropped. Nothing in the directory ' +
          'changed: this register is a record of what was said, and clearing ' +
          'it forgets the record rather than deleting anybody. An account ' +
          'whose holder opted out keeps that choice (RISC section 2.8, ' +
          '#233).' });
    }
    // Spelled the way every other action handler here spells it, with the count
    // from the list rather than from a word typed beside it. That sentence is
    // READ by `tests/protocol/admin_api.js` and by
    // `sts_admin_api_operations.js`, so a handler that writes it its own way
    // turns two checks off with nothing failing.
    log.debug('Leaving SharedSignals.riscAction(). Unknown action.');
    return this.actionRefused('STS-SSF-0062', 'RISC', name, { ok: false,
      errors: ['Unknown action "' + String(name) + '". The ' +
        numberWord(SharedSignals.RISC_CONSOLE_ACTIONS.length) + ' are: ' +
        SharedSignals.RISC_CONSOLE_ACTIONS.join(', ') + '.'] });
  }

  // Monitoring → Shared Signals → Dead letters and
  // GET /admin-api/ssf/dead-letters (2026-09-14), read inside the ambient
  // realm. A member of THE SIGNALS SLOT rather than a slot of its own: it
  // reads the same family through the same require, and rule 3e's test for a
  // new slot is a new cycle or a moved route, neither of which a second reader
  // adds.
  /**
   * Returns the ambient realm's dead-letter report, for Monitoring → Shared
   * Signals → Dead letters and the management API.
   *
   * @returns the report
   */
  deadLetters(): Json {
    const { log, deadLetterReport } = this.deps;
    log.debug('Entering SharedSignals.deadLetters().');
    const out: Json = deadLetterReport.report();
    log.debug('Leaving SharedSignals.deadLetters(). ' + out.totals.held +
              ' held.');
    return out;
  }

  // Every event type, and whether this transmitter offers it: the signals
  // slot's `eventTypes`.
  /**
   * Lists every event type and whether this transmitter offers it.
   *
   * @returns `{ uri, name, offered }` per type
   */
  signalEventTypes(): Json[] {
    const { log, events } = this.deps;
    log.debug("Entering SharedSignals.signalEventTypes().");
    log.debug("Leaving SharedSignals.signalEventTypes().");
    return events.EVENTS.map(function (row) {
      return { uri: row.uri, name: row.name,
        offered: events.supportedEventUris().indexOf(row.uri) >= 0 };
    });
  }

  // CAEP's eight, with their members: the CAEP slot's `eventTypes`.
  /**
   * Lists CAEP's event types with their members and whether each is offered.
   *
   * @returns one row per type
   */
  caepEventTypes(): Json[] {
    const { log, events } = this.deps;
    log.debug("Entering SharedSignals.caepEventTypes().");
    log.debug("Leaving SharedSignals.caepEventTypes().");
    return events.CAEP_EVENTS.map(function (row) {
      return { uri: row.uri, name: row.name,
        short: row.uri.slice(events.CAEP_PREFIX.length),
        subject: row.subject,
        offered: events.supportedEventUris().indexOf(row.uri) >= 0,
        members: row.members.map(function (member) {
          return { name: member.name, required: !!member.required,
            type: member.type, values: member.values || [],
            what: member.what };
        }),
        required: row.required.slice(),
        what: row.what };
    });
  }

  // RISC's fourteen, with their members: the RISC slot's `eventTypes`.
  /**
   * Lists RISC's event types with their members, subject formats and
   * deprecation, and whether each is offered.
   *
   * @returns one row per type
   */
  riscEventTypes(): Json[] {
    const { log, events } = this.deps;
    log.debug("Entering SharedSignals.riscEventTypes().");
    log.debug("Leaving SharedSignals.riscEventTypes().");
    return events.RISC_EVENTS.map(function (row) {
      return { uri: row.uri, name: row.name,
        short: row.uri.slice(events.RISC_PREFIX.length),
        subject: row.subject,
        subjectFormats: (row.subjectFormats || []).slice(),
        deprecated: String(row.deprecated || ''),
        offered: events.supportedEventUris().indexOf(row.uri) >= 0,
        members: row.members.map(function (member) {
          return { name: member.name, required: !!member.required,
            type: member.type, values: member.values || [],
            what: member.what };
        }),
        required: row.required.slice(),
        what: row.what };
    });
  }

  // -------------------------------------------------------------------------
  // WHAT THIS FILE HANDS TO OTHER MODULES AT REQUIRE TIME, in the order the
  // original filled them: the console's signals slot, `authn`'s session
  // observer, the console's CAEP slot, the directory's account observer and
  // the console's RISC slot. The reasons for each are above the method each
  // one carries (consoleReport(), caepAutoEmit(), caepReport(),
  // riscAutoEmit(), riscReport()).
  // -------------------------------------------------------------------------
  /**
   * Fills the slots this family fills at load: the console's signals, CAEP and
   * RISC reporters, `authn`'s session observer and the directory's account
   * observer.
   */
  installHooks(): void {
    const { log, adminConsole, authn, directory, events,
            subjects } = this.deps;
    log.debug('Entering SharedSignals.installHooks().');
    adminConsole.setSignalsReporter({
      report: this.consoleReport.bind(this),
      // See deadLetters().
      deadLetters: this.deadLetters.bind(this),
      action: this.consoleAction.bind(this),
      actions: SharedSignals.CONSOLE_ACTIONS,
      eventTypes: this.signalEventTypes.bind(this),
      statuses: events.STATUSES,
      subjectFormats: subjects.FORMATS
    });

    // The inverted hook, filled at require time. `authn.js` is 8 in the
    // require order and this module is 23b, so this is the only direction
    // that works — see setSessionObserver()'s header over there.
    authn.setSessionObserver(this.caepAutoEmit.bind(this));

    // AN APPLICATION'S STREAM IS ABOUT THE PEOPLE SIGNED IN TO IT (#2234):
    // a subject scope, which can only take events away. Through the facade,
    // so the instance the composition root installed is the one asked.
    this.deps.streams.setSubjectScope('application-sessions',
      (record: Json, subject: Json) => {
        return this.deps.appSessions.scope(record, subject);
      });

    adminConsole.setCaepReporter({
      report: this.caepReport.bind(this),
      action: this.caepAction.bind(this),
      actions: SharedSignals.CAEP_CONSOLE_ACTIONS,
      eventTypes: this.caepEventTypes.bind(this)
    });

    // The inverted hook, filled at require time. `ldap/ldap_server.js` is 21
    // in the require order and this module is 23b, so the require above goes
    // the ordinary way and only the FUNCTION travels back — see
    // setAccountObserver() over there.
    directory.setAccountObserver(this.directoryChanged.bind(this));

    adminConsole.setRiscReporter({
      report: this.riscReport.bind(this),
      action: this.riscAction.bind(this),
      actions: SharedSignals.RISC_CONSOLE_ACTIONS,
      eventTypes: this.riscEventTypes.bind(this)
    });

    // A realm being removed tells its receivers before its streams go (#232).
    // Registered at 23b, after `authn`'s and the directory's hooks, so the
    // session-revoked and account-purged events they cause are already on
    // their way when this waits for them.
    this.deps.realms.onRetire({
      name: 'ssf',
      deliver: this.retireRealmStreams.bind(this)
    });
    log.debug('Leaving SharedSignals.installHooks().');
  }

  // =========================================================================
  // A TRUST REALM BEING REMOVED (#232, 2026-09-26) — `realms.retire()`'s
  // deliver phase, in the realm, after `authn` has ended its sessions and the
  // directory has reported its people purged.
  //
  //   1. Wait (until `ctx.deadline`) for every session end to have won its
  //      claim and for every SET this realm has in flight to settle — the
  //      session-revoked and account-purged events those two phases caused.
  //   2. Count what is still on a queue: a push SET the receiver has not
  //      taken, a poll SET nobody collected. Those go with the realm, and
  //      are reported on `ctx.undelivered` (logged as STS-CORE-0120).
  //   3. Every stream is told `stream-updated` `disabled`, through
  //      `changeStatus()` — so section 8.1.5's order holds: the event first,
  //      then the stop — and that push is waited for too.
  //
  // A poll receiver can collect only while this lasts; its streams are not
  // waited on, because collection is the receiver's act and a removal that
  // waited for it would wait for a receiver that may never come back.
  // =========================================================================
  /**
   * Retires a trust realm's streams while it is being removed: waits until
   * `ctx.deadline` for its session ends and in-flight SETs to settle, counts
   * what is still queued onto `ctx.undelivered`, and tells every stream
   * `stream-updated` `disabled`.
   *
   * @param realmId - the realm being removed
   * @param ctx - `deadline` and `undelivered`
   * @returns a promise that resolves when it is done
   */
  async retireRealmStreams(realmId: string, ctx?: Json): Promise<void> {
    const { log, streams } = this.deps;
    log.debug('Entering SharedSignals.retireRealmStreams(). ' + realmId);
    const c: Json = ctx || {};
    const deadline = Number(c.deadline) || 0;
    const authn: Json = this.deps.authn;
    const pause = function (): Promise<void> {
      return new Promise(function (resolve) {
        setTimeout(resolve, 50);
      });
    };
    const settle = async (): Promise<void> => {
      log.debug('Entering settle().');
      let quiet = 0;
      while (Date.now() < deadline && quiet < 2) {
        const busy = this.inFlightIn(realmId) > 0 ||
          (typeof authn.pendingEndReports === 'function' &&
           authn.pendingEndReports() > 0);
        quiet = busy ? 0 : quiet + 1;
        await pause();
      }
      log.debug('Leaving settle().');
    };
    await settle();
    const all: Json[] = streams.listStreams();
    let waiting = 0;
    all.forEach(function (record: Json): void {
      waiting += streams.queueOf(record).filter(function (entry: Json) {
        return !streams.isStreamUpdated(entry);
      }).length;
    });
    const reason = 'The trust realm "' + realmId + '" was removed; this ' +
      'stream, and everything it held, goes with it.';
    await Promise.all(all.map((record: Json): Promise<Json> => {
      return this.changeStatus(record, 'disabled', reason)
        .catch(function (e: Json): Json {
          log.debug('Caught in SharedSignals.retireRealmStreams(): ' +
                    ((e && e.message) || e));
          return null;
        });
    }));
    await settle();
    let unannounced = 0;
    all.forEach(function (record: Json): void {
      const live: Json = streams.getStream(record.stream_id);
      if (!live) {
        return;
      }
      unannounced += streams.queueOf(live).filter(function (entry: Json) {
        return streams.isStreamUpdated(entry);
      }).length;
    });
    if (Array.isArray(c.undelivered)) {
      c.undelivered.push({ what: 'SET(s) on a stream queue (a push not ' +
                                 'taken, or a poll not collected)',
                           count: waiting });
      c.undelivered.push({ what: 'stream-updated SET(s) not delivered',
                           count: unannounced });
    }
    log.info('ssf: the "' + realmId + '" realm is being removed; ' +
             all.length + ' stream(s) were told stream-updated disabled' +
             (waiting ? ', and ' + waiting + ' SET(s) were still queued' : '') +
             '.');
    log.debug('Leaving SharedSignals.retireRealmStreams().');
  }

  // =========================================================================
  // AND THIS SERVICE'S OWN TWO SURFACES ARE REGISTERED AS RECEIVERS
  // (2026-09-10).
  //
  // One stream each, per trust realm, asking for every CAEP and every RISC
  // event type. `ssf/ssf_receivers.ts` carries the whole argument — why
  // delivery is a real RFC 8936 poll (#771) over the loopback interface, not a
  // function call, why the streams are in every realm, and what an empty inbox
  // page can mean.
  //
  // **THE DEFAULT REALM IS SEEDED HERE AND EVERY LATER REALM FROM
  // `onCreate()`**, which is the arrangement `applications.js`'s internal
  // client entries have and is made for its reason: a realm created at runtime
  // is a whole logical copy of this service, and a copy whose console could
  // not be told anything would be a copy with a page that is empty for a
  // reason nobody could see.
  //
  // It is at require time rather than from `server.js`'s `listen()` because
  // it binds nothing and opens nothing — it writes two rows into a store this
  // process already holds. What it DOES need is `ssf_streams.ts`,
  // `ssf_events.js` and the realm registry, all of which are above this line.
  // =========================================================================
  /**
   * Registers this service's console and portal as receivers in the ambient
   * realm, and in every realm created later.
   */
  seedOwnReceivers(): void {
    const { log, receivers, realms } = this.deps;
    log.debug('Entering SharedSignals.seedOwnReceivers().');
    receivers.seedStreams();
    realms.onCreate(function (id) {
      log.debug('Entering the SSF internal receiver seeder. id=' + id);
      realms.run(realms.get(id), function () {
        receivers.seedStreams();
      });
      log.debug('Leaving the SSF internal receiver seeder.');
    });
    log.debug('Leaving SharedSignals.seedOwnReceivers().');
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before.
  /**
   * Returns the real modules the transmitter depends on, as the composition
   * root passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): SharedSignalsDeps {
    helpers.log.debug("Entering SharedSignals.defaultDeps().");
    helpers.log.debug("Leaving SharedSignals.defaultDeps().");
    return {
      app: app,
      log: helpers.log,
      helpers: helpers,
      config: config,
      realms: realms,
      stats: stats,
      audit: audit,
      applications: applications,
      adminConsole: adminConsole,
      authn: authn,
      subjects: subjects,
      events: events,
      caep: caep,
      risc: risc,
      directory: directory,
      streams: streams,
      appSessions: appSessions,
      receivers: receivers,
      transport: transport,
      deadLetterReport: deadLetterReport,
      ssfAuth: ssfAuth,
      ssfCluster: ssfCluster,
      errorCodes: errorCodes,
      loadCapabilities: function (): Capabilities {
        return require('../cluster/cluster_capabilities');
      }
    };
  }

  // What loading this module did with its instance before R2 (#50), run once
  // for whichever instance is installed, in the original file's order: the
  // sweep, the capability, the hooks, the receivers. The routes, which came
  // between the capability and the hooks, are registered by the composition
  // root right after it installs the instance.
  /**
   * Runs the installed instance's load-time steps: the four scheduler jobs,
   * the capability, the hooks and the receivers.
   *
   * @param instance - the installed instance
   */
  static wire(instance: SharedSignals): void {
    helpers.log.debug('Entering SharedSignals.wire().');
    instance.scheduleSweep();
    instance.scheduleMaintenance();
    instance.scheduleOptOuts();
    instance.scheduleInternalPoll();
    instance.scheduleOwedSignals();
    instance.provideCapability();
    instance.installHooks();
    instance.seedOwnReceivers();
    helpers.log.debug('Leaving SharedSignals.wire().');
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<SharedSignals>(
  'ssf/ssf',
  () => new SharedSignals(SharedSignals.defaultDeps()),
  SharedSignals.wire,
  helpers.log);
// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The Shared Signals Framework transmitter and its CAEP and RISC emission.
 *
 * Exports the `SharedSignals` class, its constants, `registerRoutes`, the
 * internal receivers, and facades that forward to the installed instance.
 *
 * @namespace
 */
export = {
  /**
   * Installs the instance the facades forward to.
   */
  installInstance: (instance: SharedSignals): void => slot.install(instance),
  /**
   * Says where the current instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  registerRoutes: slot.forward('registerRoutes'),
  SharedSignals: SharedSignals,
  WELL_KNOWN: SharedSignals.WELL_KNOWN,
  metadata: slot.forward('metadata'),
  description: slot.forward('description'),
  transmit: slot.forward('transmit'),
  // The subject as a stream owner's client knows the person (#149) and,
  // since #164 phase 6, their device — for `tests/device_policy.js`.
  subjectForReceiver: slot.forward('subjectForReceiver'),
  // #144: every status change in section 8.1.5's order, the held-SET drain,
  // and the stream-maintenance job's body.
  changeStatus: slot.forward('changeStatus'),
  drainHeld: slot.forward('drainHeld'),
  maintainStreams: slot.forward('maintainStreams'),
  transmitterVerification: slot.forward('transmitterVerification'),
  sweepSignals: slot.forward('sweepSignals'),
  // The `ssf.owed-signals` job's body.
  answerOwedSignals: slot.forward('answerOwedSignals'),
  consoleReport: slot.forward('consoleReport'),
  consoleAction: slot.forward('consoleAction'),
  CONSOLE_ACTIONS: SharedSignals.CONSOLE_ACTIONS,
  caepAutoEmit: slot.forward('caepAutoEmit'),
  signingKeyRotated: slot.forward('signingKeyRotated'),
  broadcastAnnouncement: slot.forward('broadcastAnnouncement'),
  askAttention: slot.forward('askAttention'),
  kerberosTicketsInvalidated: slot.forward('kerberosTicketsInvalidated'),
  serviceKeyChanged: slot.forward('serviceKeyChanged'),
  // What an embedded remote PEP pulls moved (#2028).
  pepPoliciesChanged: slot.forward('pepPoliciesChanged'),
  accessRequestFinished: slot.forward('accessRequestFinished'),
  emitOwnEvent: slot.forward('emitOwnEvent'),
  issuerFor: slot.forward('issuerFor'),
  emitProtocolEvent: slot.forward('emitProtocolEvent'),
  caepReport: slot.forward('caepReport'),
  caepAction: slot.forward('caepAction'),
  CAEP_CONSOLE_ACTIONS: SharedSignals.CAEP_CONSOLE_ACTIONS,
  riscAutoEmit: slot.forward('riscAutoEmit'),
  // What an administrator did to somebody's credentials (2026-09-13); reached
  // through `ssf/account_signals.ts`.
  emitRiscAccountAct: slot.forward('emitRiscAccountAct'),
  emitCredentialChange: slot.forward('emitCredentialChange'),
  // A device's CAEP events (#164 phase 4), through account_signals.ts.
  emitDeviceEvent: slot.forward('emitDeviceEvent'),
  // token-claims-change from a door that is not a directory attribute, and
  // to every holder a configuration change moved; assurance-level-change for
  // identity assurance (#238, #243), through account_signals.ts.
  emitClaimsChange: slot.forward('emitClaimsChange'),
  claimsFanOut: slot.forward('claimsFanOut'),
  emitIdentityAssuranceChange: slot.forward('emitIdentityAssuranceChange'),
  // An application's own token's claims, and what kind of principal a
  // session is (#221 P5), for `tests/application_signals.js`.
  applicationClaimsEmit: slot.forward('applicationClaimsEmit'),
  principalOfSession: slot.forward('principalOfSession'),
  // A person's risk level changed (#62 P4): `risk/risk_engine.ts` sends it.
  riskAutoEmit: slot.forward('riskAutoEmit'),
  riscReport: slot.forward('riscReport'),
  riscAction: slot.forward('riscAction'),
  RISC_CONSOLE_ACTIONS: SharedSignals.RISC_CONSOLE_ACTIONS,
  receivers: receivers
};
