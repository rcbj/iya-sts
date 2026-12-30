// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_service.ts
//
// ---------------------------------------------------------------------------
// CONDITIONAL ACCESS FOR ONE REALM (#1396).
//
// Off, it returns before a policy is read, so an issuance the role PEP
// allowed is the same object it was. On, it enforces in development and
// in product. There is no observe switch: report-only and audit-only are
// properties of a policy, not of the mode. A throw is the exception, and
// it follows `mode.failsOpenOnPolicyFault()` — observed in development,
// refused in product — because a throw is a defect, not a decision.
//
// THE FACTS ARE THIS SERVICE'S. `decide()` is what the issuance gate
// calls, and it builds the context from what the service holds
// (`ca_facts.ts`): the directory's groups and roles, the request's
// address, the session's age and authentication, the risk and device the
// gate computed. A caller's own idea of a person's groups is never read.
// `decideContext()` decides a context already built — a test's — through
// the same evaluation.
//
// TOKEN CAPS ARE NOT STORED. A permit's lifetime and scope caps are on
// the finding, and the gate hands them to the door that issues
// (`restrictions`), on every issuance. Only a session-age cap outlives the
// decision, keyed by the subject's entryUUID and the application
// (`ca_store.ts`), and it names the policy revisions it came from.
//
// The issuance gate calls `decide` and never the other way round at load.
// `wire` is the one place this module requires the gate, which keeps the
// gate a leaf the Kerberos modules can load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ProtectedFields = require('../common/protected_fields');
import P = require('./properties');
import CaStore = require('./ca_store');
import CaDocument = require('./ca_document');
import CaContext = require('./ca_context');
import CaEvaluate = require('./ca_evaluate');
import CaFacts = require('./ca_facts');

const log = helpers.log;

type Json = any;

const ACTIONS = ['save', 'remove', 'import', 'export', 'simulate', 'history',
                 'clear'];

// The codes of a fail-closed answer about a fact NOT known: a fault, a
// missing signal, an indeterminate condition, an unreadable signal store,
// a stored cap. A reevaluation never ends a session on one of them.
const NOT_ON_FACTS = ['STS-CA-0002', 'STS-CA-0007', 'STS-CA-0011',
                      'STS-CA-0014', 'STS-CA-0015'];

// The sweep job's id: `cluster/CLAUDE.md`'s job table.
const SWEEP_JOB = 'conditional-access.sweep';

/**
 * Realm-scoped conditional access: documents, decisions, restrictions
 * and the management operations.
 */
class CaService {
  /**
   * The dependencies a process without the composition root uses.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): Json {
    log.debug('Entering CaService.defaultDeps().');
    log.debug('Leaving CaService.defaultDeps().');
    return {
      log: helpers.log,
      config: require('../common/config'),
      errorCodes: require('../common/error_codes'),
      mode: require('../common/mode'),
      audit: require('../common/audit'),
      accountState: require('../common/account_state'),
      realms: require('../common/realms'),
      now: function (): number {
        return Date.now();
      }
    };
  }

  /**
   * Fills the issuance gate's conditional-access slot.
   *
   * @param instance - the instance the root, or the default, built
   */
  static wire(instance: CaService): void {
    log.debug('Entering CaService.wire().');
    const gate = require('../common/issuance_gate');
    const decider: Json = function (asked: Json, prior: Json,
                                    known: Json) {
      return instance.decide(asked, prior, known);
    };
    // Asked by the gate before it gathers any fact, so a realm with this
    // off pays for nothing (`applyCa()`).
    decider.enabled = function (): boolean {
      return instance.enabled();
    };
    gate.setConditionalAccess(decider);
    log.debug('Leaving CaService.wire().');
  }

  /**
   * A finding's lifetime cap applied: the smaller of the two, or `base`
   * itself when there is no cap.
   *
   * @param base - the lifetime the application computed, in seconds
   * @param restrictions - the finding's restrictions, or null
   * @returns the lifetime to use
   */
  static capLifetime(base: unknown, restrictions: Json): unknown {
    log.debug('Entering CaService.capLifetime().');
    const cap = restrictions && restrictions.maxLifetimeSeconds;
    if (typeof cap !== 'number' || !(cap > 0) || !isFinite(cap) ||
        typeof base !== 'number' || !isFinite(base)) {
      log.debug('Leaving CaService.capLifetime(). Unchanged.');
      return base;
    }
    log.debug('Leaving CaService.capLifetime(). Capped.');
    return Math.min(base, cap);
  }

  /**
   * A finding's scope list applied: the scopes it allows, or `scopes`
   * itself when it names no list.
   *
   * @param scopes - a list, or a space-separated string
   * @param restrictions - the finding's restrictions, or null
   * @returns the scopes to issue
   */
  static constrainScopes(scopes: unknown, restrictions: Json): unknown {
    log.debug('Entering CaService.constrainScopes().');
    const allowed = restrictions && restrictions.scopes;
    if (!Array.isArray(allowed)) {
      log.debug('Leaving CaService.constrainScopes(). No list.');
      return scopes;
    }
    if (Array.isArray(scopes)) {
      log.debug('Leaving CaService.constrainScopes(). A list.');
      return scopes.filter(function (one) {
        return allowed.indexOf(one) >= 0;
      });
    }
    if (typeof scopes === 'string') {
      log.debug('Leaving CaService.constrainScopes(). A string.');
      return scopes.split(/\s+/).filter(function (one) {
        return !!one && allowed.indexOf(one) >= 0;
      }).join(' ');
    }
    log.debug('Leaving CaService.constrainScopes(). Untouched.');
    return scopes;
  }

  /**
   * Two findings' caps as one: the smaller lifetime and age, and the
   * intersection of the scope lists. Null and null are null.
   *
   * @param a - restrictions, or null
   * @param b - restrictions, or null
   * @returns the tighter of both
   */
  static tighter(a: Json, b: Json): Json {
    log.debug('Entering CaService.tighter().');
    if (!a || !b) {
      log.debug('Leaving CaService.tighter(). One side.');
      return a || b || null;
    }
    const least = function (x: unknown, y: unknown): number | null {
      const both = [x, y].filter(function (one) {
        return typeof one === 'number' && one > 0;
      }) as number[];
      return both.length ? Math.min.apply(null, both) : null;
    };
    let scopes: string[] | null = null;
    if (Array.isArray(a.scopes) && Array.isArray(b.scopes)) {
      scopes = a.scopes.filter(function (one: string) {
        return b.scopes.indexOf(one) >= 0;
      });
    } else if (Array.isArray(a.scopes) || Array.isArray(b.scopes)) {
      scopes = (Array.isArray(a.scopes) ? a.scopes : b.scopes).slice();
    }
    log.debug('Leaving CaService.tighter().');
    return {
      maxLifetimeSeconds: least(a.maxLifetimeSeconds, b.maxLifetimeSeconds),
      maxAgeSeconds: least(a.maxAgeSeconds, b.maxAgeSeconds),
      scopes: scopes
    };
  }

  constructor(private readonly deps: Json) {
    log.debug('Entering CaService.constructor().');
    log.debug('Leaving CaService.constructor().');
  }

  /**
   * Whether this realm enforces conditional access.
   *
   * @returns the setting, and false when it is anything but true
   */
  enabled(): boolean {
    log.debug('Entering CaService.enabled().');
    const on = this.deps.config.value('conditionalAccess.enabled') === true;
    log.debug('Leaving CaService.enabled(). ' + on);
    return on;
  }

  /**
   * The issuance decision, on the facts this service holds.
   *
   * Null leaves the role answer untouched: the feature is off, the call
   * is a preview, nothing matched, or (in development) the evaluation
   * threw. A finding is attached by the gate and never widens an allow.
   *
   * @param asked - the issuance gate's question
   * @param prior - the role answer, when the gate has one
   * @param known - what the gate computed: `risk`, `device`
   * @returns the finding, or null
   */
  decide(asked: Json, prior: Json, known?: Json): Json {
    log.debug('Entering CaService.decide().');
    if (!this.enabled() || (asked && asked.preview === true)) {
      log.debug('Leaving CaService.decide(). Not enforced.');
      return null;
    }
    try {
      const context = CaFacts.build(asked || {}, known || {},
                                    new Date(this.deps.now()));
      const finding = this.enforce(context, prior || null);
      log.debug('Leaving CaService.decide().');
      return finding;
    } catch (e) {
      log.debug('Caught in CaService.decide(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaService.decide(). A fault.');
      return this.fault(asked, e);
    }
  }

  /**
   * The issuance decision on a context already built: the facts are the
   * context's, as given. The tests' entry; no door calls it.
   *
   * @param context - the context
   * @param prior - the role answer, when there is one
   * @returns the finding, or null
   */
  decideContext(context: Json, prior: Json): Json {
    log.debug('Entering CaService.decideContext().');
    if (!this.enabled() || (context && context.preview === true)) {
      log.debug('Leaving CaService.decideContext(). Not enforced.');
      return null;
    }
    try {
      const given = Object.assign({}, context || {});
      const subject = given.subject && typeof given.subject === 'object' ?
        Object.assign({}, given.subject) : null;
      // The entry a person's restrictions and signals are kept under, from
      // the directory, as `decide()` has it.
      if (subject && String(subject.kind || 'user') === 'user' &&
          !subject.uuid) {
        subject.uuid = CaService.uuidOf(String(subject.name || ''));
        given.subject = subject;
      }
      const finding = this.enforce(given, prior || null);
      log.debug('Leaving CaService.decideContext().');
      return finding;
    } catch (e) {
      log.debug('Caught in CaService.decideContext(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaService.decideContext(). A fault.');
      return this.fault(context, e);
    }
  }

  /**
   * Saves one document. The actor is the caller the token named.
   *
   * @param doc - the document
   * @param actor - the administrator, never a field of `doc`
   * @returns the management result
   */
  save(doc: Json, actor: string): Json {
    log.debug('Entering CaService.save().');
    const limited = ProtectedFields.limitRefusal({ write: 'policy' });
    if (limited) {
      log.debug('Leaving CaService.save(). It limits agents.');
      return this.refused(this.deps.errorCodes.codeOf(limited),
                          limited.errors);
    }
    const checked = CaDocument.check(doc);
    if (!checked.ok) {
      log.debug('Leaving CaService.save(). Refused.');
      return this.refused('STS-CA-0001', checked.errors);
    }
    if (!CaStore.policy(checked.policy.id) &&
        CaStore.policyCount() >= this.maxPolicies()) {
      log.debug('Leaving CaService.save(). At the limit.');
      return this.refused('STS-CA-0018', [this.limitSentence()]);
    }
    const stored = CaStore.save(checked.policy);
    // A CHANGED POLICY TAKES ITS STORED CAPS WITH IT: the next decision
    // under the new revision stores what that revision says.
    this.liftNaming(stored.id);
    this.auditAdmin(actor, 'save', stored.id);
    log.debug('Leaving CaService.save().');
    return this.ok({ policy: stored });
  }

  /**
   * Removes one document, and every cap it stored.
   *
   * @param id - the policy id
   * @param actor - the administrator
   * @returns the management result
   */
  remove(id: string, actor: string): Json {
    log.debug('Entering CaService.remove().');
    const limited = ProtectedFields.limitRefusal({ write: 'policy' });
    if (limited) {
      log.debug('Leaving CaService.remove(). It limits agents.');
      return this.refused(this.deps.errorCodes.codeOf(limited),
                          limited.errors);
    }
    const key = String(id || '').trim();
    if (!CaStore.policy(key)) {
      log.debug('Leaving CaService.remove(). Not found.');
      return this.refused('STS-CA-0012', ['No policy has that id.']);
    }
    CaStore.remove(key);
    this.liftNaming(key);
    this.auditAdmin(actor, 'remove', key);
    log.debug('Leaving CaService.remove().');
    return this.ok({ id: key });
  }

  /**
   * Imports a set, as one unit of work: every document is checked and
   * the limit asked before anything changes, and a failure part of the
   * way through puts back what was there.
   *
   * @param body - `{ policies, replace, version }`
   * @param actor - the administrator
   * @returns the management result
   */
  importSet(body: Json, actor: string): Json {
    log.debug('Entering CaService.importSet().');
    const limited = ProtectedFields.limitRefusal({ write: 'policy' });
    if (limited) {
      log.debug('Leaving CaService.importSet(). It limits agents.');
      return this.refused(this.deps.errorCodes.codeOf(limited),
                          limited.errors);
    }
    const source = body || {};
    if (source.version !== undefined && source.version !== null &&
        Number(source.version) !== P.EXPORT_VERSION) {
      log.debug('Leaving CaService.importSet(). A later version.');
      return this.refused('STS-CA-0009',
        ['This service imports export version ' + P.EXPORT_VERSION + '.']);
    }
    if (!Array.isArray(source.policies)) {
      log.debug('Leaving CaService.importSet(). No list.');
      return this.refused('STS-CA-0009',
        ['import expects a list of policies.']);
    }
    const docs: Json[] = [];
    const errors: string[] = [];
    source.policies.forEach(function (one: Json, index: number) {
      const checked = CaDocument.check(one);
      if (!checked.ok) {
        checked.errors.forEach(function (error: string) {
          errors.push('policies[' + index + ']: ' + error);
        });
      } else {
        docs.push(checked.policy);
      }
    });
    if (errors.length) {
      log.debug('Leaving CaService.importSet(). Refused.');
      return this.refused('STS-CA-0009', errors);
    }
    const before = CaStore.policies();
    const ids: { [id: string]: boolean } = {};
    (source.replace === true ? [] : before).concat(docs).forEach(
      function (doc: Json) {
        ids[doc.id] = true;
      });
    if (Object.keys(ids).length > this.maxPolicies()) {
      log.debug('Leaving CaService.importSet(). Past the limit.');
      return this.refused('STS-CA-0018', [this.limitSentence()]);
    }
    this.replaceAtomically(before, docs, source.replace === true);
    this.auditAdmin(actor, 'import', String(docs.length));
    log.debug('Leaving CaService.importSet(). ' + docs.length);
    return this.ok({ policies: CaStore.policies() });
  }

  /**
   * The documents, as version 1 of the export. A revision is this
   * service's, not the document's, and is not exported.
   *
   * @returns the export
   */
  exportSet(): Json {
    log.debug('Entering CaService.exportSet().');
    const out = this.ok({
      version: P.EXPORT_VERSION,
      policies: CaStore.policies().map(CaService.withoutRevision)
    });
    log.debug('Leaving CaService.exportSet().');
    return out;
  }

  /**
   * Explains a hypothetical context. It does not enforce, record, audit
   * as a decision, or change a stored restriction.
   *
   * @param context - the hypothetical facts
   * @param actor - the administrator
   * @returns the explanation, or a refusal when the context carries a
   *   secret or claims to be trusted
   */
  simulate(context: Json, actor: string): Json {
    log.debug('Entering CaService.simulate().');
    const errors: string[] = [];
    CaDocument.scan(context, errors);
    if (!context || typeof context !== 'object' || Array.isArray(context)) {
      errors.push('A simulation context is an object.');
    }
    if (errors.length) {
      log.debug('Leaving CaService.simulate(). Refused.');
      return this.refused('STS-CA-0008', errors);
    }
    const asked = Object.assign({}, context, { hypothetical: true });
    let decision: Json = null;
    try {
      decision = this.assess(asked, null);
    } catch (e) {
      log.debug('Caught in CaService.simulate(): ' +
                ((e && (e as Error).message) || e));
      this.deps.log.error(this.deps.errorCodes.tag('STS-CA-0002') +
        'conditional access could not simulate: ' +
        ((e && (e as Error).message) || e));
      log.debug('Leaving CaService.simulate(). Failed.');
      return this.refused('STS-CA-0002',
        ['Conditional access could not simulate that context.']);
    }
    this.auditAdmin(actor, 'simulate', 'hypothetical');
    log.debug('Leaving CaService.simulate().');
    return this.ok({
      decision: decision.decision,
      matched: decision.policies.filter(function (row: Json) {
        return row.matched;
      }).map(function (row: Json) {
        return row.id;
      }),
      conditions: decision.conditions,
      policies: decision.policies,
      explanation: decision.explanation,
      hypothetical: true
    });
  }

  /**
   * Recent decisions, newest first, with no error code in the row.
   *
   * @param limit - how many
   * @returns the rows
   */
  history(limit: number): Json {
    log.debug('Entering CaService.history().');
    const cap = Number(limit);
    const rows = CaStore.history(isFinite(cap) && cap > 0 ? cap : 50);
    log.debug('Leaving CaService.history(). ' + rows.length);
    return this.ok({ history: rows });
  }

  /**
   * Lifts every restriction and every signal stored for one person: the
   * administrator's way out of a cap or a signal that should not stand.
   * By entryUUID, so it reaches the person now under the name and nobody
   * who held it before.
   *
   * @param body - `{ username }`
   * @param actor - the administrator
   * @returns the management result
   */
  clearPerson(body: Json, actor: string): Json {
    log.debug('Entering CaService.clearPerson().');
    const name = String((body && body.username) || '').trim();
    const uuid = CaService.uuidOf(name);
    if (!uuid) {
      log.debug('Leaving CaService.clearPerson(). Nobody.');
      return this.refused('STS-CA-0017',
        ['No person in this realm has that username.']);
    }
    const now = this.deps.now();
    const lifted = CaStore.liftWhere(function (key: string) {
      return key.indexOf(uuid + '|') === 0;
    }, now);
    const cleared = CaStore.clearSignals(uuid, now);
    this.auditAdmin(actor, 'clear', name);
    log.debug('Leaving CaService.clearPerson(). ' + lifted);
    return this.ok({ username: name, restrictions: lifted,
                     signals: cleared });
  }

  /**
   * Re-decides one person after a risk change.
   *
   * ONLY AN EXPLICIT DENY OR REVOKE ON FACTS THAT ARE PRESENT ENDS
   * SESSIONS. A reevaluation knows the person, the directory, the
   * standing risk and the stored signals — not the address, the session
   * or the authentication of any one session — so a policy on those is
   * indeterminate here, and an indeterminate answer is the fail-closed
   * code of an issuance, never a reason to end every session the person
   * holds. Nothing is recorded: no restriction, no history row.
   *
   * @param username - the person
   * @param reason - why it was asked, for the log
   * @returns `{ endedSessions, undecided }`: `undecided` when the question
   *   could not be answered, or what it ended could not be, and it has to be
   *   asked again
   */
  reevaluate(username: string, reason: string): Json {
    log.debug('Entering CaService.reevaluate().');
    if (!this.enabled()) {
      log.debug('Leaving CaService.reevaluate(). Off.');
      return { endedSessions: false };
    }
    const name = String(username || '').trim();
    if (!name || !CaService.uuidOf(name)) {
      log.debug('Leaving CaService.reevaluate(). No subject.');
      return { endedSessions: false };
    }
    try {
      const risk = this.standingOf(name);
      const context = CaFacts.build({
        kind: 'start-session', browser: false, application: '',
        subject: { kind: 'user', name: name, authenticated: true }
      }, { risk: risk }, new Date(this.deps.now()));
      // What a reevaluation does not know is missing, never invented.
      context.session = null;
      context.authentication = null;
      context.mfa = null;
      context.network = {};
      context.federation = undefined;
      context.delegation = undefined;
      const decision = this.assess(context, null);
      if (!CaService.endsOnFacts(decision)) {
        // Stored signals or a standing that could not be read are no answer.
        const unread = decision.code === 'STS-CA-0014' ||
          !!(risk && risk.unread === true);
        log.debug('Leaving CaService.reevaluate(). No ending.');
        return { endedSessions: false, undecided: unread };
      }
      const ended = this.endSessions(name);
      if (ended) {
        this.audit('STS-CA-0010', name, 'revoke',
                   CaService.matchedRows(decision));
      }
      log.info('conditional access: reevaluated ' + name + ' (' +
               String(reason || 'no reason given') + '); sessions ' +
               (ended ? 'ended.' : 'not ended.'));
      log.debug('Leaving CaService.reevaluate(). ' + ended);
      return { endedSessions: ended, undecided: !ended };
    } catch (e) {
      log.debug('Caught in CaService.reevaluate(): ' +
                ((e && (e as Error).message) || e));
      this.deps.log.error(this.deps.errorCodes.tag('STS-CA-0002') +
        'conditional access could not reevaluate ' + name + ': ' +
        ((e && (e as Error).message) || e));
      log.debug('Leaving CaService.reevaluate(). Failed.');
      return { endedSessions: false, undecided: true };
    }
  }

  /**
   * Records one shared-signal type for a person, in their HOME cell. It
   * ends nothing: the signal is a fact the next decision reads, and the
   * Shared Signals reactions are what act on the event itself.
   *
   * @param username - the person
   * @param type - the short type
   * @returns whether it was recorded here
   */
  noteSignal(username: string, type: string): boolean {
    log.debug('Entering CaService.noteSignal().');
    const name = String(username || '').trim();
    const uuid = CaService.uuidOf(name);
    if (uuid) {
      CaStore.noteSignal(uuid, type, this.deps.now());
      log.debug('Leaving CaService.noteSignal(). Here.');
      return true;
    }
    this.sendHome(name, type);
    log.debug('Leaving CaService.noteSignal(). Not resident here.');
    return false;
  }

  /**
   * The inter-cell operation's handler: a signal another cell sent for a
   * person resident here. A realm this cell does not hold records
   * nothing, rather than landing in the default realm.
   *
   * @param body - `{ realm, username, type }`
   * @returns `{ ok, recorded }`
   */
  receiveSignal(body: Json): Json {
    log.debug('Entering CaService.receiveSignal().');
    const b = body || {};
    const realms = this.deps.realms;
    const realm = realms.get(String(b.realm || ''));
    let recorded = false;
    const self = this;
    if (realm) {
      realms.run(realm, function () {
        const uuid = CaService.uuidOf(String(b.username || ''));
        if (uuid) {
          CaStore.noteSignal(uuid, String(b.type || ''), self.deps.now());
          recorded = true;
        }
      });
    }
    log.debug('Leaving CaService.receiveSignal(). ' + recorded);
    return { ok: true, recorded: recorded };
  }

  /**
   * The sweep job's body for the ambient realm.
   *
   * @returns what was dropped
   */
  sweep(): Json {
    log.debug('Entering CaService.sweep().');
    const self = this;
    const out = CaStore.sweep(this.deps.now(), this.signalTtlMs(),
      function (row: Json) {
        return self.restrictionValid(row);
      });
    log.debug('Leaving CaService.sweep().');
    return out;
  }

  /**
   * The management view: the switch, the realm and the documents.
   *
   * @returns the view
   */
  view(): Json {
    log.debug('Entering CaService.view().');
    log.debug('Leaving CaService.view().');
    return this.ok({ policies: CaStore.policies(), actions: ACTIONS.slice() });
  }

  /**
   * One management action. The actor argument wins over any actor field
   * on the body, which is not read.
   *
   * @param action - the path action
   * @param body - the JSON body
   * @param actor - the token's caller
   * @returns the management result
   */
  act(action: string, body: Json, actor: string): Json {
    log.debug('Entering CaService.act(). ' + action);
    const name = String(action || '');
    let result: Json = null;
    if (name === 'save') {
      result = this.save(body && body.policy, actor);
    } else if (name === 'remove') {
      result = this.remove(body && body.id, actor);
    } else if (name === 'import') {
      result = this.importSet(body, actor);
    } else if (name === 'export') {
      result = this.exportSet();
    } else if (name === 'simulate') {
      result = this.simulate(body && body.context, actor);
    } else if (name === 'history') {
      result = this.history(body && body.limit);
    } else if (name === 'clear') {
      result = this.clearPerson(body, actor);
    } else {
      // THE SHARED SENTENCE (#3023): `Unknown action "x". The seven are:
      // …` — tests/protocol/sts_admin_api_operations.js reads exactly this
      // shape to hold the list to the OpenAPI document's actions.
      result = this.refused('STS-CA-0013', [
        'Unknown action "' + name.slice(0, 60) + '". The ' +
        helpers.numberWord(ACTIONS.length) + ' are: ' +
        ACTIONS.join(', ') + '.'
      ]);
    }
    log.debug('Leaving CaService.act().');
    return result;
  }

  /**
   * Drops the four stores in the ambient realm. Tests use it between
   * cases. It is not a management action.
   */
  reset(): void {
    log.debug('Entering CaService.reset().');
    CaStore.reset();
    log.debug('Leaving CaService.reset().');
  }

  /**
   * Whether a stored restriction still stands: every policy it came from
   * is in force at the revision it was stored under.
   *
   * @param row - the stored restriction
   * @returns true when it stands
   */
  restrictionValid(row: Json): boolean {
    log.debug('Entering CaService.restrictionValid().');
    const named = row && Array.isArray(row.policies) ? row.policies : [];
    const valid = named.length > 0 && named.every(function (one: Json) {
      const doc = CaStore.policy(String(one && one.id));
      return !!doc && doc.revision === one.revision &&
        doc.enabled !== false && doc.mode !== 'report-only' &&
        doc.mode !== 'audit-only';
    });
    log.debug('Leaving CaService.restrictionValid(). ' + valid);
    return valid;
  }

  /**
   * Whether a decision is an explicit deny or revoke decided on facts
   * that were there: an enforcing deny, not one of the fail-closed
   * codes, and no condition of a denying policy unknown.
   *
   * @param decision - `assess()`'s answer
   * @returns true when it may end sessions
   */
  static endsOnFacts(decision: Json): boolean {
    log.debug('Entering CaService.endsOnFacts().');
    if (!decision || !decision.matched || decision.enforced !== true ||
        decision.allowed !== false ||
        (decision.action !== 'deny' && decision.action !== 'revoke') ||
        NOT_ON_FACTS.indexOf(String(decision.code || '')) >= 0) {
      log.debug('Leaving CaService.endsOnFacts(). Not an explicit deny.');
      return false;
    }
    const denying = (decision.policies || []).filter(function (row: Json) {
      return row.matched && row.decision === 'deny' &&
        row.mode !== 'report-only' && row.mode !== 'audit-only';
    });
    const known = denying.length > 0 && denying.every(function (row: Json) {
      return (row.conditions || []).every(function (cond: Json) {
        if (cond.state === 'UNKNOWN') {
          return false;
        }
        // A window's clock is always known; any other signal must be.
        return cond.type === 'time.window' ||
          CaContext.availability(decision.facts || {}, cond) !== 'missing';
      });
    });
    log.debug('Leaving CaService.endsOnFacts(). ' + known);
    return known;
  }

  private static uuidOf(name: string): string {
    log.debug('Entering CaService.uuidOf().');
    const sub = name ? String(helpers.subjectForName(name) || '') : '';
    log.debug('Leaving CaService.uuidOf().');
    return sub.indexOf('urn:uuid:') === 0 ? sub.slice('urn:uuid:'.length) :
      '';
  }

  private static withoutRevision(doc: Json): Json {
    log.debug('Entering CaService.withoutRevision().');
    const copy = Object.assign({}, doc);
    delete copy.revision;
    log.debug('Leaving CaService.withoutRevision().');
    return copy;
  }

  private static matchedRows(decision: Json): Json[] {
    log.debug('Entering CaService.matchedRows().');
    log.debug('Leaving CaService.matchedRows().');
    return (decision.policies || []).filter(function (row: Json) {
      return row.matched;
    });
  }

  private maxPolicies(): number {
    log.debug('Entering CaService.maxPolicies().');
    const n = Number(this.deps.config.value('conditionalAccess.maxPolicies'));
    log.debug('Leaving CaService.maxPolicies().');
    return isFinite(n) && n >= 0 ? n : 0;
  }

  private limitSentence(): string {
    log.debug('Entering CaService.limitSentence().');
    log.debug('Leaving CaService.limitSentence().');
    return 'This realm may hold at most ' + this.maxPolicies() +
      ' conditional access policies (conditionalAccess.maxPolicies).';
  }

  private signalTtlMs(): number {
    log.debug('Entering CaService.signalTtlMs().');
    const minutes = Number(this.deps.config.value(
      'conditionalAccess.signalTtlMinutes'));
    log.debug('Leaving CaService.signalTtlMs().');
    return (isFinite(minutes) && minutes > 0 ? minutes : 0) *
      P.SECONDS_IN_MINUTE * P.MS_IN_SECOND;
  }

  // The import's writes, as one unit: a savepoint of the request's unit
  // when there is one (#1590), a unit of its own otherwise; and, whatever
  // the store tracks, the documents that were there put back by hand
  // when a write throws part of the way through, so an import is never
  // half applied in this process either.
  private replaceAtomically(before: Json[], docs: Json[],
                            replace: boolean): void {
    log.debug('Entering CaService.replaceAtomically().');
    const self = this;
    const apply = function (): void {
      if (replace) {
        CaStore.clearPolicies();
      }
      docs.forEach(function (doc) {
        const stored = CaStore.save(doc);
        self.liftNaming(stored.id);
      });
    };
    try {
      const done = require('../persistence/write_scope')
        .unit('conditional access import', apply);
      if (done && typeof done.then === 'function') {
        done.then(null, function (e: Json) {
          log.debug('Caught in CaService.replaceAtomically(): ' +
                    ((e && e.message) || e));
          self.deps.log.error(self.deps.errorCodes.tag('STS-CA-0002') +
            'conditional access: an import\'s unit could not commit: ' +
            ((e && e.message) || e));
        });
      }
    } catch (e) {
      log.debug('Caught in CaService.replaceAtomically(): ' +
                ((e && (e as Error).message) || e));
      CaStore.clearPolicies();
      before.forEach(function (doc: Json) {
        CaStore.save(doc);
      });
      log.debug('Leaving CaService.replaceAtomically(). Put back.');
      throw e;
    }
    log.debug('Leaving CaService.replaceAtomically().');
  }

  private liftNaming(id: string): void {
    log.debug('Entering CaService.liftNaming().');
    CaStore.liftWhere(function (_key: string, row: Json) {
      return (row.policies || []).some(function (one: Json) {
        return one && one.id === id;
      });
    }, this.deps.now());
    log.debug('Leaving CaService.liftNaming().');
  }

  // A signal for somebody this cell does not hold: sent to their home
  // cell over the durable delivery queue (#98), or, in one cell, logged
  // and dropped — a signal about nobody this realm holds is about nobody.
  private sendHome(name: string, type: string): void {
    log.debug('Entering CaService.sendHome().');
    const self = this;
    let cells: Json = null;
    try {
      cells = require('../common/cells');
    } catch (e) {
      log.debug('Caught in CaService.sendHome(): ' +
                ((e && (e as Error).message) || e));
      cells = null;
    }
    if (!name || !cells || !cells.isMulti()) {
      log.info('conditional access: a ' + type + ' signal names nobody ' +
               'this realm holds, and was not recorded.');
      log.debug('Leaving CaService.sendHome(). Nowhere to send it.');
      return;
    }
    const realm = this.deps.realms.currentId();
    require('../common/cell_routing').homeOf(realm, 'name', name).then(
      function (home: string) {
        if (!home || cells.isHere(home)) {
          log.info('conditional access: no cell is home to the person a ' +
                   type + ' signal names; it was not recorded.');
          return;
        }
        require('../common/cell_deliveries').deliver(home, P.SIGNAL_OP,
          { realm: realm, username: name, type: String(type) });
      }, function (e: Json) {
        log.debug('Caught in CaService.sendHome(): ' +
                  ((e && e.message) || e));
        self.deps.log.error(self.deps.errorCodes.tag('STS-CA-0019') +
          'conditional access: the home cell of a signal\'s person could ' +
          'not be found: ' + ((e && e.message) || e));
      });
    log.debug('Leaving CaService.sendHome().');
  }

  // The person's standing, null for none. It throws where that cannot be
  // read, which reevaluate() tells from having none.
  private standingOf(name: string): Json {
    log.debug('Entering CaService.standingOf().');
    // A standing is held under its realm: without one none is ever found.
    const facts = require('../risk/risk_engine').factsForIssuance({
      realm: this.deps.realms.currentId(),
      subject: { kind: 'user', name: name, authenticated: true }
    });
    log.debug('Leaving CaService.standingOf().');
    return facts;
  }

  private enforce(context: Json, prior: Json): Json {
    log.debug('Entering CaService.enforce().');
    const decision = this.assess(context, prior);
    const name = this.subject(context);
    const age = this.age(decision.facts);
    const keys = this.restrictionKeysOf(context, decision.applicationNames);
    const roleAllows = !prior || prior.allowed !== false;
    const allow = decision.matched && decision.enforced &&
      decision.allowed === true;
    if (allow && roleAllows) {
      if (this.tooOld(age, decision.restrictions)) {
        log.debug('Leaving CaService.enforce(). The new cap refuses.');
        return this.remember(name, this.aged(decision));
      }
      if (keys.current) {
        this.storeCap(keys, decision);
      }
    } else if (roleAllows && (!decision.matched ||
                              decision.allowed === true)) {
      if (this.tooOld(age, this.storedCap(keys))) {
        log.debug('Leaving CaService.enforce(). The stored cap refuses.');
        return this.remember(name, this.aged(decision));
      }
    }
    if (!decision.matched) {
      log.debug('Leaving CaService.enforce(). No match.');
      return null;
    }
    const finding = this.asFinding(decision);
    this.remember(name, finding);
    log.debug('Leaving CaService.enforce().');
    return finding;
  }

  // The session cap an enforcing allow carries, stored for this subject
  // and this application with the revisions it came from; an allow with
  // no session cap lifts the one stored before.
  //
  // THE KEY AN OLDER BUILD STORED UNDER (#3426): a new cap is stored before
  // the old one is lifted, and of two lifts the old key's is the first. Both
  // are read, so a write that fails between them leaves the person under a
  // cap, and it throws, which `fault()` reports.
  private storeCap(keys: Json, decision: Json): void {
    log.debug('Entering CaService.storeCap().');
    const now = this.deps.now();
    const cap = decision.restrictions && decision.restrictions.maxAgeSeconds;
    if (typeof cap !== 'number' || !(cap > 0)) {
      if (keys.lifted) {
        CaStore.liftRestriction(keys.lifted, now);
      }
      CaStore.liftRestriction(keys.current, now);
      log.debug('Leaving CaService.storeCap(). No cap; lifted.');
      return;
    }
    const policies = (decision.policies || []).filter(function (row: Json) {
      return row.matched && row.decision === 'permit' &&
        row.mode !== 'report-only' && row.mode !== 'audit-only';
    }).map(function (row: Json) {
      const doc = CaStore.policy(row.id);
      return { id: row.id, revision: doc ? doc.revision : '' };
    });
    CaStore.setRestriction(keys.current,
                           { maxAgeSeconds: cap, policies: policies }, now);
    if (keys.lifted) {
      CaStore.liftRestriction(keys.lifted, now);
    }
    log.debug('Leaving CaService.storeCap().');
  }

  // The stored cap that still stands; the shorter where there are two.
  private storedCap(keys: Json): Json {
    log.debug('Entering CaService.storedCap().');
    const self = this;
    const rows = [keys.current, keys.before].filter(Boolean)
      .map(function (key: string) {
        return CaStore.restriction(key);
      }).filter(function (row: Json) {
        return !!row && self.restrictionValid(row);
      }).sort(function (a: Json, b: Json) {
        return a.maxAgeSeconds - b.maxAgeSeconds;
      });
    log.debug('Leaving CaService.storedCap(). ' + rows.length);
    return rows[0] || null;
  }

  // `current` is `entryUUID|kind|app:<the application's identifier>`, or
  // `sid:<session>` when no application was named. Empty, and nothing is
  // stored, for a subject with no entry or a decision about nothing.
  //
  // `before` is the key a build before #3426 stored under, the client_id the
  // request presented, READ FOR ONE RELEASE. `lifted` is the same key where
  // it may be lifted: not where another application has that name as its
  // identifier, whose own cap that is.
  private restrictionKeysOf(context: Json, names: Json): Json {
    log.debug('Entering CaService.restrictionKeysOf().');
    const subject = context && context.subject;
    const uuid = subject && typeof subject === 'object' ?
      String(subject.uuid || '') : '';
    const kind = subject && typeof subject === 'object' ?
      String(subject.kind || 'user') : 'user';
    const app = names.identifier;
    const sid = String(context.sessionId || '');
    const keyOf = function (scope: string) {
      log.debug('Entering keyOf().');
      log.debug('Leaving keyOf().');
      return uuid && scope ? CaStore.restrictionKey(uuid, kind, scope) : '';
    };
    const before = app !== names.presented ?
      keyOf('app:' + names.presented) : '';
    log.debug('Leaving CaService.restrictionKeysOf().');
    return {
      current: keyOf(app ? 'app:' + app : (sid ? 'sid:' + sid : '')),
      before: before,
      lifted: names.own.indexOf(names.presented) >= 0 ? before : ''
    };
  }

  private assess(context: Json, prior: Json): Json {
    log.debug('Entering CaService.assess().');
    const docs = CaStore.policies();
    const subject = context && context.subject;
    const kind = subject && typeof subject === 'object' ?
      String(subject.kind || 'user') : 'user';
    let uuid = subject && typeof subject === 'object' && subject.uuid ?
      String(subject.uuid) : '';
    if (!uuid && kind === 'user' && context.hypothetical !== true) {
      uuid = CaService.uuidOf(this.subject(context));
    }
    // Signals are a person's: an application named like one has none.
    const signals = kind === 'user' && uuid ?
      CaStore.signals(uuid, this.deps.now(), this.signalTtlMs()) :
      { types: [] };
    const names = CaFacts.applicationNames(context);
    const prepared = CaContext.prepare(
      Object.assign({}, context, { applicationNames: names }), docs, signals);
    const decision = CaEvaluate.assess(prepared, docs);
    decision.applicationNames = names;
    decision.facts = prepared.facts;
    decision.priorAllowed = !prior || prior.allowed !== false;
    log.debug('Leaving CaService.assess().');
    return decision;
  }

  private fault(asked: Json, e: Json): Json {
    log.debug('Entering CaService.fault().');
    const open = this.deps.mode.failsOpenOnPolicyFault() === true;
    this.deps.log.error(this.deps.errorCodes.tag('STS-CA-0002') +
      'conditional access failed and the issuance was ' +
      (open ? 'left as the role decision had it' : 'refused') + ': ' +
      ((e && e.message) || e));
    this.audit('STS-CA-0002', this.subject(asked), 'deny', []);
    if (open) {
      log.debug('Leaving CaService.fault(). Observed.');
      return null;
    }
    log.debug('Leaving CaService.fault(). Refused.');
    return this.failure('STS-CA-0002',
      'Conditional access could not be evaluated.');
  }

  private asFinding(decision: Json): Json {
    log.debug('Entering CaService.asFinding().');
    const denied = decision.enforced === true && decision.allowed === false;
    const finding = {
      applied: true,
      allowed: decision.allowed,
      enforced: decision.enforced,
      reportOnly: decision.reportOnly === true,
      auditOnly: decision.auditOnly === true,
      action: decision.action,
      factor: decision.factor,
      acr: decision.acr,
      code: decision.code,
      why: denied ? this.sentence() : decision.explanation,
      policies: CaService.matchedRows(decision),
      restrictions: decision.restrictions || null,
      explanation: decision.explanation
    };
    log.debug('Leaving CaService.asFinding().');
    return finding;
  }

  private aged(decision: Json): Json {
    log.debug('Entering CaService.aged().');
    const finding = this.asFinding(decision);
    finding.allowed = false;
    finding.enforced = true;
    finding.action = 'deny';
    finding.code = 'STS-CA-0015';
    finding.why = this.sentence();
    finding.explanation = 'The session is older than the cap conditional ' +
      'access stored for it.';
    finding.restrictions = null;
    log.debug('Leaving CaService.aged().');
    return finding;
  }

  private remember(name: string, finding: Json): Json {
    log.debug('Entering CaService.remember().');
    if (finding) {
      CaStore.remember({
        at: new Date(this.deps.now()).toISOString(),
        subject: name,
        decision: finding.action === 'deny' ? 'deny' : finding.action,
        action: finding.action,
        policies: (finding.policies || []).map(function (row: Json) {
          return row.id;
        })
      }, this.deps.now());
      if (finding.code) {
        this.audit(finding.code, name, finding.action,
                   finding.policies || []);
      }
    }
    log.debug('Leaving CaService.remember().');
    return finding;
  }

  private tooOld(age: number | null, restrictions: Json): boolean {
    log.debug('Entering CaService.tooOld().');
    const cap = restrictions && restrictions.maxAgeSeconds;
    const over = typeof age === 'number' && typeof cap === 'number' &&
      cap > 0 && age > cap;
    log.debug('Leaving CaService.tooOld(). ' + over);
    return over;
  }

  private age(facts: Json): number | null {
    log.debug('Entering CaService.age().');
    const slot = facts && facts.slots && facts.slots['session.age'];
    if (!slot || slot.state !== 'present' || !slot.values ||
        !slot.values.length) {
      log.debug('Leaving CaService.age(). Unknown.');
      return null;
    }
    const number = Number(slot.values[0]);
    log.debug('Leaving CaService.age().');
    return isFinite(number) ? number : null;
  }

  private subject(asked: Json): string {
    log.debug('Entering CaService.subject().');
    const body = asked && asked.subject;
    const name = body && typeof body === 'object' ? body.name : '';
    log.debug('Leaving CaService.subject().');
    return String(name || (asked && asked.username) || '').trim();
  }

  private endSessions(name: string): boolean {
    log.debug('Entering CaService.endSessions().');
    let ended: Json = null;
    try {
      ended = this.deps.accountState.endEverything(name, {
        by: 'conditional access',
        actor: 'policy',
        channel: 'internal',
        initiatingEntity: 'policy'
      });
    } catch (e) {
      log.debug('Caught in CaService.endSessions(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaService.endSessions(). Threw.');
      return false;
    }
    log.debug('Leaving CaService.endSessions().');
    return !!(ended && ended.ended);
  }

  private sentence(): Json {
    log.debug('Entering CaService.sentence().');
    log.debug('Leaving CaService.sentence().');
    return require('../common/sentence').say('refusals.authn.failed');
  }

  private failure(code: string, explanation: string): Json {
    log.debug('Entering CaService.failure().');
    log.debug('Leaving CaService.failure().');
    return {
      applied: true, allowed: false, enforced: true, reportOnly: false,
      auditOnly: false, action: 'deny', factor: null, acr: null,
      code: code, why: this.sentence(), policies: [], restrictions: null,
      explanation: explanation
    };
  }

  private ok(extra: Json): Json {
    log.debug('Entering CaService.ok().');
    log.debug('Leaving CaService.ok().');
    return Object.assign({
      ok: true,
      enabled: this.enabled(),
      realm: this.deps.realms.currentId()
    }, extra);
  }

  private refused(code: string, errors: string[]): Json {
    log.debug('Entering CaService.refused().');
    const result = { ok: false, errors: errors };
    this.deps.errorCodes.mark(result, code);
    log.debug('Leaving CaService.refused().');
    return result;
  }

  private audit(code: string, subject: string, action: string,
                policies: Json[]): void {
    log.debug('Entering CaService.audit().');
    const ids = (policies || []).map(function (row) {
      return row && row.id ? row.id : row;
    });
    try {
      this.deps.audit.audit({
        action: 'conditional-access.decide',
        category: 'protocol',
        channel: 'internal',
        // The person decided about, under the row's own member for one.
        actor: String(subject || ''),
        errorCode: code,
        detail: { decision: action, policies: ids }
      });
    } catch (e) {
      // audit() already swallows. This is a throw before it got there.
      log.debug('Caught in CaService.audit(): ' +
                ((e && (e as Error).message) || e));
    }
    log.debug('Leaving CaService.audit().');
  }

  // An administrator's act: category admin, the token's caller as the
  // actor, and what it was done to as the target.
  private auditAdmin(actor: string, action: string, what: string): void {
    log.debug('Entering CaService.auditAdmin().');
    try {
      this.deps.audit.audit({
        action: 'conditional-access.' + action,
        category: 'admin',
        actor: String(actor || ''),
        channel: 'http',
        target: String(what || ''),
        summary: 'Conditional access ' + action + ': ' + String(what || ''),
        detail: { target: what }
      });
    } catch (e) {
      // audit() already swallows. This is a throw before it got there.
      log.debug('Caught in CaService.auditAdmin(): ' +
                ((e && (e as Error).message) || e));
    }
    log.debug('Leaving CaService.auditAdmin().');
  }
}

const slot = new InstanceSlot<CaService>(
  'conditional-access/ca_service',
  function () {
    return new CaService(CaService.defaultDeps());
  },
  function (instance: CaService) {
    CaService.wire(instance);
  },
  log);

slot.buildNowUnlessDeferred();

// THE SWEEP, AS A SCHEDULER JOB (rcbj's directive of 2026-09-21): a
// cluster job per realm, run once on the leader. A signal past its
// lifetime and a cap whose policy changed are already not answered at the
// read; this keeps the stores small.
try {
  require('../cluster/scheduler').register({
    id: SWEEP_JOB,
    title: 'Conditional access sweep',
    describe: 'Drops the conditional access signals past ' +
              'conditionalAccess.signalTtlMinutes, lifts the session caps ' +
              'whose policy was changed or removed, and drops the ' +
              'decision rows past their retention or the cap, in each ' +
              'realm.',
    owner: 'conditional-access/ca_service.ts',
    scope: 'realm',
    everyMs: function (): number {
      return P.SWEEP_EVERY_MS;
    },
    run: function (): Json {
      return slot.get().sweep();
    }
  });
} catch (e) {
  // A process without the scheduler (a tool) has no periodic work.
  log.debug('Caught registering the conditional access sweep: ' +
            ((e && (e as Error).message) || e));
}

// A signal one cell sends the person's home (#98).
try {
  require('../common/cell_channel').registerOp(P.SIGNAL_OP,
    function (body: Json): Promise<Json> {
      return Promise.resolve(slot.get().receiveSignal(body));
    }, { reads: true });
} catch (e) {
  // A process without the channel is a single cell.
  log.debug('Caught registering the conditional access signal op: ' +
            ((e && (e as Error).message) || e));
}

export = {
  CaService: CaService,
  SWEEP_JOB: SWEEP_JOB,
  installInstance: (instance: CaService): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  capLifetime: CaService.capLifetime,
  constrainScopes: CaService.constrainScopes,
  tighter: CaService.tighter,
  endsOnFacts: CaService.endsOnFacts,
  enabled: slot.forward('enabled'),
  decide: slot.forward('decide'),
  decideContext: slot.forward('decideContext'),
  save: slot.forward('save'),
  remove: slot.forward('remove'),
  importSet: slot.forward('importSet'),
  exportSet: slot.forward('exportSet'),
  simulate: slot.forward('simulate'),
  history: slot.forward('history'),
  clearPerson: slot.forward('clearPerson'),
  reevaluate: slot.forward('reevaluate'),
  noteSignal: slot.forward('noteSignal'),
  receiveSignal: slot.forward('receiveSignal'),
  sweep: slot.forward('sweep'),
  restrictionValid: slot.forward('restrictionValid'),
  view: slot.forward('view'),
  act: slot.forward('act'),
  reset: slot.forward('reset')
};
