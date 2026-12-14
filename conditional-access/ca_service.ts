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
// The issuance gate calls `decide` and never the other way round at load.
// `wire` is the one place this module requires the gate, which keeps the
// gate a leaf the Kerberos modules can load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import P = require('./properties');
import CaStore = require('./ca_store');
import CaDocument = require('./ca_document');
import CaContext = require('./ca_context');
import CaEvaluate = require('./ca_evaluate');

const log = helpers.log;

type Json = any;

const ACTIONS = ['save', 'remove', 'import', 'export', 'simulate', 'history'];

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
      realms: require('../common/realms')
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
    gate.setConditionalAccess(function (asked: Json, prior: Json) {
      return instance.decide(asked, prior);
    });
    log.debug('Leaving CaService.wire().');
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
   * The issuance decision.
   *
   * Null leaves the role answer untouched: the feature is off, the call
   * is a preview, nothing matched, or (in development) the evaluation
   * threw. A finding is attached by the gate and never widens an allow.
   *
   * @param asked - the issuance question
   * @param prior - the role answer, when the gate has one
   * @returns the finding, or null
   */
  decide(asked: Json, prior: Json): Json {
    log.debug('Entering CaService.decide().');
    if (!this.enabled() || (asked && asked.preview === true)) {
      log.debug('Leaving CaService.decide(). Not enforced.');
      return null;
    }
    try {
      const finding = this.enforce(asked || {}, prior || null, false);
      log.debug('Leaving CaService.decide().');
      return finding;
    } catch (e) {
      log.debug('Caught in CaService.decide(): ' +
                ((e && (e as Error).message) || e));
      const open = this.deps.mode.failsOpenOnPolicyFault() === true;
      this.deps.log.error(this.deps.errorCodes.tag('STS-CA-0002') +
        'conditional access failed and the issuance was ' +
        (open ? 'left as the role decision had it' : 'refused') + ': ' +
        ((e && (e as Error).message) || e));
      this.audit('STS-CA-0002', asked, 'deny', []);
      if (open) {
        log.debug('Leaving CaService.decide(). Observed.');
        return null;
      }
      log.debug('Leaving CaService.decide(). Refused.');
      return this.failure('STS-CA-0002',
        'Conditional access could not be evaluated.');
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
    const checked = CaDocument.check(doc);
    if (!checked.ok) {
      log.debug('Leaving CaService.save(). Refused.');
      return this.refused('STS-CA-0001', checked.errors);
    }
    CaStore.save(checked.policy);
    this.auditAdmin(actor, 'save', checked.policy.id);
    log.debug('Leaving CaService.save().');
    return this.ok({ policy: checked.policy });
  }

  /**
   * Removes one document.
   *
   * @param id - the policy id
   * @param actor - the administrator
   * @returns the management result
   */
  remove(id: string, actor: string): Json {
    log.debug('Entering CaService.remove().');
    const key = String(id || '').trim();
    if (!CaStore.policy(key)) {
      log.debug('Leaving CaService.remove(). Not found.');
      return this.refused('STS-CA-0012', ['No policy has that id.']);
    }
    CaStore.remove(key);
    this.auditAdmin(actor, 'remove', key);
    log.debug('Leaving CaService.remove().');
    return this.ok({ id: key });
  }

  /**
   * Imports a set. `replace` clears only after every document checks.
   *
   * @param body - `{ policies, replace, version }`
   * @param actor - the administrator
   * @returns the management result
   */
  importSet(body: Json, actor: string): Json {
    log.debug('Entering CaService.importSet().');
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
    if (source.replace === true) {
      CaStore.clearPolicies();
    }
    docs.forEach(function (doc) {
      CaStore.save(doc);
    });
    this.auditAdmin(actor, 'import', String(docs.length));
    log.debug('Leaving CaService.importSet(). ' + docs.length);
    return this.ok({ policies: CaStore.policies() });
  }

  /**
   * The documents, as version 1 of the export.
   *
   * @returns the export
   */
  exportSet(): Json {
    log.debug('Entering CaService.exportSet().');
    const out = this.ok({
      version: P.EXPORT_VERSION,
      policies: CaStore.policies()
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
   * Re-decides one person after a risk change or a shared signal.
   *
   * The synthetic issuance is not a browser, so a step-up cannot be
   * asked and is an explicit failure. Sessions end only for an enforcing
   * deny, revoke or that failure. Report-only changes nothing.
   *
   * @param username - the person
   * @param reason - the signal type, when there is one
   * @returns `{ endedSessions }`
   */
  reevaluate(username: string, reason: string): Json {
    log.debug('Entering CaService.reevaluate().');
    if (!this.enabled()) {
      log.debug('Leaving CaService.reevaluate(). Off.');
      return { endedSessions: false };
    }
    const name = String(username || '').trim();
    if (!name) {
      log.debug('Leaving CaService.reevaluate(). No subject.');
      return { endedSessions: false };
    }
    try {
      const finding = this.decide({
        kind: 'start-session',
        browser: false,
        subject: { kind: 'user', name: name, groups: [] },
        application: '',
        signal: { type: reason || '' }
      }, { allowed: true });
      const stop = !!(finding && finding.enforced &&
        finding.allowed === false &&
        (finding.action === 'deny' || finding.action === 'revoke' ||
         finding.action === 'unsupported-step-up'));
      if (!stop) {
        log.debug('Leaving CaService.reevaluate(). No ending.');
        return { endedSessions: false };
      }
      const ended = this.endSessions(name);
      if (ended) {
        this.audit('STS-CA-0010', { subject: { name: name } }, 'revoke',
                   finding.policies || []);
      }
      log.debug('Leaving CaService.reevaluate(). ' + ended);
      return { endedSessions: ended };
    } catch (e) {
      log.debug('Caught in CaService.reevaluate(): ' +
                ((e && (e as Error).message) || e));
      this.deps.log.error(this.deps.errorCodes.tag('STS-CA-0002') +
        'conditional access could not reevaluate ' + name + ': ' +
        ((e && (e as Error).message) || e));
      log.debug('Leaving CaService.reevaluate(). Failed.');
      return { endedSessions: false };
    }
  }

  /**
   * Remembers one shared-signal type for a person.
   *
   * @param username - the person
   * @param type - the short type
   */
  noteSignal(username: string, type: string): void {
    log.debug('Entering CaService.noteSignal().');
    CaStore.noteSignal(username, type);
    log.debug('Leaving CaService.noteSignal().');
  }

  /**
   * The access-token lifetime, capped when this realm stored one.
   *
   * The feature off, or no cap, returns `base` itself so a caller can
   * tell the two apart by identity.
   *
   * @param base - the lifetime the application already computed
   * @param subject - the person the token is for
   * @returns the lifetime to use
   */
  capLifetime(base: unknown, subject: string): unknown {
    log.debug('Entering CaService.capLifetime().');
    const cap = this.tokenLifetimeCap(subject);
    if (cap === null || typeof base !== 'number' || !isFinite(base)) {
      log.debug('Leaving CaService.capLifetime(). Unchanged.');
      return base;
    }
    log.debug('Leaving CaService.capLifetime(). Capped.');
    return Math.min(base, cap);
  }

  /**
   * The stored lifetime cap, in seconds.
   *
   * @param subject - the person
   * @returns the cap, or null
   */
  tokenLifetimeCap(subject: string): number | null {
    log.debug('Entering CaService.tokenLifetimeCap().');
    if (!this.enabled()) {
      log.debug('Leaving CaService.tokenLifetimeCap(). Off.');
      return null;
    }
    const row = CaStore.restrictions(subject);
    const cap = row && row.maxLifetimeSeconds;
    if (typeof cap !== 'number' || !(cap > 0) || !isFinite(cap)) {
      log.debug('Leaving CaService.tokenLifetimeCap(). None.');
      return null;
    }
    log.debug('Leaving CaService.tokenLifetimeCap().');
    return cap;
  }

  /**
   * Drops scopes a stored restriction does not allow.
   *
   * The feature off, or no scope list stored, returns `scopes` itself.
   *
   * @param subject - the person
   * @param scopes - a list, or a space-separated string
   * @returns the scopes to issue
   */
  constrainScopes(subject: string, scopes: unknown): unknown {
    log.debug('Entering CaService.constrainScopes().');
    if (!this.enabled()) {
      log.debug('Leaving CaService.constrainScopes(). Off.');
      return scopes;
    }
    const row = CaStore.restrictions(subject);
    if (!row || !Array.isArray(row.scopes)) {
      log.debug('Leaving CaService.constrainScopes(). No list.');
      return scopes;
    }
    const allowed = row.scopes;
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
    } else {
      result = this.refused('STS-CA-0013', [
        'The action is not one of ' + ACTIONS.join(', ') + '.'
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

  private enforce(asked: Json, prior: Json, simulate: boolean): Json {
    log.debug('Entering CaService.enforce().');
    const decision = this.assess(asked, prior);
    const name = this.subject(asked);
    const age = this.age(decision.facts);
    const roleAllows = !prior || prior.allowed !== false;
    const allow = decision.matched && decision.enforced &&
      decision.allowed === true;
    if (!simulate && allow && roleAllows) {
      const capped = this.tooOld(age, decision.restrictions);
      if (capped) {
        log.debug('Leaving CaService.enforce(). The new cap refuses.');
        return this.remember(name, this.aged(decision), true);
      }
      CaStore.setRestrictions(name, decision.restrictions);
    } else if (!simulate && roleAllows &&
               (!decision.matched || decision.allowed === true)) {
      const stored = CaStore.restrictions(name);
      if (this.tooOld(age, stored)) {
        log.debug('Leaving CaService.enforce(). The stored cap refuses.');
        return this.remember(name, this.aged(decision), true);
      }
    }
    if (!decision.matched) {
      log.debug('Leaving CaService.enforce(). No match.');
      return null;
    }
    const finding = this.asFinding(decision);
    this.remember(name, finding, !simulate);
    log.debug('Leaving CaService.enforce().');
    return finding;
  }

  private assess(asked: Json, prior: Json): Json {
    log.debug('Entering CaService.assess().');
    const docs = CaStore.policies();
    const signals = CaStore.signals(this.subject(asked));
    const prepared = CaContext.prepare(asked, docs, signals);
    const decision = CaEvaluate.assess(prepared, docs);
    decision.facts = prepared.facts;
    decision.priorAllowed = !prior || prior.allowed !== false;
    log.debug('Leaving CaService.assess().');
    return decision;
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
      policies: (decision.policies || []).filter(function (row: Json) {
        return row.matched;
      }),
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

  private remember(name: string, finding: Json, record: boolean): Json {
    log.debug('Entering CaService.remember().');
    if (record && finding) {
      CaStore.remember({
        at: new Date().toISOString(),
        subject: name,
        decision: finding.action === 'deny' ? 'deny' : finding.action,
        action: finding.action,
        policies: (finding.policies || []).map(function (row: Json) {
          return row.id;
        })
      });
      if (finding.code) {
        this.audit(finding.code, { subject: { name: name } }, finding.action,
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

  private audit(code: string, asked: Json, action: string,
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
        subject: this.subject(asked),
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

  private auditAdmin(actor: string, action: string, what: string): void {
    log.debug('Entering CaService.auditAdmin().');
    try {
      this.deps.audit.audit({
        action: 'conditional-access.' + action,
        category: 'protocol',
        channel: 'internal',
        subject: String(actor || ''),
        detail: { target: what }
      });
    } catch (e) {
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

export = {
  CaService: CaService,
  installInstance: (instance: CaService): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  enabled: slot.forward('enabled'),
  decide: slot.forward('decide'),
  save: slot.forward('save'),
  remove: slot.forward('remove'),
  importSet: slot.forward('importSet'),
  exportSet: slot.forward('exportSet'),
  simulate: slot.forward('simulate'),
  history: slot.forward('history'),
  reevaluate: slot.forward('reevaluate'),
  noteSignal: slot.forward('noteSignal'),
  capLifetime: slot.forward('capLifetime'),
  constrainScopes: slot.forward('constrainScopes'),
  tokenLifetimeCap: slot.forward('tokenLifetimeCap'),
  view: slot.forward('view'),
  act: slot.forward('act'),
  reset: slot.forward('reset')
};
