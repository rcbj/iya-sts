// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_evaluate.ts
//
// ---------------------------------------------------------------------------
// DENY-OVERRIDES ACROSS POLICIES (#1396).
//
// Each document is one XACML policy, evaluated by the real PDP. The
// combination is here, because a combining algorithm returns obligations
// only from the rule that decided, and a step-up beside a restriction
// would otherwise lose one of them. An enforcing Deny wins over every
// Permit. Report-only and audit-only are recorded and do not change the
// decision. A step-up is a challenge unless a hard deny also matched, and
// it is an explicit failure when the issuance cannot ask the person again.
//
// The fold of the per-atom answers is the decision. The full policy is
// evaluated only when every atom is known, and only to record whether the
// PDP agrees. When an atom is UNKNOWN the PDP's own and/or would throw
// that unknown away, so the fold is the boolean the specification describes
// and the full policy is not asked.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import pdp = require('../xacml/xacml_pdp');
import P = require('./properties');
import CaTime = require('./ca_time');
import CaCompile = require('./ca_compile');
import CaContext = require('./ca_context');

const log = helpers.log;

type Json = any;

/**
 * Evaluates the realm's documents against one prepared context.
 */
class CaEvaluate {
  /**
   * The decision, including a miss.
   *
   * A miss has `matched: false` and `decision: 'not-applicable'`. The
   * caller drops that on a real issuance and returns it from simulation.
   * No code is chosen for a miss. Nothing here reads or writes a store.
   *
   * @param prepared - `{ facts, request }` from `CaContext.prepare`
   * @param docs - the normalized documents
   * @returns the decision
   */
  static assess(prepared: Json, docs: Json[]): Json {
    log.debug('Entering CaEvaluate.assess().');
    const facts = prepared.facts;
    const request = prepared.request;
    const rows: Json[] = [];
    let hard: Json = null;
    let step: Json = null;
    const restrictions = CaEvaluate.emptyRestrictions();
    let enforceMatched = false;
    let reportWould = false;
    let auditWould = false;
    CaEvaluate.ordered(docs).forEach(function (doc) {
      if (!doc.enabled || !CaEvaluate.inForce(doc, facts.now)) {
        return;
      }
      const one = CaEvaluate.one(doc, facts, request);
      rows.push(one.row);
      if (!one.counted) {
        return;
      }
      if (doc.mode === 'report-only') {
        if (one.wouldDeny) {
          reportWould = true;
        }
        return;
      }
      if (doc.mode === 'audit-only') {
        if (one.wouldDeny) {
          auditWould = true;
        }
        return;
      }
      enforceMatched = true;
      if (one.outcome === 'hard-deny' || one.outcome === 'revoke' ||
          one.outcome === 'indeterminate-deny') {
        if (!hard) {
          hard = one;
        }
        return;
      }
      if (one.outcome === 'step-up') {
        if (!step) {
          step = one;
        }
        return;
      }
      CaEvaluate.mergeRestrictions(restrictions, one.restrictions);
    });
    const out = CaEvaluate.combine({
      rows: rows, hard: hard, step: step, restrictions: restrictions,
      enforceMatched: enforceMatched, reportWould: reportWould,
      auditWould: auditWould, canStepUp: facts.canStepUp === true
    });
    log.debug('Leaving CaEvaluate.assess(). ' + out.decision);
    return out;
  }

  private static ordered(docs: Json[]): Json[] {
    log.debug('Entering CaEvaluate.ordered().');
    const list = (docs || []).slice().sort(function (left, right) {
      const byPriority = (left.priority || 0) - (right.priority || 0);
      if (byPriority !== 0) {
        return byPriority;
      }
      if (left.id < right.id) {
        return -1;
      }
      if (left.id > right.id) {
        return 1;
      }
      return 0;
    });
    log.debug('Leaving CaEvaluate.ordered(). ' + list.length);
    return list;
  }

  private static inForce(doc: Json, now: Date): boolean {
    log.debug('Entering CaEvaluate.inForce().');
    const today = CaTime.utcDate(now);
    if (!today) {
      log.debug('Leaving CaEvaluate.inForce(). No date.');
      return false;
    }
    if (doc.notBefore && today < doc.notBefore) {
      log.debug('Leaving CaEvaluate.inForce(). Not yet.');
      return false;
    }
    if (doc.notAfter && today > doc.notAfter) {
      log.debug('Leaving CaEvaluate.inForce(). Ended.');
      return false;
    }
    log.debug('Leaving CaEvaluate.inForce().');
    return true;
  }

  private static one(doc: Json, facts: Json, request: Json): Json {
    log.debug('Entering CaEvaluate.one(). ' + doc.id);
    const condAtoms = CaEvaluate.resolve(
      doc.conditions || [], facts, request);
    const assignAtoms = CaEvaluate.resolve(
      CaEvaluate.side(doc.assignments, false), facts, request);
    const exclAtoms = CaEvaluate.resolve(
      CaEvaluate.side(doc.exclusions, true), facts, request);
    const allNa = condAtoms.length > 0 &&
      condAtoms.every(function (atom) {
        return atom.state === 'na';
      });
    const noSides = assignAtoms.length === 0 && exclAtoms.length === 0;
    let state = 'na';
    if (!(allNa && noSides)) {
      const condFold = condAtoms.length ?
        CaEvaluate.fold(condAtoms, doc.combine) : 'true';
      const sides = CaEvaluate.andTri(
        CaEvaluate.fold(assignAtoms, 'all'),
        CaEvaluate.fold(exclAtoms, 'all'));
      state = allNa ? sides : CaEvaluate.andTri(condFold, sides);
    }
    const atoms = condAtoms.concat(assignAtoms).concat(exclAtoms);
    const agrees = CaEvaluate.agrees(doc, state, condAtoms, assignAtoms,
                                     exclAtoms, request, facts.now);
    const classified = CaEvaluate.classify(doc, state, atoms, facts);
    const row = {
      id: doc.id,
      name: doc.name,
      mode: doc.mode,
      effect: doc.effect,
      matched: classified.counted && classified.outcome !== 'miss',
      decision: classified.decision,
      pdpAgrees: agrees,
      conditions: atoms.map(function (atom) {
        return {
          type: atom.type,
          state: CaEvaluate.word(atom.state),
          label: atom.label,
          synthetic: atom.synthetic === true
        };
      })
    };
    log.debug('Leaving CaEvaluate.one(). ' + classified.outcome);
    return {
      counted: classified.counted,
      outcome: classified.outcome,
      wouldDeny: classified.wouldDeny,
      code: classified.code,
      factor: classified.factor,
      acr: classified.acr,
      restrictions: classified.restrictions,
      row: row
    };
  }

  private static side(block: Json, negate: boolean): Json[] {
    log.debug('Entering CaEvaluate.side().');
    const source = block || {};
    const out: Json[] = [];
    const add = function (type: string, values: string[]) {
      if (!values || !values.length) {
        return;
      }
      out.push({
        type: type, op: 'in', values: values, negate: negate,
        onMissing: 'unknown', window: null, synthetic: true
      });
    };
    add('identity.subject', source.subjects || []);
    add('identity.group', source.groups || []);
    add('identity.role', source.roles || []);
    add('application.id', source.applications || []);
    add('resource.id', source.resources || []);
    log.debug('Leaving CaEvaluate.side(). ' + out.length);
    return out;
  }

  private static resolve(conditions: Json[], facts: Json,
                         request: Json): Json[] {
    log.debug('Entering CaEvaluate.resolve().');
    const out = conditions.map(function (cond) {
      const built = CaCompile.condition(
        cond, CaContext.availability(facts, cond));
      built.synthetic = cond.synthetic === true;
      if (built.state !== 'expr') {
        return built;
      }
      const answer = CaEvaluate.ask(
        CaCompile.atomPolicy(built.expression), request, facts.now);
      built.state = CaEvaluate.tri(answer);
      built.missing = built.state === 'unknown' && CaEvaluate.missing(answer);
      built.expression = built.expression;
      return built;
    });
    log.debug('Leaving CaEvaluate.resolve(). ' + out.length);
    return out;
  }

  private static ask(policy: Json, request: Json, now: Date): Json {
    log.debug('Entering CaEvaluate.ask().');
    try {
      const answer = pdp.evaluate(policy, request, { now: now });
      log.debug('Leaving CaEvaluate.ask(). ' +
                (answer && answer.decision));
      return answer;
    } catch (e) {
      // The PDP already turns a throw into Indeterminate. This catch is
      // the throw that escaped that, which is still not a permit.
      log.debug('Caught in CaEvaluate.ask(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaEvaluate.ask(). Indeterminate.');
      return { decision: 'Indeterminate', status: {} };
    }
  }

  private static tri(answer: Json): string {
    log.debug('Entering CaEvaluate.tri().');
    const decision = answer && answer.decision;
    if (decision === 'Permit') {
      log.debug('Leaving CaEvaluate.tri(). TRUE.');
      return 'true';
    }
    if (decision === 'NotApplicable') {
      log.debug('Leaving CaEvaluate.tri(). FALSE.');
      return 'false';
    }
    log.debug('Leaving CaEvaluate.tri(). UNKNOWN.');
    return 'unknown';
  }

  private static missing(answer: Json): boolean {
    log.debug('Entering CaEvaluate.missing().');
    const code = answer && answer.status && answer.status.code;
    log.debug('Leaving CaEvaluate.missing().');
    return code === P.MISSING_ATTRIBUTE;
  }

  private static fold(atoms: Json[], combine: string): string {
    log.debug('Entering CaEvaluate.fold().');
    const live = atoms.filter(function (atom) {
      return atom.state !== 'na';
    });
    if (!live.length) {
      log.debug('Leaving CaEvaluate.fold(). Empty.');
      return combine === 'any' ? 'false' : 'true';
    }
    if (combine === 'any') {
      if (live.some(function (atom) {
        return atom.state === 'true';
      })) {
        log.debug('Leaving CaEvaluate.fold(). Any true.');
        return 'true';
      }
      if (live.some(function (atom) {
        return atom.state === 'unknown';
      })) {
        log.debug('Leaving CaEvaluate.fold(). Any unknown.');
        return 'unknown';
      }
      log.debug('Leaving CaEvaluate.fold(). Any false.');
      return 'false';
    }
    if (live.some(function (atom) {
      return atom.state === 'false';
    })) {
      log.debug('Leaving CaEvaluate.fold(). All, a false.');
      return 'false';
    }
    if (live.some(function (atom) {
      return atom.state === 'unknown';
    })) {
      log.debug('Leaving CaEvaluate.fold(). All, an unknown.');
      return 'unknown';
    }
    log.debug('Leaving CaEvaluate.fold(). All true.');
    return 'true';
  }

  private static andTri(left: string, right: string): string {
    log.debug('Entering CaEvaluate.andTri().');
    if (left === 'false' || right === 'false') {
      log.debug('Leaving CaEvaluate.andTri(). False.');
      return 'false';
    }
    if (left === 'unknown' || right === 'unknown') {
      log.debug('Leaving CaEvaluate.andTri(). Unknown.');
      return 'unknown';
    }
    log.debug('Leaving CaEvaluate.andTri(). True.');
    return 'true';
  }

  private static agrees(doc: Json, state: string, condAtoms: Json[],
                        assignAtoms: Json[], exclAtoms: Json[],
                        request: Json, now: Date): boolean | null {
    log.debug('Entering CaEvaluate.agrees().');
    if (state !== 'true' && state !== 'false') {
      log.debug('Leaving CaEvaluate.agrees(). Not checked.');
      return null;
    }
    const parts: Json[] = [];
    const cond = CaEvaluate.expression(condAtoms, doc.combine);
    const assigned = CaEvaluate.expression(assignAtoms, 'all');
    const excluded = CaEvaluate.expression(exclAtoms, 'all');
    if (cond === null || assigned === null || excluded === null) {
      log.debug('Leaving CaEvaluate.agrees(). An atom is unknown.');
      return null;
    }
    if (condAtoms.length) {
      parts.push(cond);
    }
    if (assignAtoms.length) {
      parts.push(assigned);
    }
    if (exclAtoms.length) {
      parts.push(excluded);
    }
    const expression = parts.length ? CaCompile.and(parts) :
      CaCompile.constant(true);
    const answer = CaEvaluate.ask(
      CaCompile.policy(doc.id, CaCompile.effect(doc.effect), expression),
      request, now);
    const expect = state === 'false' ? 'NotApplicable' :
      (doc.effect === 'permit' ? 'Permit' : 'Deny');
    const same = answer.decision === expect;
    log.debug('Leaving CaEvaluate.agrees(). ' + same);
    return same;
  }

  private static expression(atoms: Json[], combine: string): Json {
    log.debug('Entering CaEvaluate.expression().');
    if (atoms.some(function (atom) {
      return atom.state === 'unknown';
    })) {
      log.debug('Leaving CaEvaluate.expression(). Unknown.');
      return null;
    }
    const parts = atoms.filter(function (atom) {
      return atom.state !== 'na';
    }).map(function (atom) {
      return atom.expression || CaCompile.constant(atom.state === 'true');
    });
    if (!parts.length) {
      log.debug('Leaving CaEvaluate.expression(). Empty.');
      return CaCompile.constant(combine !== 'any');
    }
    const out = combine === 'any' ? CaCompile.or(parts) : CaCompile.and(parts);
    log.debug('Leaving CaEvaluate.expression().');
    return out;
  }

  private static classify(doc: Json, state: string, atoms: Json[],
                          facts: Json): Json {
    log.debug('Entering CaEvaluate.classify().');
    if (state === 'na' || state === 'false') {
      log.debug('Leaving CaEvaluate.classify(). No match.');
      return CaEvaluate.miss();
    }
    if (state === 'unknown') {
      const outcome = CaEvaluate.unknown(doc, atoms, facts);
      log.debug('Leaving CaEvaluate.classify(). ' + outcome.outcome);
      return outcome;
    }
    const actions = doc.actions || [];
    const restrictions = CaEvaluate.restrictionsOf(actions);
    const step = actions.filter(function (action) {
      return action.type === 'step-up';
    })[0] || null;
    const revoke = actions.some(function (action) {
      return action.type === 'revoke-session';
    });
    const hard = actions.length === 0 || actions.some(function (action) {
      return action.type === 'deny' || action.type === 'revoke-session';
    });
    if (doc.effect === 'permit') {
      if (step) {
        log.debug('Leaving CaEvaluate.classify(). A permit that steps up.');
        return CaEvaluate.hit('step-up', true, null, step.factor, step.acr,
                              restrictions);
      }
      log.debug('Leaving CaEvaluate.classify(). Permit.');
      return CaEvaluate.hit('permit', false, null, null, null, restrictions);
    }
    if (hard) {
      log.debug('Leaving CaEvaluate.classify(). Deny.');
      return CaEvaluate.hit(revoke ? 'revoke' : 'hard-deny', true,
                            'STS-CA-0003', null, null, null);
    }
    if (step) {
      log.debug('Leaving CaEvaluate.classify(). Step-up.');
      return CaEvaluate.hit('step-up', true, null, step.factor, step.acr,
                            restrictions);
    }
    log.debug('Leaving CaEvaluate.classify(). Restrictions.');
    return CaEvaluate.hit('restrict', false, null, null, null, restrictions);
  }

  private static unknown(doc: Json, atoms: Json[], facts: Json): Json {
    log.debug('Entering CaEvaluate.unknown().');
    if (doc.onIndeterminate === 'continue') {
      log.debug('Leaving CaEvaluate.unknown(). Skipped.');
      return CaEvaluate.miss();
    }
    if (doc.onIndeterminate === 'permit') {
      log.debug('Leaving CaEvaluate.unknown(). Not a deny.');
      return CaEvaluate.hit('permit', false, null, null, null, null);
    }
    const unavailable = facts.signalState === 'unavailable' &&
      atoms.some(function (atom) {
        return atom.type === 'signal.type' && atom.state === 'unknown';
      });
    const missing = atoms.some(function (atom) {
      return atom.state === 'unknown' && atom.missing !== false;
    });
    const code = unavailable ? 'STS-CA-0014' :
      (missing ? 'STS-CA-0007' : 'STS-CA-0011');
    log.debug('Leaving CaEvaluate.unknown(). Fail closed.');
    return CaEvaluate.hit('indeterminate-deny', true, code, null, null, null);
  }

  private static miss(): Json {
    log.debug('Entering CaEvaluate.miss().');
    log.debug('Leaving CaEvaluate.miss().');
    return {
      counted: false, outcome: 'miss', wouldDeny: false, code: null,
      factor: null, acr: null, restrictions: null,
      decision: 'not-applicable'
    };
  }

  private static hit(outcome: string, wouldDeny: boolean, code: string | null,
                     factor: string | null, acr: string | null,
                     restrictions: Json): Json {
    log.debug('Entering CaEvaluate.hit().');
    const decision = outcome === 'permit' || outcome === 'restrict' ?
      'permit' : 'deny';
    log.debug('Leaving CaEvaluate.hit(). ' + outcome);
    return {
      counted: true, outcome: outcome, wouldDeny: wouldDeny, code: code,
      factor: factor || null, acr: acr || null,
      restrictions: restrictions, decision: decision
    };
  }

  private static restrictionsOf(actions: Json[]): Json {
    log.debug('Entering CaEvaluate.restrictionsOf().');
    const out = CaEvaluate.emptyRestrictions();
    actions.forEach(function (action) {
      if (action.type === 'restrict-session' && action.maxAgeSeconds) {
        out.maxAgeSeconds = out.maxAgeSeconds === null ?
          action.maxAgeSeconds :
          Math.min(out.maxAgeSeconds, action.maxAgeSeconds);
      }
      if (action.type !== 'restrict-token') {
        return;
      }
      if (action.maxLifetimeSeconds) {
        out.maxLifetimeSeconds = out.maxLifetimeSeconds === null ?
          action.maxLifetimeSeconds :
          Math.min(out.maxLifetimeSeconds, action.maxLifetimeSeconds);
      }
      if (Array.isArray(action.scopes)) {
        out.scopes = out.scopes === null ? action.scopes.slice() :
          out.scopes.filter(function (scope: string) {
            return action.scopes.indexOf(scope) >= 0;
          });
      }
    });
    const empty = out.maxAgeSeconds === null &&
      out.maxLifetimeSeconds === null && out.scopes === null;
    log.debug('Leaving CaEvaluate.restrictionsOf().');
    return empty ? null : out;
  }

  private static emptyRestrictions(): Json {
    log.debug('Entering CaEvaluate.emptyRestrictions().');
    log.debug('Leaving CaEvaluate.emptyRestrictions().');
    return { maxLifetimeSeconds: null, scopes: null, maxAgeSeconds: null };
  }

  private static mergeRestrictions(into: Json, from: Json): void {
    log.debug('Entering CaEvaluate.mergeRestrictions().');
    if (!from) {
      log.debug('Leaving CaEvaluate.mergeRestrictions(). None.');
      return;
    }
    if (from.maxLifetimeSeconds) {
      into.maxLifetimeSeconds = into.maxLifetimeSeconds === null ?
        from.maxLifetimeSeconds :
        Math.min(into.maxLifetimeSeconds, from.maxLifetimeSeconds);
    }
    if (from.maxAgeSeconds) {
      into.maxAgeSeconds = into.maxAgeSeconds === null ? from.maxAgeSeconds :
        Math.min(into.maxAgeSeconds, from.maxAgeSeconds);
    }
    if (Array.isArray(from.scopes)) {
      into.scopes = into.scopes === null ? from.scopes.slice() :
        into.scopes.filter(function (scope: string) {
          return from.scopes.indexOf(scope) >= 0;
        });
    }
    log.debug('Leaving CaEvaluate.mergeRestrictions().');
  }

  private static combine(found: Json): Json {
    log.debug('Entering CaEvaluate.combine().');
    const base = {
      policies: found.rows,
      conditions: CaEvaluate.flat(found.rows),
      factor: null,
      acr: null,
      restrictions: null,
      reportOnly: found.reportWould === true,
      auditOnly: found.auditWould === true
    };
    if (found.hard) {
      const action = found.hard.outcome === 'revoke' ? 'revoke' : 'deny';
      log.debug('Leaving CaEvaluate.combine(). Deny.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: false, enforced: true, action: action,
        decision: 'deny',
        code: found.hard.code || 'STS-CA-0003',
        factor: null, acr: null, restrictions: null
      });
    }
    if (found.step) {
      const supported = found.canStepUp === true;
      log.debug('Leaving CaEvaluate.combine(). Step-up.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: false, enforced: true,
        action: supported ? 'step-up' : 'unsupported-step-up',
        decision: 'deny',
        code: supported ? 'STS-CA-0004' : 'STS-CA-0005',
        factor: found.step.factor || 'mfa',
        acr: found.step.acr || null,
        restrictions: null
      });
    }
    if (found.enforceMatched) {
      log.debug('Leaving CaEvaluate.combine(). Permit.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: true, enforced: true, action: 'permit',
        decision: 'permit', code: null, factor: null, acr: null,
        restrictions: CaEvaluate.present(found.restrictions)
      });
    }
    if (found.reportWould) {
      log.debug('Leaving CaEvaluate.combine(). Report only.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: true, enforced: false, action: 'report',
        decision: 'report', code: 'STS-CA-0006',
        factor: null, acr: null, restrictions: null
      });
    }
    if (found.auditWould) {
      log.debug('Leaving CaEvaluate.combine(). Audit only.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: true, enforced: false, action: 'report',
        decision: 'report', code: 'STS-CA-0016',
        factor: null, acr: null, restrictions: null
      });
    }
    log.debug('Leaving CaEvaluate.combine(). No match.');
    return CaEvaluate.finish(base, {
      matched: false, allowed: true, enforced: false,
      action: 'not-applicable', decision: 'not-applicable', code: null,
      factor: null, acr: null, restrictions: null
    });
  }

  private static present(restrictions: Json): Json {
    log.debug('Entering CaEvaluate.present().');
    if (!restrictions) {
      log.debug('Leaving CaEvaluate.present(). None.');
      return null;
    }
    const empty = restrictions.maxLifetimeSeconds === null &&
      restrictions.maxAgeSeconds === null && restrictions.scopes === null;
    log.debug('Leaving CaEvaluate.present().');
    return empty ? null : restrictions;
  }

  private static flat(rows: Json[]): Json[] {
    log.debug('Entering CaEvaluate.flat().');
    const out: Json[] = [];
    rows.forEach(function (row) {
      (row.conditions || []).forEach(function (cond: Json) {
        out.push({
          policy: row.id, type: cond.type, state: cond.state,
          label: cond.label
        });
      });
    });
    log.debug('Leaving CaEvaluate.flat(). ' + out.length);
    return out;
  }

  private static finish(base: Json, decision: Json): Json {
    log.debug('Entering CaEvaluate.finish().');
    const explanation = CaEvaluate.explain(base.policies, decision.action);
    log.debug('Leaving CaEvaluate.finish().');
    return {
      matched: decision.matched,
      allowed: decision.allowed,
      enforced: decision.enforced,
      reportOnly: base.reportOnly,
      auditOnly: base.auditOnly,
      action: decision.action,
      decision: decision.decision,
      code: decision.code,
      factor: decision.factor,
      acr: decision.acr,
      restrictions: decision.restrictions,
      policies: base.policies,
      conditions: base.conditions,
      explanation: explanation
    };
  }

  private static explain(rows: Json[], action: string): string {
    log.debug('Entering CaEvaluate.explain().');
    if (!rows.length) {
      log.debug('Leaving CaEvaluate.explain(). None.');
      return 'No conditional access policy matched.';
    }
    const text = rows.map(function (row) {
      const parts = (row.conditions || []).map(function (cond: Json) {
        return cond.label + ' is ' + cond.state;
      }).join('; ');
      return row.id + ' (' + row.mode + ', ' + row.decision + ')' +
        (parts ? ': ' + parts : '');
    }).join('. ');
    log.debug('Leaving CaEvaluate.explain().');
    return 'Conditional access ' + action + '. ' + text;
  }

  private static word(state: string): string {
    log.debug('Entering CaEvaluate.word().');
    if (state === 'true') {
      log.debug('Leaving CaEvaluate.word().');
      return 'TRUE';
    }
    if (state === 'false') {
      log.debug('Leaving CaEvaluate.word().');
      return 'FALSE';
    }
    if (state === 'na') {
      log.debug('Leaving CaEvaluate.word().');
      return 'NOT_APPLICABLE';
    }
    log.debug('Leaving CaEvaluate.word().');
    return 'UNKNOWN';
  }
}

export = CaEvaluate;
