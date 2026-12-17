// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_evaluate.ts
//
// ---------------------------------------------------------------------------
// THE PDP DECIDES (#1396).
//
// Enforcing documents are one deny-overrides PolicySet. The first Deny
// in priority order, then id, is the decision, and its obligation says
// whether that denial is a hard deny, a revoke or a step-up. A Permit
// carries the restrictions. deny-overrides keeps obligations only from
// children whose decision is the combined one, and it stops at the
// first Deny, so a step-up or a hard deny drops a later permit's
// restrictions. That is the same rule the fold used. The PEP still
// takes the minimum lifetime and the intersection of the scope lists:
// the combining algorithm does not.
//
// Report-only and audit-only are a second set. A would-deny there is
// compiled as a Permit with advice, so the set can record every one of
// them and cannot change `allowed`. Each document is also evaluated on
// its own, the same policy object the set holds, because the finding
// lists every matched policy and a set returns only the obligations of
// the decision.
//
// An atom's TRUE, FALSE or UNKNOWN is a separate one-policy question
// for the explanation. It does not override the set. `pdpAgrees` is
// null when any atom is UNKNOWN, including when a definite false made
// the document a miss: the field is the boolean cross-check, and an
// unknown atom means that check was not made. The code on a fail-closed
// unknown still comes from a rule in the document's policy.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import pdp = require('../xacml/xacml_pdp');
import P = require('./properties');
import CaCompile = require('./ca_compile');

const log = helpers.log;

type Json = any;

// THE COMPILED DOCUMENTS, BY REVISION (#1396 review). Compiling a document
// is a walk of every condition into XACML, and every issuance asked it of
// every document. A revision is the SHA-256 of the document
// (`CaStore.revisionOf()`) and covers the id, so an entry can never
// describe a different document, in any realm, and needs no expiry.
// Bounded at the insert: past the cap the oldest entry goes. A document with no revision (a simulation's,
// a test's) is compiled every time.
const compiled = new Map<string, Json>();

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
    const request = prepared.request;
    const now = prepared.facts.now;
    const rows: Json[] = [];
    const enforcing: Json[] = [];
    const reporting: Json[] = [];
    CaEvaluate.ordered(docs).forEach(function (doc) {
      if (doc.enabled === false) {
        return;
      }
      const held = CaEvaluate.compiledOf(doc);
      const answer = CaEvaluate.ask(held.policy, request, now);
      const atoms = (held.atoms || []).map(function (atom: Json) {
        return CaEvaluate.atomState(atom, request, now);
      });
      rows.push(CaEvaluate.row(doc, answer, atoms));
      if (doc.mode === 'report-only' || doc.mode === 'audit-only') {
        if (held.report) {
          reporting.push(held.report);
        }
        return;
      }
      enforcing.push(held.policy);
    });
    const enforced = enforcing.length ?
      CaEvaluate.ask(CaCompile.policySet('enforce', enforcing),
                     request, now) :
      CaEvaluate.none();
    const reported = reporting.length ?
      CaEvaluate.ask(CaCompile.policySet('report', reporting),
                     request, now) :
      CaEvaluate.none();
    const out = CaEvaluate.assemble(rows, enforced, reported);
    log.debug('Leaving CaEvaluate.assess(). ' + out.decision);
    return out;
  }

  /**
   * A document compiled, from the cache when its revision is held.
   *
   * @param doc - the normalized document
   * @returns `CaCompile.prepare()`'s answer
   */
  static compiledOf(doc: Json): Json {
    log.debug('Entering CaEvaluate.compiledOf().');
    const revision = doc && typeof doc.revision === 'string' ?
      doc.revision : '';
    if (!revision) {
      log.debug('Leaving CaEvaluate.compiledOf(). No revision.');
      return CaCompile.prepare(doc);
    }
    const held = compiled.get(revision);
    if (held) {
      log.debug('Leaving CaEvaluate.compiledOf(). Held.');
      return held;
    }
    const made = CaCompile.prepare(doc);
    if (compiled.size >= P.COMPILED_CAP) {
      const oldest = compiled.keys().next();
      if (!oldest.done) {
        compiled.delete(oldest.value);
      }
    }
    compiled.set(revision, made);
    log.debug('Leaving CaEvaluate.compiledOf(). Compiled.');
    return made;
  }

  /**
   * How many compiled documents this process holds. Tests read it.
   *
   * @returns the count
   */
  static compiledCount(): number {
    log.debug('Entering CaEvaluate.compiledCount().');
    log.debug('Leaving CaEvaluate.compiledCount().');
    return compiled.size;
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

  private static row(doc: Json, answer: Json, atoms: Json[]): Json {
    log.debug('Entering CaEvaluate.row().');
    const decision = answer && answer.decision;
    let named = 'not-applicable';
    let matched = false;
    if (decision === 'Permit') {
      named = 'permit';
      matched = true;
    } else if (decision === 'Deny' || decision === 'Indeterminate') {
      named = 'deny';
      matched = true;
    }
    log.debug('Leaving CaEvaluate.row(). ' + named);
    return {
      id: doc.id,
      name: doc.name,
      mode: doc.mode,
      effect: doc.effect,
      matched: matched,
      decision: named,
      pdpAgrees: CaEvaluate.agrees(answer, atoms),
      conditions: atoms.map(function (atom) {
        return {
          type: atom.type,
          state: atom.state,
          label: atom.label,
          synthetic: atom.synthetic === true
        };
      })
    };
  }

  private static agrees(answer: Json, atoms: Json[]): boolean | null {
    log.debug('Entering CaEvaluate.agrees().');
    const decision = answer && answer.decision;
    const known = decision === 'Permit' || decision === 'Deny' ||
      decision === 'NotApplicable';
    const unknown = (atoms || []).some(function (atom) {
      return atom.state === 'UNKNOWN';
    });
    if (!known || unknown) {
      // An unknown atom is not a boolean the two readings can share,
      // even when a false sibling made the document a miss. The code
      // is still the PDP's; this field is only the cross-check.
      log.debug('Leaving CaEvaluate.agrees(). Not checked.');
      return null;
    }
    const definite = (atoms || []).some(function (atom) {
      return atom.state === 'TRUE' || atom.state === 'FALSE';
    });
    if (!atoms.length || definite) {
      log.debug('Leaving CaEvaluate.agrees(). Yes.');
      return true;
    }
    // Every atom was not applicable. That is not a boolean.
    log.debug('Leaving CaEvaluate.agrees(). Not a boolean.');
    return null;
  }

  private static atomState(atom: Json, request: Json, now: Date): Json {
    log.debug('Entering CaEvaluate.atomState().');
    let state = 'FALSE';
    if (atom.omit) {
      state = 'NOT_APPLICABLE';
    } else {
      const answer = CaEvaluate.ask(atom.policy, request, now);
      if (answer.decision === 'Permit') {
        state = CaEvaluate.markedNa(answer) ? 'NOT_APPLICABLE' : 'TRUE';
      } else if (answer.decision === 'Deny' ||
                 answer.decision === 'Indeterminate') {
        state = 'UNKNOWN';
      }
    }
    log.debug('Leaving CaEvaluate.atomState(). ' + state);
    return {
      type: atom.type, state: state, label: atom.label,
      synthetic: atom.synthetic === true
    };
  }

  private static markedNa(answer: Json): boolean {
    log.debug('Entering CaEvaluate.markedNa().');
    const found = (answer.advice || []).some(function (item: Json) {
      return (item.assignments || []).some(function (one: Json) {
        return one.attributeId === P.ATTR_OUTCOME && one.lexical === 'na';
      });
    });
    log.debug('Leaving CaEvaluate.markedNa().');
    return found;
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

  private static none(): Json {
    log.debug('Entering CaEvaluate.none().');
    log.debug('Leaving CaEvaluate.none().');
    return {
      decision: 'NotApplicable', status: {}, obligations: [], advice: []
    };
  }

  private static assemble(rows: Json[], enforced: Json,
                          reported: Json): Json {
    log.debug('Entering CaEvaluate.assemble().');
    const flags = CaEvaluate.flags(reported);
    const base = {
      policies: rows,
      conditions: CaEvaluate.flat(rows),
      factor: null,
      acr: null,
      restrictions: null,
      reportOnly: flags.report,
      auditOnly: flags.audit
    };
    if (enforced.decision === 'Indeterminate') {
      rows.forEach(function (row) {
        if (row.mode !== 'report-only' && row.mode !== 'audit-only') {
          row.pdpAgrees = null;
        }
      });
      const missing = enforced.status &&
        enforced.status.code === P.MISSING_ATTRIBUTE;
      log.debug('Leaving CaEvaluate.assemble(). Indeterminate.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: false, enforced: true, action: 'deny',
        decision: 'deny',
        code: missing ? 'STS-CA-0007' : 'STS-CA-0011',
        factor: null, acr: null, restrictions: null
      });
    }
    if (enforced.decision === 'Deny') {
      const verdict = CaEvaluate.verdict(enforced.obligations);
      const step = verdict.action === 'step-up' ||
        verdict.action === 'unsupported-step-up';
      log.debug('Leaving CaEvaluate.assemble(). Deny.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: false, enforced: true,
        action: verdict.action, decision: 'deny', code: verdict.code,
        factor: step ? (verdict.factor || 'mfa') : null,
        acr: step ? (verdict.acr || null) : null,
        restrictions: null
      });
    }
    if (enforced.decision === 'Permit') {
      log.debug('Leaving CaEvaluate.assemble(). Permit.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: true, enforced: true, action: 'permit',
        decision: 'permit', code: null, factor: null, acr: null,
        restrictions: CaEvaluate.restrictionsFrom(enforced.obligations)
      });
    }
    if (flags.report) {
      log.debug('Leaving CaEvaluate.assemble(). Report only.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: true, enforced: false, action: 'report',
        decision: 'report', code: 'STS-CA-0006',
        factor: null, acr: null, restrictions: null
      });
    }
    if (flags.audit) {
      log.debug('Leaving CaEvaluate.assemble(). Audit only.');
      return CaEvaluate.finish(base, {
        matched: true, allowed: true, enforced: false, action: 'report',
        decision: 'report', code: 'STS-CA-0016',
        factor: null, acr: null, restrictions: null
      });
    }
    log.debug('Leaving CaEvaluate.assemble(). No match.');
    return CaEvaluate.finish(base, {
      matched: false, allowed: true, enforced: false,
      action: 'not-applicable', decision: 'not-applicable', code: null,
      factor: null, acr: null, restrictions: null
    });
  }

  private static flags(reported: Json): Json {
    log.debug('Entering CaEvaluate.flags().');
    let report = false;
    let audit = false;
    (reported.advice || []).forEach(function (item: Json) {
      const mode = CaEvaluate.text(item, P.ATTR_MODE);
      if (mode === 'report-only') {
        report = true;
      }
      if (mode === 'audit-only') {
        audit = true;
      }
    });
    log.debug('Leaving CaEvaluate.flags().');
    return { report: report, audit: audit };
  }

  private static verdict(obligations: Json[]): Json {
    log.debug('Entering CaEvaluate.verdict().');
    let action: string | null = null;
    let code: string | null = null;
    let factor: string | null = null;
    let acr: string | null = null;
    (obligations || []).forEach(function (item) {
      if (action) {
        return;
      }
      const named = CaEvaluate.text(item, P.ATTR_OUTCOME);
      if (!named) {
        return;
      }
      action = named;
      code = CaEvaluate.text(item, P.ATTR_CODE);
      factor = CaEvaluate.text(item, P.ATTR_FACTOR);
      acr = CaEvaluate.text(item, P.ATTR_OUTCOME_ACR);
    });
    if (!action) {
      action = 'deny';
    }
    if (!code && action !== 'permit') {
      if (action === 'step-up') {
        code = 'STS-CA-0004';
      } else if (action === 'unsupported-step-up') {
        code = 'STS-CA-0005';
      } else {
        code = 'STS-CA-0003';
      }
    }
    log.debug('Leaving CaEvaluate.verdict(). ' + action);
    return { action: action, code: code, factor: factor, acr: acr };
  }

  private static restrictionsFrom(obligations: Json[]): Json {
    log.debug('Entering CaEvaluate.restrictionsFrom().');
    const into = {
      maxLifetimeSeconds: null as number | null,
      scopes: null as string[] | null,
      maxAgeSeconds: null as number | null
    };
    (obligations || []).forEach(function (item) {
      const life = CaEvaluate.number(item, P.ATTR_MAX_LIFE);
      if (life) {
        into.maxLifetimeSeconds = into.maxLifetimeSeconds === null ?
          life : Math.min(into.maxLifetimeSeconds, life);
      }
      const age = CaEvaluate.number(item, P.ATTR_MAX_AGE);
      if (age) {
        into.maxAgeSeconds = into.maxAgeSeconds === null ? age :
          Math.min(into.maxAgeSeconds, age);
      }
      if (CaEvaluate.flag(item, P.ATTR_SCOPES_PRESENT)) {
        const scopes = CaEvaluate.texts(item, P.ATTR_SCOPES);
        into.scopes = into.scopes === null ? scopes :
          into.scopes.filter(function (scope: string) {
            return scopes.indexOf(scope) >= 0;
          });
      }
    });
    const empty = into.maxLifetimeSeconds === null &&
      into.maxAgeSeconds === null && into.scopes === null;
    log.debug('Leaving CaEvaluate.restrictionsFrom().');
    return empty ? null : into;
  }

  private static text(item: Json, id: string): string | null {
    log.debug('Entering CaEvaluate.text().');
    const found = ((item && item.assignments) || []).filter(
      function (one: Json) {
        return one.attributeId === id && one.lexical != null &&
          one.lexical !== '';
      })[0];
    log.debug('Leaving CaEvaluate.text().');
    return found ? String(found.lexical) : null;
  }

  private static texts(item: Json, id: string): string[] {
    log.debug('Entering CaEvaluate.texts().');
    const out: string[] = [];
    ((item && item.assignments) || []).forEach(function (one: Json) {
      if (one.attributeId === id && one.lexical) {
        out.push(String(one.lexical));
      }
    });
    log.debug('Leaving CaEvaluate.texts(). ' + out.length);
    return out;
  }

  private static number(item: Json, id: string): number | null {
    log.debug('Entering CaEvaluate.number().');
    const lexical = CaEvaluate.text(item, id);
    const value = lexical == null ? NaN : Number(lexical);
    log.debug('Leaving CaEvaluate.number().');
    return isFinite(value) && value > 0 ? value : null;
  }

  private static flag(item: Json, id: string): boolean {
    log.debug('Entering CaEvaluate.flag().');
    const lexical = CaEvaluate.text(item, id);
    log.debug('Leaving CaEvaluate.flag().');
    return lexical === 'true';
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
}

export = CaEvaluate;
