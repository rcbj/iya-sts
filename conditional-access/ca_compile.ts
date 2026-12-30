// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_compile.ts
//
// ---------------------------------------------------------------------------
// ONE ADMINISTRATOR DOCUMENT, AS ONE XACML POLICY (#1396).
//
// The PDP's `and` and `or` throw on the first Indeterminate instead of
// returning the boolean the specification describes (and is False when
// any argument is False; or is True when any argument is True). A
// missing signal beside a false comparison would therefore come out
// Indeterminate, and a deny-overrides reading of that would refuse a
// request the boolean says is a miss. The functions are shared with
// every other policy this process evaluates, so they are not changed.
//
// Each signal is instead an always-present availability attribute.
// The comparison is evaluated only when that attribute says the value
// is there, and `and` stops before a missing value is read. A definite
// false is then a boolean, and the unknown is a later rule. The match
// rule is first, so a false wins over an unknown without depending on
// which argument `and` happens to see first.
//
// `one-and-only` throws on an empty bag even when MustBePresent is
// false, so it is used only on a scalar the context has put exactly
// one value in. A bag is `any-of-any` or `bag-size`, with
// MustBePresent false: an empty bag is a miss, not a missing attribute.
//
// A policy date is compared to the PDP's `current-date`. That value
// carries a timezone (`YYYY-MM-DDZ`). A date without one is
// incomparable — `compareTemporal` returns null, which is
// Indeterminate — so the document's `YYYY-MM-DD` is compiled with `Z`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import datatypes = require('../xacml/xacml_datatypes');
import P = require('./properties');
import CaTime = require('./ca_time');
import CaNetwork = require('./ca_network');

const log = helpers.log;

type Json = any;

const COMPARE: { [key: string]: string } = {
  gt: 'greater-than',
  gte: 'greater-than-or-equal',
  lt: 'less-than',
  lte: 'less-than-or-equal',
  eq: 'equal'
};

const SHORT: { [key: string]: string } = {};
SHORT[P.TYPE_STRING] = 'string';
SHORT[P.TYPE_BOOLEAN] = 'boolean';
SHORT[P.TYPE_INTEGER] = 'integer';
SHORT[P.TYPE_DOUBLE] = 'double';

/**
 * Where one condition type sits in the request, and the policy a
 * document becomes.
 */
class CaCompile {
  /**
   * Category, attribute id, datatype and whether the attribute is a bag.
   *
   * @param type - the condition type
   * @returns the placement, or null for a window (three attributes)
   */
  static placement(type: string): Json {
    log.debug('Entering CaCompile.placement().');
    const row = CaCompile.table()[type] || null;
    log.debug('Leaving CaCompile.placement().');
    return row;
  }

  /**
   * One document as the policy the PDP decides, plus the atoms whose
   * states the explanation reports.
   *
   * The report policy is null for an enforcing document and for a
   * report-only document that cannot deny. A would-deny there is a
   * Permit carrying advice, because a Deny in that set would be
   * enforced.
   *
   * @param doc - the normalized document
   * @returns `{ policy, report, atoms }`
   */
  static prepare(doc: Json): Json {
    log.debug('Entering CaCompile.prepare().');
    const body = doc || {};
    const asks = CaCompile.asks(body);
    const made = function (cond: Json) {
      log.debug('Entering made().');
      log.debug('Leaving made().');
      return CaCompile.atom(cond, asks);
    };
    const conditions = (body.conditions || []).map(made);
    const assignments = CaCompile.side(body.assignments, false).map(made);
    const exclusions = CaCompile.side(body.exclusions, true).map(made);
    const logic = CaCompile.documentLogic(
      body, conditions, assignments, exclusions);
    const dates = CaCompile.dates(body);
    const match = CaCompile.and([dates, logic.match]);
    const unknown = CaCompile.and([dates, logic.unknown]);
    const described = conditions.concat(assignments).concat(exclusions);
    const atoms = described.map(function (atom: Json, index: number) {
      return {
        type: atom.type,
        label: atom.label,
        synthetic: atom.synthetic === true,
        omit: atom.omit === true,
        policy: CaCompile.statePolicy(body.id, index, atom)
      };
    });
    const policy = CaCompile.policyRules(body.id, CaCompile.rulesFor(
      body, match, unknown, logic));
    const report = CaCompile.reportFor(body, match, unknown);
    log.debug('Leaving CaCompile.prepare().');
    return { policy: policy, report: report, atoms: atoms };
  }

  /**
   * The documents of one decision, combined deny-overrides.
   *
   * Children are the policies `prepare` already built, in priority
   * order then id. deny-overrides returns on the first Deny, so that
   * order is which denial wins. An empty list is not a set: the caller
   * treats it as NotApplicable and does not ask the PDP.
   *
   * @param id - `enforce` or `report`
   * @param children - the policies
   * @returns the policy set
   */
  static policySet(id: string, children: Json[]): Json {
    log.debug('Entering CaCompile.policySet().');
    log.debug('Leaving CaCompile.policySet().');
    return {
      kind: 'PolicySet',
      id: 'ca-set-' + id,
      version: '1.0',
      description: 'conditional access',
      combiningAlgId: P.DENY_OVERRIDES,
      target: null,
      children: children || [],
      obligations: [],
      advice: []
    };
  }

  /**
   * A boolean constant.
   *
   * @param held - the value
   * @returns `boolean-equal` of that constant and true
   */
  static constant(held: boolean): Json {
    log.debug('Entering CaCompile.constant().');
    log.debug('Leaving CaCompile.constant().');
    return CaCompile.apply(P.FUNCTION_1 + 'boolean-equal', [
      CaCompile.value(P.TYPE_BOOLEAN, held ? 'true' : 'false'),
      CaCompile.value(P.TYPE_BOOLEAN, 'true')
    ]);
  }

  /**
   * Joins expressions with `and`. One expression is returned as itself;
   * `and` of a single argument is not a function this PDP is asked for.
   *
   * @param parts - the expressions
   * @returns the join, or a constant true when there is nothing to join
   */
  static and(parts: Json[]): Json {
    log.debug('Entering CaCompile.and().');
    log.debug('Leaving CaCompile.and().');
    return CaCompile.join(P.FUNCTION_1 + 'and', parts, true);
  }

  /**
   * Joins expressions with `or`.
   *
   * @param parts - the expressions
   * @returns the join, or a constant false when there is nothing to join
   */
  static or(parts: Json[]): Json {
    log.debug('Entering CaCompile.or().');
    log.debug('Leaving CaCompile.or().');
    return CaCompile.join(P.FUNCTION_1 + 'or', parts, false);
  }

  /**
   * Whether a document refuses or asks for something where it matches: a
   * factor, a shorter token or session, fewer scopes. Only a document whose
   * effect is `permit` and that carries none of those does neither.
   *
   * @param doc - the normalized document
   * @returns false for a plain permit
   */
  static asks(doc: Json): boolean {
    log.debug('Entering CaCompile.asks().');
    const out = doc.effect !== 'permit' ||
      (doc.actions || []).some(function (action: Json) {
        return ['step-up', 'restrict-token', 'restrict-session']
          .indexOf(action.type) >= 0;
      });
    log.debug('Leaving CaCompile.asks(). ' + out);
    return out;
  }

  // THE NAMES A CONDITION ON THE APPLICATION IS COMPARED TO (#3426). A
  // client_id that another application has as its identifier counts only
  // towards refusing: it is among the names that make a refusing document
  // match, and those that keep a permit from matching, and never the reverse.
  // Negation turns that round.
  private static nameAttribute(cond: Json, asks: boolean): string {
    log.debug('Entering CaCompile.nameAttribute().');
    const all = asks !== (cond.negate === true);
    log.debug('Leaving CaCompile.nameAttribute(). ' + (all ? 'All.' : 'Own.'));
    return all ? P.ATTR_APPLICATION : P.ATTR_APPLICATION_OWN;
  }

  private static atom(cond: Json, asks: boolean): Json {
    log.debug('Entering CaCompile.atom().');
    const zone = cond.window && cond.window.zone;
    if (cond.type === 'time.window' && !CaTime.zoneOk(zone)) {
      // An invalid zone is unknown even when onMissing says match. A
      // broken clock must not become a pass, and it counts as missing
      // so the code is STS-CA-0007 rather than a bad literal.
      log.debug('Leaving CaCompile.atom(). An invalid zone.');
      return CaCompile.descriptor(cond, CaCompile.fixed(
        false, true, true, false));
    }
    if (cond.type !== 'time.window' &&
        (!CaCompile.placement(cond.type) || !CaCompile.literalOk(cond))) {
      // A value the datatype will not parse is unknown, and it is not
      // missing: the signal was there, the literal was not a value.
      // That is STS-CA-0011. The comparison is never built, because
      // evaluating it would throw and the rule would be Indeterminate.
      log.debug('Leaving CaCompile.atom(). A bad literal.');
      return CaCompile.descriptor(cond, CaCompile.fixed(
        false, true, false, false));
    }
    const id = CaCompile.availId(cond);
    const isNa = CaCompile.stringEq(id, 'na');
    const isMissing = CaCompile.stringEq(id, 'missing');
    const valueKnown = CaCompile.or([
      CaCompile.stringEq(id, 'present'),
      CaCompile.stringEq(id, 'empty')
    ]);
    // The comparison is second, so a missing value is not read.
    // `and` stops at the first false.
    const compared = CaCompile.and([
      valueKnown, CaCompile.expression(cond, 'present', asks)
    ]);
    const miss = cond.onMissing || 'unknown';
    const flip = cond.negate === true;
    let dropped = isNa;
    let held = compared;
    let unknown = CaCompile.constant(false);
    let missing = CaCompile.constant(false);
    if (miss === 'match' || miss === 'permit') {
      const pre = CaCompile.or([isMissing, compared]);
      held = flip ? CaCompile.neg(pre) : pre;
    } else if (miss === 'no-match') {
      const pre = CaCompile.and([CaCompile.neg(isMissing), compared]);
      held = flip ? CaCompile.neg(pre) : pre;
    } else if (miss === 'not-applicable') {
      dropped = CaCompile.or([isNa, isMissing]);
      held = flip ? CaCompile.and([
        valueKnown, CaCompile.neg(CaCompile.expression(cond, 'present', asks))
      ]) : compared;
    } else {
      // onMissing unknown. Negate flips a value that was read. It does
      // not flip the absence: a missing signal stays unknown, or a
      // negated absence would be a match.
      held = flip ? CaCompile.and([
        valueKnown, CaCompile.neg(CaCompile.expression(cond, 'present', asks))
      ]) : compared;
      unknown = CaCompile.and([CaCompile.neg(isNa), isMissing]);
      missing = unknown;
    }
    const signal = cond.type === 'signal.type' ? unknown :
      CaCompile.constant(false);
    log.debug('Leaving CaCompile.atom().');
    return CaCompile.descriptor(cond, {
      dropped: dropped, held: held, unknown: unknown,
      missing: missing, signal: signal
    });
  }

  private static descriptor(cond: Json, fields: Json): Json {
    log.debug('Entering CaCompile.descriptor().');
    log.debug('Leaving CaCompile.descriptor().');
    return {
      type: cond.type,
      label: CaCompile.label(cond),
      synthetic: cond.synthetic === true,
      omit: false,
      dropped: fields.dropped,
      held: fields.held,
      unknown: fields.unknown,
      missing: fields.missing,
      signal: fields.signal
    };
  }

  private static fixed(held: boolean, unknown: boolean, missing: boolean,
                       signal: boolean): Json {
    log.debug('Entering CaCompile.fixed().');
    log.debug('Leaving CaCompile.fixed().');
    return {
      dropped: CaCompile.constant(false),
      held: CaCompile.constant(held),
      unknown: CaCompile.constant(unknown),
      missing: CaCompile.constant(missing),
      signal: CaCompile.constant(signal)
    };
  }

  private static availId(cond: Json): string {
    log.debug('Entering CaCompile.availId().');
    if (cond.type === 'time.window') {
      const zone = cond.window && cond.window.zone;
      log.debug('Leaving CaCompile.availId(). A window.');
      return P.ATTR_TIME_AVAILABLE + CaTime.zoneKey(zone);
    }
    log.debug('Leaving CaCompile.availId().');
    return P.ATTR_AVAILABILITY + cond.type;
  }

  private static literalOk(cond: Json): boolean {
    log.debug('Entering CaCompile.literalOk().');
    if (cond.type === 'time.window') {
      log.debug('Leaving CaCompile.literalOk(). A window.');
      return true;
    }
    if (cond.type === 'network.cidr') {
      // A prefix that does not parse is dropped from the name list.
      // The comparison is then false, not an indeterminate literal.
      log.debug('Leaving CaCompile.literalOk(). A network.');
      return true;
    }
    if (cond.type === 'risk.indicator.critical' &&
        (!cond.values || !cond.values.length)) {
      log.debug('Leaving CaCompile.literalOk(). Any critical indicator.');
      return true;
    }
    const place = CaCompile.placement(cond.type);
    if (!place || place.dataType === P.TYPE_STRING) {
      log.debug('Leaving CaCompile.literalOk(). Text.');
      return !!place;
    }
    const values = cond.op === 'in' ? (cond.values || []) :
      [(cond.values || [])[0]];
    try {
      values.forEach(function (one: unknown) {
        datatypes.parseValue(place.dataType,
                             one == null ? '' : String(one));
      });
    } catch (e) {
      // The literal is not a value of the datatype. The atom is
      // unknown rather than a comparison the PDP would throw on.
      log.debug('Caught in CaCompile.literalOk(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaCompile.literalOk(). Not a value.');
      return false;
    }
    log.debug('Leaving CaCompile.literalOk().');
    return true;
  }

  private static side(block: Json, negate: boolean): Json[] {
    log.debug('Entering CaCompile.side().');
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
    log.debug('Leaving CaCompile.side(). ' + out.length);
    return out;
  }

  private static documentLogic(doc: Json, conditions: Json[],
                               assignments: Json[],
                               exclusions: Json[]): Json {
    log.debug('Entering CaCompile.documentLogic().');
    // No conditions is a vacuous true, whichever combine was named.
    // An empty OR is false only once a condition existed and was
    // dropped; that case is allDropped below, not an empty list.
    const cond = conditions.length ?
      CaCompile.group(conditions, doc.combine === 'any' ? 'any' : 'all') :
      {
        match: CaCompile.constant(true),
        unknown: CaCompile.constant(false)
      };
    const assign = CaCompile.group(assignments, 'all');
    const excl = CaCompile.group(exclusions, 'all');
    const allDropped = conditions.length ?
      CaCompile.and(conditions.map(function (atom: Json) {
        return atom.dropped;
      })) : CaCompile.constant(false);
    const noSides = assignments.length === 0 && exclusions.length === 0;
    // Every condition dropped and nothing else to conjoin is not a
    // match. A dropped atom is the identity of its combine, and an
    // AND of identities would otherwise be vacuously true.
    const match = noSides ?
      CaCompile.and([CaCompile.neg(allDropped), cond.match]) :
      CaCompile.and([
        CaCompile.or([allDropped, cond.match]),
        assign.match, excl.match
      ]);
    const condUnknown = CaCompile.and([
      CaCompile.neg(allDropped), cond.unknown
    ]);
    const unknown = CaCompile.and([
      CaCompile.or([allDropped, cond.match, cond.unknown]),
      CaCompile.or([assign.match, assign.unknown]),
      CaCompile.or([excl.match, excl.unknown]),
      CaCompile.or([condUnknown, assign.unknown, excl.unknown])
    ]);
    const all = conditions.concat(assignments).concat(exclusions);
    const signals = all.filter(function (atom: Json) {
      return atom.type === 'signal.type';
    });
    const signal = signals.length ?
      CaCompile.or(signals.map(function (atom: Json) {
        return atom.unknown;
      })) : CaCompile.constant(false);
    const missing = all.length ?
      CaCompile.or(all.map(function (atom: Json) {
        return CaCompile.and([atom.unknown, atom.missing]);
      })) : CaCompile.constant(false);
    log.debug('Leaving CaCompile.documentLogic().');
    return {
      match: match, unknown: unknown, signal: signal, missing: missing
    };
  }

  private static group(atoms: Json[], combine: string): Json {
    log.debug('Entering CaCompile.group().');
    if (!atoms.length) {
      log.debug('Leaving CaCompile.group(). Empty.');
      return {
        match: CaCompile.constant(combine !== 'any'),
        unknown: CaCompile.constant(false)
      };
    }
    if (combine === 'any') {
      const match = CaCompile.or(atoms.map(function (atom: Json) {
        return CaCompile.and([CaCompile.neg(atom.dropped), atom.held]);
      }));
      // A true is the match rule, which is first. This is true only
      // when nothing held and some atom is unknown.
      const unknown = CaCompile.and([
        CaCompile.neg(match),
        CaCompile.or(atoms.map(function (atom: Json) {
          return atom.unknown;
        }))
      ]);
      log.debug('Leaving CaCompile.group(). Any.');
      return { match: match, unknown: unknown };
    }
    const match = CaCompile.and(atoms.map(function (atom: Json) {
      return CaCompile.or([atom.dropped, atom.held]);
    }));
    // False wins: a definite false is neither dropped, held nor
    // unknown, so the group is not unknown.
    const settled = CaCompile.and(atoms.map(function (atom: Json) {
      return CaCompile.or([atom.dropped, atom.held, atom.unknown]);
    }));
    const unknown = CaCompile.and([
      settled,
      CaCompile.or(atoms.map(function (atom: Json) {
        return atom.unknown;
      }))
    ]);
    log.debug('Leaving CaCompile.group(). All.');
    return { match: match, unknown: unknown };
  }

  private static dates(doc: Json): Json {
    log.debug('Entering CaCompile.dates().');
    const parts: Json[] = [];
    if (doc.notBefore) {
      parts.push(CaCompile.dateOrder(
        'greater-than-or-equal', doc.notBefore));
    }
    if (doc.notAfter) {
      parts.push(CaCompile.dateOrder('less-than-or-equal', doc.notAfter));
    }
    if (!parts.length) {
      log.debug('Leaving CaCompile.dates(). None.');
      return CaCompile.constant(true);
    }
    log.debug('Leaving CaCompile.dates().');
    return CaCompile.and(parts);
  }

  private static dateOrder(op: string, day: string): Json {
    log.debug('Entering CaCompile.dateOrder().');
    const text = String(day);
    const lexical = text.charAt(text.length - 1) === 'Z' ? text : text + 'Z';
    log.debug('Leaving CaCompile.dateOrder().');
    return CaCompile.apply(P.FUNCTION_1 + 'date-' + op, [
      CaCompile.apply(P.FUNCTION_1 + 'date-one-and-only', [
        CaCompile.designator(P.ENVIRONMENT_CATEGORY, P.CURRENT_DATE,
                             P.TYPE_DATE, true)
      ]),
      CaCompile.value(P.TYPE_DATE, lexical)
    ]);
  }

  private static rulesFor(doc: Json, match: Json, unknown: Json,
                          logic: Json): Json[] {
    log.debug('Entering CaCompile.rulesFor().');
    const actions = doc.actions || [];
    const step = CaCompile.stepOf(actions);
    const hard = CaCompile.hard(actions);
    const rules: Json[] = [];
    if (doc.effect === 'permit' && step) {
      CaCompile.stepRules(match, step).forEach(function (rule: Json) {
        rules.push(rule);
      });
    } else if (doc.effect !== 'permit' && hard) {
      rules.push(CaCompile.denyRule(match, actions));
    } else if (step) {
      CaCompile.stepRules(match, step).forEach(function (rule: Json) {
        rules.push(rule);
      });
    } else {
      rules.push(CaCompile.permitRule(match, actions));
    }
    CaCompile.unknownRules(doc, unknown, logic).forEach(
      function (rule: Json) {
        rules.push(rule);
      });
    log.debug('Leaving CaCompile.rulesFor(). ' + rules.length);
    return rules;
  }

  private static reportFor(doc: Json, match: Json, unknown: Json): Json {
    log.debug('Entering CaCompile.reportFor().');
    if (doc.mode !== 'report-only' && doc.mode !== 'audit-only') {
      log.debug('Leaving CaCompile.reportFor(). Enforcing.');
      return null;
    }
    const actions = doc.actions || [];
    const step = CaCompile.stepOf(actions);
    const hard = CaCompile.hard(actions);
    const wouldMatch = doc.effect === 'permit' ? !!step : (hard || !!step);
    const wouldUnknown = doc.onIndeterminate !== 'continue' &&
      doc.onIndeterminate !== 'permit';
    if (!wouldMatch && !wouldUnknown) {
      log.debug('Leaving CaCompile.reportFor(). Nothing to record.');
      return null;
    }
    const advice = [CaCompile.duty(P.ADVICE, 'Permit', [
      CaCompile.assignment(P.ATTR_MODE, P.TYPE_STRING, doc.mode)
    ])];
    const rules: Json[] = [];
    if (wouldMatch) {
      rules.push(CaCompile.rule('would-deny', 'Permit', match, [], advice));
    }
    if (wouldUnknown) {
      rules.push(CaCompile.rule(
        'would-unknown', 'Permit', unknown, [], advice));
    }
    log.debug('Leaving CaCompile.reportFor().');
    return CaCompile.policyRules(doc.id + '-report', rules);
  }

  private static stepOf(actions: Json[]): Json {
    log.debug('Entering CaCompile.stepOf().');
    const found = (actions || []).filter(function (action: Json) {
      return action.type === 'step-up';
    })[0] || null;
    log.debug('Leaving CaCompile.stepOf().');
    return found;
  }

  private static hard(actions: Json[]): boolean {
    log.debug('Entering CaCompile.hard().');
    const list = actions || [];
    if (!list.length) {
      log.debug('Leaving CaCompile.hard(). An empty action list.');
      return true;
    }
    const found = list.some(function (action: Json) {
      return action.type === 'deny' || action.type === 'revoke-session';
    });
    log.debug('Leaving CaCompile.hard().');
    return found;
  }

  private static stepRules(match: Json, step: Json): Json[] {
    log.debug('Entering CaCompile.stepRules().');
    const can = CaCompile.boolEq(P.ATTR_CAN_STEP_UP, 'true');
    const factor = step.factor || 'mfa';
    const acr = step.acr || '';
    log.debug('Leaving CaCompile.stepRules().');
    return [
      CaCompile.rule('step-up', 'Deny', CaCompile.and([match, can]), [
        CaCompile.stepDuty('Deny', 'step-up', 'STS-CA-0004', factor, acr)
      ], []),
      CaCompile.rule('step-up-unsupported', 'Deny',
        CaCompile.and([match, CaCompile.neg(can)]), [
          CaCompile.stepDuty('Deny', 'unsupported-step-up', 'STS-CA-0005',
                             factor, acr)
        ], [])
    ];
  }

  private static denyRule(match: Json, actions: Json[]): Json {
    log.debug('Entering CaCompile.denyRule().');
    const revoke = (actions || []).some(function (action: Json) {
      return action.type === 'revoke-session';
    });
    log.debug('Leaving CaCompile.denyRule().');
    return CaCompile.rule('match', 'Deny', match, [
      CaCompile.duty(P.OBLIGATION, 'Deny', [
        CaCompile.assignment(P.ATTR_OUTCOME, P.TYPE_STRING,
                             revoke ? 'revoke' : 'deny'),
        CaCompile.assignment(P.ATTR_CODE, P.TYPE_STRING, 'STS-CA-0003')
      ])
    ], []);
  }

  private static permitRule(match: Json, actions: Json[]): Json {
    log.debug('Entering CaCompile.permitRule().');
    const caps = CaCompile.restrictions(actions);
    const assignments = [
      CaCompile.assignment(P.ATTR_OUTCOME, P.TYPE_STRING, 'permit')
    ];
    if (caps.maxLifetimeSeconds) {
      assignments.push(CaCompile.assignment(
        P.ATTR_MAX_LIFE, P.TYPE_INTEGER, String(caps.maxLifetimeSeconds)));
    }
    if (caps.maxAgeSeconds) {
      assignments.push(CaCompile.assignment(
        P.ATTR_MAX_AGE, P.TYPE_INTEGER, String(caps.maxAgeSeconds)));
    }
    if (Array.isArray(caps.scopes)) {
      assignments.push(CaCompile.assignment(
        P.ATTR_SCOPES_PRESENT, P.TYPE_BOOLEAN, 'true'));
      if (caps.scopes.length) {
        assignments.push({
          attributeId: P.ATTR_SCOPES, category: null, issuer: null,
          expression: CaCompile.bag(P.TYPE_STRING, caps.scopes)
        });
      }
    }
    log.debug('Leaving CaCompile.permitRule().');
    return CaCompile.rule('match', 'Permit', match, [
      CaCompile.duty(P.OBLIGATION, 'Permit', assignments)
    ], []);
  }

  private static unknownRules(doc: Json, unknown: Json, logic: Json):
      Json[] {
    log.debug('Entering CaCompile.unknownRules().');
    if (doc.onIndeterminate === 'continue') {
      log.debug('Leaving CaCompile.unknownRules(). Continue.');
      return [];
    }
    if (doc.onIndeterminate === 'permit') {
      log.debug('Leaving CaCompile.unknownRules(). Permit.');
      return [CaCompile.rule('unknown-permit', 'Permit', unknown, [
        CaCompile.duty(P.OBLIGATION, 'Permit', [
          CaCompile.assignment(P.ATTR_OUTCOME, P.TYPE_STRING, 'permit')
        ])
      ], [])];
    }
    // 0014 before 0007 before 0011. A signal the store could not
    // supply is the store, even when the same atom is also missing.
    // A bad literal is unknown and not missing, so it falls through
    // to 0011. first-applicable stops at the first of these.
    log.debug('Leaving CaCompile.unknownRules(). Fail closed.');
    return [
      CaCompile.rule('unknown-0014', 'Deny', CaCompile.and([
        unknown, logic.signal,
        CaCompile.stringEq(P.ATTR_SIGNAL_STORE, 'unavailable')
      ]), [CaCompile.codeDuty('STS-CA-0014')], []),
      CaCompile.rule('unknown-0007', 'Deny',
        CaCompile.and([unknown, logic.missing]),
        [CaCompile.codeDuty('STS-CA-0007')], []),
      CaCompile.rule('unknown-0011', 'Deny', unknown,
        [CaCompile.codeDuty('STS-CA-0011')], [])
    ];
  }

  private static restrictions(actions: Json[]): Json {
    log.debug('Entering CaCompile.restrictions().');
    const out = {
      maxLifetimeSeconds: null as number | null,
      scopes: null as string[] | null,
      maxAgeSeconds: null as number | null
    };
    (actions || []).forEach(function (action: Json) {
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
    log.debug('Leaving CaCompile.restrictions().');
    return out;
  }

  private static statePolicy(id: string, index: number, atom: Json): Json {
    log.debug('Entering CaCompile.statePolicy().');
    // Unknown before held, so a value that is both is reported
    // unknown. Dropped is its own Permit: NotApplicable is already
    // the answer for a definite false, and the two have to be told
    // apart for the explanation.
    log.debug('Leaving CaCompile.statePolicy().');
    return CaCompile.policyRules(id + '-atom-' + index, [
      CaCompile.rule('unknown', 'Deny', atom.unknown, [], []),
      CaCompile.rule('held', 'Permit', CaCompile.and([
        CaCompile.neg(atom.dropped), atom.held
      ]), [], []),
      CaCompile.rule('dropped', 'Permit', atom.dropped, [], [
        CaCompile.duty(P.ADVICE, 'Permit', [
          CaCompile.assignment(P.ATTR_OUTCOME, P.TYPE_STRING, 'na')
        ])
      ])
    ]);
  }

  private static stepDuty(on: string, action: string, code: string,
                          factor: string, acr: string): Json {
    log.debug('Entering CaCompile.stepDuty().');
    const assignments = [
      CaCompile.assignment(P.ATTR_OUTCOME, P.TYPE_STRING, action),
      CaCompile.assignment(P.ATTR_CODE, P.TYPE_STRING, code),
      CaCompile.assignment(P.ATTR_FACTOR, P.TYPE_STRING, factor || 'mfa')
    ];
    if (acr) {
      assignments.push(CaCompile.assignment(
        P.ATTR_OUTCOME_ACR, P.TYPE_STRING, acr));
    }
    log.debug('Leaving CaCompile.stepDuty().');
    return CaCompile.duty(P.OBLIGATION, on, assignments);
  }

  private static codeDuty(code: string): Json {
    log.debug('Entering CaCompile.codeDuty().');
    log.debug('Leaving CaCompile.codeDuty().');
    return CaCompile.duty(P.OBLIGATION, 'Deny', [
      CaCompile.assignment(P.ATTR_OUTCOME, P.TYPE_STRING, 'deny'),
      CaCompile.assignment(P.ATTR_CODE, P.TYPE_STRING, code)
    ]);
  }

  private static duty(id: string, on: string, assignments: Json[]): Json {
    log.debug('Entering CaCompile.duty().');
    log.debug('Leaving CaCompile.duty().');
    return { id: id, on: on, assignments: assignments };
  }

  private static assignment(attributeId: string, dataType: string,
                            lexical: string): Json {
    log.debug('Entering CaCompile.assignment().');
    log.debug('Leaving CaCompile.assignment().');
    return {
      attributeId: attributeId, category: null, issuer: null,
      expression: CaCompile.value(dataType, lexical)
    };
  }

  private static rule(id: string, effect: string, condition: Json,
                      obligations: Json[], advice: Json[]): Json {
    log.debug('Entering CaCompile.rule().');
    log.debug('Leaving CaCompile.rule().');
    return {
      id: id,
      effect: effect === 'Deny' ? 'Deny' : 'Permit',
      description: '',
      target: null,
      condition: condition,
      obligations: obligations || [],
      advice: advice || []
    };
  }

  private static policyRules(id: string, rules: Json[]): Json {
    log.debug('Entering CaCompile.policyRules().');
    log.debug('Leaving CaCompile.policyRules().');
    return {
      kind: 'Policy',
      id: 'ca-' + id,
      version: '1.0',
      description: 'conditional access',
      combiningAlgId: P.FIRST_APPLICABLE,
      target: null,
      variables: {},
      rules: rules,
      obligations: [],
      advice: []
    };
  }

  private static stringEq(attributeId: string, lexical: string): Json {
    log.debug('Entering CaCompile.stringEq().');
    log.debug('Leaving CaCompile.stringEq().');
    return CaCompile.apply(P.FUNCTION_1 + 'string-equal', [
      CaCompile.apply(P.FUNCTION_1 + 'string-one-and-only', [
        CaCompile.designator(P.ENVIRONMENT_CATEGORY, attributeId,
                             P.TYPE_STRING, true)
      ]),
      CaCompile.value(P.TYPE_STRING, lexical)
    ]);
  }

  private static boolEq(attributeId: string, lexical: string): Json {
    log.debug('Entering CaCompile.boolEq().');
    log.debug('Leaving CaCompile.boolEq().');
    return CaCompile.apply(P.FUNCTION_1 + 'boolean-equal', [
      CaCompile.apply(P.FUNCTION_1 + 'boolean-one-and-only', [
        CaCompile.designator(P.ENVIRONMENT_CATEGORY, attributeId,
                             P.TYPE_BOOLEAN, true)
      ]),
      CaCompile.value(P.TYPE_BOOLEAN, lexical)
    ]);
  }

  private static neg(expression: Json): Json {
    log.debug('Entering CaCompile.neg().');
    log.debug('Leaving CaCompile.neg().');
    return CaCompile.apply(P.FUNCTION_1 + 'not', [expression]);
  }

  private static table(): { [key: string]: Json } {
    log.debug('Entering CaCompile.table().');
    const S = P.SUBJECT_CATEGORY;
    const R = P.RESOURCE_CATEGORY;
    const A = P.ACTION_CATEGORY;
    const E = P.ENVIRONMENT_CATEGORY;
    const out: { [key: string]: Json } = {
      'identity.subject': CaCompile.row(S, P.SUBJECT_ID, P.TYPE_STRING, false),
      'identity.kind': CaCompile.row(S, P.ATTR_KIND, P.TYPE_STRING, false),
      'identity.group': CaCompile.row(S, P.ATTR_GROUP, P.TYPE_STRING, true),
      'identity.role': CaCompile.row(S, P.ATTR_ROLE, P.TYPE_STRING, true),
      'identity.attribute':
        CaCompile.row(S, P.ATTR_ATTRIBUTE, P.TYPE_STRING, true),
      'application.id':
        CaCompile.row(R, P.ATTR_APPLICATION, P.TYPE_STRING, true),
      'application.classification':
        CaCompile.row(R, P.ATTR_CLASSIFICATION, P.TYPE_STRING, false),
      'application.sensitivity':
        CaCompile.row(R, P.ATTR_SENSITIVITY, P.TYPE_STRING, false),
      'resource.id': CaCompile.row(R, P.RESOURCE_ID, P.TYPE_STRING, false),
      'audience': CaCompile.row(R, P.ATTR_AUDIENCE, P.TYPE_STRING, true),
      'scope': CaCompile.row(R, P.ATTR_SCOPE, P.TYPE_STRING, true),
      'protocol': CaCompile.row(A, P.ATTR_PROTOCOL, P.TYPE_STRING, false),
      'flow': CaCompile.row(A, P.ATTR_FLOW, P.TYPE_STRING, false),
      'operation': CaCompile.row(A, P.ATTR_OPERATION, P.TYPE_STRING, false),
      'interactive':
        CaCompile.row(A, P.ATTR_INTERACTIVE, P.TYPE_BOOLEAN, false),
      'risk.score': CaCompile.row(E, P.ATTR_RISK_SCORE, P.TYPE_DOUBLE, false),
      'risk.level': CaCompile.row(E, P.ATTR_RISK_LEVEL, P.TYPE_STRING, false),
      'risk.user': CaCompile.row(E, P.ATTR_RISK_USER, P.TYPE_STRING, false),
      'risk.indicator':
        CaCompile.row(E, P.ATTR_RISK_INDICATOR, P.TYPE_STRING, true),
      'risk.indicator.critical':
        CaCompile.row(E, P.ATTR_RISK_CRITICAL, P.TYPE_STRING, true),
      'amr': CaCompile.row(S, P.ATTR_AMR, P.TYPE_STRING, true),
      'acr': CaCompile.row(S, P.ATTR_ACR, P.TYPE_STRING, false),
      'mfa.performed':
        CaCompile.row(S, P.ATTR_MFA_PERFORMED, P.TYPE_BOOLEAN, false),
      'mfa.origin': CaCompile.row(S, P.ATTR_MFA_ORIGIN, P.TYPE_STRING, false),
      'freshness': CaCompile.row(S, P.ATTR_FRESHNESS, P.TYPE_INTEGER, false),
      'network.cidr':
        CaCompile.row(E, P.ATTR_NETWORK_NAME, P.TYPE_STRING, true),
      'network.country':
        CaCompile.row(E, P.ATTR_NETWORK_COUNTRY, P.TYPE_STRING, false),
      'device.registered':
        CaCompile.row(E, P.ATTR_DEVICE_REGISTERED, P.TYPE_BOOLEAN, false),
      'device.compliant':
        CaCompile.row(E, P.ATTR_DEVICE_COMPLIANT, P.TYPE_BOOLEAN, false),
      'device.platform':
        CaCompile.row(E, P.ATTR_DEVICE_PLATFORM, P.TYPE_STRING, false),
      'federation.federated':
        CaCompile.row(E, P.ATTR_FEDERATED, P.TYPE_BOOLEAN, false),
      'federation.idp': CaCompile.row(E, P.ATTR_IDP, P.TYPE_STRING, false),
      'delegation.delegated':
        CaCompile.row(E, P.ATTR_DELEGATED, P.TYPE_BOOLEAN, false),
      'delegation.actor': CaCompile.row(E, P.ATTR_ACTOR, P.TYPE_STRING, false),
      'session.age':
        CaCompile.row(E, P.ATTR_SESSION_AGE, P.TYPE_INTEGER, false),
      'signal.type': CaCompile.row(E, P.ATTR_SIGNAL, P.TYPE_STRING, true)
    };
    log.debug('Leaving CaCompile.table().');
    return out;
  }

  private static row(category: string, id: string, dataType: string,
                     bag: boolean): Json {
    log.debug('Entering CaCompile.row().');
    log.debug('Leaving CaCompile.row().');
    return { category: category, id: id, dataType: dataType, bag: bag };
  }

  private static label(cond: Json): string {
    log.debug('Entering CaCompile.label().');
    const op = cond.op ? ' ' + cond.op + ' ' : ' ';
    const shown = cond.type === 'time.window' ?
      (cond.window.zone + ' ' + cond.window.start + '-' + cond.window.end) :
      (cond.values || []).join(', ');
    log.debug('Leaving CaCompile.label().');
    return cond.type + op + shown;
  }

  private static expression(cond: Json, availability: string,
                            asks: boolean): Json {
    log.debug('Entering CaCompile.expression().');
    if (cond.type === 'time.window') {
      log.debug('Leaving CaCompile.expression(). A window.');
      return CaCompile.window(cond.window);
    }
    const place = CaCompile.placement(cond.type);
    if (!place) {
      log.debug('Leaving CaCompile.expression(). No placement.');
      return CaCompile.constant(false);
    }
    // A bag with MustBePresent true throws when it is empty. The
    // caller has already established that a scalar's value is there,
    // so only a scalar asks for the attribute.
    const must = place.bag ? false : availability !== 'empty';
    const id = cond.type === 'application.id' ?
      CaCompile.nameAttribute(cond, asks) : place.id;
    const designator = CaCompile.designator(
      place.category, id, place.dataType, must);
    if (cond.type === 'risk.indicator.critical' &&
        (!cond.values || !cond.values.length)) {
      log.debug('Leaving CaCompile.expression(). Any critical indicator.');
      return CaCompile.apply(P.FUNCTION_1 + 'integer-greater-than', [
        CaCompile.apply(P.FUNCTION_1 + 'integer-bag-size', [designator]),
        CaCompile.value(P.TYPE_INTEGER, '0')
      ]);
    }
    if (place.bag) {
      // A network condition stores name=cidr. The request carries the
      // name only: the prefix was applied while the request was built.
      const values = cond.type === 'network.cidr' ?
        CaCompile.networkNames(cond.values || []) :
        (cond.type === 'application.id' && cond.op !== 'in' ?
          (cond.values || []).slice(0, 1) : (cond.values || []));
      log.debug('Leaving CaCompile.expression(). A bag.');
      return CaCompile.overlap(designator, values);
    }
    if (cond.op === 'in') {
      log.debug('Leaving CaCompile.expression(). A scalar in a list.');
      return CaCompile.scalarIn(designator, place.dataType, cond.values || []);
    }
    log.debug('Leaving CaCompile.expression(). A comparison.');
    return CaCompile.compare(designator, place.dataType,
                             cond.op || 'eq', (cond.values || [])[0]);
  }

  private static window(spec: Json): Json {
    log.debug('Entering CaCompile.window().');
    const suffix = CaTime.zoneKey(spec.zone);
    const minutes = CaCompile.designator(
      P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_MINUTES + suffix,
      P.TYPE_INTEGER, true);
    const dow = CaCompile.designator(
      P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_DOW + suffix,
      P.TYPE_INTEGER, true);
    const date = CaCompile.designator(
      P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_DATE + suffix,
      P.TYPE_STRING, true);
    const start = CaCompile.compare(minutes, P.TYPE_INTEGER, 'gte',
                                    String(spec.start));
    const end = CaCompile.compare(minutes, P.TYPE_INTEGER, 'lt',
                                  String(spec.end));
    // end <= start crosses midnight. Equal edges are the whole day:
    // minutes >= start OR minutes < start.
    const span = spec.end > spec.start ?
      CaCompile.and([start, end]) : CaCompile.or([start, end]);
    const parts = [span];
    if (spec.days && spec.days.length) {
      parts.push(CaCompile.scalarIn(dow, P.TYPE_INTEGER,
        spec.days.map(function (day: number) {
          return String(day);
        })));
    }
    if (spec.notBefore) {
      parts.push(CaCompile.compare(date, P.TYPE_STRING, 'gte',
                                  spec.notBefore));
    }
    if (spec.notAfter) {
      parts.push(CaCompile.compare(date, P.TYPE_STRING, 'lte',
                                  spec.notAfter));
    }
    let inside = CaCompile.and(parts);
    if (spec.holidays && spec.holidays.length) {
      const holiday = CaCompile.scalarIn(date, P.TYPE_STRING, spec.holidays);
      if (spec.onHoliday === 'skip') {
        inside = CaCompile.and([
          inside, CaCompile.neg(holiday)
        ]);
      } else {
        inside = CaCompile.or([inside, holiday]);
      }
    }
    const out = spec.polarity === 'allow' ? CaCompile.neg(inside) : inside;
    log.debug('Leaving CaCompile.window().');
    return out;
  }

  private static compare(designator: Json, dataType: string, op: string,
                         lexical: string): Json {
    log.debug('Entering CaCompile.compare().');
    const short = SHORT[dataType];
    const name = COMPARE[op] || 'equal';
    log.debug('Leaving CaCompile.compare().');
    return CaCompile.apply(P.FUNCTION_1 + short + '-' + name, [
      CaCompile.apply(P.FUNCTION_1 + short + '-one-and-only', [designator]),
      CaCompile.value(dataType, lexical)
    ]);
  }

  private static scalarIn(designator: Json, dataType: string,
                          values: string[]): Json {
    log.debug('Entering CaCompile.scalarIn().');
    const short = SHORT[dataType];
    log.debug('Leaving CaCompile.scalarIn().');
    return CaCompile.apply(P.FUNCTION_1 + short + '-is-in', [
      CaCompile.apply(P.FUNCTION_1 + short + '-one-and-only', [designator]),
      CaCompile.bag(dataType, values)
    ]);
  }

  private static networkNames(values: unknown[]): string[] {
    log.debug('Entering CaCompile.networkNames().');
    const names: string[] = [];
    values.forEach(function (value) {
      const named = CaNetwork.named(value);
      if (named && names.indexOf(named.name) < 0) {
        names.push(named.name);
      }
    });
    log.debug('Leaving CaCompile.networkNames(). ' + names.length);
    return names;
  }

  private static overlap(designator: Json, values: string[]): Json {
    log.debug('Entering CaCompile.overlap().');
    log.debug('Leaving CaCompile.overlap().');
    return CaCompile.apply(P.FUNCTION_3 + 'any-of-any', [
      { kind: 'function', functionId: P.FUNCTION_1 + 'string-equal' },
      designator,
      CaCompile.bag(P.TYPE_STRING, values)
    ]);
  }

  private static bag(dataType: string, values: string[]): Json {
    log.debug('Entering CaCompile.bag().');
    const short = SHORT[dataType];
    log.debug('Leaving CaCompile.bag().');
    return CaCompile.apply(P.FUNCTION_1 + short + '-bag',
      (values || []).map(function (one) {
        return CaCompile.value(dataType, one);
      }));
  }

  private static join(functionId: string, parts: Json[],
                      empty: boolean): Json {
    log.debug('Entering CaCompile.join().');
    const live = (parts || []).filter(function (one) {
      return !!one;
    });
    if (live.length === 0) {
      log.debug('Leaving CaCompile.join(). Empty.');
      return CaCompile.constant(empty);
    }
    if (live.length === 1) {
      log.debug('Leaving CaCompile.join(). One.');
      return live[0];
    }
    log.debug('Leaving CaCompile.join(). ' + live.length);
    return CaCompile.apply(functionId, live);
  }

  private static value(dataType: string, lexical: string): Json {
    log.debug('Entering CaCompile.value().');
    log.debug('Leaving CaCompile.value().');
    return { kind: 'value', type: dataType, lexical: String(lexical) };
  }

  private static designator(category: string, attributeId: string,
                            dataType: string, must: boolean): Json {
    log.debug('Entering CaCompile.designator().');
    log.debug('Leaving CaCompile.designator().');
    return {
      kind: 'designator', category: category, attributeId: attributeId,
      dataType: dataType, issuer: null, mustBePresent: must
    };
  }

  private static apply(functionId: string, args: Json[]): Json {
    log.debug('Entering CaCompile.apply().');
    log.debug('Leaving CaCompile.apply().');
    return { kind: 'apply', functionId: functionId, args: args };
  }
}

export = CaCompile;
