// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_compile.ts
//
// ---------------------------------------------------------------------------
// ONE ADMINISTRATOR CONDITION, AS ONE XACML POLICY (#1396).
//
// The PDP's `and` and `or` throw on the first Indeterminate instead of
// implementing the specification (and is False when any argument is False;
// or is True when any argument is True). A missing signal beside a false
// comparison would therefore come out Indeterminate, and a deny-overrides
// reading of that would refuse a request the boolean says is a miss.
// Each atom is compiled as its own Permit policy and evaluated alone:
// Permit is TRUE, NotApplicable is FALSE, Indeterminate is UNKNOWN. The
// PEP folds those three with the specification's and/or/not. When every
// atom is known, the same atoms are also compiled into one policy and
// evaluated, and the two answers are compared — a disagreement is a
// compiler defect, recorded on the explanation, and the fold still decides.
//
// `one-and-only` throws on an empty bag even when MustBePresent is false,
// so it is used only on a scalar that the context has put exactly one
// value in. A bag that may be empty is `any-of-any` or `bag-size`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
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
 * Where one condition type sits in the request, so the compiler and the
 * context cannot spell the attribute two ways.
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
   * One atom as a Permit policy. Permit means the condition holds.
   *
   * @param expression - the condition
   * @returns the policy
   */
  static atomPolicy(expression: Json): Json {
    log.debug('Entering CaCompile.atomPolicy().');
    log.debug('Leaving CaCompile.atomPolicy().');
    return CaCompile.policy('ca-atom', 'Permit', expression);
  }

  /**
   * The whole document as one policy, effect included.
   *
   * A true condition yields the effect. A false condition yields
   * NotApplicable. The PEP, not this policy, combines documents.
   *
   * @param id - the document id
   * @param effect - Permit or Deny, the XACML effect
   * @param expression - the folded condition
   * @returns the policy
   */
  static policy(id: string, effect: string, expression: Json): Json {
    log.debug('Entering CaCompile.policy().');
    const policy = {
      kind: 'Policy',
      id: 'ca-' + id,
      version: '1.0',
      description: 'conditional access',
      combiningAlgId: P.FIRST_APPLICABLE,
      target: null,
      variables: {},
      rules: [{
        id: 'ca-rule',
        effect: effect === 'Deny' ? 'Deny' : 'Permit',
        description: '',
        target: null,
        condition: expression,
        obligations: [],
        advice: []
      }],
      obligations: [],
      advice: []
    };
    log.debug('Leaving CaCompile.policy().');
    return policy;
  }

  /**
   * A boolean constant the full policy can carry for an atom the PEP
   * already short-circuited, so the PDP sees the same boolean.
   *
   * @param held - the short-circuit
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
   * One condition, given whether its signal is present, empty, missing
   * or not applicable.
   *
   * `onMissing` is applied before `negate`. A missing signal that the
   * document says matches becomes true, and negate then makes it false.
   * Not-applicable is dropped by the caller and is not negated into a
   * false: a signal that cannot exist is not a miss.
   *
   * @param cond - the normalized condition
   * @param availability - `present`, `empty`, `missing` or `na`
   * @returns `{ state, expression, label }`
   */
  static condition(cond: Json, availability: string): Json {
    log.debug('Entering CaCompile.condition().');
    const label = CaCompile.label(cond);
    let state = 'expr';
    if (cond.type === 'time.window' &&
        !CaTime.zoneOk(cond.window && cond.window.zone)) {
      // An invalid zone is unknown even when onMissing says match. A
      // broken clock must not become a pass.
      state = 'unknown';
    } else if (availability === 'na') {
      state = 'na';
    } else if (availability === 'missing') {
      const miss = cond.onMissing || 'unknown';
      if (miss === 'match' || miss === 'permit') {
        state = 'true';
      } else if (miss === 'no-match') {
        state = 'false';
      } else if (miss === 'not-applicable') {
        state = 'na';
      } else {
        state = 'unknown';
      }
    }
    if (state !== 'expr') {
      if (cond.negate && (state === 'true' || state === 'false')) {
        state = state === 'true' ? 'false' : 'true';
      }
      log.debug('Leaving CaCompile.condition(). ' + state);
      return { state: state, expression: null, label: label,
               type: cond.type, missing: state === 'unknown' };
    }
    let expression = CaCompile.expression(cond, availability);
    if (cond.negate) {
      expression = CaCompile.apply(P.FUNCTION_1 + 'not', [expression]);
    }
    log.debug('Leaving CaCompile.condition(). An expression.');
    return { state: 'expr', expression: expression, label: label,
             type: cond.type, missing: false };
  }

  /**
   * The XACML effect name for a document effect.
   *
   * @param effect - `deny` or `permit`
   * @returns `Deny` or `Permit`
   */
  static effect(effect: string): string {
    log.debug('Entering CaCompile.effect().');
    log.debug('Leaving CaCompile.effect().');
    return effect === 'permit' ? 'Permit' : 'Deny';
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
        CaCompile.row(R, P.ATTR_APPLICATION, P.TYPE_STRING, false),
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

  private static expression(cond: Json, availability: string): Json {
    log.debug('Entering CaCompile.expression().');
    if (cond.type === 'time.window') {
      log.debug('Leaving CaCompile.expression(). A window.');
      return CaCompile.window(cond.window);
    }
    const place = CaCompile.placement(cond.type);
    const must = availability !== 'empty';
    const designator = CaCompile.designator(
      place.category, place.id, place.dataType, must);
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
        CaCompile.networkNames(cond.values || []) : (cond.values || []);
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
          inside, CaCompile.apply(P.FUNCTION_1 + 'not', [holiday])
        ]);
      } else {
        inside = CaCompile.or([inside, holiday]);
      }
    }
    const out = spec.polarity === 'allow' ?
      CaCompile.apply(P.FUNCTION_1 + 'not', [inside]) : inside;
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
