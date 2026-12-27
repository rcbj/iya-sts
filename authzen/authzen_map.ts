// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen_map.ts
//
// ===========================================================================
// AN AUTHZEN ACCESS EVALUATION, AS AN XACML REQUEST, AND ITS DECISION BACK
// (#563, phase 1, #1160). PURE: no I/O, no route, no store.
//
// AuthZEN Authorization API 1.0 (Final, 2026-01-11) section 5 is the request:
// a `subject` (`type`, `id`, `properties`), an `action` (`name`,
// `properties`), a `resource` (`type`, `id`, `properties`) and an optional
// `context`. This file reads one, refuses what it cannot represent, and
// hands `xacml_request.js`'s `authzen()` the facts — so the request is built
// by THE builder (rule 3br), and a policy written against these identifiers
// matches what the remote PEP's Rust builder spells too.
//
//   subject.id      access-subject  urn:oasis:…:subject:subject-id
//   subject.type    access-subject  urn:sts:xacml:authzen:subject-type
//   action.name     action          urn:oasis:…:action:action-id
//   resource.id     resource        urn:oasis:…:resource:resource-id
//   resource.type   resource        urn:sts:xacml:authzen:resource-type
//   *.properties.*  the catalogue's row, and nothing else
//   context.*       the catalogue's row, and nothing else; but
//   context.application  read by the adapter to choose the caller's scope
//
// and, TRUSTED, written from the caller's authentication and never from the
// body: the realm, `protocol = authzen`, the caller, its application, and
// the `supplied` bag of every member the caller sent.
//
// ---------------------------------------------------------------------------
// THE VALUE RULES (decision 6), each a 400 rather than a conversion that
// changes what a policy reads:
//
//   * THE ROW'S DATATYPE WINS. A JSON string is parsed at it by
//     `xacml_datatypes.js`, which owns every lexical space; a JSON boolean
//     reaches only a boolean row, a JSON number only an integer or a double
//     row, and an integer row refuses a fraction. A number is never quietly
//     a string, nor a string a number.
//   * `null` IS REFUSED. It is neither an empty string nor an absent member,
//     and either reading would be a guess.
//   * AN ARRAY ONLY FOR A `bag` ROW, each element a scalar by the same rules.
//     An empty array is an empty bag, and its path is still in `supplied`.
//   * A NESTED OBJECT ONLY THROUGH DECLARED DOTTED ROWS. `address` holding
//     an object reaches a request as `address.country` and `address.city`
//     if each has a row, and is refused otherwise — never flattened into a
//     string nobody can match.
//   * AN UNDECLARED PROPERTY IS REFUSED, in every mode.
//   * ABSENT AND EMPTY STAY DISTINGUISHABLE: `supplied` names every member
//     sent, so `""` sent and nothing sent are two different requests.
//
// **THE RULES ARE `xacml/xacml_attribute_rows.ts`'s SINCE #564** — the walk,
// the conversion and the bounds — because an access type's `xacml` rows
// (fine-grained authorization, `xacml/fga_map.ts`) convert a detail's
// members by them too, and one copy cannot drift from another. What is
// AuthZEN's here is the request's shape, the undeclared-property sentence
// and the codes, which are what they were before the move.
//
// ---------------------------------------------------------------------------
// THE RESULT (decision 8), FAIL-CLOSED. `true` only on a Permit carrying
// nothing this PDP cannot discharge — `xacml.ts`'s `enforce()`, deny-biased,
// which is the same rule the console's what-if and the remote PEP apply:
//
//   Permit                       true
//   Permit + an undischargeable  false — until the Obligations Profile is
//     obligation                 implemented end to end, there is no way to
//                                hand one to the PEP and know it was done
//   Deny, NotApplicable          false
//   Indeterminate, missing       false — an answer about the request
//     attribute
//   Indeterminate, a fault       an ERROR (500, or a batch item's
//     (STS-XACML-0012, 0013)     context.error), never an ordinary denial
//
// `urn:sts:xacml:obligation:log` is the one obligation discharged, as an
// audit row.
// ===========================================================================

import helpers = require('../common/helpers');
import ownMembers = require('../common/own_members');
import model = require('../xacml/xacml_model');
import datatypes = require('../xacml/xacml_datatypes');
import xacmlRequest = require('../xacml/xacml_request');
import catalogue = require('./authzen_catalogue');
import rowsGrammar = require('../xacml/xacml_attribute_rows');
import authzenModel = require('./authzen_model');
import HttpStatus = require('../common/http_status');

const { log } = helpers;

// A catalogue row, as `authzen_catalogue.ts` reads one.
interface CatalogueRow {
  object: string;
  property: string;
  attributeId: string;
  category: string;
  dataType: string;
  multiplicity: string;
  description: string;
}

// One XACML attribute the catalogue sends.
interface MappedAttribute {
  category: string;
  attributeId: string;
  dataType: string;
  values: string[];
}

// One evaluation, read and checked.
interface Evaluation {
  subject: { type: string; id: string };
  action: { name: string };
  resource: { type: string; id: string };
  application: string;
  // The Obligations Profile's `context.supported_obligations` (#1177), or
  // null when the request did not say.
  supportedObligations: string[] | null;
  // The Access Request and Approval Profile's `context.approval` (#1180),
  // as sent, or null: only its `id` is ever read, by
  // `authzen_access_request.ts`'s `verify()`, and nothing in it reaches the
  // policy until that found it.
  approval: any;
  // `context.sts_agent` (#3028), or null.
  agent?: any;
  attributes: MappedAttribute[];
  supplied: string[];
}

// A request that cannot be evaluated: the status, the code and what to tell
// the caller.
interface Refusal {
  status: number;
  code: string;
  message: string;
}

// What `read()` answers.
interface ReadResult {
  evaluation?: Evaluation;
  refusal?: Refusal;
}

// What the adapter knows about the caller, and writes as trusted facts.
interface Trusted {
  realm: string;
  caller: string;
  application: string;
  // Whether the application's own fine-grained policy decides (#564, P4):
  // the request then also carries the FGA application and stage `access`.
  fga?: boolean;
  // A verified approval (#1180): `{ approvalId, approvedUntil, approver }`,
  // written as trusted facts, or absent.
  approval?: any;
}

// One obligation as the Obligations Profile sends it (#1177).
interface Obligation {
  id: string;
  type: string;
  properties: any;
}

// What `outcome()` answers.
interface Outcome {
  fault: boolean;
  decision: boolean;
  xacmlDecision: string;
  why: string;
  undischargeable: string[];
  discharged: string[];
  advice: any[];
  // The obligations handed to the PEP in `context.obligations`, and why any
  // could not be (#1177).
  obligations: Obligation[];
  obligationProblems: string[];
}

// THE OBLIGATIONS PROFILE'S REGISTERED TYPES (#1177, its section 5), each
// with the properties it requires and those that are arrays — the model's
// obligation member sets (`models/authzen/authzen_members.tsp`). An XACML
// obligation `urn:sts:xacml:authzen:obligation:<type>` is that type; any
// other but the one this service discharges is `custom`.
const OBLIGATION_TYPES = Object.freeze(authzenModel.obligationTypes());

// The XACML obligation id prefix that names a registered type.
const OBLIGATION_PREFIX = 'urn:sts:xacml:authzen:obligation:';

// The one obligation this service discharges itself, as an audit row.
const DISCHARGED = 'urn:sts:xacml:obligation:log';

// The value rules' kinds (`xacml/xacml_attribute_rows.ts`, which owns the
// rules since #564) and the code each has always had here. The bounds —
// MAX_VALUE characters a string, MAX_BAG values a bag — moved with them.
const VALUE_CODES = Object.freeze({
  null: 'STS-AUTHZEN-0005',
  type: 'STS-AUTHZEN-0006',
  array: 'STS-AUTHZEN-0007',
  object: 'STS-AUTHZEN-0008',
  depth: 'STS-AUTHZEN-0008'
});

/**
 * Builds a refusal of an evaluation request.
 *
 * @param code - the error code
 * @param message - what the caller is told
 * @returns the refusal, status 400
 */
function refused(code: string, message: string): ReadResult {
  log.debug("Entering refused(). " + code);
  log.debug("Leaving refused().");
  return { refusal: { status: HttpStatus.BAD_REQUEST, code: code, message:
    message } };
}

/**
 * Reads AuthZEN access evaluations against a realm's catalogue, and maps
 * their decisions back. Pure, without I/O.
 */
class AuthzenMap {
  /**
   * Reads one access evaluation request (section 5) against the realm's
   * catalogue rows.
   *
   * @param body - the parsed JSON body
   * @param rows - the realm's catalogue rows
   * @returns `{ evaluation }`, or `{ refusal }` with status 400
   */
  static read(body: unknown, rows: CatalogueRow[]): ReadResult {
    log.debug("Entering AuthzenMap.read().");
    // THE SHAPE IS THE MODEL'S (#1579): `models/authzen/authzen.tsp`'s
    // EvaluationRequest, read member by member in its order, each refusal
    // the code and sentence it declares.
    const refusal = authzenModel.read('evaluation', body);
    if (refusal) {
      log.debug("Leaving AuthzenMap.read(). " + refusal.code);
      return { refusal: refusal };
    }
    const given: any = body;
    // Each entity's required members, as the model names them.
    const parts: any = {};
    const required: string[] = [];
    authzenModel.request('evaluation').fields.forEach(function (field: any) {
      if (field.kind !== 'object' || !field.required) {
        return;
      }
      parts[field.name] = {};
      field.fields.forEach(function (inner: any) {
        if (inner.required) {
          parts[field.name][inner.name] = given[field.name][inner.name];
          required.push(field.name + '.' + inner.name);
        }
      });
    });
    const context = given.context || {};
    const supportedObligations: string[] | null =
      context.supported_obligations !== undefined
        ? context.supported_obligations.slice(0) : null;
    // `context.approval` (#1180): its shape is the model's; whether it is an
    // approval at all is `verify()`'s, against the store.
    const approval: any = context.approval !== undefined
      ? context.approval : null;
    const application: string = context.application !== undefined
      ? context.application : '';
    // Which delegation, session or transaction of an agent (#3028). It is
    // `agent_decision.ts`'s to look up, and no policy sees it.
    const agent: any = context.sts_agent !== undefined
      ? context.sts_agent : null;
    const supplied = required.slice(0);
    if (agent) {
      supplied.push('context.sts_agent');
    }
    if (application) {
      supplied.push('context.application');
    }
    if (supportedObligations) {
      supplied.push('context.supported_obligations');
    }
    if (approval) {
      supplied.push('context.approval');
    }
    const attributes: MappedAttribute[] = [];
    const walked = [
      ['subject', given.subject.properties, 'subject.properties.'],
      ['action', given.action.properties, 'action.properties.'],
      ['resource', given.resource.properties, 'resource.properties.'],
      ['context', AuthzenMap.without(context, catalogue.RESERVED_CONTEXT),
       'context.']
    ];
    for (let k = 0; k < walked.length; k += 1) {
      const problem = AuthzenMap.walk(String(walked[k][0]), walked[k][1] || {},
        '', String(walked[k][2]), rows || [], attributes, supplied, 0);
      if (problem) {
        log.debug("Leaving AuthzenMap.read(). " + problem.refusal.code);
        return problem;
      }
    }
    log.debug("Leaving AuthzenMap.read(). " + attributes.length +
              " mapped attribute(s).");
    return { evaluation: { subject: parts.subject, action: parts.action,
                           resource: parts.resource,
                           application: application,
                           supportedObligations: supportedObligations,
                           approval: approval,
                           agent: agent,
                           attributes: attributes, supplied: supplied } };
  }

  /**
   * An object less some members.
   *
   * @param object - the object
   * @param members - the members to leave out
   * @returns a shallow copy without them
   */
  static without(object: any, members: readonly string[]): any {
    log.debug("Entering AuthzenMap.without().");
    const out: any = {};
    Object.keys(object || {}).forEach(function (key: string) {
      if (members.indexOf(key) < 0) {
        out[key] = object[key];
      }
    });
    log.debug("Leaving AuthzenMap.without().");
    return out;
  }

  /**
   * Walks one object's members against the catalogue, mapping each declared
   * one and refusing the rest — through the shared walk
   * (`xacml/xacml_attribute_rows.ts`, #564), with AuthZEN's codes.
   *
   * @param object - subject, action, resource or context
   * @param value - the members at this level
   * @param prefix - the dotted path down to here, '' at the top
   * @param shown - how the caller's path is spelt, up to the properties
   * @param rows - the catalogue
   * @param out - the attributes mapped so far
   * @param supplied - the paths supplied so far
   * @param depth - how deep this level is
   * @returns a refusal, or null
   */
  static walk(object: string, value: any, prefix: string, shown: string,
              rows: CatalogueRow[], out: MappedAttribute[],
              supplied: string[], depth: number): ReadResult | null {
    log.debug("Entering AuthzenMap.walk(). " + object + " " + prefix);
    const own = rows.filter(function (one: CatalogueRow) {
      return one.object === object;
    }).map(function (one: CatalogueRow) {
      return { path: one.property, attributeId: one.attributeId,
               category: one.category, dataType: one.dataType,
               multiplicity: one.multiplicity };
    });
    const problem = rowsGrammar.walk(value, prefix, shown, own, out, supplied,
                                     depth);
    if (!problem) {
      log.debug("Leaving AuthzenMap.walk().");
      return null;
    }
    if (problem.kind === 'undeclared') {
      log.debug("Leaving AuthzenMap.walk(). Undeclared: " + problem.named);
      return refused('STS-AUTHZEN-0004',
        problem.named + ' is not in this realm\'s AuthZEN attribute ' +
        'catalogue, and an undeclared property is refused in every mode. ' +
        'An administrator declares it on the sts-authzen-api ' +
        'application.');
    }
    log.debug("Leaving AuthzenMap.walk(). " + problem.kind);
    return refused(VALUE_CODES[problem.kind] || 'STS-AUTHZEN-0006',
                   problem.message);
  }

  /**
   * Converts one member's JSON value to the lexical values its row sends —
   * the shared value rules, with AuthZEN's codes.
   *
   * @param row - the catalogue row
   * @param member - the JSON value
   * @param named - the member's path, as the caller would read it
   * @returns `{ lexical }`, or `{ refusal }`
   */
  static valuesOf(row: CatalogueRow, member: unknown, named: string):
      { lexical?: string[]; refusal?: Refusal } {
    log.debug("Entering AuthzenMap.valuesOf(). " + named);
    const read = rowsGrammar.valuesOf(row, member, named);
    if (read.problem) {
      log.debug("Leaving AuthzenMap.valuesOf(). " + read.problem.kind);
      return refused(VALUE_CODES[read.problem.kind] || 'STS-AUTHZEN-0006',
                     read.problem.message);
    }
    log.debug("Leaving AuthzenMap.valuesOf().");
    return { lexical: read.lexical };
  }

  /**
   * The lexical form of one JSON scalar at a datatype, or null (the shared
   * rule).
   *
   * @param type - the row's datatype URI
   * @param value - the JSON scalar
   * @returns the lexical form, or null
   */
  static lexicalOf(type: string, value: unknown): string | null {
    log.debug("Entering AuthzenMap.lexicalOf().");
    log.debug("Leaving AuthzenMap.lexicalOf().");
    return rowsGrammar.lexicalOf(type, value);
  }

  /**
   * A datatype's short name, for a message.
   *
   * @param type - the datatype URI
   * @returns its short name
   */
  static typeName(type: string): string {
    log.debug("Entering AuthzenMap.typeName().");
    log.debug("Leaving AuthzenMap.typeName().");
    return rowsGrammar.typeName(type);
  }

  /**
   * What a caller should send for a datatype, for a message.
   *
   * @param type - the datatype URI
   * @returns the advice
   */
  static typeAdvice(type: string): string {
    log.debug("Entering AuthzenMap.typeAdvice().");
    log.debug("Leaving AuthzenMap.typeAdvice().");
    return rowsGrammar.typeAdvice(type);
  }

  /**
   * Builds the XACML request for one evaluation, through the one builder.
   *
   * @param evaluation - the evaluation `read()` answered
   * @param trusted - the realm, the caller and the application, from the
   *   caller's authentication; `fga` when the application's own
   *   fine-grained policy decides (#564)
   * @returns the request, in `xacml_model.js`'s shape
   */
  static request(evaluation: Evaluation, trusted: Trusted): any {
    log.debug("Entering AuthzenMap.request().");
    const builder = new xacmlRequest.AuthorizationRequest({})
      .authzen({ subject: evaluation.subject, action: evaluation.action,
                 resource: evaluation.resource, realm: trusted.realm,
                 caller: trusted.caller, application: trusted.application,
                 approval: trusted.approval || null,
                 supplied: evaluation.supplied,
                 attributes: evaluation.attributes });
    // THE QUESTION STAYS AUTHZEN'S (#564, P4): an application's policy reads
    // it as the root would, and gains only the two facts that say which
    // application's policy is asking and at what stage — written by the
    // builder (rule 3br), never by a row.
    if (trusted.fga) {
      builder.fgaAccess({ application: trusted.application });
    }
    const built = builder.build();
    log.debug("Leaving AuthzenMap.request().");
    return built;
  }

  /**
   * Maps a PDP answer and its enforcement to an AuthZEN decision,
   * fail-closed (the header's table).
   *
   * @param answer - the PDP's answer
   * @param enforcement - `xacml.ts`'s `enforce()` of it, deny-biased
   * @param faultCode - the error code marked on the answer, or ''
   * @param supported - the Obligations Profile's
   *   `context.supported_obligations` when the profile is on (#1177): the
   *   obligation types the PEP says it can carry out, or null to hand none
   * @returns the outcome
   */
  static outcome(answer: any, enforcement: any, faultCode: string,
                 supported?: string[] | null): Outcome {
    log.debug("Entering AuthzenMap.outcome(). " + (answer || {}).decision);
    const decision = String((answer || {}).decision || '');
    const status = ((answer || {}).status || {}).code || '';
    const fault = !!faultCode ||
      (decision === model.DECISION.INDETERMINATE &&
       (status === model.STATUS.PROCESSING_ERROR ||
        status === model.STATUS.SYNTAX_ERROR));
    const out = {
      fault: fault,
      decision: !fault && !!(enforcement && enforcement.allowed),
      xacmlDecision: decision,
      why: fault
        ? 'The PDP could not evaluate the request: ' +
          String(((answer || {}).status || {}).message || status ||
                 'a fault').slice(0, 300)
        : String((enforcement && enforcement.why) || ''),
      undischargeable: (enforcement && enforcement.undischargeable) || [],
      discharged: (enforcement && enforcement.discharged) || [],
      advice: (answer && answer.advice) || [],
      obligations: [],
      obligationProblems: []
    };
    // THE OBLIGATIONS PROFILE (#1177; rcbj, 2026-10-30): obligations are
    // handed to the PEP ONLY when it declared, in
    // `context.supported_obligations`, every type the answer carries. A PEP
    // that never heard of the profile would read `decision: true` and grant,
    // so without the declaration the answer stays what it was: false for a
    // Permit carrying an obligation this service cannot carry out itself.
    // With it, a Permit whose obligations are all handed is true — the PEP
    // is now the one that must carry them out, and the profile makes it
    // treat any it cannot as a deny. A denial's obligations are handed the
    // same way, beside `false` (section 2).
    if (!out.fault && Array.isArray(supported)) {
      const converted = AuthzenMap.obligationsOf(answer);
      out.obligationProblems = converted.problems;
      const handed = converted.handed;
      const declared = handed.length > 0 && !converted.problems.length &&
        handed.every(function (one: Obligation) {
          return supported.indexOf(one.type) >= 0;
        });
      if (declared) {
        out.obligations = handed;
        out.undischargeable = [];
        if (decision === model.DECISION.PERMIT) {
          out.decision = true;
          out.why = 'The PDP said Permit, with obligations the PEP declared ' +
                    'it carries out.';
        }
      }
    }
    log.debug("Leaving AuthzenMap.outcome(). " +
              (out.fault ? 'A fault.' : String(out.decision)));
    return out;
  }

  /**
   * Converts the XACML obligations of an answer into the Obligations
   * Profile's (#1177): `urn:sts:xacml:authzen:obligation:<type>` is that
   * registered type, any other obligation but the one this service
   * discharges is `custom` (its XACML id kept as `xacml_obligation`), and
   * each attribute assignment is a property named by its attribute id's
   * last segment (`…:acr_value` is `acr_value`). A registered type missing a
   * property it requires is a problem, and the answer then hands nothing.
   *
   * @param answer - the PDP's answer
   * @returns `{ handed, problems }`
   */
  static obligationsOf(answer: any): { handed: Obligation[];
                                       problems: string[] } {
    log.debug("Entering AuthzenMap.obligationsOf().");
    const handed: Obligation[] = [];
    const problems: string[] = [];
    ((answer && answer.obligations) || []).forEach(function (one: any) {
      const xacmlId = String(one.id || '');
      if (xacmlId === DISCHARGED) {
        return;
      }
      const named = xacmlId.indexOf(OBLIGATION_PREFIX) === 0
        ? xacmlId.slice(OBLIGATION_PREFIX.length) : '';
      const type = Object.prototype.hasOwnProperty.call(OBLIGATION_TYPES,
                                                       named)
        ? named : 'custom';
      const rule = OBLIGATION_TYPES[type] || { required: [], arrays: [] };
      const properties: any = type === 'custom'
        ? { xacml_obligation: xacmlId } : {};
      (one.assignments || []).forEach(function (a: any) {
        const name = String(a.attributeId || '').replace(/^.*:/, '');
        let value: unknown = a.value;
        try {
          value = datatypes.writeValue(a.type, a.value);
        } catch (e) {
          // The engine's own value, as it holds it; a property is data.
          log.debug("Caught in AuthzenMap.obligationsOf(): " +
                    ((e && e.message) || e));
        }
        if (!name) {
          return;
        }
        // An own member (2026-11-12): an assignment named `…:constructor`
        // is a property of that name, not one appended to Object, and
        // `…:__proto__` is a property rather than the object's prototype.
        const held = ownMembers.read(properties, name);
        if (held === undefined) {
          ownMembers.put(properties, name,
                         rule.arrays.indexOf(name) >= 0 ? [value] : value);
        } else {
          ownMembers.put(properties, name, [].concat(held, [value]));
        }
      });
      const missing = rule.required.filter(function (name: string) {
        const held = ownMembers.read(properties, name);
        return held === undefined || held === '';
      });
      if (missing.length) {
        problems.push(xacmlId + ' is a ' + type + ' obligation without ' +
                      missing.join(', '));
        return;
      }
      handed.push({ id: 'obligation-' + (handed.length + 1), type: type,
                    properties: properties });
    });
    log.debug("Leaving AuthzenMap.obligationsOf(). " + handed.length +
              " handed, " + problems.length + " problem(s).");
    return { handed: handed, problems: problems };
  }

  /**
   * The obligation types this service can hand a PEP, which the metadata
   * advertises as `supported_obligations` (#1177).
   *
   * @returns the type names
   */
  static supportedObligationTypes(): string[] {
    log.debug("Entering AuthzenMap.supportedObligationTypes().");
    log.debug("Leaving AuthzenMap.supportedObligationTypes().");
    return Object.keys(OBLIGATION_TYPES).concat(['custom']);
  }

  /**
   * The `context` a decision carries when `authzen.returnReasons` is on:
   * the XACML decision, why, and any advice — explanatory, and kept apart
   * from `decision`, which alone says whether to allow.
   *
   * @param outcome - what `outcome()` answered
   * @returns the context object
   */
  static reasons(outcome: Outcome): any {
    log.debug("Entering AuthzenMap.reasons().");
    const out: any = {
      xacml_decision: outcome.xacmlDecision,
      reason_admin: { en: outcome.why }
    };
    if (outcome.undischargeable.length) {
      out.undischargeable_obligations = outcome.undischargeable.slice(0);
    }
    if (outcome.advice.length) {
      out.advice = outcome.advice.map(function (one: any) {
        return { id: one.id,
                 attributes: (one.assignments || []).map(function (a: any) {
                   let value: unknown = a.value;
                   try {
                     value = datatypes.writeValue(a.type, a.value);
                   } catch (e) {
                     // An advice value that will not write is sent as the
                     // engine holds it; it is explanatory, never decisive.
                     log.debug("Caught in AuthzenMap.reasons(): " +
                               ((e && e.message) || e));
                   }
                   return { id: a.attributeId, value: value };
                 }) };
      });
    }
    log.debug("Leaving AuthzenMap.reasons().");
    return out;
  }
}

/**
 * The AuthZEN to XACML mapping (#563): a request read against the
 * catalogue, the XACML request built, and the decision mapped back.
 * @namespace
 */
export = {
  AuthzenMap: AuthzenMap,
  read: AuthzenMap.read,
  request: AuthzenMap.request,
  outcome: AuthzenMap.outcome,
  reasons: AuthzenMap.reasons,
  obligationsOf: AuthzenMap.obligationsOf,
  supportedObligationTypes: AuthzenMap.supportedObligationTypes,
  OBLIGATION_PREFIX: OBLIGATION_PREFIX
};
