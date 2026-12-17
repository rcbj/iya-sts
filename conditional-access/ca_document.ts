// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_document.ts
//
// ---------------------------------------------------------------------------
// A CONDITIONAL ACCESS POLICY, AS AN ADMINISTRATOR WROTE IT (#1396).
//
// The document is checked here, once, at save and at import. Evaluation
// trusts the normalized shape and does not re-decide whether a zone is a
// zone or an operator is an operator. A document that claims `trusted:
// true`, or that carries a key named password, token, secret or
// authorization, is refused: those are client words, and a fact this
// service did not establish is not a fact a policy may rely on. The same
// scan is what simulation runs over a hypothetical context.
//
// The code that names the refusal (STS-CA-0001, STS-CA-0008, STS-CA-0009)
// is chosen by the caller. This file returns sentences, and a sentence
// does not contain a code — a code in an `/admin-api` error list would
// be a code sent to a client.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import CaTime = require('./ca_time');
import CaNetwork = require('./ca_network');

const log = helpers.log;

type Json = any;

const ID_TEXT = /^[a-z0-9][a-z0-9-]{0,63}$/;
const DAY_TEXT = /^\d{4}-\d{2}-\d{2}$/;
const FORBIDDEN: { [key: string]: boolean } = {
  password: true, token: true, secret: true, authorization: true
};

const OPS: { [key: string]: string } = {
  '>': 'gt', '>=': 'gte', '<': 'lt', '<=': 'lte',
  '=': 'eq', '==': 'eq', 'gt': 'gt', 'gte': 'gte',
  'lt': 'lt', 'lte': 'lte', 'eq': 'eq', 'in': 'in'
};

const COMBINE: { [key: string]: string } = {
  all: 'all', any: 'any', and: 'all', or: 'any'
};

// What each condition may compare. `bag` is a list on the request.
// `critical` allows an empty value list, which means any critical
// indicator. `window` carries a window object instead of values.
const TYPES: { [key: string]: { kind: string, ops: string[] } } = {
  'risk.score': { kind: 'double', ops: ['gt', 'gte', 'lt', 'lte', 'eq'] },
  'risk.level': { kind: 'string', ops: ['eq', 'in'] },
  'risk.user': { kind: 'string', ops: ['eq', 'in'] },
  'risk.indicator': { kind: 'bag', ops: ['in', 'eq'] },
  'risk.indicator.critical': { kind: 'critical', ops: ['in', 'eq'] },
  'time.window': { kind: 'window', ops: [] },
  'application.id': { kind: 'string', ops: ['eq', 'in'] },
  'application.classification': { kind: 'string', ops: ['eq', 'in'] },
  'application.sensitivity': { kind: 'string', ops: ['eq', 'in'] },
  'resource.id': { kind: 'string', ops: ['eq', 'in'] },
  'audience': { kind: 'bag', ops: ['in', 'eq'] },
  'scope': { kind: 'bag', ops: ['in', 'eq'] },
  'operation': { kind: 'string', ops: ['eq', 'in'] },
  'protocol': { kind: 'string', ops: ['eq', 'in'] },
  'flow': { kind: 'string', ops: ['eq', 'in'] },
  'interactive': { kind: 'boolean', ops: ['eq'] },
  'amr': { kind: 'bag', ops: ['in', 'eq'] },
  'acr': { kind: 'string', ops: ['eq', 'in'] },
  'mfa.performed': { kind: 'boolean', ops: ['eq'] },
  'mfa.origin': { kind: 'string', ops: ['eq', 'in'] },
  'freshness': { kind: 'integer', ops: ['gt', 'gte', 'lt', 'lte', 'eq'] },
  'network.cidr': { kind: 'network', ops: ['in', 'eq'] },
  'network.country': { kind: 'string', ops: ['eq', 'in'] },
  'device.registered': { kind: 'boolean', ops: ['eq'] },
  'device.compliant': { kind: 'boolean', ops: ['eq'] },
  'device.platform': { kind: 'string', ops: ['eq', 'in'] },
  'identity.group': { kind: 'bag', ops: ['in', 'eq'] },
  'identity.role': { kind: 'bag', ops: ['in', 'eq'] },
  'identity.attribute': { kind: 'attribute', ops: ['in', 'eq'] },
  'identity.kind': { kind: 'string', ops: ['eq', 'in'] },
  'session.age': { kind: 'integer', ops: ['gt', 'gte', 'lt', 'lte', 'eq'] },
  'federation.federated': { kind: 'boolean', ops: ['eq'] },
  'federation.idp': { kind: 'string', ops: ['eq', 'in'] },
  'delegation.delegated': { kind: 'boolean', ops: ['eq'] },
  'delegation.actor': { kind: 'string', ops: ['eq', 'in'] },
  'signal.type': { kind: 'bag', ops: ['in', 'eq'] }
};

/**
 * Checks and normalizes a conditional access document.
 */
class CaDocument {
  /**
   * Walks a value and names every forbidden key and every `trusted: true`.
   *
   * A string value "token" is not a key and is left alone.
   *
   * @param value - the document or the hypothetical context
   * @param errors - sentences appended here
   */
  static scan(value: unknown, errors: string[]): void {
    log.debug('Entering CaDocument.scan().');
    CaDocument.walk(value, errors);
    log.debug('Leaving CaDocument.scan(). ' + errors.length);
  }

  /**
   * Checks one document.
   *
   * @param raw - what the caller sent
   * @returns `{ ok, policy }` or `{ ok: false, errors }`
   */
  static check(raw: unknown): Json {
    log.debug('Entering CaDocument.check().');
    const errors: string[] = [];
    CaDocument.scan(raw, errors);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      errors.push('A policy document is an object.');
      log.debug('Leaving CaDocument.check(). Not an object.');
      return { ok: false, errors: errors };
    }
    const body = raw as Json;
    const id = String(body.id == null ? '' : body.id).trim();
    if (!ID_TEXT.test(id)) {
      errors.push('A policy id is one to sixty-four characters: a ' +
                  'lower-case letter or digit, then letters, digits or ' +
                  'hyphens.');
    }
    const name = String(body.name == null ? '' : body.name).trim();
    if (!name || name.length > 200) {
      errors.push('A policy needs a name of at most 200 characters.');
    }
    const mode = CaDocument.oneOf(body.mode, 'enforce',
      ['enforce', 'report-only', 'audit-only'], 'mode', errors);
    const effect = CaDocument.oneOf(body.effect, 'deny',
      ['deny', 'permit'], 'effect', errors);
    const combine = COMBINE[String(body.combine == null ? 'all' :
      body.combine).trim().toLowerCase()];
    if (!combine) {
      errors.push('combine is all or any.');
    }
    const onIndeterminate = CaDocument.oneOf(
      body.onIndeterminate, 'deny',
      ['deny', 'continue', 'permit'], 'onIndeterminate', errors);
    let priority = 100;
    if (body.priority !== undefined && body.priority !== null) {
      const number = Number(body.priority);
      if (!isFinite(number) || Math.floor(number) !== number) {
        errors.push('priority is a whole number.');
      } else {
        priority = number;
      }
    }
    const notBefore = CaDocument.day(body.notBefore, 'notBefore', errors);
    const notAfter = CaDocument.day(body.notAfter, 'notAfter', errors);
    let zone = 'UTC';
    if (body.zone !== undefined && body.zone !== null && body.zone !== '') {
      zone = String(body.zone).trim();
      if (!CaTime.zoneOk(zone)) {
        errors.push('The policy zone is not an IANA time zone. It is ' +
                    'not the server\'s local zone either: an unrecognised ' +
                    'zone is refused.');
      }
    }
    const enabled = body.enabled === undefined ? true : body.enabled === true;
    if (body.enabled !== undefined && typeof body.enabled !== 'boolean') {
      errors.push('enabled is true or false.');
    }
    const conditions = CaDocument.conditions(body.conditions, errors);
    const actions = CaDocument.actions(body.actions, errors);
    const assignments = CaDocument.lists(body.assignments, [
      'subjects', 'groups', 'roles', 'applications', 'resources'
    ], 'assignments', errors);
    const exclusions = CaDocument.lists(body.exclusions, [
      'subjects', 'groups'
    ], 'exclusions', errors);
    if (errors.length) {
      log.debug('Leaving CaDocument.check(). Refused.');
      return { ok: false, errors: errors };
    }
    log.debug('Leaving CaDocument.check().');
    return {
      ok: true,
      policy: {
        id: id, name: name, enabled: enabled, mode: mode,
        effect: effect, priority: priority,
        notBefore: notBefore, notAfter: notAfter, zone: zone,
        assignments: assignments, exclusions: exclusions,
        combine: combine || 'all',
        onIndeterminate: onIndeterminate,
        conditions: conditions, actions: actions
      }
    };
  }

  /**
   * The condition types this service compiles. An unknown type is a
   * refusal at save, not a hook evaluation can extend.
   *
   * @param type - the type a document named
   * @returns whether it is compiled
   */
  static knownType(type: string): boolean {
    log.debug('Entering CaDocument.knownType().');
    log.debug('Leaving CaDocument.knownType().');
    return !!TYPES[type];
  }

  // The walk. Named so the catch and the recursion have a name; the
  // public method is scan().
  private static walk(value: unknown, errors: string[]): void {
    log.debug('Entering CaDocument.walk().');
    if (!value || typeof value !== 'object') {
      log.debug('Leaving CaDocument.walk(). A leaf.');
      return;
    }
    if (Array.isArray(value)) {
      value.forEach(function (one) {
        CaDocument.walk(one, errors);
      });
      log.debug('Leaving CaDocument.walk(). A list.');
      return;
    }
    Object.keys(value as Json).forEach(function (key) {
      const low = key.toLowerCase();
      if (FORBIDDEN[low]) {
        errors.push('A document may not carry a "' + key + '" field.');
      }
      if (low === 'trusted' && (value as Json)[key] === true) {
        errors.push('A document may not claim that it is trusted. ' +
                    'Facts are taken from the server, not from the caller.');
      }
      CaDocument.walk((value as Json)[key], errors);
    });
    log.debug('Leaving CaDocument.walk().');
  }

  private static oneOf(value: unknown, fallback: string, allowed: string[],
                       label: string, errors: string[]): string {
    log.debug('Entering CaDocument.oneOf().');
    if (value === undefined || value === null || value === '') {
      log.debug('Leaving CaDocument.oneOf(). The default.');
      return fallback;
    }
    const text = String(value).trim().toLowerCase();
    if (allowed.indexOf(text) < 0) {
      errors.push(label + ' is one of: ' + allowed.join(', ') + '.');
      log.debug('Leaving CaDocument.oneOf(). Refused.');
      return fallback;
    }
    log.debug('Leaving CaDocument.oneOf().');
    return text;
  }

  private static day(value: unknown, label: string,
                     errors: string[]): string {
    log.debug('Entering CaDocument.day().');
    if (value === undefined || value === null || value === '') {
      log.debug('Leaving CaDocument.day(). None.');
      return '';
    }
    const text = String(value).trim();
    if (!DAY_TEXT.test(text)) {
      errors.push(label + ' is a calendar date, YYYY-MM-DD, in UTC.');
      log.debug('Leaving CaDocument.day(). Not a date.');
      return '';
    }
    log.debug('Leaving CaDocument.day().');
    return text;
  }

  private static conditions(value: unknown, errors: string[]): Json[] {
    log.debug('Entering CaDocument.conditions().');
    if (value === undefined || value === null) {
      log.debug('Leaving CaDocument.conditions(). None.');
      return [];
    }
    if (!Array.isArray(value)) {
      errors.push('conditions is a list.');
      log.debug('Leaving CaDocument.conditions(). Not a list.');
      return [];
    }
    if (value.length > 64) {
      errors.push('A policy has at most 64 conditions.');
    }
    const out: Json[] = [];
    value.forEach(function (one, index) {
      const built = CaDocument.condition(one, index, errors);
      if (built) {
        out.push(built);
      }
    });
    log.debug('Leaving CaDocument.conditions(). ' + out.length);
    return out;
  }

  private static condition(raw: unknown, index: number,
                           errors: string[]): Json {
    log.debug('Entering CaDocument.condition().');
    const where = 'conditions[' + index + ']';
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      errors.push(where + ' is an object.');
      log.debug('Leaving CaDocument.condition(). Not an object.');
      return null;
    }
    const body = raw as Json;
    const type = String(body.type == null ? '' : body.type).trim();
    const spec = TYPES[type];
    if (!spec) {
      errors.push(where + ' has an unknown type.');
      log.debug('Leaving CaDocument.condition(). Unknown type.');
      return null;
    }
    const onMissing = CaDocument.oneOf(body.onMissing, 'unknown',
      ['unknown', 'not-applicable', 'match', 'no-match', 'permit'],
      where + '.onMissing', errors);
    const negate = body.negate === true;
    if (body.negate !== undefined && typeof body.negate !== 'boolean') {
      errors.push(where + '.negate is true or false.');
    }
    if (spec.kind === 'window') {
      const window = CaDocument.window(body, where, errors);
      log.debug('Leaving CaDocument.condition(). A window.');
      return window ? {
        type: type, op: '', values: [], negate: negate,
        onMissing: onMissing, window: window
      } : null;
    }
    let op = '';
    if (spec.kind === 'critical' &&
        (body.values === undefined ||
         (Array.isArray(body.values) && body.values.length === 0)) &&
        (body.op === undefined || body.op === null || body.op === '')) {
      op = 'in';
    } else {
      op = OPS[String(body.op == null ? '' : body.op).trim().toLowerCase()] ||
        '';
      if (!op || spec.ops.indexOf(op) < 0) {
        errors.push(where + ' does not accept that operator.');
      }
    }
    const values = CaDocument.values(body.values, spec.kind, where, errors);
    log.debug('Leaving CaDocument.condition().');
    return {
      type: type, op: op, values: values, negate: negate,
      onMissing: onMissing, window: null
    };
  }

  private static values(raw: unknown, kind: string, where: string,
                        errors: string[]): string[] {
    log.debug('Entering CaDocument.values().');
    const list = raw === undefined || raw === null ? [] :
      (Array.isArray(raw) ? raw : [raw]);
    if (list.length > 64) {
      errors.push(where + ' has at most 64 values.');
    }
    if (kind === 'critical' && list.length === 0) {
      log.debug('Leaving CaDocument.values(). Any critical indicator.');
      return [];
    }
    if (list.length === 0) {
      errors.push(where + ' needs at least one value.');
      log.debug('Leaving CaDocument.values(). Empty.');
      return [];
    }
    const out: string[] = [];
    list.forEach(function (one) {
      const text = CaDocument.oneValue(one, kind, where, errors);
      if (text !== null) {
        out.push(text);
      }
    });
    log.debug('Leaving CaDocument.values(). ' + out.length);
    return out;
  }

  private static oneValue(raw: unknown, kind: string, where: string,
                          errors: string[]): string | null {
    log.debug('Entering CaDocument.oneValue().');
    if (kind === 'boolean') {
      if (raw === true || raw === 'true') {
        log.debug('Leaving CaDocument.oneValue(). true.');
        return 'true';
      }
      if (raw === false || raw === 'false') {
        log.debug('Leaving CaDocument.oneValue(). false.');
        return 'false';
      }
      errors.push(where + ' takes true or false.');
      log.debug('Leaving CaDocument.oneValue(). Not a boolean.');
      return null;
    }
    if (kind === 'integer') {
      const number = Number(raw);
      if (!isFinite(number) || Math.floor(number) !== number || number < 0) {
        errors.push(where + ' takes a whole number of seconds.');
        log.debug('Leaving CaDocument.oneValue(). Not an integer.');
        return null;
      }
      log.debug('Leaving CaDocument.oneValue().');
      return String(number);
    }
    if (kind === 'double') {
      const number = Number(raw);
      if (!isFinite(number)) {
        errors.push(where + ' takes a number.');
        log.debug('Leaving CaDocument.oneValue(). Not a number.');
        return null;
      }
      log.debug('Leaving CaDocument.oneValue().');
      return String(number);
    }
    if (kind === 'network') {
      const named = CaNetwork.named(raw);
      if (!named) {
        errors.push(where + ' takes a named network, name=address/prefix.');
        log.debug('Leaving CaDocument.oneValue(). Not a network.');
        return null;
      }
      log.debug('Leaving CaDocument.oneValue().');
      return named.name + '=' + named.cidr;
    }
    if (kind === 'attribute') {
      let text = '';
      if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
        const row = raw as Json;
        text = String(row.name == null ? '' : row.name).trim() + '=' +
          String(row.value == null ? '' : row.value).trim();
      } else {
        text = String(raw == null ? '' : raw).trim();
      }
      if (text.indexOf('=') <= 0) {
        errors.push(where + ' takes an attribute as name=value.');
        log.debug('Leaving CaDocument.oneValue(). Not an attribute.');
        return null;
      }
      log.debug('Leaving CaDocument.oneValue().');
      return text;
    }
    const text = String(raw == null ? '' : raw).trim();
    if (!text || text.length > 200) {
      errors.push(where + ' has an empty value.');
      log.debug('Leaving CaDocument.oneValue(). Empty.');
      return null;
    }
    log.debug('Leaving CaDocument.oneValue().');
    return text;
  }

  private static window(body: Json, where: string, errors: string[]): Json {
    log.debug('Entering CaDocument.window().');
    const raw = (body.window && typeof body.window === 'object') ?
      body.window :
      (Array.isArray(body.values) ? body.values[0] : null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      errors.push(where + ' needs a window, with a zone, a start and an end.');
      log.debug('Leaving CaDocument.window(). Missing.');
      return null;
    }
    const zone = String(raw.zone == null ? '' : raw.zone).trim();
    if (!CaTime.zoneOk(zone)) {
      errors.push(where + ' needs an IANA time zone. A missing zone is ' +
                  'not filled from the server clock.');
    }
    const start = CaTime.minutesOf(raw.start);
    const end = CaTime.minutesOf(raw.end);
    if (start === null || end === null) {
      errors.push(where + ' start and end are HH:MM, or minutes from ' +
                  'midnight.');
    }
    const days: number[] = [];
    const dayList = raw.days === undefined || raw.days === null ? [] : raw.days;
    if (!Array.isArray(dayList)) {
      errors.push(where + '.days is a list of days, 0 for Sunday through ' +
                  '6 for Saturday. An empty list is every day.');
    } else {
      dayList.forEach(function (one: unknown) {
        const day = Number(one);
        if (!isFinite(day) || Math.floor(day) !== day || day < 0 || day > 6) {
          errors.push(where + '.days has a day outside 0..6.');
        } else if (days.indexOf(day) < 0) {
          days.push(day);
        }
      });
    }
    const holidays: string[] = [];
    const holidayList = raw.holidays || [];
    if (!Array.isArray(holidayList)) {
      errors.push(where + '.holidays is a list of YYYY-MM-DD dates.');
    } else {
      holidayList.forEach(function (one: unknown) {
        const text = String(one == null ? '' : one).trim();
        if (!DAY_TEXT.test(text)) {
          errors.push(where + '.holidays has a date that is not YYYY-MM-DD.');
        } else if (holidays.indexOf(text) < 0) {
          holidays.push(text);
        }
      });
    }
    const polarity = CaDocument.oneOf(raw.polarity, 'deny',
      ['deny', 'allow'], where + '.polarity', errors);
    const onHoliday = CaDocument.oneOf(raw.onHoliday, 'match',
      ['match', 'skip'], where + '.onHoliday', errors);
    const notBefore = CaDocument.day(raw.notBefore,
      where + '.notBefore', errors);
    const notAfter = CaDocument.day(raw.notAfter, where + '.notAfter', errors);
    if (!zone || start === null || end === null) {
      log.debug('Leaving CaDocument.window(). Incomplete.');
      return null;
    }
    log.debug('Leaving CaDocument.window().');
    return {
      zone: zone, days: days, start: start, end: end,
      polarity: polarity, holidays: holidays, onHoliday: onHoliday,
      notBefore: notBefore, notAfter: notAfter
    };
  }

  private static actions(value: unknown, errors: string[]): Json[] {
    log.debug('Entering CaDocument.actions().');
    if (value === undefined || value === null) {
      log.debug('Leaving CaDocument.actions(). None.');
      return [];
    }
    if (!Array.isArray(value)) {
      errors.push('actions is a list.');
      log.debug('Leaving CaDocument.actions(). Not a list.');
      return [];
    }
    if (value.length > 32) {
      errors.push('A policy has at most 32 actions.');
    }
    const out: Json[] = [];
    value.forEach(function (one, index) {
      const built = CaDocument.action(one, index, errors);
      if (built) {
        out.push(built);
      }
    });
    log.debug('Leaving CaDocument.actions(). ' + out.length);
    return out;
  }

  private static action(raw: unknown, index: number, errors: string[]): Json {
    log.debug('Entering CaDocument.action().');
    const where = 'actions[' + index + ']';
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      errors.push(where + ' is an object.');
      log.debug('Leaving CaDocument.action(). Not an object.');
      return null;
    }
    const body = raw as Json;
    const type = String(body.type == null ? '' : body.type).trim();
    if (type === 'deny' || type === 'revoke-session') {
      log.debug('Leaving CaDocument.action(). ' + type);
      return { type: type };
    }
    if (type === 'step-up') {
      const factor = String(body.factor == null ? 'mfa' : body.factor).trim();
      if (['mfa', 'phr', 'acr'].indexOf(factor) < 0) {
        errors.push(where + ' factor is mfa, phr or acr.');
        log.debug('Leaving CaDocument.action(). Bad factor.');
        return null;
      }
      const acr = String(body.acr == null ? '' : body.acr).trim();
      log.debug('Leaving CaDocument.action(). A step-up.');
      return { type: type, factor: factor, acr: acr };
    }
    if (type === 'restrict-session') {
      const age = Number(body.maxAgeSeconds);
      if (!isFinite(age) || Math.floor(age) !== age || age <= 0) {
        errors.push(where + ' maxAgeSeconds is a positive whole number.');
        log.debug('Leaving CaDocument.action(). Bad age.');
        return null;
      }
      log.debug('Leaving CaDocument.action(). A session cap.');
      return { type: type, maxAgeSeconds: age };
    }
    if (type === 'restrict-token') {
      let lifetime: number | null = null;
      if (body.maxLifetimeSeconds !== undefined &&
          body.maxLifetimeSeconds !== null) {
        const seconds = Number(body.maxLifetimeSeconds);
        if (!isFinite(seconds) || Math.floor(seconds) !== seconds ||
            seconds <= 0) {
          errors.push(where + ' maxLifetimeSeconds is a positive whole ' +
                      'number.');
        } else {
          lifetime = seconds;
        }
      }
      let scopes: string[] | null = null;
      if (body.scopes !== undefined && body.scopes !== null) {
        if (!Array.isArray(body.scopes)) {
          errors.push(where + ' scopes is a list.');
        } else {
          scopes = body.scopes.map(function (one: unknown) {
            return String(one == null ? '' : one).trim();
          }).filter(function (one: string) {
            return !!one;
          });
        }
      }
      if (lifetime === null && scopes === null) {
        errors.push(where + ' names a lifetime, a scope list, or both.');
        log.debug('Leaving CaDocument.action(). Empty restriction.');
        return null;
      }
      log.debug('Leaving CaDocument.action(). A token cap.');
      return {
        type: type, maxLifetimeSeconds: lifetime, scopes: scopes
      };
    }
    errors.push(where + ' is not an action this service applies.');
    log.debug('Leaving CaDocument.action(). Unknown.');
    return null;
  }

  private static lists(raw: unknown, keys: string[], label: string,
                       errors: string[]): Json {
    log.debug('Entering CaDocument.lists().');
    const out: Json = {};
    keys.forEach(function (key) {
      out[key] = [];
    });
    if (raw === undefined || raw === null) {
      log.debug('Leaving CaDocument.lists(). None.');
      return out;
    }
    if (typeof raw !== 'object' || Array.isArray(raw)) {
      errors.push(label + ' is an object.');
      log.debug('Leaving CaDocument.lists(). Not an object.');
      return out;
    }
    keys.forEach(function (key) {
      const value = (raw as Json)[key];
      if (value === undefined || value === null) {
        return;
      }
      if (!Array.isArray(value)) {
        errors.push(label + '.' + key + ' is a list.');
        return;
      }
      value.forEach(function (one: unknown) {
        const text = String(one == null ? '' : one).trim();
        if (!text) {
          errors.push(label + '.' + key + ' has an empty entry.');
        } else if (out[key].indexOf(text) < 0) {
          out[key].push(text);
        }
      });
    });
    log.debug('Leaving CaDocument.lists().');
    return out;
  }
}

export = CaDocument;
