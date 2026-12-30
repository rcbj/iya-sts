// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_schemas.ts
//
// ---------------------------------------------------------------------------
// WHAT AN AGENT'S REQUESTS AND OUR ANSWERS TO THEM MUST LOOK LIKE (#3267).
//
// Each agent's entry holds JSON Schemas, in versions: `stsAgentRequestSchema`
// and `stsAgentResponseSchema`, one JSON value for each version. An agent's
// request that names a transaction is held to the newest one for its
// operation before anybody is asked, and so is this service's answer.
//
// WHAT IS A STANDARD'S AND WHAT IS OURS. The rules are JSON Schema 2020-12,
// about one RFC 9396 `authorization_details` object, whose `actions` and
// `identifier` are RFC 9396's own. The type `agent_transaction` and its other
// members are ours, and so is the wrapper a schema is stored in: operation,
// use, version, source, reason, at, by and digest. No specification says how
// an agent registration holds such a schema.
//
// A SCHEMA ONLY REFUSES. `agent_approvals.readTransaction()`, the delegation
// and the policy are asked as they were; what a schema lets through is let
// through by them too.
//
// NOBODY CHANGES A VERSION. `ProtectedFields.refusal()` refuses it
// at the directory, for every door and every role. A version is added by
// `store()` and by nothing else, under a claim on the agent, so two nodes
// never give two schemas one number.
//
// A GENERATED VERSION FOLLOWS WHAT THE AGENT MAY DO. `ensure()` makes the
// next one when the delegations name an operation or a resource the newest
// does not, or when an operation became consequential. It is asked again
// before each validation, so no request is checked with a stale one. It only
// goes one way (more resources, a reason required), which bounds how many
// there can be; what is no longer delegated the delegation itself refuses.
//
// AN OLDER AGENT'S MISSING REASON IS RECORDED AND NOT REFUSED: `reason` is
// `warn` in its schemas until a Security Administrator registers a version.
//
// WHAT CANNOT BE READ REFUSES, as unavailable. So does an answer of ours
// that is not what its schema says: that is our fault, so it is logged, the
// agent is told nothing of it and no approval is spent.
//
// A library (rule 3): no route, no timer, no slot.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import CommonProperties = require('./properties');
import PatternSafety = require('./pattern_safety');
import realms = require('./realms');

type Json = any;

const DRAFT = 'https://json-schema.org/draft/2020-12/schema';

const TYPE = 'agent_transaction';

/** The operation of a schema that is for every operation. */
const ANY = '*';

type Use = 'request' | 'issued' | 'pending' | 'result';

const USES: ReadonlyArray<string> =
  Object.freeze(['request', 'issued', 'pending', 'result']);

/** Weakest first. A generated version never goes back. */
const REASONS: ReadonlyArray<string> =
  Object.freeze(['none', 'warn', 'required']);

const SOURCES: ReadonlyArray<string> =
  Object.freeze(['generated', 'administrator', 'mcp']);

const SERVICE = 'iya-sts';

const PAYMENT = ['payee', 'amount', 'currency'];

const DETAIL_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

const DETAIL_CAP = 10;

const SCALARS = ['string', 'number', 'integer', 'boolean'];

const FORMATS = ['date', 'date-time', 'uuid'];

// What a property of a closer schema may say, by the kind of value.
const PROPERTY_KEYWORDS = ['type', 'enum', 'const', 'minimum', 'maximum',
  'exclusiveMinimum', 'exclusiveMaximum', 'minLength', 'maxLength',
  'pattern', 'format', 'title', 'description'];

// Said by a tool for its own readers. They check nothing and are left out.
const ANNOTATIONS = ['$schema', '$id', 'default', 'examples', '$comment',
                     'deprecated', 'readOnly', 'writeOnly'];

const TOP_KEYWORDS = ['type', 'properties', 'required',
                      'additionalProperties', 'title', 'description'];

// A number as a detail writes it. Fifteen digits is what a JavaScript number
// holds exactly.
const NUMBER = /^-?(0|[1-9][0-9]{0,14})(\.[0-9]{1,8})?$/;

const UNAVAILABLE = 'What this operation requires could not be read. Try ' +
  'again.';

// Trying again never helps, so it is no 503.
const FULL = 'The agent holds as many schema versions as it can: ' +
  CommonProperties.AGENT_SCHEMA_MAX + ' for requests, ' +
  CommonProperties.AGENT_SCHEMA_MAX + ' for answers and ' +
  CommonProperties.AGENT_SCHEMA_TOTAL_MAX + ' characters in all, the last ' +
  'quarter for versions that a security administrator registers. The ' +
  'operation needs a new one.';

const NOT_DELEGATED = 'No delegation of the agent names that operation, or ' +
  'it is one the agent may never use.';

/** One stored version. */
interface Version {
  operation: string;
  use: Use;
  version: number;
  source: string;
  /** What a missing `details.reason` is: `none`, `warn` or `required`. */
  reason: string;
  at: string;
  by: string;
  digest: string;
  schema: Json;
}

/** What the register says about one operation of an agent now. */
interface Need {
  operation: string;
  resources: string[];
  consequential: boolean;
}

/** Which versions something was checked with. */
interface Used {
  request: { version: number, digest: string };
  issued: { version: number, digest: string };
  pending: { version: number, digest: string };
}

interface SchemaDeps {
  log: typeof helpers.log;
  agents(): Json;
  delegations(): Json;
  operations(): Json;
  // The classes of a stored chain, the one resolver's over the hosts of its
  // agents (#3584), or null when they could not be read.
  chainClasses(asking: Json): Json[] | null;
  lock(): Json;
  audit(): Json;
  now(): number;
  wait(ms: number): Promise<void>;
  /** This service's answer about a transaction, as far as it is known. */
  answer(use: string, transaction: Json): Json;
}

// Compiled validators by digest, the oldest one out first. A digest covers
// the schema, so one compiled here is right whatever any other process does.
const compiled = new Map<string, Json>();

let ajv: Json = null;

/**
 * The versioned JSON Schemas on an agent's entry (#3267).
 */
class AgentSchemas {
  static readonly TYPE = TYPE;
  static readonly ANY = ANY;
  static readonly USES = USES;
  static readonly SOURCES = SOURCES;
  static readonly CODE_INVALID = 'STS-AGENT-0852';
  static readonly CODE_UNAVAILABLE = 'STS-AGENT-0853';
  static readonly CODE_ANSWER = 'STS-AGENT-0854';
  static readonly CODE_REJECTED = 'STS-AGENT-0855';
  static readonly CODE_FULL = 'STS-AGENT-0856';
  static readonly CODE_NEARLY_FULL = 'STS-AGENT-0857';
  static readonly CODE_NO_REASON = 'STS-AGENT-0859';
  static readonly LOCK_SCOPE = 'agent-schema';

  private readonly deps: SchemaDeps;

  // The runs of `ensure()` in progress, by realm and agent, so requests of
  // one process wait for one run instead of for a claim.
  private readonly running = new Map<string, Promise<Json>>();

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<SchemaDeps>) {
    this.deps = Object.assign(AgentSchemas.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentSchemas.constructor().");
    this.deps.log.debug("Leaving AgentSchemas.constructor().");
  }

  /**
   * The registers, the claim and the audit log, each asked when it is used.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): SchemaDeps {
    helpers.log.debug("Entering AgentSchemas.defaultDeps().");
    helpers.log.debug("Leaving AgentSchemas.defaultDeps().");
    return {
      log: helpers.log,
      agents: (): Json => require('./agents'),
      delegations: (): Json => require('./agent_delegations'),
      operations: (): Json => require('./agent_operations'),
      chainClasses: (asking: Json): Json[] | null =>
        require('./agent_question').classesFor(asking),
      lock: (): Json => require('./registration_lock'),
      audit: (): Json => require('./audit'),
      now: (): number => Date.now(),
      wait: (ms: number): Promise<void> => new Promise(function (done) {
        setTimeout(done, ms);
      }),
      answer: AgentSchemas.answerOf
    };
  }

  // -------------------------------------------------------------------------
  // The schemas this service writes.
  // -------------------------------------------------------------------------

  /**
   * One transaction, as a schema of its `authorization_details` object.
   *
   * @param operation - the operation, or `*`
   * @param resources - the resources it may be on, or null for any
   * @param details - the schema of `details`, or null for the general one
   * @param reason - whether anything but a payment has to say why
   * @returns the schema
   */
  static envelope(operation: string, resources: string[] | null,
      details: Json, reason: boolean): Json {
    helpers.log.debug("Entering AgentSchemas.envelope(). " + operation);
    const text = function (longest: number): Json {
      return { type: 'string', minLength: 1, maxLength: longest };
    };
    const identifier: Json = text(512);
    if (resources) {
      // A resource that is an address covers what is beneath it, as the
      // delegation policy compares them (`xacml/agent_verdicts.ts`).
      const beneath = resources.filter((one) =>
        /^https?:\/\/[^?#]+$/.test(one)).map((one) => ({ pattern: '^' +
        one.replace(/\/$/, '').replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&') +
        '\\/' }));
      identifier.anyOf = [{ enum: resources.slice().sort() }]
        .concat(beneath as Json);
    }
    const out: Json = {
      type: 'object',
      properties: {
        type: { const: TYPE },
        transaction_id: text(128),
        actions: { type: 'array', minItems: 1, maxItems: 1,
                   items: operation === ANY ? text(128)
                     : { const: operation } },
        identifier: identifier,
        details: details || { type: 'object', minProperties: 1,
          maxProperties: DETAIL_CAP, additionalProperties: text(256) },
        payee: text(256),
        amount: { type: 'string',
          pattern: '^(0|[1-9][0-9]{0,17})(\\.[0-9]{1,8})?$' },
        currency: { type: 'string', pattern: '^[A-Z]{3}$' }
      },
      required: ['type', 'transaction_id', 'actions', 'identifier']
        .concat(details && (details.required || []).length
          ? ['details'] : []),
      dependentRequired: { payee: ['amount', 'currency'],
        amount: ['payee', 'currency'], currency: ['payee', 'amount'] },
      additionalProperties: false
    };
    if (reason) {
      out.anyOf = [{ required: ['payee'] }, { required: ['details'],
        properties: { details: { required: ['reason'] } } }];
    }
    helpers.log.debug("Leaving AgentSchemas.envelope().");
    return Object.assign({ $schema: DRAFT }, out);
  }

  // Our answer when a token is issued: RFC 9396 section 7's member, with the
  // transaction that was approved and nothing beside it.
  private static issued(operation: string): Json {
    helpers.log.debug("Entering AgentSchemas.issued().");
    const detail = AgentSchemas.envelope(operation, null, null, false);
    delete detail.$schema;
    helpers.log.debug("Leaving AgentSchemas.issued().");
    return { $schema: DRAFT, type: 'object', properties: {
      authorization_details: { type: 'array', minItems: 1, maxItems: 1,
                               items: detail } },
      required: ['authorization_details'], additionalProperties: false };
  }

  // Our answer while a person has not answered: CIBA's and RFC 8628's error.
  private static pending(): Json {
    helpers.log.debug("Entering AgentSchemas.pending().");
    helpers.log.debug("Leaving AgentSchemas.pending().");
    return { $schema: DRAFT, type: 'object', properties: {
      error: { const: 'authorization_pending' } },
      required: ['error'], additionalProperties: false };
  }

  /**
   * This service's answer about a transaction, as far as it is known before
   * anybody is asked and before anything is issued.
   *
   * @param use - `issued` or `pending`
   * @param transaction - the transaction
   * @returns the members of the answer
   */
  static answerOf(use: string, transaction: Json): Json {
    helpers.log.debug("Entering AgentSchemas.answerOf(). " + use);
    const out = use === 'pending' ? { error: 'authorization_pending' }
      : { authorization_details: [Object.assign({ type: TYPE },
                                                transaction)] };
    helpers.log.debug("Leaving AgentSchemas.answerOf().");
    return out;
  }

  // -------------------------------------------------------------------------
  // The stored values.
  // -------------------------------------------------------------------------

  /**
   * The digest of a version: SHA-256, base64url, of the JSON text of
   * `[operation, use, version, source, reason, schema]`.
   *
   * @param one - the version
   * @returns the digest
   */
  static digestOf(one: Omit<Version, 'digest' | 'at' | 'by'>): string {
    helpers.log.debug("Entering AgentSchemas.digestOf().");
    const out = stsCrypto.digest('sha256', JSON.stringify([one.operation,
      one.use, one.version, one.source, one.reason, one.schema]),
      'base64url');
    helpers.log.debug("Leaving AgentSchemas.digestOf().");
    return out;
  }

  // A version, numbered and with its digest.
  private static made(use: Use, operation: string, version: number,
      source: string, reason: string, schema: Json, at: string,
      by: string): Version {
    helpers.log.debug("Entering AgentSchemas.made().");
    const one = { operation: operation, use: use, version: version,
                  source: source, reason: reason, schema: schema };
    helpers.log.debug("Leaving AgentSchemas.made().");
    return { operation: operation, use: use, version: version,
             source: source, reason: reason, at: at, by: by,
             digest: AgentSchemas.digestOf(one), schema: schema };
  }

  /**
   * An agent's stored versions, oldest first.
   *
   * @param held - the agent, as the register holds it
   * @returns the versions
   * @throws when any of them cannot be read, or is not what its digest says
   */
  static read(held: { requestSchemas: string[], responseSchemas: string[] }):
      Version[] {
    helpers.log.debug("Entering AgentSchemas.read().");
    const take = function (text: string, request: boolean): Version {
      const one = JSON.parse(text);
      if (!one || typeof one !== 'object' || typeof one.operation !==
          'string' || !one.operation || USES.indexOf(one.use) < 0 ||
          (one.use === 'request') !== request ||
          !Number.isInteger(one.version) || one.version < 1 ||
          REASONS.indexOf(one.reason) < 0 || !one.schema ||
          typeof one.schema !== 'object' ||
          one.digest !== AgentSchemas.digestOf(one)) {
        throw new Error('a stored schema is not what its digest says');
      }
      return one;
    };
    const out = held.requestSchemas.map((one) => take(one, true))
      .concat(held.responseSchemas.map((one) => take(one, false)));
    out.sort(function (a, b) {
      return a.version - b.version || (a.at < b.at ? -1 : a.at > b.at ? 1
        : (a.digest < b.digest ? -1 : 1));
    });
    helpers.log.debug("Leaving AgentSchemas.read(). " + out.length);
    return out;
  }

  /**
   * The newest version for one operation and use.
   *
   * @param all - the versions, oldest first
   * @param use - the use
   * @param operation - the operation, or `*`
   * @returns it, or null
   */
  static newest(all: Version[], use: string, operation: string):
      Version | null {
    helpers.log.debug("Entering AgentSchemas.newest().");
    const mine = all.filter((one) => one.use === use &&
      one.operation === operation);
    helpers.log.debug("Leaving AgentSchemas.newest(). " + mine.length);
    return mine[mine.length - 1] || null;
  }

  /**
   * The versions an agent is registered with: the general request, and this
   * service's two answers. They are stored in the write that makes the
   * agent.
   *
   * @param reason - `required`, or `warn` for an agent that was there before
   *   its schemas
   * @param now - the clock
   * @returns the versions
   */
  static first(reason: string, now: number): Version[] {
    helpers.log.debug("Entering AgentSchemas.first().");
    const at = new Date(now).toISOString();
    const make = function (use: Use, schema: Json): Version {
      return AgentSchemas.made(use, ANY, 1, 'generated', reason, schema, at,
                               SERVICE);
    };
    helpers.log.debug("Leaving AgentSchemas.first().");
    return [make('request', AgentSchemas.envelope(ANY, null, null, false)),
      make('issued', AgentSchemas.issued(ANY)),
      make('pending', AgentSchemas.pending())];
  }

  /**
   * Versions as the two attributes hold them.
   *
   * @param versions - the versions
   * @returns the values
   */
  static values(versions: Version[]):
      { request: string[], response: string[] } {
    helpers.log.debug("Entering AgentSchemas.values().");
    const text = function (request: boolean): string[] {
      return versions.filter((one) => (one.use === 'request') === request)
        .map((one) => JSON.stringify(one));
    };
    helpers.log.debug("Leaving AgentSchemas.values().");
    return { request: text(true), response: text(false) };
  }

  // The resources a request schema names, or null where it names none.
  private static resourcesOf(one: Version): string[] | null {
    helpers.log.debug("Entering AgentSchemas.resourcesOf().");
    const listed = one.schema.properties.identifier.anyOf;
    helpers.log.debug("Leaving AgentSchemas.resourcesOf().");
    return listed ? listed[0].enum : null;
  }

  /**
   * The versions missing for one operation, or none.
   *
   * @param all - what is stored
   * @param need - what the register says now
   * @param now - the clock
   * @returns the versions to add
   */
  static missing(all: Version[], need: Need, now: number): Version[] {
    helpers.log.debug("Entering AgentSchemas.missing(). " + need.operation);
    const at = new Date(now).toISOString();
    const out: Version[] = [];
    const mine = all.filter((one) => one.use === 'request' &&
      one.operation === need.operation);
    const current = mine[mine.length - 1] || null;
    const general = AgentSchemas.newest(all, 'request', ANY);
    const wanted = !need.consequential ? 'none'
      : (general && general.reason === 'warn' ? 'warn' : 'required');
    const reason = current && REASONS.indexOf(current.reason) >
      REASONS.indexOf(wanted) ? current.reason : wanted;
    const named = current ? AgentSchemas.resourcesOf(current) : [];
    let resources: string[] | null = named === null ? null
      : Array.from(new Set(named.concat(need.resources))).sort();
    if (resources && (resources.length >
          CommonProperties.AGENT_SCHEMA_RESOURCES ||
        (named!.length !== resources.length &&
         mine.length >= CommonProperties.AGENT_SCHEMA_CLOSED_VERSIONS))) {
      resources = null;
    }
    if (!current || reason !== current.reason ||
        JSON.stringify(resources) !== JSON.stringify(named)) {
      const closer = current && current.source !== 'generated'
        ? current.schema.properties.details : null;
      out.push(AgentSchemas.made('request', need.operation,
        current ? current.version + 1 : 1,
        current ? current.source : 'generated', reason,
        AgentSchemas.envelope(need.operation, resources, closer
          ? AgentSchemas.withReason(closer, reason) : null,
          reason === 'required'), at, SERVICE));
    }
    if (!AgentSchemas.newest(all, 'issued', need.operation)) {
      out.push(AgentSchemas.made('issued', need.operation, 1, 'generated',
        'none', AgentSchemas.issued(need.operation), at, SERVICE));
    }
    helpers.log.debug("Leaving AgentSchemas.missing(). " + out.length);
    return out;
  }

  // A closed schema of details, with a `reason` a person can be told.
  private static withReason(details: Json, reason: string): Json {
    helpers.log.debug("Entering AgentSchemas.withReason().");
    helpers.log.debug("Leaving AgentSchemas.withReason().");
    return reason === 'none' || details.properties.reason ? details
      : Object.assign({}, details, { properties: Object.assign({},
        details.properties, { reason: { type: 'string', minLength: 1,
                                        maxLength: 256 } }) });
  }

  // -------------------------------------------------------------------------
  // Validation.
  // -------------------------------------------------------------------------

  // The compiled validator of a schema. One that does not compile throws.
  private static validator(digest: string, schema: Json): Json {
    helpers.log.debug("Entering AgentSchemas.validator().");
    let found = compiled.get(digest);
    if (!found) {
      if (!ajv) {
        // `any`: both are CommonJS modules whose types are ES defaults.
        const Ajv2020: Json = require('ajv/dist/2020');
        ajv = new Ajv2020({ strict: false, allErrors: false,
                            coerceTypes: false, addUsedSchema: false,
                            unicodeRegExp: true,
          code: { regExp: PatternSafety.ajvRegExp(PatternSafety.onceEach(
            function (line: string): void {
              helpers.log.warn(errorCodes.tag('STS-CORE-0196') +
                               'an agent\'s schema: ' + line);
            })) } });
        (require('ajv-formats') as Json)(ajv, FORMATS);
      }
      found = PatternSafety.refusing(ajv.compile(schema));
      // The instance keeps every schema it compiled; this map is the bound.
      ajv.removeSchema(schema);
      compiled.set(digest, found);
      if (compiled.size > CommonProperties.AGENT_SCHEMA_CACHE) {
        compiled.delete(compiled.keys().next().value as string);
      }
    }
    helpers.log.debug("Leaving AgentSchemas.validator().");
    return found;
  }

  /**
   * What is wrong with a value, as one sentence that names the member and
   * never repeats what was sent.
   *
   * @param one - the version it is held to
   * @param value - the value
   * @returns the sentence, or ''
   * @throws when the schema does not compile
   */
  static problem(one: Version, value: Json): string {
    helpers.log.debug("Entering AgentSchemas.problem().");
    const check = AgentSchemas.validator(one.digest, one.schema);
    if (check(value) === true) {
      helpers.log.debug("Leaving AgentSchemas.problem(). None.");
      return '';
    }
    const errors: Json[] = check.errors || [];
    const last = errors[errors.length - 1] || {};
    const at = String(last.instancePath || '').split('/').slice(1)
      .map((part) => part.replace(/~1/g, '/').replace(/~0/g, '~'));
    let out = (at.join('.') || 'the transaction') + ' is not what the ' +
      'operation takes.';
    if (last.keyword === 'required') {
      out = at.concat([String(last.params.missingProperty)]).join('.') +
        ' is required for the operation.';
    } else if (last.keyword === 'additionalProperties') {
      out = (at.length ? at.join('.') : 'The transaction') + ' has a member ' +
        'the operation does not take.';
    } else if (last.keyword === 'anyOf' && !at.length) {
      out = 'details.reason is required for the operation: say why.';
    }
    helpers.log.debug("Leaving AgentSchemas.problem(). " + last.keyword);
    return out;
  }

  /**
   * A transaction as its schema reads it. Every detail is text, so one the
   * schema calls a number or a boolean is read from its text, strictly. Text
   * that is not one stays text, which the schema refuses.
   *
   * @param one - the version
   * @param transaction - the transaction
   * @returns the `authorization_details` object to validate
   */
  static typed(one: Version, transaction: Json): Json {
    helpers.log.debug("Entering AgentSchemas.typed().");
    const out = Object.assign({ type: TYPE }, transaction);
    const said = one.schema.properties.details.properties || {};
    if (transaction.details) {
      out.details = {};
      Object.keys(transaction.details).forEach(function (name) {
        const text = transaction.details[name];
        const type = Object.prototype.hasOwnProperty.call(said, name)
          ? said[name].type : 'string';
        const number = (type === 'number' || type === 'integer') &&
          NUMBER.test(text) && text.replace(/[^0-9]/g, '').length <= 15;
        out.details[name] = number ? Number(text)
          : (type === 'boolean' && (text === 'true' || text === 'false')
            ? text === 'true' : text);
      });
    }
    helpers.log.debug("Leaving AgentSchemas.typed().");
    return out;
  }

  // The details the schema says nothing of, which a person is told of.
  private static uncheckedIn(one: Version, transaction: Json): string[] {
    helpers.log.debug("Entering AgentSchemas.uncheckedIn().");
    const said = one.schema.properties.details.properties || {};
    const out = Object.keys(transaction.details || {}).filter((name) =>
      !Object.prototype.hasOwnProperty.call(said, name));
    helpers.log.debug("Leaving AgentSchemas.uncheckedIn(). " + out.length);
    return out;
  }

  /**
   * A closer schema of `details`, from a JSON Schema somebody wrote: an MCP
   * tool's `inputSchema`, or an administrator's own. Details are names with
   * one text each, so only scalars can be said in them; an optional member
   * that is not one is left out, and cannot be sent.
   *
   * @param text - the schema, as JSON text
   * @returns `{ schema }`, or `{ error }`
   */
  static closer(text: unknown): { schema?: Json, error?: string } {
    helpers.log.debug("Entering AgentSchemas.closer().");
    const read = AgentSchemas.parsed(text);
    const given = read.schema || {};
    let error = read.error || AgentSchemas.keywordProblem(given,
      TOP_KEYWORDS, 'The schema');
    const properties: Json = given.properties || {};
    const required: Json = given.required || [];
    const out: Json = { type: 'object', properties: {}, required: [],
                        additionalProperties: false };
    if (!error && (given.type !== 'object' || !properties ||
        typeof properties !== 'object' || Array.isArray(properties) ||
        !Array.isArray(required) || required.some((name) =>
          !Object.prototype.hasOwnProperty.call(properties, name)))) {
      error = 'The schema must be of type object, and name every member it ' +
        'requires in properties.';
    }
    if (!error) {
      Object.keys(properties).forEach(function (name) {
        const one = AgentSchemas.scalar(name, properties[name]);
        if (one.schema) {
          out.properties[name] = one.schema;
        } else if (required.indexOf(name) >= 0 || one.fatal) {
          error = error || one.error || '';
        }
      });
      out.required = required.slice();
      if (!error && (!Object.keys(out.properties).length ||
          Object.keys(out.properties).length > DETAIL_CAP)) {
        error = 'The schema must have 1 to ' + DETAIL_CAP + ' members that ' +
          'are a text, a number or a boolean.';
      }
    }
    helpers.log.debug("Leaving AgentSchemas.closer(). " + !error);
    return error ? { error: error } : { schema: out };
  }

  // JSON text of a bounded length, as an object.
  private static parsed(text: unknown): { schema?: Json, error?: string } {
    helpers.log.debug("Entering AgentSchemas.parsed().");
    let schema: Json = null;
    if (typeof text === 'string' &&
        text.length <= CommonProperties.AGENT_SCHEMA_TEXT_MAX) {
      try {
        schema = JSON.parse(text);
      } catch (e) {
        helpers.log.debug("Caught in AgentSchemas.parsed(): " +
          ((e && (e as Error).message) || e));
      }
    }
    const good = !!schema && typeof schema === 'object' &&
      !Array.isArray(schema);
    helpers.log.debug("Leaving AgentSchemas.parsed(). " + good);
    return good ? { schema: schema } : { error: 'The schema must be a JSON ' +
      'object, as text of at most ' + CommonProperties.AGENT_SCHEMA_TEXT_MAX +
      ' characters.' };
  }

  // The first keyword a schema may not use, as a sentence.
  private static keywordProblem(node: Json, allowed: string[],
      where: string): string {
    helpers.log.debug("Entering AgentSchemas.keywordProblem().");
    const bad = Object.keys(node).filter((name) =>
      allowed.indexOf(name) < 0 && ANNOTATIONS.indexOf(name) < 0)[0];
    helpers.log.debug("Leaving AgentSchemas.keywordProblem(). " + !!bad);
    return bad ? where + ' uses "' + bad.slice(0, 40) + '". It may use only ' +
      allowed.join(', ') + '.' : '';
  }

  // One member of a closer schema. `fatal` is one that would check less than
  // it says if it were left out in silence.
  private static scalar(name: string, node: Json):
      { schema?: Json, error?: string, fatal?: boolean } {
    helpers.log.debug("Entering AgentSchemas.scalar().");
    const where = 'The member "' + String(name).slice(0, 64) + '"';
    if (!node || typeof node !== 'object' || Array.isArray(node) ||
        SCALARS.indexOf(node.type) < 0) {
      helpers.log.debug("Leaving AgentSchemas.scalar(). Not a scalar.");
      return { error: where + ' must have the type string, number, integer ' +
        'or boolean. A transaction\'s details hold nothing else.' };
    }
    let error = AgentSchemas.keywordProblem(node, PROPERTY_KEYWORDS, where);
    if (!DETAIL_NAME.test(name) || PAYMENT.indexOf(name.toLowerCase()) >= 0) {
      error = where + ' cannot be a detail: a name is a letter and up to 63 ' +
        'letters, digits, "_", "." or "-", and not payee, amount or currency.';
    }
    if (node.pattern !== undefined) {
      const wrong = PatternSafety.problem(String(node.pattern),
        CommonProperties.ACCESS_TYPE_PATTERN_MAX);
      error = error || (wrong ? where + ' has a pattern that is refused: ' +
        wrong : '');
    }
    if (node.format !== undefined && FORMATS.indexOf(node.format) < 0) {
      error = error || where + ' has a format that is not ' +
        FORMATS.join(', ') + '.';
    }
    const out: Json = {};
    PROPERTY_KEYWORDS.forEach(function (key) {
      if (node[key] !== undefined) {
        out[key] = node[key];
      }
    });
    helpers.log.debug("Leaving AgentSchemas.scalar(). " + !error);
    return error ? { error: error, fatal: true } : { schema: out };
  }

  // -------------------------------------------------------------------------
  // The register's side.
  // -------------------------------------------------------------------------

  /**
   * What an agent's delegations let it do now, for each operation. One it may
   * never use is not among them.
   *
   * @param held - the agent
   * @returns the operations
   * @throws when a delegation or a setting cannot be read
   */
  needs(held: Json): Need[] {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.needs().");
    const rules = this.deps.operations();
    const register = this.deps.delegations();
    const answered = register.delegatorsOf('urn:uuid:' + held.identifier);
    if (answered.ok !== true) {
      throw new Error('the delegations of the agent could not be read');
    }
    const realm = rules.ofRealm();
    const chainClasses = this.deps.chainClasses;
    const own = rules.forbiddenOf(held.governance.forbiddenOperations, []);
    const never = new Set<string>();
    realm.forbidden.operations.concat(own.operations).forEach(
      function (one: string): void {
        rules.spellings(one).forEach((text: string) => never.add(text));
      });
    // The realm's and the hosts' are the chain's, row by row (#3584).
    const classes = rules.classesOf('agent',
      held.governance.operationClasses);
    const now = this.deps.now();
    const found = new Map<string, Need>();
    answered.relationships.forEach(function (row: Json): void {
      if (row.status === 'revoked' || !(Date.parse(row.expiresAt) > now)) {
        return;
      }
      const base = chainClasses({ relationshipId: row.id,
        agentId: held.identifier });
      if (!base) {
        throw new Error('the classes of a delegation could not be read');
      }
      let more = base.concat(classes, rules.classesOf(row.id,
                                                      row.operationClasses));
      // A delegation passed on keeps the classes of the ones before it.
      for (let up = row.parent, n = 0; up && n < 16; n += 1) {
        const parent = register.read(up);
        if (!parent || parent.ok !== true || !parent.relationship) {
          throw new Error('a parent delegation could not be read');
        }
        more = more.concat(rules.classesOf(up,
          parent.relationship.operationClasses));
        up = parent.relationship.parent;
      }
      row.operations.forEach(function (operation: string): void {
        if (rules.spellings(operation).some((one: string) =>
          never.has(one))) {
          return;
        }
        const need = found.get(operation) ||
          { operation: operation, resources: [], consequential: false };
        need.resources = Array.from(new Set(need.resources.concat(
          row.resources)));
        need.consequential = need.consequential ||
          rules.wordsFor(more, operation).indexOf('consequential') >= 0;
        found.set(operation, need);
      });
    });
    log.debug("Leaving AgentSchemas.needs(). " + found.size);
    // With no resource a delegation covers nothing.
    return Array.from(found.values()).filter((one) =>
      one.resources.length > 0);
  }

  // The versions an agent lacks: the first ones, then what its operations
  // need. `held` was read for this.
  private lacking(held: Json, all: Version[],
      operation: string): Version[] {
    const { log, now } = this.deps;
    log.debug("Entering AgentSchemas.lacking().");
    const out = all.some((one) => one.operation === ANY) ? []
      // It was there before its schemas were, or came in by LDAP.
      : AgentSchemas.first('warn', now());
    this.needs(held).filter((need) => !operation ||
        need.operation === operation).forEach(function (need) {
      out.push(...AgentSchemas.missing(all.concat(out), need, now()));
    });
    log.debug("Leaving AgentSchemas.lacking(). " + out.length);
    return out;
  }

  /**
   * How full an agent's two attributes are.
   *
   * @param held - the agent
   * @returns the percentage of the fuller bound, rounded up
   */
  static fullness(held: { requestSchemas: string[],
                          responseSchemas: string[] }): number {
    helpers.log.debug("Entering AgentSchemas.fullness().");
    const lists = [held.requestSchemas, held.responseSchemas];
    const out = Math.max(...lists.map((one) =>
      one.length / CommonProperties.AGENT_SCHEMA_MAX),
      lists.reduce((sum, one) => sum + one.join('').length, 0) /
        CommonProperties.AGENT_SCHEMA_TOTAL_MAX);
    helpers.log.debug("Leaving AgentSchemas.fullness().");
    return Math.ceil(out * 100);
  }

  // Adds versions to an agent this process alone is changing. Null is done.
  private store(held: Json, added: Version[], actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.store(). " + added.length);
    const text = AgentSchemas.values(added);
    const next = {
      requestSchemas: held.requestSchemas.concat(text.request),
      responseSchemas: held.responseSchemas.concat(text.response) };
    const full = AgentSchemas.fullness(next);
    const detail = { versions: added.map((one) => one.use + ' ' +
      one.operation + ' ' + one.version + ' ' + one.digest).join(', '),
      fullPercent: full };
    let refused: Json = null;
    // What a delegation makes leaves room for what somebody registers, so
    // that whoever delegates cannot keep a stricter version out.
    if (full > (actor === SERVICE
      ? CommonProperties.AGENT_SCHEMA_GENERATED_PERCENT : 100)) {
      refused = this.refuse(AgentSchemas.CODE_FULL, FULL, 'invalid_request');
    } else if (!this.deps.agents().addSchemas(held.identifier, next)) {
      refused = this.refuse(AgentSchemas.CODE_UNAVAILABLE, UNAVAILABLE);
    }
    this.note(refused ? 'agent.schema.refused' : 'agent.schema.registered',
      actor, held.identifier, refused ? 'Schema versions of an agent were ' +
      'not stored.' : 'Schema versions of an agent were stored.', detail,
      refused ? errorCodes.codeOf(refused) || '' : '');
    if (!refused && full >= CommonProperties.AGENT_SCHEMA_WARN_PERCENT) {
      log.warn(errorCodes.tag(AgentSchemas.CODE_NEARLY_FULL) + 'agents: ' +
        'the schema versions of agent ' + held.identifier + ' take ' + full +
        ' percent of what one agent may hold. Once they are full, an ' +
        'operation that needs a new version is refused until a security ' +
        'administrator registers one, and none is removed to make room.');
    }
    log.debug("Leaving AgentSchemas.store(). " + !refused);
    return refused;
  }

  // One audit row. A throw is no reason to refuse what was stored.
  private note(action: string, actor: string, agentId: string,
      summary: string, detail: Json, code: string = ''): void {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.note(). " + action);
    try {
      this.deps.audit().audit(Object.assign({ action: action, actor: actor,
        target: agentId, outcome: code ? 'refused' : 'success',
        protocol: 'Directory', channel: 'internal', summary: summary,
        detail: detail }, code ? { errorCode: code } : {}));
    } catch (e) {
      log.warn('agents: the audit row ' + action + ' was not written: ' +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentSchemas.note().");
  }

  // A refusal. `error` is the token endpoint's.
  private refuse(code: string, sentence: string,
      error: string = 'temporarily_unavailable'): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.refuse(). " + code);
    log.debug("Leaving AgentSchemas.refuse().");
    return errorCodes.mark({ ok: false, errors: [sentence], error: error },
                           code);
  }

  // The agent and its versions, or null where there is no such agent.
  private readAgent(id: string): { held: Json, all: Version[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.readAgent().");
    const held = this.deps.agents().one(id);
    log.debug("Leaving AgentSchemas.readAgent(). " + !!held);
    return held ? { held: held, all: AgentSchemas.read(held) } : null;
  }

  /**
   * Runs an act on an agent's versions that no other node runs meanwhile,
   * waiting for one that does.
   *
   * @param id - the agent's id
   * @param act - the act; what it reads is what the cluster has
   * @returns a promise of its answer, or a refusal
   */
  private async alone(id: string, act: () => Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.alone().");
    let out: Json = null;
    for (let n = 0; n < CommonProperties.AGENT_SCHEMA_WAITS; n += 1) {
      out = await this.deps.lock().withLock(id, (lock: Json): Json =>
        lock.caughtUp ? act() : { locked: 'store' },
        AgentSchemas.LOCK_SCOPE);
      if (!out || out.locked !== 'busy') {
        break;
      }
      await this.deps.wait(CommonProperties.AGENT_SCHEMA_WAIT_MS);
    }
    log.debug("Leaving AgentSchemas.alone().");
    return !out || out.locked
      ? this.refuse(AgentSchemas.CODE_UNAVAILABLE, UNAVAILABLE) : out;
  }

  /**
   * An agent's versions, after the ones its delegations need were stored.
   * WHAT IS STORED COMES FROM THE DELEGATIONS AND NEVER FROM A REQUEST: a
   * request only names which operation's are needed now.
   *
   * @param agentId - the agent, `urn:uuid:` and its id, or the id
   * @param operation - that operation's alone, so that a full agent still
   *   uses what it has; every operation's without it
   * @returns a promise of `{ ok: true, all }`, or a refusal
   */
  async ensure(agentId: string, operation: string = ''): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.ensure().");
    let id = String(agentId).replace(/^urn:uuid:/i, '').toLowerCase();
    let out: Json = null;
    try {
      // A delegation may name the agent by its distinguished name.
      const named = this.deps.delegations().AgentDelegations.party(agentId);
      if (named && named.kind === 'agent') {
        id = String(named.identity).replace(/^agent:/, '');
      }
      const now = this.readAgent(id);
      if (now && !this.lacking(now.held, now.all, operation).length) {
        log.debug("Leaving AgentSchemas.ensure(). Nothing is missing.");
        return { ok: true, all: now.all };
      }
      const key = JSON.stringify([realms.currentId(), id, operation]);
      let run = now ? this.running.get(key) : undefined;
      if (now && !run) {
        run = this.alone(id, () => this.complete(id, operation)).finally(() => {
          this.running.delete(key);
        });
        this.running.set(key, run);
      }
      out = run ? await run : null;
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0853') + 'agents: ' +
        'the schemas of agent ' + id + ' could not be read or stored: ' +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentSchemas.ensure(). " + !!(out && out.ok));
    return out || this.refuse(AgentSchemas.CODE_UNAVAILABLE, UNAVAILABLE);
  }

  // What `ensure()` does while no other node does it.
  private complete(id: string, operation: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.complete().");
    const now = this.readAgent(id);
    if (!now) {
      log.debug("Leaving AgentSchemas.complete(). No agent.");
      return this.refuse(AgentSchemas.CODE_UNAVAILABLE, UNAVAILABLE);
    }
    const added = this.lacking(now.held, now.all, operation);
    const refused = added.length
      ? this.store(now.held, added, SERVICE) : null;
    log.debug("Leaving AgentSchemas.complete(). " + added.length);
    return refused || { ok: true, all: now.all.concat(added) };
  }

  /**
   * Makes the versions a change of a delegation needs, for the pages that
   * show them. A request makes its own, so a failure here refuses nothing.
   *
   * @param party - the delegate
   * @returns a promise that never rejects
   */
  async follow(party: string): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.follow().");
    const done = await this.ensure(party);
    if (done.ok !== true) {
      log.warn(errorCodes.tag(errorCodes.codeOf(done) ||
        AgentSchemas.CODE_UNAVAILABLE) + 'agents: a delegation of ' + party +
        ' changed, and its schema versions were not stored. The next ' +
        'request stores them.');
    }
    log.debug("Leaving AgentSchemas.follow().");
  }

  /**
   * Holds one transaction to its operation's schemas, and what this service
   * will answer to its own. Nobody was asked yet, and nothing was spent.
   *
   * @param agentId - the agent
   * @param transaction - the transaction, as `readTransaction()` gave it
   * @param used - the versions a waiting approval was checked with, or null
   * @returns a promise of `{ ok: true, used, unchecked, warned }`, or a
   *   refusal
   */
  async check(agentId: string, transaction: Json, used: Used | null):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.check().");
    const ready = await this.ensure(agentId, transaction.actions[0]);
    if (ready.ok !== true) {
      log.debug("Leaving AgentSchemas.check(). Unavailable.");
      return ready;
    }
    let out: Json;
    try {
      out = this.judge(agentId, ready.all, transaction, used);
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0853') + 'agents: a ' +
        'schema of ' + agentId + ' could not be used: ' +
        ((e && (e as Error).message) || e));
      out = this.refuse(AgentSchemas.CODE_UNAVAILABLE, UNAVAILABLE);
    }
    log.debug("Leaving AgentSchemas.check(). " + out.ok);
    return out;
  }

  // `check()`, with the versions in hand.
  private judge(agentId: string, all: Version[], transaction: Json,
      used: Used | null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.judge().");
    const operation = transaction.actions[0];
    const pick = function (use: 'request' | 'issued' | 'pending'): Version {
      const one = used
        ? all.filter((row) => row.use === use &&
          row.digest === used[use].digest)[0]
        : AgentSchemas.newest(all, use, use === 'pending' ? ANY : operation);
      if (!one) {
        throw new Error('there is no ' + use + ' schema for the operation');
      }
      return one;
    };
    const request = pick('request');
    const wrong = AgentSchemas.problem(request,
                                       AgentSchemas.typed(request,
                                                          transaction));
    if (wrong) {
      log.debug("Leaving AgentSchemas.judge(). Refused.");
      return this.refuse(AgentSchemas.CODE_INVALID, wrong,
                         'invalid_authorization_details');
    }
    const named = function (one: Version): Json {
      return { version: one.version, digest: one.digest };
    };
    const answers = { issued: pick('issued'), pending: pick('pending') };
    const fault = (Object.keys(answers) as Array<'issued' | 'pending'>)
      .map((use) => AgentSchemas.problem(answers[use],
        this.deps.answer(use, transaction))).filter(Boolean)[0];
    if (fault) {
      log.error(errorCodes.tag('STS-AGENT-0854') + 'agents: this ' +
        'service\'s answer about a transaction of ' + agentId + ' is not ' +
        'what its schema says: ' + fault + ' Nothing was issued.');
      log.debug("Leaving AgentSchemas.judge(). Our own answer.");
      return this.refuse(AgentSchemas.CODE_ANSWER, UNAVAILABLE);
    }
    log.debug("Leaving AgentSchemas.judge().");
    return { ok: true, used: { request: named(request),
      issued: named(answers.issued), pending: named(answers.pending) },
      unchecked: AgentSchemas.uncheckedIn(request, transaction),
      warned: request.reason === 'warn' && !transaction.payee &&
        !(transaction.details && transaction.details.reason) };
  }

  /**
   * Records that a transaction was put to somebody, or run, with which
   * versions, and that its missing reason was let through.
   *
   * @param row - the approval
   * @param warned - whether a reason was missing
   */
  used(row: Json, warned: boolean): void {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.used().");
    this.note(warned ? 'agent.schema.warned' : 'agent.schema.checked',
      row.agentId, row.agentId, warned
        ? 'A consequential transaction did not say why, and this agent\'s ' +
          'schema only records it.'
        : 'A transaction was checked with its operation\'s schemas.',
      Object.assign({ approvalId: row.id,
        operation: row.transaction.actions[0],
        requestVersion: row.schemas.request.version,
        requestDigest: row.schemas.request.digest,
        responseVersion: row.schemas.issued.version,
        responseDigest: row.schemas.issued.digest },
        warned ? { missing: 'details.reason',
                   code: AgentSchemas.CODE_NO_REASON } : {}));
    log.debug("Leaving AgentSchemas.used().");
  }

  /**
   * Registers the next version for one operation: a closer schema of its
   * details, or, with none, the general one that requires a reason. The
   * policy has admitted a Security Administrator and nobody else.
   *
   * @param id - the agent's id
   * @param form - `operation` (`*` with no schema requires a reason of every
   *   consequential operation), `use` (`request` or `result`), `source` and
   *   `schema`, as JSON text
   * @param actor - who asked
   * @returns a promise of `{ ok: true }`, or a refusal
   */
  async register(id: string, form: Json, actor: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.register().");
    const operation = String(form.operation || '').trim();
    const use = String(form.use || 'request');
    const source = String(form.source || 'administrator');
    const blank = form.schema === undefined || form.schema === null ||
      form.schema === '';
    const read = blank ? {} : (use === 'result'
      ? AgentSchemas.parsed(form.schema) : AgentSchemas.closer(form.schema));
    let error = read.error || '';
    if (!operation || operation.length > 128) {
      error = 'Name the operation, in 1 to 128 characters.';
    } else if (['request', 'result'].indexOf(use) < 0 ||
        ['administrator', 'mcp'].indexOf(source) < 0) {
      error = 'use is request or result, and source is administrator or mcp.';
    } else if (blank ? use === 'result' : operation === ANY) {
      error = 'A result needs a schema, and "*" takes none.';
    }
    if (error) {
      log.debug("Leaving AgentSchemas.register(). Rejected.");
      return this.refuse(AgentSchemas.CODE_REJECTED, error,
                         'invalid_request');
    }
    let out: Json = null;
    try {
      const ready = await this.ensure(id, operation);
      // A full agent has room left for this one.
      const stopped = ready.ok !== true &&
        errorCodes.codeOf(ready) !== AgentSchemas.CODE_FULL;
      out = stopped ? ready : await this.alone(id, () =>
        this.add(id, { operation: operation, use: use, source: source,
                       schema: read.schema || null }, actor));
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0853') + 'agents: a ' +
        'schema of agent ' + id + ' could not be registered: ' +
        ((e && (e as Error).message) || e));
      out = this.refuse(AgentSchemas.CODE_UNAVAILABLE, UNAVAILABLE);
    }
    log.debug("Leaving AgentSchemas.register(). " + out.ok);
    return out;
  }

  // `register()`, while no other node changes this agent's versions.
  private add(id: string, asked: Json, actor: string): Json {
    const { log, now } = this.deps;
    log.debug("Entering AgentSchemas.add().");
    const found = this.readAgent(id);
    const need = found && this.needs(found.held).filter((one) =>
      one.operation === asked.operation)[0];
    if (!found || (!need && asked.operation !== ANY)) {
      log.debug("Leaving AgentSchemas.add(). Not delegated.");
      return this.refuse(AgentSchemas.CODE_REJECTED, NOT_DELEGATED,
                         'invalid_request');
    }
    const last = AgentSchemas.newest(found.all, asked.use, asked.operation);
    const version = last ? last.version + 1 : 1;
    const at = new Date(now()).toISOString();
    const make = function (source: string, reason: string,
        schema: Json): Version {
      return AgentSchemas.made(asked.use, asked.operation, version, source,
                               reason, schema, at, actor);
    };
    let one: Version;
    if (asked.use === 'result') {
      one = make(asked.source, 'none', asked.schema);
    } else if (asked.operation === ANY) {
      one = make('administrator', 'required',
                 AgentSchemas.envelope(ANY, null, null, false));
    } else {
      const reason = need!.consequential || (last && last.reason !== 'none')
        ? 'required' : 'none';
      one = make(asked.schema ? asked.source : 'administrator', reason,
        AgentSchemas.envelope(asked.operation,
          last ? AgentSchemas.resourcesOf(last) : need!.resources.length >
            CommonProperties.AGENT_SCHEMA_RESOURCES ? null
            : need!.resources.slice().sort(), asked.schema
            ? AgentSchemas.withReason(asked.schema, reason) : null,
          reason === 'required'));
    }
    let refused: Json = null;
    try {
      if (asked.use === 'request') {
        AgentSchemas.validator(one.digest, one.schema);
      }
    } catch (e) {
      log.debug("Caught in AgentSchemas.add(): " +
        ((e && (e as Error).message) || e));
      refused = this.refuse(AgentSchemas.CODE_REJECTED, 'The schema does ' +
        'not compile as a JSON Schema.', 'invalid_request');
    }
    const added = [one];
    if (!refused && asked.use === 'request') {
      // `*` is one act for every operation that only records a missing
      // reason. One with no version yet has that of `*` when it gets one.
      this.needs(found.held).filter((each) => asked.operation === ANY
        ? !!AgentSchemas.newest(found.all, 'request', each.operation)
        : each === need || each.operation === asked.operation)
        .forEach(function (each) {
          added.push(...AgentSchemas.missing(found.all.concat(added), each,
                                             now()));
        });
    }
    refused = refused || this.store(found.held, added, actor);
    log.debug("Leaving AgentSchemas.add(). " + !refused);
    return refused || { ok: true, version: one.version, digest: one.digest };
  }

  /**
   * An agent's versions, for an administrator.
   *
   * @param held - the agent
   * @returns `versions`; `fullPercent` of `maxVersions` and `maxCharacters`,
   *   and `nearlyFull`; `reasonOnlyRecorded` and `unreadable`
   */
  view(held: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSchemas.view().");
    let all: Version[] = [];
    let unreadable = false;
    try {
      all = AgentSchemas.read(held);
    } catch (e) {
      log.warn(errorCodes.tag(AgentSchemas.CODE_UNAVAILABLE) + 'agents: ' +
        'the schemas of agent ' + held.identifier + ' could not be read: ' +
        ((e && (e as Error).message) || e));
      unreadable = true;
    }
    const current = (one: Version): boolean =>
      AgentSchemas.newest(all, one.use, one.operation) === one;
    log.debug("Leaving AgentSchemas.view(). " + all.length);
    return {
      versions: all.map((one) => ({ operation: one.operation, use: one.use,
        version: one.version, current: current(one), source: one.source,
        reason: one.reason, at: one.at, by: one.by, digest: one.digest,
        enforced: one.use !== 'result',
        schema: JSON.stringify(one.schema) })).sort((a, b) =>
        a.operation < b.operation ? -1 : a.operation > b.operation ? 1
          : (a.use < b.use ? -1 : a.use > b.use ? 1
            : b.version - a.version)),
      fullPercent: AgentSchemas.fullness(held),
      nearlyFull: AgentSchemas.fullness(held) >=
        CommonProperties.AGENT_SCHEMA_WARN_PERCENT,
      maxVersions: CommonProperties.AGENT_SCHEMA_MAX,
      maxCharacters: CommonProperties.AGENT_SCHEMA_TOTAL_MAX,
      reasonOnlyRecorded: !all.length && !unreadable ||
        all.some((one) => one.use === 'request' && one.reason === 'warn' &&
          current(one)),
      unreadable: unreadable
    };
  }
}

const shared = new AgentSchemas();

/**
 * The versioned JSON Schemas on each agent's entry (#3267).
 *
 * @namespace
 */
export = {
  AgentSchemas: AgentSchemas,
  ensure: (agentId: string, operation?: string): Promise<Json> =>
    shared.ensure(agentId, operation),
  follow: (party: string): Promise<void> => shared.follow(party),
  check: (agentId: string, transaction: Json, used: Used | null):
    Promise<Json> => shared.check(agentId, transaction, used),
  used: (row: Json, warned: boolean): void => shared.used(row, warned),
  register: (id: string, form: Json, actor: string): Promise<Json> =>
    shared.register(id, form, actor),
  view: (held: Json): Json => shared.view(held)
};
