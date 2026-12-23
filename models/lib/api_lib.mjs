// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/lib/api_lib.mjs
//
// ---------------------------------------------------------------------------
// THE API NAMESPACE'S DECORATORS, AND THE OPENAPI WRITER (#1390).
//
// `documents()` turns a compiled program back into the five OpenAPI documents.
// A `@component` is a `$ref`, and a `@hoisted` declaration is written back in
// place: it exists only because TypeSpec has nowhere to decorate an array's
// element or a union's member.
//
// In `@js`, a key that starts with `$` says how a schema differs from what its
// type implies. Every other key is written as it stands.
//
// TWO OF THEM READ A LIST THE SERVICE OWNS AS DATA (#1579): `$enumFrom`
// writes a string's `enum`, and `$membersFrom` writes one member of an
// object per entry, from an export of a module under the repository root that
// requires nothing — `common/enrollment_profiles.js`'s profiles, and
// `common/app_password_doors.js`'s doors. The list is the code's because
// four protocols and five password doors decide on it; the document a caller
// reads, the validator a request meets and the API types are generated from
// it, so a profile or a door is added in one place.
// ---------------------------------------------------------------------------

import { createRequire } from 'module';
import path from 'path';
import url from 'url';
import bunyan from 'bunyan';

const log = bunyan.createLogger({
  name: 'sts-api-lib',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

const DOCUMENT = Symbol.for('iya.api.document');
const ENDPOINT = Symbol.for('iya.api.endpoint');
const TRANSACTION = Symbol.for('iya.api.transaction');
const JS = Symbol.for('iya.api.js');
const HOISTED = Symbol.for('iya.api.hoisted');
const COMPONENT = Symbol.for('iya.api.component');
const PROJECTS = Symbol.for('iya.api.projects');

// The repository root, which a `$enumFrom` or `$membersFrom` module is under.
const ROOT = path.join(path.dirname(url.fileURLToPath(import.meta.url)),
  '..', '..');

const requireData = createRequire(import.meta.url);

/**
 * The list a `$enumFrom` or `$membersFrom` names.
 *
 * @param from - `{ module, export }`, the module relative to the root
 * @returns a copy of the list
 */
function listFrom(from) {
  log.debug("Entering listFrom().");
  const list = requireData(path.join(ROOT, from.module))[from.export];
  if (!Array.isArray(list) || !list.every(function (one) {
    return typeof one === 'string';
  })) {
    log.debug("Leaving listFrom(). Not a list.");
    throw new Error(from.module + ' exports no list of strings as ' +
      from.export + '.');
  }
  log.debug("Leaving listFrom().");
  return list.slice();
}

// The binding fields a transaction declaration may name (#2447). Every
// declaration binds the sign-on session and the one operation it redeems.
// Resource names a path parameter through resourceFrom.
const TXN_BINDS = ['realm', 'client', 'subject', 'session', 'operation',
  'resource'];

// The header a protected operation declares. OPTIONAL in the document
// (#2491): `transactions.enforce` defaults to `warn`, under which a call
// without it runs, so a client written against 1.1.0 that never sends it
// keeps working, and a required header would be a breaking change to every
// marked operation. The registry's own check is what refuses one that was
// not sent under `on`, so a missing header is that refusal and never an
// undeclared-header refusal.
const TRANSACTION_HEADER = {
  name: 'Iya-Transaction-ID',
  in: 'header',
  required: false,
  schema: {
    type: 'string',
    minLength: 43,
    maxLength: 43,
    pattern: '^[A-Za-z0-9_-]{43}$'
  },
  description: 'The transaction identifier this operation redeems. ' +
    'Required when transactions.enforce is on, the default in ' +
    'product. Development defaults to warn, and a store upgraded ' +
    'from 1.1.x stays at warn until ' +
    'an administrator changes it: under warn a call without it ' +
    'runs and the audit log records transaction.missing. Under off ' +
    'it is not asked for. One use, ' +
    'for this operation, this caller and this sign-on session. A ' +
    'second presentation is refused.'
};

/**
 * Checks a `@transactionProtection` value and returns the stored copy.
 * A wrong shape fails the compile.
 *
 * @param options - the decorator's argument
 * @returns the declaration
 */
function transactionSpec(options) {
  log.debug("Entering transactionSpec().");
  let problem = '';
  const bind = options && options.bind;
  const seen = {};
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    problem = '@transactionProtection takes an object.';
  } else if (options.type !== 'api' && options.type !== 'navigation') {
    problem = '@transactionProtection type must be api or navigation.';
  } else if (!Array.isArray(bind) || bind.length === 0) {
    problem = '@transactionProtection bind must name a field.';
  } else {
    bind.forEach(function (one) {
      if (problem) {
        return;
      }
      if (TXN_BINDS.indexOf(one) < 0) {
        problem = '@transactionProtection bind has ' + one + '.';
      } else if (seen[one]) {
        problem = '@transactionProtection repeats ' + one + '.';
      }
      seen[one] = true;
    });
  }
  if (!problem && !seen.session) {
    problem = '@transactionProtection binds the session.';
  }
  if (!problem && !seen.operation) {
    problem = '@transactionProtection binds the operation.';
  }
  if (!problem && typeof options.resourceFrom !== 'string') {
    problem = '@transactionProtection resourceFrom must be a string.';
  }
  if (!problem && seen.resource && options.resourceFrom === '') {
    problem = '@transactionProtection resource names a parameter.';
  }
  if (!problem && !seen.resource && options.resourceFrom !== '') {
    problem = '@transactionProtection resourceFrom needs a resource bind.';
  }
  if (!problem && typeof options.exception !== 'boolean') {
    problem = '@transactionProtection exception must be boolean.';
  }
  if (!problem && typeof options.reason !== 'string') {
    problem = '@transactionProtection reason must be a string.';
  }
  if (!problem && options.exception === true &&
      String(options.reason).trim() === '') {
    problem = '@transactionProtection exception needs a reason.';
  }
  if (!problem && options.exception === false && options.reason !== '') {
    problem = '@transactionProtection reason needs an exception.';
  }
  if (problem) {
    log.debug("Leaving transactionSpec(). " + problem);
    throw new Error(problem);
  }
  log.debug("Leaving transactionSpec().");
  return {
    type: options.type,
    bind: bind.slice(),
    resourceFrom: options.resourceFrom,
    exception: options.exception,
    reason: options.reason
  };
}

const PRIMITIVES = { string: 'string', integer: 'integer', numeric: 'number',
  boolean: 'boolean' };

export const $decorators = {
  'IyaSts.ApiLib': {
    apiDocument: function (context, target, top) {
      context.program.stateMap(DOCUMENT).set(target, top);
    },
    endpoint: function (context, target, path, method, detail) {
      context.program.stateMap(ENDPOINT).set(target,
        { path: path, method: method, detail: detail });
    },
    transactionProtection: function (context, target, options) {
      context.program.stateMap(TRANSACTION).set(target,
        transactionSpec(options));
    },
    js: function (context, target, extras) {
      context.program.stateMap(JS).set(target, extras);
    },
    hoisted: function (context, target) {
      context.program.stateSet(HOISTED).add(target);
    },
    projects: function (context, target, concept) {
      context.program.stateMap(PROJECTS).set(target, concept);
    },
    component: function (context, target) {
      context.program.stateSet(COMPONENT).add(target);
    }
  }
};

// No Entering/Leaving pair on the next four: they run once per schema node,
// about 60,000 times for one document set, and a line each would drown the log.

/**
 * A schema with what `@js` says applied to it.
 *
 * @param schema - what the type implies
 * @param extras - the `@js` value, if any
 * @returns the schema
 */
function applied(schema, extras) {
  if (!extras) {
    return schema;
  }
  if (extras.$raw !== undefined) {
    return extras.$raw;
  }
  const out = Object.assign({}, schema);
  Object.keys(extras).forEach(function (key) {
    if (key === '$open') {
      delete out.additionalProperties;
    } else if (key === '$noItems') {
      delete out.items;
    } else if (key === '$noProps') {
      delete out.properties;
    } else if (key === '$apTrue') {
      out.additionalProperties = true;
    } else if (key === '$types') {
      out.type = extras[key];
    } else if (key === '$enumFrom') {
      out.enum = listFrom(extras[key]);
    } else if (key === '$membersFrom') {
      const from = extras[key];
      out.properties = Object.assign({}, out.properties);
      listFrom(from).forEach(function (id) {
        out.properties[from.prefix + id] = Object.assign({}, from.member,
          { description: from.describe.split('{id}').join(id) });
      });
    } else if (key === '$comb') {
      if (out.anyOf) {
        out[extras[key]] = out.anyOf;
        delete out.anyOf;
      }
    } else {
      out[key] = extras[key];
    }
  });
  return out;
}

/**
 * The JSON Schema name of a scalar.
 *
 * @param scalar - a Scalar
 * @returns the primitive it extends
 */
function primitiveOf(scalar) {
  let current = scalar;
  while (current.baseScalar && !PRIMITIVES[current.name]) {
    current = current.baseScalar;
  }
  return PRIMITIVES[current.name];
}

/**
 * The schema of a Model.
 *
 * @param program - the compiled program
 * @param model - a Model
 * @param extras - its `@js`
 * @returns the schema, before `@js` is applied
 */
function modelSchema(program, model, extras) {
  const empty = model.properties.size === 0 && !model.indexer;
  if (empty && extras && extras.$noProps === undefined &&
      (program.stateSet(HOISTED).has(model) ||
       program.stateSet(COMPONENT).has(model))) {
    return {};
  }
  if (model.indexer && model.indexer.key.name === 'integer') {
    return { type: 'array', items: schemaOf(program, model.indexer.value) };
  }
  if (model.indexer && model.indexer.key.name === 'string') {
    return { type: 'object',
      additionalProperties: schemaOf(program, model.indexer.value) };
  }
  const properties = {};
  const required = [];
  model.properties.forEach(function (property, name) {
    properties[name] = applied(schemaOf(program, property.type),
      program.stateMap(JS).get(property));
    if (!property.optional) {
      required.push(name);
    }
  });
  const schema = { type: 'object', properties: properties,
    additionalProperties: false };
  if (required.length > 0) {
    schema.required = required;
  }
  return schema;
}

/**
 * The JSON Schema of one type.
 *
 * @param program - the compiled program
 * @param type - any type in the model
 * @param top - true when this is a component's own definition
 * @returns the schema
 */
export function schemaOf(program, type, top) {
  if (!top && program.stateSet(COMPONENT).has(type)) {
    return { $ref: '#/components/schemas/' + type.name };
  }
  const extras = program.stateMap(JS).get(type);
  let schema;
  if (type.kind === 'Scalar') {
    schema = { type: primitiveOf(type) };
  } else if (type.kind === 'Intrinsic') {
    schema = type.name === 'null' ? { type: 'null' } : {};
  } else if (type.kind === 'String') {
    schema = { type: 'string', enum: [type.value] };
  } else if (type.kind === 'Union') {
    const members = Array.from(type.variants.values()).map(function (one) {
      return one.type;
    });
    if (top && members.length === 1) {
      return applied(schemaOf(program, members[0]), extras);
    }
    const literals = members.length > 0 && members.every(function (one) {
      return one.kind === 'String';
    });
    schema = literals ?
      { type: 'string', enum: members.map(function (one) {
        return one.value;
      }) } :
      { anyOf: members.map(function (one) {
        return schemaOf(program, one);
      }) };
  } else if (type.kind === 'Model') {
    schema = modelSchema(program, type, extras);
  } else {
    throw new Error('A schema cannot be a ' + type.kind + '.');
  }
  return applied(schema, extras);
}

/**
 * Writes one value at a JSON Pointer.
 *
 * @param target - the object
 * @param pointer - slash-separated, with `~1` and `~0` escapes
 * @param value - the value
 */
function setAt(target, pointer, value) {
  log.debug("Entering setAt().");
  const parts = pointer.split('/').map(function (part) {
    return part.replace(/~1/g, '/').replace(/~0/g, '~');
  });
  let holder = target;
  parts.slice(0, -1).forEach(function (part) {
    holder = holder[Array.isArray(holder) ? Number(part) : part];
  });
  holder[parts[parts.length - 1]] = value;
  log.debug("Leaving setAt().");
}

/**
 * Every component a namespace declares.
 *
 * @param program - the compiled program
 * @param namespace - the document's namespace
 * @returns the schemas by name
 */
function componentsIn(program, namespace) {
  log.debug("Entering componentsIn().");
  const schemas = {};
  [namespace.models, namespace.unions, namespace.scalars].forEach(
    function (declared) {
      declared.forEach(function (type) {
        if (program.stateSet(COMPONENT).has(type)) {
          schemas[type.name] = schemaOf(program, type, true);
        }
      });
    });
  log.debug("Leaving componentsIn().");
  return schemas;
}

/**
 * The components declared outside every document's namespace (`common.tsp`):
 * one model several documents answer with. Each document carries the ones it
 * reaches, under their own names (2026-11-16, models/CLAUDE.md, *One model,
 * one place*).
 *
 * @param program - the compiled program
 * @returns the shared component types, by name
 */
function sharedComponents(program) {
  log.debug("Entering sharedComponents().");
  const documented = program.stateMap(DOCUMENT);
  const shared = {};
  program.stateSet(COMPONENT).forEach(function (type) {
    if (!type.namespace || documented.has(type.namespace)) {
      return;
    }
    if (shared[type.name]) {
      log.debug("Leaving sharedComponents(). Twice.");
      throw new Error('Two shared components are named ' + type.name + '.');
    }
    shared[type.name] = type;
  });
  log.debug("Leaving sharedComponents().");
  return shared;
}

/**
 * Adds to a document's own components every shared one its paths and
 * components reach, followed through each one added. A shared component
 * whose name the document also declares is refused: the document would hold
 * two models under one name, which is the trap #1845 fell into.
 *
 * @param program - the compiled program
 * @param paths - the document's paths
 * @param schemas - its own components, added to in place
 * @param shared - `sharedComponents()`
 * @returns the same schemas
 */
function withSharedComponents(program, paths, schemas, shared) {
  log.debug("Entering withSharedComponents().");
  const own = Object.keys(schemas);
  Object.keys(shared).forEach(function (name) {
    if (own.indexOf(name) >= 0) {
      log.debug("Leaving withSharedComponents(). Declared twice.");
      throw new Error('The component ' + name + ' is declared in common.tsp ' +
        'and again in a document\'s own namespace. Refer to the shared one.');
    }
  });
  const pending = [paths].concat(Object.keys(schemas).map(function (name) {
    return schemas[name];
  }));
  while (pending.length > 0) {
    const node = pending.pop();
    if (!node || typeof node !== 'object') {
      continue;
    }
    if (typeof node.$ref === 'string') {
      const name = node.$ref.split('/').pop();
      if (!schemas[name] && shared[name]) {
        schemas[name] = schemaOf(program, shared[name], true);
        pending.push(schemas[name]);
      }
    }
    Object.keys(node).forEach(function (key) {
      pending.push(node[key]);
    });
  }
  log.debug("Leaving withSharedComponents().");
  return schemas;
}

/**
 * The paths a namespace declares.
 *
 * @param program - the compiled program
 * @param namespace - the document's namespace
 * @returns the OpenAPI `paths` object
 */
function pathsIn(program, namespace) {
  log.debug("Entering pathsIn().");
  const paths = {};
  namespace.operations.forEach(function (operation) {
    const endpoint = program.stateMap(ENDPOINT).get(operation);
    if (!endpoint) {
      return;
    }
    const detail = JSON.parse(JSON.stringify(endpoint.detail));
    operation.parameters.properties.forEach(function (property, pointer) {
      setAt(detail, pointer, applied(schemaOf(program, property.type),
        program.stateMap(JS).get(property)));
    });
    // A protected operation names the header and the binding (#2447). An
    // exception keeps the binding on the operation and adds no header.
    const txn = program.stateMap(TRANSACTION).get(operation);
    if (txn) {
      detail['x-iya-transaction'] = {
        type: txn.type,
        bind: txn.bind.slice(),
        resourceFrom: txn.resourceFrom,
        exception: txn.exception,
        reason: txn.reason
      };
      if (txn.exception !== true) {
        detail.parameters = detail.parameters || [];
        detail.parameters.push(JSON.parse(JSON.stringify(
          TRANSACTION_HEADER)));
      }
    }
    paths[endpoint.path] = paths[endpoint.path] || {};
    paths[endpoint.path][endpoint.method] = detail;
  });
  log.debug("Leaving pathsIn().");
  return paths;
}

/**
 * Adds to every operation the parameters every operation takes (#1476), which
 * a document states once as `x-iya-every-operation` so that seven hundred
 * operations do not each carry a copy. An operation that states one itself
 * keeps its own, and its own come first, as `declareImplicitParameters()` in
 * `mgmt-api/admin_api.ts` builds them; `tests/model_openapi.js` holds the two
 * equal.
 *
 * @param paths - the OpenAPI `paths` object, changed in place
 * @param everyOperation - the parameters, or undefined
 * @returns the same object
 */
function withEveryOperation(paths, everyOperation) {
  log.debug("Entering withEveryOperation().");
  if (!everyOperation) {
    log.debug("Leaving withEveryOperation(). None.");
    return paths;
  }
  Object.keys(paths).forEach(function (path) {
    Object.keys(paths[path]).forEach(function (method) {
      const detail = paths[path][method];
      const own = detail.parameters || [];
      detail.parameters = own.concat(everyOperation.filter(function (one) {
        return !own.some(function (mine) {
          return mine.in === one.in && mine.name === one.name;
        });
      }).map(function (one) {
        return JSON.parse(JSON.stringify(one));
      }));
    });
  });
  log.debug("Leaving withEveryOperation().");
  return paths;
}

// ---------------------------------------------------------------------------
// TWO RULES EVERY OPERATION'S DOOR HOLDS, WRITTEN WHERE A CALLER READS THEM
// (#1394). Both were enforced and published nowhere, so a body or a query
// that conformed to the document was refused: the fuzz gate's measurement
// counted about 450 such refusals in one cell.
//
//   * A QUERY VALUE HOLDS NO CONTROL CHARACTER. `common/validation.js`'s guard
//     refuses one in any query parameter of any path (STS-HTTP-0011), before
//     an endpoint sees it, in every mode. Every string query parameter of
//     every document this service serves (`SERVED_HERE`, not the remote
//     PEP's) is given the pattern, unless it states one of its own.
//   * A MANAGEMENT REQUEST INTEGER IS WITHIN ±Number.MAX_SAFE_INTEGER.
//     `AdminApi.structureOnly()` bounds every request integer that names no
//     tighter bound (#1347); this writes the same bound into the management
//     document's request bodies and the components they reach. The other
//     documents' doors add no such bound, so theirs get none.
// ---------------------------------------------------------------------------
const QUERY_TEXT = '^[^\\u0000-\\u001F\\u007F]*$';

// THE DOCUMENTS THIS SERVICE SERVES, AND ONLY THEY, carry the query rule: the
// guard is this node process's (`common/validation.js`). `documents()` also
// builds the remote PEP's from `models/pep/` (`generate_pep.mjs`), and that
// Rust container holds no such rule, so writing it there would publish a
// refusal its server does not make (model_pep caught it after the merge with
// develop, 2026-12-12).
const SERVED_HERE = ['account', 'authn', 'console', 'gnap', 'management',
                     'report'];

/**
 * Gives every string query parameter the control-character pattern the
 * validation guard holds it to.
 *
 * @param paths - the OpenAPI `paths` object, changed in place
 * @returns the same object
 */
function withQueryText(paths) {
  log.debug("Entering withQueryText().");
  const patterned = function (schema) {
    log.debug("Entering patterned().");
    if (!schema || typeof schema !== 'object') {
      log.debug("Leaving patterned(). No schema.");
      return;
    }
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (types.indexOf('string') >= 0 && schema.enum === undefined &&
        schema.pattern === undefined) {
      schema.pattern = QUERY_TEXT;
    }
    if (types.indexOf('array') >= 0) {
      patterned(schema.items);
    }
    log.debug("Leaving patterned().");
  };
  Object.keys(paths).forEach(function (path) {
    Object.keys(paths[path]).forEach(function (method) {
      (paths[path][method].parameters || []).forEach(function (one) {
        if (one && one.in === 'query') {
          patterned(one.schema);
        }
      });
    });
  });
  log.debug("Leaving withQueryText().");
  return paths;
}

/**
 * Writes the request-integer bound into every request body of a document and
 * every component one reaches.
 *
 * @param paths - the OpenAPI `paths` object, changed in place
 * @param schemas - the document's components, changed in place
 * @returns the same paths
 */
function withIntegerBounds(paths, schemas) {
  log.debug("Entering withIntegerBounds().");
  const seen = {};
  const pending = [];
  Object.keys(paths).forEach(function (path) {
    Object.keys(paths[path]).forEach(function (method) {
      const body = paths[path][method].requestBody;
      const content = (body && body.content) || {};
      Object.keys(content).forEach(function (type) {
        pending.push(content[type].schema);
      });
    });
  });
  while (pending.length > 0) {
    const node = pending.pop();
    if (!node || typeof node !== 'object') {
      continue;
    }
    if (typeof node.$ref === 'string') {
      const name = node.$ref.split('/').pop();
      if (!seen[name] && schemas[name]) {
        seen[name] = true;
        pending.push(schemas[name]);
      }
    }
    if (!Array.isArray(node)) {
      const types = Array.isArray(node.type) ? node.type : [node.type];
      if (types.indexOf('integer') >= 0) {
        if (typeof node.maximum !== 'number' &&
            typeof node.exclusiveMaximum !== 'number') {
          node.maximum = Number.MAX_SAFE_INTEGER;
        }
        if (typeof node.minimum !== 'number' &&
            typeof node.exclusiveMinimum !== 'number') {
          node.minimum = -Number.MAX_SAFE_INTEGER;
        }
      }
    }
    Object.keys(node).forEach(function (key) {
      // An example holds values, not schemas.
      if (key !== 'example' && key !== 'examples') {
        pending.push(node[key]);
      }
    });
  }
  log.debug("Leaving withIntegerBounds().");
  return paths;
}

// A MEMBER KEYED BY THE OPERATION IT CARRIES (#2671). Two-person approval
// (#2166) holds the request body of one of twenty-six operations and answers
// the act's own answer when it is approved. Each was free-form; the model
// of each is the operation's own, so the document now holds the value to
// the operation it names. `$byOperation` on a model says how:
//
//   { key: 'operationId' | 'approval/operationId', member: 'body',
//     from: 'requestBody' | 'responses', operations: [operationId, …] }
//
// and is replaced, once the document's paths are built, by one `if`/`then`
// per operation in `allOf`: if the key names it, the member meets that
// operation's request body (its examples dropped) or any of its answers but
// the held one (202). A top-level key is narrowed to the list, so an
// operation the list does not name fails rather than passing unchecked.
// THE LIST IS AN `x-extensible-enum` AND NO `enum` (#3174): an act the table
// comes to hold adds a value, which a client is told to expect, where a value
// added to an `enum` of an answer is a breaking change. This service still
// answers no value outside it (`common/response_models.ts`).
//
// `if`/`then` and not a `oneOf` of branches: a branch is a schema with
// `properties` and no `additionalProperties: false` (it cannot have one, it
// constrains two members of a larger object), which the rule over the
// documents rightly reads as an open model; and `allOf` is what the API
// types leave alone, so the members keep their declared types there.
//
// The copy is a copy of THIS document's schema at generation, so the source
// stays one: the operation's own TypeSpec.
// ---------------------------------------------------------------------------

/**
 * The operations of a document's paths, by operationId.
 *
 * @param paths - the document's paths
 * @returns the operations
 */
function operationsById(paths) {
  log.debug("Entering operationsById().");
  const out = {};
  Object.keys(paths).forEach(function (at) {
    Object.keys(paths[at]).forEach(function (method) {
      const detail = paths[at][method];
      if (detail && detail.operationId) {
        out[detail.operationId] = detail;
      }
    });
  });
  log.debug("Leaving operationsById().");
  return out;
}

/**
 * The schema one operation's value is held to: its JSON request body, or
 * the distinct JSON answers it gives but the 202 of an act held.
 *
 * @param detail - the operation
 * @param from - `requestBody` or `responses`
 * @param id - its operationId, for the error
 * @returns the schema
 */
function operationSchema(detail, from, id) {
  log.debug("Entering operationSchema(). " + id);
  const jsonOf = function (holder) {
    const content = (holder && holder.content) || {};
    return content['application/json'] &&
      content['application/json'].schema;
  };
  if (from === 'requestBody') {
    const body = jsonOf(detail.requestBody);
    if (!body) {
      log.debug("Leaving operationSchema(). No body.");
      throw new Error('$byOperation: ' + id + ' takes no JSON body.');
    }
    const copy = JSON.parse(JSON.stringify(body));
    delete copy.examples;
    asTheDoorHoldsIt(copy);
    log.debug("Leaving operationSchema(). The body.");
    return copy;
  }
  const seen = new Set();
  const answers = [];
  Object.keys(detail.responses || {}).forEach(function (status) {
    const schema = status === '202' ? null :
      jsonOf(detail.responses[status]);
    const text = schema ? JSON.stringify(schema) : '';
    if (schema && !seen.has(text)) {
      seen.add(text);
      answers.push(JSON.parse(text));
    }
  });
  if (answers.length === 0) {
    log.debug("Leaving operationSchema(). No answer.");
    throw new Error('$byOperation: ' + id + ' answers no JSON.');
  }
  log.debug("Leaving operationSchema(). " + answers.length + " answer(s).");
  return answers.length === 1 ? answers[0] : { anyOf: answers };
}

// A HELD BODY IS HELD TO WHAT THE DOOR HOLDS IT TO (#1394 beside #2671). A
// request reaches two-person approval once `AdminApi.structureOnly()` has
// passed it, and that validator leaves to the handler every keyword a node's
// `x-handler-refuses` names and every enum marked `x-refused-by-handler`:
// the handler refuses those in its own words, and only when the act runs. A
// held body may therefore break one, and the answer that carries it back is
// validated against this copy, always (common/response_models.ts) — so the
// copy drops them, or a list of pending approvals would answer 500 for a body
// the door accepted. A `$ref` the body reaches is not followed here; a
// component it names keeps its keywords, and tests/request_schema_rules.js
// holds that no held operation reaches a marked one.
const HANDLER_REFUSES = 'x-handler-refuses';
const REFUSED_BY_HANDLER = 'x-refused-by-handler';

/**
 * Drops, in place, every keyword the door's validator leaves to the handler.
 *
 * @param schema - a copy of a request body's schema
 * @returns the same schema
 */
function asTheDoorHoldsIt(schema) {
  log.debug("Entering asTheDoorHoldsIt().");
  const pending = [schema];
  // A walk over one schema: no Entering/Leaving pair per node, which would
  // be one per member of every held operation's body.
  while (pending.length > 0) {
    const node = pending.pop();
    if (!node || typeof node !== 'object') {
      continue;
    }
    if (!Array.isArray(node)) {
      (Array.isArray(node[HANDLER_REFUSES]) ? node[HANDLER_REFUSES] : [])
        .forEach(function (key) {
          delete node[key];
        });
      delete node[HANDLER_REFUSES];
      if (node[REFUSED_BY_HANDLER] === true) {
        delete node.enum;
        delete node[REFUSED_BY_HANDLER];
      }
      // AND WHAT THE DOOR NEVER ENFORCES AT ALL: `required`, and an enum
      // without `""` (`AdminApi.structureOnly()`, NOT_ENFORCED_HERE: an
      // empty string is a form's "nothing chosen"). Kept here, a body the
      // door passed — `{"username":"bob"}` to rbac/grant — was held, and
      // its 202 and every later GET /admin-api/approvals answered 500
      // (STS-API-0139) until the row expired. Only the keyword is dropped:
      // a member NAMED `required` is an object, not an array.
      if (Array.isArray(node.required)) {
        delete node.required;
      }
      if (Array.isArray(node.enum) && node.enum.indexOf('') < 0) {
        node.enum = node.enum.concat('');
      }
    }
    Object.keys(node).forEach(function (key) {
      if (key !== 'example' && key !== 'examples') {
        pending.push(node[key]);
      }
    });
  }
  log.debug("Leaving asTheDoorHoldsIt().");
  return schema;
}

/**
 * Replaces every `$byOperation` in a document's own components with its
 * keyed `allOf` (above).
 *
 * @param paths - the document's paths
 * @param schemas - its own components, changed in place
 * @returns the same schemas
 */
function withOperationKeyed(paths, schemas) {
  log.debug("Entering withOperationKeyed().");
  let byId = null;
  Object.keys(schemas).forEach(function (name) {
    const schema = schemas[name];
    const spec = schema && schema.$byOperation;
    if (!spec) {
      return;
    }
    byId = byId || operationsById(paths);
    delete schema.$byOperation;
    const key = String(spec.key).split('/');
    const keyed = function (id) {
      const leaf = { properties: {}, required: [key[key.length - 1]] };
      leaf.properties[key[key.length - 1]] = { const: id };
      let node = leaf;
      key.slice(0, -1).reverse().forEach(function (part) {
        const outer = { properties: {}, required: [part] };
        outer.properties[part] = node;
        node = outer;
      });
      return node;
    };
    const branches = spec.operations.map(function (id) {
      const detail = byId[id];
      if (!detail) {
        throw new Error('$byOperation on ' + name + ': no operation ' + id +
          ' in this document.');
      }
      const then = { properties: {} };
      then.properties[spec.member] = operationSchema(detail, spec.from, id);
      return { if: keyed(id), then: then };
    });
    if (key.length === 1 && schema.properties &&
        schema.properties[key[0]]) {
      schema.properties[key[0]] = Object.assign({},
        schema.properties[key[0]],
        { 'x-extensible-enum': spec.operations.slice() });
    }
    schema.allOf = (schema.allOf || []).concat(branches);
  });
  log.debug("Leaving withOperationKeyed().");
  return schemas;
}

/**
 * The OpenAPI documents of a compiled program.
 *
 * @param program - the compiled program
 * @returns the documents, by name
 */
export function documents(program) {
  log.debug("Entering documents().");
  const out = {};
  const shared = sharedComponents(program);
  program.stateMap(DOCUMENT).forEach(function (top, namespace) {
    const document = Object.assign({}, top);
    const name = document['x-iya-doc'];
    delete document['x-iya-doc'];
    const everyOperation = document['x-iya-every-operation'];
    delete document['x-iya-every-operation'];
    const paths = pathsIn(program, namespace);
    document.paths = withEveryOperation(SERVED_HERE.indexOf(name) >= 0 ?
      withQueryText(paths) : paths, everyOperation);
    const schemas = withSharedComponents(program, document.paths,
      withOperationKeyed(document.paths, componentsIn(program, namespace)),
      shared);
    if (name === 'management') {
      withIntegerBounds(document.paths, schemas);
    }
    if (top.components !== undefined || Object.keys(schemas).length > 0) {
      document.components = Object.assign({}, top.components || {});
      if (Object.keys(schemas).length > 0) {
        document.components.schemas = schemas;
      }
    }
    out[name] = document;
  });
  log.debug("Leaving documents().");
  return out;
}

/**
 * What every operation of each document takes, for the code that refuses
 * what an operation does not declare.
 *
 * @param program - the compiled program
 * @returns the parameters, by document name
 */
export function everyOperation(program) {
  log.debug("Entering everyOperation().");
  const out = {};
  program.stateMap(DOCUMENT).forEach(function (top) {
    out[top['x-iya-doc']] = top['x-iya-every-operation'] || [];
  });
  log.debug("Leaving everyOperation().");
  return out;
}

/**
 * The transaction declarations, one object per API document (#2447). A
 * document with none is an empty object. The runtime reads this file.
 *
 * @param program - the compiled program
 * @returns the map
 */
export function transactionMap(program) {
  log.debug("Entering transactionMap().");
  const out = {
    account: {}, management: {}, report: {}, console: {}, authn: {},
    gnap: {}
  };
  program.stateMap(DOCUMENT).forEach(function (top, namespace) {
    const name = top['x-iya-doc'];
    if (!Object.prototype.hasOwnProperty.call(out, name)) {
      out[name] = {};
    }
    namespace.operations.forEach(function (operation) {
      const spec = program.stateMap(TRANSACTION).get(operation);
      if (!spec) {
        return;
      }
      const endpoint = program.stateMap(ENDPOINT).get(operation);
      const id = endpoint && endpoint.detail &&
        endpoint.detail.operationId;
      if (!id) {
        return;
      }
      out[name][id] = {
        type: spec.type,
        bind: spec.bind.slice(),
        resourceFrom: spec.resourceFrom,
        exception: spec.exception,
        reason: spec.reason
      };
    });
  });
  log.debug("Leaving transactionMap().");
  return out;
}

/**
 * A JSON Schema as a TypeScript type.
 *
 * @param schema - the schema
 * @returns the type's text
 */
function typeOf(schema) {
  if (!schema || typeof schema !== 'object') {
    return 'unknown';
  }
  if (schema.$ref) {
    return schema.$ref.split('/').pop().replace(/[^A-Za-z0-9_]/g, '_');
  }
  const options = schema.anyOf || schema.oneOf;
  // ALTERNATIVES THAT ONLY CONSTRAIN (`anyOf: [{ required: ['profile'] },
  // { required: ['id'] }]`) say which members must be present, not what the
  // value is: the value is the rest of the schema (#1579). They were read as
  // `unknown`, which typed such a body as nothing.
  const shaping = options && options.some(function (one) {
    return one && typeof one === 'object' && ['type', 'properties', '$ref',
      'enum', 'const', 'items', 'anyOf', 'oneOf'].some(function (key) {
      return one[key] !== undefined;
    });
  });
  if (options && shaping) {
    return Array.from(new Set(options.map(typeOf))).join(' | ');
  }
  if (options) {
    const rest = Object.assign({}, schema);
    delete rest.anyOf;
    delete rest.oneOf;
    return typeOf(rest);
  }
  if (schema.const !== undefined) {
    return JSON.stringify(schema.const);
  }
  // This service's own types name the values it knows.
  const listed = schema.enum || schema['x-extensible-enum'];
  if (listed) {
    return listed.map(function (one) {
      return JSON.stringify(one);
    }).join(' | ');
  }
  if (Array.isArray(schema.type)) {
    return schema.type.map(function (one) {
      return typeOf(Object.assign({}, schema, { type: one }));
    }).join(' | ');
  }
  if (schema.type === 'string') {
    return 'string';
  }
  if (schema.type === 'integer' || schema.type === 'number') {
    return 'number';
  }
  if (schema.type === 'boolean') {
    return 'boolean';
  }
  if (schema.type === 'null') {
    return 'null';
  }
  if (schema.type === 'array') {
    return 'Array<' + typeOf(schema.items || {}) + '>';
  }
  if (schema.properties) {
    const required = schema.required || [];
    const members = Object.keys(schema.properties).map(function (name) {
      return JSON.stringify(name) + (required.indexOf(name) < 0 ? '?: ' : ': ') +
        typeOf(schema.properties[name]);
    });
    // AN OPEN OBJECT (#1579): a member the schema does not name is still
    // allowed, so reading one is too.
    if (schema.additionalProperties === true ||
        (schema.additionalProperties &&
         typeof schema.additionalProperties === 'object')) {
      members.push('[member: string]: unknown');
    }
    return '{ ' + members.join('; ') + ' }';
  }
  return schema.type === 'object' ? 'Record<string, unknown>' : 'unknown';
}

/**
 * One operation as the handler that serves it is typed (#1579): its method
 * and path (which a table of actions is found by), what it takes — the JSON body, the query's names and types — and what it answers,
 * by status, for every 2xx status the model gives a JSON answer. A body the
 * model does not declare is `{}`, so reading a member of it fails to
 * compile; a body that is not JSON (an upload) is `unknown`.
 *
 * @param method - the operation's method
 * @param path - its path, as the document writes it
 * @param operation - the OpenAPI operation
 * @returns the type's text
 */
function operationType(method, path, operation) {
  log.debug("Entering operationType().");
  const content = (operation.requestBody && operation.requestBody.content) ||
    null;
  let body = '{}';
  if (content && content['application/json']) {
    body = typeOf(content['application/json'].schema);
  } else if (content) {
    body = 'unknown';
  }
  const query = {};
  const required = [];
  (operation.parameters || []).filter(function (one) {
    return one.in === 'query';
  }).forEach(function (one) {
    query[one.name] = one.schema;
    if (one.required) {
      required.push(one.name);
    }
  });
  const answers = [];
  Object.keys(operation.responses || {}).sort().forEach(function (status) {
    const media = /^2[0-9][0-9]$/.test(status) &&
      operation.responses[status].content &&
      operation.responses[status].content['application/json'];
    if (media) {
      answers.push(status + ': ' + typeOf(media.schema));
    }
  });
  log.debug("Leaving operationType().");
  return '{ method: ' + JSON.stringify(method.toUpperCase()) + '; path: ' +
    JSON.stringify(path) + '; body: ' + body + '; query: ' + (Object.keys(query).length > 0
    ? typeOf({ properties: query, required: required }) : '{}') +
    '; answers: { ' + answers.join('; ') + (answers.length ? ' }' : '}') +
    ' }';
}

/**
 * The declarations of every request and response of every document: the
 * reusable schemas, and `Operations`, every operation by its operationId,
 * which every operation of the five documents carries since #1579 (the
 * Reports API's were keyed by `METHOD path` until then). The handlers of the
 * five APIs are typed by it through `types/api-handlers.d.ts`.
 *
 * @param served - the documents, by name
 * @returns the text of `types/api.generated.d.ts`
 */
export function renderApiTypes(served) {
  log.debug("Entering renderApiTypes().");
  const lines = ['// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, ' +
    'LLC', '// SPDX-License-Identifier: BUSL-1.1', '//',
  '// GENERATED from models/api/ (#1390). Do not edit: change the model and',
  '// run tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails',
  '// when this differs. The handlers are typed by it (#1579): see',
  '// types/api-handlers.d.ts.', ''];
  Object.keys(served).sort().forEach(function (name) {
    const document = served[name];
    lines.push('declare namespace IyaApi.' + name.charAt(0).toUpperCase() +
      name.slice(1) + ' {');
    const schemas = (document.components && document.components.schemas) || {};
    Object.keys(schemas).sort().forEach(function (key) {
      lines.push('  type ' + key.replace(/[^A-Za-z0-9_]/g, '_') + ' = ' +
        typeOf(schemas[key]) + ';');
    });
    lines.push('  interface Operations {');
    Object.keys(document.paths).sort().forEach(function (path) {
      Object.keys(document.paths[path]).sort().forEach(function (method) {
        const operation = document.paths[path][method];
        if (!operation.operationId) {
          log.debug("Leaving renderApiTypes(). No operationId.");
          throw new Error('The ' + name + ' document\'s ' +
            method.toUpperCase() + ' ' + path + ' has no operationId.');
        }
        lines.push('    ' + JSON.stringify(operation.operationId) + ': ' +
          operationType(method, path, operation) + ';');
      });
    });
    lines.push('  }', '}', '');
  });
  log.debug("Leaving renderApiTypes().");
  return lines.join('\n');
}

/**
 * Which published shapes project which concept: the API's reusable models and
 * the domain they are views of.
 *
 * @param program - the compiled program
 * @returns one row per projection
 */
export function projections(program) {
  log.debug("Entering projections().");
  const out = [];
  program.stateMap(PROJECTS).forEach(function (concept, model) {
    const fields = model.properties ? Array.from(model.properties.keys()) : [];
    out.push({ name: model.name, concept: concept, fields: fields });
  });
  log.debug("Leaving projections().");
  return out;
}
