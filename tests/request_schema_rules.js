// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: request_schema_rules.js
//
// ===========================================================================
// A REQUEST SCHEMA STATES WHAT ITS HANDLER REFUSES (#1394).
//
// The fuzz gate's measurement found bodies that conformed to the published
// request schemas and were refused 400 by the handler: a blank name, a
// pattern, a bound, a list's length, a control character in any query value.
// The schemas were tightened to say so. This holds, without a stack:
//
//   1. every tightened rule named in tests/tools/oasdiff-tightened.txt is in
//      the generated document, at the member the row names, with the value
//      it names; and every row has the form the gate's header asks for;
//   2. every string query parameter of every document states the
//      control-character rule `common/validation.js` holds every query value
//      to, and every management request integer states the bound
//      `AdminApi.structureOnly()` holds it to;
//   3. a keyword named in `x-handler-refuses` is on the node that names it,
//      is one this marker may carry, and is NOT enforced by the door's
//      validator (rcbj, 2026-12-12: the handler refuses it in its own words).
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'request_schema_rules', level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const TIGHTENED = path.join(ROOT, 'tests', 'tools', 'oasdiff-tightened.txt');
const DOCUMENTS = ['management', 'console', 'account', 'authn', 'report',
                   'gnap'];
const QUERY_TEXT = '^[^\\u0000-\\u001F\\u007F]*$';
const REASON = / — the handler already refused this \(#\d+\)$/;
// What `x-handler-refuses` may name: the keywords a handler states in its
// own words. `required` is never enforced at the door anyway, and an enum
// has its own marker (`x-refused-by-handler`).
const MARKABLE = ['pattern', 'minLength', 'maxLength', 'minimum', 'maximum',
                  'minItems', 'maxItems', 'multipleOf', 'uniqueItems'];

// The generated documents, by name.
function documents() {
  log.debug("Entering documents().");
  const out = {};
  DOCUMENTS.forEach(function (name) {
    const file = path.join(ROOT, 'models', 'generated',
                           'openapi.' + name + '.json');
    if (fs.existsSync(file)) {
      out[name] = JSON.parse(fs.readFileSync(file, 'utf8'));
    }
  });
  log.debug("Leaving documents().");
  return out;
}

// A schema with its `$ref` followed, in one document.
function resolved(doc, schema) {
  log.debug("Entering resolved().");
  let node = schema;
  let hops = 0;
  while (node && typeof node.$ref === 'string' && hops < 16) {
    const name = node.$ref.split('/').pop();
    node = ((doc.components || {}).schemas || {})[name];
    hops++;
  }
  log.debug("Leaving resolved().");
  return node;
}

// The node a row's member path names, below an operation's request body:
// `a/items/b`, `a/oneOf[subschema #2]`. Also its parent, for `required`.
function memberAt(doc, operation, member) {
  log.debug("Entering memberAt().");
  const media = operation.requestBody && operation.requestBody.content &&
    operation.requestBody.content['application/json'];
  let parent = null;
  let node = resolved(doc, media && media.schema);
  const steps = member.split('/');
  for (let i = 0; i < steps.length && node; i++) {
    const step = steps[i];
    const alternative = /^(oneOf|anyOf|allOf)\[subschema #(\d+)\]$/.exec(step);
    parent = node;
    if (alternative) {
      node = resolved(doc, (node[alternative[1]] || [])[
        Number(alternative[2]) - 1]);
    } else if (step === 'items') {
      node = resolved(doc, node.items);
    } else {
      node = resolved(doc, (node.properties || {})[step]);
    }
  }
  log.debug("Leaving memberAt().");
  return { node: node, parent: parent, last: steps[steps.length - 1] };
}

// What one row of the exception file asks the document to hold, or a
// problem.
function checkRow(docs, row) {
  log.debug("Entering checkRow().");
  const head = /^(GET|POST|PUT|PATCH|DELETE) (\/\S*) (.*)$/.exec(row);
  if (!head || !REASON.test(row)) {
    log.debug("Leaving checkRow(). Not the form.");
    return 'not "METHOD PATH <oasdiff text> — the handler already ' +
      'refused this (#N)"';
  }
  const said = head[3].replace(REASON, '');
  const method = head[1].toLowerCase();
  const found = Object.keys(docs).map(function (name) {
    return { doc: docs[name],
             op: (docs[name].paths[head[2]] || {})[method] };
  }).filter(function (one) {
    return !!one.op;
  });
  if (found.length === 0) {
    log.debug("Leaving checkRow(). No such operation.");
    return 'no document has the operation';
  }
  let m = /^added the pattern `(.*)` to the `query` request parameter `(.*)`$/
    .exec(said);
  if (m) {
    const pattern = m[1];
    const name = m[2];
    const held = found.some(function (one) {
      return (one.op.parameters || []).some(function (p) {
        return p.in === 'query' && p.name === name && p.schema &&
          p.schema.pattern === pattern;
      });
    });
    log.debug("Leaving checkRow(). A query pattern.");
    return held ? null : 'the query parameter does not carry the pattern';
  }
  const at = function (member) {
    log.debug("Entering at().");
    const hit = found.map(function (one) {
      return memberAt(one.doc, one.op, member);
    }).filter(function (one) {
      return !!one.node;
    })[0];
    log.debug("Leaving at().");
    return hit;
  };
  m = /^added the pattern `(.*)` to the request property `(.*)`$/.exec(said);
  if (m) {
    const hit = at(m[2]);
    log.debug("Leaving checkRow(). A property pattern.");
    return hit && hit.node.pattern === m[1] ? null :
      'the member does not carry the pattern';
  }
  m = /^the `(.*)` request property's (max|min|minLength|maxLength|minItems|maxItems|multipleOf) was set to `(.*)`$/
    .exec(said);
  if (m) {
    const keyword = { max: 'maximum', min: 'minimum' }[m[2]] || m[2];
    const hit = at(m[1]);
    log.debug("Leaving checkRow(). A bound.");
    return hit && Number(hit.node[keyword]) === Number(m[3]) ? null :
      'the member does not carry ' + keyword + ' ' + m[3];
  }
  m = /^request property `(.*)` was restricted to a list of enum values$/
    .exec(said);
  if (m) {
    const hit = at(m[1]);
    log.debug("Leaving checkRow(). An enum.");
    return hit && Array.isArray(hit.node.enum) &&
      hit.node['x-refused-by-handler'] === true ? null :
      'the member carries no enum marked x-refused-by-handler';
  }
  m = /^the request property `(.*)` became required$/.exec(said);
  if (m) {
    const hit = at(m[1]);
    log.debug("Leaving checkRow(). Required.");
    return hit && Array.isArray(hit.parent.required) &&
      hit.parent.required.indexOf(hit.last) >= 0 ? null :
      'the member is not required';
  }
  log.debug("Leaving checkRow(). A form this test does not know.");
  return 'a change this test cannot check: say how it is in the document';
}

// Every node of a document, with where it is. A hot path: it recurses into
// every node of six documents, so no Entering/Leaving pair, which would
// drown the log.
function walk(node, where, visit) {
  if (!node || typeof node !== 'object') {
    return;
  }
  visit(node, where);
  Object.keys(node).forEach(function (key) {
    if (key !== 'example' && key !== 'examples') {
      walk(node[key], where + '/' + key, visit);
    }
  });
}

function run(t) {
  log.debug("Entering run().");
  const docs = documents();
  t.check(!!docs.management, 'the generated documents are there',
          Object.keys(docs).join(', '));

  t.log.info('=== 1. every named tightening is in its document ===');
  const rows = fs.readFileSync(TIGHTENED, 'utf8').split('\n')
    .filter(function (line) {
      return line.trim() !== '' && line.charAt(0) !== '#';
    });
  const problems = [];
  rows.forEach(function (row) {
    const problem = checkRow(docs, row);
    if (problem) {
      problems.push(problem + ': ' + row.slice(0, 200));
    }
  });
  t.check(rows.length > 0 && problems.length === 0,
          'each of the ' + rows.length + ' rows names a rule its document ' +
          'states, in the form the gate asks for',
          problems.slice(0, 20).join('\n') || 'none');

  t.log.info('=== 2. the two rules every door holds are published ===');
  const unpatterned = [];
  Object.keys(docs).forEach(function (name) {
    Object.keys(docs[name].paths).forEach(function (p) {
      Object.keys(docs[name].paths[p]).forEach(function (method) {
        (docs[name].paths[p][method].parameters || []).forEach(
          function (one) {
            const schema = one.in === 'query' && one.schema;
            const types = schema ? [].concat(schema.type) : [];
            if (types.indexOf('string') >= 0 && schema.enum === undefined &&
                typeof schema.pattern !== 'string') {
              unpatterned.push(name + ' ' + method.toUpperCase() + ' ' + p +
                               ' ?' + one.name);
            }
          });
      });
    });
  });
  t.check(unpatterned.length === 0,
          'every string query parameter states a pattern (the ' +
          'control-character rule, ' + QUERY_TEXT + ', unless its own)',
          unpatterned.slice(0, 20).join('\n') || 'none');
  const unbounded = [];
  const management = docs.management;
  Object.keys(management.paths).forEach(function (p) {
    Object.keys(management.paths[p]).forEach(function (method) {
      const body = management.paths[p][method].requestBody;
      walk(body, method.toUpperCase() + ' ' + p, function (node, where) {
        const types = [].concat(node.type);
        if (types.indexOf('integer') >= 0 &&
            (typeof node.maximum !== 'number' &&
             typeof node.exclusiveMaximum !== 'number' ||
             typeof node.minimum !== 'number' &&
             typeof node.exclusiveMinimum !== 'number')) {
          unbounded.push(where);
        }
      });
    });
  });
  t.check(unbounded.length === 0,
          'every management request integer states its bounds (at most ' +
          '±Number.MAX_SAFE_INTEGER, as the door holds it)',
          unbounded.slice(0, 20).join('\n') || 'none');

  t.log.info('=== 3. a keyword left to the handler is published and not ' +
             'enforced at the door ===');
  const marked = [];
  const wrong = [];
  Object.keys(docs).forEach(function (name) {
    walk(docs[name], name, function (node, where) {
      const list = node['x-handler-refuses'];
      if (list === undefined) {
        return;
      }
      if (!Array.isArray(list) || list.length === 0) {
        wrong.push(where + ': not a list');
        return;
      }
      list.forEach(function (keyword) {
        if (MARKABLE.indexOf(keyword) < 0) {
          wrong.push(where + ': ' + keyword + ' is not a keyword a ' +
                     'handler may state alone');
        } else if (node[keyword] === undefined) {
          wrong.push(where + ': names ' + keyword + ', which it does not ' +
                     'carry');
        }
      });
      marked.push(node);
    });
  });
  t.check(marked.length > 0 && wrong.length === 0,
          'each of the ' + marked.length + ' marked nodes carries what it ' +
          'names, and names only what a handler may refuse alone',
          wrong.slice(0, 20).join('\n') || 'none');
  const { AdminApi } = require('../mgmt-api/admin_api');
  const door = { deps: { log: log } };
  door.structureOnly = AdminApi.prototype.structureOnly.bind(door);
  const leftOver = marked.filter(function (node) {
    const compiled = door.structureOnly(node);
    return node['x-handler-refuses'].some(function (keyword) {
      return compiled[keyword] !== undefined &&
        !(keyword === 'maximum' &&
          compiled[keyword] === Number.MAX_SAFE_INTEGER) &&
        !(keyword === 'minimum' &&
          compiled[keyword] === -Number.MAX_SAFE_INTEGER);
    });
  });
  t.check(leftOver.length === 0,
          'the door\'s validator drops every keyword its node leaves to the ' +
          'handler (an integer keeps only the #1347 backstop)',
          leftOver.slice(0, 5).map(function (node) {
            return JSON.stringify(node).slice(0, 160);
          }).join('\n') || 'none');
  heldBodies(t, docs.management);
  log.debug("Leaving run().");
}

// A HELD BODY IS HELD TO WHAT THE DOOR HOLDS IT TO (#2671 beside #1394): the
// copy of an operation's body in a `$byOperation` answer model carries no
// keyword the door leaves to the handler, directly or through a `$ref`, or a
// list of pending approvals would answer 500 for a body the door accepted.
function heldBodies(t, doc) {
  log.debug("Entering heldBodies().");
  const schemas = (doc.components || {}).schemas || {};
  const copies = [];
  Object.keys(schemas).forEach(function (name) {
    (schemas[name].allOf || []).forEach(function (branch, at) {
      const body = branch && branch.then && branch.then.properties &&
        branch.then.properties.body;
      if (body && branch.if) {
        copies.push({ where: name + '/allOf/' + at, body: body });
      }
    });
  });
  const marked = [];
  copies.forEach(function (copy) {
    const seen = new Set();
    const pending = [{ node: copy.body, where: copy.where }];
    // Follows every `$ref` once: a component a held body names is checked
    // like the copy itself.
    while (pending.length > 0) {
      const one = pending.pop();
      walk(one.node, one.where, function (node, where) {
        if (node['x-handler-refuses'] !== undefined ||
            node['x-refused-by-handler'] !== undefined) {
          marked.push(where);
        }
        if (typeof node.$ref === 'string' && !seen.has(node.$ref)) {
          seen.add(node.$ref);
          pending.push({ node: resolved(doc, { $ref: node.$ref }),
                         where: node.$ref });
        }
      });
    }
  });
  t.check(copies.length > 0 && marked.length === 0,
          'no held body (' + copies.length + ' copies) carries a keyword the ' +
          'door leaves to the handler, directly or through a $ref',
          marked.slice(0, 10).join('\n') || 'none');
  log.debug("Leaving heldBodies().");
}

module.exports = {
  name: 'request_schema_rules',
  describe: 'the request schemas state what their handlers refuse, and the ' +
            'rules a handler states in its own words are published and left ' +
            'to it (#1394)',
  run: run
};
