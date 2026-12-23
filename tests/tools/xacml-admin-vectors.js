// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/xacml-admin-vectors.js
//
// ---------------------------------------------------------------------------
// XACML'S ADMINISTRATION, AS NODE ANSWERS IT (#444, the policy families): the
// vectors `rust/crates/sts-pap/tests/admin_vectors.rs` reads, run by
// `crypto-vectors.js` (`xacml-admin-node.json`) in a child of its own.
//
//   templates   every template over its defaults and over other answers: the
//               document made, or the refusal;
//   documents   the policies of the OASIS suite and one with every kind of
//               node: the editor's rows, what may be added at each, the
//               forms, the ALFA;
//   alfa        ALFA read back, ALFA written by hand, and each of them cut
//               and damaged;
//   edits       every action at every kind of node, with forms filled in at
//               random: what was said and the document it left;
//   worlds      acts one after another over a repository, with the rows and
//               the audit after each, and every view of it.
//
// The modules are the real ones. What is replaced is the directory the
// repository is kept in, which is a map here and there, and the
// applications' register. A builder is a tool, not service code, and logs
// nothing.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

// The same numbers on every run.
function numbers(seed) {
  let a = seed >>> 0;
  return function (below) {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) % below;
  };
}

function plain(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
const F3 = 'urn:oasis:names:tc:xacml:3.0:function:';
const XS = 'http://www.w3.org/2001/XMLSchema#';
const SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';
const RESOURCE = 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource';
const ACTION = 'urn:oasis:names:tc:xacml:3.0:attribute-category:action';
const RULE = 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:';
const POLICY = 'urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:';

// One document with every kind of node the editor draws.
function everyKind() {
  const designator = function (category, id, type) {
    return '<AttributeDesignator Category="' + category +
      '" AttributeId="' + id + '" DataType="' + XS + type +
      '" MustBePresent="false"/>';
  };
  const value = function (type, text) {
    return '<AttributeValue DataType="' + XS + type + '">' + text +
      '</AttributeValue>';
  };
  const match = '<Match MatchId="' + F1 + 'string-equal">' +
    value('string', 'a &amp; b &lt;c&gt;') +
    designator(SUBJECT, 'role', 'string') + '</Match>';
  const target = '<Target><AnyOf><AllOf>' + match + match +
    '</AllOf><AllOf>' + match + '</AllOf></AnyOf></Target>';
  const obligations = function (kind) {
    return '<ObligationExpressions><ObligationExpression ObligationId="urn:o:' +
      kind + '" FulfillOn="Permit"><AttributeAssignmentExpression ' +
      'AttributeId="urn:a:1" Category="' + SUBJECT + '" Issuer="me">' +
      value('string', 'said') + '</AttributeAssignmentExpression>' +
      '</ObligationExpression></ObligationExpressions>' +
      '<AdviceExpressions><AdviceExpression AdviceId="urn:d:' + kind +
      '" AppliesTo="Deny"><AttributeAssignmentExpression ' +
      'AttributeId="urn:a:2">' + designator(ACTION, 'verb', 'string') +
      '</AttributeAssignmentExpression></AdviceExpression>' +
      '</AdviceExpressions>';
  };
  const isIn = '<Apply FunctionId="' + F3 + 'any-of"><Function FunctionId="' +
    F1 + 'string-equal"/>' + value('string', 'x') +
    designator(RESOURCE, 'tag', 'string') + '</Apply>';
  const one = '<Policy PolicyId="urn:p:one" Version="1.2" ' +
    'RuleCombiningAlgId="' + RULE + 'deny-overrides">' +
    '<Description>The first, "quoted".</Description>' + target +
    '<VariableDefinition VariableId="known">' + isIn +
    '</VariableDefinition><VariableDefinition VariableId="few"><Apply ' +
    'FunctionId="' + F1 + 'string-is-in">' + value('string', 'x') +
    '<Apply FunctionId="' + F1 + 'string-bag">' + value('string', 'x') +
    value('string', 'y') + '</Apply></Apply>' +
    '</VariableDefinition><VariableDefinition VariableId="both">' +
    '<Apply FunctionId="' + F1 + 'and"><VariableReference ' +
    'VariableId="known"/>' + isIn + '</Apply></VariableDefinition>' +
    '<Rule RuleId="r1" Effect="Permit"><Description>One.</Description>' +
    target + '<Condition><Apply FunctionId="' + F1 + 'not">' +
    '<VariableReference VariableId="both"/></Apply></Condition>' +
    obligations('r1') + '</Rule><Rule RuleId="r2" Effect="Deny">' +
    '<Condition><VariableReference VariableId="known"/></Condition></Rule>' +
    obligations('p1') + '</Policy>';
  const two = '<Policy PolicyId="urn:p:two" Version="1.0" ' +
    'RuleCombiningAlgId="' + RULE + 'permit-overrides"><PolicyDefaults>' +
    '<XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116' +
    '</XPathVersion></PolicyDefaults><Target/><Rule RuleId="only" ' +
    'Effect="Permit"><Condition><Apply FunctionId="' + F1 +
    'integer-greater-than"><Apply FunctionId="' + F1 +
    'integer-one-and-only"><AttributeSelector Category="' + RESOURCE +
    '" Path="//md:record/md:age/text()" DataType="' + XS + 'integer" ' +
    'MustBePresent="false"/></Apply>' + value('integer', '3') +
    '</Apply></Condition></Rule></Policy>';
  return '<?xml version="1.0" encoding="UTF-8"?>\n<PolicySet xmlns="' +
    'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ' +
    'xmlns:md="urn:example:md" PolicySetId="urn:s:all" Version="1.0" ' +
    'PolicyCombiningAlgId="' + POLICY + 'deny-overrides"><Description>' +
    'Every kind of node.</Description>' + target + one +
    '<PolicySetIdReference Version="1.*">urn:s:other</PolicySetIdReference>' +
    '<PolicyIdReference EarliestVersion="1.0">urn:p:other' +
    '</PolicyIdReference><PolicySet PolicySetId="urn:s:in" Version="1.0" ' +
    'PolicyCombiningAlgId="' + POLICY + 'permit-overrides"><Target/>' + two +
    '</PolicySet>' + obligations('s') + '</PolicySet>';
}

function suite(ROOT) {
  const at = path.join(ROOT, 'xacml', 'conformance', 'mandatory');
  const out = [];
  fs.readdirSync(at).sort().forEach(function (one) {
    const dir = path.join(at, one);
    if (!fs.statSync(dir).isDirectory()) {
      return;
    }
    fs.readdirSync(dir).filter(function (name) {
      return /policy.*\.xml$/i.test(name);
    }).sort().forEach(function (name) {
      out.push({ name: one + '/' + name,
                 document: fs.readFileSync(path.join(dir, name), 'utf8') });
    });
  });
  return out;
}

function templateCases(m) {
  const pick = numbers(1);
  const out = [];
  const add = function (id, answers, name) {
    const made = m.templates.build(id, answers, { name: name || id });
    out.push(plain({ template: id, answers: answers, name: name || '',
                     why: made.ok ? null : made.why,
                     document: made.ok ? m.xml.writePolicy(made.policy)
                       : null }));
  };
  const lists = ['', 'none', 'one', 'one, two\n three ,,', 'NONE',
                 'risk-of-tls, "quoted" & <odd>'];
  m.templates.TEMPLATES.forEach(function (template) {
    add(template.id, {});
    add(template.id, {}, 'Ä name / of-Mine 7');
    for (let i = 0; i < 60; i++) {
      const answers = {};
      template.parameters.forEach(function (parameter) {
        const kind = pick(6);
        if (kind === 0) {
          return;
        }
        const dflt = String(parameter.dflt);
        const isSwitch = /^(yes|no)$/i.test(dflt);
        answers[parameter.name] = isSwitch
          ? ['yes', 'no', 'No ', 'off', '0', 'N', 'true', ''][pick(8)]
          : (kind === 1 ? dflt : (kind === 2 ? String(pick(100) / 8)
              : lists[pick(lists.length)]));
      });
      add(template.id, answers, pick(3) ? '' : 'named-' + i);
    }
  });
  add('no-such-template', {});
  add('', {});
  add('blank', { kind: ' PolicySet ' });
  add('blank', { kind: 7 });
  return out;
}

function parsedOf(m, document) {
  try {
    return m.xml.parsePolicy(document);
  } catch (e) {
    return null;
  }
}

function alfaCases(m, documents) {
  const pick = numbers(2);
  const out = [];
  const read = function (text) {
    try {
      const document = m.xml.writePolicy(m.alfa.parse(text));
      out.push({ alfa: text, document: document });
    } catch (e) {
      out.push({ alfa: text, why: String(e.message),
                 kind: e.xacmlStatus ? 'refused' : e.name });
    }
  };
  const texts = [];
  documents.forEach(function (one) {
    const policy = parsedOf(m, one.document);
    if (policy) {
      try {
        texts.push(m.alfa.write(policy));
      } catch (e) {
        texts.push('// ' + e.message);
      }
    }
  });
  texts.forEach(read);
  [ '', '   ', '// nothing', 'namespace a { }', 'policy p { }',
    'policy p { apply denyOverrides rule { permit } }',
    'namespace a.b { policy "urn:p" { apply firstApplicable\n' +
      ' target clause subject.role == "x" or subject.role == "y"\n' +
      ' clause action.id == "read"\n rule r { deny condition ' +
      'subject.age > 3 && !(subject.x == "1") } } }',
    'policyset s { apply permitOverrides policy a { apply denyOverrides ' +
      'rule { permit } } }',
    'policy p { apply nonsense rule { permit } }',
    'policy p { rule { maybe } }', 'policy p { apply denyOverrides',
    'policy p { apply denyOverrides rule r { permit on permit { ' +
      'obligation "urn:o" { a = "b" } } } }',
    '/* open', '"open', 'policy p @ { }', 'policy p { target }',
    'attribute a { id = "urn:a" type = string category = subjectCat }',
    'import a.*', 'policy p {\n\n  apply denyOverrides\n  rule {\n permit\n' +
      ' target clause a == }\n}' ].forEach(read);
  for (let i = 0; i < 700; i++) {
    const text = texts[pick(texts.length)];
    const at = pick(text.length + 1);
    const words = ['{', '}', '(', ')', '"', '==', 'or', 'and', 'clause',
                   'target', 'permit', 'rule', ',', ';', '\\', '\n', '5',
                   'policyset', 'apply', '.', '!', '/*', '//', 'é'];
    read([text.slice(0, at),
          text.slice(0, at) + text.slice(at + 1 + pick(8)),
          text.slice(0, at) + ' ' + words[pick(words.length)] + ' ' +
            text.slice(at)][pick(3)]);
  }
  return out;
}

// A form, filled in at random: right, wrong, or not at all.
function form(pick) {
  const of = {
    attributeId: ['role', 'urn:a:new', '', ' '],
    category: [SUBJECT, RESOURCE, 'urn:own:category', ''],
    combiningAlgId: [RULE + 'permit-overrides', POLICY + 'permit-overrides',
                     'urn:none', ''],
    contextSelectorId: ['urn:c', ''],
    dataType: [XS + 'string', XS + 'integer', 'urn:none', ''],
    description: ['Said & done.', '', '  two  words '],
    effect: ['Permit', 'Deny', 'permit', '', null, 7],
    functionId: [F1 + 'string-equal', F1 + 'and', F3 + 'any-of',
                 F1 + 'string-is-in', F1 + 'string-bag', 'urn:none', ''],
    id: ['urn:new', 'known', 'r1', '', ' x '],
    issuer: ['me', ''],
    lexical: ['text', '12', '', 'true', '<&>'],
    matchId: [F1 + 'string-equal', F1 + 'integer-equal', F1 + 'and', ''],
    maxDelegationDepth: ['3', '0', '-1', 'x', ''],
    mustBePresent: ['true', 'false', 'on', '', true, false],
    namespacePrefix: ['md', 'x', '', '1x'],
    namespaceUri: ['urn:example:md', ''],
    on: ['Permit', 'Deny', 'Never', ''],
    path: ['//md:record', 'text()', ''],
    ref: ['urn:p:other', ''],
    referenceKind: ['PolicyIdReference', 'PolicySetIdReference', 'x', ''],
    type: [XS + 'string', XS + 'integer', XS + 'boolean', 'urn:none', ''],
    value: ['text', '5', '', 'false'],
    variableId: ['known', 'both', 'none', ''],
    version: ['1.0', '2', '1.*', 'x', ''],
    xpathCategory: [RESOURCE, ''],
    xpathVersion: ['http://www.w3.org/TR/1999/REC-xpath-19991116', '']
  };
  const out = {};
  const given = pick(8) ? 3 : 0;
  Object.keys(of).forEach(function (name) {
    if (pick(4) < given) {
      // Mostly the first two, which are right.
      const all = of[name];
      out[name] = all[pick(3) ? pick(Math.min(2, all.length))
                              : pick(all.length)];
    }
  });
  return out;
}

function editCases(m, documents) {
  const pick = numbers(3);
  const out = [];
  const one = function (document, index, at, action, body) {
    const policy = m.xml.parsePolicy(document);
    const row = { document: index, path: at, action: action, body: body };
    let done;
    try {
      done = m.editor.applyEdit(policy, at, action, body);
      row.ok = done.ok;
      row.said = done.ok ? done.what : done.why;
      if (done.ok) {
        const after = m.xml.writePolicy(policy);
        try {
          m.xml.parsePolicy(after);
          row.after = after;
        } catch (e) {
          row.invalid = true;
        }
      }
    } catch (e) {
      row.threw = e.name;
    }
    out.push(plain(row));
  };
  documents.forEach(function (held, index) {
    const policy = parsedOf(m, held.document);
    if (!policy) {
      return;
    }
    const rows = m.editor.tree(policy);
    const isWhole = held.name === 'every-kind';
    const paths = rows.map(function (row) {
      return row.path;
    });
    if (isWhole) {
      paths.push('rules.9', 'children.0.rules', 'nothing', 'target',
                 'children.0.variables', 'children.x', 'description');
      paths.forEach(function (at) {
        m.actions.concat(['no-such-action', '']).forEach(function (action) {
          for (let i = 0; i < 3; i++) {
            one(held.document, index, at, action, form(pick));
          }
        });
      });
      return;
    }
    for (let i = 0; i < 6; i++) {
      one(held.document, index, paths[pick(paths.length)],
          m.actions[pick(m.actions.length)], form(pick));
    }
  });
  return out;
}

function documentCases(m, documents) {
  return documents.map(function (held) {
    const policy = parsedOf(m, held.document);
    if (!policy) {
      return { name: held.name, document: held.document, loads: false };
    }
    const row = { name: held.name, document: held.document, loads: true,
                  written: m.xml.writePolicy(policy) };
    row.tree = m.editor.tree(policy).map(function (one) {
      return { path: one.path, depth: one.depth, kind: one.kind,
               label: one.label, detail: one.detail,
               options: m.editor.optionsAt(policy, one.path),
               edit: m.admin.editDataFor(policy, one) };
    });
    row.gaps = m.editor.xpathVersionGaps(policy);
    row.alfa = m.admin.alfaOf(policy);
    return plain(row);
  });
}

// The directory's `ou=policies`, in a map.
function container() {
  const held = new Map();
  let changed = 0;
  return {
    held: held,
    full: false,
    allPolicies: function () {
      return Array.from(held.entries()).map(function (pair) {
        const attributes = {};
        Object.keys(pair[1]).forEach(function (name) {
          const value = pair[1][name];
          attributes[name.toLowerCase()] = Array.isArray(value) ? value
            : [String(value)];
        });
        return { name: pair[0], dn: 'cn=' + pair[0] + ',ou=policies',
                 attributes: attributes };
      });
    },
    writePolicy: function (name, attributes) {
      if (this.full && !held.has(name)) {
        return false;
      }
      changed++;
      held.set(name, attributes);
      return true;
    },
    deletePolicy: function (name) {
      changed++;
      return held.delete(name);
    },
    policyGeneration: function () {
      return changed;
    },
    policyRepository: function () {
      return null;
    },
    stampPolicy: function () {
      return false;
    },
    stampPolicyRepository: function () {
      return false;
    }
  };
}

function worldCases(m, documents) {
  const pick = numbers(4);
  const out = [];
  const states = { 'app-one': { known: true, enforced: true,
                                policy: 'fga-one' },
                   'app-two': { known: true, enforced: false,
                                policy: '' } };
  const audits = [];
  const own = Object.assign({}, m.admin.deps, {
    audit: { audit: function (row) {
      audits.push(plain(row));
    } },
    loadFga: function () {
      return new m.FgaPolicies(Object.assign({}, m.FgaPolicies.defaultDeps(), {
        applications: { fgaStateOf: function (id) {
          return states[id] || { known: false, enforced: false, policy: '' };
        } } }));
    }
  });
  const admin = new m.XacmlAdmin(own);
  const whole = documents.find(function (one) {
    return one.name === 'every-kind';
  }).document;
  const rbac = m.xml.writePolicy(
    m.templates.build('rbac', {}, { name: 'rbac' }).policy);
  const abac = m.xml.writePolicy(
    m.templates.build('abac', { resource: 'https://a.example/x' },
                      { name: 'abac' }).policy);
  const seeds = {
    empty: [],
    mixed: [
      ['main', rbac, { isRoot: true, description: 'The main one.' }],
      ['whole', whole, { description: 'Everything.' }],
      ['off', abac, { enabled: false }],
      ['fga-one', rbac, { application: 'app-one' }],
      ['fga-old', rbac, { application: 'app-gone',
                          orphanedAt: '20261101120530Z' }],
      ['fga-two', rbac, { application: 'app-two' }],
      ['of-role', rbac, { role: 'editors' }],
      ['of-route', rbac, { pepRoute: 'pep-1/route-1' }],
      ['access-control', rbac, {}]
    ]
  };
  const names = ['main', 'whole', 'off', 'fga-one', 'fga-old', 'fga-two',
                 'of-role', 'of-route', 'access-control', 'new-one', 'none',
                 'bad name', '', 'imported'];
  const act = function () {
    const name = names[pick(names.length)];
    const which = pick(10);
    if (which < 4) {
      // The two marked for a role and a route are the crate's own test.
      if (which === 2 && /^of-/.test(name)) {
        return { action: 'enable', name: name };
      }
      return { action: ['enable', 'disable', 'set-root', 'delete'][which],
               name: name };
    }
    if (which === 4) {
      return { action: 'import-alfa', name: name,
               alfa: ['policy p { apply denyOverrides rule { permit } }',
                      m.alfa.write(m.xml.parsePolicy(rbac)),
                      'policy {', ''][pick(4)] };
    }
    if (which === 5) {
      return { action: 'create-from-template', name: name,
               template: ['blank', 'rbac', 'abac', 'nothing'][pick(4)],
               p_adminRoles: 'boss', p_kind: 'PolicySet', other: 1 };
    }
    if (which === 6) {
      return [{ action: 'no-such' }, {}, { action: 5 }][pick(3)];
    }
    const at = m.store.read(name);
    const policy = at ? parsedOf(m, at.document) : null;
    const rows = policy ? m.editor.tree(policy) : [{ path: '' }];
    return Object.assign({ policy: name, path: rows[pick(rows.length)].path,
                           action: m.actions[pick(m.actions.length)] },
                         form(pick));
  };
  for (let w = 0; w < 60; w++) {
    const directory = container();
    m.store.setDirectory(directory);
    const seeded = w % 3 ? 'mixed' : 'empty';
    seeds[seeded].forEach(function (one) {
      m.store.write(one[0], one[1], one[2]);
    });
    if (w % 5 === 4) {
      directory.held.set('broken', {
        objectClass: ['top', 'xacmlPolicy'], xacmlPolicyId: 'urn:broken',
        xacmlPolicyDocument: '<Policy>', xacmlEnabled: 'TRUE',
        xacmlIsRoot: 'FALSE' });
      directory.full = true;
    }
    const start = plain(directory.allPolicies());
    const steps = [];
    for (let i = 0; i < 14; i++) {
      const body = act();
      audits.length = 0;
      let answer;
      // A document that cannot be written is thrown out of the action.
      try {
        answer = m.actions.indexOf(body.action) >= 0
          ? admin.editorAction(body) : admin.policyAction(body, null);
      } catch (e) {
        answer = { threw: e.name };
      }
      steps.push(plain({
        body: body, answer: answer, code: m.errorCodes.codeOf(answer) || null,
        audits: audits.slice(),
        rows: directory.allPolicies() }));
    }
    const queries = [{}, { q: 'FGA' }, { per: '2', page: '2' },
                     { per: '0.5' }, { per: 'x', page: '9' },
                     { routable: 'true' }, { q: ['urn:', 'x'], per: ['3'] },
                     { page: '-3', per: '9999' }];
    const asked = [{}, { subject: 'nobody-at-all' },
                   { resource: 'https://a.example/x' },
                   { subject: 'nobody-at-all', action: 'read',
                     resource: 'https://a.example/x' }];
    const last = plain({
      start: start, isFull: directory.full, steps: steps,
      policies: queries.map(function (query) {
        const answer = admin.policiesJson(query);
        delete answer.templates;
        return { query: query, answer: answer };
      }),
      editors: ['', 'main', 'whole', 'broken', 'none'].map(function (name) {
        const answer = admin.editorJson(name);
        delete answer.menus;
        return { name: name, answer: answer };
      }),
      decisions: asked.map(function (query) {
        return { query: query, answer: admin.decideJson(query) };
      })
    });
    out.push(last);
  }
  m.store.setDirectory(null);
  return { states: states, worlds: out };
}

function build(ROOT) {
  require(path.join(ROOT, 'common', 'protocol_stack'));
  const of = function (name) {
    return require(path.join(ROOT, 'xacml', name));
  };
  const admins = of('xacml_admin');
  const deps = admins.XacmlAdmin.defaultDeps();
  const admin = new admins.XacmlAdmin(deps);
  admin.deps = deps;
  const m = { xml: of('xacml_xml'), alfa: of('xacml_alfa'),
              editor: of('xacml_editor'), templates: of('xacml_templates'),
              store: of('xacml_store'), admin: admin,
              XacmlAdmin: admins.XacmlAdmin,
              FgaPolicies: of('fga_policies').FgaPolicies,
              errorCodes: require(path.join(ROOT, 'common', 'error_codes')),
              actions: admins.EDITOR_ACTIONS };
  const documents = [{ name: 'every-kind', document: everyKind() }]
    .concat(suite(ROOT));
  m.templates.TEMPLATES.forEach(function (one) {
    const made = m.templates.build(one.id, {}, { name: one.id });
    documents.push({ name: 'template ' + one.id,
                     document: m.xml.writePolicy(made.policy) });
  });
  return {
    actions: { policy: admins.POLICY_ACTIONS, editor: admins.EDITOR_ACTIONS },
    catalogue: plain(m.templates.catalogue()),
    menus: plain(admin.editorMenus()),
    templates: templateCases(m),
    documents: documentCases(m, documents),
    alfa: alfaCases(m, documents),
    edits: editCases(m, documents),
    repository: worldCases(m, documents)
  };
}

module.exports = { build: build };
