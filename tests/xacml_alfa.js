// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_alfa.js
//
// ---------------------------------------------------------------------------
// ALFA, IN BOTH DIRECTIONS, AND THE ONE CONTRACT THIS SERVICE CAN ACTUALLY
// KEEP ABOUT IT.
//
// ALFA is an OASIS **Committee Specification Draft**. There is no conformance
// suite for it, no schema, and no second implementation to disagree with —
// which is a completely different footing from the engine, where 455 cases
// somebody else wrote hold it honest. So there is nothing here to check
// against, and a test that merely drove this implementation against itself
// would prove that it is self-consistent and nothing more.
//
// What it CAN prove is the contract `xacml_alfa.js` states in its header:
//
//   **ANYTHING THE EMITTER WRITES, THE PARSER READS, AND THE POLICY DECIDES
//   IDENTICALLY EITHER WAY.**
//
// That is three separate claims and this file asserts all three:
//
//   1. the ALFA is STABLE — write, parse, write again, byte-identical;
//   2. the policy that comes back TYPE-CHECKS as XACML;
//   3. it makes the SAME DECISIONS as the original, over a set of requests
//      chosen to exercise each of its rules.
//
// The third is the one that matters, and the one a round-trip test usually
// leaves out. A syntax can round-trip perfectly and still have swapped the
// sides of a comparison — `age > 18` becoming `18 > age` — which produces a
// stable, type-checking, well-formed policy that decides the opposite. That
// specific mistake is why `mirrorOperator()` exists, and the decision
// assertions below are the only thing that would catch it.
// ---------------------------------------------------------------------------

const model = require('../xacml/xacml_model');
const xml = require('../xacml/xacml_xml');
const alfa = require('../xacml/xacml_alfa');
const store = require('../xacml/xacml_store');
const templates = require('../xacml/xacml_templates');
const pdp = require('../xacml/xacml_pdp');
const pap = require('../xacml/xacml_admin');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'xacml_alfa',
  level: process.env.LOG_LEVEL || 'info' });

require('../ldap/ldap_server');

// ---------------------------------------------------------------------------
// A HANDFUL OF REQUESTS, BUILT ONCE. No PIP: the point here is that TWO
// RENDERINGS OF ONE POLICY AGREE, and a directory lookup would be the same
// answer on both sides of the comparison while adding a way for the test to
// depend on seeded data.
// ---------------------------------------------------------------------------
function requestFor(attributes, action) {
  log.debug("Entering requestFor().");
  const subjectAttributes = Object.keys(attributes).map(function (id) {
    return { attributeId: id, issuer: null, includeInResult: false,
             values: [{ type: model.TYPE.STRING,
                        lexical: String(attributes[id]) }] };
  });
  log.debug("Leaving requestFor().");
  return {
    returnPolicyIdList: false, combinedDecision: false,
    categories: [
      { category: model.CATEGORY.ACCESS_SUBJECT, id: null, content: null,
        attributes: subjectAttributes },
      { category: model.CATEGORY.ACTION, id: null, content: null,
        attributes: [{ attributeId: model.ATTRIBUTE.ACTION_ID, issuer: null,
                       includeInResult: false,
                       values: [{ type: model.TYPE.STRING,
                                  lexical: action }] }] },
      { category: model.CATEGORY.RESOURCE, id: null, content: null,
        attributes: [{ attributeId: model.ATTRIBUTE.RESOURCE_ID, issuer: null,
                       includeInResult: false,
                       values: [{ type: model.TYPE.ANYURI,
                                  lexical: 'https://example.test/records' }] }]
      },
      { category: model.CATEGORY.ENVIRONMENT, id: null, content: null,
        attributes: [] }
    ]
  };
}

const PROBES = [
  { what: 'admin doing anything',
    request: requestFor({ employeeType: 'admin' }, 'DELETE') },
  { what: 'staff reading',
    request: requestFor({ employeeType: 'staff' }, 'GET') },
  { what: 'staff deleting',
    request: requestFor({ employeeType: 'staff' }, 'DELETE') },
  { what: 'a stranger',
    request: requestFor({ employeeType: 'contractor' }, 'GET') },
  { what: 'nobody at all', request: requestFor({}, 'GET') },
  { what: 'the ABAC subject',
    request: requestFor({ departmentNumber: '42' }, 'GET') },
  { what: 'the wrong department',
    request: requestFor({ departmentNumber: '7' }, 'GET') }
];

function decisionsOf(policy) {
  log.debug("Entering decisionsOf().");
  log.debug("Leaving decisionsOf().");
  return PROBES.map(function (probe) {
    return pdp.evaluate(policy, probe.request, {}).decision;
  });
}

// ---------------------------------------------------------------------------
// THE THREE CLAIMS, OVER EVERY POLICY THIS SERVICE CAN PRODUCE.
// ---------------------------------------------------------------------------
function checkRoundTrip(t, name, policy) {
  log.debug("Entering checkRoundTrip().");
  let text;
  try {
    text = alfa.write(policy);
  } catch (error) {
    t.check(false, name + ': renders as ALFA', error.message);
    log.debug("Leaving checkRoundTrip().");
    return;
  }
  t.check(text.indexOf('namespace') === 0,
          name + ': renders as ALFA', text.length + ' bytes');

  let back;
  try {
    back = alfa.parse(text);
  } catch (error) {
    t.check(false, name + ': and parses back', error.message);
    log.debug("Leaving checkRoundTrip().");
    return;
  }
  t.check(true, name + ': and parses back');

  // CLAIM 1 — stable.
  t.equal(alfa.write(back), text,
          name + ': writing it again is byte-identical');

  // CLAIM 2 — still valid XACML. `parsePolicy()` validates, so this is a
  // type-check and not merely a parse.
  let reloaded = null;
  try {
    reloaded = xml.parsePolicy(xml.writePolicy(back));
  } catch (error) {
    t.check(false, name + ': the result TYPE-CHECKS as XACML', error.message);
    log.debug("Leaving checkRoundTrip().");
    return;
  }
  t.check(true, name + ': the result type-checks as XACML');

  // CLAIM 3 — and it decides the same. See the header: this is the one that
  // catches a swapped comparison, which claims 1 and 2 cannot.
  const before = decisionsOf(policy).join(',');
  const after = decisionsOf(reloaded).join(',');
  t.equal(after, before,
          name + ': and reaches the SAME decision on all ' + PROBES.length +
          ' probes');
  log.debug("Leaving checkRoundTrip().");
}

function checkEveryPolicy(t) {
  log.debug("Entering checkEveryPolicy().");
  checkRoundTrip(t, 'the seeded policy',
                 xml.parsePolicy(store.SEED_DOCUMENT));
  templates.TEMPLATES.forEach(function (row) {
    const built = templates.build(row.id, {}, { name: row.id });
    if (built.ok) {
      checkRoundTrip(t, 'the ' + row.id + ' template', built.policy);
    }
  });
  log.debug("Leaving checkEveryPolicy().");
}

// ---------------------------------------------------------------------------
// HAND-WRITTEN ALFA, which is the case the emitter can never exercise.
// ---------------------------------------------------------------------------
const HAND_WRITTEN = [
  'namespace example {',
  '    attribute role {',
  '        category = subjectCat',
  '        id = "employeeType"',
  '        type = string',
  '    }',
  '    attribute clearance {',
  '        category = subjectCat',
  '        id = "clearanceLevel"',
  '        type = integer',
  '    }',
  '    attribute act {',
  '        category = actionCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"',
  '        type = string',
  '    }',
  '',
  '    policy handWritten {',
  '        id = "urn:test:hand-written"',
  '        apply denyUnlessPermit',
  '        rule cleared {',
  '            permit',
  '            target clause role == "staff" or role == "admin"',
  '            target clause act == "GET"',
  '            condition integerGreaterThanOrEqual(',
  '                integerOneAndOnly(clearance), 3)',
  '        }',
  '    }',
  '}'
].join('\n');

function checkHandWritten(t) {
  log.debug("Entering checkHandWritten().");
  let policy = null;
  try {
    policy = alfa.parse(HAND_WRITTEN);
  } catch (error) {
    t.check(false, 'a hand-written ALFA policy parses', error.message);
    log.debug("Leaving checkHandWritten().");
    return;
  }
  t.check(true, 'a hand-written ALFA policy parses');
  t.equal(policy.id, 'urn:test:hand-written',
          'the `id = "..."` property carries the real PolicyId — the ALFA ' +
          'identifier is a slug and cannot hold a colon, so emitting only ' +
          'the slug would silently rename every policy');
  t.equal(policy.rules.length, 1, 'with its one rule');

  // The three-level target: one clause is one AnyOf, `or` gives two AllOf
  // alternatives inside it, and the second clause is a second AnyOf.
  const target = policy.rules[0].target;
  t.equal(target.anyOf.length, 2,
          'two `target clause` lines become two AnyOf — which is an AND');
  t.equal(target.anyOf[0].allOf.length, 2,
          'and `or` inside one clause becomes two alternatives — an OR');

  let ok = true;
  let why = '';
  try {
    xml.parsePolicy(xml.writePolicy(policy));
  } catch (error) {
    ok = false;
    why = error.message;
  }
  t.check(ok, 'and the whole thing type-checks as XACML', why);
  log.debug("Leaving checkHandWritten().");
}

// ---------------------------------------------------------------------------
// THE REFUSALS. Each is a mistake somebody will make, and each fails in a way
// that is worth being loud about.
// ---------------------------------------------------------------------------
function refusal(t, what, text, expected) {
  log.debug("Entering refusal().");
  let message = null;
  try {
    alfa.parse(text);
  } catch (error) {
    message = error.message;
  }
  if (!message) {
    t.check(false, what, 'it was ACCEPTED');
    log.debug("Leaving refusal().");
    return;
  }
  t.check(expected.test(message), what, message);
  log.debug("Leaving refusal().");
}

function checkRefusals(t) {
  log.debug("Entering checkRefusals().");
  // THE MOST USEFUL ONE. An undeclared attribute is otherwise a policy that
  // quietly matches nothing — which looks exactly like a policy that is
  // working correctly and denying you.
  refusal(t, 'an undeclared attribute is refused, and the refusal lists what ' +
             'IS declared',
          'namespace x { policy p { id = "u:p" apply denyUnlessPermit ' +
          'rule r { permit target clause nosuchThing == "a" } } }',
          /never declared/);

  refusal(t, 'a policy with no `apply` line is refused rather than defaulted',
          'namespace x { policy p { id = "u:p" rule r { permit } } }',
          /combining algorithm/);

  refusal(t, 'a rule that says neither permit nor deny is refused',
          'namespace x { policy p { id = "u:p" apply denyUnlessPermit ' +
          'rule r { } } }',
          /permit nor deny/);

  refusal(t, 'an unknown combining algorithm is refused and the refusal ' +
             'names the real ones',
          'namespace x { policy p { apply sometimesMaybe rule r { permit } } }',
          /denyUnlessPermit/);

  refusal(t, 'an unknown function is refused',
          'namespace x { policy p { id = "u:p" apply denyUnlessPermit ' +
          'rule r { permit condition notARealFunction("a") } } }',
          /no function called/);

  // `!=` has no XACML match function, so it cannot appear in a Target — and
  // saying so is more use than a generic parse error, because the fix is to
  // move it into a Condition.
  refusal(t, '`!=` in a target clause is refused WITH the reason and the fix',
          'namespace x { attribute a { category = subjectCat id = "a" ' +
          'type = string } policy p { id = "u:p" apply denyUnlessPermit ' +
          'rule r { permit target clause a != "b" } } }',
          /condition/);

  refusal(t, 'two top-level policies are refused — a PDP evaluates one ' +
             'document',
          'namespace x { policy p { id="u:p" apply denyUnlessPermit } ' +
          'policy q { id="u:q" apply denyUnlessPermit } }',
          /more than one top-level policy/);

  refusal(t, 'an unterminated string is refused with its line number',
          'namespace x { policy p { id = "unterminated } }',
          /unterminated string/i);

  // WHAT WOULD BE LEFT OUT IS REFUSED. A rule stands in a policy and a policy
  // in a policyset; either written in the other was read and dropped, so a
  // deny its author wrote decided nothing.
  refusal(t, 'a rule written in a policyset is refused, not dropped',
          'namespace x { policyset s { apply denyOverrides ' +
          'rule r { deny } policy p { apply permitOverrides ' +
          'rule q { permit } } } }',
          /rule/);
  refusal(t, 'a policy written in a policy is refused, not dropped',
          'namespace x { policy p { apply permitOverrides ' +
          'rule q { permit } policy d { apply denyOverrides ' +
          'rule r { deny } } } }',
          /polic/);
  // Asked for the reason, because running out of stack is an error too.
  refusal(t, 'an expression nested past the bound is refused for its depth',
          'namespace x { policy p { apply denyOverrides rule r { permit ' +
          'condition ' + '('.repeat(50000) + 'true' + ')'.repeat(50000) +
          ' } } }',
          /nested|deep/);
  refusal(t, 'and so are namespaces and policysets nested past it',
          'namespace x { ' + 'policyset s { apply denyOverrides '
            .repeat(20000) + '}'.repeat(20000) + ' }',
          /nested|deep/);
  log.debug("Leaving checkRefusals().");
}

// ---------------------------------------------------------------------------
// TYPED LITERALS, which are this dialect's own extension and the thing most
// likely to be quietly dropped by a future change.
// ---------------------------------------------------------------------------
function checkTypedLiterals(t) {
  log.debug("Entering checkTypedLiterals().");
  const text = [
    'namespace x {',
    '    attribute when { category = environmentCat id = "d" type = date }',
    '    policy p {',
    '        id = "urn:test:dates"',
    '        apply denyUnlessPermit',
    '        rule r {',
    '            permit',
    '            target clause when == date("2026-01-01")',
    '        }',
    '    }',
    '}'
  ].join('\n');
  let policy = null;
  try {
    policy = alfa.parse(text);
  } catch (error) {
    t.check(false, 'a typed literal parses', error.message);
    log.debug("Leaving checkTypedLiterals().");
    return;
  }
  const match = policy.rules[0].target.anyOf[0].allOf[0].matches[0];
  t.equal(match.value.type, model.TYPE.DATE,
          'date("2026-01-01") is a DATE and not a string — without the cast ' +
          'form it would come back as a string and the policy would silently ' +
          'stop comparing dates');
  t.check(/date\("2026-01-01"\)/.test(alfa.write(policy)),
          'and it is written back in the same form');
  log.debug("Leaving checkTypedLiterals().");
}

// ---------------------------------------------------------------------------
// THE PAP'S IMPORT ACTION, against the real store.
// ---------------------------------------------------------------------------
function checkImport(t) {
  log.debug("Entering checkImport().");
  const imported = pap.combinedAction({ action: 'import-alfa',
                                        name: 'alfa-import',
                                        alfa: HAND_WRITTEN });
  t.check(imported.ok, 'the PAP imports a policy from ALFA',
          imported.why || imported.what);
  const stored = store.read('alfa-import');
  t.check(!!stored, 'and it is in the repository');
  if (stored) {
    // STORED AS XACML XML. The repository holds one representation; a stored
    // ALFA text beside a stored XML one would be two documents that could
    // disagree.
    t.check(stored.document.indexOf('<Policy') >= 0,
            'stored as XACML XML rather than as the ALFA it arrived as');
    t.equal(stored.id, 'urn:test:hand-written',
            'with the PolicyId the ALFA declared');
  }

  const bad = pap.combinedAction({ action: 'import-alfa', name: 'bad',
                                   alfa: 'namespace x { oops }' });
  t.check(!bad.ok, 'ALFA that does not parse is refused', bad.why);
  t.check(!store.read('bad'),
          'and nothing is written when it is');

  pap.combinedAction({ action: 'delete', name: 'alfa-import' });
  log.debug("Leaving checkImport().");
}

// ---------------------------------------------------------------------------
// EVERY COMPARISON OPERATOR, AND A DESIGNATOR'S MUSTBEPRESENT AND ISSUER.
//
// Two round trips that used to change the policy with no error anywhere.
// `-equal` is also the tail of `-greater-than-or-equal` and
// `-less-than-or-equal`, and an emitter that took the first suffix in its
// table wrote both as `==`, which reads back as `-equal`. And the emitter
// wrote a designator as its bare short name, so MustBePresent came back false
// and Issuer came back absent: a missing attribute's Indeterminate became
// NotApplicable, and an attribute from any issuer matched.
// ---------------------------------------------------------------------------
function comparisonPolicy(functionId) {
  log.debug("Entering comparisonPolicy().");
  const document = '<Policy xmlns="' + model.NS_XACML + '" ' +
    'PolicyId="urn:test:cmp" Version="1.0" RuleCombiningAlgId="' +
    model.RULE_ALG.DENY_UNLESS_PERMIT + '"><Target/>' +
    '<Rule RuleId="r" Effect="Permit"><Condition>' +
    '<Apply FunctionId="' + functionId + '">' +
    '<Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:' +
    'integer-one-and-only"><AttributeDesignator AttributeId="age" ' +
    'Category="' + model.CATEGORY.ACCESS_SUBJECT + '" DataType="' +
    model.TYPE.INTEGER + '" MustBePresent="false"/></Apply>' +
    '<AttributeValue DataType="' + model.TYPE.INTEGER + '">5' +
    '</AttributeValue></Apply></Condition></Rule></Policy>';
  log.debug("Leaving comparisonPolicy().");
  return xml.parsePolicy(document);
}

function checkOperatorsAndQualifiers(t) {
  log.debug("Entering checkOperatorsAndQualifiers().");
  ['equal', 'greater-than', 'greater-than-or-equal', 'less-than',
   'less-than-or-equal'].forEach(function (name) {
    const functionId = 'urn:oasis:names:tc:xacml:1.0:function:integer-' +
      name;
    const back = alfa.parse(alfa.write(comparisonPolicy(functionId)));
    t.equal(back.rules[0].condition.functionId, functionId,
            'integer-' + name + ' is the same function after ALFA');
  });

  const designator = function (id, mustBePresent, issuer) {
    log.debug("Entering designator().");
    log.debug("Leaving designator().");
    return '<AttributeDesignator AttributeId="' + id + '" Category="' +
      model.CATEGORY.ACCESS_SUBJECT + '" DataType="' + model.TYPE.STRING +
      '" MustBePresent="' + mustBePresent + '"' +
      (issuer ? ' Issuer="' + issuer + '"' : '') + '/>';
  };
  const value = '<AttributeValue DataType="' + model.TYPE.STRING +
    '">x</AttributeValue>';
  const policy = xml.parsePolicy(
    '<Policy xmlns="' + model.NS_XACML + '" PolicyId="urn:test:q" ' +
    'Version="1.0" RuleCombiningAlgId="' + model.RULE_ALG.DENY_OVERRIDES +
    '"><Target/><Rule RuleId="r" Effect="Permit"><Target><AnyOf><AllOf>' +
    '<Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">' +
    value + designator('a', 'true', 'https://issuer.example/&quot;q\\') +
    '</Match></AllOf></AnyOf></Target><Condition><Apply FunctionId="' +
    'urn:oasis:names:tc:xacml:1.0:function:string-is-in">' + value +
    designator('b', 'false', 'iss') + '</Apply></Condition></Rule>' +
    '</Policy>');
  const text = alfa.write(policy);
  t.check(text.indexOf('[mustbepresent issuer=') >= 0,
          'a MustBePresent designator with an Issuer is written with both');
  t.check(text.indexOf('[issuer="iss"]') >= 0,
          'an optional one with an Issuer is written with the issuer alone');
  let back = null;
  try {
    back = alfa.parse(text);
  } catch (error) {
    t.check(false, 'and the qualifiers parse back', error.message);
    log.debug("Leaving checkOperatorsAndQualifiers().");
    return;
  }
  const match = back.rules[0].target.anyOf[0].allOf[0].matches[0].reference;
  t.equal(match.mustBePresent, true, 'MustBePresent survives the round trip');
  t.equal(match.issuer, 'https://issuer.example/"q\\',
          'and so does the Issuer, quotes and backslashes included');
  const used = back.rules[0].condition.args[1];
  t.equal(used.mustBePresent, false, 'an optional designator stays optional');
  t.equal(used.issuer, 'iss', 'and keeps its Issuer');
  t.equal(alfa.write(back), text, 'and the ALFA is stable');
  const missing = requestFor({}, 'GET');
  t.equal(pdp.evaluate(back, missing, {}).decision,
          pdp.evaluate(policy, missing, {}).decision,
          'a request missing the required attribute decides the same');

  refusal(t, 'an unknown qualifier is refused',
          'namespace x { attribute role { category = subjectCat ' +
          'id = "role" type = string } policy p { apply denyOverrides ' +
          'rule r { permit target clause role[mandatory] == "x" } } }',
          /Unknown qualifier "mandatory"/);
  refusal(t, 'a repeated qualifier is refused',
          'namespace x { attribute role { category = subjectCat ' +
          'id = "role" type = string } policy p { apply denyOverrides ' +
          'rule r { permit target clause role[mustbepresent mustbepresent] ' +
          '== "x" } } }',
          /given twice/);
  log.debug("Leaving checkOperatorsAndQualifiers().");
}

function run(t) {
  log.debug("Entering run().");
  checkEveryPolicy(t);
  checkHandWritten(t);
  checkRefusals(t);
  checkTypedLiterals(t);
  checkOperatorsAndQualifiers(t);
  checkImport(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xacml_alfa',
  describe: 'ALFA read and written, and that both renderings decide the same',
  run: run
};
