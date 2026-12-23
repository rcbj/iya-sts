// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: pdp-vectors.js
//
// ---------------------------------------------------------------------------
// THE SERVICE'S OWN POLICY DECISIONS (#444 phase 4, the `sts-pdp` crate):
// what Node's embedded enforcement points answer today, for the crate to
// answer identically. Written by `tests/tools/crypto-vectors.js` as
// `pdp-node.json` (`STS_ONLY=pdp`), read by
// `rust/crates/sts-pdp/tests/pdp_vectors.rs`.
//
//   tables     the attribute tables of `xacml_templates.ts`
//   sentences  each refusal's English, over its values
//   documents  the built-in policies under several names, as XML
//   questions  each verdict question's request and the verdict, by the
//              built-in policy, by a stored one, and by none
//   decisions  the gates and enforcement points over whole worlds:
//              `pdp-decision-vectors.js`
//   conditional  conditional access: `pdp-conditional-vectors.js`
//
// AND THE CRATE'S OWN COPIES. `STS_WRITE_POLICIES=<dir>` writes the
// built-in policies there as the documents `rust/crates/sts-pdp/policies/`
// holds: a template built with its defaults under the name BASE_NAME, which
// the crate replaces. The vectors above are what says they are current.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const BASE_NAME = 'sts-built-in-name';
const BUILT_IN = ['role-issuance', 'access-control', 'risk-response',
                  'signal-response'];
const NAMES = ['role-issuance', 'House Rules (2)', '---'];
const HEADER = '<!--\nSPDX-FileCopyrightText: 2026 Iya CyberSecurity ' +
  'Solutions, LLC\nSPDX-License-Identifier: BUSL-1.1\n-->\n';

// Every subset of values worth telling apart, one member at a time off a
// base question: enough to reach each rule without a cross product.
function variants(base, changes) {
  return [base].concat(changes.map(function (change) {
    return Object.assign({}, base, change);
  }));
}

function sentences(ROOT) {
  const Sentence = require(path.join(ROOT, 'common', 'sentence'));
  const yesNo = ['yes', 'no'];
  const rows = [
    ['refusals.authn.failed', {}],
    ['refusals.account.disabledNoIssue', { account: 'mallory' }],
    ['refusals.policy.compliantDeviceRequired', {}],
    ['refusals.policy.adminCompliantDeviceRequired', {}],
    ['refusals.policy.deviceBoundPending', {}],
    ['refusals.policy.deviceBoundRefused', { fact: 'skipped' }],
    ['refusals.policy.deviceBoundRefused', { fact: 'timedout' }],
    ['refusals.policy.mechanismRequired', { mechanisms: 'a or b' }],
    ['refusals.policy.secondFactorRequired', { factors: 'c or d' }],
    ['refusals.policy.noIssuanceDecision', {}],
    ['refusals.policy.protocolNotConfigured', {}],
    ['refusals.policy.strongerAuthentication', {}]
  ];
  yesNo.forEach(function (a) {
    rows.push(['refusals.policy.indeterminate',
               { status: 'a fault', anyStatus: a }]);
    yesNo.forEach(function (b) {
      rows.push(['refusals.policy.otherRuleDenied',
                 { application: 'app', required: 'R1 or R2', named: a,
                   who: 'ada', carried: 'urn:x', anyCarried: b }]);
      rows.push(['refusals.policy.phishingResistance',
                 { application: 'app', named: b, who: 'ada',
                   lacked: a === 'yes' ? 'hardware-protected'
                                       : 'phishing-resistant' }]);
      yesNo.forEach(function (c) {
        rows.push(['refusals.policy.roleRequired',
                   { application: 'app', required: 'R1', anyRequired: a,
                     named: b, who: 'ada', held: 'R3, R4', anyHeld: c }]);
      });
    });
  });
  return rows.map(function (row) {
    return { key: row[0], params: row[1],
             text: String(Sentence.say(row[0], row[1])) };
  });
}

// ---- The verdict questions ------------------------------------------------

function scopeQuestions(verdicts, model) {
  const gated = function (scope, attributes) {
    return { scope: scope, gated: true, attributes: attributes || [] };
  };
  const A = verdicts.ATTRIBUTE;
  const facts = [
    { scope: 'openid', attributes: [] },
    gated('orders:read'),
    gated('orders:write', [verdicts.resourceFact(A.SCOPE_GATED, true),
      verdicts.resourceStrings(A.AUTHORIZING_ROLE, ['ORDERS'])]),
    gated('orders:admin', [verdicts.resourceFact(A.SCOPE_GATED, true),
      verdicts.resourceStrings(A.AUTHORIZING_ROLE, ['OTHER'])])
  ];
  [A.SCOPE_PROTECTED, A.SCOPE_DECLARED, A.SCOPE_IN_DEFAULTS,
   A.SCOPE_NAMES_PARTY, A.SCOPE_DEVICE_SSO, A.SCOPE_DELEGATED,
   A.SCOPE_GRANTED, A.SCOPE_APPLICATION_PERMISSION, A.SCOPE_CONSENTED,
   A.SCOPE_IN_SUBJECT_TOKEN].forEach(function (id, i) {
    [true, false].forEach(function (on) {
      facts.push({ scope: 'fact-' + i + '-' + on,
        attributes: [verdicts.resourceFact(id, on),
          verdicts.subjectFact(A.CLIENT_HAS_DECLARATION, i % 2 === 0)] });
    });
  });
  const base = { subject: { kind: 'user', name: 'ada' }, client: 'shop',
    held: ['ORDERS'], requested: ['openid', 'orders:read'], facts: facts,
    grantType: 'authorization_code', protocol: 'OAuth 2.0',
    mode: 'development', stage: 'authorize', settings: {} };
  return variants(base, [
    { mode: 'product' }, { mode: 'product', stage: 'token' },
    { stage: 'consent', consentRequired: true },
    { stage: 'consent', consentRequired: false, mode: 'product' },
    { held: [], mode: 'product' },
    { subject: { kind: 'application', name: 'batch' }, mode: 'product',
      grantType: 'client_credentials', stage: 'token' },
    { grantType: 'urn:ietf:params:oauth:grant-type:token-exchange',
      stage: 'exchange', mode: 'product' },
    { action: 'issue-authorization-detail', mode: 'product',
      facts: [
        { scope: 'payment', attributes: [
          verdicts.resourceFact(A.DETAIL_TYPE_PUBLISHED, true),
          verdicts.resourceFact(A.SERVER_HAS_DETAIL_TYPES, true)] },
        { scope: 'unknown', attributes: [
          verdicts.resourceFact(A.DETAIL_TYPE_PUBLISHED, false),
          verdicts.resourceFact(A.SERVER_HAS_DETAIL_TYPES, true)] },
        { scope: 'unregistered', attributes: [
          verdicts.resourceFact(A.DETAIL_TYPE_REGISTERED, false),
          verdicts.subjectFact(A.CLIENT_HAS_DETAIL_TYPES, true)] }] },
    { settings: { 'oauth2.scopePolicy': 'strict', 'a.flag': true,
                  'a.number': 3, 'a.nothing': null }, mode: 'product' },
    { facts: [] },
    { facts: [{ scope: 'typed', attributes: [
      { category: model.CATEGORY.RESOURCE, id: 'urn:x:n', values: [1, 2],
        type: model.TYPE.INTEGER }] }] }
  ]);
}

function exchangeQuestions() {
  const subject = { id: 'ada', kind: 'user', roles: ['STAFF'],
    groups: ['people'], semantics: ['delegation', 'impersonation'],
    defaultSemantics: '', delegates: [], notDelegated: false };
  const actor = { id: 'front', kind: 'application', registered: true,
    roles: [], semantics: ['delegation', 'impersonation'],
    defaultSemantics: '', delegatesTo: ['back'], subjectGroups: [] };
  const target = { id: 'back', count: 1, registered: true,
    requiredRoles: ['EVERYBODY'], accepts: [] };
  const facts = { subject: subject, actor: actor,
    source: { id: 'front', requiredRoles: [], delegatesTo: ['back'] },
    target: target, requestedSemantics: '', mayActPresent: false,
    mayActNamesActor: false, protectedGroups: [] };
  const over = function (change) {
    const out = {};
    Object.keys(change).forEach(function (key) {
      out[key] = change[key] && typeof change[key] === 'object' &&
        !Array.isArray(change[key])
        ? Object.assign({}, facts[key], change[key]) : change[key];
    });
    return { facts: Object.assign({}, facts, out) };
  };
  const base = { facts: facts, mode: 'product', protocol: 'OAuth 2.0',
    realm: 'default',
    settings: { defaultSemantics: 'delegation', actorRole: '' } };
  const trust = { partner: 'OTHER.TEST', type: 'mit', direction: 'both',
    attributes: ['forest'], path: ['OTHER.TEST'], hops: 1, enabled: true };
  return variants(base, [
    { mode: 'development' },
    over({ requestedSemantics: 'impersonation' }),
    over({ requestedSemantics: 'delegation' }),
    over({ subject: { notDelegated: true } }),
    over({ subject: { notDelegated: true },
           requestedSemantics: 'impersonation' }),
    over({ subject: { semantics: ['delegation'] },
           requestedSemantics: 'impersonation' }),
    over({ actor: { registered: false } }),
    over({ actor: { delegatesTo: ['elsewhere'] } }),
    over({ actor: { semantics: [] } }),
    over({ actor: { subjectGroups: ['others'] } }),
    over({ target: { registered: false } }),
    over({ target: { count: 2 } }),
    over({ target: { requiredRoles: ['VIP'] } }),
    over({ target: { accepts: ['impersonation'] } }),
    over({ mayActPresent: true }),
    over({ mayActPresent: true, mayActNamesActor: true }),
    over({ protectedGroups: ['people'] }),
    over({ subject: { delegates: ['front'] } }),
    over({ subject: { delegates: ['someone'] } }),
    over({ trust: trust, localRealm: 'STS.TEST', mechanism: 's4u2proxy',
           subject: { realm: 'OTHER.TEST' }, actor: { realm: 'STS.TEST',
             selfRealms: ['STS.TEST'] },
           target: { realm: 'OTHER.TEST', foreignTgtDelegation: 'no' } }),
    over({ trust: Object.assign({}, trust, { enabled: false }),
           localRealm: 'STS.TEST', mechanism: 's4u2proxy' }),
    over({ authzen: { subjectType: 'user', actorType: 'client',
      tokenType: 'access', caller: 'pep', application: 'back', actDepth: 2,
      supplied: ['a'], subjectTokenType: 't1', actorTokenType: 't2',
      attributes: [{ category: 'urn:x:c', attributeId: 'urn:x:a',
        values: ['v'], dataType: 'http://www.w3.org/2001/XMLSchema#string' }]
    } }),
    { settings: { defaultSemantics: 'impersonation',
                  actorRole: 'EXCHANGERS' } },
    { settings: { defaultSemantics: 'delegation', actorRole: '',
                  crossRealmClassicDelegation: true }, realm: '' },
    Object.assign({ action: 'assign-may-act' }, over({})),
    Object.assign({ action: 'assign-may-act' },
                  over({ subject: { delegates: ['front', 'back'] } }))
  ]);
}

function transferQuestions() {
  const out = [];
  ['hold-session', 'serve-request', 'release-attributes', 'unheard-of']
    .forEach(function (action) {
      [['us', 'us'], ['de', 'us'], ['', 'us']].forEach(function (pair) {
        [false, true].forEach(function (listed) {
          [false, true].forEach(function (hard) {
            out.push({ action: action, subject: 'ada', home: pair[0],
              serving: pair[1], clientCountry: 'FR', listed: listed,
              category: action === 'release-attributes' ? 'email' : 'session',
              realm: 'default', purpose: 'sign-in', hardGeofence: hard });
          });
        });
      });
    });
  return out;
}

function passkeyQuestions() {
  const attested = { verified: true, trusted: true, aaguid: 'aa-1',
    listed: true, compromised: false, rank: 2, fips: false };
  const held = { enforceAttestationAtSignIn: true };
  const settings = { attestationPolicy: 'require-trusted',
    allowedAaguids: [], requiredRank: 0, requireFips: false };
  const one = function (groups, more, policy) {
    return Object.assign({ groups: groups, policy: policy || {} }, more);
  };
  const cases = [
    one([], {}),
    one(['backup-eligible'], { backupEligible: true },
        { backupEligibility: 'disallow' }),
    one(['backup-eligible'], { backupEligible: false },
        { backupEligibility: 'disallow' }),
    one(['pin-length'], { minPinLength: 4 },
        { enforcePinLength: true, minPinLength: 6 }),
    one(['pin-length'], { minPinLength: 8 },
        { enforcePinLength: true, minPinLength: 6 }),
    one(['pin-length'], {}, { enforcePinLength: true, minPinLength: 6 }),
    one(['pin-length'], {}, { enforcePinLength: true, minPinLength: 6,
                              pinLengthOnlyIfSupported: true }),
    one(['cred-protect'], { credProtect: 1, credProtectReported: false },
        { enforceCredProtect: true, credProtectLevel: 3 }),
    one(['cred-protect'], { credProtect: 2, credProtectReported: true },
        { enforceCredProtect: true, credProtectLevel: 3 }),
    one(['cred-protect'], { credProtect: 3, credProtectReported: true },
        { enforceCredProtect: true, credProtectLevel: 3 }),
    one(['cred-protect'], { credProtect: 1, credProtectReported: true },
        { enforceCredProtect: false, credProtectLevel: 3 }),
    one([], { credProtect: 1 },
        { enforceCredProtect: true, credProtectLevel: 3 }),
    one(['serial'], { serial: '' }, { enterpriseSerialAttribute: 'sn' }),
    one(['serial'], { serial: '7', serialHeld: false },
        { enterpriseSerialAttribute: 'sn' }),
    one(['serial'], { serial: '7', serialHeld: true },
        { enterpriseSerialAttribute: 'sn' })
  ];
  [{}, { unchecked: true }, { compromised: true }, { trusted: false },
   { listed: false }, { rank: 1 }, { fips: true }].forEach(function (att) {
    [settings, Object.assign({}, settings, { requiredRank: 2 }),
     Object.assign({}, settings, { requireFips: true }),
     Object.assign({}, settings, { allowedAaguids: ['bb-2'] }),
     { attestationPolicy: 'off' }].forEach(function (set) {
      cases.push(one(['attestation'],
        { attestation: Object.assign({}, attested, att), settings: set },
        held));
    });
  });
  ['off', 'sign-in', 'registration-and-sign-in'].forEach(function (pq) {
    [true, false].forEach(function (on) {
      cases.push(one(['algorithm'],
        { algorithm: '-7', postQuantum: on, lane: 'primary' },
        { postQuantumRequired: pq }));
    });
  });
  [true, false].forEach(function (ok) {
    cases.push(one(['attestation-algorithm'],
      { attestationAlgorithm: { statement: 'ES256',
          certificates: ['ES256', ''], postQuantum: false, verified: true,
          trusted: ok }, attestationAlgorithmAllowed: ok },
      { attestationAlgorithms: ['ES256'],
        enforceAttestationAtSignIn: true }));
    cases.push(one(['profile-algorithm'], { profileAlgorithmOffered: ok },
      { registrationAlgorithmsFrom: 'profile', registrationMode: 'x',
        registrationAlgorithms: ['ES256'] }));
    cases.push(one(['cred-protect'],
      { credProtect: ok ? 3 : 1, credProtectReported: ok },
      { enforceCredProtect: true, credProtectLevel: 2 }));
    cases.push(one(['upgrade', 'enrolment', 'algorithm'],
      { upgrade: { mode: 'auto', previousAlgorithm: '-7' },
        enrolledByAdmin: ok, enrolledBy: 'root', lane: 'pq',
        postQuantum: ok }, { adminEnrolment: 'refuse' }));
  });
  ['not-weaker', 'operator-only', ''].forEach(function (row) {
    [{ covered: true, selfService: true, at: 'door', door: 'mail' },
     { covered: true, at: 'session', pending: true, credential: 'totp' },
     { covered: true, at: 'session', door: 'mail', credential: 'webauthn' },
     { covered: false, selfService: true }].forEach(function (recovery) {
      cases.push(one(['recovery'], { recovery: recovery },
                     { recoveryAssurance: row }));
    });
  });
  const out = [];
  ['register-passkey', 'use-passkey', 'recover-account']
    .forEach(function (action) {
      cases.forEach(function (row) {
        out.push(Object.assign({ action: action, subject: 'ada',
                                 realm: 'default' }, row));
      });
    });
  return out;
}

// One GNAP access right at a time off a base one, and two rights together:
// each asks its own question.
function gnapQuestions() {
  const base = {
    right: { id: 'pay', kind: 'object', actions: ['status'],
             locations: ['https://pay.test/'], identifier: 'acct-1',
             listed: true, protected: false, protectedDeclared: true,
             limits: null },
    owner: { known: false }, catalogue: { catalogued: true, owner: 'pay-api',
      bearer: null, maxLifetimeS: null, acr: '', interaction: 'default',
      consentActions: [], derivableFrom: [], introspectionClaims: [] },
    token: { label: 'one', bearer: false, format: 'jwt', targets: ['a'] },
    client: { id: 'app', class: '', hasAllowedAccess: false,
              bearerRefused: false },
    approver: '', approval: 'pending', session: {}, risk: {}, device: {}
  };
  const over = function (changes) {
    const out = Object.assign({}, base);
    Object.keys(changes).forEach(function (name) {
      const held = base[name];
      out[name] = held && typeof held === 'object'
        ? Object.assign({}, held, changes[name]) : changes[name];
    });
    return out;
  };
  const uncatalogued = { catalogue: { catalogued: false } };
  const reference = function (registered) {
    return Object.assign(over({}), { catalogue: {}, right: { id: 'name',
      kind: 'reference', listed: false, referenceRegistered: registered,
      protected: false, protectedDeclared: true } });
  };
  const facts = [
    over({}), over(uncatalogued), reference(true), reference(false),
    over({ token: { bearer: true } }),
    over({ token: { bearer: true }, catalogue: { bearer: false } }),
    over({ token: { bearer: true }, catalogue: { bearer: true } }),
    over({ token: { bearer: true }, client: { bearerRefused: true } }),
    over({ client: { hasAllowedAccess: true }, right: { listed: false } }),
    over({ client: { hasAllowedAccess: true } }),
    over({ right: { protected: true, protectedDeclared: false } }),
    over({ right: { protected: true } }),
    over({ catalogue: { maxLifetimeS: 120 } }),
    over({ catalogue: { acr: 'phr' } }),
    over({ catalogue: { acr: 'mfa', maxLifetimeS: 60,
                        interaction: 'always' } }),
    over({ catalogue: { interaction: 'never' } }),
    over({ catalogue: { interaction: 'default',
                        consentActions: ['status'] } }),
    over({ catalogue: { consentActions: ['refund'] } }),
    over({ catalogue: { consentActions: ['refund'] },
           right: { actions: undefined } }),
    over({ owner: { known: true, owner: 'ada', source: 'lookup',
                    unresolved: false, matches: true }, approver: 'ada',
           approval: 'interaction' }),
    over({ owner: { known: true, owner: 'ada', source: 'lookup',
                    unresolved: false, matches: false }, approver: 'bob',
           approval: 'interaction' }),
    over({ owner: { known: false, unresolved: true } }),
    over({ right: { limits: { json: '{"amount":5}', amount: 5,
      currency: 'EUR', count: 3, receivers: ['r'], interval: 'R/P1D',
      notBefore: '2026-01-01T00:00:00Z', notAfter: '' } } }),
    over({ session: { acr: 'phr', amr: ['pwd', 'hwk'] },
           risk: { level: 'high', signals: ['new-device'] },
           device: { recognized: true, status: 'active',
                     compliance: 'compliant', attestation: 'verified',
                     ownerMatches: true } })
  ];
  const out = [];
  ['development', 'product'].forEach(function (mode) {
    ['request', 'issue'].forEach(function (stage) {
      [[true, 'accept'], [false, 'refuse']].forEach(function (set) {
        const ask = function (rights) {
          return { subject: { kind: 'application', name: 'app' },
            protocol: 'GNAP', mode: mode, stage: stage,
            settings: { 'gnap.bearerTokens': set[0],
                        'gnap.unknownAccessReferences': set[1] },
            rights: rights };
        };
        facts.forEach(function (one) {
          out.push(ask([one]));
        });
        out.push(ask([facts[0], facts[1], facts[4]]));
      });
    });
  });
  return out;
}

// A policy that says nothing of any verdict question, one that answers each
// with a word nobody knows, and one that is Indeterminate.
const STRING = 'http://www.w3.org/2001/XMLSchema#string';
const POLICY_HEAD = '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:' +
  'schema:wd-17" PolicyId="urn:vectors:NAME" Version="1.0" ' +
  'RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-' +
  'algorithm:deny-unless-permit"><Target/>';

function silentPolicy() {
  return POLICY_HEAD.replace('NAME', 'silent') +
    '<Rule RuleId="r" Effect="Permit"/></Policy>';
}

function strangePolicy(templates) {
  const assign = function (id, value) {
    return '<AttributeAssignmentExpression AttributeId="' + id + '">' +
      '<AttributeValue DataType="' + STRING + '">' + value +
      '</AttributeValue></AttributeAssignmentExpression>';
  };
  const oblige = function (id, assignments) {
    return '<ObligationExpression ObligationId="' + id + '" FulfillOn=' +
      '"Permit">' + assignments + '</ObligationExpression>';
  };
  const S = templates.SCOPE_ATTRIBUTE;
  const X = templates.EXCHANGE_ATTRIBUTE;
  const T = templates.TRANSFER_ATTRIBUTE;
  const P = templates.PASSKEY_ATTRIBUTE;
  const G = templates.GNAP_RIGHT_ATTRIBUTE;
  return POLICY_HEAD.replace('NAME', 'strange') +
    '<Rule RuleId="r" Effect="Permit"/><ObligationExpressions>' +
    oblige(S.OBLIGATION, assign(S.VERDICT, 'perhaps') +
                         assign(S.CODE, 'X-1')) +
    oblige(X.OBLIGATION, assign(X.VERDICT, 'perhaps')) +
    oblige(X.CHOOSE_OBLIGATION, assign(X.CHOSEN, 'both')) +
    oblige(X.MAY_ACT_OBLIGATION, assign(X.MAY_ACT_PARTY, 'batch')) +
    oblige(T.OBLIGATION, assign(T.VERDICT, 'perhaps')) +
    oblige(P.OBLIGATION, assign(P.VERDICT, 'perhaps') +
                         assign(P.REASON, 'pin-length')) +
    oblige(G.OBLIGATION, assign(G.VERDICT, 'keep') +
                         assign(G.DROP_ACTION, 'status') +
                         assign(G.INTERACTION, 'sometimes') +
                         assign(G.REQUIRED_ACR, 'phr') +
                         assign(G.MAX_LIFETIME, '90')) +
    oblige(G.OBLIGATION, assign(G.VERDICT, 'keep') +
                         assign(G.DROP_ACTION, 'refund') +
                         assign(G.INTERACTION, 'none') +
                         assign(G.MAX_LIFETIME, 'soon')) +
    '</ObligationExpressions></Policy>';
}

function questions(ROOT, model, templates, xml) {
  const load = function (name) {
    return require(path.join(ROOT, 'xacml', 'xacml_' + name + '_verdicts.js'));
  };
  const scope = load('scope');
  const sets = [
    ['scope', scope, scopeQuestions(scope, model)],
    ['exchange', load('exchange'), exchangeQuestions()],
    ['transfer', load('transfer'), transferQuestions()],
    ['passkey', load('passkey'), passkeyQuestions()],
    ['gnap', load('gnap_right'), gnapQuestions()]
  ];
  const stored = { silent: silentPolicy(), strange: strangePolicy(templates) };
  const parsed = {};
  Object.keys(stored).forEach(function (name) {
    parsed[name] = { policy: xml.parsePolicy(stored[name]) };
  });
  const rows = [];
  sets.forEach(function (set) {
    set[2].forEach(function (question) {
      const row = { set: set[0], question: question,
                    builtIn: set[1].decide(question, null, {}) };
      const each = set[0] === 'gnap' ? question.rights : question.facts;
      row.request = set[0] === 'scope' || set[0] === 'gnap'
        ? (each || []).map(function (fact) {
          return set[1].requestFor(question, fact);
        }) : set[1].requestFor(question);
      if (set[1].strictReading) {
        row.strict = set[1].strictReading(question);
      } else if (set[0] === 'passkey') {
        row.strict = require(path.join(ROOT, 'common', 'passkey_rules'))
          .strictReading(question);
      }
      Object.keys(parsed).forEach(function (name) {
        row[name] = set[1].decide(question, parsed[name], {});
      });
      rows.push(row);
    });
  });
  return { stored: stored, rows: rows };
}

// The licence lines, after the XML declaration, which nothing may precede.
function licensed(text) {
  const at = text.indexOf('?>');
  const cut = at < 0 ? 0 : text.indexOf('\n', at) + 1;
  return text.slice(0, cut) + HEADER + text.slice(cut);
}

function writePolicies(target, templates, xml, store) {
  BUILT_IN.forEach(function (id) {
    const built = templates.build(id, {}, { name: BASE_NAME });
    fs.writeFileSync(path.join(target, id + '.xml'),
                     licensed(xml.writePolicy(built.policy)));
  });
  fs.writeFileSync(path.join(target, 'seeded-rbac.xml'),
                   licensed(store.SEED_DOCUMENT));
}

function build(ROOT) {
  const templates = require(path.join(ROOT, 'xacml', 'xacml_templates.js'));
  const xml = require(path.join(ROOT, 'xacml', 'xacml_xml.js'));
  const model = require(path.join(ROOT, 'xacml', 'xacml_model.js'));
  const store = require(path.join(ROOT, 'xacml', 'xacml_store.js'));
  if (process.env.STS_WRITE_POLICIES) {
    writePolicies(process.env.STS_WRITE_POLICIES, templates, xml, store);
  }
  const tables = {};
  Object.keys(templates).filter(function (name) {
    return /_ATTRIBUTE$|_RESPONSE$/.test(name);
  }).forEach(function (name) {
    tables[name] = templates[name];
  });
  const documents = [];
  BUILT_IN.forEach(function (id) {
    NAMES.forEach(function (name) {
      documents.push({ id: id, name: name,
        xml: xml.writePolicy(templates.build(id, {}, { name: name })
          .policy) });
    });
  });
  const out = { tables: tables, sentences: sentences(ROOT),
                documents: documents, seed: store.SEED_DOCUMENT,
                questions: questions(ROOT, model, templates, xml) };
  // Last, because it stands in for modules the rest asks.
  out.decisions = require('./pdp-decision-vectors.js').build(ROOT);
  out.conditional = require('./pdp-conditional-vectors.js')
    .build(ROOT, function (request) { return request; });
  return out;
}

module.exports = { build: build };
