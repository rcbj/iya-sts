// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: pdp-decision-vectors.js
//
// ---------------------------------------------------------------------------
// THE DECISIONS OF NODE'S ENFORCEMENT POINTS (#444 phase 4), the second half
// of `pdp-vectors.js`, which has the format of the first.
//
// **A WORLD IS WHAT A DECISION IS MADE IN**: the settings, the policies, what
// the registers and the directory answer, and which of them fail. The real
// gates and enforcement points run over the real store, engine and
// information point; what a world replaces is the modules those ask. The
// crate's test builds the same world behind its ports.
//
// `faults` names what fails; `FAULT` is what it says.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const FAULT = 'the register is on fire';

// The settings a decision reads, as a world has them when it says nothing.
// Every one is given, so no default of Node's is left unsaid to the crate.
const SETTINGS = {
  'xacml.enabled': true, 'xacml.enforceAccess': true,
  'xacml.issuancePolicy': 'role-issuance',
  'xacml.accessPolicy': 'access-control',
  'xacml.riskResponsePolicy': 'risk-response',
  'xacml.signalResponsePolicy': 'signal-response',
  'roles.enforceIssuance': true, 'authn.deviceBoundSessions': false,
  'authn.deviceBoundIssuanceWaitS': 60,
  'risk.refuseProtectedHighWithoutStepUp': false,
  'devices.refuseCompromised': true, 'devices.requireCompliantDevice': false,
  'devices.compliantDeviceAttested': false, 'krb5.realm': 'STS.TEST'
};

const WORLD = {
  settings: {}, mode: 'product', policies: [], entries: {},
  required: ['EVERYBODY'], narrowed: false, held: ['EVERYBODY'],
  configured: [], fromToken: [], heldFactors: [], deviceBoundApplications: [],
  retiring: null, disabled: [], blocked: [], risk: null, device: null,
  adminDeviceInForce: false, adminDeviceEnforced: false,
  applications: ['shop'], kerberosListed: null, families: [],
  allowedMechanisms: [], mechanisms: [], allowedFactors: [], factors: [],
  phishing: null, latestEvent: null, tokens: {}, objects: {}, owners: {},
  faults: []
};

function world(change) {
  return Object.assign({}, WORLD, change || {});
}

// ---- The world, behind Node's modules -------------------------------------

function install(ROOT, held) {
  const at = function () {
    return require(path.join.apply(path, [ROOT].concat(
      Array.prototype.slice.call(arguments))));
  };
  const failing = function (name) {
    if (held.world.faults.indexOf(name) >= 0) {
      throw new Error(FAULT);
    }
  };
  const answers = function (name, member) {
    return function () {
      failing(name);
      const value = held.world[member || name];
      return value && typeof value === 'object'
        ? JSON.parse(JSON.stringify(value)) : value;
    };
  };
  const config = at('common', 'config');
  const realValue = config.value;
  config.value = function (key) {
    if (held.world && Object.prototype.hasOwnProperty.call(SETTINGS, key)) {
      const own = held.world.settings;
      return Object.prototype.hasOwnProperty.call(own, key)
        ? own[key] : SETTINGS[key];
    }
    return realValue.apply(config, arguments);
  };
  const mode = at('common', 'mode');
  mode.current = function () {
    return held.world ? held.world.mode : 'development';
  };
  mode.failsOpenOnPolicyFault = function () {
    return !!held.world && held.world.mode === 'development';
  };
  mode.issuesThroughUndeclaredProtocols = mode.failsOpenOnPolicyFault;

  // Put in place again for each question: a module loaded late installs the
  // real directory over this one, and the decisions after it are then made
  // from a store no world has.
  held.connect = function () {
    const store = at('xacml', 'xacml_store');
    store.setDirectory({
      allPolicies: function () {
        failing('policies');
        return held.world ? held.world.policies.map(function (row) {
          return { name: row.name, dn: 'cn=' + row.name + ',ou=policies',
                   attributes: JSON.parse(JSON.stringify(row.attributes)) };
        }) : [];
      },
      writePolicy: function () { return false; },
      deletePolicy: function () { return false; }
    });
    at('xacml', 'xacml_pip').setDirectory({
      locateEntry: function (subject) {
        const attributes = held.world.entries[subject];
        return attributes ? { stored: { attributes: attributes } } : null;
      }
    });
  };
  held.connect();
  // Asked by the information point where a request names no role.
  at('common', 'role_permissions').configuredRolesOf = answers('configured');
  const ownership = at('common', 'ownership');
  ownership.objectOf = function (kind, id) {
    failing('object');
    return held.world.objects[kind + '/' + id] || null;
  };
  ownership.identityOf = function (person) {
    failing('owner');
    return { keys: held.world.owners[person] || [] };
  };

  const applications = at('common', 'applications');
  applications.requiredRolesOf = answers('required');
  applications.requiresNarrowedRoles = answers('narrowed');
  applications.declaredFamiliesFor = answers('families');
  applications.get = function (name) {
    failing('applications');
    return held.world.applications.indexOf(name) >= 0
      ? { identifier: name, fields: {} } : null;
  };
  applications.kerberosServiceOf = function () {
    failing('applications');
    const found = held.world.kerberosListed;
    return found ? { via: 'listed', identifier: found }
                 : { via: 'none', identifier: '' };
  };
  const roles = at('common', 'roles');
  roles.rolesOf = answers('held');
  roles.rolesInClaims = answers('fromToken');

  at('common', 'realms').retiringRefusal = function () {
    failing('retiring');
    return held.world.retiring ? { why: held.world.retiring } : null;
  };
  at('common', 'account_state').isDisabled = function (name) {
    failing('disabled');
    return held.world.disabled.indexOf(name) >= 0;
  };
  at('common', 'registration_gate').blocks = function (name) {
    failing('blocked');
    return held.world.blocked.indexOf(name) >= 0;
  };
  at('risk', 'risk_engine').factsForIssuance = answers('risk');
  at('common', 'device_recognition').current = function (fact) {
    failing('device');
    return held.world.device === 'gone' ? null
      : Object.assign({}, fact, held.world.device || {});
  };
  const admin = at('common', 'admin_device_requirement');
  admin.inForce = answers('adminDeviceInForce');
  admin.enforced = answers('adminDeviceEnforced');
  admin.noteAllowed = function (asked, device) {
    held.seen.push({ noted: asked.kind, device: device || null });
  };
  const mechanisms = at('common', 'authn_mechanisms');
  mechanisms.allowedOf = answers('allowedMechanisms');
  mechanisms.ofEvent = answers('mechanisms');
  mechanisms.satisfiedBy = answers('mechanisms');
  const factors = at('common', 'mfa_mechanisms');
  factors.allowedOf = answers('allowedFactors');
  factors.ofEvent = answers('factors');
  factors.satisfiedBy = answers('factors');
  at('common', 'credentials').mechanismsFor = function () {
    failing('heldFactors');
    const all = held.world.heldFactors;
    return { mfaKeys: all.indexOf('security-key') >= 0 ? 1 : 0,
             primaryKeys: 0, totp: all.indexOf('second-factor') >= 0 };
  };
  const phishing = at('common', 'phishing_resistance');
  phishing.ofEvent = function () { return null; };
  phishing.ofSession = function () { return null; };
  phishing.factOf = answers('phishing');
  phishing.latestEventOf = answers('latestEvent');
  at('common', 'hardware_tokens').byKey = function (key) {
    failing('tokens');
    return held.world.tokens[key] || null;
  };
  // Whether an application requires a device-bound session, from a passkey
  // profile named after it.
  const profiles = at('common', 'passkey_policy');
  profiles.selectionFor = function (_person, application) {
    failing('profile');
    return application;
  };
  profiles.read = function (name) {
    return { deviceBoundRequired:
      held.world.deviceBoundApplications.indexOf(name) >= 0 };
  };

  const audit = at('common', 'audit');
  audit.audit = function (row) {
    held.seen.push({ audit: JSON.parse(JSON.stringify(row,
      function (_key, value) {
        // A sentence is recorded in words.
        return value && value.constructor && value.toString !==
          Object.prototype.toString && !Array.isArray(value) &&
          typeof value === 'object' ? String(value) : value;
      })) });
    return row;
  };
  audit.failure = function (code, row) {
    return audit.audit(Object.assign({}, row, { errorCode: code }));
  };
  at('xacml', 'xacml_monitor').record = function (asker, what) {
    held.seen.push({ record: asker, decision: what.decision,
                     allowed: what.allowed });
  };
}

// ---- The cases ------------------------------------------------------------

const ADA = { kind: 'user', name: 'ada', authenticated: true };

function stored(name, document, change) {
  return { name: name, attributes: Object.assign({
    cn: [name], xacmlPolicyId: ['urn:vectors:' + name],
    xacmlPolicyDocument: [document], xacmlEnabled: ['TRUE']
  }, change || {}) };
}

function policy(rules, more) {
  return '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ' +
    'PolicyId="urn:vectors:own" Version="1.0" RuleCombiningAlgId="' +
    'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:' +
    (more && more.combining || 'deny-overrides') + '"><Target/>' + rules +
    '</Policy>';
}

// A rule that needs an attribute nobody has: Indeterminate.
const MISSING = '<Rule RuleId="m" Effect="Permit"><Condition><Apply ' +
  'FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><Apply ' +
  'FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-one-and-only">' +
  '<AttributeDesignator Category="urn:oasis:names:tc:xacml:1.0:subject-' +
  'category:access-subject" AttributeId="ATTRIBUTE" DataType="http://www.' +
  'w3.org/2001/XMLSchema#string" MustBePresent="true"/></Apply>' +
  '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">' +
  'sales</AttributeValue></Apply></Condition></Rule>';

function overrides(name) {
  const needs = policy(MISSING.replace('ATTRIBUTE', 'departmentNumber'));
  return {
    permitting: [stored(name, policy('<Rule RuleId="p" Effect="Permit"/>'))],
    denying: [stored(name, policy('<Rule RuleId="d" Effect="Deny"/>'))],
    silent: [stored(name, policy(''))],
    indeterminate: [stored(name, needs)],
    disabled: [stored(name, policy(''), { xacmlEnabled: ['FALSE'] })],
    broken: [stored(name, '<Policy')],
    empty: [stored(name, '')]
  };
}

function issuanceCases() {
  const base = { kind: 'issue-access-token', application: 'shop',
    subject: ADA, client: 'shop', grantType: 'authorization_code',
    scopes: ['openid', 'orders:read'], claims: null };
  const asked = function (change) {
    return Object.assign({}, base, change || {});
  };
  const out = [];
  const add = function (name, where, question, more) {
    out.push(Object.assign({ name: name, world: world(where),
      asked: question || asked(), decider: 'pep', conditional: null },
      more || {}));
  };
  const narrowed = { required: ['VIP'], narrowed: true };
  // Roles.
  add('everybody', {});
  add('a role held', Object.assign({ held: ['EVERYBODY', 'VIP'] }, narrowed));
  add('a role not held', narrowed);
  add('a role not held, holding none',
      Object.assign({ held: [] }, narrowed));
  add('a role from the token',
      Object.assign({ fromToken: ['VIP'] }, narrowed),
      asked({ claims: { roles: ['VIP'] } }));
  add('several roles required', { required: ['VIP', 'STAFF'],
                                  narrowed: true });
  add('nobody named', narrowed, asked({ subject: { kind: 'user', name: '',
                                                   authenticated: false } }));
  add('an application', narrowed,
      asked({ subject: { kind: 'application', name: 'batch' } }));
  add('no subject at all', narrowed, asked({ subject: undefined }));
  add('no application', narrowed, asked({ application: '' }));
  add('roles waived', narrowed, asked({ rolesWaived: true }));
  add('a preview', narrowed, asked({ preview: true }));
  add('development', Object.assign({ mode: 'development' }, narrowed));
  Object.keys(PROTOCOLS).forEach(function (kind) {
    add('kind ' + kind, narrowed, asked({ kind: kind }));
  });
  // The switches.
  add('roles not enforced',
      Object.assign({ settings: { 'roles.enforceIssuance': false } },
                    narrowed));
  add('policies off',
      Object.assign({ settings: { 'xacml.enabled': false } }, narrowed));
  // The realm's own policy.
  const own = overrides('role-issuance');
  Object.keys(own).forEach(function (which) {
    add('own policy ' + which, { policies: own[which] });
    add('own policy ' + which + ', narrowed',
        Object.assign({ policies: own[which] }, narrowed));
    add('own policy ' + which + ', waived', { policies: own[which] },
        asked({ rolesWaived: true }));
    add('own policy ' + which + ', a preview',
        Object.assign({ policies: own[which] }, narrowed),
        asked({ preview: true }));
  });
  add('own policy, an attribute of the entry',
      { policies: own.indeterminate,
        entries: { ada: { departmentNumber: ['sales'] } } });
  add('own policy, another value',
      { policies: own.indeterminate,
        entries: { ada: { departmentNumber: ['hr'] } } });
  add('own policy, two values',
      { policies: own.indeterminate,
        entries: { ada: { departmentNumber: ['sales', 'hr'] } } });
  add('own policy under another name',
      { settings: { 'xacml.issuancePolicy': 'house' },
        policies: overrides('house').denying });
  // Before any policy.
  add('a retiring realm', { retiring: 'The realm is being retired.' });
  add('a disabled account', { disabled: ['ada'] });
  add('a disabled account of another', { disabled: ['bob'] });
  add('an unregistered account', { blocked: ['ada'] });
  add('a disabled account, a preview', { disabled: ['ada'] },
      asked({ preview: true }));
  // Failures, in both modes.
  ['retiring', 'disabled', 'blocked', 'risk', 'families', 'required',
   'narrowed', 'held', 'policies', 'profile'].forEach(function (fault) {
    ['product', 'development'].forEach(function (mode) {
      add(fault + ' fails, ' + mode, { faults: [fault], mode: mode,
        settings: { 'authn.deviceBoundSessions': true } });
    });
  });
  // The enforcement point missing or failing.
  ['none', 'nothing', 'throws'].forEach(function (decider) {
    ['product', 'development'].forEach(function (mode) {
      add('the decider ' + decider + ', ' + mode, { mode: mode }, asked(),
          { decider: decider });
    });
  });
  riskCases(add, asked);
  deviceCases(add, asked);
  signInCases(add, asked);
  conditionalCases(add, asked);
  return out;
}

const PROTOCOLS = { 'start-session': 1, 'issue-id-token': 1,
  'issue-refresh-token': 1, 'issue-authorization-code': 1,
  'issue-saml-assertion': 1, 'issue-wsfed-token': 1,
  'issue-wstrust-token': 1, 'issue-kerberos-ticket': 1,
  'issue-certificate': 1, 'create-account': 1 };

function riskCases(add, asked) {
  const risk = function (level, more) {
    return Object.assign({ level: level, score: 87.5, enforced: true,
      signals: ['new-country', 'impossible-travel'], satisfied: [],
      assessmentId: 'a-1' }, more || {});
  };
  ['low', 'medium', 'high'].forEach(function (level) {
    [[], ['second-factor'], ['security-key', 'second-factor']]
      .forEach(function (held) {
        [true, false].forEach(function (enforced) {
          const facts = risk(level, { enforced: enforced });
          const label = 'risk ' + level + ', holding ' + held.length +
            (enforced ? ', enforced' : ', observed');
          add(label, { risk: facts, heldFactors: held });
          add(label + ', a session', { risk: facts, heldFactors: held },
              asked({ kind: 'start-session' }));
          add(label + ', the console', { risk: facts, heldFactors: held,
              settings: { 'risk.refuseProtectedHighWithoutStepUp':
                          enforced } },
              asked({ kind: 'start-session',
                      application: 'sts-admin-console' }));
          add(label + ', the console, permitted',
              { risk: facts, heldFactors: held },
              asked({ kind: 'start-session',
                      application: 'sts-admin-console' }));
        });
      });
    add('risk ' + level + ', stepped up',
        { risk: risk(level, { satisfied: ['second-factor'] }) });
    add('risk ' + level + ', a security key',
        { risk: risk(level, { satisfied: ['security-key'] }) });
    add('risk ' + level + ', TLS only',
        { risk: risk(level, { tlsOnly: true, score: 90 }) });
  });
  add('risk given', {}, asked({ risk: risk('high') }));
  add('risk given as none', { risk: risk('high') }, asked({ risk: null }));
  add('risk with no signals', { risk: risk('high', { signals: [],
                                                     assessmentId: '' }) });
  add('risk observed, narrowed', { risk: risk('high', { enforced: false }),
    required: ['VIP'], narrowed: true });
  add('risk observed, a preview', { risk: risk('high', { enforced: false }) },
      asked({ preview: true }));
  add('risk with no application', { risk: risk('high') },
      asked({ application: '' }));
}

function deviceCases(add, asked) {
  const device = function (more) {
    return Object.assign({ id: 'd-1', via: 'certificate', ownerKind: 'person',
      ownerName: 'ada', compliance: 'compliant', attestation: 'attested',
      status: 'active', riskLevel: 'low' }, more || {});
  };
  const required = { 'devices.requireCompliantDevice': true };
  const attested = Object.assign({ 'devices.compliantDeviceAttested': true },
                                 required);
  const devices = {
    good: device(), 'another\'s': device({ ownerName: 'bob' }),
    'an application\'s': device({ ownerKind: 'application' }),
    'not compliant': device({ compliance: 'non-compliant' }),
    'self-asserted': device({ attestation: 'self-asserted' }),
    compromised: device({ status: 'compromised' }),
    bare: { id: 'd-2' }
  };
  Object.keys(devices).forEach(function (name) {
    [{}, required, attested].forEach(function (settings, i) {
      add('device ' + name + ' ' + i, { settings: settings },
          asked({ device: devices[name] }));
    });
    add('device ' + name + ', the console',
        { adminDeviceInForce: true, adminDeviceEnforced: true },
        asked({ device: devices[name], application: 'sts-admin-console' }));
  });
  add('no device, required', { settings: required });
  add('no device, required attested', { settings: attested });
  add('no device, deferred', { settings: required },
      asked({ deviceDeferred: true }));
  add('no device, the console, in force and not armed',
      { adminDeviceInForce: true }, asked({ scopes: ['admin:read'] }));
  add('no device, the console, armed',
      { adminDeviceInForce: true, adminDeviceEnforced: true },
      asked({ scopes: ['admin:read'] }));
  add('compromised, not refused',
      { settings: { 'devices.refuseCompromised': false } },
      asked({ device: devices.compromised }));
  add('the device of the session', { settings: required },
      asked({ session: { events: [{ registeredDevice: device() }] } }));
  add('the device is gone', { settings: required, device: 'gone' },
      asked({ device: device() }));
  add('the device is now compromised',
      { device: { status: 'compromised' } }, asked({ device: device() }));
  add('the device cannot be read', { faults: ['device'] },
      asked({ device: devices.compromised }));
}

function signInCases(add, asked) {
  const event = { amr: ['pwd', 'otp'], context: {} };
  const code = function (more) {
    return asked(Object.assign({ kind: 'issue-authorization-code',
                                 authenticationEvent: event }, more || {}));
  };
  const session = { id: 's-1', events: [event] };
  // Declared protocols.
  add('declared for it', { families: ['oidc'] });
  add('declared for another', { families: ['saml2'] });
  add('declared for another, development',
      { families: ['saml2'], mode: 'development' });
  add('declared for another, roles off',
      { families: ['saml2'], settings: { 'roles.enforceIssuance': false } });
  add('families given', { families: ['uma'] },
      asked({ protocolFamilies: [' UMA ', ''] }));
  // Kerberos names.
  add('a ticket for an entry', { applications: ['HTTP/shop'],
    families: ['saml2'] }, asked({ kind: 'issue-kerberos-ticket',
      application: 'HTTP/shop@STS.TEST' }));
  add('a ticket for a full name', { applications: ['HTTP/shop@STS.TEST'],
    families: ['saml2'] }, asked({ kind: 'issue-kerberos-ticket',
      application: 'HTTP/shop' }));
  add('a ticket listed', { applications: [], kerberosListed: 'the-shop',
    families: ['saml2'] }, asked({ kind: 'issue-kerberos-ticket',
      application: 'HTTP/shop' }));
  add('a ticket, the register fails', { faults: ['applications'],
    families: ['saml2'] }, asked({ kind: 'issue-kerberos-ticket',
      application: 'HTTP/shop' }));
  // Mechanisms and second factors.
  const only = { allowedMechanisms: ['webauthn', 'spnego'] };
  add('a mechanism not allowed',
      Object.assign({ mechanisms: ['password'] }, only), code());
  add('no nameable mechanism', only, code());
  add('a mechanism allowed',
      Object.assign({ mechanisms: ['webauthn'] }, only), code());
  add('a mechanism, over the session',
      Object.assign({ mechanisms: ['password'] }, only),
      code({ authenticationEvent: undefined, session: session }));
  add('a mechanism, starting a session with no event',
      Object.assign({ mechanisms: ['password'] }, only),
      asked({ kind: 'start-session', session: session }));
  add('a mechanism, not a browser',
      Object.assign({ mechanisms: ['password'] }, only),
      code({ browser: false }));
  add('a mechanism, roles off', Object.assign({ mechanisms: ['password'],
    settings: { 'roles.enforceIssuance': false } }, only), code());
  add('a second factor not allowed',
      { allowedFactors: ['webauthn'], factors: ['totp'] }, code());
  add('a second factor allowed',
      { allowedFactors: ['webauthn'], factors: ['webauthn'] }, code());
  add('no second factor given', { allowedFactors: ['webauthn'] }, code());
  ['allowedMechanisms', 'allowedFactors'].forEach(function (fault) {
    ['product', 'development'].forEach(function (mode) {
      add(fault + ' fails, ' + mode, { faults: [fault], mode: mode,
        mechanisms: ['password'], factors: ['totp'] }, code());
    });
  });
  // Facts only a policy of the realm's own reads.
  add('every other fact', { phishing: ['phishing-resistant'],
    tokens: { k1: { status: 'active', holder: 'ada' } } }, code({
    authentication: { amr: ['pwd'], kinds: ['password', null], acr: '1' },
    authenticationEvent: { authority: { kind: 'federation',
      provider: 'partner' }, context: { credential: { hardwareToken: {
        key: 'k1', vendor: 'v', model: 'm', source: 'attestation',
        smartCard: true, pinPolicy: 'once', touchPolicy: 'always',
        firmware: '5.7', formFactor: 'usb', fips: true } } } } }));
  add('a token no longer held',
      { tokens: { k1: { status: 'revoked', holder: 'bob' } } },
      code({ authenticationEvent: { context: { credential: {
        hardwareToken: { key: 'k1' } } } } }));
  add('a token unknown, over the session', { latestEvent: { context: {
    credential: { hardwareToken: { key: 'k2' } } } } },
      code({ authenticationEvent: undefined, session: session }));
  add('a token register that fails', { faults: ['tokens'] },
      code({ authenticationEvent: { context: { credential: {
        hardwareToken: { key: 'k1' } } } } }));
  add('phishing resistance that fails', { faults: ['phishing'] }, code());
  // A session bound to its device.
  const on = { settings: { 'authn.deviceBoundSessions': true },
               deviceBoundApplications: ['shop'] };
  const bound = { bound: { jkt: 'x', id: 'y' },
    skipped: { skippedReasons: ['no-key'] }, offered: { offeredAt: 1 },
    pending: { offeredAt: 9e15 }, empty: {} };
  Object.keys(bound).forEach(function (which) {
    add('device-bound ' + which, on,
        code({ session: Object.assign({ dbsc: bound[which] }, session) }));
    add('device-bound ' + which + ', not required',
        { settings: on.settings },
        code({ session: Object.assign({ dbsc: bound[which] }, session) }));
  });
  add('device-bound, no session', on, code());
  add('device-bound, waived', on, code({ rolesWaived: true }));
}

function conditionalCases(add, asked) {
  const refuse = { applied: true, allowed: false, enforced: true,
    action: 'deny', code: 'STS-CA-0003', explanation: 'x' };
  const cases = {
    'not applied': { applied: false },
    refuses: refuse,
    'refuses in its words': Object.assign({ why: 'because' }, refuse),
    'reports only': Object.assign({}, refuse, { enforced: false }),
    allows: Object.assign({}, refuse, { allowed: true, code: undefined }),
    throws: 'throws', 'is off': 'off', 'answers nothing': 'nothing',
    'cannot say': 'unknown'
  };
  Object.keys(cases).forEach(function (which) {
    const more = { conditional: cases[which] };
    ['product', 'development'].forEach(function (mode) {
      add('conditional access ' + which + ', ' + mode, { mode: mode },
          asked(), more);
    });
    add('conditional access ' + which + ', refused by role',
        { required: ['VIP'], narrowed: true }, asked(), more);
    add('conditional access ' + which + ', a preview', {},
        asked({ preview: true }), more);
    add('conditional access ' + which + ', no decider', {}, asked(),
        Object.assign({ decider: 'none' }, more));
    add('conditional access ' + which + ', no application', {},
        asked({ application: '' }), more);
  });
}

function runIssuance(ROOT, held, row) {
  const gate = require(path.join(ROOT, 'common', 'issuance_gate'));
  const pep = require(path.join(ROOT, 'xacml', 'xacml_role_pep'));
  held.world = row.world;
  held.connect();
  held.seen = [];
  held.question = null;
  const deciders = {
    pep: function (question) {
      held.question = JSON.parse(JSON.stringify(question));
      return pep.decide(question);
    },
    none: null,
    nothing: function () { return null; },
    throws: function () { throw new Error(FAULT); }
  };
  gate.setDecider(deciders[row.decider]);
  const said = row.conditional;
  let conditional = null;
  if (said) {
    conditional = function (_asked, _answer, known) {
      held.seen.push({ known: { risk: known.risk || null,
        deferred: known.device === undefined,
        device: known.device || null } });
      if (said === 'throws') {
        throw new Error(FAULT);
      }
      return typeof said === 'object' ? Object.assign({}, said) : null;
    };
    conditional.enabled = function () {
      if (said === 'unknown') {
        throw new Error(FAULT);
      }
      return said !== 'off';
    };
  }
  gate.setConditionalAccess(conditional);
  const answer = gate.check(JSON.parse(JSON.stringify(row.asked)));
  const codes = require(path.join(ROOT, 'common', 'error_codes'));
  const out = Object.assign({}, row, {
    asked: JSON.parse(JSON.stringify(row.asked)),
    code: codes.codeOf(answer) || null,
    answer: spoken(answer), seen: held.seen });
  // The request the policy was asked, where the point was.
  if (held.question && row.decider === 'pep') {
    const w = row.world;
    out.request = JSON.parse(JSON.stringify(pep.buildRequest(held.question,
      w.held, w.fromToken, held.question.rolesWaived ? [] : w.required)));
  }
  return out;
}

function accessCases() {
  const base = { resource: 'admin-console', action: 'read', subject: ADA,
                 requiredRoles: ['ADMIN_READ'] };
  const asked = function (change) {
    return Object.assign({}, base, change || {});
  };
  const out = [];
  const add = function (name, where, question, decider) {
    out.push({ name: name, world: world(where), asked: question || asked(),
               decider: decider || 'pep' });
  };
  const admin = { held: ['EVERYBODY', 'ADMIN_READ'] };
  add('held', admin);
  add('not held', {});
  add('no role held', { held: [] });
  add('no role held, one configured',
      { held: [], configured: ['ADMIN_READ'] });
  add('nobody', { held: [] },
      asked({ subject: { kind: 'user', name: '', authenticated: false } }));
  add('named and not authenticated', { held: [] },
      asked({ subject: { kind: 'user', name: 'ada',
                         authenticated: false } }));
  add('a label', {}, asked({ subject: Object.assign({ label: 'Ada L' },
                                                    ADA) }));
  add('roles of the session', {},
      asked({ subject: Object.assign({ roles: ['ADMIN_READ'] }, ADA) }));
  add('an effective identity', {},
      asked({ subject: Object.assign({ effective: true,
                                       roles: ['ADMIN_READ'] }, ADA) }));
  add('requirement of the register', { required: ['VIP'] },
      asked({ requiredRoles: [] }));
  add('no requirement', { required: [] }, asked({ requiredRoles: [] }));
  add('all roles', admin,
      asked({ requiredAllRoles: ['ADMIN_READ', 'SECOND'] }));
  add('one\'s own', {}, asked({ resource: 'user-portal',
    action: 'manage-own', owner: 'ada', requiredRoles: ['EVERYBODY'] }));
  add('another\'s', {}, asked({ resource: 'user-portal',
    action: 'manage-own', owner: 'bob', requiredRoles: ['EVERYBODY'] }));
  add('an owned object', { objects: { 'application/shop': {
    found: true, owners: ['urn:ada'], protected: false } },
    owners: { ada: ['urn:ada'] } }, asked({ resource: 'management-api',
      action: 'write', requiredRoles: ['ADMIN_WRITE'], ownedObject: {
        kind: 'application', id: 'shop', person: 'ada', action: 'edit',
        requiredRole: 'APPLICATION_OWNER', attributes: ['a'] } }));
  add('an owned object, the register fails', { faults: ['object'] },
    asked({ resource: 'management-api', action: 'write',
      requiredRoles: ['ADMIN_WRITE'], ownedObject: { kind: 'application',
        id: 'shop', person: 'ada', action: 'edit', requiredRole: 'R' } }));
  add('an SSH principal', {}, asked({ resource: 'ssh-user-ca',
    action: 'issue-ssh-principal', sshPrincipal: 'ada',
    sshPrincipalKind: 'user', requiredRoles: ['EVERYBODY'] }));
  ['definition', 'job'].forEach(function (kind) {
    add('a report ' + kind, { held: ['EVERYBODY', 'REPORT_USE'],
      owners: { ada: ['urn:ada'] } }, asked({ resource: 'report-api',
        action: 'run', requiredRoles: ['REPORT_USE'], owner: 'ada',
        reportObject: { kind: kind, groups: ['g'], person: 'ada',
          sources: ['audit'], adminSources: ['audit'] } }));
  });
  [true, false].forEach(function (eligible) {
    add('an access request, ' + eligible, {}, asked({
      resource: 'authzen-access-request', action: 'approve-access-request',
      requiredRoles: ['EVERYBODY'], accessRequestObject: { id: 'r',
        requester: 'bob', subject: 'bob', subjectType: 'user',
        action: 'read', resource: 'doc', resourceType: 'document',
        application: 'shop', eligible: eligible,
        approverIdentity: ['ada'], door: 'portal' } }));
  });
  const own = overrides('access-control');
  Object.keys(own).forEach(function (which) {
    add('own policy ' + which, { policies: own[which] });
  });
  add('policies off', { settings: { 'xacml.enabled': false } });
  add('not enforced', { settings: { 'xacml.enforceAccess': false } });
  ['product', 'development'].forEach(function (mode) {
    ['none', 'nothing', 'throws'].forEach(function (decider) {
      add('the decider ' + decider + ', ' + mode, { mode: mode }, asked(),
          decider);
    });
    ['held', 'policies'].forEach(function (fault) {
      add(fault + ' fails, ' + mode, { mode: mode, faults: [fault] });
    });
    add('required fails, ' + mode, { mode: mode, faults: ['required'] },
        asked({ requiredRoles: [] }));
    add('no resource, ' + mode, { mode: mode }, asked({ resource: '' }));
    add('no action, ' + mode, { mode: mode }, asked({ action: '' }));
  });
  return out;
}

function runAccess(ROOT, held, row) {
  const gate = require(path.join(ROOT, 'common', 'access_gate'));
  const pep = require(path.join(ROOT, 'xacml', 'xacml_access_pep'));
  held.world = row.world;
  held.connect();
  held.seen = [];
  gate.setDecider({ pep: pep.decide, none: null,
    nothing: function () { return null; },
    throws: function () { throw new Error(FAULT); } }[row.decider]);
  const answer = gate.check(JSON.parse(JSON.stringify(row.asked)));
  return Object.assign({}, row, {
    request: JSON.parse(JSON.stringify(pep.buildRequest(row.asked,
      row.world.held, row.world.required))),
    answer: spoken(answer), seen: held.seen });
}

function reactionRows(ROOT, held) {
  const rows = [];
  const run = function (set, name, change, where) {
    held.world = world(where);
    held.connect();
    held.seen = [];
    const pep = require(path.join(ROOT, 'xacml', 'xacml_' + set + '_pep'));
    rows.push({ set: set, name: name, world: held.world, change: change,
                request: pep.buildRequest(change, 'an-action'),
                answer: pep.decide(change) });
  };
  ['low', 'medium', 'high', 'none', ''].forEach(function (level) {
    ['low', 'medium', 'high', ''].forEach(function (before) {
      run('risk', level + ' from ' + before, { username: 'ada', level: level,
        previousLevel: before, score: 61.25, signals: ['new-country'] });
    });
  });
  const events = [];
  ['session-revoked', 'token-claims-change', 'credential-change',
   'assurance-level-change', 'device-compliance-change', 'risk-level-change',
   'account-disabled', 'account-enabled', 'account-purged',
   'account-credential-change-required', 'credential-compromise',
   'identifier-changed', 'opt-out', 'sessions-revoked', 'unheard-of']
    .forEach(function (event) {
      ['console', 'portal', ''].forEach(function (surface) {
        ['', 'HIGH', 'high', 'not-compliant'].forEach(function (level) {
          events.push({ event: event, family: 'caep', surface: surface,
                        level: level, kind: 'user' });
          events.push({ event: event, family: 'risc', surface: surface,
                        level: level, kind: '' });
        });
      });
    });
  events.forEach(function (event, i) {
    run('signal', 'event ' + i, event);
  });
  [['risk', 'risk-response', { username: 'ada', level: 'high',
                               previousLevel: 'low' }],
   ['signal', 'signal-response', events[0]]].forEach(function (one) {
    const own = overrides(one[1]);
    Object.keys(own).forEach(function (which) {
      run(one[0], 'own policy ' + which, one[2], { policies: own[which] });
    });
  });
  return rows;
}

// The repository's revision, for rows that are numbered, are not, or were
// changed since, and for what the container records of them.
function revisionRows(ROOT) {
  const store = require(path.join(ROOT, 'xacml', 'xacml_store'));
  const one = stored('one', policy(''), { xacmlIsRoot: ['TRUE'] });
  const two = stored('two', policy('<Rule RuleId="p" Effect="Permit"/>'),
                     { xacmlEnabled: ['FALSE'], xacmlApplication: ['shop'] });
  let rows = [];
  let recorded = null;
  store.setDirectory({
    allPolicies: function () { return rows; },
    policyRepository: function () {
      return recorded && { attributes: recorded };
    },
    writePolicy: function () { return false; },
    deletePolicy: function () { return false; }
  });
  const digests = {};
  rows = [one, two];
  store.all().forEach(function (row) {
    digests[row.name] = store.contentDigestOf(row);
  });
  const whole = store.revisionState().fingerprint;
  const numbered = function (row, revision, digest) {
    return { name: row.name, attributes: Object.assign({}, row.attributes, {
      xacmlRevision: [String(revision)],
      xacmlRevisionDigest: [digest || digests[row.name]] }) };
  };
  const of = function (revision, digest) {
    return { xacmlRepositoryRevision: [String(revision)],
             xacmlRepositoryDigest: [digest] };
  };
  const cases = [
    [[], null], [[], {}], [[one, two], null], [[one, two], {}],
    [[numbered(one, 3), numbered(two, 4)], null],
    [[numbered(one, 3), numbered(two, 4)], of(4, whole)],
    [[numbered(two, 4), numbered(one, 3)], of(9, whole)],
    [[numbered(one, 3), numbered(two, 5)], of(4, whole)],
    [[numbered(one, 3), numbered(two, 4)], of(4, 'another')],
    [[numbered(one, 3), numbered(two, 4, 'another')], of(4, whole)],
    [[numbered(one, 3), two], of(4, whole)],
    [[numbered(one, 0), numbered(two, 4)], of(4, whole)],
    [[numbered(one, 3)], of(4, whole)]
  ];
  return cases.map(function (given) {
    rows = given[0].map(function (row) {
      return { name: row.name, dn: 'cn=' + row.name + ',ou=policies',
               attributes: row.attributes };
    });
    recorded = given[1];
    const digestOf = store.all().map(store.contentDigestOf);
    return { rows: rows, recorded: recorded, digests: digestOf,
             state: JSON.parse(JSON.stringify(store.revisionState())) };
  });
}

// An answer as JSON. A sentence is a String there, so its key and what it is
// said with are written out: they are what a caller translates it by.
function spoken(answer) {
  const out = JSON.parse(JSON.stringify(answer));
  if (out && out.conditionalAccess) {
    out.conditionalAccess = spoken(answer.conditionalAccess);
  }
  const said = answer && answer.said;
  if (said && said.key) {
    const params = {};
    Object.keys(said.params).forEach(function (name) {
      params[name] = String(said.params[name]);
    });
    out.said = { key: said.key, params: params };
  }
  return out;
}

// Who may be offered a dynamic role, by the role's own policy: the real
// decider over the real store, with a register of roles of its own.
function eligibilityRows(ROOT, held) {
  const own = function (name, document, change) {
    return stored(name, document, Object.assign({ xacmlRole: [name] },
                                                change || {}));
  };
  const obliged = function (ids) {
    return '<Rule RuleId="p" Effect="Permit"/><ObligationExpressions>' +
      ids.map(function (id) {
        return '<ObligationExpression ObligationId="' + id +
          '" FulfillOn="Permit"/>';
      }).join('') + '</ObligationExpressions>';
  };
  const log = 'urn:sts:xacml:obligation:log';
  const permit = '<Rule RuleId="p" Effect="Permit"/>';
  // A division by zero: an error as it is evaluated.
  const FN = 'urn:oasis:names:tc:xacml:1.0:function:';
  const whole = function (value) {
    return '<AttributeValue DataType="http://www.w3.org/2001/' +
      'XMLSchema#integer">' + value + '</AttributeValue>';
  };
  const broken = '<Rule RuleId="b" Effect="Permit"><Condition>' +
    '<Apply FunctionId="' + FN + 'integer-equal">' +
    '<Apply FunctionId="' + FN + 'integer-divide">' + whole(1) + whole(0) +
    '</Apply>' + whole(1) + '</Apply></Condition></Rule>';
  // The policy of each role, under the role's name.
  const documents = {
    permitted: permit, denied: '<Rule RuleId="d" Effect="Deny"/>',
    silent: '', missing: MISSING.replace('ATTRIBUTE', 'departmentNumber'),
    logged: obliged([log]), obliged: obliged(['urn:other', log]),
    'obliged-twice': obliged(['urn:other', 'urn:third']),
    shop: permit, back: permit, must: permit, mustnot: ''
  };
  const policies = Object.keys(documents).map(function (name) {
    return own(name, policy(documents[name]));
  }).concat([own('off', policy(permit), { xacmlEnabled: ['FALSE'] }),
             own('text', '<Policy'), own('failing', policy(broken)),
             own('stolen', policy(permit), { xacmlRole: ['permitted'] }),
             stored('nobodys', policy(permit))]);
  const roles = {};
  policies.map(function (row) { return row.name; })
    .concat(['bare', 'gone', 'static']).forEach(function (name) {
      roles[name] = { name: name, localName: '', displayName: 'The ' + name,
        description: '', application: '',
        membershipMode: name === 'static' ? 'static' : 'dynamic-selectable',
        eligibilityPolicy: name === 'bare' ? '' : name,
        selection: /^must/.test(name) ? 'required' : 'optional',
        exclusiveGroup: name === 'shop' ? 'g' : '' };
    });
  roles.shop.application = 'shop';
  roles.back.application = 'back';
  const rows = [];
  const Eligibility = require(path.join(ROOT, 'xacml', 'role_eligibility'))
    .RoleEligibility;
  const failing = function (name) {
    if (held.world.faults.indexOf(name) >= 0) {
      throw new Error(FAULT);
    }
  };
  const decider = new Eligibility(Object.assign({}, Eligibility.defaultDeps(), {
    roles: {
      read: function (name) { failing('role'); return roles[name] || null; },
      isDynamic: function (row) {
        return !!row && row.membershipMode === 'dynamic-selectable';
      },
      dynamicRoles: function () {
        failing('dynamicRoles');
        return Object.keys(roles).sort().map(function (name) {
          return roles[name];
        }).filter(function (row) {
          return row.membershipMode === 'dynamic-selectable';
        });
      }
    },
    audit: { audit: function (row) { held.seen.push({ audit: row }); } },
    applications: {
      get: function (name) {
        failing('applications');
        return name === 'shop' || name === 'back' ? { name: name } : null;
      },
      forClientId: function (name) {
        return name === 'shop-client' ? { identifier: 'shop' } : null;
      },
      forAppliesTo: function () { return null; },
      forServicePrincipal: function () { return null; },
      settingFor: function (name) {
        failing('selection');
        return name === 'shop';
      }
    }
  }));
  const run = function (act, asked, faults) {
    held.world = world({ policies: policies, faults: faults || [] });
    held.connect();
    held.seen = [];
    let answer = null;
    try {
      answer = act === 'test' ? decider.test(asked.role, asked.username, asked)
        : decider[act](asked);
    } catch (e) {
      answer = { threw: e.message };
    }
    rows.push({ act: act, asked: asked, faults: faults || [],
                answer: JSON.parse(JSON.stringify(answer)),
                seen: held.seen });
  };
  Object.keys(roles).concat(['unheard-of', '']).forEach(function (role) {
    const asked = { role: role, username: 'ada', application: 'shop' };
    run('decide', Object.assign({ stage: 'issue' }, asked));
    run('test', asked);
  });
  const full = { role: 'shop', username: ' ada ', application: 'shop-client',
                 clientId: 'c', stage: 'offer', protocol: 'saml2',
                 acr: 'phr', amr: ['pwd', '', 'otp'], actor: 'root' };
  run('decide', full);
  run('test', full);
  run('decide', Object.assign({}, full, { application: 'elsewhere' }));
  run('decide', Object.assign({}, full, { application: '' }));
  run('decide', Object.assign({}, full, { username: ' ' }));
  ['offer', 'requiredFor'].forEach(function (act) {
    ['shop', 'shop-client', 'back', '', 'elsewhere'].forEach(
      function (application) {
        run(act, { username: 'ada', application: application });
      });
    run(act, { username: '', application: 'shop' });
    ['role', 'dynamicRoles', 'applications', 'selection', 'policies']
      .forEach(function (fault) {
        run(act, { username: 'ada', application: 'shop' }, [fault]);
      });
  });
  ['role', 'applications', 'policies'].forEach(function (fault) {
    run('decide', { role: 'permitted', username: 'ada',
                    application: 'shop' }, [fault]);
  });
  const names = ['VIP', 'A role, of some kind', '', '--', 'x'.repeat(100),
                 'a'.repeat(79) + ' b', 'Ærlig'].map(function (name) {
    return { role: name, name: decider.nameFor(name) };
  });
  const request = require(path.join(ROOT, 'xacml', 'xacml_request'));
  const built = new request.AuthorizationRequest({}).roleEligibility({
    subject: 'ada', role: 'shop', roleApplication: 'shop',
    application: 'shop', clientId: 'c', stage: 'offer', protocol: 'saml2',
    realm: 'default', acr: 'phr', amr: ['pwd', '', 'otp'] }).build();
  const bare = new request.AuthorizationRequest({}).roleEligibility({
    subject: 'ada', role: 'permitted', realm: 'default', stage: 'x' }).build();
  return { roles: roles, policies: policies, rows: rows, names: names,
           full: built, bare: bare };
}

function build(ROOT) {
  const held = { world: null, seen: [], question: null };
  install(ROOT, held);
  const issuance = issuanceCases().map(function (row) {
    return runIssuance(ROOT, held, row);
  });
  const access = accessCases().map(function (row) {
    return runAccess(ROOT, held, row);
  });
  const reactions = reactionRows(ROOT, held);
  const eligibility = eligibilityRows(ROOT, held);
  held.world = null;
  return { fault: FAULT, settings: SETTINGS, issuance: issuance,
           access: access, reactions: reactions,
           eligibility: eligibility, revisions: revisionRows(ROOT) };
}

module.exports = { build: build };
