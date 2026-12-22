// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: passkey-policy-vectors.js
//
// ---------------------------------------------------------------------------
// WHAT A CEREMONY ASKS THE PASSKEY POLICY (#444, `sts-credentials`'
// `webauthn/policy.rs`): the options a registration and a sign-in send, the
// question put to the issuance policy, the strict reading of it, and the
// refusal's sentence — as `authn/webauthn_policy.ts`,
// `common/passkey_policy.ts` and `common/passkey_rules.js` answer them.
// Written by `tests/tools/crypto-vectors.js` as
// `passkey-policy-node.json` (`STS_ONLY=passkey-policy`); read by
// `rust/crates/sts-credentials/tests/passkey_policy_vectors.rs`.
//
// THE MODULES ARE THE REAL ONES. Each case is a stored `default` profile and
// some settings over the defaults, set as an administrator sets them, and
// what the crate's source must answer for it is recorded beside the answers:
// every `webauthn.*` setting, the mode's predicates, the realm and the
// profile as read. The profiles and the person (`dora`) are invented here.
//
// It needs the compiled tree: run it in the tests image.
// ---------------------------------------------------------------------------

const path = require('path');

const PREDICATES = ['acceptsUnverifiedAttestation', 'usesBrokenAlgorithms'];

function clone(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

// The levels CTAP 2.1 names and values that are none of them, reported at a
// registration: vouched for, and not.
function protectFacts() {
  const out = [];
  [1, 2, 3, 0, 4, 2.5, '2', null, true].forEach(function (level) {
    out.push({ username: 'dora', credProtect: level });
    out.push({ username: 'dora', credProtect: level,
               credProtectUnattested: true });
  });
  return out;
}

function questions() {
  const out = [];
  protectFacts().forEach(function (facts) {
    out.push(['registration', facts]);
  });
  // A sign-in is never held to the level: it is a registration's rule.
  out.push(['sign-in', { username: 'dora', credProtect: 1 }]);
  out.push(['registration', {}]);
  out.push(['recovery', { username: 'dora' }]);
  [4, 8, 6.5, null, '9'].forEach(function (length) {
    out.push(['registration', { username: 'dora', minPinLength: length }]);
    out.push(['sign-in', { username: 'dora', minPinLength: length }]);
  });
  [true, false, 'yes'].forEach(function (eligible) {
    out.push(['registration', { username: 'dora',
                                backupEligible: eligible }]);
    out.push(['sign-in', { username: 'dora', backupEligible: eligible }]);
  });
  ['', ' SN-1 ', 'sn-1', 'SN-2'].forEach(function (serial) {
    out.push(['registration', { username: 'dora', serial: serial }]);
  });
  ['ES256', 'ML-DSA-65', ' ML-DSA-44 ', ''].forEach(function (algorithm) {
    ['pqc', 'primary', ''].forEach(function (lane) {
      out.push(['registration', { username: 'dora', algorithm: algorithm,
                                  lane: lane }]);
    });
    out.push(['sign-in', { username: 'dora', algorithm: algorithm }]);
  });
  const signed = { verified: true, trusted: true, recorded: true,
    statement: 'ES256', statements: ['ES256'], postQuantum: false,
    certificates: [{ algorithm: 'RS256' }, { algorithm: 'ES256' }] };
  [signed, Object.assign({}, signed, { trusted: false }),
   Object.assign({}, signed, { certificates: [] }),
   Object.assign({}, signed, { statement: 'ML-DSA-65',
     statements: ['ML-DSA-65'], postQuantum: true,
     certificates: [{ algorithm: 'ML-DSA-65' }] }), {}, null]
    .forEach(function (algorithms) {
      ['registration', 'sign-in'].forEach(function (at) {
        out.push([at, { username: 'dora',
                        attestationAlgorithms: algorithms }]);
      });
    });
  ['alongside', 'replace', 'neither'].forEach(function (mode) {
    out.push(['registration', { username: 'dora', algorithm: 'ML-DSA-65',
      upgrade: { mode: mode, previousAlgorithm: 'ES256' } }]);
  });
  out.push(['registration', { username: 'dora', credProtect: 1,
                              enrolledBy: { username: 'admin' } }]);
  out.push(['registration', { username: 'dora', enrolledBy: {} }]);
  [['password-reset', 'door'], ['admin-reset', 'session'], ['', 'session'],
   ['unheard-of', 'door']].forEach(function (one) {
    [true, false].forEach(function (covered) {
      out.push(['recovery', { username: 'dora', recovery: { door: one[0],
        at: one[1], credential: covered ? 'password' : 'webauthn',
        covered: covered, pending: one[1] === 'session' } }]);
    });
  });
  // The first reason wins: a backup-eligible key at a low level.
  out.push(['registration', { username: 'dora', backupEligible: true,
                              minPinLength: 4, credProtect: 1 }]);
  return out;
}

// Each case: a name, the profile's fields and the settings over the
// defaults.
function cases() {
  const OPTIONAL_LIST = 'userVerificationOptionalWithCredentialIDList';
  const level = function (name, enforce) {
    return { credProtect: name, enforceCredProtect: enforce };
  };
  return [
    ['the defaults', null, {}],
    ['product', null, { 'global.mode': 'product' }],
    ['level 1 asked', level('userVerificationOptional', false), {}],
    ['level 1 enforced', level('userVerificationOptional', true), {}],
    ['level 2 asked', level(OPTIONAL_LIST, false), {}],
    ['level 2 enforced', level(OPTIONAL_LIST, true), {}],
    ['level 3 asked', level('userVerificationRequired', false), {}],
    ['level 3 enforced', level('userVerificationRequired', true), {}],
    // A stored entry nobody can save: it enforces nothing.
    ['enforced with no level', level('none', true), {}],
    ['an unreadable level', level('userVerificationSometimes', true), {}],
    ['every rule', Object.assign(level('userVerificationRequired', true), {
      backupEligibility: 'disallow', enforcePinLength: true,
      minPinLength: 6, enterpriseSerialAttribute: 'serialNumber',
      postQuantumRequired: 'registration-and-sign-in',
      attestationAlgorithms: 'post-quantum',
      enforceAttestationAtSignIn: true, recoveryAssurance: 'operator-only',
      registrationMode: 'pq-only' }), {}],
    ['the softer rules', { enforcePinLength: true, minPinLength: 8,
      pinLengthOnlyIfSupported: true, postQuantumRequired: 'sign-in',
      recoveryAssurance: 'not-weaker', registrationMode: 'pq-first',
      registrationAlgorithms: 'ML-DSA-65,ES256', adminEnrolment: 'on',
      attestationAlgorithms: 'ES256', lanes: 'both',
      enforceAttestationAtSignIn: true }, {}],
    ['classical only', { registrationMode: 'classical-only', lanes: 'one',
      passkeyHints: 'client-device', securityKeyHints: 'security-key,hybrid',
      signInHints: 'hybrid', securityKeyResidentKey: 'required' }, {}],
    ['platform only', level('userVerificationRequired', false), {
      'webauthn.authenticatorAttachment': 'platform',
      'webauthn.userVerification': 'preferred',
      'webauthn.credProps': false, 'webauthn.timeoutMs': 30000 }],
    ['security keys only', { allowUsernameless: false }, {
      'webauthn.authenticatorAttachment': 'cross-platform',
      'webauthn.attestation': 'none',
      'webauthn.attestationPolicy': 'require-trusted',
      'webauthn.attestationMinCertificationLevel': 'L2',
      'webauthn.attestationRequireFips': true }],
    ['post-quantum only', null, { 'webauthn.pqcOnly': true }]
  ];
}

async function build(ROOT) {
  const req = function (name) {
    return require(path.join(ROOT, name));
  };
  req('common/protocol_stack');
  const config = req('common/config');
  const mode = req('common/mode');
  const realms = req('common/realms');
  const errorCodes = req('common/error_codes');
  const policy = req('common/passkey_policy');
  const rules = req('common/passkey_rules');
  const webauthn = req('authn/webauthn_policy');
  const attributeOf = {};
  policy.FIELDS.forEach(function (field) {
    attributeOf[field.key] = field.attribute;
  });

  let ENTRY = null;
  policy.setDirectory({
    allPasskeyPolicies: function () {
      return ENTRY ? [{ name: 'default', attributes: ENTRY,
                        dn: 'cn=default,ou=passkeyPolicies' }] : [];
    },
    writePasskeyPolicy: function () {
      return true;
    },
    deletePasskeyPolicy: function () {
      return true;
    },
    personAttributeValues: function (username, attribute) {
      return username === 'dora' && attribute === 'serialNumber'
        ? ['SN-1'] : [];
    },
    personGroups: function () {
      return [];
    }
  });
  const settingKeys = config.SETTINGS.map(function (row) {
    return row.key;
  }).filter(function (key) {
    return key.indexOf('webauthn.') === 0 || key === 'saml.organizationName';
  });

  const out = [];
  for (const one of cases()) {
    ENTRY = null;
    if (one[1]) {
      ENTRY = {};
      Object.keys(one[1]).forEach(function (key) {
        const value = one[1][key];
        if (!attributeOf[key]) {
          throw new Error('no passkey policy field ' + key);
        }
        ENTRY[attributeOf[key]] = [value === true ? 'TRUE'
          : (value === false ? 'FALSE' : String(value))];
      });
    }
    for (const key of Object.keys(one[2])) {
      const set = config.setOverride(key, one[2][key]);
      if (!set.ok) {
        throw new Error(one[0] + ': ' + key + ': ' + JSON.stringify(set));
      }
    }
    const profile = policy.read();
    const settings = {};
    settingKeys.forEach(function (key) {
      settings[key] = clone(config.value(key));
    });
    const row = { name: one[0], settings: settings, profile: clone(profile),
      inForce: { 'webauthn.attestationPolicy':
        clone(mode.valueInForce('webauthn.attestationPolicy')) },
      predicates: {},
      realm: { id: realms.currentId(),
               name: String((realms.current() || {}).name || '') },
      creation: [], questions: [] };
    PREDICATES.forEach(function (name) {
      row.predicates[name] = mode[name]();
    });
    row.protect = clone(policy.credProtectRule());
    ['passkey', 'security-key', ''].forEach(function (kind) {
      [['', false], ['pqc', false], ['', true]].forEach(function (lane) {
        row.creation.push({ rpId: 'localhost', kind: kind, lane: lane[0],
          classicalOnly: lane[1], options: clone(webauthn.creationOptions(
            'localhost', kind, lane[0], lane[1])) });
      });
    });
    row.request = clone(webauthn.requestOptions('localhost'));
    row.discoverable = clone(webauthn.discoverableRequestOptions('localhost'));
    const usernameless = webauthn.usernamelessOffered();
    row.usernameless = { value: clone(usernameless),
                         code: errorCodes.codeOf(usernameless) || '' };
    row.conveyance = clone(webauthn.attestationConveyance('localhost'));
    questions().forEach(function (asked) {
      const question = policy.question(asked[0], asked[1], profile);
      const refused = policy.refusalFor(asked[0], asked[1], profile);
      row.questions.push({ at: asked[0], facts: clone(asked[1]),
        question: clone(question), strict: clone(rules.strictReading(question)),
        refusal: refused ? { code: refused.code, reason: refused.reason,
                             why: String(refused.why) } : null });
    });
    out.push(row);
    for (const key of Object.keys(one[2])) {
      config.setOverride(key, null);
    }
  }
  return { cases: out };
}

module.exports = { build: build };
