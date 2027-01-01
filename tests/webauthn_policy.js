// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: webauthn_policy.js
//
// ===========================================================================
// THE WEBAUTHN SETTINGS, AND THE FOUR THINGS THAT GO WRONG QUIETLY
// (2026-09-10).
//
// `authn/webauthn_policy.ts` turned thirteen literals in a string into
// settings. Twelve of them are values passed to a browser, and a browser is not
// something a test can hold — so what this file asserts is not *does the
// ceremony work* (that needs an authenticator, and
// `tests/webauthn_cross_impl.js` in the debugger repository is where a real
// ceremony is verified) but the four places where a settings layer over a
// ceremony fails SILENTLY.
//
// ---------------------------------------------------------------------------
// WHY IN PROCESS, WHICH IS THE QUESTION tests/CLAUDE.md ASKS FIRST.
//
// Every claim below is about what this service DECIDES rather than about what
// it serves, and three of the four are unreachable over HTTP:
//
//   * **THE OFFER CAN NEVER NAME AN ALGORITHM THE VERIFIER CANNOT CHECK.** A
//     `pubKeyCredParams` entry this service does not know produces a credential
//     that registers perfectly and then fails EVERY assertion it is ever used
//     for — at sign-in, weeks later, on somebody else's machine. Nothing at the
//     enrolment says anything is wrong. The two tables are in two modules, so
//     the only way this stays true is that one is derived from the other.
//
//   * **AN EMPTY OFFER IS WORSE THAN A WRONG ONE.** `pubKeyCredParams: []` is
//     refused by the browser, and the error a WebAuthn ceremony reports is the
//     same one it reports for a declined prompt, a missing authenticator and a
//     timeout — so one typo in one setting looks exactly like broken hardware.
//
//   * **`authenticatorAttachment` MUST BE ABSENT AND NOT `"any"`.** The options
//     dictionary has no value meaning *no preference*; sending the string is a
//     validation error in the browser, which is the same indistinguishable
//     failure again.
//
//   * **THE RP ID SUFFIX RULE IS FOUR LINES AND `endsWith()` ALONE IS WRONG.**
//     `mple.com` is a string suffix of `example.com` and is not a domain suffix
//     of it. That is the exact confusion WebAuthn's binding exists to prevent,
//     and the value only ever appears inside a ceremony a browser performs, so
//     no HTTP request can ask what it was.
//
// The fifth section is the POLICY half, which is not WebAuthn at all: what this
// service will do with a key. That one COULD be driven over HTTP and is worth
// having here anyway, for the reason `tests/roles.js` gives — the refusal has
// to be at the one place a key is written, and asserting it at a door proves it
// for that door only.
// ===========================================================================

// Deleted rather than set, for the reason config_realm_layer.js gives: this
// file must not inherit a CONFIG_FILE from whatever launched the run.
delete process.env.CONFIG_FILE;

const config = require('../common/config');
const credentials = require('../common/credentials');
const webauthn = require('../authn/webauthn');
const policy = require('../authn/webauthn_policy');
// #527: the passkey policy decides a security key's resident key now.
const passkeyPolicy = require('../common/passkey_policy');
const ldap = require('../ldap/ldap_server');
const authn = require('../authn/authn');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'webauthn_policy',
  level: process.env.LOG_LEVEL || 'info' });

// A setting for the duration of one call, put back afterwards. `reset` and not
// a write of the old value back, which is the rule every test here follows: a
// setting that had no override before must end with none, and writing the value
// back would leave one behind that reads identically and behaves differently
// the moment a layer under it changes.
function withSetting(key, value, fn) {
  log.debug("Entering withSetting().");
  config.setOverride(key, value);
  try {
    log.debug("Leaving withSetting().");
    return fn();
  } finally {
    config.clearOverride(key);
  }
}

// THE PASSKEY POLICY FOR THE LENGTH OF ONE CHECK (#527): saved in this
// realm, then reset so the next check sees the built-in defaults again.
function withPasskeyPolicy(fields, fn) {
  log.debug("Entering withPasskeyPolicy().");
  const saved = passkeyPolicy.save('default',
    Object.assign({}, passkeyPolicy.DEFAULTS, fields));
  if (!saved.ok) {
    throw new Error('the passkey policy was not saved: ' +
                    (saved.errors || []).join(' '));
  }
  try {
    log.debug("Leaving withPasskeyPolicy().");
    return fn();
  } finally {
    passkeyPolicy.reset('default');
  }
}

// A VALUE AS THE APPCONFIG FILE OR THE ENVIRONMENT WOULD GIVE IT (#86). A
// write through `config.setOverride()` of a value outside the setting's
// `csvValues` is refused now, so the reader's own defence — dropping a name it
// does not know — is reached only by a value that arrived by a layer nobody
// checks on write. `config.value()` is answered for this one key for the
// length of `fn`, which is exactly that. Every key it is used for is a
// `csv` row.
function withReadValue(key, raw, fn) {
  log.debug("Entering withReadValue().");
  const was = config.value;
  // A csv row's parse, done here: `config.parseAs()` runs the same check
  // the write does and would refuse the value this exists to deliver.
  const parsed = String(raw).split(',').map(function (part) {
    return part.trim();
  }).filter(function (part) {
    return part.length > 0;
  });
  config.value = function (asked) {
    return asked === key ? parsed : was.apply(config, arguments);
  };
  try {
    log.debug("Leaving withReadValue().");
    return fn();
  } finally {
    config.value = was;
  }
}

function aKey(id) {
  log.debug("Entering aKey().");
  log.debug("Leaving aKey().");
  return { credentialId: id,
           publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
           signCount: 0, label: id };
}

function run(t) {
  log.debug("Entering run().");
  // -------------------------------------------------------------------------
  t.log.info('=== the offer is derived from the verifier and cannot outrun ' +
             'it ===');
  // -------------------------------------------------------------------------
  const verifiable = Object.keys(webauthn.COSE_ALGS).map(function (id) {
    return webauthn.COSE_ALGS[id];
  });
  t.check(policy.algorithmsOffered().every(function (name) {
    return verifiable.indexOf(name) >= 0;
  }), 'every algorithm offered by default is one the verifier can check',
  policy.algorithmsOffered().join(', '));
  // SEVEN BY DEFAULT, IN rcbj'S ORDER (#1150, 2026-10-29): ML-DSA-87, -65,
  // -44, ES384, EdDSA, ES256, RS256. It was every algorithm the verifier
  // checks (2026-10-01) until then; the others may still be ticked.
  // SIX SINCE #1166 (the same day): ES384 left the default, because
  // certain browsers on Windows are incompatible with it.
  // SEVEN AGAIN SINCE #2438 (2026-12-03, rcbj): ES384 is back after the
  // ML-DSA three, where #1150 had it.
  // FIVE SINCE #3753: EdDSA and ES256 leave the default and stay
  // selectable. The page still offers them, after the five.
  const offered = 'ML-DSA-87,ML-DSA-65,ML-DSA-44,ES384,RS256';
  const ids = policy.algorithmIds();
  t.check(policy.algorithmsOffered().join(',') === offered &&
          ids.join(',') === '-50,-49,-48,-35,-257' &&
          ids.indexOf(-65535) < 0,
  'the default requests ML-DSA-87, ML-DSA-65, ML-DSA-44, ES384 and ' +
  'RS256, in that order (#3753), and never RS1',
  ids.join(', '));
  const row = require('../common/config').SETTINGS.filter(function (one) {
    return one.key === 'webauthn.algorithms';
  })[0];
  t.check(row && row.csvValues.slice(0, 5).join(',') === offered &&
          row.csvValues.indexOf('EdDSA') > 4 &&
          row.csvValues.indexOf('ES256') > 4 &&
          verifiable.every(function (name) {
            return row.csvValues.indexOf(name) >= 0;
          }),
  'the page offers every algorithm, the default\'s five first (#3753)',
  JSON.stringify(row && row.csvValues));

  // -------------------------------------------------------------------------
  t.log.info('=== the two algorithm flags (2026-10-01) ===');
  // -------------------------------------------------------------------------
  // webauthn.insecureAlgorithms: off, RS1 is dropped even where named; on
  // (development), it is requested LAST; in product it is ignored and
  // cannot be set.
  withSetting('webauthn.algorithms', 'RS1,ES256', function () {
    t.check(policy.algorithmsOffered().join(',') === 'ES256' &&
            !policy.insecureAlgorithmsAllowed(),
      'insecure off: RS1 is not requested even where webauthn.algorithms ' +
      'names it', policy.algorithmsOffered().join(','));
  });
  withSetting('webauthn.insecureAlgorithms', true, function () {
    const offered = policy.algorithmsOffered();
    t.check(policy.insecureAlgorithmsAllowed() &&
            offered[offered.length - 1] === 'RS1' &&
            policy.algorithmIds().indexOf(-65535) === offered.length - 1,
      'insecure on (development): RS1 (-65535) is requested, LAST',
      offered.join(','));
    withSetting('global.mode', 'product', function () {
      t.check(!policy.insecureAlgorithmsAllowed() &&
              policy.algorithmsOffered().indexOf('RS1') < 0,
        'and in product mode the flag is ignored: product never uses a ' +
        'broken algorithm', policy.algorithmsOffered().join(','));
    });
  });
  withSetting('global.mode', 'product', function () {
    t.check(config.setOverride('webauthn.insecureAlgorithms', true).ok ===
            false,
      'product mode refuses to switch webauthn.insecureAlgorithms on');
    config.clearOverride('webauthn.insecureAlgorithms');
  });
  // A STORED KEY'S ALGORITHM (2026-10-01): the recorded one, the stored
  // JWK's `alg`, and for a key older than both its key type's.
  const legacy = credentials.keyAlgorithm({ publicKeyJwk:
    { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } });
  const recorded = credentials.keyAlgorithm({ algorithm: 'ML-DSA-65',
    coseAlg: -49, publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-65' } });
  const fromJwk = credentials.keyAlgorithm({ publicKeyJwk:
    { kty: 'RSA', alg: 'RS1', n: 'n', e: 'AQAB' } });
  t.check(legacy.text === 'ES256 (-7)' && !legacy.postQuantum &&
          recorded.text === 'ML-DSA-65 (-49)' && recorded.postQuantum &&
          fromJwk.name === 'RS1' && fromJwk.coseAlg === -65535 &&
          fromJwk.insecure,
    'a key\'s algorithm: recorded, from its JWK, or by key type for a key ' +
    'older than both; ML-DSA marked post-quantum and RS1 insecure',
    JSON.stringify([legacy, recorded, fromJwk]));

  // webauthn.pqcOnly: ML-DSA only, all three where the list names none,
  // and it beats the insecure flag.
  withSetting('webauthn.pqcOnly', true, function () {
    t.check(policy.algorithmIds().join(',') === '-50,-49,-48',
      'PQC only: the default list narrows to ML-DSA-87, -65 and -44',
      policy.algorithmIds().join(','));
    withSetting('webauthn.algorithms', 'ES256,ML-DSA-87,RS256', function () {
      t.check(policy.algorithmsOffered().join(',') === 'ML-DSA-87',
        'PQC only keeps the ML-DSA the list names, in its order',
        policy.algorithmsOffered().join(','));
    });
    withSetting('webauthn.algorithms', 'ES256,RS256', function () {
      t.check(policy.algorithmsOffered().join(',') ===
              'ML-DSA-87,ML-DSA-65,ML-DSA-44',
        'PQC only with a list naming no ML-DSA requests all three, strongest ' +
        'first (#1078), never a ' +
        'classical one and never an empty list',
        policy.algorithmsOffered().join(','));
    });
    withSetting('webauthn.insecureAlgorithms', true, function () {
      t.check(policy.algorithmsOffered().indexOf('RS1') < 0,
        'PQC only beats the insecure flag: RS1 is not post-quantum',
        policy.algorithmsOffered().join(','));
    });
  });

  t.check(config.setOverride('webauthn.algorithms', 'ES256,NOSUCHALG').ok ===
          false,
          'A WRITE NAMING AN ALGORITHM THE VERIFIER DOES NOT KNOW IS REFUSED ' +
          '(#86) — the setting\'s csvValues are the verifier\'s own names',
          config.text('webauthn.algorithms'));
  withReadValue('webauthn.algorithms', 'ES256,NOSUCHALG,RS256', function () {
    const offered = policy.algorithmsOffered();
    t.check(offered.indexOf('NOSUCHALG') < 0,
      'AN ALGORITHM THE VERIFIER DOES NOT KNOW IS DROPPED FROM THE OFFER — ' +
      'sending it would enrol a credential that registers perfectly and then ' +
      'fails every assertion it is ever used for, at sign-in rather than at ' +
      'enrolment', offered.join(', '));
    t.check(offered.length === 2 && offered[0] === 'ES256' &&
            offered[1] === 'RS256',
      'and the ones beside it survive IN THE ORDER THEY WERE GIVEN, because ' +
      'pubKeyCredParams is a preference list', offered.join(', '));
  });

  withReadValue('webauthn.algorithms', 'NOSUCHALG,ALSONOT', function () {
    const offered = policy.algorithmsOffered();
    t.check(offered.length > 0,
      'A SETTING THAT NAMES NOTHING USABLE FALLS BACK RATHER THAN OFFERING ' +
      'AN EMPTY LIST — an empty pubKeyCredParams is refused by the browser ' +
      'with the same error it reports for a declined prompt, a missing ' +
      'authenticator and a timeout, so one typo would look like broken ' +
      'hardware', offered.join(', '));
    t.check(policy.creationOptions('localhost').algorithms.length > 0,
      'and the options handed to the browser carry those COSE identifiers');
  });

  withSetting('webauthn.algorithms', 'ES256,ES256', function () {
    t.check(policy.algorithmsOffered().length === 1,
      'a name given twice is offered once — a repeated pubKeyCredParams ' +
      'entry is not an error and is not a preference either');
  });

  t.check(Object.keys(policy.ALG_IDS).length === verifiable.length,
    'the JOSE-name table is the verifier\'s COSE table inverted, entry for ' +
    'entry, so an algorithm added to authn/webauthn.js becomes offerable ' +
    'without anything here being edited',
    Object.keys(policy.ALG_IDS).join(', '));

  // -------------------------------------------------------------------------
  t.log.info('=== the ceremony options a browser will actually accept ===');
  // -------------------------------------------------------------------------
  withSetting('webauthn.authenticatorAttachment', 'any', function () {
    const opts = policy.creationOptions('localhost');
    t.check(!Object.prototype.hasOwnProperty
              .call(opts.authenticatorSelection, 'authenticatorAttachment'),
      'WITH NO PREFERENCE THE MEMBER IS ABSENT AND NOT THE STRING "any" — ' +
      'the options dictionary has no value meaning no preference, and ' +
      'sending one is a validation error in the browser rather than a wide ' +
      'filter',
      JSON.stringify(opts.authenticatorSelection));
  });
  withSetting('webauthn.authenticatorAttachment', 'cross-platform',
              function () {
    t.check(policy.creationOptions('localhost')
              .authenticatorSelection.authenticatorAttachment === 'cross-platform',
      'and a real preference IS sent');
  });

  // THE PERSON'S CHOICE ON /portal/keys: which of the two calls to action
  // they pressed (#470; a three-way radio from 2026-09-26). *Create a
  // passkey* sends NO attachment — a hard `platform` refused outright on a
  // browser with nothing built in — and hints the device then hybrid; *Use a
  // security key* asks for cross-platform and hints a security key.
  withSetting('webauthn.authenticatorAttachment', 'any', function () {
    withPasskeyPolicy({ allowUsernameless: true,
                        securityKeyResidentKey: 'discouraged' }, function () {
      const passkey = policy.creationOptions('localhost', 'passkey');
      const key = policy.creationOptions('localhost', 'security-key');
      const neither = policy.creationOptions('localhost', 'bogus');
      t.check(!Object.prototype.hasOwnProperty
                .call(passkey.authenticatorSelection,
                      'authenticatorAttachment') &&
              passkey.authenticatorSelection.residentKey === 'required' &&
              passkey.authenticatorSelection.requireResidentKey === true &&
              JSON.stringify(passkey.hints) === '["client-device","hybrid"]',
        'CREATE A PASSKEY asks for no attachment, REQUIRES a discoverable ' +
        'credential whatever securityKeyResidentKey says (#474: a passkey is ' +
        'one the usernameless sign-in can find) and hints the device then ' +
        'hybrid',
        JSON.stringify(passkey));
      t.check(key.authenticatorSelection.authenticatorAttachment ===
                'cross-platform' &&
              key.authenticatorSelection.residentKey === 'discouraged' &&
              JSON.stringify(key.hints) === '["security-key"]',
        'USE A SECURITY KEY asks for a roaming authenticator, hints a ' +
        'security key and, with usernameless sign-in ON, keeps the passkey ' +
        'policy\'s securityKeyResidentKey (#527) — its slot argument is ' +
        'about them', JSON.stringify(key));
      t.check(!Object.prototype.hasOwnProperty
                .call(neither.authenticatorSelection,
                      'authenticatorAttachment') &&
              neither.authenticatorSelection.residentKey === 'discouraged' &&
              JSON.stringify(neither.hints) === '[]',
        'an unknown kind — and the sign-in screen, which sends none — is ' +
        'the request as it always was, with no hint',
        JSON.stringify(neither));
      t.check(JSON.stringify(policy.authenticatorKinds()) ===
              '["passkey","security-key"]',
        'both calls to action are offered while the setting is any',
        JSON.stringify(policy.authenticatorKinds()));
    });
    withPasskeyPolicy({ allowUsernameless: true,
                        securityKeyResidentKey: 'required' }, function () {
      t.check(policy.creationOptions('localhost', 'passkey')
                .authenticatorSelection.residentKey === 'required',
        'a policy of REQUIRED is never loosened to preferred');
    });
    // #527, rcbj's answers 1 and 2: with usernameless sign-in OFF (the
    // default) the security-key button asks REQUIRED whatever the row says,
    // and the row's own default is REQUIRED, so one key gives one result
    // through either button.
    const both = function () {
      return [policy.creationOptions('localhost', 'passkey'),
              policy.creationOptions('localhost', 'security-key'),
              policy.creationOptions('localhost')].map(function (opts) {
        return opts.authenticatorSelection.residentKey + '/' +
               opts.authenticatorSelection.requireResidentKey;
      }).join(',');
    };
    t.check(both() === 'required/true,required/true,required/true',
      '#527 built-in defaults: both buttons, and an enrolment naming no ' +
      'kind, ask for a discoverable credential', both());
    withPasskeyPolicy({ allowUsernameless: false,
                        securityKeyResidentKey: 'discouraged' }, function () {
      t.check(both() === 'required/true,required/true,required/true',
        '#527 answer 1: usernameless OFF, the security-key button asks ' +
        'REQUIRED whatever securityKeyResidentKey says', both());
    });
    withPasskeyPolicy({ allowUsernameless: true,
                        securityKeyResidentKey: 'preferred' }, function () {
      t.check(both() === 'required/true,preferred/false,preferred/false',
        '#527: usernameless ON, the security-key button asks the policy\'s ' +
        'row; Create a passkey stays REQUIRED', both());
    });
  });
  withSetting('webauthn.authenticatorAttachment', 'cross-platform',
              function () {
    t.check(policy.creationOptions('localhost', 'passkey')
              .authenticatorSelection.authenticatorAttachment ===
              'cross-platform' &&
            JSON.stringify(policy.authenticatorKinds()) ===
              '["security-key"]',
      'a setting that names one wins over the person\'s choice, and the ' +
      'page is offered only that button');
  });
  withSetting('webauthn.authenticatorAttachment', 'platform', function () {
    t.check(policy.creationOptions('localhost', 'passkey')
              .authenticatorSelection.authenticatorAttachment === 'platform' &&
            JSON.stringify(policy.authenticatorKinds()) === '["passkey"]',
      'a platform setting offers only Create a passkey, and asks for the ' +
      'platform authenticator');
  });

  withPasskeyPolicy({ allowUsernameless: true,
                      securityKeyResidentKey: 'required' }, function () {
    const sel = policy.creationOptions('localhost').authenticatorSelection;
    t.check(sel.residentKey === 'required' && sel.requireResidentKey === true,
      'a REQUIRED resident key sets the Level 1 `requireResidentKey` too, ' +
      'which WebAuthn Level 3 says MUST be true exactly then — the browsers ' +
      'that still read it are the ones that would otherwise ignore the ' +
      'modern member entirely', JSON.stringify(sel));
  });
  withPasskeyPolicy({ allowUsernameless: true,
                      securityKeyResidentKey: 'preferred' }, function () {
    t.check(policy.creationOptions('localhost')
              .authenticatorSelection.requireResidentKey === false,
      'and PREFERRED does not, because the Level 1 member has no third state');
  });

  withSetting('webauthn.credProps', false, function () {
    t.check(policy.creationOptions('localhost').credProps === false,
      'credProps off is carried through, so a client can be shown what it ' +
      'does with no extension results at all');
  });

  // -------------------------------------------------------------------------
  t.log.info('=== user verification is the ONE ceremony option this service ' +
             'checks ===');
  // -------------------------------------------------------------------------
  ['discouraged', 'preferred'].forEach(function (level) {
    withSetting('webauthn.userVerification', level, function () {
      t.check(policy.requireUserVerification() === false,
        '"' + level + '" is REQUESTED and not enforced — the ceremony is ' +
        'accepted whatever the UV flag says');
    });
  });
  withSetting('webauthn.userVerification', 'required', function () {
    t.check(policy.requireUserVerification() === true,
      'AND "required" IS ENFORCED, because the UV flag is inside the bytes ' +
      'the authenticator signed — so it is a claim this service can verify ' +
      'rather than a preference it can only express');
    t.check(policy.report().userVerificationEnforced === true,
      'and the report says so, which is what /admin/webauthn draws');
  });
  withSetting('webauthn.attestation', 'enterprise', function () {
    t.check(policy.report().attestationVerified === false,
      'DEVELOPMENT\'S by-mode ATTESTATION POLICY VERIFIES NOTHING whatever ' +
      'the conveyance asks for (#105), and the report says so rather than ' +
      'letting a conveyance setting imply a check');
  });
  withSetting('webauthn.attestationPolicy', 'verify-if-present', function () {
    t.check(policy.report().attestationVerified === true &&
            policy.report().attestationFormats.length === 8,
      'and verify-if-present reports that every statement is verified, in ' +
      'all eight formats — tests/webauthn_attestation.js asserts that it is');
  });

  // -------------------------------------------------------------------------
  t.log.info('=== the RP ID may be WIDENED to a domain suffix and to nothing ' +
             'else ===');
  // -------------------------------------------------------------------------
  t.check(authn.rpIdOf('https://sts.example.com:8443/realm/acme') === 'sts.example.com',
    'with no setting it is the ORIGIN\'S HOST — never the base URL, which ' +
    'carries a realm path, and never the port');

  withSetting('webauthn.rpId', 'example.com', function () {
    t.check(authn.rpIdOf('https://sts.example.com:8443') === 'example.com',
      'a REGISTRABLE DOMAIN SUFFIX is honoured, which is what lets one ' +
      'credential work across the sibling hosts of a deployment');
  });
  withSetting('webauthn.rpId', 'sts.example.com', function () {
    t.check(authn.rpIdOf('https://sts.example.com') === 'sts.example.com',
      'and so is the host itself, which is the same value said twice');
  });
  withSetting('webauthn.rpId', 'mple.com', function () {
    t.check(authn.rpIdOf('https://sts.example.com') === 'sts.example.com',
      'BUT A STRING SUFFIX THAT IS NOT A DOMAIN SUFFIX IS REFUSED — this is ' +
      'the assertion the whole check exists for: endsWith() alone accepts ' +
      '"mple.com" as a suffix of "example.com", which is exactly the ' +
      'confusion WebAuthn\'s binding is there to prevent');
  });
  withSetting('webauthn.rpId', 'attacker.example', function () {
    t.check(authn.rpIdOf('https://sts.example.com') === 'sts.example.com',
      'and so is an unrelated domain — refused HERE, by name, in the log, ' +
      'rather than by the browser with an error indistinguishable from a ' +
      'hardware failure');
  });

  // -------------------------------------------------------------------------
  t.log.info('=== the POLICY rows decide how a key is USED, and refuse an ' +
             'enrolment only when no use is left (#1135) ===');
  // -------------------------------------------------------------------------
  // Until #1135 a key was enrolled in a ROLE and these rows refused an
  // enrolment in the role they named, never a sign-in. A key has no role
  // now: every key may answer either step as the realm allows, so the rows
  // are asked at the SIGN-IN (`useAllowed()`, through `keyForAssertion()`),
  // and an enrolment is refused only where no use at all is accepted.
  const who = 'webauthn-policy-probe';
  ldap.createUser(who, {});
  credentials.setPassword(who, 'anything');
  const codeOf = require('../common/error_codes').codeOf;

  withSetting('webauthn.primaryAllowed', false, function () {
    const added = credentials.addKey(who, aKey('p1'));
    t.check(added.ok, 'a key is still ENROLLED where the realm does not let ' +
      'one sign anybody in on its own, because it may still be the second ' +
      'factor', (added.errors || []).join(' '));
    const asked = policy.useAllowed('primary');
    t.check(!asked.ok && codeOf(asked) === 'STS-AUTHN-0045',
      'and the passwordless USE is refused, STS-AUTHN-0045', asked.why);
    t.check(/webauthn.primaryAllowed/.test(String(asked.why || '')),
      'AND THE REFUSAL NAMES THE SETTING — somebody being sent back to a ' +
      'password field needs to know the answer is a knob rather than their ' +
      'hardware');
    t.check(!authn.keyForAssertion(who, 'primary', 'p1').key &&
            !!authn.keyForAssertion(who, 'mfa', 'p1').key,
      'the same key is refused as a first factor and accepted as a second ' +
      'factor, because the two rows are two policies over one key');
    t.check(credentials.mechanismsFor(who).primaryKeys === 0 &&
            credentials.mechanismsFor(who).mfaKeys === 1,
      'and mechanismsFor() counts the key by the uses the realm allows');
  });

  withSetting('webauthn.mfaAllowed', false, function () {
    t.check(credentials.addKey(who, aKey('m2')).ok,
      'the mirror image: a key is enrolled where it may not be a second ' +
      'factor, because it may still sign somebody in on its own');
    const asked = policy.useAllowed('mfa');
    t.check(!asked.ok && codeOf(asked) === 'STS-AUTHN-0046',
      'and the second-factor USE is refused, STS-AUTHN-0046', asked.why);
    t.check(!authn.keyForAssertion(who, 'mfa', 'p1').key &&
            !!authn.keyForAssertion(who, 'primary', 'p1').key,
      'the key enrolled earlier is refused as a second factor and accepted ' +
      'as a first one: the switch stops the use it names, for every key ' +
      'alike (until #1135 a key already enrolled went on being demanded)');
    t.check(credentials.mechanismsFor(who).mfaKeys === 0 &&
            credentials.mechanismsFor(who).primaryKeys === 2,
      'and no key is counted as a second factor here');
  });

  withSetting('webauthn.primaryAllowed', false, function () {
    withSetting('webauthn.mfaAllowed', false, function () {
      const refused = credentials.addKey(who, aKey('n1'));
      t.check(!refused.ok && codeOf(refused) === 'STS-AUTHN-0531',
        'WITH BOTH USES REFUSED A NEW KEY IS REFUSED, STS-AUTHN-0531: it ' +
        'could never answer anything', (refused.errors || []).join(' '));
    });
  });

  withSetting('webauthn.enabled', false, function () {
    const refused = credentials.addKey(who, aKey('m3'));
    t.check(!refused.ok && codeOf(refused) === 'STS-AUTHN-0044',
      'with the mechanism off no key may be enrolled, STS-AUTHN-0044',
      (refused.errors || []).join(' '));
    t.check(credentials.mechanismsFor(who).keys.length === 2,
      'and the keys on the entry are untouched');
    t.check(policy.offered() === false && policy.report().offered === false,
      'and both the door predicate and the report agree, so a page and an ' +
      'endpoint cannot disagree about whether the mechanism is offered');
  });

  withSetting('webauthn.maxKeysPerPerson', 2, function () {
    const refused = credentials.addKey(who, aKey('m4'));
    t.check(!refused.ok, 'the cap refuses the next enrolment',
      (refused.errors || []).join(' '));
    t.check(/webauthn.maxKeysPerPerson/.test((refused.errors || []).join(' ')),
      'and names the setting');
    t.check(credentials.mechanismsFor(who).mfaRequired === true,
      'AND THE CAP IS AN ENROLMENT LIMIT AND NOT AN AUTHENTICATION ONE — ' +
      'somebody already over it goes on signing in, which is what makes ' +
      'lowering it safe');
  });

  t.check(credentials.addKey(who, aKey('m5')).ok,
    'with every policy row back at its default the enrolment succeeds again, ' +
    'so none of the refusals above left an override behind');

  // -------------------------------------------------------------------------
  t.log.info('=== an assertion is checked against the key that NAMED itself ' +
             '===');
  // -------------------------------------------------------------------------
  // **THIS SECTION EXISTS BECAUSE A MUTANT SURVIVED**, which is the lesson
  // `tests/CLAUDE.md` records three times about three other files. The
  // over-HTTP job drives a real ceremony and asserts that a stranger's
  // authenticator is refused — and `keyForAssertion()` returning `usable[0]`
  // instead of the credential the browser NAMED passes that job perfectly,
  // because the person in it holds exactly one key and the two are then the
  // same key. The signature fails for the right outcome and the wrong reason.
  //
  // The shape that reaches the branch is ONE PERSON, TWO KEYS — and **no door
  // in this service could build it when this section was written**: the
  // sign-in screen's checkbox was the only enrolment there was, and it is
  // reserved for people who hold no second factor yet. `/portal/keys` enrols a
  // second key now (`tests/protocol/sts_portal_backup_keys.js`), and the shape
  // is still built here, through the credential layer, so the rule is asserted
  // directly rather than through a door.
  const twoKeys = 'webauthn-two-keys-probe';
  ldap.createUser(twoKeys, {});
  credentials.setPassword(twoKeys, 'anything');
  credentials.addKey(twoKeys, aKey('first-mfa'));
  credentials.addKey(twoKeys, aKey('second-mfa'));
  credentials.addKey(twoKeys, aKey('the-primary'));

  t.check(authn.keyForAssertion(twoKeys, 'mfa', 'second-mfa').key
            .credentialId === 'second-mfa',
    'AN ASSERTION NAMING THE SECOND KEY IS CHECKED AGAINST THE SECOND KEY. ' +
    'WebAuthn tolerates several credentials per person precisely because an ' +
    'assertion names the one that produced it; checking against whichever is ' +
    'first is correct only while there is one, and then silently refuses ' +
    'every assertion from the others');
  t.check(authn.keyForAssertion(twoKeys, 'mfa', 'first-mfa').key
            .credentialId === 'first-mfa',
    'and one naming the first is checked against the first');

  // UNTIL #1135 a `primary` key did not answer a second-factor step. A key
  // has no role now, so every key the person holds answers either step the
  // realm allows — the one named, whichever step it is.
  const eitherStep = authn.keyForAssertion(twoKeys, 'mfa', 'the-primary');
  t.check(!!eitherStep.key &&
          eitherStep.key.credentialId === 'the-primary',
    'EVERY KEY ANSWERS A SECOND-FACTOR STEP (#1135): a key carries no role, ' +
    'and the one the assertion names is the one checked', eitherStep.why);
  t.check(authn.keyForAssertion(twoKeys, 'primary', 'second-mfa').key
            .credentialId === 'second-mfa',
    'and every key answers a PASSWORDLESS step as well');

  const stranger = authn.keyForAssertion(twoKeys, 'mfa', 'never-enrolled');
  t.check(!stranger.key && /not one of the 3/.test(stranger.why),
    'a credential this person never enrolled is refused, and the refusal ' +
    'says how many they DO hold — which is a different thing to fix from ' +
    'holding none', stranger.why);

  const nobody = authn.keyForAssertion('webauthn-holds-nothing-at-all', 'mfa',
                                       'x');
  t.check(!nobody.key && /no passkey is enrolled/.test(nobody.why),
    'and somebody who holds none is refused differently, because an account ' +
    'that reached that screen holding nothing is a different fault',
    nobody.why);

  // -------------------------------------------------------------------------
  t.log.info('=== the report is read from the modules that do the work ===');
  // -------------------------------------------------------------------------
  const report = policy.report();
  t.check(report.algorithms.length === verifiable.length,
    'EVERY algorithm the verifier knows is on the report, with the offered ' +
    'ones marked — a page that listed only the two being offered could not ' +
    'answer the question somebody comes to it with, which is what else could ' +
    'I ask for', String(report.algorithms.length));
  t.check(report.curves.length === Object.keys(webauthn.COSE_CURVES).length,
    'and so is every curve, from the same module');
  t.check(report.algorithms.filter(function (one) { return one.offered; })
            .length === policy.algorithmsOffered().length,
    'and the marked ones are exactly the offered ones, so the page and the ' +
    'ceremony cannot disagree');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'webauthn policy',
  describe: 'the WebAuthn ceremony settings: that the offer can never name ' +
            'an algorithm the verifier cannot check, that an unusable ' +
            'setting falls back rather than producing an empty offer, that ' +
            'the RP ID may only be widened to a real domain suffix, and that ' +
            'the policy rows decide how a key is used at the sign-in and ' +
            'refuse an enrolment only where no use is left (#1135)',
  run: run
};
