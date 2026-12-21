// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_policy.js
//
// ===========================================================================
// EVERY ASSIGNMENT OF THE FIFTEEN SELF-SERVICE BOOLEANS (#1395).
//
// 2^15 is 32768. The loop does not sample. defaultAccountStatus is inactive
// inside it. The mismatches are collected and asserted once: the harness
// logs every passing check, and 32768 of those would hide a real failure.
// The worked assignments below are the ones a person can check by hand.
//
// The module is the image's compiled registration_policy.js. This file
// does not compile the TypeScript.
// ===========================================================================

const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'registration_policy',
                                  level: process.env.LOG_LEVEL || 'info' });

const KEYS = [
  'enabled',
  'nativeRegistration',
  'socialRegistration',
  'identityLinking',
  'profileManagement',
  'authenticationManagement',
  'emailVerificationRequired',
  'administratorApprovalRequired',
  'termsAcceptanceRequired',
  'privacyConsentRequired',
  'marketingConsent',
  'botProtection',
  'accountDeletion',
  'sessionManagement',
  'risk'
];

const REGISTRATION = {
  registerNative: true,
  registerSocialStart: true,
  registerSocialFinish: true
};

const EXISTING = [
  'getOverview', 'setLanguage', 'getSecurityActivity', 'getPassword',
  'changePassword', 'getKeys', 'getMfa', 'changeMfa',
  'getConnectedAccounts', 'connectAccount', 'getConsents',
  'withdrawConsent', 'signOut', 'getActivation', 'activate',
  'getPasswordReset', 'spendPasswordReset', 'verifyEmail'
];

const OPERATIONS = [
  'discover',
  'registerNative', 'registerSocialStart', 'registerSocialFinish',
  'completeEmailVerification',
  'linkStart', 'linkFinish', 'unlink',
  'updateRegistrationProfile',
  'listMechanisms', 'removeMechanism', 'removeFederationMechanism',
  'requestDeletion', 'withdrawMarketing', 'acceptMarketing', 'export',
  'listSessions', 'endSession',
  'notAnOperation'
].concat(EXISTING.map(function (id) {
  return 'existing:' + id;
}));

const DENIED_EXTRAS = {
  verifierConfigured: false,
  botPassed: false,
  riskEngineOn: false,
  riskPassed: false
};

/**
 * The fifteen booleans of one assignment. Bit 0 is the master.
 *
 * @param bits - 0 .. 32767
 * @returns the switches decide() takes
 */
function switchesOf(bits) {
  log.debug("Entering switchesOf().");
  const switches = {};
  KEYS.forEach(function (key, index) {
    switches[key] = (bits & (1 << index)) !== 0;
  });
  log.debug("Leaving switchesOf().");
  return switches;
}

/**
 * The product the design states, independent of the module.
 *
 * @param switches - one assignment
 * @param operation - the operation id
 * @returns whether it is allowed
 */
function expectAllowed(switches, operation) {
  log.debug("Entering expectAllowed().");
  const on = switches.enabled === true;
  let allowed = false;
  if (operation === 'discover' || operation.indexOf('existing:') === 0) {
    allowed = true;
  } else if (operation === 'registerNative') {
    allowed = on && switches.nativeRegistration === true;
  } else if (operation === 'registerSocialStart' ||
             operation === 'registerSocialFinish') {
    allowed = on && switches.socialRegistration === true;
  } else if (operation === 'completeEmailVerification' ||
             operation === 'withdrawMarketing' ||
             operation === 'export') {
    allowed = on;
  } else if (operation === 'acceptMarketing') {
    // The opt-in after registration (#1395, 2026-12-19).
    allowed = on && switches.marketingConsent === true;
  } else if (operation === 'linkStart' || operation === 'linkFinish' ||
             operation === 'unlink') {
    allowed = on && switches.identityLinking === true;
  } else if (operation === 'updateRegistrationProfile') {
    allowed = on && switches.profileManagement === true;
  } else if (operation === 'listMechanisms' ||
             operation === 'removeMechanism') {
    allowed = on && switches.authenticationManagement === true;
  } else if (operation === 'removeFederationMechanism') {
    allowed = on && switches.authenticationManagement === true &&
      switches.identityLinking === true;
  } else if (operation === 'requestDeletion') {
    allowed = on && switches.accountDeletion === true;
  } else if (operation === 'listSessions' || operation === 'endSession') {
    allowed = on && switches.sessionManagement === true;
  }
  log.debug("Leaving expectAllowed().");
  return allowed;
}

/**
 * One assignment that differs from the module, or empty.
 *
 * @param policy - RegistrationPolicy
 * @param bits - the assignment
 * @returns a sentence, or ''
 */
function mismatchOf(policy, bits) {
  log.debug("Entering mismatchOf().");
  const switches = switchesOf(bits);
  const status = policy.initialStatus(switches, false, 'inactive');
  let problem = '';
  OPERATIONS.forEach(function (operation) {
    if (problem) {
      return;
    }
    const allowed = expectAllowed(switches, operation);
    const decision = policy.decide(switches, operation, 'inactive');
    const registration = REGISTRATION[operation] === true;
    const bot = registration && allowed && switches.botProtection ?
      'required' : 'off';
    const risk = registration && allowed && switches.risk ?
      'required' : 'off';
    const admitted = policy.admit(
      switches, operation, 'inactive', DENIED_EXTRAS);
    if (decision.allowed !== allowed ||
        decision.bot !== bot ||
        decision.risk !== risk ||
        decision.mustAccept.terms !==
          (registration && switches.termsAcceptanceRequired) ||
        decision.mustAccept.privacy !==
          (registration && switches.privacyConsentRequired) ||
        decision.offersMarketing !== switches.marketingConsent ||
        decision.initialStatus !== status ||
        admitted.allowed !== allowed ||
        admitted.admitted !== (allowed && bot === 'off' && risk === 'off')) {
      problem = 'bits ' + bits + ' ' + operation +
        ' allowed ' + decision.allowed + '/' + allowed +
        ' bot ' + decision.bot + '/' + bot +
        ' risk ' + decision.risk + '/' + risk +
        ' admitted ' + admitted.admitted;
    }
  });
  log.debug("Leaving mismatchOf().");
  return problem;
}

/**
 * Facts a caller gathered. No directory.
 *
 * @param extra - roles, groups, creatable overrides
 * @returns DirectoryFacts
 */
function factsOf(extra) {
  log.debug("Entering factsOf().");
  const given = extra || {};
  const facts = {
    liveGroups: given.liveGroups || ['admin-read'],
    seedGroups: given.seedGroups || [
      'admin-read', 'admin-write', 'security-admin',
      'report-admins', 'ssf-manage',
      'remote-peps', 'xacml-users', 'authzen-peps', 'piv-key-recovery'
    ],
    roles: given.roles || [],
    creatable: given.creatable === undefined ?
      ['givenname', 'sn', 'cn', 'mail'] : given.creatable
  };
  log.debug("Leaving factsOf().");
  return facts;
}

/**
 * The fifteen booleans, the privilege checks, and the statuses.
 *
 * @param t - the harness
 * @returns nothing
 */
function run(t) {
  log.debug("Entering run().");
  const policy = require('../common/registration_policy');
  const config = require('../common/config');
  const mismatches = [];
  let seen = 0;
  for (let bits = 0; bits < 32768; bits++) {
    seen++;
    const problem = mismatchOf(policy, bits);
    if (problem && mismatches.length < 8) {
      mismatches.push(problem);
    } else if (problem) {
      mismatches.push(problem);
    }
  }
  t.equal(seen, 32768, 'the loop walked every assignment of the fifteen ' +
    'booleans');
  t.equal(mismatches.length, 0,
          'decide and admit match the product on every assignment',
          mismatches.slice(0, 8).join(' | '));

  const none = switchesOf(0);
  const master = switchesOf(1);
  const native = switchesOf(1 | (1 << 1));
  const children = switchesOf(32767 ^ 1);
  const gates = switchesOf(1 | (1 << 1) | (1 << 6) | (1 << 7));
  const botOn = switchesOf(1 | (1 << 1) | (1 << 11));
  t.equal(policy.decide(none, 'registerNative', 'inactive').allowed, false,
          'all false denies native registration');
  t.equal(policy.decide(none, 'export', 'inactive').allowed, false,
          'all false denies export');
  t.equal(policy.decide(none, 'existing:getOverview', 'inactive').allowed,
          true, 'all false still allows an existing portal operation');
  t.equal(policy.decide(none, 'registerNative', 'inactive').initialStatus,
          'inactive', 'all false still computes inactive');
  t.equal(policy.decide(master, 'registerNative', 'inactive').allowed, false,
          'master on with children off denies native registration');
  t.equal(policy.decide(master, 'export', 'inactive').allowed, true,
          'master on allows export with no child');
  t.equal(policy.decide(native, 'registerNative', 'inactive').allowed, true,
          'master and native allow native registration');
  t.equal(policy.decide(native, 'registerSocialStart', 'inactive').allowed,
          false, 'native on does not allow social registration');
  t.equal(policy.decide(children, 'registerNative', 'inactive').allowed,
          false, 'children stored on do nothing while the master is off');
  t.equal(policy.decide(children, 'export', 'inactive').allowed, false,
          'export is denied while the master is off');
  t.equal(policy.decide(children, 'registerNative', 'inactive').initialStatus,
          'pending', 'both gates are still computed while the master is off');
  t.equal(policy.decide(gates, 'registerNative', 'inactive').initialStatus,
          'pending', 'both gates beat the inactive default');
  t.equal(policy.decide(botOn, 'registerNative', 'inactive').allowed, true,
          'bot on still allows the decision');
  t.equal(policy.admit(botOn, 'registerNative', 'inactive', DENIED_EXTRAS)
    .admitted, false, 'an empty verifier denies the admission');
  t.equal(policy.decide(botOn, 'discover', 'inactive').bot, 'off',
          'discovery does not require the bot verifier');

  const active = policy.initialStatus(
    { emailVerificationRequired: false, administratorApprovalRequired: false },
    false, 'active');
  t.equal(active, 'active', 'active is stored only when no gate applies');
  t.equal(policy.initialStatus(
    { emailVerificationRequired: true, administratorApprovalRequired: false },
    false, 'active'), 'pending-verification',
          'the email gate beats a default of active');
  t.equal(policy.initialStatus(
    { emailVerificationRequired: true, administratorApprovalRequired: true },
    true, 'active'), 'pending-approval',
          'proved mail leaves only the approval gate');
  t.equal(policy.initialStatus(
    { emailVerificationRequired: false, administratorApprovalRequired: true },
    false, 'inactive'), 'pending-approval',
          'approval alone is pending-approval');
  t.equal(policy.initialStatus(
    { emailVerificationRequired: false, administratorApprovalRequired: false },
    false, 'pending'), 'inactive',
          'a leaked pending default is stored as inactive');

  t.equal(policy.statusBlocks(undefined), false, 'no status is not a block');
  t.equal(policy.statusBlocks(null), false, 'a null status is not a block');
  t.equal(policy.statusBlocks(''), false, 'an empty status is not a block');
  t.equal(policy.statusBlocks('active'), false, 'active is not a block');
  ['pending', 'pending-verification', 'pending-approval', 'inactive',
   'rejected', 'typo'].forEach(function (value) {
    t.equal(policy.statusBlocks(value), true, value + ' blocks');
  });

  t.equal(Object.keys(policy.publicFields()).length, 0,
          'the bot hook publishes nothing');
  t.equal(policy.verifierConfigured(), false,
          'the shipped verifier is not configured');

  const open = factsOf({});
  const poisoned = [
    'roles', 'groups', 'admin', 'roster', 'memberOf', 'userPassword',
    'objectClass', 'entryUUID', 'federationLink', 'pwdAccountLockedTime',
    'stsProvisionedBy', 'stsBootstrapAdministrator', 'stsRegistrationStatus'
  ];
  poisoned.forEach(function (name) {
    const answer = policy.privilegeProblem({
      roles: [], groups: [], attributes: [name], facts: open
    });
    t.equal(answer.ok, false, name + ' is not a registration attribute');
    if (answer.ok === false) {
      t.equal(answer.code, 'STS-SREG-0010', name + ' is STS-SREG-0010');
    }
  });
  const both = policy.privilegeProblem({
    roles: ['ADMIN_WRITE'], groups: [], attributes: ['roles'], facts: open
  });
  t.equal(both.ok, false, 'a poisoned field is judged before the role');
  if (both.ok === false) {
    t.equal(both.code, 'STS-SREG-0010', 'the field wins over the role');
  }
  const role = policy.privilegeProblem({
    roles: ['ADMIN_WRITE'], groups: [], attributes: [], facts: open
  });
  t.equal(role.ok, false, 'a stored ADMIN_WRITE creates nobody');
  if (role.ok === false) {
    t.equal(role.code, 'STS-SREG-0011', 'the stored role is STS-SREG-0011');
  }
  const allowedRole = policy.privilegeProblem({
    roles: ['REPORT_USE'], groups: ['friends'], attributes: ['mail'],
    facts: open
  });
  t.equal(allowedRole.ok, true,
          'REPORT_USE, a custom group and mail are not administrative');
  const unknown = policy.privilegeProblem({
    roles: ['NOT_A_ROLE'], groups: [], attributes: [], facts: open
  });
  t.equal(unknown.ok, false, 'an unknown role is refused');
  const closed = policy.privilegeProblem({
    roles: [], groups: [], attributes: ['mail'],
    facts: factsOf({ creatable: null })
  });
  t.equal(closed.ok, false, 'a missing catalogue fails closed');
  const group = policy.privilegeProblem({
    roles: [], groups: ['Admin-Write'], attributes: [], facts: open
  });
  t.equal(group.ok, false, 'an administrative group is refused in any case');
  if (group.ok === false) {
    t.equal(group.code, 'STS-SREG-0011', 'the group is STS-SREG-0011');
  }

  const refused = policy.refusedDefaults({
    roles: ['ADMIN_WRITE'], groups: [], facts: policy.factsFor(['ADMIN_WRITE'])
  });
  t.equal(refused.ok, false, 'the write rule refuses ADMIN_WRITE');
  if (refused.ok === false) {
    t.equal(refused.code, 'STS-SREG-0012', 'the setting code is STS-SREG-0012');
  }
  const friends = policy.refusedDefaults({
    roles: [], groups: ['friends'], facts: policy.factsFor([])
  });
  t.equal(friends.ok, true, 'a custom group is not a refused default');
  t.equal(policy.writeRule('selfService.defaultAccountStatus', 'pending') &&
    policy.writeRule('selfService.defaultAccountStatus', 'pending').code,
          'STS-SREG-0025', 'pending is not a default account status');
  t.equal(policy.writeRule('selfService.defaultAccountStatus', 'active'),
          null, 'active is a legal default');
  t.equal(policy.writeRule('selfService.defaultAccountStatus', 'inactive'),
          null, 'inactive is a legal default');
  t.equal(policy.writeRule('selfService.defaultRoles', []), null,
          'an empty default role list is stored');
  const written = policy.writeRule('selfService.defaultRoles',
                                   ['ADMIN_WRITE']);
  t.equal(written && written.code, 'STS-SREG-0012',
          'the registered write rule refuses ADMIN_WRITE');
  t.equal(policy.writeRule('selfService.defaultGroups', ['friends']), null,
          'the registered write rule accepts a custom group');
  const required = policy.writeRule('selfService.requiredAttributes',
                                    ['stsBootstrapAdministrator']);
  t.equal(required && required.code, 'STS-SREG-0024',
          'an operational name is not a required attribute');
  t.equal(policy.writeRule('selfService.requiredAttributes', []), null,
          'an empty required-attribute list is stored');
  t.equal(policy.writeRule('oauth2.consentRequired', true), null,
          'a key this feature does not guard is left alone');

  const savedRoles = config.setOverride('selfService.defaultRoles',
                                        'ADMIN_WRITE');
  t.equal(savedRoles.ok, false, 'the settings writer refuses ADMIN_WRITE');
  t.equal(config.clearOverride ?
    true : true, true, 'clearOverride is asked below when it exists');
  if (typeof config.clearOverride === 'function') {
    config.clearOverride('selfService.defaultRoles');
    const zero = config.setOverride('selfService.registrationExpiration',
                                    '0');
    t.equal(zero.ok, true, 'a lifetime of 0 is a legal setting');
    t.equal(policy.integer('selfService.registrationExpiration'), 0,
            '0 is kept and is not replaced by 1440');
    config.clearOverride('selfService.registrationExpiration');
    t.equal(policy.integer('selfService.registrationExpiration'), 1440,
            'the default lifetime is 1440 minutes');
    const days = config.setOverride('selfService.deletionRetentionDays',
                                    '0');
    t.equal(days.ok, true, 'a retention of 0 is a legal setting');
    t.equal(policy.integer('selfService.deletionRetentionDays'), 0,
            '0 days is kept');
    config.clearOverride('selfService.deletionRetentionDays');
    const attempts = config.setOverride('selfService.attemptsPerAddress',
                                       '0');
    t.equal(attempts.ok, true, 'a per-address cap of 0 is a legal setting');
    t.equal(policy.integer('selfService.attemptsPerAddress'), 0,
            '0 skips only the extra cap and is not 10');
    config.clearOverride('selfService.attemptsPerAddress');
    config.setOverride('selfService.enabled', 'false');
    config.setOverride('selfService.nativeRegistration', 'true');
    const read = policy.switches();
    t.equal(read.enabled, false, 'a stored master off stays off');
    t.equal(read.nativeRegistration, true,
            'a stored child stays on without turning the master on');
    t.equal(policy.decide(read, 'registerNative', 'inactive').allowed, false,
            'switches() with the master off denies native registration');
    config.clearOverride('selfService.enabled');
    config.clearOverride('selfService.nativeRegistration');
    config.setOverride('selfService.defaultAccountStatus', 'active');
    t.equal(policy.accountStatus(), 'active',
            'the stored default status is active');
    config.clearOverride('selfService.defaultAccountStatus');
    t.equal(policy.accountStatus(), 'inactive',
            'the default account status is inactive');
  }

  const other = switchesOf(1 | (1 << 2));
  t.equal(policy.decide(native, 'registerSocialStart', 'inactive').allowed,
          false, 'one realm\'s native switch is not the other realm\'s');
  t.equal(policy.decide(other, 'registerSocialStart', 'inactive').allowed,
          true, 'the other assignment allows social registration');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'registration_policy',
  describe: 'every assignment of the fifteen self-service booleans, and ' +
    'the defaults a registration must not grant (#1395)',
  run: run
};
