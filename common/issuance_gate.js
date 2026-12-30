// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: issuance_gate.js
//
// ---------------------------------------------------------------------------
// THE ONE PLACE THIS SERVICE ASKS "MAY I ISSUE THIS?", AND THE REASON IT IS AN
// EMPTY SHELL.
//
// Every protocol family here ends in an issuance: an access token, an ID
// Token, a SAML assertion, a WS-Federation response, a WS-Trust token, a
// browser session. Since 2026-09-05 each of those asks this file first, and
// this file asks whoever filled the slot below — which is
// `xacml/xacml_role_pep.ts`, an EMBEDDED POLICY ENFORCEMENT POINT that turns
// the question into a XACML request and puts it to the PDP.
//
// So the answer to "may this application be issued anything for this person"
// is a POLICY DECISION in this service, made by the same engine that answers
// `/xacml/pdp` for anybody else, against a policy an administrator can read,
// edit and test on the console. There is no second implementation of the rule
// and there is no `if` in an issuance site.
//
// ---------------------------------------------------------------------------
// WHY THIS FILE EXISTS AT ALL, RATHER THAN oauth2.js CALLING THE PEP.
//
// Rule 3e's test, and it fails both ways round, which is exactly when a slot
// is the answer:
//
//   * A require from an issuance site to `xacml/` would MOVE ROUTES. Eight
//     modules issue something and all but one are required BEFORE
//     `xacml/xacml.ts` at 23c — `wstrust` at 7, `authn` at 8, `oauth2` at 9,
//     `wsfed` at 10, the two SAML profiles at 10a and 10b, the KDC at 15.
//     (GNAP, at 23d, came later and asks through this file like the rest.)
//     Requiring the XACML family from any of the seven registers eight
//     `/xacml` routes and six `/admin/xacml` pages at that position
//     instead, ahead of the management API's own, which is the failure
//     CLAUDE.md's require-order table exists to prevent.
//   * And it would CLOSE A CYCLE. `xacml_admin.js` requires
//     `admin-ui/admin.ts`, which requires `oauth2.js`.
//
// A require in the other direction — the PEP reaching into `oauth2.js` — is
// not a candidate at all: the PEP would then have to know about every caller.
//
// **SO THIS FILE REQUIRES ALMOST NOTHING AND MUST STAY THAT WAY.** `helpers`
// and `config`, both of which every module here already has. It is a LEAF, and
// a leaf can be required from position 7 without dragging anything with it.
//
// ---------------------------------------------------------------------------
// AN EMPTY SLOT MEANS ISSUE, AND THAT IS THE MOST IMPORTANT LINE HERE.
//
// A process that never loaded the XACML family — the parent project's
// in-process Kerberos jobs, `npm test`, any of the module tests that require
// two files and an app — has no decider installed, and every call answers
// `allowed`. The service is then exactly what it was before this existed: a
// smaller service, not a broken one, which is the same rule every other slot
// in this repository follows.
//
// It is the right default for a second reason that is about failure rather
// than about tests. This service exists to be exercised, and an authorization
// subsystem that could brick every protocol family by being half-loaded would
// be the worst possible thing to put in front of a mock. **Where enforcement
// must fail CLOSED it does so in the PEP, which knows whether somebody
// actually asked for a restriction** — see `xacml/xacml_role_pep.ts`, which
// argues the one case that refuses on a missing policy and the one that does
// not. This file's job is to be absent-safe; it is not the file that decides
// what a restriction means.
// ---------------------------------------------------------------------------

const { log } = require('./helpers');
const config = require('./config');
// The error-code registry. A LEAF that requires nothing here, so this file
// stays one; the one failure below is tagged in the log rather than audited.
const errorCodes = require('./error_codes');
const logInterval = require('./log_interval');

// The kinds of issuance a caller may ask about. They become the XACML
// `action-id` of the request, so this list is a VOCABULARY that policies are
// written against — adding one is adding a word a policy author can match on,
// and renaming one silently stops every policy that named the old word from
// matching, which is a policy that permits nothing rather than an error.
/**
 * The kinds of issuance a caller may ask about, each the XACML `action-id`
 * policies are written against.
 */
const ISSUANCE = {
  SESSION: 'start-session',
  ACCESS_TOKEN: 'issue-access-token',
  ID_TOKEN: 'issue-id-token',
  REFRESH_TOKEN: 'issue-refresh-token',
  AUTHORIZATION_CODE: 'issue-authorization-code',
  SAML_ASSERTION: 'issue-saml-assertion',
  WSFED_TOKEN: 'issue-wsfed-token',
  WSTRUST_TOKEN: 'issue-wstrust-token',
  KERBEROS_TICKET: 'issue-kerberos-ticket',
  // A CERTIFICATE ENROLLED over ACME, EST or SCEP (2026-10-01), asked by
  // `common/cert_enrollment.ts` for an application subject, roles waived and
  // the device deferred: it is the protocol-declaration rule (#380) that
  // decides it, the family the caller names.
  CERTIFICATE: 'issue-certificate',
  // AN ACCOUNT A FEDERATED SIGN-IN WOULD CREATE (#565), asked by
  // `federation/federation_sp.ts` before the session whose funnel creates
  // it, with the sign-in's risk facts and the partner's category, roles
  // waived: so an operator's rule can refuse CREATION — a consumer
  // provider's newcomer at MEDIUM, an unverified address — while existing
  // people still sign in. The built-in risk rules apply to it as to a
  // session.
  ACCOUNT: 'create-account'
};

/**
 * Every value of `ISSUANCE`.
 */
const KINDS = Object.keys(ISSUANCE).map(function (key) {
  return ISSUANCE[key];
});

// THE PROTOCOL OF AN ISSUANCE, where the caller did not name one (#304): the
// issuance request carries it as an environment attribute, and every kind but
// a session belongs to one family. A session is protocol-independent — the
// authenticated identity is `authn/`'s — so it carries none unless named.
const PROTOCOL_OF_KIND = {
  'issue-access-token': 'OAuth 2.0',
  'issue-id-token': 'OpenID Connect',
  'issue-refresh-token': 'OAuth 2.0',
  'issue-authorization-code': 'OAuth 2.0',
  'issue-saml-assertion': 'SAML',
  'issue-wsfed-token': 'WS-Federation',
  'issue-wstrust-token': 'WS-Trust',
  'issue-kerberos-ticket': 'Kerberos',
  'issue-certificate': 'Certificate enrollment'
};

// THE PROTOCOL FAMILIES AN ISSUANCE SATISFIES (2026-10-01), as the ids of
// `applications.PROTOCOLS`, where the caller named none (`protocolFamilies`).
// An application declared for any one of them may be issued it. An access
// token, a refresh token and a code are OAuth 2.0's, and so OpenID Connect's,
// OpenID4VCI's and mutual TLS's, all of which are spoken over the same token
// endpoint; an ID Token is OpenID Connect's alone; a SAML assertion is either
// version's unless the caller says which. A session has no family.
const FAMILIES_OF_KIND = {
  'issue-access-token': ['oauth2', 'oidc', 'oid4vci', 'mtls'],
  'issue-refresh-token': ['oauth2', 'oidc', 'oid4vci', 'mtls'],
  'issue-authorization-code': ['oauth2', 'oidc', 'oid4vci', 'mtls'],
  'issue-id-token': ['oidc'],
  'issue-saml-assertion': ['saml2', 'saml11'],
  'issue-wsfed-token': ['wsfed'],
  'issue-wstrust-token': ['wstrust'],
  'issue-kerberos-ticket': ['krb5'],
  'issue-certificate': ['acme', 'est', 'scep']
};

let decider = null;

// Conditional access (#1396). A second decider, not a second copy of the
// role question: the shortcuts below waive roles and still ask this one.
// Empty means the feature's module is not loaded, and the answer is the
// role answer unchanged. Filled from `conditional-access/ca_service`,
// which requires this file only inside its wire step.
let caDecider = null;

/**
 * Installs the function that decides issuance: the embedded PEP,
 * `xacml/xacml_role_pep.ts`.
 *
 * @param fn - the decider; anything but a function empties the slot, and
 * issuance is then ungated
 */
function setDecider(fn) {
  log.debug('Entering setDecider().');
  decider = typeof fn === 'function' ? fn : null;
  log.debug('Leaving setDecider(). Issuance is now ' +
            (decider ? 'decided by the embedded PEP.' : 'ungated.'));
}

// What is installed, for a test that stubs it — `xacml_store.js` argues why
// this is not pedantry, and it is the same one-process, one-reference
// situation here.
/**
 * Returns the decider now installed, for a test that stubs it.
 *
 * @returns the decider, or null
 */
function deciderInstalled() {
  log.debug("Entering deciderInstalled().");
  log.debug("Leaving deciderInstalled().");
  return decider;
}

/**
 * Installs conditional access. Anything but a function empties the slot,
 * and issuance is then decided only by the role PEP.
 *
 * @param fn - `(asked, result) => finding | null`
 */
function setConditionalAccess(fn) {
  log.debug('Entering setConditionalAccess().');
  caDecider = typeof fn === 'function' ? fn : null;
  log.debug('Leaving setConditionalAccess().');
}

/**
 * Returns the conditional-access decider now installed.
 *
 * @returns the decider, or null
 */
function caDeciderInstalled() {
  log.debug('Entering caDeciderInstalled().');
  log.debug('Leaving caDeciderInstalled().');
  return caDecider;
}

// ---------------------------------------------------------------------------
// THE QUESTION.
//
// `request` is:
//   { application   the handle of the application something is being issued
//                   FOR — a client_id, a SAML entityID's slug, a wtrealm.
//                   ABSENT MEANS THERE IS NOTHING TO DECIDE ABOUT: this
//                   service issues nothing to nobody, so a call with no
//                   application is a caller that does not know who it is
//                   serving, and the honest answer is to allow rather than to
//                   invent a subject.
//     kind          one of ISSUANCE above.
//     subject       { kind, name, authenticated, groups } — the party being
//                   authenticated, which is a PERSON in a browser flow and the
//                   CLIENT ITSELF in a client_credentials grant. That is the
//                   whole of the "user or application" the requirement is
//                   about.
//     claims        the claims of a token the caller presented, if any, so
//                   that a roles claim in it can be read back.
//     presentsClientId  (#3426) true where `application` is a client_id the
//                   request presents: the entry that answers for it is the
//                   one every fact below is read from. Absent or false, it is
//                   the entry of that identifier — an entityID, a realm, an
//                   AppliesTo, a service principal, a registry identifier.
//     realm         for the log line only; the decision runs in the ambient
//                   realm like everything else.
//     risk          (#62 P3) the RISK of the authentication this issuance
//                   rests on, as `risk/risk_engine.ts`'s `factsOf()` states
//                   it — or null for "none". A caller that names none has
//                   it found (`riskFactsOf()` below).
//     session       (#62 P3) the session the issuance rests on, where the
//                   caller holds it: its `risk` and its `amr`/`acr` are the
//                   facts, so every token on a session is decided on the
//                   risk its sign-in established.
//     device        (#164 phase 6) the REGISTERED DEVICE this issuance came
//                   from — `common/device_recognition.ts`'s fact, or null
//                   for "none". A caller that names none has the session's
//                   found (`deviceFactsOf()` below), brought up to date
//                   against the register.
//     deviceDeferred  (#164 phase 6) true where a caller asks BEFORE the
//                   credential that could name the device has been
//                   presented — the sign-in screen, ahead of its WebAuthn
//                   ceremony — so the device question is left to the
//                   session's start. }
//
// The answer is `{ allowed, decision, why, roles, required, policy }` — the
// XACML decision and the reason, kept apart on purpose: `allowed` is what an
// issuance site branches on and everything else is what it puts in a log, an
// error description or an audit record.
//
// IT NEVER THROWS AND NEVER RETURNS A PROMISE. A dozen issuance sites in
// eight modules call it, several of them inside code paths this service has
// always run synchronously, and an authorization check that could make a
// token endpoint asynchronous would be a change to eight protocol
// implementations rather than to one file.
// ---------------------------------------------------------------------------
/**
 * Asks whether something may be issued: a session, a token, an assertion, a
 * ticket.
 *
 * Refuses first for a realm being removed (STS-CORE-0121) and a disabled
 * account (STS-AUTHN-0201). With no decider installed every other call is
 * allowed; otherwise the embedded PEP decides on roles, risk and the registered
 * device. Never throws and never returns a promise; a decider that throws is
 * logged (STS-XACML-0052) and the issuance allowed.
 *
 * @param request - the question: `application`, `kind` (one of `ISSUANCE`),
 * `subject`, `claims`, `realm`, and optionally `presentsClientId`, `risk`,
 * `session`, `device` and `deviceDeferred`
 * @returns `{ allowed, decision, why, roles, required, policy }`, where
 * `allowed` is what the caller branches on. A device-bound hold (#740)
 * also carries `deferred: true` and is not an error code.
 */
function check(request) {
  log.debug('Entering check(). kind=' + (request || {}).kind);
  const entryFaults = [];
  const asked = answeringEntryOf(request || {}, entryFaults);
  // ---------------------------------------------------------------------
  // A DISABLED ACCOUNT IS ISSUED NOTHING (2026-09-17, #36 follow-up), and it
  // is asked FIRST — before the three early "allowed" answers below, none of
  // which is about the person: no decider loaded, enforcement off, no
  // application named. A disable is not a role decision, so it holds whatever
  // `roles.enforceIssuance` says, and it is here because this function is the
  // one every issuance site calls — a token of any grant, an ID Token, a
  // SAML or WS-Federation assertion, a WS-Trust token, a Kerberos ticket, a
  // session. `common/account_state.ts` is the reader, required LAZILY: this
  // file is a leaf loaded by modules that load before it, and the question is
  // only ever asked of a running service.
  // ---------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // A REALM BEING REMOVED ISSUES NOTHING NEW (#262, 2026-09-26), asked before
  // everything, the disabled account included: it is about the realm and not
  // the person, and it holds in both modes and whatever any policy says.
  // `realms.retire()` marks the realm before it ends the sessions and
  // announces the removal, so a session or a token started in the bounded
  // wait that follows would outlive the announcement and be dropped by the
  // purge unannounced. `STS-CORE-0121`, carried on the answer (`retiring`)
  // and logged here, so every issuance site records it whatever code it
  // puts on its own response.
  // -------------------------------------------------------------------------
  // A FACT THAT COULD NOT BE READ IS NOT A FACT THAT IS ABSENT: each reader
  // below names itself here when it threw, and product refuses.
  const faults = [];
  const retiring = retiringRealm(faults);
  if (retiring) {
    log.info(errorCodes.tag('STS-CORE-0121') + 'issuance_gate: ' +
             String(asked.kind || 'issuance') + ' refused. ' + retiring.why);
    log.debug('Leaving check(). The realm is being removed.');
    return errorCodes.mark({
      allowed: false, decision: 'Deny', retiring: true,
      why: retiring.why, roles: [], required: [], policy: null
    }, 'STS-CORE-0121');
  }
  entryFaults.forEach(function (one) { faults.push(one); });
  if (faults.length && !require('./mode').failsOpenOnPolicyFault()) {
    log.debug('Leaving check(). Whether the realm is being removed could ' +
              'not be read.');
    return unreadFact(asked, faults);
  }
  const subject = asked.subject || {};
  if (subject.kind === 'user' && subject.name &&
      disabledSubject(String(subject.name))) {
    log.info('issuance_gate: ' + subject.name + ' is disabled; ' +
             String(asked.kind || 'issuance') + ' is refused.');
    log.debug('Leaving check(). The account is disabled.');
    return errorCodes.mark({
      allowed: false, decision: 'Deny', disabled: true,
      // A catalog sentence (#2006); required lazily, this file being a
      // leaf.
      why: require('./sentence').say('refusals.account.disabledNoIssue',
                                     { account: String(subject.name) }),
      roles: [], required: [], policy: null
    }, 'STS-AUTHN-0201');
  }
  if (!decider) {
    const opened = applyCa(asked, allow(
      'The XACML role subsystem is not loaded in this process, ' +
      'so issuance is not gated.'));
    log.debug('Leaving check(). ' + (opened.allowed
      ? 'No decider is installed, so nothing is gated.'
      : 'REFUSED: ' + opened.why));
    return opened;
  }
  // -------------------------------------------------------------------------
  // THE TWO SHORTCUTS WAIVE THE ROLE QUESTION AND NOTHING ELSE (#62 P3,
  // 2026-09-22). `roles.enforceIssuance` off and a call that names no
  // application both used to answer "allowed" without asking — which was
  // right while the policy asked only about roles, and would be a way round
  // every RISK decision now that the same policy asks about both. So the
  // policy is still asked whenever there are risk facts, told the role
  // question is waived, and only a Deny about risk refuses.
  // -------------------------------------------------------------------------
  const risk = riskFactsOf(asked, faults);
  // THE AUTHENTICATION A SESSION STANDS ON (#64) rides along whenever the
  // policy IS asked, and does not make it asked: a sign-in that names no
  // application and carries no risk facts is not put to the policy, as it
  // never was. A rule refusing an emailed factor therefore reaches every
  // session an application is being signed in to, and every assessed one.
  const enforceRoles = config.value('roles.enforceIssuance') !== false;
  // THE REGISTERED DEVICE (#164 phase 6) rides along whenever the policy is
  // asked, and makes it asked — past both shortcuts, as risk does — only
  // where a device rule could refuse: the realm requires a compliant device,
  // or the device in hand is compromised and the realm refuses one. Every
  // other issuance is asked exactly when it was before.
  const deferred = asked.deviceDeferred === true;
  const device = deferred ? null : deviceFactsOf(asked, faults);
  const deviceRequirement = deferred ? [] : deviceRequirementOf();
  // THE ADMINISTRATIVE SURFACE (#2179): a PERSON being issued a token to the
  // console or one carrying an admin:* scope, at the token endpoint. A fact
  // the policy's `device-required-admin` rule reads beside the requirement
  // bag's `compliant-admin`; it makes the policy asked past both shortcuts
  // while the requirement is in force, armed or not, so that the allowed
  // answer below can arm it whatever `roles.enforceIssuance` says.
  const adminSurface = !deferred && adminDeviceRequirement() !== null &&
    adminDeviceRequirement().isAdminSurface(asked);
  const deviceMatters = deviceRequirement.indexOf('compliant') >= 0 ||
    (adminSurface && adminDeviceRequirement().inForce()) ||
    (!!device && device.status === 'compromised' &&
     deviceRequirement.indexOf('not-compromised') >= 0);
  // THE PROTOCOL DECLARATION (2026-10-01) rides along whenever the
  // application named is declared for something, and makes the policy asked
  // past the role shortcut in product, where its rule can refuse.
  // A KERBEROS SERVICE IS ASKED ABOUT BY ITS ENTRY'S OWN NAME (#747), read
  // once here so that every fact below and the PEP's own reads of the
  // requirement are about the same entry: kerberosEntryOf().
  const named = kerberosEntryOf(asked, faults);
  const protocol = protocolFactsOf(named, faults);
  if (faults.length && !require('./mode').failsOpenOnPolicyFault()) {
    log.debug('Leaving check(). A fact could not be read.');
    return unreadFact(asked, faults);
  }
  // `mode.js` is required LAZILY: it is a leaf, and the lazy require kept it
  // out of the parent project's Kerberos COPY closure, which reached this
  // file (an obligation until #1280; the arrangement stands).
  const mode = protocol ? require('./mode') : null;
  const protocolMatters = !!mode && !mode.issuesThroughUndeclaredProtocols();
  // THE SIGN-IN MECHANISMS (#457) ride along on a BROWSER issuance to an
  // application that lists the ones it allows, and make the policy asked
  // past both shortcuts: its `authn-mechanism` rule holds in both modes and
  // is not about roles.
  const mechanisms = mechanismFactsOf(asked);
  // AND THE SECOND FACTORS (#475), the same way and for the same reason:
  // the `mfa-mechanism` rule holds in both modes and is not about roles.
  const mfa = mfaFactsOf(asked);
  // THE DEVICE-BOUND SESSION (#743, #740). Computed in THIS file rather than
  // by requiring `authn/device_bound_sessions`, which kept that module out
  // of the parent project's Kerberos COPY closure (`kerberos/krb5_kdc.js`
  // requires this file; an obligation until #1280, and the arrangement
  // stands). `deviceBoundFactOf()` is the same reading as
  // `DeviceBoundSessions.factFrom` and has to stay that way. The
  // requirement makes the policy asked only while the feature is on, an
  // application is named, and the fact is still open. `none` and `bound`
  // do not, and the feature off does not, so a session that was never
  // offered registration is decided exactly as before. There is no timer.
  const deviceBoundSession = deviceBoundFactOf(asked);
  const deviceBoundOn = config.value('authn.deviceBoundSessions') === true;
  const deviceBoundMatters = deviceBoundOn && !!asked.application &&
    (deviceBoundSession === 'pending' || deviceBoundSession === 'skipped' ||
     deviceBoundSession === 'timedout');
  // WHETHER THE AUTHENTICATION WAS PHISHING-RESISTANT (#723), OpenID Connect
  // EAP ACR Values 1.0's `phr` / `phrh`, or `none`: rides along on the same
  // four browser kinds whenever the policy is asked, and does not make it
  // asked — the rules that read it are an operator's choice.
  const phishing = phishingFactsOf(asked);
  // THE HARDWARE TOKEN THE CREDENTIAL IS ON (#1955 P1), on the same browser
  // issuances, the same way: it rides along and does not make the policy
  // asked.
  const hardwareToken = hardwareTokenFactsOf(asked);
  if (!enforceRoles && !risk && !deviceMatters && !protocolMatters &&
      !mechanisms && !mfa && !deviceBoundMatters) {
    const waived = applyCa(asked, allow(
      'roles.enforceIssuance is off, so the decision was not asked for.'),
      { risk: risk, device: deferred ? undefined : device });
    log.debug('Leaving check(). ' + (waived.allowed
      ? 'Enforcement is switched off.'
      : 'REFUSED: ' + waived.why));
    return waived;
  }
  if (!asked.application && !risk && !deviceMatters &&
      !deviceBoundMatters) {
    const unnamed = applyCa(asked, allow(
      'Nothing named an application, so there is no requirement to check.'),
      { risk: risk, device: deferred ? undefined : device });
    log.debug('Leaving check(). ' + (unnamed.allowed
      ? 'No application to decide about.'
      : 'REFUSED: ' + unnamed.why));
    return unnamed;
  }
  const question = Object.assign({}, named, {
    protocol: asked.protocol || PROTOCOL_OF_KIND[String(asked.kind)] || '',
    risk: risk,
    device: device,
    deviceRequirement: deviceRequirement,
    deviceAdminSurface: adminSurface,
    protocolFamilies: protocol ? protocol.families : [],
    declaredProtocols: protocol ? protocol.declared : [],
    mode: mode ? mode.current() : '',
    authnMechanisms: mechanisms ? mechanisms.satisfied : null,
    allowedAuthnMechanisms: mechanisms ? mechanisms.allowed : null,
    mfaMechanisms: mfa ? mfa.satisfied : null,
    allowedMfaMechanisms: mfa ? mfa.allowed : null,
    authority: authorityFactsOf(asked),
    phishingResistance: phishing,
    hardwareToken: hardwareToken,
    // #740. The fact token. The PEP holds `pending` and refuses `skipped`
    // and `timedout` when the application's profile requires a binding.
    deviceBoundSession: deviceBoundSession,
    rolesWaived: asked.rolesWaived === true || !enforceRoles ||
                 !asked.application
  });
  let answer;
  try {
    answer = decider(question);
  } catch (error) {
    // A THROW here is a defect in the PEP or the engine — not a Deny, not an
    // Indeterminate, both of which the PEP returns as ordinary answers. In
    // DEVELOPMENT it is allowed: a mock whose every protocol family stopped
    // issuing because a policy module threw would be unusable and, worse,
    // unfixable, the console that would let somebody correct the policy being
    // reached through a session this service would then refuse to mint. In
    // PRODUCT `noDecision()` refuses it (STS-XACML-0183, ASVS 5.0.0 16.5.3:
    // fail closed), as every other policy fault in this file is refused;
    // `tests/asvs_product_limits.js` section 17 holds both.
    log.error(errorCodes.tag('STS-XACML-0052') +
              'issuance_gate: the decider threw, which is a defect in the ' +
              'embedded PEP rather than a decision, and the issuance was ' +
              (require('./mode').failsOpenOnPolicyFault()
                ? 'ALLOWED (development)' : 'REFUSED (product)') + ': ' +
              error.message);
    const fault = applyCa(asked, noDecision(allow(
      'The embedded PEP threw, which is a defect rather than a decision: ' +
      error.message)), { risk: risk, device: deferred ? undefined : device });
    log.debug('Leaving check(). ' + (fault.allowed ? 'Allowed.' :
              'REFUSED: ' + fault.why));
    return fault;
  }
  const result = applyCa(asked, answer || noDecision(allow(
    'The embedded PEP answered nothing.')),
    { risk: risk, device: deferred ? undefined : device });
  // ARMED ON FIRST PROOF (#2179): an administrative credential ALLOWED from
  // a compliant device of a console administrator's own arms the realm's
  // requirement, which until then is in force and not in the bag. The
  // module decides whether every condition holds; a preview never arms.
  // Conditional access has already narrowed `allowed`, so a denial here
  // does not arm the requirement.
  if (result.allowed && adminSurface && !dryRunRequested(asked)) {
    adminDeviceRequirement().noteAllowed(asked, device);
  }
  log.debug('Leaving check(). ' + (result.allowed ? 'Allowed.' : 'REFUSED: ' +
            result.why));
  return result;
}

// A preview asks the policy what WOULD be decided (`asked.preview`, the
// /admin/roles preview) and must change nothing.
function dryRunRequested(asked) {
  log.debug("Entering dryRunRequested().");
  log.debug("Leaving dryRunRequested().");
  return !!(asked && asked.preview);
}

// Conditional access (#1396) sees every answer that is still an issuance:
// the three role shortcuts, a development-mode PEP throw, and the PEP's
// own answer. A retiring realm and a disabled account returned above and
// are not asked. A preview (`dryRunRequested`) is left exactly as it was.
// The decider returns null when the feature is off or nothing matched, and
// this then returns the same object with nothing attached. It only ever
// narrows an allow. It never throws: a throw here is the same fault the
// role PEP's throw is, observed in development and refused in product.
//
// IT IS HANDED WHAT THIS GATE ALREADY KNOWS (#1396 review): the risk facts
// and the registered device computed for the role PEP, as `known`, so the
// two decisions are about the same facts and conditional access builds the
// rest from the directory and the request (`conditional-access/ca_facts.ts`)
// rather than from the caller's question. A path that returned before they
// were computed has them computed here. A deferred device is `undefined`:
// not known, which a device condition reads as missing.
//
// THE FINDING IS ATTACHED MARKED `enforced` ONLY WHEN CONDITIONAL ACCESS
// ITSELF REFUSED. A permit with caps, or a report-only match, is attached
// with `enforced: false`, so a door that asks "did conditional access
// refuse this?" is not told yes about a refusal the role PEP made. Its
// `restrictions` — a permit's lifetime and scope caps — ride on it for the
// door that issues.
function applyCa(asked, result, known) {
  log.debug('Entering applyCa().');
  if (!caDecider || dryRunRequested(asked) || !result) {
    log.debug('Leaving applyCa(). Not asked.');
    return result;
  }
  // OFF IS CHECKED BEFORE ANY FACT IS GATHERED (#1396 re-review): the
  // risk and device facts below cost a risk-engine read and a device
  // lookup, and a realm with conditional access off must pay neither. The
  // decider says whether it would decide (`enabled`, set by its `wire()`);
  // one installed without it is asked as before.
  try {
    if (typeof caDecider.enabled === 'function' &&
        caDecider.enabled() !== true) {
      log.debug('Leaving applyCa(). Conditional access is off.');
      return result;
    }
  } catch (e) {
    // The switch could not be read: ask the decider, whose own fault
    // handling is the rule below.
    log.debug('Caught in applyCa(): ' + ((e && e.message) || e));
  }
  let ca = null;
  try {
    let facts = known;
    if (!facts) {
      const deferred = asked.deviceDeferred === true;
      facts = { risk: riskFactsOf(asked),
                device: deferred ? undefined : deviceFactsOf(asked) };
    }
    ca = caDecider(asked, result, facts);
  } catch (e) {
    log.debug('Caught in applyCa(): ' + ((e && e.message) || e));
    const open = require('./mode').failsOpenOnPolicyFault() === true;
    log.error(errorCodes.tag('STS-CA-0002') +
      'issuance_gate: conditional access threw, and the issuance was ' +
      (open ? 'left as the role decision had it' : 'refused') + ': ' +
      ((e && e.message) || e));
    if (open) {
      log.debug('Leaving applyCa(). Observed.');
      return result;
    }
    const sentence = require('./sentence').say('refusals.authn.failed');
    result.allowed = false;
    result.decision = 'Deny';
    result.why = sentence;
    result.conditionalAccess = {
      applied: true, allowed: false, enforced: true, action: 'deny',
      code: 'STS-CA-0002', why: sentence,
      explanation: 'Conditional access could not be evaluated.'
    };
    errorCodes.mark(result, 'STS-CA-0002');
    log.debug('Leaving applyCa(). Refused.');
    return result;
  }
  if (ca && ca.applied) {
    const refused = ca.enforced === true && ca.allowed === false;
    result.conditionalAccess = Object.assign({}, ca, { enforced: refused });
    if (refused) {
      result.allowed = false;
      result.decision = 'Deny';
      result.why = ca.why ||
        require('./sentence').say('refusals.authn.failed');
      if (ca.code) {
        errorCodes.mark(result, ca.code);
      }
    }
  }
  log.debug('Leaving applyCa().');
  return result;
}

// `common/admin_device_requirement.ts` (#2179), required LAZILY for
// `riskFactsOf()`'s reason: this file is a leaf, and the module reaches the
// realms and the settings. Null in a process that cannot load it, which
// leaves the administrative rule out of every bag.
function adminDeviceRequirement() {
  log.debug("Entering adminDeviceRequirement().");
  let held = null;
  try {
    held = require('./admin_device_requirement');
  } catch (e) {
    log.debug("Caught in adminDeviceRequirement(): " +
              ((e && e.message) || e));
    held = null;
  }
  log.debug("Leaving adminDeviceRequirement().");
  return held;
}

// The device-bound fact of the session an issuance rests on (#743, #740):
// `bound`, `skipped`, `pending`, `timedout` or `none`. The same reading as
// `DeviceBoundSessions.factFrom`. It lives here so this file does not
// require that module (which kept the Kerberos COPY closure small until
// #1280; the arrangement stands). `timedout` is this read
// when a pending offer is older than `authn.deviceBoundIssuanceWaitS`.
// Nothing stores that word and no timer flips it. Strictly past the window;
// at the boundary the fact is still `pending`.
/**
 * Reads the device-bound fact off an issuance question's session.
 *
 * @param asked - the question, whose `session.dbsc` is the binding
 * @returns `bound`, `skipped`, `pending`, `timedout` or `none`
 */
function deviceBoundFactOf(asked) {
  log.debug('Entering deviceBoundFactOf().');
  const session = asked && asked.session;
  const d = session && session.dbsc;
  let fact = 'none';
  if (!d) {
    fact = 'none';
  } else if (d.jkt && d.id) {
    fact = 'bound';
  } else if (Array.isArray(d.skippedReasons) && d.skippedReasons.length) {
    fact = 'skipped';
  } else if (d.offeredAt) {
    const wait = Number(config.value('authn.deviceBoundIssuanceWaitS'));
    const seconds = Number.isFinite(wait) ? wait : 60;
    fact = Date.now() - Number(d.offeredAt) > seconds * 1000
      ? 'timedout' : 'pending';
  }
  log.debug('Leaving deviceBoundFactOf(). ' + fact);
  return fact;
}

// ---------------------------------------------------------------------------
// THE SIGN-IN MECHANISM FACTS OF A BROWSER ISSUANCE (#457): the mechanisms
// the named application allows (the first-factor list of the authentication
// policy it names, `appAuthnPolicy`, since #1148; its own `appAuthnMechanism`
// until then — or, since #1237, the policy one of the PERSON'S GROUPS names
// where its precedence is lower) and those the person's authentication
// satisfies, or null when there is nothing to compare — no application, a
// policy that allows every mechanism, or an issuance that is not a browser
// sign-in (rcbj: browser-based authentication only). A sign-in naming no
// application is not asked here, as before: the issuance it is for — an
// authorization code, an assertion — names one, and is asked then.
//
// A BROWSER ISSUANCE is one of four: a session started at a sign-in door,
// which names the event it is about to record (`authenticationEvent`); and
// an authorization response, a SAML assertion or a WS-Federation token
// issued on a browser session (`session`). The token endpoint, WS-Trust,
// Kerberos and an enrolled certificate are not asked: no browser is there to
// re-prompt, and neither is a caller that says `browser: false` (SAML 2.0's
// attribute query, which finds a session by NameID over a back channel).
// Required LAZILY, for `disabledSubject()`'s reason. Never
// throws: a registry that cannot be read allows every mechanism, as it
// declares no protocol in protocolFactsOf().
// ---------------------------------------------------------------------------
const BROWSER_KINDS = [ISSUANCE.SESSION, ISSUANCE.AUTHORIZATION_CODE,
                       ISSUANCE.SAML_ASSERTION, ISSUANCE.WSFED_TOKEN];

// ---------------------------------------------------------------------------
// WHO VOUCHED FOR THE AUTHENTICATION, WHEN A FEDERATION PARTNER DID (#565):
// the relationship's category — consumer or enterprise — its provider, and
// whether the address it sent counts as verified, from the event being
// recorded or the session's latest one. Null for any other authentication,
// so a rule about them is inapplicable to a password sign-in.
// ---------------------------------------------------------------------------
/**
 * The federation facts of the authentication an issuance rests on (#565).
 *
 * @param asked - the issuance request
 * @returns `{ category, provider, emailVerified }`, or null
 */
function authorityFactsOf(asked) {
  log.debug('Entering authorityFactsOf().');
  const events = asked.session && Array.isArray(asked.session.events)
    ? asked.session.events : [];
  const event = asked.authenticationEvent || events[events.length - 1] ||
                null;
  const authority = event && event.authority;
  if (!authority || authority.kind !== 'federation') {
    log.debug('Leaving authorityFactsOf(). Not federated.');
    return null;
  }
  log.debug('Leaving authorityFactsOf(). ' + authority.category);
  return { category: String(authority.category || 'enterprise'),
           provider: String(authority.provider || ''),
           emailVerified: String(authority.emailVerified || 'true') };
}

// THE PERSON THE ISSUANCE IS FOR (#1237), where the request names one: the
// policy one of their groups names competes with the application's, so the
// two facts below are read with them. '' for a client or a workload.
function personOf(asked) {
  log.debug('Entering personOf().');
  const subject = asked.subject || {};
  const out = subject.kind === 'user' && subject.name
    ? String(subject.name) : '';
  log.debug('Leaving personOf().');
  return out;
}

/**
 * The sign-in mechanism facts of a browser issuance (#457).
 *
 * @param asked - the issuance request
 * @returns `{ allowed, satisfied }`, or null when there is nothing to compare
 */
function mechanismFactsOf(asked) {
  log.debug('Entering mechanismFactsOf().');
  const name = String(asked.applicationEntry || asked.application || '')
    .trim();
  const person = personOf(asked);
  const event = asked.authenticationEvent || null;
  const session = asked.session || null;
  if (!name || asked.browser === false ||
      BROWSER_KINDS.indexOf(String(asked.kind)) < 0 ||
      (!event && !session) ||
      (String(asked.kind) === ISSUANCE.SESSION && !event)) {
    log.debug('Leaving mechanismFactsOf(). Not a browser sign-in.');
    return null;
  }
  let allowed = [];
  const mechanisms = require('./authn_mechanisms');
  try {
    const entry = require('./applications').get(name);
    allowed = mechanisms.allowedOf(entry ? entry.fields : null, person);
  } catch (e) {
    log.debug('Caught in mechanismFactsOf(): ' + ((e && e.message) || e));
    log.error(errorCodes.tag('STS-XACML-0169') + 'issuance_gate: the ' +
              'application registry could not be read for "' + name +
              '"\'s sign-in mechanisms, so none was required: ' +
              ((e && e.message) || e));
    // A mechanism nothing holds, in product, so that a sign-in that cannot be
    // judged is refused rather than waved through (#1494).
    allowed = require('./mode').failsOpenOnPolicyFault() ? [] : ['unreadable'];
  }
  if (!allowed.length) {
    log.debug('Leaving mechanismFactsOf(). Every mechanism is allowed.');
    return null;
  }
  const satisfied = event ? mechanisms.ofEvent(event)
                          : mechanisms.satisfiedBy(session);
  log.debug('Leaving mechanismFactsOf(). Allowed ' + allowed.join(', ') +
            '; satisfied ' + (satisfied.join(', ') || 'none') + '.');
  return { allowed: allowed, satisfied: satisfied };
}

// ---------------------------------------------------------------------------
// THE SECOND-FACTOR FACTS OF A BROWSER ISSUANCE (#475): the second factors
// the named application allows (the second-factor list of the
// authentication policy it names, `appAuthnPolicy`, since #1148; its own
// `appMfaMechanism` until then — or, since #1237, the policy one of the
// PERSON'S GROUPS names where its precedence is lower) and those the
// person's authentication gave, or null when there is nothing to compare —
// for mechanismFactsOf()'s reasons, on the same four browser kinds, and also
// when the authentication gave no second factor at all: the list says which
// second factors, never whether one is needed (rcbj), so a session on one
// factor is not this rule's to deny. Never throws: a registry that cannot be
// read allows whatever the realm allows.
// ---------------------------------------------------------------------------
/**
 * The second-factor facts of a browser issuance (#475).
 *
 * @param asked - the issuance request
 * @returns `{ allowed, satisfied }`, or null when there is nothing to compare
 */
function mfaFactsOf(asked) {
  log.debug('Entering mfaFactsOf().');
  const name = String(asked.applicationEntry || asked.application || '')
    .trim();
  const person = personOf(asked);
  const event = asked.authenticationEvent || null;
  const session = asked.session || null;
  if (!name || asked.browser === false ||
      BROWSER_KINDS.indexOf(String(asked.kind)) < 0 ||
      (!event && !session) ||
      (String(asked.kind) === ISSUANCE.SESSION && !event)) {
    log.debug('Leaving mfaFactsOf(). Not a browser sign-in.');
    return null;
  }
  const factors = require('./mfa_mechanisms');
  const satisfied = event ? factors.ofEvent(event)
                          : factors.satisfiedBy(session);
  if (!satisfied.length) {
    log.debug('Leaving mfaFactsOf(). No second factor was given.');
    return null;
  }
  let allowed = [];
  try {
    const entry = require('./applications').get(name);
    allowed = factors.allowedOf(entry ? entry.fields : null, person);
  } catch (e) {
    log.debug('Caught in mfaFactsOf(): ' + ((e && e.message) || e));
    log.error(errorCodes.tag('STS-XACML-0172') + 'issuance_gate: the ' +
              'application registry could not be read for "' + name +
              '"\'s second factors, so none was required: ' +
              ((e && e.message) || e));
    allowed = require('./mode').failsOpenOnPolicyFault() ? [] : ['unreadable'];
  }
  if (!allowed.length) {
    log.debug('Leaving mfaFactsOf(). The realm\'s second factors apply.');
    return null;
  }
  log.debug('Leaving mfaFactsOf(). Allowed ' + allowed.join(', ') +
            '; gave ' + satisfied.join(', ') + '.');
  return { allowed: allowed, satisfied: satisfied };
}

// ---------------------------------------------------------------------------
// THE PHISHING-RESISTANCE FACT OF A BROWSER ISSUANCE (#723): what OpenID
// Connect EAP ACR Values 1.0's two classes the authentication earned —
// `phr`, `phrh` — or `none`, read off the event a session is about to record
// or the session's latest, by `common/phishing_resistance.ts`, which argues
// the evidence. Null where there is no browser authentication to describe,
// for mechanismFactsOf()'s reasons. The leaf is required LAZILY, and only
// here, for `disabledSubject()`'s reason: no Kerberos issuance reaches this
// line. Never throws.
// ---------------------------------------------------------------------------
/**
 * The phishing-resistance fact of a browser issuance (#723).
 *
 * @param asked - the issuance request
 * @returns `phr`/`phrh` earned, or [`none`]; null when not a browser one
 */
function phishingFactsOf(asked) {
  log.debug('Entering phishingFactsOf().');
  const event = asked.authenticationEvent || null;
  const session = asked.session || null;
  if (asked.browser === false ||
      BROWSER_KINDS.indexOf(String(asked.kind)) < 0 ||
      (!event && !session) ||
      (String(asked.kind) === ISSUANCE.SESSION && !event)) {
    log.debug('Leaving phishingFactsOf(). Not a browser sign-in.');
    return null;
  }
  let out = null;
  try {
    const classes = require('./phishing_resistance');
    out = classes.factOf(event ? classes.ofEvent(event)
                               : classes.ofSession(session));
  } catch (e) {
    // A defect in a leaf: no fact, rather than a refused issuance. A rule
    // that requires the fact then finds an empty bag and does not hold.
    log.debug('Caught in phishingFactsOf(): ' + ((e && e.message) || e));
    out = null;
  }
  log.debug('Leaving phishingFactsOf(). ' + (out ? out.join(' ') : 'none'));
  return out;
}

// ---------------------------------------------------------------------------
// THE HARDWARE TOKEN FACTS OF A BROWSER ISSUANCE (#1955 P1, design X4): the
// token the authentication's credential is on, from the event's snapshot
// (`authn.ts`'s `hardwareTokenOf()`), brought up to date against the
// register: a token reported lost since reads `attested: false` and its
// status, and whether the subject is its holder is asked NOW. `{ attested:
// false }` for a browser authentication with no token; null where the gate
// described none, so the PEP sends nothing. The register is required
// LAZILY, for `disabledSubject()`'s reason. Never throws.
// ---------------------------------------------------------------------------
function hardwareTokenFactsOf(asked) {
  log.debug('Entering hardwareTokenFactsOf().');
  const session = asked.session || null;
  if (asked.browser === false ||
      BROWSER_KINDS.indexOf(String(asked.kind)) < 0 ||
      (!asked.authenticationEvent && !session) ||
      (String(asked.kind) === ISSUANCE.SESSION && !asked.authenticationEvent)) {
    log.debug('Leaving hardwareTokenFactsOf(). Not a browser sign-in.');
    return null;
  }
  let event = asked.authenticationEvent || null;
  try {
    if (!event) {
      event = require('./phishing_resistance').latestEventOf(session);
    }
  } catch (e) {
    log.debug('Caught in hardwareTokenFactsOf(): ' + ((e && e.message) || e));
    event = null;
  }
  const snap = ((event && event.context) || {}).credential || {};
  const token = snap.hardwareToken || null;
  if (!token || !token.key) {
    log.debug('Leaving hardwareTokenFactsOf(). No token.');
    return { attested: false };
  }
  let now = null;
  try {
    now = require('./hardware_tokens').byKey(String(token.key));
  } catch (e) {
    // A register that cannot be asked proves nothing now: not attested.
    log.debug('Caught in hardwareTokenFactsOf(): ' + ((e && e.message) || e));
    now = null;
  }
  const person = personOf(asked);
  const out = {
    attested: !!now && now.status === 'active',
    key: String(token.key), vendor: String(token.vendor || ''),
    model: String(token.model || ''), source: String(token.source || ''),
    smartCard: token.smartCard === true,
    holderMatches: !!now && !!person && String(now.holder || '') === person,
    status: now ? String(now.status || 'active') : 'unknown'
  };
  // WHAT THE ATTESTATION SAID OF THE KEY (#1955 P2, X4), from the sign-in's
  // snapshot, and ONLY for a token still attested: a lost token's policies
  // prove nothing about the key now. Absent where the evidence said none,
  // so a rule about them is inapplicable rather than matching ''.
  if (out.attested) {
    ['pinPolicy', 'touchPolicy', 'firmware', 'formFactor']
      .forEach(function (name) {
        if (token[name]) {
          out[name] = String(token[name]);
        }
      });
    if (token.fips === true) {
      out.fips = true;
    }
  }
  log.debug('Leaving hardwareTokenFactsOf(). ' + out.key + ' ' +
            (out.attested ? 'attested' : 'not attested'));
  return out;
}

// ---------------------------------------------------------------------------
// THE PROTOCOL FACTS OF AN ISSUANCE (2026-10-01): the families it satisfies
// and the families the named application is declared for, or null when there
// is nothing to compare — no application, no family (a session), or an
// application declared for nothing, which no rule refuses. Required LAZILY,
// for `disabledSubject()`'s reason: this file is a leaf. A Kerberos service
// arrives already named by its entry (kerberosEntryOf(), #747). Never
// throws: a registry that cannot be read declares nothing.
// ---------------------------------------------------------------------------
function protocolFactsOf(asked, faults) {
  log.debug('Entering protocolFactsOf().');
  const families = (Array.isArray(asked.protocolFamilies)
    ? asked.protocolFamilies : FAMILIES_OF_KIND[String(asked.kind)] || [])
    .map(function (one) { return String(one).trim().toLowerCase(); })
    .filter(function (one) { return !!one; });
  if (!asked.application || !families.length) {
    log.debug('Leaving protocolFactsOf(). Nothing to compare.');
    return null;
  }
  let declared = [];
  try {
    const applications = require('./applications');
    declared = applications.declaredFamiliesFor(
      String(asked.applicationEntry || asked.application));
  } catch (e) {
    log.debug('Caught in protocolFactsOf(): ' + ((e && e.message) || e));
    noteFault(faults, 'the protocols the application is declared for', e);
    declared = [];
  }
  if (!declared.length) {
    log.debug('Leaving protocolFactsOf(). Declared for nothing.');
    return null;
  }
  log.debug('Leaving protocolFactsOf(). ' + families.join(',') + ' against ' +
            declared.join(','));
  return { families: families, declared: declared };
}

// ---------------------------------------------------------------------------
// THE ENTRY A KERBEROS SERVICE IS ASKED ABOUT BY (#747, 2026-10-20).
//
// A service's entry has one of two names, and nothing about a request says
// which: every door that makes one — `create-service` from the console and
// the Management API, the TGS's sighting (`applications.seen()`), the
// delegation seeds — names it `SPN@REALM`, and an operator may have made one
// by the bare SPN before any of those existed. Until #747 the KDC asked by
// the bare SPN and only `protocolFactsOf()` tried the other name, so
// `requiredRolesOf()` and `requiresNarrowedRoles()` — the PEP's reads of
// `appRequiredRole` — never found the entry the doors made, and a role a
// service required was not enforced at the TGS.
//
// So the name is resolved HERE, once, and the question carries it: the bare
// SPN when an entry has that name (what was enforced before, unchanged, and
// still the one that decides when both exist, as protocolFactsOf() chose),
// then `SPN@REALM`, then (#2668) the one application listing the SPN on
// `krb5ServicePrincipalName`, and the name as asked when none does. The
// realm is the one the caller names (the KDC sends `SPN@<answering
// realm>`), or the ambient trust realm's `krb5.realm` for a bare name. The
// registry is the ambient realm's, so another trust realm's entry of the
// same name is never read. Required LAZILY, for `disabledSubject()`'s
// reason. Never throws: a registry that cannot be read leaves the name as
// asked.
// ---------------------------------------------------------------------------
/**
 * Returns the request with a Kerberos service's application named by the
 * entry that exists for it, bare SPN first, then `SPN@REALM`, then the
 * application listing it (#2668).
 *
 * @param asked - the issuance request
 * @returns the request itself, or a copy carrying the resolved `application`
 */
function kerberosEntryOf(asked, faults) {
  log.debug('Entering kerberosEntryOf().');
  const given = String(asked.application || '');
  if (asked.kind !== ISSUANCE.KERBEROS_TICKET || !given) {
    log.debug('Leaving kerberosEntryOf(). Not a Kerberos service.');
    return asked;
  }
  const at = given.lastIndexOf('@');
  const realm = String(config.value('krb5.realm') || '');
  const names = at >= 0 ? [given.slice(0, at), given]
    : (realm ? [given, given + '@' + realm] : [given]);
  let found = '';
  try {
    const applications = require('./applications');
    for (let i = 0; i < names.length && !found; i += 1) {
      if (applications.get(names[i])) {
        found = names[i];
      }
    }
    // AN APPLICATION THAT LISTS THE SPN IS THE SERVICE (#2668), when no
    // entry is named after it: its `appRequiredRole` is the one asked, by
    // the registry's one resolution (`kerberosServiceOf()`).
    if (!found && typeof applications.kerberosServiceOf === 'function') {
      const resolved = applications.kerberosServiceOf(
        at >= 0 ? given : (realm ? given + '@' + realm : given), realm);
      if (resolved.via === 'listed') {
        found = String(resolved.identifier);
      }
    }
  } catch (e) {
    log.debug('Caught in kerberosEntryOf(): ' + ((e && e.message) || e));
    // No registry in this process: the name as asked, which every reader
    // of it then treats as an unknown application (EVERYBODY). A registry
    // that is here and cannot be read is a fault, or a service that asks for
    // a role would be issued to as one nobody registered.
    noteFault(faults, 'the application a Kerberos service is', e);
    found = '';
  }
  if (!found || found === given) {
    log.debug('Leaving kerberosEntryOf(). As asked: ' + given);
    return asked;
  }
  log.debug('Leaving kerberosEntryOf(). ' + given + ' is ' + found);
  return Object.assign({}, asked, { application: found });
}

/**
 * Returns the request with the entry that answers for a client_id it presents
 * (#3426), as `applicationEntry`; the request itself where it presents none,
 * or where the name is that entry's identifier.
 *
 * `application` stays the name presented, which the policy, the audit log and
 * the sentences say. A registry that cannot be read is a fault.
 *
 * @param asked - the issuance request
 * @param faults - where a read that failed names itself
 * @returns the request, or a copy carrying `applicationEntry`
 */
function answeringEntryOf(asked, faults) {
  log.debug('Entering answeringEntryOf().');
  const given = String(asked.application || '');
  if (asked.presentsClientId !== true || !given) {
    log.debug('Leaving answeringEntryOf(). No client_id.');
    return asked;
  }
  let found = given;
  try {
    found = String(require('./applications').clientIdentifierOf(given));
  } catch (e) {
    log.debug('Caught in answeringEntryOf(): ' + ((e && e.message) || e));
    noteFault(faults, 'the application a client_id names', e);
  }
  log.debug('Leaving answeringEntryOf(). ' + found);
  return found === given ? asked
    : Object.assign({}, asked, { applicationEntry: found });
}

// Whether a subject name is a disabled account. Never throws: a reader that
// cannot be loaded disables nobody, which is what a process without the
// directory has always meant.
// ---------------------------------------------------------------------------
// THE RISK FACTS OF AN ISSUANCE (#62 P3). The caller's own, where it named
// them — `startSession()` does, from the assessment it was handed, and an
// explicit null means none. Otherwise `risk/risk_engine.ts` finds them: the
// session's, where the caller passed it, or the person's standing held in
// this process. Required LAZILY: the risk modules are built by the
// composition root (18j) long after this leaf, and a process without them —
// a test that loads the gate alone — has no facts, which decides on roles
// alone. Synchronous, as `check()` must be.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// WHO MAY ACT FOR WHOM (#186): the two exchange questions an RFC 8693 token
// exchange, a WS-Trust OnBehalfOf / ActAs and a Kerberos S4U request ask —
// `choose-exchange-semantics` and `exchange-token` — with the facts
// `common/delegation_policy.ts` gathers. It replaced #108's deny-only
// `delegate` question: the attribute rule that question sat on top of is now
// the policy's own rules, and the attributes are only its facts.
//
// `request`: `{ facts, mode, protocol, realm, settings }`, as
// `xacml/xacml_exchange_verdicts.js` takes it. The answer is that library's:
// `{ verdict, refusal, enforced, semantics, chosen, audience, decidedBy }`.
//
// **WITH NO DECIDER THE BUILT-IN POLICY STILL DECIDES**, the transfer
// question's arrangement: a process with no XACML family asks the built-in
// document through the library, and a decider that THROWS is a defect and the
// built-in document is asked the same way (STS-XACML-0086). A process that
// cannot load the engine at all REFUSES (STS-XACML-0085): acting for somebody
// is never the answer to a defect.
//
// NOT MEMBERS OF `ISSUANCE`: acting for somebody issues nothing of its own —
// the token the act produces is still issued through the ordinary site.
// ---------------------------------------------------------------------------
/**
 * The action-ids of the two exchange questions (#186). Not members of
 * `ISSUANCE`.
 */
const EXCHANGE = {
  CHOOSE: 'choose-exchange-semantics',
  EXCHANGE: 'exchange-token'
};

function builtInExchangeVerdict(asked, why) {
  log.debug('Entering builtInExchangeVerdict().');
  let out;
  try {
    const verdicts = require('../xacml/xacml_exchange_verdicts');
    out = verdicts.decide(asked, null, {});
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0085') + 'issuance_gate: the ' +
              'built-in issuance policy could not be evaluated for an ' +
              'exchange; it is refused. ' +
              ((error && error.message) || error));
    out = { verdict: 'refuse', refusal: 'policy', enforced: true,
            semantics: '', chosen: '', audience: '', decidedBy: 'none' };
  }
  log.debug('Leaving builtInExchangeVerdict(). ' + out.verdict);
  return Object.assign({ why: why }, out);
}

/**
 * Puts the two exchange questions (#186) to the issuance policy, with the
 * facts `common/delegation_policy.ts` gathered.
 *
 * Never throws and never returns a promise. With no decider, or a decider
 * that throws or answers no verdict, the built-in policy decides.
 *
 * @param request - `{ facts, mode, protocol, realm, settings }`
 * @returns `{ verdict, refusal, enforced, semantics, chosen, audience,
 *   decidedBy, why }`
 */
function checkExchange(request) {
  log.debug('Entering checkExchange().');
  const asked = Object.assign({}, request || {});
  if (!decider) {
    log.debug('Leaving checkExchange(). No decider: the built-in policy.');
    return builtInExchangeVerdict(asked, 'No XACML family is loaded in this ' +
                                  'process; the built-in policy decided.');
  }
  let answer;
  try {
    answer = decider({
      kind: EXCHANGE.EXCHANGE,
      application: '',
      subject: { kind: 'user', name: '', authenticated: true },
      claims: null,
      risk: null,
      rolesWaived: true,
      exchangeQuestion: asked
    });
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0086') +
              'issuance_gate: the decider threw on an exchange question; the ' +
              'built-in policy decides instead. This is a defect in the ' +
              'embedded PEP rather than a decision. ' + error.message);
    log.debug('Leaving checkExchange(). The decider threw.');
    return builtInExchangeVerdict(asked, 'The embedded PEP threw: ' +
                                  error.message);
  }
  const exchange = answer && answer.exchange;
  if (!exchange || !exchange.verdict) {
    log.debug('Leaving checkExchange(). The PEP answered no verdict.');
    return builtInExchangeVerdict(asked, 'The embedded PEP answered no ' +
                                  'exchange verdict.');
  }
  log.debug('Leaving checkExchange(). ' + exchange.verdict);
  return Object.assign({ why: answer.why || '' }, exchange);
}

// ---------------------------------------------------------------------------
// THE PER-SCOPE QUESTION (#304, #305 — parts C and D of #88): which requested
// scopes (or RFC 9396 details) are issued. `request` is the question
// `xacml/xacml_scope_verdicts.js` asks — `{ subject, client, grantType,
// protocol, held, mode, settings, stage, consentRequired, action, requested,
// facts: [{ scope, gated?, attributes }] }` — the FACTS, gathered by the
// subsystem that knows them; the issuance policy decides each one and this
// answers `{ verdicts: [{ scope, verdict, code, decidedBy }] }`, verdict
// `keep`, `drop`, `refuse` or `consent`.
//
// **WITH NO DECIDER THE BUILT-IN POLICY STILL DECIDES (rcbj's decision on
// #305).** A process with no XACML family loaded — the in-process tests, the
// parent project's Kerberos jobs — loads the engine's LIBRARIES here, lazily
// (the model, the PDP, the templates and the request builder, none of which
// registers a route or fills a slot), and asks the built-in document itself:
// the rules live in one place and hold in every process. A decider that
// THROWS is a defect, and the built-in policy is asked the same way.
// ---------------------------------------------------------------------------
function builtInScopeVerdicts(asked, why) {
  log.debug('Entering builtInScopeVerdicts().');
  let verdicts;
  try {
    verdicts = require('../xacml/xacml_scope_verdicts').decide(asked, null, {});
  } catch (error) {
    // THE ENGINE ITSELF COULD NOT BE LOADED OR RUN — a defect. What is left
    // is the fact-level reading the policy module uses for its own defect:
    // a gated scope dropped, everything else kept.
    log.error(errorCodes.tag('STS-XACML-0079') + 'issuance_gate: the ' +
              'built-in issuance policy could not be evaluated for the ' +
              'scope question; gated scopes are dropped. ' + error.message);
    verdicts = (asked.facts || []).map(function (one) {
      return { scope: one.scope, verdict: one.gated ? 'drop' : 'keep',
               code: one.gated ? 'STS-ADMIN-0821' : '', decidedBy: 'none' };
    });
  }
  log.debug('Leaving builtInScopeVerdicts().');
  return { verdicts: verdicts, why: why, policy: 'built-in' };
}

function checkScopes(request) {
  log.debug('Entering checkScopes().');
  const asked = Object.assign({}, request || {});
  asked.facts = Array.isArray(asked.facts) ? asked.facts : [];
  if (!asked.facts.length) {
    log.debug('Leaving checkScopes(). Nothing asked.');
    return { verdicts: [], why: '' };
  }
  if (!decider) {
    log.debug('Leaving checkScopes(). No decider: the built-in policy.');
    return builtInScopeVerdicts(asked, 'No XACML family is loaded in this ' +
                                'process; the built-in policy decided.');
  }
  let answer;
  try {
    answer = decider({
      kind: asked.action || 'issue-scope',
      application: String(asked.application || ''),
      subject: asked.subject || {},
      client: asked.client || '',
      grantType: asked.grantType || '',
      protocol: asked.protocol || '',
      claims: null,
      risk: null,
      rolesWaived: true,
      scopeQuestion: asked
    });
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0052') +
              'issuance_gate: the decider threw on the scope question; the ' +
              'built-in policy decides instead. This is a defect in the ' +
              'embedded PEP rather than a decision. ' + error.message);
    log.debug('Leaving checkScopes(). The decider threw.');
    return builtInScopeVerdicts(asked, 'The embedded PEP threw: ' +
                                error.message);
  }
  const verdicts = answer && Array.isArray(answer.scopes) ? answer.scopes
    : null;
  if (!verdicts) {
    log.debug('Leaving checkScopes(). The PEP answered no verdicts.');
    return builtInScopeVerdicts(asked, 'The embedded PEP answered no ' +
                                'verdicts.');
  }
  log.debug('Leaving checkScopes(). ' + verdicts.length + ' verdict(s).');
  return { verdicts: verdicts, why: '', policy: answer.policy || '' };
}

// ---------------------------------------------------------------------------
// THE PER-RIGHT GNAP QUESTION (#432 phase 3): which access rights a GNAP
// grant issues, narrowed how, in a token that lives how long. `request` is
// the question `xacml/xacml_gnap_right_verdicts.ts` asks — `{ subject,
// protocol, mode, stage, settings, rights: [gnapRight() facts] }` — the
// FACTS, gathered by `gnap/gnap_rights.ts`; this answers `{ verdicts: [{ id,
// verdict, code, drop, maxLifetimeS, decidedBy }] }`, verdict `keep`,
// `narrow` or `refuse`. The scope question's arrangement exactly: with no
// decider, or one that throws or answers nothing, the built-in policy decides
// through the same library. Not a member of `ISSUANCE`, for the scope
// question's reason: it decides WHAT is in a token whose issuance
// `check()` still decides.
// ---------------------------------------------------------------------------
function builtInGnapRightVerdicts(asked, why) {
  log.debug('Entering builtInGnapRightVerdicts().');
  let verdicts;
  try {
    verdicts = require('../xacml/xacml_gnap_right_verdicts')
      .decide(asked, null, {});
  } catch (error) {
    // THE ENGINE ITSELF COULD NOT BE LOADED OR RUN — a defect, and a right
    // is not issued because the engine broke.
    log.error(errorCodes.tag('STS-XACML-0168') + 'issuance_gate: the ' +
              'built-in issuance policy could not be evaluated for the GNAP ' +
              'right question; every right is refused. ' +
              ((error && error.message) || error));
    verdicts = (asked.rights || []).map(function (one) {
      return { id: String((one && one.right && one.right.id) || ''),
               verdict: 'refuse', code: 'STS-GNAP-0816',
               drop: { actions: [], locations: [], datatypes: [],
                       privileges: [] },
               maxLifetimeS: null, decidedBy: 'none' };
    });
  }
  log.debug('Leaving builtInGnapRightVerdicts().');
  return { verdicts: verdicts, why: why, policy: 'built-in' };
}

/**
 * Puts the per-right GNAP question (#432 phase 3) to the issuance policy,
 * with the facts `gnap/gnap_rights.ts` gathered.
 *
 * Never throws and never returns a promise. With no decider, or a decider
 * that throws or answers no verdicts, the built-in policy decides.
 *
 * @param request - `{ subject, protocol, mode, stage, settings, rights }`
 * @returns `{ verdicts, why, policy }`
 */
function checkGnapRights(request) {
  log.debug('Entering checkGnapRights().');
  const asked = Object.assign({}, request || {});
  asked.rights = Array.isArray(asked.rights) ? asked.rights : [];
  if (!asked.rights.length) {
    log.debug('Leaving checkGnapRights(). Nothing asked.');
    return { verdicts: [], why: '' };
  }
  if (!decider) {
    log.debug('Leaving checkGnapRights(). No decider: the built-in policy.');
    return builtInGnapRightVerdicts(asked, 'No XACML family is loaded in ' +
                                    'this process; the built-in policy ' +
                                    'decided.');
  }
  let answer;
  try {
    answer = decider({
      kind: 'issue-gnap-right',
      application: '',
      subject: asked.subject || {},
      protocol: asked.protocol || 'GNAP',
      claims: null,
      risk: null,
      rolesWaived: true,
      gnapRightQuestion: asked
    });
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0052') +
              'issuance_gate: the decider threw on the GNAP right question; ' +
              'the built-in policy decides instead. This is a defect in the ' +
              'embedded PEP rather than a decision. ' + error.message);
    log.debug('Leaving checkGnapRights(). The decider threw.');
    return builtInGnapRightVerdicts(asked, 'The embedded PEP threw: ' +
                                    error.message);
  }
  const verdicts = answer && Array.isArray(answer.gnapRights)
    ? answer.gnapRights : null;
  if (!verdicts) {
    log.debug('Leaving checkGnapRights(). The PEP answered no verdicts.');
    return builtInGnapRightVerdicts(asked, 'The embedded PEP answered no ' +
                                    'verdicts.');
  }
  log.debug('Leaving checkGnapRights(). ' + verdicts.length + ' verdict(s).');
  return { verdicts: verdicts, why: '', policy: answer.policy || '' };
}

// ---------------------------------------------------------------------------
// THE TRANSFER QUESTIONS (#98 D4, the design's section 6): action-ids
// `hold-session`, `serve-request` and `release-attributes`, asked by
// `common/cell_transfer.ts` when the service is deployed as cells.
// `hold-session`: may a session of a subject homed in one jurisdiction be
// HELD by a cell in another? `serve-request`: may a request about them be
// served from that cell at all, even by relaying it home?
// `release-attributes` (#98 D11): may residents' personal data be RELEASED
// to a reader at a cell in another jurisdiction?
//
// **NOT MEMBERS OF `ISSUANCE`**, for `EXCHANGE`'s reason and the scope
// question's: neither issues anything — holding a session somewhere is a
// question about WHERE a session already decided on lives, and serving a
// request or releasing a directory listing is not an issuance at all — and
// every reader of `KINDS` lists
// issuances (the /admin/roles preview, `/admin-api`'s closed set of issuance
// kinds, the realm-retiring test that refuses each one). They are still
// action-ids of the ISSUANCE POLICY, spelt in the verb-noun shape of the
// kinds above, and a realm's policy writes rules against them exactly as it
// does against `issue-scope`.
//
// `request`: `{ action, subject, home, serving, clientCountry, listed,
// hardGeofence, category, realm, purpose }` — FACTS, gathered by
// `cell_transfer.ts`; the answer is `{ verdict, decidedBy, why }`, verdict
// `hold` / `relay`, `serve` / `refuse` or `release` / `withhold`.
//
// **WITH NO DECIDER THE BUILT-IN POLICY STILL DECIDES**, the scope question's
// arrangement (rcbj's decision on #305): the engine's libraries are loaded
// here lazily and asked the built-in document, and a decider that THROWS is
// a defect and the built-in policy is asked the same way. A process that
// cannot load the engine at all falls to the strict reading of the same rule
// (`xacml_transfer_verdicts.js`'s `strictReading()`), STS-CELL-0181 — never
// to something looser.
// ---------------------------------------------------------------------------
/**
 * The action-ids of the three transfer questions (#98). Not members of
 * `ISSUANCE`.
 */
const TRANSFER = {
  HOLD_SESSION: 'hold-session',
  SERVE_REQUEST: 'serve-request',
  RELEASE_ATTRIBUTES: 'release-attributes'
};

function builtInTransferVerdict(asked, why) {
  log.debug('Entering builtInTransferVerdict().');
  let out;
  try {
    const verdicts = require('../xacml/xacml_transfer_verdicts');
    out = verdicts.decide(asked, null, {});
  } catch (error) {
    log.error(errorCodes.tag('STS-CELL-0181') + 'issuance_gate: the ' +
              'built-in issuance policy could not be evaluated for ' +
              String(asked.action) + '; the strict default decides. ' +
              ((error && error.message) || error));
    out = { verdict: strictTransferReading(asked), decidedBy: 'none' };
  }
  log.debug('Leaving builtInTransferVerdict(). ' + out.verdict);
  return Object.assign({ why: why }, out);
}

// The strict default read from the facts — the built-in rule, for the one
// case where not even the engine can be loaded. A copy of
// `xacml_transfer_verdicts.js`'s `strictReading()`, because this is exactly
// the process that cannot load that module; `tests/cell_transfer.js` holds
// the two to the same truth table.
function strictTransferReading(asked) {
  log.debug('Entering strictTransferReading().');
  const q = asked || {};
  const same = !!q.home && !!q.serving && q.home === q.serving;
  const permitted = same || !!q.listed;
  let verdict;
  if (q.action === TRANSFER.SERVE_REQUEST) {
    verdict = q.hardGeofence && !permitted ? 'refuse' : 'serve';
  } else if (q.action === TRANSFER.RELEASE_ATTRIBUTES) {
    verdict = permitted ? 'release' : 'withhold';
  } else {
    verdict = permitted ? 'hold' : 'relay';
  }
  log.debug('Leaving strictTransferReading(). ' + verdict);
  return verdict;
}

// ---------------------------------------------------------------------------
// THE PASSKEY QUESTIONS (#536): action-ids `register-passkey` and
// `use-passkey`, asked by `common/passkey_policy.ts` when a passkey is about
// to be written onto a person's entry and when one has answered a sign-in.
// The passkey policy (Directory -> Policies) CONFIGURES them; the issuance
// policy DECIDES them, from the facts and the selected profile's rows.
//
// **NOT MEMBERS OF `ISSUANCE`**, for `TRANSFER`'s reason: registering a key
// and signing in with one issue nothing, and every reader of `KINDS` lists
// issuances.
//
// `request`: `{ action, subject, realm, groups, backupEligible, minPinLength,
// serial, serialHeld, attestation, policy, settings }` — FACTS, gathered by
// `passkey_policy.ts`; the answer is `{ verdict, code, reason, decidedBy,
// why }`, verdict `allow` or `refuse`, a refusal carrying the error code the
// door records and the reason it words its sentence by.
//
// **WITH NO DECIDER THE BUILT-IN POLICY STILL DECIDES**, the transfer
// question's arrangement: the engine's libraries are loaded here lazily and
// asked the built-in document; a process that cannot load them falls to the
// same rules read from the facts (`passkey_rules.js`), STS-AUTHN-0324 —
// never to something looser.
// ---------------------------------------------------------------------------
/**
 * The action-ids of the two passkey questions (#536). Not members of
 * `ISSUANCE`.
 */
const PASSKEY = {
  REGISTER: 'register-passkey',
  USE: 'use-passkey'
};

function builtInPasskeyVerdict(asked, why) {
  log.debug('Entering builtInPasskeyVerdict().');
  let out;
  try {
    const verdicts = require('../xacml/xacml_passkey_verdicts');
    out = verdicts.decide(asked, null, {});
  } catch (error) {
    log.error(errorCodes.tag('STS-AUTHN-0324') + 'issuance_gate: the ' +
              'built-in issuance policy could not be evaluated for ' +
              String(asked.action) + '; the passkey rules read from the ' +
              'facts decide. ' + ((error && error.message) || error));
    out = Object.assign({ decidedBy: 'none' },
                        require('./passkey_rules').strictReading(asked));
  }
  log.debug('Leaving builtInPasskeyVerdict(). ' + out.verdict);
  return Object.assign({ why: why }, out);
}

/**
 * Puts a passkey question (#536) to the issuance policy: `register-passkey`
 * or `use-passkey`, with the facts `common/passkey_policy.ts` gathered.
 *
 * Never throws and never returns a promise. With no decider, or a decider
 * that throws or answers nothing, the built-in policy decides.
 *
 * @param request - the passkey question
 * @returns `{ verdict, code, reason, decidedBy, why }`
 */
function checkPasskey(request) {
  log.debug('Entering checkPasskey().');
  const asked = Object.assign({}, request || {});
  if (!decider) {
    log.debug('Leaving checkPasskey(). No decider: the built-in policy.');
    return builtInPasskeyVerdict(asked, 'No XACML family is loaded in this ' +
                                 'process; the built-in policy decided.');
  }
  let answer;
  try {
    answer = decider({
      kind: asked.action,
      application: '',
      subject: { kind: 'user', name: String(asked.subject || ''),
                 authenticated: true },
      claims: null,
      risk: null,
      rolesWaived: true,
      passkeyQuestion: asked
    });
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0052') +
              'issuance_gate: the decider threw on a passkey question; the ' +
              'built-in policy decides instead. This is a defect in the ' +
              'embedded PEP rather than a decision. ' + error.message);
    log.debug('Leaving checkPasskey(). The decider threw.');
    return builtInPasskeyVerdict(asked, 'The embedded PEP threw: ' +
                                 error.message);
  }
  const passkey = answer && answer.passkey;
  if (!passkey || !passkey.verdict) {
    log.debug('Leaving checkPasskey(). The PEP answered no verdict.');
    return builtInPasskeyVerdict(asked, 'The embedded PEP answered no ' +
                                 'passkey verdict.');
  }
  log.debug('Leaving checkPasskey(). ' + passkey.verdict);
  return { verdict: passkey.verdict, code: passkey.code || '',
           reason: passkey.reason || '',
           decidedBy: passkey.decidedBy || '', why: answer.why || '' };
}

/**
 * Puts a transfer question (#98) to the issuance policy: `hold-session`,
 * `serve-request` or `release-attributes`, with the facts
 * `common/cell_transfer.ts` gathered.
 *
 * Never throws and never returns a promise. With no decider, or a decider
 * that throws or answers nothing, the built-in policy decides.
 *
 * @param request - `{ action, subject, home, serving, clientCountry, listed,
 * hardGeofence, category, realm, purpose }`
 * @returns `{ verdict, decidedBy, why }`
 */
function checkTransfer(request) {
  log.debug('Entering checkTransfer().');
  const asked = Object.assign({}, request || {});
  if (!decider) {
    log.debug('Leaving checkTransfer(). No decider: the built-in policy.');
    return builtInTransferVerdict(asked, 'No XACML family is loaded in this ' +
                                  'process; the built-in policy decided.');
  }
  let answer;
  try {
    answer = decider({
      kind: asked.action,
      application: '',
      subject: { kind: 'user', name: String(asked.subject || ''),
                 authenticated: true },
      claims: null,
      risk: null,
      rolesWaived: true,
      transferQuestion: asked
    });
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0052') +
              'issuance_gate: the decider threw on a transfer question; the ' +
              'built-in policy decides instead. This is a defect in the ' +
              'embedded PEP rather than a decision. ' + error.message);
    log.debug('Leaving checkTransfer(). The decider threw.');
    return builtInTransferVerdict(asked, 'The embedded PEP threw: ' +
                                  error.message);
  }
  const transfer = answer && answer.transfer;
  if (!transfer || !transfer.verdict) {
    log.debug('Leaving checkTransfer(). The PEP answered no verdict.');
    return builtInTransferVerdict(asked, 'The embedded PEP answered no ' +
                                  'transfer verdict.');
  }
  log.debug('Leaving checkTransfer(). ' + transfer.verdict);
  return { verdict: transfer.verdict, decidedBy: transfer.decidedBy || '',
           why: answer.why || '' };
}

function riskFactsOf(asked, faults) {
  log.debug("Entering riskFactsOf().");
  if (Object.prototype.hasOwnProperty.call(asked, 'risk')) {
    if (asked.risk && asked.risk.unread === true) {
      noteFault(faults, 'the risk of this sign-in', null);
      log.debug("Leaving riskFactsOf(). The caller could not read it.");
      return null;
    }
    log.debug("Leaving riskFactsOf(). The caller's.");
    return asked.risk || null;
  }
  let facts = null;
  try {
    facts = require('../risk/risk_engine').factsForIssuance(Object.assign({
      realm: require('./realms').currentId() }, asked));
    if (facts && facts.unread === true) {
      facts = null;
      noteFault(faults, 'the risk facts', null);
    }
  } catch (e) {
    log.debug("Caught in riskFactsOf(): " + ((e && e.message) || e));
    noteFault(faults, 'the risk facts', e);
    // No risk engine in this process: no facts, and the roles decide.
    facts = null;
  }
  log.debug("Leaving riskFactsOf(). " + (facts ? facts.level : 'None.'));
  return facts;
}

// ---------------------------------------------------------------------------
// THE REGISTERED DEVICE OF AN ISSUANCE (#164 phase 6). The caller's own,
// where it named one — the token endpoint recognises the DPoP key, the client
// certificate or the Native SSO secret it was handed, and the session's start
// the credential it was handed — and an explicit null means none. Otherwise
// the device the session's latest authentication event recognised. Either
// way BROUGHT UP TO DATE against the register (`device_recognition.ts`'s
// `current()`): compliance is exactly what moves under a live session, and a
// device removed since is no device. Required LAZILY, for `riskFactsOf()`'s
// reason; a process without the register has no device facts, which a
// device rule reads as "none".
// ---------------------------------------------------------------------------
/**
 * Finds the registered device an issuance came from, brought up to date against
 * the device register.
 *
 * @param asked - the issuance request: its own `device` where named (null
 * meaning none), otherwise the device the session's latest authentication event
 * recognised
 * @returns the device fact, or null
 */
function deviceFactsOf(asked, faults) {
  log.debug("Entering deviceFactsOf().");
  let fact = null;
  if (Object.prototype.hasOwnProperty.call(asked, 'device')) {
    fact = asked.device || null;
  } else if (asked.session && Array.isArray(asked.session.events) &&
             asked.session.events.length) {
    const last = asked.session.events[asked.session.events.length - 1];
    fact = (last && last.registeredDevice) || null;
  }
  if (!fact) {
    log.debug("Leaving deviceFactsOf(). None.");
    return null;
  }
  let current = fact;
  try {
    current = require('./device_recognition').current(fact);
  } catch (e) {
    log.debug("Caught in deviceFactsOf(): " + ((e && e.message) || e));
    noteFault(faults, 'the registered device', e);
    // No register in this process: the fact as it was recorded.
    current = fact;
  }
  log.debug("Leaving deviceFactsOf(). " + (current ? current.id : 'Gone.'));
  return current;
}

// ---------------------------------------------------------------------------
// WHAT THIS REALM REQUIRES OF A DEVICE (#164 decision 3, phase 6), as the
// bag the issuance policy reads (`urn:sts:xacml:device-requirement`):
// `not-compromised` while `devices.refuseCompromised` is on (the default),
// `compliant` while `devices.requireCompliantDevice` is (off by default in
// both modes, rcbj's decision), `compliant-admin` while the administrative
// surface's requirement is in force and armed (#2179, on in product), and
// `attested` beside either while
// `devices.compliantDeviceAttested` is. The settings SWITCH the rules and
// the policy states them — `xacml/xacml_templates.ts` argues it.
// ---------------------------------------------------------------------------
/**
 * Lists what the ambient realm requires of a device, as the bag the issuance
 * policy reads.
 *
 * @returns some of `not-compromised`, `compliant` and `attested`, as the
 * `devices.*` settings say
 */
function deviceRequirementOf() {
  log.debug("Entering deviceRequirementOf().");
  const out = [];
  if (config.value('devices.refuseCompromised') !== false) {
    out.push('not-compromised');
  }
  const realmWide = config.value('devices.requireCompliantDevice') === true;
  if (realmWide) {
    out.push('compliant');
  }
  // #2179: the administrative surface's requirement, in the bag only while
  // it is in force AND the realm is armed (`admin_device_requirement.ts`).
  const admin = adminDeviceRequirement();
  const adminRequired = admin !== null && admin.enforced();
  if (adminRequired) {
    out.push('compliant-admin');
  }
  if ((realmWide || adminRequired) &&
      config.value('devices.compliantDeviceAttested') === true) {
    out.push('attested');
  }
  log.debug("Leaving deviceRequirementOf(). " + out.join(', '));
  return out;
}

// Notes a fact whose reader threw, for `check()`. A module this process does
// not carry is no fault: a leaf loaded by itself has no such register, and
// its facts are absent.
function noteFault(faults, what, e) {
  log.debug("Entering noteFault(). " + what);
  if (faults && !(e && e.code === 'MODULE_NOT_FOUND')) {
    faults.push(what + ' could not be read' +
                (e ? ' (' + (e.message || e) + ')' : ''));
  }
  log.debug("Leaving noteFault().");
}

// The ambient realm's retirement refusal, or null. `realms.js` is required
// LAZILY, for `account_state`'s reason below: this file is a leaf, and the
// question is only ever asked of a running service. Never throws.
function retiringRealm(faults) {
  log.debug("Entering retiringRealm().");
  let refusal = null;
  try {
    refusal = require('./realms').retiringRefusal();
  } catch (e) {
    log.debug("Caught in retiringRealm(): " + ((e && e.message) || e));
    noteFault(faults, 'whether the realm is being removed', e);
    refusal = null;
  }
  log.debug("Leaving retiringRealm(). " + !!refusal);
  return refusal;
}

function disabledSubject(name) {
  log.debug("Entering disabledSubject().");
  let disabled = false;
  try {
    disabled = !!require('./account_state').isDisabled(name);
  } catch (e) {
    log.debug("Caught in disabledSubject(): " + ((e && e.message) || e));
    disabled = false;
  }
  // A REGISTRATION STATUS (#1395), beside isDisabled. The return value of
  // isDisabled is unchanged. A pending person is refused here, and the
  // audit row carries STS-SREG-0014.
  if (!disabled) {
    try {
      if (require('./registration_gate').blocks(name)) {
        require('./audit').audit({
          action: 'authentication.refused',
          actor: String(name || ''),
          errorCode: 'STS-SREG-0014',
          protocol: 'issuance', channel: 'internal',
          target: String(name || ''),
          summary: 'issuance for ' + name + ' was refused: the ' +
                   'registration status blocks authentication',
          detail: { door: 'issuance' }
        });
        disabled = true;
      }
    } catch (e) {
      // A status that could not be read: a missing module is not a block,
      // and any other fault is one in product.
      log.debug("Caught in disabledSubject(): " +
                ((e && e.message) || e));
      const faults = [];
      noteFault(faults, 'the registration status', e);
      if (faults.length && !require('./mode').failsOpenOnPolicyFault()) {
        const more = logInterval.due('STS-XACML-0363');
        if (more !== null) {
          log.error(errorCodes.tag('STS-XACML-0363') + 'issuance_gate: ' +
                    'issuance refused: ' + faults.join('; ') + more);
        }
        disabled = true;
      }
    }
  }
  log.debug("Leaving disabledSubject(). " + disabled);
  return disabled;
}

// The refusal of an issuance one of whose facts could not be read. The line
// is once a minute (`log_interval.ts`); the refusal is marked every time.
function unreadFact(asked, faults) {
  log.debug("Entering unreadFact().");
  const more = logInterval.due('STS-XACML-0363');
  if (more !== null) {
    log.error(errorCodes.tag('STS-XACML-0363') + 'issuance_gate: ' +
              String(asked.kind || 'issuance') + ' refused: ' +
              faults.join('; ') + more);
  }
  const refused = errorCodes.mark(noDecision(null), 'STS-XACML-0363');
  log.debug("Leaving unreadFact().");
  return refused;
}

// NO DECISION IS NO TOKEN, IN PRODUCT (#1494, ASVS 5.0.0 16.5.3), as at the
// access gate; development keeps the answer it is handed.
function noDecision(answer) {
  log.debug("Entering noDecision().");
  if (require('./mode').failsOpenOnPolicyFault()) {
    log.debug("Leaving noDecision(). Development.");
    return answer;
  }
  log.debug("Leaving noDecision(). Refused.");
  return errorCodes.mark({ allowed: false, decision: 'Indeterminate',
    // A catalog sentence (#2006); required lazily, this file being a leaf.
    why: require('./sentence').say('refusals.policy.noIssuanceDecision') },
    'STS-XACML-0183');
}

function allow(why) {
  log.debug("Entering allow().");
  log.debug("Leaving allow().");
  return { allowed: true, decision: 'NotApplicable', why: why,
           roles: [], required: [], policy: null };
}

// THE GATE ANSWERS ITS `why` AS ENGLISH TEXT, AS IT ALWAYS DID (#2006).
// A refusal written for a person is a `Sentence` (`common/sentence.ts`),
// which the sign-in screen draws in the page's language; but every protocol
// family hands the gate's `why` to its own error answer — an OAuth
// `error_description`, a SAML StatusMessage, a WS-Trust fault — and some of
// them test `typeof why === 'string'` or call a string's methods on it
// (the merger's review of #2006 found `sanitizeDescription()` passing one
// unsanitised into RFC 6749's character set). So every answer leaves here
// with `why` as its English, and the sentence beside it as `said`, which
// only the sign-in screen reads. A few levels deep, for the per-scope and
// per-right verdicts.
function asText(answer, depth) {
  log.debug("Entering asText().");
  const level = depth || 0;
  if (!answer || typeof answer !== 'object' || level > 3) {
    log.debug("Leaving asText(). Nothing to do.");
    return answer;
  }
  if (Array.isArray(answer)) {
    answer.forEach(function (one) {
      asText(one, level + 1);
    });
    log.debug("Leaving asText(). A list.");
    return answer;
  }
  if (answer.why !== null && typeof answer.why === 'object' &&
      !Array.isArray(answer.why)) {
    answer.said = answer.why;
    answer.why = String(answer.why);
  }
  Object.keys(answer).forEach(function (key) {
    if (key !== 'said' && key !== 'why' && answer[key] &&
        typeof answer[key] === 'object') {
      asText(answer[key], level + 1);
    }
  });
  log.debug("Leaving asText().");
  return answer;
}

// One exported check, its answer — or its promise's — made text.
/**
 * Wraps one exported check so its answer's `why` is English text.
 *
 * @template {(...args: any[]) => any} T
 * @param {T} fn - the check
 * @returns {T} the same check, answering text
 */
function textAnswering(fn) {
  log.debug("Entering textAnswering().");
  // NO ENTERING/LEAVING PAIR in `textAnswered()`: it wraps every issuance
  // check, whose own entry and exit are logged, and a second pair per check
  // would only double them — the hot-path exception the code style allows.
  const out = function textAnswered() {
    const answer = fn.apply(this, arguments);
    return answer && typeof answer.then === 'function'
      ? answer.then(function (settled) {
        return asText(settled, 0);
      })
      : asText(answer, 0);
  };
  log.debug("Leaving textAnswering().");
  return /** @type {any} */ (out);
}

/**
 * The one place this service asks "may I issue this?", answered by whichever
 * policy enforcement point filled its slot.
 *
 * A leaf; an empty slot means issue. The embedded XACML PEP fills it.
 *
 * @namespace
 */
module.exports = {
  ISSUANCE: ISSUANCE,
  KINDS: KINDS,
  setDecider: setDecider,
  deciderInstalled: deciderInstalled,
  setConditionalAccess: setConditionalAccess,
  caDeciderInstalled: caDeciderInstalled,
  check: textAnswering(check),
  checkScopes: textAnswering(checkScopes),
  checkGnapRights: textAnswering(checkGnapRights),
  PROTOCOL_OF_KIND: PROTOCOL_OF_KIND,
  FAMILIES_OF_KIND: FAMILIES_OF_KIND,
  deviceFactsOf: deviceFactsOf,
  // #1955 P1: the hardware token facts of a browser issuance.
  hardwareTokenFactsOf: hardwareTokenFactsOf,
  deviceRequirementOf: deviceRequirementOf,
  // #432 phase 3: the GNAP right question gathers the same risk facts a
  // token's issuance is decided on.
  riskFactsOf: riskFactsOf,
  EXCHANGE: EXCHANGE,
  checkExchange: textAnswering(checkExchange),
  TRANSFER: TRANSFER,
  checkTransfer: textAnswering(checkTransfer),
  PASSKEY: PASSKEY,
  checkPasskey: textAnswering(checkPasskey),
  strictTransferReading: strictTransferReading
};
