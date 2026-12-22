// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: step_up.ts
//
// ===========================================================================
// RFC 9470 — OAUTH 2.0 STEP UP AUTHENTICATION CHALLENGE PROTOCOL (2026-09-13).
//
// A resource server that finds the authentication behind an access token too
// weak or too old says so, and a client asks the authorization server for a
// token that is not:
//
//   GET /api  Authorization: Bearer <token with acr "1">
//   401  WWW-Authenticate: Bearer error="insufficient_user_authentication",
//          error_description="...", acr_values="mfa", max_age="300"
//   GET /oauth2/authorize?...&acr_values=mfa&max_age=300
//   ... the person signs in again, with a second factor ...
//   the new token carries acr "mfa" and a fresh auth_time
//
// **IT IS NOT "TWO NEW QUERY PARAMETERS".** `acr_values` and `max_age` are
// OpenID Connect Core's and were already accepted here. What was missing was
// everything RFC 9470 says about them, and all of it is a change of behaviour:
//
//   * the authorization endpoint answered from ANY session it found, so a
//     request for a second factor on a password session got the password
//     session's token back — the one thing step-up exists to stop;
//   * nothing refused `unmet_authentication_requirements` (section 5);
//   * introspection did not carry `acr` and `auth_time` (section 6.2);
//   * no resource server here ever sent the challenge (section 3).
//
// **THIS FILE DECIDES; `oauth2.ts` AND `dpop.ts` ANSWER.** A library (rule 3):
// it requires `common/` modules and `oauth2_monitor.ts`, none of which requires
// it back, so the authorization endpoint (`oauth2.ts`) and the resource-server
// check every protected endpoint shares (`dpop.ts`) can both reach it. What an
// application's requirement may be SPELT as is `common/applications.js`'s
// (`stepUpRequirementOf()`), for the rule every attribute there keeps: the
// module that owns an attribute owns its grammar.
//
// ---------------------------------------------------------------------------
// FOUR DECISIONS WERE ASKED OF RCBJ, AND THEY ARE THE DESIGN:
//
//   1. THE CHALLENGE IS SENT FROM TWO PLACES. A resource APPLICATION declares
//      what it requires (`oauthStepUpAcrValues`, `oauthStepUpMaxAge`), and the
//      resource server that application IS enforces it — somebody else's
//      process, which the stand-in resource `/oauth2/step-up/resource/
//      {application}` played here until #593 (2026-10-12) deleted it, and
//      which `dpop.presentedAccessToken()`'s `stepUp` option still serves
//      for a resource server built on this library; and this service's OWN
//      resource server —
//      UserInfo, the three credential endpoints, SCIM and SSF, all through
//      `dpop.presentedAccessToken()` — enforces `oauth2.stepUpAcrValues` and
//      `oauth2.stepUpMaxAgeS`. They are two sources because they are two
//      resource servers: a token for an API is refused at this service's own
//      endpoints by RFC 9068 section 4 before any step-up question arises, so
//      an application's requirement could never have been asked there.
//   2. AN acr_values THAT CANNOT BE MET IS REFUSED IN EVERY MODE, with
//      `unmet_authentication_requirements` — section 5's "the authorization
//      server SHOULD consider the requested acr value as necessary". That is
//      against this repository's standing rule for refusals, and it was asked:
//      a mode-gated refusal would make `acr_values` decorative in the mode
//      clients are tested in, which is exactly how a step-up flow comes to
//      "work" while proving nothing.
//   3. THE LEVELS ARE ORDERED — `0` < `1` < `mfa` — so a stronger
//      authentication satisfies a request for a weaker one, and the token
//      carries the MOST PREFERRED REQUESTED value that was met, not the
//      session's own. Section 5: "the requested acr value is included in the
//      access token". A resource server asked for `1` is told `1`.
//   4. COUNTED ON `/admin/oauth2/monitor` as its second section.
//
// And one that was not asked, because OpenID Connect Core section 3.1.2.1
// already says MUST: an elapsed `max_age` re-authenticates in every mode.
//
// ---------------------------------------------------------------------------
// THE VOCABULARY, AND THE THREE WORDS THAT ARE NOT ACR VALUES.
//
// `0`, `1` and `mfa` are what `authn.js` records on a session — no factor, one
// factor, two — and what `acr_values_supported` publishes. `hwk` is an RFC
// 8176 AUTHENTICATION METHOD name, not a context class, and was accepted in
// `acr_values` long before this file as a demand for a second factor; that is
// kept rather than broken. It is met by a TWO-factor session whose `amr` names
// a hardware key — a password and a security key — and a session that used a
// one-time code as its second factor does not meet it, because it did not use
// a key. It is not published: a client should not be taught to put method
// names where class names go.
//
// **`phr` AND `phrh` ARE CONTEXT CLASSES, AND HAVE BEEN SINCE 2025** — OpenID
// Connect EAP ACR Values 1.0, section 2 (#723, 2026-10-19). They were read
// as `hwk` was until then, met by a password with a key and by `amr` `hwk`,
// which claimed more than the evidence and less than the definition: a
// passkey alone is phishing-resistant and was not `phr`, and a synced
// passkey after a password was `phrh`. Now `common/phishing_resistance.ts`
// says what earned which, from the session's latest event — a WebAuthn
// assertion or a client certificate for `phr`; an assertion by a key with a
// TRUSTED attestation and the BE flag clear for `phrh` — and a TOKEN meets
// one only by carrying it as its `acr` (`phrh` meets `phr`). They are not
// rungs: `mfa` does not meet them and they do not meet `mfa`, though a token
// carrying one meets `0` and `1`, since there was an authentication. Both are
// published. The sign-in screen demands a security key for them, alone or
// after a password; a return that did not earn the class is
// `unmet_authentication_requirements` (`STS-OAUTH-0970`, `-0971` for `phrh`
// on a key that earned only `phr`).
//
// Anything else — a URN a federation partner speaks — is met only by a session
// whose `acr` is EXACTLY that value, which is how a federated sign-in carrying
// its partner's `acr` can answer a request for it. It is not refused before the
// sign-in for being unknown, for that reason: the sign-in may be a partner's.
//
// ---------------------------------------------------------------------------
// ONE ATTEMPT, AND WHY THE MARKER THAT SAYS SO MAY BE FORGED.
//
// A requirement the sign-in cannot meet — `acr_values=1` answered by the
// anonymous button, or a URN nobody's sign-in produces — would send the person
// round the sign-in screen for ever. So the return address carries
// `step_up_honoured=1`, and a request carrying it that still does not meet its
// requirement is REFUSED rather than sent round again. `jar_prompt_honoured` is
// the precedent, and this marker has its weakness: a client can put it on its
// first request. What that buys the client is bounded and harmless to anybody
// else — an `acr` the session does not meet is still refused, and a `max_age`
// is still checked against a window of `authn.pendingTtlS` (the longest a
// sign-in may take) rather than waived — and the token it gets carries the
// TRUE `auth_time` either way, which is what the resource server that asked for
// the recency checks. A signed marker would defend a client against itself.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape. `StepUp` takes the logger, `config`, `error_codes` and the OAuth
// monitor through its constructor. The module still exports its six
// constants and its twelve functions, the functions as FACADES over the
// instance the composition root builds and installs (R2); a process without
// the root builds a default one at load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import monitor = require('./oauth2_monitor');
// What earned `phr` and `phrh` (#723): a leaf, so no cycle.
import PhishingResistance = require('../common/phishing_resistance');

// A JSON-shaped value: a query, a session, claims, a refusal.
type Json = any;

// What a request or a resource requires.
interface Requirement {
  acrValues: string[];
  maxAge: number | null;
  present?: boolean;
}

// What `parseAcrValues()` answers.
interface ParsedAcrValues {
  values: string[];
  invalid: string[];
}

interface StepUpDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  monitor: typeof monitor;
  // The device a session's event recognised, brought up to date against
  // the register (#164 phase 6) — `device_recognition.ts`'s `current()`.
  // Optional, so a test's instance built without it meets the device class
  // with nothing.
  currentDevice?: (fact: Json) => Json;
}

// The context classes this service's own sign-in produces, weakest first. The
// index is the level.
const LEVELS = ['0', '1', 'mfa'];

// ---------------------------------------------------------------------------
// THE COMPLIANT-DEVICE CONTEXT CLASS (#164 decision 3, phase 6, 2026-09-26),
// in this service's own acr namespace (`urn:sts:acr`, which CAEP's
// assurance-level-change already names). Met by an authentication — at
// least one factor — whose event recognised a registered device that is the
// person's OWN, COMPLIANT, not compromised, and ATTESTED as well where
// `devices.compliantDeviceAttested` says so; the device as it stands NOW in
// the register, not as it stood at the sign-in, because compliance is what
// an MDM moves under a live session.
//
// **IT IS NOT A RUNG ON THE LADDER.** `0` < `1` < `mfa` counts factors; this
// says where the authentication came FROM. A password from a compliant
// laptop is not `mfa`, and two factors from an unmanaged phone are not this
// — so it meets no request for `mfa` and `mfa` does not meet a request for
// it; it sits above `1` only in that it needs an authentication at all. A
// request naming it on a session without such a device gets RFC 9470's
// road: the person is sent to sign in again (from the device, which the
// screen cannot ask for — a certificate on the connection, or a WebAuthn
// credential linked to it), and a return that still does not meet it is
// `unmet_authentication_requirements`. A token that met it carries it as
// its `acr`, section 5's "the requested acr value", so a resource server
// asking for it again (the challenge) is answered by the token.
// ---------------------------------------------------------------------------
const COMPLIANT_DEVICE = 'urn:sts:acr:compliant-device';

// OpenID Connect EAP ACR Values 1.0's two classes (#723), weaker first.
const EAP_CLASSES = PhishingResistance.CLASSES.slice();

// What `acr_values_supported` publishes: the ladder, the two EAP classes,
// then the device class.
const SUPPORTED = LEVELS.concat(EAP_CLASSES, [COMPLIANT_DEVICE]);

// RFC 8176 method names accepted as a demand for two factors including a key.
// `phr` and `phrh` left it with #723: they are EAP classes, above.
const KEY_ALIASES = ['hwk'];

// The round-trip marker's name. `oauth2.ts` declares it in the authorization
// request's schema, puts it on the return address and strips it from a push.
const HONOURED = 'step_up_honoured';

// RFC 6749 appendix A.2's NQCHAR, less the space that separates values and
// less the quote and backslash that could not sit in an auth-param's
// quoted-string without escaping (RFC 9110 section 5.6.4). A value outside it
// is not an acr value this service will repeat in a header.
const ACR_VALUE = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;

// OpenID Connect Core leaves max_age unbounded; this is ten years, which is
// the authorization endpoint's schema bound too.
import OauthOidcProperties = require('./properties');
const MAX_AGE_LIMIT = OauthOidcProperties.MAX_AGE_LIMIT;

/**
 * RFC 9470 step-up authentication: what a request or a resource requires of the
 * authentication behind it, whether a session or a token meets it, what the
 * sign-in screen must demand, and the challenge a resource server sends.
 */
class StepUp {
  /**
   * The context classes this service's sign-in produces, weakest first; the
   * index is the level.
   */
  static readonly LEVELS = LEVELS;
  /**
   * The acr class met only by an authentication on the person's own compliant
   * registered device.
   */
  static readonly COMPLIANT_DEVICE = COMPLIANT_DEVICE;
  /**
   * OpenID Connect EAP ACR Values 1.0's `phr` and `phrh`, weaker first.
   */
  static readonly EAP_CLASSES = EAP_CLASSES;
  /**
   * What `acr_values_supported` publishes: the levels, the two EAP classes,
   * then the device class.
   */
  static readonly SUPPORTED = SUPPORTED;
  /**
   * The RFC 8176 method names accepted as a demand for two factors including a
   * security key.
   */
  static readonly KEY_ALIASES = KEY_ALIASES;
  /**
   * The name of the round-trip marker on a return from a step-up sign-in.
   */
  static readonly HONOURED = HONOURED;
  /**
   * The shape an acr value must have to be repeated in a header.
   */
  static readonly ACR_VALUE = ACR_VALUE;
  /**
   * The largest `max_age` accepted, ten years in seconds.
   */
  static readonly MAX_AGE_LIMIT = MAX_AGE_LIMIT;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, settings, error codes, the monitor and an
   *   optional reader of a session's current registered device
   */
  constructor(private readonly deps: StepUpDeps) {
    deps.log.debug("Entering StepUp.constructor().");
    deps.log.debug("Leaving StepUp.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): StepUpDeps {
    helpers.log.debug("Entering StepUp.defaultDeps().");
    helpers.log.debug("Leaving StepUp.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      monitor: monitor,
      // Required when asked: `device_recognition` is built at 8, before
      // this module, and requires nothing that requires this one.
      currentDevice: function currentDevice(fact: Json): Json {
        helpers.log.debug("Entering currentDevice().");
        helpers.log.debug("Leaving currentDevice().");
        return require('../common/device_recognition').current(fact);
      }
    };
  }

  // -------------------------------------------------------------------------
  // PARSING.
  // -------------------------------------------------------------------------

  // `acr_values` as a list, in the order of preference it was given in, with
  // a repeat dropped. A value outside ACR_VALUE is dropped too and reported
  // in `invalid`, so a caller can refuse rather than quietly ask for less.
  /**
   * Parses `acr_values` into a list in the order of preference given, repeats
   * dropped; values of the wrong shape are dropped and reported.
   *
   * @param text - the space-separated `acr_values`
   * @returns `{ values, invalid }`
   */
  parseAcrValues(text: unknown): ParsedAcrValues {
    const { log } = this.deps;
    log.debug("Entering StepUp.parseAcrValues().");
    const out: ParsedAcrValues = { values: [], invalid: [] };
    String(text === undefined || text === null ? '' : text).split(/\s+/)
      .forEach(function (one) {
        if (!one) {
          return;
        }
        if (!ACR_VALUE.test(one)) {
          out.invalid.push(one);
          return;
        }
        if (out.values.indexOf(one) < 0) {
          out.values.push(one);
        }
      });
    log.debug("Leaving StepUp.parseAcrValues(). " + out.values.length +
              " value(s).");
    return out;
  }

  // `max_age` as a whole number of seconds, or null when absent or not one.
  /**
   * Parses `max_age` as a whole number of seconds.
   *
   * @param value - the `max_age` parameter
   * @returns the seconds, or null when absent or not a whole number
   */
  parseMaxAge(value: unknown): number | null {
    const { log } = this.deps;
    log.debug("Entering StepUp.parseMaxAge().");
    if (value === undefined || value === null ||
        String(value).trim() === '') {
      log.debug("Leaving StepUp.parseMaxAge(). Absent.");
      return null;
    }
    const text = String(value).trim();
    if (!/^\d{1,9}$/.test(text) || Number(text) > MAX_AGE_LIMIT) {
      log.debug("Leaving StepUp.parseMaxAge(). Not a whole number of " +
                "seconds.");
      return null;
    }
    log.debug("Leaving StepUp.parseMaxAge().");
    return Number(text);
  }

  // What an authorization request asks for. `present` is false when it asks
  // for neither, which is every request that does not step up.
  // `registered` (#120) is the client's registration: OpenID Connect
  // Registration section 2's `default_max_age` and `default_acr_values` apply
  // when the request names neither `max_age` nor `acr_values` (or, for the
  // acr, an essential acr claim), which override them.
  /**
   * Reads what an authorization request requires, with the client's registered
   * `default_max_age` and `default_acr_values` applying where the request names
   * neither.
   *
   * @param query - the authorization request's parameters
   * @param registered - the client's registration
   * @returns `{ acrValues, maxAge, present }`, `present` false when nothing is
   *   required
   */
  requirementOf(query: Json, registered?: Json): Requirement {
    const { log } = this.deps;
    log.debug("Entering StepUp.requirementOf().");
    const q = query || {};
    const doc = registered || {};
    const askedAcr = (q.acr_values !== undefined && q.acr_values !== '') ||
                     this.essentialAcrValuesOf(q.claims).length > 0;
    const acr = this.parseAcrValues(askedAcr || !Array.isArray(
      doc.default_acr_values) ? q.acr_values
                              : doc.default_acr_values.join(' '));
    const maxAge = this.parseMaxAge(q.max_age !== undefined &&
                                    q.max_age !== ''
      ? q.max_age
      : (doc.default_max_age !== undefined ? String(doc.default_max_age)
                                           : undefined));
    // OIDC CORE SECTION 5.5.1.1 (#118, 2026-09-22): an `acr` asked for
    // through the claims parameter with `"essential": true` and a `value` or
    // `values` is a requirement — "the Authorization Server MUST return an acr
    // Claim Value that matches one of the requested values", and treat not
    // being able to as an error. Only acr_values drove this before. A
    // VOLUNTARY one is a preference the OP need not meet and is left alone.
    // The values join acr_values' in their order, after them.
    const values = acr.values.slice(0);
    this.essentialAcrValuesOf(q.claims).forEach(function (one) {
      if (values.indexOf(one) < 0) {
        values.push(one);
      }
    });
    log.debug("Leaving StepUp.requirementOf().");
    return {
      acrValues: values,
      maxAge: maxAge,
      present: values.length > 0 || maxAge !== null
    };
  }

  // The acr values a claims request marks essential, from its id_token and
  // userinfo members; [] for none or for a claims request that does not parse
  // (the authorization endpoint refuses that separately, by name).
  /**
   * Returns the acr values a claims request marks essential.
   *
   * @param claims - the claims request, as text or an object
   * @returns the values; [] for none or for one that does not parse
   */
  essentialAcrValuesOf(claims: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering StepUp.essentialAcrValuesOf().");
    let parsed: Json = claims;
    if (typeof claims === 'string') {
      try {
        parsed = JSON.parse(claims);
      } catch (e) {
        log.debug("Caught in StepUp.essentialAcrValuesOf(): " +
                  ((e && e.message) || e));
        // Refused elsewhere as an invalid claims request.
        parsed = null;
      }
    }
    const out: string[] = [];
    ['id_token', 'userinfo'].forEach((member) => {
      const request = parsed && typeof parsed === 'object' && parsed[member]
        ? parsed[member].acr : null;
      if (!request || typeof request !== 'object' ||
          request.essential !== true) {
        return;
      }
      const asked = [].concat(request.values !== undefined ? request.values
        : (request.value !== undefined ? [request.value] : []));
      const usable = this.parseAcrValues(asked.map(String).join(' ')).values;
      usable.forEach(function (one) {
        if (out.indexOf(one) < 0) {
          out.push(one);
        }
      });
    });
    log.debug("Leaving StepUp.essentialAcrValuesOf(). " + out.length + ".");
    return out;
  }

  // What this service's OWN resource server requires, from the two settings.
  // `-1` is "no requirement" for the age, because `0` is a legal one: it
  // means the authentication must have happened this second, which is what
  // OpenID Connect's `max_age=0` means too.
  /**
   * Returns what this service's own resource server requires, from its two
   * settings.
   *
   * @returns `{ acrValues, maxAge }`
   */
  ownResourceRequirement(): Requirement {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering StepUp.ownResourceRequirement().");
    const acr = this.parseAcrValues(config.value('oauth2.stepUpAcrValues'));
    if (acr.invalid.length) {
      // A string setting has no check of its own in `config.js`, so a value
      // that could not sit in a challenge header is reported here, where it
      // is dropped, rather than enforced as a requirement no token could
      // meet.
      log.warn(errorCodes.tag('STS-OAUTH-0508') + 'oauth2.stepUpAcrValues: ' +
               acr.invalid.map(function (one) {
                 return JSON.stringify(one.slice(0, 60));
               }).join(', ') + ' cannot be an acr value (a double quote, a ' +
               'backslash or a control character) and was ignored.');
    }
    const age = Number(config.value('oauth2.stepUpMaxAgeS'));
    const maxAge = isFinite(age) && age >= 0 ? Math.floor(age) : null;
    log.debug("Leaving StepUp.ownResourceRequirement().");
    return {
      acrValues: acr.values,
      maxAge: maxAge,
      present: acr.values.length > 0 || maxAge !== null
    };
  }

  // -------------------------------------------------------------------------
  // WHAT MEETS WHAT.
  // -------------------------------------------------------------------------

  private levelOf(acr: unknown): number {
    const { log } = this.deps;
    log.debug("Entering StepUp.levelOf().");
    log.debug("Leaving StepUp.levelOf().");
    return LEVELS.indexOf(String(acr === undefined || acr === null ? '' :
                                 acr));
  }

  // The level an authentication HAD, for a request on the ladder: its own,
  // and `1` for an `acr` of `phr` or `phrh` (#723), which a sign-in here is
  // never recorded as but a token met through one carries — there was an
  // authentication behind it, and a resource server asking for `1` of such
  // a token is answered by it. Not `mfa`: a passkey alone is one factor.
  private hadLevelOf(acr: unknown): number {
    const { log } = this.deps;
    log.debug("Entering StepUp.hadLevelOf().");
    const level = PhishingResistance.isClass(acr) ? this.levelOf('1')
                                                  : this.levelOf(acr);
    log.debug("Leaving StepUp.hadLevelOf(). " + level);
    return level;
  }

  private amrOf(facts: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering StepUp.amrOf().");
    const amr = facts && facts.amr;
    log.debug("Leaving StepUp.amrOf().");
    return (Array.isArray(amr) ? amr : (amr ? [amr] : [])).map(String);
  }

  // Whether ONE requested value is met by an authentication whose `acr` and
  // `amr` are `facts`. See the header for the three kinds of value.
  /**
   * Tells whether one requested acr value is met by an authentication.
   *
   * @param requested - the requested value
   * @param facts - the authentication's `acr` and `amr`, or a session
   * @returns true when it is met
   */
  meets(requested: string, facts: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering StepUp.meets(). requested=" + requested);
    const had = String((facts && facts.acr) || '');
    // A session is judged by its latest event, never by an acr string
    // it carries (#723). The same string on a token — no `events`
    // array — is that token's evidence and still meets itself.
    if (had && had === requested &&
        !(PhishingResistance.isClass(requested) && facts &&
          Array.isArray(facts.events))) {
      log.debug("Leaving StepUp.meets(). The same value.");
      return true;
    }
    const hadLevel = this.hadLevelOf(had);
    if (PhishingResistance.isClass(requested)) {
      // A SESSION by its latest event's evidence; anything else — a token's
      // claims — by its own `acr` alone, where `phrh` states `phr` too. `amr`
      // `hwk` is not evidence of either (`phishing_resistance.ts`).
      const earned = facts && Array.isArray(facts.events)
        ? PhishingResistance.ofSession(facts)
        : PhishingResistance.ofAcr(had);
      const met = earned.indexOf(requested) >= 0;
      log.debug("Leaving StepUp.meets(). An EAP class; met=" + met);
      return met;
    }
    if (requested === COMPLIANT_DEVICE) {
      const met = hadLevel >= this.levelOf('1') &&
                  this.compliantDeviceOf(facts);
      log.debug("Leaving StepUp.meets(). The device class; met=" + met);
      return met;
    }
    if (KEY_ALIASES.indexOf(requested) >= 0) {
      const met = hadLevel >= this.levelOf('mfa') &&
                  this.amrOf(facts).indexOf('hwk') >= 0;
      log.debug("Leaving StepUp.meets(). A key alias; met=" + met);
      return met;
    }
    const wanted = this.levelOf(requested);
    if (wanted < 0) {
      log.debug("Leaving StepUp.meets(). A value this sign-in does not " +
                "produce.");
      return false;
    }
    log.debug("Leaving StepUp.meets(). Ordered; had " + hadLevel +
              ", wanted " + wanted + ".");
    return hadLevel >= wanted;
  }

  // -------------------------------------------------------------------------
  // WHETHER AN AUTHENTICATION CAME FROM THE PERSON'S OWN COMPLIANT DEVICE
  // (the COMPLIANT_DEVICE class above). `facts` is a SESSION — its latest
  // event's `registeredDevice` and its `user` — or anything else, which
  // carries no device and meets nothing. Never throws: a register that
  // cannot answer is no device.
  // -------------------------------------------------------------------------
  /**
   * Tells whether an authentication came from the person's own compliant
   * registered device. Never throws.
   *
   * @param facts - a session, whose latest event names the device
   * @returns true when it did
   */
  compliantDeviceOf(facts: Json): boolean {
    const { log, config, currentDevice } = this.deps;
    log.debug("Entering StepUp.compliantDeviceOf().");
    const events = facts && Array.isArray(facts.events) ? facts.events : [];
    const last = events.length ? events[events.length - 1] : null;
    let device: Json = last && last.registeredDevice || null;
    if (device && currentDevice) {
      try {
        device = currentDevice(device);
      } catch (e) {
        log.debug("Caught in StepUp.compliantDeviceOf(): " +
                  ((e && e.message) || e));
        device = null;
      }
    }
    const username = String((facts && facts.user && facts.user.username) ||
                            '');
    const met = !!device && !!username && device.ownerKind === 'person' &&
      String(device.ownerName || '') === username &&
      device.compliance === 'compliant' && device.status !== 'compromised' &&
      (config.value('devices.compliantDeviceAttested') !== true ||
       device.attestation === 'attested');
    log.debug("Leaving StepUp.compliantDeviceOf(). " + met);
    return met;
  }

  // The most preferred requested value `facts` meets, or null. With nothing
  // requested, the authentication's own `acr` — which is what every token
  // here carried before this file.
  /**
   * Returns the most preferred requested value an authentication meets; with
   * nothing requested, the authentication's own `acr`.
   *
   * @param acrValues - the requested values, in order of preference
   * @param facts - the authentication's facts
   * @returns the value met, or null
   */
  satisfiedAcr(acrValues: string[] | null | undefined,
               facts: Json): string | null {
    const { log } = this.deps;
    log.debug("Entering StepUp.satisfiedAcr().");
    const wanted = acrValues || [];
    if (!wanted.length) {
      log.debug("Leaving StepUp.satisfiedAcr(). Nothing was requested.");
      return (facts && facts.acr) || null;
    }
    for (let i = 0; i < wanted.length; i++) {
      if (this.meets(wanted[i], facts)) {
        log.debug("Leaving StepUp.satisfiedAcr(). " + wanted[i] + ".");
        return wanted[i];
      }
    }
    log.debug("Leaving StepUp.satisfiedAcr(). None met.");
    return null;
  }

  // Whether the sign-in screen must demand a second factor: every requested
  // value it knows how to produce needs two. `mfa 1` does not — `1` is an
  // acceptable answer, only a less preferred one — and a request naming only
  // values the screen cannot produce (a partner's URN) demands nothing of it.
  /**
   * Tells whether the sign-in screen must demand a second factor: every
   * requested value it can produce needs two.
   *
   * @param acrValues - the requested values
   * @returns true when a second factor is demanded
   */
  demandsSecondFactor(acrValues: string[] | null | undefined): boolean {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering StepUp.demandsSecondFactor().");
    const producible = (acrValues || []).filter(function (one) {
      return self.producible(one);
    });
    const demands = producible.length > 0 &&
      producible.every(function (one) {
        return KEY_ALIASES.indexOf(one) >= 0 ||
          self.levelOf(one) >= self.levelOf('mfa');
      });
    log.debug("Leaving StepUp.demandsSecondFactor(). " + demands);
    return demands;
  }

  // Whether the sign-in screen can produce a value at all: a rung, a key
  // alias, or an EAP class (#723), which a key ceremony at the screen can
  // earn.
  private producible(value: string): boolean {
    const { log } = this.deps;
    log.debug("Entering StepUp.producible().");
    log.debug("Leaving StepUp.producible().");
    return this.levelOf(value) >= 0 || KEY_ALIASES.indexOf(value) >= 0 ||
      PhishingResistance.isClass(value);
  }

  // -------------------------------------------------------------------------
  // WHAT THE SIGN-IN SCREEN MUST DEMAND, AS THE TWO FLAGS
  // `authn.beginAuthentication()` TAKES (2026-09-17, #36 follow-up).
  //
  //   forceMfa   two factors — a password and a second factor.
  //   forceKey   a SECURITY KEY — alone (passwordless), or as the second
  //              factor after a password; a one-time code or a recovery code
  //              does not answer it.
  //
  // Both together are a password AND a key, which is what the RFC 8176 key
  // alias asks for here; `forceKey` alone is WS-Federation's `HardwareToken`
  // demand, which a passwordless key meets (`wsfed.ts`), and EAP's `phr` and
  // `phrh` (#723), which a key ceremony earns as a first factor or as the
  // step after a password. One mechanism —
  // these two flags on the pending sign-in and `HONOURED` on the return —
  // behind every protocol that steps up, rather than a second one per door.
  //
  // `screenDemand(kind)` names the kind: '' (nothing), 'mfa', 'key', or
  // 'mfa+key'. `screenDemandFor(acrValues)` reads it off a request: a flag
  // is forced only when EVERY producible value needs it, since any one of
  // them is an acceptable answer — every value needing two factors is
  // 'mfa', every one a key alias 'mfa+key', every one an EAP class 'key'.
  // `phr mfa` therefore forces neither: a password with a one-time code
  // answers `mfa`, a passkey alone answers `phr`.
  // -------------------------------------------------------------------------
  /**
   * Returns the two flags `authn.beginAuthentication()` takes for a kind of
   * demand.
   *
   * @param kind - '', `mfa`, `key` or `mfa+key`
   * @returns `{ forceMfa, forceKey }`
   */
  screenDemand(kind: string): Json {
    const { log } = this.deps;
    log.debug("Entering StepUp.screenDemand(). " + kind);
    const k = String(kind || '');
    const out = { forceMfa: k === 'mfa' || k === 'mfa+key',
                  forceKey: k === 'key' || k === 'mfa+key' };
    log.debug("Leaving StepUp.screenDemand().");
    return out;
  }

  /**
   * Returns the two flags the sign-in screen needs for a request's acr values.
   *
   * @param acrValues - the requested values
   * @returns `{ forceMfa, forceKey }`
   */
  screenDemandFor(acrValues: string[] | null | undefined): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering StepUp.screenDemandFor().");
    const producibleValues = (acrValues || []).filter(function (one) {
      return self.producible(one);
    });
    if (producibleValues.length && producibleValues.every(function (one) {
      return PhishingResistance.isClass(one);
    })) {
      log.debug("Leaving StepUp.screenDemandFor(). An EAP class: a key.");
      return this.screenDemand('key');
    }
    if (!this.demandsSecondFactor(acrValues)) {
      log.debug("Leaving StepUp.screenDemandFor(). Nothing forced.");
      return this.screenDemand('');
    }
    const producible = producibleValues;
    const keysOnly = producible.every(function (one) {
      return KEY_ALIASES.indexOf(one) >= 0;
    });
    log.debug("Leaving StepUp.screenDemandFor(). keysOnly=" + keysOnly);
    return this.screenDemand(keysOnly ? 'mfa+key' : 'mfa');
  }

  /**
   * Returns the sign-in screen's two flags for a request's `acr_values`
   * together with levels that are each REQUIRED (#432 phase 6, an
   * authorization detail type's acr): either demand forces its flag.
   *
   * @param acrValues - the requested values ("any of")
   * @param required - values every one of which is required
   * @returns `{ forceMfa, forceKey }`
   */
  screenDemandWith(acrValues: string[] | null | undefined,
                   required: string[] | null | undefined): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering StepUp.screenDemandWith().");
    const out = Object.assign({}, this.screenDemandFor(acrValues));
    (required || []).forEach(function (one: string): void {
      const each = self.screenDemandFor([one]);
      out.forceMfa = out.forceMfa || !!each.forceMfa;
      out.forceKey = out.forceKey || !!each.forceKey;
    });
    log.debug("Leaving StepUp.screenDemandWith().");
    return out;
  }

  /**
   * Whether this sign-in must earn `phrh`, so the passkey step can offer
   * only keys whose recorded evidence can (#739). `phrh` alone, or a
   * required detail acr of `phrh`. `phr phrh` is either, and a synced key
   * still answers `phr`, so it is not narrowed away.
   *
   * @param acrValues - the requested values ("any of")
   * @param required - values every one of which is required
   * @returns `phrh`, or ''
   */
  phishingClassFor(acrValues: string[] | null | undefined,
                   required: string[] | null | undefined): string {
    const { log } = this.deps;
    log.debug("Entering StepUp.phishingClassFor().");
    const requiredHardware = (required || []).some(function (one: string) {
      return one === PhishingResistance.PHRH;
    });
    if (requiredHardware) {
      log.debug("Leaving StepUp.phishingClassFor(). A required phrh.");
      return PhishingResistance.PHRH;
    }
    const producible = (acrValues || []).filter((one: string) => {
      return this.producible(one);
    });
    const hardware = producible.length > 0 && producible.every(
      function (one: string) {
        return one === PhishingResistance.PHRH;
      });
    log.debug("Leaving StepUp.phishingClassFor(). " +
              (hardware ? "phrh" : "not only phrh"));
    return hardware ? PhishingResistance.PHRH : '';
  }

  private nowSec(): number {
    const { log } = this.deps;
    log.debug("Entering StepUp.nowSec().");
    log.debug("Leaving StepUp.nowSec().");
    return Math.floor(Date.now() / 1000);
  }

  // -------------------------------------------------------------------------
  // THE AUTHORIZATION ENDPOINT'S QUESTION: does the session in hand answer
  // this request, and if not, may the person be sent to sign in again?
  //
  // `options.honoured` is the round-trip marker (see the header);
  // `options.windowS` how long a sign-in may take, which widens `max_age` on
  // the return leg only; `options.required` (#432 phase 6) values EVERY one
  // of which must be met as well — an authorization detail type's acr —
  // whose shortfall is reason `required_acr` with `missing`. Answers:
  //
  //   { met: true, acr }                        issue, carrying `acr`
  //   { met: false, reason, retry: true }       sign in again
  //   { met: false, reason, retry: false }      refuse
  //
  // `reason` is `max_age` or `acr`, and is the age when both fail: that is
  // the one a fresh sign-in is sure to cure, so it is the one to name.
  // -------------------------------------------------------------------------
  /**
   * Tells the authorization endpoint whether the session in hand answers a
   * request, and if not whether the person may be sent to sign in again.
   *
   * @param requirement - what the request requires
   * @param session - the sign-on session
   * @param options - `honoured`, the round-trip marker, and `windowS`, how long
   *   a sign-in may take
   * @returns `{ met: true, acr }`, or `{ met: false, reason, retry }` with
   *   `reason` `max_age` or `acr`
   */
  assessSession(requirement: Requirement | null | undefined, session: Json,
                options?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering StepUp.assessSession().");
    const opts = options || {};
    const need = requirement || { acrValues: [], maxAge: null };
    const facts = session || {};
    const authTime = Number(facts.authTime || facts.auth_time) || 0;
    const now = opts.now || this.nowSec();
    const elapsed = authTime ? now - authTime : Infinity;
    let allowed = need.maxAge;
    if (allowed !== null && opts.honoured) {
      allowed = Math.max(allowed, Number(opts.windowS) || 0);
    }
    const ageMet = need.maxAge === null || elapsed <= allowed;
    let acr = this.satisfiedAcr(need.acrValues, facts);
    const acrMet = !need.acrValues.length || acr !== null;
    // EVERY VALUE `options.required` NAMES MUST BE MET TOO (#432 phase 6):
    // the access-type catalogue's acr for each authorization detail type a
    // request carries — required ALL, where `acr_values` is "any of".
    const required: string[] = Array.isArray(opts.required) ? opts.required
                                                            : [];
    const self = this;
    const requiredMissing = required.filter(function (one: string) {
      return !self.meets(one, facts);
    });
    if (ageMet && acrMet && requiredMissing.length) {
      log.debug("Leaving StepUp.assessSession(). A detail type's acr is " +
                "not met: " + requiredMissing.join(' '));
      return { met: false, reason: 'required_acr', retry: !opts.honoured,
               acr: acr, elapsed: elapsed, missing: requiredMissing };
    }
    if (ageMet && acrMet && required.length) {
      // WHAT THE TOKEN SAYS WAS MET: the most preferred requested value that
      // ALSO expresses every required level, so a resource server reading
      // the token's `acr` sees a level the details' types accept; where no
      // requested value does, the session's own `acr`, which met them all.
      const facing = need.acrValues.filter(function (value: string) {
        return self.meets(value, facts) && required.every(function (one) {
          return self.meets(one, Object.assign({}, facts, { acr: value }));
        });
      })[0];
      // AND WHERE THE SESSION'S OWN `acr` DOES NOT STATE THEM AS A TOKEN'S
      // WOULD (#723) — a passkey session is `acr` `1`, and a token carrying
      // `1` would be refused `phr` at the token endpoint's detail check —
      // the first REQUIRED value that, carried, states every one of them.
      const states = function states(value: string): boolean {
        log.debug("Entering states().");
        log.debug("Leaving states().");
        return required.every(function (one) {
          return self.meets(one, { acr: value });
        });
      };
      const own = facts.acr || null;
      acr = facing || (own && states(own) ? own
        : (required.filter(states)[0] || own));
    }
    if (ageMet && acrMet) {
      log.debug("Leaving StepUp.assessSession(). Met, acr=" + acr);
      return { met: true, acr: acr, elapsed: elapsed };
    }
    const reason = ageMet ? 'acr' : 'max_age';
    // WHAT THE SESSION DID EARN of the EAP classes (#723), for the refusal
    // to say why a `phrh` request on a `phr` sign-in was not met.
    const earned = PhishingResistance.ofSession(facts);
    log.debug("Leaving StepUp.assessSession(). Not met (" + reason +
              "), honoured=" + !!opts.honoured);
    return { met: false, reason: reason, retry: !opts.honoured, acr: acr,
             elapsed: elapsed,
             earned: earned.length ? earned[earned.length - 1] : '',
             hardwareShortfall: earned.length
               ? PhishingResistance.hardwareShortfallOf(facts) : '' };
  }

  // The refusal an authorization request that cannot be met is answered
  // with, as `{ error, description }` with its code under the Symbol.
  /**
   * Builds the refusal for an authorization request whose requirement cannot be
   * met: `login_required` under `prompt=none`, and otherwise
   * `unmet_authentication_requirements`.
   *
   * @param requirement - what the request required
   * @param assessed - `assessSession()`'s answer
   * @param promptNone - true when the request carried `prompt=none`
   * @returns `{ error, description }` with its code under the Symbol
   */
  unmetRefusal(requirement: Requirement | null | undefined, assessed: Json,
               promptNone?: unknown): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering StepUp.unmetRefusal().");
    const need = requirement || { acrValues: [], maxAge: null };
    const said = assessed || {};
    let out = null;
    if (promptNone) {
      out = errorCodes.mark({
        error: 'login_required',
        description: (said.reason === 'max_age'
          ? 'The session authenticated ' + said.elapsed + ' seconds ago ' +
            'and max_age is ' + need.maxAge
          : 'The session\'s authentication does not meet acr_values "' +
            need.acrValues.join(' ') + '"') +
          ', so the person must sign in again, and prompt=none forbids ' +
          'showing the sign-in screen.'
      }, 'STS-OAUTH-0502');
    } else if (said.reason === 'required_acr') {
      out = errorCodes.mark({
        error: 'unmet_authentication_requirements',
        description: 'RFC 9470 section 5: the authorization_details carry ' +
          'types whose resource servers require authentication level ' +
          (said.missing || []).join(' ') + ' (every one, not any of them), ' +
          'and the authentication performed does not meet it. The person ' +
          'was asked to sign in again once.'
      }, 'STS-OAUTH-0936');
    } else if (said.reason === 'max_age') {
      out = errorCodes.mark({
        error: 'unmet_authentication_requirements',
        description: 'The person was asked to sign in again because ' +
          'max_age is ' + need.maxAge + ', and the session that came back ' +
          'authenticated ' + said.elapsed + ' seconds ago — a sign-in that ' +
          'did not start a new authentication.'
      }, 'STS-OAUTH-0501');
    } else if (need.acrValues.indexOf(PhishingResistance.PHRH) >= 0 &&
               need.acrValues.every(function (one) {
                 return one === PhishingResistance.PHRH ||
                   one === PhishingResistance.PHR;
               }) && said.earned === PhishingResistance.PHR) {
      out = errorCodes.mark({
        error: 'unmet_authentication_requirements',
        description: 'OpenID Connect EAP ACR Values 1.0: phrh was ' +
          'requested, and the authentication was phishing-resistant (phr) ' +
          'without evidence that its key is hardware-protected: ' +
          (said.hardwareShortfall || 'no trusted attestation') + '. phrh ' +
          'is met by a passkey whose attestation this realm trusts and ' +
          'whose backup-eligible flag is clear.'
      }, 'STS-OAUTH-0971');
    } else if (need.acrValues.length && need.acrValues.every(function (one) {
      return PhishingResistance.isClass(one);
    })) {
      out = errorCodes.mark({
        error: 'unmet_authentication_requirements',
        description: 'OpenID Connect EAP ACR Values 1.0: ' +
          need.acrValues.join(' ') + ' was requested, and the ' +
          'authentication performed was not phishing-resistant. phr is ' +
          'met by signing in with a passkey or security key already ' +
          'registered (alone or after a password) or with a TLS client ' +
          'certificate — not by a password, a one-time code, an emailed ' +
          'code or link, or a recovery code, nor by a key enrolled in the ' +
          'same sign-in on the strength of a password; phrh by such a ' +
          'passkey whose attestation this realm trusts and whose ' +
          'backup-eligible flag is clear.'
      }, 'STS-OAUTH-0970');
    } else {
      out = errorCodes.mark({
        error: 'unmet_authentication_requirements',
        description: 'RFC 9470 section 5: acr_values "' +
          need.acrValues.join(' ') + '" were requested and the ' +
          'authentication performed does not meet any of them. This ' +
          'service produces ' + LEVELS.join(', ') + ' (ordered, so a ' +
          'stronger one meets a weaker request); ' + COMPLIANT_DEVICE +
          ' is met by a sign-in from the person\'s own compliant ' +
          'registered device; phr by a passkey, a security key or a TLS ' +
          'client certificate, and phrh by a passkey with a trusted ' +
          'attestation that is not backup-eligible (OpenID Connect EAP ACR ' +
          'Values 1.0); hwk by a password with a security key; any other ' +
          'value only by a sign-in that reports exactly that acr.'
      }, 'STS-OAUTH-0500');
    }
    log.debug("Leaving StepUp.unmetRefusal(). " + out.error);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE RESOURCE SERVER'S QUESTION: do the claims of a presented access token
  // meet this resource's requirement? Null when they do. Otherwise
  // `{ error: 'insufficient_user_authentication', description, reason }` with
  // its code under the Symbol, which `challengeHeader()` turns into section
  // 3's header.
  //
  // **A TOKEN WITH NO `auth_time` DOES NOT MEET A `max_age`**, and one with
  // no `acr` does not meet `acr_values`: RFC 9068 section 2.2.1 has them
  // absent where no authentication is behind the grant, and "not known" is
  // not "recent enough". A client_credentials token therefore cannot reach a
  // resource that requires either, which is the resource's statement to make.
  //
  // **NO CLOCK SKEW IS ALLOWED ON THE AGE.** `oauth2.clockSkewS` is an
  // allowance between two clocks on `exp` and `nbf`; `auth_time` was written
  // by this service's own clock, and thirty seconds' grace on `max_age=5`
  // would be a requirement nobody made.
  // -------------------------------------------------------------------------
  /**
   * Tells a resource server whether a presented access token's claims meet its
   * requirement. A token with no `auth_time` or `acr` does not meet one, and no
   * clock skew is allowed on the age.
   *
   * @param requirement - the resource's requirement
   * @param claims - the token's verified claims
   * @param options - the caller's options, such as the time to compare with
   * @returns null when met, or `{ error: 'insufficient_user_authentication',
   *   description, reason }` with its code under the Symbol
   */
  tokenRefusal(requirement: Requirement | null | undefined, claims: Json,
               options?: Json): Json | null {
    const { log, errorCodes } = this.deps;
    log.debug("Entering StepUp.tokenRefusal().");
    const need = requirement || { acrValues: [], maxAge: null };
    if (!need.present) {
      log.debug("Leaving StepUp.tokenRefusal(). No requirement.");
      return null;
    }
    const c = claims || {};
    const now = (options && options.now) || this.nowSec();
    const authTime = Number(c.auth_time) || 0;
    if (need.maxAge !== null &&
        (!authTime || now - authTime > need.maxAge)) {
      log.debug("Leaving StepUp.tokenRefusal(). Too old, or no auth_time.");
      return errorCodes.mark({
        error: 'insufficient_user_authentication',
        reason: 'max_age',
        description: authTime
          ? 'More recent authentication is required: this resource ' +
            'accepts an authentication at most ' + need.maxAge +
            ' seconds old, and this token\'s was ' + (now - authTime) +
            ' seconds ago.'
          : 'More recent authentication is required, and this token ' +
            'carries no auth_time — no authentication event is behind it.'
      }, 'STS-OAUTH-0504');
    }
    if (need.acrValues.length &&
        this.satisfiedAcr(need.acrValues,
                          { acr: c.acr, amr: c.amr }) === null) {
      log.debug("Leaving StepUp.tokenRefusal(). The acr does not meet it.");
      return errorCodes.mark({
        error: 'insufficient_user_authentication',
        reason: 'acr',
        description: 'A different authentication level is required: this ' +
          'resource accepts ' + need.acrValues.join(', ') + ', and this ' +
          'token\'s acr is ' + (c.acr ? '"' + c.acr + '"' : 'absent') + '.'
      }, 'STS-OAUTH-0503');
    }
    log.debug("Leaving StepUp.tokenRefusal(). Met.");
    return null;
  }

  // Section 3's challenge. The two auth-params are sent together whenever the
  // resource requires both — section 3 allows it, and a client that stepped
  // up for one and was challenged again for the other would have been told
  // half. `description` is the refusal's; a double quote in it would end the
  // quoted-string, so each is replaced, and a backslash escaped.
  /**
   * Builds section 3's `WWW-Authenticate` challenge, naming every requirement
   * the resource has.
   *
   * @param scheme - `Bearer` or `DPoP`
   * @param requirement - the resource's requirement
   * @param description - the refusal's description
   * @returns the header value
   */
  challengeHeader(scheme: string, requirement: Requirement | null | undefined,
                  description?: string): string {
    const { log } = this.deps;
    log.debug("Entering StepUp.challengeHeader().");
    const need = requirement || { acrValues: [], maxAge: null };
    const quoted = function (text) {
      log.debug("Entering quoted().");
      log.debug("Leaving quoted().");
      return '"' + String(text).replace(/[\r\n]+/g, ' ')
        .replace(/\\/g, '\\\\').replace(/"/g, '\'') + '"';
    };
    const parts = ['error="insufficient_user_authentication"'];
    if (description) {
      parts.push('error_description=' + quoted(description));
    }
    if (need.acrValues.length) {
      parts.push('acr_values=' + quoted(need.acrValues.join(' ')));
    }
    if (need.maxAge !== null) {
      parts.push('max_age=' + quoted(String(need.maxAge)));
    }
    log.debug("Leaving StepUp.challengeHeader().");
    return (scheme === 'DPoP' ? 'DPoP' : 'Bearer') + ' ' + parts.join(', ');
  }

  // Counted per client on the monitoring page. Never throws, which is the
  // monitor's own guarantee.
  /**
   * Counts a step-up event against a client on the monitoring page. Never
   * throws.
   *
   * @param clientId - the client
   * @param event - the monitor event
   * @param detail - the event's detail, such as its error
   */
  record(clientId: string, event: string, detail?: Json): void {
    const { log, monitor } = this.deps;
    log.debug("Entering StepUp.record(). event=" + event);
    monitor.record(clientId, event, detail);
    log.debug("Leaving StepUp.record().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<StepUp>(
  'oauth-oidc/step_up',
  () => new StepUp(StepUp.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * RFC 9470, the OAuth 2.0 Step Up Authentication Challenge Protocol, for the
 * authorization endpoint and the resource servers here.
 *
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  StepUp: StepUp,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: StepUp): void => slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  LEVELS: StepUp.LEVELS,
  COMPLIANT_DEVICE: StepUp.COMPLIANT_DEVICE,
  EAP_CLASSES: StepUp.EAP_CLASSES,
  SUPPORTED: StepUp.SUPPORTED,
  KEY_ALIASES: StepUp.KEY_ALIASES,
  HONOURED: StepUp.HONOURED,
  ACR_VALUE: StepUp.ACR_VALUE,
  MAX_AGE_LIMIT: StepUp.MAX_AGE_LIMIT,
  parseAcrValues: slot.forward('parseAcrValues'),
  parseMaxAge: slot.forward('parseMaxAge'),
  requirementOf: slot.forward('requirementOf'),
  ownResourceRequirement: slot.forward('ownResourceRequirement'),
  meets: slot.forward('meets'),
  compliantDeviceOf: slot.forward('compliantDeviceOf'),
  satisfiedAcr: slot.forward('satisfiedAcr'),
  demandsSecondFactor: slot.forward('demandsSecondFactor'),
  screenDemand: slot.forward('screenDemand'),
  screenDemandFor: slot.forward('screenDemandFor'),
  screenDemandWith: slot.forward('screenDemandWith'),
  // `phrh` only when it is the only answer (#739).
  phishingClassFor: slot.forward('phishingClassFor'),
  assessSession: slot.forward('assessSession'),
  unmetRefusal: slot.forward('unmetRefusal'),
  tokenRefusal: slot.forward('tokenRefusal'),
  challengeHeader: slot.forward('challengeHeader'),
  record: slot.forward('record')
};
