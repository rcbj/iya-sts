// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk/risk_engine.ts
//
// ===========================================================================
// ASSESSING ONE SIGN-IN (#62 P2, 2026-09-23). OBSERVE ONLY.
//
// `authn/authn.ts` hands every authentication event that starts or
// re-authenticates a session here, AFTER the session exists and without
// waiting: in P2 nothing is decided by a score. What happens to one sign-in,
// in order:
//
//   1. ENRICHED: what the active datasets say about the address
//      (`risk_datasets.lookup()` — country, ASN, the lists it is on, and the
//      attributions those providers' terms ask for).
//   2. THE DEVICE, from the `User-Agent` read in memory and dropped: browser
//      and major version, operating system, device type (`bowser`, MIT), and
//      whether it is an automated client (`isbot`, Unlicense). The header
//      itself is never kept; the event's `uaFingerprint` is what stands for
//      it.
//   3. SCORED by the Freeman et al. port (`risk_model.ts`) against this
//      person's history and the realm's, both read from
//      `sts_risk_feature_counts` BEFORE this sign-in is counted — the
//      notebook's order. A first sign-in is not scored.
//   4. THE EVALUATORS: the signals the model does not see, each a factor on
//      the score (SIGNALS below) — an address on a Tor, reputation or
//      operator list, an automated client, a TLS stack this person has never
//      used, recent refused passwords for this person or from this network,
//      and (#164 phase 5) what the device register says about the device
//      that proved the sign-in — compromised, not compliant, missing for a
//      person who registered one, or theirs and compliant, which LOWERS the
//      score. The person's own registered device is then the `device`
//      history feature, and after the sign-in it takes the sign-in's level
//      (`setDeviceLevel()`).
//   5. A LEVEL: LOW, MEDIUM or HIGH — CAEP's own words — by
//      `risk.mediumScorePercent` and `risk.highScorePercent`; UNSCORED for a
//      first sign-in with nothing else to say.
//   6. RECORDED: an `sts_risk_assessments` row with every value that went in,
//      the dataset versions that answered, the signals and the score; the
//      counts moved on; the person's standing and the session's context
//      replaced.
//
// **THE ADDRESS IS NEVER A FEATURE VALUE AS IT STANDS**: it enters the
// history as a keyed digest (`keystore.keyedDigest()`), the network as its
// ASN, and the assessment holds it sealed and as a prefix — the plan's §7
// rule, and `risk_store.ts`'s: history goes to the database only where it can
// be sealed.
//
// **A FAILURE HERE IS NEVER A FAILED SIGN-IN.** `assess()` is not awaited by
// the door, never rejects, and logs STS-RISK-0013 when it could not finish.
// ===========================================================================

import bunyan = require('bunyan');
import bowser = require('bowser');
import isbotModule = require('isbot');
import config = require('../common/config');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import riskStore = require('./risk_store');
// A LEAF beside the store (config, error codes, the store): only its
// replayed-code door is read here.
import riskFailures = require('./risk_failures');
import riskDatasets = require('./risk_datasets');
import riskModel = require('./risk_model');
import cacheRegistry = require('../common/cache_registry');

const log = bunyan.createLogger({ name: 'sts-risk-engine' });
config.registerLogger(log);

type Json = any;

// ---------------------------------------------------------------------------
// THE EVALUATORS' FACTORS. Each multiplies the score when its signal is
// present; a factor below 1 is evidence FOR the sign-in (an operator's allow
// list). They are this service's first calibration, deliberately round and
// deliberately visible: P2 observes, and the Monitoring page shows every
// assessment's signals, so what they should be is something to read off the
// record before P3 lets anything be decided by them.
// ---------------------------------------------------------------------------
/**
 * The evaluators' signals, each with the factor that multiplies the score
 * when it is present; a factor below 1 is evidence for the sign-in.
 */
const SIGNALS: Record<string, Json> = {
  'tor-exit': { factor: 5, what: 'the address is a Tor exit' },
  'reputation': { factor: 5,
    what: 'the address is on the IP reputation list' },
  // ×20 since #226 (2026-09-26); it was ×50, HIGH on its own for anybody
  // whatever their history said, and one bogon on a list put a whole NAT's
  // population there at once. ×20 is still HIGH over a model of even odds.
  'operator-deny': { factor: 20,
    what: 'the address is on this realm\'s operator deny list' },
  'operator-allow': { factor: 0.2,
    what: 'the address is on this realm\'s operator allow list' },
  'automated-client': { factor: 10,
    what: 'the User-Agent is an automated client\'s' },
  'new-tls-stack': { factor: 2,
    what: 'a TLS client (JA4) this person has not signed in with before' },
  // #62 P6, only where the realm turned `risk.fingerprinting` on.
  'new-device': { factor: 2,
    what: 'a browser (by its fingerprint) this person has not signed in ' +
          'from before' },
  'account-failures': { factor: 3,
    what: 'refused passwords for this person in the last hour' },
  'network-failures': { factor: 3,
    what: 'refused passwords from this network in the last hour' },
  // #565: consumer providers make an account cheap — anybody with a
  // provider account signs up by signing in — so a network creating many
  // in an hour is evidence about every sign-in from it, as refused
  // passwords are. An ADDRESS signal: capped in a known context, and not
  // counted for a network the operator allow-listed.
  'network-signups': { factor: 3,
    what: 'accounts created by federated sign-ins from this network in the ' +
          'last hour' },
  // #565: a federation relationship this person has never signed in
  // through. Waits for risk.minimumHistory, as new-device does.
  'new-federated-provider': { factor: 2,
    what: 'a federation partner or provider this person has not signed in ' +
          'through before' },
  // #565: the operator's own weight on ONE relationship, from a
  // `federation:<id>=<factor>` entry in risk.signalFactors. Its factor is
  // that entry's, so this row's is only the default nothing applies.
  'federated-provider-weight': { factor: 1,
    what: 'the operator\'s factor for this federation relationship' },
  // #62 P5: the FIDO Metadata Service says the security key's MODEL was
  // revoked, or its keys can be extracted or its user verification bypassed.
  // A key from such a model proves possession of something anybody may hold.
  // #62 P6: the person said, on /portal/sign-ins, that a sign-in of theirs
  // was NOT them. Not a factor on a score — it sets their standing to HIGH
  // outright — and named so the risk-response policy can tell RISC the
  // credential used is compromised.
  'reported-not-me': { factor: 1,
    what: 'the person reported a sign-in as not theirs' },
  // #231: ALSO a security key whose signature counter went BACKWARDS —
  // WebAuthn Level 3 section 6.1.1's sign of a cloned authenticator, found
  // by `credentials.ts` and handed here by `noteAuthenticatorCompromise()`,
  // which sets the person's standing to HIGH as `reported-not-me` does.
  'authenticator-compromised': { factor: 50,
    what: 'the security key\'s model is reported revoked or compromised in ' +
          'the FIDO metadata, or the key\'s signature counter went ' +
          'backwards (a clone)' },
  // #231: a one-time code from an authenticator app presented a SECOND
  // time for this person in the last hour (`credentials.ts`,
  // STS-AUTHN-0106). RFC 6238 section 5.2 forbids accepting it, and it was
  // refused; what it says about the person is weak — somebody who pressed
  // submit twice looks exactly like somebody who watched the code being
  // typed — so it is a signal and a small factor, never a Security Event
  // Token (rcbj's decision on #231), and never HIGH on its own.
  'totp-replay': { factor: 2,
    what: 'a one-time code was presented again for this person in the last ' +
          'hour' },
  // -------------------------------------------------------------------------
  // THE REGISTERED DEVICE (#164 decision 4, phase 5, 2026-09-26): what the
  // device register says about the device that proved this sign-in —
  // recognised by one of its keys (`common/device_recognition.ts`) and
  // recorded on the authentication event before the engine is asked.
  //
  //   * `compromised-device` (×50, HIGH on its own, as
  //     `authenticator-compromised` is): the device is marked compromised.
  //     The floor, not the factor alone, is what makes it HIGH once a
  //     model score is below 0.2. A compromise ends every session the
  //     device authenticated and revokes its certificates and secret, but
  //     its JWK and WebAuthn keys still prove the device — they belong to
  //     the hardware — so a sign-in from it is still possible, and is
  //     exactly the one to refuse.
  //   * `non-compliant-device` (×3, the refused-password weight): an MDM, a
  //     posture feed or an administrator says the device does not meet the
  //     organisation's policy. Evidence, so it applies however new the
  //     person is.
  //   * `unregistered-device` (×2, `new-device`'s weight): NO device of this
  //     person's was recognised — none at all, or one owned by somebody
  //     else. SCOPED so it does not fire on everybody in a realm that has
  //     no devices: only for a person who has REGISTERED one (`devices.
  //     holdsAny()`, an index lookup), or in a realm that says it expects
  //     every person to (`devices.expectRegistered`). A person who never
  //     registered a device signing in from a browser is the ordinary case,
  //     and a signal that fired on every ordinary case would only move
  //     every score by the same factor, which is calibration noise and not
  //     evidence. And it waits for `risk.minimumHistory`, as `new-device`
  //     does: it is an ABSENCE, and an absence says nothing about somebody
  //     the model cannot score yet — without that, a device owner's second
  //     sign-in from a laptop would be MEDIUM on this alone and asked for a
  //     second factor.
  //   * `compliant-attested-device` (×0.5) and `compliant-device` (×0.8):
  //     the person's OWN device, compliant, not compromised — attested (a
  //     verifier checked a statement about the key's hardware) or
  //     self-asserted. LOWERING factors, as `operator-allow` (×0.2) already
  //     is: the model is a likelihood ratio and the evaluators multiply it,
  //     so a factor below 1 is evidence FOR the sign-in with no new
  //     machinery. The self-asserted one lowers less, because what vouches
  //     for it is only the enrolment that proved the key. Neither ever
  //     makes a sign-in scored on its own (see `LOWERING_ONLY`), and
  //     neither is weighed against a compromise: a compromised device is
  //     never "compliant" here, whatever its compliance says.
  // -------------------------------------------------------------------------
  'compromised-device': { factor: 50,
    what: 'the registered device that proved the sign-in is marked ' +
          'compromised' },
  // A REMEMBERED BROWSER'S COOKIE (#265) — a bearer token, so what is odd
  // about it is evidence. A copy is as bad as a compromised device (it made
  // one); somebody else's cookie, or the cookie in another browser than it
  // was bound to, is doubled like an unregistered device.
  'browser-token-replayed': { factor: 50,
    what: 'a remembered browser presented an older token than its device ' +
          'holds: the cookie was copied, and the device is now compromised' },
  'browser-token-foreign': { factor: 2,
    what: 'the browser carries another person\'s remembered-browser cookie' },
  'browser-context-changed': { factor: 2,
    what: 'a remembered browser\'s cookie arrived from a different browser ' +
          'or operating system than it was bound to' },
  'non-compliant-device': { factor: 3,
    what: 'the registered device that proved the sign-in is not compliant' },
  'unregistered-device': { factor: 2,
    what: 'no registered device of this person\'s was recognised, and they ' +
          'have registered one (or the realm expects every person to)' },
  'compliant-attested-device': { factor: 0.5,
    what: 'the person\'s own registered device, compliant and attested' },
  'compliant-device': { factor: 0.8,
    what: 'the person\'s own registered device, compliant and ' +
          'self-asserted' }
};

// THE DOOR A REPLAYED ONE-TIME CODE IS RECORDED UNDER (#231), in the
// failures register (`risk_failures.ts` argues it). Counted as `totp-replay`
// and NOT as a refused password: the two password signals leave this door
// out, so a replay is never read as a guessed password.
const TOTP_REPLAY_DOOR = riskFailures.TOTP_REPLAY_DOOR;
const FEDERATED_SIGNUP_DOOR = riskFailures.FEDERATED_SIGNUP_DOOR;
// What the password signals leave out of their counts: neither door is a
// refused password.
const NOT_PASSWORD_DOORS = [TOTP_REPLAY_DOOR, FEDERATED_SIGNUP_DOOR,
                            riskFailures.AGENT_DOOR];

// THE SIGNALS THAT ONLY LOWER A SCORE and do not, alone, make an UNSCORED
// sign-in scored (#164 phase 5). A first sign-in with nothing else to say is
// UNSCORED so that nothing is decided on no evidence; "it came from the
// person's compliant device" is evidence FOR it, and a level of LOW
// manufactured from that alone would be the first standing the risk-response
// policy announces for every new device owner.
const LOWERING_ONLY = ['compliant-attested-device', 'compliant-device',
  // An operator's weight on a relationship (#565) is not evidence either way.
  'federated-provider-weight'];

// EVERY SIGNAL THE REGISTERED DEVICE DECIDES (#259) — what
// `deviceSignals()` can answer, and so what `amend()` takes off an
// assessment before it puts the device's own answer on.
const DEVICE_SIGNALS = ['browser-token-replayed', 'compromised-device',
                        'non-compliant-device', 'browser-token-foreign',
                        'browser-context-changed', 'unregistered-device',
                        'compliant-attested-device', 'compliant-device'];

// How many refused passwords in the last hour make a signal of each kind:
// `risk.accountFailureThreshold` (5) and `risk.networkFailureThreshold`
// (20), read per assessment. They were constants until 2026-09-23, when the
// suite's own deliberate wrong passwords — every job from one /24 — put
// `network-failures` on every first sign-in in the default realm.
const accountFailureThreshold = function (): number {
  return Number(config.value('risk.accountFailureThreshold'));
};
const networkFailureThreshold = function (): number {
  return Number(config.value('risk.networkFailureThreshold'));
};
// Accounts federated sign-ins from one network may create in an hour before
// `network-signups` (#565). Read on every assessment, so no log pair.
const networkSignupThreshold = function (): number {
  return Number(config.value('risk.networkSignupThreshold'));
};
// HOW MANY EARLIER SIGN-INS A PERSON NEEDS BEFORE THE MODEL SCORES THEM
// (`risk.minimumHistory`, 5; 2026-09-23). The Freeman et al. model compares a
// sign-in with this person's history, and with one or two earlier sign-ins
// that history is mostly the population's prior: a new person's second
// sign-in came out MEDIUM because everybody else shares their network and
// browser, and the issuance policy asked for a security key. Fewer sign-ins
// than this are UNSCORED, as a first sign-in always was, and the two NOVELTY
// signals (`new-device`, `new-tls-stack`) wait for the same history, because
// "not seen before" says nothing about somebody seen once. The EVIDENCE
// signals — a list, an automated client, refused passwords, a compromised
// security key — still apply however new the person is.
const minimumHistory = function (): number {
  return Math.max(1, Number(config.value('risk.minimumHistory')) || 1);
};

// ---------------------------------------------------------------------------
// THE SIGNALS THAT ARE ABOUT THE ADDRESS AND NOTHING ELSE (#226,
// 2026-09-26): a list the address is on, and the refused passwords from its
// network. What they have in common is that every person behind one NAT, one
// proxy or one container bridge shares them — so one listed address, or one
// person mistyping twenty times, is a signal on EVERYBODY there at once. That
// is how #226 refused every sign-in to the service, the console's included:
// the address was the Docker bridge, 172.29.0.1, and a loaded block list
// carried the bogons, 172.16.0.0/12 among them.
//
// Two rules read this set:
//
//   * A KNOWN CONTEXT CAPS THEM AT MEDIUM. A person with at least
//     `risk.minimumHistory` earlier sign-ins from this very address AND this
//     very browser (by its fingerprint) is somebody the address evidence is
//     least likely to be about: it can ask them for a step-up, and it cannot
//     refuse them. The evidence about the CREDENTIAL — refused passwords for
//     this person, a compromised security key, a sign-in they said was not
//     them, an automated client — is not capped, because none of it is
//     shared by a network.
//   * `risk.listsMatchSpecialPurpose` off makes a LIST signal inapplicable
//     to a loopback, private, link-local or reserved address — below. The
//     reputation list never applies to one, whatever it says (#3003).
// ---------------------------------------------------------------------------
const ADDRESS_SIGNALS = ['tor-exit', 'reputation', 'operator-deny',
                         'network-failures', 'network-signups'];

// The lists whose match RAISES risk. The operator's allow list lowers it,
// and is not set aside for a special-purpose address: an operator vouching
// for their own private network is saying exactly what they mean.
const RAISING_LISTS = ['tor-exit', 'reputation', 'operator-deny'];

// THE LIST NEVER COUNTED FOR A SPECIAL-PURPOSE ADDRESS, whatever
// `risk.listsMatchSpecialPurpose` says (#3003, rcbj 2026-12-19: "The
// default settings should allow risk scoring data to be loaded and basic
// functionality to work without changes."). FireHOL's level 1 — the list
// the catalogue suggests — carries the full bogons, 10/8, 172.16/12 and
// 192.168/16 among them, so with the setting at its default every sign-in
// from a corporate LAN, a VPN concentrator or a compose network scored
// reputation ×5, and a person's FIRST sign-in in a product lab was refused.
// A bogon on a reputation list is there for spoofed traffic on the public
// internet; a connection from a private address that reached this service
// came across the operator's own network, and the list says nothing about
// the person on it. The Tor list never names such an address, and the
// operator's deny list says what the operator means, so both keep the
// setting.
const NEVER_SPECIAL_PURPOSE_LISTS = ['reputation'];
import RiskProperties = require('./properties');
const HOUR_MS = RiskProperties.HOUR_MS;
const UNREAD_STANDING_MS = RiskProperties.UNREAD_STANDING_MS;
const OWED_EVERY_MS = RiskProperties.OWED_EVERY_MS;
const OWED_PAGE = RiskProperties.OWED_PAGE;
const OWED_FIRST_ATTEMPT_MS = RiskProperties.OWED_FIRST_ATTEMPT_MS;

// The population's subject in `sts_risk_feature_counts`.
const POPULATION = '*';

// ---------------------------------------------------------------------------
// THE REALM'S USER COUNT, KEPT FOR A WHILE (#779, 2026-10-21). `historyOf()`
// asked the store at every sign-in how many people have EVER signed in to
// the realm — a `count(*)` over one row per person, the denominator of the
// model's smoothing term (`risk_model.ts`, "1 / number of users"). On 8081
// it was postgres's busiest statement, 3.8 ms at 151,376 people and growing
// with each one, on every sign-in's path. A number that moves by one per
// new person and enters the score as 1/n does not need to be exact to the
// second, so it is kept per realm for `risk.populationUsersCacheS` (0: asked
// every time, as before) — and asked ONCE however many sign-ins want it at
// the moment it is due, rather than once each.
//
// **AND A SIGN-IN NEVER WAITS FOR IT ONCE ONE IS HELD (#1074, 2026-10-28).**
// Past its time the held count is answered and counted again behind it; on
// 8081 (a million people) the sign-in that found it due waited 9.6 s for a
// cold scan. Only a realm's first count is waited for.
//
// **ONLY FOR A REALM OF AT LEAST `POPULATION_KEPT_FROM` PEOPLE.** Below that
// the scan is a few rows, and the count is a large part of each score: a
// realm's first sign-ins are what the smoothing is for, and a count held at
// 0 for a minute leaves every one of them with no population history at all
// (`tests/risk_engine.js` C2, H1). The count is asked every time until it
// reaches the bound, and kept once it has.
// ---------------------------------------------------------------------------
const POPULATION_KEPT_FROM = RiskProperties.POPULATION_KEPT_FROM;
interface HeldUsers {
  n: number;
  at: number;
  pending: Promise<number> | null;
}
const populationUsers = new Map<string, HeldUsers>();
const populationUsersCount = cacheRegistry.register({
  name: 'risk.population-users',
  title: 'Risk scoring: each realm\'s user count',
  description: 'How many people have signed in to each realm, the ' +
    'denominator of the risk model\'s smoothing term, kept so a sign-in ' +
    'does not count every person who ever signed in.',
  owner: 'risk/risk_engine.ts',
  scope: 'process',
  settings: ['risk.populationUsersCacheS', 'realms.maxCount'],
  maxEntries: function (): number | null {
    // Two per realm: a sealed and a plain count (see the key).
    return 2 * ((Number(config.value('realms.maxCount')) || 0) + 1);
  },
  bound: 'Structural: one count per realm of at least ' +
    POPULATION_KEPT_FROM + ' people (sealed or not), and there are at most ' +
    'realms.maxCount realms beside the default.',
  lifetime: function (): string {
    return 'risk.populationUsersCacheS seconds (' +
      String(config.value('risk.populationUsersCacheS')) + '), then ' +
      'counted again in the background by the next sign-in, which ' +
      'answers the held count meanwhile.';
  },
  entries: function (): unknown[] {
    const out: unknown[] = [];
    const ttl = Number(config.value('risk.populationUsersCacheS')) * 1000;
    populationUsers.forEach(function (held: HeldUsers, realm: string): void {
      out.push({ realm: realm, key: held.n + ' user(s)',
                 validUntil: new Date(held.at + ttl).toISOString(),
                 basis: 'counted at ' + new Date(held.at).toISOString() });
    });
    return out;
  }
});

// ---------------------------------------------------------------------------
// THE HISTORY'S OWN FEATURES, outside the model (#506, 2026-10-07). Beside
// the model's levels (`risk_model.ts`'s FEATURES) the person's history
// counts three things the evaluators ask about: the TLS stack (`ja4`), the
// credential (`credential`), and WHICH DEVICE — the person's own registered
// device as `registered:<id>`, or the browser fingerprint (#62 P6) — which
// is `device-id`.
//
// Until #506 that last one was counted as `device`, which is ALSO the name
// of the model's device-type level (the third level of the User-Agent
// hierarchy, Freeman et al.'s "device type": desktop, mobile, tablet). A
// feature key is a name in `sts_risk_feature_counts` and nothing else, so
// the two shared one history per person: a fingerprint counted as a device
// type, and a device type as a fingerprint already seen — `new-device`
// asked "has this person signed in from `desktop`" whenever a fingerprint
// happened to read so. The model keeps the paper's name; this one moved.
//
// NO MIGRATION (rcbj's rule): rows counted as `device` before #506 are a
// mix of the two, and the model reads only the device-type values it asks
// for by value. They stop moving, and `risk.historyRetentionDays` (180 days
// since last use) ages out whatever no sign-in touches again. Until then a
// person's first sign-in after the upgrade with a fingerprint is new to
// `device-id` — at most one `new-device` (×2) per fingerprint, once.
//
// A name here must never be a level of the model's; `tests/risk_engine.js`
// J holds that.
// ---------------------------------------------------------------------------
const DEVICE_ID_FEATURE = 'device-id';
const TLS_STACK_FEATURE = 'ja4';
const CREDENTIAL_FEATURE = 'credential';
const HISTORY_FEATURES = [DEVICE_ID_FEATURE, TLS_STACK_FEATURE,
                          CREDENTIAL_FEATURE];

interface RiskEngineDeps {
  log: { debug(m: string): void; info(m: string): void; warn(m: string): void };
  config: { value(key: string): any };
  store: typeof riskStore;
  datasets: typeof riskDatasets;
  now(): number;
  keystore(): Json;
  randomId(): string;
  mode(): Json;
  scheduler(): Json;
  lazy(name: string): Json;
}

// The scheduler job that re-checks live sessions (#62 P4).
const RESCORE_JOB = 'risk.rescore';
const OWED_JOB = 'risk.owed-reactions';
const OWED_STEP = riskStore.OWED_STEP;

// A level's rank, for "did it go up".
const RANK: Record<string, number> = { UNSCORED: 0, LOW: 1, MEDIUM: 2,
                                       HIGH: 3 };

// ---------------------------------------------------------------------------
// WHAT A PERSON IS TOLD OF AFTER AN UNUSUAL SIGN-IN (#2162, ASVS 5.0.0
// 6.3.5): the signals, as the kinds `common/mail_uses.ts`'s `signInAlert()`
// names. `new-country` is not a signal — it moves no score — and is decided
// in `assessNow()` from the person's own history; `unusual` is a sign-in at
// MEDIUM or above that shows none of the others.
// ---------------------------------------------------------------------------
const ALERT_KINDS: Record<string, string> = {
  'new-device': 'new-device',
  'unregistered-device': 'new-device',
  'tor-exit': 'anonymiser',
  'reputation': 'anonymiser',
  'operator-deny': 'anonymiser',
  'account-failures': 'after-refusals'
};

// ---------------------------------------------------------------------------
// A PERSON'S STANDING, PER PROCESS (#62 P3). What an issuance with NO
// SESSION to read its risk from stands on — a Kerberos service ticket (the
// KDC asks the gate synchronously),
// a WS-Trust token — so that a person made HIGH at the browser is not issued
// a ticket at the next door. Filled by every assessment made in this
// process and by `loadStanding()` where a door can wait for the store;
// read by `standingOf()` only while `risk.standingValidMinutes` says it
// still answers. A standing forgotten or never held is an issuance decided
// on roles alone: unknown never denies. Keyed by realm and USERNAME, because
// the gate's subject is a name.
// ---------------------------------------------------------------------------
const standings = new Map<string, Json>();
// Realm and `sub` -> the key a standing is held under (#666), for a change
// of level announced by another process, which names the `sub`.
const standingNames = new Map<string, string>();
const standingsCount = cacheRegistry.register({
  name: 'risk.standings',
  title: 'Risk standings',
  description: 'Each person\'s last assessed risk (level, score, signals), ' +
    'for an issuance with no session to read it from — a Kerberos ticket, ' +
    'a WS-Trust token (#62 P3).',
  owner: 'risk/risk_engine.ts',
  scope: 'process',
  kind: 'cache',
  persisted: false,
  hitMeaning: 'a standing held and still valid, so the issuance was ' +
    'decided with it',
  settings: ['risk.standingValidMinutes', 'risk.standingCacheSize'],
  maxEntries: function (): number {
    return Number(config.value('risk.standingCacheSize'));
  },
  bound: 'Enforced: risk.standingCacheSize people per process; full, the ' +
    'oldest is dropped, which decides that person\'s next sessionless ' +
    'issuance on roles alone.',
  lifetime: function (): string {
    return 'risk.standingValidMinutes after the assessment it records.';
  },
  eject: cacheRegistry.mapEjector(standings,
    function (row: Json, key: unknown, now: number): boolean {
      return !row || now - Number(row.at) >
        Number(config.value('risk.standingValidMinutes')) * 60000;
    }),
  entries: function (): unknown[] {
    const valid = Number(config.value('risk.standingValidMinutes')) * 60000;
    const out: Json[] = [];
    standings.forEach(function (row: Json, key: string): void {
      out.push({ realm: key.split('\u0000')[0],
                 key: cacheRegistry.digestKey(key),
                 validUntil: Number(row.at) + valid,
                 basis: 'the assessment ' + row.assessmentId });
    });
    return out;
  }
});

// ---------------------------------------------------------------------------
// WHAT THIS PROCESS HAS DONE, for Monitoring → Risk Scoring (#62). The
// assessments themselves are rows in the store and are counted there, over
// any window; what is NOT a row is counted here — how long an assessment
// took, one that failed, the reactions taken, the live-session re-checks,
// what people said about their sign-ins — and so it is per process and
// since the process started, and the page says so. The durations are the
// last DURATIONS_KEPT, which is what a percentile is taken over.
// ---------------------------------------------------------------------------
const DURATIONS_KEPT = RiskProperties.DURATIONS_KEPT;
const tally = {
  since: Date.now(),
  assessed: 0,
  failed: 0,
  durations: [] as number[],
  reactions: { taken: {} as Record<string, number>,
               observed: {} as Record<string, number>,
               failed: {} as Record<string, number> },
  rescore: { runs: 0, sessions: 0, raised: 0 }
};

// ---------------------------------------------------------------------------
// THE FACTORS AN OPERATOR SET (#62, calibration): `risk.signalFactors` is a
// list of `signal=factor` — `tor-exit=8,new-device=1.5` — over SIGNALS'
// built-in factors, per realm like every setting, so a factor the
// calibration report suggests is applied without a release. The parse is
// kept per raw value, and a malformed entry is logged ONCE for that value
// (STS-RISK-0026) rather than at every sign-in, and ignored: an unknown
// signal, or a factor that is not a positive number, would otherwise change
// every score by a typo.
// ---------------------------------------------------------------------------
const parsedFactors = new Map<string, Json>();

// How many calibration answers a signal needs before a factor is suggested
// for it, and how many assessments a window needs before thresholds are:
// below these a suggestion is noise, and the report says "not enough".
const MIN_ANSWERS_PER_SIGNAL = RiskProperties.MIN_ANSWERS_PER_SIGNAL;
const MIN_ASSESSMENTS_FOR_THRESHOLDS =
  RiskProperties.MIN_ASSESSMENTS_FOR_THRESHOLDS;

// ---------------------------------------------------------------------------
// A TLS STACK HELD UNTIL THE SIGN-IN SUCCEEDS (#1389). `assessNow()` used to
// count the JA4 while it scored, before any decision, so a refused attempt
// taught the model the stack and the next attempt from the same browser was
// no longer `new-tls-stack`. A sign-in with no session id yet holds the
// value here and on the assessment (`tlsPending`, enumerable, so a step that
// crosses to another worker still carries it). `settle()` counts it once,
// on success. A second settle of the same assessment — WS-Trust settles at
// the door and again when the session starts — is marked in `tlsLearned`
// so it does not count twice.
//
// Neither map is a registered cache. A JA4 is identifying, and the caches
// page is not where it belongs. Both are capped the way `parsedFactors` is.
// ---------------------------------------------------------------------------
interface PendingTls {
  realm: string;
  subject: string;
  value: string;
  at: number;
}
const pendingTls = new Map<string, PendingTls>();
const tlsLearned = new Map<string, number>();
const PENDING_TLS_KEPT = RiskProperties.PENDING_TLS_KEPT;
const TLS_LEARNED_MS = RiskProperties.TLS_LEARNED_MS;

// One more of `key` in a count table. A hot path's helper, no pair.
function bump(table: Record<string, number>, key: string): void {
  table[key] = (table[key] || 0) + 1;
}

// The value at fraction `p` of a sorted list, or 0 for an empty one.
function percentile(sorted: number[], p: number): number {
  log.debug("Entering percentile().");
  if (!sorted.length) {
    log.debug("Leaving percentile(). Empty.");
    return 0;
  }
  log.debug("Leaving percentile().");
  return sorted[Math.min(sorted.length - 1,
                         Math.floor(p * sorted.length))];
}

/**
 * Assesses one sign-in: enriched from the datasets, the device read from
 * its User-Agent, scored by the Freeman et al. port and the evaluators,
 * given a level, and recorded.
 *
 * Also the facts the issuance policy decides on, the reactions to a change
 * of standing, live-session re-checks, feedback and the monitoring
 * figures. A failure here is never a failed sign-in.
 */
class RiskEngine {
  /** The evaluators' signals and their factors. */
  static readonly SIGNALS = SIGNALS;

  /**
   * Builds the engine over the given dependencies.
   *
   * @param deps - the logger, settings, the risk store and datasets, a
   *   clock, the keystore, an id generator, the mode, the scheduler and a
   *   lazy module reader
   */
  constructor(private readonly deps: RiskEngineDeps) {
    deps.log.debug("Entering RiskEngine.constructor().");
    deps.log.debug("Leaving RiskEngine.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): RiskEngineDeps {
    log.debug("Entering RiskEngine.defaultDeps().");
    log.debug("Leaving RiskEngine.defaultDeps().");
    return {
      log: log,
      config: config,
      store: riskStore,
      datasets: riskDatasets,
      now: function (): number {
        return Date.now();
      },
      keystore: function (): Json {
        return require('../common/keystore');
      },
      randomId: function (): string {
        return stsCrypto.randomUuid();
      },
      mode: function (): Json {
        return require('../common/mode');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      // The modules a reaction reaches — SSF, RISC, the account, the XACML
      // PEP, the sign-in service — all built long after this one (18j), so
      // each is required when a reaction is taken and never at load.
      lazy: function (name: string): Json {
        return require(name);
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE STEP-UPS AN AUTHENTICATION ALREADY MEETS (#62 P3), from the `amr`
  // and `acr` of the session or event it rests on — the issuance policy's
  // `risk-satisfied` bag. `second-factor` for two factors (acr `mfa`);
  // `security-key` — and second-factor with it — where a WebAuthn key
  // (amr `hwk`) was one of them, passwordless included: a key bound to this
  // origin is the step-up a relayed one-time code cannot pass, and asking
  // somebody who just used one for a code as well would be the weaker
  // factor demanded after the stronger.
  // -------------------------------------------------------------------------
  //
  // **AN EMAILED CODE OR LINK MEETS NONE (#64, rcbj's D1)**: NIST SP
  // 800-63B-4 section 3.1.3.1 does not count email as an authenticator, and
  // a step-up is asked for exactly when something about the sign-in is
  // doubted — the password, most often, which is the credential a mailbox
  // is so often opened with. `kinds` are the credential kinds the
  // authentication used; a key still meets the key step-up beside one.
  /**
   * Returns the step-ups an authentication already meets, from its `amr` and
   * `acr`. An emailed code or link meets none.
   *
   * @param amr - the authentication methods
   * @param acr - the authentication context class
   * @param kinds - the credential kinds the authentication used
   * @returns the step-ups met, such as `second-factor` and `security-key`
   */
  static satisfiedBy(amr: unknown, acr: unknown, kinds?: unknown): string[] {
    log.debug("Entering RiskEngine.satisfiedBy().");
    const list = Array.isArray(amr) ? amr.map(String) : [];
    const byEmail = (Array.isArray(kinds) ? kinds.map(String) : [])
      .some(function (kind) {
        return kind.indexOf('email-') === 0;
      });
    const out: string[] = [];
    if (list.indexOf('hwk') >= 0) {
      out.push('security-key', 'second-factor');
    } else if (String(acr || '') === 'mfa' && !byEmail) {
      out.push('second-factor');
    }
    log.debug("Leaving RiskEngine.satisfiedBy(). " + out.join(','));
    return out;
  }

  // Whether a risk Deny is KEPT: product, or development with
  // `risk.enforceInDevelopment` (`mode.observesRiskOnly()`).
  /**
   * Says whether a risk Deny is kept: in product mode, or in development with
   * `risk.enforceInDevelopment`.
   *
   * @returns true when risk decisions are enforced
   */
  enforced(): boolean {
    const { log, config, mode } = this.deps;
    log.debug("Entering RiskEngine.enforced().");
    let observes = true;
    try {
      observes = !!mode().observesRiskOnly();
    } catch (e) {
      log.debug("Caught in RiskEngine.enforced(): " + ((e && e.message) || e));
      // No mode module in this process: observe, which is development's
      // answer and never refuses anybody.
      observes = true;
    }
    const answer = !observes ||
      config.value('risk.enforceInDevelopment') === true;
    log.debug("Leaving RiskEngine.enforced(). " + answer);
    return answer;
  }

  // -------------------------------------------------------------------------
  // WHAT A SESSION CARRIES (#62 P3): the assessment reduced to what the
  // issuance policy reads, so every later issuance on the session is
  // decided on the risk its authentication established — and what P4's
  // re-scoring will replace. Never the address, never a dataset's answer.
  // -------------------------------------------------------------------------
  /**
   * Reduces an assessment to what a session carries for the issuance policy:
   * never the address, never a dataset's answer.
   *
   * @param assessment - the assessment
   * @returns the session's risk record, null when it has no level, or
   *   `{ unread: true }` for an assessment that could not be made
   */
  static riskOf(assessment: Json): Json | null {
    log.debug("Entering RiskEngine.riskOf().");
    if (assessment && assessment.unread === true) {
      log.debug("Leaving RiskEngine.riskOf(). Unread.");
      return { unread: true };
    }
    if (!assessment || !assessment.level) {
      log.debug("Leaving RiskEngine.riskOf(). None.");
      return null;
    }
    const modelled = (assessment.signals || []).filter(function (s: Json) {
      return s && s.signal === 'model';
    })[0];
    log.debug("Leaving RiskEngine.riskOf().");
    return {
      level: String(assessment.level),
      score: modelled && modelled.score === null ? null
        : Number(assessment.score),
      signals: (assessment.signals || []).filter(function (s: Json) {
        return s && s.signal && s.signal !== 'model';
      }).map(function (s: Json): string {
        return String(s.signal);
      }),
      assessmentId: String(assessment.id || ''),
      at: Number(assessment.at) || 0,
      // A KNOWN CONTEXT (#226): the sign-in came from an address and a
      // browser this person has used `risk.minimumHistory` times, which
      // caps the address evidence at MEDIUM — and so caps what the
      // `risk.rescore` job may raise the session to on a list it gains.
      knownContext: !!(modelled && modelled.knownContext),
      // A TLS-ONLY RISE (#1389): `new-tls-stack` is the only raising signal
      // and the score without it is below MEDIUM. Absent on an assessment
      // made before that fact existed, which the policy reads as not
      // tls-only. The level and the signal stay; the fact only tells the
      // issuance rules not to step up on the stack alone.
      tlsOnly: assessment.tlsOnly === true,
      // THE COUNTRY THE SIGN-IN CAME FROM (#1396), the one dataset answer a
      // session carries: conditional access's `network.country` condition
      // reads it for every later issuance on the session, and a country is
      // not an address. Empty where the address mapped to none.
      country: String(assessment.country || ''),
      // THE DEVICE, AS A FAMILY (#62 P4): the browser and the operating
      // system without their versions, which is what continuous evaluation
      // compares a later request with. A browser updating itself mid-session
      // changes the User-Agent and its fingerprint; it does not change what
      // the person is signing in with.
      device: Object.assign(RiskEngine.familyOf({
        browser: assessment.uaFamily, os: assessment.uaOs }),
        // The person's own registered device, where one proved the sign-in
        // (#164 phase 5) — by its register id, which is what the history
        // counted it under.
        modelled && modelled.device && modelled.device.own
          ? { registered: String(modelled.device.id) } : {})
    };
  }

  // Whether `fact` (a recognition, or null) is `username`'s OWN device: a
  // person's, by name — `ownerMatches` where recognition computed it.
  /**
   * Says whether a recognised device is the person's own.
   *
   * @param fact - a device recognition, or null
   * @param username - the person
   * @returns true when the device is theirs
   */
  static ownDevice(fact: Json, username: string): boolean {
    log.debug("Entering RiskEngine.ownDevice().");
    const own = !!fact && !!username && (fact.ownerMatches === true ||
      (fact.ownerMatches === undefined && fact.ownerKind === 'person' &&
       String(fact.ownerName || '') === username));
    log.debug("Leaving RiskEngine.ownDevice(). " + own);
    return own;
  }

  // What an assessment records of the registered device, or null.
  /**
   * Returns what an assessment records of the registered device.
   *
   * @param fact - a device recognition, or null
   * @param own - whether it is the person's own
   * @returns the record, or null
   */
  static deviceOnAssessment(fact: Json, own: boolean): Json {
    log.debug("Entering RiskEngine.deviceOnAssessment().");
    if (!fact) {
      log.debug("Leaving RiskEngine.deviceOnAssessment(). None.");
      return null;
    }
    log.debug("Leaving RiskEngine.deviceOnAssessment().");
    return { id: String(fact.id || ''), via: String(fact.via || ''),
             own: !!own, compliance: String(fact.compliance || 'unknown'),
             attestation: String(fact.attestation || ''),
             status: String(fact.status || 'active') };
  }

  // -------------------------------------------------------------------------
  // WHETHER A MISSING DEVICE IS A SIGNAL for this person (#164 phase 5;
  // `unregistered-device` above): the realm expects everybody to sign in
  // from a registered device (`devices.expectRegistered`), or this person
  // registered one. Never throws: a register that cannot answer expects
  // nothing, and the signal does not fire.
  // -------------------------------------------------------------------------
  private expectsDevice(username: string): boolean {
    const { log, config, lazy } = this.deps;
    log.debug("Entering RiskEngine.expectsDevice().");
    if (config.value('devices.expectRegistered') === true) {
      log.debug("Leaving RiskEngine.expectsDevice(). The realm expects one.");
      return true;
    }
    let holds = false;
    try {
      holds = !!username && !!lazy('../common/devices').holdsAny(username);
    } catch (e) {
      log.debug("Caught in RiskEngine.expectsDevice(): " +
                ((e && e.message) || e));
      // No register in this process (a test of this file): nothing is
      // expected of anybody.
      holds = false;
    }
    log.debug("Leaving RiskEngine.expectsDevice(). " + holds);
    return holds;
  }

  // -------------------------------------------------------------------------
  // THE DEVICE'S SIGNALS (#164 phase 5; SIGNALS above), as `{ id, evidence }`
  // in the order they are added: what a recognition (`fact`, or null) says
  // about `username`'s sign-in. `enough` is whether the person has the
  // history an absence waits for. One function for `assessNow()` and
  // `amend()` (#259), so the two cannot disagree about a device.
  // -------------------------------------------------------------------------
  private deviceSignals(fact: Json, username: string,
                        enough: boolean): Json[] {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.deviceSignals().");
    const out: Json[] = [];
    const own = RiskEngine.ownDevice(fact, username);
    const compromised = !!fact && fact.status === 'compromised';
    const token = fact && fact.via === 'browser-cookie'
      ? (fact.browserToken || {}) : null;
    if (token && token.replayed) {
      // The copy is what compromised it: one signal, not two for one act.
      out.push({ id: 'browser-token-replayed', evidence: String(fact.id) });
    } else if (compromised) {
      out.push({ id: 'compromised-device', evidence: String(fact.id) });
    } else if (fact && fact.compliance === 'not-compliant') {
      out.push({ id: 'non-compliant-device', evidence: String(fact.id) });
    }
    if (token && token.foreign) {
      out.push({ id: 'browser-token-foreign', evidence: String(fact.id) });
    }
    if (token && token.contextChanged && !token.replayed) {
      out.push({ id: 'browser-context-changed', evidence: String(fact.id) });
    }
    if (!own && enough && this.expectsDevice(username)) {
      out.push({ id: 'unregistered-device', evidence: fact
        ? 'another owner\'s device ' + String(fact.id)
        : 'none recognised' });
    }
    if (own && !compromised && fact.compliance === 'compliant') {
      out.push({ id: fact.attestation === 'attested'
        ? 'compliant-attested-device' : 'compliant-device',
                 evidence: String(fact.id) });
    }
    log.debug("Leaving RiskEngine.deviceSignals(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE DEVICE'S OWN RISK LEVEL (#164 decision 4, phase 5): after a sign-in
  // the person's own registered device proved, the device takes THE LEVEL
  // OF THAT SIGN-IN — LOW, MEDIUM or HIGH, the engine's own mapping of the
  // score — through `devices.setRiskLevel()`, which sends CAEP
  // risk-level-change with principal DEVICE only when the level MOVED.
  //
  // WHY THE SAME LEVEL, AND NOT A SCORE OF ITS OWN. The model is one
  // likelihood ratio over the whole context — address, network, browser,
  // TLS client — and the evaluators multiply it; nothing in it says which
  // part of a score is "the device's", and dividing the credential signals
  // back out would be a second model nobody calibrated. What the device
  // took part in is this sign-in, and the most recent sign-in it proved is
  // the best evidence there is about what is happening on it — which is
  // what a CAEP receiver reading a DEVICE principal wants to know. So:
  //
  //   * UNSCORED sets nothing: there was nothing to say about the sign-in,
  //     so there is nothing to say about the device.
  //   * A COMPROMISED device keeps its HIGH: `setRiskLevel()` holds a
  //     compromised device for source `risk`, and only a restore moves it.
  //   * Only a sign-in (`phase` user) sets it — not a live session's
  //     re-assessment, whose request proved no device.
  //   * Somebody else's device is not moved by this person's sign-in: its
  //     level is its owner's story.
  //
  // Never throws, and never fails the sign-in: a register that cannot store
  // the level is logged (STS-DEVICE-0036).
  // -------------------------------------------------------------------------
  private setDeviceLevel(fact: Json, assessment: Json): void {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.setDeviceLevel().");
    const level = String(assessment.level || '');
    if (!fact || !fact.id || ['LOW', 'MEDIUM', 'HIGH'].indexOf(level) < 0) {
      log.debug("Leaving RiskEngine.setDeviceLevel(). Nothing to set.");
      return;
    }
    const reason = (assessment.signals || []).filter(function (s: Json) {
      return s && s.signal && s.signal !== 'model';
    }).map(function (s: Json): string {
      return String(s.signal);
    }).join(', ') || 'the sign-in it proved scored ' + level;
    try {
      const done = lazy('../common/devices').setRiskLevel(String(fact.id),
        level, reason, { source: 'risk', actor: 'risk scoring' });
      if (!done || !done.ok) {
        log.warn(errorCodes.tag('STS-DEVICE-0036') + 'risk: device ' +
                 fact.id + '\'s risk level was not set to ' + level + ': ' +
                 String((done && done.error) || 'no answer') + '.');
      }
    } catch (e) {
      log.debug("Caught in RiskEngine.setDeviceLevel(): " +
                ((e && e.message) || e));
      // No register in this process (a test of this file), or it threw:
      // the sign-in stands and the device keeps the level it had.
    }
    log.debug("Leaving RiskEngine.setDeviceLevel(). " + level);
  }

  // A device's browser and OS without their versions: `Chrome 140` is
  // `Chrome`, `Windows 10` is `Windows`, `macOS Sequoia` is `macOS`.
  /**
   * Returns a device's browser and OS without their versions.
   *
   * @param device - the device read from a User-Agent
   * @returns the device with the versions dropped
   */
  static familyOf(device: Json): Json {
    log.debug("Entering RiskEngine.familyOf().");
    const d = device || {};
    log.debug("Leaving RiskEngine.familyOf().");
    return { browser: String(d.browser || '').replace(/\s+[\d.]+$/, ''),
             os: String(d.os || '').split(/\s+/)[0] || '' };
  }

  // -------------------------------------------------------------------------
  // THE FACTS THE ISSUANCE GATE HANDS THE POLICY (#62 P3): a `riskOf()`
  // record, the step-ups the authentication meets, and whether a risk Deny
  // is enforced. Null — no risk attribute in the request — when there is
  // nothing assessed, or when `risk.assessSignIns` is off.
  // -------------------------------------------------------------------------
  /**
   * Returns the facts the issuance gate hands the policy: the session's risk,
   * the step-ups the authentication meets, and whether a Deny is enforced.
   *
   * @param risk - a `riskOf()` record
   * @param amr - the authentication methods
   * @param acr - the authentication context class
   * @param kinds - the credential kinds the authentication used
   * @returns the facts, null when nothing is assessed or
   *   `risk.assessSignIns` is off, or `{ unread: true }` when the risk could
   *   not be read
   */
  factsOf(risk: Json, amr: unknown, acr: unknown,
          kinds?: unknown): Json | null {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.factsOf().");
    // COULD NOT BE READ, which is not "nothing assessed": the gate refuses on
    // it in product (`issuance_gate.js`, `riskFactsOf()`).
    if (risk && risk.unread === true &&
        config.value('risk.assessSignIns') !== false) {
      log.debug("Leaving RiskEngine.factsOf(). Unread.");
      return { unread: true };
    }
    if (!risk || !risk.level ||
        config.value('risk.assessSignIns') === false) {
      log.debug("Leaving RiskEngine.factsOf(). None.");
      return null;
    }
    log.debug("Leaving RiskEngine.factsOf().");
    return {
      level: String(risk.level),
      score: risk.score === null || risk.score === undefined ? null
        : Number(risk.score),
      signals: (risk.signals || []).map(String),
      satisfied: RiskEngine.satisfiedBy(amr, acr, kinds),
      enforced: this.enforced(),
      assessmentId: String(risk.assessmentId || ''),
      // Copied, never recomputed: a caller that built the risk by hand and
      // left the flag off is not tls-only, which is the old step-up.
      tlsOnly: risk.tlsOnly === true,
      // The sign-in's country (#1396), for conditional access; empty when
      // none was mapped.
      country: String(risk.country || '')
    };
  }

  // -------------------------------------------------------------------------
  // THE FACTS FOR AN ISSUANCE, WHEREVER THEY ARE (#62 P3) — what
  // `common/issuance_gate.js` asks when a caller named no `risk` of its
  // own: the session's, where the caller handed one; the standing held in
  // this process for the person, where not. `amr`/`acr` come with the
  // session; a standing meets no step-up, because nothing says what the
  // next authentication will carry.
  // -------------------------------------------------------------------------
  /**
   * Returns the facts for an issuance whose caller named no risk: the
   * session's, or the person's standing held in this process.
   *
   * @param asked - `session`, where the caller has one, and `subject` (the
   *   issuance gate's `{ kind, name }`)
   * @returns the facts, or null
   */
  factsForIssuance(asked: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.factsForIssuance().");
    const q = asked || {};
    const session = q.session;
    if (session && session.risk) {
      log.debug("Leaving RiskEngine.factsForIssuance(). The session's.");
      // The credential kinds of the events it stands on (#64): an emailed
      // one meets no step-up.
      const kinds = (Array.isArray(session.events) ? session.events : [])
        .map(function (event: Json) {
          return String((event && event.context && event.context.credential &&
                         event.context.credential.kind) || '');
        }).filter(Boolean);
      return this.factsOf(session.risk, session.amr, session.acr, kinds);
    }
    const subject = q.subject || {};
    if (subject.kind !== 'user' || !subject.name ||
        subject.authenticated === false) {
      log.debug("Leaving RiskEngine.factsForIssuance(). Not a person.");
      return null;
    }
    const standing = this.standingOf(String(q.realm || ''),
                                     String(subject.name));
    log.debug("Leaving RiskEngine.factsForIssuance(). " +
              (standing ? 'A standing.' : 'None.'));
    return standing ? this.factsOf(standing, [], '') : null;
  }

  // A person's standing held in this process, while it still answers.
  // A hot path — asked at every sessionless issuance — so no Entering or
  // Leaving pair would add anything but volume, as the code style allows
  // when it says so.
  /**
   * Returns a person's standing held in this process, while it still
   * answers.
   *
   * @param realm - the realm
   * @param username - the person
   * @returns the standing, or null
   */
  standingOf(realm: string, username: string): Json | null {
    const { config, now } = this.deps;
    const row = standings.get(realm + '\u0000' + username);
    if (!row || now() - Number(row.at) >
        Number(config.value('risk.standingValidMinutes')) * 60000) {
      standingsCount.miss();
      return null;
    }
    standingsCount.hit();
    return row;
  }

  // A DELETED PERSON'S STANDING GOES WITH THEM (2026-11-16, rcbj's rule on
  // #1612). It is held under the NAME, so a person made again under it was
  // issued a Kerberos ticket or a WS-Trust token on the deleted one's level
  // until `risk.standingValidMinutes` ran out. The directory's one person
  // delete (`ldap_server.js`'s forgetPersonHoldings()) drops it here; one
  // key. Another process's copy is that process's, and ages out by the same
  // setting.
  /**
   * Drops the standing this process holds for a deleted person.
   *
   * @param realm - the realm
   * @param username - the deleted person's name
   * @returns true where one was held
   */
  forgetStanding(realm: string, username: string): boolean {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.forgetStanding().");
    const key = String(realm || '') + '\u0000' + String(username || '');
    const held = standings.delete(key);
    log.debug("Leaving RiskEngine.forgetStanding(). " + held);
    return held;
  }

  // Held from an assessment made in this process, or read from the store.
  // The person's `sub` is remembered beside it (#666), because a change of
  // level made in ANOTHER process arrives naming the `sub`, and the
  // standing is held under the name the gate is asked about.
  private holdStanding(realm: string, subject: string, username: string,
                       risk: Json): void {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.holdStanding().");
    if (!username || !risk) {
      log.debug("Leaving RiskEngine.holdStanding(). Nothing to hold.");
      return;
    }
    const key = realm + '\u0000' + username;
    standings.delete(key);
    cacheRegistry.makeRoom(standings,
                           Number(config.value('risk.standingCacheSize')),
                           { name: 'risk.standings', counter: standingsCount,
                             setting: 'risk.standingCacheSize' });
    standings.set(key, risk);
    if (subject) {
      const bySubject = realm + '\u0000' + subject;
      standingNames.delete(bySubject);
      // Bounded with the standings: past the cap the oldest name goes, and
      // a change of level for that person then finds nothing to refresh,
      // which is right, since its standing went the same way.
      while (standingNames.size >=
             Number(config.value('risk.standingCacheSize'))) {
        standingNames.delete(standingNames.keys().next().value);
      }
      standingNames.set(bySubject, key);
    }
    log.debug("Leaving RiskEngine.holdStanding().");
  }

  // -------------------------------------------------------------------------
  // A PERSON'S LEVEL MOVED IN ANOTHER PROCESS (#666) — `persistence.js`'s
  // `risk-standing` applier, told by the change row the postgres driver
  // records when an upsert moves a level. The standing this process holds
  // for them is stale: it is DROPPED at once, so nothing here decides on it
  // again, and read back from the store behind that. Between the two an
  // issuance with no session is decided on roles alone, which is what a
  // standing never held means already. A person this process holds no
  // standing for is left alone: there is nothing stale to replace.
  // -------------------------------------------------------------------------
  /**
   * Drops the standing this process holds for a person whose level moved
   * in another process, and reads it back from the store. Never throws.
   *
   * @param realm - the realm
   * @param subject - the person's `sub`
   */
  noteStandingMoved(realm: string, subject: string): void {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.noteStandingMoved().");
    const key = standingNames.get(String(realm || '') + '\u0000' +
                                  String(subject || ''));
    if (!key || !standings.has(key)) {
      log.debug("Leaving RiskEngine.noteStandingMoved(). None held.");
      return;
    }
    standings.delete(key);
    const username = key.slice(key.indexOf('\u0000') + 1);
    this.loadStanding(String(realm || ''), username, String(subject))
      .catch(function (e: Json): void {
        log.debug("Caught in RiskEngine.noteStandingMoved(): " +
                  ((e && e.message) || e));
        // loadStanding() never rejects; if it did, nothing is held, and
        // the next sessionless issuance is decided on roles alone.
      });
    log.debug("Leaving RiskEngine.noteStandingMoved(). Dropped.");
  }

  // -------------------------------------------------------------------------
  // A PERSON'S STANDING READ FROM THE STORE, for a door that can wait for it
  // before asking the gate (WS-Trust). `subject` is the person's `sub`;
  // `username` is what the gate is asked about. Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Reads a person's standing from the store for a door that can wait for it
   * before asking the gate. Never rejects.
   *
   * @param realm - the realm
   * @param username - the name the gate is asked about
   * @param subject - the person's `sub`
   * @returns the standing, or null
   */
  async loadStanding(realm: string, username: string,
                     subject: string): Promise<Json | null> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.loadStanding().");
    try {
      const row = await store.subjectOf(realm, subject, this.sealing());
      if (!row || !row.level) {
        const held = standings.get(realm + '\u0000' + username);
        if (held && held.unread === true) {
          standings.delete(realm + '\u0000' + username);
        }
        log.debug("Leaving RiskEngine.loadStanding(). None.");
        return null;
      }
      // THE STANDING CARRIES NO FACTORS (#1389). The subject row keeps the
      // score and the signal NAMES. Whether the rise was the TLS stack
      // alone is worked out again from the factors this process holds now,
      // so another process — and this one after `noteStandingMoved()` drops
      // and reloads — decides the same way the assessment did. An operator
      // who changes a factor afterwards can change that reading; the score
      // on the row does not move with it. A score that is not a number
      // (`NaN < medium` is false) is not tls-only.
      const names = String(row.reason || '').split(', ')
        .filter(function (one: string): boolean {
          return !!SIGNALS[one];
        });
      const factorOf = this.factors().factors;
      const rows = names.map(function (one: string): Json {
        return { signal: one, factor: factorOf[one] };
      });
      const risk = { level: String(row.level), score: Number(row.score),
                     signals: names,
                     tlsOnly: this.tlsOnlyElevation(Number(row.score), rows),
                     assessmentId: String(row.lastAssessment || ''),
                     at: Number(row.updatedAt) || 0 };
      this.holdStanding(realm, subject, username, risk);
      log.debug("Leaving RiskEngine.loadStanding().");
      return risk;
    } catch (e) {
      log.debug("Caught in RiskEngine.loadStanding(): " +
                ((e && e.message) || e));
      // THE STORE COULD NOT ANSWER, which is not a person with no standing:
      // held for a moment, so the decision this read was made for sees it,
      // and the gate judges it by the mode. One held here and still valid is
      // kept, being the last thing known.
      const held = username ? this.standingOf(realm, username) : null;
      if (username && (!held || held.unread === true)) {
        const valid =
          Number(this.deps.config.value('risk.standingValidMinutes')) * 60000;
        // Through the one door that keeps the cache to its size.
        this.holdStanding(realm, '', username, { unread: true,
          assessmentId: '',
          at: this.deps.now() - valid + UNREAD_STANDING_MS });
      }
      log.debug("Leaving RiskEngine.loadStanding(). Failed.");
      return { unread: true };
    }
  }

  /**
   * The kinds of unusual sign-in an assessment shows, for the person's
   * alert (#2162): its signals as ALERT_KINDS names them, `new-country`
   * where the country was new to them, and `unusual` for a sign-in at
   * MEDIUM or above that shows none of those.
   *
   * @param signals - the evaluators' signals
   * @param level - the assessment's level
   * @param newCountry - whether the country was new to the person
   * @returns the kinds, each once
   */
  static alertKindsOf(signals: Json[], level: string,
                      newCountry: boolean): string[] {
    log.debug("Entering RiskEngine.alertKindsOf().");
    const kinds: string[] = [];
    (signals || []).forEach(function (s: Json): void {
      const kind = ALERT_KINDS[String((s && s.signal) || '')];
      if (kind && kinds.indexOf(kind) < 0) {
        kinds.push(kind);
      }
    });
    if (newCountry) {
      kinds.push('new-country');
    }
    if (!kinds.length && (RANK[String(level)] || 0) >= RANK.MEDIUM) {
      kinds.push('unusual');
    }
    log.debug("Leaving RiskEngine.alertKindsOf(). " + kinds.join(','));
    return kinds;
  }

  /**
   * The kinds of unusual sign-in told to the person WHATEVER the level
   * (ASVS 5.0.0 6.3.5, rcbj 2026-11-30): a country new to them, and a Tor
   * exit. A subset of `alertKindsOf()`'s, read from the same facts; the
   * other kinds still wait for `mail.signInAlertLevel`.
   *
   * @param signals - the evaluators' signals
   * @param newCountry - whether the country was new to the person
   * @returns the kinds, each once
   */
  static anyLevelKindsOf(signals: Json[], newCountry: boolean): string[] {
    log.debug("Entering RiskEngine.anyLevelKindsOf().");
    const kinds: string[] = [];
    if (newCountry) {
      kinds.push('new-country');
    }
    // ONLY THE TOR LIST, not every address list ALERT_KINDS calls an
    // anonymiser: the owner's decision names Tor, and the reputation and
    // deny lists are an operator's calibration, told at the level line.
    const tor = (signals || []).some(function (s: Json): boolean {
      return String((s && s.signal) || '') === 'tor-exit';
    });
    if (tor) {
      kinds.push(ALERT_KINDS['tor-exit']);
    }
    log.debug("Leaving RiskEngine.anyLevelKindsOf(). " + kinds.join(','));
    return kinds;
  }

  /**
   * A sign-in succeeded on this assessment (#2162): where it is at or above
   * `mail.signInAlertLevel` and shows a kind of unusual sign-in, or shows a
   * new country or a Tor exit at any level (`alertsAnyLevel`, ASVS 5.0.0
   * 6.3.5), the person is mailed — when, roughly where, with what, how,
   * and what was unusual (`common/mail_uses.ts`'s `signInAlert()`, which
   * tells each kind at most once in its window). Not a reaction of the risk-response policy: it
   * decides nothing about anybody's access, it tells the person what they
   * are owed to know. Never throws.
   *
   * @param assessment - the assessment, as `assess()` answered it
   * @param username - who signed in
   * @returns whether the person was handed to the mail channel
   */
  signedIn(assessment: Json, username: string): boolean {
    const { log, config, lazy } = this.deps;
    log.debug("Entering RiskEngine.signedIn().");
    const a = assessment || {};
    const kinds = Array.isArray(a.alerts) ? a.alerts.map(String) : [];
    let wanted = 'MEDIUM';
    try {
      wanted = String(config.value('mail.signInAlertLevel') || 'MEDIUM');
    } catch (e) {
      log.debug("Caught in RiskEngine.signedIn(): " + ((e && e.message) ||
                                                        e));
      // The default line.
      wanted = 'MEDIUM';
    }
    // A NEW COUNTRY OR A TOR EXIT IS TOLD AT ANY LEVEL (ASVS 5.0.0 6.3.5,
    // rcbj 2026-11-30: "send an alert for new countries or a new Tor
    // exit"), LOW and UNSCORED included; the other kinds still wait for
    // the line. "New" for a Tor exit is the outbox's: the kind is told at
    // most once in `mail.signInAlertWindowS`. An assessment made before
    // this field existed (a step persisted across an upgrade) carries none
    // and is told as it was.
    const always = (Array.isArray(a.alertsAnyLevel) ? a.alertsAnyLevel : [])
      .map(String).filter(function (k: string): boolean {
        return kinds.indexOf(k) >= 0;
      });
    const atLine = (RANK[String(a.level)] || 0) >=
      (RANK[wanted] || RANK.MEDIUM);
    const told = atLine ? kinds : always;
    if (!username || a.phase === 'session' || !told.length) {
      log.debug("Leaving RiskEngine.signedIn(). Nothing to tell.");
      return false;
    }
    try {
      lazy('../common/mail_uses').signInAlert(username, {
        kinds: told, at: Number(a.at) || 0, city: a.city,
        subdivision: a.subdivision, country: a.country,
        browser: a.uaFamily, os: a.uaOs, method: a.credentialKind });
    } catch (e) {
      log.warn(errorCodes.tag('STS-MAIL-0031') + 'risk: the sign-in alert ' +
               'for ' + username + ' could not be queued: ' +
               ((e && e.message) || e));
      log.debug("Leaving RiskEngine.signedIn(). Threw.");
      return false;
    }
    log.debug("Leaving RiskEngine.signedIn(). Told.");
    return true;
  }

  // -------------------------------------------------------------------------
  // WHETHER A TLS-ONLY RISE IS ALL THIS SCORE IS (#1389). True when
  // `new-tls-stack` is on the score, no other raising signal is, and the
  // score WITHOUT that factor is below the MEDIUM line. A lowering-only
  // signal is not another signal. The level and the signal stay on the
  // assessment; the issuance policy reads the fact and does not step up on
  // the stack alone. ×2 cannot push a sub-MEDIUM score to HIGH, so the HIGH
  // rule is unchanged. A factor an operator set large enough that the score
  // without it is already at the line is not tls-only.
  // -------------------------------------------------------------------------
  /**
   * Says whether a score is elevated by `new-tls-stack` alone.
   *
   * @param score - the assessment's score, after the floor
   * @param signals - the signals, each with `signal` and `factor`
   * @returns true when the stack is the only raising signal and the score
   *   without it is below MEDIUM
   */
  private tlsOnlyElevation(score: number, signals: Json[]): boolean {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.tlsOnlyElevation().");
    const list = signals || [];
    const tls = list.filter(function (s: Json): boolean {
      return !!s && s.signal === 'new-tls-stack';
    });
    if (!tls.length) {
      log.debug("Leaving RiskEngine.tlsOnlyElevation(). No TLS signal.");
      return false;
    }
    const raising = list.filter(function (s: Json): boolean {
      return !!s && !!s.signal && s.signal !== 'model' &&
        s.signal !== 'new-tls-stack' &&
        LOWERING_ONLY.indexOf(String(s.signal)) < 0 &&
        Number(s.factor) > 1;
    });
    if (raising.length) {
      log.debug("Leaving RiskEngine.tlsOnlyElevation(). Another signal.");
      return false;
    }
    const factor = Number(tls[0].factor);
    if (!(factor > 0)) {
      log.debug("Leaving RiskEngine.tlsOnlyElevation(). No factor.");
      return false;
    }
    const without = Number(score) / factor;
    const medium = Number(config.value('risk.mediumScorePercent')) / 100;
    const only = without < medium;
    log.debug("Leaving RiskEngine.tlsOnlyElevation(). " + only);
    return only;
  }

  // A sign-in succeeded: a session was reached, or the decision permitted
  // (including development's `observe:`, which issued the ticket). A refusal
  // carries an error code. A step-up the person can still answer has not
  // settled yet.
  /**
   * Says whether a settle outcome is a sign-in that succeeded.
   *
   * @param o - the outcome `settle()` was given
   * @returns true when the stack may be recorded
   */
  static tlsSucceeded(o: Json): boolean {
    log.debug("Entering RiskEngine.tlsSucceeded().");
    const outcome = o || {};
    if (outcome.sessionId) {
      log.debug("Leaving RiskEngine.tlsSucceeded(). A session.");
      return true;
    }
    if (outcome.errorCode) {
      log.debug("Leaving RiskEngine.tlsSucceeded(). Refused.");
      return false;
    }
    const decision = String(outcome.decision || '');
    const ok = decision === 'permit' || decision.indexOf('observe:') === 0;
    log.debug("Leaving RiskEngine.tlsSucceeded(). " + ok);
    return ok;
  }

  // Marks this assessment's stack as counted, and drops marks older than
  // `TLS_LEARNED_MS`. The id just learned is never the one dropped: WS-Trust
  // settles twice in one turn, and losing the mark between them would count
  // the stack twice.
  private noteTlsLearned(id: string, at: number): void {
    const { log, now } = this.deps;
    log.debug("Entering RiskEngine.noteTlsLearned().");
    const clock = now();
    tlsLearned.forEach(function (when: number, key: string): void {
      if (clock - when >= TLS_LEARNED_MS) {
        tlsLearned.delete(key);
      }
    });
    while (tlsLearned.size >= PENDING_TLS_KEPT) {
      const oldest = tlsLearned.keys().next().value;
      if (!oldest || oldest === id) {
        break;
      }
      tlsLearned.delete(oldest);
    }
    tlsLearned.set(id, at);
    log.debug("Leaving RiskEngine.noteTlsLearned().");
  }

  // Holds one pending stack, dropping the oldest past the cap. The id being
  // written is kept even when it is already the oldest.
  private notePendingTls(id: string, row: PendingTls): void {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.notePendingTls().");
    while (pendingTls.size >= PENDING_TLS_KEPT) {
      const oldest = pendingTls.keys().next().value;
      if (!oldest || oldest === id) {
        break;
      }
      pendingTls.delete(oldest);
    }
    pendingTls.set(id, row);
    log.debug("Leaving RiskEngine.notePendingTls().");
  }

  // Counts a held TLS stack once, when the sign-in succeeded, and drops the
  // pending value either way. The learned mark is set before the increment's
  // promise settles, because the second settle is in the same turn. A failed
  // increment leaves the stack unseen for a later sign-in; the mark only
  // stops that second settle, and is not a retry of this one.
  private learnTlsStack(realm: string, assessmentId: string,
                        outcome: Json): void {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskEngine.learnTlsStack().");
    const id = String(assessmentId || '');
    const held = pendingTls.get(id);
    const onObject = outcome.assessment
      ? String(outcome.assessment.tlsPending || '') : '';
    const value = onObject || (held && held.value) || '';
    const learnedAt = tlsLearned.get(id) || 0;
    const fresh = !!(learnedAt && (now() - learnedAt) < TLS_LEARNED_MS);
    const success = RiskEngine.tlsSucceeded(outcome);
    const subject = (outcome.assessment &&
                     String(outcome.assessment.subject || '')) ||
                    (held && held.subject) || '';
    const where = String(realm || (held && held.realm) || '');
    if (value && success && !fresh && subject && where) {
      const countedAt = now();
      this.noteTlsLearned(id, countedAt);
      store.incrementCounts(where, [{ subject: subject,
        feature: TLS_STACK_FEATURE, value: String(value) }], countedAt,
        this.sealing())
        .catch(function (e: Json): void {
          log.debug("Caught in RiskEngine.learnTlsStack(): " +
                    ((e && e.message) || e));
          // The stack stays unseen: a later sign-in from it is new again.
          // The learned mark only stops a second settle of THIS assessment.
        });
    }
    pendingTls.delete(id);
    if (outcome.assessment) {
      delete outcome.assessment.tlsPending;
    }
    if (fresh || !success) {
      tlsLearned.delete(id);
    }
    log.debug("Leaving RiskEngine.learnTlsStack().");
  }

  // -------------------------------------------------------------------------
  // WHAT WAS DECIDED, written onto the assessment (#62 P3): the policy's
  // answer — permit, step-up, refuse, or observed — the policy that gave it,
  // the code of a refusal, and the session it became. Not awaited by the
  // sign-in; never rejects.
  //
  // AND THE TLS STACK IS COUNTED HERE, ON SUCCESS ONLY (#1389). The
  // assessment held it back when it had no session yet. A refusal clears
  // the pending value and records nothing, so a retry from the same browser
  // is still `new-tls-stack`.
  // -------------------------------------------------------------------------
  /**
   * Writes onto an assessment what was decided: permit, step-up, refuse or
   * observed, the policy, a refusal's code and the session. Not awaited;
   * never rejects. Counts a held TLS stack when the sign-in succeeded.
   *
   * @param realm - the realm
   * @param assessmentId - the assessment
   * @param outcome - what was decided
   */
  settle(realm: string, assessmentId: string, outcome: Json): void {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.settle(). " + assessmentId);
    if (!assessmentId) {
      log.debug("Leaving RiskEngine.settle(). No assessment.");
      return;
    }
    const o = outcome || {};
    this.learnTlsStack(realm, assessmentId, o);
    // A SESSION STARTED ON IT: the sign-in succeeded (#2162), and the
    // person is told if it looked unusual. `assessment` and `username` are
    // the door's; a caller that hands neither tells nobody.
    if (o.sessionId && o.assessment && o.username) {
      this.signedIn(o.assessment, String(o.username));
    }
    store.settleAssessment({ realm: realm, id: assessmentId,
      decision: String(o.decision || ''), policyId: String(o.policy || ''),
      errorCode: String(o.errorCode || ''),
      sessionId: String(o.sessionId || '') }, this.sealing())
      .catch(function (e: Json): void {
        log.debug("Caught in RiskEngine.settle(): " + ((e && e.message) || e));
        // The decision stands; only its record on the assessment is lost.
      });
    if (o.sessionId && o.context) {
      store.upsertSessionContext(Object.assign({}, o.context,
        { sessionId: String(o.sessionId) }), this.sealing())
        .catch(function (e: Json): void {
          log.debug("Caught in RiskEngine.settle(): " +
                    ((e && e.message) || e));
          // Continuous evaluation (P4) will find no context for this
          // session, and will assess its next request afresh.
        });
    }
    log.debug("Leaving RiskEngine.settle().");
  }

  // -------------------------------------------------------------------------
  // AN ASSESSMENT GIVEN THE DEVICE ITS SIGN-IN PROVED (#259, rcbj's option
  // 3). The sign-in screen assesses BEFORE its own WebAuthn ceremony —
  // the assessment decides whether to ask for one — so a platform credential
  // linked to a registered device was on the session's event, the policy's
  // device rules, the acr and the token claims, and NOT in the score: a
  // person signing in from their own registered device could be
  // `unregistered-device`, and the two lowering factors never applied.
  //
  // So a door whose assessment a ceremony may follow says so
  // (`deviceAwaited`, see `assessNow()`), and the session's start — the one
  // funnel every finisher reaches — calls this with the device it
  // recognised. It is the SAME assessment, amended, and not a second one:
  //
  //   * ONLY THE DEVICE'S SIGNALS ARE ASKED AGAIN (`deviceSignals()`,
  //     the function the assessment used), and `new-device` is taken off
  //     where the device is the person's own, as `assessNow()` never adds it
  //     then. Everything else — the model, the lists, the failures, the
  //     authenticator — stands as it was scored. A `new-device` is never
  //     ADDED here: the fingerprint was looked up when it was assessed.
  //   * THE SCORE IS RE-MADE from the model's own score and the factors,
  //     with the known-context cap, the floor under a compromising signal
  //     and the UNSCORED rule exactly as `assessNow()` applies them, so an
  //     unchanged device gives the same answer.
  //   * THE HISTORY MOVES ONCE, FOR THE DEVICE. The assessment counted the
  //     attempt — its total, address, browser, credential, and the failures
  //     it read — and held back the device feature. The TLS stack is held
  //     back the same way when the assessment had no session yet (#1389),
  //     and `settle()` counts it on success; this does not. This counts the
  //     device feature, as `registered:<id>` for the person's own device and
  //     as the fingerprint otherwise. An assessment never amended (a sign-in
  //     that never reached a session) counts no device at all.
  //   * THE ROW, THE STANDING AND THE REACTIONS follow a CHANGE only: the
  //     same row rewritten, the standing set to the amended level, and the
  //     risk-response policy asked about the move from the assessed level
  //     to the amended one, its reactions claimed under a key of their own.
  //   * THE DEVICE'S OWN LEVEL is set here, from the amended level, for the
  //     person's own device — the assessment left it for this.
  //
  // Synchronous, because the issuance policy is asked about the answer in
  // the same tick; the writes are not awaited and never reject, as
  // `settle()`'s are not. An assessment that awaits no device is answered
  // unchanged.
  // -------------------------------------------------------------------------
  /**
   * Amends a sign-in's assessment with the registered device the session's
   * start recognised, for an assessment made before a WebAuthn ceremony.
   *
   * Only the device's signals are asked again; the writes are not awaited.
   *
   * @param assessment - the assessment, as `assess()` answered it
   * @param fact - the device recognition, or null
   * @param username - who is signing in
   * @returns the amended assessment (the same id), or the one given when it
   *   awaits no device
   */
  amend(assessment: Json, fact: Json, username: string): Json {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.amend().");
    const held = assessment && assessment.deviceAwaited;
    if (!held || typeof held !== 'object') {
      log.debug("Leaving RiskEngine.amend(). Awaits no device.");
      return assessment;
    }
    const name = String(username || '');
    const own = RiskEngine.ownDevice(fact, name);
    const was: Json[] = Array.isArray(assessment.signals)
      ? assessment.signals : [];
    const modelRow = was.filter(function (s: Json): boolean {
      return !!s && s.signal === 'model';
    })[0] || { signal: 'model', score: null };
    const modelScore = modelRow.score === null ||
      modelRow.score === undefined ? null : Number(modelRow.score);
    const kept = was.filter(function (s: Json): boolean {
      return !!s && s.signal !== 'model' &&
        DEVICE_SIGNALS.indexOf(s.signal) < 0 &&
        !(own && s.signal === 'new-device');
    });
    const factorOf = this.factors().factors;
    const signals = kept.concat(this.deviceSignals(fact, name,
                                                   held.enough === true)
      .map(function (d: Json): Json {
        return { signal: d.id, factor: factorOf[d.id],
                 what: SIGNALS[d.id].what, evidence: d.evidence };
      }));
    let score = modelScore === null ? 1 : modelScore;
    signals.forEach(function (s: Json): void {
      score *= s.factor;
    });
    let capped = modelRow.knownContext ? this.capped(score, signals) : null;
    if (capped) {
      score = capped.score;
    }
    // The same floor as `assessNow()`, after the product and the cap, so
    // a device recognised only here cannot land under HIGH either.
    const beforeFloor = score;
    score = this.floored(score, signals.map(function (s: Json): string {
      return String(s.signal);
    }));
    if (capped && score !== beforeFloor) {
      // The floor raised a score the cap had held just under HIGH. The
      // record must not still say the cap holds it there.
      capped = null;
    }
    const evidence = signals.filter(function (s: Json): boolean {
      return LOWERING_ONLY.indexOf(s.signal) < 0;
    });
    const level = modelScore === null && !evidence.length ? 'UNSCORED'
      : this.levelOf(score);
    const model = Object.assign({}, modelRow, {
      capped: capped ? capped.why : '',
      device: RiskEngine.deviceOnAssessment(fact, own) });
    const amended: Json = Object.assign({}, assessment, {
      signals: [model].concat(signals), score: score, level: level,
      // Recomputed: a device signal that arrived here is another raising
      // signal, and a stale tls-only flag must not survive it (#1389).
      tlsOnly: this.tlsOnlyElevation(score, signals) });
    delete amended.deviceAwaited;
    // The alert's kinds follow the amended signals and level (#2162); a new
    // country is the assessment's, which the device does not move.
    const amendedNewCountry =
      (Array.isArray(assessment.alerts) ? assessment.alerts : [])
        .indexOf('new-country') >= 0;
    amended.alerts = RiskEngine.alertKindsOf(signals, level,
                                             amendedNewCountry);
    amended.alertsAnyLevel = RiskEngine.anyLevelKindsOf(signals,
                                                        amendedNewCountry);
    const context = assessment.sessionContext;
    if (context) {
      Object.defineProperty(amended, 'sessionContext', {
        value: Object.assign({}, context, { score: score, level: level }),
        enumerable: false });
    }
    const changed = level !== String(assessment.level || '') ||
      JSON.stringify(amended.signals) !== JSON.stringify(was);
    this.recordAmendment(amended, fact, own,
                         String(held.fingerprint || ''), changed, name);
    log.info('risk: ' + amended.subject + '\'s sign-in at ' + amended.door +
             (changed ? ' was amended with its device: ' +
                        String(assessment.level || '') + ' to ' + level
                      : ' kept its score once its device was known') +
             (fact ? ' (' + String(fact.id) + ')' : ' (none)') + '.');
    log.debug("Leaving RiskEngine.amend(). " + level);
    return amended;
  }

  // What `amend()` writes, not awaited: the device feature into the
  // history, then — on a change — the row, the standing and the reactions;
  // the person's own device takes the level. Never rejects: the sign-in is
  // decided on the answer, and a lost write loses only its record.
  private recordAmendment(amended: Json, fact: Json, own: boolean,
                          fingerprint: string, changed: boolean,
                          username: string): void {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskEngine.recordAmendment().");
    const realm = String(amended.realm || '');
    const subject = String(amended.subject || '');
    const sealing = this.sealing();
    const at = now();
    const feature = own ? 'registered:' + String(fact.id) : fingerprint;
    const self = this;
    (async function (): Promise<void> {
      if (feature) {
        await store.incrementCounts(realm, [{ subject: subject,
          feature: DEVICE_ID_FEATURE, value: feature }], at, sealing);
      }
      if (changed) {
        await store.amendAssessment({ realm: realm, id: amended.id,
          signals: amended.signals, score: amended.score,
          level: amended.level, tlsOnly: amended.tlsOnly === true },
          sealing);
        await self.moveStanding({ realm: realm, subject: subject,
          score: amended.score, level: amended.level,
          reason: amended.signals.filter(function (s: Json): boolean {
            return s.signal !== 'model';
          }).map(function (s: Json): string {
            return s.signal;
          }).join(', ') || 'the model',
          lastAssessment: amended.id, updatedAt: at }, username,
          RiskEngine.riskOf(amended), amended,
          String(amended.id) + ':device');
      }
      if (own) {
        self.setDeviceLevel(fact, amended);
      }
    })().catch(function (e: Json): void {
      log.debug("Caught in RiskEngine.recordAmendment(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-RISK-0047') + 'risk: the amendment of ' +
               'assessment ' + amended.id + ' with its device was not ' +
               'recorded: ' + ((e && e.message) || e) + '. The sign-in ' +
               'stands on it.');
    });
    log.debug("Leaving RiskEngine.recordAmendment().");
  }

  // ---------------------------------------------------------------------------
  // THE DEVICE, from a User-Agent, which is read here and not kept. `bowser`
  // throws on an empty string, which a request with no header is, so an
  // empty one is answered without it.
  // ---------------------------------------------------------------------------
  /**
   * Reads the device from a User-Agent, which is not kept: browser and major
   * version, operating system, device type, and whether it is automated.
   *
   * @param userAgent - the header's value
   * @returns the device
   */
  static deviceOf(userAgent: string): Json {
    log.debug("Entering RiskEngine.deviceOf().");
    const ua = String(userAgent || '');
    if (!ua) {
      log.debug("Leaving RiskEngine.deviceOf(). No User-Agent.");
      return { browser: '', os: '', device: '', bot: false, present: false };
    }
    let parsed: Json = {};
    try {
      parsed = bowser.parse(ua) || {};
    } catch (e) {
      log.debug("Caught in RiskEngine.deviceOf(): " +
                ((e && e.message) || e));
      // A header bowser cannot read is a device nobody can name: the three
      // levels are empty and the fingerprint still stands for it.
      parsed = {};
    }
    const b = parsed.browser || {};
    const o = parsed.os || {};
    const p = parsed.platform || {};
    const major = String(b.version || '').split('.')[0];
    log.debug("Leaving RiskEngine.deviceOf().");
    return {
      browser: b.name ? String(b.name) + (major ? ' ' + major : '') : '',
      os: o.name ? String(o.name) + (o.versionName || o.version
        ? ' ' + String(o.versionName || o.version) : '') : '',
      device: String(p.type || ''),
      bot: !!isbotModule.isbot(ua),
      present: true
    };
  }

  // Whether history may go to the database: a key to seal and digest under.
  private sealing(): boolean {
    const { log, keystore } = this.deps;
    log.debug("Entering RiskEngine.sealing().");
    let sealed = false;
    try {
      sealed = !!keystore().sealed();
    } catch (e) {
      log.debug("Caught in RiskEngine.sealing(): " + ((e && e.message) || e));
      // No keystore yet: nothing personal leaves this process.
      sealed = false;
    }
    log.debug("Leaving RiskEngine.sealing(). " + sealed);
    return sealed;
  }

  // The address as a history value: a keyed digest where there is a key,
  // and a plain one otherwise — which then never leaves this process.
  private addressKey(address: string, sealing: boolean): string {
    const { log, keystore } = this.deps;
    log.debug("Entering RiskEngine.addressKey().");
    const text = String(address || '');
    const keyed = sealing && text
      ? keystore().keyedDigest('risk-feature-address', text) : '';
    log.debug("Leaving RiskEngine.addressKey().");
    return text ? (keyed || stsCrypto.credentialFingerprint(
      'risk-feature-address:' + text)) : '';
  }

  // ---------------------------------------------------------------------------
  // A HISTORY FROM THE STORE, for one subject: every count the model will
  // ask for, fetched first, then answered synchronously. `population` adds
  // the distinct counts the smoothed side needs and the number of users.
  // ---------------------------------------------------------------------------
  private async historyOf(realm: string, subject: string, attempt: Json,
                          population: boolean,
                          sealing: boolean): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.historyOf(). " + subject);
    const pairs = [{ feature: '_total', value: '' }];
    riskModel.FEATURES.forEach(function (f: Json): void {
      f.levels.forEach(function (level: Json, i: number): void {
        // A level whose lookup found nothing is unseen and never asked
        // for (#502; `risk_model.ts`'s `missing()`).
        if (i === 0 || !riskModel.missing(attempt[level[0]])) {
          pairs.push({ feature: level[0], value: String(attempt[level[0]]) });
        }
      });
    });
    const rows = await store.featureCounts(realm, subject, pairs, sealing);
    const counts = new Map<string, number>();
    rows.forEach(function (r: Json): void {
      counts.set(r.feature + '\u0000' + r.value, r.count);
    });
    const distinct = new Map<string, number>();
    let users = 0;
    if (population) {
      // ONE BATCH, NOT A ROUND TRIP PER LEVEL (2026-10-22, #820): these
      // were awaited one after another, about seven per sign-in on 8081.
      const names: string[] = [];
      const asks: Array<{ feature: string; prefix: string }> = [];
      for (const f of riskModel.FEATURES) {
        const first = f.levels[0][0];
        for (const level of f.levels.slice(1)) {
          names.push(level[0]);
          asks.push({ feature: level[0], prefix: '' });
          names.push(first + '>' + level[0]);
          asks.push({ feature: first + '>' + level[0],
                      prefix: String(attempt[first]) + '|' });
        }
      }
      const [counted, people] = await Promise.all([
        asks.length ? store.distinctValuesMany(realm, subject, asks, sealing)
          : Promise.resolve([] as number[]),
        this.populationUserCount(realm, subject, sealing)
      ]);
      names.forEach(function (name: string, i: number): void {
        distinct.set(name, counted[i] || 0);
      });
      users = people;
    }
    log.debug("Leaving RiskEngine.historyOf().");
    return {
      n: counts.get('_total\u0000') || 0,
      users: users,
      count: function (level: string, value: string): number {
        return counts.get(level + '\u0000' + value) || 0;
      },
      distinct: function (level: string): number {
        return distinct.get(level) || 0;
      },
      distinctWithin: function (first: string, value: string,
                                level: string): number {
        return distinct.get(first + '>' + level) || 0;
      }
    };
  }

  // The realm's user count (#779): held for risk.populationUsersCacheS, and
  // one count in flight per realm. See `populationUsers`. A held count past
  // its time is ANSWERED while it is counted again in the background (#1074):
  // only a realm with no count yet makes a sign-in wait for one.
  private populationUserCount(realm: string, subject: string,
                              sealing: boolean): Promise<number> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.populationUserCount().");
    const ttl = Math.max(0, Number(config.value('risk.populationUsersCacheS'))
                            || 0) * 1000;
    const key = String(realm || '') + '|' + (sealing ? 's' : 'p');
    const held = populationUsers.get(key);
    const now = Date.now();
    if (ttl && held && held.at && now - held.at < ttl) {
      populationUsersCount.hit();
      log.debug("Leaving RiskEngine.populationUserCount(). Held.");
      return Promise.resolve(held.n);
    }
    if (ttl && held && held.at) {
      // DUE, AND ANSWERED FROM WHAT IS HELD (#1074). On 8081 a sign-in
      // after a quiet minute waited 9.6 s for this count (a million rows
      // read cold); a number that enters the score as 1/n and moves by one
      // per new person is no worse a minute or two late. One recount at a
      // time; the sign-ins meanwhile answer the held number too.
      populationUsersCount.hit();
      if (!held.pending) {
        this.recountPopulation(key, held, realm, subject, sealing);
      }
      log.debug("Leaving RiskEngine.populationUserCount(). Held past its " +
                "time; counting again behind it.");
      return Promise.resolve(held.n);
    }
    if (ttl && held && held.pending) {
      // The realm's first count, in flight: there is nothing to answer yet.
      populationUsersCount.hit();
      log.debug("Leaving RiskEngine.populationUserCount(). In flight.");
      return held.pending;
    }
    populationUsersCount.miss();
    const asked = Promise.resolve(store.distinctValues(realm, subject, 'user',
                                                       '', sealing));
    if (!ttl) {
      log.debug("Leaving RiskEngine.populationUserCount(). Not kept.");
      return asked;
    }
    const entry: HeldUsers = { n: 0, at: 0, pending: null };
    entry.pending = asked.then(function (n: number): number {
      entry.n = Number(n) || 0;
      entry.at = Date.now();
      entry.pending = null;
      if (entry.n < POPULATION_KEPT_FROM) {
        // A small realm: not kept, asked again by the next sign-in.
        populationUsers.delete(key);
      }
      return entry.n;
    }, function (e: Json): never {
      log.debug("Caught in RiskEngine.populationUserCount(): " +
                ((e && e.message) || e));
      // Not kept: the next sign-in asks again, as it always did.
      entry.pending = null;
      populationUsers.delete(key);
      throw e;
    });
    populationUsers.set(key, entry);
    log.debug("Leaving RiskEngine.populationUserCount(). Counting.");
    return entry.pending;
  }

  // A held count counted again in the background (#1074). Nobody waits on
  // it, so it never rejects: a count that fails leaves the held number in
  // place, and the next sign-in to find it due asks again.
  private recountPopulation(key: string, held: HeldUsers, realm: string,
                            subject: string, sealing: boolean): void {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.recountPopulation().");
    populationUsersCount.miss();
    held.pending = Promise.resolve().then(function (): Promise<number> {
      return Promise.resolve(store.distinctValues(realm, subject, 'user', '',
                                                  sealing));
    }).then(function (n: number): number {
      held.n = Number(n) || 0;
      held.at = Date.now();
      held.pending = null;
      if (held.n < POPULATION_KEPT_FROM) {
        populationUsers.delete(key);
      }
      return held.n;
    }, function (e: Json): number {
      log.debug("Caught in RiskEngine.recountPopulation(): " +
                ((e && e.message) || e));
      held.pending = null;
      return held.n;
    });
    log.debug("Leaving RiskEngine.recountPopulation().");
  }

  // -------------------------------------------------------------------------
  // THE LISTS THAT COUNT for an address (#226): every match whose category
  // is a signal — except, while `risk.listsMatchSpecialPurpose` is off, a
  // list that RAISES risk matching a loopback, private, link-local or
  // reserved address. It is ON by default: the Tor and deny lists say what
  // they say. Off is for a service tested on one machine, or run behind a
  // bridge or a NAT that every person arrives through, where an address on
  // a list is a signal on everybody. THE REPUTATION LIST IS SET ASIDE FOR
  // SUCH AN ADDRESS EITHER WAY (#3003, `NEVER_SPECIAL_PURPOSE_LISTS`):
  // FireHOL's level 1 carries the bogons, and a bogon there is about the
  // public internet, not the operator's own network. The set of addresses
  // is the one the outbound rules refuse to dial (`federation_http.ts`'s
  // `internalAddressProblem()`), so this service has one opinion of what
  // is internal, not two.
  // -------------------------------------------------------------------------
  /**
   * The matches of an address that are signals in this realm.
   *
   * @param found - what the datasets said of it
   * @param address - the address
   * @returns the matches
   */
  countedLists(found: Json, address: string): Json[] {
    const { log, config, lazy } = this.deps;
    log.debug("Entering RiskEngine.countedLists().");
    const all = (found.lists || []).filter(function (l: Json): boolean {
      return !!SIGNALS[l.category];
    });
    const matchesSpecial =
      config.value('risk.listsMatchSpecialPurpose') !== false;
    const raising = all.filter(function (l: Json): boolean {
      return RAISING_LISTS.indexOf(l.category) >= 0 &&
        (!matchesSpecial ||
         NEVER_SPECIAL_PURPOSE_LISTS.indexOf(l.category) >= 0);
    });
    if (!raising.length) {
      log.debug("Leaving RiskEngine.countedLists(). " + all.length + ".");
      return all;
    }
    const internal = lazy('../federation/federation_http')
      .internalAddressProblem(address);
    if (!internal || / is not an IP address$/.test(internal)) {
      log.debug("Leaving RiskEngine.countedLists(). A public address.");
      return all;
    }
    log.debug("Leaving RiskEngine.countedLists(). " + raising.length +
              " list(s) set aside for a special-purpose address.");
    return all.filter(function (l: Json): boolean {
      return raising.indexOf(l) < 0;
    });
  }

  // -------------------------------------------------------------------------
  // THE CAP ON ADDRESS EVIDENCE (#226): `{ score, why }` when `score` is
  // HIGH and would not be without the ADDRESS_SIGNALS among `signals`, or
  // null. The capped score is the largest number under the HIGH line, so
  // the level is MEDIUM and the score still says how close it came.
  // -------------------------------------------------------------------------
  private capped(score: number, signals: Json[]): Json | null {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.capped().");
    const high = Number(config.value('risk.highScorePercent')) / 100;
    let address = 1;
    const named: string[] = [];
    signals.forEach(function (s: Json): void {
      if (ADDRESS_SIGNALS.indexOf(s.signal) >= 0 && s.factor > 1) {
        address *= s.factor;
        named.push(s.signal);
      }
    });
    if (score < high || !named.length || score / address >= high) {
      log.debug("Leaving RiskEngine.capped(). Not capped.");
      return null;
    }
    const under = high * (1 - 1e-9);
    log.debug("Leaving RiskEngine.capped(). Capped.");
    return { score: under,
             why: 'a known address and browser: ' + named.join(', ') +
                  ' capped at MEDIUM (' + score.toPrecision(3) + ', held ' +
                  'just under the HIGH line at ' + high + ')' };
  }

  // The level a score is at, by the two settings (percent of the score).
  private levelOf(score: number): string {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.levelOf().");
    const high = Number(config.value('risk.highScorePercent')) / 100;
    const medium = Number(config.value('risk.mediumScorePercent')) / 100;
    log.debug("Leaving RiskEngine.levelOf().");
    return score >= high ? 'HIGH' : (score >= medium ? 'MEDIUM' : 'LOW');
  }

  // -------------------------------------------------------------------------
  // THE FLOOR UNDER A COMPROMISING CREDENTIAL (#965). ×50 is HIGH from the
  // score of 1 a sign-in with no model starts at (1 × 50), and is not once
  // the model scores below 0.2: 0.2 × 50 is the HIGH line
  // (`risk.highScorePercent` / 100). Issuance refuses only HIGH, so a
  // familiar sign-in with a revoked key or a compromised device was LOW or
  // MEDIUM and went through. `floored()` raises the score to that line
  // AFTER the factor product and AFTER the known-context cap, so a
  // lowering factor cannot divide it back under and the cap cannot pull
  // it under. No other signal is floored: `browser-token-replayed` is also
  // ×50 and stays a factor. `names` is the signal ids on the score.
  // -------------------------------------------------------------------------
  private floored(score: number, names: string[]): number {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.floored().");
    const compromising = names.indexOf('authenticator-compromised') >= 0 ||
      names.indexOf('compromised-device') >= 0;
    if (!compromising) {
      log.debug("Leaving RiskEngine.floored(). Not one of them.");
      return score;
    }
    const high = Number(config.value('risk.highScorePercent')) / 100;
    const raised = Math.max(score, high);
    log.debug("Leaving RiskEngine.floored(). " + raised + ".");
    return raised;
  }

  // -------------------------------------------------------------------------
  // assess(input) — see the header. `input`: { realm, subject, sessionId,
  // door, clientId, context (the authentication event's), userAgent (the raw
  // header, read here and dropped), registeredDevice (the event's
  // recognised device, #164 phase 5, or null) }. Answers the assessment, null
  // where none is asked for, or `{ unread: true }` when it could not be made;
  // never rejects. One that was MADE and could not be recorded is answered:
  // the policy decides on the score, and only its record is lost.
  // -------------------------------------------------------------------------
  /**
   * Assesses one sign-in and records it. Not awaited by the door and never
   * rejects; a failure is logged under `STS-RISK-0013`.
   *
   * @param input - `realm`, `subject`, `sessionId`, `door`, `clientId`,
   *   `context` (the authentication event's), `userAgent` (read and dropped)
   *   and `registeredDevice`
   * @returns the assessment, null when none is asked for, or
   *   `{ unread: true }` when it could not be made
   */
  async assess(input: Json): Promise<Json | null> {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.assess().");
    if (config.value('risk.assessSignIns') === false || !input ||
        !input.subject) {
      log.debug("Leaving RiskEngine.assess(). Not assessed.");
      return null;
    }
    const started = Date.now();
    const made: { answer: Json | null } = { answer: null };
    try {
      const answer = await this.assessNow(input, made);
      tally.assessed++;
      tally.durations.push(Date.now() - started);
      if (tally.durations.length > DURATIONS_KEPT) {
        tally.durations.splice(0, tally.durations.length - DURATIONS_KEPT);
      }
      log.debug("Leaving RiskEngine.assess().");
      return answer;
    } catch (e) {
      tally.failed++;
      log.warn(errorCodes.tag('STS-RISK-0013') + 'risk: a sign-in for ' +
               input.subject + ' at ' + input.door + ' could not be ' +
               (made.answer ? 'recorded, and is decided on its score: '
                            : 'assessed: ') + ((e && e.message) || e) + '.');
      if (made.answer) {
        made.answer.alerts = made.answer.alerts || [];
        made.answer.alertsAnyLevel = made.answer.alertsAnyLevel || [];
        log.debug("Leaving RiskEngine.assess(). Not recorded.");
        return made.answer;
      }
      log.debug("Leaving RiskEngine.assess(). Failed.");
      return { unread: true };
    }
  }

  private async assessNow(input: Json,
                          made: { answer: Json | null }): Promise<Json> {
    const { log, store, datasets, now, keystore, randomId } = this.deps;
    log.debug("Entering RiskEngine.assessNow().");
    const realm = String(input.realm || '');
    const subject = String(input.subject);
    const context = input.context || {};
    const credential = context.credential || {};
    const address = String(context.address || '');
    const sealing = this.sealing();
    const at = now();
    const found = await datasets.lookup(address, realm);
    const device = RiskEngine.deviceOf(input.userAgent);
    const geo = found.geo || {};
    const network = found.asn || {};
    const attempt: Json = {
      ip: this.addressKey(address, sealing),
      asn: network.asn ? String(network.asn) : '',
      country: String(geo.country || ''),
      ua: String(context.uaFingerprint || ''),
      browser: device.browser, os: device.os, device: device.device
    };
    const user = await this.historyOf(realm, subject, attempt, false,
                                      sealing);
    const population = await this.historyOf(realm, POPULATION, attempt,
                                            true, sealing);
    const enough = user.n >= minimumHistory();
    const modelled = enough ? riskModel.score(attempt, user, population)
      : { score: null,
          why: user.n
            ? 'only ' + user.n + ' earlier sign-in(s): fewer than ' +
              'risk.minimumHistory (' + minimumHistory() + ') is too ' +
              'little history to score'
            : 'the first sign-in: there is no history to compare it with' };

    // THE EVALUATORS (SIGNALS), each at the realm's factor.
    const factorOf = this.factors().factors;
    const signals: Json[] = [];
    const add = function (id: string, evidence: string): void {
      log.debug("Entering add(). " + id);
      signals.push({ signal: id, factor: factorOf[id],
                     what: SIGNALS[id].what, evidence: evidence });
      log.debug("Leaving add().");
    };
    const lists = this.countedLists(found, address);
    lists.forEach(function (l: Json): void {
      add(l.category, l.dataset);
    });
    if (device.bot) {
      add('automated-client', device.browser || 'unnamed');
    }
    // THE SECURITY KEY'S MODEL, from the FIDO metadata (#62 P5).
    const authenticator = credential.aaguid
      ? await datasets.lookupAuthenticator(String(credential.aaguid)) : null;
    if (authenticator && authenticator.model.compromised) {
      add('authenticator-compromised',
          String(authenticator.model.description || credential.aaguid) +
          ' (' + String(authenticator.model.latestStatus || '') + ')');
    }
    // THE REGISTERED DEVICE (#164 phase 5; SIGNALS above). `own` is the
    // person's own device, which is what the lowering factors and the
    // device feature read; a device owned by somebody else is evidence about
    // the device and nothing about this person's.
    const registered = input.registeredDevice || null;
    const username = String(input.username || '');
    const own = RiskEngine.ownDevice(registered, username);
    this.deviceSignals(registered, username, enough)
      .forEach(function (d: Json): void {
        add(d.id, d.evidence);
      });
    // A WEBAUTHN CEREMONY MAY FOLLOW (#259): the door assessed before the
    // key that may name a device was presented, and `amend()` gives this
    // assessment that device once the session's start recognises it. Until
    // then the device feature is held back, so the history counts one
    // device for this sign-in — the one amend() settles on — and never
    // the fingerprint AND the device.
    // Only a sign-in awaits one: a live session's re-assessment counts
    // nothing.
    const awaiting = input.deviceAwaited === true &&
      input.phase !== 'session';
    // THE DEVICE FEATURE (`device-id`, DEVICE_ID_FEATURE above — not the
    // model's `device`, which is the device type; #506): the person's own
    // registered device where one proved the sign-in — its register id,
    // which no browser update or cleared fingerprint changes — and the
    // browser fingerprint (#62 P6) otherwise. A registered device of the
    // person's own is NEVER a `new-device`: its key was proven to be theirs
    // at enrolment, which is stronger than any history, so the first
    // sign-in from a phone they just registered is not doubted for being the
    // first. The history still records it under its id.
    const deviceFeature = own ? 'registered:' + String(registered.id)
                              : String(context.device || '');
    if (!own && context.device && enough) {
      const seenDevice = await store.featureCounts(realm, subject,
        [{ feature: DEVICE_ID_FEATURE, value: deviceFeature }], sealing);
      if (!seenDevice.length) {
        add('new-device', deviceFeature.slice(0, 12));
      }
    }
    // THE TLS STACK, not the raw JA4: a resumed session adds two extensions,
    // so one client has two JA4s (`tls/client_hello.ts`'s `stack()`).
    const tlsStack = String(context.tlsStack || context.ja4 || '');
    if (tlsStack && enough) {
      const seen = await store.featureCounts(realm, subject,
        [{ feature: TLS_STACK_FEATURE, value: tlsStack }], sealing);
      if (!seen.length) {
        add('new-tls-stack', tlsStack);
      }
    }
    // THE FEDERATION RELATIONSHIP (#565). Every federated sign-in names its
    // relationship as the credential's fingerprint, and the history counts
    // `federation:<id>` under the credential feature, so a provider this
    // person never signed in through is visible — once there is history
    // enough for an absence to mean anything. And the operator may weight
    // one relationship (`federation:<id>=<factor>` in risk.signalFactors).
    if (credential.kind === 'federation' && credential.fingerprint) {
      // The history holds the credential as `<kind>:<fingerprint>`, the
      // fingerprint being the relationship id's digest; the id itself is
      // what the evidence and an operator's factor name.
      const relationship = String(credential.relationship ||
                                  credential.fingerprint);
      if (enough) {
        const seenProvider = await store.featureCounts(realm, subject,
          [{ feature: CREDENTIAL_FEATURE,
             value: 'federation:' + String(credential.fingerprint) }],
          sealing);
        if (!seenProvider.length) {
          add('new-federated-provider', relationship);
        }
      }
      const weight = this.factors().relationships[relationship];
      if (weight !== undefined) {
        signals.push({ signal: 'federated-provider-weight', factor: weight,
                       what: SIGNALS['federated-provider-weight'].what,
                       evidence: relationship });
      }
    }
    const since = at - HOUR_MS;
    const mine = await store.listFailures(realm, { since: since,
      subject: subject, limit: 1, excludeDoor: NOT_PASSWORD_DOORS }, sealing);
    if (mine.total >= accountFailureThreshold()) {
      add('account-failures', String(mine.total));
    }
    const replays = await store.listFailures(realm, { since: since,
      subject: subject, limit: 1, door: TOTP_REPLAY_DOOR }, sealing);
    if (replays.total) {
      add('totp-replay', String(replays.total));
    }
    // NOT FROM A NETWORK THE OPERATOR ALLOW-LISTED (#311, rcbj
    // 2026-09-28). `network-failures` says the NETWORK is hostile: refused
    // passwords from anybody behind it. An operator who put the address on
    // this realm's allow list has declared that network trusted, so counting
    // its refusals against every person signing in from it contradicts the
    // declaration — and it is exactly what happened on testidp, where the
    // suite (allow-listed) refuses passwords on purpose and every later
    // first sign-in with one more signal of its own (a TOTP replay the job
    // made) went MEDIUM and was refused a step-up it could not answer. The
    // person's OWN failures (`account-failures`) and replays still count:
    // the allow list vouches for the network, not for an account.
    const allowListed = lists.some(function (l: Json): boolean {
      return l.category === 'operator-allow';
    });
    if (found.prefix && !allowListed) {
      const theirs = await store.listFailures(realm, { since: since,
        prefix: found.prefix, limit: 1, excludeDoor: NOT_PASSWORD_DOORS },
                                              sealing);
      if (theirs.total >= networkFailureThreshold()) {
        add('network-failures', String(theirs.total));
      }
      // ACCOUNTS THIS NETWORK CREATED THROUGH FEDERATED SIGN-INS (#565),
      // under the same allow-list exemption: the operator vouched for the
      // network.
      const signups = await store.listFailures(realm, { since: since,
        prefix: found.prefix, limit: 1, door: FEDERATED_SIGNUP_DOOR },
                                               sealing);
      if (signups.total >= networkSignupThreshold()) {
        add('network-signups', String(signups.total));
      }
    } else if (found.prefix) {
      log.debug("RiskEngine: network-failures not counted — the address is " +
                "on the realm's operator allow list.");
    }

    // THE SCORE AND ITS LEVEL, with the address evidence capped at MEDIUM
    // for a known context (#226; ADDRESS_SIGNALS, above). The cap holds the
    // SCORE just under the HIGH line rather than relabelling the level, so
    // the score, the level and the bands Monitoring → Risk Scoring draws
    // stay one story; what was capped is on the model's row.
    const knownContext = enough && !!attempt.ua &&
      user.count('ip', attempt.ip) >= minimumHistory() &&
      user.count('ua', attempt.ua) >= minimumHistory();
    let score = modelled.score === null ? 1 : modelled.score;
    signals.forEach(function (s: Json): void {
      score *= s.factor;
    });
    let capped = knownContext ? this.capped(score, signals) : null;
    if (capped) {
      score = capped.score;
    }
    // AFTER the product and AFTER the cap (#965). The cap runs first, so
    // it cannot pull a compromising signal back under HIGH, and a lowering
    // factor has already been multiplied in. Nothing after this divides.
    const beforeFloor = score;
    score = this.floored(score, signals.map(function (s: Json): string {
      return String(s.signal);
    }));
    if (capped && score !== beforeFloor) {
      // The floor raised a score the cap had held just under HIGH. The
      // record must not still say the cap holds it there.
      capped = null;
    }
    const evidence = signals.filter(function (s: Json): boolean {
      return LOWERING_ONLY.indexOf(s.signal) < 0;
    });
    const level = modelled.score === null && !evidence.length ? 'UNSCORED'
      : this.levelOf(score);
    // Before the row, so the record keeps the fact the policy is about to
    // read (#1389). The pending stack is set AFTER the row, as
    // `deviceAwaited` is: the store must not keep a value `settle()` learns.
    const tlsOnly = this.tlsOnlyElevation(score, signals);
    const assessment: Json = {
      realm: realm, id: randomId(), at: at,
      // `user` for a sign-in; `session` for a live session whose context
      // moved (#62 P4), which is scored against the history and does not
      // add to it — it is not an attempt to sign in.
      phase: input.phase === 'session' ? 'session' : 'user',
      door: String(input.door || ''), subject: subject,
      sessionId: String(input.sessionId || ''),
      clientId: String(input.clientId || ''),
      addressSealed: sealing && address
        ? String(keystore().seal(address, 'risk.address') || '') : '',
      addressPrefix: found.prefix || '0.0.0.0/0',
      asn: Number(network.asn) || 0, asOrg: String(network.asOrg || ''),
      country: String(geo.country || ''),
      subdivision: String(geo.subdivision || ''),
      city: String(geo.city || ''),
      latitude: geo.latitude === undefined ? null : geo.latitude,
      longitude: geo.longitude === undefined ? null : geo.longitude,
      accuracyKm: Number(geo.accuracyKm) || 0,
      ipLists: found.lists.map(function (l: Json): string {
        return l.category;
      }),
      uaHash: attempt.ua, uaFamily: device.browser, uaOs: device.os,
      uaPlatform: device.device, bot: device.bot,
      ja4: String(context.ja4 || ''),
      credentialKind: String(credential.kind || ''),
      credentialHash: String(credential.fingerprint || ''),
      aaguid: String(credential.aaguid || ''),
      // The model's FIDO certification level, where the metadata lists it.
      authenticatorCert: authenticator
        ? String(authenticator.model.certificationLevel || '') : '',
      backupEligible: credential.backupEligible,
      backupState: credential.backupState,
      datasets: Object.assign({}, found.datasets,
                              authenticator
                                ? { 'fido.mds3': authenticator.version } : {},
                              { stale: found.stale,
                                attributions: found.attributions }),
      // THE MODEL'S FACTORS EXPLAIN ITS WHOLE SCORE (#499): `ip`, `ua`
      // and `user` (the user term, p(u|A)/p(u|L)) multiply to `score`, and
      // `terms` holds the counts the user term is made of.
      signals: [{ signal: 'model', score: modelled.score,
                  factors: modelled.factors || null,
                  terms: modelled.terms || null,
                  why: modelled.why || '',
                  knownContext: knownContext,
                  // THE LEVELS WHOSE LOOKUP FOUND NOTHING (#502): no
                  // network, no country, no browser bowser could name —
                  // counted as unseen on both sides, so a new address on
                  // an unmapped network is new. Recorded whether or not
                  // the sign-in was scored.
                  unknown: riskModel.unknownLevels(attempt),
                  capped: capped ? capped.why : '',
                  // Lists the address is on that were set aside for a
                  // special-purpose address (#226), so the record says so.
                  listsSetAside: found.lists.filter(function (l: Json) {
                    return !!SIGNALS[l.category] && lists.indexOf(l) < 0;
                  }).map(function (l: Json): string {
                    return l.category;
                  }),
                  // THE REGISTERED DEVICE BEHIND THE SIGN-IN (#164 phase
                  // 5), on the model's row because that row is a JSON
                  // value in every store — what Monitoring → Risk draws
                  // beside the browser. Never a key, never a thumbprint.
                  device: RiskEngine.deviceOnAssessment(registered, own)
                }].concat(signals),
      score: score, level: level, tlsOnly: tlsOnly, decision: 'observe'
    };
    made.answer = assessment;
    await store.recordAssessment(assessment, sealing);
    // WHAT THE PERSON WOULD BE TOLD OF (#2162), on the answer only — set
    // after the row was written, so no store keeps it — and enumerable,
    // because the answer may cross a persisted step (`pendingMfa`) before
    // the session it alerts about starts. A country is new where the person
    // has history enough for an absence to mean anything and none of it was
    // there; an unmapped address names no country, and is not new.
    const newCountry = enough && !riskModel.missing(attempt.country) &&
      user.count('country', attempt.country) === 0;
    assessment.alerts = RiskEngine.alertKindsOf(signals, level, newCountry);
    assessment.alertsAnyLevel = RiskEngine.anyLevelKindsOf(signals,
                                                           newCountry);

    // THE HISTORY MOVES ON, after the score was taken against it — for a
    // sign-in. A live session's re-assessment (#62 P4) is not an attempt to
    // sign in, and counting it would teach the model that the context a
    // stolen cookie is replayed from is where this person signs in.
    const moves: Json[] = [];
    const counting = input.phase !== 'session';
    const seenKeys = new Set<string>();
    // Called once per count moved, so no Entering/Leaving pair: a hot path,
    // as the code style allows when it says so.
    const move = function (who: string, feature: string,
                           value: string): void {
      const k = who + '\u0000' + feature + '\u0000' + value;
      if (!seenKeys.has(k)) {
        seenKeys.add(k);
        moves.push({ subject: who, feature: feature, value: value });
      }
    };
    // A level whose lookup found nothing is not a value (#502): it is not
    // counted for the person or the population, and it is not a network or
    // a country the address was seen in, so no distinct count ever holds it.
    [subject, POPULATION].forEach(function (who: string): void {
      move(who, '_total', '');
      riskModel.FEATURES.forEach(function (f: Json): void {
        f.levels.forEach(function (level: Json, i: number): void {
          if (i === 0 || !riskModel.missing(attempt[level[0]])) {
            move(who, level[0], String(attempt[level[0]]));
          }
        });
      });
    });
    riskModel.FEATURES.forEach(function (f: Json): void {
      const first = f.levels[0][0];
      f.levels.slice(1).forEach(function (level: Json): void {
        if (!riskModel.missing(attempt[level[0]])) {
          move(POPULATION, first + '>' + level[0], String(attempt[first]) +
               '|' + String(attempt[level[0]]));
        }
      });
    });
    move(POPULATION, 'user', subject);
    // THE TLS STACK IS NOT COUNTED UNTIL THE SIGN-IN SUCCEEDS (#1389). A
    // sign-in is assessed before any session exists (`sessionId` empty) and
    // before the issuance policy is asked, so counting the JA4 here taught a
    // refused attempt's browser to the history and the retry was no longer
    // `new-tls-stack`. A session that already exists — a door that assessed
    // after the sign-in, or a caller that named one — still counts it now.
    // A live session's re-assessment (`phase` `session`) still pushes the
    // feature onto `moves` and does not increment (`counting` is false), and
    // holds nothing pending, because nothing settles it as a sign-in.
    const tlsValue = String(context.tlsStack || context.ja4 || '');
    const holdTls = !!tlsValue && counting && !String(input.sessionId || '');
    if (tlsValue && !holdTls) {
      move(subject, TLS_STACK_FEATURE, tlsValue);
    }
    if (deviceFeature && !awaiting) {
      move(subject, DEVICE_ID_FEATURE, deviceFeature);
    }
    if (credential.fingerprint || credential.kind) {
      move(subject, CREDENTIAL_FEATURE,
           String(credential.kind || '') + ':' +
           String(credential.fingerprint || ''));
    }
    if (counting) {
      await store.incrementCounts(realm, moves, at, sealing);
    }
    // THE STANDING BEFORE, so a CHANGE of level is seen (#62 P4).
    // THE SESSION'S CONTEXT, for continuous evaluation (P4). Since P3 an
    // assessment is made BEFORE the session exists, so the context rides on
    // the answer and `settle()` writes it once the session has an id; an
    // assessment made for a session that already exists writes it here.
    const sessionContext = { realm: realm, subject: subject,
      addressPrefix: assessment.addressPrefix, asn: assessment.asn,
      country: assessment.country, uaHash: assessment.uaHash,
      ja4: assessment.ja4, jkt: '', score: score, level: level,
      updatedAt: at };
    if (assessment.sessionId) {
      await store.upsertSessionContext(Object.assign({
        sessionId: assessment.sessionId }, sessionContext), sealing);
    }
    Object.defineProperty(assessment, 'sessionContext',
                          { value: sessionContext, enumerable: false });
    await this.moveStanding({ realm: realm, subject: subject,
      score: score, level: level,
      reason: signals.map(function (s: Json): string {
        return s.signal;
      }).join(', ') || (modelled.score === null ? String(modelled.why)
                                                : 'the model'),
      lastAssessment: assessment.id, updatedAt: at },
      String(input.username || ''), RiskEngine.riskOf(assessment),
      assessment);
    if (own && counting && !awaiting) {
      this.setDeviceLevel(registered, assessment);
    }
    // WHAT `amend()` NEEDS AND THE ROW DOES NOT HOLD (#259), on the answer
    // only — set after the row was written, so no store keeps it. It is an
    // ordinary field because the answer may cross a persisted, replicated
    // step (`pendingMfa`) before the session starts on another node; the
    // fingerprint is the keyed digest the history would have counted.
    if (awaiting) {
      assessment.deviceAwaited = { fingerprint: String(context.device || ''),
                                   enough: enough };
    }
    // THE STACK `settle()` COUNTS ON SUCCESS (#1389), on the answer only —
    // after the row, so the store does not keep it — and enumerable, because
    // the answer may cross a persisted step onto another worker, whose map
    // does not hold it. The process-local map covers a settle that is given
    // the id and not the object (the KDC, WS-Trust's door).
    if (holdTls) {
      assessment.tlsPending = tlsValue;
      this.notePendingTls(String(assessment.id), {
        realm: realm, subject: subject, value: tlsValue, at: at });
    }
    // ASSESSED AFTER THE SESSION STARTED (a door that assessed nothing
    // before, `authn.ts`'s `assessRisk()`): the sign-in has succeeded, so
    // the person is told now. A door that assessed before is told from
    // `settle()`, once the session it decided on exists.
    if (assessment.sessionId && input.phase !== 'session') {
      this.signedIn(assessment, String(input.username || ''));
    }
    log.info('risk: ' + subject + ' at ' + assessment.door + ' scored ' +
             (modelled.score === null ? 'nothing (' + modelled.why + ')'
                                      : score.toPrecision(3)) + ' — ' +
             level + (signals.length ? ' (' + signals.length +
                                       ' signal(s))' : '') + '.');
    log.debug("Leaving RiskEngine.assessNow().");
    return assessment;
  }

  // -------------------------------------------------------------------------
  // A PERSON'S STANDING WRITTEN, HELD, AND ANSWERED (#62 P4).
  //
  // A LEVEL THAT MOVED IS OWED ITS REACTIONS, and is written down with the
  // standing, in the same transaction (`persistence/risk_owed.js`): the
  // level it moved from is the row's own, read under its lock, so two
  // sign-ins at once see one change between them. They are answered in the
  // background straight after, never awaited, so that a slow or failing
  // reaction never reaches the sign-in. A change that could not be answered
  // stays owed, and is answered again here, at the person's next standing,
  // or by the `risk.owed-reactions` job.
  //
  // UNSCORED is no level to react to, and a first standing has no level
  // before it. A CHANGE ABOUT SOMEBODY NOBODY NAMED is recorded on the
  // standing and owes nothing: every reaction is about a person by name —
  // their sessions, their account, the subject of an event. Every door names
  // them; an assessment made without a name (a test of the model) does not
  // reach out to the rest of the service.
  //
  // `claimKey` (#259) is what each reaction is claimed once for: the
  // assessment's id, or — for the level an `amend()` moved it to — a key of
  // the amendment's own, because the first level's reactions were claimed
  // under the id and the second level's would otherwise all be refused as
  // already taken.
  // -------------------------------------------------------------------------
  private async moveStanding(row: Json, username: string, risk: Json,
                             assessment: Json,
                             claimKey?: string): Promise<void> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.moveStanding().");
    const found = RiskEngine.riskOf(assessment);
    const stood = await store.upsertSubject(Object.assign({}, row, {
      owe: {
        claim: String(claimKey || assessment.id || ''), username: username,
        score: found ? found.score : null,
        signals: found ? found.signals : [],
        // A sign-in's reaction ends what was held before it (#226); a
        // session re-assessment (`phase` session or rescore) has no new
        // session to spare and ends all.
        earlierOnly: assessment.phase === 'user',
        // The detector already sent RISC credential-compromise about this
        // very evidence (#294; see respond()).
        compromiseAnnounced: assessment.compromiseAnnounced === true,
        assessment: String(assessment.id || '')
      } }), this.sealing());
    this.holdStanding(row.realm, row.subject, username, risk);
    this.answerStanding(row.realm, row.subject, stood);
    log.debug("Leaving RiskEngine.moveStanding().");
  }

  // What a standing owes, answered in the background: the changes left from
  // earlier first, then its own.
  private answerStanding(realm: string, subject: string, stood: Json): void {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.answerStanding().");
    const own = stood.owed;
    const self = this;
    // One of its own level is part of it now (`risk_owed.js`).
    const earlier = stood.earlier.filter(function (one: Json): boolean {
      return (!own || one.level !== own.level) && !self.beingAnswered(one);
    });
    if (!own && !earlier.length) {
      log.debug("Leaving RiskEngine.answerStanding(). Nothing is owed.");
      return;
    }
    // WHAT THE PERSON HELD BEFORE THIS SIGN-IN (#226), taken NOW — in the
    // same tick as the assessment, before the door that asked for it starts
    // a session. The reactions run afterwards, and ending "everything" then
    // ended the session this sign-in had just been PERMITTED, by the
    // issuance policy, on this very risk: the console's alarm-permitted
    // sign-in was thrown out 150 ms after it was let in. It is not written
    // down with the change: a session's handle is its bearer's secret. A
    // later attempt goes by when a session began instead.
    let heldBefore: string[] | null = null;
    if (own && own.earlierOnly) {
      try {
        heldBefore = this.deps.lazy('../common/account_state')
          .heldBy(own.username);
      } catch (e) {
        log.debug("Caught in RiskEngine.answerStanding(): " +
                  ((e && e.message) || e));
        // respond() asks again, and leaves the change owed if it still
        // cannot be said.
        heldBefore = null;
      }
    }
    (async function (): Promise<void> {
      for (const one of earlier) {
        await self.answerOwed(realm, subject, one, null, true);
      }
      if (own) {
        await self.answerOwed(realm, subject, own, heldBefore, false);
      }
    })().catch(function (e: Json): void {
      log.debug("Caught in RiskEngine.answerStanding(): " +
                ((e && e.message) || e));
      // respond() handles its own failures; this is its belt and braces.
    });
    log.debug("Leaving RiskEngine.answerStanding(). " + (own
      ? (own.previous || 'none') + ' to ' + own.level : 'Earlier ones') +
      ".");
  }

  // A CHANGE THIS YOUNG IS ITS FIRST ATTEMPT'S. That one alone has the ids of
  // what was held before the sign-in; another claiming from it in the same
  // moment — the same sign-in amended with its device, a run of the job —
  // goes by the second things began in, and would end the session this
  // sign-in was just permitted.
  private beingAnswered(one: Json): boolean {
    const { log, now } = this.deps;
    log.debug("Entering RiskEngine.beingAnswered().");
    const young = now() - one.at < OWED_FIRST_ATTEMPT_MS;
    log.debug("Leaving RiskEngine.beingAnswered(). " + young);
    return young;
  }

  // One change that is owed, answered: true when nothing is owed for it any
  // more. `later` is an attempt after the first, which may be on another
  // node.
  private async answerOwed(realm: string, subject: string, one: Json,
                           heldBefore: string[] | null,
                           later: boolean): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering RiskEngine.answerOwed(). " + one.level);
    const done = await this.respond({ realm: realm, subject: subject,
      username: one.username, level: one.level, previousLevel: one.previous,
      score: one.score, signals: one.signals, heldBefore: heldBefore,
      compromiseAnnounced: one.compromiseAnnounced,
      assessmentId: one.assessment, claimKey: one.claim,
      owed: one, later: later });
    log.debug("Leaving RiskEngine.answerOwed(). " +
              (done.owed ? 'Still owed.' : 'Answered.'));
    return !done.owed;
  }

  // -------------------------------------------------------------------------
  // THE `risk.owed-reactions` JOB (#62 P4): every change still owed its
  // reactions, in every realm. A person's next standing answers their own;
  // this is for the person who does nothing more. The one caller of
  // `owedAfter()`, which reads the whole table.
  // -------------------------------------------------------------------------
  /**
   * Answers every change of level still owed its reactions, for the
   * `risk.owed-reactions` job.
   *
   * @param ctx - the scheduler's run, `stillOwner()` asked between people
   * @returns how many changes were answered and how many are still owed
   */
  async answerAllOwed(ctx?: Json): Promise<Json> {
    const { log, store, lazy } = this.deps;
    log.debug("Entering RiskEngine.answerAllOwed().");
    const realms = lazy('../common/realms');
    const sealing = this.sealing();
    const out = { answered: 0, owed: 0 };
    const self = this;
    let after: Json = null;
    let more = true;
    while (more) {
      const page: Json[] = await store.owedAfter(after, OWED_PAGE, sealing);
      for (const who of page) {
        if (ctx && typeof ctx.stillOwner === 'function' &&
            !ctx.stillOwner()) {
          log.debug("Leaving RiskEngine.answerAllOwed(). No longer ours.");
          return out;
        }
        // A realm that has gone has nobody to answer for; its rows go with
        // it.
        const realm = realms.get(who.realm);
        for (const one of realm ? who.changes : []) {
          if (self.beingAnswered(one)) {
            continue;
          }
          const answered = await realms.run(realm, function () {
            return self.answerOwed(who.realm, who.subject, one, null, true);
          });
          out[answered ? 'answered' : 'owed']++;
        }
      }
      after = page[page.length - 1];
      more = page.length === OWED_PAGE;
    }
    if (out.answered || out.owed) {
      log.info('risk: ' + out.answered + ' change(s) of risk answered, ' +
               out.owed + ' still owed their reactions.');
    }
    log.debug("Leaving RiskEngine.answerAllOwed().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE REACTIONS TO A CHANGE (#62 P4): the `risk-response` policy says
  // which (`xacml/xacml_risk_pep.ts`), each is claimed once for this
  // assessment (`claimAction()`), and each is taken — announced over CAEP
  // in every mode; ending everything, RISC credential-compromise and
  // disabling only where risk decisions are ENFORCED (product, or
  // `risk.enforceInDevelopment`), and recorded as observed otherwise. One
  // audit row says what was decided and what was done. Never rejects.
  //
  // `change.owed` is the change as the standing's row keeps it. Each step
  // is then made on that row, by one caller of every node; what the policy,
  // the store or conditional access could not answer leaves the change owed
  // (`owed` in the answer), and what was already claimed is not claimed
  // again. A reaction that was claimed and FAILED is not tried again: it is
  // recorded under STS-RISK-0021, and trying twice could take it twice.
  // -------------------------------------------------------------------------
  /**
   * Takes the reactions the `risk-response` policy names for a change of
   * standing, each claimed once per assessment.
   *
   * CAEP is announced in every mode; ending sessions, RISC and disabling
   * happen only where risk decisions are enforced. Never rejects.
   * @param change - the person, the new and previous level, the score and
   *   the signals; `owed`, the change as the standing keeps it; and `later`,
   *   true for an attempt after the first
   * @returns what was decided and done, and `owed` when some of it was not
   */
  async respond(change: Json): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.respond(). " + change.username);
    const sealing = this.sealing();
    const owed = change.owed || null;
    const who = { realm: change.realm, subject: change.subject,
                  level: change.level, claim: change.claimKey };
    // Why some of it is still owed, one reason each.
    const undecided: string[] = [];
    let decided: Json = { reactions: [], policy: '', why: '' };
    let heldBefore = change.heldBefore;
    if (owed && owed.reacted) {
      log.debug("RiskEngine.respond(): only conditional access is to look.");
    } else {
      decided = this.decideReactions(change, undecided);
    }
    if (owed && owed.earlierOnly && !Array.isArray(heldBefore) &&
        decided.reactions.indexOf('risk-end-sessions') >= 0) {
      // Before the claim: a claim made and not taken is a reaction lost.
      heldBefore = this.heldEarlier(change.username, owed.at);
      if (!heldBefore) {
        undecided.push('what they held before it could not be read');
        decided.reactions = decided.reactions.filter(
          function (one: string): boolean {
            return one !== 'risk-end-sessions';
          });
      }
    }
    const enforced = this.enforced();
    const taken: string[] = [];
    const observed: string[] = [];
    const failed: string[] = [];
    const alreadySent: string[] = [];
    for (const reaction of decided.reactions) {
      let claimed = false;
      try {
        claimed = owed
          ? await store.owedStep(who, OWED_STEP.CLAIM, reaction, sealing)
          : await store.claimAction(change.realm, change.subject, reaction,
                                    change.claimKey || change.assessmentId,
                                    sealing);
      } catch (e) {
        log.debug("Caught in RiskEngine.respond(): " +
                  ((e && e.message) || e));
        // A claim that could not be made is a reaction not taken: taking it
        // unclaimed could take it twice. It stays owed.
        undecided.push(reaction + ' could not be claimed (' +
                       ((e && e.message) || e) + ')');
        claimed = false;
      }
      if (!claimed) {
        continue;
      }
      if (reaction !== 'risk-announce' && !enforced) {
        observed.push(reaction);
        bump(tally.reactions.observed, reaction);
        continue;
      }
      // ONE SET FOR ONE CLONED KEY (#294). `credentials.noteKeyCloned()`
      // sends RISC credential-compromise itself, so the event does not
      // depend on this policy being installed, and then sets the standing
      // HIGH — which this policy answers with the same event about the same
      // key. The change says the detector already sent it; the reaction is
      // then recorded as done rather than done twice. The fact is carried
      // on the change, not looked up: the detector and this reaction are
      // one call chain in one process, so there is no window to choose and
      // no store for another node to disagree with, and the claim above
      // still makes the reaction once per assessment for the cluster.
      if (reaction === 'risk-credential-compromise' &&
          change.compromiseAnnounced === true) {
        alreadySent.push(reaction);
        bump(tally.reactions.taken, reaction);
        continue;
      }
      try {
        await this.take(reaction, Object.assign({}, change,
                                                { heldBefore: heldBefore }));
        taken.push(reaction);
        bump(tally.reactions.taken, reaction);
      } catch (e) {
        bump(tally.reactions.failed, reaction);
        log.warn(errorCodes.tag('STS-RISK-0021') + 'risk: the reaction ' +
                 reaction + ' to ' + change.username + '\'s risk going to ' +
                 change.level + ' failed: ' + ((e && e.message) || e));
        failed.push(reaction);
      }
    }
    // THE REACTIONS ARE DONE WITH, said on the row by one caller, who writes
    // the audit row; so does a caller that took any of them.
    let first = !owed;
    if (owed && !owed.reacted && !undecided.length) {
      first = await this.owedStep(who, OWED_STEP.REACTED, undecided);
    }
    if (first || taken.length || observed.length || failed.length ||
        alreadySent.length) {
      this.auditResponse(change, { decided: decided, taken: taken,
        observed: observed, failed: failed, alreadySent: alreadySent });
    }
    // ONGOING EVALUATION (#1396). A risk change asks conditional access
    // again, whatever the reactions above came to.
    const looked = await this.askConditionalAccess(change);
    if (owed && looked && !undecided.length) {
      await this.owedStep(who, OWED_STEP.SETTLE, undecided);
    }
    if (owed && undecided.length) {
      log.warn(errorCodes.tag('STS-RISK-0020') + 'risk: ' + change.username +
               '\'s change of risk (' + (change.previousLevel || 'none') +
               ' to ' + change.level + ') is still owed its reactions: ' +
               undecided.join('; ') + '.');
    }
    log.debug("Leaving RiskEngine.respond().");
    return { reactions: decided.reactions, taken: taken, observed: observed,
             failed: failed, alreadySent: alreadySent,
             owed: !!owed && (!looked || !!undecided.length) };
  }

  // The `risk-response` policy asked, and why it could not say in
  // `undecided`.
  private decideReactions(change: Json, undecided: string[]): Json {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.decideReactions().");
    let decided: Json = null;
    try {
      decided = lazy('../xacml/xacml_risk_pep').decide({
        username: change.username, level: change.level,
        previousLevel: change.previousLevel, score: change.score,
        signals: change.signals });
      if (decided.undecided) {
        undecided.push(decided.undecided);
      }
    } catch (e) {
      log.debug("Caught in RiskEngine.decideReactions(): " +
                ((e && e.message) || e));
      // The policy store could not be read, or there is no XACML family in
      // this process: nothing is decided, so nothing is done, and the
      // change stays owed.
      decided = { reactions: [], policy: '', why: 'no risk-response PEP' };
      undecided.push('the risk-response policy could not be asked (' +
                     ((e && e.message) || e) + ')');
    }
    log.debug("Leaving RiskEngine.decideReactions().");
    return decided;
  }

  // What a person holds that began before `at`, or null where it cannot be
  // said.
  private heldEarlier(username: string, at: number): string[] | null {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.heldEarlier().");
    let held: string[] | null = null;
    try {
      held = lazy('../common/account_state').heldBy(username, at);
    } catch (e) {
      log.debug("Caught in RiskEngine.heldEarlier(): " +
                ((e && e.message) || e));
      // Null: the caller leaves the reaction owed.
      held = null;
    }
    log.debug("Leaving RiskEngine.heldEarlier().");
    return held;
  }

  // One step of an owed change on its row: true for the one caller that
  // made it. A step that could not be written is a reason in `undecided`.
  private async owedStep(who: Json, step: string,
                         undecided: string[]): Promise<boolean> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.owedStep(). " + step);
    let made = false;
    try {
      made = await store.owedStep(who, step, '', this.sealing());
    } catch (e) {
      log.debug("Caught in RiskEngine.owedStep(): " + ((e && e.message) || e));
      undecided.push('that it was answered could not be written (' +
                     ((e && e.message) || e) + ')');
    }
    log.debug("Leaving RiskEngine.owedStep(). " + made);
    return made;
  }

  // Conditional access asked about the person again: false when it could
  // not say. A LATER ATTEMPT reads the standing first, because the process
  // making it may hold none, or an old one, and conditional access decides
  // on the one this process holds.
  private async askConditionalAccess(change: Json): Promise<boolean> {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.askConditionalAccess().");
    let looked = false;
    try {
      if (change.later) {
        const read = await this.loadStanding(change.realm, change.username,
                                             change.subject);
        if (!read || read.unread === true) {
          throw new Error('their standing could not be read');
        }
      }
      const answer = lazy('../conditional-access/ca_service').reevaluate(
        change.username, (change.signals || []).join(','));
      looked = !(answer && answer.undecided);
    } catch (e) {
      log.debug("Caught in RiskEngine.askConditionalAccess(): " +
                ((e && e.message) || e));
      // This class's logger has warn, not error. The code stays on the line.
      log.warn(errorCodes.tag('STS-CA-0002') +
        'risk: conditional access could not be reevaluated for ' +
        change.username + ': ' + ((e && e.message) || e));
    }
    log.debug("Leaving RiskEngine.askConditionalAccess(). " + looked);
    return looked;
  }

  // One audit row and one log line: what was decided about a change of risk
  // and what was done.
  private auditResponse(change: Json, done: Json): void {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.auditResponse().");
    const { decided, taken, observed, failed, alreadySent } = done;
    try {
      lazy('../common/audit').audit({
        action: 'risk.response', actor: 'risk scoring',
        protocol: 'Risk scoring', channel: 'internal',
        target: change.username,
        errorCode: failed.length ? 'STS-RISK-0021'
          : (observed.length ? 'STS-RISK-0019' : undefined),
        summary: change.username + '\'s risk went from ' +
                 (change.previousLevel || 'none') + ' to ' + change.level +
                 (taken.length ? '; taken: ' + taken.join(', ') : '') +
                 (observed.length ? '; observed only: ' +
                                    observed.join(', ') : '') +
                 (alreadySent.length ? '; already sent by its detector: ' +
                                       alreadySent.join(', ') : '') +
                 (failed.length ? '; FAILED: ' + failed.join(', ') : ''),
        detail: { level: change.level, previous: change.previousLevel,
                  signals: (change.signals || []).join(', '),
                  assessment: change.assessmentId,
                  policy: String(decided.policy || ''),
                  permitted: decided.reactions.join(', '),
                  alreadySent: alreadySent.join(', ') }
      });
    } catch (e) {
      log.debug("Caught in RiskEngine.auditResponse(): " +
                ((e && e.message) || e));
      // The audit log is not loaded in this process; the log line below is
      // the record.
    }
    log.info('risk: ' + change.username + ' went from ' +
             (change.previousLevel || 'none') + ' to ' + change.level +
             '; the risk-response policy permitted ' +
             (decided.reactions.join(', ') || 'nothing') +
             (observed.length ? ' (observed only: ' + observed.join(', ') +
                                ')' : '') + '.');
    log.debug("Leaving RiskEngine.auditResponse().");
  }

  // One reaction, taken. Throws on failure, which respond() records.
  private async take(reaction: string, change: Json): Promise<void> {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.take(). " + reaction);
    const reason = (change.signals || []).join(', ');
    switch (reaction) {
      case 'risk-announce':
        await lazy('../ssf/ssf').riskAutoEmit({ username: change.username,
          sub: change.subject, previous: change.previousLevel,
          current: change.level, reason: reason });
        break;
      case 'risk-end-sessions': {
        // A sign-in's reaction ends only what was held BEFORE it (#226; see
        // answerStanding()), and nothing when nothing was — an empty selection
        // is a GLOBAL logout to `terminate()`, which would end exactly the
        // session this is sparing.
        const before = Array.isArray(change.heldBefore)
          ? change.heldBefore : null;
        if (before && !before.length) {
          log.debug("Leaving RiskEngine.take(). Nothing was held before.");
          return;
        }
        const ended = lazy('../common/account_state').endEverything(
          change.username, { actor: 'risk scoring', channel: 'internal',
            selection: before || undefined,
            // A policy decided it (#242): the risk-response rule.
            initiatingEntity: 'policy',
            by: 'the person\'s risk going to ' + change.level +
                (reason ? ' (' + reason + ')' : '') });
        if (ended && ended.ended === false) {
          throw new Error(String(ended.message || 'nothing was ended'));
        }
        break;
      }
      case 'risk-credential-compromise': {
        const signals = lazy('../ssf/account_signals');
        // WHICH CREDENTIAL: the security key where the evidence is its model
        // (#62 P5), the password otherwise.
        const aKey = (change.signals || []).indexOf(
          'authenticator-compromised') >= 0;
        await signals.credentialCompromised({
          username: change.username,
          credentialType: aKey ? signals.KEY_CREDENTIAL_TYPE : 'password',
          initiatingEntity: 'system',
          reasonAdmin: change.username + '\'s risk went to ' + change.level +
                       ' on evidence about their ' +
                       (aKey ? 'security key' : 'password') + ' (' + reason +
                       ').',
          reasonUser: aKey
            ? 'The model of security key you signed in with is reported ' +
              'compromised. Replace it.'
            : 'Your password may be known to somebody else. Change it.' });
        break;
      }
      case 'risk-disable': {
        const done = lazy('../common/account_state').setDisabled(
          change.username, true, { actor: 'risk scoring', via: 'internal',
            door: 'risk scoring', riscReason: 'hijacking',
            by: 'risk scoring disabling the account (its risk went to ' +
                change.level + ' at a score of ' + change.score + ')',
            reason: 'risk ' + change.level + ' (' + reason + ')' });
        if (!done || !done.ok) {
          throw new Error(((done && done.errors) ||
            ['not disabled']).join(' '));
        }
        break;
      }
    }
    log.debug("Leaving RiskEngine.take().");
  }

  // -------------------------------------------------------------------------
  // A LIVE SESSION, RE-CHECKED (#62 P4) by the `risk.rescore` job: what can
  // change about a session nobody is using is what the datasets and the
  // failure history say about where it came from — an address that has
  // become a Tor exit, a network the operator has since denied, a password
  // being guessed for this person. The device and the model do not move
  // without a request, and a request is `phase: 'session'`'s business.
  //
  // Only UPWARD: a signal the session did not carry makes it riskier, and a
  // signal it carried that has gone (a list rotated) is not a reason to
  // trust it more than its sign-in did. Answers the session's new risk, or
  // null when nothing new was found. A compromising signal already held,
  // whose stored score is still under the HIGH line, is not nothing: the
  // floor raises it (#965). One already at the line, with nothing else
  // fresh, is nothing, and is not written.
  // -------------------------------------------------------------------------
  /**
   * Re-checks a live session against what the datasets and failure history
   * say now; only upward.
   *
   * @param realm - the realm
   * @param session - the session
   * @returns the session's new risk, or null when nothing new was found
   */
  async rescoreSession(realm: string, session: Json): Promise<Json | null> {
    const { log, store, datasets, now, keystore, randomId } = this.deps;
    log.debug("Entering RiskEngine.rescoreSession().");
    const risk = session && session.risk;
    const events = session && Array.isArray(session.events)
      ? session.events : [];
    const last = events.length ? events[events.length - 1] : null;
    const address = last && last.context ? String(last.context.address || '')
                                         : '';
    if (!risk || !address || !session.user || !session.user.sub) {
      log.debug("Leaving RiskEngine.rescoreSession(). Nothing to re-check.");
      return null;
    }
    const sealing = this.sealing();
    const found = await datasets.lookup(address, realm);
    const signals: string[] = [];
    this.countedLists(found, address).forEach(function (l: Json): void {
      signals.push(l.category);
    });
    const since = now() - HOUR_MS;
    const mine = await store.listFailures(realm, { since: since,
      subject: String(session.user.sub), limit: 1,
      excludeDoor: NOT_PASSWORD_DOORS }, sealing);
    if (mine.total >= accountFailureThreshold()) {
      signals.push('account-failures');
    }
    // A code replayed for this person while the session is live (#231).
    const replays = await store.listFailures(realm, { since: since,
      subject: String(session.user.sub), limit: 1, door: TOTP_REPLAY_DOOR },
                                             sealing);
    if (replays.total) {
      signals.push('totp-replay');
    }
    if (found.prefix) {
      const theirs = await store.listFailures(realm, { since: since,
        prefix: found.prefix, limit: 1, excludeDoor: NOT_PASSWORD_DOORS },
                                              sealing);
      if (theirs.total >= networkFailureThreshold()) {
        signals.push('network-failures');
      }
    }
    // A key whose MODEL the FIDO metadata has since reported compromised
    // (#62 P5): the session rests on it.
    const aaguid = last.context.credential
      ? String(last.context.credential.aaguid || '') : '';
    const listed = aaguid ? await datasets.lookupAuthenticator(aaguid) : null;
    if (listed && listed.model.compromised) {
      signals.push('authenticator-compromised');
    }
    const held = (risk.signals || []).map(String);
    const factorOf = this.factors().factors;
    const fresh = signals.filter(function (one: string): boolean {
      return held.indexOf(one) < 0 && factorOf[one] > 1;
    });
    // `0` is a legal score, so this is not `risk.score || 1`. `signals`
    // is what this pass found, held or not, so a model the metadata has
    // since marked compromised is on the floor even when its factor does
    // not multiply; a signal only held is on it too.
    let score = typeof risk.score === 'number' ? risk.score : 1;
    const names = held.concat(signals);
    if (!fresh.length && this.floored(score, names) <= score) {
      log.debug("Leaving RiskEngine.rescoreSession(). Nothing new.");
      return null;
    }
    fresh.forEach(function (one: string): void {
      score *= factorOf[one];
    });
    // The sign-in's known context caps what the session is raised to on
    // address evidence, as it capped the sign-in (#226). The score the
    // session carries already holds its own signals, so the cap is asked
    // about the FRESH ones on top of it. The floor is after that cap, so
    // a known context cannot pull a compromising signal back under HIGH.
    // Nothing after the floor divides the score.
    const recapped = risk.knownContext
      ? this.capped(score, fresh.map(function (one: string): Json {
        return { signal: one, factor: factorOf[one] };
      })) : null;
    if (recapped) {
      score = recapped.score;
    }
    score = this.floored(score, names);
    const level = this.levelOf(score);
    if ((RANK[level] || 0) <= (RANK[String(risk.level)] || 0)) {
      log.debug("Leaving RiskEngine.rescoreSession(). No higher.");
      return null;
    }
    const at = now();
    const subject = String(session.user.sub);
    const assessment: Json = {
      realm: realm, id: randomId(), at: at, phase: 'rescore',
      door: 'the risk.rescore job', subject: subject,
      sessionId: String(session.id || ''), clientId: '',
      addressSealed: sealing
        ? String(keystore().seal(address, 'risk.address') || '') : '',
      addressPrefix: found.prefix || '0.0.0.0/0',
      asn: Number((found.asn || {}).asn) || 0,
      asOrg: String((found.asn || {}).asOrg || ''),
      country: String((found.geo || {}).country || ''),
      ipLists: found.lists.map(function (l: Json): string {
        return l.category;
      }),
      datasets: Object.assign({}, found.datasets,
                              { stale: found.stale,
                                attributions: found.attributions }),
      signals: [{ signal: 'model', score: risk.score, factors: null,
                  why: 'the sign-in\'s score, re-checked' }]
        .concat(held.concat(fresh).map(function (one: string): Json {
          return { signal: one, factor: factorOf[one],
                   what: SIGNALS[one].what,
                   evidence: fresh.indexOf(one) >= 0 ? 'new' : 'held' };
        })),
      score: score, level: level, decision: 'rescore'
    };
    // A fresh raising signal beside a held TLS stack is no longer tls-only
    // (#1389). Set before the row and before `riskOf()`, which copies it
    // onto the standing the session then carries.
    assessment.tlsOnly = this.tlsOnlyElevation(score, assessment.signals);
    await store.recordAssessment(assessment, sealing);
    const username = String(session.user.username || '');
    const next = RiskEngine.riskOf(assessment);
    await this.moveStanding({ realm: realm, subject: subject,
      score: score, level: level, reason: held.concat(fresh).join(', '),
      lastAssessment: assessment.id, updatedAt: at }, username, next,
      assessment);
    log.info('risk: session ' + session.id + ' of ' + username +
             ' re-checked at ' + level + ' (' +
             (fresh.length ? fresh.join(', ')
                           : 'held, still under the HIGH line') + ').');
    log.debug("Leaving RiskEngine.rescoreSession(). " + level + ".");
    return next;
  }

  // -------------------------------------------------------------------------
  // THE `risk.rescore` JOB (#62 P4): every live session the sign-in service
  // holds, re-checked; a session whose risk rose carries the new risk, so
  // every token on it is decided on it. A cluster job — the sessions are a
  // shared store — run once on the leader.
  // -------------------------------------------------------------------------
  /**
   * Re-checks every live session, for the `risk.rescore` job.
   *
   * @returns what was re-checked and changed
   */
  async rescoreLiveSessions(): Promise<Json> {
    const { log, lazy } = this.deps;
    log.debug("Entering RiskEngine.rescoreLiveSessions().");
    const authn = lazy('../authn/authn');
    const realms = lazy('../common/realms');
    const out = { sessions: 0, raised: 0 };
    for (const row of authn.sessionsForRisk()) {
      out.sessions++;
      const self = this;
      const raised = await realms.run(row.realm, function (): Promise<Json> {
        return self.rescoreSession(row.realm.id || '', row.session);
      });
      if (raised) {
        realms.run(row.realm, function (): void {
          authn.adoptSessionRisk(row.id, raised);
        });
        out.raised++;
      }
    }
    tally.rescore.runs++;
    tally.rescore.sessions += out.sessions;
    tally.rescore.raised += out.raised;
    log.debug("Leaving RiskEngine.rescoreLiveSessions(). " + out.raised +
              " raised.");
    return out;
  }

  /**
   * Registers the engine's scheduler jobs.
   *
   * @returns true when they were registered
   */
  registerJobs(): boolean {
    const { log, scheduler, config } = this.deps;
    log.debug("Entering RiskEngine.registerJobs().");
    let s: Json = null;
    try {
      s = scheduler();
    } catch (e) {
      log.debug("Caught in RiskEngine.registerJobs(): " +
                ((e && e.message) || e));
      // No scheduler in this process (a test of this file): no job.
      s = null;
    }
    if (!s || typeof s.register !== 'function' || s.job(RESCORE_JOB)) {
      log.debug("Leaving RiskEngine.registerJobs(). Nothing to do.");
      return false;
    }
    const self = this;
    s.register({
      id: RESCORE_JOB,
      title: 'Risk re-check of live sessions',
      describe: 'Re-checks every live sign-on session against the active ' +
                'datasets and the failure history, and raises the risk of ' +
                'one that has become riskier — an address now on a Tor or ' +
                'deny list, a password being guessed — so every token on it ' +
                'is decided on the new risk, and a person crossing into HIGH ' +
                'is answered by the risk-response policy.',
      owner: 'risk/risk_engine.ts',
      kind: 'cluster',
      everySetting: 'risk.rescoreEveryS', everySettingUnit: 's',
      manual: true,
      off: function (): string {
        return config.value('risk.assessSignIns') === false
          ? 'risk.assessSignIns is off' : '';
      },
      run: function (): Promise<Json> {
        return self.rescoreLiveSessions();
      }
    });
    // NOT OFF WITH `risk.assessSignIns`: what is owed was owed before it was
    // turned off, and a person's "this wasn't me" does not ask that setting.
    s.register({
      id: OWED_JOB,
      title: 'Reactions to a risk that are still owed',
      describe: 'Decides again about every change of a person\'s risk that ' +
                'the risk-response policy or conditional access could not ' +
                'answer when it happened, and takes each reaction once. A ' +
                'person\'s own next sign-in does so sooner.',
      owner: 'risk/risk_engine.ts',
      kind: 'cluster',
      everyMs: function (): number {
        return OWED_EVERY_MS;
      },
      manual: true,
      run: function (ctx: Json): Promise<Json> {
        return self.answerAllOwed(ctx);
      }
    });
    log.debug("Leaving RiskEngine.registerJobs().");
    return true;
  }

  // -------------------------------------------------------------------------
  // WHAT THE PERSON SAID ABOUT ONE OF THEIR OWN SIGN-INS (#62 P6), from
  // /portal/sign-ins. `input`: realm, subject, username, assessmentId,
  // verdict (`confirmed` | `denied`), and the session it was said FROM with
  // that session's level. Answered once per assessment.
  //
  // **"THIS WASN'T ME" is taken at its word**: the person's standing goes to
  // HIGH, `reported-not-me`, and the change is answered by the risk-response
  // policy like any other — everything they hold ended, RISC told the
  // credential is compromised. Anybody who can sign in as the person can say
  // it, and the worst it does is sign the person out and ask them to change
  // a password, which is the right answer to anybody holding it.
  //
  // **"THIS WAS ME" only vouches from somewhere trusted**: it lowers the
  // standing to LOW only when said from a DIFFERENT session that is itself
  // LOW (or unscored) — a hijacked session confirming its own sign-in would
  // otherwise talk its way back to LOW. Said from the flagged session, it is
  // recorded, for calibration, and moves nothing.
  // -------------------------------------------------------------------------
  /**
   * Records what a person said about one of their own sign-ins, once per
   * assessment.
   *
   * "This wasn't me" sets their standing to HIGH; "this was me" lowers it to
   * LOW only when said from a different session that is itself LOW or
   * unscored.
   * @param input - `realm`, `subject`, `username`, `assessmentId`, `verdict`
   *   (`confirmed` or `denied`) and the session it was said from with its
   *   level
   * @returns what was recorded and done
   */
  async feedback(input: Json): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskEngine.feedback(). " + input.verdict);
    const realm = String(input.realm || '');
    const subject = String(input.subject || '');
    const verdict = input.verdict === 'denied' ? 'denied' : 'confirmed';
    const sealing = this.sealing();
    const at = now();
    const held = await store.listAssessments(realm, { since: 0,
      subject: subject, limit: 500 }, sealing);
    const row = held.rows.filter(function (a: Json): boolean {
      return a.id === input.assessmentId;
    })[0];
    if (!row) {
      log.debug("Leaving RiskEngine.feedback(). Not theirs.");
      return { ok: false, why: 'That sign-in is not one of yours, or it is ' +
               'too old to answer.' };
    }
    const recorded = await store.setFeedback(realm, row.id, subject, verdict,
                                             at, sealing);
    if (!recorded) {
      log.debug("Leaving RiskEngine.feedback(). Already answered.");
      return { ok: false, why: 'That sign-in has already been answered.' };
    }
    const before = await store.subjectOf(realm, subject, sealing);
    let moved = '';
    if (verdict === 'denied') {
      const high = Number(this.deps.config.value('risk.highScorePercent')) /
                   100;
      const score = Math.max(high, before ? Number(before.score) || 0 : 0);
      await this.moveStanding({ realm: realm, subject: subject,
        score: score, level: 'HIGH', reason: 'reported-not-me',
        lastAssessment: row.id, updatedAt: at }, String(input.username || ''),
        { level: 'HIGH', score: score, signals: ['reported-not-me'],
          assessmentId: row.id, at: at },
        { id: 'feedback:' + row.id, level: 'HIGH', score: score,
          signals: [{ signal: 'reported-not-me' }], at: at });
      moved = 'HIGH';
    } else if (String(input.fromSessionId || '') !== String(row.sessionId ||
               '') && ['LOW', 'UNSCORED', ''].indexOf(
                 String(input.fromSessionLevel || '')) >= 0 && before &&
               (before.level === 'MEDIUM' || before.level === 'HIGH')) {
      await this.moveStanding({ realm: realm, subject: subject,
        score: Math.min(Number(before.score) || 0, 0.5), level: 'LOW',
        reason: 'confirmed by the person', lastAssessment: row.id,
        updatedAt: at }, String(input.username || ''),
        { level: 'LOW', score: 0.5, signals: [], assessmentId: row.id,
          at: at },
        { id: 'feedback:' + row.id, level: 'LOW', score: 0.5, signals: [],
          at: at });
      moved = 'LOW';
    }
    try {
      this.deps.lazy('../common/audit').audit({
        action: 'risk.feedback', actor: String(input.username || subject),
        protocol: 'Risk scoring', channel: 'http', target: row.id,
        summary: String(input.username || subject) + ' said a sign-in (' +
                 row.level + ', ' + String(row.door || '') + ') ' +
                 (verdict === 'denied' ? 'WAS NOT them' : 'was them') +
                 (moved ? '; their standing is now ' + moved : ''),
        detail: { assessment: row.id, verdict: verdict,
                  level: String(row.level || ''), moved: moved } });
    } catch (e) {
      log.debug("Caught in RiskEngine.feedback(): " + ((e && e.message) ||
                                                        e));
      // No audit log in this process; the log line below is the record.
    }
    log.info('risk: ' + String(input.username || subject) + ' said sign-in ' +
             row.id + ' ' + (verdict === 'denied' ? 'was NOT them' :
                             'was them') + (moved ? '; standing ' + moved :
                                            '') + '.');
    log.debug("Leaving RiskEngine.feedback().");
    return { ok: true, verdict: verdict, moved: moved };
  }

  // -------------------------------------------------------------------------
  // A SECURITY KEY FOUND CLONED (#231). `common/credentials.ts` saw a key's
  // signature counter go BACKWARDS on an assertion whose every other check
  // passed — WebAuthn Level 3 section 6.1.1's evidence that a second copy
  // of the authenticator exists — and refused it. The key proves
  // possession of something somebody else also holds, so, as the FIDO
  // metadata's word about a key's model already does at a sign-in, it is
  // `authenticator-compromised`; and, as `feedback()`'s "this wasn't me"
  // does outside a sign-in, it sets the person's standing to HIGH now, so
  // the `risk-response` policy answers it (ending what they hold, RISC
  // credential-compromise where enforced). `input`: realm, subject,
  // username, evidence. Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Sets a person's standing to HIGH, `authenticator-compromised`, when a
   * security key's signature counter went backwards. Never rejects.
   *
   * @param input - `realm`, `subject`, `username` and `evidence`
   * @returns what was done
   */
  async noteAuthenticatorCompromise(input: Json): Promise<Json> {
    const { log, store, now, config } = this.deps;
    log.debug("Entering RiskEngine.noteAuthenticatorCompromise().");
    const realm = String((input && input.realm) || '');
    const subject = String((input && input.subject) || '');
    const username = String((input && input.username) || '');
    if (!subject || config.value('risk.assessSignIns') === false) {
      log.debug("Leaving RiskEngine.noteAuthenticatorCompromise(). Nobody, " +
                "or sign-ins are not assessed.");
      return { ok: false, why: 'not assessed' };
    }
    try {
      const sealing = this.sealing();
      const at = now();
      const before = await store.subjectOf(realm, subject, sealing);
      const high = Number(config.value('risk.highScorePercent')) / 100;
      const score = Math.max(high, before ? Number(before.score) || 0 : 0);
      const id = 'authenticator:' + at.toString(36) + ':' +
                 stsCrypto.randomBytes(6).toString('hex');
      await this.moveStanding({ realm: realm, subject: subject,
        score: score, level: 'HIGH', reason: 'authenticator-compromised',
        lastAssessment: id, updatedAt: at }, username,
        { level: 'HIGH', score: score,
          signals: ['authenticator-compromised'], assessmentId: id, at: at },
        { id: id, level: 'HIGH', score: score,
          signals: [{ signal: 'authenticator-compromised',
                      evidence: String(input.evidence || '') }], at: at,
        compromiseAnnounced: input.compromiseAnnounced === true });
      log.info('risk: ' + (username || subject) + '\'s standing is HIGH: a ' +
               'security key of theirs is a clone (' +
               String(input.evidence || 'counter went backwards') + ').');
      log.debug("Leaving RiskEngine.noteAuthenticatorCompromise().");
      return { ok: true, level: 'HIGH' };
    } catch (e) {
      log.debug("Caught in RiskEngine.noteAuthenticatorCompromise(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-RISK-0044') + 'risk: a cloned security ' +
               'key of ' + (username || subject) + ' could not be recorded ' +
               'on their standing: ' + ((e && e.message) || e));
      log.debug("Leaving RiskEngine.noteAuthenticatorCompromise(). Failed.");
      return { ok: false, why: String((e && e.message) || e) };
    }
  }

  // -------------------------------------------------------------------------
  // EVERY SIGNAL'S FACTOR, as scored now: SIGNALS' own, with the realm's
  // `risk.signalFactors` over them. `invalid` names the entries ignored.
  // -------------------------------------------------------------------------
  /**
   * Returns every signal's factor as scored now: the defaults with the
   * realm's `risk.signalFactors` over them.
   *
   * @returns the factors, and `invalid` naming the entries ignored
   */
  factors(): Json {
    const { log, config } = this.deps;
    log.debug("Entering RiskEngine.factors().");
    const listed = config.value('risk.signalFactors') || [];
    const raw = (Array.isArray(listed) ? listed : [listed]).join(',');
    const held = parsedFactors.get(raw);
    if (held) {
      log.debug("Leaving RiskEngine.factors(). Held.");
      return held;
    }
    const map: Record<string, number> = {};
    Object.keys(SIGNALS).forEach(function (id: string): void {
      map[id] = SIGNALS[id].factor;
    });
    const set: Record<string, number> = {};
    // ONE RELATIONSHIP'S WEIGHT (#565): `federation:<id>=<factor>`.
    const relationships: Record<string, number> = {};
    const invalid: string[] = [];
    (Array.isArray(listed) ? listed : [listed]).forEach(function (one) {
      const text = String(one || '').trim();
      if (!text) {
        return;
      }
      const at = text.indexOf('=');
      const id = at > 0 ? text.slice(0, at).trim() : '';
      const value = at > 0 ? Number(text.slice(at + 1).trim()) : NaN;
      if (/^federation:[A-Za-z0-9._-]+$/.test(id) && isFinite(value) &&
          value > 0) {
        relationships[id.slice('federation:'.length)] = value;
        set[id] = value;
        return;
      }
      if (!SIGNALS[id] || !isFinite(value) || value <= 0) {
        invalid.push(text);
        return;
      }
      map[id] = value;
      set[id] = value;
    });
    if (invalid.length) {
      log.warn(errorCodes.tag('STS-RISK-0026') + 'risk: risk.signalFactors ' +
               'entries ignored, each needing a known signal and a positive ' +
               'factor: ' + invalid.join(', ') + '.');
    }
    const answer = { factors: map, set: set, invalid: invalid,
                     relationships: relationships };
    if (parsedFactors.size > 64) {
      // Bounded: one entry per distinct value a realm has been given.
      parsedFactors.clear();
    }
    parsedFactors.set(raw, answer);
    log.debug("Leaving RiskEngine.factors().");
    return answer;
  }

  // -------------------------------------------------------------------------
  // THE CALIBRATION REPORT (#62; rcbj: "calibrate the factors"). Advice, from
  // the window's assessments, and never applied by itself:
  //
  //   * THRESHOLDS: the score at which the target share of sign-ins
  //     (`risk.calibrationMediumPercent`, `risk.calibrationHighPercent`)
  //     would be MEDIUM or worse and HIGH — the window's own quantiles.
  //   * FACTORS: for each signal, how often a sign-in carrying it was
  //     answered "not me" on /portal/sign-ins against how often any answered
  //     sign-in was. The suggested factor is the current one scaled by that
  //     ratio, bounded to [0.1, 100]. The answers are a biased sample — a
  //     flagged sign-in is likelier to be asked about — which is why this is
  //     advice and the page says so.
  // -------------------------------------------------------------------------
  /**
   * Builds the calibration report: suggested thresholds from the window's
   * quantiles and suggested factors from people's answers. Advice, never
   * applied by itself.
   *
   * @param counted - the window's metrics
   * @param thresholds - the current thresholds
   * @param targets - the target shares for MEDIUM and HIGH
   * @param factors - the current factors
   * @returns the report
   */
  static calibrate(counted: Json, thresholds: Json, targets: Json,
                   factors: Json): Json {
    log.debug("Entering RiskEngine.calibrate().");
    const total = Number(counted.total) || 0;
    const shareAtOrAbove = function (levels: string[]): number {
      return total ? levels.reduce(function (s: number, l: string): number {
        return s + (Number(counted.byLevel[l]) || 0);
      }, 0) / total : 0;
    };
    const q = counted.scoreQuantiles || {};
    const enough = total >= MIN_ASSESSMENTS_FOR_THRESHOLDS;
    const answered = (Number(counted.feedback.denied) || 0) +
                     (Number(counted.feedback.confirmed) || 0);
    const baseline = answered
      ? (Number(counted.feedback.denied) || 0) / answered : 0;
    // `reported-not-me` IS the answer rather than evidence for one, so it
    // has nothing to be calibrated against.
    const signals = Object.keys(factors.factors).filter(function (id) {
      return id !== 'reported-not-me';
    }).map(function (id: string) {
      const fb = (counted.bySignalFeedback || {})[id] || {};
      const denied = Number(fb.denied) || 0;
      const confirmed = Number(fb.confirmed) || 0;
      const levels = (counted.bySignalLevel || {})[id] || {};
      const fired = Number((counted.bySignal || {})[id]) || 0;
      const current = factors.factors[id];
      let suggested: number | null = null;
      let advice = 'not enough answers (' + (denied + confirmed) + ' of ' +
                   MIN_ANSWERS_PER_SIGNAL + ')';
      if (denied + confirmed >= MIN_ANSWERS_PER_SIGNAL && baseline > 0) {
        const lift = (denied / (denied + confirmed)) / baseline;
        const raw = Math.min(100, Math.max(0.1, current * lift));
        suggested = Number(raw.toPrecision(2));
        advice = suggested > current * 1.25 ? 'raise'
          : (suggested < current / 1.25 ? 'lower' : 'keep');
      } else if (denied + confirmed >= MIN_ANSWERS_PER_SIGNAL) {
        advice = 'nobody has answered "not me" yet: no baseline';
      }
      return { signal: id, factor: current, builtIn: SIGNALS[id].factor,
               fired: fired,
               high: Number(levels.HIGH) || 0,
               answered: denied + confirmed, notMe: denied,
               suggested: suggested, advice: advice };
    });
    log.debug("Leaving RiskEngine.calibrate().");
    return {
      assessments: total, answered: answered, notMeRate: baseline,
      minimums: { assessments: MIN_ASSESSMENTS_FOR_THRESHOLDS,
                  answersPerSignal: MIN_ANSWERS_PER_SIGNAL },
      thresholds: {
        medium: { current: thresholds.medium,
                  share: shareAtOrAbove(['MEDIUM', 'HIGH']),
                  target: targets.medium,
                  suggested: enough && q[String(1 - targets.medium)] !==
                    undefined ? q[String(1 - targets.medium)] : null },
        high: { current: thresholds.high, share: shareAtOrAbove(['HIGH']),
                target: targets.high,
                suggested: enough && q[String(1 - targets.high)] !==
                  undefined ? q[String(1 - targets.high)] : null }
      },
      signals: signals,
      invalidFactors: factors.invalid
    };
  }

  // -------------------------------------------------------------------------
  // WHERE A REALM'S PEOPLE ARE (#255), for Monitoring → Geolocation: the
  // store's `geography()` over `windowMs`, or — `live` — over the realm's
  // live sessions, each at its latest assessment. A live session is one
  // `authn.sessionsForRisk()` answers: person-held, not ended, and carrying
  // a risk, which every assessed sign-in's session does; the one answer to
  // "who is signed in" stays `authn`'s. `continents` is the page's
  // code-to-continent table. `database` says which store counted.
  // -------------------------------------------------------------------------
  /**
   * Counts where a realm's people are, for Monitoring → Geolocation: over a
   * window, or over live sessions at their latest assessment.
   *
   * @param realm - the realm
   * @param opts - `windowMs`, `live` and `continents`
   * @returns the counts, and which store counted
   */
  async geography(realm: string, opts: Json): Promise<Json> {
    const { log, store, now, lazy } = this.deps;
    log.debug("Entering RiskEngine.geography().");
    const o = opts || {};
    const sealing = this.sealing();
    let sessionIds: string[] | null = null;
    let since = now() - Math.max(3600000, Number(o.windowMs) || 86400000);
    if (o.live) {
      since = 0;
      sessionIds = lazy('../authn/authn').sessionsForRisk()
        .filter(function (row: Json): boolean {
          return String((row.realm && row.realm.id) || '') === realm;
        }).map(function (row: Json): string {
          return String((row.session && row.session.id) || row.id);
        });
    }
    const counted = await store.geography(realm, {
      since: since, sessionIds: sessionIds,
      continents: o.continents || {} }, sealing);
    log.debug("Leaving RiskEngine.geography().");
    return { realm: realm, live: !!o.live, since: since,
             liveSessions: sessionIds ? sessionIds.length : null,
             database: store.failuresInDatabase(sealing),
             rows: counted.rows || [] };
  }

  // -------------------------------------------------------------------------
  // THE SCORING SYSTEM, MEASURED (#62): what Monitoring → Risk Scoring draws
  // and `GET /admin-api/risk/metrics` returns. Two kinds of number, and the
  // answer keeps them apart: `assessments` and `standings` are counted in
  // the STORE over the window (the whole service, on postgres), `process`
  // is THIS process since it started. `signals` is the table with each
  // signal's factor beside how often it fired, which is what calibrating a
  // factor starts from.
  // -------------------------------------------------------------------------
  /**
   * Measures the scoring system for Monitoring → Risk Scoring: the store's
   * assessments and standings over the window, and this process's own
   * figures since it started.
   *
   * @param realm - the realm
   * @param windowMs - the window
   * @returns the metrics
   */
  async metrics(realm: string, windowMs: number): Promise<Json> {
    const { log, store, config, now, lazy } = this.deps;
    log.debug("Entering RiskEngine.metrics().");
    const sealing = this.sealing();
    const span = Math.max(3600000, Number(windowMs) || 86400000);
    // A bar per five minutes for an hour, per hour for up to two days, and
    // per day beyond: between twelve and sixty bars on every window offered.
    const bucketMs = span <= 3600000 ? 300000
      : (span <= 2 * 86400000 ? 3600000 : 86400000);
    const since = now() - span;
    const targets = {
      medium: Number(config.value('risk.calibrationMediumPercent')) / 100,
      high: Number(config.value('risk.calibrationHighPercent')) / 100 };
    const counted = await store.assessmentMetrics(realm, {
      since: since, bucketMs: bucketMs,
      quantiles: [1 - targets.medium, 1 - targets.high] }, sealing);
    const factors = this.factors();
    const standings = await store.subjectLevels(realm, sealing);
    const sorted = tally.durations.slice().sort(function (a: number,
                                                          b: number): number {
      return a - b;
    });
    let breach: Json = null;
    try {
      breach = lazy('../common/breached_passwords').metrics();
    } catch (e) {
      log.debug("Caught in RiskEngine.metrics(): " + ((e && e.message) || e));
      // Not loaded in this process: the page says so rather than a zero.
      breach = null;
    }
    const signals = Object.keys(SIGNALS).map(function (id: string): Json {
      return { signal: id, factor: factors.factors[id],
               builtIn: SIGNALS[id].factor, what: SIGNALS[id].what,
               fired: Number(counted.bySignal[id]) || 0 };
    });
    const thresholds = {
      medium: Number(config.value('risk.mediumScorePercent')) / 100,
      high: Number(config.value('risk.highScorePercent')) / 100 };
    log.debug("Leaving RiskEngine.metrics().");
    return {
      realm: realm, windowMs: span, since: since, bucketMs: bucketMs,
      database: store.failuresInDatabase(sealing),
      enforced: this.enforced(),
      thresholds: thresholds,
      assessments: counted,
      calibration: RiskEngine.calibrate(counted, thresholds, targets,
                                        factors),
      standings: standings,
      signals: signals,
      process: {
        since: tally.since, assessed: tally.assessed, failed: tally.failed,
        durationMs: {
          samples: sorted.length,
          mean: sorted.length ? sorted.reduce(function (a: number,
                                                        b: number): number {
            return a + b;
          }, 0) / sorted.length : 0,
          p50: percentile(sorted, 0.5), p95: percentile(sorted, 0.95),
          p99: percentile(sorted, 0.99),
          max: sorted.length ? sorted[sorted.length - 1] : 0 },
        reactions: JSON.parse(JSON.stringify(tally.reactions)),
        rescore: Object.assign({}, tally.rescore),
        breachedPasswords: breach
      }
    };
  }

  // -------------------------------------------------------------------------
  // ONE PERSON'S CURRENT STANDING, from the store (#62): what the console's
  // user page draws large and `/admin-api/users?user=` returns. Null for a
  // person never assessed. Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Returns one person's current standing from the store. Never rejects.
   *
   * @param realm - the realm
   * @param subject - the person's `sub`
   * @returns the standing, or null for a person never assessed
   */
  async standingFor(realm: string, subject: string): Promise<Json | null> {
    const { log, store } = this.deps;
    log.debug("Entering RiskEngine.standingFor().");
    try {
      const row = subject ? await store.subjectOf(realm, subject,
                                                  this.sealing()) : null;
      log.debug("Leaving RiskEngine.standingFor(). " +
                (row ? row.level : 'None.'));
      return row ? { subject: subject, level: String(row.level || ''),
                     score: Number(row.score) || 0,
                     previousLevel: String(row.previousLevel || ''),
                     reason: String(row.reason || ''),
                     lastAssessment: String(row.lastAssessment || ''),
                     crossedAt: Number(row.crossedAt) || 0,
                     updatedAt: Number(row.updatedAt) || 0 } : null;
    } catch (e) {
      log.debug("Caught in RiskEngine.standingFor(): " +
                ((e && e.message) || e));
      // The store could not answer: the page says the risk is unknown.
      log.debug("Leaving RiskEngine.standingFor(). Unknown.");
      return null;
    }
  }

  // A page of assessments and the people by standing, for the page.
  /**
   * Returns a page of assessments and the people by standing, for the page.
   *
   * @param realm - the realm
   * @param opts - the page and filters
   * @returns `{ assessments, subjects, … }`
   */
  async view(realm: string, opts: Json): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering RiskEngine.view().");
    const sealing = this.sealing();
    const o = opts || {};
    // `subject` and `days` for one person's own page (#62 P6). The two
    // lists are paged by their callers — `limit`/`offset` the assessments,
    // `subjectsLimit`/`subjectsOffset` the standings — and `subjectsTotal`
    // is how many people there are, `assessments.total` how many sign-ins.
    const assessments = await store.listAssessments(realm, {
      since: now() - (Number(o.days) || 7) * 86400000, level: o.level || '',
      subject: String(o.subject || ''),
      limit: Number(o.limit) || 50, offset: Number(o.offset) || 0 }, sealing);
    const subjects = await store.listSubjects(realm, {
      limit: Number(o.subjectsLimit) || 25,
      offset: Number(o.subjectsOffset) || 0 }, sealing);
    log.debug("Leaving RiskEngine.view().");
    return { assessments: assessments, subjects: subjects.rows,
             subjectsTotal: subjects.total,
             inDatabase: store.failuresInDatabase(sealing),
             signals: Object.keys(SIGNALS).map(function (id: string): Json {
               return Object.assign({ signal: id }, SIGNALS[id]);
             }) };
  }

  // History past its retention, for the retention job.
  /**
   * Deletes history past its retention, for the retention job.
   *
   * @returns what was deleted
   */
  async purge(): Promise<Json> {
    const { log, config, store, now } = this.deps;
    log.debug("Entering RiskEngine.purge().");
    const sealing = this.sealing();
    const day = 86400000;
    const out = { assessments: 0, counts: 0, sessions: 0 };
    const plan: Array<[string, number]> = [
      ['assessments', Number(config.value('risk.assessmentRetentionDays'))],
      ['counts', Number(config.value('risk.historyRetentionDays'))],
      ['sessions', Number(config.value('risk.historyRetentionDays'))]
    ];
    for (const pair of plan) {
      for (;;) {
        const gone = await store.purgeHistory(pair[0], now() - pair[1] * day,
                                              20000, sealing);
        out[pair[0]] += gone;
        if (gone < 20000) {
          break;
        }
      }
    }
    log.debug("Leaving RiskEngine.purge().");
    return out;
  }
}

const slot = new InstanceSlot<RiskEngine>(
  'risk/risk_engine',
  () => new RiskEngine(RiskEngine.defaultDeps()),
  function (instance: RiskEngine): void {
    // The re-check job (#62 P4), registered when the instance is wired —
    // the datasets' two are registered the same way.
    instance.registerJobs();
  },
  log);

slot.buildNowUnlessDeferred();

/**
 * Assessing one sign-in, and what follows from the assessment.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  RiskEngine: RiskEngine,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: RiskEngine): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  SIGNALS: RiskEngine.SIGNALS,
  /** The history's feature for which device: a registered id or a
   *  browser fingerprint (#506). */
  DEVICE_ID_FEATURE: DEVICE_ID_FEATURE,
  /** The history's features outside the model's levels (#506). */
  HISTORY_FEATURES: HISTORY_FEATURES,
  deviceOf: RiskEngine.deviceOf,
  satisfiedBy: RiskEngine.satisfiedBy,
  familyOf: RiskEngine.familyOf,
  riskOf: RiskEngine.riskOf,
  assess: slot.forward('assess'),
  factsOf: slot.forward('factsOf'),
  factsForIssuance: slot.forward('factsForIssuance'),
  standingOf: slot.forward('standingOf'),
  forgetStanding: slot.forward('forgetStanding'),
  loadStanding: slot.forward('loadStanding'),
  noteStandingMoved: slot.forward('noteStandingMoved'),
  settle: slot.forward('settle'),
  amend: slot.forward('amend'),
  respond: slot.forward('respond'),
  feedback: slot.forward('feedback'),
  noteAuthenticatorCompromise: slot.forward('noteAuthenticatorCompromise'),
  metrics: slot.forward('metrics'),
  geography: slot.forward('geography'),
  factors: slot.forward('factors'),
  countedLists: slot.forward('countedLists'),
  NOT_PASSWORD_DOORS: NOT_PASSWORD_DOORS,
  calibrate: RiskEngine.calibrate,
  standingFor: slot.forward('standingFor'),
  rescoreSession: slot.forward('rescoreSession'),
  rescoreLiveSessions: slot.forward('rescoreLiveSessions'),
  answerAllOwed: slot.forward('answerAllOwed'),
  enforced: slot.forward('enforced'),
  view: slot.forward('view'),
  purge: slot.forward('purge')
};
