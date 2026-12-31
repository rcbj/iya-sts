// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation.js
//
// ===========================================================================
// EVERY FEDERATION RELATIONSHIP THIS SERVICE HAS BEEN CONFIGURED WITH.
//
// A federation relationship is a protocol relationship — a SAML 2.0 assertion,
// a WS-Federation sign-in response, an OpenID Connect ID Token — with ONE fact
// added that changes what has to be true of it: the party on the other end is
// SOMEBODY ELSE'S IDENTITY SERVICE. Every other relationship this service has
// is with a client, and the whole premise of this repository is that a client
// gets whatever it asks for. A federation partner is the opposite case in both
// directions:
//
//   * WHERE THIS SERVICE IS THE SERVICE PROVIDER it CONSUMES an assertion it
//     did not mint, from a signer whose key it does not hold, naming a person
//     it has never heard of. There is nothing here that can be permissive
//     about: an assertion this service cannot verify is not a permissive
//     acceptance, it is an unauthenticated request with XML attached. So this
//     is the one register in this repository that must be CONFIGURED BEFORE IT
//     WILL DO ANYTHING, and every relationship starts disabled.
//
//   * WHERE THIS SERVICE IS THE IDENTITY PROVIDER the partner is a foreign
//     service provider rather than a test client somebody wrote, and what a
//     real federation configures per-partner is WHICH ATTRIBUTES ARE RELEASED
//     TO IT. That is the whole of the identity-provider half here, and it is
//     deliberately narrow — see THE RELEASE FILTER below.
//
// ---------------------------------------------------------------------------
// WHY THIS CANNOT BE MOCKED, WHICH IS THE ONE PLACE THIS FEATURE ARGUES WITH
// THE REST OF THE SERVICE.
//
// `README.md` and every directory `CLAUDE.md` here say the same thing: in
// development mode this service checks no password, validates no access token
// and attests no workload (product mode verifies the first two). Three
// surfaces are already the exception (SCIM, the SPIRE Server API, the admin
// console) and each has its argument written down. This is the FOURTH, and
// its argument is different from all three of theirs.
//
// Those three REFUSE a caller in order to make a client exercise a refusal.
// This one refuses because THERE IS NO PERMISSIVE ANSWER AVAILABLE. "Accept
// any SAML Response" does not mean "be generous", it means "let anybody who
// can reach this port POST a document naming themselves as anybody and get a
// session for it" — and the session is the one this service's OAuth2, SAML,
// WS-Federation and console surfaces all read. The permissive version of this
// feature is not a mock of federation; it is a hole underneath every other
// protocol here.
//
// So the shape of the exception is: **a relationship must be configured, and
// what it configures is a KEY** — AND, SINCE #109 (2026-09-22), WHICH PEOPLE
// THAT KEY MAY SIGN IN. A verified assertion signs in only the person its
// subject is LINKED to (`federationLink`, `federation_links.ts`), and what
// happens to a subject nobody linked is `fedSubjectPolicy`'s: a local sign-in
// as the person it names before the link is made (the default), a refusal, a
// new namespaced entry, or — development only — the old name match. The gate
// was on the SIGNER alone until then, which let any partner whose signature
// verified sign in any local account it could name, `admin` included.
//
// ---------------------------------------------------------------------------
// ONE RELATIONSHIP IS ONE DIRECTION, AND THAT IS A DECISION.
//
// A partner this service both consumes from and asserts to is TWO
// relationships, not one record with two halves. Everything that configures a
// relationship differs by direction — the endpoints are theirs or ours, the
// certificate is theirs or ours, the attribute mapping runs inbound or the
// release list runs outbound — so a single record would need two of each field
// and every page and every form would have to say which half it meant. Two
// records with two ids says it once, in the `fedRole` attribute, and the
// console lists them side by side.
//
// ---------------------------------------------------------------------------
// THE STORE IS THE DIRECTORY, exactly as `../common/applications.js`'s is.
//
// `ou=federations,<base>` IS the register. There is no Map in this file
// shadowing it; every function below is a directory read or write. That gives
// an `ldapmodify` for free — changing `fedSigningCertificate` on an entry
// changes which signer the next assertion is verified against — and it is the
// same one-store rule that keeps the RFC 7591 registrations in
// `ou=applications` rather than in a second map inside `oauth2.js`.
//
// **WHAT IT DELIBERATELY DOES NOT HOLD is anything the applications registry
// already holds.** An identity-provider-side relationship names an application
// by its identifier (`fedApplication`) and stops. That partner's entityID, its
// assertion consumer service, its redirect URIs and its signing certificate
// are on the `ou=applications` entry, where every protocol module already reads
// them — copying them here would be the two-stores failure this whole
// repository is arranged to avoid, and the copy would be the one an operator
// edited.
//
// The service-provider side is the opposite case and holds everything, because
// there is nothing on the other side to hold it: the partner is a foreign
// identity provider, and a foreign identity provider is not an application.
// `ou=applications` is "what this service has been ASKED ABOUT" — a party that
// asks this service for nothing has no business being in it.
//
// ---------------------------------------------------------------------------
// THE RELEASE FILTER, AND WHY IT IS NARROW ON PURPOSE.
//
// `releaseFilterFor(context)` is consulted by `admin_stats.js` at its two
// existing funnels — `jwtClaims()` and `samlAttributes()` — and by nothing
// else. What it can remove is exactly what those two functions ADD: the typed
// claims, the directory-attribute claims and the groups claim. It cannot
// remove `sub`, `iss`, `exp`, a NameID or anything else a protocol module puts
// in a token itself, and that is not a limitation to fix later:
//
//   * those are the protocol's own, not attributes about a person, and a
//     partner-specific `exp` is a lifetime rather than a release rule;
//   * every one of them is what makes the artifact verifiable at all, so a
//     release list that could drop `iss` would be a form producing assertions
//     that fail to verify with nothing pointing back at the page — which is the
//     exact argument `setClaimSet()` already makes for refusing the reserved
//     names on the way IN.
//
// A relationship with NO release list declared filters nothing. That is the
// difference between "release nothing to this partner" and "this partner has
// no release policy", and they must not be the same state: the second is what
// every partner is on the day it is created, and treating it as the first
// would mean registering a partner silently stopped it receiving the
// attributes it received the day before.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3) AND ITS DIRECTORY HALF IS INVERTED (rule 6).
//
// It registers no route. It requires `helpers.js`, `config.js`, `realms.js`,
// `audit.js`, `error_codes.js` and `applications.js` (below) and nothing else
// in this repository — none of which registers a route or reaches back here —
// which is what lets `admin_stats.js`, `authn/authn.ts`, `admin-ui/admin.ts`,
// `admin-core/`, `ldap_server.js`, `federation_graph.js` and
// `federation_sp.js` all require it in the ordinary direction with no cycle
// and no route moved. Do not let it grow a require of anything that registers
// a route.
//
// The DIRECTORY half is inverted for `applications.js`'s reason:
// `ldap_server.js` is near the end of the require order because requiring it
// pulls every `/ldap` route into the router at that point, and a module the
// sign-in screen reads cannot drag those routes to the front. So this file
// offers `setDirectory()` and that module fills it at ITS require time.
//
// The division of labour is the same one and worth keeping: THIS module owns
// the SCHEMA and both conversions, and that module owns the directory
// mechanics — where the container is, how an entry is created, what the cap is.
//
// ---------------------------------------------------------------------------
// THE CLIENT SECRET AND THE CERTIFICATE ARE STORED, AND THEY ARE NOT THE SAME
// KIND OF THING.
//
// `fedClientSecret` is OUR credential AT THE PARTNER — a real secret at a real
// foreign service, which is a stronger statement than anything else in this
// directory: `oauthClientSecret` is a secret this service minted for a mock
// client and can mint again, and this one is not ours to regenerate. It is
// marked `sensitive` so no page prints it and no audit row carries it, and
// since 2026-10-01 it is SEALED on the entry wherever the process holds a
// durable key-encryption key (sealClientSecret(), clientSecretOf()), so a
// directory dump or a backup no longer authenticates anybody at the partner.
// Without a durable key (a development process) it is in the clear.
//
// `fedSigningCertificate` is the opposite — the partner's PUBLIC key, worth
// nothing to whoever reads it, and it is the single most important attribute
// on a service-provider-side entry because it is the ONE thing standing
// between this service and the hole described at the top of this file.
// ===========================================================================

const ModelTables = require('../common/model_tables');

// Closed lists, their terms and the pairing between two of them, written once
// in models/directory/federation_relationship.tsp.
const FACTS = ModelTables.facts('federationRelationship');
const LISTS = FACTS.lists;
const config = require('./../common/config');
const { log } = require('./../common/helpers');
// The release index below is per trust realm. A LEAF requiring only `config`,
// so rule 3o's "requires nothing heavier" stays true.
const realms = require('./../common/realms');
const audit = require('./../common/audit');
// The error-code registry, a leaf. See actionRefused() below for why a refused
// change to the register carries its code on an audit row and not on its
// result.
const errorCodes = require('./../common/error_codes');
const cacheRegistry = require('./../common/cache_registry');
// ---------------------------------------------------------------------------
// THE APPLICATIONS REGISTRY, AND WHY THIS MODULE MAY REQUIRE IT (rule 3o, read
// the other way round).
//
// Rule 3o is about who may require THIS file. This is the one require going the
// other way, and it is a plain one in the ordinary direction rather than a
// slot: `applications.js` registers no route, and none of what it requires
// (`config.js`, `helpers.js`, `realms.js`, `audit.js`, `roles.js`,
// `keystore.js` and leaves) reaches back here — so nothing about requiring it
// can close a cycle or move a route. Rule 3e's test is not
// reached, and a slot would have cost a reader an indirection for nothing. It
// is the same argument `admin_stats.js` makes above its own require of that
// file.
//
// WHAT IT IS FOR IS ONE QUESTION AND ONLY ONE: *is this application actually
// configured to authenticate through this relationship, right now?* — asked at
// the moment a use is recorded, so that `fedApplicationUse` below cannot be
// grown by anybody who can reach `/federation/login/{id}` with an `application`
// of their choosing. See applicationConfiguredFor().
// ---------------------------------------------------------------------------
const applications = require('./../common/applications');
// `any-existing` is refused in product (#109): a relationship may not be SET to
// it there. A leaf over config.js; it requires nothing here back.
const mode = require('./../common/mode');
// The consumer provider profiles (#565): a leaf, so requiring it closes
// nothing.
const consumerProviders = require('./consumer_providers');
// The attributes no outside source may write (#94): a map naming one as its
// target is refused. A leaf, so this require closes no cycle.
const SourcedAttributes = require('./../common/sourced_attributes');
// The bound on an administrator's regular expression (#2220).
const PatternSafety = require('./../common/pattern_safety');

// ---------------------------------------------------------------------------
// THE TWO ROLES. Which end of the relationship THIS SERVICE is.
//
// Named for what this service does rather than for what the partner does,
// because every page and every log line here is written from this service's
// point of view and "identity provider" meaning "them" on one screen and "us"
// on the next is the ambiguity this vocabulary exists to remove.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE PATHS, HERE RATHER THAN IN `federation_sp.js` WHERE THEY ARE SERVED.
//
// Three things need them and only one of them may require that module.
// `federation_sp.js` registers routes, so `admin-ui/admin.ts` must not require
// it — `common/protocol_stack.ts` loads that module BEFORE the console, and a
// require in the other direction would be the reason a route moved the day
// somebody reorders the two (the line already drawn around
// `spiffe_server.js`). But the console page's whole job is to tell an operator
// WHICH URL to configure at the partner, so it has to know.
//
// So the strings live in the library both sides may reach, and neither writes
// them out. A console printing `/federation/acs/x` while the router serves
// `/federation/callback/x` is the single most expensive mistake this feature
// could make: the person configures the wrong URL at the partner, signs in
// successfully somewhere else, and lands on a 404 with nothing to point at.
// ---------------------------------------------------------------------------
/**
 * The URL paths of the federation endpoints, kept here so the console that
 * prints them and the router that serves them cannot disagree.
 */
const PATHS = {
  base: '/federation',
  login: '/federation/login',
  acs: '/federation/acs',
  metadata: '/federation/metadata',
  // Where the local sign-in of `link-at-first-sign-in` returns to (#109).
  link: '/federation/link',
  // Where a provider tells this service of a revoked consent or a deleted
  // account (#565: Sign in with Apple's server-to-server notifications).
  notifications: '/federation/notifications',
  // Where a second factor asked for on risk, after a partner, returns to
  // (#565): the federated sign-in is finished there.
  stepup: '/federation/stepup',
  // Where a consumer provider's newcomer gives the values this realm's
  // attribute policy requires and the provider did not send (#565, rcbj's
  // decision 2 on #729): the account is created once they have.
  profile: '/federation/profile',
  // A PARTNER'S SIGN-OUT (#167). `slo` is the one path every browser-borne
  // sign-out arrives at — a SAML LogoutRequest or LogoutResponse, a
  // WS-Federation wsignoutcleanup1.0, and the browser coming back from an
  // OpenID Provider's end_session_endpoint — for the ACS's reason (decision 2
  // in federation_sp.ts): one URL to configure at the partner rather than
  // four. The two OpenID Connect paths are separate because each is a
  // registration member of its own at the partner and each is answered in a
  // shape of its own (a JSON-free 200/400 to a server; a page in an iframe).
  slo: '/federation/slo',
  backchannelLogout: '/federation/backchannel-logout',
  frontchannelLogout: '/federation/frontchannel-logout',
  // An OpenID Connect relationship's encryption key as a JWKS (#168), what
  // the partner registers to encrypt its ID Token to.
  jwks: '/federation/jwks',
  // A Bluesky relationship's client id (#746): the AT Protocol's OAuth profile
  // has no registration, and this document's address is the client.
  atprotoClient: '/federation/atproto/client',
  // An OpenID Connect relationship's client, described at its own client_id
  // (#3516, OAuth Client ID Metadata Document): what a partner that reads
  // such documents is given in place of a registration.
  clientMetadata: '/federation/client-metadata',
  // An OpenID Connect relationship's login initiation endpoint (#930,
  // OpenID Connect Core 1.0 section 4): what the partner registers as the
  // client's `initiate_login_uri`, answered only where the relationship
  // accepts a sign-in its partner starts (fedInitiateLogin).
  initiateLogin: '/federation/initiate-login',
  // The one script of the assertion consumer service (#930): the page that
  // carries a fragment-encoded OpenID Connect response to the server, which
  // never sees a URL fragment otherwise.
  fragmentScript: '/federation/fragment.js',
  // A Request Object by reference (#930), fetched once by the partner.
  requestObject: '/federation/request',
  // Where a person types an identifier to find their OpenID Provider by
  // WebFinger (#930), for a relationship with fedWebFinger on.
  webfinger: '/federation/webfinger',
  // Where a partner PUSHES its Security Event Tokens (RFC 8935, #373), the
  // relationship's id after it. ssf/ssf_transmitters.ts registers it.
  signals: '/federation/signals'
};

/**
 * The two roles a relationship can take: this service as the service provider,
 * or as the identity provider.
 */
const ROLES = [
  { role: 'service-provider', label: 'This service is the service provider',
    short: 'Service provider',
    what: 'A FOREIGN identity provider authenticates the person and this ' +
          'service consumes what it issues. This is the direction that ' +
          'creates directory entries for people this service has never seen, ' +
          'and the direction that cannot be permissive: an assertion is ' +
          'refused unless it verifies against the key on this relationship.' },
  { role: 'identity-provider', label: 'This service is the identity provider',
    short: 'Identity provider',
    what: 'This service authenticates the person and a FOREIGN service ' +
          'provider consumes what it issues. Every protocol endpoint here ' +
          'already does that for any caller — what the relationship adds is ' +
          'the partner being marked as a federation partner rather than a ' +
          'test client, and a list of which attributes are released to it.' }
];

/**
 * The role names, in `ROLES` order.
 */
const ROLE_IDS = ROLES.map(function (one) { return one.role; });

// ---------------------------------------------------------------------------
// THE SIX PROTOCOLS. Closed on purpose, for the reason applications.js's KINDS
// list is closed: a typo that silently became a seventh protocol is how a page
// comes to offer `oidc` and `openid-connect` as two things.
//
// The five sign-in protocols can take either ROLE, which is worth stating
// rather than leaving to be inferred — it is the reason the form is one form
// with a role select rather than two forms. The sixth, `ssf` (#374), is a
// transmitter that signs nobody in, and takes the service-provider role only
// (`signalsOnly`, refused at create otherwise).
//
// `needs` is what a relationship of this protocol in the SERVICE PROVIDER role
// must carry before it can be enabled. It is read by `readyFor()` below and by
// nothing else, so the rule a form enforces and the rule the endpoint enforces
// are one list rather than two.
//
// **`fedPeer` IS IN EVERY ROW SINCE 2026-09-12, AND IT WAS IN NONE.** It is the
// partner's own identifier — the issuer an assertion or an ID Token must name —
// and `federation_sp.js` skipped the issuer check whenever it was empty, with a
// warning. So a relationship with no peer accepted an assertion from ANY issuer
// its configured key had signed for: one certificate shared by two identity
// providers, or one identity provider hosting several tenants under one key,
// and either could assert for the other here. That is the surface this
// directory says cannot be made permissive, so it is fixed in every mode by
// making the relationship NOT FULLY CONFIGURED without it — refused at the read
// and named by readinessOf() like every other missing field — rather than by a
// check that quietly lapses.
// ---------------------------------------------------------------------------
/**
 * The six federation protocols, each with the fields a service-provider-side
 * relationship of it `needs` before it is ready.
 */
const PROTOCOLS = [
  { protocol: 'saml2', label: 'SAML 2.0', family: 'SAML 2.0',
    what: 'The Web Browser SSO profile. This service sends an <AuthnRequest> ' +
          'to the partner and consumes the <Response> at its assertion ' +
          'consumer service, or issues one to the partner from /saml2.',
    needs: ['fedSsoUrl', 'fedSigningCertificate', 'fedPeer'],
    spec: 'saml-profiles-2.0-os section 4.1' },
  { protocol: 'saml11', label: 'SAML 1.1', family: 'SAML 1.1',
    what: 'The Browser/POST profile. THERE IS NO REQUEST MESSAGE — a SAML ' +
          '1.1 flow is identity-provider-initiated, so what this service ' +
          'sends the browser to is an inter-site transfer URL carrying a ' +
          'TARGET, and what comes back is a <Response> with no InResponseTo ' +
          'to match. See the note about replay on fedNonce below.',
    needs: ['fedSsoUrl', 'fedSigningCertificate', 'fedPeer'],
    spec: 'saml-profiles-1.1 section 4.1' },
  { protocol: 'wsfed', label: 'WS-Federation 1.2', family: 'WS-Federation',
    what: 'The passive requestor profile. This service sends wa=wsignin1.0 ' +
          'with its own wtrealm and consumes the wresult, which carries a ' +
          'SAML 1.1 or SAML 2.0 assertion inside an RSTR.',
    needs: ['fedSsoUrl', 'fedSigningCertificate', 'fedPeer'],
    spec: 'WS-Federation 1.2 section 13' },
  { protocol: 'oidc', label: 'OpenID Connect', family: 'OAuth 2.0 / OIDC',
    what: 'The authorization code flow by default, and ' +
          'response_type=id_token with response_mode=form_post where there ' +
          'is to be no back channel at all. The attributes come off the ID ' +
          'Token, and off UserInfo where one is configured.',
    needs: ['fedSsoUrl', 'fedClientId', 'fedPeer'],
    spec: 'OpenID Connect Core 1.0 section 3' },
  { protocol: 'oauth2', label: 'OAuth 2.0', family: 'OAuth 2.0 / OIDC',
    what: 'The authorization code flow with NO ID Token — the attributes ' +
          'come off the access token where it is a JWT, and off a configured ' +
          'userinfo-shaped endpoint otherwise. It is a distinct protocol ' +
          'here rather than OIDC with a flag because what identifies the ' +
          'person is a different artifact, and getting that wrong is the ' +
          'whole of what goes wrong when people use OAuth 2.0 for ' +
          'authentication.',
    needs: ['fedSsoUrl', 'fedTokenUrl', 'fedClientId', 'fedPeer'],
    spec: 'RFC 6749 section 4.1' },
  // A PARTNER THAT SIGNS NOBODY IN HERE (#374): an MDM, an EDR, an HR feed
  // — a Shared Signals transmitter and nothing else. It is a relationship
  // rather than a register of its own so that enabling, keys, the token
  // client, the audit and the console stay one model (#373). It takes the
  // SERVICE-PROVIDER role only, because this service consumes from it, and
  // `signsIn()` below is what keeps it off every sign-in path. Its people
  // are named through links an administrator writes (`<id> <iss> <sub>`
  // for an iss_sub subject, `<id> opaque <id>` for an opaque one), or by
  // mail where fedSignalEmailMatch allows it.
  { protocol: 'ssf', label: 'Shared Signals only', family: 'Shared Signals',
    what: 'A transmitter that signs nobody in here — a device manager, an ' +
          'endpoint agent, an HR system — sending CAEP and RISC events ' +
          'about people and devices this realm knows. What its events lead ' +
          'to is the signal-response policy\'s decision, and by default ' +
          'that is recorded and nothing more, except a device\'s ' +
          'compliance and an AI agent reported compromised.',
    needs: ['fedPeer'], signalsOnly: true,
    spec: 'OpenID Shared Signals Framework 1.0' }
];

/**
 * The protocol names, in `PROTOCOLS` order.
 */
const PROTOCOL_IDS = PROTOCOLS.map(function (one) { return one.protocol; });

/**
 * Returns the `PROTOCOLS` row of a protocol name.
 *
 * @param id - the protocol name
 * @returns the row, or null
 */
function protocolRow(id) {
  log.debug("Entering protocolRow().");
  const wanted = String(id || '');
  for (let i = 0; i < PROTOCOLS.length; i++) {
    if (PROTOCOLS[i].protocol === wanted) {
      log.debug("Leaving protocolRow().");
      return PROTOCOLS[i];
    }
  }
  log.debug("Leaving protocolRow().");
  return null;
}

/**
 * Returns the `ROLES` row of a role name.
 *
 * @param id - the role name
 * @returns the row, or null
 */
function roleRow(id) {
  log.debug("Entering roleRow().");
  const wanted = String(id || '');
  for (let i = 0; i < ROLES.length; i++) {
    if (ROLES[i].role === wanted) {
      log.debug("Leaving roleRow().");
      return ROLES[i];
    }
  }
  log.debug("Leaving roleRow().");
  return null;
}

// ---------------------------------------------------------------------------
// HOW A PERSON PROVES WHO THEY ARE WHEN THIS SERVICE IS THE IDENTITY PROVIDER.
//
// `fedAuthnMechanism` on an identity-provider-side relationship, and it is the
// attribute that makes this service an identity BROKER rather than an identity
// provider with partners: the fourth value sends the person on to ANOTHER
// relationship — one where this service is the service provider — so a
// SAML 2.0 partner can be authenticated over WS-Federation by somebody else
// again, and that partner over something else again, to any depth.
//
// WHY IT IS HERE AND NOT ON THE APPLICATION ENTRY, which is where
// `appFederationRelationship` lives and is a fair question. That attribute
// answers "where do THIS APPLICATION's people sign in" — a fact about a
// relying party, set by whoever registered it. This one answers "what does
// this service DO when that partner asks it to authenticate somebody", which
// is a fact about the RELATIONSHIP: the same directory entry may be a partner
// of one federation and an ordinary OAuth client besides, and the two answers
// need not agree. So the register carries it and the application entry keeps
// what it had.
//
// The cost of that choice is stated rather than hidden: there are now TWO
// places a sign-in can be redirected from, and `authn.js`'s resolver reads
// them in ONE order, written down at `mechanismFor()` — the relationship
// first, because it is the more specific statement, and the application entry
// only when no enabled relationship names that application. Nothing that
// worked before this attribute existed changes: a relationship that declares
// no mechanism falls through to exactly the path it always took.
//
// AN EMPTY VALUE IS NOT `password`. It is "this relationship says nothing",
// which is what every relationship created before this attribute existed
// holds, and it has to fall through to the application entry rather than
// overriding it — otherwise adding this feature would have silently switched
// off every `appFederationRelationship` in the field.
// ---------------------------------------------------------------------------
/**
 * How a person proves who they are when this service is the identity provider
 * for a partner (`fedAuthnMechanism`): six mechanisms, one of them another
 * federation relationship.
 */
// The rows are written in models/directory/federation_relationship.tsp, as
// its `mechanisms` terms (#1579); what each one DOES is authn.ts's.
const MECHANISMS = FACTS.terms.mechanisms.map(function (row) {
  return { mechanism: row.id, label: row.label, what: row.what };
});

/**
 * The mechanism names, in `MECHANISMS` order.
 */
const MECHANISM_IDS = LISTS.mechanisms;

// ---------------------------------------------------------------------------
// WHICH PEOPLE A PARTNER MAY ASSERT (#109, 2026-09-22): `fedSubjectPolicy`'s
// four values, the order they are offered in, and the two readers of the
// three rules. The decision itself is `federation_sp.ts`'s
// `subjectDecision()`; this is the vocabulary it and the console share.
//
// **AN EMPTY VALUE IS THE DEFAULT, AND AN UNKNOWN ONE IS THE STRICTEST.**
// Empty is what every relationship created before the attribute holds and
// what a console clearing the field writes, so it means
// `link-at-first-sign-in`. A value that is none of the four can only have
// arrived by `ldapmodify` (update() refuses it), and reading it as anything
// but `pre-linked` would let a typo widen who the partner may sign in.
// ---------------------------------------------------------------------------
/**
 * The four values of `fedSubjectPolicy`, which people a partner may assert, in
 * the order they are offered.
 */
// The rows are written in models/directory/federation_relationship.tsp, as
// its `subjectPolicies` terms (#1579); what each one DOES is
// `federation_sp.ts`'s `subjectDecision()`.
const SUBJECT_POLICIES = FACTS.terms.subjectPolicies.map(function (row) {
  return { policy: row.id, label: row.label, what: row.what };
});

/**
 * The subject policy names, in `SUBJECT_POLICIES` order.
 */
const SUBJECT_POLICY_IDS = LISTS.subjectPolicies;

/**
 * The subject policy an empty `fedSubjectPolicy` means.
 */
const DEFAULT_SUBJECT_POLICY = 'link-at-first-sign-in';

/**
 * Returns the `SUBJECT_POLICIES` row of a policy name.
 *
 * @param id - the policy name
 * @returns the row, or null
 */
function subjectPolicyRow(id) {
  log.debug("Entering subjectPolicyRow().");
  const wanted = String(id || '');
  const found = SUBJECT_POLICIES.filter(function (one) {
    return one.policy === wanted;
  })[0] || null;
  log.debug("Leaving subjectPolicyRow().");
  return found;
}

// The policy a relationship is under. See the header above SUBJECT_POLICIES.
/**
 * Returns the subject policy a relationship is under: the default when empty,
 * and `pre-linked`, the strictest, for a value that is none of the four.
 *
 * @param record - the federation relationship
 * @returns the policy name
 */
function subjectPolicyOf(record) {
  log.debug("Entering subjectPolicyOf().");
  const text = String((record && record.fedSubjectPolicy) || '').trim();
  if (!text) {
    log.debug("Leaving subjectPolicyOf(). The default.");
    return DEFAULT_SUBJECT_POLICY;
  }
  if (SUBJECT_POLICY_IDS.indexOf(text) < 0) {
    log.warn('federation: the relationship ' + (record && record.fedId) +
             ' carries fedSubjectPolicy "' + text + '", which is none of ' +
             SUBJECT_POLICY_IDS.join(', ') + '; it is read as pre-linked, ' +
             'the strictest.');
    log.debug("Leaving subjectPolicyOf(). Unknown, so pre-linked.");
    return 'pre-linked';
  }
  log.debug("Leaving subjectPolicyOf(). " + text);
  return text;
}

// ---------------------------------------------------------------------------
// `fedSubjectPattern`: AN ADMINISTRATOR'S REGULAR EXPRESSION, BOUNDED.
//
// JavaScript's engine backtracks and node offers no timeout on a match, so
// the bound is on what may be written rather than on how long a match runs:
// at most PATTERN_MAX characters, no backreference, and no quantifier on a
// group that itself contains one — `(a+)+`, `(a|aa)*`, the shapes that make a
// backtracking engine exponential — and the value tested is cut off at
// PATTERN_INPUT_MAX characters. It is ANCHORED here (`^(?:…)$`), so an
// administrator writing `ou=partners` gets a whole-DN match rather than a
// substring one, which is XACML's regexp-match lesson (xacml_functions.js)
// read again: an unanchored pattern admits far more than it names.
// ---------------------------------------------------------------------------
const FederationProperties = require('./properties');
const PATTERN_MAX = FederationProperties.PATTERN_MAX;
const PATTERN_INPUT_MAX = FederationProperties.PATTERN_INPUT_MAX;

// The scan for the exponential shape lives in `common/pattern_safety.js`
// since #2220, which XACML, SPIFFE and RFC 9396 access types use too; this
// module was its first caller and keeps its own bounds (PATTERN_MAX,
// PATTERN_INPUT_MAX) and its own anchoring.
const patternStopped = PatternSafety.onceEach(function (line) {
  log.warn(errorCodes.tag('STS-CORE-0196') + 'federation: ' + line);
});

/**
 * Says why a `fedSubjectPattern` may not be used: too long, a backreference, a
 * quantified group that is itself quantified or an alternation, or a pattern
 * that does not compile.
 *
 * @param text - the pattern
 * @returns the problem, or the empty string when it is usable or empty
 */
function subjectPatternProblem(text) {
  log.debug("Entering subjectPatternProblem().");
  const pattern = String(text == null ? '' : text);
  if (!pattern) {
    log.debug("Leaving subjectPatternProblem(). Empty is no pattern.");
    return '';
  }
  // Too long, a backreference, or a group whose body carries a quantifier
  // or an alternation followed by a quantifier, at any depth — read on the
  // source text by `PatternSafety`, so it errs towards refusing:
  // `([a-z]+)?` is refused too, and `[a-z]+` does the same job without the
  // group.
  const unsafe = PatternSafety.problem(pattern, PATTERN_MAX);
  if (unsafe) {
    log.debug("Leaving subjectPatternProblem(). " + unsafe);
    return unsafe;
  }
  try {
    // BY ITSELF FIRST: `a)|(?:b` compiles only inside the anchors, where its
    // brackets close them and the rest matches anywhere in a value.
    RegExp(pattern);
    RegExp('^(?:' + pattern + ')$');
  } catch (e) {
    log.debug("Caught in subjectPatternProblem(): " + ((e && e.message) || e));
    log.debug("Leaving subjectPatternProblem(). It does not compile.");
    return 'it does not compile: ' + e.message;
  }
  log.debug("Leaving subjectPatternProblem(). Usable.");
  return '';
}

// Whether `value` matches the relationship's pattern, WHOLE. A pattern that
// would be refused today (written by `ldapmodify`) matches NOTHING — a rule
// that cannot be read must not fall open.
/**
 * Says whether a value matches a relationship's pattern whole,
 * case-insensitively; a pattern `subjectPatternProblem()` refuses matches
 * nothing.
 *
 * @param text - the pattern
 * @param value - the value tested
 * @returns whether it matches
 */
function subjectPatternMatches(text, value) {
  log.debug("Entering subjectPatternMatches().");
  const pattern = String(text == null ? '' : text);
  if (subjectPatternProblem(pattern)) {
    log.debug("Leaving subjectPatternMatches(). An unusable pattern.");
    return false;
  }
  const subject = String(value == null ? '' : value);
  if (subject.length > PATTERN_INPUT_MAX) {
    log.debug("Leaving subjectPatternMatches(). The value is too long.");
    return false;
  }
  const answer = PatternSafety.matches(
    new RegExp('^(?:' + pattern + ')$', 'i'), subject);
  if (answer === null) {
    patternStopped(pattern);
  }
  const matched = answer === true;
  log.debug("Leaving subjectPatternMatches(). " + matched);
  return matched;
}

/**
 * Returns the `MECHANISMS` row of a mechanism name.
 *
 * @param id - the mechanism name
 * @returns the row, or null
 */
function mechanismRow(id) {
  log.debug("Entering mechanismRow().");
  const wanted = String(id || '');
  for (let i = 0; i < MECHANISMS.length; i++) {
    if (MECHANISMS[i].mechanism === wanted) {
      log.debug("Leaving mechanismRow().");
      return MECHANISMS[i];
    }
  }
  log.debug("Leaving mechanismRow().");
  return null;
}

// Which protocol family a relationship belongs to, for the audit log and for
// the application record an identity-provider-side relationship points at. One
// function so the four spellings cannot drift.
/**
 * Returns the protocol family a relationship's protocol belongs to, for the
 * audit log and the application record.
 *
 * @param protocolId - the protocol name
 * @returns the family label, or the name itself when it is unknown
 */
function familyOf(protocolId) {
  log.debug("Entering familyOf().");
  const row = protocolRow(protocolId);
  log.debug("Leaving familyOf().");
  return row ? row.family : String(protocolId || 'unstated');
}

// ---------------------------------------------------------------------------
// THE SCHEMA.
//
// One row per attribute and the row is the whole definition, exactly as
// `applications.js`'s is: `GET /admin/ldap/federations` publishes this table,
// the console builds its forms from it, `ldap_server.js` writes the entry from
// it, and there is no second list anywhere. An attribute that is not here is
// not written.
//
// `single` vs `multi` is load-bearing rather than descriptive — a multi-valued
// attribute ACCUMULATES and a single-valued one is ASSIGNED — and getting it
// backwards on a counter produces an entry with fifty `fedAuthentications`
// values, which is the visible symptom of a bug nobody can locate.
//
// `role` on a row says which direction the attribute is FOR. It is what stops
// the console offering a token endpoint on a relationship where this service
// is the one issuing the token, and it is read by `fieldsForRole()` rather
// than by any form directly.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ENCRYPTION TO THIS SERVICE AS A SERVICE PROVIDER (#168): the vocabulary of
// the four relationship fields below, owned here because the register owns
// the schema. `federation_encryption.ts` owns what is DONE with them.
//
// Two families, because a SAML 2.0 or WS-Federation assertion is XML
// Encryption and an OpenID Connect ID Token is JWE, and they name the same
// ideas differently. Refused in every mode, by name: AES-CBC in either
// (XML's is the Jager-Somorovsky padding oracle; JOSE's composite is
// authenticated but there is no partner that has CBC and not GCM), and
// RSAES-PKCS1-v1_5 in either (Bleichenbacher).
// ---------------------------------------------------------------------------
/**
 * The protocols whose service-provider-side relationships hold an encryption
 * key.
 */
const ENCRYPTING_PROTOCOLS = ['saml2', 'wsfed', 'oidc'];
// AND TWO POST-QUANTUM KEY TYPES FOR AN OpenID Connect RELATIONSHIP (#82):
// `x-wing` (HPKE-10-KE, the ML-KEM-768 + X25519 hybrid) and `ml-kem-768`
// (ML-KEM-768 direct key agreement) — `common/crypto.js` section 4a. JOSE
// only: XML Encryption defines no post-quantum key transport, so a SAML 2.0
// or WS-Federation relationship is refused them. An AKP key names ONE alg,
// so each type does exactly one management algorithm. Such a key has no
// X.509 certificate (none is defined for X-Wing), so its row carries the
// AKP JWK instead; a partner reads it from the relationship's JWKS.
/**
 * The post-quantum key types, for an OpenID Connect relationship only
 * (#82).
 */
const JOSE_ONLY_KEY_TYPES = LISTS.joseOnlyKeyTypes;
/**
 * The encryption key types a relationship may hold.
 */
const ENCRYPTION_KEY_TYPES = LISTS.classicalKeyTypes.concat(
  JOSE_ONLY_KEY_TYPES);
/**
 * The XML Encryption key-management algorithms a relationship may accept.
 */
const XML_KEY_MANAGEMENT = LISTS.xmlKeyManagement;
/**
 * The JWE key-management algorithms a relationship may accept.
 */
const JOSE_KEY_MANAGEMENT = LISTS.joseKeyManagement;
/**
 * The XML Encryption content-encryption algorithms a relationship may accept.
 */
const XML_CONTENT_ENCRYPTION = LISTS.xmlContentEncryption;
/**
 * The JWE content-encryption algorithms a relationship may accept.
 */
const JOSE_CONTENT_ENCRYPTION = LISTS.joseContentEncryption;
/**
 * The encryption algorithms refused in every mode: AES-CBC and
 * RSAES-PKCS1-v1_5, in either family.
 */
const REFUSED_ALGORITHMS = ['aes128-cbc', 'aes192-cbc', 'aes256-cbc',
                            'rsa-1_5', 'RSA1_5', 'A128CBC-HS256',
                            'A192CBC-HS384', 'A256CBC-HS512'];
/**
 * The key management algorithms each key type can do, in both families:
 * the model's `keyManagementForKeyType` pairing, which the build holds to the
 * key type and management lists (#1579).
 */
const MANAGEMENT_FOR_KEY = FACTS.pairings.keyManagementForKeyType.values;

/**
 * The `ou=federations` entry schema: one row per attribute, the whole
 * definition of what a relationship holds.
 */
// The table is written in models/directory/federation_relationship.tsp (#1390).
const SCHEMA = ModelTables.schema('federationRelationship');

// WHAT A CONSOLE MAY CHANGE is each row's `editable` (`set`, `multi` or
// false), written in the model beside the row with the reasoning that used to
// head a table here (#1579). One table answers "what is this attribute?" and
// "may I change it?": the console builds its two selects from it and the
// action validates against the same thing.

const ATTRIBUTE_BY_NAME = {};
SCHEMA.attributes.forEach(function (row) {
  ATTRIBUTE_BY_NAME[row.name] = row;
});

// Every attribute that applies to a relationship in this role, in schema order.
// The console draws its form from this and the action validates against the
// same call, which is what stops a form offering a field the action refuses.
//
// THE PROTOCOL NARROWS IT ONCE (#374): an `ssf` relationship signs nobody in,
// so of the service-provider half it takes only the Shared Signals fields —
// a token endpoint or a subject policy on it would be a setting that does
// nothing, which this register refuses by name rather than writes.
/**
 * The service-provider-side fields an `ssf` relationship takes: the Shared
 * Signals ones, and the mail match.
 */
const SIGNAL_FIELDS = ['fedSignalsEnabled', 'fedSignalsIssuer',
  'fedSignalsDelivery', 'fedSignalsEvents', 'fedSignalsTokenUrl',
  'fedSignalsClientId', 'fedSignalsClientSecret', 'fedSignalsScope',
  'fedSignalsBearer', 'fedSignalEmailMatch'];

/**
 * Says whether a field applies to a relationship of this role and protocol.
 *
 * @param row - the schema row
 * @param role - the relationship's role
 * @param protocol - its protocol, or empty to ask about the role alone
 * @returns whether it applies
 */
function fieldApplies(row, role, protocol) {
  log.debug("Entering fieldApplies().");
  if (row.role !== 'both' && row.role !== String(role || '')) {
    log.debug("Leaving fieldApplies(). Another role.");
    return false;
  }
  if (protocol === 'ssf' && row.role !== 'both' &&
      SIGNAL_FIELDS.indexOf(row.name) < 0) {
    log.debug("Leaving fieldApplies(). Not for a signals-only partner.");
    return false;
  }
  log.debug("Leaving fieldApplies().");
  return true;
}

/**
 * Returns the editable attributes that apply to a relationship in a role, in
 * schema order.
 *
 * @param role - the relationship's role
 * @param mode - `set` or `multi` to narrow to one kind of edit, or empty for
 *   both
 * @param protocol - the relationship's protocol, which narrows an `ssf` one
 *   to its Shared Signals fields; empty for the role alone
 * @returns the schema rows
 */
function fieldsForRole(role, mode, protocol) {
  log.debug('Entering fieldsForRole(). role=' + role + ', mode=' +
            (mode || 'any'));
  const rows = SCHEMA.attributes.filter(function (row) {
    if (!fieldApplies(row, role, protocol)) return false;
    if (mode) return row.editable === mode;
    return !!row.editable;
  });
  log.debug('Leaving fieldsForRole(). ' + rows.length + ' field(s).');
  return rows;
}

/**
 * Returns every editable attribute, in schema order.
 *
 * @param mode - `set` or `multi` to narrow to one kind of edit, or empty for
 *   both
 * @returns the schema rows
 */
function editableFields(mode) {
  log.debug("Entering editableFields().");
  log.debug("Leaving editableFields().");
  return SCHEMA.attributes.filter(function (row) {
    return mode ? row.editable === mode : !!row.editable;
  });
}

// ---------------------------------------------------------------------------
// THE STORE IS THE DIRECTORY. These are the only ways in and out of it.
//
// `ldap_server.js` fills this at its require time with the same five functions
// the applications registry takes, and the two directions are DELIBERATELY NOT
// SYMMETRICAL for the reason stated there: a WRITE speaks in attribute objects
// because that is all a record has to say, and a READ hands back the whole
// ENTRY because THE DN IS NOT AN ATTRIBUTE.
//
// Without the directory there is no register. It does NOT fall back to a Map:
// a fallback store is a second store, and it would be the one that silently
// disagreed. It says so once in the log and every function below answers empty
// — which means a deployment that never required ldap_server.js has no
// federation, and the sign-in screen simply shows no partners.
// ---------------------------------------------------------------------------
let directory = null;
let warnedAboutNoDirectory = false;

/**
 * Fills the directory slot, the register's only way in and out of its store;
 * called by `ldap/ldap_server.js`.
 *
 * @param fns - the directory's functions, or null
 */
function setDirectory(fns) {
  log.debug('Entering setDirectory().');
  directory = fns || null;
  log.debug('Leaving setDirectory(). The register ' +
            (directory ? 'has its container.' : 'has none.'));
}

function haveDirectory() {
  log.debug('Entering haveDirectory().');
  if (directory) {
    log.debug('Leaving haveDirectory().');
    return true;
  }
  if (!warnedAboutNoDirectory) {
    warnedAboutNoDirectory = true;
    log.warn('federation: the embedded directory was never loaded, so there ' +
             'is no ou=federations to hold a relationship. Every federation ' +
             'function answers empty and no partner appears on the sign-in ' +
             'screen. This is the ordinary state of an in-process test that ' +
             'requires only app.js and one protocol module; it is not a ' +
             'failure and there is no fallback store, deliberately.');
  }
  log.debug('Leaving haveDirectory().');
  return false;
}

// ---------------------------------------------------------------------------
// A RECORD, AND THE TWO CONVERSIONS THIS MODULE OWNS.
//
// The record is the shape everything above the directory speaks in: a plain
// object with the schema's attribute names as members, single-valued ones
// holding a string and multi-valued ones holding an array. `attributesFor()`
// turns one into what the directory writes and `recordFromAttributes()` turns
// an entry back into one.
//
// EMPTY IS NOT WRITTEN. An attribute with no value is left off the entry
// rather than written as an empty string, because `ldapsearch` shows an empty
// attribute and a reader cannot tell it from a configured blank — and on
// `fedSigningCertificate` those two states are "not configured" and
// "configured to trust nothing", which must not look alike.
// ---------------------------------------------------------------------------
/**
 * Turns a record into the attributes the directory writes; an empty value is
 * left off the entry.
 *
 * @param record - the relationship record
 * @returns the attributes, each an array of strings
 */
function attributesFor(record) {
  log.debug('Entering attributesFor(). id=' + (record && record.fedId));
  const out = {
    objectClass: ['top', 'applicationProcess', 'stsFederation']
  };
  SCHEMA.attributes.forEach(function (row) {
    if (row.name === 'objectClass') return;
    const value = record[row.name];
    if (value == null) return;
    if (row.kind === 'multi') {
      const values = (Array.isArray(value) ? value : [value])
        .map(function (one) { return String(one); })
        .filter(function (one) { return one !== ''; });
      if (values.length) out[row.name] = values;
      return;
    }
    const single = String(value);
    if (single !== '') out[row.name] = [single];
  });
  log.debug('Leaving attributesFor(). ' + Object.keys(out).length + ' ' +
      'attribute(s).');
  return out;
}

// LDAP attribute names are case-insensitive and the directory hands them back
// canonically spelled, but a caller that has been through an `ldapmodify` may
// have any casing at all. One lookup function, so that a record read back
// through the console and one read back through the register are the same
// record.
function byLowerName(attributes, name) {
  log.debug("Entering byLowerName().");
  const wanted = String(name).toLowerCase();
  const keys = Object.keys(attributes || {});
  for (let i = 0; i < keys.length; i++) {
    if (keys[i].toLowerCase() === wanted) {
      log.debug("Leaving byLowerName().");
      return attributes[keys[i]];
    }
  }
  log.debug("Leaving byLowerName().");
  return undefined;
}

/**
 * Turns an entry's attributes back into a record: single-valued members as
 * strings, multi-valued ones as arrays, names matched case-insensitively.
 *
 * @param attributes - the entry's attributes
 * @returns the record
 */
function recordFromAttributes(attributes) {
  log.debug('Entering recordFromAttributes().');
  const record = {};
  SCHEMA.attributes.forEach(function (row) {
    const values = byLowerName(attributes, row.name);
    if (values === undefined) {
      record[row.name] = row.kind === 'multi' ? [] : '';
      return;
    }
    const list = (Array.isArray(values) ? values : [values])
      .map(function (one) { return String(one); });
    record[row.name] = row.kind === 'multi' ? list : (list[0] || '');
  });
  log.debug('Leaving recordFromAttributes().');
  return record;
}

// TRUE/FALSE on an entry, read the way every other boolean attribute in this
// directory is read. It is a STRING in LDAP, so `'FALSE'` is truthy in
// JavaScript and a naive read makes every relationship enabled — which is the
// one bug in this file that would be silent and would matter.
/**
 * Reads a boolean attribute value (`TRUE`, `YES`, `1`, `ON` and their
 * opposites, in any case).
 *
 * @param value - the value
 * @param dflt - what anything else reads as
 * @returns the boolean
 */
function boolOf(value, dflt) {
  log.debug("Entering boolOf().");
  const text = String(value == null ? '' : value).trim().toUpperCase();
  if (text === 'TRUE' || text === 'YES' || text === '1' || text === 'ON') {
    log.debug("Leaving boolOf().");
    return true;
  }
  if (text === 'FALSE' || text === 'NO' || text === '0' || text === 'OFF') {
    log.debug("Leaving boolOf().");
    return false;
  }
  log.debug("Leaving boolOf().");
  return !!dflt;
}

/**
 * Writes a boolean as the directory spells it.
 *
 * @param value - the boolean
 * @returns `TRUE` or `FALSE`
 */
function boolText(value) {
  log.debug("Entering boolText().");
  log.debug("Leaving boolText().");
  return value ? 'TRUE' : 'FALSE';
}

function generalizedTime(ms) {
  log.debug("Entering generalizedTime().");
  const d = ms ? new Date(ms) : new Date();
  const pad = function (n, w) {
    log.debug("Entering pad().");
    log.debug("Leaving pad().");
    return String(n).padStart(w || 2, '0');
  };
  log.debug("Leaving generalizedTime().");
  return d.getUTCFullYear() + pad(d.getUTCMonth() + 1) + pad(d.getUTCDate()) +
    pad(d.getUTCHours()) + pad(d.getUTCMinutes()) + pad(d.getUTCSeconds()) +
    'Z';
}

// ---------------------------------------------------------------------------
// THE ID.
//
// It is the RDN, so it has to be safe in one; it appears in a URL
// (`/federation/login/<id>`), so it has to be safe in one of those too; and it
// is short because it is a label on a button. All three are enforced HERE
// rather than at the three doors, so the console, the management API and an
// `ldapadd` cannot disagree about what an id is.
//
// An `ldapadd` can still create `cn=a+b,ou=federations` with the escaping
// written out by hand, which is the same line `applications.js` draws between
// what a door offers and what it merely does not prevent. Such an entry is
// listed and is never matched by `get()`, which is the honest outcome: the
// register found something it cannot address.
// ---------------------------------------------------------------------------
const ID_SHAPE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

/**
 * Says why a relationship id will not do: it is the RDN, a URL segment and a
 * button label, so it is a letter or digit then letters, digits, dot, dash and
 * underscore, up to 63 characters.
 *
 * @param id - the id
 * @returns the problem, or the empty string
 */
function idProblem(id) {
  log.debug("Entering idProblem().");
  const text = String(id == null ? '' : id).trim();
  if (!text) {
    log.debug("Leaving idProblem().");
    return 'Name the relationship. An id is required — it is the key, the ' +
           'RDN and the URL segment.';
  }
  if (!ID_SHAPE.test(text)) {
    log.debug("Leaving idProblem().");
    return 'The id "' + text + '" will not do. It has to start with a letter ' +
           'or a digit and hold only letters, digits, dot, dash and ' +
           'underscore, up to 63 characters — it is an RDN and a URL segment ' +
           'as well as a key.';
  }
  log.debug("Leaving idProblem().");
  return '';
}

// ---------------------------------------------------------------------------
// READING THE REGISTER.
// ---------------------------------------------------------------------------
/**
 * Returns every relationship in this realm's register, by id.
 *
 * @returns the records, each with `dn`, `createdAt`, `modifiedAt` and `entry`;
 *   empty without a directory
 */
function list() {
  log.debug('Entering list().');
  if (!haveDirectory()) {
    log.debug('Leaving list(). There is no directory.');
    return [];
  }
  const rows = directory.allFederations().map(function (entry) {
    const record = recordFromAttributes(entry.attributes);
    record.dn = entry.dn;
    record.createdAt = entry.createdAt || '';
    record.modifiedAt = entry.modifiedAt || '';
    record.entry = entry;
    return record;
  });
  // By id, so the console's list, the management API's list and an ldapsearch
  // in tree order are three views of one order rather than three orders.
  rows.sort(function (a, b) {
    return String(a.fedId).localeCompare(String(b.fedId));
  });
  log.debug('Leaving list(). ' + rows.length + ' relationship(s).');
  return rows;
}

/**
 * Returns one relationship.
 *
 * @param id - the relationship id
 * @returns the record, or null
 */
function get(id) {
  log.debug('Entering get(). id=' + id);
  if (!haveDirectory()) {
    log.debug('Leaving get(). There is no directory.');
    return null;
  }
  const entry = directory.readFederation(String(id || ''));
  if (!entry) {
    log.debug('Leaving get(). Not here.');
    return null;
  }
  const record = recordFromAttributes(entry.attributes);
  record.dn = entry.dn;
  record.createdAt = entry.createdAt || '';
  record.modifiedAt = entry.modifiedAt || '';
  record.entry = entry;
  log.debug('Leaving get(). Found ' + record.dn + '.');
  return record;
}

/**
 * Returns how many relationships the register holds.
 *
 * @returns the count, 0 without a directory
 */
function count() {
  log.debug("Entering count().");
  log.debug("Leaving count().");
  return haveDirectory() ? directory.countFederations() : 0;
}

/**
 * Returns the DN of the register's container.
 *
 * @returns the DN, or the empty string without a directory
 */
function containerDn() {
  log.debug("Entering containerDn().");
  log.debug("Leaving containerDn().");
  return haveDirectory() ? directory.containerDn() : '';
}

// ---------------------------------------------------------------------------
// THE PEOPLE A PARTNER'S SUBJECTS ARE LINKED TO (#109), through the same slot.
//
// These five are PERSON questions asked of a register that is otherwise about
// relationships, and they are here rather than behind a slot of their own
// because the object `ldap_server.js` hands `setDirectory()` already IS this
// module's door into the directory: a second slot would be a second door for
// one caller, which is rule 3e's test failed rather than passed. What a link
// IS lives in `federation_links.ts`; what these answer is where the values are.
//
//   federatedPerson(name)      the entry a name finds — its DN, mail, links
//                              and groups — or null
//   peopleLinkedBy(value)      every person carrying that federationLink
//   linkedThrough(fedId)       every link made through one relationship
//   plannedPersonDn(name)      the DN an entry created for `name` would get
//   writeFederationLink(...)   add or remove one value on one person
// ---------------------------------------------------------------------------
function directoryHas(fn) {
  log.debug("Entering directoryHas().");
  log.debug("Leaving directoryHas().");
  return haveDirectory() && typeof directory[fn] === 'function';
}

/**
 * Returns the person entry a name finds, with its DN, mail, links and groups.
 *
 * @param name - the username
 * @returns the person, or null
 */
function federatedPerson(name) {
  log.debug("Entering federatedPerson().");
  log.debug("Leaving federatedPerson().");
  return directoryHas('federationPerson')
    ? directory.federationPerson(String(name || '')) : null;
}

/**
 * Returns every person carrying a `federationLink` value.
 *
 * @param value - the link value
 * @returns the people
 */
function peopleLinkedBy(value) {
  log.debug("Entering peopleLinkedBy().");
  log.debug("Leaving peopleLinkedBy().");
  return directoryHas('peopleByFederationLink')
    ? directory.peopleByFederationLink(String(value || '')) : [];
}

// Every person with this mail address (#153), for a foreign transmitter's
// `email` subject where the relationship allows it.
/**
 * Returns every person with a mail address.
 *
 * @param address - the mail address
 * @returns the people
 */
function peopleByMail(address) {
  log.debug("Entering peopleByMail().");
  log.debug("Leaving peopleByMail().");
  return directoryHas('peopleByMail')
    ? directory.peopleByMail(String(address || '')) : [];
}

/**
 * Returns every link made through one relationship.
 *
 * @param fedId - the relationship id
 * @returns the links
 */
function linkedThrough(fedId) {
  log.debug("Entering linkedThrough().");
  log.debug("Leaving linkedThrough().");
  return directoryHas('federationLinksThrough')
    ? directory.federationLinksThrough(String(fedId || '')) : [];
}

// How many PEOPLE this relationship has linked, one per person however many
// of its subjects they carry. The cap counts entries, not link values.
/**
 * Returns how many people carry a link through one relationship.
 *
 * @param fedId - the relationship id
 * @returns the number of people
 */
function provisionedCount(fedId) {
  log.debug("Entering provisionedCount().");
  const seen = {};
  let count = 0;
  linkedThrough(fedId).forEach(function (row) {
    const key = String((row && (row.dn || row.username)) || '')
      .toLowerCase();
    if (!key || seen[key]) {
      return;
    }
    seen[key] = true;
    count += 1;
  });
  log.debug("Leaving provisionedCount(). " + count);
  return count;
}

// Empty or 0 is unlimited (the cap) or off (the idle sweep). A value that
// is not a non-negative integer reads as 0 rather than as a cap of nothing:
// a corrupt attribute must not refuse every newcomer. `Number(value || n)`
// is not used, because 0 is one of the two legal values.
/**
 * Reads a non-negative integer attribute. Empty and anything else are 0.
 *
 * @param value - the stored value
 * @returns the integer, or 0
 */
function nonNegativeIntOf(value) {
  log.debug("Entering nonNegativeIntOf().");
  const text = String(value == null ? '' : value).trim();
  if (!/^[0-9]+$/.test(text)) {
    log.debug("Leaving nonNegativeIntOf(). Not a count.");
    return 0;
  }
  const n = Number(text);
  log.debug("Leaving nonNegativeIntOf().");
  return Number.isFinite(n) ? n : 0;
}

/**
 * Returns how many people a relationship may create. 0 is unlimited. A
 * consumer relationship whose fedProvisionCap is empty takes
 * federation.consumerProvisionCap (#565, rcbj's decision 1 on #729): a
 * consumer provider's people are the public, and its relationship is never
 * unlimited unless an administrator writes 0.
 *
 * @param record - the federation relationship
 * @returns the cap, or 0 when there is none
 */
function provisionCapOf(record) {
  log.debug("Entering provisionCapOf().");
  const stored = String((record && record.fedProvisionCap) || '').trim();
  if (stored === '' && record &&
      consumerProviders.categoryOf(record) === 'consumer') {
    const fallback = nonNegativeIntOf(
      config.value('federation.consumerProvisionCap'));
    log.debug("Leaving provisionCapOf(). The consumer default, " +
              fallback + ".");
    return fallback;
  }
  log.debug("Leaving provisionCapOf().");
  return nonNegativeIntOf(stored);
}

/**
 * Returns the idle time, in minutes, after which a person whose only
 * sign-in path is this relationship is disabled. 0 is off.
 *
 * @param record - the federation relationship
 * @returns the minutes, or 0 when the sweep is off
 */
function provisionIdleMinutesOf(record) {
  log.debug("Entering provisionIdleMinutesOf().");
  log.debug("Leaving provisionIdleMinutesOf().");
  return nonNegativeIntOf(record && record.fedProvisionIdleMinutes);
}

/**
 * Applies group names from a partner's assertion to one person, through
 * the directory. A missing directory answers that nothing was done. A
 * promise (#1306): in a windowed process the directory asks the store
 * whether a name grants something before it creates or joins the group.
 *
 * @param fedId - the relationship id
 * @param username - the local person
 * @param names - the group names
 * @returns a promise of `{ joined, ignored, created }`
 */
async function applyFederatedGroups(fedId, username, names) {
  log.debug("Entering applyFederatedGroups().");
  if (!directoryHas('applyFederatedGroups')) {
    log.debug("Leaving applyFederatedGroups(). No directory.");
    return { joined: [], ignored: [], created: [] };
  }
  const applied = await directory.applyFederatedGroups(String(fedId || ''),
    String(username || ''), names || []);
  log.debug("Leaving applyFederatedGroups().");
  return applied || { joined: [], ignored: [], created: [] };
}

/**
 * Returns the people whose only federation links are through one
 * relationship and who hold no local password, for the idle sweep.
 *
 * @param fedId - the relationship id
 * @returns `{ username, dn, lastSeen }` rows
 */
function idleCandidates(fedId) {
  log.debug("Entering idleCandidates().");
  log.debug("Leaving idleCandidates().");
  return directoryHas('federationIdleCandidates')
    ? directory.federationIdleCandidates(String(fedId || '')) : [];
}

/**
 * Returns the DN an entry created for a name would get.
 *
 * @param name - the username
 * @returns the DN, or the empty string without a directory
 */
function plannedPersonDn(name) {
  log.debug("Entering plannedPersonDn().");
  log.debug("Leaving plannedPersonDn().");
  return directoryHas('plannedPersonDn')
    ? directory.plannedPersonDn(String(name || '')) : '';
}

/**
 * Adds or removes one `federationLink` value on one person, through the
 * directory.
 *
 * @param name - the username
 * @param value - the link value
 * @param add - true to add, false to remove
 * @param options - passed to the directory's writer
 * @returns the directory's result, or a refusal (`STS-FED-0109`) when no
 *   directory is loaded
 */
function writeFederationLink(name, value, add, options) {
  log.debug("Entering writeFederationLink(). add=" + !!add);
  if (!directoryHas('writeFederationLink')) {
    log.debug("Leaving writeFederationLink(). No directory.");
    return errorCodes.mark({ ok: false, errors: ['There is no embedded ' +
      'directory loaded, so there is nobody to link.'] }, 'STS-FED-0109');
  }
  log.debug("Leaving writeFederationLink().");
  return directory.writeFederationLink(String(name || ''), String(value || ''),
                                       !!add, options || {});
}

/**
 * Returns how many relationships the container may hold.
 *
 * @returns the cap, 0 without a directory
 */
function maxRelationships() {
  log.debug("Entering maxRelationships().");
  log.debug("Leaving maxRelationships().");
  return haveDirectory() ? directory.maxFederations() : 0;
}

// ---------------------------------------------------------------------------
// IS THIS RELATIONSHIP USABLE?
//
// Two different questions and both of them are asked, which is why this
// returns a list of reasons rather than a boolean:
//
//   * ENABLED is what an operator decided.
//   * READY is whether the fields the protocol needs are actually filled in,
//     read off `PROTOCOLS[].needs` so the form's rule and the endpoint's rule
//     are one list.
//
// A relationship that is enabled and not ready is the interesting state and it
// is REPORTED rather than silently skipped: it is what somebody who has just
// half-configured a partner is looking at, and "nothing happened" is the worst
// possible answer for them.
// ---------------------------------------------------------------------------
/**
 * Says whether a relationship has every field its protocol and role need to
 * work, and which are missing.
 *
 * @param record - the federation relationship
 * @returns `{ ready, missing }`
 */
function readinessOf(record) {
  log.debug('Entering readinessOf(). id=' + (record && record.fedId));
  const missing = [];
  if (!record) {
    log.debug('Leaving readinessOf(). There is no relationship.');
    return { ready: false, missing: ['the relationship does not exist'] };
  }
  if (record.fedRole === 'service-provider' &&
      record.fedProtocol === 'oidc' &&
      String(record.fedTrustAnchor || '').trim()) {
    // DISCOVERED THROUGH THE FEDERATION (#134): the OP and the anchor are
    // the whole configuration; what the chain does not vouch for is refused
    // at the sign-in, by name (oidfed/oidfed_rp.ts). The authorization code
    // flow only — automatic registration signs the request, and an ID Token
    // on the front channel would carry no client authentication at all.
    if (!String(record.fedPeer || '').trim()) {
      missing.push('fedPeer');
    }
    if (String(record.fedResponseType || 'code') !== 'code') {
      missing.push('fedResponseType=code (an OP discovered through a Trust ' +
                   'Chain is used with the authorization code flow)');
    }
  } else if (record.fedRole === 'service-provider') {
    const row = protocolRow(record.fedProtocol);
    const needs = row ? row.needs : [];
    // A PARTNER READ FROM ITS DISCOVERY DOCUMENT (#930) has its endpoints
    // filled at each sign-in, so they are not asked of the entry.
    const discovered = discovers(record)
      ? DISCOVERED_FIELDS.concat(registers(record) ? ['fedClientId'] : [])
      : [];
    // DISCOURSECONNECT (#746) redeems nothing, so it has no token endpoint.
    const excused = consumerProviders.adapts(record, 'discourse-connect')
      ? ['fedTokenUrl'] : [];
    needs.forEach(function (name) {
      if (discovered.indexOf(name) >= 0 || excused.indexOf(name) >= 0) return;
      if (!String(record[name] || '').trim()) missing.push(name);
    });
    // A CONSUMER PROVIDER (#565): its profile's fields, and the realm's
    // switch. The switch is a READINESS question rather than a check at each
    // door, so the sign-in screen, the chooser, home realm discovery, a
    // broker and the endpoints themselves all refuse it through the one
    // answer they already ask for.
    if (consumerProviders.categoryOf(record) === 'consumer') {
      const profile = consumerProviders.profileFor(record.fedProvider);
      if (!profile) {
        missing.push('fedProvider (' + record.fedProvider + ' is not a ' +
                     'provider this service has a profile for)');
      } else {
        profile.needs.forEach(function (name) {
          if (!String(record[name] || '').trim() &&
              missing.indexOf(name) < 0) {
            missing.push(name);
          }
        });
      }
      if (!consumerProvidersOn()) {
        missing.push('federation.consumerProviders (off in this realm)');
      }
    }
    // A SIGNALS-ONLY PARTNER (#374) is ready when this realm can reach its
    // stream; that is the whole of what it does.
    if (record.fedProtocol === 'ssf') {
      signalsReadinessOf(record).missing.forEach(function (one) {
        if (missing.indexOf(one) < 0) missing.push(one);
      });
    }
    // The two OIDC shapes need different things and the difference is exactly
    // what fedResponseType selects, so it cannot be a static list on the
    // protocol row. `code` needs somewhere to redeem the code; `id_token`
    // needs a key to verify it with and needs no back channel at all; the
    // hybrid types (#930) need both. A partner read from its discovery
    // document supplies all of them at the sign-in.
    if (record.fedProtocol === 'oidc') {
      const parts = responseTypeParts(record);
      if (parts.code && !discovers(record) &&
          !String(record.fedTokenUrl || '').trim()) {
        missing.push('fedTokenUrl');
      }
      if (parts.idToken && !discovers(record) &&
          !String(record.fedJwks || '').trim() &&
          !String(record.fedJwksUri || '').trim()) {
        missing.push('fedJwks or fedJwksUri');
      }
      // OAuth 2.0 Multiple Response Type Encoding Practices section 5: the
      // query encoding MUST NOT be used for a response carrying an ID Token
      // or an access token.
      if ((parts.idToken || parts.token) &&
          String(record.fedResponseMode || '') === 'query') {
        missing.push('fedResponseMode other than query (' +
                     responseTypeOf(record) + ' cannot come back on a ' +
                     'query string)');
      }
    }
    // A JWT from an OAuth 2.0 partner is verified against a key like any
    // other, and an OPAQUE one cannot be read at all — so a plain OAuth 2.0
    // relationship needs either keys or a userinfo endpoint, and the message
    // says which two rather than naming one and leaving the other to be found.
    if (excused.indexOf('fedTokenUrl') < 0 &&
        record.fedProtocol === 'oauth2' &&
        !String(record.fedJwks || '').trim() &&
        !String(record.fedJwksUri || '').trim() &&
        !String(record.fedUserinfoUrl || '').trim()) {
      missing.push('fedUserinfoUrl (or fedJwks / fedJwksUri, if the access ' +
                   'token is a JWT)');
    }
    // KEYS SAY THE ACCESS TOKEN IS READ AS A JWT, AND RFC 9068 SECTION 4 STEP
    // 4 THEN NEEDS AN AUDIENCE (#2980). The relationship is that token's
    // resource server, and a resource server that knows no identifier for
    // itself cannot refuse a token the partner minted for another API — so
    // the keys without the audience are a configuration that half-works, and
    // are named here like any other missing field rather than refused at
    // every sign-in. There is no default to derive: section 3's default
    // audience is the authorization server's to choose, and fedClientId names
    // the client, not a resource.
    if (record.fedProtocol === 'oauth2' &&
        (String(record.fedJwks || '').trim() ||
         String(record.fedJwksUri || '').trim()) &&
        !String(record.fedAccessTokenAudience || '').trim()) {
      missing.push('fedAccessTokenAudience (the aud a JWT access token ' +
                   'must carry, RFC 9068 section 4; fedJwks / fedJwksUri ' +
                   'say the access token is read as a JWT)');
    }
  }
  // RFC 8705's tls_client_auth (#931) authenticates with the client
  // certificate only a FAPI 1.0 Advanced relationship holds; named anywhere
  // else it would be a token request that authenticates with nothing.
  if (record.fedRole === 'service-provider' &&
      String(record.fedTokenAuth || '') === 'tls_client_auth' &&
      !(record.fedProtocol === 'oidc' &&
        String(record.fedFapi || '').trim() === '1-advanced' &&
        !String(record.fedTrustAnchor || '').trim())) {
    missing.push('fedFapi=1-advanced (fedTokenAuth tls_client_auth ' +
                 'authenticates with the client certificate only that ' +
                 'profile holds)');
  }
  // THE KEY A PARTNER HAS TO ENCRYPT TO (#168), where plaintext would be
  // refused: without one nothing could be accepted, which is a relationship
  // that half-works — refused by name like any other missing field.
  if (encryptionRequired(record) && !currentEncryptionKeyOf(record)) {
    missing.push('fedEncryptionKey (rotate the encryption key to issue one)');
  }
  if (record.fedRole === 'identity-provider') {
    if (!String(record.fedApplication || '').trim()) {
      missing.push('fedApplication');
    }
    // The mechanism is OPTIONAL — an empty one means this relationship says
    // nothing and the sign-in falls through exactly as it always did — but a
    // mechanism of `federation` with nowhere to send anybody is the
    // half-configured state this register refuses on principle, so it is
    // named here rather than discovered at the sign-in screen.
    const mechanism = String(record.fedAuthnMechanism || '').trim();
    if (mechanism && !mechanismRow(mechanism)) {
      missing.push('fedAuthnMechanism ("' + mechanism + '" is not one of ' +
                   MECHANISM_IDS.join(', ') + ')');
    }
    if (mechanism === 'federation' &&
        !String(record.fedAuthnRelationship || '').trim()) {
      missing.push('fedAuthnRelationship');
    }
  }
  log.debug('Leaving readinessOf(). ' + (missing.length ? missing.length + ' ' +
      'field(s) missing.'
                                                        : 'Ready.'));
  return { ready: missing.length === 0, missing: missing };
}

// ---------------------------------------------------------------------------
// ENCRYPTION (#168): what a relationship's four fields MEAN, read in one
// place so that the console, the metadata, the decryption and the readiness
// check cannot disagree about the default.
// ---------------------------------------------------------------------------
/**
 * Says whether a relationship holds an encryption key: a service-provider-side
 * SAML 2.0, WS-Federation or OpenID Connect one.
 *
 * @param record - the federation relationship
 * @returns whether it does
 */
function encrypts(record) {
  log.debug("Entering encrypts().");
  log.debug("Leaving encrypts().");
  // A CONSUMER PROVIDER ENCRYPTS NOTHING TO ANYBODY (#565): none of the
  // catalogue's providers takes a relying party's encryption key, and an
  // ID Token on the authorization code flow is not encrypted here anyway
  // (encryptionRequired()), so issuing it a key would be a certificate under
  // the realm's Intermediate that nobody will ever use.
  return !!record && record.fedRole === 'service-provider' &&
         ENCRYPTING_PROTOCOLS.indexOf(record.fedProtocol) >= 0 &&
         consumerProviders.categoryOf(record) !== 'consumer';
}

// `xml` for SAML 2.0 and WS-Federation, `jose` for OpenID Connect.
/**
 * Returns a relationship's encryption family: `jose` for OpenID Connect, `xml`
 * otherwise.
 *
 * @param record - the federation relationship
 * @returns the family
 */
function encryptionFamilyOf(record) {
  log.debug("Entering encryptionFamilyOf().");
  log.debug("Leaving encryptionFamilyOf().");
  return record && record.fedProtocol === 'oidc' ? 'jose' : 'xml';
}

function defaultKeyTypeFor(protocol) {
  log.debug("Entering defaultKeyTypeFor().");
  // P-384 for OpenID Connect (#3753). P-256 stays a choice an
  // administrator names on the relationship. The other protocols stay
  // RSA-3072.
  log.debug("Leaving defaultKeyTypeFor().");
  return protocol === 'oidc' ? 'ec-p384' : 'rsa-3072';
}

function defaultManagementFor(family, keyType) {
  log.debug("Entering defaultManagementFor().");
  if (MANAGEMENT_FOR_KEY[keyType] &&
      JOSE_ONLY_KEY_TYPES.indexOf(keyType) >= 0) {
    log.debug("Leaving defaultManagementFor(). A post-quantum key.");
    return MANAGEMENT_FOR_KEY[keyType][0];
  }
  // Any EC key type agrees (#2660 added ec-p384 beside ec-p256).
  const ec = /^ec-/.test(String(keyType));
  log.debug("Leaving defaultManagementFor().");
  return family === 'jose' ? (ec ? 'ECDH-ES' : 'RSA-OAEP-256')
                           : (ec ? 'ecdh-es' : 'rsa-oaep');
}

// `{ family, keyType, management, content }`, each the field or its default.
// A stored value the vocabulary no longer holds (only an ldapmodify writes
// one) reads as the DEFAULT — the strictest reading there is, since every
// default is also the strongest choice.
/**
 * Returns what a relationship's encryption fields mean, each the field or its
 * default; a value the vocabulary no longer holds reads as the default.
 *
 * @param record - the federation relationship
 * @returns `{ family, keyType, management, content }`
 */
function encryptionPolicyOf(record) {
  log.debug("Entering encryptionPolicyOf().");
  const family = encryptionFamilyOf(record);
  const typed = String((record && record.fedEncryptionKeyType) || '').trim();
  // A post-quantum key type on an XML relationship reads as the default:
  // the write is refused (encryptionFieldProblem()), and only an ldapmodify
  // could put one there.
  const keyType = ENCRYPTION_KEY_TYPES.indexOf(typed) >= 0 &&
      !(family === 'xml' && JOSE_ONLY_KEY_TYPES.indexOf(typed) >= 0)
    ? typed : defaultKeyTypeFor(record && record.fedProtocol);
  const managed = String((record && record.fedKeyManagementAlgorithm) || '')
    .trim();
  const managementList = family === 'jose' ? JOSE_KEY_MANAGEMENT
                                           : XML_KEY_MANAGEMENT;
  const management = managementList.indexOf(managed) >= 0 &&
      MANAGEMENT_FOR_KEY[keyType].indexOf(managed) >= 0
    ? managed : defaultManagementFor(family, keyType);
  const contentList = family === 'jose' ? JOSE_CONTENT_ENCRYPTION
                                        : XML_CONTENT_ENCRYPTION;
  const contentTyped = String((record &&
                               record.fedContentEncryptionAlgorithm) || '')
    .trim();
  const content = contentList.indexOf(contentTyped) >= 0 ? contentTyped
                                                         : contentList[0];
  log.debug("Leaving encryptionPolicyOf(). " + family + " " + keyType + " " +
            management + " " + content);
  return { family: family, keyType: keyType, management: management,
           content: content };
}

// THE KEY TABLE, parsed. A row that does not parse is dropped with a line in
// the log: it decrypts nothing and publishes nothing either way.
/**
 * Returns a relationship's encryption key table, parsed, private keys included;
 * a row that does not parse is dropped with a warning.
 *
 * @param record - the federation relationship
 * @returns the rows
 */
function encryptionKeysOf(record) {
  log.debug("Entering encryptionKeysOf().");
  const rows = [];
  ((record && record.fedEncryptionKey) || []).forEach(function (value) {
    try {
      const row = JSON.parse(String(value));
      // A classical key's row carries its certificate; a post-quantum one
      // (#82) its AKP JWK and the alg it serves, and no certificate.
      if (row && row.kid && (row.certificate ||
                             (row.kem && row.publicJwk))) {
        rows.push(row);
      }
    } catch (e) {
      log.warn('federation: ' + ((record && record.fedId) || '') + ' holds ' +
               'a fedEncryptionKey value that is not JSON, and it is ' +
               'ignored: ' + ((e && e.message) || e));
    }
  });
  log.debug("Leaving encryptionKeysOf(). " + rows.length + " row(s).");
  return rows;
}

// The same rows WITHOUT the private key — what any page, API reply or log may
// carry.
/**
 * Returns the encryption key table without the private keys, for a page, reply
 * or log.
 *
 * @param record - the federation relationship
 * @returns the rows
 */
function encryptionKeyView(record) {
  log.debug("Entering encryptionKeyView().");
  const out = encryptionKeysOf(record).map(function (row) {
    const view = Object.assign({}, row);
    delete view.privateKey;
    return view;
  });
  log.debug("Leaving encryptionKeyView().");
  return out;
}

/**
 * Returns the relationship's current encryption key row.
 *
 * @param record - the federation relationship
 * @returns the row, or null
 */
function currentEncryptionKeyOf(record) {
  log.debug("Entering currentEncryptionKeyOf().");
  log.debug("Leaving currentEncryptionKeyOf().");
  return encryptionKeysOf(record).filter(function (row) {
    return row.state === 'current';
  })[0] || null;
}

// Does THIS response have to be encrypted? Only where it crosses the browser
// — a SAML 2.0 Response, a WS-Federation wresult, an id_token by form_post —
// and only in product, where `fedAllowUnencrypted` is the one way out. An ID
// Token redeemed at the partner's token endpoint comes over TLS from the
// partner and is not the exposure this closes. See mode.js.
/**
 * Says whether a response through a relationship must be encrypted: only on the
 * front channel, and only where the mode refuses plaintext and
 * `fedAllowUnencrypted` is off.
 *
 * @param record - the federation relationship
 * @returns whether it must
 */
function encryptionRequired(record) {
  log.debug("Entering encryptionRequired().");
  if (!encrypts(record)) {
    log.debug("Leaving encryptionRequired(). Not an encrypting protocol.");
    return false;
  }
  // An OpenID Connect ID Token crosses the browser when the response type
  // asks the authorization endpoint for one (#930: the hybrid types too);
  // `code token` sends only an access token there, and its ID Token comes
  // from the token endpoint.
  const frontChannel = record.fedProtocol !== 'oidc' ||
    responseTypeParts(record).idToken;
  log.debug("Leaving encryptionRequired().");
  return frontChannel && !mode.acceptsUnencryptedFederatedAssertions() &&
         !boolOf(record.fedAllowUnencrypted, false);
}

// ---------------------------------------------------------------------------
// THE OPENID CONNECT RESPONSE TYPE, IN ITS PARTS (#930). A response type is a
// space-separated set (OAuth 2.0 Multiple Response Type Encoding Practices
// section 3), so `code id_token` and `id_token code` are one type; the
// register stores the spelling its enum lists, and everything that acts on
// it asks which of the three members it has.
// ---------------------------------------------------------------------------
/**
 * Returns a relationship's response type as written, `code` when unset.
 *
 * @param record - the federation relationship
 * @returns the response type
 */
function responseTypeOf(record) {
  log.debug("Entering responseTypeOf().");
  log.debug("Leaving responseTypeOf().");
  return String((record && record.fedResponseType) || 'code').trim() ||
         'code';
}

/**
 * Returns which of `code`, `id_token` and `token` a relationship's response
 * type asks the authorization endpoint for.
 *
 * @param record - the federation relationship
 * @returns `{ code, idToken, token }`
 */
function responseTypeParts(record) {
  log.debug("Entering responseTypeParts().");
  const words = responseTypeOf(record).split(/\s+/);
  log.debug("Leaving responseTypeParts().");
  return { code: words.indexOf('code') >= 0,
           idToken: words.indexOf('id_token') >= 0,
           token: words.indexOf('token') >= 0 };
}

// The endpoint attributes a partner's discovery document supplies (#930):
// with fedDiscovery on they are filled at each sign-in and not read from the
// entry.
const DISCOVERED_FIELDS = ['fedSsoUrl', 'fedTokenUrl', 'fedUserinfoUrl',
                           'fedJwksUri'];

/**
 * Says whether an OpenID Connect relationship registers itself at its
 * partner (`fedRegister`, #930); only with discovery, which names the
 * registration endpoint.
 *
 * @param record - the federation relationship
 * @returns whether it does
 */
function registers(record) {
  log.debug("Entering registers().");
  log.debug("Leaving registers().");
  return discovers(record) && boolOf(record.fedRegister, false);
}

/**
 * Says whether an OpenID Connect relationship answers a person's WebFinger
 * discovery (`fedWebFinger`, #930); only with discovery.
 *
 * @param record - the federation relationship
 * @returns whether it does
 */
function webFingers(record) {
  log.debug("Entering webFingers().");
  log.debug("Leaving webFingers().");
  return discovers(record) && boolOf(record.fedWebFinger, false);
}

/**
 * Says whether an OpenID Connect relationship reads its partner's endpoints
 * from the partner's discovery document (`fedDiscovery`, #930).
 *
 * @param record - the federation relationship
 * @returns whether it does
 */
function discovers(record) {
  log.debug("Entering discovers().");
  log.debug("Leaving discovers().");
  return !!record && record.fedProtocol === 'oidc' &&
         !String(record.fedTrustAnchor || '').trim() &&
         boolOf(record.fedDiscovery, false);
}

// The authorization request parameters this service sets itself (#565):
// `fedAuthorizeParams` may not name one.
const RESERVED_AUTHORIZE_PARAMS = ['response_type', 'client_id',
  'redirect_uri', 'state', 'scope', 'nonce', 'code_challenge',
  'code_challenge_method', 'response_mode', 'request', 'request_uri'];

// What a write may not do to a consumer relationship, or to the fields #565
// added (#565). Answers null, or the code, the audit sentence and the
// message, as subjectFieldProblem() does.
function consumerFieldProblem(record, field, value) {
  log.debug("Entering consumerFieldProblem(). field=" + field);
  const consumer = consumerProviders.categoryOf(record) === 'consumer';
  if (consumer && field === 'fedSubjectPolicy' && value === 'any-existing') {
    log.debug("Leaving consumerFieldProblem(). any-existing on a consumer.");
    return { code: 'STS-FED-0172',
             why: 'any-existing is refused on a consumer relationship',
             message: 'any-existing is refused on a consumer relationship ' +
                      'in every mode: it would let anybody with an account ' +
                      'at the provider sign in as the local person their ' +
                      'name matches.' };
  }
  if (consumer && field === 'fedEnabled' && boolOf(value, false) &&
      !consumerProvidersOn()) {
    log.debug("Leaving consumerFieldProblem(). The realm switch is off.");
    return { code: 'STS-FED-0171',
             why: 'federation.consumerProviders is off in this realm',
             message: 'Consumer and social providers are off in this ' +
                      'realm, so this relationship cannot be enabled. Turn ' +
                      'on federation.consumerProviders first.' };
  }
  if (field === 'fedAuthorizeParams' && value !== '') {
    const at = value.indexOf('=');
    const name = at > 0 ? value.slice(0, at).trim() : '';
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(name) ||
        RESERVED_AUTHORIZE_PARAMS.indexOf(name.toLowerCase()) >= 0) {
      log.debug("Leaving consumerFieldProblem(). Not an extra parameter.");
      return { code: 'STS-FED-0180',
               why: 'fedAuthorizeParams "' + name + '" is not a parameter ' +
                    'that may be added',
               message: 'fedAuthorizeParams takes `<name>=<value>`, and the ' +
                        'name may not be one this service sets itself (' +
                        RESERVED_AUTHORIZE_PARAMS.join(', ') + ').' };
    }
  }
  if (field === 'fedSubjectClaim' && value !== '') {
    if (record.fedProtocol !== 'oauth2' || consumer) {
      log.debug("Leaving consumerFieldProblem(). Not a plain OAuth 2.0 one.");
      return { code: 'STS-FED-0173',
               why: 'fedSubjectClaim applies to a plain OAuth 2.0 ' +
                    'enterprise relationship only',
               message: 'fedSubjectClaim applies to a plain OAuth 2.0 ' +
                        'relationship that names no provider. An OpenID ' +
                        'Connect subject is the ID Token\'s sub, and a ' +
                        'consumer provider\'s is its profile\'s.' };
    }
    const problem = consumerProviders.pathProblem(value);
    if (problem) {
      log.debug("Leaving consumerFieldProblem(). Not a path.");
      return { code: 'STS-FED-0174',
               why: 'fedSubjectClaim is not a path: ' + problem,
               message: 'fedSubjectClaim was not changed: ' + problem + '.' };
    }
  }
  log.debug("Leaving consumerFieldProblem(). Nothing wrong.");
  return null;
}

// The four fields' values a write may NOT hold, or null.
function encryptionFieldProblem(record, field, value) {
  log.debug("Entering encryptionFieldProblem(). field=" + field);
  const fields = ['fedEncryptionKeyType', 'fedKeyManagementAlgorithm',
                  'fedContentEncryptionAlgorithm', 'fedAllowUnencrypted'];
  if (fields.indexOf(field) < 0) {
    log.debug("Leaving encryptionFieldProblem(). Not an encryption field.");
    return null;
  }
  if (!encrypts(record)) {
    log.debug("Leaving encryptionFieldProblem(). Not an encrypting protocol.");
    return { code: 'STS-FED-0143',
             why: field + ' applies to SAML 2.0, WS-Federation and OpenID ' +
                  'Connect only',
             message: field + ' applies to a SAML 2.0, WS-Federation or ' +
                      'OpenID Connect relationship. SAML 1.1 has no ' +
                      'encryption construct and a plain OAuth 2.0 ' +
                      'relationship reads no ID Token.' };
  }
  if (value === '' || field === 'fedAllowUnencrypted') {
    log.debug("Leaving encryptionFieldProblem(). Empty or a switch.");
    return null;
  }
  if (REFUSED_ALGORITHMS.indexOf(value) >= 0) {
    log.debug("Leaving encryptionFieldProblem(). A refused algorithm.");
    return { code: 'STS-FED-0139',
             why: value + ' is refused in every mode',
             message: value + ' is refused in every mode: ' +
                      (/cbc/i.test(value)
                        ? 'AES-CBC in XML Encryption is a padding oracle ' +
                          '(Jager and Somorovsky, 2011), and every partner ' +
                          'that has it has GCM'
                        : 'RSAES-PKCS1-v1_5 is Bleichenbacher\'s ' +
                          'decryption oracle (XML Encryption 1.1 section ' +
                          '6.1.2, RFC 8017)') + '.' };
  }
  const family = encryptionFamilyOf(record);
  if (field === 'fedEncryptionKeyType' && family === 'xml' &&
      JOSE_ONLY_KEY_TYPES.indexOf(value) >= 0) {
    log.debug("Leaving encryptionFieldProblem(). A JOSE-only key type.");
    return { code: 'STS-FED-0143',
             why: value + ' is a JOSE key type and this relationship is XML',
             message: value + ' is a post-quantum key for an OpenID ' +
                      'Connect ID Token (JWE). A SAML 2.0 or WS-Federation ' +
                      'assertion is XML Encryption, which defines no ' +
                      'post-quantum key transport; use ' +
                      LISTS.classicalKeyTypes.join(', ') + '.' };
  }
  const allowed = field === 'fedEncryptionKeyType' ? ENCRYPTION_KEY_TYPES
    : field === 'fedKeyManagementAlgorithm'
      ? (family === 'jose' ? JOSE_KEY_MANAGEMENT : XML_KEY_MANAGEMENT)
      : (family === 'jose' ? JOSE_CONTENT_ENCRYPTION
                           : XML_CONTENT_ENCRYPTION);
  if (allowed.indexOf(value) < 0) {
    log.debug("Leaving encryptionFieldProblem(). Not in the vocabulary.");
    return { code: 'STS-FED-0143',
             why: '"' + value + '" is not a ' + field + ' for this protocol',
             message: '"' + value + '" is not a ' + field + ' for ' +
                      (family === 'jose' ? 'an OpenID Connect' :
                       'a SAML 2.0 or WS-Federation') + ' relationship. It ' +
                      'is one of ' + allowed.join(', ') + '.' };
  }
  if (field === 'fedKeyManagementAlgorithm' &&
      MANAGEMENT_FOR_KEY[encryptionPolicyOf(record).keyType]
        .indexOf(value) < 0) {
    log.debug("Leaving encryptionFieldProblem(). The wrong key type.");
    return { code: 'STS-FED-0143',
             why: value + ' does not fit a ' +
                  encryptionPolicyOf(record).keyType + ' key',
             message: value + ' cannot be done with this relationship\'s ' +
                      encryptionPolicyOf(record).keyType + ' key. Set ' +
                      'fedEncryptionKeyType first; it is one of ' +
                      MANAGEMENT_FOR_KEY[encryptionPolicyOf(record).keyType]
                        .join(', ') + ' for this key.' };
  }
  log.debug("Leaving encryptionFieldProblem(). Nothing wrong.");
  return null;
}

// THE ONE WRITER OF THE KEY TABLE, for `federation_encryption.ts`: rotate,
// issue and retire. `rows` are whole rows, private keys included, as they are
// to be stored; `why` is the audit sentence.
/**
 * Writes a relationship's whole encryption key table and audits it; the one
 * writer, for `federation_encryption.ts`.
 *
 * @param id - the relationship id
 * @param rows - the key rows as they are to be stored
 * @param why - the audit sentence
 * @returns whether it was written
 */
function writeEncryptionKeys(id, rows, why) {
  log.debug("Entering writeEncryptionKeys(). id=" + id);
  const record = get(id);
  if (!record) {
    log.debug("Leaving writeEncryptionKeys(). No such relationship.");
    return false;
  }
  record.fedEncryptionKey = rows.map(function (row) {
    return JSON.stringify(row);
  });
  if (!persist(record)) {
    log.debug("Leaving writeEncryptionKeys(). The directory refused it.");
    return false;
  }
  recordChange('federation.encryption-key', record,
               why + ' on the federation relationship ' + id,
               { keys: rows.map(function (row) {
                   return row.kid + ':' + row.state;
                 }).join(', ') });
  log.debug("Leaving writeEncryptionKeys().");
  return true;
}

// ---------------------------------------------------------------------------
// THE CLIENT CERTIFICATE (#931, rcbj's decision of 2026-11-13): a FAPI 1.0
// Advanced relationship's TLS client certificate, one JSON row on
// `fedClientCertificate`. `federation_client_certificate.ts` owns what is
// DONE with it — issuing, sealing, renewing, presenting; this module owns
// the attribute, so the read and the one write are here beside the
// encryption key table's.
// ---------------------------------------------------------------------------
/**
 * Returns a relationship's client certificate row, parsed, private key
 * included; null when it holds none or the value is not JSON.
 *
 * @param record - the federation relationship
 * @returns the row, or null
 */
function clientCertificateOf(record) {
  log.debug("Entering clientCertificateOf().");
  const raw = String((record && record.fedClientCertificate) || '').trim();
  if (!raw) {
    log.debug("Leaving clientCertificateOf(). None.");
    return null;
  }
  try {
    const row = JSON.parse(raw);
    if (row && row.certificate && row.privateKey) {
      log.debug("Leaving clientCertificateOf().");
      return row;
    }
  } catch (e) {
    log.warn('federation: ' + ((record && record.fedId) || '') + ' holds ' +
             'a fedClientCertificate value that is not JSON, and it is ' +
             'ignored: ' + ((e && e.message) || e));
  }
  log.debug("Leaving clientCertificateOf(). Unusable.");
  return null;
}

// ---------------------------------------------------------------------------
// THE EVIDENCE A CLIENT CERTIFICATE ROW CARRIES ABOUT ITSELF (#2615).
//
// The OpenID Foundation's FAPI client plan `fapi1adv-mtls-cl` failed three
// times (GitHub Actions runs 43672106260, 48262693132, 48635306732) with the
// suite refusing the certificate this service presented: the relationship
// had been issued ONE certificate, its serial and x5t#S256 logged by
// `issue()` and registered at the suite, and two seconds later the token
// request presented a different one and `GET /admin-api/federation` showed
// that different one too — a certificate no logged issuance had made. The
// writer was not found by reading the code, so every write and every
// presentation now says, in one line, which certificate it is: its serial,
// x5t#S256, subject, issuer and notBefore, and the realm, relationship,
// process and caller `issue()` recorded on the row when it made it
// (`issuedIn`). A row that names another realm or relationship was copied;
// a row with no `issuedIn` was written before #2615 or by something that is
// not `issue()`. Never the private key.
// ---------------------------------------------------------------------------
/**
 * One line's worth of evidence about a client certificate row.
 *
 * @param row - the parsed row, or null
 * @returns the description
 */
function clientCertificateEvidence(row) {
  log.debug("Entering clientCertificateEvidence().");
  if (!row) {
    log.debug("Leaving clientCertificateEvidence(). None.");
    return 'none';
  }
  const at = row.issuedIn || {};
  const out = 'serial ' + String(row.serialHex || '?') + ', x5t#S256 ' +
    String(row.x5tS256 || '?') + ', subject "' + String(row.subject || '') +
    '", issuer "' + String(row.issuer || '?') + '", notBefore ' +
    String(row.notBefore || '?') + ', ' +
    (at.realm !== undefined
      ? 'issued in "' + (at.realm || 'default') + '" for ' +
        String(at.relationship || '?') + ' by ' + String(at.caller || '?') +
        ' (pid ' + String(at.pid || '?') + ', thread ' +
        String(at.thread === undefined ? '?' : at.thread) + ') at ' +
        String(at.at || '?')
      : 'with no record of where it was issued (a row written before ' +
        '#2615, or not by issue())');
  log.debug("Leaving clientCertificateEvidence().");
  return out;
}

/**
 * The frames that called the current function, compact, for a log line
 * that has to say who wrote something (#2615).
 *
 * @returns the frames, innermost first, joined with ` < `
 */
function callerFrames() {
  log.debug("Entering callerFrames().");
  const frames = String(new Error('caller').stack || '').split('\n')
    .slice(2, 10).map(function (line) {
      return line.trim().replace(/^at /, '');
    });
  log.debug("Leaving callerFrames().");
  return frames.join(' < ');
}

/**
 * Writes a relationship's client certificate row and audits it; the one
 * writer, for `federation_client_certificate.ts`. It logs what it wrote
 * and what it replaced, and who called (#2615), and tells the directory the
 * write is this one's, so `ldap/ldap_server.js` can name any OTHER write
 * that changes the attribute (`STS-LDAP-0305`).
 *
 * @param id - the relationship id
 * @param row - the row, private key sealed by the caller
 * @param why - the audit sentence
 * @param caller - who asked, for the log line
 * @returns whether the directory took it
 */
function writeClientCertificate(id, row, why, caller) {
  log.debug("Entering writeClientCertificate(). id=" + id);
  const record = get(id);
  if (!record) {
    log.debug("Leaving writeClientCertificate(). No such relationship.");
    return false;
  }
  const previous = clientCertificateOf(record);
  record.fedClientCertificate = JSON.stringify(row);
  if (!persist(record, why, { clientCertificateWrite: true })) {
    log.debug("Leaving writeClientCertificate(). The directory refused it.");
    return false;
  }
  log.info('federation: ' + id + ' in "' + (realms.currentId() || 'default') +
           '" — fedClientCertificate written by ' +
           String(caller || 'an unnamed caller') + ': ' +
           clientCertificateEvidence(row) + '. It replaces: ' +
           clientCertificateEvidence(previous) + '. Called from ' +
           callerFrames() + '.');
  recordChange('federation.client-certificate', record,
               why + ' on the federation relationship ' + id,
               { serial: String(row.serialHex || ''),
                 notAfter: String(row.notAfter || '') });
  log.debug("Leaving writeClientCertificate().");
  return true;
}

/**
 * Says whether an operator enabled a relationship.
 *
 * @param record - the federation relationship
 * @returns whether it is enabled
 */
function isEnabled(record) {
  log.debug("Entering isEnabled().");
  log.debug("Leaving isEnabled().");
  return !!record && boolOf(record.fedEnabled, false);
}

/**
 * Says whether a relationship is enabled and ready.
 *
 * @param record - the federation relationship
 * @returns whether it is usable
 */
/**
 * Says whether this realm has consumer and social providers turned on
 * (`federation.consumerProviders`, #565).
 *
 * @returns whether it does
 */
function consumerProvidersOn() {
  log.debug("Entering consumerProvidersOn().");
  log.debug("Leaving consumerProvidersOn().");
  return boolOf(config.value('federation.consumerProviders'), false);
}

function isUsable(record) {
  log.debug("Entering isUsable().");
  log.debug("Leaving isUsable().");
  return isEnabled(record) && readinessOf(record).ready;
}

// ---------------------------------------------------------------------------
// A PARTNER'S SHARED SIGNALS (#373, #374), read in one place so the receiver,
// the console and the sign-in paths cannot disagree.
//
// `signsIn()` is the one question every sign-in path asks besides the role:
// an `ssf` relationship is usable — enabled and ready — as a TRANSMITTER, and
// must never be offered, consumed at an assertion consumer service, or named
// by an application as where its people sign in.
// ---------------------------------------------------------------------------
/**
 * Says whether a relationship signs people in: every service-provider-side
 * one but an `ssf` relationship.
 *
 * @param record - the federation relationship
 * @returns whether it does
 */
function signsIn(record) {
  log.debug("Entering signsIn().");
  log.debug("Leaving signsIn().");
  return !!record && record.fedProtocol !== 'ssf';
}

/**
 * Says whether this realm receives a relationship's Shared Signals: a
 * service-provider-side relationship with `fedSignalsEnabled` on (always on
 * for an `ssf` one).
 *
 * @param record - the federation relationship
 * @returns whether it does
 */
function signalsEnabled(record) {
  log.debug("Entering signalsEnabled().");
  log.debug("Leaving signalsEnabled().");
  return !!record && record.fedRole === 'service-provider' &&
         (record.fedProtocol === 'ssf' ||
          boolOf(record.fedSignalsEnabled, false));
}

/**
 * Returns the partner's SSF issuer: `fedSignalsIssuer`, else `fedPeer`.
 *
 * @param record - the federation relationship
 * @returns the issuer, or empty
 */
function signalsIssuerOf(record) {
  log.debug("Entering signalsIssuerOf().");
  log.debug("Leaving signalsIssuerOf().");
  return String((record && (String(record.fedSignalsIssuer || '').trim() ||
                            record.fedPeer)) || '').trim();
}

// What marks a sealed value on the entry. A value without it was written
// where keys do not persist (development), or by an ldapmodify.
const SEALED_PREFIX = 'sealed:';
const SIGNALS_SEAL_LABEL = 'federation-signals-credential';

/**
 * Seals a Shared Signals credential for the entry where keys persist; returns
 * it as given where they do not.
 *
 * @param value - the secret
 * @returns `{ ok, value }`, `ok` false when it should be sealed and cannot be
 */
function sealSignalsSecret(value) {
  log.debug("Entering sealSignalsSecret().");
  // Lazily: the keystore is far heavier than this register, and is loaded
  // long before anybody writes a credential.
  const keystore = require('../common/keystore');
  if (!keystore.persists()) {
    log.debug("Leaving sealSignalsSecret(). Keys do not persist.");
    return { ok: true, value: String(value) };
  }
  const closed = keystore.seal(String(value), SIGNALS_SEAL_LABEL);
  log.debug("Leaving sealSignalsSecret(). " + (closed ? 'Sealed.' :
                                                       'Not sealed.'));
  return closed ? { ok: true, value: SEALED_PREFIX + closed }
                : { ok: false, value: '' };
}

/**
 * Opens a Shared Signals credential off the entry.
 *
 * @param stored - the attribute's value
 * @returns the secret, or empty when there is none or it will not open
 */
function openSignalsSecret(stored) {
  log.debug("Entering openSignalsSecret().");
  const text = String(stored || '');
  if (text.indexOf(SEALED_PREFIX) !== 0) {
    log.debug("Leaving openSignalsSecret(). In clear.");
    return text;
  }
  const keystore = require('../common/keystore');
  const opened = keystore.open(text.slice(SEALED_PREFIX.length),
                               SIGNALS_SEAL_LABEL);
  log.debug("Leaving openSignalsSecret(). " + (opened ? 'Opened.' :
                                                       'Will not open.'));
  return opened ? String(opened) : '';
}

// THE RELATIONSHIP'S CLIENT SECRET IS SEALED TOO (2026-10-01, rcbj): this
// service's own credential at the partner's token endpoint, so it must be
// recoverable — sealed, not hashed — with the Shared Signals credentials'
// `sealed:` prefix and a label of its own. Sealed only under a DURABLE
// key-encryption key (keys persist, a key is held, and it is not
// development's ephemeral one): `keystore.persists()` reads the ambient
// realm's mode, so a product-mode realm on a development container would
// otherwise refuse every secret or seal one under a key that dies with the
// process. `applications.js`'s sealsClientSecrets() makes the same choice.
const CLIENT_SECRET_SEAL_LABEL = 'federation-client-secret';
// Apple's signing key (#565), sealed as the client secret is.
const SIGNING_KEY_SEAL_LABEL = 'federation-client-signing-key';

/**
 * Seals a relationship's client secret where the process holds a durable
 * key-encryption key; returns it as given where it does not.
 *
 * @param value - the secret
 * @returns `{ ok, value }`, `ok` false when it should be sealed and cannot be
 */
function sealClientSecret(value, label) {
  log.debug("Entering sealClientSecret().");
  const keystore = require('../common/keystore');
  if (!keystore.persists() || !keystore.sealed() ||
      keystore.hasEphemeralKek()) {
    log.debug("Leaving sealClientSecret(). No durable key.");
    return { ok: true, value: String(value) };
  }
  const closed = keystore.seal(String(value),
                               label || CLIENT_SECRET_SEAL_LABEL);
  log.debug("Leaving sealClientSecret(). " + (closed ? 'Sealed.' :
                                                      'Not sealed.'));
  return closed ? { ok: true, value: SEALED_PREFIX + closed }
                : { ok: false, value: '' };
}

/**
 * Returns a relationship's client signing key (Apple's, #565), opened, as a
 * PEM: a value pasted without its PEM armour is given it.
 *
 * @param record - the relationship
 * @returns the PEM, or empty when there is none or it will not open
 */
function clientSigningKeyOf(record) {
  log.debug("Entering clientSigningKeyOf().");
  const text = String((record && record.fedClientSigningKey) || '');
  let opened = text;
  if (text.indexOf(SEALED_PREFIX) === 0) {
    const keystore = require('../common/keystore');
    opened = String(keystore.open(text.slice(SEALED_PREFIX.length),
                                  SIGNING_KEY_SEAL_LABEL) || '');
    if (!opened) {
      log.warn(errorCodes.tag('STS-FED-0157') + 'federation: the client ' +
               'signing key of relationship "' + String(record.fedId || '') +
               '" is sealed and will not open under this process\'s ' +
               'key-encryption key; set it again.');
    }
  }
  const body = opened.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  log.debug("Leaving clientSigningKeyOf().");
  return body ? '-----BEGIN PRIVATE KEY-----\n' +
    (body.match(/.{1,64}/g) || []).join('\n') +
    '\n-----END PRIVATE KEY-----\n' : '';
}

/**
 * Returns a relationship's client secret, opened.
 *
 * @param record - the relationship
 * @returns the secret, or empty when there is none or it will not open
 */
function clientSecretOf(record) {
  log.debug("Entering clientSecretOf().");
  const text = String((record && record.fedClientSecret) || '');
  if (text.indexOf(SEALED_PREFIX) !== 0) {
    log.debug("Leaving clientSecretOf(). In clear.");
    return text;
  }
  const keystore = require('../common/keystore');
  const opened = keystore.open(text.slice(SEALED_PREFIX.length),
                               CLIENT_SECRET_SEAL_LABEL);
  if (!opened) {
    log.warn(errorCodes.tag('STS-FED-0157') + 'federation: the client ' +
             'secret of relationship "' + String(record.fedId || '') +
             '" is sealed and will not open under this process\'s ' +
             'key-encryption key; set it again.');
  }
  log.debug("Leaving clientSecretOf(). " + (opened ? 'Opened.' :
                                                     'Will not open.'));
  return opened ? String(opened) : '';
}

// A PARTNER'S REFRESH TOKEN (#930), sealed as the client secret is — under a
// durable key-encryption key, with a label of its own — while it is held for
// the session it came with.
const PARTNER_REFRESH_SEAL_LABEL = 'federation-partner-refresh-token';

/**
 * Seals a partner's refresh token where the process holds a durable
 * key-encryption key; returns it as given where it does not.
 *
 * @param value - the refresh token
 * @returns `{ ok, value }`
 */
function sealPartnerToken(value) {
  log.debug("Entering sealPartnerToken().");
  log.debug("Leaving sealPartnerToken().");
  return sealClientSecret(value, PARTNER_REFRESH_SEAL_LABEL);
}

/**
 * Opens a partner's refresh token sealed by `sealPartnerToken()`.
 *
 * @param stored - what was stored
 * @returns the token, or empty when it will not open
 */
function openPartnerToken(stored) {
  log.debug("Entering openPartnerToken().");
  const text = String(stored || '');
  if (text.indexOf(SEALED_PREFIX) !== 0) {
    log.debug("Leaving openPartnerToken(). In clear.");
    return text;
  }
  const keystore = require('../common/keystore');
  const opened = keystore.open(text.slice(SEALED_PREFIX.length),
                               PARTNER_REFRESH_SEAL_LABEL);
  log.debug("Leaving openPartnerToken(). " + (opened ? 'Opened.' :
                                                       'Will not open.'));
  return opened ? String(opened) : '';
}

/**
 * Says whether an OpenID Connect relationship keeps the partner's refresh
 * token to keep its sessions' identity current (`fedRefreshTokens`, #930).
 *
 * @param record - the relationship
 * @returns whether it does
 */
function refreshesTokens(record) {
  log.debug("Entering refreshesTokens().");
  log.debug("Leaving refreshesTokens().");
  return !!record && record.fedProtocol === 'oidc' &&
         boolOf(record.fedRefreshTokens, false);
}

/**
 * Says whether an OpenID Connect relationship asks the partner's UserInfo
 * endpoint, at sign-in and at a refresh (`fedUserinfo`, #931's third run).
 * On by default. Off, the person's claims are the ID Token's alone: OpenID
 * Connect Core 1.0 section 5.3 makes UserInfo something a relying party MAY
 * ask, and a FAPI 1.0 Advanced partner may publish a UserInfo alias it does
 * not serve to a certificate-bound client (federation/CLAUDE.md, *WHAT THE
 * THIRD RUN FOUND*). A value that is neither true nor false reads as on.
 *
 * @param record - the relationship
 * @returns whether it does
 */
function asksUserinfo(record) {
  log.debug("Entering asksUserinfo().");
  log.debug("Leaving asksUserinfo().");
  return !!record && boolOf(record.fedUserinfo, true);
}

/**
 * Returns how many seconds after a refresh the next one is due: the
 * relationship's fedRefreshEverySeconds, else the access token's expires_in,
 * else an hour.
 *
 * @param record - the relationship
 * @param expiresIn - the access token's expires_in, if the partner sent one
 * @returns the seconds
 */
function refreshAfterSeconds(record, expiresIn) {
  log.debug("Entering refreshAfterSeconds().");
  const every = parseInt(String((record && record.fedRefreshEverySeconds) ||
                                ''), 10);
  if (every > 0) {
    log.debug("Leaving refreshAfterSeconds(). Configured.");
    return every;
  }
  const expiry = Number(expiresIn);
  log.debug("Leaving refreshAfterSeconds().");
  return expiry > 0 ? expiry : 3600;
}

/**
 * Returns how this realm authenticates to the partner's stream management:
 * a bearer token, or client credentials, the token endpoint, client and
 * secret falling back to the sign-in relationship's own.
 *
 * @param record - the federation relationship
 * @returns `{ method, bearer }` or `{ method, tokenEndpoint, clientId,
 *   clientSecret, scope }`
 */
function signalsCredentialOf(record) {
  log.debug("Entering signalsCredentialOf().");
  const r = record || {};
  const bearer = openSignalsSecret(r.fedSignalsBearer);
  if (bearer) {
    log.debug("Leaving signalsCredentialOf(). A bearer.");
    return { method: 'bearer', bearer: bearer };
  }
  const own = String(r.fedSignalsClientId || '').trim();
  log.debug("Leaving signalsCredentialOf(). Client credentials.");
  return {
    method: 'client_credentials',
    tokenEndpoint: String(r.fedSignalsTokenUrl || '').trim() ||
                   String(r.fedTokenUrl || '').trim(),
    clientId: own || String(r.fedClientId || '').trim(),
    // The secret goes with the client it belongs to: the signals client's
    // own, or — only when no signals client is named — the sign-in one.
    clientSecret: own ? openSignalsSecret(r.fedSignalsClientSecret)
      : (openSignalsSecret(r.fedSignalsClientSecret) ||
         clientSecretOf(r)),
    // BOTH OF THE CAEP INTEROPERABILITY PROFILE'S SCOPES (#932; section
    // 2.7.3): `ssf.read` for reading the stream and its status and for
    // polling, `ssf.manage` for creating, changing and verifying it — every
    // act this realm takes at the partner. It was `ssf.manage` alone, which
    // the profile says includes read; but a transmitter that checks each
    // scope by name (the conformance suite's does) then refused the first
    // read and the first poll, and asking for what is used is the
    // straightforward reading of RFC 6749 section 3.3.
    scope: String(r.fedSignalsScope || '').trim() || 'ssf.read ssf.manage'
  };
}

/**
 * Says what a relationship still needs before this realm can manage a stream
 * at the partner: an issuer, and a bearer or a token endpoint and client.
 *
 * @param record - the federation relationship
 * @returns `{ ready, missing }`
 */
function signalsReadinessOf(record) {
  log.debug("Entering signalsReadinessOf().");
  const missing = [];
  if (!signalsIssuerOf(record)) {
    missing.push('fedSignalsIssuer (or fedPeer)');
  }
  const c = signalsCredentialOf(record);
  if (c.method !== 'bearer' && (!c.tokenEndpoint || !c.clientId)) {
    missing.push('fedSignalsBearer, or fedSignalsTokenUrl and ' +
                 'fedSignalsClientId (or the sign-in relationship\'s ' +
                 'fedTokenUrl and fedClientId)');
  }
  log.debug("Leaving signalsReadinessOf(). " + missing.length);
  return { ready: missing.length === 0, missing: missing };
}

// Every relationship in one role, usable or not. The callers want different
// halves of that — the sign-in screen wants the usable ones and the console
// wants all of them — so the filter is the caller's rather than being baked in
// here, and there is one list function rather than two that could drift.
/**
 * Returns every relationship in one role, usable or not.
 *
 * @param role - the role
 * @returns the records
 */
function inRole(role) {
  log.debug("Entering inRole().");
  const wanted = String(role || '');
  log.debug("Leaving inRole().");
  return list().filter(function (record) { return record.fedRole === wanted; });
}

// HOW A RELATIONSHIP IS DESCRIBED ON A PAGE SOMEBODY CHOOSES FROM, in one
// place. Three pages draw a partner now — the buttons at the foot of the
// sign-in screen, the same buttons narrowed to one application's own partners,
// and the chooser at /authn/select-idp — and the fields they show are the same
// three because they are the three a person picking between two partners needs:
// what it is called, which protocol it speaks (a SAML 2.0 partner and an
// OpenID Connect one are the ordinary pair, and they look identical without
// it), and who is at the far end.
//
// It is HERE and not in authn.js because the register owns what a relationship
// IS. A second description assembled in the sign-in path would be the copy that
// stopped matching the day fedName gained a fallback.
/**
 * Describes a relationship for a page somebody chooses a partner from.
 *
 * @param record - the federation relationship
 * @returns `{ id, label, protocol, protocolLabel, peer }`
 */
function optionOf(record) {
  log.debug("Entering optionOf().");
  log.debug("Leaving optionOf().");
  return {
    id: record.fedId,
    label: record.fedName || record.fedId,
    protocol: record.fedProtocol,
    protocolLabel: (protocolRow(record.fedProtocol) ||
                    {}).label || record.fedProtocol,
    peer: record.fedPeer,
    // The category and the provider (#565), so a sign-in page can group the
    // consumer providers apart from the enterprise partners.
    category: consumerProviders.categoryOf(record),
    provider: String(record.fedProvider || ''),
    providerLabel: (consumerProviders.profileFor(record.fedProvider) ||
                    {}).label || ''
  };
}

// What the sign-in screen offers: the service-provider-side relationships that
// would actually work if somebody clicked them. A button that led to a refusal
// would be worse than no button, which is why this is `isUsable` and not
// `isEnabled`.
/**
 * Returns the partners the sign-in screen offers: every usable
 * service-provider-side relationship.
 *
 * @returns the options
 */
function signInOptions() {
  log.debug('Entering signInOptions().');
  const rows = inRole('service-provider').filter(signsIn).filter(isUsable)
    .map(optionOf);
  log.debug('Leaving signInOptions(). ' + rows.length +
            ' partner(s) to offer.');
  return rows;
}

// ---------------------------------------------------------------------------
// A SERVICE-PROVIDER-SIDE RELATIONSHIP THAT WOULD ACTUALLY WORK, and the four
// checks that decide it.
//
// TWO CALLERS AND ONE IMPLEMENTATION, which is the whole reason this is here
// rather than in either of them. `usableServiceProviders()` below asks it of
// every id on an APPLICATION entry (`appFederationRelationship`, which holds a
// list) and authenticationFor() asks it of the id on a RELATIONSHIP
// (`fedAuthnRelationship`). Both are a string somebody typed into a directory
// attribute, both name a relationship that can be disabled or deleted
// afterwards by somebody who never looked at the entry pointing at it, and
// both must refuse LOUDLY rather than fall back to a password box — a
// federated application authenticating people locally looks exactly like a
// federated application working.
//
// EVERY CHECK IS MADE HERE RATHER THAN AT THE WRITE, for that reason: a check
// made when the pointer was written would be a check about the past.
//
// `subject` is how the caller says what is doing the naming, because the
// operator reading the message needs to know WHICH entry to go and fix and
// the two callers are looking at different pages. It is interpolated into
// every message and nothing else is.
// ---------------------------------------------------------------------------
/**
 * Checks that a relationship id names a service-provider-side relationship that
 * exists, is enabled and is ready.
 *
 * @param id - the relationship id somebody configured
 * @param subject - what named it, for the message
 * @returns `{ id, relationship, problem }`: the record when usable, a sentence
 *   in `problem` otherwise, both empty for an empty id
 */
function usableServiceProvider(id, subject) {
  log.debug('Entering usableServiceProvider(). id=' + (id || '(none)'));
  const named = String(id || '').trim();
  const who = String(subject || 'Something here');
  if (!named) {
    log.debug('Leaving usableServiceProvider(). Nothing is named.');
    return { id: '', relationship: null, problem: '' };
  }
  const record = get(named);
  if (!record) {
    log.debug('Leaving usableServiceProvider(). No such relationship.');
    return { id: named, relationship: null,
             problem: who + ' is configured to authenticate through the ' +
                      'federation relationship "' + named + '", and there is ' +
                      'no such relationship in this trust realm.' };
  }
  if (record.fedRole !== 'service-provider') {
    log.debug('Leaving usableServiceProvider(). It goes the other way.');
    return { id: named, relationship: null,
             problem: who + ' names the federation relationship "' + named +
                      '", which is identity-provider-side: this service ' +
                      'ASSERTS to that partner rather than consuming from ' +
                      'it, so there is nothing to sign in to there.' };
  }
  if (!signsIn(record)) {
    log.debug('Leaving usableServiceProvider(). It signs nobody in.');
    return { id: named, relationship: null,
             problem: who + ' names the federation relationship "' + named +
                      '", which is an ssf relationship: that partner only ' +
                      'sends Shared Signals, and signs nobody in.' };
  }
  if (!isEnabled(record)) {
    log.debug('Leaving usableServiceProvider(). It is disabled.');
    return { id: named, relationship: null,
             problem: who + ' authenticates through the federation ' +
                      'relationship "' + named + '", which is DISABLED. ' +
                      'Every relationship is created disabled deliberately; ' +
                      'enable it on /admin/federation.' };
  }
  const readiness = readinessOf(record);
  if (!readiness.ready) {
    log.debug('Leaving usableServiceProvider(). Not fully configured.');
    return { id: named, relationship: null,
             problem: who + ' authenticates through the federation ' +
                      'relationship "' + named + '", which is enabled and ' +
                      'not fully configured: ' + readiness.missing.join(', ') +
                      ' still to set.' };
  }
  log.debug('Leaving usableServiceProvider(). ' + named + ' is usable.');
  return { id: named, relationship: record, problem: '' };
}

// ---------------------------------------------------------------------------
// THE SAME QUESTION ASKED OF A LIST, and it is a function rather than a loop
// at the call site for one reason: WHAT IT DOES WITH THE UNUSABLE ONES.
//
// An application entry may name several service-provider-side relationships
// (`appFederationRelationship` is multi-valued since 2026-08-26), and the
// tempting shape is `ids.map(usableServiceProvider).filter(usable)`. That
// shape loses the thing an operator needs: a list of three whose middle value
// names a DISABLED relationship then draws two buttons and says nothing, which
// is indistinguishable from a list of two. So every value is resolved and the
// unusable ones are KEPT, each with the sentence usableServiceProvider() wrote
// about it, and the caller decides where to print them.
//
// DUPLICATES ARE COLLAPSED and the order of first appearance is kept. Nothing
// stops `ldapmodify` writing one id twice — the directory's own multi-valued
// semantics deduplicate at the attribute level, but a caller may hand us a
// list from anywhere — and two identical buttons is a page that looks broken.
//
// EMPTY IN, EMPTY OUT, with no problem reported. A relationship id list with
// nothing in it is the state every application in this registry is in, and
// calling that a misconfiguration would put an error banner on every sign-in
// screen in the service.
// ---------------------------------------------------------------------------
/**
 * Checks a list of relationship ids as `usableServiceProvider()` does, keeping
 * the unusable ones with their problems and collapsing duplicates.
 *
 * @param ids - the relationship ids
 * @param subject - what named them, for the messages
 * @returns `{ all, usable, problems }`
 */
function usableServiceProviders(ids, subject) {
  log.debug('Entering usableServiceProviders(). ' +
            (Array.isArray(ids) ? ids.length : (ids ? 1 : 0)) + ' named.');
  const wanted = (Array.isArray(ids) ? ids : [ids])
    .map(function (one) { return String(one == null ? '' : one).trim(); })
    .filter(Boolean);
  const seen = {};
  const rows = [];
  wanted.forEach(function (id) {
    if (seen[id]) {
      log.info('federation: "' + String(subject || 'something here') + '" ' +
               'names the federation relationship ' +
               '"' + id + '" more than once. It ' +
               'is offered once — two identical buttons is a page that looks ' +
               'broken — and the duplicate is a configuration to tidy rather ' +
               'than a rule this service applies.');
      return;
    }
    seen[id] = true;
    const one = usableServiceProvider(id, subject);
    rows.push({ id: one.id, relationship: one.relationship,
                problem: one.problem,
                option: one.relationship ? optionOf(one.relationship) : null });
  });
  const usable = rows.filter(function (one) { return !!one.relationship; });
  log.debug('Leaving usableServiceProviders(). ' + usable.length + ' of ' +
            rows.length + ' usable.');
  return { all: rows, usable: usable,
           problems: rows.filter(function (one) { return !!one.problem; })
                         .map(function (one) { return one.problem; }) };
}

// ---------------------------------------------------------------------------
// THE IDENTITY-PROVIDER-SIDE RELATIONSHIP NAMING AN APPLICATION, or null.
//
// A LINEAR WALK AND NOT AN INDEX, deliberately, and the reason is the one
// releaseIndexNow() gives for rebuilding rather than maintaining: there are
// four doors onto these entries — this module, the console, the management
// API and an ldapmodify — and an index this module kept up to date would be
// wrong exactly when somebody had just edited the entry by hand. This runs
// once per sign-in over a register an operator configured by hand, which is
// tens of rows and not thousands; the release filter is the one that runs per
// TOKEN, and that one is indexed.
//
// FIRST MATCH WINS, and two relationships naming one application is a
// misconfiguration this cannot resolve — so it is LOGGED at warn rather than
// picked over silently. `fedApplication` is one direction of a pointer and
// nothing enforces uniqueness on it: the identity-provider half deliberately
// stores nothing but that string.
//
// A DISABLED RELATIONSHIP IS SKIPPED, which is a change in what a disabled
// identity-provider-side relationship MEANS and is worth saying out loud.
// Until this attribute existed it meant nothing at all — every protocol
// endpoint here answers a partner whether or not a relationship names it, so
// the flag governed only the release list. It now also governs the mechanism,
// and skipping is the safe direction: falling through to the password screen
// is what the service did before anybody configured this.
// ---------------------------------------------------------------------------
/**
 * Returns the enabled identity-provider-side relationship naming an
 * application; the first when there are several, with a warning.
 *
 * @param applicationId - the application identifier
 * @returns the record, or null
 */
function identityProviderFor(applicationId) {
  log.debug('Entering identityProviderFor(). application=' +
            (applicationId || '(none)'));
  const wanted = String(applicationId || '').trim();
  if (!wanted) {
    log.debug('Leaving identityProviderFor(). No application was named.');
    return null;
  }
  const rows = inRole('identity-provider').filter(function (record) {
    return String(record.fedApplication || '').trim() === wanted &&
           isEnabled(record);
  });
  if (!rows.length) {
    log.debug('Leaving identityProviderFor(). Nothing names it.');
    return null;
  }
  if (rows.length > 1) {
    log.warn('federation: ' + rows.length + ' enabled identity-provider-side ' +
             'relationships name the application "' + wanted + '" (' +
             rows.map(function (r) { return r.fedId; }).join(', ') + '). ' +
             'Nothing enforces one, so the FIRST is used and the rest are ' +
             'ignored — which is a configuration to fix rather than a rule ' +
             'this service applies.');
  }
  log.debug('Leaving identityProviderFor(). ' + rows[0].fedId + '.');
  return rows[0];
}

// ---------------------------------------------------------------------------
// WHAT AN IDENTITY-PROVIDER-SIDE RELATIONSHIP SAYS TO DO, resolved.
//
// Returns null when it says nothing, which is the ordinary case and the one
// every relationship created before `fedAuthnMechanism` existed is in. A
// caller that gets null must behave exactly as it did before this function —
// see mechanismFor() in authn.js, which is the only caller.
//
// A PROBLEM IS RETURNED RATHER THAN THROWN AND RATHER THAN SWALLOWED. This
// runs on the way to a sign-in screen, so it must not be able to cost the
// screen; and a relationship configured to broker to a partner that is
// disabled must say so on that screen rather than quietly asking for a
// password, which is the same argument authn.js's federationFor() makes at
// length.
// ---------------------------------------------------------------------------
/**
 * Resolves what an identity-provider-side relationship says to do to
 * authenticate a person, including the onward relationship for the broker case.
 *
 * @param record - the federation relationship
 * @returns null when it says nothing, or `{ via, mechanism, label,
 *   relationship, problem }` (with `onward` for the broker case)
 */
function authenticationFor(record) {
  log.debug('Entering authenticationFor(). id=' +
            ((record && record.fedId) || '(none)'));
  if (!record) {
    log.debug('Leaving authenticationFor(). There is no relationship.');
    return null;
  }
  const mechanism = String(record.fedAuthnMechanism || '').trim();
  if (!mechanism) {
    log.debug('Leaving authenticationFor(). It declares no mechanism.');
    return null;
  }
  const row = mechanismRow(mechanism);
  if (!row) {
    log.debug('Leaving authenticationFor(). The mechanism is not one of ours.');
    return { via: record.fedId, mechanism: '', label: '', relationship: null,
             problem: 'The federation relationship "' + record.fedId +
                      '" configures the authentication mechanism "' +
                      mechanism + '", which is not one this service has: ' +
                      'they are ' + MECHANISM_IDS.join(', ') + '.' };
  }
  if (mechanism !== 'federation') {
    log.debug('Leaving authenticationFor(). ' + mechanism + '.');
    return { via: record.fedId, mechanism: mechanism, label: row.label,
             relationship: null, problem: '' };
  }
  const onward = usableServiceProvider(
    record.fedAuthnRelationship,
    'The federation relationship "' + record.fedId + '"');
  if (!onward.id) {
    log.debug('Leaving authenticationFor(). No onward relationship is named.');
    return { via: record.fedId, mechanism: mechanism, label: row.label,
             relationship: null,
             problem: 'The federation relationship "' + record.fedId +
                      '" authenticates through another federation ' +
                      'relationship and names none. Set ' +
                      'fedAuthnRelationship on it.' };
  }
  log.debug('Leaving authenticationFor(). federation via ' + onward.id + '.');
  return { via: record.fedId, mechanism: mechanism, label: row.label,
           onward: onward.id, relationship: onward.relationship,
           problem: onward.problem };
}

// ---------------------------------------------------------------------------
// THE RELEASE FILTER — the identity-provider half, and the only thing in this
// module anything outside `federation/` calls on the ISSUING path.
//
// `admin_stats.js` asks it, at `jwtClaims()` and `samlAttributes()`, with the
// context those two already build. It answers `null` for "no policy, change
// nothing" and a Set for "these names and no others".
//
// It looks the partner up by `client_id` FIRST and by `audience` second, and
// the order matters: an ID Token carries both, and the client_id is the exact
// identifier an application entry is filed under while the audience may be a
// space-joined list. A SAML context has only the audience, which is the
// entityID, and that is the application identifier for a service provider.
//
// IT MUST NOT THROW AND MUST NOT BE SLOW. It runs on every token and every
// assertion this service issues, so the early return for an empty register is
// the ordinary path and is deliberately the first line.
// ---------------------------------------------------------------------------
//
// **PER TRUST REALM SINCE 2026-09-12.** It was two `let`s for the process, and
// the register it indexes is not: `inRole()` reads the AMBIENT realm's
// `ou=federations`, so the index was built out of whichever realm issued the
// first token in a five-second window and then applied to every token in every
// realm for the rest of it — a partner's release list in `acme` filtering the
// claims of an unrelated application in the default realm, or a default-realm
// partner's list not being applied at all because acme had built the index.
// `realms.keyed()` is one index per realm, built out of that realm's register.
//
// Invalidation clears EVERY realm's, which is broader than it needs to be and
// is the right trade: the four writers below are inside a request whose realm
// they could name, and `recordUse()` is too, but an index that is rebuilt a
// little early costs one walk of a small register while one that is not
// invalidated is a release policy that lags an edit.
const releaseIndexes = realms.keyed(function () {
  return { index: null, at: 0 };
});

function forgetReleaseIndexes() {
  log.debug("Entering forgetReleaseIndexes().");
  releaseIndexes.existing().forEach(function (held) {
    held.index = null;
  });
  log.debug("Leaving forgetReleaseIndexes().");
}

// The index is rebuilt rather than kept up to date, on a short timer, and both
// halves of that are deliberate. Rebuilt, because there are four doors onto
// these entries — the console, the management API, an ldapmodify and an
// ldapadd — and only two of them come through this module, so an index this
// module maintained would be wrong exactly when somebody had just edited the
// entry by hand. On a timer, because the alternative is walking the register on
// every token issued. Five seconds is short enough that nobody testing a
// release list notices and long enough that a load test does not walk a
// directory per token.
//
// `federation.releaseIndexTtlMs` since 2026-09-12; it was the constant 5000.
// Read per call, so 0 — rebuild on every token — is a value somebody can set
// while watching a release list take effect.
function releaseIndexTtlMs() {
  log.debug("Entering releaseIndexTtlMs().");
  log.debug("Leaving releaseIndexTtlMs().");
  return Number(config.value('federation.releaseIndexTtlMs'));
}

// The lifetime sentence below, as a template (#543): `lifetime()` fills it
// and `cache_registry.js`'s `prose()` reads it from the descriptor, so an
// answer to `GET /admin-api/caches` can be refilled in a reader's language.
const RELEASE_INDEX_SENTENCES = Object.freeze({
  lifetime: 'federation.releaseIndexTtlMs ({{ms}} ms) after it was built, ' +
    'or at once when a federation relationship is written through this ' +
    'service.'
});

// Described to `/admin/caches` (#74, rule 3ap): one row per realm holding an
// index, which is the whole cache for that realm.
const releaseIndexCount = cacheRegistry.register({
  name: 'federation.release-index',
  title: 'Federation attribute-release index',
  description: 'Which partner\'s release list applies to which ' +
    'application, built from ou=federations so a token issue does not walk ' +
    'the register. One index per realm.',
  owner: 'federation/federation.js',
  scope: 'realm',
  settings: ['federation.releaseIndexTtlMs'],
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one index per realm, holding one entry per ' +
    'application with a release list.',
  sentences: RELEASE_INDEX_SENTENCES,
  lifetime: function () {
    // Lazily, as every reader of the cache page's prose does.
    const serverProse = require('../common/server_prose');
    return serverProse.fill(RELEASE_INDEX_SENTENCES.lifetime,
                            { ms: releaseIndexTtlMs() });
  },
  // A realm's index past its lifetime, which `releaseIndexNow()` would
  // rebuild: dropped, and rebuilt at the next use (#49 P5).
  eject: function (now) {
    let dropped = 0;
    const ttl = releaseIndexTtlMs();
    releaseIndexes.existing().forEach(function (held) {
      if (held && held.index && now - held.at >= ttl) {
        held.index = null;
        dropped += 1;
      }
    });
    return dropped;
  },
  entries: function () {
    const out = [];
    releaseIndexes.existing().forEach(function (held, id) {
      if (!held.index) {
        return;
      }
      out.push({ realm: id,
                 key: held.index.size + ' application(s) with a release list',
                 validUntil: held.at + releaseIndexTtlMs() });
    });
    return out;
  }
});

function releaseIndexNow() {
  log.debug('Entering releaseIndexNow().');
  const now = Date.now();
  const held = releaseIndexes();
  if (held.index && now - held.at < releaseIndexTtlMs()) {
    releaseIndexCount.hit();
    log.debug('Leaving releaseIndexNow().');
    return held.index;
  }
  releaseIndexCount.miss();
  const index = new Map();
  inRole('identity-provider').forEach(function (record) {
    if (!isEnabled(record)) return;
    const application = String(record.fedApplication || '').trim();
    const names = (record.fedRelease || []).map(function (
        one) { return String(one).trim(); })
      .filter(function (one) { return one !== ''; });
    // NO VALUES MEANS NO POLICY. See the header: a partner registered with no
    // release list must receive exactly what it received the day before.
    if (!application || !names.length) return;
    index.set(application, { id: record.fedId, names: new Set(names) });
  });
  held.index = index;
  held.at = now;
  log.debug('Leaving releaseIndexNow().');
  return index;
}

/**
 * Returns the release policy for the partner a token or assertion is issued to,
 * looked up by `client_id` first and `audience` second.
 *
 * @param context - the issuing context, with `client_id` and `audience`
 * @returns null for no policy, or `{ id, names }` with the attribute names that
 *   may be released
 */
function releaseFilterFor(context) {
  log.debug('Entering releaseFilterFor().');
  const index = releaseIndexNow();
  if (!index.size) {
    log.debug('Leaving releaseFilterFor().');
    return null;
  }
  const info = context || {};
  const clientId = String(info.client_id || '').trim();
  if (clientId && index.has(clientId)) {
    log.debug('Leaving releaseFilterFor().');
    return index.get(clientId);
  }
  const audience = String(info.audience || '').trim();
  if (!audience) {
    log.debug('Leaving releaseFilterFor().');
    return null;
  }
  if (index.has(audience)) {
    log.debug('Leaving releaseFilterFor().');
    return index.get(audience);
  }
  // A JWT `aud` may be a list, joined with spaces by the context builder. Each
  // member is tried, and the FIRST match wins rather than the union of them —
  // a token for two audiences with two release policies is a state nothing here
  // can resolve correctly, so it resolves it predictably and says so in the log
  // rather than quietly intersecting two lists.
  const parts = audience.split(/\s+/)
                        .filter(function (one) { return one !== ''; });
  if (parts.length < 2) {
    log.debug('Leaving releaseFilterFor().');
    return null;
  }
  for (let i = 0; i < parts.length; i++) {
    if (index.has(parts[i])) {
      log.debug('releaseFilterFor(): the audience names ' + parts.length + ' ' +
          'parties and ' +
                parts[i] + ' has a release policy; it is the one applied.');
      log.debug('Leaving releaseFilterFor().');
      return index.get(parts[i]);
    }
  }
  log.debug('Leaving releaseFilterFor().');
  return null;
}

// ---------------------------------------------------------------------------
// A RELEASE LIST THAT MOVED IS A CLAIM CHANGE FOR EVERY TOKEN ALREADY ISSUED
// TO ITS APPLICATION (#238).
//
// What releaseIndexNow() above takes from one relationship: the application
// and the names released to it, or null — no policy — for a relationship
// that is not an enabled identity-provider-side one naming an application
// with a list. A list edited, an application renamed, a relationship enabled,
// disabled or deleted each move it, and each moves claims in tokens and
// assertions that application already holds: a name withheld now is gone
// (`null`), a name released now appears.
//
// So each holder of a live artifact for the application (by `client_id` or
// by audience, as releaseFilterFor() matches) is sent the names whose
// released-or-not answer moved — out of everything the set would carry for
// them unfiltered (`admin_stats.claimNamesFor()`) and both lists — with the
// value the artifact would carry now. Through `admin_stats.js`'s
// announceClaimsReshaped(), LAZILY required: this module is required by it
// (rule 3o), so a plain require would close the cycle. Never throws.
// ---------------------------------------------------------------------------
function releasePolicyOf(record) {
  log.debug("Entering releasePolicyOf().");
  if (!record || record.fedRole !== 'identity-provider' ||
      !isEnabled(record)) {
    log.debug("Leaving releasePolicyOf(). No policy.");
    return null;
  }
  const application = String(record.fedApplication || '').trim();
  const names = (record.fedRelease || []).map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one !== '';
  });
  log.debug("Leaving releasePolicyOf().");
  return application && names.length
    ? { application: application, names: names } : null;
}

function announceReleaseChange(id, before, after) {
  log.debug("Entering announceReleaseChange(). id=" + id);
  const applications = [];
  [before, after].forEach(function (one) {
    if (one && applications.indexOf(one.application) < 0) {
      applications.push(one.application);
    }
  });
  applications.forEach(function (application) {
    const was = before && before.application === application
      ? new Set(before.names) : null;
    const now = after && after.application === application
      ? new Set(after.names) : null;
    const released = function (list, name) {
      return !list || list.has(name);
    };
    const same = (!was && !now) || (!!was && !!now && was.size === now.size &&
      Array.from(was).every(function (name) {
        return now.has(name);
      }));
    if (same) {
      return;
    }
    try {
      const stats = require('../common/admin_stats');
      stats.announceClaimsReshaped({ sets: stats.ISSUED_CLAIM_SETS,
        protocol: 'Federation',
        why: 'The release list of federation relationship "' + id +
             '" for "' + application + '" changed',
        match: function (token) {
          return token.client_id === application ||
                 String(token.audience || '').split(/\s+/)
                   .indexOf(application) >= 0;
        },
        names: function (bearer) {
          const candidates = new Set(stats.claimNamesFor(bearer.claimSet,
                                                         bearer.username));
          (was || new Set()).forEach(function (name) {
            candidates.add(name);
          });
          (now || new Set()).forEach(function (name) {
            candidates.add(name);
          });
          return Array.from(candidates).filter(function (name) {
            return released(was, name) !== released(now, name);
          });
        } });
    } catch (e) {
      log.warn('federation: the release list of ' + id + ' changed and no ' +
               'token-claims-change could be started for it: ' +
               ((e && e.message) || e));
    }
  });
  log.debug("Leaving announceReleaseChange().");
}

// ---------------------------------------------------------------------------
// WRITING.
// ---------------------------------------------------------------------------
// `options.clientCertificateWrite` says the write is
// writeClientCertificate()'s, the one writer of fedClientCertificate
// (#2615): the directory names any other write that changes it.
function persist(record, why, options) {
  log.debug('Entering persist(). id=' + record.fedId);
  const ok = directory.writeFederation(record.fedId, attributesFor(record),
                                       options || {});
  log.debug('Leaving persist(). ' + (ok ? 'Written.' : 'Refused by the ' +
                                                       'directory.'));
  return ok;
}

// The audit row for a change to a relationship. ONE function, because there are
// three doors (the console, the management API, this module's own counters) and
// three copies of this would be three rows that came to disagree about what a
// federation change is.
//
// NO VALUES ARE NAMED, only field names — the same rule every LDAP row here
// follows, and it matters more on these entries than on any other:
// `fedClientSecret` is a real credential at a real foreign service.
function recordChange(action, record, summary, detail) {
  log.debug('Entering recordChange().');
  audit.audit({
    action: action,
    actor: '',
    protocol: familyOf(record.fedProtocol),
    channel: 'internal',
    target: record.fedId,
    summary: summary,
    detail: Object.assign({
      id: record.fedId,
      role: record.fedRole,
      protocol: record.fedProtocol,
      peer: record.fedPeer || ''
    }, detail || {})
  });
  log.debug('Leaving recordChange().');
}

// A REFUSED CHANGE TO THE REGISTER, as an audit row carrying its error code.
//
// The result of create(), update() and remove() is what the console and the
// management API send back as it is — `/admin-api` serialises it whole — so a
// code on that object would reach the caller, which no code may. The row names
// the relationship and the reason, and never a value: fedClientSecret is among
// the fields an update names.
function actionRefused(code, id, why) {
  log.debug("Entering actionRefused().");
  audit.failure(code, {
    protocol: 'Federation', channel: 'internal',
    target: String(id || ''),
    summary: 'a change to the federation relationship ' +
             String(id || '(unnamed)') +
             ' was refused: ' + why,
    // error-code: none — the helper's own row; every caller passes its code
    outcome: 'refused'
  });
  log.debug("Leaving actionRefused().");
}

// ---------------------------------------------------------------------------
// CREATE.
//
// Everything a relationship needs to EXIST is checked here; everything it needs
// to WORK is checked by readinessOf() and reported rather than refused. The
// split is deliberate and it is the same one `/admin/token-lifetimes` makes
// about a legal-but-surprising combination: a half-configured partner is a
// state somebody is passing through, and refusing to save it would mean
// configuring the whole thing in one form submission with no way to come back
// to it.
//
// WHAT IS REFUSED: a bad id, a duplicate id, an unknown role, an unknown
// protocol, and a full container. Nothing else.
//
// IT IS CREATED DISABLED whatever the caller asked for, and that is the one
// place this function overrides its input. See the header: the failure this
// register exists to prevent is a partner that half-exists and silently
// accepts. Enabling is a second, deliberate act.
// ---------------------------------------------------------------------------
/**
 * Creates a relationship, always disabled; refuses a bad or duplicate id, an
 * unknown role or protocol, and a full container.
 *
 * @param spec - the relationship's attributes (`fedId`, `fedRole`,
 *   `fedProtocol` and any others)
 * @returns `{ ok: true, relationship, readiness }`, or `{ ok: false, errors }`
 */
function create(spec) {
  log.debug('Entering create(). id=' + (spec && spec.fedId));
  const info = spec || {};
  const errors = [];
  const id = String(info.fedId || info.id || '').trim();
  const problem = idProblem(id);
  if (problem) errors.push(problem);
  // A consumer provider is always consumed from (#565), so naming one is
  // enough to say the role.
  const role = String(info.fedRole || info.role ||
                      ((info.fedProvider || info.provider)
                        ? 'service-provider' : '')).trim();
  if (ROLE_IDS.indexOf(role) === -1) {
    errors.push('Unknown role "' + role + '". The two are: ' +
                ROLE_IDS.join(', ') + '.');
  }
  // A CONSUMER PROVIDER (#565) names its own protocol: `provider` alone is
  // enough, and a protocol given beside it must be the profile's.
  const providerId = String(info.fedProvider || info.provider || '').trim();
  const profile = providerId ? consumerProviders.profileFor(providerId)
                             : null;
  const protocol = String(info.fedProtocol || info.protocol ||
                          (profile ? profile.protocol : '')).trim();
  if (providerId && !profile) {
    errors.push('Unknown provider "' + providerId + '". The ' +
                consumerProviders.ids().length + ' are: ' +
                consumerProviders.ids().join(', ') + '.');
  }
  if (profile && (role !== 'service-provider' ||
                  protocol !== profile.protocol)) {
    errors.push('A ' + profile.label + ' relationship is a ' +
                profile.protocol + ' relationship with this service as the ' +
                'service provider: this service consumes from it.');
  }
  if (PROTOCOL_IDS.indexOf(protocol) === -1) {
    errors.push('Unknown protocol "' + protocol + '". The ' +
                PROTOCOL_IDS.length + ' are: ' +
                PROTOCOL_IDS.join(', ') + '.');
  }
  // A TRANSMITTER THAT SIGNS NOBODY IN (#374) is consumed from, never
  // asserted to: there is no identity-provider half of a Shared Signals
  // receiver here.
  if (protocol === 'ssf' && role === 'identity-provider') {
    errors.push('An ssf relationship is one this service RECEIVES signals ' +
                'from, so its role is service-provider.');
  }
  if (errors.length) {
    log.debug('Leaving create(). Refused: ' + errors.join(' '));
    if (providerId && (!profile || role !== 'service-provider' ||
                       protocol !== profile.protocol)) {
      actionRefused('STS-FED-0170', id, 'the provider, or the role or ' +
                                        'protocol beside it, is not valid');
    } else {
      actionRefused('STS-FED-0061', id, 'the id, role or protocol is not ' +
                                        'valid');
    }
    log.debug("Leaving create().");
    return { ok: false, errors: errors };
  }
  // THE REALM SWITCH (#565): a realm that has not turned consumer providers
  // on cannot be given one, by any door.
  if (profile && !consumerProvidersOn()) {
    log.debug('Leaving create(). Consumer providers are off here.');
    actionRefused('STS-FED-0171', id, 'federation.consumerProviders is off ' +
                                      'in this realm');
    log.debug("Leaving create().");
    return { ok: false,
             errors: ['Consumer and social providers are off in this realm. ' +
                      'Turn on federation.consumerProviders first; ' +
                      'enterprise relationships are not affected by it.'] };
  }
  if (!haveDirectory()) {
    log.debug('Leaving create(). There is no directory to write into.');
    actionRefused('STS-FED-0062', id, 'there is no embedded directory to ' +
                                      'hold it');
    log.debug("Leaving create().");
    return { ok: false,
             errors: ['There is no embedded directory loaded, so there is no ' +
                      'ou=federations to hold a relationship.'] };
  }
  if (get(id)) {
    log.debug('Leaving create(). It is already here.');
    actionRefused('STS-FED-0063', id, 'a relationship with that id already ' +
                                      'exists');
    log.debug("Leaving create().");
    return { ok: false,
             errors: ['A relationship called "' + id + '" is already ' +
                      'registered. An id names ONE relationship here, so the ' +
                      'answer to "it is already there" is to change what it ' +
                      'holds rather than to create it twice.'] };
  }
  const record = recordFromAttributes({});
  record.fedId = id;
  record.cn = id;
  record.fedRole = role;
  record.fedProtocol = protocol;
  record.fedName = String(info.fedName || info.name || '').trim() || id;
  record.fedPeer = String(info.fedPeer || info.peer || '').trim();
  // See the header: DISABLED, whatever was asked for.
  record.fedEnabled = boolText(false);
  record.fedAuthentications = '0';
  record.fedUsers = '0';
  // The defaults that are a protocol's convention rather than this service's
  // preference, written onto the entry rather than applied at read time — so
  // that `ldapsearch` shows what will actually happen instead of showing
  // nothing and leaving the behaviour in this file.
  if (role === 'service-provider') {
    // A PARTNER'S SHARED SIGNALS (#373): off on a sign-in relationship until
    // somebody configures them, and the whole of an `ssf` one (#374).
    record.fedSignalsEnabled = boolText(protocol === 'ssf');
    record.fedSignalsDelivery = 'poll';
    record.fedSignalEmailMatch = boolText(false);
  }
  if (role === 'service-provider' && protocol !== 'ssf') {
    // Development creates; product does not, until an operator turns it
    // on (#358). A stored value always wins over this default later.
    record.fedAutocreateUsers = boolText(
      mode.defaultsFederatedAutocreate());
    record.fedUpdateUserAttributes = boolText(true);
    record.fedProvisionGroups = boolText(false);
    record.fedProvisionCap = '';
    record.fedProvisionIdleMinutes = '';
    // WHICH PEOPLE THE PARTNER MAY ASSERT (#109): the most secure default a
    // federation still works with, written onto the entry for the reason the
    // two above are.
    record.fedSubjectPolicy = DEFAULT_SUBJECT_POLICY;
    record.fedMayAssertAdministrators = boolText(false);
    record.fedSignRequest = boolText(false);
    // A PARTNER'S SIGN-OUT (#167): honoured, and signed — the most secure
    // default, and the one a partner that follows its specification meets.
    record.fedAcceptSignout = boolText(true);
    record.fedRequireSignedLogout = boolText(true);
    if (protocol === 'saml2') {
      record.fedSloBinding = 'HTTP-Redirect';
    }
    if (protocol === 'saml2' || protocol === 'saml11') {
      record.fedBinding = 'HTTP-Redirect';
      // SAML 1.1 has no request, so there is nothing for a response to be in
      // response to and every response is unsolicited by definition. Written
      // onto the entry rather than special-cased at the endpoint, because a
      // reader of the entry should not have to know that.
      record.fedAllowUnsolicited = boolText(protocol === 'saml11');
    }
    if (protocol === 'oidc') {
      record.fedResponseType = 'code';
      record.fedScope = 'openid profile email';
    }
    if (protocol === 'oauth2') {
      record.fedResponseType = 'code';
    }
    // WHAT A PARTNER ENCRYPTS TO (#168), the defaults written down. The key
    // itself is issued by `federation_encryption.ts` right after this, which
    // the console and /admin-api both do; this function is synchronous and
    // issuing is not.
    if (ENCRYPTING_PROTOCOLS.indexOf(protocol) >= 0 && !profile) {
      const family = protocol === 'oidc' ? 'jose' : 'xml';
      record.fedEncryptionKeyType = defaultKeyTypeFor(protocol);
      record.fedKeyManagementAlgorithm =
        defaultManagementFor(family, record.fedEncryptionKeyType);
      record.fedContentEncryptionAlgorithm = family === 'jose'
        ? JOSE_CONTENT_ENCRYPTION[0] : XML_CONTENT_ENCRYPTION[0];
      record.fedAllowUnencrypted = boolText(false);
    }
  }
  if (role === 'identity-provider') {
    record.fedApplication = String(info.fedApplication || info.application ||
                                   '').trim();
  }
  // THE PROFILE'S DEFAULTS, written onto the entry like the protocol's above
  // and for their reason (#565): the endpoints a sign-in dials are on the
  // entry, where an administrator can read and change them. And the
  // consumer defaults rcbj chose — a newcomer gets an entry of their own,
  // `<relationship>~<subject>`, and an address is never a matching key —
  // because a consumer provider's people are the public.
  if (profile) {
    consumerProviders.apply(record, profile, info);
    record.fedSubjectPolicy = 'jit-namespaced';
    record.fedAutocreateUsers = boolText(true);
    record.fedUsernameSource = '';
    // NEVER UNLIMITED BY DEFAULT (rcbj's decision 1 on #729): the realm's
    // federation.consumerProvisionCap, written onto the entry where an
    // administrator reads and changes it, unless the create named one.
    const askedCap = String(info.fedProvisionCap === undefined ||
                            info.fedProvisionCap === null
                              ? '' : info.fedProvisionCap).trim();
    record.fedProvisionCap = /^[0-9]+$/.test(askedCap) ? askedCap
      : String(nonNegativeIntOf(
        config.value('federation.consumerProvisionCap')));
  }
  // Phrased to need no indefinite article. "a OpenID Connect" and "an SAML
  // 2.0" are both wrong, and the usual a/an-by-first-letter rule produces
  // exactly those two — the article follows the SOUND, and three of these five
  // labels are initialisms.
  const note = 'registered as a federation relationship: ' +
    (profile ? profile.label + ' (' : '') +
    (protocolRow(protocol) || {}).label + (profile ? ')' : '') +
    ', with this service as the ' +
    String((roleRow(role) || {}).short || role).toLowerCase();
  record.description = [note];
  if (!persist(record)) {
    log.debug('Leaving create(). The directory refused it.');
    actionRefused('STS-FED-0064', id, 'the directory would not hold another ' +
                                      'relationship');
    log.debug("Leaving create().");
    return { ok: false,
             errors: ['The directory would not hold another relationship: ' +
                      'ou=federations is at its maximum of ' +
                      maxRelationships() +
                      ' (federation.max), or the directory itself is full.'] };
  }
  forgetReleaseIndexes();
  recordChange('federation.create', record,
               'the federation relationship ' + id + ' was registered (' +
               note + ')',
               { enabled: false,
                 note: 'created disabled; a relationship does nothing until ' +
                       'it is enabled deliberately' });
  log.info('federation: registered ' + id + ' — ' + note + '. It is DISABLED ' +
           'and will do nothing until it is enabled.');
  const stored = get(id);
  log.debug('Leaving create(). ' + id + ' is registered.');
  return { ok: true, relationship: stored, readiness: readinessOf(stored) };
}

// ---------------------------------------------------------------------------
// UPDATE — one field at a time, in the mode the SCHEMA says.
//
// The mode is read from the attribute row and never from the caller, exactly as
// `applications.updateApplication()` reads it, and for the same reason: a `set`
// on a multi-valued attribute leaves the entry with one value where the schema
// promises a list, and the console and an `ldapmodify` then disagree about what
// the attribute holds.
// ---------------------------------------------------------------------------
/**
 * Says whether a value is an absolute http or https URL: what an address a
 * browser is sent to has to be, whoever wrote it.
 *
 * @param value - the address
 * @returns whether it is one
 */
function isWebAddress(value) {
  log.debug("Entering isWebAddress().");
  let web = false;
  try {
    web = /^https?:$/.test(new URL(String(value || '').trim()).protocol);
  } catch (e) {
    // Not an absolute URL at all.
    log.debug("Caught in isWebAddress(): " + ((e && e.message) || e));
  }
  log.debug("Leaving isWebAddress(). " + web);
  return web;
}

// The fields a value can be WRONG for: the three subject fields (#109), and
// the sign-out binding and signature switch (#167). Answers null, or the code,
// the audit sentence and the message for the caller.
function subjectFieldProblem(field, value) {
  log.debug("Entering subjectFieldProblem(). field=" + field);
  if (field === 'fedSubjectPolicy' && value !== '') {
    if (SUBJECT_POLICY_IDS.indexOf(value) < 0) {
      log.debug("Leaving subjectFieldProblem(). Not a policy.");
      return { code: 'STS-FED-0102',
               why: '"' + value + '" is not a subject policy',
               message: '"' + value + '" is not a fedSubjectPolicy. It is ' +
                        'one of ' + SUBJECT_POLICY_IDS.join(', ') + ', or ' +
                        'empty for ' + DEFAULT_SUBJECT_POLICY + '.' };
    }
    if (value === 'any-existing' && !mode.matchesFederatedNames()) {
      log.debug("Leaving subjectFieldProblem(). any-existing in product.");
      return { code: 'STS-FED-0095',
               why: 'any-existing is refused in product mode',
               message: 'any-existing is refused in product mode: it ' +
                        'matches the name a partner sends onto any local ' +
                        'person, which OpenID Connect Core section 5.7 ' +
                        'says a relying party must not rely on. Use ' +
                        'link-at-first-sign-in, pre-linked or ' +
                        'jit-namespaced.' };
    }
  }
  if (field === 'fedSubjectPattern') {
    const problem = subjectPatternProblem(value);
    if (problem) {
      log.debug("Leaving subjectFieldProblem(). An unusable pattern.");
      return { code: 'STS-FED-0103',
               why: 'fedSubjectPattern is unusable: ' + problem,
               message: 'fedSubjectPattern was not changed: ' + problem +
                        '.' };
    }
  }
  // WHERE A PERSON'S BROWSER IS SENT. The sign-in and sign-out put these in
  // a Location or a form's action, so nothing but a web address is held.
  if ((field === 'fedSsoUrl' || field === 'fedSloUrl') &&
      String(value || '').trim() !== '' && !isWebAddress(value)) {
    log.debug("Leaving subjectFieldProblem(). Not a web address.");
    return { code: 'STS-FED-0275',
             why: field + ' is not an absolute http or https URL',
             message: field + ' is where a person\'s browser is sent, so ' +
                      'it is an absolute http or https URL.' };
  }
  // A PARTNER'S SIGN-OUT (#167): the binding is one of two, and product
  // mode never accepts an unsigned logout message — so it refuses the switch
  // that would, rather than holding a value it will ignore.
  if (field === 'fedSloBinding' && value !== '' &&
      ['HTTP-Redirect', 'HTTP-POST'].indexOf(value) < 0) {
    log.debug("Leaving subjectFieldProblem(). Not a binding.");
    return { code: 'STS-FED-0133',
             why: '"' + value + '" is not a single logout binding',
             message: '"' + value + '" is not a fedSloBinding. It is ' +
                      'HTTP-Redirect or HTTP-POST, or empty for ' +
                      'HTTP-Redirect.' };
  }
  // Empty or 0 means unlimited (the cap) or off (the idle sweep). A blank
  // is stored; anything else must be a non-negative integer, and 0 is a
  // legal value so it is not read with `||`.
  if ((field === 'fedProvisionCap' ||
       field === 'fedProvisionIdleMinutes') &&
      String(value || '').trim() !== '' &&
      !/^[0-9]+$/.test(String(value).trim())) {
    log.debug("Leaving subjectFieldProblem(). Not a count.");
    return { code: 'STS-FED-0163',
             why: field + ' is not a non-negative integer',
             message: field + ' is a number of ' +
                      (field === 'fedProvisionCap' ? 'people' : 'minutes') +
                      ', or empty. 0 means ' +
                      (field === 'fedProvisionCap' ? 'unlimited' : 'off') +
                      '.' };
  }
  if (field === 'fedRequireSignedLogout' && !boolOf(value, true) &&
      !mode.acceptsUnsignedFederatedLogout()) {
    log.debug("Leaving subjectFieldProblem(). Unsigned logout in product.");
    return { code: 'STS-FED-0132',
             why: 'fedRequireSignedLogout off is refused in product mode',
             message: 'fedRequireSignedLogout cannot be turned off in ' +
                      'product mode: saml-profiles-2.0-os section 4.4.4.1 ' +
                      'says a logout message MUST be signed, and an ' +
                      'unsigned one is anybody signing anybody out.' };
  }
  log.debug("Leaving subjectFieldProblem(). Nothing wrong.");
  return null;
}

// A `fedAttributeMap` value (#94): `<incoming name>=<LDAP attribute>`, whose
// target an outside source may write. Until #94 the target was not looked
// at, so `groups=memberOf` put a partner's value into a person's group
// memberships and `x=pwdAccountLockedTime` disabled them. Answers null, or
// the code, the audit sentence and the message, as subjectFieldProblem().
function attributeMapProblem(value) {
  log.debug("Entering attributeMapProblem().");
  const text = String(value || '');
  const at = text.indexOf('=');
  const incoming = at > 0 ? text.slice(0, at).trim() : '';
  const target = at > 0 ? text.slice(at + 1).trim() : '';
  if (!incoming || !target) {
    log.debug("Leaving attributeMapProblem(). Not a mapping.");
    return { code: 'STS-FED-0151',
             why: '"' + text + '" is not a mapping',
             message: '"' + text + '" is not a mapping. A mapping is ' +
                      '<incoming name>=<LDAP attribute>, split at the ' +
                      'first equals sign.' };
  }
  const refusal = SourcedAttributes.refusal(target);
  if (refusal) {
    log.debug("Leaving attributeMapProblem(). A refused target.");
    return { code: 'STS-FED-0152',
             why: 'a mapping targets ' + target + ', which a partner may ' +
                  'not write',
             message: 'A partner may not write "' + target + '": ' +
                      refusal + '.' };
  }
  log.debug("Leaving attributeMapProblem(). A mapping.");
  return null;
}

// ---------------------------------------------------------------------------
// THE NAMES A PARTNER SENT THAT NOTHING MAPPED (#94).
//
// A partner's attribute that no mapping names — or that a mapping sends onto
// an attribute no partner may write — is dropped at sign-in, and until #94
// that was said only in a log line and on the signed-in person's own result
// page. `/admin/federation` now lists them per relationship, which is where
// somebody deciding what to map looks.
//
// A per-realm persisted store keyed by relationship id: each value is
// `{ names: { <lower-cased name>: { name, refused, first, last } } }`, at
// most UNMAPPED_CAP names (the oldest `last` goes first). A sign-in writes
// only when a name is new, its reason changed, or it was last recorded over
// UNMAPPED_REFRESH_MS ago, so a relationship's steady traffic is not a write
// per sign-in. In `sts_minted` on postgres, so it ages out with
// `persistence.mintedRetention` like any observation.
// ---------------------------------------------------------------------------
const UNMAPPED_CAP = FederationProperties.UNMAPPED_CAP;
const UNMAPPED_REFRESH_MS = FederationProperties.UNMAPPED_REFRESH_MS;
// TWO NODES recording names for one relationship each wrote the list they
// read, so one node's new names could vanish until a sign-in brought them
// again (#2903). The rows merge (`mergeUnmapped()`): the union of the
// names, each the copy seen later, the earlier `first` kept, and the cap
// applied by `last` as `recordUnmapped()` applies it. Display only.
const unmappedSeen = realms.map({ persist: 'federation.unmapped',
                                 retain: 'age',
                                 mergeRow: function (mine, theirs) {
                                   return mergeUnmapped(mine, theirs);
                                 },
                                 mergeOnApply: true,
                                 // One row every sign-in through the
                                 // relationship writes (#1590).
                                 independent: 'what a partner sent was sent' });

/**
 * Two nodes' copies of one relationship's unmapped names, merged (#2903):
 * the store's `mergeRow`. Pure, and the same whichever side is `mine`.
 *
 * @param mine - this node's copy, or null
 * @param theirs - the stored copy, or null
 * @returns `{ names }`, at most UNMAPPED_CAP of them
 */
function mergeUnmapped(mine, theirs) {
  log.debug('Entering mergeUnmapped().');
  if (!mine || !theirs) {
    log.debug('Leaving mergeUnmapped(). One side.');
    return mine || theirs;
  }
  const names = {};
  [mine, theirs].forEach(function (row) {
    const held = (row && row.names) || {};
    Object.keys(held).forEach(function (key) {
      const one = held[key];
      const was = names[key];
      if (!one) {
        return;
      }
      if (!was) {
        names[key] = Object.assign({}, one);
        return;
      }
      const later = (one.last || 0) > (was.last || 0) ||
        ((one.last || 0) === (was.last || 0) &&
         JSON.stringify(one) > JSON.stringify(was)) ? one : was;
      const firsts = [Number(one.first) || 0, Number(was.first) || 0]
        .filter(function (at) {
          return at > 0;
        });
      names[key] = Object.assign({}, later, {
        first: firsts.length ? Math.min.apply(null, firsts) : later.first });
    });
  });
  const kept = Object.keys(names).sort(function (a, b) {
    return (names[b].last - names[a].last) || (a < b ? -1 : 1);
  }).slice(0, UNMAPPED_CAP);
  const out = {};
  kept.forEach(function (key) {
    out[key] = names[key];
  });
  log.debug('Leaving mergeUnmapped(). ' + kept.length + ' name(s).');
  return { names: out };
}

/**
 * Records the names a partner sent that were not written, for the console.
 *
 * @param id - the relationship id
 * @param unmapped - `federation_map`'s `unmapped`: `{ incoming, refused? }`
 * @returns true when the store was written
 */
function recordUnmapped(id, unmapped) {
  log.debug('Entering recordUnmapped(). id=' + id);
  const list = Array.isArray(unmapped) ? unmapped : [];
  if (!id || !list.length) {
    log.debug('Leaving recordUnmapped(). Nothing to record.');
    return false;
  }
  const now = Date.now();
  const held = unmappedSeen.get(String(id));
  const names = Object.assign({}, (held && held.names) || {});
  let changed = false;
  list.forEach(function (one) {
    const name = String((one && one.incoming) || '').trim();
    if (!name) {
      return;
    }
    const key = name.toLowerCase();
    const refused = String((one && one.refused) || '');
    const was = names[key];
    if (!was || was.refused !== refused ||
        now - (was.last || 0) >= UNMAPPED_REFRESH_MS) {
      names[key] = { name: name, refused: refused,
                     first: was ? was.first : now, last: now };
      changed = true;
    }
  });
  if (!changed) {
    log.debug('Leaving recordUnmapped(). Nothing new.');
    return false;
  }
  const kept = Object.keys(names).sort(function (a, b) {
    return names[b].last - names[a].last;
  }).slice(0, UNMAPPED_CAP);
  const out = {};
  kept.forEach(function (key) {
    out[key] = names[key];
  });
  unmappedSeen.set(String(id), { names: out });
  log.debug('Leaving recordUnmapped(). ' + kept.length + ' name(s) held.');
  return true;
}

/**
 * The names a relationship's partner sent that were not written, newest
 * first.
 *
 * @param id - the relationship id
 * @returns `[{ name, refused, first, last }]`, times in ISO 8601
 */
function unmappedOf(id) {
  log.debug('Entering unmappedOf(). id=' + id);
  const held = unmappedSeen.get(String(id || ''));
  const names = (held && held.names) || {};
  const out = Object.keys(names).map(function (key) {
    const one = names[key];
    return { name: String(one.name), refused: String(one.refused || ''),
             first: new Date(one.first).toISOString(),
             last: new Date(one.last).toISOString(), at: one.last };
  }).sort(function (a, b) {
    return b.at - a.at;
  }).map(function (one) {
    return { name: one.name, refused: one.refused, first: one.first,
             last: one.last };
  });
  log.debug('Leaving unmappedOf(). ' + out.length + ' name(s).');
  return out;
}

/**
 * Changes one attribute of a relationship.
 *
 * @param id - the relationship id
 * @param change - `field`, `value`, and `mode` (`add` or another edit) for a
 *   multi-valued attribute
 * @returns `{ ok: true, relationship, readiness, message }`, or `{ ok: false,
 *   errors }`
 */
function update(id, change) {
  log.debug('Entering update(). id=' + id + ', field=' +
            (change && change.field));
  const record = get(id);
  // What the partner's release list was, read before the change is applied
  // to `record` below (#238).
  const releaseBefore = releasePolicyOf(record);
  if (!record) {
    log.debug('Leaving update(). No such relationship.');
    actionRefused('STS-FED-0065', id,
                  'there is no such relationship to update');
    log.debug("Leaving update().");
    return { ok: false,
             errors: ['There is no federation relationship called "' + id +
                      '".'] };
  }
  const info = change || {};
  const field = String(info.field || info.attribute || '').trim();
  const row = ATTRIBUTE_BY_NAME[field];
  if (!row) {
    log.debug('Leaving update(). Unknown field.');
    actionRefused('STS-FED-0066', id, '"' + field + '" is not an attribute ' +
                                                    'of a relationship');
    log.debug("Leaving update().");
    return { ok: false,
             errors: ['"' + field + '" is not an attribute of a federation ' +
                      'relationship. GET /admin/ldap/federations publishes ' +
                      'the whole schema.'] };
  }
  // ADDING TO OR REMOVING FROM A LIST TAKES A LIST (#747). A single-valued
  // field took the assignment below, so asking to take a value off fedSsoUrl
  // answered 200 and SET it to that value.
  if (info.valueOfList && row.editable && row.editable !== 'multi') {
    log.debug('Leaving update(). Not a list.');
    actionRefused('STS-FED-0234', id, '"' + field + '" holds one value');
    return { ok: false,
             errors: ['"' + field + '" holds one value, so there is no list ' +
                      'to add to or remove from. Nothing was changed. Use ' +
                      '`set`.'] };
  }
  if (!row.editable) {
    log.debug('Leaving update(). Not editable.');
    actionRefused('STS-FED-0067', id, '"' + field + '" is not editable');
    log.debug("Leaving update().");
    return { ok: false,
             errors: ['"' + field + '" is not editable here. ' +
                      (row.name === 'fedId' || row.name === 'fedRole' ||
                       row.name === 'fedProtocol'
                        ? 'It is part of the relationship\'s identity — ' +
                          'delete it and make another; there is no state to ' +
                          'lose but the counters.'
                        : 'It records what HAPPENED, and a form that could ' +
                          'rewrite it would make this page lie about the ' +
                          'service\'s own behaviour.') +
                      ' An ldapmodify can still change it.'] };
  }
  if (row.role !== 'both' && row.role !== record.fedRole) {
    log.debug('Leaving update(). Wrong role for this field.');
    actionRefused('STS-FED-0068', id, '"' + field + '" belongs to the other ' +
                                                    'direction');
    log.debug("Leaving update().");
    return { ok: false,
             errors: ['"' + field + '" applies to a ' + row.role + '-side ' +
                 'relationship, and ' +
                      id + ' is ' + record.fedRole + '-side. Nothing was ' +
                                                     'changed.'] };
  }
  // A SIGN-IN FIELD ON A PARTNER THAT SIGNS NOBODY IN (#374), refused by name
  // for the reason the role check above is.
  if (!fieldApplies(row, record.fedRole, record.fedProtocol)) {
    log.debug('Leaving update(). Not a field of a signals-only partner.');
    actionRefused('STS-FED-0068', id, '"' + field + '" does not apply to ' +
                                      'an ssf relationship');
    log.debug("Leaving update().");
    return { ok: false,
             errors: ['"' + field + '" configures signing people in, and ' +
                      id + ' is an ssf relationship, which signs nobody ' +
                      'in. Nothing was changed.'] };
  }
  let value = String(info.value == null ? '' : info.value);
  // A DOMAIN IS COMPARED CASE-INSENSITIVELY, so it is stored lower-cased and
  // without the `@` somebody pasting an address would bring (#109).
  if (field === 'fedSubjectDomain' || field === 'fedHomeRealmDomain') {
    value = value.trim().replace(/^@+/, '').toLowerCase();
  }
  const refusal = subjectFieldProblem(field, value) ||
                  // Removing a value is never refused, as below.
                  (row.editable === 'multi' &&
                   String(info.mode || 'add') === 'remove'
                    ? null : consumerFieldProblem(record, field, value)) ||
                  encryptionFieldProblem(record, field, value) ||
                  // Removing a value is never refused: a mapping written
                  // before #94 must be removable.
                  (field === 'fedAttributeMap' &&
                   String(info.mode || 'add') !== 'remove'
                    ? attributeMapProblem(value) : null);
  if (refusal) {
    log.debug('Leaving update(). ' + refusal.code);
    // error-code: none — subjectFieldProblem() and attributeMapProblem()
    // name the code at each return
    actionRefused(refusal.code, id, refusal.why);
    log.debug("Leaving update().");
    return { ok: false, errors: [refusal.message] };
  }
  // A FIELD WITH A CLOSED SET HOLDS ONE OF ITS VALUES (#86). The rows that
  // carry an `enum` and no refusal of their own above — `fedAuthnMechanism`,
  // `fedBinding` and `fedResponseType` — stored whatever was sent, and the
  // readers then guessed: anything but `HTTP-POST` was the Redirect binding,
  // anything but `code` was id_token, and an unknown mechanism was merely
  // "not ready". Empty still clears the field, as it does for every row.
  if (Array.isArray(row.enum) && value !== '' &&
      row.enum.indexOf(value) < 0) {
    log.debug('Leaving update(). Not one of the field\'s values.');
    actionRefused('STS-FED-0150', id, '"' + value + '" is not one of ' +
                                      field + '\'s values');
    log.debug("Leaving update().");
    return { ok: false,
             errors: ['"' + field + '" is "' + value + '", which is not one ' +
                      'of the ' + row.enum.length + ' values it accepts: ' +
                      row.enum.map(function (v) {
                        return '"' + v + '"';
                      }).join(', ') + '.'] };
  }
  const before = row.kind === 'multi' ? (record[field] || []).slice() :
                 record[field];
  if (row.editable === 'multi') {
    const mode = String(info.mode || 'add');
    const values = (record[field] || []).slice();
    if (mode === 'remove') {
      const at = values.indexOf(value);
      if (at === -1) {
        log.debug('Leaving update(). There was no such value to remove.');
        actionRefused('STS-FED-0069', id,
                      'the value to remove from ' + field + ' ' +
            'is not there');
        log.debug("Leaving update().");
        return { ok: false,
                 errors: ['"' + value + '" is not one of ' + field + '\'s ' +
            'values.'] };
      }
      values.splice(at, 1);
    } else {
      if (!value) {
        log.debug('Leaving update(). Nothing to add.');
        actionRefused('STS-FED-0070', id,
                      'no value was given to add to ' + field);
        log.debug("Leaving update().");
        return { ok: false, errors: ['Give a value to add to ' + field + '.'] };
      }
      if (values.indexOf(value) !== -1) {
        log.debug('Leaving update(). It is already a value.');
        actionRefused('STS-FED-0071', id,
                      field + ' already carries that value');
        log.debug("Leaving update().");
        return { ok: false,
                 errors: [field + ' already carries "' + value + '".'] };
      }
      values.push(value);
    }
    record[field] = values;
  } else {
    record[field] = value;
  }
  // The one field whose value is normalised rather than stored as typed, and
  // the reason is `saml2Action()`'s: what the schema holds is base64 DER, which
  // is what a ds:X509Certificate carries. A PEM pasted in here would be stored
  // as something no reader of the attribute expects, and nothing would say so
  // until the day an assertion failed to verify.
  if (field === 'fedSigningCertificate') {
    record[field] = String(record[field]).replace(/-----[^-]+-----/g, '')
                                         .replace(/\s+/g, '');
    // UNDER THE REALM'S RSA FLOOR FOR XML SIGNATURES (ASVS 5.0.0 11.2.3): a
    // partner certificate every assertion of which would be refused is
    // refused here, naming the two settings that would admit it.
    const weak = record[field] &&
      require('../common/crypto').xmlRsaFloorRegistrationProblem(
        record[field], { kind: 'federation', name: String(id) });
    if (weak) {
      log.debug('Leaving update(). Under the RSA floor.');
      return errorCodes.mark({ ok: false, errors: ['fedSigningCertificate is ' +
                               'refused: ' + weak + '.'] }, 'STS-KEYS-0256');
    }
    // Its fields, at the door, under paranoid PKI mode (#1360): its chain and
    // revocation are asked at the use. Lazily: the door reaches the authority.
    const paranoid = record[field] && require('../common/certificate_trust')
      .registrationProblem('federation-partner',
                           Buffer.from(record[field], 'base64'));
    if (paranoid) {
      log.debug('Leaving update(). Paranoid: ' + paranoid.code);
      return errorCodes.mark({ ok: false, errors: ['fedSigningCertificate is ' +
                               'refused: ' + paranoid.why + '.'] },
                             paranoid.code);
    }
  }
  // And the two booleans, so that `on`, `true`, `1` and a ticked checkbox all
  // reach the entry as the same string. Without this the entry holds whatever
  // the form posted and `boolOf()` has to guess.
  if (row.name === 'fedEnabled' || row.name === 'fedAutocreateUsers' ||
      row.name === 'fedUpdateUserAttributes' ||
      row.name === 'fedProvisionGroups' ||
      row.name === 'fedMayAssertAdministrators' ||
      row.name === 'fedSignalEmailMatch' ||
      row.name === 'fedSignalsEnabled' ||
      row.name === 'fedSignRequest' || row.name === 'fedAllowUnsolicited' ||
      row.name === 'fedAllowUnencrypted') {
    record[field] = boolText(boolOf(record[field], false));
  }
  // fedUserinfo defaults ON (#931's third run), so an empty value stays
  // empty — the default — where the switches above would write FALSE;
  // anything else reaches the entry as TRUE or FALSE.
  if (row.name === 'fedUserinfo') {
    const given = String(record[field] == null ? '' : record[field]).trim();
    record[field] = given === '' ? '' : boolText(boolOf(given, true));
  }
  if (row.name === 'fedProvisionCap' ||
      row.name === 'fedProvisionIdleMinutes') {
    record[field] = String(record[field] || '').trim();
  }
  // THE TWO SHARED SIGNALS CREDENTIALS ARE SEALED (#373) wherever keys
  // persist, as the transmitter register #153 replaced held them — and
  // refused rather than written in clear where they should be sealed and
  // cannot be. `fedClientSecret` is sealed since 2026-10-01, under a
  // durable key only — see sealClientSecret().
  if ((row.name === 'fedClientSecret' ||
       row.name === 'fedClientSigningKey') && value !== '' &&
      String(value).indexOf(SEALED_PREFIX) !== 0) {
    const sealed = sealClientSecret(value, row.name === 'fedClientSigningKey'
      ? SIGNING_KEY_SEAL_LABEL : CLIENT_SECRET_SEAL_LABEL);
    if (!sealed.ok) {
      log.debug('Leaving update(). The client secret could not be sealed.');
      actionRefused('STS-FED-0157', id, field + ' could not be sealed');
      log.debug("Leaving update().");
      return { ok: false, errors: [field + ' could not be sealed under ' +
               'the key-encryption key, and a credential at a partner is ' +
               'never written in clear where keys persist.'] };
    }
    record[field] = sealed.value;
  }
  if ((row.name === 'fedSignalsClientSecret' ||
       row.name === 'fedSignalsBearer') && value !== '') {
    const sealed = sealSignalsSecret(value);
    if (!sealed.ok) {
      log.debug('Leaving update(). The credential could not be sealed.');
      actionRefused('STS-FED-0154', id, field + ' could not be sealed');
      log.debug("Leaving update().");
      return { ok: false, errors: [field + ' could not be sealed under ' +
               'the key-encryption key, and a credential at a partner is ' +
               'never written in clear where keys persist.'] };
    }
    record[field] = sealed.value;
  }
  // A NEW KEY TYPE TAKES ITS OWN DEFAULT KEY MANAGEMENT (#168): the old
  // value may be one the new key cannot do, and a relationship whose
  // algorithm and key disagree accepts nothing. The key itself is issued by
  // the action that called this — see admin-core's federationAction().
  // One the new key CAN do is kept (#2660): ec-p256 to ec-p384 leaves an
  // ECDH-ES+A256KW relationship on ECDH-ES+A256KW, which its partner is
  // configured for, rather than moving it to the default under it.
  if (row.name === 'fedEncryptionKeyType' && value !== '' &&
      value !== before) {
    const kept = String(record.fedKeyManagementAlgorithm || '');
    if (!(MANAGEMENT_FOR_KEY[value] &&
          MANAGEMENT_FOR_KEY[value].indexOf(kept) >= 0)) {
      record.fedKeyManagementAlgorithm =
        defaultManagementFor(encryptionFamilyOf(record), value);
    }
  }
  // The two sign-out switches default ON (#167), so an empty value is TRUE.
  if (row.name === 'fedAcceptSignout' ||
      row.name === 'fedRequireSignedLogout') {
    record[field] = boolText(boolOf(record[field], true));
  }
  if (!persist(record)) {
    log.debug('Leaving update(). The directory refused the write.');
    actionRefused('STS-FED-0072', id,
                  'the directory refused the write to ' + field);
    log.debug("Leaving update().");
    return { ok: false, errors: ['The directory refused the write.'] };
  }
  forgetReleaseIndexes();
  const stored = get(id);
  announceReleaseChange(id, releaseBefore, releasePolicyOf(stored));
  const readiness = readinessOf(stored);
  recordChange('federation.update', stored,
               field + ' was changed on the federation relationship ' + id,
               { field: field,
                 mode: row.editable === 'multi' ? String(info.mode || 'add') :
                       'set',
                 // NO VALUE. See recordChange(): fedClientSecret is among the
                 // fields that reach here.
                 sensitive: !!row.sensitive,
                 ready: readiness.ready,
                 missing: readiness.missing.join(', ') });
  log.info('federation: ' + field + ' changed on ' + id + '. It is ' +
           (isEnabled(stored) ? 'ENABLED' : 'disabled') + ' and ' +
           (readiness.ready ? 'ready.' :
            'NOT ready — ' + readiness.missing.join(', ') +
            ' still to configure.'));
  log.debug('Leaving update(). ' + field + ' changed.');
  return { ok: true, relationship: stored, readiness: readiness,
           message: field + ' changed. ' +
             (isEnabled(stored)
               ? (readiness.ready
                   ? 'The relationship is enabled and ready.'
                   : 'The relationship is ENABLED but NOT READY: ' +
                     readiness.missing.join(', ') + ' still to configure. It ' +
                     'will refuse rather than half-work.')
               : 'The relationship is still disabled.') };
}

/**
 * Deletes a relationship.
 *
 * @param id - the relationship id
 * @returns `{ ok: true, message }`, or `{ ok: false, errors }`
 */
function remove(id) {
  log.debug('Entering remove(). id=' + id);
  const record = get(id);
  if (!record) {
    log.debug('Leaving remove(). No such relationship.');
    actionRefused('STS-FED-0065', id,
                  'there is no such relationship to delete');
    log.debug("Leaving remove().");
    return { ok: false,
             errors: ['There is no federation relationship called "' + id +
                      '".'] };
  }
  if (!directory.deleteFederation(record.fedId)) {
    log.debug('Leaving remove(). The directory would not delete it.');
    actionRefused('STS-FED-0073', id, 'the directory would not delete it');
    log.debug("Leaving remove().");
    return { ok: false,
             errors: ['The directory would not delete ' + record.dn + '.'] };
  }
  forgetReleaseIndexes();
  announceReleaseChange(id, releasePolicyOf(record), null);
  // Its unmapped names go with it (#94): they describe a partner that is
  // no longer configured.
  unmappedSeen.delete(String(record.fedId));
  recordChange('federation.delete', record,
               'the federation relationship ' + id + ' was deleted',
               { dn: record.dn,
                 note: 'nothing else was deleted: the people this partner ' +
                       'authenticated keep their entries under ou=users, ' +
                       'which is the rule everywhere in this directory' });
  log.info('federation: deleted ' + id + '. The people it authenticated keep ' +
           'their entries — nothing here is ever deleted from ou=users.');
  log.debug('Leaving remove(). Gone.');
  return { ok: true,
           message: 'Deleted. The people this partner authenticated keep ' +
                    'their entries under ou=users — nothing is ever deleted ' +
                    'from there — and any session they hold is unaffected ' +
                    'until it expires or is ended.' };
}

// ---------------------------------------------------------------------------
// THE PER-APPLICATION COUNTS, AND THE CHECK THAT BOUNDS THEM.
//
// `fedAuthentications` says how much has crossed a relationship;
// `/admin/federation/map` has to say how much has crossed it FOR EACH
// application configured to use it, which is a different number the moment a
// second application names the same partner. Hence one packed value per
// application under `fedApplicationUse`.
//
// **THE APPLICATION IS NOT TRUSTED FROM THE REQUEST, AND THIS IS THE WHOLE
// REASON THE CHECK IS A FUNCTION.** The id reaches `recordUse()` from a query
// parameter on `/federation/login/{id}`, which — unlike the rest of the feature
// — needs no configuration at all to reach. So an unchecked write would let
// anybody who can reach this port put a string of their choosing onto the entry
// whose contents decide whether an assertion is refused, as many times as they
// liked. What bounds it is that a value is written ONLY for a pair this service
// is genuinely configured for, and "configured" is read from the live register
// at the moment of the write rather than from whatever asked.
//
// THERE ARE EXACTLY TWO WAYS TO BE CONFIGURED FOR ONE, and they are
// `authn.js`'s `mechanismFor()`'s two sources rather than a third opinion about
// them:
//
//   1. THE APPLICATION ENTRY NAMES IT. `appFederationRelationship` holds a list
//      of service-provider-side relationship ids, and this is the ordinary case
//      — the application's users are authenticated at that partner.
//   2. AN IDENTITY-PROVIDER-SIDE RELATIONSHIP BROKERS TO IT. The broker case:
//      an enabled relationship names this application in `fedApplication`,
//      declares `fedAuthnMechanism: federation`, and points
//      `fedAuthnRelationship` at this one. The application entry says nothing
//      at all in that arrangement, which is why checking only (1) would
//      silently record nothing for every brokered sign-in — the case the
//      identity broker exists for.
//
// It answers WHICH of the two rather than a boolean, because the map draws them
// as different lines and the log line is worth the distinction.
// ---------------------------------------------------------------------------
/**
 * Says whether an application is configured to authenticate through a
 * relationship, and which way: its entry names it, or an identity-provider-side
 * relationship brokers to it.
 *
 * @param applicationId - the application identifier
 * @param relationshipId - the relationship id
 * @returns `{ configured, source }`, with `via` for the broker case
 */
function applicationConfiguredFor(applicationId, relationshipId) {
  log.debug('Entering applicationConfiguredFor(). application=' +
            (applicationId || '(none)') + ', relationship=' +
            (relationshipId || '(none)'));
  const wantedApp = String(applicationId || '').trim();
  const wantedFed = String(relationshipId || '').trim();
  if (!wantedApp || !wantedFed) {
    log.debug('Leaving applicationConfiguredFor(). Nothing was named.');
    return { configured: false, source: '' };
  }
  // 1. THE APPLICATION ENTRY. Wrapped, and swallowed with a reason: this runs
  // on the way out of a sign-in that has already succeeded, so a registry that
  // throws must cost the counter and never the session.
  try {
    // By either reading of the name (#3426): it arrives with the sign-in and
    // not with what presented it, and this decides a count and nothing else.
    const ids = [].concat.apply([], [applications.get(wantedApp),
                                     applications.clientOf(wantedApp)]
      .map(function (entry) {
        const named = ((entry || {}).fields || {}).appFederationRelationship;
        return Array.isArray(named) ? named : (named ? [named] : []);
      })).map(function (one) { return String(one).trim(); });
    if (ids.indexOf(wantedFed) >= 0) {
      log.debug('Leaving applicationConfiguredFor(). The application entry ' +
                'names it.');
      return { configured: true, source: 'application' };
    }
  } catch (e) {
    log.error(errorCodes.tag('STS-FED-0057') + 'federation: the applications ' +
                                               'registry threw while ' +
                                               'checking whether "' +
              wantedApp + '" is configured for "' + wantedFed + '"; the ' +
              'per-application count is skipped and the sign-in itself ' +
              'stands: ' + e.message);
    log.debug('Leaving applicationConfiguredFor(). The registry threw.');
    return { configured: false, source: '' };
  }
  // 2. THE BROKER. An enabled identity-provider-side relationship naming this
  // application and pointing at this one. `identityProviderFor()` already
  // applies the enabled-and-first-match rule and warns about a second, so it is
  // asked rather than the register being walked again here.
  const broker = identityProviderFor(wantedApp);
  if (broker &&
      String(broker.fedAuthnMechanism || '').trim() === 'federation' &&
      String(broker.fedAuthnRelationship || '').trim() === wantedFed) {
    log.debug('Leaving applicationConfiguredFor(). ' + broker.fedId + ' ' +
        'brokers it.');
    return { configured: true, source: 'broker', via: broker.fedId };
  }
  log.debug('Leaving applicationConfiguredFor(). Not configured for that ' +
            'pair.');
  return { configured: false, source: '' };
}

// The delimiter, and the one character neither free-text field may contain. See
// the schema row: a packed counter drawn on a picture is not an identifier
// anything joins on, so the substitution is stated rather than refused — a pair
// whose application id carries a pipe still gets counted, under a name spelled
// with a tilde, which is a better answer than a number that is quietly wrong.
const USE_SEPARATOR = '|';

function packField(value) {
  log.debug("Entering packField().");
  log.debug("Leaving packField().");
  return String(value == null ? '' : value).split(USE_SEPARATOR).join('~');
}

// One packed value -> the row it means, or null. A value this cannot read is
// DROPPED rather than guessed at: `ldapmodify` is a door onto this entry like
// any other, and half-parsing somebody's hand-written value would put a
// nonsense count on a page that is meant to be read.
function parseApplicationUse(value) {
  log.debug("Entering parseApplicationUse().");
  const parts = String(value == null ? '' : value).split(USE_SEPARATOR);
  if (parts.length < 2) {
    log.debug("Leaving parseApplicationUse().");
    return null;
  }
  const application = parts[0].trim();
  if (!application) {
    log.debug("Leaving parseApplicationUse().");
    return null;
  }
  log.debug("Leaving parseApplicationUse().");
  return {
    application: application,
    authentications: parseInt(parts[1], 10) || 0,
    users: parseInt(parts[2], 10) || 0,
    lastUser: (parts[3] || '').trim(),
    lastSeen: (parts[4] || '').trim()
  };
}

function packApplicationUse(row) {
  log.debug("Entering packApplicationUse().");
  log.debug("Leaving packApplicationUse().");
  return [packField(row.application), String(row.authentications || 0),
          String(row.users || 0), packField(row.lastUser),
          packField(row.lastSeen)].join(USE_SEPARATOR);
}

// EVERY PER-APPLICATION ROW ON A RELATIONSHIP, parsed, busiest first. The
// console and the map both read it, so the ordering is decided here rather than
// twice: a picture whose boxes moved because two applications drew level would
// be a picture nobody could compare with itself.
/**
 * Returns the per-application use rows recorded on a relationship, busiest
 * first.
 *
 * @param record - the federation relationship
 * @returns the rows: `application`, `authentications`, `users`, `lastUser`,
 *   `lastSeen`
 */
function applicationUse(record) {
  log.debug('Entering applicationUse(). id=' +
            ((record && record.fedId) || '(none)'));
  const rows = ((record || {}).fedApplicationUse || [])
    .map(parseApplicationUse)
    .filter(function (one) { return !!one; });
  rows.sort(function (a, b) {
    if (b.authentications !== a.authentications) {
      return b.authentications - a.authentications;
    }
    return a.application < b.application ? -1 :
           a.application > b.application ? 1 : 0;
  });
  log.debug('Leaving applicationUse(). ' + rows.length + ' application(s).');
  return rows;
}

// THE CAP, and it is here for the reason MAX_CONTEXTS is there. The check above
// already means only a CONFIGURED pair is ever written, so this cannot be
// reached by anybody but an operator — but `appFederationRelationship` is a
// list somebody can put five hundred values in through four different doors,
// and an entry carrying five hundred packed counters is one nothing can draw
// and `ldapsearch` cannot read. Past it the busiest rows are kept and the rest
// are dropped, which is stated on the page rather than left to be inferred from
// a number that stopped moving.
//
// `federation.maxApplicationUse` since 2026-09-12; it was the constant 64, and
// the export is the function now (nothing outside this file read the constant),
// so a reader sees the value in force rather than the number it once was.
/**
 * Returns how many per-application rows a relationship keeps,
 * `federation.maxApplicationUse`.
 *
 * @returns the cap
 */
function maxApplicationUse() {
  log.debug("Entering maxApplicationUse().");
  log.debug("Leaving maxApplicationUse().");
  return Number(config.value('federation.maxApplicationUse'));
}

// WHICH APPLICATIONS ARE CONFIGURED TO USE THIS RELATIONSHIP, which is a
// question about CONFIGURATION and not about what has happened — so it is
// answered from the two registers rather than from the counters above. An
// application that names a partner and has never been used is exactly the state
// the map has to be able to show: it is what "configured and never exercised"
// looks like, and reading it off `fedApplicationUse` would draw nothing at all.
//
// A LINEAR WALK, for identityProviderFor()'s reason: there are four doors onto
// these entries and an index this module kept would be wrong exactly when
// somebody had just edited one by hand. It runs when a page is drawn, over a
// register an operator configured, and not on any issuing path.
/**
 * Returns the applications configured to use a relationship, read from the two
 * registers rather than from what has happened.
 *
 * @param relationshipId - the relationship id
 * @returns the rows: `application`, `source` and `via`
 */
function applicationsUsing(relationshipId) {
  log.debug('Entering applicationsUsing(). id=' + (relationshipId || '(none)'));
  const wanted = String(relationshipId || '').trim();
  const out = [];
  const seen = Object.create(null);
  const add = function (id, source, via) {
    log.debug("Entering add().");
    const name = String(id || '').trim();
    if (!name || seen[name]) {
      log.debug("Leaving add().");
      return;
    }
    seen[name] = true;
    out.push({ application: name, source: source, via: via || '' });
    log.debug("Leaving add().");
  };
  if (!wanted) {
    log.debug('Leaving applicationsUsing(). Nothing was named.');
    return out;
  }
  try {
    applications.list().forEach(function (entry) {
      const named = ((entry || {}).fields || {}).appFederationRelationship;
      const ids = (Array.isArray(named) ? named : (named ? [named] : []))
        .map(function (one) { return String(one).trim(); });
      if (ids.indexOf(wanted) >= 0) {
        add(entry.identifier, 'application');
      }
    });
  } catch (e) {
    // Swallowed with a reason: this builds a picture on a console page, and a
    // registry that throws must cost the picture's completeness rather than the
    // page. The brokered half below is still worth having.
    log.error(errorCodes.tag('STS-FED-0058') + 'federation: the applications ' +
                                               'registry threw while listing ' +
                                               'what uses "' +
              wanted + '"; the map is drawn without that half: ' + e.message);
  }
  inRole('identity-provider').forEach(function (record) {
    if (!isEnabled(record)) return;
    if (String(record.fedAuthnMechanism || '').trim() !== 'federation') return;
    if (String(record.fedAuthnRelationship || '').trim() !== wanted) return;
    add(record.fedApplication, 'broker', record.fedId);
  });
  log.debug('Leaving applicationsUsing(). ' + out.length + ' application(s).');
  return out;
}

// ONE PAIR'S COUNTS, MOVED. It mutates the record the caller is about to
// persist rather than persisting itself, so that a federated sign-in is ONE
// write to the directory and not two — and so that a failure to write leaves
// the relationship's own counts and the per-application ones agreeing, rather
// than one of them ahead.
//
// `users` is counted against the row's OWN lastUser and not the
// relationship's, which is the whole reason the field is repeated per row: two
// applications used alternately by one person would otherwise each see a
// "change of user" on every arrival and count them as many people. It is the
// same approximation `appLastUser` makes and it is stated in the same place —
// a change of user rather than a distinct set, right for the ordinary case and
// an undercount for somebody alternating between two partners.
function recordApplicationUse(record, application, user, now, how) {
  log.debug('Entering recordApplicationUse(). application=' + application);
  const key = packField(application);
  const rows = applicationUse(record);
  let row = null;
  for (let i = 0; i < rows.length; i++) {
    if (rows[i].application === key) { row = rows[i]; break; }
  }
  if (!row) {
    if (rows.length >= maxApplicationUse()) {
      // The busiest are kept. See maxApplicationUse(): past the cap this stops
      // being a picture and becomes an entry nothing can read, and dropping the
      // quietest row is the one choice that leaves the picture saying the same
      // thing it said before.
      log.warn('federation: ' + record.fedId + ' already carries ' +
               rows.length +
               ' per-application counts, which is the cap ' +
               '(federation.maxApplicationUse, ' +
               maxApplicationUse() +
               '), so "' + application + '" is not being counted separately. ' +
               'The relationship\'s own totals still include it.');
      log.debug('Leaving recordApplicationUse(). At the cap.');
      return;
    }
    row = { application: key, authentications: 0, users: 0, lastUser: '',
            lastSeen: '' };
    rows.push(row);
    log.info('federation: "' + application + '" signed somebody in through ' +
             record.fedId + ' for the first time' +
             (how && how.source === 'broker'
                ? ', brokered by the identity-provider-side relationship "' +
                  how.via + '"'
                : ', which its own entry names') + '.');
  }
  row.authentications++;
  const packedUser = packField(user);
  if (packedUser && packedUser !== row.lastUser) {
    row.users++;
    row.lastUser = packedUser;
  }
  row.lastSeen = now;
  // ASSIGNED WHOLE. `fedApplicationUse` is multi-valued, and a multi-valued
  // attribute ACCUMULATES — see the schema's own note about getting single and
  // multi backwards on a counter. Writing the changed row alone would leave the
  // entry carrying every generation of every count.
  record.fedApplicationUse = rows.map(packApplicationUse);
  log.debug('Leaving recordApplicationUse(). ' + row.authentications +
            ' for that pair, ' + rows.length + ' application(s) on the entry.');
}

// ---------------------------------------------------------------------------
// THE COUNTERS.
//
// Called from `federation_sp.js` when a credential is ACCEPTED, and from
// nowhere else. It is the same rule `recordAuthentication()` follows and for
// the same reason: a row that meant "an assertion arrived" rather than "an
// assertion was believed" would make the number on the page meaningless.
//
// It cannot throw. A federation that worked must not be failed by a counter,
// which is the argument the JWT recorder and the user observer both make.
// ---------------------------------------------------------------------------
/**
 * Records an accepted federated sign-in on a relationship: the counts, the last
 * user and, for a configured application, its own counts; clears the last
 * error.
 *
 * Never throws.
 *
 * @param id - the relationship id
 * @param detail - `user` and `application`
 * @returns the updated record, or null
 */
function recordUse(id, detail) {
  log.debug('Entering recordUse(). id=' + id);
  try {
    const record = get(id);
    if (!record) {
      log.debug('Leaving recordUse(). No such relationship.');
      return null;
    }
    const info = detail || {};
    const now = generalizedTime();
    record.fedFirstSeen = record.fedFirstSeen || now;
    record.fedLastSeen = now;
    record.fedAuthentications = String((parseInt(record.fedAuthentications,
                                                 10) || 0) + 1);
    const user = String(info.user || '').trim();
    if (user && user !== record.fedLastUser) {
      record.fedUsers = String((parseInt(record.fedUsers, 10) || 0) + 1);
      record.fedLastUser = user;
    }
    // ---------------------------------------------------------------------
    // AND THE SAME PAIR OF COUNTS FOR THE APPLICATION THIS SIGN-IN WAS FOR.
    //
    // Only when the caller named one, only on the SERVICE-PROVIDER side (see
    // the schema row — an identity-provider-side relationship names one
    // application, so its per-application count is the one above), and only
    // when this service is actually configured for the pair. The check is not a
    // formality: `application` arrives from a query parameter on an endpoint
    // that needs no configuration to reach.
    //
    // A NAMED-BUT-UNCONFIGURED PAIR IS LOGGED RATHER THAN COUNTED OR IGNORED.
    // It is the shape a mistake takes — an application whose
    // appFederationRelationship was edited after the flow began, a
    // hand-composed login URL — and a count that silently did not move is
    // exactly the thing nobody can find afterwards.
    // ---------------------------------------------------------------------
    const application = String(info.application || '').trim();
    if (application && record.fedRole === 'service-provider') {
      const how = applicationConfiguredFor(application, record.fedId);
      if (how.configured) {
        recordApplicationUse(record, application, user, now, how);
      } else {
        log.warn('federation: a sign-in through ' + record.fedId + ' named ' +
                 'the application ' +
                 '"' + application + '", which is NOT configured ' +
                 'to authenticate through it — neither its entry\'s ' +
                 'appFederationRelationship nor any enabled ' +
                 'identity-provider-side relationship brokering to this one ' +
                 'names the pair. The sign-in stands and the relationship\'s ' +
                 'own counts moved; no per-application count was recorded, ' +
                 'because this attribute is not a list of whatever asked.');
      }
    }
    // A success CLEARS the last error, and that is worth the line: an error
    // left standing beside a rising success count is the state that sends
    // somebody to debug a problem they already fixed.
    record.fedLastError = '';
    record.fedLastErrorAt = '';
    persist(record);
    forgetReleaseIndexes();
    log.debug('Leaving recordUse(). ' + record.fedAuthentications + ' so far.');
    return get(id);
  } catch (e) {
    log.error(errorCodes.tag('STS-FED-0059') + 'federation: the register ' +
                                               'threw while recording a use ' +
                                               'of ' + id +
              ' and was ignored; the sign-in itself stands: ' + e.message);
    log.debug('Leaving recordUse(). It threw.');
    return null;
  }
}

// And the other half, which is the more useful one. See fedLastError's schema
// row: a federation that does not work fails at somebody else's service, and
// this is where this service writes down what it thought was wrong.
/**
 * Records why a sign-in through a relationship was refused, on `fedLastError`.
 *
 * Never throws.
 *
 * @param id - the relationship id
 * @param why - the reason
 * @returns the updated record, or null
 */
function recordFailure(id, why) {
  log.debug('Entering recordFailure(). id=' + id);
  try {
    const record = get(id);
    if (!record) {
      log.debug('Leaving recordFailure(). No such relationship.');
      return null;
    }
    record.fedLastError = String(why || 'refused, with no reason recorded');
    record.fedLastErrorAt = generalizedTime();
    // OUTSIDE THE OPERATION'S UNIT (#1590 P1): the sign-in it describes is
    // often answered 502 and rolled back, and the record of why is the one
    // thing that must outlive it — as the audit row below does.
    require('../persistence/write_scope').independent(function () {
      persist(record);
    });
    forgetReleaseIndexes();
    // An audit row as well as the attribute, because the attribute holds ONE
    // failure and somebody debugging a partner that intermittently fails needs
    // the sequence. The audit log is the only place here that answers "when,
    // and how many times".
    recordChange('federation.refused', record,
                 'a federated sign-in through ' + id + ' was refused: ' +
                 record.fedLastError,
                 { why: record.fedLastError });
    log.warn('federation: ' + id + ' refused a sign-in — ' +
             record.fedLastError);
    log.debug('Leaving recordFailure(). Recorded.');
    return get(id);
  } catch (e) {
    log.error(errorCodes.tag('STS-FED-0060') + 'federation: the register ' +
                                               'threw while recording a ' +
                                               'failure of ' + id +
              ' and was ignored: ' + e.message);
    log.debug('Leaving recordFailure(). It threw.');
    return null;
  }
}

// ---------------------------------------------------------------------------
// THE CONSOLE PROSE OF THIS REGISTER (#543 phase 2b): the `federation`
// namespace's share. The tables above reach three `/admin-api` answers —
// the relationship list and drill-down (`roles`, `protocols`, `schema`, the
// labels of a select's values), the directory's own view of
// `ou=federations` (the whole SCHEMA), and the federation picture — and the
// server translates a string of those answers that is EXACTLY one of these.
//
// What is NOT here, on purpose: a protocol's `family` and `spec` (a name and
// a citation), an object class's `where` other than "this service" (an RFC
// number), the `needs` lists (attribute names), and `readinessOf()`'s
// `missing` entries — each an attribute name, some with a parenthesis of
// prose after it, so data and prose in one string, which stays English.
// ---------------------------------------------------------------------------
/**
 * The `/admin-api` routes whose answers carry this register's prose.
 */
const PROSE_ROUTES = ['/admin-api/federation', '/admin-api/ldap/federations',
                      '/admin-api/console/federation/map'];

/**
 * Re-keys a table by the member that names each row, so that a harvested key
 * names the row rather than its position.
 *
 * @param rows - the table
 * @param idMember - the member holding each row's id
 * @param members - the prose members to keep
 * @returns id → the row's prose members
 */
function proseById(rows, idMember, members) {
  log.debug("Entering proseById(). " + idMember);
  const out = {};
  rows.forEach(function (row) {
    const kept = {};
    members.forEach(function (name) {
      if (typeof row[name] === 'string') {
        kept[name] = row[name];
      }
    });
    out[row[idMember]] = kept;
  });
  log.debug("Leaving proseById().");
  return out;
}

/**
 * Extracts this register's console prose for the `federation` namespace: the
 * roles, protocols, sign-in mechanisms and subject policies, and the schema's
 * object classes and attributes.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // LAZILY, because `server_prose` requires `config.js` and `helpers.js`
  // at its load, and this module is required by much that they reach.
  const harvest = require('./../common/server_prose').harvest;
  const out = Object.assign({},
    harvest('fed.roles', proseById(ROLES, 'role',
                                   ['label', 'short', 'what']),
            ['label', 'short', 'what']),
    harvest('fed.protocols', proseById(PROTOCOLS, 'protocol',
                                       ['label', 'what']),
            ['label', 'what']),
    harvest('fed.mechanisms', proseById(MECHANISMS, 'mechanism',
                                        ['label', 'what']),
            ['label', 'what']),
    harvest('fed.subjectPolicies', proseById(SUBJECT_POLICIES, 'policy',
                                             ['label', 'what']),
            ['label', 'what']),
    harvest('fed.schema', SCHEMA, ['what']));
  // The two short phrases the directory's view draws in a column of their
  // own, once each rather than once per row that carries them.
  out['fed.schema.where.thisService'] = 'this service';
  out['fed.schema.from.thisRegister'] = 'this register';
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * The federation register: every relationship with a foreign identity service
 * in one trust realm, held in the directory under `ou=federations`, with its
 * vocabulary and the decisions every federation module shares.
 *
 * @namespace
 */
module.exports = {
  // The `federation` namespace's routes and English (#543).
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  clientSecretOf: clientSecretOf,
  sealPartnerToken: sealPartnerToken,
  openPartnerToken: openPartnerToken,
  refreshesTokens: refreshesTokens,
  refreshAfterSeconds: refreshAfterSeconds,
  clientSigningKeyOf: clientSigningKeyOf,
  // The authorization request parameters fedAuthorizeParams may not name
  // (#565), for federation_sp.ts's request builder.
  RESERVED_AUTHORIZE_PARAMS: RESERVED_AUTHORIZE_PARAMS,
  PATHS: PATHS,
  ROLES: ROLES,
  ROLE_IDS: ROLE_IDS,
  PROTOCOLS: PROTOCOLS,
  PROTOCOL_IDS: PROTOCOL_IDS,
  MECHANISMS: MECHANISMS,
  MECHANISM_IDS: MECHANISM_IDS,
  // WHICH PEOPLE A PARTNER MAY ASSERT (#109).
  SUBJECT_POLICIES: SUBJECT_POLICIES,
  SUBJECT_POLICY_IDS: SUBJECT_POLICY_IDS,
  DEFAULT_SUBJECT_POLICY: DEFAULT_SUBJECT_POLICY,
  subjectPolicyRow: subjectPolicyRow,
  subjectPolicyOf: subjectPolicyOf,
  isWebAddress: isWebAddress,
  subjectPatternProblem: subjectPatternProblem,
  subjectPatternMatches: subjectPatternMatches,
  SCHEMA: SCHEMA,
  protocolRow: protocolRow,
  mechanismRow: mechanismRow,
  roleRow: roleRow,
  familyOf: familyOf,
  setDirectory: setDirectory,
  // The people a partner's subjects are linked to (#109); see their header.
  federatedPerson: federatedPerson,
  peopleLinkedBy: peopleLinkedBy,
  peopleByMail: peopleByMail,
  linkedThrough: linkedThrough,
  provisionedCount: provisionedCount,
  provisionCapOf: provisionCapOf,
  provisionIdleMinutesOf: provisionIdleMinutesOf,
  applyFederatedGroups: applyFederatedGroups,
  idleCandidates: idleCandidates,
  plannedPersonDn: plannedPersonDn,
  writeFederationLink: writeFederationLink,
  attributesFor: attributesFor,
  recordFromAttributes: recordFromAttributes,
  idProblem: idProblem,
  boolOf: boolOf,
  boolText: boolText,
  list: list,
  get: get,
  count: count,
  inRole: inRole,
  // A partner's Shared Signals (#373, #374).
  SIGNAL_FIELDS: SIGNAL_FIELDS,
  signsIn: signsIn,
  consumerProvidersOn: consumerProvidersOn,
  categoryOf: consumerProviders.categoryOf,
  signalsEnabled: signalsEnabled,
  signalsIssuerOf: signalsIssuerOf,
  signalsCredentialOf: signalsCredentialOf,
  signalsReadinessOf: signalsReadinessOf,
  containerDn: containerDn,
  maxRelationships: maxRelationships,
  fieldsForRole: fieldsForRole,
  editableFields: editableFields,
  readinessOf: readinessOf,
  isEnabled: isEnabled,
  isUsable: isUsable,
  signInOptions: signInOptions,
  // How one relationship is described on a page somebody chooses from. Read by
  // authn.js's broker branch as well as by signInOptions(), so the broker's
  // one button and the chooser's describe a relationship the same way.
  optionOf: optionOf,
  // THE BROKER HALF. `identityProviderFor()` finds the relationship a partner
  // asking this service to authenticate somebody is registered under,
  // `authenticationFor()` says what that relationship wants done about it, and
  // `usableServiceProvider()` is the four checks both this module and
  // authn.js's federationFor() make on a relationship id somebody typed. All
  // three are read by authn.js's mechanismFor() and by nothing else.
  usableServiceProvider: usableServiceProvider,
  // The same four checks over a LIST, keeping the unusable ones so the caller
  // can print what is wrong with each. See its header for why that is not a
  // map-and-filter at the call site.
  usableServiceProviders: usableServiceProviders,
  identityProviderFor: identityProviderFor,
  authenticationFor: authenticationFor,
  // The identity-provider half, and the one function on the ISSUING path. See
  // the header: it is consulted by admin_stats.js at its two existing funnels
  // and by nothing else.
  releaseFilterFor: releaseFilterFor,
  recordUnmapped: recordUnmapped,
  mergeUnmapped: mergeUnmapped,
  unmappedOf: unmappedOf,
  create: create,
  update: update,
  // ENCRYPTION TO THIS SERVICE (#168): the vocabulary, the policy a record's
  // four fields mean, and the key table's one writer.
  ENCRYPTING_PROTOCOLS: ENCRYPTING_PROTOCOLS,
  ENCRYPTION_KEY_TYPES: ENCRYPTION_KEY_TYPES,
  XML_KEY_MANAGEMENT: XML_KEY_MANAGEMENT,
  JOSE_KEY_MANAGEMENT: JOSE_KEY_MANAGEMENT,
  MANAGEMENT_FOR_KEY: MANAGEMENT_FOR_KEY,
  JOSE_ONLY_KEY_TYPES: JOSE_ONLY_KEY_TYPES,
  XML_CONTENT_ENCRYPTION: XML_CONTENT_ENCRYPTION,
  JOSE_CONTENT_ENCRYPTION: JOSE_CONTENT_ENCRYPTION,
  REFUSED_ALGORITHMS: REFUSED_ALGORITHMS,
  encrypts: encrypts,
  encryptionFamilyOf: encryptionFamilyOf,
  encryptionPolicyOf: encryptionPolicyOf,
  encryptionKeysOf: encryptionKeysOf,
  encryptionKeyView: encryptionKeyView,
  currentEncryptionKeyOf: currentEncryptionKeyOf,
  encryptionRequired: encryptionRequired,
  responseTypeOf: responseTypeOf,
  responseTypeParts: responseTypeParts,
  discovers: discovers,
  asksUserinfo: asksUserinfo,
  registers: registers,
  webFingers: webFingers,
  DISCOVERED_FIELDS: DISCOVERED_FIELDS,
  writeEncryptionKeys: writeEncryptionKeys,
  clientCertificateOf: clientCertificateOf,
  clientCertificateEvidence: clientCertificateEvidence,
  writeClientCertificate: writeClientCertificate,
  remove: remove,
  recordUse: recordUse,
  recordFailure: recordFailure,
  // THE PER-APPLICATION HALF, read by `/admin/federation` and by the map beside
  // it. `applicationUse()` is what HAS happened, parsed off the entry;
  // `applicationsUsing()` is what is CONFIGURED to happen, read off the two
  // registers — and the map needs both, because an application configured for a
  // partner and never used is a state only the second one can show.
  applicationUse: applicationUse,
  applicationsUsing: applicationsUsing,
  // Exported for the same reason `usableServiceProvider()` is: `authn.js`
  // decides the pair and this decides whether it may be recorded, and a second
  // implementation of "is this application configured for that relationship"
  // would be the one that disagreed on the broker case.
  applicationConfiguredFor: applicationConfiguredFor,
  maxApplicationUse: maxApplicationUse
};
