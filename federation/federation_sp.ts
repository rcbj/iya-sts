// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_sp.ts
//
// ===========================================================================
// THIS SERVICE AS A SERVICE PROVIDER: CONSUMING WHAT SOMEBODY ELSE ISSUED.
//
//   GET  /federation                 what all of this is, and every configured
//                                    relationship, for somebody who clicked the
//                                    link.
//   GET  /federation/login/{id}      START. Sends the browser to the partner —
//                                    an <AuthnRequest> on a binding, an
//                                    inter-site transfer URL, wa=wsignin1.0, or
//                                    an OAuth 2.0 authorization request.
//   GET|POST /federation/acs/{id}    FINISH. The assertion consumer service,
//                                    the WS-Federation wreply and the OAuth 2.0
//                                    redirect_uri, all on one path — see
//                                    decision 2.
//   GET  /federation/link/{handle}   Where link-at-first-sign-in's LOCAL
//                                    sign-in returns (#109): the partner named
//                                    an existing person whose account is not
//                                    linked to its subject, the person signed
//                                    in here as themselves, and this records
//                                    the link and finishes the sign-in.
//   GET  /federation/metadata/{id}   THIS SERVICE'S OWN SAML metadata for that
//                                    partner, so the partner can be configured
//                                    without anybody typing five URLs.
//
// A PARTNER'S SIGN-OUT (#167) is `federation_slo.ts`'s: /federation/slo/{id},
// /federation/backchannel-logout/{id} and /federation/frontchannel-logout/
// {id}. What THIS module keeps for it is what a sign-in learns about the
// partner's session — partnerSessionOf(), sessionBoundOf() — and the ACS's
// refusal of a sign-out sent to it (STS-FED-0024), which now names the path
// that consumes one.
//
// ---------------------------------------------------------------------------
// THIS IS THE MODULE WHERE THE SERVICE'S USUAL POSTURE IS INVERTED, AND EVERY
// REFUSAL IN IT IS DELIBERATE.
//
// Everywhere else here, a check that fails is a check this service chose to
// make and could have skipped: `/oauth2/token` mints a token for any username,
// `/saml2/sso` answers any entityID, every LDAP bind succeeds. Read this file
// expecting that and every refusal below looks like something to relax.
//
// It is the opposite. **What arrives at `/federation/acs/{id}` is an
// unauthenticated HTTP request that claims to be a person.** The only thing
// separating "alice signed in at the partner" from "somebody POSTed some XML"
// is the signature check against `fedSigningCertificate`, and the session that
// comes out of it is the SAME session `/oauth2/authorize`, `/wsfed`, `/saml2`
// and `/admin` all read. A permissive version of this endpoint is not a
// permissive mock — it is an authentication bypass for every protocol in the
// process.
//
// So: **nothing here is skipped, and nothing here is configurable to be
// skipped.** Where a check CAN be relaxed it is a per-relationship attribute
// with its own name and its own sentence on the page (`fedAllowUnsolicited` is
// the only one), never a global setting and never a default.
//
// ---------------------------------------------------------------------------
// SIX DECISIONS THAT ARE NOT OBVIOUS FROM THE SPECIFICATIONS.
//
// 1. **THE PERSON IS AUTHENTICATED THROUGH `authn.js`, NOT HERE.** This module
//    never writes a session cookie. It ends by calling `authn.startSession()`,
//    the same function the sign-in screen calls, which is what makes a
//    federated identity work in every protocol this service speaks without any
//    of them being told federation exists. A session store of this module's own
//    would have been the second store this repository refuses everywhere else,
//    and it would have been the one `/admin/users` could not see.
//
//    The consequence worth stating: a federated sign-in produces a session
//    whose `amr` is `federated` FIRST — the one thing this service did, which
//    was verify a partner's signature — followed by whatever the PARTNER said
//    it did (since 2026-09-12; see federatedAmr()). Where the partner said
//    nothing, the amr is `["federated"]`, which is not an RFC 8176 value and
//    deliberately is not one: inventing `pwd` because a partner probably used
//    a password would put a factor in a token that nobody performed.
//
// 2. **ONE PATH RECEIVES ALL FIVE PROTOCOLS, and it is
//    `/federation/acs/{id}`.** A SAML assertion consumer service, a
//    WS-Federation `wreply` and an OAuth 2.0 `redirect_uri` are three names for
//    "where the answer comes back", and the relationship id in the path already
//    says which protocol is expected. Five paths would mean five URLs to
//    configure at the partner and four ways to configure the wrong one — and
//    the failure of configuring the wrong one is a 404 in a browser after a
//    successful sign-in somewhere else, which is the least diagnosable failure
//    this feature could have.
//
// 3. **THE REQUEST CONTEXT IS SERVER-SIDE AND THE PARTNER CARRIES ONLY A
//    HANDLE.** `RelayState`, `wctx` and `state` all carry one opaque id, and
//    everything about the flow — the `<AuthnRequest>` ID an assertion must
//    answer, the OAuth `nonce` (its digest, #2866), the PKCE verifier, and
//    WHERE THE PERSON WAS GOING — lives in a Map here. Putting the return
//    URL in the parameter instead would be an open redirect operated by
//    whoever can forge a RelayState, which is everybody.
//
// 4. **THE RETURN IS ALWAYS A PATH ON THIS SERVICE.** `returnTo` is validated
//    the way `authn.beginAuthentication()` validates its own — it must start
//    with a single `/` — and it is stored server-side besides. Both, because
//    they fail differently: the check catches a caller's bug and the storage
//    catches an attacker.
//
// 5. **THE ID TOKEN IS VERIFIED WITH THE RELATIONSHIP'S KEYS AND NOTHING
//    ELSE.** No `alg: none`, no HMAC where an RSA key was configured, no
//    unverified decode used for anything but choosing WHICH key. That last one
//    is `client_auth.js`'s rule about an unverified `sub` and it is the same
//    rule: an unverified value may SELECT, it may never ESTABLISH.
//
// 6. **A FAILURE IS SHOWN, RECORDED AND NOT REDIRECTED.** Every refusal draws a
//    page naming the check that failed and writes `fedLastError` on the
//    relationship. It does NOT bounce the browser back to wherever it came from
//    with an error parameter — the person's sign-in has already succeeded at
//    the partner, so the interesting question is entirely "what did this
//    service dislike about the answer", and that question is unanswerable from
//    a redirect that has thrown the detail away.
//
// ---------------------------------------------------------------------------
// WHERE IT SITS IN THE REQUIRE ORDER AND THE ROUTE ORDER (rule 1).
//
// **AFTER `authn/authn.ts`**, and it is the same dependency `saml2_sso.ts` has
// and stronger than WS-Federation's: it has no sign-in screen of its own and it
// calls `startSession()` directly. It must also be after
// `common/applications.js` is loadable, which it is everywhere, and it requires
// `federation.js`, `federation_map.ts` and `federation_http.ts` — all three
// libraries that register nothing.
//
// It does NOT require `ldap_server.js` and must never: that module is near the
// end of the order because requiring it pulls every `/ldap` route into the
// router, and this module's routes would then sit behind them. The directory
// is reached the way every other module reaches it — through the identity
// funnel, which this module gets to by way of `authn.startSession()` rather
// than by calling `stats.recordAuthentication()` itself. That is not merely
// tidiness: calling both produced TWO authentication records for one federated
// sign-in, which is what `startSession()`'s sixth argument exists to prevent.
// That argument is unchanged by #50's R1: `ldap_server.js` is still
// JavaScript, and still registers its routes when it is required.
// `providerLinkLimit` requires it only after identity linking is on, and
// only once the stack has already loaded the directory, so that require
// is a cache hit and moves no route.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `FederationSp` takes every module of this service it reads — and
// each helper it used to destructure — through its constructor as
// `FederationSpDeps`, and its four endpoints are registered by
// `registerRoutes(app)`. node's `zlib`, `jsonwebtoken` and xmldom are
// libraries and are used directly; node's `crypto` is not, since #453 — every
// digest, random value and key goes through `common/crypto.js`. Since #50's
// R2 the composition root builds the instance; the module's old names are
// FACADES forwarding to it, for the modules and tests that require it by
// them, and a process without the root builds a default at load. Loading
// the module registers NOTHING (#50, R1): the module exports
// `registerRoutes(app)`, and `common/protocol_stack.ts` calls it at the
// point in the route order where requiring this module used to register the
// routes (rule 1).
// ---------------------------------------------------------------------------

import certificateTrust = require('../common/certificate_trust');
import ScriptIntegrity = require('../common/script_integrity');
import RedirectNotice = require('../common/redirect_notice');
import zlib = require('zlib');
import AtprotoClient = require('./atproto_client');
import FapiClient = require('./fapi_client');
// RFC 9068's header rule, read through the one library this service's own
// resource servers use (#2980), so `at+jwt` has one spelling here. A leaf:
// it requires only `common/` modules and `authorization_servers.ts`.
import jwtAccessTokens = require('../oauth-oidc/jwt_access_token');
import xmldom = require('../common/xml_parser');
// One signer and one verifier for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
// The post-quantum JOSE names an AKP partner key may name (#2685). A leaf.
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');

import app = require('./../common/app');
import config = require('./../common/config');
import applications = require('./../common/applications');
import authn = require('./../authn/authn');
import federation = require('./federation');
import fedMap = require('./federation_map');
import fedHttp = require('./federation_http');
// The consumer provider profiles (#565): a leaf.
import consumerProviders = require('./consumer_providers');
// The once-ever history (rule 3ae), for a provider's notification (#565).
import usedAssertions = require('./../common/used_assertions');
// THE ERROR CODES. Every refusal here is a SECURITY refusal, so each check has
// a code of its own, marked on the response before refuse() draws the page —
// the code is never on the page. And the audit log, for the one failure that
// does not refuse: an optional UserInfo call that did not answer.
import errorCodes = require('./../common/error_codes');
// A library (rule 3) that registers no route: the revocation check
// `fedSigningCertificate` gets when it has verified a response. See
// `signerStillAccepted()`.
import revocationStatus = require('./../common/revocation_status');
import audit = require('./../common/audit');
// For the context store below only. `realms.js` requires config.js and
// error_codes.js and nothing else here, so it registers no route and cannot
// join a cycle — rule 3m.
import realms = require('./../common/realms');
import scheduler = require('./../cluster/scheduler');
// ONE REFRESH OF A HELD TOKEN AT A TIME (run 28, 2026-11-14): the atomic
// "once" the partner refresh claims each held token's state through, so two
// runs of the job that overlap do not both present it. A library that
// registers nothing and reaches `persistence.js` lazily, so it closes no
// cycle.
import clusterClaims = require('./../cluster/cluster_claims');
import remoteIntents = require('../persistence/remote_intents');
// The configured XML signature algorithms, for a signed outbound AuthnRequest.
// A leaf in saml/ that registers nothing — the same answer every SAML signer in
// this service reads, so a partner verifying our request and our assertions is
// told one algorithm. See saml/document_settings.ts.
import documentSettings = require('./../saml/document_settings');
import AssertionSubject = require('./../saml/assertion_subject');
import helpers = require('./../common/helpers');
// One federation-link read, by the domain field, so the stored spelling
// is not a second reader (#1395).
import DomainMap = require('./../common/domain_map');
import InstanceSlot = require('./../common/instance_slot');
// THE LANGUAGE A PAGE IS DRAWN IN (#539): a library and a leaf, so it moves
// no route and closes no cycle. Only the pages a PERSON passes through use it
// — the outbound hand-off and the signed-in page — and, since #1327, the
// refusals drawn here.
import PageLocale = require('./../common/page_locale');
// THE ONE ERROR PAGE (#1327): a refusal drawn here — the assertion consumer
// service's, and any other not on the federation surface — is
// `common/error_page.ts`'s. A library: it requires `audit`, `realms`,
// `helpers` and the page's language, none of which requires this module.
import ErrorPage = require('./../common/error_page');
// A parameter given more than once (#3041): a leaf over `helpers` and
// `mode`, so it closes no cycle and moves no route.
import ProtocolRepeats = require('./../common/protocol_repeats');
// THE FEDERATION PAGES' SHELL (#580): the landing page, and what the login
// and linking endpoints say, drawn in the browser.
import FederationPages = require('./federation_pages');
// WHICH PEOPLE A PARTNER MAY ASSERT (#109). `mode.js` answers whether a name
// match is allowed at all; `federation_links.ts` is the link's format, a
// static utility class; the console roster (`admin_rbac.ts`, built by the
// composition root before this module) and `roles.js` say who is an
// administrator a partner may not sign in. All four are libraries that
// register nothing and require nothing here back.
import mode = require('./../common/mode');
import links = require('./federation_links');
// A partner's block on a person (#373): a leaf store the receiver writes.
import fedBlocks = require('./federation_blocks');
import rbac = require('./../admin-ui/admin_rbac');
import roles = require('./../common/roles');
// A PARTNER'S ENCRYPTED ASSERTION OR ID TOKEN (#168): the key it is encrypted
// to and the policy it is decrypted under. A static utility class that
// registers no route and requires nothing here back.
import fedEncryption = require('./federation_encryption');
// A FAPI 1.0 ADVANCED RELATIONSHIP'S TLS CLIENT CERTIFICATE (#931): what
// its token, refresh and UserInfo requests present (RFC 8705). A static
// utility class that registers no route; requiring it registers the
// scheduler job `federation.client-certificate-renew`.
import fedClientCert = require('./federation_client_certificate');
// THE IDLE SWEEP (#358). Requiring it registers `federation.provision-idle`;
// the module offers no route. A second register below is the guard's no-op
// when this file is what loaded it.
import fedProvision = require('./federation_provision');
// A FLOW'S HANDLE NAMES THE CELL THAT HOLDS IT (#98 D10): stamped when it is
// minted (putContext()), read where a partner's answer arrives (consume()).
// Libraries that register no route.
import cellLocator = require('./../common/cell_locator');
import cellPlacement = require('./../common/cell_placement');
import cells = require('./../common/cells');
import cellRouting = require('./../common/cell_routing');
// A refusal as a catalog sentence (#2006): a leaf library.
import Sentence = require('./../common/sentence');
import HttpStatus = require('../common/http_status');

const { DOMParser, XMLSerializer } = xmldom;

type Helpers = typeof helpers;

// Everything this module reads of the rest of the service. The helpers are
// named one by one, as the module destructured them.
interface FederationSpDeps {
  config: typeof config;
  applications: typeof applications;
  authn: typeof authn;
  federation: typeof federation;
  fedMap: typeof fedMap;
  fedHttp: typeof fedHttp;
  errorCodes: typeof errorCodes;
  revocationStatus: typeof revocationStatus;
  audit: typeof audit;
  realms: typeof realms;
  documentSettings: typeof documentSettings;
  stsCrypto: typeof stsCrypto;
  log: Helpers['log'];
  logArtifact: Helpers['logArtifact'];
  STS: Helpers['STS'];
  xmlEscape: Helpers['xmlEscape'];
  firstByLocal: Helpers['firstByLocal'];
  textByLocal: Helpers['textByLocal'];
  iso: Helpers['iso'];
  baseUrlOf: Helpers['baseUrlOf'];
  ownAudiences: Helpers['ownAudiences'];
  jsonFromB64u: Helpers['jsonFromB64u'];
  randomId: Helpers['randomId'];
  parseBody: Helpers['parseBody'];
  subjectForName: Helpers['subjectForName'];
  hasSubjectResolver: Helpers['hasSubjectResolver'];
  mode: typeof mode;
  links: typeof links;
  rbac: typeof rbac;
  roles: typeof roles;
  fedEncryption: typeof fedEncryption;
  // An OP discovered through an OpenID Federation (#134), LAZILY: `oidfed/`
  // is loaded after this module (14b) and reads it back for its RP metadata.
  oidfedRp: () => any;
}

// The express app's registration methods, as `registerRoutes()` uses them.
interface RouteRegistrar {
  get(path: string, ...handlers: any[]): unknown;
  post(path: string, ...handlers: any[]): unknown;
}

// READ FROM THE REGISTER rather than written here, and the header of PATHS over
// there says why: the console has to print these URLs and may not require this
// module, so one copy in the library both sides reach is the only arrangement
// in which the page and the router cannot disagree.
const BASE_PATH = federation.PATHS.base;
const LOGIN_PATH = federation.PATHS.login;
const ACS_PATH = federation.PATHS.acs;

// OpenID Authentication 2.0 (#746). A SteamID is seventeen digits, and Steam's
// documentation writes this address both ways round, so both are read.
const OPENID2_NS = 'http://specs.openid.net/auth/2.0';
const STEAM_CLAIMED_ID =
  /^https?:\/\/steamcommunity\.com\/openid\/id\/([0-9]{17})$/;
import FederationProperties = require('./properties');
const STEAM_NONCE_KEEP_MS = FederationProperties.STEAM_NONCE_KEEP_MS;

// The most a compressed profile may open to (`queryTokenProfile()`, #746).
const PROFILE_OPENED_MAX = FederationProperties.PROFILE_OPENED_MAX;
const METADATA_PATH = federation.PATHS.metadata;
const LINK_PATH = federation.PATHS.link;
// The inter-cell operation that asks whether a resident carries a partner's
// link (#98 D9): see FederationSp.homeOfSubject().
const LINK_HOME_OP = 'federation-link-home';
// A partner's sign-out (#167), served by `federation_slo.ts`; named here too
// because the ACS points at it and the metadata publishes it.
const SLO_PATH = federation.PATHS.slo;

// The `via` of the local sign-in link-at-first-sign-in asks for (#109): the
// pending record's `protocol`, which `authn.ts` writes onto the session's
// authentication event. The linking step reads it back to know the sign-in it
// is shown was made through ITS screen, as the person, just now.
const LINK_VIA = 'Federation link';
// WHERE A STEP-UP AFTER A PARTNER RETURNS (#565), and what its local second
// factor is recorded as, for the step-up endpoint to recognise.
const STEPUP_PATH = federation.PATHS.stepup;
const STEPUP_VIA = 'Federation step-up';
// WHERE A CONSUMER NEWCOMER GIVES WHAT THE PROVIDER DID NOT SEND (#565,
// rcbj's decision 2 on #729): the values this realm's attribute policy
// requires of every person, asked for on a short form of the federation
// surface before the account is created. Five tries at one form, and a value
// is at most 256 characters, as `person_editor.ts` holds a create's values to
// the attribute's own rules besides.
const PROFILE_PATH = federation.PATHS.profile;
const PROFILE_MAX_ATTEMPTS = FederationProperties.PROFILE_MAX_ATTEMPTS;
const PROFILE_VALUE_MAX = FederationProperties.PROFILE_VALUE_MAX;
// The shape of an address a person types (`ldap/person_editor.ts`'s).
const PROFILE_EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// A control character, never in a value a person types.
const PROFILE_CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
// HOW OLD A PROVIDER NOTIFICATION WITH NO `exp` MAY BE (#565): its `iat`
// bounds it instead, and the once-ever history keeps it that long. A day,
// which covers a provider's own retries.
const NOTIFICATION_MAX_AGE_S = FederationProperties.NOTIFICATION_MAX_AGE_S;
// THE INTER-CELL OPERATION A PROVIDER'S NOTIFICATION IS FANNED OUT WITH
// (#727): each peer removes the links it holds for the subject. See
// applyNotification().
const PEER_NOTIFICATION_OP = 'federation-provider-notification';
// What a notification can lead to: the types that remove a link, and the
// ones only recorded.
const UNLINKING_NOTIFICATIONS = ['consent-revoked', 'account-delete'];

// THE BROWSER THAT STARTED A LINKING SIGN-IN (#109). A cookie carrying a
// random value whose SHA-256 is on the context, so the linking step is
// completed only in the browser the partner's response arrived in. Without
// it the step would be account-linking CSRF: somebody signs in at the partner
// as themselves under a name they chose, hands the victim the sign-in screen's
// URL, and the victim's own password links the attacker's partner account to
// the victim's.
const LINK_COOKIE = 'sts_fed_link';

// THE NONCE A CONTEXT SHOWS AN OLDER NODE (#2866). This build keeps only
// `nonceDigest`; a node of the build before reads `context.nonce`, and checks
// the ID Token's nonce (and Discourse's echo) only when that member is set.
// So every context this build writes carries this value as `nonce`: an older
// node then expects a nonce and compares the partner's against this, which no
// request has ever sent, so it refuses instead of skipping the check. This
// build never sends it and never checks against it (`expectsNonce()`,
// `nonceMatches()`). It is a fixed string, not a secret: it is a value no
// sign-in can present, not one a sign-in must keep from anybody.
const NONCE_DIGEST_ONLY = 'sts:nonce-kept-as-a-digest (#2866)';

// THE PER-FLOW COOKIE OF #1497 (`bindFlowToBrowser()`), AND HOW MANY ONE
// BROWSER MAY HOLD (#2139, ASVS 5.0.0 4.2.5). Each start sets a new cookie
// that lives as long as the context; until #2139 none was ever cleared, so
// repeated starts grew the Cookie header toward node's 16 KiB limit and the
// browser was then answered 431 everywhere on this host until the cookies
// expired. The cookie is now cleared when the flow's answer arrives
// (`releaseFlowCookieAtAnswer()`), and a start that finds this many live in
// the browser already clears the OLDEST as it sets the new one.
//
// CLEARING THE OLDEST, NOT REFUSING THE START, because the cookies still live
// at a start are almost all ABANDONED flows — a tab closed at the partner, a
// back button, a partner that never answered — and refusing would lock the
// person out of federated sign-in for up to `federation.requestTtlMin`, which
// is the failure #2139 is about. Eight is far more than anybody signs in
// with at once (two tabs is two), so evicting the eighth-oldest breaks only
// a flow seven newer starts have overtaken; its answer is then refused as
// from another browser (STS-FED-0237) and the person starts again. Eight
// cookies are about 600 bytes of header.
const FLOW_COOKIE_PREFIX = 'sts_fed_flow_';
const MAX_LIVE_FLOW_COOKIES = FederationProperties.MAX_LIVE_FLOW_COOKIES;
// The width of the start time, base 36, at the front of a flow cookie's
// name after the prefix: what orders the cookies by age. Nine digits hold
// every millisecond until the year 5188.
const FLOW_COOKIE_TIME_WIDTH = FederationProperties.FLOW_COOKIE_TIME_WIDTH;

const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const NS_MD = 'urn:oasis:names:tc:SAML:2.0:metadata';
const NS_SAMLP11 = 'urn:oasis:names:tc:SAML:1.0:protocol';
const BINDING_REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';
const BINDING_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const STATUS_SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
const CONFIRMATION_BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';

// ---------------------------------------------------------------------------
// THE REQUEST CONTEXTS. See decision 3.
//
// Keyed by the handle that rides on RelayState / wctx / state. Capped and swept
// on every write, because the key is minted here but the MAP is written to by
// anybody who can reach `/federation/login/{id}` — which, unlike the rest of
// this module, needs no configuration at all to reach.
// ---------------------------------------------------------------------------
//
// PER TRUST REALM since 2026-08-25. A relationship is an entry in the realm's
// own `ou=federations` and `/federation/acs/{id}` verifies against the
// certificate configured on it, so a context minted while `acme` was ambient
// being spendable at the DEFAULT realm's assertion consumer service would let a
// flow that began in one realm finish in another — on the one surface here
// where a missing check is an authentication bypass rather than a fidelity bug.
// Nothing legitimate crossed: a handle is minted and spent inside one flow, and
// a flow carries its realm in every URL it uses.
//
// THE CAP IS NOW PER REALM, which is the one thing to weigh rather than assume:
// MAX_CONTEXTS in flight in each realm rather than 500 for the process. That is
// deliberate — the cap is here so that anybody who can reach
// `/federation/login/{id}` cannot grow this map without limit, and a shared cap
// would have let one realm's flood evict another realm's in-flight sign-ins,
// which is the denial of service the cap exists to bound arriving through the
// door it was meant to close.
//
// **KEYED BY `credentialDigest(handle)`, AND THE HANDLE IS NOT IN THE ROW
// (#614).** The handle is the flow's bearer — whoever presents it as a
// RelayState, wctx or state spends the context — and the store only looks it
// up and spends it, so it holds the digest, computed when the handle is minted
// and again when it comes back. The two callers that build an authorization
// request from a context just stored are handed the handle beside it
// (`heldContext()`), and `takeContext()` answers the record with the handle
// it was asked for put back on. A row of the old shape is simply not found.
const contexts = realms.map({ persist: 'federation_sp.contexts',
                              retain: 'age',
                              // #333: the context's `expires`, ms.
                              expiresAt: realms.expiryField('expires', 1) });

// A PARTNER'S REFRESH TOKEN, HELD FOR ONE SESSION (#930, rcbj's decision on
// #930): keyed by the session's id, the token sealed, with the issuer and
// subject the session started with and when the next refresh is due. Per
// realm and persisted, as the session it serves is; an entry whose session
// is gone is dropped by the job that reads it, so the token dies with the
// session. Only a relationship with fedRefreshTokens on writes here.
const partnerRefresh = realms.map({ persist: 'federation_sp.partnerRefresh' });

// WHAT A SELF-REGISTRATION REGISTERED (#2737): keyed by relationship id,
// the client_id and issuer it was made for and what the client's signing
// depends on (`registeredSigning()`), so a sign-in after the relationship's
// algorithm or key changed registers again. Per realm and persisted, as the
// relationship is; `ensureRegistered()` argues why it is not an attribute.
const registrations = realms.map({ persist: 'federation_sp.registrations' });
// The kind of remote act a registration is (`persistence/remote_intents.js`).
const REGISTRATION_INTENT = 'federation.registration';
// How long a registration's claim is held (`ensureRegistered()`): longer
// than a registration and the change log's window, so a second request or
// node that read the old client finds the claim, not a second registration.
const REGISTRATION_CLAIM_MS = FederationProperties.REGISTRATION_CLAIM_MS;
// How long a request waits for the registration another one claimed, and
// how often it looks.
const REGISTRATION_WAIT_MS = FederationProperties.REGISTRATION_WAIT_MS;
const REGISTRATION_POLL_MS = FederationProperties.REGISTRATION_POLL_MS;
const PARTNER_REFRESH_JOB = 'federation.partner-refresh';
// How long the claim on one held token's state is kept (refreshOnce()):
// longer than a refresh can take — a token request, the partner's keys and
// UserInfo, each under its own timeout — and short enough that a token a
// dead run left unrefreshed is tried again within a few minutes.
const REFRESH_CLAIM_MS = FederationProperties.REFRESH_CLAIM_MS;

// ---------------------------------------------------------------------------
// PAGES. This module draws two: a refusal and an index. Both are plain HTML
// with no script — `app.js` sets `script-src 'none'` for the whole service and
// nothing here is the exception that needs relaxing, because the one page that
// posts a form (the outbound HTTP-POST binding) is a REAL form with a real
// submit button and no script at all.
//
// THAT IS THE DIFFERENCE FROM THE SCRIPTED PAGES elsewhere here (the root
// CLAUDE.md lists them), and it is worth the sentence so nobody adds another by
// analogy: the ones that auto-submit do so because the person has already
// decided and a click would be ceremony. This
// one is a person LEAVING THIS SERVICE for a foreign identity provider, which
// is exactly the moment a deliberate click is worth having — and it means the
// federation feature adds no CSP relaxation anywhere.
// ---------------------------------------------------------------------------
const STYLE = 'body{font-family:system-ui,Segoe ' +
  'UI,Helvetica,Arial,sans-serif;margin:2rem auto;max-width:52rem;' +
  'line-height:1.5;color:#111}h1{font-size:1.4rem}h2{font-size:1.05rem;' +
  'margin-top:1.6rem}code{background:#f4f4f5;padding:.1rem .3rem;' +
  'border-radius:3px;word-break:break-all}table{border-collapse:collapse;' +
  'width:100%;margin:.6rem 0}th,td{border:1px solid #ddd;padding:.35rem ' +
  '.5rem;text-align:left;font-size:.9rem;vertical-align:top}' +
  'th{background:#fafafa}.bad{color:#a00;font-weight:600}.ok{color:#060}' +
  '.note{color:#555;font-size:.9rem}button{font:inherit;padding:.5rem ' +
  '1rem;border:1px solid #333;background:#111;color:#fff;border-radius:4px;' +
  'cursor:pointer}ul{padding-left:1.2rem}' +
  // The language chooser, a collapsed row (#1289).
  'details.language-row{float:right;margin:0 0 .5rem 1rem}' +
  PageLocale.ROW_CSS;

// ---------------------------------------------------------------------------
// THE ASSERTION CONSUMER SERVICE'S ONE SCRIPT (#930), served at
// /federation/fragment.js: a fragment-encoded OpenID Connect response
// (Core 1.0 sections 3.2.2.5 and 3.3.2.5, the default of every response type
// carrying an ID Token or an access token) never reaches a server — the
// browser keeps what follows `#` — so the page answering the bare GET reads
// it and POSTs it back to the same address, where it is consumed exactly as
// a form_post one is. The root CLAUDE.md admits a script on a server-drawn
// page only where the page cannot work without one, and this is that case:
// no markup can read a URL fragment, so there is no submit button to fall
// back on (the OP iframe's arrangement). The fragment is removed from the
// address and the history entry before the post, so the ID Token is not left
// in the browser's back button. Only a relationship that chose `fragment`
// is ever answered with the page; every other one refuses the bare GET as it
// always did.
// ---------------------------------------------------------------------------
const FRAGMENT_SCRIPT = [
  '(function () {',
  '  var form = document.getElementById("fed-fragment");',
  '  var hash = String(window.location.hash || "").replace(/^#/, "");',
  '  if (!form || !hash) { return; }',
  '  hash.split("&").forEach(function (pair) {',
  '    if (!pair) { return; }',
  '    var at = pair.indexOf("=");',
  '    var name = at < 0 ? pair : pair.slice(0, at);',
  '    var value = at < 0 ? "" : pair.slice(at + 1);',
  '    var input = document.createElement("input");',
  '    input.type = "hidden";',
  '    input.name = decodeURIComponent(name.replace(/\\+/g, " "));',
  '    input.value = decodeURIComponent(value.replace(/\\+/g, " "));',
  '    form.appendChild(input);',
  '  });',
  '  if (window.history && window.history.replaceState) {',
  '    window.history.replaceState(null, "", window.location.pathname +',
  '                                window.location.search);',
  '  }',
  '  form.submit();',
  '})();',
  ''
].join('\n');

// ONE KIND FOR ALL FIVE PROTOCOLS, and it is a ROW ADDED TO `applications.js`'s
// KINDS rather than a reuse of one that was already there.
//
// The first version of this mapped each protocol onto the nearest existing
// kind — a SAML 2.0 partner became a `saml2-service-provider`, an OIDC one an
// `oauth2-client` — which was wrong in the way that is hardest to notice: every
// page drew it correctly, and every one of them said the foreign identity
// provider was a CLIENT of this service. It is the opposite. That list is
// closed on purpose, and its header says a kind outside it is recorded with a
// warning; the sanctioned way to say something new is a row, so there is one.
//
// The PROTOCOL is not lost by collapsing the five: it goes on the same record
// as `appProtocol`, which is where every other party's protocol goes.
const PARTNER_KIND = 'federation-identity-provider';

// ===========================================================================
// STARTING A FLOW.
// ===========================================================================

// ===========================================================================
// FINISHING A FLOW: the one path that receives all five protocols.
// ===========================================================================

/**
 * This service as a service provider: starting a sign-in at a federation
 * partner and consuming what the partner sends back, in five protocols, on one
 * assertion consumer service path per relationship.
 *
 * Nothing is accepted unless it verifies against what the relationship was
 * configured with, in every mode.
 */
// How much older than the request a partner's authentication may be.
const FRESH_SIGN_IN_SKEW_S = FederationProperties.FRESH_SIGN_IN_SKEW_S;

class FederationSp {
  /**
   * The path of the federation index page, `/federation`.
   */
  static readonly BASE_PATH = BASE_PATH;
  /**
   * The path that starts a sign-in at a partner (`/{id}` appended).
   */
  static readonly LOGIN_PATH = LOGIN_PATH;
  /**
   * The assertion consumer service path, which receives all five protocols
   * (`/{id}` appended).
   */
  static readonly ACS_PATH = ACS_PATH;
  /**
   * The path of this service's SAML metadata for a partner (`/{id}` appended).
   */
  static readonly METADATA_PATH = METADATA_PATH;
  /**
   * The path link-at-first-sign-in's local sign-in returns to (`/{handle}`
   * appended).
   */
  static readonly LINK_PATH = LINK_PATH;
  /**
   * The `via` of the local sign-in link-at-first-sign-in asks for.
   */
  static readonly LINK_VIA = LINK_VIA;

  /**
   * Builds the service provider over the given dependencies.
   *
   * @param deps - the modules it uses, with `oidfedRp` reached lazily
   */
  constructor(private readonly deps: FederationSpDeps) {
    deps.log.debug("Entering FederationSp.constructor().");
    deps.log.debug("Leaving FederationSp.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies the composition root passes, from the real
   * modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): FederationSpDeps {
    helpers.log.debug("Entering FederationSp.defaultDeps().");
    helpers.log.debug("Leaving FederationSp.defaultDeps().");
    return {
      config: config,
      applications: applications,
      authn: authn,
      federation: federation,
      fedMap: fedMap,
      fedHttp: fedHttp,
      errorCodes: errorCodes,
      revocationStatus: revocationStatus,
      audit: audit,
      realms: realms,
      documentSettings: documentSettings,
      stsCrypto: stsCrypto,
      log: helpers.log,
      logArtifact: helpers.logArtifact,
      STS: helpers.STS,
      xmlEscape: helpers.xmlEscape,
      firstByLocal: helpers.firstByLocal,
      textByLocal: helpers.textByLocal,
      iso: helpers.iso,
      baseUrlOf: helpers.baseUrlOf,
      ownAudiences: helpers.ownAudiences,
      jsonFromB64u: helpers.jsonFromB64u,
      randomId: helpers.randomId,
      parseBody: helpers.parseBody,
      subjectForName: helpers.subjectForName,
      hasSubjectResolver: helpers.hasSubjectResolver,
      mode: mode,
      links: links,
      rbac: rbac,
      roles: roles,
      fedEncryption: fedEncryption,
      oidfedRp: function (): any {
        return require('../oidfed/oidfed_rp');
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE ROUTES, in the order this module has always registered them.
  // -------------------------------------------------------------------------
  /**
   * Registers the login, assertion consumer service, link, metadata, JWKS and
   * index routes.
   *
   * @param app - the express app
   */
  registerRoutes(app: RouteRegistrar): void {
    const { log } = this.deps;
    log.debug("Entering FederationSp.registerRoutes().");
    // GET /federation/login/{id}
    app.get(LOGIN_PATH + '/:id', (req, res) => {
      return this.loginEndpoint(req, res);
    });
    // GET|POST /federation/acs/{id}
    app.get(ACS_PATH + '/:id', (req, res) => {
      return this.consume(req, res);
    });
    app.post(ACS_PATH + '/:id', (req, res) => {
      return this.consume(req, res);
    });
    // GET /federation/link/{handle} — where link-at-first-sign-in's local
    // sign-in returns (#109).
    app.get(LINK_PATH + '/:handle', (req, res) => {
      return this.linkEndpoint(req, res);
    });
    // GET /federation/stepup/{handle} — where a second factor asked for on
    // risk after a partner's answer returns (#565).
    app.get(STEPUP_PATH + '/:handle', (req, res) => {
      return this.stepUpEndpoint(req, res);
    });
    // GET|POST /federation/profile/{handle} — what a consumer provider's
    // newcomer is asked for before the account is created (#565, #729).
    app.get(PROFILE_PATH + '/:handle', (req, res) => {
      return this.profileEndpoint(req, res);
    });
    app.post(PROFILE_PATH + '/:handle', (req, res) => {
      return this.profileSubmit(req, res);
    });
    // POST /federation/notifications/{id} — a provider's signed
    // server-to-server notification (#565: Sign in with Apple).
    app.post(federation.PATHS.notifications + '/:id', (req, res) => {
      return this.notificationsEndpoint(req, res);
    });
    // GET /federation/metadata/{id}
    app.get(METADATA_PATH + '/:id', (req, res) => {
      return this.metadataEndpoint(req, res);
    });
    // GET|POST /federation/initiate-login/{id} — a sign-in the partner
    // starts (#930).
    app.get(federation.PATHS.initiateLogin + '/:id', (req, res) => {
      return this.initiateLoginEndpoint(req, res);
    });
    app.post(federation.PATHS.initiateLogin + '/:id', (req, res) => {
      return this.initiateLoginEndpoint(req, res);
    });
    // GET /federation/request/{id}/{handle} — a Request Object by
    // reference (#930).
    app.get(federation.PATHS.requestObject + '/:id/:handle', (req, res) => {
      return this.requestObjectEndpoint(req, res);
    });
    // GET|POST /federation/webfinger/{id} — a person's OpenID Provider
    // found from an identifier they type (#930).
    app.get(federation.PATHS.webfinger + '/:id', (req, res) => {
      return this.webfingerEndpoint(req, res);
    });
    app.post(federation.PATHS.webfinger + '/:id', (req, res) => {
      return this.webfingerEndpoint(req, res);
    });
    // GET /federation/fragment.js — the fragment page's script (#930).
    app.get(federation.PATHS.fragmentScript, (req, res) => {
      return this.fragmentScript(req, res);
    });
    // GET /federation/jwks/{id} — an OpenID Connect relationship's
    // encryption key (#168).
    app.get(federation.PATHS.atprotoClient + '/:id', (req, res) => {
      return this.atprotoClientEndpoint(req, res);
    });
    // GET /federation/client-metadata/{id} — an OpenID Connect
    // relationship's client, for a partner that reads it there (#3516).
    app.get(federation.PATHS.clientMetadata + '/:id', (req, res) => {
      return this.clientMetadataEndpoint(req, res);
    });
    app.get(federation.PATHS.jwks + '/:id', (req, res) => {
      return this.jwksEndpoint(req, res);
    });
    // GET /federation/pages.js — the script of the three pages above that
    // are this service's own (#580): the landing page, and what the login
    // and linking endpoints say.
    // ITS BYTES, FOR THE INTEGRITY VALUE THE SHELL'S TAG CARRIES (ASVS 5.0.0
    // 3.4.3, #2402): the same file this route serves.
    ScriptIntegrity.register(FederationPages.SCRIPT_PATH, () => {
      return FederationPages.bundle().raw;
    });
    app.get(FederationPages.SCRIPT_PATH, (req, res) => {
      return FederationPages.script(req, res);
    });
    // GET /federation
    app.get(BASE_PATH, (req, res) => {
      return this.indexEndpoint(req, res);
    });
    log.debug("Leaving FederationSp.registerRoutes().");
  }

  // `federation.maxContexts` since 2026-09-12; it was the constant
  // MAX_CONTEXTS,
  // 500. Read per use so the console can move it.
  private maxContexts() {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.maxContexts().");
    log.debug("Leaving FederationSp.maxContexts().");
    return Number(config.value('federation.maxContexts'));
  }

  // The longest `application` a context will carry. A client_id has no length
  // limit in any specification this service implements, and this value is
  // written into a directory attribute at the far end — so it is bounded where
  // it is accepted rather than where it is spent. It is generous: the longest
  // identifier anything here files an application under is a SAML entityID,
  // which is a URL. `federation.maxApplicationLength` since 2026-09-12; it was
  // the constant 256.
  private maxApplicationLength() {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.maxApplicationLength().");
    log.debug("Leaving FederationSp.maxApplicationLength().");
    return Number(config.value('federation.maxApplicationLength'));
  }

  private contextTtlMs() {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.contextTtlMs().");
    log.debug("Leaving FederationSp.contextTtlMs().");
    return config.value('federation.requestTtlMin') * 60 * 1000;
  }

  /**
   * Stores the context of a flow in flight and returns a handle for it; the
   * oldest context is dropped once `federation.maxContexts` are held.
   *
   * @param record - what the flow needs back when the response arrives
   * @returns the handle, `fed-` and a random value (stamped with this cell
   *   in a service deployed as cells)
   */
  putContext(record) {
    const { log, randomId, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.putContext().");
    // STAMPED WITH THE CELL THAT HOLDS IT (#98 D10): the context store is
    // the cell's, and a handle comes back — as a RelayState, a wctx, a
    // state, or `/federation/link/{handle}`'s path segment — at whichever
    // cell the browser reaches next. Twelve base64url characters: 40 in all,
    // inside the handle pattern's 64 and SAML's 80-byte RelayState.
    const handle = 'fed-' + cellLocator.stamp(randomId(18));
    const now = Date.now();
    contexts.forEach((value, key) => {
      if (value.expires < now) contexts.delete(key);
    });
    const cap = this.maxContexts();
    if (contexts.size >= cap) {
      // The OLDEST goes, and it is a sweep rather than a refusal because the
      // alternative is a login endpoint anybody can reach that stops working
      // for everybody once it is hit enough times. What is lost is one person's
      // in-flight sign-in, which fails as an unsolicited response and says so.
      let oldestKey = null;
      let oldestAt = Infinity;
      contexts.forEach((value, key) => {
        if (value.startedAt < oldestAt) {
          oldestAt = value.startedAt;
          oldestKey = key;
        }
      });
      if (oldestKey) {
        contexts.delete(oldestKey);
        log.warn('federation: ' + cap + ' sign-ins are in flight ' +
                 '(federation.maxContexts), so the oldest was dropped. ' +
                 'Whoever it belonged to will be told their response was ' +
                 'unsolicited, which is the truth as far as this service can ' +
                 'tell.');
      }
    }
    contexts.set(stsCrypto.credentialDigest(handle),
                 Object.assign({ startedAt: now,
                                 expires: now + this.contextTtlMs() },
                               record));
    // The handle is a one-time value: it is not written to the log, as it
    // is not stored (#614; the owner's rule restated on #2754).
    log.debug("Leaving FederationSp.putContext(). " + contexts.size +
              ' in flight.');
    return handle;
  }

  // ---------------------------------------------------------------------------
  // WHAT A COMPLETED SIGN-IN NEEDS OFF THE REQUEST CONTEXT, in one place.
  //
  // FIVE call sites build the result `completeSignIn()` is handed — one per
  // protocol, plus OAuth 2.0's two ways of learning who somebody is — and each
  // of them reads these fields off the context it holds. They were five copies
  // of `returnTo: (context && context.returnTo) || ''` until `application`
  // joined it, at which point the shape of the mistake became obvious: a sixth
  // field, or a sixth protocol, is five places to remember and one to forget. A
  // federated sign-in that succeeds and lands somebody on a page nobody asked
  // for is what a dropped `returnTo` looks like; a dropped `application` is a
  // count on /admin/federation/map that is quietly short.
  //
  // A MISSING CONTEXT IS NOT AN ERROR HERE. The SAML 1.1 unsolicited case has
  // no context at all (`fedAllowUnsolicited`), so both fields are empty and
  // both callers already behave correctly for that: the person lands on this
  // service's own "signed in" page, and no pair is counted because nothing said
  // what the sign-in was for.
  // ---------------------------------------------------------------------------
  // When the sign-in behind this step had to be a fresh one, in seconds, else 0.
  private reauthAskedAt(pendingStep: string): number {
    const { log, authn } = this.deps;
    log.debug("Entering FederationSp.reauthAskedAt().");
    const pending: any = /^[A-Za-z0-9_-]{1,64}$/.test(pendingStep)
      ? authn.pendingFor(pendingStep) : null;
    log.debug("Leaving FederationSp.reauthAskedAt().");
    return pending && pending.reauthentication
      ? Math.floor(Date.now() / 1000) : 0;
  }

  // A partner that was asked for a fresh sign-in and answered with an old one
  // is refused, because its answer would only send the person round again.
  private partnerIgnoredFreshSignIn(res): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationSp.partnerIgnoredFreshSignIn().");
    const locals = (res && res.locals) || {};
    const asked = Number(locals.fedReauthAskedAt || 0);
    const at = Number(locals.fedPartnerAuthAt || 0);
    log.debug("Leaving FederationSp.partnerIgnoredFreshSignIn().");
    return asked > 0 && at > 0 && at < asked - FRESH_SIGN_IN_SKEW_S;
  }

  private fromContext(context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.fromContext().");
    log.debug("Leaving FederationSp.fromContext().");
    return {
      returnTo: (context && context.returnTo) || '',
      application: (context && context.application) || '',
      // The sign-in screen's pending record, for a restart at the person's
      // home cell (#98 D9); '' in single-cell mode.
      authnPending: (context && context.authnPending) || '',
      // A CONNECT FROM THE PORTAL (#565): who is connecting, from which
      // sign-on session and browser, and where to go back to. Null for a
      // sign-in.
      connect: (context && context.connect) || null
    };
  }

  // Read AND SPEND. A context is good for one response, which is what makes a
  // replayed assertion fail the second time even where the partner's own replay
  // window has not closed. The SAML 1.1 case is the one that has no context at
  // all — see `fedAllowUnsolicited` — and it is handled by the caller rather
  // than by pretending there was one.
  /**
   * Reads and spends a flow's context: a context is good for one response.
   *
   * @param handle - the handle `putContext()` returned
   * @param kind - the kind of context wanted, '' for a sign-in; left out,
   *   any kind. One of another kind is neither answered nor spent, so a
   *   handle of one step cannot be used up, or used, at another's door
   * @returns the context, or null when there is none or it has expired
   */
  takeContext(handle, kind?: string) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.takeContext(). " +
              (handle ? 'A handle.' : 'No handle.'));
    const key = stsCrypto.credentialDigest(String(handle || ''));
    const record = contexts.get(key);
    if (!record) {
      log.debug("Leaving FederationSp.takeContext(). No such context.");
      return null;
    }
    if (kind !== undefined && String(record.kind || '') !== kind) {
      log.debug("Leaving FederationSp.takeContext(). Another kind.");
      return null;
    }
    contexts.delete(key);
    if (record.expires < Date.now()) {
      log.debug("Leaving FederationSp.takeContext(). It had expired.");
      return null;
    }
    log.debug("Leaving FederationSp.takeContext(). Found it.");
    return Object.assign({ handle: String(handle) }, record);
  }

  // A context just stored, read back WITHOUT spending it, with its handle
  // beside it (#614: the row holds no handle) — for the authorization
  // request that carries the handle as `state`.
  private heldContext(handle) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.heldContext().");
    const record = contexts.get(stsCrypto.credentialDigest(String(handle)));
    log.debug("Leaving FederationSp.heldContext().");
    return record ? Object.assign({ handle: String(handle) }, record) : null;
  }

  // `putContext()` and `heldContext()` both copy. A FAPI nonce learned after
  // the context was stored (#931) is written onto the map entry, which is
  // what `takeContext()` later returns.
  private rememberFapi(handle, fields) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.rememberFapi().");
    const held = contexts.get(
      stsCrypto.credentialDigest(String(handle || '')));
    if (held && fields) {
      Object.assign(held, fields);
    }
    log.debug("Leaving FederationSp.rememberFapi(). " + !!held);
  }

  // ---------------------------------------------------------------------------
  // THE NONCE OF A SIGN-IN, KEPT AS A DIGEST (#2866, rcbj's standing rule of
  // 2026-12-17: no token or one-time value is stored raw unless a
  // specification requires it). OpenID Connect Core 1.0 section 3.1.3.7 step
  // 11 asks only that the ID Token's nonce EQUAL the one sent, and section
  // 15.5.2 itself suggests keeping a value derived from it; DiscourseConnect
  // asks the same of its echo. So the nonce is made here, as the request
  // that carries it is built, sent once, and the context keeps
  // `credentialDigest()` of it and nothing else. A context written before
  // this change carries `nonce` raw, and is still checked, by its digest.
  //
  // The digest is written back with `contexts.set()` rather than onto the
  // object `get()` handed out, so that a store that persists the map
  // records it. A context that is not held — nothing to keep the digest on —
  // THROWS: a nonce that could not be checked must not be sent.
  //
  // ONE RAW COPY REMAINS, AND A SPECIFICATION REQUIRES IT: a Request Object
  // by reference (RFC 9101 section 5.2) is a signed JWT carrying every
  // parameter, the nonce among them, held until the partner fetches it once.
  // ---------------------------------------------------------------------------
  private issueNonce(context): string {
    const { log, randomId, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.issueNonce().");
    const key = stsCrypto.credentialDigest(String(
      (context && context.handle) || ''));
    const held = context && context.handle ? contexts.get(key) : null;
    if (!held) {
      log.debug("Leaving FederationSp.issueNonce(). No context.");
      throw new Error('federation: a nonce was asked for a sign-in whose ' +
                      'context is not held, so it could not be checked');
    }
    const nonce = 'n-' + randomId(16);
    const nonceDigest = stsCrypto.credentialDigest(nonce);
    contexts.set(key, Object.assign({}, held, { nonce: NONCE_DIGEST_ONLY,
                                                nonceDigest: nonceDigest }));
    context.nonce = NONCE_DIGEST_ONLY;
    context.nonceDigest = nonceDigest;
    log.debug("Leaving FederationSp.issueNonce().");
    return nonce;
  }

  // Whether a context expects a nonce at all: one was sent for it. The
  // value shown to older nodes is not one (`NONCE_DIGEST_ONLY`).
  private expectsNonce(context): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationSp.expectsNonce().");
    const expects = !!(context && (context.nonceDigest ||
      (context.nonce && context.nonce !== NONCE_DIGEST_ONLY)));
    log.debug("Leaving FederationSp.expectsNonce(). " + expects);
    return expects;
  }

  // Whether `presented` is the nonce this context's sign-in sent, by digest
  // and in constant time. A context of an older build holds it raw, and is
  // compared by its digest; the value shown to older nodes never matches,
  // because a context carrying it without a digest expects nothing.
  private nonceMatches(context, presented): boolean {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.nonceMatches().");
    if (!this.expectsNonce(context) || typeof presented !== 'string' ||
        !presented) {
      log.debug("Leaving FederationSp.nonceMatches(). Nothing to match.");
      return false;
    }
    const held = String(context.nonceDigest ||
                        stsCrypto.credentialDigest(String(context.nonce)));
    const same = stsCrypto.constantTimeEquals(
      held, stsCrypto.credentialDigest(presented));
    log.debug("Leaving FederationSp.nonceMatches(). " + same);
    return same;
  }

  private enabled() {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.enabled().");
    log.debug("Leaving FederationSp.enabled().");
    return !!config.value('federation.enabled');
  }

  // `t` is the page's translator (#539), for a page a person passes through;
  // without one the page is English, exactly as it always was.
  private page(title, body, t?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering FederationSp.page().");
    log.debug("Leaving FederationSp.page().");
    return '<!DOCTYPE html>\n<html' +
      (t ? PageLocale.htmlAttributes(t) : ' lang="en"') +
      '><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<title>' + xmlEscape(title) + '</title><style>' + STYLE +
      '</style></head><body>' +
      body + '</body></html>';
  }

  // A refusal, and it does three things every time: it draws the reason, it
  // writes `fedLastError` on the relationship, and it answers a status code a
  // test can assert on. See decision 6 — it never redirects.
  //
  // ON THE LOGIN AND LINKING ENDPOINTS (#580) the reason is drawn in the
  // browser: the shell, with `what`, `why` and the relationship in
  // `data-sts-state` (`federation_pages.ts`), the status unchanged. On the
  // assertion consumer service — a specification's endpoint — it is drawn
  // here, since #1327 as `common/error_page.ts`'s page (`refusalPage()`).
  // `what` and `why` are TEXT either way — or, where the endpoint is a page
  // of the surface, a catalog `Sentence` (#2006), which is English to every
  // text reader here (`fedLastError`, the audit, the ACS page's
  // diagnostics) and carries its key to the view, so the page draws it in
  // its language.
  //
  // `extra` (#1327) is DATA for the page's diagnostics, never markup:
  // `{ error, rows }`, `error` a value the PARTNER sent (a SAML StatusCode,
  // an OAuth `error`) shown in the box, and `rows` `{ key | label, value }`.
  // error-code: none — the definition of the helper, not a call to it
  private refuse(res, record, status, what, why, extra?) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.refuse(). what=" + what);
    const id = (record && record.fedId) || '';
    if (id) federation.recordFailure(id, what + ': ' + why);
    // A SESSION A STEP-UP'S SECOND FACTOR STARTED does not outlive the
    // refusal of the sign-in it was for (rcbj's decision 3 on #729).
    this.endStepUpSession(res, String(what));
    if (FederationPages.onSurface(res)) {
      FederationPages.send(res, status,
                           FederationPages.refusedView(what, why, id));
      log.debug("Leaving FederationSp.refuse(). " + status + ', the shell.');
      return;
    }
    this.refusalPage(res, record, status, String(what), String(why), extra);
    log.debug("Leaving FederationSp.refuse(). " + status + '.');
  }

  // ---------------------------------------------------------------------------
  // THE REFUSAL A PERSON READS HERE IS THE SHARED ERROR PAGE (#1327, rcbj's
  // design on #1326): a sentence in the page's language, chosen by the code
  // the caller marked (`federationErrors.refusal.<code>`, then a general
  // one, so a missing key never draws its name); why this endpoint refuses
  // where the rest of the service accepts, collapsed; the start-over note and
  // the portal; and the diagnostics — the relationship, the partner, the
  // RelayState / state / wctx the response carried, who is signed in, and
  // the English `what` and `why` this service has always written, as data.
  // Until #1327 the page was English, ended with the federation index, and
  // pointed a person at the console and at a file in this repository.
  //
  // It only DRAWS: the status is the caller's, and the bookkeeping (the
  // relationship's `fedLastError`, the step-up session) is `refuse()`'s, so
  // the assertion consumer service's two 404s, which record nothing, draw
  // through here too.
  // ---------------------------------------------------------------------------
  // error-code: none — the definition of the helper; every caller marks its
  // code before
  private refusalPage(res, record, status, what, why, extra?) {
    const { errorCodes, log, parseBody } = this.deps;
    log.debug("Entering FederationSp.refusalPage(). " + status);
    const req: any = res.req || { headers: {}, query: {} };
    const more: any = extra && typeof extra === 'object' ? extra : {};
    let asked: any = Object.assign({}, req.query || {});
    if (String(req.method || '').toUpperCase() === 'POST') {
      try {
        asked = Object.assign(asked, parseBody(req) || {});
      } catch (e) {
        // A body that cannot be read again leaves its values out of the
        // diagnostics; the refusal itself is already decided.
        log.debug("Caught in FederationSp.refusalPage(): " +
                  ((e && e.message) || e));
      }
    }
    let username = '';
    try {
      const session = authn.sessionOf(req);
      username = String((session && session.user &&
                         session.user.username) || '');
    } catch (e) {
      // No session to name is the common case at this endpoint.
      log.debug("Caught in FederationSp.refusalPage(): " +
                ((e && e.message) || e));
    }
    const id = String((record && record.fedId) || '');
    const partner = String((record && (record.fedName || record.fedId)) ||
                           '');
    const t = PageLocale.translatorFor(req, { application: id,
                                              username: username });
    const code = String(errorCodes.codeOf(res) || '');
    const rows = [
      { label: t.text('errorPages.relationship'), value: id },
      { label: t.text('errorPages.partner'),
        value: record && record.fedName ? String(record.fedName) : '' },
      { label: t.text('errorPages.relayState'), value: asked.RelayState },
      { label: t.text('errorPages.state'), value: asked.state },
      { label: t.text('errorPages.wctx'), value: asked.wctx },
      { label: t.text('errorPages.signedInAs'), value: username }
    ].concat((more.rows || []).map(function (row: any) {
      // A row names a catalog key, or carries its label as data (an
      // attribute name the partner sent).
      return { label: row.key ? t.text(row.key) : String(row.label || ''),
               value: row.value };
    })).concat([
      { label: t.text('errorPages.summary'), value: what },
      { label: t.text('errorPages.detail'), value: why }
    ]);
    ErrorPage.send(res, {
      t: t,
      chooser: ErrorPage.chooser(t, req),
      status: status,
      title: t.text('federationErrors.title'),
      error: more.error ? String(more.error) : '',
      message: ErrorPage.sentence(t, [
        code ? 'federationErrors.refusal.' + code : '',
        'federationErrors.refusal.general'
      ], { partner: partner || id }),
      background: t.html('federationErrors.background') +
        (id ? ' ' + t.html('federationErrors.recorded') : ''),
      diagnostics: rows
    });
    log.debug("Leaving FederationSp.refusalPage().");
  }

  // ---------------------------------------------------------------------------
  // WHAT THIS SERVICE CALLS ITSELF TO A PARTNER.
  //
  // One function, because the same string is the SAML `<Issuer>` of an outbound
  // AuthnRequest, the `Audience` an inbound assertion must name, the
  // WS-Federation `wtrealm` and the OAuth `client_id` fallback — and four
  // spellings of it would be four things a partner had to be configured with.
  //
  // It is PER RELATIONSHIP rather than one constant: a partner keying its
  // trust store off an entityID must be able to be given one that is only
  // ours-with-them. (The other direction made the same decision until #523,
  // when this service as an IDENTITY PROVIDER became one name per realm.)
  // ---------------------------------------------------------------------------
  //
  // **AND IT IS DERIVED FROM THE BASE URL, WHICH IS THE ONE THING TO KNOW ABOUT
  // IT (2026-09-12).** `base` is `helpers.baseUrlOf(req)`, so an unpinned
  // service names itself after whatever Host header the browser sent — and the
  // same derivation is what the inbound `<Audience>` is compared against, so
  // the two stay in step by construction: the Issuer this service SENDS and the
  // audience it EXPECTS are one call to this function with one base. What that
  // does not give is a name that is stable across hostnames, which a partner
  // keying its trust store off an entityID needs. Two ways to pin it, in order:
  //
  //   * `fedLocalEntityId` on the relationship — the entityID a partner was
  //     given, used verbatim for this relationship alone;
  //   * `global.publicBaseUrl` — which pins `baseUrlOf()` for every
  //     relationship at once, and every other URL this service publishes with
  //     it.
  //
  // The ACS URL below stays derived: it is an ADDRESS a browser posts to, and
  // it must follow the base it can actually reach.
  // ---------------------------------------------------------------------------
  // THE BASE AN INBOUND ASSERTION IS HELD TO IS ONE OF THIS SERVICE'S OWN
  // NAMES (2026-12-29). The Audience, the Recipient and the Destination of a
  // partner's SAML or WS-Federation response are built from it below. Where
  // a relationship has no `fedLocalEntityId` it is `helpers.ownAudiences()`'s
  // rule that decides whether the request's base may be one: a pinned base
  // always, development whatever the host, and product only a host this
  // service names itself by. A host that is not a bare host[:port] is
  // refused whatever the relationship (STS-FED-0276).
  //
  // STRICT, where the address checked is built from the base whatever the
  // relationship holds (2026-12-30): the Destination of a partner's signed
  // sign-out message (`federation_slo.ts`), and every answer to a flow this
  // service started on an OAuth 2.0, OpenID Connect, OpenID 2.0 (Steam),
  // Discourse or AT Protocol relationship — the `redirect_uri` redeemed, the
  // `openid.return_to` asked for. There `fedLocalEntityId` names nothing, so
  // it does not stand in for an own name.
  // ---------------------------------------------------------------------------
  /**
   * The base an inbound response to a relationship is checked against.
   *
   * @param req - the request the response arrived on
   * @param record - the federation relationship
   * @param strict - true where the relationship's fedLocalEntityId does not
   *   stand in for an own name
   * @returns `{ ok: true, base }`, or `{ ok: false, why }`
   */
  inboundBase(req, record, strict?: boolean): { ok: boolean, base: string,
      why: string } {
    const { log, baseUrlOf, ownAudiences } = this.deps;
    log.debug("Entering FederationSp.inboundBase().");
    const base = baseUrlOf(req);
    const own = ownAudiences(req, [base]);
    if (!own.ok) {
      log.debug("Leaving FederationSp.inboundBase(). The host is not bare.");
      return { ok: false, base: '', why: own.description };
    }
    const entityId = !strict &&
      !!String((record && record.fedLocalEntityId) || '').trim();
    if (!own.audiences.length && !entityId) {
      log.debug("Leaving FederationSp.inboundBase(). Not an own name.");
      return { ok: false, base: '', why: 'this service was reached as ' +
        base + ', which is not one of its own names (tls.hostnames, ' +
        'tls.ips, or a pinned global.publicBaseUrl), so no response can ' +
        'be checked as addressed to it. Set global.publicBaseUrl' +
        (strict ? '.' : ', or the relationship\'s fedLocalEntityId.') };
    }
    log.debug("Leaving FederationSp.inboundBase().");
    return { ok: true, base: base, why: '' };
  }

  /**
   * Returns the name this service goes by with a partner: the relationship's
   * `fedLocalEntityId` when pinned, its ACS URL otherwise.
   *
   * @param base - the service's base URL
   * @param record - the federation relationship
   * @returns the entity ID
   */
  ourEntityId(base, record) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.ourEntityId().");
    const pinned = String((record && record.fedLocalEntityId) || '').trim();
    if (pinned) {
      log.debug("Leaving FederationSp.ourEntityId().");
      return pinned;
    }
    log.debug("Leaving FederationSp.ourEntityId().");
    return base + ACS_PATH + '/' + encodeURIComponent(record.fedId);
  }

  /**
   * Returns the relationship's assertion consumer service URL.
   *
   * @param base - the service's base URL
   * @param record - the federation relationship
   * @returns the URL
   */
  acsUrl(base, record) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.acsUrl().");
    log.debug("Leaving FederationSp.acsUrl().");
    return base + ACS_PATH + '/' + encodeURIComponent(record.fedId);
  }

  // Where a partner's browser-borne sign-out arrives (#167): the SAML
  // SingleLogoutService, the WS-Federation cleanup URL and the OpenID Connect
  // post_logout_redirect_uri, one path for the ACS's reason (decision 2).
  /**
   * Returns the address a partner's browser-borne sign-out arrives at for the
   * relationship.
   *
   * @param base - the service's base URL
   * @param record - the federation relationship
   * @returns the URL
   */
  sloUrl(base, record) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.sloUrl().");
    log.debug("Leaving FederationSp.sloUrl().");
    return base + SLO_PATH + '/' + encodeURIComponent(record.fedId);
  }

  // ---------------------------------------------------------------------------
  // THE PARTNER'S CERTIFICATE AS A PEM.
  //
  // `fedSigningCertificate` holds base64 DER, which is what a
  // `<ds:X509Certificate>` carries and what `samlSigningCertificate` on an
  // application entry holds — one spelling across this service. xml-crypto
  // wants a PEM, so this is the one conversion, in one place: two call sites
  // doing it inline is two chances to wrap at 63 characters instead of 64,
  // which produces a key that parses and verifies nothing.
  // ---------------------------------------------------------------------------
  /**
   * Returns the relationship's `fedSigningCertificate` (base64 DER) as a PEM.
   *
   * @param record - the federation relationship
   * @returns the PEM, or the empty string when none is configured
   */
  certPemOf(record) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.certPemOf().");
    const der = String(record.fedSigningCertificate || '').replace(/\s+/g, '');
    if (!der) {
      log.debug("Leaving FederationSp.certPemOf(). There is none configured.");
      return '';
    }
    const wrapped = der.replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    log.debug("Leaving FederationSp.certPemOf(). " + der.length + ' base64 ' +
        'characters.');
    return '-----BEGIN CERTIFICATE-----\n' + wrapped + '\n-----END ' +
                                                       'CERTIFICATE-----\n';
  }

  // ---------------------------------------------------------------------------
  // THE CONFIGURED CERTIFICATE, CHECKED FOR REVOCATION ONCE IT HAS VERIFIED
  // SOMETHING (2026-09-12).
  //
  // `fedSigningCertificate` is what an administrator wrote onto the
  // relationship, and `verifyXmlSignature()` is right to trust it over anything
  // in the document. What that trust cannot know is that the partner's CA has
  // since REVOKED it — a compromised signing key is exactly the event a partner
  // publishes on its CRL and does not ring anybody about. So after every other
  // check has passed and before the session is started, the certificate is
  // looked up exactly as a presented one is: the register when this service
  // issued it, its issuer's OCSP responder and CRL otherwise, under
  // `pki.revocationCheck`. `common/revocation_status.js`'s
  // `registeredVerdictFor()` argues why its addresses may be dialled.
  //
  // **THE PATH BECAME ASYNCHRONOUS FOR IT**, rather than taking the
  // register-only door, because a partner's certificate is by definition
  // somebody else's and the register would answer nothing about it. `consume()`
  // already returns the OAuth branch's promise, so a promise from these two
  // branches changes nothing for express; a throw inside it is caught here into
  // the same refusal page `consume()`'s own catch draws.
  // ---------------------------------------------------------------------------
  //
  // **AN OIDC OR OAUTH 2.0 PARTNER'S KEY IS THE SAME QUESTION ASKED OF A JWK.**
  // `jwk` is the key out of `fedJwks` or `fedJwksUri` that verified the token;
  // its `x5c`, where it has one, is checked the same way, and a key with none
  // is a bare key with nothing to look up — reported as such on the log line
  // rather than called good.
  /**
   * Checks the configured signing certificate, or the partner key that verified
   * a token, for revocation once it has verified a response, and continues the
   * sign-in only if it is still accepted.
   *
   * A refused certificate is answered 401 (`STS-PKI-0129`); a throw while
   * continuing is answered 500 (`STS-FED-0042`).
   *
   * @param req - the request
   * @param res - the response
   * @param record - the federation relationship
   * @param proceed - what completes the sign-in
   * @param jwk - the partner key that verified a JWT, if that is what is
   *   checked
   * @param unsigned - true for an answer no signature was verified on (the
   *   opaque OAuth 2.0 token's profile answer, or a `no-signer:` site's),
   *   re-entering from a held step:
   *   there is no signer to look up, and the sign-in goes on
   * @param stillTrue - with `unsigned`, what a held answer with no signer
   *   rested on, asked again: resolves to `{ code, why }` when it no longer
   *   holds, and to null when it does (`heldSigner()`)
   * @returns a promise of what `proceed` or the refusal returns
   */
  signerStillAccepted(req, res, record, proceed, jwk?, unsigned?: boolean,
                      stillTrue?: () => Promise<any>) {
    const { errorCodes, revocationStatus, log } = this.deps;
    log.debug("Entering FederationSp.signerStillAccepted(). id=" +
              record.fedId);
    const checked = unsigned === true
      ? Promise.resolve({ refused: false, unsigned: true })
      : jwk
      ? revocationStatus.registeredKeyVerdictFor(jwk,
                                                 'the key "' +
          (jwk.kid || '(no ' +
          'kid)') +
          '" in the relationship "' + record.fedId + '"\'s key set')
      : revocationStatus.registeredVerdictFor({
        certificate: record.fedSigningCertificate,
        source: 'fedSigningCertificate on the relationship "' +
                record.fedId + '"'
      });
    log.debug("Leaving FederationSp.signerStillAccepted(). The verdict is " +
              'pending.');
    // WHAT THE SIGNER IS, under paranoid PKI mode (#1360), beside what the
    // revocation says: in date and may sign. An administrator registered it on
    // the relationship, which named it, so it needs no chain (rcbj).
    const held = unsigned ? { ok: true, code: '', why: '' } :
      (jwk ? certificateTrust.bareKey(jwk)
           : certificateTrust.pinnedSync('federation-partner',
                                         this.certPemOf(record),
                                         { named: true }));
    if (!held.ok) {
      log.warn('federation: ' + record.fedId + ': the signer is refused: ' +
               held.why);
      // error-code: none — the door's verdict names the code
      errorCodes.mark(res, held.code);
      return Promise.resolve(this.refuse(res, record, HttpStatus.UNAUTHORIZED,
        'The partner\'s signing certificate may no longer be used',
        held.why + ' The signature verified against it: replace ' +
        (jwk ? 'the key' : 'fedSigningCertificate') + ', or switch off the ' +
        'row on /admin/pki/trust.'));
    }
    return checked.then((verdict) => {
      if (verdict.refused) {
        log.warn('federation: ' + record.fedId + ': the configured signing ' +
                 'certificate verified the response and is ' +
                 'refused: ' + verdict.why);
        errorCodes.mark(res, 'STS-PKI-0129');
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The partner\'s signing ' +
                                        'certificate may no longer be used',
          verdict.why + ' The signature verified against it, and a signature ' +
          'from a withdrawn key is worth nothing: ' +
          'replace ' + (jwk ? 'the key' : 'fedSigningCertificate') +
          ' with the partner\'s current one.');
      }
      if (verdict.unsigned) {
        log.debug('signerStillAccepted(): the answer rested on no ' +
                  'signature (an opaque access token), so no signer is ' +
                  'looked up.');
        if (!stillTrue) {
          return proceed();
        }
        return stillTrue().then((problem) => {
          if (!problem) {
            return proceed();
          }
          // error-code: none — the code heldSigner()'s question answered with
          errorCodes.mark(res, problem.code);
          return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                             'The sign-in was refused',
            problem.why + ' Start the federated sign-in again.');
        });
      }
      log.debug('signerStillAccepted(): ' +
                revocationStatus.registeredSummary(verdict) + '.');
      return proceed();
    }).catch((e) => {
      log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' + record.fedId +
                ' threw while completing a verified response: ' + e.stack);
      if (res.headersSent) {
        // The sign-in already answered; there is nothing left to refuse with.
        return undefined;
      }
      errorCodes.mark(res, 'STS-FED-0042');
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'This service failed while ' +
                                      'reading the response', e.message);
    });
  }

  // ---------------------------------------------------------------------------
  // THE SIGNER A HELD ANSWER RESTED ON (batch 10, after #729).
  //
  // Three steps HOLD a verified answer while the person does something else
  // and finish the sign-in when they come back: the linking step's local
  // sign-in, the step-up on risk (`/federation/stepup/{handle}`) and the
  // newcomer's profile form (`/federation/profile/{handle}`). Each comes
  // back minutes later — up to `federation.requestTtlMin` — and a signing
  // certificate or partner key revoked in between is exactly what
  // signerStillAccepted() exists to catch, so a held answer is checked
  // AGAIN when the step returns, and never finishes on the strength of a
  // check made before the person left.
  //
  // So every answer carries `signer`, written where its signature was
  // verified: `{ kind: 'certificate' }` for the relationship's
  // fedSigningCertificate (SAML 2.0, SAML 1.1, WS-Federation), `{ kind:
  // 'jwk', jwk }` for the partner key that verified a JWT (OIDC, a JWT
  // access token), and `{ kind: 'none' }` for an answer no signature was
  // verified on: the opaque OAuth 2.0 token's profile answer, and Steam's.
  // Discourse and Bluesky have no signer either, but what they rested on can
  // still change while the person is away, so they carry `{ kind:
  // 'shared-secret', fingerprint }` and `{ kind: 'did', did }`, and that is
  // asked again instead (`federation/CLAUDE.md`). A held answer
  // with no `signer` is refused (STS-FED-0194) rather than finished
  // unchecked: nothing this module writes lacks one, so its absence is a
  // defect, and the safe reading of a defect is no.
  // ---------------------------------------------------------------------------
  /**
   * The `signer` an answer carries: what verified it, for the re-check when
   * a held step returns.
   *
   * @param kind - `certificate`, `jwk`, `shared-secret`, `did` or `none`
   * @param detail - with `jwk`, the key that verified the token; with
   *   `shared-secret`, the secret's fingerprint; with `did`, the subject's DID
   * @returns the descriptor
   */
  static signerOf(kind: string, detail?: any): any {
    helpers.log.debug("Entering FederationSp.signerOf(). " + kind);
    helpers.log.debug("Leaving FederationSp.signerOf().");
    if (kind === 'shared-secret') {
      return { kind: kind, fingerprint: String(detail || '') };
    }
    if (kind === 'did') {
      return { kind: kind, did: String(detail || '') };
    }
    return kind === 'jwk' ? { kind: 'jwk', jwk: detail || null }
                          : { kind: kind === 'none' ? 'none' : 'certificate' };
  }

  /**
   * The RFC 8707 resource indicator a plain OAuth 2.0 relationship asks its
   * partner for (#2980): its `fedAccessTokenAudience` where that is an
   * absolute URI with no fragment — RFC 8707 section 2 takes nothing else —
   * and '' otherwise. A value that is not one (an API's name, a scope a
   * partner addresses its tokens by) is still the audience the token is held
   * to; it is only not SENT, because sending it would be a request the
   * specification calls invalid.
   *
   * @param record - the federation relationship
   * @returns the absolute URI to send as `resource`, or ''
   */
  static resourceIndicatorOf(record: any): string {
    helpers.log.debug("Entering FederationSp.resourceIndicatorOf().");
    const value = record && record.fedProtocol === 'oauth2'
      ? String(record.fedAccessTokenAudience || '').trim() : '';
    if (!value || value.indexOf('#') >= 0 ||
        !/^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/.test(value)) {
      helpers.log.debug("Leaving FederationSp.resourceIndicatorOf(). None.");
      return '';
    }
    helpers.log.debug("Leaving FederationSp.resourceIndicatorOf().");
    return value;
  }

  /**
   * Holds a plain OAuth 2.0 partner's VERIFIED JWT access token to RFC 9068
   * section 4 steps 1 and 4 (#2980), the two its signature and issuer check
   * do not cover: the header `typ` is `at+jwt` (RFC 7515 section 4.1.9's
   * case-insensitive comparison, `application/` optional), and `aud` contains
   * the relationship's `fedAccessTokenAudience`, compared whole. In every
   * mode, as this service's own resource servers do (oauth-oidc/CLAUDE.md
   * 3ah): the profile is what the token IS.
   *
   * @param token - the compact JWS, already verified
   * @param payload - its verified claims
   * @param record - the federation relationship
   * @returns null, or `{ errorCode, title, why }`
   */
  static accessTokenRefusal(token: string, payload: any,
                            record: any): any {
    helpers.log.debug("Entering FederationSp.accessTokenRefusal().");
    const typ = jwtAccessTokens.typOf(token);
    if (!jwtAccessTokens.isAccessTokenType(typ)) {
      helpers.log.debug("Leaving FederationSp.accessTokenRefusal(). " +
                        'Not at+jwt.');
      return { errorCode: 'STS-FED-0272',
               title: 'The access token is not a JWT access token',
               why: 'Its header says typ ' +
                 (typ ? '"' + typ + '"' : 'nothing') + ', and RFC 9068 section 4 step 1 requires at+jwt (or ' +
                 'application/at+jwt). A JWT of any other type — an ID Token ' +
                 'signed by the same key among them — is not an access token ' +
                 'and is refused.' };
    }
    const expected = String(record.fedAccessTokenAudience || '').trim();
    if (!expected) {
      helpers.log.debug("Leaving FederationSp.accessTokenRefusal(). No " +
                        'audience configured.');
      return { errorCode: 'STS-FED-0274',
               title: 'This relationship names no audience for its ' +
                 'access tokens',
               why: 'fedAccessTokenAudience is empty, and RFC 9068 section 4 ' +
                 'step 4 refuses a JWT access token whose aud does not ' +
                 'contain the identifier this relationship expects for ' +
                 'itself. Set it to the audience the partner addresses ' +
                 'tokens for this relationship to.' };
    }
    const aud = [].concat(payload && payload.aud !== undefined
      ? payload.aud : []).map((one) => String(one));
    if (aud.indexOf(expected) < 0) {
      helpers.log.debug("Leaving FederationSp.accessTokenRefusal(). " +
                        'Another audience.');
      return { errorCode: 'STS-FED-0273',
               title: 'The access token is for another audience',
               why: 'Its aud is ' + (aud.length ? JSON.stringify(aud)
                 : 'absent') + ', and this relationship expects "' +
                 expected + '" (fedAccessTokenAudience). RFC 9068 section 4 ' +
                 'step 4: a token the partner minted for any other resource ' +
                 'is refused.' };
    }
    helpers.log.debug("Leaving FederationSp.accessTokenRefusal().");
    return null;
  }

  /**
   * Names the shared secret a Discourse answer was verified under, for a held
   * answer to be held to. It is an HMAC under that secret, which is what every
   * sign-in already puts in a browser's address bar, so holding one tells a
   * reader of the context store nothing a browser was not told.
   *
   * @param record - the federation relationship
   * @returns its fingerprint, or '' with no usable secret
   */
  private sharedSecretFingerprint(record): string {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.sharedSecretFingerprint().");
    const secret = String(federation.clientSecretOf(record) || '');
    log.debug("Leaving FederationSp.sharedSecretFingerprint().");
    return secret ? stsCrypto.hmacSha256(Buffer.from(secret, 'utf8'),
      Buffer.from('federation held answer', 'utf8')).toString('hex') : '';
  }

  /**
   * Asks whether a Bluesky answer's `sub` may be believed, now.
   *
   * @param record - the federation relationship
   * @param did - the answer's `sub`
   * @returns why not, or ''
   */
  private atprotoSubjectProblem(record, did: string): Promise<string> {
    const { fedHttp, config, log } = this.deps;
    log.debug("Entering FederationSp.atprotoSubjectProblem().");
    log.debug("Leaving FederationSp.atprotoSubjectProblem().");
    return AtprotoClient.subjectProblem((url, options) => {
      return fedHttp.fetchPublished(url, options);
    }, did, String(record.fedPeer),
    String(config.value('federation.atprotoPlcDirectory')));
  }

  /**
   * Asks again what a held Discourse answer rested on: a secret replaced while
   * the person was away is a secret somebody stopped trusting.
   *
   * @param record - the federation relationship
   * @param held - the fingerprint the answer carried
   * @returns `{ code, why }`, or null while it still holds
   */
  private async heldSecretProblem(record, held: string): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.heldSecretProblem().");
    const now = this.sharedSecretFingerprint(record);
    const same = !!now && stsCrypto.constantTimeEquals(now, held);
    log.debug("Leaving FederationSp.heldSecretProblem(). " + same);
    return same ? null : {
      code: 'STS-FED-0235',
      why: 'The secret this answer was verified under has been replaced.' };
  }

  /**
   * Asks again what a held Bluesky answer rested on: whether the DID's data
   * server still names this issuer.
   *
   * @param record - the federation relationship
   * @param did - the DID the answer carried
   * @returns `{ code, why }`, or null while it still holds
   */
  private async heldDidProblem(record, did: string): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.heldDidProblem().");
    const problem = await this.atprotoSubjectProblem(record, did);
    log.debug("Leaving FederationSp.heldDidProblem(). " + !problem);
    return problem ? {
      code: 'STS-FED-0236',
      why: 'Bluesky\'s answer is no longer believed: ' + problem + '.' } : null;
  }

  /**
   * Reads a held answer's `signer` into signerStillAccepted()'s two last
   * arguments, or refuses the step when it has none.
   *
   * @param res - the response
   * @param record - the federation relationship
   * @param result - the held answer
   * @returns `{ jwk, unsigned, stillTrue }`, or `{ refused }` with the
   *   refusal's return
   */
  private heldSigner(res, record, result): any {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.heldSigner(). id=" + record.fedId);
    const signer = result && result.signer;
    const kind = signer ? String(signer.kind || '') : '';
    if (kind === 'none') {
      log.debug("Leaving FederationSp.heldSigner(). Nothing was signed.");
      return { jwk: undefined, unsigned: true };
    }
    if (kind === 'shared-secret' && signer.fingerprint) {
      log.debug("Leaving FederationSp.heldSigner(). A shared secret.");
      return { jwk: undefined, unsigned: true, stillTrue: () => {
        return this.heldSecretProblem(record, String(signer.fingerprint));
      } };
    }
    if (kind === 'did' && signer.did) {
      log.debug("Leaving FederationSp.heldSigner(). A DID.");
      return { jwk: undefined, unsigned: true, stillTrue: () => {
        return this.heldDidProblem(record, String(signer.did));
      } };
    }
    if (kind === 'jwk' && signer.jwk && typeof signer.jwk === 'object') {
      log.debug("Leaving FederationSp.heldSigner(). A partner key.");
      return { jwk: signer.jwk, unsigned: false };
    }
    if (kind === 'certificate') {
      log.debug("Leaving FederationSp.heldSigner(). The certificate.");
      return { jwk: undefined, unsigned: false };
    }
    log.error(errorCodes.tag('STS-FED-0194') + 'federation: ' + record.fedId +
              ': a held answer returned without the signer that verified ' +
              'it; the step is refused rather than finished unchecked.');
    errorCodes.mark(res, 'STS-FED-0194');
    log.debug("Leaving FederationSp.heldSigner(). No signer.");
    return { refused: this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                                  'This service failed ' +
                                  'while finishing the sign-in',
      'The partner\'s answer was held while you were asked for something ' +
      'here, and what verified it was not held with it, so whether that ' +
      'signer may still be used cannot be asked. Start the federated ' +
      'sign-in again.') };
  }

  // ---------------------------------------------------------------------------
  // VERIFYING AN XML SIGNATURE MADE BY SOMEBODY ELSE.
  //
  // **THIS IS A POLICY WRAPPER OVER `common/crypto.js`, AND THE POLICY IS THE
  // PART THAT MATTERS.** The mechanics — which id spellings resolve, which
  // canonicalization, which signature belongs to which element — are the shared
  // verifier's and are the same everywhere. What is decided HERE is what makes
  // this door different from every other one in the service: no configured
  // certificate means nothing is accepted, and the certificate is always the
  // relationship's rather than the document's.
  //
  // This comment used to explain an `idAttribute` argument that had to be
  // passed for SAML 1.1 and withheld for SAML 2.0, because symmetry between the
  // two call sites produced a signature-wrapping error on a perfectly good
  // document. That argument no longer exists; `saml/CLAUDE.md` keeps the story.
  //
  // **THE KEY IS THE CONFIGURED ONE AND ONLY THE CONFIGURED ONE.** `publicCert`
  // is passed explicitly, so a signature carrying its own `<ds:KeyInfo>` with a
  // certificate inside it is verified against OUR copy and not against the one
  // it brought — which is the difference between a signature check and a
  // decoration. That is the single most important line in this module.
  // ---------------------------------------------------------------------------
  private verifyXmlSignature(xml, record, wanted): any {
    const { stsCrypto, log, errorCodes } = this.deps;
    log.debug("Entering FederationSp.verifyXmlSignature(). wanted=" + wanted);
    const pem = this.certPemOf(record);
    if (!pem) {
      // **THE ONE REFUSAL IN THIS SERVICE THAT IS NOT A MODE**, and it stays
      // here rather than moving into the shared verifier: `common/crypto.js`
      // answers "does this signature verify against this key", and "there is no
      // key configured, so nothing is accepted" is a FEDERATION policy about a
      // relationship. See `federation/CLAUDE.md` — the gate is on the SIGNER
      // (and, since #109, on the subject too), and a permissive answer here
      // would be an authentication bypass for every protocol in the process.
      log.debug("Leaving FederationSp.verifyXmlSignature(). No certificate " +
                'is configured.');
      return { ok: false, present: false,
               why: 'no fedSigningCertificate is configured on this ' +
                    'relationship, so there is nothing to verify the ' +
                    'signature against. Nothing is accepted until there is' };
    }
    // **THE PARTNER'S OWN <ds:KeyInfo> CERTIFICATE IS NEVER USED, AND PASSING
    // `certPem` IS WHAT ENSURES IT.** The shared verifier falls back to the
    // certificate inside the document when it is given no other — which is
    // correct for a general-purpose tool and would be the whole hole here,
    // since anybody can sign an assertion and attach the key that verifies it.
    // This call always passes the certificate configured on the RELATIONSHIP,
    // so the fallback is unreachable from this door.
    //
    // The `idAttribute` argument that used to be threaded through three call
    // sites is gone: SAML 1.1's `AssertionID` and SAML 2.0's `ID` are both
    // resolved from the document by the verifier, so a partner's version is no
    // longer something this file has to work out in advance and pass down.
    //
    // **A DOM ELEMENT IS VERIFIED AS ITSELF (2026-11-30, ASVS 5.0.0 1.5.3).**
    // `xml` may be the very <Assertion> node the caller goes on to read, and
    // then that node — not the first signed element of its name anywhere in
    // the Response — is what must carry the signature. A string is verified
    // at its root (`common/crypto.js`).
    const result = xml && typeof xml === 'object' && xml.nodeType === 1
      ? stsCrypto.verifyXmlElementSignature(xml, { certPem: pem })
      : stsCrypto.verifyXmlSignature(xml, {
        element: wanted,
        certPem: pem
      });
    log.debug("Leaving FederationSp.verifyXmlSignature(). ok=" + result.ok);
    // THE VERIFIER'S CODE RIDES ALONG where it names the reason (#2404): a
    // signature by an RSA key under the realm's XML floor is STS-KEYS-0255,
    // not a signature that did not verify, and the response is marked so.
    const code = result.ok ? '' : String(errorCodes.codeOf(result) || '');
    return {
      ok: result.ok,
      present: result.present,
      code: code,
      why: result.ok ? ''
        : (result.why || 'the signature did not verify against ' +
                         'fedSigningCertificate')
    };
  }

  // ---------------------------------------------------------------------------
  // ONE SAML ASSERTION'S CONTENTS, 2.0 and 1.1 alike.
  //
  // The two versions differ in three places and nowhere else that matters here:
  // the subject is `<NameID>` or `<NameIdentifier>`, an attribute's name is
  // `Name` or `AttributeName`, and 1.1 splits the name into a namespace and a
  // local part. All three are handled here rather than in two extractors,
  // because the shape that comes OUT is the same bag either way and two
  // extractors would be two chances to spell a bag member differently.
  // ---------------------------------------------------------------------------
  private assertionContents(assertion) {
    const { log, firstByLocal, textByLocal } = this.deps;
    log.debug("Entering FederationSp.assertionContents().");
    const out = { subject: '', nameFormat: '', bag: {}, authnInstant: '',
                  context: '', nameQualifier: '', spNameQualifier: '',
                  sessionIndex: '', sessionNotOnOrAfter: '' };
    const nameEl = firstByLocal(assertion, 'NameID') ||
                   firstByLocal(assertion, 'NameIdentifier');
    if (nameEl) {
      out.subject = (nameEl.textContent || '').trim();
      out.nameFormat = nameEl.getAttribute('Format') ||
                       nameEl.getAttribute('Format') || '';
      // The two qualifiers a LogoutRequest names the principal with again
      // (saml-core-2.0-os section 3.7.3.2 matches on the NameID WHOLE), kept
      // so a partner's sign-out can be matched and ours can be built (#167).
      out.nameQualifier = nameEl.getAttribute('NameQualifier') || '';
      out.spNameQualifier = nameEl.getAttribute('SPNameQualifier') || '';
    }
    const authn = firstByLocal(assertion, 'AuthnStatement') ||
      firstByLocal(assertion, 'AuthenticationStatement');
    if (authn) {
      out.authnInstant = authn.getAttribute('AuthnInstant') ||
        authn.getAttribute('AuthenticationInstant') || '';
      out.context = textByLocal(authn, 'AuthnContextClassRef') ||
        authn.getAttribute('AuthenticationMethod') || '';
      // THE PARTNER'S SESSION (#167): the SessionIndex its LogoutRequest will
      // name, and the instant it says its session ends (saml-core-2.0-os
      // section 2.7.2). SAML 2.0 only; a SAML 1.1 AuthenticationStatement
      // carries neither, and that profile defines no logout.
      out.sessionIndex = authn.getAttribute('SessionIndex') || '';
      out.sessionNotOnOrAfter = authn.getAttribute('SessionNotOnOrAfter') ||
                                '';
    }
    const attributes = assertion.getElementsByTagName('*');
    for (let i = 0; i < attributes.length; i++) {
      const el = attributes[i];
      if (el.localName !== 'Attribute') continue;
      // SAML 1.1 splits the name. The two halves are joined with a `/` where
      // the namespace does not already end in one, which is how AD FS spells
      // its own claim URIs and therefore how the default map's WS-Federation
      // rows are written — a namespace and a name kept apart would match
      // nothing.
      const namespace = el.getAttribute('AttributeNamespace') || '';
      const local = el.getAttribute('Name') ||
                    el.getAttribute('AttributeName') || '';
      if (!local) continue;
      const name = namespace
        ? (namespace.charAt(namespace.length - 1) === '/' ? namespace + local
                                                          : namespace + '/' +
                                                              local)
        : local;
      const values = [];
      const children = el.getElementsByTagName('*');
      for (let j = 0; j < children.length; j++) {
        if (children[j].localName !== 'AttributeValue') continue;
        const text = (children[j].textContent || '').trim();
        if (text) values.push(text);
      }
      if (!values.length) continue;
      out.bag[name] = (out.bag[name] || []).concat(values);
    }
    log.debug("Leaving FederationSp.assertionContents(). subject=" +
              out.subject + ', ' +
              Object.keys(out.bag).length + ' attribute(s).');
    return out;
  }

  // The validity window, as a check with a sentence. `Conditions` is optional
  // in both versions and an assertion with none is ACCEPTED HERE — refusing it
  // would refuse a perfectly ordinary AD FS assertion — but the fact is
  // reported rather than hidden, because "this assertion can never expire" is
  // worth knowing. (A SAML 2.0 assertion with no Conditions is refused by
  // audienceCheck() since 2026-09-12, for having no audience restriction — a
  // different rule, argued there, and not a change to what this function
  // decides.)
  //
  // AN ASSERTION WITH NO NotOnOrAfter IS ACCEPTED FOR A SIGN-IN'S OWN
  // LIFETIME AFTER ITS IssueInstant (federation.requestTtlMin), and no
  // longer: it states no end, and one accepted for ever could not be
  // remembered as used for as long as it could be presented. AN INSTANT
  // THAT DOES NOT PARSE IS REFUSED: NaN compares false with everything, so
  // it used to pass both comparisons below.
  private conditionsCheck(assertion) {
    const { config, log, firstByLocal } = this.deps;
    log.debug("Entering FederationSp.conditionsCheck().");
    const conditions = firstByLocal(assertion, 'Conditions');
    const notBefore = (conditions &&
                       conditions.getAttribute('NotBefore')) || '';
    const notOnOrAfter = (conditions &&
                          conditions.getAttribute('NotOnOrAfter')) || '';
    const ends = this.assertionEndsAt(assertion);
    const now = Date.now();
    // The same allowance this service applies to its own tokens, for the reason
    // oauth-oidc/CLAUDE.md gives about clockSkewS: an assertion refused thirty
    // seconds early because two machines disagree reads as a broken federation
    // from both ends. It is the SAME setting rather than a second one, because
    // a deployment that has decided how far out its clock may be has decided it
    // once.
    const skew = config.value('oauth2.clockSkewS') * 1000;
    if (notBefore && !(Date.parse(notBefore) - skew <= now)) {
      log.debug("Leaving FederationSp.conditionsCheck(). Not yet valid.");
      return { ok: false, errorCode: 'STS-FED-0017',
               why: 'the assertion is not valid until ' + notBefore +
                    ', which is unreadable or in the future even allowing ' +
                    config.value('oauth2.clockSkewS') + 's of clock skew' };
    }
    if (!notOnOrAfter && !(ends + skew > now)) {
      log.debug("Leaving FederationSp.conditionsCheck(). Old, and no end.");
      return { ok: false, errorCode: 'STS-FED-0018',
               why: 'the assertion states no NotOnOrAfter, so it is ' +
                    'accepted for ' + config.value(
                      'federation.requestTtlMin') + ' minutes from its ' +
                    'IssueInstant, and that is "' +
                    (assertion.getAttribute('IssueInstant') || '') + '"' };
    }
    if (notOnOrAfter && !(ends + skew > now)) {
      log.debug("Leaving FederationSp.conditionsCheck(). Expired.");
      return { ok: false, errorCode: 'STS-FED-0018',
               why: 'the assertion\'s NotOnOrAfter is unreadable or ' +
                    'has passed: ' + notOnOrAfter +
                    ' (allowing ' + config.value('oauth2.clockSkewS') +
                    's of clock skew). A partner and this service ' +
                    'disagreeing about the time is the usual cause; the ' +
                    'other is a replay' };
    }
    log.debug("Leaving FederationSp.conditionsCheck(). Inside its window.");
    return { ok: true, why: (notBefore || '(no NotBefore)') + ' to ' +
                            (notOnOrAfter || '(no NotOnOrAfter)') };
  }

  // The instant an assertion stops being acceptable, before the clock skew:
  // its NotOnOrAfter, or a sign-in's lifetime after its IssueInstant where it
  // states none. NaN where the one it states cannot be read, which every
  // comparison here refuses. conditionsCheck() accepts until then and
  // claimAssertionOnce() remembers until then.
  private assertionEndsAt(assertion): number {
    const { log, firstByLocal } = this.deps;
    log.debug("Entering FederationSp.assertionEndsAt().");
    const conditions = firstByLocal(assertion, 'Conditions');
    const stated = String((conditions &&
                           conditions.getAttribute('NotOnOrAfter')) || '');
    log.debug("Leaving FederationSp.assertionEndsAt().");
    return stated ? Date.parse(stated)
      : Date.parse(String(assertion.getAttribute('IssueInstant') || '')) +
        this.contextTtlMs();
  }

  // ---------------------------------------------------------------------------
  // THE BEARER CONFIRMATION OF A SAML 2.0 ASSERTION (saml-profiles-2.0-os
  // section 4.1.4.2 and 4.1.4.3): at least one bearer <SubjectConfirmation>
  // whose data names THIS assertion consumer service as its Recipient,
  // carries a NotOnOrAfter that has not passed, and — where this service
  // asked (`requestId`) — an InResponseTo that is that request's ID.
  //
  // READ FROM THE ASSERTION AND NOWHERE ELSE. The Response's own InResponseTo
  // was accepted in its place, and a partner that signs only the assertion
  // leaves the Response for anybody to write.
  // ---------------------------------------------------------------------------
  private confirmationCheck(assertion, acs: string, requestId: string | null) {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.confirmationCheck().");
    const skew = config.value('oauth2.clockSkewS') * 1000;
    let problem: any = { ok: false, errorCode: 'STS-FED-0020',
      why: 'the assertion carries no bearer <SubjectConfirmation>, so it ' +
           'names no address it may be presented at' };
    const all = assertion.getElementsByTagName('*');
    for (let i = 0; i < all.length; i++) {
      if (all[i].localName !== 'SubjectConfirmation' ||
          all[i].getAttribute('Method') !== CONFIRMATION_BEARER) {
        continue;
      }
      const data = this.deps.firstByLocal(all[i], 'SubjectConfirmationData');
      const said = function (name: string): string {
        return String((data && data.getAttribute(name)) || '');
      };
      const answers = said('InResponseTo');
      if (!this.sameAddress(said('Recipient'), acs)) {
        problem = { ok: false, errorCode: 'STS-FED-0020',
          why: 'the assertion\'s confirmation names the Recipient "' +
               said('Recipient') + '" and this is ' + acs };
      } else if (!(Date.parse(said('NotOnOrAfter')) + skew > Date.now())) {
        problem = { ok: false, errorCode: 'STS-FED-0018',
          why: 'the assertion\'s confirmation has the NotOnOrAfter "' +
               said('NotOnOrAfter') + '", which is missing, unreadable or ' +
               'has passed' };
      } else if (requestId !== null && answers !== requestId) {
        problem = { ok: false, errorCode: 'STS-FED-0023',
          why: 'The assertion says InResponseTo="' + answers + '" and the ' +
               'sign-in this RelayState belongs to sent "' + requestId +
               '".' };
      } else {
        log.debug("Leaving FederationSp.confirmationCheck(). Confirmed.");
        return { ok: true, why: '', errorCode: '' };
      }
    }
    log.debug("Leaving FederationSp.confirmationCheck(). None holds.");
    return problem;
  }

  // Whether two absolute addresses are the same one, compared as URLs so
  // that a default port written out is no difference.
  private sameAddress(one: string, other: string): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationSp.sameAddress().");
    let same = false;
    try {
      same = new URL(one).href === new URL(other).href;
    } catch (e) {
      // An address that is not one is not this one.
      log.debug("Caught in FederationSp.sameAddress(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving FederationSp.sameAddress(). " + same);
    return same;
  }

  // THE FLOW AN ANSWER NAMES IS THIS BROWSER'S (#1497) AND THIS
  // RELATIONSHIP'S (#1498), for every protocol that answers here. True when
  // it has refused.
  private refusedFlow(req, res, record, context): boolean {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.refusedFlow().");
    if (context && !this.flowIsThisBrowsers(req, context)) {
      errorCodes.mark(res, 'STS-FED-0237');
      this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                  'This sign-in was started in another browser',
                  'Start the sign-in again here.');
      log.debug("Leaving FederationSp.refusedFlow(). Another browser.");
      return true;
    }
    if (context && context.id && String(context.id) !== String(record.fedId)) {
      errorCodes.mark(res, 'STS-FED-0238');
      this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                  'The sign-in was refused',
                  'This answer belongs to another partner\'s sign-in.');
      log.debug("Leaving FederationSp.refusedFlow(). Another partner.");
      return true;
    }
    log.debug("Leaving FederationSp.refusedFlow(). Its own.");
    return false;
  }

  // ---------------------------------------------------------------------------
  // THE AUDIENCE, AS A CHECK WITH A SENTENCE — AND A REFUSAL (2026-09-12).
  //
  // **IT WAS A WARNING AND IT IS A REFUSAL, IN EVERY MODE.** An <Audience>
  // naming a different service provider was logged and ACCEPTED, on the
  // argument that a partner configured with a different name for this service
  // is the ordinary case. That is true of a partner and fatal at this endpoint:
  // an assertion a partner minted for SOMEBODY ELSE — any other service
  // provider it signs for — verifies against the same `fedSigningCertificate`,
  // names the same issuer, and is inside its window, so accepting it lets
  // anybody holding an assertion for another relying party of that partner sign
  // in HERE as its subject. The directory's own header calls this the one
  // surface whose bugs are security bugs, and this was one. The remedy for a
  // partner that calls us something else is `fedLocalEntityId` on the
  // relationship, which says what that name is.
  //
  // What counts as ours is ourEntityId() — the same call that names this
  // service in the outbound AuthnRequest's Issuer, the WS-Federation wtrealm
  // and the SAML 1.1 providerId, with the same base URL — or `fedClientId`
  // where the relationship has one.
  //
  // Every AudienceRestriction must be satisfied, and one is satisfied by ANY of
  // its Audience values: saml-core-2.0-os section 2.5.1.4 (and its SAML 1.1
  // predecessor, AudienceRestrictionCondition) — several restrictions are an
  // AND, several audiences inside one are an OR. Reading only the first
  // <Audience>, as this did, refused a legitimate multi-audience assertion and
  // accepted nothing better for it.
  //
  // AN ASSERTION WITH NO AUDIENCE RESTRICTION: refused for SAML 2.0, whose Web
  // Browser SSO profile makes one a MUST (saml-profiles-2.0-os section
  // 4.1.4.2); accepted with a warning for SAML 1.1 and WS-Federation, whose
  // profiles make it optional and whose deployed identity providers routinely
  // omit it.
  // ---------------------------------------------------------------------------
  /**
   * Checks an assertion's audience restrictions: every restriction must name
   * this service (`ourEntityId()` or `fedClientId`), in every mode.
   *
   * @param assertion - the assertion element
   * @param base - the service's base URL
   * @param record - the federation relationship
   * @param required - whether an assertion with no audience restriction is
   *   refused (SAML 2.0) rather than accepted with a warning
   * @returns `{ ok, why }`, with `errorCode` on a refusal
   */
  audienceCheck(assertion, base, record, required) {
    const { log, firstByLocal } = this.deps;
    log.debug("Entering FederationSp.audienceCheck(). required=" + required);
    const ours = this.ourEntityId(base, record);
    const accepted = [ours];
    if (String(record.fedClientId || '').trim()) {
      accepted.push(String(record.fedClientId).trim());
    }
    const conditions = firstByLocal(assertion, 'Conditions');
    const restrictions = [];
    if (conditions) {
      const all = conditions.getElementsByTagName('*');
      for (let i = 0; i < all.length; i++) {
        if (all[i].localName === 'AudienceRestriction' ||
            all[i].localName === 'AudienceRestrictionCondition') {
          restrictions.push(all[i]);
        }
      }
    }
    if (!restrictions.length) {
      if (required) {
        log.debug("Leaving FederationSp.audienceCheck(). None, and this " +
                  'profile requires one.');
        return { ok: false, errorCode: 'STS-FED-0019',
                 why: 'the assertion carries no <AudienceRestriction>, so it ' +
                      'is not addressed to any service provider in ' +
                      'particular. The SAML 2.0 Web Browser SSO profile ' +
                      'requires one (saml-profiles-2.0-os section 4.1.4.2), ' +
                      'and an assertion any service provider may accept is ' +
                      'one minted for somebody else as readily as for this ' +
                      'service' };
      }
      if (require('../common/mode').refusesAssertionWithoutAudience()) {
        log.debug("Leaving FederationSp.audienceCheck(). None, in product.");
        return { ok: false, errorCode: 'STS-FED-0241',
                 why: 'the assertion carries no audience restriction, so it ' +
                      'is not addressed to this service. Turn on ' +
                      'federation.allowAssertionWithoutAudience for a ' +
                      'partner that cannot send one' };
      }
      log.warn('federation: the assertion from ' + record.fedId + ' carries ' +
               'no audience restriction. It is ACCEPTED, because this ' +
               'profile makes one optional — but it is not addressed to this ' +
               'service in particular.');
      log.debug("Leaving FederationSp.audienceCheck(). None, and this " +
                'profile allows that.');
      return { ok: true, why: '' };
    }
    for (let r = 0; r < restrictions.length; r++) {
      const values = [];
      const audiences = restrictions[r].getElementsByTagName('*');
      for (let a = 0; a < audiences.length; a++) {
        if (audiences[a].localName === 'Audience') {
          values.push((audiences[a].textContent || '').trim());
        }
      }
      const matched = values.some((value) => {
        return accepted.indexOf(value) >= 0;
      });
      if (!matched) {
        log.debug("Leaving FederationSp.audienceCheck(). A restriction names " +
                  'somebody else.');
        return { ok: false, errorCode: 'STS-FED-0020',
                 why: 'the assertion is addressed to ' +
                      (values.length ? values.join(', ') : '(an empty ' +
                          'audience restriction)') +
                      ' and this service calls itself ' + accepted.join(' ' +
                          'or ') +
                      ' to this partner. An assertion minted for a different ' +
                      'service provider verifies against the same key, so it ' +
                      'is refused rather than accepted. If the partner was ' +
                      'configured with a different name for this service, ' +
                      'set fedLocalEntityId on the relationship to that name' };
      }
    }
    log.debug("Leaving FederationSp.audienceCheck(). Every restriction names " +
              'this service.');
    return { ok: true, why: '' };
  }

  // The partner's own amr, carried BESIDE `federated` rather than replaced by
  // it (2026-09-12). It was `amr.length ? ['federated'] : ['federated']` — both
  // arms identical — so a partner's authentication context was read and then
  // thrown away. `federated` stays FIRST, because it is the fact about what
  // THIS service did (it verified a partner's signature), and it is what
  // `saml/authn_context.ts` keys on to read everything after it as the
  // PARTNER's statement rather than this service's own sign-in.
  /**
   * Returns the `amr` of a federated sign-in: `federated` first, then the
   * partner's own values.
   *
   * @param partner - the partner's `amr`
   * @returns the values
   */
  federatedAmr(partner) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.federatedAmr().");
    const values = (Array.isArray(partner) ? partner : [])
      .map((value) => { return String(value || '').trim(); })
      .filter((value) => { return value !== '' && value !== 'federated'; });
    log.debug("Leaving FederationSp.federatedAmr().");
    return ['federated'].concat(values);
  }

  // ---------------------------------------------------------------------------
  // THE END OF EVERY SUCCESSFUL FLOW, whichever protocol got here.
  //
  // ONE function, and that is the whole reason the five protocol branches above
  // it are as thin as they are: the mapping, the subject, the directory entry,
  // the counters, the audit trail and the session are the same acts in every
  // protocol, and five copies of them would be five subtly different federated
  // sign-ins.
  //
  // THE ORDER MATTERS AND IS NOT ARBITRARY:
  //
  //   1. map, so the username exists before anything is filed under it;
  //   2. **CHECK THE SUBJECT (#109, 2026-09-22)** — subjectDecision(): which
  //      local person the partner's subject may become under the
  //      relationship's `fedSubjectPolicy`, its three rules and the
  //      console-administrator refusal. A refusal here writes NOTHING: not the
  //      partner's attributes, not a link, not a counter. It must come before
  //      the session because the session is where the identity funnel WRITES
  //      the partner's attributes onto the entry — until this step existed a
  //      partner naming `admin` had overwritten admin's `mail` before any
  //      refusal could be reached. An unlinked subject naming an existing
  //      person is not refused and not signed in either: it is sent to sign in
  //      HERE as that person first (beginLinking()), and the rest of this
  //      list runs when that comes back to `/federation/link/{handle}`;
  //   3. the relationship's counters;
  //   4. the application record for the partner, so `/admin/applications` knows
  //      the foreign identity provider exists;
  //   5. the session, LAST, because it is the thing that has an effect outside
  //      this process and everything above it is a record of why. It goes
  //      through `authn.startSession()`, which is also where the identity
  //      funnel (`recordAuthentication()`) runs — the funnel that seeds the
  //      directory entry AND carries the mapped attributes and the link to it;
  //      see WHAT THE FUNNEL IS TOLD below for why it is not called separately.
  //
  // Steps 3 to 5 are finishSignIn(), which the linking step calls too.
  // ---------------------------------------------------------------------------
  private completeSignIn(req, res, record, result) {
    const { fedMap, errorCodes, log, federation } = this.deps;
    log.debug("Entering FederationSp.completeSignIn(). id=" + record.fedId);
    if (this.partnerIgnoredFreshSignIn(res)) {
      errorCodes.mark(res, 'STS-FED-0242');
      log.debug("Leaving FederationSp.completeSignIn(). Not a fresh sign-in.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
        'This sign-in had to be a fresh one, and the partner answered with ' +
        'an earlier authentication.');
    }
    // A registration connect is not a sign-in and not a portal link.
    // purpose rides on the connect object fromContext already copies.
    // finishConnect would refuse it: there is no sign-on session.
    if (result.connect && result.connect.purpose === 'registration') {
      log.debug("Leaving FederationSp.completeSignIn(). A registration.");
      return this.finishRegistration(req, res, record, result);
    }
    // A CONNECT FROM THE PORTAL (#565) is not a sign-in: the partner's
    // verified subject is linked to the person who asked, and nothing else
    // happens. See finishConnect().
    if (result.connect) {
      log.debug("Leaving FederationSp.completeSignIn(). A connect.");
      return this.finishConnect(req, res, record, result);
    }
    const mapped = fedMap.mapIncoming(record, result.bag, result.subject);
    // What was dropped, for /admin/federation (#94). A store that cannot be
    // written costs the list and never the sign-in.
    try {
      federation.recordUnmapped(record.fedId, mapped.unmapped);
    } catch (e) {
      log.debug("Caught in FederationSp.completeSignIn(): " +
                ((e && e.message) || e));
    }
    if (!mapped.username) {
      log.debug("Leaving FederationSp.completeSignIn(). There is no username.");
      errorCodes.mark(res, 'STS-FED-0043');
      log.debug("Leaving FederationSp.completeSignIn().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The partner named nobody',
                    'The assertion verified, but nothing in it could be read ' +
                    'as a username: ' +
                    (record.fedUsernameSource
                      ? 'this relationship takes the username from "' +
                        record.fedUsernameSource +
                        '", which was not sent, and there was no subject either'
                      : 'it carried no subject, and no fedUsernameSource is ' +
                        'configured to take one from an attribute instead'),
                    { rows: this.bagRows(result.bag) });
    }
    // A PERSON HOMED IN ANOTHER CELL (#98 D9), before the subject is decided
    // against a directory that does not hold them — and so before anything
    // is linked, provisioned or signed in here. See homeOfSubject().
    if (cells.isMulti()) {
      const self = this;
      log.debug("Leaving FederationSp.completeSignIn(). Asking where the " +
                "subject is homed.");
      return this.homeOfSubject(record, result, mapped)
        .then(function (home: string): unknown {
          if (home) {
            return self.restartAtHome(req, res, record, result, home);
          }
          return self.decideAndFinish(req, res, record, result, mapped);
        }, function (e: any): unknown {
          log.debug("Caught in FederationSp.completeSignIn(): " +
                    ((e && e.message) || e));
          errorCodes.mark(res, 'STS-CELL-0056');
          return self.refuse(res, record, HttpStatus.SERVICE_UNAVAILABLE,
                             'The sign-in could not be finished just now',
                             'Where the person is held could not be read. ' +
                             'Start the federated sign-in again shortly.');
        });
    }
    log.debug("Leaving FederationSp.completeSignIn(). Deciding.");
    return this.decideAndFinish(req, res, record, result, mapped);
  }

  // Steps 2 to 5 of completeSignIn(), once the subject is known to be decided
  // HERE.
  // THE PARTNER'S PHOTO (#719): started once the sign-in has a session, and
  // never awaited, so no sign-in waits on a partner's image host or fails with
  // it. Only where this sign-in's attributes were the partner's to write,
  // which is the rule `applyFederatedAttributes()` follows for `pictureUrl`
  // itself. `common/profile_photo.ts` and `federation/CLAUDE.md` argue it.
  private copyPartnerPhoto(req, record, username, session, decision,
                           detail): void {
    const { log } = this.deps;
    log.debug("Entering FederationSp.copyPartnerPhoto().");
    const fed = (detail && detail.federation) || {};
    const attributes = fed.attributes || {};
    const name = Object.keys(attributes).filter(function (one) {
      return one.toLowerCase() === 'pictureurl';
    })[0];
    const source = name ? String([].concat(attributes[name])[0] || '') : '';
    const mayWrite = (decision && decision.create === true) ||
                     fed.updateAttributes !== false;
    if (session && source && mayWrite) {
      require('../common/profile_photo')
        .noteFederated(req, username, source, record.fedId);
    }
    log.debug("Leaving FederationSp.copyPartnerPhoto().");
  }

  private decideAndFinish(req, res, record, result, mapped) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.decideAndFinish(). id=" + record.fedId);
    const decision = this.subjectDecision(record, result, mapped);
    if (!decision.ok) {
      log.debug("Leaving FederationSp.decideAndFinish(). The subject was " +
                "refused: " + decision.code);
      return this.refuseSubject(res, record, result, mapped, decision);
    }
    if (decision.confirm) {
      log.debug("Leaving FederationSp.decideAndFinish(). A local sign-in " +
                "first, to link " + decision.username + ".");
      return this.beginLinking(req, res, record, result, decision);
    }
    log.debug("Leaving FederationSp.decideAndFinish(). " + decision.how + ".");
    return this.finishSignIn(req, res, record, result, mapped, decision);
  }

  // ---------------------------------------------------------------------------
  // WHERE THE PARTNER'S SUBJECT IS HOMED (#98 D9), in a service deployed as
  // cells. subjectDecision() reads THIS cell's directory, which holds its
  // residents and — for a session exported here — projections of people
  // homed elsewhere, which are not residents. A person homed in another cell
  // is found three ways, in the order subjectDecision() would find them:
  //
  //   1. the person a local entry's federationLink names — a projection's
  //      home from the routing index;
  //   2. with no local holder, a RESIDENT of another cell carrying the link,
  //      asked of every peer (`federation-link-home`): the routing index
  //      keeps names and entryUUIDs, not links;
  //   3. the NAMES the relationship's policy would sign in or create — the
  //      mapped username under any-existing and link-at-first-sign-in, and
  //      `<relationship>~<subject>` under every policy that creates one —
  //      from the routing index. A name homed elsewhere is never created
  //      here, which is also what the index's own claim at creation refuses.
  //
  // Nothing personal leaves this cell and the assertion is not forwarded:
  // the flow restarts at home (restartAtHome()), where the partner — which
  // holds its own sign-on session — answers again at home's consumer, and
  // the decision, a link-at-first-sign-in included, is made there.
  // Answers '' to decide here: single-cell mode, a subject resident here or
  // unknown everywhere, and a peer that cannot be asked (STS-CELL-0123).
  // Rejects where the routing index cannot be read: that nobody has the name
  // is what an account would be made on.
  // ---------------------------------------------------------------------------
  private homeOfSubject(record, result, mapped): Promise<string> {
    const { federation, links, log } = this.deps;
    log.debug("Entering FederationSp.homeOfSubject(). id=" + record.fedId);
    const realmId = realms.currentId();
    const elsewhere = function (home: string): string {
      return home && home !== cells.id() && cells.get(home) ? home : '';
    };
    const stable = links.stableSubjectOf(record, result);
    const holders = stable.ok ? federation.peopleLinkedBy(stable.value) : [];
    if (holders.length === 1) {
      log.debug("Leaving FederationSp.homeOfSubject(). A linked person.");
      return cellRouting.homeOf(realmId, 'name', holders[0].username, true)
        .then(elsewhere);
    }
    if (holders.length > 1) {
      log.debug("Leaving FederationSp.homeOfSubject(). Ambiguous; decided " +
                "here.");
      return Promise.resolve('');
    }
    const policy = federation.subjectPolicyOf(record);
    const names = [];
    if (policy === 'any-existing' || policy === 'link-at-first-sign-in') {
      names.push(mapped.username);
    }
    if (policy !== 'any-existing' && policy !== 'pre-linked' && stable.ok) {
      names.push(links.provisionedName(record.fedId, stable.subject));
    }
    const byLink = stable.ok
      ? FederationSp.linkHomeAtPeers(realmId, stable.value)
      : Promise.resolve('');
    log.debug("Leaving FederationSp.homeOfSubject(). Asking the peers and " +
              "the routing index.");
    return byLink.then(function (home: string): Promise<string> | string {
      if (home) {
        return home;
      }
      return names.reduce(function (found: Promise<string>, name: string) {
        return found.then(function (had: string) {
          return had || !name ? had
            : cellRouting.homeOf(realmId, 'name', name, true)
              .then(elsewhere);
        });
      }, Promise.resolve(''));
    });
  }

  /**
   * Asks every other cell whether one of its RESIDENTS carries a
   * federationLink.
   *
   * @param realmId - the realm
   * @param link - the link value (`links.stableSubjectOf().value`)
   * @returns a promise of the first cell that holds one, or ''
   */
  static linkHomeAtPeers(realmId: string, link: string): Promise<string> {
    helpers.log.debug("Entering FederationSp.linkHomeAtPeers().");
    const channel = require('./../common/cell_channel');
    const asks = cells.peers().map(function (peer) {
      return channel.call(peer.id, LINK_HOME_OP, { realm: realmId,
                                                   link: link })
        .then(function (answer: any) {
          return answer && answer.holds ? peer.id : '';
        }, function (err: any) {
          helpers.log.warn(errorCodes.tag('STS-CELL-0123') + 'federation: ' +
                           'cell "' + peer.id + '" could not be asked ' +
                           'whether a person there carries a partner\'s ' +
                           'link (' + ((err && err.message) || err) + '); ' +
                           'the subject is decided without it.');
          return '';
        });
    });
    helpers.log.debug("Leaving FederationSp.linkHomeAtPeers(). " +
                      asks.length + " peer(s).");
    return Promise.all(asks).then(function (found: string[]) {
      return found.filter(Boolean)[0] || '';
    });
  }

  /**
   * Answers another cell's `federation-link-home`: whether a person RESIDENT
   * here — not a projection — carries the link.
   *
   * @param body - `{ realm, link }`
   * @returns `{ holds }`
   * @throws an Error for an unknown realm
   */
  static answerLinkHome(body: any): { holds: boolean } {
    helpers.log.debug("Entering FederationSp.answerLinkHome().");
    const realmId = String((body && body.realm) || '');
    const realm = realmId ? realms.get(realmId)
                          : realms.get(realms.DEFAULT_ID);
    if (!realm) {
      helpers.log.debug("Leaving FederationSp.answerLinkHome(). No realm.");
      throw new Error('no such realm');
    }
    let holds = false;
    realms.run(realm, function () {
      const cellSessions = require('./../common/cell_sessions');
      holds = federation.peopleLinkedBy(String(body.link || ''))
        .some(function (one) {
          return !cellSessions.isProjected(realmId, 'name', one.username);
        });
    });
    helpers.log.debug("Leaving FederationSp.answerLinkHome(). " + holds);
    return { holds: holds };
  }

  // THE FLOW RESTARTS AT HOME (#98 D9): the browser is pinned to the home
  // cell and sent back to the start the sign-in screen recorded
  // (`authn.restartPendingAtHome()`, the sign-in screen's own restart), or to
  // the flow's return address when it recorded none. The verified assertion
  // is dropped here, unused: nothing about the person is written or carried.
  private restartAtHome(req, res, record, result, home: string) {
    const { authn, log } = this.deps;
    log.debug("Entering FederationSp.restartAtHome(). home=" + home);
    log.info('federation: ' + record.fedId + '\'s partner asserted a person ' +
             'homed in cell "' + home + '"; the flow restarts there (#98 ' +
             'D9).');
    log.debug("Leaving FederationSp.restartAtHome().");
    return authn.restartPendingAtHome(req, res,
                                      String(result.authnPending || ''),
                                      String(result.returnTo || ''), home);
  }

  // ---------------------------------------------------------------------------
  // WHICH LOCAL PERSON THE PARTNER'S SUBJECT MAY BECOME (#109, 2026-09-22).
  //
  // Answers `{ ok: false, code, status, what, why, rule }` — a refusal — or
  // `{ ok: true, username, link, create, how, confirm }`, where `how` is one
  // of:
  //
  //   linked     an entry already carries this subject's federationLink;
  //   confirm    link-at-first-sign-in, and an unlinked subject whose mapped
  //              name is an existing person: that person signs in HERE first;
  //   created    nobody is named, and a new entry may be made — namespaced
  //              `<relationship>~<subject>` except under any-existing, which
  //              uses the mapped name with no namespace — linked at creation
  //              (`create` false where provisioning is off, and the session
  //              is then refused STS-FED-0090 as it always was);
  //   matched    any-existing's name match, development only.
  //
  // THE LINK IS FOUND FIRST, WHATEVER THE POLICY. A subject an administrator,
  // SCIM or an earlier first sign-in linked is the strongest statement this
  // service has about who it is, and it signs in the person it names even
  // where their NAME has since changed at the partner — which is OpenID
  // Connect Core section 5.7's whole point. The policy decides only what
  // happens to a subject nobody linked.
  //
  // THE RULES AND THE ADMINISTRATOR REFUSAL COME LAST AND APPLY TO EVERY
  // ANSWER, a link included: a link says the subject is this person, and the
  // rules say whether this partner may sign this person in at all.
  // ---------------------------------------------------------------------------
  /**
   * Decides which local person a partner's verified subject may become: the
   * person already linked to it, one to confirm and link, a new entry, or a
   * name match (development only), under the relationship's subject policy and
   * rules.
   *
   * @param record - the federation relationship
   * @param result - the verified sign-in
   * @param mapped - the mapped attributes and username
   * @returns `{ ok: true, username, link, create, how, confirm }`, or a refusal
   *   `{ ok: false, code, status, what, why, rule }`
   */
  subjectDecision(record, result, mapped): any {
    const { federation, links, mode, log } = this.deps;
    log.debug("Entering FederationSp.subjectDecision(). id=" + record.fedId);
    const policy = federation.subjectPolicyOf(record);
    if (policy === 'any-existing' && !mode.matchesFederatedNames()) {
      log.debug("Leaving FederationSp.subjectDecision(). any-existing in " +
                "product.");
      return this.subjectRefusal('STS-FED-0094', 'policy',
        'This relationship matches names, which product mode refuses',
        'Its fedSubjectPolicy is any-existing: it would sign in whichever ' +
        'local person has the name the partner sent. Product mode refuses ' +
        'that — OpenID Connect Core section 5.7 makes the issuer and the ' +
        'subject, not a name, the identifier a relying party may rely on. ' +
        'Set the relationship to link-at-first-sign-in, pre-linked or ' +
        'jit-namespaced.');
    }
    const stable = links.stableSubjectOf(record, result);
    const provisioning = this.autocreateOn(record);
    let target = '';
    let how = '';
    let create = false;
    if (stable.ok) {
      const holders = federation.peopleLinkedBy(stable.value);
      if (holders.length > 1) {
        log.debug("Leaving FederationSp.subjectDecision(). Ambiguous.");
        return this.subjectRefusal('STS-FED-0097', 'link',
          'The partner\'s subject is linked to more than one person',
          'The link ' + stable.value + ' is carried by ' +
          holders.map(function (one) { return one.username; }).join(', ') +
          '. A link names one person; remove it from all but one of them ' +
          '(the console\'s person page, POST /admin-api/users/' +
          'federation-unlink or SCIM).');
      }
      if (holders.length === 1) {
        target = holders[0].username;
        how = 'linked';
      }
    }
    if (!target) {
      if (!stable.ok && policy !== 'any-existing') {
        log.debug("Leaving FederationSp.subjectDecision(). Not linkable.");
        return this.subjectRefusal('STS-FED-0096', 'subject',
          'The partner sent no identifier this service can link', 'The ' +
          'assertion verified, but ' + stable.why + '.');
      }
      if (policy === 'pre-linked') {
        log.debug("Leaving FederationSp.subjectDecision(). Not linked.");
        return this.subjectRefusal('STS-FED-0091', 'pre-linked',
          'This person is not linked to the partner',
          'This relationship signs in only people linked to the partner ' +
          'beforehand (fedSubjectPolicy pre-linked), and nobody here carries ' +
          'a link for ' + stable.subject + ' from ' + stable.issuer + '. An ' +
          'administrator links them on their /admin/users page, through ' +
          'POST /admin-api/users/federation-link, or through SCIM.');
      }
      const named = federation.federatedPerson(mapped.username);
      if (policy === 'any-existing') {
        target = mapped.username;
        how = named ? 'matched' : 'created';
        create = !named && provisioning;
      } else if (policy === 'link-at-first-sign-in' && named) {
        target = named.username;
        how = 'confirm';
      } else {
        const namespaced = links.provisionedName(record.fedId,
                                                 stable.subject);
        if (!links.subjectLocalName(stable.subject) ||
            !links.nameFitsDirectory(namespaced)) {
          log.debug("Leaving FederationSp.subjectDecision(). The name " +
                    "cannot be a directory entry.");
          return this.subjectRefusal('STS-FED-0090', 'namespace',
            'This person has not been provisioned',
            'A new entry for this subject would be called ' + namespaced +
            ', and that name cannot be a directory entry here: it is ' +
            'empty, or it carries a character RFC 4514 reserves in a DN. ' +
            'The person has to be created here first and linked to the ' +
            'partner\'s subject.');
        }
        if (federation.federatedPerson(namespaced)) {
          log.debug("Leaving FederationSp.subjectDecision(). The namespaced " +
                    "name is taken.");
          return this.subjectRefusal('STS-FED-0098', 'namespace',
            'The name for this person is already taken',
            'A new entry for this subject would be called ' + namespaced +
            ', and an entry of that name already exists without a link to ' +
            'it. Link that entry to the subject, or remove it.');
        }
        target = namespaced;
        how = 'created';
        create = provisioning;
      }
    }
    const person = federation.federatedPerson(target);
    // THE PARTNER STOPPED VOUCHING FOR THIS PERSON (#373): a verified
    // account-disabled from its own Shared Signals blocks its sign-ins of
    // them, and only its — before any rule, because nothing else this
    // partner says about the person can outweigh the partner saying stop.
    const stopped = fedBlocks.blockOf(record.fedId,
                                      person ? person.username : target);
    if (stopped) {
      log.debug("Leaving FederationSp.subjectDecision(). Blocked.");
      return this.subjectRefusal('STS-FED-0156', 'blocked',
        'The partner has stopped vouching for this person',
        'A verified ' + (stopped.event || 'account-disabled') + ' event ' +
        'from this partner\'s Shared Signals (at ' +
        new Date(Number(stopped.at) || 0).toISOString() + ') blocks its ' +
        'sign-ins of ' + stopped.username + '. Its account-enabled lifts ' +
        'that, and so can an administrator on the relationship\'s page. ' +
        'Signing in here another way is unaffected.');
    }
    const rules = this.subjectRules(record, mapped, target, person);
    if (!rules.ok) {
      log.debug("Leaving FederationSp.subjectDecision(). A rule refused.");
      return rules;
    }
    // THE RELATIONSHIP'S OWN CEILING (#358), after the rules, and only for
    // a person this sign-in would create. A linked person already signed
    // in above. Empty or 0 is unlimited; `ldap.maxEntries` is still the
    // realm's.
    if (!person && create) {
      const cap = federation.provisionCapOf(record);
      if (cap > 0 && federation.provisionedCount(record.fedId) >= cap) {
        log.debug("Leaving FederationSp.subjectDecision(). The cap.");
        return this.subjectRefusal('STS-FED-0090', 'cap',
          'This person has not been provisioned',
          'This relationship may create ' + cap + ' people ' +
          '(fedProvisionCap), and it already has that many. A person ' +
          'already linked still signs in. Raise the cap, or create and ' +
          'link this person here.');
      }
    }
    log.debug("Leaving FederationSp.subjectDecision(). " + how + " " +
              target + ".");
    return { ok: true, policy: policy, how: how,
             username: person ? person.username : target,
             link: stable.ok ? stable.value : '',
             subject: stable.subject, issuer: stable.issuer,
             create: !person && create, confirm: how === 'confirm' };
  }

  /**
   * Creates the person a verified identity assertion (ID-JAG) names, where
   * a sign-in through the relationship would have created them (#3513):
   * the same decision, cap, attribute policy and link. Nobody is signed in.
   * A relationship that would ask the person to confirm creates nobody.
   *
   * @param fedId - the relationship
   * @param claims - the assertion's verified claims
   * @returns whether the person was created
   */
  provisionAsserted(fedId: string, claims: any): boolean {
    const { federation, fedMap, log } = this.deps;
    log.debug("Entering FederationSp.provisionAsserted().");
    const record = federation.get(fedId);
    const result = { subject: claims.sub, issuer: claims.iss, bag: claims };
    const mapped = record && federation.signsIn(record)
      ? fedMap.mapIncoming(record, claims, claims.sub) : null;
    const decision = mapped
      ? this.subjectDecision(record, result, mapped) : null;
    if (!decision || !decision.ok || decision.create !== true ||
        !decision.link) {
      log.debug("Leaving FederationSp.provisionAsserted(). Nobody.");
      return false;
    }
    const told: any = { id: record.fedId, peer: record.fedPeer || '',
      protocol: record.fedProtocol, subject: claims.sub,
      link: decision.link, create: true, policy: decision.policy || '',
      how: decision.how || '', updateAttributes: false,
      attributes: mapped.attributes,
      mailVerified: !this.partnerDisownsMail(claims),
      mapped: mapped.mapped.length, unmapped: [] };
    require('../common/admin_stats').recordAuthentication({
      presented: decision.username, protocol: 'OAuth 2.0',
      method: 'identity assertion (ID-JAG) from ' + claims.iss,
      federation: told,
      note: 'No credential was checked here. The identity provider signed ' +
            'the assertion, and this service verified its signature.' });
    const made = !told.refusedWith &&
      !!federation.federatedPerson(decision.username);
    log.debug("Leaving FederationSp.provisionAsserted(). " + made);
    return made;
  }

  // Whether this relationship creates an entry for an unlinked subject.
  // A stored TRUE or FALSE wins. A missing value is development's on and
  // product's off (`mode.defaultsFederatedAutocreate()`), never a literal.
  private autocreateOn(record): boolean {
    const { federation, mode, log } = this.deps;
    log.debug("Entering FederationSp.autocreateOn().");
    const on = federation.boolOf(record && record.fedAutocreateUsers,
      mode.defaultsFederatedAutocreate());
    log.debug("Leaving FederationSp.autocreateOn().");
    return on;
  }

  // The claim names a partner's group list may arrive under. The WS-Federation
  // role claim is not one of them: it maps to employeeType and authorizes
  // nothing. `groups.claimName` is this realm's own name for the same list.
  private groupNamesOf(mapped): string[] {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.groupNamesOf().");
    const flat = (mapped && mapped.flat) || {};
    const wanted = [
      String(config.value('groups.claimName') || ''),
      'groups',
      'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
      'http://schemas.xmlsoap.org/claims/Group'
    ].map(function (one: string): string {
      return one.trim().toLowerCase();
    }).filter(Boolean);
    const seen: Record<string, boolean> = {};
    const names: string[] = [];
    Object.keys(flat).forEach(function (key: string): void {
      if (wanted.indexOf(String(key).toLowerCase()) < 0) {
        return;
      }
      const values = Array.isArray(flat[key]) ? flat[key] : [flat[key]];
      values.forEach(function (value: unknown): void {
        const name = String(value == null ? '' : value).trim();
        const fold = name.toLowerCase();
        if (!name || seen[fold]) {
          return;
        }
        seen[fold] = true;
        names.push(name);
      });
    });
    log.debug("Leaving FederationSp.groupNamesOf(). " + names.length);
    return names;
  }

  // Memberships from the partner's token, when fedProvisionGroups is on.
  // A name that collides with a group this relationship did not create is
  // ignored and audited; the sign-in already happened and is not undone.
  // One array element is one group name. memberOf is never written.
  // A promise since #1306 — the directory may ask the store whether a name
  // grants something — that never rejects: a failure is audited and the
  // sign-in stands.
  private async provisionGroups(record, username, mapped, decision):
      Promise<void> {
    const { federation, audit, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.provisionGroups().");
    if (!federation.boolOf(record.fedProvisionGroups, false)) {
      log.debug("Leaving FederationSp.provisionGroups(). Off.");
      return;
    }
    const names = this.groupNamesOf(mapped);
    let applied: any = null;
    try {
      applied = await federation.applyFederatedGroups(record.fedId, username,
                                                      names);
    } catch (e) {
      log.debug("Caught in FederationSp.provisionGroups(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-FED-0161') + 'federation: ' +
               record.fedId + ' could not apply group memberships for ' +
               username + ': ' + ((e && e.message) || e) +
               '. The sign-in stands.');
      log.debug("Leaving FederationSp.provisionGroups(). Threw.");
      return;
    }
    const ignored = (applied && applied.ignored) || [];
    const subject = String((decision && decision.subject) || '');
    ignored.forEach(function (one: any): void {
      const group = String((one && one.name) || '');
      const why = String((one && one.reason) || '');
      // A group that grants something by being held (#358) is its own
      // code: it is a partner reaching for authority, not a name collision.
      const granting = why === 'grants';
      const code = granting ? 'STS-FED-0164' : 'STS-FED-0161';
      const because = granting
        ? 'it grants something by being held: ' +
          String((one && one.detail) || '')
        : why;
      log.warn(errorCodes.tag(code) + 'federation: ' +
               record.fedId + ' did not add ' + username + ' to "' +
               group + '" (' + because + '). The sign-in stands.');
      audit.audit({
        action: 'federation.group-ignored',
        actor: 'federation:' + record.fedId,
        channel: 'internal',
        protocol: 'Federation',
        target: username,
        outcome: 'refused',
        errorCode: granting ? 'STS-FED-0164' : 'STS-FED-0161',
        summary: username + ' was not added to the group "' + group +
                 '" through ' + record.fedId + ' (' + because + ')',
        detail: { relationship: String(record.fedId),
                  username: String(username), subject: subject,
                  group: group, reason: why }
      });
    });
    log.debug("Leaving FederationSp.provisionGroups(). " +
              ((applied && applied.joined) || []).length + " joined, " +
              ignored.length + " ignored.");
  }

  // A refusal in subjectDecision()'s shape. `rule` names what refused, for the
  // audit row.
  // error-code: none — the helper's own shape; every caller passes its code
  private subjectRefusal(code, rule, what, why): any {
    const { log } = this.deps;
    log.debug("Entering FederationSp.subjectRefusal(). " + code);
    log.debug("Leaving FederationSp.subjectRefusal().");
    return { ok: false, code: code, status: HttpStatus.FORBIDDEN, rule: rule,
      what: what,
             why: why };
  }

  // ---------------------------------------------------------------------------
  // THE RULES ON TOP OF EVERY POLICY, and the refusal of an administrator.
  //
  // `person` is the entry the sign-in would land on, or null for one it would
  // create — which is in no group, has no mail of its own yet and is nobody's
  // administrator, so each rule reads that case for itself.
  // ---------------------------------------------------------------------------
  private subjectRules(record, mapped, target, person): any {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.subjectRules(). target=" + target);
    if (person && !federation.boolOf(record.fedMayAssertAdministrators,
                                     false)) {
      const administrator = this.administratorRole(person.username);
      if (administrator) {
        log.debug("Leaving FederationSp.subjectRules(). An administrator.");
        return this.subjectRefusal('STS-FED-0093', 'administrator',
          'A partner may not sign in an administrator',
          person.username + ' holds ' + administrator + ', and this ' +
          'relationship does not allow its partner to sign in a console ' +
          'administrator (fedMayAssertAdministrators is off, the default). ' +
          'That holds whatever else is true, a valid link included: a ' +
          'partner\'s signing key must not be a key to this console. ' +
          'Sign in here instead.');
      }
    }
    const groups = (record.fedSubjectGroup || []).map(function (one) {
      return String(one || '').trim();
    }).filter(Boolean);
    if (groups.length) {
      const member = !!person && person.groups.some((group) => {
        return groups.some((wanted) => {
          return wanted.toLowerCase() === String(group.cn || '')
                   .toLowerCase() ||
                 this.dnKey(wanted) === this.dnKey(group.dn);
        });
      });
      if (!member) {
        log.debug("Leaving FederationSp.subjectRules(). Not in the group.");
        return this.subjectRefusal('STS-FED-0092', 'group',
          'This person is outside what the partner may assert',
          (person ? person.username + ' is in none of' :
                    'A new entry would be in none of') + ' the groups this ' +
          'relationship requires (fedSubjectGroup: ' + groups.join(', ') +
          ')' + (person ? '.' : ', so this relationship creates nobody.'));
      }
    }
    const domains = (record.fedSubjectDomain || []).map(function (one) {
      return String(one || '').trim().replace(/^@+/, '').toLowerCase();
    }).filter(Boolean);
    if (domains.length) {
      const sent = this.sentMail(mapped);
      const local = person && person.mail.length ? String(person.mail[0]) : '';
      const sentOk = !!sent && domains.indexOf(this.domainOf(sent)) >= 0;
      const localOk = !local || domains.indexOf(this.domainOf(local)) >= 0;
      if (!sentOk || !localOk) {
        log.debug("Leaving FederationSp.subjectRules(). Outside the domain.");
        return this.subjectRefusal('STS-FED-0092', 'domain',
          'This person is outside what the partner may assert',
          (!sentOk
            ? 'The partner sent ' + (sent ? 'the address ' + sent
                                          : 'no mail address') + ', and'
            : 'The local entry\'s address is ' + local + ', and') +
          ' this relationship admits only ' + domains.join(', ') +
          ' (fedSubjectDomain).');
      }
    }
    const pattern = String(record.fedSubjectPattern || '');
    if (pattern) {
      const dn = person ? person.dn : federation.plannedPersonDn(target);
      if (!federation.subjectPatternMatches(pattern, dn)) {
        log.debug("Leaving FederationSp.subjectRules(). Outside the " +
                  "pattern.");
        return this.subjectRefusal('STS-FED-0092', 'pattern',
          'This person is outside what the partner may assert',
          'The entry ' + (person ? '' : 'this sign-in would create ') + 'is ' +
          (dn || '(nowhere)') + ', which does not match this ' +
          'relationship\'s fedSubjectPattern as a whole.');
      }
    }
    log.debug("Leaving FederationSp.subjectRules(). Allowed.");
    return { ok: true };
  }

  // What makes somebody an administrator a partner may not assert: a place
  // on the realm's console roster (Admin Read, Admin Write or Security
  // Administrator) or REMOTE_PEPS,
  // which hands out the policies this service enforces its own access with.
  // '' for nobody. The roster is the one of the realm the sign-in is in.
  private administratorRole(username) {
    const { rbac, roles, realms, log } = this.deps;
    log.debug("Entering FederationSp.administratorRole().");
    const roster = rbac.rolesOf(username, realms.currentId());
    if (roster && roster.groups && roster.groups.length) {
      log.debug("Leaving FederationSp.administratorRole(). The roster.");
      return 'a place on the console roster (' +
             roster.groups.map(function (one) { return one.role; })
               .join(', ') + ')';
    }
    const held = roles.rolesOf({ kind: 'user', name: username,
                                 authenticated: true }) || [];
    if (held.indexOf('REMOTE_PEPS') >= 0) {
      log.debug("Leaving FederationSp.administratorRole(). REMOTE_PEPS.");
      return 'the REMOTE_PEPS role';
    }
    log.debug("Leaving FederationSp.administratorRole(). Nobody.");
    return '';
  }

  // A DN compared the way this directory compares one, near enough for a
  // rule an administrator typed: case and the spaces around `,` and `=`.
  private dnKey(dn) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.dnKey().");
    log.debug("Leaving FederationSp.dnKey().");
    return String(dn || '').trim().toLowerCase()
      .replace(/\s*([,=])\s*/g, '$1');
  }

  // The address the partner SENT: the mapped `mail`, or the mapped username
  // where it is one.
  private sentMail(mapped) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.sentMail().");
    const attributes = mapped.attributes || {};
    let mail = '';
    Object.keys(attributes).forEach(function (name) {
      if (!mail && name.toLowerCase() === 'mail') {
        const values = [].concat(attributes[name] || []);
        mail = String(values[0] || '');
      }
    });
    if (!mail && String(mapped.username || '').indexOf('@') > 0) {
      mail = String(mapped.username);
    }
    log.debug("Leaving FederationSp.sentMail().");
    return mail;
  }

  private domainOf(address) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.domainOf().");
    const text = String(address || '');
    log.debug("Leaving FederationSp.domainOf().");
    return text.slice(text.lastIndexOf('@') + 1).trim().toLowerCase();
  }

  // ---------------------------------------------------------------------------
  // A REFUSED SUBJECT: the refusal page, 403, the code, and an audit row
  // naming the relationship, the subject and the rule — and NOTHING written
  // on any entry, which is the point of refusing here rather than after the
  // session.
  // ---------------------------------------------------------------------------
  private refuseSubject(res, record, result, mapped, decision) {
    const { audit, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.refuseSubject(). " + decision.code);
    audit.failure(decision.code, {
      protocol: 'Federation', channel: 'http', target: record.fedId,
      summary: 'a federated sign-in through ' + record.fedId + ' for the ' +
               'subject ' + String(result.subject || '') + ' (' +
               String(mapped.username || '') + ') was refused by the ' +
               decision.rule + ' rule: ' + decision.what,
      // error-code: none — decision.code, named where subjectDecision() refused
      outcome: 'refused',
      detail: { relationship: record.fedId, rule: decision.rule,
                subject: String(result.subject || ''),
                issuer: String(result.issuer || record.fedPeer || ''),
                username: String(mapped.username || '') }
    });
    log.info('federation: ' + record.fedId + ' asserted ' +
             String(mapped.username || '') + ' and the ' + decision.rule +
             ' rule refused it (' + decision.code + ').');
    errorCodes.mark(res, decision.code);
    log.debug("Leaving FederationSp.refuseSubject().");
    // error-code: none — marked on the line above, from subjectDecision()
    return this.refuse(res, record, decision.status || HttpStatus.FORBIDDEN,
                       decision.what,
                       decision.why);
  }

  // ---------------------------------------------------------------------------
  // LINK AT FIRST SIGN-IN: THE LOCAL SIGN-IN FIRST (#109).
  //
  // The partner named an existing person and nothing links its subject to
  // them. A name is not an identifier (OpenID Connect Core section 5.7), so
  // the person proves they ARE that local person the way anybody does here —
  // the sign-in screen, with the username fixed to theirs: a password, and a
  // second factor wherever one is held or required, exactly as a local
  // sign-in asks (`authn.ts`'s `finishPasswordSignIn()`). Nothing is written
  // until that comes back: the verified response is held in the request
  // context store under a single-use handle, and `/federation/link/{handle}`
  // is where the local sign-in returns — through `beginAuthentication()`'s
  // pending record, so the return address is server-side (decision 3).
  // ---------------------------------------------------------------------------
  private beginLinking(req, res, record, result, decision) {
    const { authn, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.beginLinking(). " + decision.username);
    const { config, randomId } = this.deps;
    const binding = randomId(24);
    const handle = this.putContext({
      kind: 'link', id: record.fedId, username: decision.username,
      link: decision.link, linkStartedAt: Date.now(),
      bindingHash: this.bindingHashOf(binding),
      // The verified response, whole enough to finish the sign-in with:
      // what completeSignIn() was handed, and nothing a partner can change.
      result: {
        subject: result.subject, issuer: result.issuer || '',
        nameFormat: result.nameFormat || '', bag: result.bag || {},
        amr: result.amr || [], acr: result.acr || '',
        returnTo: result.returnTo || '', application: result.application || '',
        // THE PARTNER'S SESSION (#167), carried across the linking sign-in so
        // the federated session it starts can be ended by the partner too.
        nameQualifier: result.nameQualifier || '',
        spNameQualifier: result.spNameQualifier || '',
        sessionIndex: result.sessionIndex || '',
        sessionNotOnOrAfter: Number(result.sessionNotOnOrAfter) || 0,
        sid: result.sid || '', idToken: result.idToken || '',
        // What verified it, asked again when the step returns (heldSigner()).
        signer: result.signer || null
      }
    });
    let target = '';
    try {
      target = authn.beginAuthentication({
        returnTo: LINK_PATH + '/' + encodeURIComponent(handle),
        protocol: LINK_VIA,
        lockedUsername: decision.username,
        application: '',
        details: [
          { label: 'Linking', value: (record.fedName || record.fedId) + ' (' +
                                     (record.fedPeer || record.fedId) + ')',
            note: 'sign in as ' + decision.username + ' to link the ' +
                  'partner\'s account to it' }
        ]
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-FED-0042') + 'federation: the local ' +
                'sign-in to link ' + decision.username + ' through ' +
                record.fedId + ' could not be started: ' + e.message);
      errorCodes.mark(res, 'STS-FED-0042');
      log.debug("Leaving FederationSp.beginLinking(). Threw.");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'This service failed while ' +
                                           'starting the linking sign-in',
                         e.message);
    }
    log.info('federation: ' + record.fedId + ' asserted ' + decision.username +
             ', whose account is not linked to the partner; they are asked ' +
             'to sign in here first (link-at-first-sign-in).');
    res.append('Set-Cookie', LINK_COOKIE + '=' + binding + '; Path=/; ' +
               'HttpOnly; SameSite=Lax; Max-Age=' +
               Math.max(60, Math.floor(this.contextTtlMs() / 1000)) +
               (config.value('global.https') ? '; Secure' : ''));
    res.set('Cache-Control', 'no-store');
    res.redirect(HttpStatus.SEE_OTHER, target);
    log.debug("Leaving FederationSp.beginLinking(). Sent to " + target + ".");
  }

  // ---------------------------------------------------------------------------
  // GET /federation/link/{handle} — WHERE THE LINKING SIGN-IN RETURNS.
  //
  // Five things must be true, in this order, before anything is written:
  //   1. the handle is one this service minted for a link, unspent and
  //      unexpired — it is spent now, whatever happens next;
  //   1a. this is the BROWSER the partner's response arrived in: LINK_COOKIE,
  //      whose hash is on the context (STS-FED-0111) — see its header;
  //   2. the sign-in screen did not answer with an error: a Cancel, or a
  //      refusal it could not recover from (STS-FED-0099);
  //   3. the browser holds a session whose MOST RECENT authentication is a
  //      LOCAL one, made through the linking screen (`LINK_VIA`), as the
  //      person being linked, after the partner's response arrived — not
  //      whatever session the browser happened to be on (STS-FED-0101);
  //   4. the subject decision, asked AGAIN, still names that person: the
  //      policy, a link made meanwhile, the rules and the administrator
  //      refusal can all have changed while the person was typing.
  // Then finishSignIn(), which records the link, writes the partner's
  // attributes and starts the federated session — in that funnel, in that
  // order.
  // ---------------------------------------------------------------------------
  private linkEndpoint(req, res) {
    const { federation, fedMap, authn, errorCodes, audit, log } = this.deps;
    log.debug("Entering the federation linking endpoint.");
    // A PAGE OF THE FEDERATION SURFACE (#580): every refusal below, and the
    // signed-in page where nothing asked to be returned to, is the shell.
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the federation linking endpoint. Federation is off.");
      return;
    }
    const handle = String(req.params.handle || '');
    const context = /^fed-[A-Za-z0-9_-]{1,64}$/.test(handle)
      ? this.takeContext(handle) : null;
    if (!context || context.kind !== 'link') {
      errorCodes.mark(res, 'STS-FED-0100');
      log.debug("Leaving the federation linking endpoint. No such link.");
      return this.refuse(res, null, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.noLinkWaiting'),
        Sentence.say('refusals.federation.noLinkWaiting',
                     { handle: String(handle) }));
    }
    const record = federation.get(context.id);
    if (!record || record.fedRole !== 'service-provider' ||
        !federation.signsIn(record) || !federation.isUsable(record)) {
      errorCodes.mark(res, record && federation.isEnabled(record)
        ? 'STS-FED-0006' : 'STS-FED-0005');
      log.debug("Leaving the federation linking endpoint. The relationship " +
                "is not usable now.");
      return this.refuse(res, record || null, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.relationshipNotUsable'),
        Sentence.say('refusals.federation.relationshipGonePartner',
                     { id: String(context.id) }));
    }
    // THE BROWSER THAT STARTED IT (see LINK_COOKIE), asked before anything
    // else about the person, and the cookie is spent whatever follows.
    const presented = String(authn.cookiesOf(req)[LINK_COOKIE] || '');
    res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
               'SameSite=Lax; Max-Age=0');
    if (!presented || !this.sameBinding(this.bindingHashOf(presented),
                                        String(context.bindingHash || ''))) {
      errorCodes.mark(res, 'STS-FED-0111');
      log.debug("Leaving the federation linking endpoint. Another browser.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.accountNotLinked'),
        Sentence.say('refusals.federation.linkOtherBrowser'));
    }
    const asked = String((req.query || {}).authn_error || '');
    if (asked) {
      audit.failure('STS-FED-0099', {
        protocol: 'Federation', channel: 'http', target: record.fedId,
        summary: 'linking ' + context.username + ' to the partner of ' +
                 record.fedId + ' ended without a local sign-in (' + asked +
                 '); nothing was linked or written',
        outcome: 'refused',
        detail: { relationship: record.fedId, username: context.username,
                  subject: String(context.result.subject || ''),
                  rule: 'link-at-first-sign-in', error: asked }
      });
      errorCodes.mark(res, 'STS-FED-0099');
      log.debug("Leaving the federation linking endpoint. The local sign-in " +
                "did not happen.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.accountNotLinked'),
        Sentence.say('refusals.federation.linkSignInEnded',
                     { username: String(context.username),
                       asked: String(asked) }));
    }
    // THE PERSON THE LINK IS FOR, WHERE THE BROWSER HOLDS SEVERAL ACCOUNTS
    // (#561): the linking sign-in returns here with a selection ticket for
    // the session it made, and the name is handed over as well, so the
    // session asked about is that person's whatever else this browser
    // holds — never the browser's default, who may be somebody else, and
    // never nobody because two accounts are live. A name naming nobody live
    // here answers no session (a hint never falls back to another account),
    // which is refused below as it always was. A no-op with
    // `authn.multipleAccounts` off.
    authn.hintAccount(req, { loginHint: String(context.username || '') });
    const session = authn.sessionOf(req);
    const events = session && Array.isArray(session.events)
      ? session.events : [];
    const latest = events.length ? events[events.length - 1] : null;
    const fresh = !!session && !!latest &&
      String((session.user && session.user.username) || '').toLowerCase() ===
        String(context.username).toLowerCase() &&
      latest.via === LINK_VIA && latest.authenticated !== false &&
      ((latest.authority || {}).kind || 'local') === 'local' &&
      Number(latest.at || 0) * 1000 >= Number(context.linkStartedAt || 0) -
                                       1000;
    if (!fresh) {
      errorCodes.mark(res, 'STS-FED-0101');
      log.debug("Leaving the federation linking endpoint. No fresh local " +
                "sign-in as " + context.username + ".");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.accountNotLinked'),
        Sentence.say('refusals.federation.linkNeedsSignIn',
                     { username: String(context.username),
                       held: session ? 'different' : 'none' }));
    }
    const mapped = fedMap.mapIncoming(record, context.result.bag,
                                      context.result.subject);
    const decision = this.subjectDecision(record, context.result, mapped);
    if (!decision.ok) {
      log.debug("Leaving the federation linking endpoint. The subject is " +
                "refused now.");
      return this.refuseSubject(res, record, context.result, mapped, decision);
    }
    if (String(decision.username).toLowerCase() !==
        String(context.username).toLowerCase() ||
        (decision.how !== 'confirm' && decision.how !== 'linked')) {
      errorCodes.mark(res, 'STS-FED-0101');
      log.debug("Leaving the federation linking endpoint. The subject now " +
                "names somebody else.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.accountNotLinked'),
        decision.username
          ? Sentence.say('refusals.federation.linkSubjectChanged',
                         { named: String(decision.username),
                           username: String(context.username) })
          : Sentence.say('refusals.federation.linkSubjectChangedSomebody',
                         { username: String(context.username) }));
    }
    // The signer, asked again: the answer was verified before the local
    // sign-in this step waited for (heldSigner()).
    const heldBy = this.heldSigner(res, record, context.result);
    if (heldBy.refused !== undefined) {
      log.debug("Leaving the federation linking endpoint. No signer held.");
      return heldBy.refused;
    }
    log.debug("Leaving the federation linking endpoint. Linking " +
              context.username + ".");
    return this.signerStillAccepted(req, res, record, () => {
      return this.finishSignIn(req, res, record, context.result, mapped,
                               Object.assign({}, decision, {
                                 how: 'confirmed', create: false,
                                 link: context.link || decision.link }));
    }, heldBy.jwk, heldBy.unsigned, heldBy.stillTrue);
  }

  // ---------------------------------------------------------------------------
  // SIGN IN WITH APPLE'S CLIENT SECRET (#565, `apple-client-secret`): an ES256
  // JWT — `iss` the team id, `sub` the client id (the Services ID), `aud`
  // Apple's issuer, `kid` the key id — signed through `common/crypto.js` with
  // the relationship's sealed key, minted per token request and living five
  // minutes. Answers '' where anything it needs is missing or will not sign.
  // ---------------------------------------------------------------------------
  appleClientSecret(record) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.appleClientSecret().");
    const key = federation.clientSigningKeyOf(record);
    const team = String(record.fedTeamId || '').trim();
    const kid = String(record.fedKeyId || '').trim();
    const client = String(record.fedClientId || '').trim();
    if (!key || !team || !kid || !client) {
      log.debug("Leaving FederationSp.appleClientSecret(). Incomplete.");
      return '';
    }
    try {
      const now = Math.floor(Date.now() / 1000);
      // certificate-header: none — signed with the key Apple issued for the
      // Services ID (fedClientSigningKey), which no certificate of this
      // service covers; Apple finds it by kid, and an x5c would be refused.
      const jws = stsCrypto.signJws({ iss: team, sub: client,
        aud: 'https://appleid.apple.com', iat: now, exp: now + 300 },
        key, { algorithm: 'ES256', keyid: kid });
      log.debug("Leaving FederationSp.appleClientSecret(). Signed.");
      return String(jws);
    } catch (e) {
      log.debug("Caught in FederationSp.appleClientSecret(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-FED-0185') + 'federation: the Apple ' +
               'client secret of ' + record.fedId + ' could not be signed: ' +
               ((e && e.message) || e));
      return '';
    }
  }

  // ---------------------------------------------------------------------------
  // POST /federation/notifications/{id} — SIGN IN WITH APPLE'S SERVER-TO-SERVER
  // NOTIFICATIONS (#565, `apple-notifications`). Apple POSTs `{ payload }`, a
  // JWT it signs with the keys at fedJwksUri, `iss` its issuer, `aud` this
  // relationship's client id, carrying `events` — a JSON string naming the
  // `type` and the person's `sub`.
  //
  // It is verified exactly as an ID Token from this relationship is, by
  // verifyForeignJwt() against the relationship's keys and nothing else,
  // and it is accepted once ever (the used-assertion history). What it MEANS
  // is the partner's own statement about its sign-ins, so it is answered the
  // way a partner's `account-disabled` is (#373) — about this relationship,
  // never about the person's other ways in:
  //   * `consent-revoked` and `account-delete`: the person stopped using
  //     Sign in with Apple with this service, or deleted their Apple account.
  //     Their link through this relationship is REMOVED, which the directory's
  //     write hook answers by ending every session it started
  //     (`linksRemoved()`). Their entry stays: it is this service's.
  //   * `email-disabled` and `email-enabled`: the private relay address
  //     stopped or started forwarding. Recorded, and nothing changes: the
  //     address is still the person's.
  // Answers 200 for a verified notification whatever it led to, 400 for one
  // that does not verify (STS-FED-0186), and 404 for a relationship that
  // takes none (STS-FED-0187).
  // ---------------------------------------------------------------------------
  private notificationsEndpoint(req, res) {
    const { federation, audit, errorCodes, parseBody, log } = this.deps;
    log.debug("Entering the federation notifications endpoint.");
    const record = federation.get(String(req.params.id || ''));
    if (!this.enabled() || !record || record.fedRole !== 'service-provider' ||
        !consumerProviders.adapts(record, 'apple-notifications') ||
        !federation.isUsable(record)) {
      errorCodes.mark(res, 'STS-FED-0187');
      log.debug("Leaving the federation notifications endpoint. Not here.");
      return res.status(HttpStatus.NOT_FOUND).json({ error: 'not_found' });
    }
    const body = parseBody(req) || {};
    const token = String(body.payload || '');
    log.debug("Leaving the federation notifications endpoint. Verifying.");
    return this.keysFor(record).then((keySet) => {
      log.debug("Entering the notification's verification.");
      const verified: any = keySet.ok && token
        ? this.verifyForeignJwt(token, record, keySet.keys, {
          issuer: consumerProviders.issuersFor(record),
          audience: String(record.fedClientId || '') || undefined })
        : { ok: false, why: keySet.ok ? 'no payload' : keySet.why };
      let event: any = null;
      try {
        event = verified.ok
          ? JSON.parse(String(verified.payload.events || '{}')) : null;
      } catch (e) {
        log.debug("Caught in the notification's verification: " +
                  ((e && e.message) || e));
        event = null;
      }
      const refused = (why: string) => {
        log.debug("Entering refused().");
        errorCodes.mark(res, 'STS-FED-0186');
        audit.failure('STS-FED-0186', {
          protocol: 'Federation', channel: 'http', target: record.fedId,
          summary: 'a notification for ' + record.fedId + ' was refused: ' +
                   why, outcome: 'refused' });
        log.debug("Leaving refused().");
        return res.status(HttpStatus.BAD_REQUEST).json({ error:
                                                       'invalid_request' });
      };
      const jti = String((verified.payload || {}).jti || '');
      if (!verified.ok || !event || !event.type || !event.sub || !jti) {
        log.debug("Leaving the notification's verification. Refused.");
        return refused(verified.ok ? 'it carries no event or no jti'
                                   : String(verified.why ||
                                            'it did not verify'));
      }
      // FRESH, AS WELL AS ONCE. The history below holds a jti only until
      // the notification's own end, and Apple's carries `iat` and no `exp`:
      // an end invented from the moment of acceptance would let a captured
      // notification be accepted AGAIN once its row was purged. So a
      // notification with no `exp` is bounded by its `iat` — issued within
      // NOTIFICATION_MAX_AGE_S, and not in the future past the clock skew —
      // and its row lives exactly as long as it could be accepted.
      const nowS = Math.floor(Date.now() / 1000);
      const skew = Number(this.deps.config.value('oauth2.clockSkewS')) || 0;
      const exp = Number(verified.payload.exp) || 0;
      const iat = Number(verified.payload.iat) || 0;
      if (!exp && (!iat || iat > nowS + skew ||
                   nowS - iat > NOTIFICATION_MAX_AGE_S + skew)) {
        log.debug("Leaving the notification's verification. Not fresh.");
        return refused(iat ? 'it was issued at ' + iat + ', outside the ' +
                             NOTIFICATION_MAX_AGE_S + ' seconds a ' +
                             'notification with no exp is accepted for'
                           : 'it carries neither exp nor iat');
      }
      // ONCE EVER (rule 3ae): a replayed `consent-revoked` would undo a
      // connection the person made again since.
      // BOUND TO THE RESPONSE (#727): a 2xx spends it, anything else releases
      // it, so a notification a peer cell could not be reached for is
      // refused 503 and accepted when the provider sends it again.
      return usedAssertions.claim({ format: 'jwt',
        use: 'provider-notification', issuer: String(record.fedPeer),
        identifier: jti, request: req,
        expiresAt: ((exp || iat + NOTIFICATION_MAX_AGE_S) + skew) * 1000
      }).then((claimed: any) => {
        log.debug("Entering the notification's claim.");
        if (!claimed.ok) {
          log.debug("Leaving the notification's claim. Refused.");
          return refused(claimed.reason === 'replay'
            ? 'it was already accepted once' : 'the replay history could ' +
              'not prove it unused (' + claimed.reason + ')');
        }
        log.debug("Leaving the notification's claim.");
        return this.applyNotification(res, record, event, req);
      });
    });
  }

  // ---------------------------------------------------------------------------
  // WHAT A VERIFIED PROVIDER NOTIFICATION LEADS TO (#565), IN EVERY CELL (#727).
  // The cell it arrives at removes the links it holds — unlinkHere() — and,
  // in a service deployed as cells, asks every peer to do the same
  // (`PEER_NOTIFICATION_OP`, the partner sign-out's shape: `endAtPeers()` in
  // `federation_slo.ts`), because the person may be homed anywhere and the
  // notification names a subject, not a cell. The match is the relationship
  // and the subject, as data; each cell builds the one link value from them.
  //
  // A PEER THAT CANNOT BE REACHED (STS-CELL-0211) makes the answer 503: the
  // notification's once-ever claim is bound to the response, so it is
  // RELEASED, and the provider's retry is accepted and fanned out again.
  // Removing a link is idempotent, so the cells that did act act again on the
  // retry and change nothing. A 2xx means every cell holding the subject was
  // asked and answered.
  // ---------------------------------------------------------------------------
  private applyNotification(res, record, event, req?) {
    const { audit, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.applyNotification().");
    const type = String(event.type);
    const sub = String(event.sub);
    const here = this.unlinkHere(record, type, sub);
    log.debug("Leaving FederationSp.applyNotification(). Asking the peers.");
    return this.notifyPeers(record, type, sub).then((peers) => {
      log.debug("Entering the notification's fan-out answer.");
      const people = here.people + peers.people;
      const unlinked = here.unlinked + peers.unlinked;
      audit.record({ category: 'federation',
        action: 'federation.provider-notification', target: record.fedId,
        outcome: peers.failed ? 'partial' : 'success',
        summary: record.fedId + ' notified ' + type + ' for a subject held ' +
                 'by ' + people + ' person(s); ' + unlinked +
                 ' link(s) removed' + (peers.failed ? '; ' + peers.failed +
                 ' cell(s) could not be asked, so the notification was not ' +
                 'accepted and the provider may send it again' : '') +
                 ' (#565, #727)',
        detail: { relationship: record.fedId, type: type, people: people,
                  unlinked: unlinked, cellsUnreached: peers.failed } });
      if (peers.failed) {
        errorCodes.mark(res, 'STS-CELL-0211');
        log.debug("Leaving the notification's fan-out answer. Partial.");
        return res.status(HttpStatus.SERVICE_UNAVAILABLE).set('Retry-After',
          '60')
                  .json({ error: 'temporarily_unavailable' });
      }
      void req;
      log.debug("Leaving the notification's fan-out answer. " + type + ".");
      return res.status(HttpStatus.OK).json({ ok: true });
    });
  }

  // THIS CELL'S PART OF A NOTIFICATION (#565, #727): the people here holding
  // the subject's link through the relationship, and — for a type that
  // removes one — the links removed, each through the directory's write hook,
  // which ends the sessions it started. Never the entry. `{ people, unlinked }`.
  unlinkHere(record, type, sub) {
    const { federation, links, log } = this.deps;
    log.debug("Entering FederationSp.unlinkHere(). " + type);
    const value = links.linkValue(record.fedId, record.fedPeer, String(sub));
    const holders = federation.peopleLinkedBy(value) || [];
    let unlinked = 0;
    if (UNLINKING_NOTIFICATIONS.indexOf(String(type)) >= 0) {
      holders.forEach(function (one: any): void {
        // The provider's act: the person is told it was, not that somebody
        // here did it.
        const written = federation.writeFederationLink(
          String(one.username || one.uid || ''), value, false,
          { noticeBy: 'provider' });
        if (written && written.ok !== false) {
          unlinked += 1;
        }
      });
    }
    log.debug("Leaving FederationSp.unlinkHere(). " + unlinked + " of " +
              holders.length + ".");
    return { people: holders.length, unlinked: unlinked };
  }

  // EVERY PEER CELL'S PART (#727). `{ people, unlinked, failed }`; never
  // rejects. Nothing is asked in single-cell mode.
  private notifyPeers(record, type, sub): Promise<{ people: number;
                                                     unlinked: number;
                                                     failed: number }> {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.notifyPeers().");
    if (!cells.isMulti()) {
      log.debug("Leaving FederationSp.notifyPeers(). Single-cell.");
      return Promise.resolve({ people: 0, unlinked: 0, failed: 0 });
    }
    const channel = require('./../common/cell_channel');
    const body = { realm: realms.currentId(), relationship: record.fedId,
                   type: String(type), sub: String(sub) };
    const asks = cells.peers().map(function (peer: any) {
      return channel.call(peer.id, PEER_NOTIFICATION_OP, body)
        .then(function (answer: any) {
          return { people: Number(answer && answer.people) || 0,
                   unlinked: Number(answer && answer.unlinked) || 0,
                   failed: 0 };
        }, function (err: any) {
          log.warn(errorCodes.tag('STS-CELL-0211') + 'federation: cell "' +
                   peer.id + '" could not be asked to apply ' +
                   record.fedId + '\'s ' + type + ' notification: ' +
                   ((err && err.message) || err) + '. The notification is ' +
                   'not accepted, so the provider may send it again.');
          return { people: 0, unlinked: 0, failed: 1 };
        });
    });
    log.debug("Leaving FederationSp.notifyPeers(). Asking " + asks.length +
              " peer(s).");
    return Promise.all(asks).then(function (answers) {
      return answers.reduce(function (sum, one) {
        return { people: sum.people + one.people,
                 unlinked: sum.unlinked + one.unlinked,
                 failed: sum.failed + one.failed };
      }, { people: 0, unlinked: 0, failed: 0 });
    });
  }

  /**
   * Applies, in THIS cell, a provider notification another cell verified and
   * spent (`PEER_NOTIFICATION_OP`, #727). What this cell checks is that the
   * relationship exists here and takes notifications — global configuration,
   * so the same answer the sending cell had — and that the type is one a
   * notification can carry.
   *
   * @param body - `{ realm, relationship, type, sub }`
   * @param peer - the calling cell
   * @returns `{ people, unlinked }`
   * @throws an Error for an unknown realm
   */
  notificationForPeer(body: any, peer: string): { people: number;
                                                  unlinked: number } {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.notificationForPeer(). from " + peer);
    const realmId = String((body && body.realm) || '');
    const realm = realmId ? realms.get(realmId)
                          : realms.get(realms.DEFAULT_ID);
    if (!realm) {
      log.debug("Leaving FederationSp.notificationForPeer(). No realm.");
      throw new Error('no such realm');
    }
    const self = this;
    let out = { people: 0, unlinked: 0 };
    realms.run(realm, function () {
      const record = federation.get(String(body.relationship || ''));
      if (!record || record.fedRole !== 'service-provider' ||
          !consumerProviders.adapts(record, 'apple-notifications') ||
          !String(body.sub || '')) {
        return;
      }
      out = self.unlinkHere(record, String(body.type || ''),
                            String(body.sub));
    });
    log.debug("Leaving FederationSp.notificationForPeer(). " +
              out.unlinked + " unlinked.");
    return out;
  }

  // The `form` source (#565): Apple's `user` field, parsed, or undefined.
  private formSourceOf(record, context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.formSourceOf().");
    const text = String((context && context.formUser) || '');
    if (!text || !consumerProviders.adapts(record, 'apple-user-form-field')) {
      log.debug("Leaving FederationSp.formSourceOf(). None.");
      return undefined;
    }
    try {
      const parsed = JSON.parse(text);
      log.debug("Leaving FederationSp.formSourceOf().");
      return parsed && typeof parsed === 'object' ? parsed : undefined;
    } catch (e) {
      log.debug("Caught in FederationSp.formSourceOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving FederationSp.formSourceOf(). Not JSON.");
      return undefined;
    }
  }

  // ---------------------------------------------------------------------------
  // CONNECTING A PROVIDER TO AN ACCOUNT, FROM THE PORTAL (#565, the plan's
  // decision 6). The person is signed in, and asks `/account-api` to connect
  // a consumer provider: this mints the flow — the context of an ordinary
  // federated sign-in, carrying who asked, the sign-on session the token was
  // issued on and the digest of a secret the browser is given in
  // LINK_COOKIE — and answers the provider's authorization address. The
  // provider answers at the assertion consumer service as for any sign-in,
  // every check made there, and completeSignIn() hands the verified answer
  // to finishConnect() rather than signing anybody in.
  //
  // OpenID Connect and OAuth 2.0 relationships only, of the consumer
  // category: an enterprise partner's links are an administrator's (the
  // console, `/admin-api`, SCIM), and this is the person's door.
  // Answers `{ ok, location, binding }` or `{ ok: false, code, why }`.
  // ---------------------------------------------------------------------------
  // A registration provider (#1395). Not connectDraft: that method
  // refuses every relationship that is not already a consumer, so an
  // enterprise relationship with fedSelfRegistration=yes could never
  // start. SAML and WS-Federation are refused here even when the
  // attribute says yes. Empty means yes only for a consumer.
  registrationProviderOk(record) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.registrationProviderOk().");
    const protocol = record && record.fedProtocol;
    const anchor = String(record && record.fedTrustAnchor || '').trim();
    if (!record || record.fedRole !== 'service-provider' ||
        !federation.signsIn(record) || !federation.isUsable(record) ||
        (protocol !== 'oidc' && protocol !== 'oauth2') ||
        consumerProviders.adapts(record, 'atproto-oauth') ||
        anchor || FapiClient.profileOf(record) ||
        !this.selfRegistrationFlag(record)) {
      log.debug("Leaving FederationSp.registrationProviderOk(). No.");
      return false;
    }
    log.debug("Leaving FederationSp.registrationProviderOk(). Yes.");
    return true;
  }

  selfRegistrationFlag(record) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.selfRegistrationFlag().");
    const flag = String(record && record.fedSelfRegistration || '')
      .trim().toLowerCase();
    let allowed = false;
    if (flag === 'no' || flag === 'false') {
      allowed = false;
    } else if (flag === 'yes' || flag === 'true') {
      allowed = true;
    } else {
      allowed = federation.categoryOf(record) === 'consumer';
    }
    log.debug("Leaving FederationSp.selfRegistrationFlag().");
    return allowed;
  }

  registrationProviders() {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.registrationProviders().");
    let list = [];
    try {
      list = typeof federation.list === 'function' ? federation.list() : [];
    } catch (e) {
      // A register that cannot be listed advertises nobody.
      log.debug("Caught in FederationSp.registrationProviders(): " +
        ((e && e.message) || e));
      list = [];
    }
    const rows = [];
    (Array.isArray(list) ? list : []).forEach((record) => {
      if (this.registrationProviderOk(record)) {
        rows.push({
          id: String(record.fedId || ''),
          name: String(record.fedName || record.fedId || ''),
          protocol: String(record.fedProtocol || '')
        });
      }
    });
    log.debug("Leaving FederationSp.registrationProviders().");
    return rows;
  }

  /**
   * Starts a social registration. purpose and the submitted username
   * are fields of the connect object. session is empty. This does not
   * call connectDraft, finishConnect or autoCreateUser.
   *
   * @param req - the request
   * @param spec - provider (or relationship), username, and the profile
   * @returns `{ ok, location, binding, cookie }` or `{ ok: false, code, why }`
   */
  beginRegistration(req, spec) {
    const { federation, randomId, baseUrlOf, log } = this.deps;
    log.debug("Entering FederationSp.beginRegistration().");
    const given = spec || {};
    const id = String(given.provider || given.relationship || '');
    const record = federation.get(id);
    if (!this.registrationProviderOk(record)) {
      log.debug("Leaving FederationSp.beginRegistration(). Not a provider.");
      return { ok: false, code: 'STS-SREG-0016',
               why: 'Registration is not available.' };
    }
    const binding = randomId(24);
    const pkce = this.pkcePair();
    const handle = this.putContext({
      id: record.fedId, protocol: record.fedProtocol, returnTo: '',
      authnPending: '', application: '',
      nonce: 'n-' + randomId(16),
      pkceVerifier: pkce.verifier, pkceChallenge: pkce.challenge,
      connect: {
        username: String(given.username || ''),
        at: Date.now(),
        session: '',
        bindingHash: this.bindingHashOf(binding),
        back: '/authn/register',
        purpose: 'registration',
        mail: String(given.mail || ''),
        consent: Array.isArray(given.consent) ? given.consent : [],
        attributes: given.attributes || {}
      }
    });
    const location = this.authorizationRequestUrl(baseUrlOf(req),
      record, this.heldContext(handle));
    const answer = this.connectAnswer(record, binding, location);
    log.debug("Leaving FederationSp.beginRegistration().");
    return answer;
  }

  // The browser came back from a registration provider. The binding
  // cookie is the same one a portal connect uses. The create is the
  // registration module's, and it does not start a session.
  finishRegistration(req, res, record, result) {
    const { authn, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.finishRegistration().");
    const c = (result && result.connect) || {};
    const presented = String((authn.cookiesOf(req) || {})[LINK_COOKIE] ||
      '');
    res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
               'SameSite=Lax; Max-Age=0');
    if (!presented || !this.sameBinding(this.bindingHashOf(presented),
                                        String(c.bindingHash || ''))) {
      errorCodes.mark(res, 'STS-FED-0111');
      log.debug("Leaving FederationSp.finishRegistration(). " +
                "Another browser.");
      res.status(HttpStatus.SEE_OTHER).set('Cache-Control', 'no-store')
        .set('Location', '/authn/register').end();
      return undefined;
    }
    let registration = null;
    try {
      registration = require('../authn/registration');
    } catch (e) {
      // The registration module is the only create path. Without it
      // this callback must not fall through into a sign-in.
      log.debug("Caught in FederationSp.finishRegistration(): " +
        ((e && e.message) || e));
      registration = null;
    }
    if (!registration ||
        typeof registration.finishFromProvider !== 'function') {
      errorCodes.mark(res, 'STS-SREG-0016');
      log.debug("Leaving FederationSp.finishRegistration(). No door.");
      res.status(HttpStatus.SEE_OTHER).set('Cache-Control', 'no-store')
        .set('Location', '/authn/register').end();
      return undefined;
    }
    log.debug("Leaving FederationSp.finishRegistration().");
    return registration.finishFromProvider(req, res, record, result);
  }

  beginConnect(req, spec) {
    const { baseUrlOf, log } = this.deps;
    log.debug("Entering FederationSp.beginConnect(). " + spec.relationship);
    const draft = this.connectDraft(req, spec);
    if (!draft.ok) {
      log.debug("Leaving FederationSp.beginConnect(). Not connectable.");
      return draft;
    }
    const location = this.authorizationRequestUrl(baseUrlOf(req),
      draft.record, this.heldContext(draft.handle));
    log.debug("Leaving FederationSp.beginConnect(). To the provider.");
    return this.connectAnswer(draft.record, draft.binding, location);
  }

  /**
   * `beginConnect()`, with a Request Object signed off the event loop where
   * the realm's key is in the HSM (#1955 P8 follow-up); a software key signs
   * the same claims, in place. The portal's connect awaits this one.
   *
   * @param req - the request
   * @param spec - as `beginConnect()`'s
   * @returns a promise of `beginConnect()`'s answer
   */
  async beginConnectAsync(req, spec) {
    const { baseUrlOf, log } = this.deps;
    log.debug("Entering FederationSp.beginConnectAsync(). " +
              spec.relationship);
    const draft = this.connectDraft(req, spec);
    if (!draft.ok) {
      log.debug("Leaving FederationSp.beginConnectAsync(). Not connectable.");
      return draft;
    }
    const location = await this.authorizationRequestUrlAsync(baseUrlOf(req),
      draft.record, this.heldContext(draft.handle));
    log.debug("Leaving FederationSp.beginConnectAsync(). To the provider.");
    return this.connectAnswer(draft.record, draft.binding, location);
  }

  private connectDraft(req, spec) {
    const { federation, randomId, log } = this.deps;
    log.debug("Entering FederationSp.connectDraft(). " + spec.relationship);
    const record = federation.get(String(spec.relationship || ''));
    if (!record || record.fedRole !== 'service-provider' ||
        !federation.signsIn(record) || !federation.isUsable(record) ||
        federation.categoryOf(record) !== 'consumer' ||
        (record.fedProtocol !== 'oidc' && record.fedProtocol !== 'oauth2') ||
        // BLUESKY'S REQUEST IS A DIAL (#746), and this door answers an address
        // at once, with no dial in it. A FAPI PROFILE IS THE SAME (#931): a
        // 2.x profile pushes before the browser moves, and 1-advanced signs a
        // request object this door does not build.
        consumerProviders.adapts(record, 'atproto-oauth') ||
        String(record.fedTrustAnchor || '').trim() ||
        FapiClient.profileOf(record)) {
      log.debug("Leaving FederationSp.connectDraft(). Not connectable.");
      return { ok: false, code: 'STS-FED-0184',
               why: 'That provider cannot be connected here now.' };
    }
    const binding = randomId(24);
    const pkce = this.pkcePair();
    // purpose rides ON the connect object. fromContext copies connect and
    // drops a sibling field, so a self-service link would otherwise finish
    // as an ordinary portal connect with no way to tell them apart later.
    // Only that one purpose is stored. Registration builds its own object.
    const connect: any = {
      username: String(spec.username), at: Date.now(),
      session: String(spec.sessionId || ''),
      bindingHash: this.bindingHashOf(binding),
      back: String(spec.back || '')
    };
    if (spec.purpose === 'self-service-link') {
      connect.purpose = 'self-service-link';
    }
    const handle = this.putContext({
      id: record.fedId, protocol: record.fedProtocol, returnTo: '',
      authnPending: '', application: '',
      // NO NONCE HERE (#2866): it is made where the authorization request
      // is (`issueNonce()`) and only its digest is kept; `nonce` is the
      // value an older node refuses on. The PKCE verifier stays raw because
      // RFC 7636 section 4.5 sends it to the token endpoint; a digest of it
      // could not be.
      nonce: NONCE_DIGEST_ONLY,
      pkceVerifier: pkce.verifier, pkceChallenge: pkce.challenge,
      connect: connect
    });
    log.debug("Leaving FederationSp.connectDraft().");
    return { ok: true, record: record, binding: binding, handle: handle };
  }

  // The answer of a connect, once its address is made.
  private connectAnswer(record, binding, location) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.connectAnswer().");
    // A PROVIDER THAT ANSWERS BY FORM POST (#565: Apple) posts across sites,
    // and a browser sends no SameSite=Lax cookie with that POST, so the
    // binding is SameSite=None there — which a browser takes only with
    // Secure, so over https alone. Over http such a connect cannot be bound,
    // and fails closed (STS-FED-0111).
    const crossSite = String(record.fedResponseMode || '') === 'form_post' &&
      !!this.deps.config.value('global.https');
    log.debug("Leaving FederationSp.connectAnswer().");
    return { ok: true, location: location, binding: binding,
             cookie: LINK_COOKIE + '=' + binding + '; Path=/; HttpOnly; ' +
                     'SameSite=' + (crossSite ? 'None' : 'Lax') +
                     '; Max-Age=' +
                     Math.max(60, Math.floor(this.contextTtlMs() / 1000)) +
                     (this.deps.config.value('global.https') ? '; Secure'
                                                             : '') };
  }

  // ---------------------------------------------------------------------------
  // THE PROVIDER ANSWERED A CONNECT (#565). Verified already — the signature,
  // the issuer, the audience, the nonce, PKCE — by the protocol branch that
  // called completeSignIn(). What is asked here is the account-linking
  // CSRF's question and the subject's:
  //   1. this is the BROWSER the connect began in (LINK_COOKIE, STS-FED-0111);
  //   2. the sign-on session the token was issued on is still live and still
  //      the person's (STS-FED-0181);
  //   3. the partner may assert this person: a console administrator or a
  //      holder of REMOTE_PEPS only where fedMayAssertAdministrators says so
  //      (STS-FED-0183), and the partner's own stop on them (#373) holds;
  //   4. the link is nobody else's (the directory refuses a link two entries
  //      would carry, STS-FED-0182).
  // Then the link `<relationship> <issuer> <subject>` is written onto the
  // person's entry — through the directory's write hook, which tells CAEP
  // and RISC what changed — the person is mailed a security notice, and the
  // browser goes back to the portal page. Nothing else is written: the
  // partner's attributes are not, because the person did not ask for that.
  // ---------------------------------------------------------------------------
  // One subject per relationship per person (#1395), unless the realm
  // raised selfService.identitiesPerProvider. The modules are required
  // here, not at load: ldap_server registers its routes when it is first
  // required, and this file must not pull them forward (rule 1). By the
  // time a connect finishes, the stack has already required it, so this
  // is a cache hit. A throw fails closed. While identity linking is off
  // the method returns before that require, and finishConnect is unchanged.
  private providerLinkLimit(username, fedId, subject) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.providerLinkLimit().");
    let policy = null;
    try {
      policy = require('../common/registration_policy');
    } catch (e) {
      // No policy means the limit cannot be read. A new subject is not
      // stored.
      log.debug("Caught in FederationSp.providerLinkLimit(): " +
        ((e && e.message) || e));
      log.debug("Leaving FederationSp.providerLinkLimit(). No policy.");
      return { blocked: true, limit: 1 };
    }
    let on = false;
    try {
      on = policy.allowed(policy.switches(), 'linkFinish') === true;
    } catch (e) {
      log.debug("Caught in FederationSp.providerLinkLimit(): " +
        ((e && e.message) || e));
      log.debug("Leaving FederationSp.providerLinkLimit(). Unreadable.");
      return { blocked: true, limit: 1 };
    }
    if (!on) {
      log.debug("Leaving FederationSp.providerLinkLimit(). Not applied.");
      return { blocked: false, limit: 0 };
    }
    let limit = 1;
    try {
      limit = policy.integer('selfService.identitiesPerProvider');
    } catch (e) {
      log.debug("Caught in FederationSp.providerLinkLimit(): " +
        ((e && e.message) || e));
      limit = 0;
    }
    if (!(limit >= 1)) {
      limit = 1;
    }
    if (limit > 10) {
      limit = 10;
    }
    let ldap = null;
    let linkLib = null;
    try {
      ldap = require('../ldap/ldap_server');
      linkLib = require('./federation_links');
    } catch (e) {
      // The limit applies and the directory cannot be asked. Fail closed.
      log.debug("Caught in FederationSp.providerLinkLimit(): " +
        ((e && e.message) || e));
      log.debug("Leaving FederationSp.providerLinkLimit(). No directory.");
      return { blocked: true, limit: limit };
    }
    let entry = null;
    try {
      entry = ldap.existingUserEntry(username);
    } catch (e) {
      log.debug("Caught in FederationSp.providerLinkLimit(): " +
        ((e && e.message) || e));
      log.debug("Leaving FederationSp.providerLinkLimit(). Unread.");
      return { blocked: true, limit: limit };
    }
    if (!entry) {
      log.debug("Leaving FederationSp.providerLinkLimit(). No entry.");
      return { blocked: false, limit: limit };
    }
    const values = DomainMap.fieldOf('PersonRecord', 'federationLink',
      (entry.attributes || {})) || [];
    const wanted = String(subject || '');
    const others: { [key: string]: boolean } = {};
    let same = false;
    for (let i = 0; i < values.length; i += 1) {
      const parsed = linkLib.parse(values[i]);
      if (!parsed || parsed.relationship !== fedId) {
        continue;
      }
      if (String(parsed.subject || '') === wanted) {
        same = true;
      } else if (parsed.subject) {
        others[String(parsed.subject)] = true;
      }
    }
    if (same) {
      log.debug("Leaving FederationSp.providerLinkLimit(). Same subject.");
      return { blocked: false, limit: limit };
    }
    const blocked = Object.keys(others).length >= limit;
    log.debug("Leaving FederationSp.providerLinkLimit(). " + blocked);
    return { blocked: blocked, limit: limit };
  }

  private finishConnect(req, res, record, result) {
    const { authn, federation, links, audit, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.finishConnect(). " + record.fedId);
    const c = result.connect || {};
    const back = (problem: string, done?: string) => {
      log.debug("Entering back().");
      const target = String(c.back || '/portal/connected-accounts');
      const joiner = target.indexOf('?') >= 0 ? '&' : '?';
      res.status(HttpStatus.SEE_OTHER).set('Cache-Control', 'no-store')
        .set('Location', target + joiner + (problem
          ? 'problem=' + encodeURIComponent(problem)
          : 'done=' + encodeURIComponent(done))).end();
      log.debug("Leaving back().");
      return undefined;
    };
    const presented = String(authn.cookiesOf(req)[LINK_COOKIE] || '');
    res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
               'SameSite=Lax; Max-Age=0');
    if (!presented || !this.sameBinding(this.bindingHashOf(presented),
                                        String(c.bindingHash || ''))) {
      errorCodes.mark(res, 'STS-FED-0111');
      log.debug("Leaving FederationSp.finishConnect(). Another browser.");
      return back('The provider was not connected: this request was ' +
                  'started in another browser. Start it again from this ' +
                  'page.');
    }
    const signOn = c.session ? authn.sessionById(c.session) : null;
    if (!signOn || authn.sessionEnded(signOn) ||
        signOn.authenticated === false ||
        String((signOn.user || {}).username || '').toLowerCase() !==
          String(c.username || '').toLowerCase()) {
      errorCodes.mark(res, 'STS-FED-0181');
      log.debug("Leaving FederationSp.finishConnect(). Session ended.");
      return back('The provider was not connected: the sign-in it was ' +
                  'started from has ended. Sign in again and connect from ' +
                  'there.');
    }
    if (!federation.boolOf(record.fedMayAssertAdministrators, false) &&
        this.administratorRole(String(c.username))) {
      errorCodes.mark(res, 'STS-FED-0183');
      audit.failure('STS-FED-0183', {
        protocol: 'Federation', channel: 'http', target: record.fedId,
        summary: c.username + ' was not connected to ' + record.fedId +
                 ': a console administrator\'s account is not connected to ' +
                 'a provider unless the relationship allows it',
        outcome: 'refused', detail: { relationship: record.fedId,
                                      username: c.username } });
      log.debug("Leaving FederationSp.finishConnect(). An administrator.");
      return back('The provider was not connected: an administrator\'s ' +
                  'account cannot be signed in to through it.');
    }
    // THE PARTNER'S OWN STOP ON THIS PERSON (#373): a partner that said the
    // person is disabled at its end is not connected to them here.
    if (fedBlocks.blockOf(record.fedId, String(c.username))) {
      errorCodes.mark(res, 'STS-FED-0156');
      log.debug("Leaving FederationSp.finishConnect(). Blocked.");
      return back('The provider was not connected: it has said this ' +
                  'account is disabled at its end.');
    }
    const stable = links.stableSubjectOf(record, result);
    // The limit applies only once a stable subject exists. A partner that
    // sent nothing stable keeps today's refusal from the write below.
    if (stable.ok && String(stable.subject || '').trim()) {
      const limit = this.providerLinkLimit(String(c.username),
        String(record.fedId), String(stable.subject));
      if (limit.blocked) {
        const noun = limit.limit === 1 ? 'identity' : 'identities';
        const sentence = 'This account may link at most ' + limit.limit +
          ' ' + noun + ' from one provider.';
        errorCodes.mark(res, 'STS-SREG-0019');
        audit.audit({
          action: 'registration.link',
          actor: String(c.username),
          errorCode: 'STS-SREG-0019',
          outcome: 'refused',
          protocol: 'Registration',
          channel: 'https',
          target: record.fedId,
          summary: sentence,
          detail: { relationship: record.fedId, limit: limit.limit }
        });
        log.debug("Leaving FederationSp.finishConnect(). Over the limit.");
        return back(sentence);
      }
    }
    const value = links.linkValue(record.fedId, stable.issuer,
                                  stable.subject);
    // The person is told below, as `account-connected`.
    const written = federation.writeFederationLink(String(c.username), value,
                                                   true, { notice: false });
    if (!written || written.ok === false) {
      errorCodes.mark(res, 'STS-FED-0182');
      audit.failure('STS-FED-0182', {
        protocol: 'Federation', channel: 'http', target: record.fedId,
        summary: c.username + ' was not connected to ' + record.fedId +
                 ': ' + ((written && written.errors) || []).join(' '),
        outcome: 'refused', detail: { relationship: record.fedId,
                                      username: c.username } });
      log.debug("Leaving FederationSp.finishConnect(). Not written.");
      return back('The provider was not connected: that account at the ' +
                  'provider is already connected to somebody here.');
    }
    audit.record({ category: 'portal', action: 'federation.connected',
      actor: String(c.username), target: record.fedId, outcome: 'success',
      summary: '"' + c.username + '" connected ' + record.fedId + ' (' +
               (record.fedName || record.fedId) + ') to their account ' +
               '(#565)' });
    try {
      require('../common/mail_uses').notice('account-connected',
        String(c.username), { values: {
          provider: String(record.fedName || record.fedId) },
          via: 'a connected account' });
    } catch (e) {
      log.debug("Caught in FederationSp.finishConnect(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving FederationSp.finishConnect(). Connected.");
    return back('', String(record.fedName || record.fedId));
  }

  // ---------------------------------------------------------------------------
  // WHETHER THE ISSUANCE POLICY LETS THIS SIGN-IN CREATE AN ACCOUNT (#565):
  // `create-account`, with the sign-in's risk facts and the partner's
  // category, provider and address verification, the roles waived. Null to
  // go on — including where there are no risk facts, which is the gate's
  // own rule: nothing to decide on decides nothing. A refusal is audited by
  // the policy enforcement point under its own decision.
  // ---------------------------------------------------------------------------
  private creationRefusal(username, record, result, amr, assessed, fed) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.creationRefusal().");
    let engine: any = null;
    try {
      engine = require('../risk/risk_engine');
    } catch (e) {
      log.debug("Caught in FederationSp.creationRefusal(): " +
                ((e && e.message) || e));
      engine = null;
    }
    const facts = engine && assessed
      ? engine.factsOf(engine.riskOf(assessed), amr, result.acr || '',
                       ['federation'])
      : null;
    if (!facts) {
      log.debug("Leaving FederationSp.creationRefusal(). No risk facts.");
      return null;
    }
    const gate = require('../common/issuance_gate');
    const answer = gate.check({
      application: '', kind: gate.ISSUANCE.ACCOUNT,
      subject: { kind: 'user', name: username, authenticated: true },
      claims: null, risk: facts, rolesWaived: true, deviceDeferred: true,
      authenticationEvent: { authority: {
        kind: 'federation', id: record.fedId,
        category: String((fed && fed.category) || 'enterprise'),
        provider: String((fed && fed.provider) || ''),
        emailVerified: fed && fed.mailVerified === false ? 'false' : 'true' } }
    });
    log.debug("Leaving FederationSp.creationRefusal(). " +
              (answer.allowed ? 'Allowed.' : 'Refused.'));
    return answer.allowed ? null : answer;
  }

  // ---------------------------------------------------------------------------
  // A STEP-UP ON RISK, AFTER A PARTNER (#565). The partner's verified answer
  // is held in the request-context store under a single-use handle, as the
  // linking step holds it, and the browser is bound to it by LINK_COOKIE for
  // that step's reason. `authn.beginSecondFactorAfterFederation()` asks for a
  // factor the person holds here, on a pending record returning to
  // `/federation/stepup/{handle}`; nothing is written until that returns.
  // ---------------------------------------------------------------------------
  private beginStepUp(req, res, record, result, decision, assessed, factor) {
    const { authn, config, randomId, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.beginStepUp(). " + decision.username);
    const binding = randomId(24);
    const handle = this.putContext({
      kind: 'stepup', id: record.fedId, username: decision.username,
      stepStartedAt: Date.now(), bindingHash: this.bindingHashOf(binding),
      result: Object.assign({}, result, { steppedUp: true })
    });
    res.append('Set-Cookie', LINK_COOKIE + '=' + binding + '; Path=/; ' +
               'HttpOnly; SameSite=Lax; Max-Age=' +
               Math.max(60, Math.floor(this.contextTtlMs() / 1000)) +
               (config.value('global.https') ? '; Secure' : ''));
    res.set('Cache-Control', 'no-store');
    let answer: any = null;
    try {
      answer = authn.beginSecondFactorAfterFederation(req, res, {
        username: decision.username,
        returnTo: STEPUP_PATH + '/' + encodeURIComponent(handle),
        via: STEPUP_VIA, assessment: assessed,
        details: [{ label: 'Signing in through',
                    value: (record.fedName || record.fedId),
                    note: 'this sign-in needs a second factor you hold ' +
                          'here (' + factor + ')' }]
      });
    } catch (e) {
      log.debug("Caught in FederationSp.beginStepUp(): " +
                ((e && e.message) || e));
      answer = { handled: false, errorCode: 'STS-RISK-0018' };
    }
    if (answer && answer.handled) {
      log.info('federation: ' + record.fedId + ' signed in ' +
               decision.username + ' and the issuance policy asked for a ' +
               'step-up (' + factor + '); a second factor held here is ' +
               'asked for.');
      log.debug("Leaving FederationSp.beginStepUp(). Asked.");
      return undefined;
    }
    this.takeContext(handle);
    res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
               'SameSite=Lax; Max-Age=0');
    errorCodes.mark(res, 'STS-RISK-0018');
    log.debug("Leaving FederationSp.beginStepUp(). Nothing answers it.");
    return this.refuse(res, record, HttpStatus.FORBIDDEN,
                       'Authentication failed',
      'The assertion verified, and this sign-in needs a second factor held ' +
      'here, which this account does not have.');
  }

  // ---------------------------------------------------------------------------
  // GET /federation/stepup/{handle} — WHERE THE STEP-UP RETURNS (#565).
  //
  // The linking endpoint's checks, for a step-up: the handle (spent now), the
  // browser (LINK_COOKIE, STS-FED-0111), no error from the step, and a
  // session whose LATEST authentication is a local SECOND FACTOR made
  // through this step (`STEPUP_VIA`, `acr` `mfa`), as that person, after the
  // partner answered (STS-FED-0178). Then the held answer finishes as a
  // federated sign-in whose `amr` is `federated` and the factor proved here,
  // with `acr` `mfa`: two factors really were presented, one at the partner
  // and one here — and the subject decision and the policy are asked again,
  // as everything about the person may have moved while they answered.
  // ---------------------------------------------------------------------------
  private stepUpEndpoint(req, res) {
    const { federation, authn, errorCodes, log } = this.deps;
    log.debug("Entering the federation step-up endpoint.");
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the federation step-up endpoint. Federation is off.");
      return undefined;
    }
    const handle = String(req.params.handle || '');
    const context = /^fed-[A-Za-z0-9_-]{1,64}$/.test(handle)
      ? this.takeContext(handle) : null;
    if (!context || context.kind !== 'stepup') {
      errorCodes.mark(res, 'STS-FED-0100');
      log.debug("Leaving the federation step-up endpoint. No such step.");
      return this.refuse(res, null, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.noSignInWaiting'),
        Sentence.say('refusals.federation.noStepFederated',
                     { handle: String(handle) }));
    }
    // THE SESSION THIS STEP'S SECOND FACTOR STARTED, if it did (rcbj's
    // decision 3 on #729): held on the response, so a refusal of the
    // federated finish — here, or anywhere completeSignIn() goes — ends it.
    this.holdStepUpSession(req, res, context);
    const record = federation.get(context.id);
    if (!record || record.fedRole !== 'service-provider' ||
        !federation.signsIn(record) || !federation.isUsable(record)) {
      errorCodes.mark(res, record && federation.isEnabled(record)
        ? 'STS-FED-0006' : 'STS-FED-0005');
      log.debug("Leaving the federation step-up endpoint. Not usable now.");
      return this.refuse(res, record || null, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.relationshipNotUsable'),
        Sentence.say('refusals.federation.relationshipGonePartner',
                     { id: String(context.id) }));
    }
    const presented = String(authn.cookiesOf(req)[LINK_COOKIE] || '');
    res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
               'SameSite=Lax; Max-Age=0');
    if (!presented || !this.sameBinding(this.bindingHashOf(presented),
                                        String(context.bindingHash || ''))) {
      errorCodes.mark(res, 'STS-FED-0111');
      log.debug("Leaving the federation step-up endpoint. Another browser.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.authenticationFailed'),
        Sentence.say('refusals.federation.stepOtherBrowserFederated'));
    }
    const session = authn.sessionOf(req);
    const events = session && Array.isArray(session.events)
      ? session.events : [];
    const latest = events.length ? events[events.length - 1] : null;
    const fresh = !String((req.query || {}).authn_error || '') &&
      !!session && !!latest &&
      String((session.user && session.user.username) || '').toLowerCase() ===
        String(context.username).toLowerCase() &&
      latest.via === STEPUP_VIA && latest.authenticated !== false &&
      String(latest.acr || '') === 'mfa' &&
      ((latest.authority || {}).kind || 'local') === 'local' &&
      Number(latest.at || 0) * 1000 >= Number(context.stepStartedAt || 0) -
                                       1000;
    if (!fresh) {
      errorCodes.mark(res, 'STS-FED-0178');
      log.debug("Leaving the federation step-up endpoint. No fresh second " +
                "factor as " + context.username + ".");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.authenticationFailed'),
        Sentence.say('refusals.federation.stepUpNeedsFactor',
                     { username: String(context.username),
                       held: session ? 'different' : 'none' }));
    }
    // The factor proved here, behind `federated`: the session's own record
    // of what happened, and what meets the step-up the policy asked for.
    const proved = (latest.amr || []).map(String).filter(function (one) {
      return one !== 'federated';
    });
    // The signer, asked again: the answer was verified before the second
    // factor this step waited for (heldSigner()).
    const heldBy = this.heldSigner(res, record, context.result);
    if (heldBy.refused !== undefined) {
      log.debug("Leaving the federation step-up endpoint. No signer held.");
      return heldBy.refused;
    }
    log.debug("Leaving the federation step-up endpoint. Finishing " +
              context.username + ".");
    return this.signerStillAccepted(req, res, record, () => {
      return this.completeSignIn(req, res, record,
        Object.assign({}, context.result, {
          amr: this.federatedAmr(proved), acr: 'mfa', steppedUp: true }));
    }, heldBy.jwk, heldBy.unsigned, heldBy.stillTrue);
  }

  // ---------------------------------------------------------------------------
  // NO SESSION OUTLIVES A REFUSED SIGN-IN (rcbj's decision 3 on #729).
  //
  // The step-up's second factor is a local sign-in, and its finisher starts
  // a session before the browser returns to `/federation/stepup/{handle}`:
  // that is how the endpoint knows the factor was proved. When the federated
  // finish is then refused — the browser, the freshness, the relationship,
  // the subject decision, the policy, an attribute source — that session was
  // a half of a sign-in that did not happen, and it is ENDED through
  // `authn.endSessionById()` (`dropSession()`, so the audit row, CAEP and
  // the back-channel Logout Tokens are the ones every sign-out has) and its
  // cookie cleared. Only a session the step STARTED: its latest event is
  // the step's second factor, as the person the step was for, and its first
  // event is no older than the step. A person who was already signed in
  // keeps the session they had (`startSession()` re-authenticated it).
  // ---------------------------------------------------------------------------
  private holdStepUpSession(req, res, context): void {
    const { authn, log } = this.deps;
    log.debug("Entering FederationSp.holdStepUpSession().");
    let session: any = null;
    try {
      session = authn.sessionOf(req);
    } catch (e) {
      log.debug("Caught in FederationSp.holdStepUpSession(): " +
                ((e && e.message) || e));
      session = null;
    }
    const events = session && Array.isArray(session.events)
      ? session.events : [];
    const latest = events.length ? events[events.length - 1] : null;
    const started = !!session && !!latest && latest.via === STEPUP_VIA &&
      !(Number(session.eventsDropped || 0) > 0) &&
      String((session.user && session.user.username) || '').toLowerCase() ===
        String(context.username || '').toLowerCase() &&
      authn.sessionStartedAt(session) >=
        Number(context.stepStartedAt || 0) - 1000;
    if (!started || !res || !res.locals) {
      log.debug("Leaving FederationSp.holdStepUpSession(). The step started " +
                "no session.");
      return;
    }
    const held = { id: String(session.id || ''),
                   username: String(context.username || ''),
                   realm: realms.current(), ended: false };
    res.locals.fedStepUpSession = held;
    // AND AFTER THE ANSWER, for a refusal drawn by something other than
    // refuse() (an authentication page, an error): the session is ended
    // server-side, in its own realm, where the cookie can no longer be
    // cleared. A success replaced the session (`startSession()`'s
    // `request`) and answers below 400.
    const self = this;
    if (typeof res.on === 'function') {
      res.on('finish', function (): void {
        log.debug("Entering the step-up session's finish check.");
        if (!held.ended && Number(res.statusCode) >= HttpStatus.BAD_REQUEST) {
          realms.run(held.realm, function (): void {
            self.endStepUpSession(res, 'answered ' + res.statusCode);
          });
        }
        log.debug("Leaving the step-up session's finish check.");
      });
    }
    log.debug("Leaving FederationSp.holdStepUpSession(). Held " + held.id +
              ".");
  }

  // Ends the session holdStepUpSession() held, once. Never throws: the
  // refusal it follows has been decided.
  private endStepUpSession(res, why: string): void {
    const { authn, log } = this.deps;
    log.debug("Entering FederationSp.endStepUpSession().");
    const held = res && res.locals ? res.locals.fedStepUpSession : null;
    if (!held || held.ended || !held.id) {
      log.debug("Leaving FederationSp.endStepUpSession(). None held.");
      return;
    }
    held.ended = true;
    try {
      authn.endSessionById(held.id, 'a refused federated sign-in after its ' +
                           'step-up (' + why + ')', 'policy');
      if (!res.headersSent) {
        authn.clearSessionCookie(res);
      }
      log.info(errorCodes.tag('STS-FED-0192') + 'federation: the federated ' +
               'sign-in of "' + held.username + '" was refused after its ' +
               'step-up (' + why + '), so the session its second factor ' +
               'started was ended.');
    } catch (e) {
      log.debug("Caught in FederationSp.endStepUpSession(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-FED-0193') + 'federation: the session ' +
                'a refused step-up started for "' + held.username +
                '" could not be ended: ' + ((e && e.message) || e));
    }
    log.debug("Leaving FederationSp.endStepUpSession().");
  }

  // ---------------------------------------------------------------------------
  // WHAT A FEDERATED NEWCOMER IS ASKED FOR (rcbj's decision 2 on #729, for
  // consumer providers; every relationship since #701, rcbj's choice there).
  //
  // A newcomer is created by the sign-in, and in product mode this realm's
  // attribute policy (#396, `common/attribute_policy.ts`) refuses a create
  // that leaves a required attribute empty — so a provider that sends no
  // surname, Apple, which sends the name on the FIRST authorization only, or
  // an enterprise partner whose assertion or mapping carries no address,
  // would refuse the person at the door (STS-FED-0158). Nothing in the
  // policy is relaxed: the person is asked for EXACTLY the required values
  // the partner did not send, on a short form of the federation surface
  // (`/federation/profile/{handle}`, common/CLAUDE.md 3cl), and the account
  // is created from the partner's values and theirs.
  //
  // * #729 kept the refusal for an ENTERPRISE partner, on the argument that
  //   its mapping (`fedAttributeMap`) is where a missing attribute is
  //   supplied. #701 reversed that: the person is asked whatever the
  //   category, and a value the partner DOES send is never replaced by a
  //   typed one (`withProfileValues()`), so a mapping still wins wherever it
  //   says anything. STS-FED-0158 is left for a name nobody can be asked
  //   for, and for a form whose values still leave the policy unmet.
  //
  // * The answer is the entry as this sign-in would write it — `uid`, the
  //   mapped attributes, a `cn` made of the names (`deriveCommonName()`) —
  //   asked of the policy as the directory asks it (`autoCreateUser()`).
  //   `cn` is never asked: it is made of the names asked for.
  // * Asked only where the policy is enforced (product mode), and only of a
  //   name a person can be given a value for (`mail`, or one
  //   `ldap/person_editor.ts` knows). Anything else keeps the refusal.
  // * The step is the federation surface's own: the partner's verified
  //   answer is held under a single-use handle, the browser bound to it by
  //   LINK_COOKIE as the linking step's is, and the form carries a token
  //   held with the handle. A wrong value draws the form again under a new
  //   handle, five times at most.
  // * A typed address is UNVERIFIED (`mailVerified` false), whatever the
  //   provider said of the address it did not send.
  // ---------------------------------------------------------------------------
  private profileMissing(username: string, mapped): string[] {
    const { log } = this.deps;
    log.debug("Entering FederationSp.profileMissing().");
    const policy = require('../common/attribute_policy');
    const prospective: any = Object.assign({ uid: [String(username)] },
                                           (mapped && mapped.attributes) || {});
    policy.deriveCommonName(prospective);
    const refusal = policy.createRefusal(prospective);
    if (!refusal) {
      log.debug("Leaving FederationSp.profileMissing(). Nothing missing.");
      return [];
    }
    // `cn` is made of the names asked for, and asked only where it is not.
    const filled: any = Object.assign({}, prospective);
    refusal.missing.forEach(function (name: string): void {
      if (name.toLowerCase() !== 'cn') {
        filled[name] = ['x'];
      }
    });
    policy.deriveCommonName(filled);
    const cnStill = policy.missingFrom(filled).some(function (n: string) {
      return n.toLowerCase() === 'cn';
    });
    const asked = refusal.missing.filter(function (name: string): boolean {
      const lower = name.toLowerCase();
      return lower !== 'uid' && (lower !== 'cn' || cnStill);
    });
    log.debug("Leaving FederationSp.profileMissing(). " + asked.join(', '));
    return asked;
  }

  // Whether a person can be asked for a value of an attribute: `mail`, or
  // one the person editor holds a create's values to.
  private profileAskable(name: string): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationSp.profileAskable(). " + name);
    if (name.toLowerCase() === 'mail') {
      log.debug("Leaving FederationSp.profileAskable(). The address.");
      return true;
    }
    let known = false;
    try {
      known = require('../ldap/person_editor')
        .checkCreateValues(name, ['x']) !== null;
    } catch (e) {
      log.debug("Caught in FederationSp.profileAskable(): " +
                ((e && e.message) || e));
      known = false;
    }
    log.debug("Leaving FederationSp.profileAskable(). " + known);
    return known;
  }

  // The label a field is drawn with: the catalogue's, which is the console's
  // (a custom attribute's is its definition's), or the name.
  private profileLabelOf(name: string): string {
    const { log } = this.deps;
    log.debug("Entering FederationSp.profileLabelOf(). " + name);
    let label = name;
    try {
      const row = require('../common/attribute_policy').catalogue()
        .filter(function (one: any): boolean {
          return String(one.name).toLowerCase() === name.toLowerCase();
        })[0];
      label = (row && row.label) || name;
    } catch (e) {
      log.debug("Caught in FederationSp.profileLabelOf(): " +
                ((e && e.message) || e));
      label = name;
    }
    log.debug("Leaving FederationSp.profileLabelOf().");
    return String(label);
  }

  // Holds the partner's answer and sends the browser to the form.
  private beginProfile(req, res, record, result, decision, asked: string[]) {
    const { config, randomId, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.beginProfile(). " + decision.username);
    const binding = randomId(24);
    const handle = this.putContext({
      kind: 'profile', id: record.fedId, username: decision.username,
      asked: asked.slice(0), attempts: 0, csrf: randomId(24), problem: '',
      bindingHash: this.bindingHashOf(binding),
      result: Object.assign({}, result)
    });
    res.append('Set-Cookie', LINK_COOKIE + '=' + binding + '; Path=/; ' +
               'HttpOnly; SameSite=Lax; Max-Age=' +
               Math.max(60, Math.floor(this.contextTtlMs() / 1000)) +
               (config.value('global.https') ? '; Secure' : ''));
    res.set('Cache-Control', 'no-store');
    log.info('federation: ' + record.fedId + ' signed in a newcomer, ' +
             decision.username + ', without ' + asked.join(', ') + ', which ' +
             'this realm\'s attribute policy requires; asking them.');
    errorCodes.mark(res, 'STS-FED-0188');
    log.debug("Leaving FederationSp.beginProfile(). To the form.");
    return res.redirect(HttpStatus.SEE_OTHER, realms.currentPrefix() +
      PROFILE_PATH + '/' +
                             encodeURIComponent(handle));
  }

  // The form's view, for the handle that holds it.
  private profileView(record, context, handle: string): any {
    const { log } = this.deps;
    log.debug("Entering FederationSp.profileView().");
    const profile = consumerProviders.profileFor(record.fedProvider);
    const self = this;
    const view = {
      kind: 'profile', relationship: String(record.fedId),
      partner: String(record.fedName || record.fedId),
      provider: String((profile && profile.label) || ''),
      action: PROFILE_PATH + '/' + encodeURIComponent(handle),
      csrf: String(context.csrf || ''),
      problem: String(context.problem || ''),
      fields: [].concat(context.asked || []).map(function (name: string) {
        return { name: name, label: self.profileLabelOf(name),
                 type: name.toLowerCase() === 'mail' ? 'email' : 'text',
                 max: PROFILE_VALUE_MAX };
      })
    };
    log.debug("Leaving FederationSp.profileView().");
    return view;
  }

  // The context a profile handle names, the relationship and the browser
  // checked; or the refusal already answered (null).
  private profileContext(req, res, spend: boolean): any {
    const { federation, authn, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.profileContext().");
    const handle = String(req.params.handle || '');
    const valid = /^fed-[A-Za-z0-9_-]{1,64}$/.test(handle);
    let context = valid
      ? (spend ? this.takeContext(handle) : this.heldContext(handle)) : null;
    if (context && !spend && Number(context.expires) < Date.now()) {
      context = null;
    }
    if (!context || context.kind !== 'profile') {
      errorCodes.mark(res, 'STS-FED-0100');
      log.debug("Leaving FederationSp.profileContext(). No such step.");
      this.refuse(res, null, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.noSignInWaiting'),
        Sentence.say('refusals.federation.noStep',
                     { handle: String(handle) }));
      return null;
    }
    const presented = String(authn.cookiesOf(req)[LINK_COOKIE] || '');
    if (!presented || !this.sameBinding(this.bindingHashOf(presented),
                                        String(context.bindingHash || ''))) {
      if (spend) {
        res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
                   'SameSite=Lax; Max-Age=0');
      }
      errorCodes.mark(res, 'STS-FED-0111');
      log.debug("Leaving FederationSp.profileContext(). Another browser.");
      this.refuse(res, null, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.authenticationFailed'),
        Sentence.say('refusals.federation.stepOtherBrowser'));
      return null;
    }
    const record = federation.get(context.id);
    if (!record || record.fedRole !== 'service-provider' ||
        !federation.signsIn(record) || !federation.isUsable(record)) {
      errorCodes.mark(res, record && federation.isEnabled(record)
        ? 'STS-FED-0006' : 'STS-FED-0005');
      log.debug("Leaving FederationSp.profileContext(). Not usable now.");
      this.refuse(res, record || null, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.relationshipNotUsable'),
        Sentence.say('refusals.federation.relationshipGoneProvider',
                     { id: String(context.id) }));
      return null;
    }
    log.debug("Leaving FederationSp.profileContext().");
    return { context: context, record: record, handle: handle };
  }

  // ---------------------------------------------------------------------------
  // GET /federation/profile/{handle} — THE FORM (rcbj's decision 2 on #729).
  // The surface's shell with the view in it; SCRIPT IS REQUIRED. Nothing is
  // spent: the POST spends the handle.
  // ---------------------------------------------------------------------------
  private profileEndpoint(req, res) {
    const { errorCodes, log } = this.deps;
    log.debug("Entering the federation profile endpoint.");
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the federation profile endpoint. Federation is off.");
      return undefined;
    }
    const found = this.profileContext(req, res, false);
    if (!found) {
      log.debug("Leaving the federation profile endpoint. Refused.");
      return undefined;
    }
    FederationPages.send(res, HttpStatus.OK,
      this.profileView(found.record, found.context, found.handle),
      { application: String((found.context.result || {}).application || '') });
    log.debug("Leaving the federation profile endpoint. The form.");
    return undefined;
  }

  // ---------------------------------------------------------------------------
  // POST /federation/profile/{handle} — THE VALUES. The handle is spent, the
  // browser and the form's token checked, each value held to its attribute's
  // rules; then the held answer finishes as the sign-in it was, with the
  // values beside the provider's — the subject decision, the creation
  // question and the policy asked again.
  // ---------------------------------------------------------------------------
  private profileSubmit(req, res) {
    const { errorCodes, log } = this.deps;
    log.debug("Entering the federation profile submission.");
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the federation profile submission. Federation is " +
                "off.");
      return undefined;
    }
    const found = this.profileContext(req, res, true);
    if (!found) {
      log.debug("Leaving the federation profile submission. Refused.");
      return undefined;
    }
    const { context, record } = found;
    // The form's body as every POST here is read (`paramsOf()`'s parser),
    // and never the query string.
    const parsed = this.deps.parseBody(req);
    const body = parsed && typeof parsed === 'object' ? parsed : {};
    const token = String(body.csrf || '');
    const held = String(context.csrf || '');
    if (!token || !held || !stsCrypto.constantTimeEquals(token, held)) {
      res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
                 'SameSite=Lax; Max-Age=0');
      errorCodes.mark(res, 'STS-FED-0189');
      log.debug("Leaving the federation profile submission. No token.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.authenticationFailed'),
        Sentence.say('refusals.federation.formNoToken'));
    }
    const values: Record<string, string> = {};
    const problems: string[] = [];
    [].concat(context.asked || []).forEach((name: string) => {
      const raw = body[name];
      const value = String(Array.isArray(raw) ? (raw[0] === undefined ? ''
                                                                : raw[0])
                                              : (raw === undefined ||
                                                 raw === null ? '' : raw))
        .trim();
      const label = this.profileLabelOf(name);
      if (!value) {
        problems.push(label + ' is required.');
        return;
      }
      if (value.length > PROFILE_VALUE_MAX || PROFILE_CONTROL.test(value)) {
        problems.push(label + ' is at most ' + PROFILE_VALUE_MAX +
                      ' characters, with no control characters.');
        return;
      }
      if (name.toLowerCase() === 'mail') {
        if (!PROFILE_EMAIL_SHAPE.test(value)) {
          problems.push(label + ' is not an email address.');
          return;
        }
        values[name] = value;
        return;
      }
      let checked: any = null;
      try {
        checked = require('../ldap/person_editor')
          .checkCreateValues(name, [value]);
      } catch (e) {
        log.debug("Caught in the federation profile submission: " +
                  ((e && e.message) || e));
        checked = { error: 'The value for ' + label + ' could not be ' +
                           'checked.' };
      }
      if (!checked || checked.error) {
        problems.push(String((checked && checked.error) ||
                             label + ' cannot be given here.'));
        return;
      }
      values[checked.name || name] = String((checked.values || [value])[0]);
    });
    if (problems.length) {
      const attempts = Number(context.attempts || 0) + 1;
      if (attempts >= PROFILE_MAX_ATTEMPTS) {
        res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
                   'SameSite=Lax; Max-Age=0');
        errorCodes.mark(res, 'STS-FED-0191');
        log.debug("Leaving the federation profile submission. Too many " +
                  "tries.");
        return this.refuse(res, record, HttpStatus.BAD_REQUEST,
          Sentence.say('refusals.federation.what.authenticationFailed'),
          Sentence.say('refusals.federation.formIncomplete',
                       { attempts: Number(attempts) }));
      }
      const again = Object.assign({}, context, {
        attempts: attempts, problem: problems.join(' ') });
      delete again.handle;
      delete again.startedAt;
      delete again.expires;
      const next = this.putContext(again);
      errorCodes.mark(res, 'STS-FED-0190');
      log.debug("Leaving the federation profile submission. Asked again.");
      FederationPages.send(res, HttpStatus.BAD_REQUEST, this.profileView(record,
        again, next),
        { application: String((context.result || {}).application || '') });
      return undefined;
    }
    res.append('Set-Cookie', LINK_COOKIE + '=; Path=/; HttpOnly; ' +
               'SameSite=Lax; Max-Age=0');
    log.info('federation: the newcomer ' + context.username + ' through ' +
             record.fedId + ' gave ' + Object.keys(values).join(', ') +
             '; finishing the sign-in.');
    // The signer, asked again: the answer was verified before the form this
    // step waited for (heldSigner()).
    const heldBy = this.heldSigner(res, record, context.result);
    if (heldBy.refused !== undefined) {
      log.debug("Leaving the federation profile submission. No signer held.");
      return heldBy.refused;
    }
    log.debug("Leaving the federation profile submission. Finishing.");
    return this.signerStillAccepted(req, res, record, () => {
      return this.completeSignIn(req, res, record,
        Object.assign({}, context.result, { profileSupplied: values }));
    }, heldBy.jwk, heldBy.unsigned, heldBy.stillTrue);
  }

  // The values a newcomer gave, on the mapped attributes this sign-in
  // writes; only where the partner sent none.
  private withProfileValues(mapped, supplied): any {
    const { log } = this.deps;
    log.debug("Entering FederationSp.withProfileValues().");
    const attributes = Object.assign({}, (mapped && mapped.attributes) || {});
    Object.keys(supplied || {}).forEach(function (name: string): void {
      const already = Object.keys(attributes).some(function (k: string) {
        return k.toLowerCase() === name.toLowerCase() &&
               [].concat(attributes[k] || []).some(function (v: any) {
                 return String(v).trim() !== '';
               });
      });
      if (!already) {
        attributes[name] = [String(supplied[name])];
      }
    });
    log.debug("Leaving FederationSp.withProfileValues().");
    return Object.assign({}, mapped, { attributes: attributes });
  }

  // The SHA-256 of a linking cookie's value, which is what the context holds.
  // THE BROWSER THAT STARTED A FLOW (#1497, ASVS 5.0.0 10.1.2, 10.2.1): a cookie
  // per flow, so that two tabs do not undo each other. SameSite=None because a
  // SAML or form_post answer arrives as a cross-site POST, which a Lax cookie
  // would not ride.
  //
  // THE NAME CARRIES THE START TIME (#2139), base 36 and fixed width before
  // the random part, so that `evictOldFlowCookies()` can tell the oldest
  // without a store. A cookie named before #2139 has no time and counts as
  // the oldest of all; its context still names it, so it binds as before.
  private bindFlowToBrowser(req, res, contextRecord) {
    const { log, randomId } = this.deps;
    log.debug("Entering FederationSp.bindFlowToBrowser().");
    if (!require('../common/mode').bindsSignInSteps()) {
      log.debug("Leaving FederationSp.bindFlowToBrowser(). Not in this mode.");
      return;
    }
    this.evictOldFlowCookies(req, res);
    const binding = randomId(24);
    const name = FLOW_COOKIE_PREFIX +
      Date.now().toString(36).padStart(FLOW_COOKIE_TIME_WIDTH, '0') +
      randomId(8);
    contextRecord.browserCookie = name;
    contextRecord.browserBinding = this.bindingHashOf(binding);
    res.append('Set-Cookie', name + '=' + binding + '; Path=/; HttpOnly; ' +
               'Secure; SameSite=None; Max-Age=' +
               Math.max(60, Math.floor(this.contextTtlMs() / 1000)));
    log.debug("Leaving FederationSp.bindFlowToBrowser().");
  }

  // A flow cookie's clearing line: the attributes it was set with, so the
  // browser removes that cookie and not some other of the same name.
  private static flowCookieClearLine(name: string): string {
    helpers.log.debug("Entering FederationSp.flowCookieClearLine().");
    helpers.log.debug("Leaving FederationSp.flowCookieClearLine().");
    return name + '=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0';
  }

  // When a flow cookie's flow started, from its name; 0 for a name from
  // before #2139, which carries none.
  private static flowCookieStartedAt(name: string): number {
    helpers.log.debug("Entering FederationSp.flowCookieStartedAt().");
    const rest = name.slice(FLOW_COOKIE_PREFIX.length);
    const time = rest.slice(0, FLOW_COOKIE_TIME_WIDTH);
    if (rest.length <= FLOW_COOKIE_TIME_WIDTH || !/^[0-9a-z]+$/.test(time)) {
      helpers.log.debug("Leaving FederationSp.flowCookieStartedAt(). No time.");
      return 0;
    }
    const at = parseInt(time, 36);
    helpers.log.debug("Leaving FederationSp.flowCookieStartedAt().");
    return isFinite(at) ? at : 0;
  }

  // THE BOUND ON ACCUMULATION (#2139; FLOW_COOKIE_PREFIX argues it): the
  // flow cookies this browser presents, and the oldest of them cleared
  // until the one about to be set makes MAX_LIVE_FLOW_COOKIES. Their
  // contexts are left to expire: nothing here knows their handles.
  private evictOldFlowCookies(req, res) {
    const { log, authn } = this.deps;
    log.debug("Entering FederationSp.evictOldFlowCookies().");
    const live = Object.keys(authn.cookiesOf(req) || {})
      .filter(function (name: string): boolean {
        return name.indexOf(FLOW_COOKIE_PREFIX) === 0;
      });
    const over = live.length - (MAX_LIVE_FLOW_COOKIES - 1);
    if (over <= 0) {
      log.debug("Leaving FederationSp.evictOldFlowCookies(). " + live.length +
                " live.");
      return;
    }
    live.sort(function (a: string, b: string): number {
      return FederationSp.flowCookieStartedAt(a) -
             FederationSp.flowCookieStartedAt(b);
    });
    live.slice(0, over).forEach(function (name: string): void {
      res.append('Set-Cookie', FederationSp.flowCookieClearLine(name));
    });
    log.info('federation: this browser held ' + live.length + ' live sign-in ' +
             'flow cookies; the oldest ' + over + ' cleared as another flow ' +
             'starts (at most ' + MAX_LIVE_FLOW_COOKIES + ').');
    log.debug("Leaving FederationSp.evictOldFlowCookies(). Cleared " + over +
              ".");
  }

  // THE FLOW'S COOKIE CLEARED WITH ITS ANSWER (#2139). Every answer the
  // assertion consumer service gives for a flow ENDS it in this browser: a
  // success signs the person in (or moves on to a linking, profile or
  // step-up step, each bound by LINK_COOKIE and a context of its own), and a
  // refusal — the partner's error or status, an answer refused here, a
  // context spent or expired — tells them to start again, which sets a new
  // cookie. So the clear is not threaded through the five protocols' dozens
  // of exits: it is put on the response here, once, for the flow the answer
  // names, and only where this browser presents that cookie.
  //
  // AT THE FLUSH, NOT NOW, for `cell_placement.ts`'s `setAffinityOnAnswer()`
  // reason: a successful sign-in ends in `authn.ts`'s `setCookieHeader()`,
  // which REPLACES every Set-Cookie before it, so a line appended here would
  // be thrown away on exactly the path that matters most. A flow that has
  // EXPIRED is the browser's: the cookie's Max-Age is the context's lifetime.
  private releaseFlowCookieAtAnswer(req, res, handle: string): void {
    const { log, authn } = this.deps;
    log.debug("Entering FederationSp.releaseFlowCookieAtAnswer().");
    if (!handle || !res || typeof res.writeHead !== 'function' ||
        (res.locals && res.locals.fedFlowCookieReleased)) {
      log.debug("Leaving FederationSp.releaseFlowCookieAtAnswer(). Nothing " +
                "to do.");
      return;
    }
    const held = this.heldContext(handle);
    const name = String((held && held.browserCookie) || '');
    const presented = authn.cookiesOf(req) || {};
    if (!name || !Object.prototype.hasOwnProperty.call(presented, name)) {
      log.debug("Leaving FederationSp.releaseFlowCookieAtAnswer(). No flow " +
                "cookie held.");
      return;
    }
    if (res.locals) {
      res.locals.fedFlowCookieReleased = true;
    }
    const line = FederationSp.flowCookieClearLine(name);
    const original = res.writeHead;
    res.writeHead = function flowCookieWriteHead(this: any, ...args: any[]) {
      log.debug("Entering flowCookieWriteHead().");
      res.writeHead = original;
      const already = res.getHeader('Set-Cookie');
      const lines = already === undefined ? [] : [].concat(already);
      res.setHeader('Set-Cookie', lines.concat([line]));
      log.debug("Leaving flowCookieWriteHead().");
      return original.apply(this, args);
    };
    log.debug("Leaving FederationSp.releaseFlowCookieAtAnswer().");
  }

  // Whether this browser started the flow. A context with no binding is one
  // the mode did not bind.
  private flowIsThisBrowsers(req, context) {
    const { log, authn } = this.deps;
    log.debug("Entering FederationSp.flowIsThisBrowsers().");
    if (!context || !context.browserCookie) {
      log.debug("Leaving FederationSp.flowIsThisBrowsers(). Not bound.");
      return true;
    }
    const presented = String(authn.cookiesOf(req)[context.browserCookie] || '');
    log.debug("Leaving FederationSp.flowIsThisBrowsers().");
    return !!presented && this.sameBinding(this.bindingHashOf(presented),
                                           context.browserBinding);
  }

  private bindingHashOf(value) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.bindingHashOf().");
    log.debug("Leaving FederationSp.bindingHashOf().");
    return stsCrypto.digest('sha256', String(value), 'base64url');
  }

  // Two binding hashes compared in constant time.
  private sameBinding(a, b) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.sameBinding().");
    // An empty binding matches nothing; two of different lengths answer
    // false in constantTimeEquals(), as the length check here did.
    const left = String(a || '');
    const same = left.length > 0 &&
                 stsCrypto.constantTimeEquals(left, String(b || ''));
    log.debug("Leaving FederationSp.sameBinding(). " + same);
    return same;
  }

  // ---------------------------------------------------------------------------
  // STEPS 3 TO 5 of completeSignIn()'s list, for a subject the decision has
  // already admitted: the counters, the partner's application record, and the
  // session — which carries the LINK, and the partner's attributes, to the
  // directory through the identity funnel.
  // ---------------------------------------------------------------------------
  private finishSignIn(req, res, record, result, mapped, decision) {
    const {
      applications, authn, federation, errorCodes, log
    } = this.deps;
    log.debug("Entering FederationSp.finishSignIn(). " + decision.username);
    const username = decision.username;
    // WHAT A NEWCOMER GAVE (rcbj's decision 2 on #729), beside what the
    // provider sent, for the account this sign-in creates and no other.
    const supplied = result.profileSupplied && decision.create === true
      ? result.profileSupplied : null;
    if (supplied) {
      mapped = this.withProfileValues(mapped, supplied);
    }
    const protocolLabel = (federation.protocolRow(record.fedProtocol) ||
                           {}).label ||
      record.fedProtocol;
    const via = 'Federation (' + protocolLabel + ')';
    // What the PARTNER said it did, behind `federated`. See decision 1:
    // `federated` is not an RFC 8176 value and deliberately is not one. See
    // federatedAmr() for why it now LEADS the partner's values rather than
    // replacing them — and why every protocol branch goes through that
    // function.
    const amr = this.federatedAmr(result.amr);

    // WHAT THE FUNNEL IS TOLD, and it goes through `startSession()` rather than
    // through a `stats.recordAuthentication()` call of its own. That was
    // written the other way round first and produced TWO authentication records
    // for one federated sign-in — /admin/users counted every arrival twice and
    // the audit log carried a duplicate of each — because `startSession()` has
    // always recorded the authentication itself. See its sixth argument, where
    // the reasoning is written down.
    const detail = {
      // No indefinite article: "a OpenID Connect" and "an SAML 2.0" are both
      // wrong, and picking between them by first letter gets both of those
      // wrong too — the article follows the SOUND, and three of the five labels
      // are initialisms. federation.js's create() note is phrased around the
      // same problem.
      method: protocolLabel + ' assertion from ' +
              (record.fedPeer || record.fedId) +
              ', verified against this relationship\'s configured key',
      sub: result.subject,
      // NO `client_id`. It was here first and was a real bug: the identity
      // funnel passes `client_id` to `applications.recordAuthentication()`,
      // which filed the foreign identity provider as an `oauth2-client` — so
      // the partner's registry entry carried a kind saying it was a client OF
      // this service, which is precisely backwards. The partner is recorded
      // below, once, through `applications.seen()`, under a kind that says what
      // it is.
      summary: username + ' was signed in through the federation ' +
                          'relationship "' +
               record.fedId + '"' + (decision.how === 'confirmed'
                 ? ', linked to the partner after signing in here'
                 : '') + '; this service checked no credential of theirs ' +
                 'and verified ' +
               (record.fedPeer || 'the partner') + '\'s signature',
      note: 'No credential was checked HERE — the partner authenticated this ' +
            'person and this service verified the partner\'s signature. That ' +
            'is the one thing this service does check.',
      // The mapped attributes, riding on the funnel to the directory. It is a
      // field on the existing observer payload rather than a sixth slot, which
      // is exactly what `certificate` and `linkedTo` already are — see rule
      // 3e's test, which this passes because nothing new points anywhere new.
      federation: {
        id: record.fedId,
        peer: record.fedPeer || '',
        protocol: record.fedProtocol,
        // THE CATEGORY AND THE PROVIDER (#565), carried on the event so the
        // issuance policy can tell a social sign-in from an enterprise one.
        category: consumerProviders.categoryOf(record),
        provider: String(record.fedProvider || ''),
        protocolLabel: protocolLabel,
        subject: result.subject,
        // THE LINK AND WHETHER THIS SIGN-IN MAY CREATE ANYBODY (#109), as
        // subjectDecision() answered — the directory writes the first and
        // obeys the second, and decides neither.
        link: decision.link || '',
        create: decision.create === true,
        policy: decision.policy || '',
        how: decision.how || '',
        // Whether the partner's attributes overwrite the entry's on a sign-in
        // that did not create it (2026-09-14). See `fedUpdateUserAttributes`.
        updateAttributes: federation.boolOf(record.fedUpdateUserAttributes,
                                            true),
        attributes: mapped.attributes,
        // WHETHER THE ADDRESS THE PARTNER SENT COUNTS AS VERIFIED (#64): it
        // does — a federation partner is a trusted source, rcbj's ticket says
        // so — unless the partner itself says it is not, which an OpenID
        // provider does with `email_verified: false`. That one is honoured.
        // An address the newcomer TYPED (#729) is unverified, whatever the
        // provider said of the one it did not send.
        mailVerified: !this.partnerDisownsMail(result.bag) &&
                      !(supplied && Object.keys(supplied).some(
                        function (n: string): boolean {
                          return n.toLowerCase() === 'mail';
                        })),
        mapped: mapped.mapped.length,
        unmapped: mapped.unmapped.map((one) => { return one.incoming; })
      },
      // THE PARTNER'S SESSION, AND ITS BOUND (#167): kept on the session by
      // `authn.startSession()` so the partner's sign-out can name it, and
      // the partner's SessionNotOnOrAfter as the session's latest end.
      fedPartnerSession: this.partnerSessionOf(record, result),
      sessionNotOnOrAfter: Number(result.sessionNotOnOrAfter) || 0
    };

    // The relationship's own counts, and — where this sign-in began at an
    // application configured to authenticate through it — that pair's counts
    // beside them. `result.application` is the hint the login endpoint put on
    // the request context; recordUse() decides whether it means anything.
    federation.recordUse(record.fedId,
                         { user: username,
                           application: result.application || '' });

    // The foreign identity provider as an APPLICATION, so that the one question
    // `ou=applications` exists to answer — what parties has this service dealt
    // with? — is not missing the ones on the other side of a federation. It is
    // filed under the partner's own identifier, which is the same key rule that
    // makes an OAuth client and a WS-Federation realm with one string one
    // record.
    try {
      applications.seen({
        identifier: record.fedPeer || record.fedId,
        kind: PARTNER_KIND,
        protocol: protocolLabel,
        note: 'a FOREIGN IDENTITY PROVIDER this service federates with as a ' +
              'service provider, through the relationship ' +
              '"' + record.fedId + '". It ' +
              'is not a client of this service: it authenticates people TO it.',
        fields: this.samlFieldsFor(record)
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-FED-0045') + 'federation: the ' +
                'application registry threw and was ignored; the sign-in ' +
                'itself stands: ' + e.message);
    }

    // LAST, because it is the thing that has an effect outside this process and
    // everything above it is a record of why. It carries `detail`, so the one
    // authentication this sign-in produces is recorded with the partner's own
    // facts on it — including the mapped attributes and the link, which reach
    // the directory through the identity funnel and by no other route.
    // `request` so a federated sign-in REPLACES whatever session this browser
    // was on rather than leaving the previous one alive beside it.
    // THE RISK OF THIS SIGN-IN (#62 P3), assessed before the session and
    // decided with the roles. This door cannot ask for a second factor — the
    // person authenticated at the partner — so a step-up the policy names
    // refuses here like HIGH, unless the partner's assertion already claims
    // two (acr `mfa`). The session is started once the assessment answers;
    // an assessment that cannot be made decides nothing.
    const self = this;
    const assessing = authn.assessSignIn(req, username, via,
      { application: record.fedApplication || '',
        // A newcomer this sign-in would create has no entry to be assessed
        // as (#565): a provisional subject, one per partner subject.
        provisionalSubject: decision.create === true
          ? 'urn:sts:federation-newcomer:' +
            stsCrypto.digest('sha256', record.fedId + ' ' +
                             String(result.subject || ''), 'base64url')
          : undefined,
        // WHICH RELATIONSHIP (#565): each partner is a credential of its
        // own to the risk history, so a provider this person never signed
        // in through before is visible to it.
        credential: { kind: 'federation', id: record.fedId,
                      relationship: record.fedId } });
    log.debug("Leaving FederationSp.finishSignIn(). Assessing.");
    return assessing.then(function (assessed: any): any {
      return self.startFederatedSession(req, res, record, result, mapped,
                                        decision, amr, via, detail,
                                        protocolLabel, assessed);
    }, function (e: any): any {
      log.debug("Caught in FederationSp.finishSignIn(): " +
                ((e && e.message) || e));
      // assessSignIn() never rejects; this is its belt and braces, and a
      // sign-in with no assessment is decided on roles.
      return self.startFederatedSession(req, res, record, result, mapped,
                                        decision, amr, via, detail,
                                        protocolLabel, null);
    });
  }

  // The session, once the sign-in has been assessed — the end of
  // finishSignIn(), moved here so it can wait for the assessment (#62 P3).
  private startFederatedSession(req, res, record, result, mapped, decision,
                                amr, via, detail, protocolLabel, assessed) {
    const {
      authn, errorCodes, log, subjectForName, hasSubjectResolver
    } = this.deps;
    log.debug("Entering FederationSp.startFederatedSession().");
    const username = decision.username;
    // Held, because a refusal says why on it (`refusedWith`, #62 P0).
    const said: any = Object.assign({
      request: req,
      // Which credential answered (#62): a partner's assertion.
      credential: { kind: 'federation', id: record.fedId,
                    relationship: record.fedId },
      application: record.fedApplication || '',
      risk: assessed || undefined,
      // THIS DOOR CAN ANSWER A CONDITIONAL ACCESS STEP-UP (#1396) — the
      // one trip `beginStepUp()` takes, below — for a person who exists
      // and has not just taken it. A newcomer is created by this sign-in
      // and has no factor here to step up with.
      conditionalAccessCanStepUp: decision.create !== true &&
        !result.steppedUp
    }, detail);
    // THE ACCOUNT THIS SIGN-IN WOULD CREATE IS ITS OWN QUESTION (#565), asked
    // before the session whose funnel creates it, so a refusal creates
    // nobody.
    if (decision.create === true) {
      const creation = this.creationRefusal(username, record, result, amr,
        assessed, (detail && detail.federation) || {});
      if (creation) {
        errorCodes.mark(res, 'STS-FED-0179');
        log.debug("Leaving FederationSp.startFederatedSession(). Creation " +
                  "refused.");
        return this.refuse(res, record, HttpStatus.FORBIDDEN,
          Sentence.say('refusals.federation.what.authenticationFailed'),
          Sentence.say('refusals.federation.noAccountCreated'));
      }
      // WHAT THE ATTRIBUTE POLICY NEEDS AND THE PARTNER DID NOT SEND
      // (rcbj's decision 2 on #729, for every relationship since #701): the
      // newcomer is asked for it before anything is created. See
      // profileMissing(). A held answer the form returns with
      // (`profileSupplied`) is not asked again: what is still missing then
      // is the directory's refusal, STS-FED-0158, below.
      if (!result.profileSupplied) {
        const asked = this.profileMissing(username, mapped);
        if (asked.length && asked.every((n) => this.profileAskable(n))) {
          log.debug("Leaving FederationSp.startFederatedSession(). Asking " +
                    "for " + asked.join(', ') + ".");
          return this.beginProfile(req, res, record, result, decision, asked);
        }
      }
    }
    const session = authn.startSession(res, username, amr,
                                       result.acr || '', via, said);
    // WHEN THE PARTNER AUTHENTICATED THE PERSON, not when they arrived here
    // (#1554), so an application's max_age is judged on the real age.
    authn.backdateAuthentication(session,
      res.locals && res.locals.fedPartnerAuthAt);
    this.copyPartnerPhoto(req, record, username, session, decision, detail);
    // -------------------------------------------------------------------------
    // THE ISSUANCE POLICY CAN REFUSE THE SESSION (2026-09-06), and a null is
    // how `startSession()` says so — it never throws, because two of its
    // callers wrap it in a `try` that treats a failure as bookkeeping.
    //
    // **THIS IS THE SURFACE WHERE THE GATE MATTERS MOST**, and it is the one
    // that never asked. A federated assertion arrives from a partner and the
    // person authenticated somewhere else entirely: everything this service
    // knows about them came out of somebody else's document. An application
    // narrowed to a role refused a password sign-in here and admitted the same
    // name through a partner, which is the shape of hole this directory's own
    // header says its bugs are — security bugs rather than fidelity bugs.
    //
    // The refusal is a PAGE and not a redirect back to the partner: the
    // assertion verified, so there is nothing for the partner to retry and
    // bouncing the browser there would loop.
    // NO ENTRY, AND DYNAMIC PROVISIONING OFF (2026-09-14) — told apart from a
    // policy refusal because they are two different things to fix: one is a
    // person nobody provisioned, the other a role they do not hold.
    // THE REALM'S ATTRIBUTE POLICY REFUSED TO CREATE THEM (#396), told
    // apart from the generic case below: what to fix is the relationship's
    // attribute mapping, and the code is STS-FED-0158, the directory's own.
    const fedSaid = (said && said.federation) || {};
    if (!session && fedSaid.refusedWith === 'STS-FED-0158') {
      const missing = [].concat(fedSaid.refusedMissing || []).map(String);
      log.info('federation: no session for ' + username + ' arriving ' +
               'through ' + record.fedId + ': the realm\'s attribute ' +
               'policy would not create them (missing ' +
               missing.join(', ') + ').');
      errorCodes.mark(res, 'STS-FED-0158');
      log.debug("Leaving FederationSp.startFederatedSession(). Attribute " +
                "policy.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.notProvisioned'),
        Sentence.say('refusals.federation.attributePolicyMissing',
                     { missing: missing.join(', ') }));
    }
    if (!session && hasSubjectResolver() &&
        !subjectForName(username)) {
      log.info('federation: no session for ' + username + ' arriving ' +
               'through ' +
               '' + record.fedId + ': the directory holds no entry for ' +
               'them and dynamic provisioning is ' +
               (this.autocreateOn(record)
                 ? 'on but the directory declined to create one.'
                 : 'off on this relationship.'));
      // The directory's own reason where it gave one (#3279, #3349); the
      // person is told only that they were not provisioned.
      errorCodes.mark(res, ['STS-LDAP-0311', 'STS-LDAP-0312']
        .indexOf(fedSaid.refusedWith) !== -1
        ? fedSaid.refusedWith : 'STS-FED-0090');
      log.debug("Leaving FederationSp.startFederatedSession().");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.notProvisioned'),
        this.autocreateOn(record)
          ? Sentence.say('refusals.federation.noEntryNotCreated',
                         { username: String(username) })
          : Sentence.say('refusals.federation.noEntryAutocreateOff',
                         { username: String(username) }));
    }
    // A STEP-UP THE POLICY ASKED FOR (#565, the risk design's decision 1):
    // answered here with a factor the person holds, for a person who already
    // exists — a newcomer this sign-in would create holds nothing — and only
    // once per sign-in, so a step-up that comes back still unmet is refused.
    if (!session && said.riskStepUp && decision.create !== true &&
        !result.steppedUp &&
        String(said.refusedWith || '').indexOf('STS-RISK-') === 0) {
      log.debug("Leaving FederationSp.startFederatedSession(). A step-up.");
      return this.beginStepUp(req, res, record, result, decision, assessed,
                              String(said.riskStepUp));
    }
    if (!session && String(said.refusedWith || '').indexOf('STS-RISK-') ===
        0) {
      log.info('federation: a session for ' + username + ' arriving ' +
               'through ' + record.fedId + ' was refused on risk.');
      errorCodes.mark(res, said.refusedWith === 'STS-RISK-0017'
        ? 'STS-RISK-0017' : 'STS-RISK-0016');
      log.debug("Leaving FederationSp.startFederatedSession(). Risk.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.authenticationFailed'),
        Sentence.say('refusals.federation.noSessionStarted'));
    }
    // A STEP-UP CONDITIONAL ACCESS ASKED FOR (#1396). The factor string is
    // a note; the door always asks for a second factor held here.
    if (!session && said.conditionalAccessStepUp &&
        decision.create !== true && !result.steppedUp &&
        said.refusedWith === 'STS-CA-0004') {
      log.debug("Leaving FederationSp.startFederatedSession(). A " +
                "conditional-access step-up.");
      return this.beginStepUp(req, res, record, result, decision, assessed,
                              'mfa');
    }
    // A hard denial keeps its own code. A step-up code that did not take
    // the trip above is included, so neither falls through to 0044.
    if (!session && String(said.refusedWith || '').indexOf('STS-CA-') === 0) {
      log.info('federation: a session for ' + username + ' arriving ' +
               'through ' + record.fedId + ' was refused by conditional ' +
               'access.');
      // The session already named the code (STS-CA-0003, or another
      // denial from that family). This page records it unchanged.
      errorCodes.mark(res, said.refusedWith);
      log.debug("Leaving FederationSp.startFederatedSession(). Conditional " +
                "access.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.authenticationFailed'),
        Sentence.say('refusals.federation.noSessionStarted'));
    }
    if (!session) {
      log.info('federation: the issuance policy refused a session for ' +
               username + ' arriving through ' + record.fedId + '.');
      errorCodes.mark(res, 'STS-FED-0044');
      log.debug("Leaving FederationSp.startFederatedSession().");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.policyRefusedSession'),
        Sentence.say('refusals.federation.policyRefusedSession',
                     { username: String(username) }));
    }
    log.info('federation: ' + username + ' signed in through ' +
             record.fedId +
             ' (' + protocolLabel + ' from ' + (record.fedPeer || 'an ' +
                 'unnamed partner') +
             ', ' + decision.how + '). ' + mapped.mapped.length +
             ' attribute(s) mapped, ' +
             mapped.unmapped.length + ' unmapped. Session ' + session.id + '.');
    // THE PARTNER'S REFRESH TOKEN (#930), held for this session alone.
    if (result.partnerRefresh) {
      this.holdPartnerRefresh(record, session, result.partnerRefresh);
    }
    // AN ACCOUNT THIS SIGN-IN CREATED (#565), recorded for risk scoring's
    // `network-signups`: who, from which network, when, in the failures
    // register's shape and under its own door, which no password signal
    // counts. Reached lazily, as every door reaches the risk libraries, and
    // never a reason to end the session it follows.
    if (decision.create === true && decision.how === 'created') {
      try {
        const riskFailures = require('../risk/risk_failures');
        riskFailures.recordFailure(username,
          riskFailures.FEDERATED_SIGNUP_DOOR, 'STS-RISK-0050');
      } catch (e) {
        log.debug("Caught in FederationSp.startFederatedSession(): " +
                  ((e && e.message) || e));
      }
    }
    // GROUP NAMES FROM THE PARTNER (#358), after the session exists and
    // never a reason to end it. fedSubjectGroup already ran, on an entry
    // that was in none of these groups. Waited for (#1306), so the
    // memberships are there before the browser goes on to whatever reads
    // them. A group that could not be applied is never a reason to stop.
    const self = this;
    log.debug("Leaving FederationSp.startFederatedSession(). Applying the " +
              "partner's groups.");
    return this.provisionGroups(record, username, mapped, decision)
      .then(function (): void {
        self.sendSignedIn(req, res, record, result, mapped, session,
                          username);
      }, function (e: any): void {
        log.debug("Caught in FederationSp.startFederatedSession(): " +
                  ((e && e.message) || e));
        self.sendSignedIn(req, res, record, result, mapped, session,
                          username);
      });
  }

  // The end of a federated sign-in once its session and its groups are in
  // place: the attribute sources, then the browser sent on (#94, #580).
  private sendSignedIn(req, res, record, result, mapped, session,
                       username): void {
    const { log } = this.deps;
    log.debug("Entering FederationSp.sendSignedIn().");
    const returnTo = result.returnTo || '';
    const self = this;
    // THE ATTRIBUTE SOURCES A SIGN-IN READS (#94), after the partner's
    // attributes are on the entry and before the browser goes on — so a
    // source's column wins over a partner's value for an attribute both
    // name, and a refusing source that failed is this relationship's
    // refusal page rather than a session.
    this.deps.authn.afterSignIn(res, function (): void {
      if (returnTo) {
        // 303, for the reason `authn.js`'s returnToCaller() gives at length:
        // this may follow a POST carrying an assertion, and 302's behaviour
        // after a POST is historically ambiguous where 303's is defined.
        //
        // WITH A SELECTION TICKET FOR THE SESSION JUST STARTED (#561):
        // this door resumes the flow itself rather than through
        // `returnToCaller()`, so it mints what that function mints — without
        // it, a browser holding several accounts would land on the account
        // picker after signing in. Unchanged with `authn.multipleAccounts`
        // off.
        res.redirect(HttpStatus.SEE_OTHER, self.deps.authn.accountTicketFor(req,
          returnTo,
                                                           { sid:
                                                             session.id }));
        return;
      }
      // THE LINKING STEP'S OUTCOME (#580) is a page of the federation
      // surface: its facts in the shell, drawn in the browser in the
      // person's language — the application's default, then their own.
      if (FederationPages.onSurface(res)) {
        FederationPages.send(res, HttpStatus.OK, self.signedInView(record,
          Object.assign({}, mapped, { username: username }), result,
          session), { application: result.application || '',
                      own: self.deps.authn.preferredLanguageOf(username),
                      person: username });
        return;
      }
      // In the person's language (#539): the application they were signing
      // in to, where the login endpoint was told it, and the person.
      const t = PageLocale.forPage({ application: result.application || '',
                                     username: username });
      res.type('html').set('Cache-Control', 'no-store').send(
        self.page(t.text('handoff.federation.signedIn.title'),
                  self.signedInPage(record,
                                    Object.assign({}, mapped,
                                                  { username: username }),
                                    result, session, t), t));
    }, function (why: string): void {
      // error-code: none — afterSignIn() marked STS-ATTR-0012 on `res`
      self.refuse(res, record, 403,
        Sentence.say('refusals.federation.what.attributeSourceRefused'),
        Sentence.say('refusals.federation.attributeSourceRefused',
                     { why: why }));
    });
    log.debug("Leaving FederationSp.sendSignedIn(). " +
              (returnTo ? "Sending them on to " + returnTo + "."
                        : "Drawing the result page."));
  }

  // ---------------------------------------------------------------------------
  // WHAT THIS SERVICE KNOWS ABOUT THE PARTNER'S SESSION (#167), kept on the
  // session here as `fedPartnerSession`. Everything a partner's sign-out is
  // matched against, and everything this service's own sign-out to the
  // partner is built from, and nothing else:
  //
  //   relationship, protocol, issuer    which partner, through which door
  //   nameId, nameIdFormat, nameQualifier, spNameQualifier
  //                                     SAML: the principal, WHOLE, as
  //                                     section 3.7.3.2 matches it
  //   sessionIndex                      SAML: the partner's session
  //   sub, sid                          OpenID Connect: the End-User and the
  //                                     partner's session (Back-Channel and
  //                                     Front-Channel Logout 1.0)
  //   idToken                           OpenID Connect: id_token_hint for
  //                                     RP-Initiated Logout, only while
  //                                     fedEndSessionUrl is set
  //   at                                when the partner signed them in here
  // ---------------------------------------------------------------------------
  // `email_verified: false` from the partner (#64), in the claim bag of an
  // OpenID Connect partner — a boolean there, a string where a SAML or
  // WS-Federation partner happens to send the same name.
  /**
   * Says whether the partner said `email_verified: false`, as a boolean or a
   * string.
   *
   * @param bag - the partner's claims or attributes
   * @returns whether it did
   */
  partnerDisownsMail(bag) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.partnerDisownsMail().");
    const raw = bag ? bag.email_verified : undefined;
    const value = Array.isArray(raw) ? raw[0] : raw;
    log.debug("Leaving FederationSp.partnerDisownsMail().");
    return value === false || String(value).toLowerCase() === 'false';
  }

  /**
   * Returns what this service keeps about the partner's session, which a
   * partner's sign-out is matched against and this service's own sign-out to
   * the partner is built from.
   *
   * @param record - the federation relationship
   * @param result - the verified sign-in
   * @returns the partner session: relationship, protocol, issuer and time, with
   *   the SAML NameID and session index or the OpenID Connect `sub`, `sid` and
   *   ID Token
   */
  partnerSessionOf(record, result) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.partnerSessionOf().");
    const saml = record.fedProtocol === 'saml2' ||
                 record.fedProtocol === 'wsfed';
    const oidc = record.fedProtocol === 'oidc';
    const out: any = {
      relationship: String(record.fedId || ''),
      protocol: String(record.fedProtocol || ''),
      issuer: String(result.issuer || record.fedPeer || ''),
      at: Date.now()
    };
    if (saml) {
      out.nameId = String(result.subject || '');
      out.nameIdFormat = String(result.nameFormat || '');
      out.nameQualifier = String(result.nameQualifier || '');
      out.spNameQualifier = String(result.spNameQualifier || '');
      out.sessionIndex = String(result.sessionIndex || '');
    }
    if (oidc) {
      out.sub = String(result.subject || '');
      out.sid = String(result.sid || '');
      if (result.idToken) {
        out.idToken = String(result.idToken);
      }
    }
    log.debug("Leaving FederationSp.partnerSessionOf(). " + out.protocol);
    return out;
  }

  private samlFieldsFor(record) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.samlFieldsFor().");
    const fields: any = {};
    if (record.fedProtocol === 'saml2' || record.fedProtocol === 'saml11') {
      if (record.fedPeer) fields.samlEntityId = record.fedPeer;
      if (record.fedSigningCertificate) {
        fields.samlSigningCertificate = record.fedSigningCertificate;
      }
    }
    if (record.fedProtocol === 'wsfed' &&
        record.fedPeer) fields.wsfedRealm = record.fedPeer;
    if (record.fedProtocol === 'oidc' || record.fedProtocol === 'oauth2') {
      if (record.fedClientId) fields.oauthClientId = record.fedClientId;
    }
    log.debug("Leaving FederationSp.samlFieldsFor().");
    return fields;
  }

  // WHAT THE PARTNER SENT, as diagnostics rows (#1327; a table until then):
  // the number of attributes, then each one's name — the partner's, so data
  // and not a label to translate — and its values.
  private bagRows(bag) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.bagRows().");
    const names = Object.keys(bag || {});
    const out: any[] = [{ key: 'federationErrors.diag.attributeCount',
                          value: String(names.length) }];
    names.forEach(function (name: string) {
      const values = Array.isArray(bag[name]) ? bag[name] : [bag[name]];
      out.push({ label: name, value: values.map(String).join(', ') });
    });
    log.debug("Leaving FederationSp.bagRows().");
    return out;
  }

  // THE SAME PAGE'S FACTS, for the federation surface (#580): what
  // `signedInPage()` draws, with no word of it — the browser draws them from
  // the `handoff` catalogs (`federation/web_federation_views.ts`).
  private signedInView(record, mapped, result, session) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.signedInView().");
    const view = {
      kind: 'signedIn', relationship: String(record.fedId),
      partner: String(record.fedName || record.fedId),
      peer: String(record.fedPeer || ''),
      protocol: String((federation.protocolRow(record.fedProtocol) ||
                        {}).label || record.fedProtocol || ''),
      subject: String(result.subject || ''),
      username: String(mapped.username || ''),
      usernamePrefixed: !!mapped.usernamePrefixed,
      usernameFrom: String(mapped.usernameFrom || ''),
      session: String((session && session.id) || ''),
      autocreate: this.autocreateOn(record),
      updates: federation.boolOf(record.fedUpdateUserAttributes, true),
      mapped: (mapped.mapped || []).map(function (one) {
        return { incoming: String(one.incoming), ldap: String(one.ldap),
                 values: (one.values || []).map(String),
                 where: String(one.where || '') };
      }),
      unmapped: (mapped.unmapped || []).map(function (one) {
        return { incoming: String(one.incoming),
                 values: (one.values || []).map(String) };
      })
    };
    log.debug("Leaving FederationSp.signedInView().");
    return view;
  }

  //
  // IN THE PERSON'S LANGUAGE (#539): `t` is the page's translator. What the
  // partner sent, the mapping's own words and the setting names are data
  // and stay as they are. No language chooser: the page is drawn by the
  // assertion consumer service, at the end of a POST or a redirect carrying
  // a one-time answer, and no GET draws it again. (The same page at the end
  // of a linking step is the federation surface's since #580:
  // `signedInView()`.)
  private signedInPage(record, mapped, result, session, t) {
    const { federation, log, xmlEscape } = this.deps;
    log.debug("Entering FederationSp.signedInPage().");
    const rows = mapped.mapped.map((one) => {
      return '<tr><td><code>' + xmlEscape(one.incoming) +
        '</code></td><td><code>' +
        xmlEscape(one.ldap) + '</code></td><td>' +
        one.values.map((v) => { return xmlEscape(v); }).join('<br>') +
        '</td><td class="note">' + xmlEscape(one.where) + '</td></tr>';
    }).join('');
    const unmapped = mapped.unmapped.map((one) => {
      return '<tr><td><code>' + xmlEscape(one.incoming) + '</code></td><td ' +
                                                          'colspan="2">' +
        one.values.map((v) => { return xmlEscape(v); }).join('<br>') +
        '</td><td class="note">' +
        t.html('handoff.federation.signedIn.notWritten') + '</td></tr>';
    }).join('');
    log.debug("Leaving FederationSp.signedInPage().");
    return '<h1>' + t.html('handoff.federation.signedIn.heading',
                           { partner: record.fedName || record.fedId }) +
      '</h1><p>' +
      t.html('handoff.federation.signedIn.lead',
             { username: mapped.username, session: session.id }) +
      '</p><table><tr><th>' + t.html('handoff.federation.signedIn.what') +
      '</th><th>' + t.html('handoff.federation.signedIn.value') +
      '</th></tr><tr><td>' + t.html('handoff.federation.signedIn.partner') +
      '</td><td><code>' + (record.fedPeer ? xmlEscape(record.fedPeer)
        : t.html('handoff.federation.signedIn.unnamed')) +
      '</code></td></tr><tr><td>' +
      t.html('handoff.federation.signedIn.protocol') + '</td><td>' +
        xmlEscape((federation.protocolRow(record.fedProtocol) ||
                   {}).label || record.fedProtocol) +
        '</td></tr>' +
      '<tr><td>' + t.html('handoff.federation.signedIn.subject') +
        '</td><td><code>' + (result.subject ? xmlEscape(result.subject)
          : t.html('handoff.federation.signedIn.none')) +
        '</code></td></tr>' +
      '<tr><td>' + t.html('handoff.federation.signedIn.usernameHere') +
        '</td><td><code>' + xmlEscape(
          mapped.username) + '</code>' +
        (mapped.usernamePrefixed
          ? ' <span class="note">' +
            t.html('handoff.federation.signedIn.prefixed') + '</span>' :
         '') +
        ' <span class="note">' +
        t.html('handoff.federation.signedIn.from',
               { source: mapped.usernameFrom }) +
      '</span></td></tr><tr><td>' +
      t.html('handoff.federation.signedIn.entry') + '</td><td>' +
        (this.autocreateOn(record)
          ? t.html('handoff.federation.signedIn.created') + ' ' +
            '<a href="/admin/users">/admin/users</a>'
          : '<span class="note">' +
            t.html('handoff.federation.signedIn.neverCreated') + '</span>') +
        (federation.boolOf(record.fedUpdateUserAttributes, true)
          ? t.html('handoff.federation.signedIn.updated')
          : '<span class="note">' +
            t.html('handoff.federation.signedIn.writtenOnce') + '</span>') +
        '</td></tr></table>' +
      (rows ? '<h2>' + t.html('handoff.federation.signedIn.mappedHeading') +
        '</h2><table><tr><th>' +
        t.html('handoff.federation.signedIn.partnerSent') + '</th><th>' +
        t.html('handoff.federation.signedIn.became') + '</th><th>' +
        t.html('handoff.federation.signedIn.values') + '</th><th>' +
        t.html('handoff.federation.signedIn.decidedBy') + '</th></tr>' +
        rows + unmapped + '</table>'
        : '<h2>' + t.html('handoff.federation.signedIn.attributes') +
          '</h2><p class="note">' +
          t.html('handoff.federation.signedIn.noAttributes') + '</p>' +
          (unmapped ? '<table>' + unmapped + '</table>' : '')) +
      (mapped.unmapped.length
        ? '<p class="note">' +
          t.html('handoff.federation.signedIn.thrownAway',
                 { n: mapped.unmapped.length }) + ' <a ' +
          'href="/admin/federation?relationship=' +
          encodeURIComponent(record.fedId) +
          '">' + t.html('handoff.federation.signedIn.theRelationship') +
          '</a> ' + t.html('handoff.federation.signedIn.toKeepOne') + '</p>'
        : '') +
      '<p><a href="' + BASE_PATH + '">' +
      t.html('handoff.federation.signedIn.backToIndex') + '</a> · ' +
      '<a href="/admin/federation?relationship=' + encodeURIComponent(
          record.fedId) +
      '">' + t.html('handoff.federation.signedIn.inConsole') + '</a></p>';
  }

  // Where to come back to, validated. See decision 4 — the check catches a
  // caller's bug and the server-side storage catches an attacker, and both are
  // wanted because they fail differently.
  private returnToOf(raw) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.returnToOf().");
    const text = String(raw || '');
    if (!text) {
      log.debug("Leaving FederationSp.returnToOf().");
      return '';
    }
    // A backslash and a control character too: a browser reads `/\\host` as
    // another host (ASVS 5.0.0 3.7.2).
    if (text.charAt(0) !== '/' || text.charAt(1) === '/' ||
        /[\\\u0000-\u001f\u007f]/.test(text)) {
      log.warn('federation: refused a returnTo of "' + text + '" — it must ' +
               'be a path on this service. The sign-in continues and ends on ' +
               'the result page instead.');
      log.debug("Leaving FederationSp.returnToOf().");
      return '';
    }
    log.debug("Leaving FederationSp.returnToOf().");
    return text;
  }

  // ---------------------------------------------------------------------------
  // SAML 2.0: the <AuthnRequest>.
  //
  // It names `AssertionConsumerServiceURL` explicitly rather than relying on
  // the partner having our metadata, because a partner that HAS our metadata
  // ignores the parameter and one that does not would otherwise have nowhere to
  // send the answer. `ProtocolBinding` asks for HTTP-POST always: a Response on
  // the Redirect binding is DEFLATEd into a URL, and a signed assertion of a
  // few kilobytes does not reliably fit in one.
  // ---------------------------------------------------------------------------
  // The SAML 2.0 AuthnRequest of the login endpoint, once it is built: on
  // the POST binding as a form, on the Redirect binding DEFLATEd.
  private sendSaml2AuthnRequest(res, record, contextRecord, built): void {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.sendSaml2AuthnRequest().");
    contextRecord.requestId = built.id;
    const handle = this.putContext(contextRecord);
    if (String(record.fedBinding || 'HTTP-Redirect') === 'HTTP-POST' &&
        federation.isWebAddress(record.fedSsoUrl)) {
      const hold = RedirectNotice.holds(res.req,
                                        String(record.fedSsoUrl || ''));
      res.type('html').set('Cache-Control', 'no-store').send(
        this.postBindingPage(record.fedSsoUrl,
                        { SAMLRequest: Buffer.from(built.xml, 'utf8')
                                             .toString('base64'),
                          RelayState: handle },
                        record, contextRecord.application, hold,
                        res.req));
      log.debug("Leaving FederationSp.sendSaml2AuthnRequest(). HTTP POST.");
      return;
    }
    // HTTP Redirect: DEFLATE with no zlib header (saml-bindings section
    // 3.4.4.1), then base64, then URL-encode. The request is NOT signed on
    // this binding even when fedSignRequest is on, and that is stated rather
    // than silently dropped: the Redirect binding signs the QUERY STRING with
    // a `Signature` parameter rather than carrying an enveloped ds:Signature,
    // which is a different construction — a partner wanting a signed request
    // should be sent one on the POST binding.
    if (federation.boolOf(record.fedSignRequest, false)) {
      log.warn('federation: ' + record.fedId + ' asks for a signed ' +
               'AuthnRequest and uses the HTTP Redirect binding, whose ' +
               'signature is over the QUERY STRING rather than enveloped ' +
               'in the XML. This service does not build that construction, ' +
               'so the request goes UNSIGNED. Use HTTP-POST for a signed ' +
               'request.');
    }
    const deflated = zlib.deflateRawSync(Buffer.from(built.xml, 'utf8'))
                         .toString('base64');
    const joiner = String(record.fedSsoUrl).indexOf('?') === -1 ? '?' : '&';
    const url = record.fedSsoUrl + joiner + 'SAMLRequest=' +
      encodeURIComponent(deflated) +
      '&RelayState=' + encodeURIComponent(handle);
    // ASVS 5.0.0 3.7.3 (#2518): a browser document navigation stops
    // until Continue. Off, or not a browser, the 302 is the binding's
    // hop (saml-bindings 3.4.4.1). The POST binding already waits.
    if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
      res.redirect(HttpStatus.FOUND, url);
    }
    log.debug("Leaving FederationSp.sendSaml2AuthnRequest(). HTTP " +
              "Redirect.");
  }

  // `unsignedOnly` (#1955 P8 follow-up): the request before its signature,
  // for `authnRequestXmlAsync()`, which signs it off the event loop.
  private authnRequestXml(base, record, fresh?: boolean,
                          unsignedOnly?: boolean) {
    const {
      federation, stsCrypto, log, logArtifact, xmlEscape, iso
    } = this.deps;
    log.debug("Entering FederationSp.authnRequestXml().");
    const id = '_' + stsCrypto.randomBytes(16).toString('hex');
    const xml =
      '<samlp:AuthnRequest xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' +
        NS_SAML + '" ' +
        'ID="' + id + '" Version="2.0" IssueInstant="' + iso(0) + '"' +
        ' Destination="' + xmlEscape(record.fedSsoUrl) + '"' +
        (fresh ? ' ForceAuthn="true"' : '') +
        ' ProtocolBinding="' + BINDING_POST + '"' +
        ' AssertionConsumerServiceURL="' + xmlEscape(
            this.acsUrl(base, record)) + '"><saml:Issuer>' +
        xmlEscape(this.ourEntityId(base, record)) +
        '</saml:Issuer><samlp:NameIDPolicy ' +
        'AllowCreate="true"/></samlp:AuthnRequest>';
    logArtifact('federated SAML 2.0 AuthnRequest', 'before signing', xml);
    if (unsignedOnly || !federation.boolOf(record.fedSignRequest, false)) {
      log.debug("Leaving FederationSp.authnRequestXml(). Unsigned. id=" + id);
      return { id: id, xml: xml };
    }
    // AFTER the Issuer, which is where the schema puts a signature on a request
    // and where a partner will look for it. A signer with no placement appends
    // it to the document element instead, which is schema-invalid and which
    // several identity providers refuse without saying why.
    // The configured algorithms since 2026-09-12 — see
    // saml/document_settings.ts.
    const signed = stsCrypto.signXml(xml, this.authnRequestSignature(id));
    logArtifact('federated SAML 2.0 AuthnRequest', 'after signing', signed);
    log.debug("Leaving FederationSp.authnRequestXml(). Signed. id=" + id);
    return { id: id, xml: signed };
  }

  // `authnRequestXml()`, signed off the event loop where the realm's XML key
  // is in the HSM (`stsCrypto.signXmlOffLoop()`, #1955 P8 follow-up): the
  // same request, and a software key signs it in place.
  private async authnRequestXmlAsync(base, record, fresh?: boolean) {
    const { federation, stsCrypto, log, logArtifact } = this.deps;
    log.debug("Entering FederationSp.authnRequestXmlAsync().");
    const unsigned = this.authnRequestXml(base, record, fresh, true);
    if (!federation.boolOf(record.fedSignRequest, false)) {
      log.debug("Leaving FederationSp.authnRequestXmlAsync(). Unsigned.");
      return unsigned;
    }
    const signed = await stsCrypto.signXmlOffLoop(unsigned.xml,
      this.authnRequestSignature(unsigned.id));
    logArtifact('federated SAML 2.0 AuthnRequest', 'after signing', signed);
    log.debug("Leaving FederationSp.authnRequestXmlAsync(). Signed. id=" +
              unsigned.id);
    return { id: unsigned.id, xml: signed };
  }

  // What an AuthnRequest's signature is made with. AFTER the Issuer, which
  // is where the schema puts a signature on a request and where a partner
  // will look for it. The configured algorithms since 2026-09-12 — see
  // saml/document_settings.ts.
  private authnRequestSignature(id: string): any {
    const { documentSettings, stsCrypto, log, STS } = this.deps;
    log.debug("Entering FederationSp.authnRequestSignature().");
    const how = documentSettings.signatureOptions();
    log.debug("Leaving FederationSp.authnRequestSignature().");
    return {
      // The XML signing key (#42, D2): `STS.xml`, not the JOSE key — and
      // `STS.xmlSigner`, the one for the configured algorithm (#68).
      privateKeyPem: STS.xmlSigner.privateKeyPem,
      privateKey: STS.xmlSigner.privateKey,
      certPem: STS.xmlSigner.certPem,
      // The chain through the service Root in KeyInfo (#1064).
      keyInfoXml: helpers.xmlSignerKeyInfo(STS.xmlSigner),
      sigAlg: how.sigAlg,
      c14nAlg: how.c14nAlg,
      placement: stsCrypto.PLACEMENT.AFTER_ISSUER,
      refUri: '#' + id,
      what: 'federated SAML 2.0 AuthnRequest'
    };
  }

  // The HTTP POST binding as a REAL FORM WITH A REAL BUTTON. See the note above
  // STYLE: this is the one place in this service where a self-posting form
  // would have been the obvious thing and is deliberately not done, because the
  // person is leaving this service for somebody else's and a deliberate click
  // is worth having there. It also means this feature adds no CSP relaxation at
  // all.
  //
  // IN THE PERSON'S LANGUAGE (#539): the application they were signing in
  // to, where the login endpoint was told it. With a language chooser, since
  // this page waits for a click: the GET that drew it draws it again, with a
  // fresh request and context — the one on the page it replaces is simply
  // never used, and expires.
  // A browser document navigation to a partner gets Cancel beside the
  // button it already waits on (ASVS 5.0.0 3.7.3, #2518). Absent unless
  // the notice holds, so the page a suite already reads stays the same.
  private postBindingPage(action, fields, record, application, hold?,
                          req?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering FederationSp.postBindingPage().");
    const t = PageLocale.forPage({ application: application || '' });
    const inputs = Object.keys(fields).map((name) => {
      return '<input type="hidden" name="' + xmlEscape(name) + '" value="' +
        xmlEscape(String(fields[name])) + '">';
    }).join('');
    const names = Object.keys(fields);
    // Two fields — SAMLRequest and RelayState — is the one case there is;
    // any other count is named as a list, rather than a sentence assumed.
    const posts = names.length === 2
      ? t.html('handoff.federation.continueTo.postsTwo',
               { first: names[0], second: names[1] })
      : t.html('handoff.federation.continueTo.postsList',
               { fields: names.join(', ') });
    const partner = record.fedName || record.fedId;
    log.debug("Leaving FederationSp.postBindingPage().");
    return this.page(t.text('handoff.federation.continueTo.title',
                            { partner: partner }),
      PageLocale.chooser(t, realms.currentPrefix(),
        // The start's own parameters, and no others (`herePath()`).
        PageLocale.herePath(realms.currentPrefix() + LOGIN_PATH + '/' +
                            encodeURIComponent(record.fedId),
                            ['returnTo', 'return_to', 'authn',
                             'application'])) +
      '<h1>' + t.html('handoff.federation.continueTo.title',
                      { partner: partner }) + '</h1>' +
      '<p>' + t.html('handoff.federation.continueTo.lead',
                     { url: record.fedSsoUrl }) + ' ' + posts +
      '</p><p class="note">' + t.html('handoff.federation.continueTo.note') +
      '</p><form method="post" ' +
      'action="' + xmlEscape(action) + '" id="federation-post-form">' +
      inputs +
      '<button type="submit">' + t.html('handoff.federation.continueToIdp') +
      '</button></form>' +
      (hold ? RedirectNotice.rememberControl(req, t, String(action || ''),
                                             'federation-post-form') +
        RedirectNotice.cancelMarkup(t, realms.currentPrefix() +
        federation.PATHS.base) : ''), t);
  }

  // A 302 to a partner, held when a browser document navigation would
  // leave (ASVS 5.0.0 3.7.3, #2518). Returns whether the caller must not
  // also redirect. Cancel stays on the federation index.
  private redirectAway(res, status, url): boolean {
    const { errorCodes, federation, log } = this.deps;
    log.debug("Entering FederationSp.redirectAway().");
    // AN ADDRESS A BROWSER IS SENT TO IS http OR https, whoever wrote it: a
    // relationship written past `federation.update()`, or a document.
    if (!federation.isWebAddress(url)) {
      errorCodes.mark(res, 'STS-FED-0275');
      this.refuse(res, null, HttpStatus.BAD_GATEWAY,
                  'The partner\'s address cannot be used',
                  'The address this sign-in would send the browser to is not ' +
                  'an absolute http or https URL.');
      log.debug("Leaving FederationSp.redirectAway(). Not a web address.");
      return true;
    }
    const cancel = String(realms.currentPrefix() || '') +
      federation.PATHS.base;
    const held = RedirectNotice.redirect(res, status, String(url || ''),
                                         cancel);
    log.debug("Leaving FederationSp.redirectAway(). " +
              (held ? "Held." : "Not held."));
    return held;
  }

  // ---------------------------------------------------------------------------
  // THE OAUTH 2.0 / OIDC AUTHORIZATION REQUEST.
  //
  // PKCE is ALWAYS sent, in both protocols and whatever the partner advertises.
  // RFC 9700 section 2.1.1 requires it of a public client and recommends it of
  // every client, a partner that does not understand `code_challenge` ignores
  // an unknown parameter as RFC 6749 section 3.1 requires, and this service is
  // exactly the kind of client the requirement is about — the code comes back
  // on a redirect a browser followed. There is no setting to turn it off, and
  // that is the point: the one thing worse than not sending PKCE is a flag that
  // stops.
  // ---------------------------------------------------------------------------
  // `authorizationRequestUrl()` with its Request Object signed off the
  // event loop where the realm's key is in the HSM (#1955 P8 follow-up).
  private async authorizationRequestUrlAsync(base, record, context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.authorizationRequestUrlAsync().");
    if (consumerProviders.adapts(record, 'steam-openid2')) {
      log.debug("Leaving FederationSp.authorizationRequestUrlAsync(). " +
                "OpenID 2.0.");
      return this.steamRequestUrl(base, record, context);
    }
    if (consumerProviders.adapts(record, 'discourse-connect')) {
      log.debug("Leaving FederationSp.authorizationRequestUrlAsync(). " +
                "Discourse.");
      return this.discourseRequestUrl(base, record, context);
    }
    const params = await this.authorizationParamsAsync(base, record,
                                                       context);
    const joiner = String(record.fedSsoUrl).indexOf('?') === -1 ? '?' : '&';
    log.debug("Leaving FederationSp.authorizationRequestUrlAsync().");
    return String(record.fedSsoUrl) + joiner + params.toString();
  }

  private authorizationRequestUrl(base, record, context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.authorizationRequestUrl().");
    if (consumerProviders.adapts(record, 'steam-openid2')) {
      log.debug("Leaving FederationSp.authorizationRequestUrl(). OpenID 2.0.");
      return this.steamRequestUrl(base, record, context);
    }
    if (consumerProviders.adapts(record, 'discourse-connect')) {
      log.debug("Leaving FederationSp.authorizationRequestUrl(). Discourse.");
      return this.discourseRequestUrl(base, record, context);
    }
    const params = this.authorizationParams(base, record, context);
    const joiner = String(record.fedSsoUrl).indexOf('?') === -1 ? '?' : '&';
    const url = String(record.fedSsoUrl) + joiner + params.toString();
    log.debug("Leaving FederationSp.authorizationRequestUrl().");
    return url;
  }

  // One response header, the first value when Node handed back an array.
  private oneHeader(headers, name): string {
    const { log } = this.deps;
    log.debug("Entering FederationSp.oneHeader().");
    const value = headers && headers[name];
    const text = Array.isArray(value) ? value[0] : value;
    log.debug("Leaving FederationSp.oneHeader().");
    return String(text || '');
  }

  // ---------------------------------------------------------------------------
  // A FAPI 2 PUSHED AUTHORIZATION REQUEST (#931, RFC 9126). The browser is
  // sent only client_id and request_uri. Message signing puts a PS256
  // request object in the push and not on that URL. DPoP, where the profile
  // uses it, is proved for the push and retried once on use_dpop_nonce.
  // The nonce the partner returns is written onto the stored context.
  // Signing and proof failures are answered here (STS-FED-0245, 0247); this
  // does not throw into the login endpoint's request-object catch.
  // ---------------------------------------------------------------------------
  private async fapiParRedirect(res, base, record, stored, handle) {
    const { fedHttp, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.fapiParRedirect().");
    const profile = FapiClient.profileOf(record);
    // An assignment inside try is not narrowed afterwards, so the value is
    // typed as possibly missing and refused the same way a throw is.
    let built: URLSearchParams | null = null;
    try {
      // Its Request Object off the event loop (#1955 P8 follow-up).
      built = await this.authorizationParamsAsync(base, record, stored);
    } catch (e) {
      log.debug("Caught in FederationSp.fapiParRedirect(): " +
                ((e && e.message) || e));
      errorCodes.mark(res, 'STS-FED-0245');
      log.debug("Leaving FederationSp.fapiParRedirect(). Not signed.");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'The FAPI request could not be ' +
                         'signed', String((e && e.message) || e));
    }
    if (!built) {
      errorCodes.mark(res, 'STS-FED-0245');
      log.debug("Leaving FederationSp.fapiParRedirect(). Not signed.");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'The FAPI request could not be ' +
                         'signed', 'the authorization parameters were not ' +
                         'built');
    }
    const params = built;
    const form: any = {};
    params.forEach(function (value, name) {
      form[name] = value;
    });
    form.client_id = String(record.fedClientId || '');
    form.client_assertion_type = FapiClient.CLIENT_ASSERTION_TYPE;
    // EVERY PUSH IS SIGNED AFRESH (#931's first run, 2026-11-13). The
    // use_dpop_nonce retry sent the first push's client assertion and
    // request object again, and the suite refused both as replays: an
    // assertion's jti is single-use (RFC 7523 section 3), and the suite
    // holds a request object's jti to the same (ValidateRequestObjectJti).
    // SIGNED OFF THE EVENT LOOP where the realm's key is in the HSM
    // (#1955 P8 follow-up): the async twins sign a software key in place.
    const signedPush = async (): Promise<any> => {
      const one: any = Object.assign({}, form);
      if (FapiClient.usesJarm(profile)) {
        // Signed from the parameters as they are now, before `request`
        // exists, so the object does not contain itself.
        one.request = await FapiClient.requestObjectAsync(record, params);
      }
      one.client_assertion = await FapiClient.clientAssertionAsync(record);
      return one;
    };
    let firstPush: any = null;
    try {
      firstPush = await signedPush();
    } catch (e) {
      log.debug("Caught in FederationSp.fapiParRedirect(): " +
                ((e && e.message) || e));
      errorCodes.mark(res, 'STS-FED-0245');
      log.debug("Leaving FederationSp.fapiParRedirect(). Not signed.");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'The FAPI request could not be ' +
                         'signed', String((e && e.message) || e));
    }
    const parUrl = String(record.fedParUrl || '');
    const key = stored && stored.fapiKey;
    let pushes = 0;
    const send = async (nonce) => {
      let body = firstPush;
      if (pushes > 0) {
        try {
          body = await signedPush();
        } catch (e) {
          log.debug("Caught in FederationSp.fapiParRedirect(): " +
                    ((e && e.message) || e));
          return Promise.resolve({ ok: false, status: 0, json: null,
                                   headers: {}, errorCode: 'STS-FED-0245',
                                   why: 'the FAPI request could not be ' +
                                        'signed again: ' +
                                        String((e && e.message) || e) });
        }
      }
      pushes += 1;
      const headers: any = {};
      if (FapiClient.usesDpop(profile)) {
        if (!FapiClient.holdsKey(key)) {
          return Promise.resolve({ ok: false, status: 0, json: null,
                                   headers: {}, errorCode: 'STS-FED-0247',
                                   why: 'this sign-in holds no DPoP key' });
        }
        try {
          headers.DPoP = FapiClient.proof(key, 'POST', parUrl,
                                         String(nonce || ''));
        } catch (e) {
          log.debug("Caught in FederationSp.fapiParRedirect(): " +
                    ((e && e.message) || e));
          return Promise.resolve({ ok: false, status: 0, json: null,
                                   headers: {}, errorCode: 'STS-FED-0247',
                                   why: 'the DPoP proof could not be signed: ' +
                                        String((e && e.message) || e) });
        }
      }
      return fedHttp.fetchPublished(parUrl, {
        // RFC 9126: a request parked at the partner until it lapses.
        exchange: 'a pushed authorization request (RFC 9126)',
        method: 'POST', accept: 'application/json',
        contentType: 'application/x-www-form-urlencoded',
        headers: headers, body: new URLSearchParams(body).toString()
      }).then((answer) => {
        let json = null;
        try {
          json = answer.body && answer.body.length
            ? JSON.parse(answer.body.toString('utf8')) : null;
        } catch (e) {
          log.debug("Caught in FederationSp.fapiParRedirect(): " +
                    ((e && e.message) || e));
          json = null;
        }
        const published: any = answer;
        const got = this.oneHeader(published.headers, 'dpop-nonce');
        return { ok: answer.ok, status: answer.status, json: json,
                 headers: { 'dpop-nonce': got || String(nonce || '') },
                 errorCode: answer.ok ? '' : 'STS-FED-0244',
                 why: answer.why || '' };
      });
    };
    const answer = await FapiClient.withNonce(send, '');
    const nonce = this.oneHeader(answer.headers, 'dpop-nonce');
    if (nonce) {
      this.rememberFapi(handle, { fapiNonce: nonce });
    }
    const requestUri = answer.json && answer.json.request_uri;
    if (!answer.ok || !requestUri) {
      const code = answer.errorCode === 'STS-FED-0247' ||
                   answer.errorCode === 'STS-FED-0245'
        ? answer.errorCode : 'STS-FED-0244';
      errorCodes.mark(res, code);
      log.debug("Leaving FederationSp.fapiParRedirect(). Not pushed.");
      return this.refuse(res, record, code === 'STS-FED-0244' ?
                         HttpStatus.BAD_GATEWAY :
                           HttpStatus.INTERNAL_SERVER_ERROR,
        code === 'STS-FED-0247' ? 'The DPoP proof could not be made'
          : code === 'STS-FED-0245' ? 'The FAPI request could not be signed'
            : 'The authorization request could not be pushed',
        answer.why || 'the partner answered no request_uri');
    }
    const joiner = String(record.fedSsoUrl).indexOf('?') === -1 ? '?' : '&';
    const url = String(record.fedSsoUrl) + joiner + new URLSearchParams({
      client_id: String(record.fedClientId || ''),
      request_uri: String(requestUri)
    }).toString();
    if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
      res.redirect(HttpStatus.FOUND, url);
    }
    log.debug("Leaving FederationSp.fapiParRedirect().");
    return undefined;
  }

  // The token or refresh request a FAPI profile makes: private_key_jwt, and
  // DPoP where the profile sender-constrains. A signing or proof failure is
  // a FetchResult (STS-FED-0245, 0247), never a throw — redeemCode()'s catch
  // would record that throw as STS-FED-0042.
  private fapiTokenRequest(record, form, key, nonce): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.fapiTokenRequest().");
    const profile = FapiClient.profileOf(record);
    // FAPI 1.0 ADVANCED PRESENTS ITS CLIENT CERTIFICATE (#931, RFC 8705):
    // the partner binds the access token to it, and with tls_client_auth
    // authenticates the client by it. One that cannot be had is a failed
    // answer (STS-FED-0252), never a request made without it.
    if (FapiClient.usesMtls(profile)) {
      log.debug("Leaving FederationSp.fapiTokenRequest(). Over mutual TLS.");
      return fedClientCert.materialFor(record).then((material) => {
        if (!material.ok) {
          return { ok: false, status: 0, json: null, text: '',
                   url: String(record.fedTokenUrl || ''), headers: {},
                   errorCode: 'STS-FED-0252', why: material.why };
        }
        return this.fapiTokenRequestWith(record, form, key, nonce,
          { cert: material.cert, key: material.key });
      });
    }
    log.debug("Leaving FederationSp.fapiTokenRequest().");
    return this.fapiTokenRequestWith(record, form, key, nonce, null);
  }

  // The token or refresh request itself, with the client certificate a
  // 1-advanced relationship presents (or none). tls_client_auth sends the
  // client_id and nothing else to authenticate (RFC 8705 section 2.1).
  private fapiTokenRequestWith(record, form, key, nonce,
                               clientCertificate): Promise<any> {
    const { fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.fapiTokenRequestWith().");
    if (FapiClient.usesTlsClientAuth(record)) {
      form.client_id = String(record.fedClientId || '');
      log.debug("Leaving FederationSp.fapiTokenRequestWith(). " +
                "tls_client_auth.");
      return fedHttp.fetchJson(record, 'fedTokenUrl',
        { method: 'POST', form: form,
          clientCertificate: clientCertificate || undefined });
    }
    // ONE ASSERTION PER REQUEST SENT (#931's first run, 2026-11-13): the
    // use_dpop_nonce retry below signs a new one, with a new jti, rather
    // than sending this one twice (RFC 7523 section 3; the suite's
    // CheckForClientAssertionJtiReuse failed every 2.x module on it).
    const notSigned = (e) => {
      return { ok: false, status: 0, json: null, text: '',
        url: String(record.fedTokenUrl || ''), headers: {},
        errorCode: 'STS-FED-0245',
        why: 'the private_key_jwt could not be signed: ' +
             String((e && e.message) || e) };
    };
    // Off the event loop where the realm's key is in the HSM (#1955 P8
    // follow-up); a software key signs in place, as before.
    return FapiClient.clientAssertionAsync(record).then((assertion) => {
      return this.fapiTokenRequestSigned(record, form, key, nonce,
                                         clientCertificate, assertion,
                                         notSigned);
    }, (e) => {
      log.debug("Caught in FederationSp.fapiTokenRequestWith(): " +
                ((e && e.message) || e));
      log.debug("Leaving FederationSp.fapiTokenRequestWith(). Not signed.");
      return notSigned(e);
    });
  }

  // `fapiTokenRequestWith()` once its first assertion is signed.
  private fapiTokenRequestSigned(record, form, key, nonce, clientCertificate,
                                 assertion, notSigned): Promise<any> {
    const { fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.fapiTokenRequestSigned().");
    const profile = FapiClient.profileOf(record);
    form.client_id = String(record.fedClientId || '');
    form.client_assertion_type = FapiClient.CLIENT_ASSERTION_TYPE;
    form.client_assertion = assertion;
    if (!FapiClient.usesDpop(profile)) {
      log.debug("Leaving FederationSp.fapiTokenRequestSigned().");
      return fedHttp.fetchJson(record, 'fedTokenUrl',
        { method: 'POST', form: form,
          clientCertificate: clientCertificate || undefined });
    }
    if (!FapiClient.holdsKey(key)) {
      log.debug("Leaving FederationSp.fapiTokenRequestSigned(). No key.");
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
        url: String(record.fedTokenUrl || ''), headers: {},
        errorCode: 'STS-FED-0247',
        why: 'this sign-in holds no DPoP key' });
    }
    const url = String(record.fedTokenUrl || '');
    let attempts = 0;
    log.debug("Leaving FederationSp.fapiTokenRequestSigned().");
    return FapiClient.withNonce(async (n) => {
      let proof = '';
      if (attempts > 0) {
        try {
          form.client_assertion =
            await FapiClient.clientAssertionAsync(record);
        } catch (e) {
          log.debug("Caught in FederationSp.fapiTokenRequestSigned(): " +
                    ((e && e.message) || e));
          return notSigned(e);
        }
      }
      attempts += 1;
      try {
        proof = FapiClient.proof(key, 'POST', url, String(n || ''));
      } catch (e) {
        log.debug("Caught in FederationSp.fapiTokenRequestSigned(): " +
                  ((e && e.message) || e));
        return Promise.resolve({ ok: false, status: 0, json: null, text: '',
          url: url, headers: {}, errorCode: 'STS-FED-0247',
          why: 'the DPoP proof could not be signed: ' +
               String((e && e.message) || e) });
      }
      return fedHttp.fetchJson(record, 'fedTokenUrl', {
        method: 'POST', form: form, headers: { DPoP: proof }
      }).then((answer) => {
        const got = this.oneHeader(answer.headers, 'dpop-nonce');
        const headers = Object.assign({}, answer.headers || {}, {
          'dpop-nonce': got || String(n || '') });
        return Object.assign({}, answer, { headers: headers });
      });
    }, String(nonce || ''));
  }

  // UserInfo for one sign-in. A FAPI 2 profile presents the access token
  // as `Authorization: DPoP` with a proof that hashes it (`ath`). A profile
  // that does not use DPoP keeps the bearer request. A missing DPoP key is
  // a failed answer (STS-FED-0247), not a bearer request: the token is
  // sender-constrained and a bearer presentation would be the wrong one.
  // UserInfo staying optional is the caller's decision.
  private userinfoFetch(record, accessToken, key, nonce): Promise<any> {
    const { fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.userinfoFetch().");
    const profile = FapiClient.profileOf(record);
    // FAPI 1.0 ADVANCED (#931): the access token is bound to the client
    // certificate (RFC 8705 section 3), so UserInfo is asked over the same
    // mutual TLS. A certificate that cannot be had is a failed answer
    // (STS-FED-0252), not a presentation without it.
    if (FapiClient.usesMtls(profile)) {
      log.debug("Leaving FederationSp.userinfoFetch(). Over mutual TLS.");
      return fedClientCert.materialFor(record).then((material) => {
        if (!material.ok) {
          return { nonce: String(nonce || ''), answer: {
            ok: false, status: 0, json: null, text: '',
            url: String(record.fedUserinfoUrl || ''), headers: {},
            errorCode: 'STS-FED-0252', why: material.why } };
        }
        return fedHttp.fetchJson(record, 'fedUserinfoUrl',
          { method: 'GET', bearer: accessToken,
            clientCertificate: { cert: material.cert, key: material.key } })
          .then((answer) => {
            return { answer: answer, nonce: String(nonce || '') };
          });
      });
    }
    if (!FapiClient.usesDpop(profile)) {
      log.debug("Leaving FederationSp.userinfoFetch().");
      return fedHttp.fetchJson(record, 'fedUserinfoUrl',
        { method: 'GET', bearer: accessToken }).then((answer) => {
          return { answer: answer, nonce: String(nonce || '') };
        });
    }
    const url = String(record.fedUserinfoUrl || '');
    if (!FapiClient.holdsKey(key)) {
      log.debug("Leaving FederationSp.userinfoFetch(). No key.");
      return Promise.resolve({ nonce: String(nonce || ''), answer: {
        ok: false, status: 0, json: null, text: '', url: url, headers: {},
        errorCode: 'STS-FED-0247',
        why: 'this sign-in holds no DPoP key' } });
    }
    log.debug("Leaving FederationSp.userinfoFetch().");
    return FapiClient.withNonce((n) => {
      let proof = '';
      try {
        proof = FapiClient.proof(key, 'GET', url, String(n || ''),
                                 String(accessToken || ''));
      } catch (e) {
        log.debug("Caught in FederationSp.userinfoFetch(): " +
                  ((e && e.message) || e));
        return Promise.resolve({ ok: false, status: 0, json: null, text: '',
          url: url, headers: {}, errorCode: 'STS-FED-0247',
          why: 'the DPoP proof could not be signed: ' +
               String((e && e.message) || e) });
      }
      // fetchJson()'s `bearer` would overwrite Authorization with Bearer.
      // The DPoP scheme is set here instead.
      return fedHttp.fetchJson(record, 'fedUserinfoUrl', {
        method: 'GET',
        headers: { Authorization: 'DPoP ' + String(accessToken || ''),
                   DPoP: proof }
      }).then((answer) => {
        const got = this.oneHeader(answer.headers, 'dpop-nonce');
        const headers = Object.assign({}, answer.headers || {}, {
          'dpop-nonce': got || String(n || '') });
        return Object.assign({}, answer, { headers: headers });
      });
    }, String(nonce || '')).then((answer) => {
      const next = this.oneHeader(answer.headers, 'dpop-nonce') ||
                   String(nonce || '');
      return { answer: answer, nonce: next };
    });
  }

  // `state` from a JARM response, unread except as the handle that names a
  // cell. The signature is checked after the request is on the cell that
  // holds the flow: the discovered JWKS lives on that cell's context.
  private jarmState(token): string {
    const { log, jsonFromB64u } = this.deps;
    log.debug("Entering FederationSp.jarmState().");
    let state = '';
    try {
      const part = String(token || '').split('.')[1] || '';
      const claims = jsonFromB64u(part) || {};
      state = String(claims.state || '');
    } catch (e) {
      log.debug("Caught in FederationSp.jarmState(): " +
                ((e && e.message) || e));
      state = '';
    }
    log.debug("Leaving FederationSp.jarmState(). " +
              (state ? 'named' : 'none'));
    return state;
  }

  // A FAPI 2 message-signing response (#931): `response` is a JWT. It is
  // verified before the code inside it is redeemed, then the claims the
  // existing callback already understands are what consume() sees. The
  // route wrappers pass only (req, res), so the third argument is this
  // re-entry and not Express's next.
  private openJarm(req, res, record, params) {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.openJarm().");
    const state = this.jarmState(params.response);
    if (cellPlacement.relayIfElsewhere(req, res, state,
        'a federation partner\'s JARM response')) {
      log.debug("Leaving FederationSp.openJarm(). Relayed.");
      return undefined;
    }
    const held = state ? this.heldContext(state) : null;
    const forKeys = held && held.discovered
      ? Object.assign({}, record, held.discovered) : record;
    return this.keysFor(forKeys).then((keySet) => {
      if (!keySet.ok) {
        errorCodes.mark(res, 'STS-FED-0246');
        log.debug("Leaving FederationSp.openJarm(). No keys.");
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The signed response could ' +
                           'not be checked', String(keySet.why || ''));
      }
      const peer = String((forKeys.fedPeer || record.fedPeer) || '').trim();
      const verified = this.verifyForeignJwt(String(params.response),
        forKeys, keySet.keys, {
          audience: String(record.fedClientId || '') || undefined,
          issuer: peer || undefined
        });
      if (!verified.ok) {
        errorCodes.mark(res, 'STS-FED-0246');
        log.debug("Leaving FederationSp.openJarm(). Not verified.");
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The signed response did not ' +
                           'verify', String(verified.why || ''));
      }
      const problem = FapiClient.jarmProblem(verified.payload);
      if (problem) {
        errorCodes.mark(res, 'STS-FED-0246');
        log.debug("Leaving FederationSp.openJarm(). " + problem);
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The signed response cannot ' +
                           'be used', problem);
      }
      // JARM section 4.4: the client checks `exp`. jwt.verify() checks it
      // only when it is there, so a response JWT without one is refused
      // here rather than taken as good for ever. A code of its own, so a
      // partner that leaves it out is told apart from a bad signature.
      const lifetime = FapiClient.jarmExpiryProblem(verified.payload);
      if (lifetime) {
        errorCodes.mark(res, 'STS-FED-0250');
        log.debug("Leaving FederationSp.openJarm(). " + lifetime);
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The signed response cannot ' +
                           'be used', lifetime);
      }
      const claims = verified.payload || {};
      const merged: any = Object.assign({}, params);
      ['code', 'state', 'error', 'error_description', 'iss'].forEach(
        function (name) {
          if (claims[name] !== undefined && claims[name] !== null &&
              claims[name] !== '') {
            merged[name] = String(claims[name]);
          }
        });
      delete merged.response;
      log.debug("Leaving FederationSp.openJarm(). Opened.");
      return this.consume(req, res, merged);
    }).catch((e) => {
      log.debug("Caught in FederationSp.openJarm(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' +
                record.fedId + ' threw while opening a JARM response: ' +
                (e && e.stack ? e.stack : e));
      errorCodes.mark(res, 'STS-FED-0042');
      log.debug("Leaving FederationSp.openJarm(). Threw.");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'This service failed while ' +
                         'reading the response',
                         String((e && e.message) || e));
    });
  }

  // ---------------------------------------------------------------------------
  // DISCOURSE: DISCOURSECONNECT (#746), the `discourse-connect` adapter.
  //
  // No dial at all: a nonce and a return address, base64, under an HMAC of the
  // shared secret, and an answer of the same shape. The signature is checked
  // first, in constant time, and nothing in the payload is read before it. The
  // nonce is this sign-in's own, and the context it is held in is single-use.
  // ---------------------------------------------------------------------------
  private discourseRequestUrl(base, record, context) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.discourseRequestUrl().");
    const payload = Buffer.from(new URLSearchParams({
      nonce: this.issueNonce(context),
      return_sso_url: this.acsUrl(base, record) + '?state=' +
                      encodeURIComponent(String(context.handle))
    }).toString(), 'utf8').toString('base64');
    const signature = stsCrypto.hmacSha256(
      Buffer.from(String(federation.clientSecretOf(record)), 'utf8'),
      Buffer.from(payload, 'utf8')).toString('hex');
    log.debug("Leaving FederationSp.discourseRequestUrl().");
    return String(record.fedSsoUrl) + '?sso=' + encodeURIComponent(payload) +
           '&sig=' + signature;
  }

  private consumeDiscourseAnswer(req, res, record, context, params) {
    const { federation, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.consumeDiscourseAnswer().");
    const payload = String(params.sso || '');
    // NO SECRET VERIFIES NOTHING. A sealed secret that will not open reads as
    // '' and readiness sees only the sealed text, and an HMAC under an empty
    // key is one anybody can make, with the nonce off their own redirect.
    const secret = String(federation.clientSecretOf(record) || '');
    const expected = stsCrypto.hmacSha256(
      Buffer.from(secret, 'utf8'),
      Buffer.from(payload, 'utf8')).toString('hex');
    const signed = !!secret && !!payload && stsCrypto.constantTimeEquals(
      expected, String(params.sig || '').toLowerCase());
    const said: any = signed ? Object.fromEntries(new URLSearchParams(
      Buffer.from(payload, 'base64').toString('utf8')).entries()) : {};
    if (!signed || !this.nonceMatches(context, said.nonce) ||
        !said.external_id) {
      errorCodes.mark(res, 'STS-FED-0229');
      log.debug("Leaving FederationSp.consumeDiscourseAnswer(). Refused.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The answer was refused',
                         'The answer from Discourse was not signed with the ' +
                         'shared secret, was for another sign-in, or names ' +
                         'nobody.');
    }
    const reading = this.consumerReading(record, { token: said }, {},
      String(said.external_id), this.federatedAmr([]), '');
    log.debug("Leaving FederationSp.consumeDiscourseAnswer().");
    // no-signer: discourse-hmac — an HMAC under the relationship's shared
    // secret: no key an issuer could withdraw. Replacing the secret is the
    // withdrawal, and a held answer is held to the one it was verified under.
    return this.completeSignIn(req, res, record, {
      subject: reading.subject,
      issuer: String(record.fedPeer || ''),
      bag: reading.bag, amr: reading.amr, acr: reading.acr,
      signer: FederationSp.signerOf('shared-secret',
                                    this.sharedSecretFingerprint(record)),
      returnTo: this.fromContext(context).returnTo,
      connect: this.fromContext(context).connect,
      application: this.fromContext(context).application,
      authnPending: this.fromContext(context).authnPending
    });
  }

  // ---------------------------------------------------------------------------
  // THE PROVIDERS THAT TAKE THE TOKEN ON THE QUERY (#746, `query-access-token`):
  // Stack Exchange's API and OSChina's, neither of which reads a bearer header.
  // So this address holds a credential, and what it answers has the shape of
  // `fetchJson()`'s with the query taken off: its `url` and `why` reach a page.
  // Stack Exchange compresses every answer whatever it was asked, and what it
  // opens to is capped as a dial's body is.
  // ---------------------------------------------------------------------------
  private async queryTokenProfile(record, accessToken) {
    const { fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.queryTokenProfile().");
    const address = String(record.fedUserinfoUrl || '').trim();
    const shown = address.split('?')[0];
    const failed = function (why: string): any {
      log.debug("Leaving FederationSp.queryTokenProfile(). " + why);
      return { ok: false, json: null, url: shown, why: why,
               errorCode: 'STS-FED-0056' };
    };
    const asked = await fedHttp.fetchPublished(address +
      (address.indexOf('?') >= 0 ? '&' : '?') + 'access_token=' +
      encodeURIComponent(String(accessToken)), { accept: 'application/json' });
    if (!asked.ok) {
      return failed('it answered ' + asked.status);
    }
    let json = null;
    try {
      const body = asked.body;
      const opened = body[0] === 0x1f && body[1] === 0x8b
        ? zlib.gunzipSync(body, { maxOutputLength: PROFILE_OPENED_MAX }) : body;
      json = JSON.parse(String(opened));
    } catch (e) {
      log.debug("Caught in FederationSp.queryTokenProfile(): " +
                ((e && e.name) || 'an error'));
      return failed('its answer could not be read');
    }
    log.debug("Leaving FederationSp.queryTokenProfile().");
    return { ok: true, json: json, url: shown, why: '', errorCode: '' };
  }

  // ---------------------------------------------------------------------------
  // BLUESKY (#746, `atproto-oauth`): `atproto_client.ts` holds the protocol, and
  // these two are where it meets the flow. The authorization request is a POST
  // made before the browser goes anywhere, so this answers the redirect itself.
  // ---------------------------------------------------------------------------
  private atprotoClientId(base, record) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.atprotoClientId().");
    log.debug("Leaving FederationSp.atprotoClientId().");
    return base + federation.PATHS.atprotoClient + '/' +
           encodeURIComponent(record.fedId);
  }

  private async atprotoRedirect(req, res, record, context) {
    const { fedHttp, errorCodes, log, baseUrlOf } = this.deps;
    log.debug("Entering FederationSp.atprotoRedirect().");
    const base = baseUrlOf(req);
    const issuer = String(record.fedPeer);
    const dial = (url, options) => {
      return fedHttp.fetchPublished(url, options);
    };
    const refused = () => {
      errorCodes.mark(res, 'STS-FED-0230');
      log.debug("Leaving FederationSp.atprotoRedirect(). Refused.");
      return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                         'Bluesky would not start the ' +
                         'sign-in', 'Its server metadata could not be read, ' +
                         'or it refused the pushed authorization request. Its ' +
                         'client metadata has to be reachable at this ' +
                         'service\'s public https address.');
    };
    const server = await AtprotoClient.serverMetadata(dial, issuer);
    if (!server) {
      return refused();
    }
    const dpopProblem = AtprotoClient.dpopAlgProblem(server, context.atproto);
    if (dpopProblem) {
      errorCodes.mark(res, 'STS-FED-0270');
      log.warn(errorCodes.tag('STS-FED-0270') + 'federation: ' +
               record.fedId + ': ' + dpopProblem + '.');
      log.debug("Leaving FederationSp.atprotoRedirect(). The DPoP " +
                "algorithm.");
      return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                         'Bluesky would not start the ' +
                         'sign-in', 'Its server does not take DPoP proofs ' +
                         'signed with the algorithm this relationship ' +
                         'names (fedDpopAlg): ' + dpopProblem + '.');
    }
    const clientId = this.atprotoClientId(base, record);
    const pushed = await AtprotoClient.postWithDpop(dial,
      String(server.pushed_authorization_request_endpoint), {
        client_id: clientId, response_type: 'code',
        redirect_uri: this.acsUrl(base, record),
        scope: AtprotoClient.SCOPE, state: String(context.handle),
        code_challenge: String(context.pkceChallenge),
        code_challenge_method: 'S256'
      }, context.atproto);
    if (!pushed.ok || !pushed.json || !pushed.json.request_uri) {
      return refused();
    }
    const url = String(server.authorization_endpoint) + '?' +
      new URLSearchParams({ client_id: clientId,
                            request_uri: String(pushed.json.request_uri) })
        .toString();
    if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
      res.redirect(HttpStatus.FOUND, url);
    }
    log.debug("Leaving FederationSp.atprotoRedirect().");
    return undefined;
  }

  private async consumeAtprotoAnswer(req, res, record, context, params) {
    const { fedHttp, errorCodes, log, baseUrlOf } = this.deps;
    log.debug("Entering FederationSp.consumeAtprotoAnswer().");
    const issuer = String(record.fedPeer);
    const dial = (url, options) => {
      return fedHttp.fetchPublished(url, options);
    };
    const refused = (code: string, why: string) => {
      // error-code: none — the caller's own, one of the two named below
      errorCodes.mark(res, code);
      log.debug("Leaving FederationSp.consumeAtprotoAnswer(). " + why);
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
                         'Bluesky\'s answer was refused: ' + why + '.');
    };
    // RFC 9207, which the profile requires: the answer names who gave it.
    const server = String(params.iss || '') === issuer && params.code
      ? await AtprotoClient.serverMetadata(dial, issuer) : null;
    if (!server) {
      return refused('STS-FED-0231', 'it names another issuer, or no code');
    }
    const base = baseUrlOf(req);
    const tokens = await AtprotoClient.postWithDpop(dial,
      String(server.token_endpoint), {
        grant_type: 'authorization_code', code: String(params.code),
        redirect_uri: this.acsUrl(base, record),
        client_id: this.atprotoClientId(base, record),
        code_verifier: String(context.pkceVerifier)
      }, context.atproto);
    const answer = tokens.json || {};
    const scopes = String(answer.scope || '').split(' ');
    if (!tokens.ok || !answer.sub || scopes.indexOf('atproto') < 0 ||
        String(answer.token_type || '').toLowerCase() !== 'dpop') {
      return refused('STS-FED-0231', 'the code could not be redeemed');
    }
    const problem = await this.atprotoSubjectProblem(record,
                                                     String(answer.sub));
    if (problem) {
      return refused('STS-FED-0232', problem);
    }
    // The access token goes no further: a person's profile is public, and its
    // failure costs a name and never the sign-in.
    const address = String(record.fedUserinfoUrl || '').trim();
    const profile = address
      ? await dial(address + '?actor=' + encodeURIComponent(String(answer.sub)),
                   { accept: 'application/json' }) : null;
    const reading = this.consumerReading(record,
      { token: { sub: String(answer.sub) },
        userinfo: profile && profile.ok ? AtprotoClient.jsonOf(profile) : null },
      {}, String(answer.sub), this.federatedAmr([]), '');
    log.debug("Leaving FederationSp.consumeAtprotoAnswer().");
    // no-signer: atproto-back-channel — no partner's signature is verified:
    // `sub` is the token endpoint's answer over TLS, believed on the DID's
    // document as dialled just now (and again if the answer is held), and the
    // one key here is this sign-in's own.
    return this.completeSignIn(req, res, record, {
      subject: reading.subject, issuer: issuer,
      bag: reading.bag, amr: reading.amr, acr: reading.acr,
      signer: FederationSp.signerOf('did', String(answer.sub)),
      returnTo: this.fromContext(context).returnTo,
      connect: this.fromContext(context).connect,
      application: this.fromContext(context).application,
      authnPending: this.fromContext(context).authnPending
    });
  }

  // GET /federation/atproto/client/{id}: the public document that is the
  // client, and nothing for a relationship that is not a Bluesky one.
  private atprotoClientEndpoint(req, res) {
    const { federation, errorCodes, baseUrlOf, log } = this.deps;
    log.debug("Entering FederationSp.atprotoClientEndpoint().");
    const record = federation.get(String(req.params.id || ''));
    if (!record || !consumerProviders.adapts(record, 'atproto-oauth') ||
        !federation.isUsable(record)) {
      errorCodes.mark(res, 'STS-FED-0233');
      res.status(HttpStatus.NOT_FOUND).type('text/plain').set('Cache-Control',
        'no-store')
         .send('There is no such client.');
      log.debug("Leaving FederationSp.atprotoClientEndpoint(). None.");
      return;
    }
    const base = baseUrlOf(req);
    res.status(HttpStatus.OK).set('Cache-Control', 'no-store').json(
      AtprotoClient.clientMetadata(this.atprotoClientId(base, record),
                                   this.acsUrl(base, record),
                                   String(record.fedName || record.fedId)));
    log.debug("Leaving FederationSp.atprotoClientEndpoint().");
  }

  // GET /federation/client-metadata/{id}: this service as the client of an
  // OAuth Client ID Metadata Document (#3516). Served only for a relationship
  // whose `fedClientId` IS this address, so an administrator chose it, and
  // which authenticates with a key: the draft forbids a shared secret here
  // (section 4.1), so a relationship that holds one has no document.
  private async clientMetadataEndpoint(req, res) {
    const { federation, errorCodes, baseUrlOf, log } = this.deps;
    log.debug("Entering FederationSp.clientMetadataEndpoint().");
    res.set('Cache-Control', 'no-store');
    const record = federation.get(String(req.params.id || ''));
    const base = baseUrlOf(req);
    const own = record ? base + federation.PATHS.clientMetadata + '/' +
                         encodeURIComponent(record.fedId) : '';
    let metadata: any = null;
    if (record && record.fedProtocol === 'oidc' &&
        federation.isUsable(record) && String(record.fedClientId) === own) {
      const made = await this.registrationMetadata(base, record);
      if (made.ok && ['private_key_jwt', 'tls_client_auth']
          .indexOf(made.metadata.token_endpoint_auth_method) >= 0) {
        metadata = made.metadata;
      }
    }
    if (!metadata) {
      errorCodes.mark(res, 'STS-FED-0300');
      res.status(HttpStatus.NOT_FOUND).type('text/plain')
         .send('There is no such client.');
      log.debug("Leaving FederationSp.clientMetadataEndpoint(). None.");
      return;
    }
    res.status(HttpStatus.OK).json(Object.assign({
      client_id: own,
      client_uri: base,
      token_endpoint_auth_methods_supported:
        [metadata.token_endpoint_auth_method]
    }, metadata));
    log.debug("Leaving FederationSp.clientMetadataEndpoint().");
  }

  // ---------------------------------------------------------------------------
  // STEAM: OPENID 2.0 (#746), the `steam-openid2` adapter.
  //
  // There is no client and no token. A person is sent to the OP Endpoint with
  // `checkid_setup` and comes back with a signed assertion on the query, which
  // this service cannot verify itself in stateless mode and asks the OP about:
  // `check_authentication`, OpenID Authentication 2.0 section 11.4.2. What is
  // this service's to check first is section 11: that the assertion is for the
  // return address it asked for (11.1), from the endpoint it asked (11.2), not
  // seen before (11.3), and with the fields that matter covered by the
  // signature (11.4), since a field outside the signature is the browser's to
  // write. **The claimed identifier is held to one shape**, Steam's, on Steam's
  // host: the SteamID in it is what a person's account hangs on.
  //
  // The state on the return address is the same single-use, browser-bound
  // context an OAuth relationship's `state` is, so everything after it is the
  // funnel every other relationship goes through.
  // ---------------------------------------------------------------------------
  private steamRequestUrl(base, record, context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.steamRequestUrl().");
    const identifierSelect = 'http://specs.openid.net/auth/2.0/' +
                             'identifier_select';
    const params = new URLSearchParams();
    params.set('openid.ns', OPENID2_NS);
    params.set('openid.mode', 'checkid_setup');
    params.set('openid.return_to', this.steamReturnTo(base, record, context));
    params.set('openid.realm', new URL(base).origin + '/');
    params.set('openid.identity', identifierSelect);
    params.set('openid.claimed_id', identifierSelect);
    log.debug("Leaving FederationSp.steamRequestUrl().");
    return String(record.fedSsoUrl) + '?' + params.toString();
  }

  private steamReturnTo(base, record, context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.steamReturnTo().");
    log.debug("Leaving FederationSp.steamReturnTo().");
    return this.acsUrl(base, record) + '?state=' +
           encodeURIComponent(String(context.handle));
  }

  /**
   * Says what is wrong with an OpenID 2.0 assertion before the OP is asked
   * about it, or '' with nothing wrong. A pure reading of the request.
   *
   * @param fields - the `openid.*` parameters
   * @param returnTo - the return address this sign-in asked for
   * @param endpoint - the OP Endpoint this relationship names
   * @returns the problem, or ''
   */
  static steamAssertionProblem(fields: any, returnTo: string,
                               endpoint: string): string {
    const { log } = helpers;
    log.debug("Entering FederationSp.steamAssertionProblem().");
    const refused = function (why: string): string {
      log.debug("Leaving FederationSp.steamAssertionProblem(). " + why);
      return why;
    };
    if (fields['openid.ns'] !== OPENID2_NS) {
      return refused('it is not an OpenID 2.0 response');
    }
    if (fields['openid.return_to'] !== returnTo) {
      return refused('it is for another return address');
    }
    if (fields['openid.op_endpoint'] !== endpoint) {
      return refused('it names another endpoint');
    }
    if (!fields['openid.response_nonce'] || !fields['openid.assoc_handle'] ||
        !fields['openid.sig']) {
      return refused('it lacks a field the specification requires');
    }
    const signed = String(fields['openid.signed'] || '').split(',');
    const uncovered = ['op_endpoint', 'return_to', 'response_nonce',
                       'assoc_handle', 'claimed_id', 'identity']
      .filter(function (one: string): boolean {
        return signed.indexOf(one) < 0;
      });
    if (uncovered.length) {
      return refused('its signature does not cover ' + uncovered.join(', '));
    }
    const claimed = String(fields['openid.claimed_id'] || '');
    if (claimed !== fields['openid.identity'] ||
        !STEAM_CLAIMED_ID.test(claimed)) {
      return refused('its claimed identifier is not a SteamID on Steam\'s ' +
                     'host');
    }
    log.debug("Leaving FederationSp.steamAssertionProblem().");
    return '';
  }

  private async consumeSteamAssertion(req, res, record, context, params) {
    const {
      fedHttp, errorCodes, log, federation
    } = this.deps;
    log.debug("Entering FederationSp.consumeSteamAssertion().");
    const fields: any = {};
    Object.keys(params).forEach(function (name) {
      if (name.indexOf('openid.') === 0 && typeof params[name] === 'string') {
        fields[name] = params[name];
      }
    });
    if (fields['openid.mode'] !== 'id_res') {
      errorCodes.mark(res, 'STS-FED-0224');
      log.debug("Leaving FederationSp.consumeSteamAssertion(). Not an " +
                "assertion.");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The sign-in was not completed',
        'Steam did not answer with an assertion. Somebody may have cancelled ' +
        'on its page.');
    }
    // The return address asked for is built from where this arrived, which
    // is one of this service's own names (inboundBase(), strictly).
    const inbound = this.inboundBase(req, record, true);
    if (!inbound.ok) {
      errorCodes.mark(res, 'STS-FED-0276');
      log.debug("Leaving FederationSp.consumeSteamAssertion(). Not reached " +
                "under an own name.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was sent somewhere else', inbound.why);
    }
    const problem = FederationSp.steamAssertionProblem(fields,
      this.steamReturnTo(inbound.base, record, context),
      String(record.fedTokenUrl || ''));
    if (problem) {
      errorCodes.mark(res, 'STS-FED-0225');
      log.debug("Leaving FederationSp.consumeSteamAssertion(). " + problem);
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The assertion was refused',
                         'The assertion was refused: ' + problem + '.');
    }
    // SECTION 11.4.2: the OP says whether it signed this. The same parameters,
    // with the mode changed, and an answer that is Key-Value form.
    const body = new URLSearchParams(fields);
    body.set('openid.mode', 'check_authentication');
    const asked = await fedHttp.fetchPublished(String(record.fedTokenUrl), {
      exchange: 'an OpenID 2.0 assertion checked at its provider',
      method: 'POST', body: body.toString(),
      contentType: 'application/x-www-form-urlencoded', accept: 'text/plain' });
    const valid = asked.ok && String(asked.body).split('\n')
      .some(function (line: string): boolean {
        return line.trim() === 'is_valid:true';
      });
    if (!valid) {
      errorCodes.mark(res, 'STS-FED-0226');
      log.debug("Leaving FederationSp.consumeSteamAssertion(). Not valid.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The assertion did not verify',
                         'Steam did not confirm that it signed this ' +
                         'assertion.');
    }
    // SECTION 11.3: an OP's nonce is accepted once. The time at its front says
    // when it was made, and the history need keep it no longer than this.
    const claimed = await usedAssertions.claim({ format: 'openid2',
      use: 'steam-assertion', issuer: String(record.fedPeer),
      identifier: fields['openid.response_nonce'], request: req,
      keepBelow: HttpStatus.BAD_REQUEST,
      expiresAt: Date.now() + STEAM_NONCE_KEEP_MS });
    if (!claimed.ok) {
      errorCodes.mark(res, 'STS-FED-0227');
      log.debug("Leaving FederationSp.consumeSteamAssertion(). Replay.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The assertion was refused',
                         'This assertion was already used, or could not be ' +
                         'proved unused.');
    }
    const steamid = String(STEAM_CLAIMED_ID.exec(
      fields['openid.claimed_id'])[1]);
    const summary = await this.steamSummary(record, steamid, federation);
    const reading = this.consumerReading(record,
      { token: { steamid: steamid }, userinfo: summary }, {},
      steamid, this.federatedAmr([]), '');
    log.debug("Leaving FederationSp.consumeSteamAssertion().");
    // no-signer: steam-check-authentication — Steam said `is_valid:true` over
    // TLS about its own signature (section 11.4.2). This service verified none
    // and never holds the association's key, so there is no signer to ask of.
    return this.completeSignIn(req, res, record, {
      subject: reading.subject,
      issuer: String(record.fedPeer || ''),
      bag: reading.bag, amr: reading.amr, acr: reading.acr,
      signer: FederationSp.signerOf('none'),
      returnTo: this.fromContext(context).returnTo,
      connect: this.fromContext(context).connect,
      application: this.fromContext(context).application,
      authnPending: this.fromContext(context).authnPending
    });
  }

  // A PERSON'S NAME AND PICTURE (#746), only where an administrator gave a
  // Steam Web API key. A failure costs them and never the sign-in: the
  // SteamID already names the person. The key is on this URL because that is
  // how Steam takes it, so neither the URL nor a reason that could quote one
  // is logged.
  private async steamSummary(record, steamid, federation) {
    const { fedHttp, errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.steamSummary().");
    const key = String(federation.clientSecretOf(record) || '');
    const base = String(record.fedUserinfoUrl || '').trim();
    if (!key || !base) {
      log.debug("Leaving FederationSp.steamSummary(). No key.");
      return null;
    }
    const asked = await fedHttp.fetchPublished(base + '?key=' +
      encodeURIComponent(key) + '&steamids=' + encodeURIComponent(steamid),
    { accept: 'application/json' });
    let out = null;
    try {
      out = asked.ok ? JSON.parse(String(asked.body)) : null;
    } catch (e) {
      log.debug("Caught in FederationSp.steamSummary(): " +
                ((e && e.name) || 'a parse error'));
      out = null;
    }
    if (!out) {
      log.info(errorCodes.tag('STS-FED-0228') + 'federation: ' + record.fedId +
               ': the Steam Web API gave no summary (status ' + asked.status +
               '), so this person has no name or picture from it.');
    }
    log.debug("Leaving FederationSp.steamSummary().");
    return out;
  }

  // The authorization request's parameters, for the query or — for an OP
  // discovered through a federation (#134) — for a signed request object.
  // `pending` (#1955 P8 follow-up): `authorizationParamsAsync()`'s list, to
  // which a Request Object's signature is DEFERRED — a placeholder stands
  // where the JWT goes, and that door signs it off the event loop over the
  // parameters as they were here. Absent, it is signed here, as always.
  private authorizationParams(base, record, context, pending?: any[]) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.authorizationParams().");
    // A FAPI PROFILE (#931) forces the response type, the mode and `openid`
    // in the scope. Everything else — the client id, the peer, the keys —
    // stays the relationship's.
    const shaped = FapiClient.shapedRecord(record);
    const responseType = federation.responseTypeOf(shaped);
    const parts = federation.responseTypeParts(shaped);
    const mode = String(shaped.fedResponseMode || '');
    const params = new URLSearchParams();
    if (context && context.reauthAskedAt) {
      params.set('prompt', 'login');
    }
    params.set('response_type', responseType);
    params.set('client_id', String(record.fedClientId || ''));
    params.set('redirect_uri', this.acsUrl(base, record));
    params.set('state', context.handle);
    if (shaped.fedScope) params.set('scope', String(shaped.fedScope));
    if (record.fedProtocol === 'oidc') {
      params.set('nonce', this.issueNonce(context));
      if (parts.idToken || parts.token) {
        // An ID Token cannot come back on a query string — it would be in the
        // browser's history, in the Referer of everything that page loads, and
        // in every proxy log between here and there. form_post is OIDC's own
        // answer and is the same argument RFC 9700 section 4.3 makes for the
        // authorization response this service ISSUES. It is asked for unless
        // the relationship chose `fragment` (#930) — the specification's
        // default for these types, so it is asked for by asking nothing —
        // for a partner that cannot post; readinessOf() refuses `query`.
        if (mode !== 'fragment') {
          params.set('response_mode', 'form_post');
        }
      }
    }
    // PKCE WITH EVERY CODE (#930: the hybrid types carry one as well).
    if (parts.code) {
      params.set('code_challenge', context.pkceChallenge);
      params.set('code_challenge_method', 'S256');
    }
    if (responseType === 'code') {
      // THE CODE BY FORM POST (#565, OAuth 2.0 Form Post Response Mode),
      // which Sign in with Apple requires when a name or an address is
      // asked for.
      if (mode === 'form_post') {
        params.set('response_mode', 'form_post');
      }
    }
    // JARM (#931): the profile's shaped record names `jwt`, which is not a
    // value an operator stores on fedResponseMode.
    if (mode === 'jwt') {
      params.set('response_mode', 'jwt');
    }
    // THE AUDIENCE THIS RELATIONSHIP HOLDS A JWT ACCESS TOKEN TO (#2980),
    // asked for by RFC 8707's `resource` where it is an absolute URI, so
    // a partner that implements resource indicators addresses the token to
    // it. A partner that does not ignores the parameter (RFC 6749 section
    // 3.1), and the check at the callback is what holds either way.
    const resource = FederationSp.resourceIndicatorOf(record);
    if (resource) {
      params.set('resource', resource);
    }
    // A LOGIN HINT FROM A PARTNER THAT STARTED THE SIGN-IN (#930, OpenID
    // Connect Core 1.0 section 4), passed back to it as it came.
    if (context.loginHint) {
      params.set('login_hint', String(context.loginHint));
    }
    // A REQUEST OBJECT (#930, Core section 6, RFC 9101): every parameter
    // above, as claims of a JWT this realm signs, sent by value or by
    // reference. The parameters stay on the query too — Core 6.1 requires
    // response_type, client_id and scope there, and the rest are the same
    // values. An OP found through an OpenID Federation signs its own
    // (oidfed_rp.ts) and is left to it. A FAPI profile signs its own too
    // (#931): 1-advanced by value here, message signing inside the push.
    const profile = FapiClient.profileOf(record);
    const by = String(record.fedRequestObject || '');
    if (!profile && record.fedProtocol === 'oidc' && (by === 'request' ||
        by === 'request_uri') && !String(record.fedTrustAnchor || '').trim()) {
      const jwt = pending
        ? this.deferRequestObject(pending, 'own', record, params)
        : this.requestObjectJwt(record, params);
      if (by === 'request') {
        params.set('request', jwt);
      } else {
        const handle = this.putContext({ kind: 'request-object',
                                         id: record.fedId, jwt: jwt });
        if (pending) {
          pending[pending.length - 1].handle = handle;
        }
        params.set('request_uri', base + federation.PATHS.requestObject +
                   '/' + encodeURIComponent(record.fedId) + '/' + handle);
      }
    }
    if (FapiClient.sendsRequestByValue(profile)) {
      // 1-advanced signs here (#931). Message signing signs inside the
      // push, so that JWT never rides on the browser URL. The parameters
      // stay on the query as well (OpenID Connect Core 1.0 section 6.1).
      params.set('request', pending
        ? this.deferRequestObject(pending, 'fapi', record, params)
        : FapiClient.requestObject(record, params));
    }
    // THE TIKTOK ADAPTER (#565): its authorization endpoint calls the client
    // id `client_key`, and reads nothing else.
    if (consumerProviders.adapts(record, 'tiktok-client-key')) {
      params.set('client_key', String(record.fedClientId || ''));
      params.delete('client_id');
    }
    // THE PROVIDER'S EXTRA PARAMETERS (#565), never one set above: an
    // `ldapmodify` could write a reserved name the console refuses, so it is
    // skipped here too — the WHOLE reserved list, not only what this flow
    // happened to set, since a `response_mode` or `code_challenge_method`
    // this flow leaves out is still this service's to decide.
    const reserved: string[] = federation.RESERVED_AUTHORIZE_PARAMS || [];
    [].concat(record.fedAuthorizeParams || []).forEach(function (one) {
      const text = String(one || '');
      const at = text.indexOf('=');
      const name = at > 0 ? text.slice(0, at).trim() : '';
      if (name && !params.has(name) &&
          reserved.indexOf(name.toLowerCase()) < 0) {
        params.set(name, text.slice(at + 1));
      }
    });
    log.debug("Leaving FederationSp.authorizationParams(). " +
              'response_type=' + responseType);
    return params;
  }

  private pkcePair() {
    const { log } = this.deps;
    log.debug("Entering FederationSp.pkcePair().");
    const verifier = stsCrypto.randomBytes(32).toString('base64url');
    const challenge = stsCrypto.digest('sha256', verifier, 'base64url');
    log.debug("Leaving FederationSp.pkcePair().");
    return { verifier: verifier, challenge: challenge };
  }

  // ---------------------------------------------------------------------------
  // GET /federation/login/{id}
  // ---------------------------------------------------------------------------
  private loginEndpoint(req, res, initiated?: { returnTo: string;
                                               loginHint: string }) {
    const {
      federation, errorCodes, log, baseUrlOf
    } = this.deps;
    log.debug("Entering the federation login endpoint. id=" + req.params.id);
    // A PAGE OF THE FEDERATION SURFACE (#580): what this endpoint SAYS — it
    // will not start a sign-in — is the shell, drawn in the browser. Where
    // it starts one it answers the redirect or the POST binding's form, as
    // it always did.
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the federation login endpoint. Federation is off.");
      return;
    }
    const id = String(req.params.id || '');
    const record = federation.get(id);
    if (!record) {
      errorCodes.mark(res, 'STS-FED-0002');
      FederationPages.send(res, HttpStatus.NOT_FOUND,
                           FederationPages.notHereView('noRelationship', id));
      log.debug("Leaving the federation login endpoint. No such relationship.");
      return;
    }
    if (record.fedRole !== 'service-provider') {
      errorCodes.mark(res, 'STS-FED-0004');
      return this.refuse(res, null, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.otherWay'),
        Sentence.say('refusals.federation.otherWay',
                     { id: String(id) }));
    }
    // A PARTNER THAT ONLY SENDS SHARED SIGNALS (#374) has nowhere to send
    // anybody: it is a transmitter, and nothing more.
    if (!federation.signsIn(record)) {
      errorCodes.mark(res, 'STS-FED-0155');
      log.debug("Leaving the federation login endpoint. Signals only.");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.signsNobodyIn'),
        Sentence.say('refusals.federation.ssfSignsNobodyIn',
                     { id: String(id) }));
    }
    if (!federation.isEnabled(record)) {
      errorCodes.mark(res, 'STS-FED-0005');
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.disabled'),
        Sentence.say('refusals.federation.disabled'));
    }
    // A CONSUMER PROVIDER IN A REALM THAT HAS THEM OFF (#565), named by its
    // own code rather than as a missing field.
    if (federation.categoryOf(record) === 'consumer' &&
        !federation.consumerProvidersOn()) {
      errorCodes.mark(res, 'STS-FED-0175');
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.consumerProvidersOff'),
        Sentence.say('refusals.federation.consumerProvidersOff'));
    }
    const readiness = federation.readinessOf(record);
    if (!readiness.ready) {
      errorCodes.mark(res, 'STS-FED-0006');
      return this.refuse(res, record, HttpStatus.CONFLICT,
        Sentence.say('refusals.federation.what.notConfigured'),
        Sentence.say('refusals.federation.notConfigured',
                     { missing: readiness.missing.join(', '),
                       count: readiness.missing.length }));
    }

    const base = baseUrlOf(req);
    // A sign-in the PARTNER started (#930) brings its own return address,
    // already narrowed to a path here, and a login_hint.
    const returnTo = this.returnToOf(initiated ? initiated.returnTo
      : (req.query.returnTo || req.query.return_to));
    const pkce = this.pkcePair();
    const pendingStep = String(req.query.authn ||
      require('../common/step_address').stepOfCookie(req));
    const contextRecord: any = {
      id: record.fedId, protocol: record.fedProtocol, returnTo: returnTo,
      // THE SIGN-IN SCREEN'S PENDING RECORD (#98 D9), named by `authn.ts` in
      // a service deployed as cells: where the flow STARTED, should the
      // partner assert a person homed in another cell (completeSignIn()).
      // Only an id; the record stays in the sign-in service's store.
      authnPending: /^[A-Za-z0-9_-]{1,64}$/.test(pendingStep) ? pendingStep
                                                              : '',
      // WHEN THIS SIGN-IN WAS ASKED TO BE A FRESH ONE (#1554, ASVS 5.0.0 6.8.4):
      // prompt=login or an age an application's max_age no longer allows.
      reauthAskedAt: this.reauthAskedAt(pendingStep),
      // WHAT THE PERSON WAS SIGNING IN TO, carried across the round trip so
      // that completeSignIn() can move the relationship's per-application
      // counts.
      //
      // IT IS HERE BECAUSE THERE IS NOWHERE ELSE IT COULD BE. What comes back
      // to `/federation/acs/{id}` is a signed document about a PERSON: it names
      // the partner, the subject and the attributes, and it says nothing
      // whatever about the application at this end — there is no field in any
      // of the five protocols for one. `authn.js` knows the pair at the moment
      // it sends the browser away and never again, so either it rides on the
      // context or the number cannot be had at all.
      //
      // TRUNCATED, AND NOT TRUSTED. It is a query parameter on an endpoint that
      // — alone in this module — needs no configuration at all to reach, so it
      // is bounded here against a context whose size somebody else chose, and
      // `federation.recordUse()` checks the pair against the live register
      // before writing anything anywhere. Neither check is sufficient alone:
      // this one bounds the MAP, that one bounds the DIRECTORY.
      application: String(req.query.application || '')
        .slice(0, this.maxApplicationLength()),
      loginHint: initiated ? String(initiated.loginHint || '')
        .slice(0, 256) : '',
      // NO NONCE HERE (#2866), as in `connectDraft()`; the PKCE verifier
      // stays raw because RFC 7636 section 4.5 sends it to the token
      // endpoint.
      nonce: NONCE_DIGEST_ONLY,
      pkceVerifier: pkce.verifier, pkceChallenge: pkce.challenge
    };
    this.bindFlowToBrowser(req, res, contextRecord);

    if (record.fedProtocol === 'saml2') {
      // SIGNED OFF THE EVENT LOOP where the realm's XML key is in the HSM
      // (#1955 P8 follow-up); the rest follows the request, and the promise
      // is returned to the route.
      log.debug("Leaving the federation login endpoint. A SAML 2.0 " +
                "AuthnRequest.");
      return this.authnRequestXmlAsync(base, record,
                                       !!contextRecord.reauthAskedAt)
        .then((built) => {
          this.sendSaml2AuthnRequest(res, record, contextRecord, built);
        });
    }

    if (record.fedProtocol === 'saml11') {
      // NO REQUEST MESSAGE. SAML 1.1's browser profiles are
      // identity-provider-initiated: what the browser is sent to is the
      // partner's inter-site transfer service carrying a TARGET, which is where
      // the partner sends them AFTERWARDS. So the handle rides on TARGET rather
      // than on a RelayState, and the response comes back with no InResponseTo
      // to match — which is why fedAllowUnsolicited is forced on for this
      // protocol.
      //
      // AND `shire` BESIDE IT: THE PLAIN ASSERTION CONSUMER SERVICE URL
      // (#2979). Shibboleth's parameter for where the <Response> is POSTed,
      // as distinct from where the person goes afterwards; without it a
      // partner decides the destination for itself. It is the ADDRESS and
      // nothing else — the SAML 1.1 Browser/POST profile (sstc-saml-bindings
      // -1.1 section 4.1.1) carries state in TARGET, which the identity
      // provider returns unchanged beside the SAMLResponse. Until #2979 the
      // shire carried the `?fedctx=` handle as well, so that a partner which
      // ignored TARGET would still return it on the query; but a partner in
      // product mode compares the shire EXACTLY against the address it has
      // registered (this service's own SAML 1.1 identity provider does), and
      // no registration can hold a per-flow handle, so every SP-initiated
      // sign-in to such a partner was refused. The handle now travels only
      // in TARGET, and saml11HandleOf() reads it back from the posted form.
      //
      // TARGET STAYS A URL: this relationship's own ACS address with the
      // handle on its query. The profile calls TARGET the desired resource
      // at the destination site, and a URL here is what a partner expects —
      // one that names no providerId guesses the audience from TARGET's
      // origin — and the ACS address is the one resource the flow resumes
      // at. A TARGET that is not that address (an identity-provider-initiated
      // response's resource, say) names no flow and is served unsolicited.
      //
      // AND `providerId` WHEN THE CONFIGURED URL DOES NOT ALREADY CARRY ONE
      // (2026-09-12). It is Shibboleth's parameter for the relying party naming
      // itself, and SAML 1.1 has no other: without it a partner guesses the
      // audience — this service's own identity provider takes the ORIGIN of the
      // TARGET — and the assertion comes back audienced to a bare origin. That
      // was accepted with a warning until the audience check below became a
      // refusal, so it is sent now as ourEntityId(), which is what that check
      // compares against. A fedSsoUrl that names a providerId of its own is
      // left alone: the operator said what the partner calls us, and a second
      // parameter would arrive as an array at most servers.
      const handle = this.putContext(contextRecord);
      const target = this.acsUrl(base, record) + '?fedctx=' +
                     encodeURIComponent(handle);
      const joiner = String(record.fedSsoUrl).indexOf('?') === -1 ? '?' : '&';
      const namesProvider = /[?&]providerId=/.test(String(record.fedSsoUrl));
      const url = record.fedSsoUrl + joiner + 'TARGET=' +
        encodeURIComponent(target) +
        '&shire=' + encodeURIComponent(this.acsUrl(base, record)) +
        (namesProvider ? '' :
         '&providerId=' + encodeURIComponent(this.ourEntityId(base, record)));
      if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
        res.redirect(HttpStatus.FOUND, url);
      }
      log.debug("Leaving the federation login endpoint. SAML 1.1 inter-site " +
                'transfer.');
      return;
    }

    if (record.fedProtocol === 'wsfed') {
      const handle = this.putContext(contextRecord);
      const params = new URLSearchParams();
      params.set('wa', 'wsignin1.0');
      if (contextRecord.reauthAskedAt) {
        params.set('wfresh', '0');
      }
      params.set('wtrealm', this.ourEntityId(base, record));
      params.set('wreply', this.acsUrl(base, record));
      params.set('wctx', handle);
      // section 13.2.1's wct — the current time — which several identity
      // providers use to decide whether the request is fresh.
      params.set('wct', new Date().toISOString());
      const joiner = String(record.fedSsoUrl).indexOf('?') === -1 ? '?' : '&';
      const url = record.fedSsoUrl + joiner + params.toString();
      if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
        res.redirect(HttpStatus.FOUND, url);
      }
      log.debug("Leaving the federation login endpoint. WS-Federation " +
                'wsignin1.0.');
      return;
    }

    // An OP DISCOVERED THROUGH AN OPENID FEDERATION (#134): resolved to the
    // relationship's Trust Anchor, and asked with a signed request object
    // under this realm's own Entity Identifier — automatic registration.
    const rp = this.deps.oidfedRp();
    if (rp.isFederated(record)) {
      rp.effectiveRecord(req, record).then((got) => {
        if (!got.ok) {
          // error-code: none — the resolution's own code, in got.code
          errorCodes.mark(res, String(got.code || 'STS-FED-0148'));
          log.debug("Leaving the federation login endpoint. Not resolved.");
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
            Sentence.say('refusals.federation.what.opNotTrusted'),
            String(got.why));
        }
        const handle = this.putContext(contextRecord);
        return this.authorizationParamsAsync(base, got.record,
                                             this.heldContext(handle))
          .then((params) => {
            return rp.authorizationRequestUrl(got.record, params);
          })
          .then((url) => {
            if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
              res.redirect(HttpStatus.FOUND, url);
            }
            log.debug("Leaving the federation login endpoint. A signed " +
                      "request to an OP in the federation.");
          });
      }).catch((e) => {
        log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' + id +
                  ' threw while starting a federated sign-in: ' +
                  (e && e.stack ? e.stack : e));
        errorCodes.mark(res, 'STS-FED-0042');
        this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
          Sentence.say('refusals.federation.what.failedStarting'),
          String((e && e.message) || e));
      });
      log.debug("Leaving the federation login endpoint. Resolving the OP.");
      return;
    }

    // A FAPI 2 PROFILE (#931) reads its pushed-authorization endpoint from
    // the partner's discovery document. Discovery is not turned on for it:
    // an operator who left fedDiscovery off is told, rather than silently
    // started as an ordinary client.
    const fapiProfile = FapiClient.profileOf(record);
    if (FapiClient.needsDiscovery(fapiProfile) &&
        !federation.discovers(record)) {
      errorCodes.mark(res, 'STS-FED-0243');
      log.debug("Leaving the federation login endpoint. FAPI without " +
                "discovery.");
      return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
        Sentence.say('refusals.federation.what.fapiNeedsDiscovery'),
        Sentence.say('refusals.federation.fapiNeedsDiscovery',
                     { profile: String(fapiProfile) }));
    }

    // A PARTNER READ FROM ITS DISCOVERY DOCUMENT (#930): the endpoints of
    // THIS sign-in are what the document says now, kept on the context so
    // the response is redeemed and verified against the same ones.
    if (federation.discovers(record)) {
      // AN ISSUER A PERSON'S WEBFINGER FOUND (#930): named by the handle
      // the confirmation page carried, never by the request itself.
      const found = this.foundIssuerOf(req, record);
      this.discovered(record, found || undefined).then(async (got) => {
        if (!got.ok) {
          errorCodes.mark(res, got.errorCode);
          log.debug("Leaving the federation login endpoint. Not discovered.");
          // error-code: none — discovered()'s own code, in got.errorCode
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
            Sentence.say('refusals.federation.what.opConfigurationUnusable'),
            got.why);
        }
        // SELF-REGISTRATION (#930), where the relationship holds no client
        // registered with this issuer.
        let current = record;
        if (federation.registers(record)) {
          const registered = await this.ensureRegistered(base, record,
                                                         got.endpoints);
          if (!registered.ok) {
            errorCodes.mark(res, registered.errorCode);
            log.debug("Leaving the federation login endpoint. Not " +
                      "registered.");
            // error-code: none — ensureRegistered()'s own code
            return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
              Sentence.say('refusals.federation.what.notRegistered'),
              registered.why);
          }
          current = registered.record;
        }
        const shaped = Object.assign({}, current, got.endpoints);
        const profile = FapiClient.profileOf(shaped);
        if (FapiClient.usesPar(profile) &&
            !String(shaped.fedParUrl || '').trim()) {
          errorCodes.mark(res, 'STS-FED-0243');
          log.debug("Leaving the federation login endpoint. No PAR " +
                    "endpoint.");
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
            Sentence.say('refusals.federation.what.noParEndpoint'),
            Sentence.say('refusals.federation.noParEndpoint',
                         { profile: String(profile) }));
        }
        if (FapiClient.usesDpop(profile)) {
          // In the relationship's `fedDpopAlg` (#2694), ES256 by default.
          contextRecord.fapiKey = FapiClient.newKey(
            FapiClient.dpopAlgOf(shaped));
        }
        contextRecord.discovered = got.endpoints;
        const handle = this.putContext(contextRecord);
        if (FapiClient.usesPar(profile)) {
          log.debug("Leaving the federation login endpoint. A pushed " +
                    "FAPI request.");
          return this.fapiParRedirect(res, base, shaped,
                                      this.heldContext(handle), handle);
        }
        let url = '';
        try {
          // Its Request Object off the event loop (#1955 P8 follow-up).
          url = await this.authorizationRequestUrlAsync(base, shaped,
                                                        this.heldContext(
                                                          handle));
        } catch (e) {
          log.debug("Caught in the federation login endpoint: " +
                    ((e && e.message) || e));
          const code = profile ? 'STS-FED-0245' : 'STS-FED-0214';
          errorCodes.mark(res, code);
          return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
            profile
              ? Sentence.say('refusals.federation.what.fapiNotSigned')
              : Sentence.say('refusals.federation.what.requestObjectNotSigned'),
            String((e && e.message) || e));
        }
        if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
          res.redirect(HttpStatus.FOUND, url);
        }
        log.debug("Leaving the federation login endpoint. A discovered " +
                  "OP's authorization request.");
        return undefined;
      }).catch((e) => {
        log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' + id +
                  ' threw while reading its OP\'s configuration: ' +
                  (e && e.stack ? e.stack : e));
        errorCodes.mark(res, 'STS-FED-0042');
        this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
          Sentence.say('refusals.federation.what.failedStarting'),
          String((e && e.message) || e));
      });
      log.debug("Leaving the federation login endpoint. Reading the OP's " +
                "configuration.");
      return;
    }

    // OIDC and OAuth 2.0.
    if (consumerProviders.adapts(record, 'atproto-oauth')) {
      // In the relationship's `fedDpopAlg` (#2694), ES256 by default.
      contextRecord.atproto = AtprotoClient.newKey(
        FapiClient.dpopAlgOf(record));
      const held = this.heldContext(this.putContext(contextRecord));
      log.debug("Leaving the federation login endpoint. A pushed request.");
      return this.atprotoRedirect(req, res, record, held).catch((e) => {
        log.error(errorCodes.tag('STS-FED-0042') + 'federation: the Bluesky ' +
                  'sign-in through ' + record.fedId + ' threw: ' +
                  ((e && e.message) || e));
        errorCodes.mark(res, 'STS-FED-0042');
        return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
          Sentence.say('refusals.federation.what.failedStarting'),
          Sentence.say('refusals.federation.requestNotMade'));
      });
    }
    const handle = this.putContext(contextRecord);
    const stored = this.heldContext(handle);
    // ITS REQUEST OBJECT IS SIGNED OFF THE EVENT LOOP where the realm's key
    // is in the HSM (#1955 P8 follow-up), so the redirect follows a promise,
    // returned to the route; a software key signs in place, as before.
    log.debug("Leaving the federation login endpoint. " + record.fedProtocol +
              ' authorization request.');
    return this.authorizationRequestUrlAsync(base, record, stored)
      .then((url) => {
        if (!this.redirectAway(res, HttpStatus.FOUND, url)) {
          res.redirect(HttpStatus.FOUND, url);
        }
      }, (e) => {
        log.debug("Caught in the federation login endpoint: " +
                  ((e && e.message) || e));
        const code = FapiClient.profileOf(record) ? 'STS-FED-0245'
                                                  : 'STS-FED-0214';
        errorCodes.mark(res, code);
        return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
          FapiClient.profileOf(record)
            ? Sentence.say('refusals.federation.what.fapiNotSigned')
            : Sentence.say('refusals.federation.what.requestObjectNotSigned'),
          String((e && e.message) || e));
      });
  }

  // ---------------------------------------------------------------------------
  // THE PARTNER'S DISCOVERY DOCUMENT (#930, OpenID Connect Discovery 1.0),
  // for a relationship with fedDiscovery on: fetched through
  // `federation_http.ts` from the address fedPeer derives, and held to
  // section 4.3 — the issuer it names MUST be fedPeer exactly, or nothing in
  // it is used. Answers `{ ok, endpoints }`, the four attributes the
  // document fills (DISCOVERED_FIELDS), or `{ ok: false, errorCode, why }`.
  // Never rejects.
  // ---------------------------------------------------------------------------
  private discovered(given, issuer?: string): Promise<any> {
    const { federation, fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.discovered(). id=" + given.fedId);
    // AN ISSUER A PERSON'S WEBFINGER FOUND (#930), already held to begin
    // with fedPeer by the caller: its document, held to name IT.
    const record = issuer ? Object.assign({}, given, { fedPeer: issuer })
                          : given;
    return fedHttp.fetchDiscovery(record).then((answer) => {
      log.debug("Entering the discovery answer.");
      const doc = answer && answer.ok ? answer.json : null;
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
        log.debug("Leaving the discovery answer. Not fetched.");
        log.debug("Leaving FederationSp.discovered(). Not fetched.");
        return { ok: false, errorCode: 'STS-FED-0203',
                 why: 'The discovery document at ' +
                      ((answer && answer.url) || 'the partner') + ' could ' +
                      'not be read: ' +
                      ((answer && answer.why) || 'it is not a JSON object') };
      }
      const peer = String(record.fedPeer || '').trim();
      if (String(doc.issuer || '') !== peer) {
        log.debug("Leaving the discovery answer. Another issuer.");
        log.debug("Leaving FederationSp.discovered(). Another issuer.");
        return { ok: false, errorCode: 'STS-FED-0204',
                 why: 'The discovery document names the issuer "' +
                      String(doc.issuer || '') + '", and this relationship ' +
                      'is with "' + peer + '". OpenID Connect Discovery 1.0 ' +
                      'section 4.3 requires them to be identical, so ' +
                      'nothing in the document is used: a configuration ' +
                      'another issuer published is how one provider would ' +
                      'impersonate another.' };
      }
      const endpoints: any = {
        fedSsoUrl: String(doc.authorization_endpoint || ''),
        fedTokenUrl: String(doc.token_endpoint || ''),
        fedUserinfoUrl: String(doc.userinfo_endpoint || ''),
        fedJwksUri: String(doc.jwks_uri || ''),
        // Where fedRegister registers this service (#930); dialled through
        // fetchPublished(), never as an attribute.
        fedRegistrationUrl: String(doc.registration_endpoint || ''),
        // Where a FAPI 2 profile pushes (#931). Not a directory attribute
        // and not in DISCOVERED_FIELDS: it lives on this sign-in's
        // context, and the push is fetchPublished(), the same door as
        // registration.
        fedParUrl: String(doc.pushed_authorization_request_endpoint || '')
      };
      // A CLIENT THAT USES MUTUAL TLS DIALS THE ALIASES (RFC 8705 section
      // 5, #931): a FAPI 1.0 Advanced relationship presents its client
      // certificate, so the token, UserInfo and pushed-authorization
      // endpoints are the ones `mtls_endpoint_aliases` names where it names
      // them. Each is the same kind of address as the document's own:
      // named by the issuer's document, never by a request.
      const aliases = doc.mtls_endpoint_aliases;
      if (FapiClient.usesMtls(FapiClient.profileOf(record)) && aliases &&
          typeof aliases === 'object' && !Array.isArray(aliases)) {
        [['token_endpoint', 'fedTokenUrl'],
         ['userinfo_endpoint', 'fedUserinfoUrl'],
         ['pushed_authorization_request_endpoint', 'fedParUrl']]
          .forEach(function (pair) {
            const named = aliases[pair[0]];
            if (typeof named === 'string' && named) {
              endpoints[pair[1]] = named;
            }
          });
      }
      if (issuer) {
        endpoints.fedPeer = issuer;
      }
      // Section 3 makes the authorization endpoint and jwks_uri REQUIRED,
      // and the token endpoint required unless only the implicit flow is
      // used.
      const lacking = ['fedSsoUrl', 'fedJwksUri'].filter(function (name) {
        return !endpoints[name];
      });
      if (lacking.length) {
        log.debug("Leaving the discovery answer. Incomplete.");
        log.debug("Leaving FederationSp.discovered(). Incomplete.");
        return { ok: false, errorCode: 'STS-FED-0203',
                 why: 'The discovery document names no ' +
                      lacking.map(function (name) {
                        return name === 'fedSsoUrl' ? 'authorization_endpoint'
                                                    : 'jwks_uri';
                      }).join(' and ') + ', which OpenID Connect ' +
                      'Discovery 1.0 section 3 requires.' };
      }
      // The one of them a BROWSER is sent to. The others are dialled, and
      // federation_http.ts judges them there.
      if (!federation.isWebAddress(endpoints.fedSsoUrl)) {
        log.debug("Leaving the discovery answer. Not a web address.");
        log.debug("Leaving FederationSp.discovered(). Not a web address.");
        return { ok: false, errorCode: 'STS-FED-0203',
                 why: 'The discovery document\'s authorization_endpoint is ' +
                      'not an absolute http or https URL.' };
      }
      log.debug("Leaving the discovery answer.");
      log.debug("Leaving FederationSp.discovered(). Read.");
      return { ok: true, endpoints: endpoints };
    });
  }

  // ---------------------------------------------------------------------------
  // A PARTNER'S REFRESH TOKEN, KEPT AND USED (#930; rcbj decided to build it,
  // reversing "Refresh anything" in federation/CLAUDE.md for a relationship
  // that turns fedRefreshTokens on). The token the partner issued at sign-in
  // is held, sealed, for the one session it came with; the scheduler job
  // federation.partner-refresh refreshes it when it is due (OpenID Connect
  // Core 1.0 section 12) and holds the answer to section 12.2: a new ID Token
  // must name the same iss and sub, and UserInfo must still answer for that
  // sub. The partner refusing the refresh, or an answer failing a check,
  // ENDS the session (logout.ts's endPartnerSession(), the cascade every
  // sign-out has): an RP that can no longer show the partner still vouches
  // for the person has nothing to keep the session on. A refresh that could
  // not be MADE — the partner unreachable — is tried again a minute later;
  // that is not the partner's answer.
  // ---------------------------------------------------------------------------
  /**
   * Holds a partner's sealed refresh token for the session a sign-in
   * started.
   *
   * @param record - the relationship
   * @param session - the session just started
   * @param held - `{ token, expiresIn, iss, sub, endpoints }`
   */
  holdPartnerRefresh(record, session, held) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.holdPartnerRefresh().");
    const after = federation.refreshAfterSeconds(record, held.expiresIn);
    partnerRefresh.set(String(session.id), {
      fedId: record.fedId, sessionId: String(session.id),
      token: held.token, iss: held.iss, sub: held.sub,
      endpoints: held.endpoints || null, refreshes: 0,
      at: held.at || null,
      dpopKey: String(held.dpopKey || ''),
      dpopNonce: String(held.dpopNonce || ''),
      dpopResourceNonce: String(held.dpopResourceNonce || ''),
      due: Date.now() + after * 1000 });
    log.debug("Leaving FederationSp.holdPartnerRefresh(). Due in " + after +
              "s.");
  }

  /**
   * Registers the scheduler job that refreshes partners' tokens, once. It
   * runs per realm every fifteen seconds while `federation.enabled` is on,
   * and looks only at the sessions that hold a partner's refresh token.
   */
  static registerRefreshJob(): void {
    helpers.log.debug("Entering FederationSp.registerRefreshJob().");
    if (scheduler.job(PARTNER_REFRESH_JOB)) {
      helpers.log.debug("Leaving FederationSp.registerRefreshJob(). " +
                        "Registered.");
      return;
    }
    scheduler.register({
      id: PARTNER_REFRESH_JOB,
      title: 'Federated sessions\' partner refresh',
      describe: 'For an OpenID Connect relationship with fedRefreshTokens ' +
                'on: refreshes the partner\'s tokens of each session that ' +
                'holds one when it is due, checks the new ID Token and ' +
                'UserInfo still name the person, and ends the session ' +
                'when the partner refuses or the answer does not (#930).',
      owner: 'federation/federation_sp.ts',
      scope: 'realm',
      everyMs: function (): number {
        return 15000;
      },
      // OFF IN A REALM THAT HOLDS NO PARTNER TOKEN, which is nearly every
      // realm. The scheduler starts at most scheduler.maxConcurrentRuns at
      // once, oldest due first, so a fifteen-second job in every realm
      // queued behind every other realm's jobs: at the end of a full run,
      // with hundreds of realms, a held token went unrefreshed for 17
      // minutes and the RP conformance plan's refresh module timed out.
      off: function (realmId: string): string {
        if (!config.value('federation.enabled')) {
          return 'federation.enabled is off';
        }
        return partnerRefresh.realmMap(String(realmId ||
          realms.DEFAULT_ID)).size > 0 ? ''
          : 'no session in this realm holds a partner\'s refresh token';
      },
      run: function (ctx: any): Promise<any> {
        return slot.get().refreshDue(ctx.nowMs());
      }
    });
    helpers.log.debug("Leaving FederationSp.registerRefreshJob().");
  }

  /**
   * Refreshes, in the current realm, every held partner token that is due.
   * The scheduler job's body.
   *
   * @param nowMs - the time to check against
   * @returns a promise of `{ refreshed, ended, dropped }`
   */
  async refreshDue(nowMs?: number): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.refreshDue().");
    const now = Number.isFinite(Number(nowMs)) ? Number(nowMs) : Date.now();
    const due: any[] = [];
    partnerRefresh.forEach(function (value) {
      if (value && Number(value.due) <= now) {
        due.push(value);
      }
    });
    const counts = { refreshed: 0, ended: 0, dropped: 0, retried: 0,
                     skipped: 0 };
    for (let i = 0; i < due.length; i++) {
      const outcome = await this.refreshOnce(due[i]);
      counts[outcome] = (counts[outcome] || 0) + 1;
    }
    log.debug("Leaving FederationSp.refreshDue(). " + JSON.stringify(counts));
    return counts;
  }

  // ONE RUN PRESENTS A HELD TOKEN, HOWEVER MANY RUNS SAW IT DUE (run 28,
  // 2026-11-14). The scheduler does not keep a Run now of this job from
  // overlapping a scheduled run in the same realm, and the RP conformance
  // job queues a Run now while a refresh module waits: both runs read the
  // same entry as due and both presented its refresh token at once. The
  // suite had rotated it at the first, so the second was refused
  // ("ValidateRefreshToken: Invalid refresh_token parameter", which FAILS
  // the module) and ended the session (STS-FED-0210) while the first was
  // still checking its answer (STS-FED-0211). A partner that rotates its
  // refresh tokens treats a second use of a spent one as theft (RFC 9700
  // section 4.14.2), so this is not only the suite's rule.
  //
  // The claim is on the entry's STATE — the session, the sealed token and
  // when it was due — and is never released: every outcome of the refresh
  // writes a new due or deletes the entry, so a later run reading the
  // entry anew claims a different value, and a run that read the old state
  // before the first finished (here, or on another node behind the change
  // log) finds it spent and skips. The claim outlives a run that died
  // half-way only by its lifetime, after which the entry is tried again.
  // A claim store that cannot be asked also skips: the next run asks again.
  private async refreshOnce(entry): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.refreshOnce(). session=" +
              entry.sessionId);
    const answer = await clusterClaims.claim({
      scope: 'federation_sp.partner-refresh',
      value: String(entry.sessionId) + '\n' + String(entry.token || '') +
             '\n' + String(entry.due || ''),
      ttlMs: REFRESH_CLAIM_MS
    });
    if (!answer.ok) {
      log.debug("Leaving FederationSp.refreshOnce(). Skipped: " +
                (answer.reason === 'used'
                  ? 'another run is refreshing this token'
                  : 'the claim store could not be asked (' +
                    String(answer.why || '') + ')') + '.');
      return 'skipped';
    }
    const outcome = await this.refreshOne(entry);
    log.debug("Leaving FederationSp.refreshOnce(). " + outcome);
    return outcome;
  }

  // The address a sign-in was asked for at, kept for what is done about it
  // later with no request in hand: this service names itself by it.
  private static addressOf(req): any {
    helpers.log.debug("Entering FederationSp.addressOf().");
    const from = helpers.forwardedFrom(req);
    helpers.log.debug("Leaving FederationSp.addressOf().");
    return { proto: from.proto, host: from.host };
  }

  // A request as one arriving there would read, as far as a base URL goes.
  private static requestAt(at): any {
    helpers.log.debug("Entering FederationSp.requestAt().");
    const from = at || {};
    helpers.log.debug("Leaving FederationSp.requestAt().");
    return { protocol: from.proto || 'https', headers: {}, url: '/',
             originalUrl: '/', params: {}, query: {}, socket: {},
             get: function (name: string): string | undefined {
               helpers.log.debug("Entering get().");
               helpers.log.debug("Leaving get().");
               return String(name).toLowerCase() === 'host'
                 ? from.host || undefined : undefined;
             } };
  }

  // A refresh that could not be made: tried again a minute later.
  private retryRefresh(record, entry, why: string): string {
    const { log, errorCodes } = this.deps;
    log.debug("Entering FederationSp.retryRefresh().");
    log.warn(errorCodes.tag('STS-FED-0210') + 'federation: ' +
             record.fedId + ' could not be asked to refresh session ' +
             entry.sessionId + ' (' + why + '); trying again in ' +
             'a minute.');
    partnerRefresh.set(String(entry.sessionId), Object.assign({}, entry,
      { due: Date.now() + 60000 }));
    log.debug("Leaving FederationSp.retryRefresh().");
    return 'retried';
  }

  // One held token: `refreshed`, `ended` (the session), `dropped` (no
  // session or relationship to refresh for) or `retried` (not made).
  private async refreshOne(entry): Promise<string> {
    const { federation, fedHttp, authn, log } = this.deps;
    log.debug("Entering FederationSp.refreshOne(). session=" +
              entry.sessionId);
    const session = authn.sessionById(entry.sessionId);
    const stored = federation.get(entry.fedId);
    if (!session || !stored || !federation.refreshesTokens(stored) ||
        !federation.isUsable(stored)) {
      partnerRefresh.delete(String(entry.sessionId));
      log.debug("Leaving FederationSp.refreshOne(). Dropped.");
      return 'dropped';
    }
    let record = Object.assign({}, stored, entry.endpoints || {});
    // AN OP FOUND THROUGH A FEDERATION (#134) HAS NO ADDRESSES OF ITS OWN ON
    // THE RELATIONSHIP: what its Trust Chain says NOW is where the token is
    // refreshed and what the answer is verified against, as at the sign-in.
    // Without it every refresh was "not made", a minute apart, for as long as
    // the session lasted.
    const rp = this.deps.oidfedRp();
    if (rp.isFederated(stored)) {
      const got: any = await rp.effectiveRecord(
        FederationSp.requestAt(entry.at), stored);
      if (!got.ok) {
        log.debug("Leaving FederationSp.refreshOne(). Not resolved.");
        return this.retryRefresh(stored, entry, String(got.why));
      }
      record = got.record;
    }
    const token = federation.openPartnerToken(entry.token);
    if (!token) {
      log.debug("Leaving FederationSp.refreshOne(). The token will not open.");
      return this.endForRefresh(session, record, entry, 'STS-FED-0210',
                                'the held refresh token will not open');
    }
    const form: any = { grant_type: 'refresh_token', refresh_token: token };
    const profile = FapiClient.profileOf(record);
    let dpopKey = null;
    let answer;
    if (profile) {
      // A FAPI profile authenticates with private_key_jwt whatever
      // fedTokenAuth says, and a 2.x profile proves the same DPoP key the
      // sign-in used (#931). The key stays sealed; a new nonce is stored.
      if (FapiClient.usesDpop(profile)) {
        const opened = entry.dpopKey
          ? federation.openPartnerToken(String(entry.dpopKey)) : '';
        if (!opened) {
          log.debug("Leaving FederationSp.refreshOne(). No DPoP key.");
          return this.endForRefresh(session, record, entry, 'STS-FED-0247',
            'the DPoP key held for this session will not open');
        }
        try {
          dpopKey = JSON.parse(opened);
        } catch (e) {
          log.debug("Caught in FederationSp.refreshOne(): " +
                    ((e && e.message) || e));
          log.debug("Leaving FederationSp.refreshOne(). The DPoP key.");
          return this.endForRefresh(session, record, entry, 'STS-FED-0247',
            'the DPoP key held for this session is not a key');
        }
        if (!FapiClient.holdsKey(dpopKey)) {
          log.debug("Leaving FederationSp.refreshOne(). No DPoP key.");
          return this.endForRefresh(session, record, entry, 'STS-FED-0247',
            'the DPoP key held for this session has no private key');
        }
      }
      answer = await this.fapiTokenRequest(record, form, dpopKey,
                                           String(entry.dpopNonce || ''));
      if (!answer.ok && (answer.errorCode === 'STS-FED-0245' ||
                         answer.errorCode === 'STS-FED-0247' ||
                         answer.errorCode === 'STS-FED-0252')) {
        log.debug("Leaving FederationSp.refreshOne(). Not signed.");
        return this.endForRefresh(session, record, entry, answer.errorCode,
                                  String(answer.why || ''));
      }
    } else {
      const options: any = { method: 'POST', form: form };
      let authenticated: Promise<any> = Promise.resolve(null);
      if (record.fedTokenAuth === 'private_key_jwt' &&
          this.deps.oidfedRp().isFederated(stored)) {
        form.client_id = String(record.fedClientId || '');
        form.client_assertion_type =
          'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
        authenticated = this.deps.oidfedRp().clientAssertion(record)
          .then(function (assertion) {
            form.client_assertion = assertion;
          });
      } else if (federation.clientSecretOf(record) &&
                 record.fedTokenAuth === 'client_secret_post') {
        form.client_id = String(record.fedClientId || '');
        form.client_secret = federation.clientSecretOf(record);
      } else if (federation.clientSecretOf(record)) {
        options.basic = { user: record.fedClientId,
                          pass: federation.clientSecretOf(record) };
      } else {
        form.client_id = String(record.fedClientId || '');
      }
      await authenticated;
      answer = await fedHttp.fetchJson(record, 'fedTokenUrl', options);
    }
    if (!answer.ok || !answer.json) {
      if (answer.status >= HttpStatus.BAD_REQUEST && answer
        .status < HttpStatus.INTERNAL_SERVER_ERROR) {
        // The partner's ANSWER: it will not refresh for this session.
        log.debug("Leaving FederationSp.refreshOne(). Refused.");
        return this.endForRefresh(session, record, entry, 'STS-FED-0210',
          'the partner refused the refresh (' + answer.why + ')');
      }
      log.debug("Leaving FederationSp.refreshOne(). Retried.");
      return this.retryRefresh(record, entry, String(answer.why));
    }
    const tokens = answer.json;
    // The sign-in's rule again (#931's review): a 2.x profile's refreshed
    // access token must come back DPoP-bound, or the session ends rather
    // than carry on with a bearer token.
    const unbound = FapiClient.tokenTypeProblem(profile, tokens);
    if (unbound) {
      log.debug("Leaving FederationSp.refreshOne(). Not DPoP-bound.");
      return this.endForRefresh(session, record, entry, 'STS-FED-0251',
        'the refreshed token response cannot be used: ' + unbound);
    }
    if (tokens.id_token) {
      const keySet = await this.keysFor(record);
      // ENCRYPTED OR NOT, as the sign-in's was: a client registered for
      // encrypted ID Tokens is sent one at a refresh too (Core section
      // 12.2), and it was read as a JWT that did not verify, which ended
      // the session. One that will not open is still that.
      let idToken = String(tokens.id_token);
      if (idToken.split('.').length === 5) {
        const opened: any = this.deps.fedEncryption.decryptJwe(record,
                                                               idToken);
        idToken = opened.ok ? String(opened.plaintext || '').trim() : '';
      }
      const verified: any = keySet.ok
        ? this.verifyForeignJwt(idToken, record,
            keySet.keys, { audience: String(record.fedClientId || '') ||
                             undefined,
                           issuer: entry.iss,
                           expectAlg: String(
                             record.fedIdTokenSignedResponseAlg || '') })
        : { ok: false, why: (keySet as any).why };
      const payload = verified.ok ? (verified.payload || {}) : {};
      // Section 12.2: the same iss and sub as the original ID Token.
      if (!verified.ok || String(payload.sub || '') !== entry.sub ||
          String(payload.iss || '') !== entry.iss) {
        log.debug("Leaving FederationSp.refreshOne(). The new ID Token.");
        return this.endForRefresh(session, record, entry, 'STS-FED-0211',
          verified.ok ? 'the refreshed ID Token names iss "' +
                        String(payload.iss || '') + '" and sub "' +
                        String(payload.sub || '') + '", not the ' +
                        'session\'s'
                      : 'the refreshed ID Token did not verify: ' +
                        verified.why);
      }
    }
    // The authorization server's nonce and UserInfo's are two (RFC 9449
    // section 9), each kept for the next request to its own server.
    const dpopNonce = this.oneHeader(answer.headers, 'dpop-nonce') ||
                      String(entry.dpopNonce || '');
    let dpopResourceNonce = String(entry.dpopResourceNonce || '');
    const access = String(tokens.access_token || '');
    // With fedUserinfo off the refresh is held to the ID Token alone, as
    // the sign-in was.
    if (access && String(record.fedUserinfoUrl || '').trim() &&
        federation.asksUserinfo(record)) {
      let info;
      if (FapiClient.usesDpop(profile)) {
        const fetched = await this.userinfoFetch(record, access, dpopKey,
                                                 dpopResourceNonce);
        if (fetched.nonce) {
          dpopResourceNonce = fetched.nonce;
        }
        info = fetched.answer;
      } else {
        info = await fedHttp.fetchJson(record, 'fedUserinfoUrl',
          { method: 'GET', bearer: access });
      }
      const claims = info.ok ? await this.userinfoClaims(record, info) : null;
      if (claims && String(claims.sub || '') !== entry.sub) {
        log.debug("Leaving FederationSp.refreshOne(). UserInfo's sub.");
        return this.endForRefresh(session, record, entry, 'STS-FED-0202',
          'UserInfo answered the refreshed access token for sub "' +
          String(claims.sub || '') + '"');
      }
    }
    const next = tokens.refresh_token
      ? federation.sealPartnerToken(String(tokens.refresh_token)) : null;
    partnerRefresh.set(String(entry.sessionId), Object.assign({}, entry, {
      token: next && next.ok ? next.value : entry.token,
      refreshes: Number(entry.refreshes || 0) + 1,
      dpopNonce: dpopNonce,
      dpopResourceNonce: dpopResourceNonce,
      due: Date.now() + federation.refreshAfterSeconds(stored,
                                                       tokens.expires_in) *
           1000 }));
    log.info('federation: ' + record.fedId + ' refreshed the partner\'s ' +
             'tokens for session ' + entry.sessionId + '; the partner ' +
             'still vouches for ' + entry.sub + '.');
    log.debug("Leaving FederationSp.refreshOne(). Refreshed.");
    return 'refreshed';
  }

  /**
   * Reads a partner's UserInfo answer: JSON as it is, or a signed (and
   * possibly encrypted) JWT verified against the partner's keys (OpenID
   * Connect Core 1.0 section 5.3.2) — under fedUserinfoSignedResponseAlg
   * where the relationship registered one — whose iss and aud, when
   * present, must be the partner and this service.
   *
   * @param record - the relationship
   * @param answer - what fetchJson() answered
   * @returns a promise of the claims, or null when the answer cannot be used
   */
  async userinfoClaims(record, answer): Promise<any> {
    const { fedEncryption, log } = this.deps;
    log.debug("Entering FederationSp.userinfoClaims().");
    if (answer && answer.json && typeof answer.json === 'object' &&
        !Array.isArray(answer.json)) {
      log.debug("Leaving FederationSp.userinfoClaims(). JSON.");
      return answer.json;
    }
    let jws = String((answer && answer.text) || '').trim();
    if (jws.split('.').length === 5) {
      const opened = fedEncryption.decryptJwe(record, jws);
      if (!opened.ok) {
        log.debug("Leaving FederationSp.userinfoClaims(). Not decrypted.");
        return null;
      }
      jws = String(opened.plaintext || '').trim();
    }
    if (jws.split('.').length !== 3) {
      log.debug("Leaving FederationSp.userinfoClaims(). Not a JWT.");
      return null;
    }
    const keySet = await this.keysFor(record);
    if (!keySet.ok) {
      log.debug("Leaving FederationSp.userinfoClaims(). No keys.");
      return null;
    }
    const verified = this.verifyForeignJwt(jws, record, keySet.keys, {
      expectAlg: String(record.fedUserinfoSignedResponseAlg || '') });
    const claims = verified.ok ? (verified.payload || {}) : null;
    if (!claims ||
        (claims.iss !== undefined &&
         String(claims.iss) !== String(record.fedPeer || '').trim()) ||
        (claims.aud !== undefined &&
         [].concat(claims.aud).indexOf(String(record.fedClientId || '')) <
           0)) {
      log.debug("Leaving FederationSp.userinfoClaims(). Did not verify.");
      return null;
    }
    log.debug("Leaving FederationSp.userinfoClaims(). A verified JWT.");
    return claims;
  }

  // The session a refresh could not keep, ended through the one model of a
  // live session, and its held token dropped with it.
  private endForRefresh(session, record, entry, code, why): string {
    const { audit, log, errorCodes } = this.deps;
    log.debug("Entering FederationSp.endForRefresh(). " + code);
    partnerRefresh.delete(String(entry.sessionId));
    log.warn(errorCodes.tag(code) + 'federation: ' + record.fedId + ' ' +
             'ends session ' + entry.sessionId + ': ' + why + '.');
    audit.failure(code, {
      protocol: 'Federation', channel: 'http', target: record.fedId,
      summary: 'the federated session of ' + entry.sub + ' through ' +
               record.fedId + ' was ended at its partner refresh: ' + why,
      outcome: 'denied', detail: { session: entry.sessionId } });
    try {
      require('./../logout/logout').endPartnerSession(session, {
        issuer: entry.iss, by: 'federation:' + record.fedId,
        initiatingEntity: 'policy', channel: 'http' });
    } catch (e) {
      log.error(errorCodes.tag('STS-FED-0210') + 'federation: the session ' +
                entry.sessionId + ' could not be ended: ' +
                ((e && e.message) || e));
    }
    log.debug("Leaving FederationSp.endForRefresh().");
    return 'ended';
  }

  // ---------------------------------------------------------------------------
  // A REQUEST OBJECT (#930): the authorization request's parameters as the
  // claims of a JWT, with iss this service's client_id, aud the partner's
  // issuer (Core 6.1: "SHOULD contain the Claims iss ... and aud"), a
  // five-minute lifetime and a jti, signed under fedRequestObjectSigningAlg
  // with this realm's key — or, for `none`, unsigned, which Core 6.2 allows
  // only by reference over https. Throws when the realm holds no key for
  // the algorithm; the login endpoint refuses (STS-FED-0214).
  // ---------------------------------------------------------------------------
  /**
   * `authorizationParams()`, its Request Object signed off the event loop
   * where the realm's key is in the HSM (#1955 P8 follow-up); a software key
   * signs the same claims, in place.
   *
   * @param base - this service's base URL
   * @param record - the relationship
   * @param context - the flow's context
   * @returns a promise of the parameters
   */
  private async authorizationParamsAsync(base, record, context) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.authorizationParamsAsync().");
    const pending: any[] = [];
    const params = this.authorizationParams(base, record, context, pending);
    for (let i = 0; i < pending.length; i++) {
      const one = pending[i];
      const jwt = one.kind === 'fapi'
        ? await FapiClient.requestObjectAsync(one.record, one.snapshot)
        : await this.requestObjectJwtAsync(one.record, one.snapshot);
      if (one.handle) {
        this.rewriteRequestObject(one.handle, jwt);
      } else if (params.get('request') === one.placeholder) {
        params.set('request', jwt);
      }
    }
    log.debug("Leaving FederationSp.authorizationParamsAsync(). " +
              pending.length + " signed.");
    return params;
  }

  // A Request Object's signature deferred: the parameters it signs, as they
  // are now, and the placeholder that stands for it until it is made.
  private deferRequestObject(pending: any[], kind: string, record,
                             params): string {
    const { log, randomId } = this.deps;
    log.debug("Entering FederationSp.deferRequestObject(). " + kind);
    const placeholder = 'pending-request-object-' + randomId(16);
    pending.push({ kind: kind, record: record, placeholder: placeholder,
                   snapshot: new URLSearchParams(params), handle: '' });
    log.debug("Leaving FederationSp.deferRequestObject().");
    return placeholder;
  }

  // The request_uri's held object, its JWT now made.
  private rewriteRequestObject(handle: string, jwt: string): void {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.rewriteRequestObject().");
    const key = stsCrypto.credentialDigest(String(handle));
    const held = contexts.get(key);
    if (held) {
      contexts.set(key, Object.assign({}, held, { jwt: jwt }));
    }
    log.debug("Leaving FederationSp.rewriteRequestObject().");
  }

  // `requestObjectJwt()` off the event loop (#1955 P8 follow-up).
  private requestObjectJwtAsync(record, params): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.requestObjectJwtAsync().");
    const alg = String(record.fedRequestObjectSigningAlg || 'RS256');
    if (alg === 'none') {
      log.debug("Leaving FederationSp.requestObjectJwtAsync(). Unsigned.");
      return Promise.resolve(this.requestObjectJwt(record, params));
    }
    const claims = this.requestObjectClaims(record, params);
    log.debug("Leaving FederationSp.requestObjectJwtAsync(). " + alg);
    // certificate-header: none — as in requestObjectJwt().
    return helpers.signJwtAsOffLoop(claims, alg, null,
                                    { header: { typ: 'oauth-authz-req+jwt' } });
  }

  // A Request Object's claims: every parameter, and its own five.
  private requestObjectClaims(record, params): any {
    const { log, randomId } = this.deps;
    log.debug("Entering FederationSp.requestObjectClaims().");
    const claims: any = {};
    params.forEach(function (value, name) {
      claims[name] = value;
    });
    const now = Math.floor(Date.now() / 1000);
    claims.iss = String(record.fedClientId || '');
    claims.aud = String(record.fedPeer || '');
    claims.iat = now;
    claims.nbf = now;
    claims.exp = now + 300;
    claims.jti = randomId(16);
    log.debug("Leaving FederationSp.requestObjectClaims().");
    return claims;
  }

  private requestObjectJwt(record, params): string {
    const { log } = this.deps;
    log.debug("Entering FederationSp.requestObjectJwt().");
    const alg = String(record.fedRequestObjectSigningAlg || 'RS256');
    const claims = this.requestObjectClaims(record, params);
    if (alg === 'none') {
      log.debug("Leaving FederationSp.requestObjectJwt(). Unsigned.");
      return Buffer.from(JSON.stringify({ alg: 'none', typ:
                                          'oauth-authz-req+jwt' }))
               .toString('base64url') + '.' +
             Buffer.from(JSON.stringify(claims)).toString('base64url') + '.';
    }
    log.debug("Leaving FederationSp.requestObjectJwt(). " + alg);
    // certificate-header: none — a Request Object is verified against the
    // key the relationship registered at the partner, and RFC 9101 asks for
    // no certificate in its header.
    return helpers.signJwtAs(claims, alg, null,
                             { header: { typ: 'oauth-authz-req+jwt' } });
  }

  // The public key a Request Object under `alg` is verified with, as the
  // JWK registered at the partner (`jwks` by value, so nothing else of the
  // realm's key set — its post-quantum keys among them — is handed over).
  private requestObjectJwk(alg: string): any {
    const { log } = this.deps;
    log.debug("Entering FederationSp.requestObjectJwk(). " + alg);
    const signer = helpers.signingKeyFor(alg);
    const jwk = Object.assign({}, helpers.publicJwkOfKid(signer.kid), {
      kid: helpers.publishedKidFor(signer.kid), alg: alg, use: 'sig' });
    log.debug("Leaving FederationSp.requestObjectJwk().");
    return jwk;
  }

  // GET /federation/request/{id}/{handle} — A REQUEST OBJECT BY REFERENCE
  // (#930): what the authorization request's request_uri names, answered
  // ONCE (the handle is spent) to whoever holds the address, which is the
  // partner the browser was sent to. Nothing else is behind the path.
  private requestObjectEndpoint(req, res) {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.requestObjectEndpoint().");
    const held = this.takeContext(String(req.params.handle || ''),
                                  'request-object');
    if (!held || held.kind !== 'request-object' ||
        held.id !== String(req.params.id || '')) {
      errorCodes.mark(res, 'STS-FED-0218');
      res.status(HttpStatus.NOT_FOUND).type('text/plain').set('Cache-Control',
        'no-store')
         .send('There is no Request Object at this address: it was never ' +
               'made, it was already fetched, or it expired.');
      log.debug("Leaving FederationSp.requestObjectEndpoint(). None.");
      return;
    }
    res.status(HttpStatus.OK).type('application/oauth-authz-req+jwt')
       .set('Cache-Control', 'no-store').send(String(held.jwt));
    log.debug("Leaving FederationSp.requestObjectEndpoint().");
  }

  // ---------------------------------------------------------------------------
  // SELF-REGISTRATION AT THE PARTNER (#930; OpenID Connect Dynamic Client
  // Registration 1.0, RFC 7591), for a relationship with fedRegister on:
  // when it holds no fedClientId, or one registered with another issuer,
  // this relationship is registered at the registration_endpoint the
  // partner's discovery document names — its assertion consumer service,
  // response type and grant types, client authentication, the algorithms it
  // pins, its sign-out and login-initiation addresses, the scopes its
  // authorization request asks for (`scope`, #2169: RFC 7591 section 2's
  // declaration, without which an OP that issues a client only what it
  // declared — this service's own in product, #1589 — refuses everything
  // past `openid`), and for signed
  // Request Objects the one public key that signs them. The client_id and
  // secret the partner answers are written to the relationship (the secret
  // sealed as any `set` seals it), with the issuer they belong to.
  //
  // AND AGAIN WHEN WHAT ITS SIGNING DEPENDS ON CHANGED (#2737). A client
  // registered under one key and algorithm signs every private_key_jwt and
  // Request Object after it under whatever the relationship says NOW — its
  // fedFapiSigningAlg, its fedRequestObjectSigningAlg, the algorithm
  // keys.postQuantumSigning lets a post-quantum choice sign with, the
  // realm's key under it — and a partner holding the old registration
  // refuses every one. Until #2737 nothing noticed: a client registered with
  // this issuer was never registered again, and every sign-in failed at the
  // partner. So the registration records what it registered that the
  // signing depends on (`registeredSigning()`: the client authentication
  // method, both signing algorithms, the subject DN of tls_client_auth, and
  // each registered key's kid and digest), and a sign-in that would register
  // something else registers again — a fresh RFC 7591 registration, because
  // this service keeps no registration_access_token and so has no RFC 7592
  // client configuration endpoint to update. The partner answers a new
  // client_id, which replaces the old one as the first registration's did.
  //
  // WHERE THE RECORD IS KEPT: `federation_sp.registrations`, a store per
  // realm keyed by relationship, rather than an attribute of the
  // relationship's entry — an attribute is a directory-model change (its OID,
  // its concept, the API's closed answer models, every prose catalogue) for
  // a value nobody edits. The row names the client_id and the issuer it was
  // made for, so a row that no longer describes the relationship's client (a
  // client written by hand, a relationship deleted and made again under the
  // same id) describes nothing and is treated as no row.
  //
  // A CLIENT WITH NO ROW — registered before #2737, or by hand with
  // fedRegisteredIssuer set — IS ADOPTED, NOT REGISTERED AGAIN: what the
  // relationship would register now is recorded as what was registered, and
  // only a change after that registers again. Registering every such client
  // once at the upgrade would hand every partner a second client and change
  // every client_id it knows this service by (its consents, its allow
  // lists) for relationships that are working; the cost is that one whose
  // algorithm was changed BEFORE the upgrade stays broken until an
  // administrator's register-partner (or clearing fedClientId) registers
  // it, which is what fixed it before.
  //
  // TWO SIGN-INS AT ONCE REGISTER ONCE. The registration is claimed through
  // `cluster/cluster_claims` under the relationship, its issuer, the client
  // it replaces and what it registers — the store's single-use claim, so two
  // processes or two nodes cannot both win. The loser waits a bounded time
  // for the winner's client to appear and signs in with it; a winner that
  // fails gives the claim back, and one that succeeds keeps it for its
  // lifetime, which covers the change log's window in which another node
  // could still read the old client. An administrator's register-partner
  // asks for a registration whatever is held and takes no claim.
  //
  // THE ENDPOINT IS DIALLED THROUGH fetchPublished(): its address is named
  // by the discovery document of an issuer an administrator configured (or
  // one bounded by fedPeer, for WebFinger), and the request carries no
  // credential of this service's — what comes back is one.
  // ---------------------------------------------------------------------------
  /**
   * Registers a relationship at its partner where it needs to be: when it
   * holds no client registered with this issuer, or when what its signing
   * depends on is no longer what was registered (#2737).
   *
   * @param base - this service's base URL, for its own addresses
   * @param record - the relationship
   * @param endpoints - the discovery document's, from discovered()
   * @param options - `force`: register whatever is held, unclaimed (an
   *   administrator's register-partner)
   * @returns a promise of `{ ok, record }` or `{ ok: false, errorCode, why }`
   */
  async ensureRegistered(base, record, endpoints, options?): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering FederationSp.ensureRegistered(). id=" + record.fedId);
    const force = !!(options && options.force);
    const issuer = String((endpoints && endpoints.fedPeer) ||
                          record.fedPeer || '');
    const heldClient = String(record.fedClientId || '').trim();
    const heldHere = !force && !!heldClient &&
      String(record.fedRegisteredIssuer || '') === issuer;
    const built = await this.registrationMetadata(base, record);
    if (heldHere) {
      if (!built.ok) {
        // What would be registered cannot be worked out (the realm holds no
        // key for the algorithm, the client certificate will not open), so
        // nothing can be compared: the client held is used, as it was before
        // #2737, and the signing that needs the same key refuses on its own.
        log.debug("Leaving FederationSp.ensureRegistered(). Registered; " +
                  "not compared: " + built.why);
        return { ok: true, record: record };
      }
      const signing = this.registeredSigning(built.metadata);
      const row = registrations.get(String(record.fedId));
      if (!row || row.clientId !== heldClient || row.issuer !== issuer) {
        // ADOPTED (see above): no registration of this client was recorded.
        registrations.set(String(record.fedId), {
          clientId: heldClient, issuer: issuer, signing: signing,
          at: new Date().toISOString(), adopted: true });
        log.debug("Leaving FederationSp.ensureRegistered(). Registered; " +
                  "adopted.");
        return { ok: true, record: record };
      }
      if (row.signing === signing) {
        log.debug("Leaving FederationSp.ensureRegistered(). Registered.");
        return { ok: true, record: record };
      }
      log.info('federation: ' + record.fedId + ' registers again at ' +
               issuer + ': what its signing depends on changed since ' +
               heldClient + ' was registered (' + row.signing + ' -> ' +
               signing + ').');
    }
    const url = String((endpoints && endpoints.fedRegistrationUrl) || '');
    if (!url) {
      log.debug("Leaving FederationSp.ensureRegistered(). No endpoint.");
      return { ok: false, errorCode: 'STS-FED-0213',
               why: 'The partner\'s discovery document names no ' +
                    'registration_endpoint, so this service cannot register ' +
                    'itself there (fedRegister). Register it by hand and ' +
                    'set fedClientId, or turn fedRegister off.' };
    }
    if (!built.ok) {
      log.debug("Leaving FederationSp.ensureRegistered(). Not built.");
      return built;
    }
    const signing = this.registeredSigning(built.metadata);
    let claim: any = null;
    if (!force) {
      const claimed = await clusterClaims.claim({
        scope: 'federation_sp.registration',
        value: [String(record.fedId), issuer, heldHere ? heldClient : '',
                signing].join('\n'),
        ttlMs: REGISTRATION_CLAIM_MS
      });
      if (!claimed.ok) {
        const made = claimed.reason === 'used'
          ? await this.awaitRegistration(record, issuer, signing,
                                         heldHere ? heldClient : '')
          : null;
        if (made) {
          log.debug("Leaving FederationSp.ensureRegistered(). Registered " +
                    "by another request.");
          return { ok: true, record: made };
        }
        log.debug("Leaving FederationSp.ensureRegistered(). Not claimed.");
        return { ok: false, errorCode: 'STS-FED-0271',
                 why: claimed.reason === 'used'
                   ? 'Another request is registering this relationship at ' +
                     issuer + ', and its client did not appear within ' +
                     Math.round(REGISTRATION_WAIT_MS / 1000) + ' seconds. ' +
                     'Try again.'
                   : 'Whether another request is registering this ' +
                     'relationship could not be asked: ' +
                     String(claimed.why || '') };
      }
      claim = claimed.handle;
    }
    const done = await this.registerAt(url, issuer, record, built.metadata,
                                       signing);
    if (!done.ok && claim) {
      // Nothing was registered, or nothing written: the next sign-in tries.
      await clusterClaims.release(claim);
    }
    log.debug("Leaving FederationSp.ensureRegistered(). " +
              (done.ok ? 'Registered now.' : 'Refused.'));
    return done;
  }

  // The registration itself: the metadata POSTed, the client written to the
  // relationship, and what was registered recorded (#2737). `{ ok, record }`
  // or `{ ok: false, errorCode, why }`.
  //
  // BETWEEN TWO UNITS (#1590; rcbj, 2026-12-16): the POST makes a client at
  // the partner, which no rollback here takes back, so the request's unit is
  // committed with an intent before it, the client is settled in a unit of
  // its own after it, and a settle that fails — or a process that stops
  // before it — has the client DELETED at the partner
  // (`persistence/remote_intents.js`, `recoverRegistration()`).
  private async registerAt(url, issuer, record, metadata,
                           signing): Promise<any> {
    const { federation, fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.registerAt(). id=" + record.fedId);
    const fedId = String(record.fedId);
    let refusal: any = null;
    let done: any;
    try {
      done = await remoteIntents.perform({
        kind: REGISTRATION_INTENT, target: fedId,
        data: { issuer: issuer, url: url },
        call: async () => {
          const answer = await fedHttp.fetchPublished(url, {
            method: 'POST', accept: 'application/json',
            contentType: 'application/json', body: JSON.stringify(metadata) });
          let registered: any = null;
          try {
            registered = answer.ok ? JSON.parse(answer.body.toString('utf8'))
                                   : null;
          } catch (e) {
            log.debug("Caught in FederationSp.registerAt(): " +
                      ((e && e.message) || e));
            registered = null;
          }
          if (!registered || !registered.client_id) {
            return { outcome: remoteIntents.outcomeOf(answer),
                     why: 'The registration at ' + url + ' ' +
                          (answer.ok ? 'answered no client_id'
                                     : 'failed: ' + answer.why) };
          }
          return { outcome: 'done', registered: registered,
            data: { clientId: String(registered.client_id),
                    uri: String(registered.registration_client_uri || '') },
            // Kept only until the registration is settled, sealed: this
            // service holds no registration token afterwards, as before.
            secret: String(registered.registration_access_token || '') };
        },
        settle: (answer) => {
          if (answer.outcome !== 'done') {
            refusal = { ok: false, errorCode: 'STS-FED-0212',
                        why: answer.why };
            return null;
          }
          return this.settleRegistration(record, issuer, signing,
                                         answer.registered);
        }
      });
    } catch (e) {
      log.debug("Caught in FederationSp.registerAt(): " +
                ((e && e.message) || e));
      log.debug("Leaving FederationSp.registerAt(). Not recorded.");
      return { ok: false, errorCode: (e && e.errorCode) || 'STS-FED-0212',
               why: String((e && e.message) || e) };
    }
    if (!done.ok) {
      // An administrator's register-partner beside a sign-in's, or another
      // administrator's: the one being made is the one to use.
      const made = done.busy
        ? await this.awaitRegistration(record, issuer, signing,
                                       String(record.fedClientId || ''))
        : null;
      log.debug("Leaving FederationSp.registerAt(). Another's: " + !!made);
      return made ? { ok: true, record: made }
        : { ok: false, errorCode: 'STS-FED-0271',
            why: 'This relationship could not be registered at ' + issuer +
                 ' now: ' + done.why + '. Try again.' };
    }
    if (refusal) {
      log.debug("Leaving FederationSp.registerAt(). Refused.");
      return refusal;
    }
    log.info('federation: ' + record.fedId + ' registered itself at ' +
             issuer + ' as ' + done.value + '.');
    log.debug("Leaving FederationSp.registerAt().");
    return { ok: true, record: federation.get(record.fedId) };
  }

  // The client the partner made, written to the relationship and recorded.
  // All of it or none: it THROWS when a field could not be written, and its
  // unit is rolled back. The fields already written are put back by hand
  // too, because the directory keeps no before-image in memory mode.
  private settleRegistration(record, issuer, signing, registered): string {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.settleRegistration(). id=" +
              record.fedId);
    const client = String(registered.client_id);
    const writes = [['fedClientId', client, String(record.fedClientId || '')],
                    ['fedClientSecret',
                     String(registered.client_secret || ''),
                     String(record.fedClientSecret || '')],
                    ['fedRegisteredIssuer', issuer,
                     String(record.fedRegisteredIssuer || '')]];
    for (let i = 0; i < writes.length; i++) {
      const wrote = federation.update(record.fedId,
        { field: writes[i][0], value: writes[i][1] });
      if (!wrote || !wrote.ok) {
        for (let back = i - 1; back >= 0; back--) {
          federation.update(record.fedId,
            { field: writes[back][0], value: writes[back][2] });
        }
        log.debug("Leaving FederationSp.settleRegistration(). Not written.");
        throw Object.assign(new Error('The partner registered this service ' +
          'as "' + client + '", and ' + writes[i][0] + ' could not be ' +
          'written to the relationship.'), { errorCode: 'STS-FED-0212' });
      }
    }
    registrations.set(String(record.fedId), {
      clientId: client, issuer: issuer,
      signing: signing, at: new Date().toISOString() });
    log.debug("Leaving FederationSp.settleRegistration().");
    return client;
  }

  // A registration whose result was never recorded here (#1590): kept when
  // the relationship names the client after all, deleted at the partner with
  // RFC 7592 section 2.3 otherwise. Section 2.3 answers 204; a 404 says it
  // is gone, and so does a 401 to a token an earlier attempt used, since a
  // token of a client that no longer exists is answered 401 (section 2.1).
  async recoverRegistration(row, token: string): Promise<any> {
    const { federation, fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.recoverRegistration(). id=" +
              row.target);
    const data = row.data || {};
    if (!data.clientId) {
      log.debug("Leaving FederationSp.recoverRegistration(). Unknown.");
      return { abandon: 'whether ' + data.issuer + ' registered this ' +
        'service is not known: the call was sent and no answer was ' +
        'recorded. A client it made, with no use here, is the partner\'s ' +
        'to remove' };
    }
    const held = federation.get(row.target);
    if (held && String(held.fedClientId || '') === data.clientId) {
      log.debug("Leaving FederationSp.recoverRegistration(). It stands.");
      return { done: 'the relationship holds client ' + data.clientId };
    }
    if (!data.uri || !token) {
      log.debug("Leaving FederationSp.recoverRegistration(). No way to.");
      return { abandon: data.issuer + ' registered this service as ' +
        data.clientId + ', which nothing here uses, and answered no ' +
        'RFC 7592 configuration endpoint and token to delete it with' };
    }
    const answer = await fedHttp.fetchPublished(data.uri, {
      method: 'DELETE', accept: 'application/json',
      headers: { Authorization: 'Bearer ' + token } });
    const status = Number(answer.status) || 0;
    if (answer.ok || status === HttpStatus.NOT_FOUND ||
        (status === HttpStatus.UNAUTHORIZED && row.attempts > 1)) {
      log.debug("Leaving FederationSp.recoverRegistration(). Deleted.");
      return { done: 'client ' + data.clientId + ' was deleted at ' +
                     data.issuer };
    }
    const why = 'client ' + data.clientId + ', which nothing here uses, ' +
      'could not be deleted at ' + data.issuer + ': ' +
      String(answer.why || status);
    // The partner's refusal is final; an outage is not.
    const final = status >= HttpStatus.BAD_REQUEST &&
      status < HttpStatus.INTERNAL_SERVER_ERROR &&
      status !== HttpStatus.TOO_MANY_REQUESTS;
    log.debug("Leaving FederationSp.recoverRegistration(). Not deleted.");
    return final ? { abandon: why } : { retry: why };
  }

  // A registration another request claimed: its client, once it is written
  // and recorded as registering `signing` at `issuer` in place of `replaced`
  // ('' for a relationship that held none), or null when it has not
  // appeared within REGISTRATION_WAIT_MS. A retry delay inside one
  // operation, not a repeating timer (`tests/no_periodic_timers.js`).
  private async awaitRegistration(record, issuer, signing,
                                  replaced): Promise<any> {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.awaitRegistration(). id=" +
              record.fedId);
    const until = Date.now() + REGISTRATION_WAIT_MS;
    for (;;) {
      const now = federation.get(record.fedId);
      const row = registrations.get(String(record.fedId));
      const client = String((now && now.fedClientId) || '').trim();
      if (now && client && client !== replaced &&
          String(now.fedRegisteredIssuer || '') === issuer && row &&
          row.clientId === client && row.signing === signing) {
        log.debug("Leaving FederationSp.awaitRegistration(). Registered.");
        return now;
      }
      if (Date.now() >= until) {
        log.debug("Leaving FederationSp.awaitRegistration(). Not in time.");
        return null;
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, REGISTRATION_POLL_MS);
      });
    }
  }

  // What a registration's signing depends on, as one comparable string
  // (#2737): the client authentication method and its signing algorithm,
  // the Request Object's, tls_client_auth's subject DN, and each registered
  // public key's kid, alg and digest — so a key the realm rotated counts as
  // a change, as an algorithm does.
  private registeredSigning(metadata): string {
    const { log } = this.deps;
    log.debug("Entering FederationSp.registeredSigning().");
    const keys = ((metadata.jwks && metadata.jwks.keys) || [])
      .map(function (key) {
        return String(key.kid || '') + ':' + String(key.alg || '') + ':' +
               stsCrypto.sha256Base64Url(JSON.stringify(key));
      });
    const signing = JSON.stringify({
      method: String(metadata.token_endpoint_auth_method || ''),
      authAlg: String(metadata.token_endpoint_auth_signing_alg || ''),
      requestAlg: String(metadata.request_object_signing_alg || ''),
      subjectDn: String(metadata.tls_client_auth_subject_dn || ''),
      keys: keys });
    log.debug("Leaving FederationSp.registeredSigning().");
    return signing;
  }

  // The client metadata a registration of this relationship sends (RFC
  // 7591 section 2): `{ ok, metadata }` or `{ ok: false, errorCode, why }`.
  private async registrationMetadata(base, record): Promise<any> {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.registrationMetadata(). id=" +
              record.fedId);
    // A FAPI profile (#931) registers what it will actually send:
    // private_key_jwt under PS256, the response type the profile forces,
    // and PAR, DPoP or JARM where that profile uses them. The ordinary
    // request-object block is that profile's own registration.
    const profile = FapiClient.profileOf(record);
    const shaped = profile ? FapiClient.shapedRecord(record) : record;
    const parts = federation.responseTypeParts(shaped);
    const grants = (parts.code ? ['authorization_code'] : [])
      .concat(parts.idToken || parts.token ? ['implicit'] : [])
      .concat(federation.refreshesTokens(record) ? ['refresh_token'] : []);
    const id = encodeURIComponent(record.fedId);
    const metadata: any = {
      application_type: 'web',
      client_name: 'iya-sts ' + String(record.fedName || record.fedId),
      redirect_uris: [this.acsUrl(base, record)],
      response_types: [federation.responseTypeOf(shaped)],
      grant_types: grants,
      token_endpoint_auth_method: profile ? 'private_key_jwt'
        : String(record.fedTokenAuth || 'client_secret_basic'),
      post_logout_redirect_uris: [this.sloUrl(base, record)],
      backchannel_logout_uri: base + federation.PATHS.backchannelLogout +
                              '/' + id,
      backchannel_logout_session_required: true,
      frontchannel_logout_uri: base + federation.PATHS.frontchannelLogout +
                               '/' + id,
      frontchannel_logout_session_required: true
    };
    // What authorizationParams() sends as `scope`, the profile's `openid`
    // included; absent where it sends none.
    const scope = String(shaped.fedScope || '').trim();
    if (scope) {
      metadata.scope = scope;
    }
    if (String(record.fedIdTokenSignedResponseAlg || '')) {
      metadata.id_token_signed_response_alg =
        String(record.fedIdTokenSignedResponseAlg);
    }
    if (String(record.fedUserinfoSignedResponseAlg || '')) {
      metadata.userinfo_signed_response_alg =
        String(record.fedUserinfoSignedResponseAlg);
    }
    if (federation.boolOf(record.fedInitiateLogin, false)) {
      metadata.initiate_login_uri = base + federation.PATHS.initiateLogin +
                                    '/' + id;
    }
    if (profile) {
      // The relationship's `fedFapiSigningAlg`, PS256 by default (#2694).
      const signingAlg = FapiClient.signingAlgOf(record);
      metadata.token_endpoint_auth_signing_alg = signingAlg;
      try {
        // The same key signs private_key_jwt for every profile, and the
        // request object for the two that send one. A post-quantum key is
        // made off the event loop if the realm has not made it yet.
        if (stsCrypto.isPqJwsAlg(signingAlg)) {
          await helpers.signingKeyForAsync(signingAlg);
        }
        metadata.jwks = { keys: [this.requestObjectJwk(signingAlg)] };
      } catch (e) {
        log.debug("Caught in FederationSp.registrationMetadata(): " +
                  ((e && e.message) || e));
        log.debug("Leaving FederationSp.registrationMetadata(). No key.");
        return { ok: false, errorCode: 'STS-FED-0245',
                 why: 'This realm holds no ' + signingAlg + ' key to ' +
                      'authenticate to the partner with: ' +
                      ((e && e.message) || e) };
      }
      if (FapiClient.sendsRequestByValue(profile) ||
          FapiClient.usesJarm(profile)) {
        metadata.request_object_signing_alg = signingAlg;
      }
      if (FapiClient.usesDpop(profile)) {
        metadata.dpop_bound_access_tokens = true;
      }
      // FAPI 1.0 ADVANCED BINDS TO THE CLIENT CERTIFICATE (#931, RFC 8705
      // section 3.4), and with tls_client_auth authenticates by it
      // (section 2.1.2): the subject DN registered is the certificate's,
      // which a renewal keeps.
      if (FapiClient.usesMtls(profile)) {
        metadata.tls_client_certificate_bound_access_tokens = true;
        if (FapiClient.usesTlsClientAuth(record)) {
          const material = await fedClientCert.materialFor(record);
          const row = material.ok
            ? fedClientCert.currentOf(federation.get(record.fedId) || record)
            : null;
          if (!row) {
            log.debug("Leaving FederationSp.registrationMetadata(). No " +
                      "client certificate.");
            return { ok: false, errorCode: 'STS-FED-0252',
                     why: material.why || 'the relationship holds no ' +
                          'client certificate to register' };
          }
          metadata.token_endpoint_auth_method = 'tls_client_auth';
          metadata.tls_client_auth_subject_dn = String(row.subject || '');
          delete metadata.token_endpoint_auth_signing_alg;
        }
      }
      if (FapiClient.usesJarm(profile)) {
        metadata.authorization_signed_response_alg = 'PS256';
      }
      if (FapiClient.usesPar(profile)) {
        metadata.require_pushed_authorization_requests = true;
      }
    } else {
      const by = String(record.fedRequestObject || '');
      if (by === 'request' || by === 'request_uri') {
        const alg = String(record.fedRequestObjectSigningAlg || 'RS256');
        metadata.request_object_signing_alg = alg;
        if (alg !== 'none') {
          try {
            metadata.jwks = { keys: [this.requestObjectJwk(alg)] };
          } catch (e) {
            log.debug("Caught in FederationSp.registrationMetadata(): " +
                      ((e && e.message) || e));
            log.debug("Leaving FederationSp.registrationMetadata(). No " +
                      "key.");
            return { ok: false, errorCode: 'STS-FED-0214',
                     why: 'This realm holds no key for ' + alg + ' to sign ' +
                          'Request Objects with: ' + ((e && e.message) || e) };
          }
        }
      }
    }
    log.debug("Leaving FederationSp.registrationMetadata().");
    return { ok: true, metadata: metadata };
  }

  /**
   * An administrator's register-partner (#930): discovery, then a
   * registration whatever the relationship holds.
   *
   * @param base - this service's base URL
   * @param record - the relationship
   * @returns a promise of `{ ok, clientId, issuer }` or `{ ok: false,
   *   errorCode, why }`
   */
  async registerPartner(base, record): Promise<any> {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.registerPartner().");
    if (!federation.registers(record)) {
      log.debug("Leaving FederationSp.registerPartner(). Not asked for.");
      return { ok: false, errorCode: 'STS-FED-0213',
               why: 'register-partner needs an OpenID Connect relationship ' +
                    'with fedDiscovery and fedRegister on' };
    }
    const got = await this.discovered(record);
    if (!got.ok) {
      log.debug("Leaving FederationSp.registerPartner(). Not discovered.");
      return got;
    }
    const done = await this.ensureRegistered(base, record, got.endpoints,
                                             { force: true });
    log.debug("Leaving FederationSp.registerPartner().");
    return done.ok ? { ok: true, clientId: done.record.fedClientId,
                       issuer: done.record.fedRegisteredIssuer } : done;
  }

  // ---------------------------------------------------------------------------
  // GET|POST /federation/webfinger/{id} — A PERSON'S OPENID PROVIDER, FOUND
  // FROM AN IDENTIFIER THEY TYPE (#930, OpenID Connect Discovery 1.0 section
  // 2; RFC 7033), for a relationship with fedWebFinger on (rcbj's decision on
  // #930). The ONE federation request whose host a caller chooses: the
  // identifier names it. What bounds it:
  //
  //   * off by default, per relationship;
  //   * the outbound policy of fetchPublished() — https only, verified; in
  //     product a private address dialled and pinned when
  //     security.outboundAllowedHosts admits it, a literal public IP or cloud
  //     metadata address refused; no redirect; the cap and the timeout;
  //   * the issuer found must BEGIN WITH fedPeer, so it can only select
  //     within the partner an administrator configured, and its discovery
  //     document must name it exactly (Discovery 4.3);
  //   * nothing continues on its own: the person is shown the issuer and
  //     goes on only by pressing a button, which the login endpoint answers
  //     with the issuer held server-side behind a handle.
  // ---------------------------------------------------------------------------
  private webfingerEndpoint(req, res) {
    const { federation, fedHttp, errorCodes, log } = this.deps;
    log.debug("Entering the federation WebFinger endpoint. id=" +
              req.params.id);
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the WebFinger endpoint. Federation is off.");
      return undefined;
    }
    const id = String(req.params.id || '');
    const record = federation.get(id);
    if (!record || record.fedRole !== 'service-provider' ||
        record.fedProtocol !== 'oidc') {
      errorCodes.mark(res, 'STS-FED-0002');
      FederationPages.send(res, HttpStatus.NOT_FOUND,
                           FederationPages.notHereView('noRelationship', id));
      log.debug("Leaving the WebFinger endpoint. No such relationship.");
      return undefined;
    }
    if (!federation.webFingers(record) || !federation.isUsable(record)) {
      errorCodes.mark(res, 'STS-FED-0215');
      log.debug("Leaving the WebFinger endpoint. Not answered here.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.notFoundByWebFinger'),
        Sentence.say('refusals.federation.notFoundByWebFinger'));
    }
    if (this.refusedRepeat(req, res, record)) {
      log.debug("Leaving the WebFinger endpoint. A repeated parameter.");
      return undefined;
    }
    const params: any = this.paramsOf(req);
    const typed = String(params.resource || '').trim().slice(0, 512);
    if (!typed) {
      FederationPages.send(res, HttpStatus.OK, { kind: 'webfinger', step: 'ask',
        relationship: id, partner: String(record.fedName || id),
        action: federation.PATHS.webfinger + '/' + encodeURIComponent(id) });
      log.debug("Leaving the WebFinger endpoint. Asked.");
      return undefined;
    }
    const target = FederationSp.webfingerTarget(typed);
    if (!target) {
      errorCodes.mark(res, 'STS-FED-0216');
      log.debug("Leaving the WebFinger endpoint. Not an identifier.");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.notAnIdentifier'),
        Sentence.say('refusals.federation.notAnIdentifier'));
    }
    log.debug("Leaving the WebFinger endpoint. Looking it up.");
    return fedHttp.fetchPublished(target.url, {
      accept: 'application/jrd+json, application/json' }).then((answer) => {
      let doc: any = null;
      try {
        doc = answer.ok ? JSON.parse(answer.body.toString('utf8')) : null;
      } catch (e) {
        log.debug("Caught in the WebFinger endpoint: " +
                  ((e && e.message) || e));
        doc = null;
      }
      const link = ((doc && Array.isArray(doc.links)) ? doc.links : [])
        .filter(function (one) {
          return one && one.rel === FederationSp.ISSUER_REL &&
                 typeof one.href === 'string';
        })[0];
      if (!link) {
        errorCodes.mark(res, 'STS-FED-0216');
        return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
          Sentence.say('refusals.federation.what.noProviderFound'),
          answer.ok
            ? Sentence.say('refusals.federation.webFingerNoIssuer',
                           { host: String(target.host) })
            : Sentence.say('refusals.federation.webFingerNoAnswer',
                           { host: String(target.host),
                             why: String(answer.why) }));
      }
      const issuer = String(link.href);
      const peer = String(record.fedPeer || '').trim();
      if (!FederationSp.issuerWithin(issuer, peer)) {
        errorCodes.mark(res, 'STS-FED-0217');
        return this.refuse(res, record, HttpStatus.FORBIDDEN,
          Sentence.say('refusals.federation.what.providerNotThisPartner'),
          Sentence.say('refusals.federation.providerNotThisPartner',
                       { issuer: String(issuer), peer: String(peer) }));
      }
      return this.discovered(record, issuer).then((got) => {
        if (!got.ok) {
          errorCodes.mark(res, got.errorCode);
          // error-code: none — discovered()'s own code, in got.errorCode
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
            Sentence.say('refusals.federation.what.opConfigurationUnusable'),
            got.why);
        }
        const handle = this.putContext({ kind: 'webfinger', id: id,
                                         issuer: issuer });
        FederationPages.send(res, HttpStatus.OK, { kind: 'webfinger', step:
                             'found',
          relationship: id, partner: String(record.fedName || id),
          identifier: typed, issuer: issuer,
          continueHref: federation.PATHS.login + '/' +
                        encodeURIComponent(id) + '?found=' +
                        encodeURIComponent(handle) });
        return undefined;
      });
    }).catch((e) => {
      log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' + id +
                ' threw while looking up an identifier: ' +
                (e && e.stack ? e.stack : e));
      errorCodes.mark(res, 'STS-FED-0042');
      this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
        Sentence.say('refusals.federation.what.failedLookingUp'),
        String((e && e.message) || e));
    });
  }

  /**
   * Says whether an issuer lies within a configured one (#930): the bound a
   * WebFinger answer is held to. A PARSED comparison, never a string
   * prefix — `https://op.example` must not admit `https://op.example.evil
   * .com`, `https://op.example:8443` or `https://op.example@evil`. Both
   * must parse, as https (http only where the configured one is http,
   * which an administrator wrote), with no userinfo; the scheme, the host
   * (case-insensitively) and the effective port must be identical; the
   * issuer may carry no query or fragment; and its path must be the
   * configured one's or extend it at a `/` boundary, one trailing slash
   * on either side ignored — `/tenant` admits `/tenant/a` and not
   * `/tenant2`.
   *
   * @param issuer - the issuer found
   * @param peer - the issuer configured (fedPeer)
   * @returns whether the first lies within the second
   */
  static issuerWithin(issuer: string, peer: string): boolean {
    helpers.log.debug("Entering FederationSp.issuerWithin().");
    let found: URL = null;
    let bound: URL = null;
    try {
      found = new URL(String(issuer || ''));
      bound = new URL(String(peer || ''));
    } catch (e) {
      helpers.log.debug("Caught in FederationSp.issuerWithin(): " +
                        ((e && e.message) || e));
      helpers.log.debug("Leaving FederationSp.issuerWithin(). Not URLs.");
      return false;
    }
    const raw = String(issuer || '');
    const schemeOk = (bound.protocol === 'https:' ||
                      bound.protocol === 'http:') &&
                     found.protocol === bound.protocol;
    const plain = !found.username && !found.password &&
                  !bound.username && !bound.password &&
                  !found.search && !found.hash &&
                  raw.indexOf('?') < 0 && raw.indexOf('#') < 0;
    const port = function (u: URL): string {
      return u.port || (u.protocol === 'https:' ? '443' : '80');
    };
    const sameOrigin = found.hostname.toLowerCase() ===
                       bound.hostname.toLowerCase() &&
                       port(found) === port(bound);
    const trim = function (path: string): string {
      return path.slice(-1) === '/' ? path.slice(0, -1) : path;
    };
    const within = trim(found.pathname) === trim(bound.pathname) ||
                   trim(found.pathname).indexOf(trim(bound.pathname) + '/') ===
                     0;
    const answer = schemeOk && plain && sameOrigin && within;
    helpers.log.debug("Leaving FederationSp.issuerWithin(). " + answer);
    return answer;
  }

  // The link relation WebFinger names an OpenID Connect issuer with
  // (Discovery 1.0 section 2).
  static readonly ISSUER_REL = 'http://openid.net/specs/connect/1.0/issuer';

  /**
   * Where WebFinger asks about a typed identifier, normalised as OpenID
   * Connect Discovery 1.0 section 2.1 says: `acct:` for an address with an
   * `@` and no scheme, `https://` for a host with neither.
   *
   * @param typed - what the person typed
   * @returns `{ resource, host, url }`, or null when it is not one
   */
  static webfingerTarget(typed: string): any {
    helpers.log.debug("Entering FederationSp.webfingerTarget().");
    let resource = String(typed || '').trim();
    if (!/^[a-z][a-z0-9+.-]*:/i.test(resource)) {
      resource = resource.indexOf('@') > 0 ? 'acct:' + resource
                                           : 'https://' + resource;
    }
    let host = '';
    try {
      if (/^acct:/i.test(resource)) {
        host = resource.slice(resource.lastIndexOf('@') + 1);
      } else if (/^https?:\/\//i.test(resource)) {
        host = new URL(resource).host;
        resource = resource.replace(/#.*$/, '');
      }
    } catch (e) {
      helpers.log.debug("Caught in FederationSp.webfingerTarget(): " +
                        ((e && e.message) || e));
      host = '';
    }
    if (!/^[A-Za-z0-9.-]+(:\d{1,5})?$/.test(host)) {
      helpers.log.debug("Leaving FederationSp.webfingerTarget(). None.");
      return null;
    }
    helpers.log.debug("Leaving FederationSp.webfingerTarget(). " + host);
    return { resource: resource, host: host,
             url: 'https://' + host + '/.well-known/webfinger?resource=' +
                  encodeURIComponent(resource) + '&rel=' +
                  encodeURIComponent(FederationSp.ISSUER_REL) };
  }

  // The issuer a person's WebFinger found, from the handle the confirmation
  // page carried (`found`), spent; '' when the sign-in did not come that way.
  private foundIssuerOf(req, record): string {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.foundIssuerOf().");
    const handle = String((req.query && req.query.found) || '');
    if (!handle || !federation.webFingers(record)) {
      log.debug("Leaving FederationSp.foundIssuerOf(). None.");
      return '';
    }
    const held = this.takeContext(handle, 'webfinger');
    const peer = String(record.fedPeer || '').trim();
    const issuer = held && held.kind === 'webfinger' &&
      held.id === record.fedId &&
      FederationSp.issuerWithin(String(held.issuer || ''), peer)
      ? String(held.issuer) : '';
    log.debug("Leaving FederationSp.foundIssuerOf(). " + (issuer || 'None.'));
    return issuer;
  }

  // ---------------------------------------------------------------------------
  // AN ADMINISTRATOR'S CHECK OF AN OPENID CONNECT PARTNER (#930): what the
  // relationship would dial at the start of a sign-in, dialled now and
  // reported — the discovery document where fedDiscovery is on (its issuer
  // held to fedPeer, as a sign-in holds it), and the partner's key set, with
  // how many keys it holds that this service can read. Nothing is written
  // and nobody is signed in. It is the console's and /admin-api's
  // `check-partner` act, so an operator can see a misconfigured partner
  // before a person meets it; the relying-party plans' discovery modules use
  // it too, since they end the moment the document is read.
  // ---------------------------------------------------------------------------
  /**
   * Fetches an OpenID Connect partner's discovery document (where the
   * relationship reads one) and its key set, and reports them.
   *
   * @param record - the federation relationship
   * @returns a promise of `{ ok, issuer, endpoints, keys, readable, why,
   *   errorCode }`
   */
  checkPartner(record): Promise<any> {
    const { federation, stsCrypto, log } = this.deps;
    log.debug("Entering FederationSp.checkPartner(). id=" + record.fedId);
    if (!record || record.fedRole !== 'service-provider' ||
        record.fedProtocol !== 'oidc') {
      log.debug("Leaving FederationSp.checkPartner(). Not an OIDC partner.");
      return Promise.resolve({ ok: false, errorCode: 'STS-FED-0209',
        why: 'only a service-provider-side OpenID Connect relationship ' +
             'has a partner configuration to check' });
    }
    const discovered: Promise<any> = federation.discovers(record)
      ? this.discovered(record)
      : Promise.resolve({ ok: true, endpoints: null });
    log.debug("Leaving FederationSp.checkPartner().");
    return discovered.then((got) => {
      if (!got.ok) {
        return { ok: false, errorCode: got.errorCode, why: got.why };
      }
      const effective = Object.assign({}, record, got.endpoints || {});
      return this.keysFor(effective).then((keySet) => {
        let readable = 0;
        (keySet.keys || []).forEach(function (jwk) {
          try {
            stsCrypto.publicKeyFromJwk(jwk);
            readable += 1;
          } catch (e) {
            log.debug("Caught in FederationSp.checkPartner(): " +
                      ((e && e.message) || e));
            // A key this service cannot read is counted out, not fatal:
            // RFC 7517 section 5 has a reader skip what it does not know.
          }
        });
        return {
          ok: !!keySet.ok, errorCode: keySet.ok ? '' : keySet.errorCode,
          why: keySet.ok ? '' : keySet.why,
          issuer: String(record.fedPeer || ''),
          endpoints: {
            authorization_endpoint: effective.fedSsoUrl || '',
            token_endpoint: effective.fedTokenUrl || '',
            userinfo_endpoint: effective.fedUserinfoUrl || '',
            jwks_uri: effective.fedJwksUri || ''
          },
          discovered: !!got.endpoints,
          keys: (keySet.keys || []).length, readable: readable
        };
      });
    });
  }

  // THE FLOW HANDLE A SAML 1.1 RESPONSE CARRIES BACK IN TARGET (#2979).
  // The sign-in request sends TARGET as this relationship's ACS address with
  // `?fedctx=<handle>` and the shire as the plain address, and the Browser/
  // POST profile has the identity provider return TARGET unchanged beside
  // the SAMLResponse — so the handle is on the posted TARGET and no longer on
  // the query of the address the form was posted to.
  //
  // ONLY A TARGET THAT IS THIS RELATIONSHIP'S OWN ACS PATH NAMES A FLOW. An
  // identity-provider-initiated response's TARGET is whatever resource the
  // partner was asked to send the person to; it is not parsed for a handle,
  // and the response is served as the unsolicited one it is. The path, not
  // the whole URL, is compared: the host the browser used at the start is
  // the one it posts back to, and a cell relay or a proxy may present the
  // same path under another base. The handle found is still only a name —
  // takeContext() and flowIsThisBrowsers() decide whether it is a flow, and
  // this browser's.
  //
  // `fedctx` on the query is still read after this (the callers' fallback):
  // a sign-in started before #2979 sent it on the shire, and one in flight
  // across the upgrade comes back that way.
  private saml11HandleOf(base, record, params) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.saml11HandleOf().");
    if (!record || record.fedProtocol !== 'saml11' || !params ||
        typeof params.TARGET !== 'string' || !params.TARGET) {
      log.debug("Leaving FederationSp.saml11HandleOf(). No TARGET.");
      return '';
    }
    let target;
    let ours;
    try {
      target = new URL(params.TARGET);
      ours = new URL(this.acsUrl(base, record));
    } catch (e) {
      // A TARGET that is not an absolute URL is a partner's opaque value,
      // not one this service wrote; it names no flow here.
      log.debug("Caught in FederationSp.saml11HandleOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving FederationSp.saml11HandleOf(). Not a URL.");
      return '';
    }
    if (target.pathname !== ours.pathname) {
      log.debug("Leaving FederationSp.saml11HandleOf(). Another resource.");
      return '';
    }
    const handle = target.searchParams.get('fedctx') || '';
    log.debug("Leaving FederationSp.saml11HandleOf(). " +
              (handle ? 'A handle.' : 'No handle.'));
    return handle;
  }

  // The query and the body, the body winning on a collision
  // (`common/protocol_repeats.ts`'s merge). In product a parameter given twice
  // never gets this far: `refusedRepeat()` answers it first (#3041).
  private paramsOf(req) {
    const { log, parseBody } = this.deps;
    log.debug("Entering FederationSp.paramsOf(). method=" + req.method);
    const out = ProtocolRepeats.merged(req.query,
      req.method === 'POST' ? parseBody(req) : null);
    log.debug("Leaving FederationSp.paramsOf(). " + Object.keys(out).length +
              ' parameter(s).');
    return out;
  }

  // A PARAMETER GIVEN MORE THAN ONCE (ASVS 5.0.0 15.3.7, #3041). A partner's
  // answer — a SAMLResponse, a wresult, an authorization response (RFC 6749
  // section 3.1: "MUST NOT be included more than once") — and a sign-in the
  // partner starts carry one value of each parameter, so product refuses a
  // repeat as every other malformed answer here is refused: on the
  // relationship, on the error page. Development keeps the merge. True when it
  // answered.
  private refusedRepeat(req, res, record): boolean {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.refusedRepeat().");
    const name = ProtocolRepeats.refusedOf(req);
    if (!name) {
      log.debug("Leaving FederationSp.refusedRepeat(). No repeat to refuse.");
      return false;
    }
    errorCodes.mark(res, 'STS-CORE-0173');
    this.refuse(res, record, HttpStatus.BAD_REQUEST,
                'A parameter was given more than once',
                'The request gives "' + name + '" more than once, in the ' +
                'query string, in the body, or in both. The protocol defines ' +
                'one value of each parameter.');
    log.debug("Leaving FederationSp.refusedRepeat(). Refused.");
    return true;
  }

  // Whether this bare GET is a fragment-encoded response arriving (#930): an
  // OpenID Connect relationship that chose `fragment` for a response type
  // carrying an ID Token or an access token, and a request with nothing on
  // it — a response always carries `state`, so anything on the query string
  // is consumed as before.
  private awaitsFragment(req, record) {
    const { federation, log } = this.deps;
    log.debug("Entering FederationSp.awaitsFragment().");
    // JARM arrives as a query or a body parameter named `response`, never
    // as a fragment this page has to read (#931). The profile wins over a
    // stored fedResponseMode of `fragment`.
    if (FapiClient.usesJarm(FapiClient.profileOf(record))) {
      log.debug("Leaving FederationSp.awaitsFragment(). JARM.");
      return false;
    }
    // THE RESPONSE TYPE IS THE SHAPED RECORD'S (#931's FAPI 1.0 Advanced
    // run, 2026-11-14): a 1-advanced relationship ASKS for `code id_token`
    // whatever fedResponseType stores, so a stored `code` (the default)
    // must not make its fragment-encoded answer look like an empty GET.
    // Read from the stored record, the suite's every FAPI 1.0 Advanced
    // module redirected back to a bare GET that was refused 401
    // (STS-FED-0021) and the browser never posted the fragment, so the
    // client never reached the token endpoint.
    const shaped = FapiClient.shapedRecord(record);
    const parts = federation.responseTypeParts(shaped);
    const answer = req.method === 'GET' &&
      Object.keys(req.query || {}).length === 0 &&
      shaped.fedProtocol === 'oidc' &&
      String(shaped.fedResponseMode || '') === 'fragment' &&
      (parts.idToken || parts.token);
    log.debug("Leaving FederationSp.awaitsFragment(). " + !!answer);
    return !!answer;
  }

  // The page the fragment arrives on (#930): a form posting to this same
  // address — no `action`, so the realm's path and the relationship are
  // the page's own — filled and sent by /federation/fragment.js. Nothing
  // of the response is in the markup; without the script the page says
  // why it cannot go on.
  private fragmentPage(req, res, record) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering FederationSp.fragmentPage(). id=" + record.fedId);
    // ITS ONE SCRIPT BY ITS HASH AND THIS RESPONSE'S NONCE, never 'self'
    // (ASVS 5.0.0 3.4.3, #2402); the policy is the set's, as drawn.
    const scripts = ScriptIntegrity.scripts();
    const tag = scripts.tag(federation.PATHS.fragmentScript,
                            ScriptIntegrity.of(FRAGMENT_SCRIPT));
    res.status(HttpStatus.OK).type('html').set('Cache-Control', 'no-store')
       .set('Content-Security-Policy',
            app.contentSecurityPolicy({ 'script-src': scripts.sources() }))
       .send(this.page('Signing in',
         '<h1>Signing in</h1><p class="note">The answer from ' +
         xmlEscape(String(record.fedName || record.fedId)) + ' is in this ' +
         'page\'s address, where only this page\'s script can read it.</p>' +
         '<form id="fed-fragment" method="post"></form><noscript><p ' +
         'class="bad">This step needs its script: the partner sent its ' +
         'answer in the URL fragment, which a browser never sends to a ' +
         'server, and no form can carry it without one.</p></noscript>' +
         tag));
    log.debug("Leaving FederationSp.fragmentPage().");
  }

  // GET /federation/fragment.js — the script above, the one static
  // resource of the assertion consumer service.
  private fragmentScript(req, res) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.fragmentScript().");
    res.set('Content-Security-Policy',
            app.contentSecurityPolicy({ 'style-src': null, 'img-src': null }));
    res.status(HttpStatus.OK).type('application/javascript')
       .set('Cache-Control', 'no-store').send(FRAGMENT_SCRIPT);
    log.debug("Leaving FederationSp.fragmentScript().");
  }

  // ---------------------------------------------------------------------------
  // GET|POST /federation/initiate-login/{id} — A SIGN-IN THE PARTNER STARTS
  // (#930, OpenID Connect Core 1.0 section 4). The OP, or a page it sent the
  // person to, sends the browser here with `iss` (REQUIRED, the OP's
  // issuer), an optional `login_hint` and an optional `target_link_uri`;
  // this service then makes an ordinary authorization request, through
  // loginEndpoint(), so every check a sign-in starting here meets is met.
  //
  // OFF unless the relationship says so (fedInitiateLogin), because the
  // endpoint is a door any page can send a browser through: section 4 asks a
  // relying party to guard it against a third party signing somebody in
  // without their knowledge, and the strongest guard is not to answer for a
  // partner that never asked to start sign-ins. `iss` must be fedPeer — a
  // request naming another issuer is not this partner's — and
  // `target_link_uri` is followed only to a path on this service, which
  // section 4 requires of it ("MUST verify ... to prevent being used as an
  // open redirector"); anything else is dropped and the person lands where a
  // sign-in with no return address lands.
  // ---------------------------------------------------------------------------
  private initiateLoginEndpoint(req, res) {
    const { federation, errorCodes, log, baseUrlOf } = this.deps;
    log.debug("Entering the federation login initiation endpoint. id=" +
              req.params.id);
    FederationPages.mark(res);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      FederationPages.send(res, HttpStatus.NOT_FOUND, FederationPages
        .notHereView('off'));
      log.debug("Leaving the login initiation endpoint. Federation is off.");
      return undefined;
    }
    const id = String(req.params.id || '');
    const record = federation.get(id);
    if (!record || record.fedRole !== 'service-provider' ||
        record.fedProtocol !== 'oidc') {
      errorCodes.mark(res, 'STS-FED-0002');
      FederationPages.send(res, HttpStatus.NOT_FOUND,
                           FederationPages.notHereView('noRelationship', id));
      log.debug("Leaving the login initiation endpoint. No such " +
                "relationship.");
      return undefined;
    }
    if (!federation.boolOf(record.fedInitiateLogin, false)) {
      errorCodes.mark(res, 'STS-FED-0205');
      log.debug("Leaving the login initiation endpoint. Not accepted.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
        Sentence.say('refusals.federation.what.mayNotStart'),
        Sentence.say('refusals.federation.initiateLoginOff',
                     { id: String(id) }));
    }
    if (this.refusedRepeat(req, res, record)) {
      log.debug("Leaving the login initiation endpoint. A repeated " +
                "parameter.");
      return undefined;
    }
    const params: any = this.paramsOf(req);
    const iss = String(params.iss || '');
    const peer = String(record.fedPeer || '').trim();
    if (!iss || iss !== peer) {
      errorCodes.mark(res, 'STS-FED-0206');
      log.debug("Leaving the login initiation endpoint. Another issuer.");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.federation.what.notThisPartner'),
        iss
          ? Sentence.say('refusals.federation.issuerNotPeer',
                         { iss: String(iss), peer: String(peer) })
          : Sentence.say('refusals.federation.noIssuer',
                         { peer: String(peer) }));
    }
    // `target_link_uri` on THIS service only, as a path; returnToOf() then
    // narrows it the way every return address here is narrowed.
    let target = String(params.target_link_uri || '');
    if (/^[a-z][a-z0-9+.-]*:/i.test(target)) {
      try {
        const asked = new URL(target);
        const here = new URL(baseUrlOf(req));
        target = asked.origin === here.origin
          ? asked.pathname + asked.search : '';
      } catch (e) {
        log.debug("Caught in the login initiation endpoint: " +
                  ((e && e.message) || e));
        // Not a URL this service can read: nowhere to send anybody.
        target = '';
      }
      if (!target) {
        log.warn('federation: ' + id + ': a target_link_uri off this ' +
                 'service was dropped from a sign-in its partner started.');
      }
    }
    log.debug("Leaving the login initiation endpoint. Starting the sign-in.");
    return this.loginEndpoint(req, res, {
      returnTo: target, loginHint: String(params.login_hint || '') });
  }

  // ---------------------------------------------------------------------------
  // A PARTNER'S ENCRYPTED ASSERTION (#168): the token a SAML Response or a
  // WS-Federation RequestedSecurityToken carries, opened.
  //
  // `container` is the element whose CHILDREN are the token — the Response,
  // or the RequestedSecurityToken — and what may be there is ONE of a plain
  // `<Assertion>`, a `<saml:EncryptedAssertion>` (SAML 2.0 core section
  // 2.3.4) or, inside an RSTR, a bare `<xenc:EncryptedData>`. Two of them is
  // refused (STS-FED-0147): which one the signature was over and which one
  // was read would otherwise be a choice, and that choice is how a wrapping
  // attack begins.
  //
  // Answers `{ assertion, assertionXml, encrypted }` — `assertionXml` is the
  // document the ASSERTION's signature is verified in, which for an encrypted
  // one is its own plaintext: signed first, then encrypted, so the signature
  // is inside the ciphertext and is checked on what was decrypted. A
  // Response's own signature is checked on the document as it arrived, and
  // covers the ciphertext. Or `{ refused: true }` once a page is drawn.
  // ---------------------------------------------------------------------------
  private openToken(res, record, container, whole, what) {
    const { federation, errorCodes, fedEncryption, log } = this.deps;
    log.debug("Entering FederationSp.openToken(). " + what);
    const children = [];
    const kids = container ? container.childNodes : [];
    for (let i = 0; kids && i < kids.length; i++) {
      const name = kids[i].nodeType === 1 ? kids[i].localName : '';
      if (name === 'Assertion' || name === 'EncryptedAssertion' ||
          name === 'EncryptedData') {
        children.push(kids[i]);
      }
    }
    const plain = children.filter(function (el) {
      return el.localName === 'Assertion';
    });
    const sealed = children.filter(function (el) {
      return el.localName !== 'Assertion';
    });
    if (!children.length) {
      errorCodes.mark(res, 'STS-FED-0011');
      log.debug("Leaving FederationSp.openToken(). No assertion.");
      this.refuse(res, record, HttpStatus.BAD_REQUEST,
                  'There is no assertion in it',
        'The ' + what + ' carried no <Assertion> and no ' +
        '<EncryptedAssertion>. That is a partner answering success with ' +
        'nothing in it.');
      return { refused: true };
    }
    if (sealed.length && (children.length > 1)) {
      errorCodes.mark(res, 'STS-FED-0147');
      log.debug("Leaving FederationSp.openToken(). More than one token.");
      this.refuse(res, record, HttpStatus.BAD_REQUEST,
                  'It carries more than one assertion',
        'The ' + what + ' carries ' + children.length + ' assertions, at ' +
        'least one of them encrypted. Which one a signature covered and ' +
        'which one was read must not be a choice, so a response carrying ' +
        'an encrypted assertion must carry exactly one.');
      return { refused: true };
    }
    if (!sealed.length) {
      // PLAINTEXT, which product refuses unless the relationship says
      // otherwise (`mode.acceptsUnencryptedFederatedAssertions()`).
      if (federation.encryptionRequired(record)) {
        errorCodes.mark(res, 'STS-FED-0140');
        log.debug("Leaving FederationSp.openToken(). Plaintext, refused.");
        this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                    'The assertion is not encrypted',
          'This relationship requires the partner to ENCRYPT the assertion ' +
          'to its key, and this one arrived in clear — so the person\'s ' +
          'identifier and attributes crossed their browser readable. ' +
          'Configure the partner with the encryption certificate in this ' +
          'relationship\'s metadata. (Product mode requires encryption; ' +
          'fedAllowUnencrypted on the relationship accepts plaintext, and ' +
          'its warning says what that costs.)');
        return { refused: true };
      }
      log.debug("Leaving FederationSp.openToken(). A plaintext assertion.");
      return { assertion: plain[0], assertionXml: whole, encrypted: false };
    }
    if (!federation.encrypts(record)) {
      errorCodes.mark(res, 'STS-FED-0011');
      log.debug("Leaving FederationSp.openToken(). Encrypted, SAML 1.1.");
      this.refuse(res, record, HttpStatus.BAD_REQUEST,
                  'There is no assertion in it',
        'The ' + what + ' carries an encrypted assertion, and a SAML 1.1 ' +
        'relationship has no encryption construct to decrypt one with — ' +
        'SAML 1.1 defines none.');
      return { refused: true };
    }
    const opened = fedEncryption.decryptXml(record,
      new XMLSerializer().serializeToString(sealed[0]));
    if (!opened.ok) {
      errorCodes.mark(res, opened.code);
      log.debug("Leaving FederationSp.openToken(). " + opened.code);
      this.refuse(res, record, opened.code === 'STS-FED-0137' ?
                  HttpStatus.INTERNAL_SERVER_ERROR : HttpStatus.UNAUTHORIZED,
        opened.code === 'STS-FED-0139'
          ? 'It is encrypted with an algorithm this relationship refuses'
          : (opened.code === 'STS-FED-0137'
              ? 'There is no key to decrypt it with'
              : 'The assertion could not be decrypted'),
        opened.why);
      return { refused: true };
    }
    let doc = null;
    try {
      doc = new DOMParser().parseFromString(opened.xml, 'text/xml');
    } catch (e) {
      log.debug("Caught in FederationSp.openToken(): " +
                ((e && e.message) || e));
      doc = null;
    }
    const assertion = doc && doc.documentElement;
    if (!assertion || assertion.localName !== 'Assertion') {
      errorCodes.mark(res, 'STS-FED-0011');
      log.debug("Leaving FederationSp.openToken(). No assertion inside.");
      this.refuse(res, record, HttpStatus.BAD_REQUEST,
                  'There is no assertion in it',
        'The encrypted element decrypted, and what was inside it is not a ' +
        'self-contained <Assertion>.');
      return { refused: true };
    }
    log.info('federation: ' + record.fedId + ': the ' + what + '\'s ' +
             'assertion was decrypted (' + opened.algorithm + ', key ' +
             opened.kid + ').');
    log.debug("Leaving FederationSp.openToken(). Decrypted.");
    return { assertion: assertion, assertionXml: opened.xml, encrypted: true };
  }

  // ---------------------------------------------------------------------------
  // THE ENCRYPTED PARTS OF AN ASSERTION (#168): an `<EncryptedID>` where the
  // NameID would be (SAML 2.0 core section 2.2.4) and an
  // `<EncryptedAttribute>` beside the attributes (section 2.7.3.2), each
  // decrypted and put in the place of the element that carried it — ONLY
  // AFTER the signature has verified, because the signature is over the
  // ciphertext and replacing it first would verify nothing. Answers true, or
  // false once a page is drawn.
  // ---------------------------------------------------------------------------
  private openEncryptedParts(res, record, assertion) {
    const { errorCodes, fedEncryption, log } = this.deps;
    log.debug("Entering FederationSp.openEncryptedParts().");
    const found = [];
    const all = assertion.getElementsByTagName('*');
    for (let i = 0; i < all.length; i++) {
      if (all[i].localName === 'EncryptedID' ||
          all[i].localName === 'EncryptedAttribute') {
        found.push(all[i]);
      }
    }
    for (let i = 0; i < found.length; i++) {
      const el = found[i];
      const wanted = el.localName === 'EncryptedID' ? ['NameID', 'BaseID']
                                                    : ['Attribute'];
      const opened = fedEncryption.decryptXml(record,
        new XMLSerializer().serializeToString(el));
      let inner = null;
      if (opened.ok) {
        inner = this.fragmentOf(opened.xml);
      }
      if (!opened.ok || !inner || wanted.indexOf(inner.localName) < 0) {
        const code = opened.ok ? 'STS-FED-0138' : opened.code;
        errorCodes.mark(res, code);
        log.debug("Leaving FederationSp.openEncryptedParts(). " + code);
        this.refuse(res, record, code === 'STS-FED-0137' ?
                    HttpStatus.INTERNAL_SERVER_ERROR : HttpStatus.UNAUTHORIZED,
          'An encrypted ' + (el.localName === 'EncryptedID'
            ? 'identifier' : 'attribute') + ' could not be read',
          opened.ok ? 'It decrypted to something that is not a ' +
                      wanted.join(' or ') + '.'
                    : opened.why);
        return false;
      }
      const imported = assertion.ownerDocument.importNode(inner, true);
      el.parentNode.replaceChild(imported, el);
    }
    log.debug("Leaving FederationSp.openEncryptedParts(). " + found.length +
              " opened.");
    return true;
  }

  // A decrypted fragment as an element: parsed as it stands, and otherwise
  // inside a container declaring the prefixes a SAML fragment may inherit —
  // `common/crypto.js`'s parsesAsFragment() makes the same allowance, for the
  // same NamespaceError.
  private fragmentOf(xml) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.fragmentOf().");
    const attempts = [xml, '<x xmlns:saml="' + NS_SAML + '" xmlns:samlp="' +
                            NS_SAMLP + '">' + xml + '</x>'];
    for (let i = 0; i < attempts.length; i++) {
      try {
        const doc = new DOMParser().parseFromString(attempts[i], 'text/xml');
        const root = doc && doc.documentElement;
        if (root && i === 0) {
          log.debug("Leaving FederationSp.fragmentOf(). As it stands.");
          return root;
        }
        const kids = root ? root.childNodes : [];
        for (let k = 0; kids && k < kids.length; k++) {
          if (kids[k].nodeType === 1) {
            log.debug("Leaving FederationSp.fragmentOf(). Wrapped.");
            return kids[k];
          }
        }
      } catch (e) {
        log.debug("Caught in FederationSp.fragmentOf(): " +
                  ((e && e.message) || e));
      }
    }
    log.debug("Leaving FederationSp.fragmentOf(). Not XML.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // A SAML RESPONSE, 2.0 or 1.1, verified check by check.
  //
  // Every check is made and the FIRST failure refuses. That is deliberately not
  // the shape the mock relying parties used (deleted, #592) — their whole job
  // was to report every check to a person reading the page, so they collected
  // verdicts and showed them all. THIS endpoint issues a session, so
  // it stops at the first thing that is wrong: continuing past a failed
  // signature in order to report the audience as well would mean parsing an
  // unverified document to build a nicer error page.
  // ---------------------------------------------------------------------------
  private consumeSamlResponse(req, res, record, params, version) {
    const {
      config, federation, errorCodes, log, logArtifact,
      firstByLocal, textByLocal, baseUrlOf
    } = this.deps;
    log.debug("Entering FederationSp.consumeSamlResponse(). version=" +
              version);
    const encoded = String(params.SAMLResponse || '');
    // A <LogoutRequest> SENT TO THE ASSERTION CONSUMER SERVICE (#167): a
    // partner whose single logout service was configured as the ACS. Refused
    // here, as a wsignout1.0 is, and pointed at the path that consumes it.
    if (!encoded && params.SAMLRequest) {
      errorCodes.mark(res, 'STS-FED-0024');
      log.debug("Leaving FederationSp.consumeSamlResponse(). A SAMLRequest " +
                "at the ACS.");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'That is a sign-out, and this is ' +
                                           'the sign-in endpoint',
        'A SAMLRequest arrived at the assertion consumer service for "' +
        record.fedId + '". A partner\'s <LogoutRequest> is consumed at ' +
        this.sloUrl(baseUrlOf(req), record) + ' — this relationship\'s ' +
        'SingleLogoutService, published in its metadata. Configure that ' +
        'address at the partner.');
    }
    if (!encoded) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). No SAMLResponse.");
      errorCodes.mark(res, 'STS-FED-0007');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST, 'Nothing arrived',
        'This is the assertion consumer service for "' + record.fedId + '" ' +
        'and the request carried no SAMLResponse. A browser that reached it ' +
        'by hand will see this; so will a partner configured to send its ' +
        'answer somewhere else.');
    }
    let xml = '';
    try {
      xml = Buffer.from(encoded, 'base64').toString('utf8');
    } catch (e) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Not base64.");
      errorCodes.mark(res, 'STS-FED-0008');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The SAMLResponse is not base64',
                    'It could not be decoded: ' + e.message);
    }
    logArtifact('federated SAML ' + version + ' Response', 'as received', xml);

    let doc = null;
    try {
      doc = new DOMParser().parseFromString(xml, 'text/xml');
    } catch (e) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Not XML.");
      errorCodes.mark(res, 'STS-FED-0009');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The SAMLResponse is not XML',
                         e.message);
    }
    const root = doc && doc.documentElement;
    if (!root) {
      errorCodes.mark(res, 'STS-FED-0009');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The SAMLResponse is empty',
                    'It decoded to something with no document element.');
    }

    // The status FIRST, because a partner that refused to authenticate somebody
    // sends a perfectly well-formed Response with no assertion in it, and
    // reporting that as "no assertion" would send somebody looking for a bug in
    // this service.
    const statusEl = firstByLocal(root, 'StatusCode');
    const status = statusEl ? (statusEl.getAttribute('Value') || '') : '';
    const statusMessage = textByLocal(root, 'StatusMessage') || '';
    const succeeded = version === '2.0'
      ? status === STATUS_SUCCESS
      : /Success$/.test(status);
    if (!succeeded) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). The partner " +
                'refused.');
      errorCodes.mark(res, 'STS-FED-0010');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The partner refused to ' +
                                           'authenticate them',
        'It answered ' + (status || '(no StatusCode)') +
        (statusMessage ? ' — "' + statusMessage + '"' : '') +
        '. That is the partner\'s answer, not this service\'s: nothing here ' +
        'was asked to accept or refuse anything.',
        // The partner's StatusCode, shown in the box as the value it sent
        // (#1327).
        { error: status,
          rows: [{ key: 'federationErrors.diag.statusMessage',
                   value: statusMessage }] });
    }

    // THE ASSERTION, decrypted where the partner encrypted it (#168) — and
    // refused in clear where this relationship requires encryption.
    const token: any = this.openToken(res, record, root, xml, 'Response');
    if (token.refused) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). The token.");
      return undefined;
    }
    const assertion = token.assertion;

    // THE SIGNATURE. Either the Response or the Assertion may carry it and
    // either is enough — which is what every real service provider accepts,
    // because AD FS signs the assertion, Keycloak signs both and Shibboleth
    // signs the response. What is NOT enough is neither. An ENCRYPTED
    // assertion's own signature is inside the ciphertext and is verified on
    // the plaintext; the Response's covers the ciphertext as it arrived.
    // The ASSERTION NODE that is read below, not the first signed <Assertion>
    // in the document: an unsigned one ahead of (or wrapping) a genuinely
    // signed one must not be read on the strength of the other's signature.
    const assertionSig = this.verifyXmlSignature(token.assertion, record,
                                                 'Assertion');
    const responseSig = this.verifyXmlSignature(xml, record, 'Response');
    if (!assertionSig.ok && !responseSig.ok) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). The signature " +
                'did not verify.');
      const floorCode = [assertionSig, responseSig].some(function (one) {
        return one.code === 'STS-KEYS-0255';
      }) ? 'STS-KEYS-0255' : '';
      errorCodes.mark(res, !this.certPemOf(record) ? 'STS-FED-0014'
        : ((!assertionSig.present && !responseSig.present) ? 'STS-FED-0012' :
            (floorCode || 'STS-FED-0013')));
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The signature did not verify',
        (!assertionSig.present && !responseSig.present)
          ? 'Neither the <Response> nor the <Assertion> carries a ' +
            'ds:Signature at all. An unsigned assertion is an ' +
            'unauthenticated HTTP request with XML in it, and this is the ' +
            'one endpoint in this service where that cannot be accepted.'
          : 'The Assertion: ' +
            (assertionSig.present ? assertionSig.why : 'unsigned') +
            '. The Response: ' + (responseSig.present ? responseSig.why :
                                  'unsigned') +
            '. Both are checked against fedSigningCertificate on this ' +
            'relationship, and against nothing else — a certificate carried ' +
            'inside the document\'s own ds:KeyInfo is deliberately ignored.',
        // The certificate configured, as data for the diagnostics (#1327):
        // its first characters and its length, or nothing where it is empty.
        { rows: [
          { key: 'federationErrors.diag.signingCertificate',
            value: record.fedSigningCertificate
              ? String(record.fedSigningCertificate).slice(0, 60) + '…'
              : '' },
          { key: 'federationErrors.diag.certificateLength',
            value: record.fedSigningCertificate
              ? String(record.fedSigningCertificate).length : '' }
        ] });
    }

    // THE ISSUER. It has to be the partner this relationship names — otherwise
    // any partner whose certificate is configured anywhere could assert for any
    // other, which is the flaw that has broken more than one real federation.
    //
    // **AN EMPTY `fedPeer` NO LONGER SKIPS THIS (2026-09-12).** It was logged
    // and skipped, so a relationship with no peer accepted any issuer the
    // configured key signed for. `fedPeer` is now a field every protocol NEEDS
    // (federation.js's PROTOCOLS table), so a relationship without one is not
    // usable and never reaches here — and this refuses anyway rather than
    // relying on that, because the two checks are in two files.
    //
    // **THE ASSERTION'S OWN, AND THE RESPONSE'S WHERE IT NAMES ONE.** The
    // Response's was read first and alone, and a partner that signs only the
    // assertion leaves the Response for anybody to write.
    const asserted = textByLocal(assertion, 'Issuer') ||
                     (assertion.getAttribute('Issuer') || '');
    const expectedIssuer = String(record.fedPeer || '').trim();
    const wrapped = textByLocal(root, 'Issuer') || asserted;
    const issuer = asserted === expectedIssuer ? wrapped : asserted;
    if (!expectedIssuer || issuer !== expectedIssuer) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Wrong or " +
                'unchecked issuer.');
      errorCodes.mark(res, expectedIssuer ? 'STS-FED-0015' : 'STS-FED-0016');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was issued by somebody else',
        expectedIssuer
          ? 'The assertion names ' + (issuer || '(no issuer)') + ' as its ' +
            'issuer and this relationship ' +
            'expects ' + expectedIssuer + '. The signature ' +
            'verified, which means the key configured here signed an ' +
            'assertion claiming to be from a different party.'
          : 'This relationship has no fedPeer, so there is no issuer to ' +
            'check ' +
            'the assertion\'s (' +
            (issuer || 'none') + ') against, and nothing is accepted until ' +
            'there is. Set fedPeer to the partner\'s own identifier.');
    }

    const validity = this.conditionsCheck(assertion);
    if (!validity.ok) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Outside its " +
                'validity window.');
      errorCodes.mark(res, validity.errorCode || 'STS-FED-0018');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The assertion is not valid now',
                    validity.why);
    }

    // THE AUDIENCE — a refusal since 2026-09-12, where it was a warning. See
    // audienceCheck(), which argues why and what `fedLocalEntityId` is for.
    const inbound = this.inboundBase(req, record);
    if (!inbound.ok) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Not reached " +
                "under an own name.");
      errorCodes.mark(res, 'STS-FED-0276');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was issued for somebody else', inbound.why);
    }
    const audience = this.audienceCheck(assertion, inbound.base, record,
                                   version === '2.0');
    if (!audience.ok) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). The audience is " +
                'somebody else.');
      errorCodes.mark(res, audience.errorCode || 'STS-FED-0020');
      log.debug("Leaving FederationSp.consumeSamlResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was issued for somebody else',
                    audience.why);
    }

    // WHERE IT WAS SENT (SAML 2.0 only, whose messages say): the Response's
    // Destination where it has one (saml-core-2.0-os section 3.2.2), and the
    // assertion's own bearer confirmation. InResponseTo is asked further
    // down, once the flow is known.
    const acs = this.acsUrl(inbound.base, record);
    const destination = root.getAttribute('Destination') || '';
    const placed = version !== '2.0' ? { ok: true, why: '', errorCode: '' }
      : (destination && !this.sameAddress(destination, acs)
        ? { ok: false, errorCode: 'STS-FED-0020',
            why: 'the Response is addressed to ' + destination + ' and this ' +
                 'is ' + acs }
        : this.confirmationCheck(assertion, acs, null));
    if (!placed.ok) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Not for here.");
      errorCodes.mark(res, placed.errorCode || 'STS-FED-0020');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was not issued for this address, or has expired',
                         placed.why);
    }

    // THE ENCRYPTED IDENTIFIER AND ATTRIBUTES (#168), now that the signature
    // over their ciphertext has verified.
    if (!this.openEncryptedParts(res, record, assertion)) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). An encrypted " +
                "part.");
      return undefined;
    }
    const contents = this.assertionContents(assertion);

    // InResponseTo. SAML 2.0 only — 1.1 has no request for anything to be in
    // response to — and only where the relationship has not opted out.
    let context = null;
    const handle = String(params.RelayState ||
      this.saml11HandleOf(inbound.base, record, params) ||
      params.fedctx || '');
    if (handle) context = this.takeContext(handle, '');
    if (this.refusedFlow(req, res, record, context)) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). Not its flow.");
      return undefined;
    }
    if (version === '2.0' &&
        !federation.boolOf(record.fedAllowUnsolicited, false)) {
      if (!context) {
        log.debug("Leaving FederationSp.consumeSamlResponse(). Unsolicited.");
        errorCodes.mark(res, handle ? 'STS-FED-0022' : 'STS-FED-0021');
        log.debug("Leaving FederationSp.consumeSamlResponse().");
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'This service did not ask for ' +
                                        'that assertion',
          handle
            ? 'The RelayState "' + handle + '" is not one this service ' +
                                            'minted, ' +
              'or the sign-in it belonged to expired ' +
              '(federation.requestTtlMin ' +
              'is ' +
              config.value('federation.requestTtlMin') + ' minutes).'
            : 'No RelayState came back at all, so there is nothing to match ' +
              'the assertion against. Set fedAllowUnsolicited on the ' +
              'relationship to accept a response this service did not start ' +
              '— which is what identity-provider-initiated sign-on is, and ' +
              'it removes this check.');
      }
    }
    const answers = version === '2.0' && context &&
      !federation.boolOf(record.fedAllowUnsolicited, false)
      ? this.confirmationCheck(assertion, acs, String(context.requestId || ''))
      : { ok: true, why: '', errorCode: '' };
    if (!answers.ok) {
      log.debug("Leaving FederationSp.consumeSamlResponse(). InResponseTo " +
                'does not match.');
      errorCodes.mark(res, answers.errorCode || 'STS-FED-0023');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It answers a different request', answers.why);
    }

    // A SAML partner states its authentication context as a class or a method
    // URI, not as RFC 8176 values, so nothing joins `federated` in the amr —
    // the statement travels on `acr`, where saml/authn_context.ts reads it. The
    // old code pushed the context onto an amr and then discarded the list.
    log.debug("Leaving FederationSp.consumeSamlResponse(). Verified; " +
              'completing the sign-in once the signing certificate is known ' +
              'not to be revoked.');
    // THE PARTNER'S SESSION BOUND (#167), refused here when it has already
    // passed rather than started and ended in one breath.
    const bound = this.sessionBoundOf(contents);
    if (bound.refused) {
      errorCodes.mark(res, 'STS-FED-0131');
      log.debug("Leaving FederationSp.consumeSamlResponse(). The partner's " +
                "session has already ended.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The partner\'s session has ' +
                                           'already ended', bound.why);
    }
    if (this.partnerAuthStale(Date.parse(String(contents.authnInstant)) / 1000)) {
      errorCodes.mark(res, 'STS-FED-0240');
      log.debug("Leaving FederationSp.consumeSamlResponse(). Too old.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
                         'The partner authenticated this person too long ago.');
    }
    // AN UNSOLICITED ASSERTION HAS NO CONTEXT TO SPEND (#1499, ASVS 5.0.0 6.8.3),
    // so its own ID is claimed once, for as long as it is valid.
    const signIn = () => this.signerStillAccepted(req, res, record, () => {
      return this.completeSignIn(req, res, record, {
        subject: contents.subject,
        // THE PARTNER'S STABLE SUBJECT (#109) is the NameID qualified by the
        // issuer this branch has just verified, and a transient NameID is
        // none — see federation_links.ts's stableSubjectOf().
        issuer: issuer,
        nameFormat: contents.nameFormat,
        nameQualifier: contents.nameQualifier,
        spNameQualifier: contents.spNameQualifier,
        sessionIndex: contents.sessionIndex,
        sessionNotOnOrAfter: bound.at,
        bag: contents.bag,
        amr: this.federatedAmr([]),
        acr: contents.context || '',
        signer: FederationSp.signerOf('certificate'),
        returnTo: this.fromContext(context).returnTo,
        connect: this.fromContext(context).connect,
        application: this.fromContext(context).application,
        authnPending: this.fromContext(context).authnPending
      });
    });
    res.locals.fedReauthAskedAt = (context && context.reauthAskedAt) || 0;
    res.locals.fedPartnerAuthAt =
      Date.parse(String(contents.authnInstant || '')) / 1000 || 0;
    return this.claimAssertionOnce(req, res, record, assertion, version,
                                   issuer, contents, signIn);
  }

  // AN ASSERTION IS GOOD ONCE (#1541, ASVS 5.0.0 6.8.3). A request context stops
  // a response being replayed only where the response names it, which SAML 1.1
  // and WS-Federation may not, so the assertion's own ID is claimed every time.
  //
  // REMEMBERED FOR AS LONG AS IT WOULD BE ACCEPTED, the clock skew included,
  // and SPENT BY A REDIRECT TOO (`keepBelow`): a sign-in that resumes what the
  // person was doing ends in a 303, and below 300 only, which is what a claim
  // keeps by itself, the assertion was released by its own success.
  private claimAssertionOnce(req, res, record, assertion, version, issuer,
                             contents, signIn) {
    const { config, log, errorCodes } = this.deps;
    log.debug("Entering FederationSp.claimAssertionOnce().");
    // A partner that says it never verified this person signed nobody in: a
    // realm of this service says so of a token its /sts issued.
    if (AssertionSubject.unverified(assertion)) {
      log.debug("Leaving FederationSp.claimAssertionOnce(). Its subject was " +
                "not verified.");
      errorCodes.mark(res, 'STS-FED-0301');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
                         'The partner says that it did not verify who this ' +
                         'assertion is about.');
    }
    log.debug("Leaving FederationSp.claimAssertionOnce().");
    return usedAssertions.claim({
      format: version === '1.1' ? 'saml11' : 'saml', use: 'federated-sign-in',
      issuer: String(issuer),
      identifier: String(assertion.getAttribute('ID') ||
                         assertion.getAttribute('AssertionID') || ''),
      subject: String(contents.subject || ''),
      expiresAt: this.assertionEndsAt(assertion) +
                 config.value('oauth2.clockSkewS') * 1000,
      request: req, keepBelow: HttpStatus.BAD_REQUEST
    }).then((spent) => {
      if (!spent.ok) {
        log.debug("Leaving FederationSp.claimAssertionOnce(). Replayed.");
        errorCodes.mark(res, 'STS-FED-0239');
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The sign-in was refused',
                           'This assertion has already been used.');
      }
      return signIn();
    });
  }

  // ---------------------------------------------------------------------------
  // THE PARTNER'S SessionNotOnOrAfter, AS A BOUND ON THE SESSION HERE (#167).
  //
  // `{ at, refused, why }`: `at` is the epoch ms the session here must end by
  // (0 for none), which `authn.startSession()` makes the session's absolute
  // expiry where it is the earlier. The same clock-skew allowance an
  // assertion's own NotOnOrAfter gets (conditionsCheck()), because the two
  // are instants the same partner wrote with the same clock. An instant that
  // has passed even with the allowance is refused: a session that is over
  // before it starts is not one to start. A value that does not parse is
  // refused too — a bound nobody can read is not a bound to ignore.
  // ---------------------------------------------------------------------------
  /**
   * Turns a SAML assertion's `SessionNotOnOrAfter` into the instant the session
   * here must end by, with the clock-skew allowance.
   *
   * An instant already passed, or one that does not parse, is refused.
   *
   * @param contents - the assertion's contents
   * @returns `{ at, refused, why }`, `at` in epoch milliseconds or 0 for none
   */
  sessionBoundOf(contents) {
    const { config, log } = this.deps;
    log.debug("Entering FederationSp.sessionBoundOf().");
    const text = String((contents && contents.sessionNotOnOrAfter) || '');
    if (!text) {
      log.debug("Leaving FederationSp.sessionBoundOf(). None.");
      return { at: 0, refused: false, why: '' };
    }
    const parsed = Date.parse(text);
    if (!isFinite(parsed)) {
      log.debug("Leaving FederationSp.sessionBoundOf(). Unreadable.");
      return { at: 0, refused: true,
               why: 'The assertion\'s SessionNotOnOrAfter, "' + text + '", ' +
                    'is not an instant this service can read, so how long ' +
                    'the partner says the session may last is unknown.' };
    }
    const skewMs = config.value('oauth2.clockSkewS') * 1000;
    const at = parsed + skewMs;
    if (at <= Date.now()) {
      log.debug("Leaving FederationSp.sessionBoundOf(). Passed.");
      return { at: at, refused: true,
               why: 'The assertion says the partner\'s session ended at ' +
                    text + ' (SessionNotOnOrAfter, saml-core-2.0-os section ' +
                    '2.7.2), which has passed even allowing ' +
                    config.value('oauth2.clockSkewS') + 's of clock skew. A ' +
                    'session here may not outlive the partner\'s, and one ' +
                    'that is over before it starts is not started.' };
    }
    log.debug("Leaving FederationSp.sessionBoundOf(). " +
              new Date(at).toISOString());
    return { at: at, refused: false, why: '' };
  }

  // ---------------------------------------------------------------------------
  // A WS-FEDERATION SIGN-IN RESPONSE.
  //
  // `wresult` is an RSTR — a `<RequestSecurityTokenResponse>` wrapping a
  // `<RequestedSecurityToken>` wrapping an assertion which may be SAML 1.1 or
  // SAML 2.0. Which one it is USED TO decide the id attribute the signature
  // reference resolves through, and getting that wrong is the bug `wsfed.ts`'s
  // `verifyAssertionSignature()` header records; since 2026-08-27 the shared
  // verifier resolves it from the document (see verifyXmlSignature() above).
  // ---------------------------------------------------------------------------
  private consumeWsFedResponse(req, res, record, params) {
    const {
      federation, errorCodes, log, logArtifact, firstByLocal, textByLocal,
      baseUrlOf
    } = this.deps;
    log.debug("Entering FederationSp.consumeWsFedResponse().");
    const wa = String(params.wa || '');
    if (wa && wa !== 'wsignin1.0') {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). Not a sign-in " +
                'response.');
      errorCodes.mark(res, 'STS-FED-0024');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'That is not a sign-in response',
        'wa=' + wa + '. This endpoint consumes wa=wsignin1.0. A ' +
        'wsignout1.0 or wsignoutcleanup1.0 arriving here is a partner ' +
        'configured to send its sign-out where its sign-in goes: a ' +
        'partner\'s sign-out is consumed at ' +
        this.sloUrl(baseUrlOf(req), record) + ' (#167). Configure that ' +
        'address at the partner as this relying party\'s sign-out URL.');
    }
    const wresult = String(params.wresult || '');
    if (!wresult) {
      errorCodes.mark(res, 'STS-FED-0007');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST, 'Nothing arrived',
        'The request carried no wresult. That is what a wsignin1.0 response ' +
        'puts the token in.');
    }
    logArtifact('federated WS-Federation wresult', 'as received', wresult);
    let doc = null;
    try {
      doc = new DOMParser().parseFromString(wresult, 'text/xml');
    } catch (e) {
      errorCodes.mark(res, 'STS-FED-0009');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The wresult is not XML', e.message);
    }
    const root = doc && doc.documentElement;
    // THE TOKEN, in the RequestedSecurityToken — an assertion, or one
    // ENCRYPTED to this relationship's key (#168): WS-Federation 1.2 carries
    // whatever token the RSTR holds, and XML Encryption is how that token is
    // sealed. A wresult with no RequestedSecurityToken is read where its
    // assertion is, as it always was.
    const container = root ? (firstByLocal(root, 'RequestedSecurityToken') ||
      ((firstByLocal(root, 'Assertion') || {}).parentNode) || root) : null;
    const token: any = this.openToken(res, record, container, wresult,
                                      'wresult');
    if (token.refused) {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). The token.");
      return undefined;
    }
    const assertion = token.assertion;
    const version = assertion.namespaceURI === NS_SAML ? '2.0' : '1.1';
    log.debug('consumeWsFedResponse(): the token is a SAML ' + version + ' ' +
        'assertion' + (token.encrypted ? ', decrypted.' : '.'));

    // The node that is read, as above (ASVS 5.0.0 1.5.3).
    const sig = this.verifyXmlSignature(token.assertion, record,
                                        'Assertion');
    if (!sig.ok) {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). The signature " +
                'did not verify.');
      errorCodes.mark(res, !this.certPemOf(record) ? 'STS-FED-0014'
        : (sig.present ? (sig.code === 'STS-KEYS-0255' ? sig.code
                                                      : 'STS-FED-0013')
                       : 'STS-FED-0012'));
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The signature did not verify',
        sig.present
          ? sig.why + '. It is checked against fedSigningCertificate on this ' +
            'relationship and against nothing else.'
          : 'The assertion carries no ds:Signature at all, which makes it an ' +
            'unauthenticated HTTP request with XML in it.');
    }
    // THE ISSUER, and since 2026-09-12 an assertion with NO issuer is refused
    // too: it used to skip the comparison when either side was empty, so an
    // assertion that named nobody passed an issuer check it never took. See the
    // SAML branch above for the empty-fedPeer half.
    const issuer = textByLocal(assertion, 'Issuer') ||
                   assertion.getAttribute('Issuer') || '';
    const expectedIssuer = String(record.fedPeer || '').trim();
    if (!expectedIssuer || issuer !== expectedIssuer) {
      errorCodes.mark(res, expectedIssuer ? 'STS-FED-0015' : 'STS-FED-0016');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was issued by somebody else',
        expectedIssuer
          ? 'The assertion names ' + (issuer || '(no issuer)') + ' and this ' +
            'relationship expects ' + expectedIssuer + '.'
          : 'This relationship has no fedPeer, so there is no issuer to ' +
            'check against. Set fedPeer to the partner\'s own identifier.');
    }
    const validity = this.conditionsCheck(assertion);
    if (!validity.ok) {
      errorCodes.mark(res, validity.errorCode || 'STS-FED-0018');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The assertion is not valid now',
                    validity.why);
    }
    // THE AUDIENCE, which this branch never checked at all until 2026-09-12. A
    // wsignin1.0 response is issued for the wtrealm this service sent — which
    // is ourEntityId() — so a token for another relying party of the same
    // partner is refused here exactly as it is on the SAML path. See
    // audienceCheck().
    const inbound = this.inboundBase(req, record);
    if (!inbound.ok) {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). Not reached " +
                "under an own name.");
      errorCodes.mark(res, 'STS-FED-0276');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was issued for somebody else', inbound.why);
    }
    const audience = this.audienceCheck(assertion, inbound.base, record,
                                        false);
    if (!audience.ok) {
      errorCodes.mark(res, audience.errorCode || 'STS-FED-0020');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was issued for somebody else',
                    audience.why);
    }
    if (!this.openEncryptedParts(res, record, assertion)) {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). An encrypted " +
                "part.");
      return undefined;
    }
    const contents = this.assertionContents(assertion);
    const context = this.takeContext(String(params.wctx || ''), '');
    if (this.refusedFlow(req, res, record, context)) {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). Not its flow.");
      return undefined;
    }
    if (!context && !federation.boolOf(record.fedAllowUnsolicited, false)) {
      log.debug("Leaving FederationSp.consumeWsFedResponse(). Unsolicited.");
      errorCodes.mark(res, params.wctx ? 'STS-FED-0022' : 'STS-FED-0021');
      log.debug("Leaving FederationSp.consumeWsFedResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'This service did not ask for ' +
                                           'that token',
        params.wctx
          ? 'The wctx "' + params.wctx + '" is not one this service minted, ' +
            'or the sign-in it belonged to expired.'
          : 'No wctx came back. Section 13.2.1 makes it optional, so a ' +
            'partner that drops it is not misbehaving — set ' +
            'fedAllowUnsolicited on the relationship to accept its responses ' +
            'anyway, and note that doing so removes this check for every ' +
            'response.');
    }
    // A SAML 2.0 TOKEN INSIDE THE RSTR CARRIES A SESSION BOUND TOO (#167),
    // and it binds the session here exactly as it does on the SAML path.
    const bound = this.sessionBoundOf(contents);
    if (bound.refused) {
      errorCodes.mark(res, 'STS-FED-0131');
      log.debug("Leaving FederationSp.consumeWsFedResponse(). The partner's " +
                "session has already ended.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The partner\'s session has ' +
                                           'already ended', bound.why);
    }
    if (this.partnerAuthStale(Date.parse(String(contents.authnInstant)) /
                              1000)) {
      errorCodes.mark(res, 'STS-FED-0240');
      log.debug("Leaving FederationSp.consumeWsFedResponse(). Too old.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
                         'The partner authenticated this person too long ago.');
    }
    log.debug("Leaving FederationSp.consumeWsFedResponse(). Verified; " +
              'completing the sign-in once the signing certificate is known ' +
              'not to be revoked.');
    const signIn = () => this.signerStillAccepted(req, res, record, () => {
      return this.completeSignIn(req, res, record, {
        subject: contents.subject, bag: contents.bag,
        issuer: issuer, nameFormat: contents.nameFormat,
        nameQualifier: contents.nameQualifier,
        spNameQualifier: contents.spNameQualifier,
        sessionIndex: contents.sessionIndex,
        sessionNotOnOrAfter: bound.at,
        amr: this.federatedAmr([]), acr: contents.context || '',
        signer: FederationSp.signerOf('certificate'),
        returnTo: this.fromContext(context).returnTo,
        connect: this.fromContext(context).connect,
        application: this.fromContext(context).application,
        authnPending: this.fromContext(context).authnPending
      });
    });
    res.locals.fedReauthAskedAt = (context && context.reauthAskedAt) || 0;
    res.locals.fedPartnerAuthAt =
      Date.parse(String(contents.authnInstant || '')) / 1000 || 0;
    return this.claimAssertionOnce(req, res, record, assertion, version,
                                   issuer, contents, signIn);
  }

  // ---------------------------------------------------------------------------
  // THE PARTNER'S KEYS, AND THE ONE PLACE A JWT FROM SOMEBODY ELSE IS VERIFIED.
  //
  // `fedJwks` is read first and is never refreshed; `fedJwksUri` is fetched.
  // The order is the one the schema rows state and it matters: a relationship
  // carrying pasted keys makes NO outbound request at all, which is what a
  // deployment with no egress needs.
  //
  // The `kid` selects and does not establish — `client_auth.js`'s rule again. A
  // token whose header names a `kid` nothing has is refused rather than being
  // tried against every key: a partner that rotated a key wants to hear that,
  // and trying them all turns a rotation into a silent success against a key
  // the partner has retired.
  // ---------------------------------------------------------------------------
  /**
   * Returns the partner's keys: `fedJwks` when pasted, otherwise fetched from
   * `fedJwksUri`.
   *
   * @param record - the federation relationship
   * @returns a promise of `{ ok, keys, from }`, or `{ ok: false, keys: [],
   *   errorCode, why }`
   */
  // WHICH KEYS COUNT (#2149): the `federation-jwt` use case's list. By
  // default the relationship's own fedJwks or fedJwksUri, exactly as
  // `registeredKeysFor()` reads them; a key set bound to this relationship
  // adds its keys, a bound jwks_uri fetched under THIS relationship's outbound
  // policy; and a list without `registered-keys` leaves the relationship's
  // own keys out.
  keysFor(record): Promise<any> {
    const { fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.keysFor(). id=" + record.fedId);
    const sources = require('../common/truststores').keySources(
      'federation-jwt', { kind: 'federation', id: String(record.fedId) });
    if (sources.registered && !sources.sets.length) {
      log.debug("Leaving FederationSp.keysFor(). The registration alone.");
      return this.registeredKeysFor(record);
    }
    const own = sources.registered ? this.registeredKeysFor(record) :
      Promise.resolve({ ok: false, keys: [], errorCode: 'STS-FED-0031',
        why: 'the federation-jwt use case leaves this relationship\'s own ' +
             'keys out, and no key set bound to it gave a key' });
    const bound = Promise.all(sources.sets.map(function (set) {
      if (!set.uri) {
        return { ok: true, keys: set.keys || [], from: set.name };
      }
      return fedHttp.fetchJson(Object.assign({}, record,
        { fedJwksUri: set.uri }), 'fedJwksUri', { method: 'GET' })
        .then(function (answer) {
          return answer.ok && answer.json && Array.isArray(answer.json.keys)
            ? { ok: true, keys: answer.json.keys, from: set.name }
            : { ok: false, keys: [], errorCode: answer.errorCode ||
                'STS-FED-0056', why: 'the key set "' + set.name + '" at ' +
                set.uri + ' could not be fetched: ' + answer.why };
        });
    }));
    log.debug("Leaving FederationSp.keysFor(). With bound key sets.");
    return Promise.all([own, bound]).then(function (got) {
      const answers = [got[0]].concat(got[1]);
      const keys = [];
      const from = [];
      answers.forEach(function (one) {
        if (one.ok) {
          one.keys.forEach(function (k) {
            keys.push(k);
          });
          from.push(one.from);
        }
      });
      if (!keys.length) {
        const failed = answers.filter(function (one) {
          return !one.ok;
        })[0] || got[0];
        return failed;
      }
      return { ok: true, keys: keys, from: from.join(', ') };
    });
  }

  // The relationship's own key set: fedJwks as pasted, else fedJwksUri
  // fetched. What `keysFor()` read alone before #2149.
  registeredKeysFor(record): Promise<any> {
    const { fedHttp, log } = this.deps;
    log.debug("Entering FederationSp.registeredKeysFor(). id=" +
              record.fedId);
    const pasted = String(record.fedJwks || '').trim();
    if (pasted) {
      try {
        const parsed = JSON.parse(pasted);
        const keys = Array.isArray(parsed.keys) ? parsed.keys :
                     (parsed.kty ? [parsed] : []);
        log.debug("Leaving FederationSp.registeredKeysFor(). " +
                  keys.length + ' pasted key(s).');
        return Promise.resolve({ ok: true, keys: keys, from: 'fedJwks' });
      } catch (e) {
        log.debug("Leaving FederationSp.registeredKeysFor(). " +
                  "fedJwks will not parse.");
        return Promise.resolve({ ok: false, keys: [], errorCode: 'STS-FED-0030',
                                 why: 'fedJwks on this relationship is not ' +
                                      'JSON: ' + e.message });
      }
    }
    if (!String(record.fedJwksUri || '').trim()) {
      log.debug("Leaving FederationSp.registeredKeysFor(). " +
                "Neither is configured.");
      return Promise.resolve({ ok: false, keys: [], errorCode: 'STS-FED-0031',
                               why: 'neither fedJwks nor fedJwksUri is ' +
                                    'configured, so there is no key to ' +
                                    'verify the token with' });
    }
    log.debug("Leaving FederationSp.registeredKeysFor().");
    return fedHttp.fetchJson(record, 'fedJwksUri', { method: 'GET' })
                  .then((answer) => {
      if (!answer.ok || !answer.json) {
        log.debug("Leaving FederationSp.registeredKeysFor(). " +
                  "The JWKS could not be fetched.");
        return { ok: false, keys: [],
                 errorCode: answer.errorCode || 'STS-FED-0056',
                 why: 'the JWKS at ' + answer.url + ' could not be fetched: ' +
                      answer.why };
      }
      const keys = Array.isArray(answer.json.keys) ? answer.json.keys : [];
      log.debug("Leaving FederationSp.registeredKeysFor(). " +
                keys.length + ' fetched key(s).');
      return { ok: true, keys: keys, from: 'fedJwksUri' };
    });
  }

  // The algorithms a partner key of this type may verify, as the family the key
  // admits intersected with `federation.jwtAlgorithms`. See the note at the
  // call.
  //
  // AN AKP KEY (RFC 9964) ADMITS ITS OWN `alg` AND NOTHING ELSE (#2685): ML-DSA,
  // SLH-DSA or a composite of draft-ietf-jose-pq-composite-sigs, the one its
  // JWK names (RFC 9964 section 3 makes `alg` required, and an AKP key with
  // none admits nothing). Only while `keys.postQuantumSigning` is on, which is
  // where this realm accepts a post-quantum signature anywhere. The check is
  // made in place, as every partner signature is: an ML-DSA or composite
  // verification is well under a millisecond, and an SLH-DSA-128s one a few,
  // which is the cost of the RSA-4096 check beside it rather than of the
  // signature SLH-DSA is slow to make.
  /**
   * Returns the algorithms a partner key of a type may verify: the key's family
   * intersected with `federation.jwtAlgorithms`.
   *
   * @param kty - the JWK key type
   * @param alg - an AKP key's own `alg` (#2685); ignored for any other type
   * @returns the algorithm names
   */
  familyAlgorithms(kty, alg?) {
    const { config, log, stsCrypto } = this.deps;
    log.debug("Entering FederationSp.familyAlgorithms().");
    let family: string[];
    if (kty === 'AKP') {
      family = stsCrypto.signaturePolicy.postQuantumOn() &&
               algorithmRegistry.postQuantumJoseNames()
                 .indexOf(String(alg || '')) >= 0
        ? [String(alg)] : [];
    } else {
      family = kty === 'EC'
        ? ['ES256', 'ES384', 'ES512']
        : ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'];
    }
    const allowed = config.value('federation.jwtAlgorithms');
    const list = Array.isArray(allowed) ? allowed :
                 String(allowed || '').split(',');
    const wanted = list.map((one) => { return String(one).trim(); });
    log.debug("Leaving FederationSp.familyAlgorithms().");
    return family.filter((alg) => { return wanted.indexOf(alg) >= 0; });
  }

  /**
   * Verifies a JWT a partner signed, an ID Token or a Logout Token, against the
   * partner's keys: the `kid` selects, and the key decides the algorithm
   * family.
   *
   * @param token - the compact JWS
   * @param record - the federation relationship
   * @param keys - the partner's JWKs
   * @param options - further verification options, such as issuer and audience
   * @returns `{ ok: true, payload, kid, jwk }`, or `{ ok: false, errorCode, why
   *   }`
   */
  verifyForeignJwt(token, record, keys, options) {
    const { config, stsCrypto, log, jsonFromB64u } = this.deps;
    log.debug("Entering FederationSp.verifyForeignJwt().");
    let header = null;
    try {
      header = jsonFromB64u(String(token).split('.')[0]);
    } catch (e) {
      log.debug("Leaving FederationSp.verifyForeignJwt(). The header will " +
                'not decode.');
      return { ok: false, errorCode: 'STS-FED-0032', why: 'its header is not ' +
          'base64url JSON: ' + e.message };
    }
    if (!header || !header.alg) {
      log.debug("Leaving FederationSp.verifyForeignJwt().");
      return { ok: false, errorCode: 'STS-FED-0032', why: 'it has no alg in ' +
                                                          'its header' };
    }
    if (String(header.alg).toLowerCase() === 'none') {
      log.debug("Leaving FederationSp.verifyForeignJwt().");
      // Named rather than lumped in with "no key matched", because `alg: none`
      // is an attack with a name and somebody seeing it should know which one.
      return { ok: false, errorCode: 'STS-FED-0033',
               why: 'its header says alg=none, which is an unsigned token ' +
                    'presented as a signed one. It is refused by name rather ' +
                    'than by failing to find a key' };
    }
    // THE REGISTERED ALGORITHM (#930), where the caller names one: an ID
    // Token or a Logout Token signed under any other is refused, even by a
    // key of the partner's own that verifies it. The family rule below only
    // keeps an algorithm to its key's kind; this keeps it to the one the
    // relationship registered (Core 3.1.3.7 step 7, Back-Channel Logout
    // 2.6).
    const opts = Object.assign({}, options || {});
    const expected = String(opts.expectAlg || '').trim();
    delete opts.expectAlg;
    if (expected && String(header.alg) !== expected) {
      log.debug("Leaving FederationSp.verifyForeignJwt(). Another algorithm.");
      return { ok: false, errorCode: 'STS-FED-0208',
               why: 'its header says alg=' + String(header.alg) + ', and ' +
                    'this relationship registered ' + expected + ' ' +
                    '(fedIdTokenSignedResponseAlg)' };
    }
    const kid = header.kid || '';
    const candidates = keys.filter((key) => {
      if (kid && key.kid) return key.kid === kid;
      return true;
    });
    if (!candidates.length) {
      log.debug("Leaving FederationSp.verifyForeignJwt().");
      return { ok: false, errorCode: kid ? 'STS-FED-0034' : 'STS-FED-0035',
               why: kid
                 ? 'its header names kid "' + kid + '" and the partner\'s ' +
                   'key set has no such key. That is what a key rotation ' +
                   'looks like — refetch or repaste the keys'
                 : 'the partner\'s key set is empty' };
    }
    let lastWhy = '';
    let lastCode = 'STS-FED-0036';
    for (let i = 0; i < candidates.length; i++) {
      let pem = null;
      try {
        // An AKP key travels WHOLE to the verifier (#2685), which routes it to
        // `pq_jose.js` and holds its `alg` to the token's: node has no
        // KeyObject for one, and `createPublicKey()` would throw.
        pem = candidates[i] && candidates[i].kty === 'AKP' ? candidates[i]
          : stsCrypto.publicKeyFromJwk(candidates[i]);
      } catch (e) {
        lastWhy = 'a key in the set could not be read: ' + e.message;
        lastCode = 'STS-FED-0036';
        continue;
      }
      try {
        const verifyOptions = Object.assign({
          // THE ALGORITHM FAMILY COMES FROM THE KEY, NOT FROM THE TOKEN. This
          // is `client_auth.js`'s rule and it is the classic JWT forgery:
          // without it, a token nominating HS256 would be verified using the
          // partner's PUBLIC key as an HMAC secret, which anybody can do.
          //
          // AND `federation.jwtAlgorithms` NARROWS THAT FAMILY (2026-09-12) —
          // it was a fixed list. The intersection, never the setting alone: a
          // setting naming HS256 must not be able to put the family rule back.
          algorithms: this.familyAlgorithms(candidates[i].kty,
                                            candidates[i].alg),
          clockTolerance: config.value('oauth2.clockSkewS')
        }, opts);
        let payload: any;
        try {
          payload = stsCrypto.verifyJws(String(token), pem, verifyOptions);
        } catch (floorError) {
          // A PARTNER THAT IS THIS PROCESS (#2479): realm to realm, this
          // service's own OpenID Provider. keys.peerRsaMinBits refused the
          // key (STS-KEYS-0274), and a key this process holds is held to
          // 2048 instead (`rfcRsaFloor`, as `helpers.verifyOwnJws()` and the
          // trust door's held certificate are). Asked only after that
          // refusal, so a partner's own key never pays the scan, and a key
          // this process does not hold is refused as it was.
          if (errorCodes.codeOf(floorError) !== 'STS-KEYS-0274' ||
              !helpers.holdsSigningKey(pem)) {
            throw floorError;
          }
          log.debug("Caught in FederationSp.verifyForeignJwt(): " +
                    'a key this process holds; held to 2048.');
          payload = stsCrypto.verifyJws(String(token), pem,
            Object.assign({}, verifyOptions, { rfcRsaFloor: true }));
        }
        log.debug("Leaving FederationSp.verifyForeignJwt(). Verified.");
        return { ok: true, payload: payload, kid: candidates[i].kid || '',
                 jwk: candidates[i] };
      } catch (e) {
        lastWhy = e.message;
        // Which check failed, for the error code only — the sentence is
        // unchanged.
        if (e.name === 'TokenExpiredError' || e.name === 'NotBeforeError' ||
            /expired|not active|nbf|exp\b/i.test(String(e.message))) {
          lastCode = 'STS-FED-0037';
        } else if (/audience|issuer|\baud\b|\biss\b/i.test(String(e.message))) {
          lastCode = 'STS-FED-0038';
        } else {
          lastCode = 'STS-FED-0036';
        }
      }
    }
    log.debug("Leaving FederationSp.verifyForeignJwt(). Nothing verified " +
              'it: ' + lastWhy);
    return { ok: false, errorCode: lastCode, why: lastWhy || 'no key in the ' +
        'partner\'s set verified it' };
  }

  // ---------------------------------------------------------------------------
  // THE OAUTH 2.0 / OIDC CALLBACK.
  //
  // This is the branch with the back channel in it, and every outbound request
  // goes through `federation_http.ts` — see that file's header for why a
  // configured URL is a different thing from a registered one.
  // ---------------------------------------------------------------------------
  private consumeOauthResponse(req, res, record, params) {
    const { config, errorCodes, log, xmlEscape, baseUrlOf } = this.deps;
    log.debug("Entering FederationSp.consumeOauthResponse(). protocol=" +
              record.fedProtocol);
    if (params.error) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). The partner " +
                'returned an error.');
      errorCodes.mark(res, 'STS-FED-0025');
      log.debug("Leaving FederationSp.consumeOauthResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'The partner refused',
        'It answered <code>' + xmlEscape(String(params.error)) + '</code>' +
        (params.error_description ?
         ' — "' + xmlEscape(String(params.error_description)) + '"' : '') +
        '. That is the partner\'s answer about this service as a CLIENT of ' +
        'it: the usual causes are a redirect_uri it does not have registered ' +
        '(this one is ' +
        '<code>' + xmlEscape(this.acsUrl(baseUrlOf(req), record)) +
        '</code>) or a ' +
        'client_id it does not know.',
        // The partner's own error, shown in the box as the value it sent
        // (#1327), and its description among the diagnostics.
        { error: String(params.error),
          rows: [{ key: 'errorPages.errorDescription',
                   value: params.error_description
                     ? String(params.error_description) : '' }] });
    }
    // WHERE IT ARRIVED IS ONE OF THIS SERVICE'S OWN NAMES, strictly (see
    // inboundBase()), before the state is spent: the redirect_uri redeemed
    // and Steam's openid.return_to are built from it.
    const inbound = this.inboundBase(req, record, true);
    if (!inbound.ok) {
      errorCodes.mark(res, 'STS-FED-0276');
      log.debug("Leaving FederationSp.consumeOauthResponse(). Not reached " +
                "under an own name.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'It was sent somewhere else', inbound.why);
    }
    const context = this.takeContext(String(params.state || ''), '');
    res.locals.fedReauthAskedAt = (context && context.reauthAskedAt) || 0;
    if (!context) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). No state.");
      errorCodes.mark(res, params.state ? 'STS-FED-0022' : 'STS-FED-0021');
      log.debug("Leaving FederationSp.consumeOauthResponse().");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'This service did not start that ' +
                                           'sign-in',
        params.state
          ? 'The state "' + xmlEscape(String(params.state)) + '" is not one ' +
            'this service minted, or the sign-in it belonged to expired ' +
            '(federation.requestTtlMin is ' +
            config.value('federation.requestTtlMin') + ' minutes). A state ' +
            'that does not match is what a cross-site request forgery on ' +
            'this callback looks like, so it is refused rather than accepted ' +
            'with a warning.'
          : 'No state came back at all. This service always sends one, so a ' +
            'response without one did not come from a flow it started.');
    }

    // THE ANSWER IS THE PARTNER'S THE FLOW WAS STARTED FOR (#1498, ASVS 5.0.0
    // 10.2.2): the relationship the state names, and RFC 9207's iss wherever
    // the partner sends one.
    if (this.refusedFlow(req, res, record, context)) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). Not its flow.");
      return undefined;
    }

    // DISCOURSE AND BLUESKY (#746), each with an answer of its own.
    if (consumerProviders.adapts(record, 'discourse-connect')) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). Discourse.");
      return this.consumeDiscourseAnswer(req, res, record, context, params);
    }
    if (consumerProviders.adapts(record, 'atproto-oauth')) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). Bluesky.");
      return this.consumeAtprotoAnswer(req, res, record, context, params)
        .catch((e) => {
          log.error(errorCodes.tag('STS-FED-0042') + 'federation: the Bluesky ' +
                    'answer for ' + record.fedId + ' threw: ' +
                    ((e && e.message) || e));
          errorCodes.mark(res, 'STS-FED-0042');
          return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                             'This service failed while ' +
                             'finishing the sign-in', 'The answer could not ' +
                             'be checked.');
        });
    }

    // STEAM (#746): an OpenID 2.0 assertion, with no code to redeem.
    if (consumerProviders.adapts(record, 'steam-openid2')) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). OpenID 2.0.");
      return this.consumeSteamAssertion(req, res, record, context, params)
        .catch((e) => {
          log.error(errorCodes.tag('STS-FED-0042') + 'federation: the Steam ' +
                    'assertion for ' + record.fedId + ' threw: ' +
                    ((e && e.message) || e));
          errorCodes.mark(res, 'STS-FED-0042');
          return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                             'This service failed while ' +
                             'finishing the sign-in', 'The assertion could ' +
                             'not be checked.');
        });
    }

    // A PARTNER READ FROM ITS DISCOVERY DOCUMENT (#930): the endpoints the
    // sign-in was started with, never what the document says by now.
    if (context.discovered && federation.discovers(record)) {
      record = Object.assign({}, record, context.discovered);
    }
    if (FapiClient.profileOf(record)) {
      // The profile's response type and mode (#931), not the stored ones.
      // 1-advanced's answer carries a front-channel ID Token that a stored
      // `code` would not look for, and it is checked before the code is
      // spent.
      record = FapiClient.shapedRecord(record);
    }
    // RFC 9207 IS REQUIRED OF A FAPI 2 PARTNER (#931's review). FAPI 2.0
    // Security Profile section 5.3.2.2 has the client verify `iss`, so a
    // 2.x answer without one is refused, before any code is spent. Under
    // JARM `iss` came out of the response JWT, which was verified against
    // `fedPeer` before openJarm() merged it here. Every other relationship
    // keeps checking `iss` only when it is sent, as before.
    if (FapiClient.requiresIssuerParameter(FapiClient.profileOf(record)) &&
        !String(params.iss || '')) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). No iss.");
      errorCodes.mark(res, 'STS-FED-0249');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
                         'The answer names no issuer, and this ' +
                         'relationship\'s FAPI 2 profile requires it to ' +
                         '(RFC 9207).');
    }
    // A tenant-templated issuer is only known from the token, checked there.
    if (params.iss !== undefined &&
        String(record.fedPeer || '').indexOf('{tenantid}') < 0 &&
        [].concat(consumerProviders.issuersFor(record))
          .indexOf(String(params.iss)) < 0) {
      log.debug("Leaving FederationSp.consumeOauthResponse(). Wrong iss.");
      errorCodes.mark(res, 'STS-FED-0238');
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The sign-in was refused',
                         'The answer names an issuer this partner is not.');
    }
    const responseType = federation.responseTypeOf(record);
    const parts = federation.responseTypeParts(record);
    // APPLE'S `user` FORM FIELD (#565), posted beside the code on the first
    // authorization only: kept on the context, bounded, for the profile's
    // `form` source. Unsigned, so it is a display value and never identity.
    if (consumerProviders.adapts(record, 'apple-user-form-field')) {
      context.formUser = String(params.user || '').slice(0, 4096);
    }

    // THE FRONT-CHANNEL SHAPES: an ID Token, an access token, or both,
    // straight back from the authorization endpoint — with a code beside
    // them in the hybrid types (#930, OpenID Connect Core 1.0 sections 3.2
    // and 3.3). Whatever the authorization endpoint sent is verified FIRST,
    // and a code is redeemed only once its ID Token has passed: c_hash binds
    // the code to that token, so a code is not spent on an answer this
    // service is about to refuse.
    if (record.fedProtocol === 'oidc' && (parts.idToken || parts.token)) {
      const frontToken = String(params.id_token || '');
      const frontAccess = String(params.access_token || '');
      const frontCode = String(params.code || '');
      if (parts.idToken && !frontToken) {
        errorCodes.mark(res, 'STS-FED-0026');
        log.debug("Leaving FederationSp.consumeOauthResponse(). No ID Token.");
        return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                           'No ID Token arrived',
          'This relationship asks for response_type=' + responseType + ', ' +
          'so the answer should have carried an id_token here.');
      }
      if (parts.token && !frontAccess) {
        errorCodes.mark(res, 'STS-FED-0207');
        log.debug("Leaving FederationSp.consumeOauthResponse(). No access " +
                  "token.");
        return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                           'No access token arrived',
          'This relationship asks for response_type=' + responseType + ', ' +
          'so the answer should have carried an access_token here.');
      }
      if (parts.code && !frontCode) {
        errorCodes.mark(res, 'STS-FED-0027');
        log.debug("Leaving FederationSp.consumeOauthResponse(). No code.");
        return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                           'No authorization code arrived',
          'This relationship asks for response_type=' + responseType + ', ' +
          'so the answer should have carried a code here.');
      }
      const checked: Promise<any> = parts.idToken
        ? this.verifyIdToken(res, record, context, frontToken, {
            front: true, code: parts.code ? frontCode : '',
            accessToken: parts.token ? frontAccess : '',
            // FAPI 1.0 Advanced's detached signature covers the state too
            // (#931's review); no other relationship asks for s_hash.
            state: FapiClient.requiresStateHash(FapiClient.profileOf(record))
              ? String(params.state || '') : '' })
        : Promise.resolve({ ok: true, payload: null });
      log.debug("Leaving FederationSp.consumeOauthResponse(). The front " +
                "channel.");
      return checked.then((front) => {
        if (!front.ok) {
          return undefined;
        }
        if (parts.code) {
          return this.redeemCode(req, res, record, context, frontCode,
                                 front.payload ? front : null, frontAccess);
        }
        return this.completeOidc(req, res, record, context, front,
                                 frontAccess);
      }).catch((e) => {
        log.error(errorCodes.tag('STS-FED-0042') + 'federation: the ' +
                  'front-channel response for ' + record.fedId + ' threw: ' +
                  (e && e.stack ? e.stack : e));
        errorCodes.mark(res, 'STS-FED-0042');
        return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                           'This service failed while ' +
                           'finishing the sign-in',
                           String((e && e.message) || e));
      });
    }

    const code = String(params.code || '');
    if (!code) {
      errorCodes.mark(res, 'STS-FED-0027');
      log.debug("Leaving FederationSp.consumeOauthResponse().");
      return this.refuse(res, record, HttpStatus.BAD_REQUEST,
                         'No authorization code arrived',
        'The partner redirected here with neither a code nor an error, which ' +
        'is not a response RFC 6749 section 4.1.2 describes.');
    }
    log.debug("Leaving FederationSp.consumeOauthResponse(). Redeeming.");
    return this.redeemCode(req, res, record, context, code, null, '');
  }

  // ---------------------------------------------------------------------------
  // THE TOKEN REQUEST: the code redeemed at the partner's token endpoint, for
  // the code flow, plain OAuth 2.0 and the hybrid types (#930). `front` is
  // the ID Token the authorization endpoint sent beside the code, already
  // verified, whose iss and sub the token endpoint's must repeat;
  // `frontAccess` the access token it sent, used where the token endpoint
  // returns none.
  // ---------------------------------------------------------------------------
  private redeemCode(req, res, record, context, code, front, frontAccess) {
    const {
      fedHttp, errorCodes, log, xmlEscape, baseUrlOf
    } = this.deps;
    log.debug("Entering FederationSp.redeemCode(). protocol=" +
              record.fedProtocol);

    // THE TOKEN REQUEST. `client_secret_basic` where there is a secret, because
    // RFC 6749 section 2.3.1 says a server MUST support it and MAY support the
    // body form — so the one that is always available is the one used. A
    // partner that wants the secret in the body will refuse this and say so,
    // which is a better failure than guessing.
    const form: any = {
      grant_type: 'authorization_code',
      code: code,
      redirect_uri: this.acsUrl(baseUrlOf(req), record),
      code_verifier: context.pkceVerifier
    };
    // RFC 8707 section 2.2 (#2980): the same resource indicator the
    // authorization request carried, so the token is minted for it.
    const resource = FederationSp.resourceIndicatorOf(record);
    if (resource) {
      form.resource = resource;
    }
    const options: any = { method: 'POST', form: form };
    let authenticated: Promise<any> = Promise.resolve(null);
    // A FAPI profile (#931) authenticates with private_key_jwt, and a 2.x
    // profile adds DPoP. That replaces the secret and the federation-OP
    // assertion below; those stay for a relationship with no profile.
    const profile = FapiClient.profileOf(record);
    if (profile) {
      authenticated = Promise.resolve(null);
    } else if (record.fedTokenAuth === 'private_key_jwt') {
      // An OP discovered through a federation (#134): this realm registered
      // automatically, with nothing provisioned, and authenticates with the
      // key its Entity Configuration publishes (RFC 7523, Connect 1.1 12.1).
      form.client_id = String(record.fedClientId || '');
      form.client_assertion_type =
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
      authenticated = this.deps.oidfedRp().clientAssertion(record)
        .then(function (assertion) {
          form.client_assertion = assertion;
        });
    } else if (consumerProviders.adapts(record, 'apple-client-secret')) {
      // SIGN IN WITH APPLE (#565): the client secret is a JWT this service
      // signs for this request, in the body with the client id.
      const minted = this.appleClientSecret(record);
      if (!minted) {
        errorCodes.mark(res, 'STS-FED-0185');
        log.debug("Leaving FederationSp.redeemCode(). No Apple " +
                  "client secret.");
        return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                           'The client secret could not ' +
                                             'be signed',
          'This relationship signs its client secret with fedClientSigningKey ' +
          '(the .p8 key), naming fedTeamId and fedKeyId, and one of them is ' +
          'missing, will not open, or is not a P-256 key.');
      }
      form.client_id = String(record.fedClientId || '');
      form.client_secret = minted;
    } else if (consumerProviders.adapts(record, 'tiktok-client-key')) {
      // TIKTOK (#565): the client id is `client_key`, in the body with the
      // secret, and there is no Basic form.
      form.client_key = String(record.fedClientId || '');
      form.client_secret = federation.clientSecretOf(record);
    } else if (federation.clientSecretOf(record) &&
               record.fedTokenAuth === 'client_secret_post') {
      // RFC 6749 section 2.3.1's body form (#565), for a partner that reads
      // the secret nowhere else — GitHub's documented exchange among them.
      form.client_id = String(record.fedClientId || '');
      form.client_secret = federation.clientSecretOf(record);
    } else if (federation.clientSecretOf(record)) {
      options.basic = { user: record.fedClientId,
                        pass: federation.clientSecretOf(record) };
    } else {
      // A public client. The client_id goes in the body, which is what RFC 6749
      // section 4.1.3 requires when the client does not authenticate.
      form.client_id = String(record.fedClientId || '');
    }
    log.debug('redeemCode(): redeeming the code at the partner.');
    log.debug("Leaving FederationSp.redeemCode().");
    const sent = profile
      ? this.fapiTokenRequest(record, form, context && context.fapiKey,
                             context && context.fapiNonce)
      : authenticated.then(function () {
          return fedHttp.fetchJson(record, 'fedTokenUrl', options);
        });
    return sent.then((answer) => {
      const nextNonce = this.oneHeader(answer && answer.headers,
                                       'dpop-nonce');
      if (nextNonce && context) {
        context.fapiNonce = nextNonce;
      }
      if (!answer.ok || !answer.json) {
        log.debug("Leaving FederationSp.redeemCode(). The token " +
                  'request failed.');
        const failed = answer.errorCode || 'STS-FED-0056';
        const signing = failed === 'STS-FED-0245' ||
                        failed === 'STS-FED-0247' ||
                        failed === 'STS-FED-0252';
        errorCodes.mark(res, failed);
        return this.refuse(res, record, signing ?
                           HttpStatus.INTERNAL_SERVER_ERROR :
                             HttpStatus.BAD_GATEWAY,
          signing ? (failed === 'STS-FED-0247'
            ? 'The DPoP proof could not be made'
            : failed === 'STS-FED-0252'
            ? 'The client certificate could not be presented'
            : 'The FAPI request could not be signed')
                  : 'The code could not be redeemed',
          'The token request to ' + (answer.url || 'the partner') + ' ' +
              'failed: ' +
          answer.why +
          (answer.text && !answer.json
            ? '. It answered with something that is not JSON, which usually ' +
              'means a proxy in front of the partner rather than the partner ' +
              'itself.'
            : ''),
          // What the partner said, as data (#1327).
          { error: answer.json && answer.json.error
              ? String(answer.json.error) : '',
            rows: [{ key: 'errorPages.errorDescription',
                     value: answer.json && answer.json.error_description
                       ? String(answer.json.error_description) : '' }] });
      }
      const tokens = answer.json;
      // A FAPI 2 PROFILE'S ACCESS TOKEN IS DPoP-BOUND OR NOT USED (#931's
      // review). RFC 9449 section 5 answers a bound token as token_type
      // DPoP; a Bearer answer is one the partner did not bind, so nothing
      // is presented with it, UserInfo included. Other profiles and plain
      // relationships are not asked.
      const unbound = FapiClient.tokenTypeProblem(profile, tokens);
      if (unbound) {
        errorCodes.mark(res, 'STS-FED-0251');
        log.debug("Leaving FederationSp.redeemCode(). Not DPoP-bound.");
        return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                           'The code could not be ' +
                                             'redeemed',
          'The partner\'s token response cannot be used: ' + unbound +
          ', and this relationship\'s FAPI 2 profile asks for a ' +
          'DPoP-bound access token (RFC 9449 section 5).');
      }
      if (record.fedProtocol === 'oidc') {
        if (!tokens.id_token) {
          errorCodes.mark(res, 'STS-FED-0028');
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                             'The partner returned no ID ' +
                                               'Token',
            'The code was redeemed and the response carried ' +
            Object.keys(tokens).join(', ') + ' but no <code>id_token</code>. ' +
            'That is an OAuth 2.0 token response rather than an OpenID ' +
            'Connect ' +
            'one — either the `openid` scope was not asked for (this ' +
            'relationship asks for "' +
            xmlEscape(String(record.fedScope || '')) + '") or the partner is ' +
            'not an OpenID Provider, in which case this relationship should ' +
            'be protocol oauth2.');
        }
        return this.finishOidc(req, res, record, context,
                               String(tokens.id_token),
                               String(tokens.access_token || frontAccess || ''),
                               front, tokens);
      }
      return this.finishOauth2(req, res, record, context, tokens);
    }).catch((e) => {
      // fetchJson() never rejects, so this can only be a throw in the code
      // above — and it has to be caught, because an unhandled rejection in the
      // middle of a browser redirect leaves the person on a blank page with the
      // failure only in this process's log.
      log.error(errorCodes.tag('STS-FED-0042') + 'federation: the ' +
          record.fedProtocol + ' ' +
          'callback threw: ' + e.stack);
      errorCodes.mark(res, 'STS-FED-0042');
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'This service failed while ' +
                                      'finishing the sign-in',
                    e.message);
    });
  }

  // ---------------------------------------------------------------------------
  // AN ENCRYPTED ID TOKEN (#168), OpenID Connect Core section 10.2: "signed
  // and then encrypted", a Nested JWT. A five-part JWE is decrypted with the
  // relationship's key under exactly the alg and enc it published, and what
  // is inside must be the signed ID Token, which is then verified exactly as
  // an unencrypted one is — a JWE alone, with nothing signed inside, is not
  // an ID Token (Core section 2: "ID Tokens MUST be signed"). A three-part
  // token on a front-channel relationship that requires encryption is
  // refused as plaintext. Answers `{ token }` or `{ refused: true }`.
  // ---------------------------------------------------------------------------
  private openIdToken(res, record, idToken, frontChannel: boolean) {
    const { federation, errorCodes, fedEncryption, log } = this.deps;
    log.debug("Entering FederationSp.openIdToken().");
    const parts = String(idToken).split('.').length;
    if (parts !== 5) {
      // Only an ID Token that crossed the browser must be encrypted (#930:
      // a hybrid relationship's token-endpoint ID Token came over TLS from
      // the partner, as a code-flow one always has).
      if (frontChannel && federation.encryptionRequired(record)) {
        errorCodes.mark(res, 'STS-FED-0140');
        log.debug("Leaving FederationSp.openIdToken(). Plaintext, refused.");
        this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                    'The ID Token is not encrypted',
          'This relationship requires the partner to ENCRYPT the ID Token ' +
          'it sends through the browser (response_type=id_token) to the key ' +
          'in this relationship\'s JWKS, and this one arrived signed only. ' +
          'Register id_token_encrypted_response_alg and _enc at the partner ' +
          '— the values are on the relationship\'s page. (Product mode ' +
          'requires encryption; fedAllowUnencrypted accepts plaintext, and ' +
          'its warning says what that costs.)');
        return { refused: true };
      }
      log.debug("Leaving FederationSp.openIdToken(). Signed only.");
      return { token: idToken, encrypted: false };
    }
    const opened = fedEncryption.decryptJwe(record, idToken);
    if (!opened.ok) {
      errorCodes.mark(res, opened.code);
      log.debug("Leaving FederationSp.openIdToken(). " + opened.code);
      this.refuse(res, record, opened.code === 'STS-FED-0137' ?
                  HttpStatus.INTERNAL_SERVER_ERROR : HttpStatus.UNAUTHORIZED,
        opened.code === 'STS-FED-0139'
          ? 'The ID Token is encrypted with an algorithm this relationship ' +
            'refuses'
          : (opened.code === 'STS-FED-0137'
              ? 'There is no key to decrypt the ID Token with'
              : 'The ID Token could not be decrypted'),
        opened.why);
      return { refused: true };
    }
    const inner = String(opened.plaintext || '').trim();
    if (inner.split('.').length !== 3) {
      errorCodes.mark(res, 'STS-FED-0141');
      log.debug("Leaving FederationSp.openIdToken(). Nothing signed inside.");
      this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                  'The encrypted ID Token is not signed',
        'It decrypted, and what was inside is not a signed JWT. OpenID ' +
        'Connect Core section 10.2 makes an encrypted ID Token a NESTED ' +
        'JWT — signed, then encrypted — and an ID Token that is only ' +
        'encrypted proves nothing about who made it: anybody holding this ' +
        'relationship\'s PUBLIC key can make one.');
      return { refused: true };
    }
    log.info('federation: ' + record.fedId + ': the ID Token was decrypted (' +
             opened.algorithm + ', key ' + opened.kid + ').');
    log.debug("Leaving FederationSp.openIdToken(). Decrypted.");
    return { token: inner, encrypted: true };
  }

  // ---------------------------------------------------------------------------
  // THE ID TOKEN FROM THE TOKEN ENDPOINT, verified, then — where the
  // authorization endpoint sent one too (#930, the hybrid types) — held to
  // it: OpenID Connect Core 1.0 section 3.3.3.6 requires the two to name
  // the same issuer and the same subject, or the code was redeemed for
  // somebody other than the person the front channel named.
  // ---------------------------------------------------------------------------
  private finishOidc(req, res, record, context, sentToken, accessToken,
                     front?: any, tokens?: any) {
    const { errorCodes, log } = this.deps;
    log.debug("Entering FederationSp.finishOidc().");
    log.debug("Leaving FederationSp.finishOidc().");
    return this.verifyIdToken(res, record, context, sentToken,
                              { front: false, accessToken: accessToken })
      .then((verified) => {
        if (!verified.ok) {
          return undefined;
        }
        if (front && front.payload &&
            (String(front.payload.iss) !== String(verified.payload.iss) ||
             String(front.payload.sub) !== String(verified.payload.sub))) {
          errorCodes.mark(res, 'STS-FED-0201');
          return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                             'The two ID Tokens name ' +
                                               'different people',
            'The ID Token the authorization endpoint sent names iss "' +
            String(front.payload.iss) + '" and sub "' +
            String(front.payload.sub) + '"; the one the token endpoint ' +
            'returned for its code names iss "' +
            String(verified.payload.iss) + '" and sub "' +
            String(verified.payload.sub) + '". OpenID Connect Core 1.0 ' +
            'section 3.3.3.6 requires them to be identical.');
        }
        return this.completeOidc(req, res, record, context, verified,
                                 accessToken, tokens);
      });
  }

  // ---------------------------------------------------------------------------
  // ONE ID TOKEN, VERIFIED (#930: from either endpoint). Opened if it is
  // encrypted, its signature verified against the partner's keys with the
  // audience and issuer the relationship names, and then held to every
  // claim rule OpenID Connect Core 1.0 sets a relying party (sections
  // 3.1.3.7, 3.2.2.11 and 3.3.2.12) that the signature check alone does not
  // make:
  //
  //   * `sub`, `iat` and `exp` PRESENT (section 2: all three are REQUIRED);
  //     a token without `exp` never expires, one without `sub` names
  //     nobody.
  //   * `azp` when there are several audiences, and this service's
  //     client_id when it is there at all (3.1.3.7 steps 4 and 5).
  //   * THE NONCE, which this service always sends, PRESENT and EQUAL
  //     (3.1.3.7 step 11: "If a nonce value was sent ... a nonce Claim MUST
  //     be present"). It was accepted with a warning when missing from a
  //     code-flow token until #930; on the front channel it is the only
  //     replay protection there is, and the specification draws no
  //     difference.
  //   * On the front channel, `c_hash` beside a code (3.3.2.11 REQUIRES it
  //     for `code id_token` and `code id_token token`) and `at_hash` beside an
  //     access token (3.2.2.10, 3.3.2.11) — present and equal to the left
  //     half of the token's hash under the ID Token's own algorithm. From
  //     the token endpoint `at_hash` is OPTIONAL, and checked where it is
  //     sent.
  //
  // Answers `{ ok: true, payload, jwk, token }` — `token` the signed JWT,
  // opened — or `{ ok: false }` after the refusal has been drawn.
  // ---------------------------------------------------------------------------
  // Is the partner's authentication older than this realm will accept (ASVS
  // 5.0.0 6.8.4)? With the setting at 0 it is not asked. A partner that gives
  // no time (NaN here) is refused while a limit is set, because its age is
  // unknown; the partner's own strength is judged elsewhere.
  private partnerAuthStale(seconds: number): boolean {
    const { log, config } = this.deps;
    log.debug("Entering FederationSp.partnerAuthStale().");
    const limit = Number(config.value('federation.maxPartnerAuthAgeS'));
    log.debug("Leaving FederationSp.partnerAuthStale().");
    return limit > 0 && !(seconds > 0 && Date.now() / 1000 - seconds <= limit);
  }

  private verifyIdToken(res, record, context, sentToken, checks): Promise<any> {
    const { config, errorCodes, log, stsCrypto, jsonFromB64u } = this.deps;
    log.debug("Entering FederationSp.verifyIdToken(). front=" +
              !!checks.front);
    const opened: any = this.openIdToken(res, record, sentToken,
                                         !!checks.front);
    if (opened.refused) {
      log.debug("Leaving FederationSp.verifyIdToken(). Not opened.");
      return Promise.resolve({ ok: false });
    }
    const idToken = opened.token;
    const refused = (status, code, what, why) => {
      log.debug("Entering refused(). " + code);
      errorCodes.mark(res, code);
      // error-code: none — each caller names its code, marked just above
      this.refuse(res, record, status, what, why);
      log.debug("Leaving refused().");
      return { ok: false };
    };
    log.debug("Leaving FederationSp.verifyIdToken().");
    return this.keysFor(record).then((keySet) => {
      if (!keySet.ok) {
        return refused(500, keySet.errorCode || 'STS-FED-0031',
                       'There is no key to verify the ID Token with',
                       keySet.why);
      }
      const verified = this.verifyForeignJwt(idToken, record, keySet.keys, {
        // The audience is this service's client_id at the partner, and the
        // issuer is what the relationship names. Both are checked BY
        // jwt.verify() rather than after it, so a token that fails either is
        // never parsed into anything this service acts on.
        audience: String(record.fedClientId || '') || undefined,
        // `fedPeer` is REQUIRED since 2026-09-12 (federation.js's PROTOCOLS),
        // so this is never undefined for a usable relationship — the `||
        // undefined` that let an empty one skip the issuer check is kept only
        // as the defence in depth readinessOf() already gives, and
        // verifyForeignJwt() is never reached without it. A consumer
        // provider's profile may name other spellings of the same issuer
        // beside it (#565: Google's bare host).
        issuer: consumerProviders.issuersFor(record, idToken),
        expectAlg: String(record.fedIdTokenSignedResponseAlg || '')
      });
      if (!verified.ok) {
        return refused(401, verified.errorCode || 'STS-FED-0036',
          'The ID Token did not verify', verified.why +
          '. It is checked against the keys in ' + keySet.from + ' on this ' +
          'relationship, with ' +
          'aud=' + (record.fedClientId || '(unset)') + ' and iss=' +
          (record.fedPeer || '(unset)') + '.');
      }
      const payload = verified.payload || {};
      if (typeof payload.sub !== 'string' || !payload.sub) {
        return refused(401, 'STS-FED-0195', 'The ID Token names nobody',
          'It carries no sub, which OpenID Connect Core 1.0 section 2 ' +
          'makes REQUIRED: the subject is the one thing an ID Token is ' +
          'for.');
      }
      if (typeof payload.iat !== 'number' || typeof payload.exp !== 'number') {
        return refused(401, 'STS-FED-0196', 'The ID Token has no lifetime',
          'It carries no ' + (typeof payload.iat !== 'number' ? 'iat' : 'exp') +
          ' (as a number), and OpenID Connect Core 1.0 section 2 makes both ' +
          'REQUIRED: a token without them cannot be told fresh from one ' +
          'issued at any time.');
      }
      const clientId = String(record.fedClientId || '');
      const audiences = [].concat(payload.aud || []);
      if ((audiences.length > 1 && !payload.azp) ||
          (payload.azp !== undefined && String(payload.azp) !== clientId)) {
        return refused(401, 'STS-FED-0197', 'The ID Token was issued to ' +
                                            'another party',
          payload.azp !== undefined
            ? 'Its azp is "' + String(payload.azp) + '", and this ' +
              'service\'s client_id at the partner is "' + clientId + '" ' +
              '(OpenID Connect Core 1.0 section 3.1.3.7 step 5).'
            : 'It names ' + audiences.length + ' audiences and no azp ' +
              '(OpenID Connect Core 1.0 section 3.1.3.7 step 4).');
      }
      if (this.expectsNonce(context) && payload.nonce === undefined) {
        return refused(401, 'STS-FED-0198', 'The ID Token carries no nonce',
          'This sign-in sent a nonce, and OpenID Connect Core 1.0 section ' +
          '3.1.3.7 step 11 requires the ID Token to carry it back. Without ' +
          'it nothing ties the token to this request: a token issued for ' +
          'another one would be indistinguishable.');
      }
      if (this.expectsNonce(context) &&
          !this.nonceMatches(context, payload.nonce)) {
        // The nonce check. OpenID Connect Core section 3.1.3.7 step 11, and it
        // is the check `oauth2_bcp.js` records as `enforced: 'no'` on the
        // ISSUING side because nothing there can observe a client doing it.
        // Here this service IS the client, so it does it. Neither nonce is
        // quoted (#2866): the one sent is held only as a digest, and the
        // one received is a value a log line has no use for.
        return refused(401, 'STS-FED-0039',
          'The ID Token answers a different request',
          'Its nonce is not the one this sign-in sent. A replayed ID Token ' +
          'looks exactly like this.');
      }
      // ISSUED FOR THIS SIGN-IN, NOT BEFORE IT OR AFTER NOW (#931's first
      // run, 2026-11-13: the FAPI 1.0 Advanced plan's
      // iat-is-week-in-past module). OpenID Connect Core 1.0 section
      // 3.1.3.7 step 10 lets a client reject an ID Token "issued too far
      // away from the current time" and leaves the range to it. An ID
      // Token that answers this authorization request cannot have been
      // issued before the request was made, so the range is the flow's
      // own: from when its context was stored to now, each end widened by
      // oauth2.clockSkewS, as exp is. A context with no start (none is
      // stored without one) asks only the upper end.
      const skewS = Number(config.value('oauth2.clockSkewS')) || 0;
      const nowS = Math.floor(Date.now() / 1000);
      const startedS = Math.floor(Number(context.startedAt || 0) / 1000);
      if (payload.iat > nowS + skewS ||
          (startedS > 0 && payload.iat < startedS - skewS)) {
        return refused(401, 'STS-FED-0253',
          'The ID Token was not issued for this sign-in',
          'Its iat is ' + new Date(payload.iat * 1000).toISOString() +
          (payload.iat > nowS + skewS
            ? ', in the future'
            : ', before this sign-in began (' +
              new Date(startedS * 1000).toISOString() + ')') +
          ', beyond the ' + skewS + ' seconds oauth2.clockSkewS allows. ' +
          'OpenID Connect Core 1.0 section 3.1.3.7 step 10 lets a client ' +
          'refuse a token issued too far from the current time; one older ' +
          'than the request it answers is a replay or a partner\'s clock ' +
          'gone wrong.');
      }
      let alg = '';
      try {
        alg = String((jsonFromB64u(String(idToken).split('.')[0]) || {}).alg ||
                     '');
      } catch (e) {
        log.debug("Caught in FederationSp.verifyIdToken(): " +
                  ((e && e.message) || e));
        // The header already decoded once to be verified; a token that
        // verified with a header this cannot read has no hash to check.
        alg = '';
      }
      const hashes = [
        { claim: 'c_hash', value: String(checks.code || ''),
          required: !!checks.front, what: 'code' },
        { claim: 'at_hash', value: String(checks.accessToken || ''),
          required: !!checks.front, what: 'access token' },
        // FAPI 1.0 Advanced (Part 2, sections 5.1.1 and 5.2.2.1): the
        // front-channel ID Token is a detached signature over the
        // response, `state` included, so `s_hash` is REQUIRED and is the
        // same left half of the hash under the token's algorithm. It is
        // asked only when the caller passed a state, which only a
        // 1-advanced front channel does: every other relationship ignores
        // s_hash exactly as before (#931's review).
        { claim: 's_hash', value: String(checks.state || ''),
          required: !!checks.front, what: 'state' }];
      for (let i = 0; i < hashes.length; i++) {
        const one = hashes[i];
        if (!one.value) {
          continue;
        }
        const sent = payload[one.claim];
        if (sent === undefined && !one.required) {
          continue;
        }
        const wanted = stsCrypto.idTokenHalfHash(one.value, alg);
        if (String(sent || '') !== wanted) {
          const hashCode = one.claim === 'c_hash' ? 'STS-FED-0199'
            : one.claim === 's_hash' ? 'STS-FED-0248' : 'STS-FED-0200';
          return refused(401, hashCode,
            'The ID Token does not vouch for the ' + one.what,
            (sent === undefined
              ? 'It carries no ' + one.claim + (one.claim === 's_hash'
                ? ', which FAPI 1.0 Advanced (Part 2, section 5.1.1) ' +
                  'requires of the ID Token it uses as a detached signature'
                : ', which OpenID Connect ' +
                  'Core 1.0 requires of an ID Token the authorization ' +
                  'endpoint sends beside a ' + one.what + ' (sections ' +
                  '3.2.2.10 and 3.3.2.11)')
              : 'Its ' + one.claim + ' is not the left half of the ' +
                one.what + '\'s hash under ' + (alg || 'its algorithm')) +
            ': without it a ' + one.what + ' substituted on the way here ' +
            'would be accepted as this person\'s.');
        }
      }
      res.locals.fedPartnerAuthAt = Number(payload.auth_time) || 0;
      if (this.partnerAuthStale(Number(payload.auth_time))) {
        errorCodes.mark(res, 'STS-FED-0240');
        log.debug("Leaving FederationSp.verifyIdToken(). Too old.");
        return { ok: false, answered: this.refuse(res, record,
                                                  HttpStatus.UNAUTHORIZED,
          'The sign-in was refused',
          'The partner authenticated this person too long ago.') };
      }
      log.debug("Leaving FederationSp.verifyIdToken(). Verified.");
      return { ok: true, payload: payload, jwk: verified.jwk, token: idToken };
    });
  }

  // ---------------------------------------------------------------------------
  // A VERIFIED ID TOKEN BECOMES A SIGN-IN: its claims, UserInfo's where an
  // access token and an endpoint allow (whose `sub` must be the ID Token's,
  // #930), and the session.
  // ---------------------------------------------------------------------------
  private completeOidc(req, res, record, context, verified, accessToken,
                       tokens?: any) {
    const { errorCodes, audit, log, federation } = this.deps;
    log.debug("Entering FederationSp.completeOidc().");
    const payload = verified.payload;
    const idToken = verified.token;
    // THE PARTNER'S REFRESH TOKEN (#930), sealed at once, where the
    // relationship keeps one: held for the session this sign-in starts
    // (startFederatedSession()), never in clear on a held step's context.
    const refreshToken = tokens && tokens.refresh_token &&
      federation.refreshesTokens(record) ? String(tokens.refresh_token) : '';
    const sealedRefresh = refreshToken
      ? federation.sealPartnerToken(refreshToken) : null;
    const partnerRefresh = sealedRefresh && sealedRefresh.ok
      ? { token: sealedRefresh.value, expiresIn: Number(tokens.expires_in) ||
          0, iss: String(payload.iss || ''), sub: String(payload.sub || ''),
          endpoints: context.discovered || null,
          at: FederationSp.addressOf(req),
          dpopKey: '', dpopNonce: '', dpopResourceNonce: '' }
      : null;
    // THE DPoP KEY (#931), sealed with the refresh token and nowhere else.
    // A seal that fails leaves the key unset: the next refresh ends the
    // session (STS-FED-0247) rather than presenting a bearer token. The
    // sign-in's own UserInfo still uses the key on the context.
    if (partnerRefresh &&
        FapiClient.usesDpop(FapiClient.profileOf(record)) &&
        context && FapiClient.holdsKey(context.fapiKey)) {
      // Its algorithm and, for a post-quantum key, its private bytes in
      // place of a PEM (#2694); a key sealed before then holds a PEM and
      // no `alg`, and `FapiClient.proofKeyOf()` reads it as ES256.
      const sealedKey = federation.sealPartnerToken(JSON.stringify({
        alg: String(context.fapiKey.alg || 'ES256'),
        pem: String(context.fapiKey.pem || ''),
        priv: String(context.fapiKey.priv || ''),
        jwk: context.fapiKey.jwk || {}
      }));
      if (sealedKey && sealedKey.ok) {
        partnerRefresh.dpopKey = sealedKey.value;
      }
      partnerRefresh.dpopNonce = String(context.fapiNonce || '');
    }
    const bag = {};
    Object.keys(payload).forEach((name) => {
      // The protocol's own members are not attributes about a person and must
      // not become directory attributes. `sub` is handled separately as the
      // subject; the rest are about the token.
      if (['iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'nonce', 'at_hash',
           'c_hash', 's_hash',
           'azp', 'auth_time', 'sid', 'sub', 'acr', 'amr'].indexOf(
               name) !== -1) return;
      bag[name] = payload[name];
    });
    // The partner's amr BEHIND `federated`, not instead of it — see
    // federatedAmr().
    const amr = this.federatedAmr(payload.amr);
    // What UserInfo answered, whole, for a consumer provider's profile
    // (#565), whose rules name the source a value comes from.
    let userinfo: any = undefined;
    const finish = (extra) => {
      log.debug("Entering finish().");
      // AGGREGATED AND DISTRIBUTED CLAIMS (#147, OIDC Core 5.6.2) from the
      // ID Token and UserInfo together: gathered, taken out of the bag —
      // they are references, never attributes about the person — and
      // resolved by `claims_providers.ts`, which honours a source only
      // when it names a Claims Provider THIS realm registered and its keys
      // verify it. A resolved value fills a claim the partner did not send
      // itself; a source that cannot be honoured is logged and skipped.
      const names = Object.assign({}, bag['_claim_names'] || {},
                                  (extra && extra._claim_names) || {});
      const sources = Object.assign({}, bag['_claim_sources'] || {},
                                    (extra && extra._claim_sources) || {});
      delete bag['_claim_names'];
      delete bag['_claim_sources'];
      Object.keys(extra || {}).forEach((name) => {
        if (name === '_claim_names' || name === '_claim_sources') return;
        if (bag[name] === undefined) bag[name] = extra[name];
      });
      if (Object.keys(sources).length) {
        log.debug("Leaving finish(). Resolving " +
                  Object.keys(sources).length + " claim source(s).");
        return Promise.resolve().then(() => {
          return require('../oauth-oidc/claims_providers').resolve({
            _claim_names: names, _claim_sources: sources });
        }).then((resolved) => {
          Object.keys(resolved.claims || {}).forEach((name) => {
            if (bag[name] === undefined) bag[name] = resolved.claims[name];
          });
          return finish(null);
        }, (e) => {
          log.warn(errorCodes.tag('STS-OAUTH-0683') + 'federation: the ' +
                   'claim sources ' + record.fedId + ' sent could not be ' +
                   'resolved: ' + ((e && e.message) || e));
          return finish(null);
        });
      }
      log.debug("Leaving finish().");
      // A CONSUMER PROVIDER'S READING (#565): the profile's claims over
      // the bag, the address unverified unless it says otherwise, and the
      // provider's MFA claim believed only where the profile trusts it.
      // The subject stays the ID Token's `sub`, which OpenID Connect Core
      // section 5.7 makes the only stable one, whatever a profile says.
      const reading = this.consumerReading(record,
        { id_token: payload, userinfo: userinfo,
          form: this.formSourceOf(record, context) }, bag,
        String(payload.sub || ''), amr, String(payload.acr || ''));
      // The key that verified the ID Token is checked for revocation here,
      // on the one path into the sign-in, whether or not UserInfo was asked.
      return this.signerStillAccepted(req, res, record, () => {
        return this.completeSignIn(req, res, record, {
          subject: String(payload.sub || ''), bag: reading.bag,
          amr: reading.amr,
          // `iss` + `sub` — OpenID Connect Core section 5.7's stable
          // identifier (#109). `iss` has been checked against fedPeer.
          issuer: String(payload.iss || record.fedPeer || ''),
          // THE PARTNER'S SESSION (#167): the `sid` its Back-Channel and
          // Front-Channel logouts will name, and the ID Token itself where
          // this relationship will send it back as id_token_hint — kept
          // only while fedEndSessionUrl is set, because a signed statement
          // about the person is not something to hold for no reason.
          sid: String(payload.sid || ''),
          idToken: String(record.fedEndSessionUrl || '').trim()
            ? String(idToken) : '',
          acr: reading.acr,
          signer: FederationSp.signerOf('jwk', verified.jwk),
          partnerRefresh: partnerRefresh,
          returnTo: this.fromContext(context).returnTo,
          connect: this.fromContext(context).connect,
          application: this.fromContext(context).application,
          authnPending: this.fromContext(context).authnPending
        });
      }, verified.jwk);
    };
    // fedUserinfo off (#931's third run): the ID Token's claims are the
    // whole answer, whatever the discovery document names. UserInfo is a
    // relying party's to ask (OpenID Connect Core 1.0 section 5.3).
    if (!accessToken || !String(record.fedUserinfoUrl || '').trim() ||
        !federation.asksUserinfo(record)) {
      log.debug("Leaving FederationSp.completeOidc(). No UserInfo call.");
      return finish(null);
    }
    log.debug('completeOidc(): asking the partner\'s UserInfo endpoint as ' +
              'well.');
    return this.userinfoFetch(record, accessToken,
                              context && context.fapiKey,
                              // UserInfo's own nonce, never the authorization
                              // server's (RFC 9449 section 9): the first call
                              // sends none and is told one if it must.
                              context && context.fapiResourceNonce)
      .then((fetched) => {
        if (partnerRefresh && fetched.nonce) {
          partnerRefresh.dpopResourceNonce = fetched.nonce;
        }
        const answer = fetched.answer;
        // A SIGNED OR ENCRYPTED UserInfo response (#930, Core 5.3.2) is a JWT
        // rather than JSON: verified against the partner's keys, and its
        // claims taken as the JSON answer's would be.
        return (answer.ok ? this.userinfoClaims(record, answer)
                          : Promise.resolve(null)).then((claims) => {
          return Object.assign({}, answer, {
            json: claims,
            ok: !!claims && answer.ok,
            why: answer.ok && !claims
              ? 'its answer is neither JSON nor a JWT that verifies against ' +
                'the partner\'s keys' : answer.why });
        });
      }).then((answer) => {
      if (!answer.ok || !answer.json) {
        // NOT a failure of the sign-in. The ID Token has already verified and
        // named the person; UserInfo adds attributes. Failing the whole
        // sign-in because an optional second call did not answer would be the
        // wrong trade, and the warning is what says the attributes are
        // missing.
        log.warn('federation: UserInfo at ' + answer.url + ' did not ' +
            'answer ' +
            'for ' +
                 record.fedId + ' (' + answer.why + '). The sign-in STANDS ' +
                 'on the ID Token, which has already verified — what is ' +
                 'lost is whatever attributes that endpoint would have ' +
                 'added.');
        // Not a refusal, so no response carries it: the sign-in goes on. The
        // row names the relationship and the reason, never the access token.
        audit.failure('STS-FED-0040', {
          protocol: 'Federation', channel: 'http', target: record.fedId,
          summary: 'the optional UserInfo request for the federation ' +
                   'relationship ' +
                   record.fedId + ' failed (' + answer.why + '); the ' +
                   'sign-in continued on the verified ID Token without ' +
                   'those attributes',
          outcome: 'error',
          detail: { cause: answer.errorCode || 'STS-FED-0056' }
        });
        return finish(null);
      }
      // THE SUBJECT UserInfo ANSWERS FOR (#930). OpenID Connect Core 1.0
      // section 5.3.2: "The sub Claim in the UserInfo Response MUST be
      // verified to exactly match the sub Claim in the ID Token; if they do
      // not match, the UserInfo Response values MUST NOT be used." The
      // sign-in is REFUSED rather than finished without them, because a
      // mismatch is not an endpoint that failed to answer — it is an access
      // token that belongs to somebody else, substituted between the two
      // calls, and the ID Token beside it is no longer evidence of anything
      // this service can account for.
      if (String(answer.json.sub || '') !== String(payload.sub || '')) {
        log.debug("Leaving FederationSp.completeOidc(). Another subject.");
        errorCodes.mark(res, 'STS-FED-0202');
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'UserInfo answered for ' +
                                             'somebody else',
          'The ID Token names sub "' + String(payload.sub || '') + '" and ' +
          'the partner\'s UserInfo endpoint answered for sub "' +
          String(answer.json.sub || '') + '". OpenID Connect Core 1.0 ' +
          'section 5.3.2 requires them to be identical.');
      }
      log.debug("Leaving FederationSp.completeOidc(). UserInfo added " +
                Object.keys(answer.json).length + ' member(s).');
      userinfo = answer.json;
      const extra = {};
      Object.keys(answer.json).forEach((name) => {
        if (name === 'sub') return;
        extra[name] = answer.json[name];
      });
      return finish(extra);
    });
  }

  // ---------------------------------------------------------------------------
  // PLAIN OAUTH 2.0, WHICH IS A DIFFERENT PROTOCOL AND NOT OIDC WITH A FLAG.
  //
  // There is no ID Token, so there is no artifact that says who signed in. Two
  // shapes are supported and the difference between them is the whole reason
  // this protocol is listed separately:
  //
  //   * A JWT ACCESS TOKEN. Verified exactly as an ID Token is — and this is
  //     the ONLY place in this service where an access token from somebody else
  //     is verified. Its claims become the bag.
  //   * AN OPAQUE ACCESS TOKEN plus a userinfo-shaped endpoint. The token is a
  //     bearer credential this service presents; whatever the endpoint answers
  //     is the bag.
  //
  // **NEITHER IS AUTHENTICATION IN THE SENSE OIDC MEANS**, and this service
  // says so on the page rather than pretending otherwise. An access token says
  // a client was authorized, not that a person signed in just now, and the
  // whole of "why you should not use OAuth 2.0 for authentication" lives in
  // that gap. Supporting it anyway is right for a mock — plenty of real
  // deployments do it, and being able to exercise one is the point — but doing
  // it silently would be this repository teaching the mistake.
  // ---------------------------------------------------------------------------
  private finishOauth2(req, res, record, context, tokens) {
    const { fedHttp, errorCodes, log, xmlEscape } = this.deps;
    log.debug("Entering FederationSp.finishOauth2().");
    const accessToken = String(tokens.access_token || '');
    if (!accessToken) {
      log.debug("Leaving FederationSp.finishOauth2(). No access token.");
      errorCodes.mark(res, 'STS-FED-0029');
      log.debug("Leaving FederationSp.finishOauth2().");
      return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                         'The partner returned no access ' +
                                           'token',
        'The token response carried ' + Object.keys(tokens).join(', ') + '.');
    }
    log.warn('federation: ' + record.fedId + ' is a plain OAuth 2.0 ' +
             'relationship, so this sign-in rests on an ACCESS TOKEN rather ' +
             'than on an ID Token. An access token says a client was ' +
             'authorized, not that this person signed in just now — see ' +
             'federation/CLAUDE.md. It is supported because real deployments ' +
             'do it.');
    // A JWE ACCESS TOKEN (#168) is refused by name rather than taken for an
    // opaque one: a plain OAuth 2.0 relationship holds no decryption key, and
    // sending an encrypted token to the userinfo endpoint instead would hide
    // that the partner is configured for something this relationship is not.
    if (accessToken.split('.').length === 5) {
      errorCodes.mark(res, 'STS-FED-0141');
      log.debug("Leaving FederationSp.finishOauth2(). A JWE access token.");
      return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                         'The access token is encrypted',
        'The partner returned a JWE where a plain OAuth 2.0 relationship ' +
        'reads a signed JWT or an opaque token. This relationship holds no ' +
        'decryption key — an OpenID Connect relationship does, for its ' +
        'ID Token.');
    }
    const looksLikeJwt = accessToken.split('.').length === 3;
    const useUserinfo = !looksLikeJwt ||
      !String(record.fedJwks || record.fedJwksUri || '').trim();

    if (!useUserinfo) {
      log.debug("Leaving FederationSp.finishOauth2().");
      return this.keysFor(record).then((keySet) => {
        if (!keySet.ok) {
          errorCodes.mark(res, keySet.errorCode || 'STS-FED-0031');
          return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                             'There is no key to verify ' +
                                          'the access token with',
                        keySet.why);
        }
        const verified = this.verifyForeignJwt(accessToken, record,
                                               keySet.keys, {
          issuer: String(record.fedPeer || '') || undefined
        });
        if (!verified.ok) {
          errorCodes.mark(res, verified.errorCode || 'STS-FED-0036');
          return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                             'The access token did not ' +
                                               'verify',
                        verified.why);
        }
        const payload = verified.payload;
        // RFC 9068 SECTION 4 (#2980): the signature and the issuer are steps
        // 2 and 3; step 1 (the header's type) and step 4 (an audience naming
        // THIS relationship) were missing, so a token the partner minted for
        // any of its other APIs signed a person in here.
        const refusal = FederationSp.accessTokenRefusal(accessToken, payload,
                                                        record);
        if (refusal) {
          // error-code: none — accessTokenRefusal()'s, one of 0272-0274
          errorCodes.mark(res, refusal.errorCode);
          return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                             refusal.title, refusal.why);
        }
        const bag = {};
        Object.keys(payload).forEach((name) => {
          if (['iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'client_id', 'scope',
               'sub',
               'token_type', 'cnf'].indexOf(name) !== -1) return;
          bag[name] = payload[name];
        });
        // A consumer provider's profile reads the token and its response
        // (#565); an enterprise relationship keeps the token's `sub`.
        const reading = this.consumerReading(record,
          { access_token: payload, token: tokens }, bag,
          String(payload.sub || ''), this.federatedAmr([]), '');
        if (!reading.subject) {
          errorCodes.mark(res, 'STS-FED-0177');
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                             'The partner named nobody',
            'The access token verified, and the rule that names the person ' +
            'in it found nothing.');
        }
        log.debug("Leaving FederationSp.finishOauth2(). A verified JWT " +
                  'access token.');
        return this.signerStillAccepted(req, res, record, () => {
          return this.completeSignIn(req, res, record, {
            subject: reading.subject, bag: reading.bag,
            issuer: String(payload.iss || record.fedPeer || ''),
            amr: reading.amr,
            acr: reading.acr,
            signer: FederationSp.signerOf('jwk', verified.jwk),
            returnTo: this.fromContext(context).returnTo,
            connect: this.fromContext(context).connect,
            application: this.fromContext(context).application,
            authnPending: this.fromContext(context).authnPending
          });
        }, verified.jwk);
      });
    }

    if (!String(record.fedUserinfoUrl || '').trim()) {
      log.debug("Leaving FederationSp.finishOauth2(). Opaque token and no " +
                'userinfo endpoint.');
      errorCodes.mark(res, 'STS-FED-0041');
      log.debug("Leaving FederationSp.finishOauth2().");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'There is no way to learn who ' +
                                           'this is',
        'The partner returned an ' + (looksLikeJwt ? 'access token this ' +
        'relationship has no keys to ' +
        'verify' : 'OPAQUE access token') + ', and no fedUserinfoUrl ' +
        'is configured. A plain OAuth 2.0 relationship needs one or the ' +
        'other: an access token that cannot be read and cannot be exchanged ' +
        'for a profile names nobody.');
    }
    log.debug("Leaving FederationSp.finishOauth2().");
    const asked: Promise<any> =
      consumerProviders.adapts(record, 'query-access-token')
        ? this.queryTokenProfile(record, accessToken)
        : fedHttp.fetchJson(record, 'fedUserinfoUrl',
                            { method: 'GET', bearer: accessToken });
    return asked.then((answer) => {
      if (!answer.ok || !answer.json) {
        log.debug("Leaving FederationSp.finishOauth2(). The userinfo call " +
                  'failed.');
        errorCodes.mark(res, answer.errorCode || 'STS-FED-0056');
        return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                           'The partner would not say who ' +
                                             'this is',
          'The request to ' + answer.url + ' failed: ' + answer.why + '. ' +
          'Unlike the OIDC case, this call is NOT optional here — it is the ' +
          'only thing that names the person, because a plain OAuth 2.0 flow ' +
          'issues no ID Token.');
      }
      const profile = answer.json;
      const bag = {};
      Object.keys(profile).forEach((name) => {
        if (name === 'sub') return;
        bag[name] = profile[name];
      });
      log.debug("Leaving FederationSp.finishOauth2(). " +
                'The profile endpoint answered.');
      return this.emailsFor(record, accessToken).then((emails) => {
        log.debug("Entering the profile answer's continuation.");
        // THE SUBJECT. A consumer provider's profile names it (#565); an
        // enterprise relationship takes `fedSubjectClaim` where one is set,
        // and otherwise what this service has always taken: `sub`, then
        // `id`, then `user_id`.
        const claim = String(record.fedSubjectClaim || '').trim();
        const named = claim
          ? consumerProviders.readPath(profile, claim) : undefined;
        const fallback = claim
          ? ((typeof named === 'string' || typeof named === 'number')
              ? String(named) : '')
          : String(profile.sub || profile.id || profile.user_id || '');
        const reading = this.consumerReading(record,
          { userinfo: profile, emails: emails, token: tokens }, bag,
          fallback, this.federatedAmr([]), '');
        if (!reading.subject) {
          errorCodes.mark(res, 'STS-FED-0177');
          log.debug("Leaving the profile answer's continuation. No subject.");
          return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                             'The partner named nobody',
            'The profile endpoint answered, and ' +
            (claim ? 'fedSubjectClaim (' + xmlEscape(claim) + ')'
                   : record.fedProvider
                     ? 'the ' + xmlEscape(String(record.fedProvider)) +
                       ' profile\'s subject rule'
                     : 'none of sub, id and user_id') +
            ' found a value in it. A sign-in with no stable subject could ' +
            'not be linked to anybody.',
            { rows: this.bagRows(bag) });
        }
        log.debug("Leaving the profile answer's continuation.");
        return this.completeSignIn(req, res, record, {
          subject: reading.subject,
          // No token names an issuer here: the relationship's partner is the
          // one whose profile endpoint answered.
          issuer: String(record.fedPeer || ''),
          bag: reading.bag, amr: reading.amr, acr: reading.acr,
          // No signature was verified on a profile endpoint's answer.
          signer: FederationSp.signerOf('none'),
          returnTo: this.fromContext(context).returnTo,
          connect: this.fromContext(context).connect,
          application: this.fromContext(context).application,
          authnPending: this.fromContext(context).authnPending
        });
      });
    });
  }

  // ---------------------------------------------------------------------------
  // THE SECOND PROFILE ENDPOINT (#565): GitHub's `/user/emails`, the one place
  // that provider says which of a person's addresses is theirs and verified.
  // Asked only for a relationship whose provider profile reads the `emails`
  // source, with the same access token, through `fedEmailsUrl` — the fourth
  // diallable attribute, argued in federation_http.ts. A failure costs the
  // address and never the sign-in: the person is already named by the profile
  // endpoint, and the profile's `email` rule then finds nothing, so no
  // address is written rather than an unverified one.
  // Answers the parsed answer, or undefined.
  // ---------------------------------------------------------------------------
  private emailsFor(record, accessToken): Promise<any> {
    const { fedHttp, audit, log } = this.deps;
    log.debug("Entering FederationSp.emailsFor().");
    const profile = consumerProviders.profileFor(record.fedProvider);
    if (!consumerProviders.reads(profile, 'emails') ||
        !String(record.fedEmailsUrl || '').trim()) {
      log.debug("Leaving FederationSp.emailsFor(). Not asked.");
      return Promise.resolve(undefined);
    }
    log.debug("Leaving FederationSp.emailsFor(). Asking.");
    return fedHttp.fetchJson(record, 'fedEmailsUrl',
                             { method: 'GET', bearer: accessToken })
      .then(function (answer: any): any {
        if (!answer.ok || answer.json == null) {
          log.warn('federation: the address endpoint ' + answer.url + ' did ' +
                   'not answer for ' + record.fedId + ' (' + answer.why +
                   '). The sign-in goes on without an address.');
          audit.failure('STS-FED-0176', {
            protocol: 'Federation', channel: 'http', target: record.fedId,
            summary: 'the address request for the federation relationship ' +
                     record.fedId + ' failed (' + answer.why + '); the ' +
                     'sign-in continued without an address',
            outcome: 'error',
            detail: { cause: answer.errorCode || 'STS-FED-0056' }
          });
          return undefined;
        }
        return answer.json;
      });
  }

  // ---------------------------------------------------------------------------
  // A CONSUMER PROVIDER'S READING OF A SIGN-IN (#565), and nothing at all for
  // an enterprise relationship, whose subject, bag and authentication context
  // pass through exactly as before.
  //
  // For a consumer one, `consumer_providers.ts` reads the profile's rules
  // against the sources in hand: the subject (where the protocol lets a
  // profile name it — never an ID Token's), the named claims over the raw
  // bag, and `email_verified`, false unless the provider's own statement says
  // true. THE PROVIDER'S AUTHENTICATION CONTEXT IS BELIEVED ONLY WHERE THE
  // PROFILE TRUSTS IT (the risk design's decision 2): otherwise the session
  // claims `federated` and nothing more, so a provider asserting `mfa` or
  // `hwk` satisfies no step-up here, and what it claimed is kept on the bag
  // as `provider_amr` / `provider_acr` for the record.
  // ---------------------------------------------------------------------------
  private consumerReading(record, sources, bag, subject, amr, acr) {
    const { log } = this.deps;
    log.debug("Entering FederationSp.consumerReading().");
    const profile = consumerProviders.profileFor(record.fedProvider);
    if (!profile) {
      log.debug("Leaving FederationSp.consumerReading(). Enterprise.");
      return { subject: subject, bag: bag, amr: amr, acr: acr };
    }
    const read = consumerProviders.extract(profile, sources, bag);
    const out = read.bag;
    const claimed = (amr || []).filter(function (one) {
      return one !== 'federated';
    });
    if (claimed.length) out.provider_amr = claimed.join(' ');
    if (acr) out.provider_acr = acr;
    log.debug("Leaving FederationSp.consumerReading(). " + profile.id);
    return {
      // A profile that names the subject is authoritative: nothing found is
      // nobody, never a guess (STS-FED-0177 at the caller).
      subject: record.fedProtocol === 'oidc' ? subject
        : (read.subject || (profile.subject ? '' : subject)),
      bag: out,
      amr: this.federatedAmr(read.mfa),
      acr: read.mfa.length ? 'mfa' : ''
    };
  }

  // ---------------------------------------------------------------------------
  // The endpoint itself. GET and POST, because a SAML Response arrives by POST,
  // a WS-Federation one by POST, an OAuth redirect by GET and an OIDC form_post
  // by POST — and which one it is depends on the relationship rather than on
  // the method.
  // ---------------------------------------------------------------------------
  private consume(req, res, opened?) {
    const { federation, errorCodes, log, xmlEscape, baseUrlOf } = this.deps;
    log.debug("Entering the federation assertion consumer service. id=" +
              req.params.id);
    if (!this.enabled()) {
      errorCodes.mark(res, 'STS-FED-0001');
      // The shared error page since #1327, with the 404 it always had; it
      // records nothing, as before.
      // error-code: none — marked on the line above
      this.refusalPage(res, null, HttpStatus.NOT_FOUND, 'Federation is off',
                       'federation.enabled is off.');
      log.debug("Leaving the assertion consumer service. Federation is off.");
      return;
    }
    const id = String(req.params.id || '');
    const record = federation.get(id);
    // An ssf relationship (#374) has no assertion consumer service.
    if (!record || record.fedRole !== 'service-provider' ||
        !federation.signsIn(record)) {
      errorCodes.mark(res, 'STS-FED-0002');
      // The relationship the address named is shown as data, though there
      // is none of that name to record the refusal on (#1327).
      // error-code: none — marked on the line above
      this.refusalPage(res, { fedId: id }, HttpStatus.NOT_FOUND,
                       'No such assertion consumer service',
                       'There is no service-provider-side relationship ' +
                       'called "' + id + '".');
      log.debug("Leaving the assertion consumer service. No such " +
                'relationship.');
      return;
    }
    if (federation.categoryOf(record) === 'consumer' &&
        !federation.consumerProvidersOn()) {
      errorCodes.mark(res, 'STS-FED-0175');
      log.debug("Leaving FederationSp.consume(). Consumer providers are off.");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
                         'Consumer providers are off here',
        'This relationship is a consumer or social provider, and this ' +
        'realm has federation.consumerProviders off. A response for it is ' +
        'refused without being looked at.');
    }
    if (!federation.isUsable(record)) {
      errorCodes.mark(res,
                      federation.isEnabled(record) ? 'STS-FED-0006' :
                      'STS-FED-0005');
      log.debug("Leaving FederationSp.consume().");
      return this.refuse(res, record, HttpStatus.FORBIDDEN,
                         'That relationship is not usable',
        federation.isEnabled(record)
          ? 'It is enabled but not fully configured: ' +
            federation.readinessOf(record).missing.join(', ') + ' still to set.'
          : 'It is disabled. A response arriving for a disabled relationship ' +
            'is refused without being looked at — which is what disabling is ' +
            'for.');
    }
    // A repeat is refused before anything reads a parameter; a JARM answer
    // re-entering with its claims (`opened`) was counted when it arrived.
    if (!opened && this.refusedRepeat(req, res, record)) {
      log.debug("Leaving FederationSp.consume(). A repeated parameter.");
      return undefined;
    }
    // A FRAGMENT-ENCODED RESPONSE (#930) reaches this server as a GET with
    // nothing on it: the browser keeps the fragment. A relationship that
    // chose the fragment mode is answered with the page that posts it here.
    if (!opened && this.awaitsFragment(req, record)) {
      log.debug("Leaving FederationSp.consume(). The fragment page.");
      return this.fragmentPage(req, res, record);
    }
    // JARM (#931), before the cell relay below reads `state`. A
    // message-signing response may carry only `response`; the state that
    // names the cell is inside the JWT. openJarm() relays on that state,
    // verifies, and re-enters with the claims as parameters. The route
    // wrappers pass only (req, res), so `opened` is never Express's next.
    if (!opened && FapiClient.usesJarm(FapiClient.profileOf(record))) {
      // paramsOf() builds a plain object; the query and form names are data.
      const raw: any = this.paramsOf(req);
      if (raw.response) {
        log.debug("Leaving FederationSp.consume(). Opening the JARM " +
                  "response.");
        return this.openJarm(req, res, record, raw);
      }
      // THE SIGNED ANSWER IS THE PROFILE (JARM, which FAPI 2.0 Message
      // Signing requires): one that arrives in plain parameters is refused rather
      // than read as another profile's. A partner's plain `error` still
      // falls through, to be reported as its refusal.
      if (raw.code || raw.id_token || raw.access_token) {
        errorCodes.mark(res, 'STS-FED-0246');
        log.debug("Leaving FederationSp.consume(). Not signed.");
        return this.refuse(res, record, HttpStatus.UNAUTHORIZED,
                           'The response is not signed',
                           'This relationship uses message signing, so the ' +
                           'partner answers with a signed response and ' +
                           'nothing else is taken.');
      }
    }
    const params = opened || this.paramsOf(req);
    // THE FLOW'S CELL (#98 D10), before the response is verified or anything
    // in it spent: a partner's answer names the context this service stored
    // when the flow began — RelayState, the fedctx on SAML 1.1's TARGET
    // (#2979; on the query, from a flow begun before it), wctx or state —
    // and that context is held only by the cell that stamped it. A
    // browser pinned elsewhere was placed at the edge already; this is the
    // one that was not. An unsolicited response names nothing and is served
    // here.
    const named: any = params;
    const flowHandle = String(named.RelayState ||
      this.saml11HandleOf(baseUrlOf(req), record, named) ||
      named.fedctx || named.wctx || named.state || '');
    if (cellPlacement.relayIfElsewhere(req, res, flowHandle,
                                       'a federation partner\'s response')) {
      log.debug("Leaving FederationSp.consume(). Relayed to the cell that " +
                "holds the flow.");
      return undefined;
    }
    // THIS FLOW'S COOKIE GOES WITH WHATEVER IS ANSWERED NOW (#2139), success
    // or refusal; here, after the relay, because only this cell holds the
    // context that names it.
    this.releaseFlowCookieAtAnswer(req, res, flowHandle);
    try {
      if (record.fedProtocol === 'saml2') {
        log.debug("Leaving FederationSp.consume().");
        return this.consumeSamlResponse(req, res, record, params, '2.0');
      }
      if (record.fedProtocol === 'saml11') {
        log.debug("Leaving FederationSp.consume().");
        return this.consumeSamlResponse(req, res, record, params, '1.1');
      }
      if (record.fedProtocol === 'wsfed') {
        log.debug("Leaving FederationSp.consume().");
        return this.consumeWsFedResponse(req, res, record, params);
      }
      // An OP discovered through a federation (#134) is resolved again —
      // from the resolution cache, as a rule — so the code is redeemed at,
      // and the ID Token verified against, what its chain vouches for NOW.
      const rp = this.deps.oidfedRp();
      if (rp.isFederated(record)) {
        log.debug("Leaving FederationSp.consume(). Resolving the OP.");
        return rp.effectiveRecord(req, record).then((got) => {
          if (!got.ok) {
            // error-code: none — the resolution's own code, in got.code
            errorCodes.mark(res, String(got.code || 'STS-FED-0148'));
            return this.refuse(res, record, HttpStatus.BAD_GATEWAY,
                               'The OpenID Provider could ' +
                               'not be trusted', xmlEscape(String(got.why)));
          }
          return this.consumeOauthResponse(req, res, got.record, params);
        }).catch((e) => {
          log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' + id +
                    ' threw while resolving its OP: ' +
                    (e && e.stack ? e.stack : e));
          errorCodes.mark(res, 'STS-FED-0042');
          return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                             'This service failed while ' +
                             'reading the response', xmlEscape(String(
                               (e && e.message) || e)));
        });
      }
      log.debug("Leaving FederationSp.consume().");
      return this.consumeOauthResponse(req, res, record, params);
    } catch (e) {
      // Every branch above can throw on a malformed document, and a throw here
      // reaches express's error handler as a 500 with a stack trace in it. This
      // catches it into the same refusal page every other failure draws, so
      // that the relationship records what happened and the person sees a
      // sentence.
      log.error(errorCodes.tag('STS-FED-0042') + 'federation: ' + id + ' ' +
          'threw while consuming a response: ' + e.stack);
      errorCodes.mark(res, 'STS-FED-0042');
      log.debug("Leaving FederationSp.consume().");
      return this.refuse(res, record, HttpStatus.INTERNAL_SERVER_ERROR,
                         'This service failed while ' +
                                      'reading the response',
                    e.message);
    }
  }

  // ---------------------------------------------------------------------------
  // GET /federation/metadata/{id} — THIS SERVICE'S OWN SAML metadata for one
  // partner.
  //
  // It is per relationship for the reason `ourEntityId()` is: this service
  // calls itself something different to every partner, so one document naming
  // one entityID would be wrong for all but the first.
  //
  // It is UNSIGNED, and that is worth saying rather than leaving to be noticed.
  // `/saml2/metadata/{sp}` — the identity-provider side — IS signed, because a
  // service provider configuring its trust in this service has something to
  // gain from checking who wrote the document. Here the situation is reversed:
  // the partner is being told where to send things and which certificate we
  // sign requests with, and a signature over that made by the very key in
  // question proves nothing they did not already have to trust.
  // ---------------------------------------------------------------------------
  private metadataEndpoint(req, res) {
    const {
      config, federation, errorCodes, log, logArtifact, STS, xmlEscape,
      baseUrlOf
    } = this.deps;
    log.debug("Entering the federation metadata endpoint. id=" + req.params.id);
    const id = String(req.params.id || '');
    const record = federation.get(id);
    if (!record || record.fedRole !== 'service-provider' ||
        (record.fedProtocol !== 'saml2' && record.fedProtocol !== 'saml11' &&
         record.fedProtocol !== 'wsfed')) {
      errorCodes.mark(res, 'STS-FED-0003');
      res.status(HttpStatus.NOT_FOUND).type('html').send(this
        .page('No such metadata',
        '<h1>No metadata here</h1><p>There is no SAML or WS-Federation ' +
        'service-provider-side relationship called ' +
        '<code>' + xmlEscape(id) + '</code>. An OpenID Connect ' +
        'relationship publishes its encryption key at ' +
        federation.PATHS.jwks + '/{id} instead, and a plain OAuth 2.0 one ' +
        'publishes nothing — what a partner needs for those is on <a ' +
        'href="' + BASE_PATH + '">' + BASE_PATH + '</a>.</p>'));
      log.debug("Leaving the federation metadata endpoint. Not a SAML " +
                'or WS-Federation relationship.');
      return;
    }
    const base = baseUrlOf(req);
    // THE KEY A PARTNER ENCRYPTS TO (#168): saml-metadata-2.0-os section
    // 2.4.1.1's KeyDescriptor use="encryption", with the EncryptionMethods
    // this relationship accepts and nothing else. SAML 1.1 has no encryption
    // construct and publishes none.
    const encryption = record.fedProtocol === 'saml11' ? ''
      : this.deps.fedEncryption.keyDescriptorOf(record);
    if (record.fedProtocol === 'wsfed') {
      return this.wsfedMetadata(req, res, record, base, encryption);
    }
    // The XML signing key (#42, D2): what this service signs its outbound
    // AuthnRequests with — the PINNED xml key where the realm signs with one
    // (#263), since `STS.xmlSigner` is what signs them then.
    const signer = STS.xmlSigner;
    // Its certificate, its chain and the service Root (#1064):
    // helpers.xmlSignerKeyInfo(), the one writer of a signer's X509Data.
    const signingKeyInfo = helpers.xmlSignerKeyInfo(
      signer && signer.pinned ? signer : STS.xml);
    const xml = '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<md:EntityDescriptor xmlns:md="' + NS_MD + '" ' +
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ' +
        'entityID="' + xmlEscape(this.ourEntityId(base, record)) + '">' +
      '<md:SPSSODescriptor AuthnRequestsSigned="' +
        (federation.boolOf(record.fedSignRequest, false) ? 'true' : 'false') +
      '" ' +
        'WantAssertionsSigned="true" protocolSupportEnumeration="' +
        (record.fedProtocol === 'saml11' ? NS_SAMLP11 : NS_SAMLP) +
      '"><md:KeyDescriptor ' +
      'use="signing"><ds:KeyInfo>' + signingKeyInfo +
      '</ds:KeyInfo></md:KeyDescriptor>' +
      encryption +
      // `federation.spNameIdFormat` since 2026-09-12; the literal before it is
      // the setting's default. THE SINGLE LOGOUT SERVICE (#167), on the
      // two bindings a partner's LogoutRequest and LogoutResponse are
      // accepted on — SAML 2.0 only:
      // SAML 1.1 defines no logout, so its SPSSODescriptor names none.
      // saml-metadata-2.0-os section 2.4.2 puts it before NameIDFormat.
      (record.fedProtocol === 'saml2'
        ? '<md:SingleLogoutService Binding="' + BINDING_REDIRECT + '" ' +
          'Location="' + xmlEscape(this.sloUrl(base, record)) + '"/>' +
          '<md:SingleLogoutService Binding="' + BINDING_POST + '" ' +
          'Location="' + xmlEscape(this.sloUrl(base, record)) + '"/>'
        : '') +
      '<md:NameIDFormat>' +
      xmlEscape(String(config.value('federation.spNameIdFormat') || '')) +
        '</md:NameIDFormat>' +
      '<md:AssertionConsumerService Binding="' + BINDING_POST + '" ' +
        'Location="' + xmlEscape(this.acsUrl(base, record)) + '" index="0" ' +
      'isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>';
    logArtifact('federation service provider metadata', 'as served', xml);
    // no-store for the reason every document carrying this service's key gets
    // it: in development mode the signing key is regenerated on every start, so
    // a cached copy describes a key that no longer exists.
    res.type('application/samlmetadata+xml')
       .set('Cache-Control', 'no-store')
       .send(xml);
    log.debug("Leaving the federation metadata endpoint.");
  }

  // ---------------------------------------------------------------------------
  // A WS-FEDERATION RELYING PARTY'S METADATA (#168): WS-Federation 1.2
  // section 3.1's document — an EntityDescriptor holding a RoleDescriptor of
  // type fed:ApplicationServiceType, with the PassiveRequestorEndpoint the
  // partner sends a wresult to and, since #168, the key it encrypts the
  // token to. It is what AD FS imports a relying party from. Unsigned, for
  // the SAML document's reason above.
  //
  // **fed:ApplicationServiceEndpoint IS REQUIRED, AND WAS MISSING UNTIL
  // #188 (2026-09-24).** WS-Federation 1.2's schema gives
  // ApplicationServiceType a sequence of ApplicationServiceEndpoint
  // (minOccurs 1), SingleSignOutNotificationEndpoint and
  // PassiveRequestorEndpoint, so a document holding only the last is invalid
  // against the published schema and a validating importer refuses it — which
  // tests/protocol/sts_xml_schema_validation.js found. Both name the one
  // address this relationship has, as AD FS's own relying-party documents do.
  // ---------------------------------------------------------------------------
  private wsfedMetadata(req, res, record, base, encryption) {
    const { log, logArtifact, xmlEscape } = this.deps;
    log.debug("Entering FederationSp.wsfedMetadata().");
    const fed = 'http://docs.oasis-open.org/wsfed/federation/200706';
    const endpoint = '<wsa:EndpointReference ' +
      'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' +
      xmlEscape(this.acsUrl(base, record)) +
      '</wsa:Address></wsa:EndpointReference>';
    const xml = '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<md:EntityDescriptor xmlns:md="' + NS_MD + '" ' +
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ' +
        'entityID="' + xmlEscape(this.ourEntityId(base, record)) + '">' +
      '<md:RoleDescriptor ' +
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ' +
        'xmlns:fed="' + fed + '" xsi:type="fed:ApplicationServiceType" ' +
        'protocolSupportEnumeration="' + fed + '">' + encryption +
      '<fed:ApplicationServiceEndpoint>' + endpoint +
        '</fed:ApplicationServiceEndpoint>' +
      '<fed:PassiveRequestorEndpoint>' + endpoint +
        '</fed:PassiveRequestorEndpoint>' +
      '</md:RoleDescriptor></md:EntityDescriptor>';
    logArtifact('federation WS-Federation relying party metadata', 'as served',
                xml);
    res.type('application/samlmetadata+xml')
       .set('Cache-Control', 'no-store')
       .send(xml);
    log.debug("Leaving FederationSp.wsfedMetadata().");
  }

  // ---------------------------------------------------------------------------
  // GET /federation/jwks/{id} — AN OPENID CONNECT RELATIONSHIP'S KEY (#168),
  // `use: enc`, what the partner registers as this relying party's `jwks` or
  // `jwks_uri` to encrypt its ID Token to (OpenID Connect Registration section
  // 2). The current key only: a rotated-out key still decrypts through its
  // grace period, and a partner is never TOLD to encrypt to it. `no-store`,
  // as every document carrying a key is.
  // ---------------------------------------------------------------------------
  private jwksEndpoint(req, res) {
    const { federation, errorCodes, fedEncryption, log, xmlEscape } =
      this.deps;
    log.debug("Entering the federation JWKS endpoint. id=" + req.params.id);
    const id = String(req.params.id || '');
    const record = federation.get(id);
    if (!record || record.fedRole !== 'service-provider' ||
        record.fedProtocol !== 'oidc') {
      errorCodes.mark(res, 'STS-FED-0146');
      res.status(HttpStatus.NOT_FOUND).type('html').send(this
        .page('No such key set',
        '<h1>No key set here</h1><p>There is no OpenID Connect ' +
        'service-provider-side relationship called <code>' + xmlEscape(id) +
        '</code>. A SAML 2.0 or WS-Federation relationship publishes its ' +
        'encryption key in its metadata at ' + METADATA_PATH + '/{id}.</p>'));
      log.debug("Leaving the federation JWKS endpoint. Not OIDC.");
      return;
    }
    const jwk = fedEncryption.publicJwkOf(record);
    res.status(HttpStatus.OK).type('application/jwk-set+json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify({ keys: jwk ? [jwk] : [] }));
    log.debug("Leaving the federation JWKS endpoint. " + (jwk ? jwk.kid :
                                                          'No key.'));
  }

  // ---------------------------------------------------------------------------
  // GET /federation — what all of this is.
  //
  // A PAGE OF THE FEDERATION SURFACE SINCE #580: the shell, with the facts
  // in `data-sts-state` — the relationships in each direction, the
  // endpoints' paths, the base this service sees itself at and whether the
  // sign-in screen offers partners — and every word of it drawn in the
  // browser from the `federationPages` catalogs
  // (`federation/web_federation_views.ts`).
  // ---------------------------------------------------------------------------
  private indexEndpoint(req, res) {
    const { config, federation, log, baseUrlOf } = this.deps;
    log.debug("Entering the federation index.");
    FederationPages.mark(res);
    const all = federation.list();
    const protocolOf = function (record): string {
      return String((federation.protocolRow(record.fedProtocol) || {})
        .label || record.fedProtocol || '');
    };
    const consuming = all.filter((one) => {
      return one.fedRole === 'service-provider';
    }).map((record) => {
      const usable = federation.isUsable(record);
      return {
        id: String(record.fedId), protocol: protocolOf(record),
        peer: String(record.fedPeer || ''),
        state: usable ? 'ready'
          : (federation.isEnabled(record) ? 'incomplete' : 'disabled'),
        missing: usable ? [] : federation.readinessOf(record).missing
          .map(String),
        metadata: record.fedProtocol === 'saml2' ||
                  record.fedProtocol === 'saml11'
      };
    });
    const asserting = all.filter((one) => {
      return one.fedRole === 'identity-provider';
    }).map((record) => {
      return {
        id: String(record.fedId), protocol: protocolOf(record),
        application: String(record.fedApplication || ''),
        release: (record.fedRelease || []).map(String)
      };
    });
    const view = {
      kind: 'index', base: String(baseUrlOf(req)),
      loginButtons: !!config.value('federation.loginButtons'),
      consuming: consuming, asserting: asserting,
      paths: { login: LOGIN_PATH, acs: ACS_PATH, metadata: METADATA_PATH,
               slo: SLO_PATH,
               backchannel: federation.PATHS.backchannelLogout,
               frontchannel: federation.PATHS.frontchannelLogout }
    };
    FederationPages.send(res, HttpStatus.OK, view);
    log.debug("Leaving the federation index. " + consuming.length +
              " consuming, " + asserting.length + " asserting.");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<FederationSp>(
  'federation/federation_sp',
  () => new FederationSp(FederationSp.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// WHAT RECOVERS A REGISTRATION NOBODY RECORDED (#1590), reached through the
// slot so it is whichever instance this process runs. Its token is sealed as
// a partner's refresh token is: a credential of the partner's, held a while.
remoteIntents.define(REGISTRATION_INTENT, {
  title: 'The registration of a federation relationship at its partner',
  recover: slot.forward('recoverRegistration'),
  seal: federation.sealPartnerToken,
  open: federation.openPartnerToken
});

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

// A PEER'S QUESTION ABOUT A PARTNER'S LINK (#98 D9): see homeOfSubject().
// Registered once at load; registering binds and dials nothing.
fedProvision.registerIdleJob();
FederationSp.registerRefreshJob();
require('./../common/cell_channel').registerOp(LINK_HOME_OP,
  function (body: any) {
    return FederationSp.answerLinkHome(body);
  }, { reads: 'unless-current' });
// THE PEERS' HALF OF A PROVIDER'S NOTIFICATION (#727): see
// applyNotification(). Registered once at load; it binds and dials nothing.
require('./../common/cell_channel').registerOp(PEER_NOTIFICATION_OP,
  function (body: any, ctx: any) {
    return slot.get().notificationForPeer(body,
                                          String((ctx && ctx.peer) || ''));
  }, { reads: true });

/**
 * This service as a federation service provider: signing a person in through a
 * configured partner, in SAML 2.0, SAML 1.1, WS-Federation, OpenID Connect or
 * OAuth 2.0, and this service's metadata for that partner.
 *
 * @namespace
 */
export = {
  /**
   * Forwards to `FederationSp.registerRoutes()` on the installed instance.
   */
  registerRoutes: slot.forward('registerRoutes'),
  FederationSp: FederationSp,
  /**
   * Installs the instance the composition root built, which the facades below
   * forward to.
   *
   * @param instance - the instance to install
   */
  installInstance: (instance: FederationSp): void => slot.install(instance),
  /**
   * Says whether the installed instance came from the root or the default.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  /**
   * Forwards to `FederationSp.audienceCheck()`.
   */
  audienceCheck: slot.forward('audienceCheck'),
  /**
   * Forwards to `FederationSp.federatedAmr()`.
   */
  federatedAmr: slot.forward('federatedAmr'),
  /**
   * Forwards to `FederationSp.familyAlgorithms()`.
   */
  familyAlgorithms: slot.forward('familyAlgorithms'),
  BASE_PATH: FederationSp.BASE_PATH,
  LOGIN_PATH: FederationSp.LOGIN_PATH,
  ACS_PATH: FederationSp.ACS_PATH,
  METADATA_PATH: FederationSp.METADATA_PATH,
  LINK_PATH: FederationSp.LINK_PATH,
  LINK_VIA: FederationSp.LINK_VIA,
  // For tests/federation_subject_policy.js: which local person a verified
  // subject may become (#109), asked without a partner.
  /**
   * Forwards to `FederationSp.subjectDecision()`.
   */
  subjectDecision: slot.forward('subjectDecision'),
  /**
   * Forwards to `FederationSp.ourEntityId()`.
   */
  ourEntityId: slot.forward('ourEntityId'),
  /**
   * Forwards to `FederationSp.acsUrl()`.
   */
  acsUrl: slot.forward('acsUrl'),
  /**
   * Forwards to `FederationSp.certPemOf()`.
   */
  certPemOf: slot.forward('certPemOf'),
  // For `federation_slo.ts` (#167): the one request-context store (decision
  // 3) — a LogoutRequest this service sent, an end_session round trip and a
  // WS-Federation cleanup confirmation are in-flight flows exactly as a
  // sign-in is — and the SLO address; and, for tests/federation_signout.js,
  // how a partner's SessionNotOnOrAfter becomes the session's bound.
  /**
   * Forwards to `FederationSp.putContext()`.
   */
  putContext: slot.forward('putContext'),
  /**
   * Forwards to `FederationSp.takeContext()`.
   */
  takeContext: slot.forward('takeContext'),
  // The portal's connect (#565), reached by `portal/portal_connected_accounts`
  // at request time.
  beginConnect: slot.forward('beginConnect'),
  beginConnectAsync: slot.forward('beginConnectAsync'),
  // Social registration (#1395). The registration module calls these
  // at request time. purpose stays inside the connect object.
  beginRegistration: slot.forward('beginRegistration'),
  registrationProviders: slot.forward('registrationProviders'),
  // TEST-ONLY, AND NEVER A ROUTE (#1395's review, rounds two and three).
  // finishRegistration() takes `result` as already VERIFIED: each protocol
  // branch calls it only after the provider's response was checked. This
  // export hands it whatever result the caller made, so wiring it to a
  // route would let anybody register under any provider subject. It exists
  // for tests/registration_review.js, which has no provider to answer in
  // process; nothing in the service may call it.
  testOnlyFinishRegistration: slot.forward('finishRegistration'),
  // A peer cell's part of a provider's notification (#727): the inter-cell
  // operation's handler, and a test's way to call it.
  notificationForPeer: slot.forward('notificationForPeer'),
  /**
   * Forwards to `FederationSp.sessionBoundOf()`.
   */
  sessionBoundOf: slot.forward('sessionBoundOf'),
  /**
   * Forwards to `FederationSp.sloUrl()`.
   */
  sloUrl: slot.forward('sloUrl'),
  /**
   * Forwards to `FederationSp.inboundBase()`.
   */
  inboundBase: slot.forward('inboundBase'),
  // THE ONE PLACE A JWT FROM SOMEBODY ELSE IS VERIFIED, now for a Logout
  // Token as well as an ID Token (#167): the same keys, the same
  // key-decides-the-family rule, the same refusals.
  /**
   * Forwards to `FederationSp.keysFor()`.
   */
  keysFor: slot.forward('keysFor'),
  /**
   * Forwards to `FederationSp.verifyForeignJwt()`.
   */
  verifyForeignJwt: slot.forward('verifyForeignJwt'),
  /**
   * Forwards to `FederationSp.provisionAsserted()` (#3513).
   */
  provisionAsserted: slot.forward('provisionAsserted'),
  /**
   * Forwards to `FederationSp.checkPartner()` (#930).
   */
  checkPartner: slot.forward('checkPartner'),
  /**
   * Forwards to `FederationSp.registerPartner()` (#930).
   */
  registerPartner: slot.forward('registerPartner'),
  /**
   * `FederationSp.issuerWithin()` (#930): the parsed bound a WebFinger
   * issuer is held to.
   */
  issuerWithin: FederationSp.issuerWithin,
  /**
   * Forwards to `FederationSp.refreshDue()` (#930), the partner refresh
   * job's body.
   */
  refreshDue: slot.forward('refreshDue'),
  SLO_PATH: SLO_PATH,
  // For tests/revocation_status.js: the check a configured signing certificate
  // or partner key gets once it has verified a response.
  /**
   * Forwards to `FederationSp.signerStillAccepted()`.
   */
  signerStillAccepted: slot.forward('signerStillAccepted'),
  /**
   * Forwards to `FederationSp.recoverRegistration()` (#1590).
   */
  recoverRegistration: slot.forward('recoverRegistration')
};
