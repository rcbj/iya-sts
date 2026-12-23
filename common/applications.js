// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: applications.js
//
// ===========================================================================
// EVERY APPLICATION THIS SERVICE HAS EVER BEEN ASKED ABOUT, IN ONE PLACE.
//
// A person who authenticates here has had an entry in the directory and a row
// on /admin/users since the day the user observer was written. The thing on the
// OTHER side of every one of those authentications — the OAuth client, the
// OpenID Connect relying party, the SAML service provider, the WS-Federation
// application, the Kerberos service — had nowhere at all. It was six fragments:
// a `registeredClients` Map in oauth2.js, a `client_id` that reached the
// console and was thrown away, a `wtrealm` read and forgotten, an `AppliesTo`
// echoed into an assertion, an SPN created on demand in a principal database,
// and a verifier id in a config row. Each was correct where it stood and there
// was no way to ask this service "what applications have you seen?".
//
// This is that place, and it is one store rather than a seventh fragment: the
// RFC 7591 registrations live HERE now (see `register()` below), so there is no
// second registry to disagree with it about a redirect URI. That is the same
// rule that keeps WS-Federation out of a session store of its own — two stores
// each look correct alone and never see each other.
//
// ---------------------------------------------------------------------------
// THE DIRECTORY IS THE SOURCE OF TRUTH, AND THIS MODULE HOLDS NO COPY.
//
// `ou=applications,<base>` in the embedded LDAP directory IS the registry.
// There is no Map in this file shadowing it: `seen()` reads the entry, changes
// it and writes it back, and every query below is a directory read. That is a
// deliberate choice and it has three consequences worth knowing before
// changing anything here.
//
// **An `ldapmodify` is a configuration change.** Adding a value to
// `oauthRedirectUri` on an application's entry adds a redirect URI that RFC
// 9700 mode will then accept by exact match, because the check reads the same
// attribute this registry writes. That is the point rather than a side effect —
// it is what makes the directory worth being the source of truth, and it is the
// shape the federation work needs.
//
// **The attributes win over the registration document.** RFC 7591 lets a client
// register arbitrary metadata and RFC 7592's read has to hand back what was
// registered, which no set of LDAP attributes can represent — so the whole
// registration is kept verbatim in `appRegistrationJson` beside the attributes.
// When the record is reconstructed, the JSON is the STARTING POINT and every
// member that has a schema attribute is then overwritten from that attribute.
// Otherwise an operator who edited `oauthRedirectUri` would find the edit
// ignored by the one check that matters, which is precisely the two-stores
// failure this arrangement exists to avoid.
//
// **Without the directory there is no registry.** If `ldap_server.js` was never
// required — which happens in the parent project's in-process tests, where only
// the KDC and `app.js` are loaded — `setDirectory()` was never called, every
// function here answers empty, and it says so once in the log. It does NOT fall
// back to an internal Map: a fallback store is a second store, and it would be
// the one that silently disagreed.
//
// ---------------------------------------------------------------------------
// THE SCHEMA, AND WHAT "SCHEMA" CAN HONESTLY MEAN HERE.
//
// `node-ldapjs` has NO schema subsystem. It is protocol machinery — messages,
// filters, DN parsing, a client and a server — and the only three mentions of
// objectClass in the whole of its lib/ tree are a default search filter and the
// names of result codes 65 and 69, which a server would have to raise itself.
// It is also a SUBMODULE this repository does not modify. So there was nothing
// to extend and nothing to register with: the schema is DEFINED BY THIS SERVICE
// (models/directory/application.tsp since #1390), and
// it is a VOCABULARY rather than a constraint. Nothing rejects an entry for
// disobeying it, exactly as nothing rejects one anywhere else in this
// deliberately schemaless directory — `GET /admin/ldap/service` says so at
// length.
//
// Where a standard name exists it is used. `applicationProcess` (RFC 4519
// section 3.3) is the one registered object class that fits an application at
// all, and it brings `cn`, `description`, `seeAlso`, `ou` and `l` with it. What
// it does not bring is a `client_id`, a `redirect_uris`, an `entityID` or a
// service principal name — no registered LDAP schema has those, because every
// product that stores OAuth clients (Keycloak, AD FS, Okta) keeps them in its
// own database rather than in a directory. So `stsApplication` is invented, and
// its attributes are this service's own names in exactly the way `x509subject`,
// `didSubject` and `authnMethod` already are on the user entries next door.
//
// ---------------------------------------------------------------------------
// ONE RECORD PER IDENTIFIER, AND WHY THAT IS THE RIGHT KEY.
//
// The key is the identifier the protocol presented, verbatim. Not lower-cased:
// a `client_id` is case-sensitive and so is most of a URI. Not namespaced by
// protocol either, and that is the interesting half — an application that
// appears as an OAuth `client_id` and again as a WS-Federation `wtrealm` under
// the same string is ONE application that speaks two protocols, and this
// registry says so by accumulating `appKind` and `appProtocol` rather than
// filing it twice. That is the same reasoning that makes `alice`,
// `urn:uuid:<entryUUID>` and `alice@REALM` one person on /admin/users, and
// it is the shape the federation work will need: a relying party that federates
// over both OIDC and SAML is one relationship, not two.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3), AND ITS DIRECTORY HALF IS INVERTED (rule 6).
//
// It registers no route and requires only libraries — `helpers.js`,
// `audit.js`, `config.js`, and the leaves annotated at each require below —
// none of which requires it back, so it cannot join a cycle and its position
// in the require order does not matter. `config.js` requires nothing from this
// repository at all, which is the property that makes it safe to reach for
// here. `admin_stats.js` requires it in the ORDINARY direction
// (there is no fifth hook here; see rule 3e — a slot is what you reach for when
// a require would close a cycle or move a route, and this one would do
// neither).
//
// The DIRECTORY half has to be inverted, for the reason `vc_claims.js`'s is:
// `ldap_server.js` is required late (21 in `common/protocol_stack.ts`) because
// requiring it pulls every `/ldap` route into the router at that point, and a
// module the token
// endpoint reads cannot drag those routes to the front. So this file offers
// `setDirectory()` and `ldap_server.js` fills it at ITS require time — with
// READ as well as write functions now, since the entries are the store.
//
// The division of labour between the two files is exact and worth keeping:
// THIS module owns the SCHEMA and therefore both conversions
// (`attributesFor()`, `recordFromAttributes()`), and that module owns the
// directory mechanics — where the container is, how an entry is created, what
// the caps are. Neither knows the other's half.
//
// ---------------------------------------------------------------------------
// THE CLIENT SECRET IS STORED, AND THAT IS A DECISION RATHER THAN AN OVERSIGHT.
//
// `oauthClientSecret` holds the secret this service minted at registration, on
// an entry that `GET /admin/ldap/directory` prints to a console administrator.
// (That page was unprotected when this was written; it is behind the console
// gate since 2026-09-06, and an LDAP search never returns the attribute —
// `ldap/ldap_server.js`'s `SECRET_ATTRIBUTES`.) The same objection applies to
// `GET /krb5/principals`, which printed Kerberos passwords until #595, and
// the answer is the one written there: a debugger whose accounts are
// unusable without reading the source is worse than one that says what they
// are. The secret is
// generated per registration and lives on the entry, so it is written down
// wherever the directory is (`persistence/CLAUDE.md`).
//
// It is worth being precise about what that costs now that RFC 9700 mode
// CHECKS that secret (section 2.5): anyone who can read this directory can
// authenticate as that client. On a development-mode service that
// authenticates nobody and says so on every page, that is the honest state of
// affairs rather than a hole —
// but it is why `audit.js` must never be given this value. Its rule that no
// credential is ever recorded is about the audit log and stands untouched: the
// rows this module writes name the application and never its secret.
// ===========================================================================

// The JWS and JWE algorithms RFC 9701's and RFC 9101's client metadata may
// name (introspectionResponseProblem(), and the REQUEST_OBJECT_* lists), and
// since #453 every digest, key import and random value here. A leaf
// `helpers.js` already requires, so this adds nothing to the load path and
// closes no cycle.
const ModelTables = require('./model_tables');
// A leaf (bunyan only): the hybrid names an AKP DID key may carry.
const algorithmRegistry = require('./crypto_impl/algorithm_registry');
const stsCrypto = require('./crypto');
const config = require('./config');
// The mode. A LEAF (rule 3) requiring only `config`, which is already required
// here — so it can neither move a route nor close a cycle.
const mode = require('./mode');
const helpers = require('./helpers');
const { log, nowSec, randomId, numberWord } = helpers;
// For the ambient realm's prefix when a pinned base names the seeded callbacks.
// `helpers.js` requires it already, so this closes no cycle and moves no route.
const realms = require('./realms');
const audit = require('./audit');
// The registry of failure codes, a LEAF. A refusal this module hands back to
// the console or `/admin-api` carries its code NON-ENUMERABLY —
// `errorCodes.mark()` on the RESULT OBJECT — so a caller can read it with
// `errorCodes.codeOf(result)` and the JSON a client receives is unchanged.
const errorCodes = require('./error_codes');
// The unit an import refused after its create is rolled back by (#1590 P8).
const writeScope = require('../persistence/write_scope');
// A leaf over `config` (#704): the client-secret sweep's slices.
const loopSlices = require('./loop_slices');
const cacheRegistry = require('./cache_registry');
// THE ROLE REGISTER, for one string and one reason: `DEFAULT_REQUIRED_ROLE`.
// A plain require in the ordinary direction and it can stay one — `roles.js`
// is a leaf that requires `helpers` and `config` and nothing else here, so
// this cannot become a cycle unless somebody makes that file require back.
// Hard-coding 'EVERYBODY' here instead would put the permissive default in two
// files, and the day they disagreed every application would silently start
// requiring a role nobody holds.
const roles = require('./roles');
const DomainClasses = require('./domain_classes');

// THE KEY-ENCRYPTION KEY, for the one attribute in this table that is a PRIVATE
// KEY (2026-09-10). It is a LIBRARY and registers nothing, and it requires
// `config`, `crypto`, `mode`, `realms` and `secrets` — none of which requires
// this file — so this cannot close a cycle and cannot move a route. It is the
// SAME module `common/keystore.js` seals this service's own signing keys and
// `common/pki.js`'s certificate authority hierarchy with, and the same one
// `common/credentials.ts` seals an authenticator's shared secret with. See
// SEALED_FIELDS below for why an application's issued signing key joins them.
const keystore = require('./keystore');

// THE REDIRECT ALLOWLIST (2026-09-13), for the three attributes that are
// addresses a browser is sent to or a page frames. `validation.js` requires
// `config.js`, `error_codes.js` and npm packages and nothing from this file, so
// the require closes no cycle and moves no route.
const validation = require('./validation');

// RFC 8705 SECTION 2.1.2's FIVE CERTIFICATE SUBJECT PARAMETERS (2026-09-13):
// what a value of each may be, read by the schema rows, the registration door
// and the console's writes here and by the verifier in
// `oauth-oidc/client_auth.js`. A leaf over `helpers.js`, so the require closes
// no cycle and moves no route.
const certificateSubject = require('./certificate_subject');

// THE OAUTH MODEL (#1579): the JSON type of each client metadata member a
// registration refusal tests. A leaf over `validation.js` and
// `model_tables.js`, so the require closes no cycle and moves no route.
const OAuthModel = require('../oauth-oidc/oauth_model');

// #1329: the grammar of oauthLocalizedDescription and
// oauthLocalizedClientMetadata. A library; it requires helpers and, lazily,
// i18n. It requires nothing that requires this file.
const LocalizedText = require('./localized_text');

// ---------------------------------------------------------------------------
// THE KINDS. One per way an application can present itself to this service.
//
// A record may carry SEVERAL — see the note about one identifier above — and
// the list is closed on purpose: a caller passing a kind that is not here is
// recorded with what it said and warned about, because a typo that silently
// becomes a new kind is how a page comes to list `wsfed-rp` and
// `wsfed-relying-party` as two things.
// ---------------------------------------------------------------------------
/**
 * The closed list of ways an application can present itself here (OAuth client,
 * relying party, SAML audience, wtrealm, AppliesTo, and so on), each with a
 * sentence on what it is.
 */
const KINDS = [
  { kind: 'oauth2-client', label: 'OAuth 2.0 client',
    what: 'A client_id presented at the authorization or token endpoint.' },
  // #1139: this service's own APIs as resources, and any API an operator
  // registers the same way. The one OAuth kind that is never a client.
  { kind: 'oauth2-resource-server', label: 'OAuth 2.0 resource server',
    what: 'An API access tokens are addressed to, named by its ' +
          'oauthAudience. It is never a client: its client_id is refused ' +
          'at every endpoint a client presents itself at.' },
  { kind: 'oidc-relying-party', label: 'OpenID Connect relying party',
    what: 'The same client_id where the request asked for the openid scope — ' +
          'a relying party is an OAuth client that also wants an ID Token, ' +
          'so a record commonly carries both kinds.' },
  { kind: 'saml2-service-provider', label: 'SAML 2.0 service provider',
    what: 'The audience of a SAML 2.0 assertion this service issued.' },
  { kind: 'saml11-relying-party', label: 'SAML 1.1 relying party',
    what: 'The audience of a SAML 1.1 assertion — which is what a ' +
          'WS-Federation relying party is handed by default, so these two ' +
          'commonly appear together.' },
  { kind: 'wsfed-relying-party', label: 'WS-Federation application',
    what: 'A wtrealm from a wsignin1.0 request (section 13.2.1).' },
  { kind: 'wstrust-relying-party', label: 'WS-Trust relying party',
    what: 'An AppliesTo from a RequestSecurityToken — the service the token ' +
          'is for.' },
  { kind: 'oid4vp-verifier', label: 'OpenID4VP verifier',
    what: 'The client_id this service\'s Verifier presents in an ' +
          'Authorization ' +
          'Request.' },
  { kind: 'federation-identity-provider', label: 'Federated identity provider',
    what: 'A FOREIGN identity service this instance federates with as a ' +
          'service provider — it authenticates people TO this service rather ' +
          'than asking anything OF it, which makes it the one kind here that ' +
          'is not a client. It is in this registry anyway, because the ' +
          'question this container exists to answer is "what parties has ' +
          'this service dealt with?" and a federation partner is the most ' +
          'consequential of them: it is a party whose signature this service ' +
          'BELIEVES. See federation/CLAUDE.md. The relationship itself — the ' +
          'endpoints, the certificate, the attribute mapping — lives under ' +
          'ou=federations and not here; this record is the partner as a ' +
          'party, and that one is the arrangement with it.' },
  { kind: 'kerberos-service', label: 'Kerberos service principal',
    what: 'A service principal name a ticket was issued for, or that the ' +
          'acceptor was asked to be.' },
  // GNAP (RFC 9635), 2026-09-12. Two kinds because GNAP has two parties that
  // present keys to the authorization server: a CLIENT INSTANCE asks for
  // grants, and a RESOURCE SERVER (RFC 9767) introspects tokens, registers
  // resource sets and derives downstream tokens. One entry may be both — an RS
  // that calls a second RS is a client too (RFC 9767 section 4).
  { kind: 'gnap-client', label: 'GNAP client instance',
    what: 'A key (or instance identifier) that made a GNAP grant request.' },
  { kind: 'gnap-resource-server', label: 'GNAP resource server',
    what: 'A key that called the RS-facing API: introspection, resource set ' +
          'registration, or a downstream token derivation.' }
];

/**
 * The ids of the application kinds.
 */
const KIND_IDS = KINDS.map(function (one) { return one.kind; });

// ---------------------------------------------------------------------------
// THE PROTOCOL FAMILIES AN APPLICATION MAY BE DECLARED FOR.
//
// A DIFFERENT TABLE FROM KINDS ABOVE, feeding a DIFFERENT ATTRIBUTE FROM
// `appProtocol`, and both of those distinctions are the whole reason it exists.
//
//   * `appProtocol` is DERIVED — the families this application has actually
//     appeared in, accumulated by seen() as each one happens. Nothing may edit
//     it, for the reason the editability header gives at length.
//   * `appAllowedProtocol` is DECLARED — the families somebody has said this
//     application is FOR, ticked on /admin/applications/new before it has ever
//     connected to anything. It is configuration, like the redirect URIs beside
//     it, and it is editable.
//
// A KIND is what an application IS in one protocol's own vocabulary: an
// `oauth2-client` is a client_id, a `saml2-service-provider` is an entityID.
// A FAMILY is coarser and is CHOSEN rather than observed, which is why one row
// here can cover two kinds, and why this list runs past the families that have
// a kind at all — an application may be declared for LDAP, SCIM or SPIFFE,
// where this service has no application identifier to record and therefore
// nothing to give it a kind from.
//
// **DECLARING A FAMILY GRANTS NOTHING, AND IN PRODUCT MODE IT REFUSES THE
// REST (2026-10-01).** The issuance policy's `protocol-not-declared` rule
// (`xacml/xacml_templates.ts`, fed by `common/issuance_gate.js`) refuses, in
// product mode, an issuance through a family the application is not declared
// for: an application declared for SAML 2.0 alone is refused an access token
// at /oauth2/token there (STS-XACML-0084). In development it is a record of
// INTENT and refuses nothing, because a client is exercised by whatever
// protocol a tester points at it. An application declared for NOTHING is
// refused nothing in either mode — most entries this service seeds or learns
// declare nothing, and the declaration is what an administrator opts in with.
// This is the sentence to change if that stops being true, rather than a
// page's.
//
// **FIFTEEN ATTRIBUTES DO MORE THAN DECLARE, AND ALL ARE FAMILY-SCOPED.**
// `oauthTokenExchangeRefreshToken` changes what the token endpoint issues;
// since 2026-09-12 `ssfAllowedEvents` LIMITS which Shared Signals event types a
// stream owned by the application is sent; and since 2026-09-13 RFC 9701's
// three `oauthIntrospection*` attributes decide how /oauth2/introspect signs
// and encrypts the JWT response it gives the application — joined the same day
// by RFC 9101's five request-object attributes, RFC 9126's PAR requirement,
// RFC 9396's two authorization-details attributes and RFC 9470's two step-up
// attributes. Every one carries `families:` on its SCHEMA row. The declaration
// itself is still a declaration; what changed is that each of those
// attributes may only be written onto an entry that makes it.
//
// `kinds` IS WHAT MAKES THE DECLARATION COMPARABLE WITH WHAT HAPPENED, and it
// is deliberately the kinds rather than the protocol LABELS on `appProtocol`.
// That was the first attempt and it was wrong in a way worth recording, because
// it looked right: `appProtocol` holds prose — 'OAuth 2.0 / OIDC', 'SAML 1.1',
// 'WS-Federation 1.2' — written by whichever module called seen(), and a
// FEDERATION sighting is recorded under the protocol the RELATIONSHIP speaks.
// So matching on labels made every ordinary OAuth client read as a federation
// partner, since both write 'OAuth 2.0'. The kinds do not have that problem:
// they are a closed vocabulary seen() warns about, and `federation-identity-
// provider` is a thing an application IS rather than a protocol it spoke.
//
// A row's `kind` is the ONE kind this family would be recorded as, which is
// what the pages show; `kinds` is every kind that COUNTS as a sighting of it,
// which is usually the same one list. The exception is OAuth 2.0, whose list
// carries the OpenID Connect kind as well — a relying party IS an OAuth client,
// and a request carrying the openid scope is filed under the narrower kind
// only, so an OAuth row that ignored it would report "never seen" about a
// client signing somebody in every minute.
//
// **A row may have NO kind at all**, and those rows are the reason this is
// stated rather than left to be inferred: LDAP, SCIM, SPIFFE, mutual TLS and
// OpenID4VCI record no application identifier anywhere in this service, so
// nothing will EVER mark them seen. That is a different fact from "it has not
// happened yet", and the pages say so rather than showing a bare no.
//
// ---------------------------------------------------------------------------
// `identifierAttribute` AND `redirectAttribute`: WHERE A FAMILY'S OWN NAMES GO.
//
// Added 2026-08-25, and they are the reason the create form no longer asks for
// a KIND. That select and this table were two vocabularies for one question —
// "what is this application?" — and a reader had to choose in both, from lists
// that did not line up: eight kinds against fourteen families, with five
// families having no kind at all. The families won because they are the coarser
// and the honest one, and because THEY are what an operator is actually
// declaring. The kind is still accumulated by `seen()` when a protocol
// recognises the identifier, which is where a derived attribute belongs.
//
// So a family row now carries the two attributes that family's CONFIGURATION
// lands on:
//
//   * `identifierAttribute` — the attribute holding the name this application
//     answers to in that family. A client_id, an entityID, a wtrealm, an
//     AppliesTo, an SPN, a SPIFFE ID, a bind DN.
//   * `redirectAttribute` — where a response goes back to, for the families
//     that send one through a browser: OAuth 2.0, OpenID Connect and
//     OpenID4VCI (`oauthRedirectUri`), SAML 2.0 and SAML 1.1
//     (`samlAssertionConsumerService`), WS-Federation (`wsfedReplyUrl`) and
//     GNAP (`gnapFinishUri`). Empty everywhere else, because inventing a
//     redirect URI for LDAP would be inventing a fact. The console says
//     what each address is used for under the field (#1649).
//
// **SEVERAL FAMILIES MAY NAME ONE ATTRIBUTE, AND THAT IS THE POINT rather than
// a shortcut.** OAuth 2.0, OpenID Connect and OpenID4VCI all name
// `oauthClientId` because a relying party IS an OAuth client and a wallet
// collecting a credential authenticates as one — the specifications share the
// identifier, so two attributes would be two spellings of one fact and would
// disagree the first time somebody edited one. SAML 2.0 and SAML 1.1 share
// `samlEntityId` and `samlAssertionConsumerService` for the same reason. The
// console walks this table, DEDUPES BY ATTRIBUTE and draws one field per
// attribute, listing the families it serves — so the form has eleven identifier
// fields for sixteen families (fourteen when this was written) and says why.
// The simplified create form does not draw a primary name (#393): that value
// is the registry identifier, and fillPrimaryNames() writes it when the
// create leaves the attribute empty. The advanced view still draws it.
//
// **EVERY ONE OF THEM IS MULTI-VALUED BAR ONE.** An application legitimately
// answers to two client_ids, two entityIDs or two SPNs here — one per
// environment being exercised — so these accumulate like the redirect URIs
// beside them. The exception is `oauthTlsClientAuthSubjectDn`, which mutual TLS
// names: it is SINGLE-valued because RFC 8705 section 2.1 matches a certificate
// against "the single expected subject", and since 2026-09-13 a client holds at
// most one of the five subject parameters it is one of (`mtlsAttributeProblem()`
// below). It is the one attribute in this group that something ENFORCES, which
// is exactly why it is the one that cannot be widened without deciding what
// "any of these" means to a security check.
//
// **DECLARING ONE STILL GRANTS NOTHING**, the same as ticking the family does.
// The five families this service records no identifier for — LDAP, SCIM,
// SPIFFE, OpenID4VCI, mutual TLS — get a field anyway, because "what is this
// application called when it talks LDAP to us" is a fact an operator has and
// this registry had nowhere to put. A create writes the registry identifier
// into a family's identifier attribute when that attribute was left empty
// (`fillPrimaryNames()`, #393), except a certificate subject, a bind DN and
// a SPIFFE ID, which are not that name. A protocol module still does not
// invent those three.
// ---------------------------------------------------------------------------
/**
 * The declared protocol vocabulary: each family an application may be declared
 * for, with its identifier, redirect, logout and secret attributes.
 *
 * Declaring one grants nothing and, in product mode, refuses an issuance
 * through any family not declared; the console, the API and the create all
 * read this one table.
 */
const PROTOCOLS = [
  { id: 'oauth2', label: 'OAuth 2.0', kind: 'oauth2-client',
    kinds: ['oauth2-client', 'oidc-relying-party'],
    identifierAttribute: 'oauthClientId', redirectAttribute: 'oauthRedirectUri',
    logoutAttribute: 'oauthPostLogoutRedirectUri',
    secretAttribute: 'oauthClientSecret',
    what: 'A client_id at the authorization and token endpoints.' },
  { id: 'oidc', label: 'OpenID Connect', kind: 'oidc-relying-party',
    kinds: ['oidc-relying-party'],
    identifierAttribute: 'oauthClientId', redirectAttribute: 'oauthRedirectUri',
    logoutAttribute: 'oauthPostLogoutRedirectUri',
    secretAttribute: 'oauthClientSecret',
    what: 'The same client_id asking for the openid scope, and therefore for ' +
          'an ID Token. A relying party IS an OAuth client, so these two are ' +
          'usually ticked together; ticking this one alone is legal and says ' +
          'the entry is for an OIDC flow.' },
  { id: 'saml2', label: 'SAML 2.0', kind: 'saml2-service-provider',
    kinds: ['saml2-service-provider'],
    identifierAttribute: 'samlEntityId',
    redirectAttribute: 'samlAssertionConsumerService',
    logoutAttribute: 'samlSingleLogoutService',
    what: 'A service provider entityID in the Web Browser SSO profile at ' +
          '/saml2, or the audience of a SAML 2.0 assertion issued anywhere ' +
          'else here.' },
  { id: 'saml11', label: 'SAML 1.1', kind: 'saml11-relying-party',
    kinds: ['saml11-relying-party'],
    identifierAttribute: 'samlEntityId',
    redirectAttribute: 'samlAssertionConsumerService',
    what: 'A relying party of the two browser profiles at /saml11 — and what ' +
          'a WS-Federation application is handed by default, which is why ' +
          'these two are commonly ticked together.' },
  { id: 'wsfed', label: 'WS-Federation', kind: 'wsfed-relying-party',
    kinds: ['wsfed-relying-party'],
    identifierAttribute: 'wsfedRealm', redirectAttribute: 'wsfedReplyUrl',
    logoutAttribute: 'wsfedSignOutUri',
    what: 'A wtrealm in a wsignin1.0 request (section 13.2.1).' },
  { id: 'wstrust', label: 'WS-Trust', kind: 'wstrust-relying-party',
    kinds: ['wstrust-relying-party'],
    identifierAttribute: 'wstrustAppliesTo', redirectAttribute: '',
    what: 'An AppliesTo in a RequestSecurityToken — the service the token is ' +
          'issued FOR.' },
  { id: 'krb5', label: 'Kerberos v5', kind: 'kerberos-service',
    kinds: ['kerberos-service'],
    identifierAttribute: 'krb5ServicePrincipalName', redirectAttribute: '',
    what: 'A service principal name a ticket may be issued for, or that the ' +
          'acceptor may be asked to be. This covers SPNEGO (HTTP Negotiate, ' +
          'RFC 4559) to a Kerberos-protected service, which carries the same ' +
          'ticket. Signing people in to this application with SPNEGO is not ' +
          'a family: list spnego among the first-factor mechanisms of the ' +
          'authentication policy the application names (appAuthnPolicy), ' +
          'and declare the protocol the application gets its tokens or ' +
          'assertions through.' },
  { id: 'oid4vci', label: 'OpenID4VCI', kind: '',
    kinds: [],
    identifierAttribute: 'oauthClientId', redirectAttribute: 'oauthRedirectUri',
    what: 'A wallet collecting a verifiable credential from the issuer. The ' +
          'wallet presents no application identifier of its own on that flow ' +
          '— it authenticates as an OAuth client and is recorded as one — so ' +
          'this family has no kind and nothing will ever mark it seen.' },
  { id: 'oid4vp', label: 'OpenID4VP', kind: 'oid4vp-verifier',
    kinds: ['oid4vp-verifier'],
    identifierAttribute: 'oid4vpClientId', redirectAttribute: '',
    what: 'A verifier client_id in an Authorization Request asking for a ' +
          'presentation.' },
  { id: 'federation', label: 'Federation', kind: 'federation-identity-provider',
    kinds: ['federation-identity-provider'],
    identifierAttribute: 'federationPartnerId', redirectAttribute: '',
    what: 'A FOREIGN identity service on the other side of a federation ' +
          'relationship. It is the one thing in this registry that is not a ' +
          'client of this service — it authenticates people TO it. Its ' +
          'SIGHTING is recorded under whichever protocol the relationship ' +
          'speaks, so the protocol label on such an entry is ' +
          'indistinguishable from an ordinary client\'s and the KIND is the ' +
          'only thing that tells them apart — which is the whole reason this ' +
          'table matches on kinds. The relationship itself lives under ' +
          'ou=federations; see federation/CLAUDE.md.' },
  { id: 'ldap', label: 'LDAP', kind: '',
    kinds: [],
    identifierAttribute: 'ldapBindDn', redirectAttribute: '',
    what: 'A directory client binding on 389 or LDAPS 636. EVERY BIND HERE ' +
          'SUCCEEDS and none of them names an application, so nothing will ' +
          'ever record a sighting for this family — ticking it says what the ' +
          'entry is for and nothing more.' },
  { id: 'scim', label: 'SCIM 2.0', kind: '',
    kinds: [],
    identifierAttribute: 'scimClientId', redirectAttribute: '',
    what: 'A provisioning client at /scim/v2. That surface authenticates its ' +
          'CALLER — in any of the six schemes RFC 7644 section 2 names — ' +
          'rather than an application identifier, so, as with LDAP, nothing ' +
          'writes this family into appProtocol.' },
  { id: 'spiffe', label: 'SPIFFE', kind: '',
    kinds: [],
    identifierAttribute: 'spiffeWorkloadId', redirectAttribute: '',
    what: 'A workload on the Workload API, or an agent or admin on the SPIRE ' +
          'Server API. A SPIFFE identity gets an entry of its own under ' +
          'ou=spiffe rather than one here (see spiffe/CLAUDE.md), so this is ' +
          'a declaration and never a record.' },
  { id: 'mtls', label: 'TLS / mutual TLS', kind: '',
    kinds: [],
    identifierAttribute: 'oauthTlsClientAuthSubjectDn', redirectAttribute: '',
    what: 'A client authenticating to the token endpoint under RFC 8705. ' +
          'A TLS client certificate issued to the application from its ' +
          'Credentials section authenticates it under tls_client_auth with ' +
          'nothing registered; a certificate from another authority needs ' +
          'ONE of the five subject parameters (oauthTlsClientAuthSubjectDn ' +
          'and the four oauthTlsClientAuthSan* attributes), and ' +
          'self_signed_tls_client_auth reads the jwks x5c or ' +
          'oauthTlsClientCertificateThumbprint — so ticking this box is ' +
          'the note to self, and those are the configuration.' },
  // THE FIFTEENTH FAMILY, AND THE FIRST ONE WHOSE APPLICATION IS SOMETHING
  // THIS SERVICE CALLS RATHER THAN SOMETHING THAT CALLS IT. Every other row
  // above names a client: a client_id at the token endpoint, an entityID on
  // an AuthnRequest, a bind DN on 389. A Shared Signals RECEIVER is the other
  // way round — it agrees a stream and then this service POSTs events to it —
  // which is why it is the only family here whose `deliveryAttribute` is a
  // URL this service DIALS. See ssf/ssf_http.ts, which argues that at length.
  { id: 'ssf', label: 'Shared Signals', kind: 'ssf-receiver',
    kinds: ['ssf-receiver'],
    identifierAttribute: 'ssfReceiverId', redirectAttribute: '',
    deliveryAttribute: 'ssfDeliveryEndpoint',
    eventsAttribute: 'ssfAllowedEvents',
    what: 'A Shared Signals RECEIVER: something that agrees a stream at ' +
          '/ssf/stream and is then delivered Security Event Tokens. Its ' +
          'identifier is whatever it authenticated as when it created the ' +
          'stream, which is the `aud` those SETs carry, and its delivery ' +
          'endpoint is where a push goes. Neither is read as a permission — ' +
          'a stream carries its own delivery endpoint and this entry is ' +
          'where an operator writes down what a receiver is EXPECTED to be, ' +
          'beside everything else that application is.' },
  // GNAP (RFC 9635 + RFC 9767), 2026-09-12. The identifier is the STATIC
  // instance identifier a client may send by reference (section 2.3.1); a
  // client that sends its key by value is identified by that key's thumbprint,
  // which `gnapKeyIdentity` records. The redirect attribute is the INTERACTION
  // FINISH URI (section 2.5.2), so a finish URI gets every return-address rule
  // this registry applies — observed in development, refused until confirmed in
  // product — without GNAP writing a rule of its own.
  { id: 'gnap', label: 'GNAP', kind: 'gnap-client',
    kinds: ['gnap-client', 'gnap-resource-server'],
    identifierAttribute: 'gnapInstanceId', redirectAttribute: 'gnapFinishUri',
    secretAttribute: 'gnapSymmetricKey',
    what: 'A GNAP client instance, or a GNAP resource server, or both: a ' +
          'party that proves possession of a key to /gnap (RFC 9635) or to ' +
          'the RS-facing API (RFC 9767). Its key is gnapKey (a public key ' +
          'object) or gnapKeyReference with a sealed gnapSymmetricKey; its ' +
          'finish URIs are return addresses like any other; a resource ' +
          'server carries the locations it answers for and, once it has ' +
          'registered a resource set, the macaroon root key it verifies with.' },
  // USER-MANAGED ACCESS 2.0 (#1168). A RESOURCE SERVER: the application
  // whose protection API token (PAT) registers resources and asks permission
  // tickets, and the audience of every RPT issued for them. It is an OAuth
  // client too — the PAT is an ordinary access token its client_id obtains
  // — so it carries no identifier of its own here: declaring the family is
  // what makes an OAuth client a UMA resource server, and the realm's
  // uma-authorization policy refuses a registration or a permission for one
  // that is not declared. `umaOwnsResources` (its one family-scoped
  // attribute) lets the APPLICATION be the resource owner, through a
  // client_credentials PAT (rcbj's decision 5 on #1168).
  { id: 'uma', label: 'UMA 2.0', kind: '',
    kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'A User-Managed Access 2.0 resource server: an OAuth client that ' +
          'obtains a protection API token for /uma, registers the ' +
          'resources it holds for a resource owner, asks permission ' +
          'tickets for them, and is the audience of the requesting party ' +
          'tokens issued for them. Declaring the family is what admits it; ' +
          'umaOwnsResources lets the application itself be an owner.' },
  // CERTIFICATE ENROLLMENT (rcbj, 2026-10-01): ACME, EST and SCEP, a family
  // each, so an application may be allowed one and not another. An
  // application is already an enrollment SUBJECT in all three
  // (`common/cert_enrollment.ts` keeps its certificates on its entry and names
  // it urn:sts:application:<id>); the family is what lets the issuance
  // policy refuse, in product mode, a protocol it is not declared for (#380),
  // and what draws its overrides on the Certificate enrollment tab.
  { id: 'acme', label: 'ACME', kind: '',
    kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'Certificate enrollment over ACME (RFC 8555) at /enroll/acme: an ' +
          'ACME account bound to this application by an External Account ' +
          'Binding key. Its certificates name urn:sts:application:<id> and ' +
          'are kept on this entry.' },
  { id: 'est', label: 'EST', kind: '',
    kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'Certificate enrollment over EST (RFC 7030) at /.well-known/est: ' +
          'this application authenticating with its client id and secret, ' +
          'or with a certificate this realm issued it.' },
  { id: 'scep', label: 'SCEP', kind: '',
    kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'Certificate enrollment over SCEP (RFC 8894) at /enroll/scep: a ' +
          'single-use challenge password made for this application.' },
  // A DID DESCRIBING THE APPLICATION (2026-10-01): a did:web under this
  // realm's address, whose document this service advertises at
  // <base>/applications/<identifier>/did.json. The DID is derived, never
  // stored, because it names the address a request arrived on; what is stored
  // is what the document says — its keys, services and alsoKnownAs.
  { id: 'did', label: 'Decentralized Identifier (DID)', kind: '',
    kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'A W3C DID describing this application: did:web:<host>' +
          '[:realm:<id>]:applications:<identifier>, its document advertised ' +
          'by this service at <base>/applications/<identifier>/did.json. The ' +
          'document publishes the public keys in didPublicKeyJwk (generate a ' +
          'key pair, or paste the public half of your own), the services in ' +
          'didService and the URIs in didAlsoKnownAs. Nothing is issued ' +
          'through this family: it is how the application is identified and ' +
          'its keys found.' },
  // A SECRET PUSH DESTINATION (#221 P3, 2026-10-06): a secrets manager this
  // service WRITES a service account's rotated password to. rcbj's answer on
  // #221: "Each push destination is an application entry in the realm, and
  // the destination's write credential is held on that entry" — so the
  // register of destinations is the realm's application entries declared for
  // this family, and `common/secret_destinations.ts` reads them. Like `ssf`,
  // the application is something this service CALLS; like `did`, nothing is
  // issued through it — and an entry declared for this family alone is
  // refused every issuance in product mode by the declaration rule above.
  { id: 'secret-destination', label: 'Secret push destination', kind: '',
    kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'A secrets manager this service PUSHES a service account\'s ' +
          'rotated password to (#221): AWS Secrets Manager, Google Cloud ' +
          'Secret Manager, Azure Key Vault, or a HashiCorp Vault / OpenBao ' +
          'KV version 2 engine — and, in development mode only, a file. ' +
          'The secret must already exist there: a push writes a new version ' +
          'and never creates one. The write credential ' +
          '(secretDestCredential) is sealed on this entry and never shown. ' +
          'Nothing is issued through this family.' },
  // #552: an OUTBOUND SCIM CLIENT. Like a secret destination this is an
  // application this service CALLS — a remote SCIM 2.0 service provider it
  // pushes this realm's people and groups to (`scim/scim_client.ts`) — and
  // its credentials are sealed and withheld on the entry. Nothing is issued
  // through it.
  { id: 'scim-client', label: 'SCIM client (outbound provisioning)',
    kind: '', kinds: [],
    identifierAttribute: '', redirectAttribute: '',
    what: 'A remote SCIM 2.0 service provider this service PUSHES users and ' +
          'groups to (#552): RFC 7643 resources over RFC 7644, created, ' +
          'replaced or patched, deactivated or deleted as the directory ' +
          'changes, and reconciled on demand or on a schedule. It ' +
          'authenticates with HTTP Basic, an OAuth 2.0 client_credentials ' +
          'token, or a TLS client certificate; every credential is sealed ' +
          'on this entry and never shown. Configured on Protocols → SCIM → ' +
          'Clients. Nothing is issued through this family.' }
];

/**
 * The ids of the declared protocol families.
 */
const PROTOCOL_IDS = PROTOCOLS.map(function (one) { return one.id; });

// Every attribute a family names as its `redirectAttribute`, deduplicated —
// the return addresses product mode checks a request against, and so the ones
// `seen()` refuses to write from a sighting there. Derived from the table so a
// family added tomorrow is covered the day it is added.
/**
 * Every attribute a protocol family names as its return address; product mode
 * checks requests against these.
 */
const RETURN_ADDRESS_ATTRIBUTES = PROTOCOLS
  .map(function (row) { return row.redirectAttribute; })
  .filter(function (name, i, all) { return name && all.indexOf(name) === i; });

// Where the PROVENANCE of those addresses is kept — see its schema row and
// returnAddressesOf() below, which is the one place the mark is read.
/**
 * The attribute that marks a return address as observed rather than registered.
 */
const OBSERVED_ADDRESS_ATTRIBUTE = 'appReturnAddressObserved';

// THE SAML SIGNING-CERTIFICATE PAIR (2026-09-17, #37): what is registered and
// trusted, and what a request carried and nobody has vouched for. See the two
// schema rows, and `saml/request_signature.ts`.
const OBSERVED_CERTIFICATE_ATTRIBUTE = 'samlObservedSigningCertificate';

// The editable attributes that hold a certificate somebody's signature is
// checked against, normalised and checked on the way in by updateApplication().
const SAML_CERTIFICATE_ATTRIBUTES = ['samlSigningCertificate',
                                     'samlSpMetadataSigningCertificate'];

// THE CERTIFICATES WHOSE KEYS VERIFY AN XML SIGNATURE (#2404): the two above
// and the RFC 7522 issuer's (the review of #2408, B2). Each is held to the
// realm's RSA floor where it is written (STS-KEYS-0256), at a create and an
// update, and each is read by the grandfathering step.
const XML_SIGNER_ATTRIBUTES = SAML_CERTIFICATE_ATTRIBUTES.concat(
  ['oauthSamlAssertionSigningCertificate']);

// WHAT CONSUMING A SERVICE PROVIDER'S METADATA MAY WRITE, and the only
// attributes replaceSamlMetadataFields() will touch. A closed list, because
// that function writes DERIVED attributes no door may edit, and a function
// that wrote whatever it was handed would be a door around the `editable` rows.
/**
 * The attributes consuming a service provider's metadata may write, and the
 * only ones `replaceSamlMetadataFields()` touches.
 */
const SAML_METADATA_FIELDS = [
  'samlSpMetadata', 'samlEncryptionCertificate', 'samlSigningCertificate',
  'samlSpMetadataSigningCertificate',
  'samlAssertionConsumerService', 'samlAcsEndpoint',
  'samlSingleLogoutService', 'samlSloEndpoint', 'samlSpNameIdFormat',
  'samlSpAuthnRequestsSigned', 'samlSpWantAssertionsSigned',
  'samlSpWantAssertionsEncrypted',
  'samlSpMetadataValidUntil', 'samlSpMetadataCacheDuration',
  'samlSpMetadataConsumedAt', 'samlSpMetadataSignature'
];

const PROTOCOL_BY_ID = {};
PROTOCOLS.forEach(function (row) { PROTOCOL_BY_ID[row.id] = row; });

// Which declared families a KIND counts as a sighting of — the inverse of the
// `kinds` member, built once rather than searched per row per page. The value
// is a LIST because one kind can belong to two families: `oidc-relying-party`
// is a sighting of OpenID Connect AND of OAuth 2.0, since a relying party is an
// OAuth client. Dropping one of them would leave a page reporting that an
// application signing somebody in every minute had never been seen.
const PROTOCOLS_BY_KIND = {};
PROTOCOLS.forEach(function (row) {
  row.kinds.forEach(function (kind) {
    if (!PROTOCOLS_BY_KIND[kind]) PROTOCOLS_BY_KIND[kind] = [];
    if (PROTOCOLS_BY_KIND[kind].indexOf(row.id) < 0) PROTOCOLS_BY_KIND[kind].push(row.id);
  });
});

/**
 * Returns one declared protocol family's row.
 *
 * @param id - the family id
 * @returns the row, or null
 */
function protocolRow(id) {
  log.debug("Entering protocolRow().");
  log.debug("Leaving protocolRow().");
  return PROTOCOL_BY_ID[String(id || '')] || null;
}

// The declared families a record's KINDS amount to a sighting of. Used by the
// pages to mark a declared family that has actually turned up, and to notice
// one that turned up without ever being declared. A kind this table has no row
// for maps onto nothing rather than throwing: seen() warns about an unknown
// kind and records it anyway, so a record can carry one, and this function is
// not its validator.
// The kinds an entry's DECLARED families would be recorded under, in table
// order — each family's own `kind`, so ticking OAuth 2.0 alone does not make
// the entry an OpenID Connect relying party. A family with no kind (LDAP,
// SCIM and the rest) contributes nothing.
function declaredKindsOf(fields) {
  log.debug("Entering declaredKindsOf().");
  const out = [];
  valuesOf((fields || {}).appAllowedProtocol).forEach(function (id) {
    const row = protocolRow(id);
    if (row && row.kind && out.indexOf(row.kind) < 0) {
      out.push(row.kind);
    }
  });
  log.debug("Leaving declaredKindsOf(). " + out.length + " kind(s).");
  return out;
}

/**
 * Translates observed application kinds into the declared protocol families
 * they belong to.
 *
 * @param kinds - the observed kinds
 * @returns the family ids, in table order
 */
function protocolIdsForKinds(kinds) {
  log.debug("Entering protocolIdsForKinds().");
  const out = [];
  (kinds || []).forEach(function (kind) {
    (PROTOCOLS_BY_KIND[String(kind)] || []).forEach(function (id) {
      if (out.indexOf(id) < 0) out.push(id);
    });
  });
  log.debug("Leaving protocolIdsForKinds().");
  // Table order, for the reason normaliseProtocols() puts a declaration back
  // into it: two lists in the same order can be read against each other.
  return PROTOCOL_IDS.filter(function (id) { return out.indexOf(id) >= 0; });
}

// A declared list as it arrives from a form's checkboxes or an API body, made
// into a validated list of ids or into the one refusal this vocabulary makes.
//
// It is REFUSED rather than recorded when a value is not in the table, which is
// the same decision createApplication() makes about `kind` and for the same
// reason: a typo that silently became a new protocol family is how one
// application comes to be declared for `saml2` and `saml-2` and read as two
// different things by whatever comes to read this attribute later. Duplicates
// and blanks are dropped rather than refused — a form that posts one box twice
// is a browser doing something odd, not a caller asking for something wrong.
/**
 * Turns a submitted list of protocol families into a validated list of ids.
 *
 * Duplicates and blanks are dropped; an unknown family refuses the whole list.
 *
 * @param value - a list or a comma- or space-separated string of family ids
 * @returns `ok` and the ids in table order, or `ok: false` with `errors`
 */
function normaliseProtocols(value) {
  log.debug("Entering normaliseProtocols().");
  const asked = (Array.isArray(value) ? value : [value])
    .filter(function (one) { return one !== undefined && one !== null; })
    // A single string may carry several, because a JSON caller writing this by
    // hand will send "oauth2 oidc" or "oauth2,oidc" at least as often as an
    // array, and the checkbox form sends one value per field either way.
    .reduce(function (all, one) {
      return all.concat(String(one).split(/[\s,]+/));
    },
            [])
    .map(function (one) { return one.trim(); })
    .filter(Boolean);
  const chosen = [];
  const unknown = [];
  asked.forEach(function (one) {
    if (PROTOCOL_IDS.indexOf(one) < 0) {
      if (unknown.indexOf(one) < 0) unknown.push(one);
      return;
    }
    if (chosen.indexOf(one) < 0) chosen.push(one);
  });
  if (unknown.length) {
    log.debug("Leaving normaliseProtocols(). " + unknown.length + " unknown.");
    return errorCodes.mark({ ok: false, protocols: [],
             errors: [unknown.map(function (one) { return '"' + one + '"'; })
                             .join(', ') +
                      (unknown.length > 1 ? ' are not protocol families' : ' ' +
                          'is not a protocol family') +
                      ' this registry knows. The ' + PROTOCOL_IDS.length + ' ' +
                          'are: ' +
                      PROTOCOL_IDS.join(', ') + '.'] }, 'STS-REG-0005');
  }
  // Back into TABLE ORDER rather than the order they were ticked in. The table
  // is ordered by how a reader thinks about the families, and an entry whose
  // attribute order depends on which box somebody clicked first would make two
  // identical declarations look different in an ldapsearch.
  const ordered = PROTOCOL_IDS.filter(function (id) {
    return chosen.indexOf(id) >= 0;
  });
  log.debug("Leaving normaliseProtocols(). " + ordered.length + " " +
      "family/families.");
  return { ok: true, protocols: ordered, errors: [] };
}

// ---------------------------------------------------------------------------
// THE SCHEMA.
//
// One row per attribute, and the row is the whole definition: `GET
// /admin/ldap/applications` publishes this table, `ldap_server.js` builds the
// entry from it, and there is no second list anywhere to update. An attribute
// that is not here is not written, which is what makes the published schema
// worth reading — the lesson `vc_claims.js` learned about an issuer advertising
// five claims and minting fourteen.
//
// `single` vs `multi` is load-bearing rather than descriptive, because it says
// how a repeat is treated. A multi-valued attribute ACCUMULATES — a second
// redirect URI joins the first — and a single-valued one is ASSIGNED. Getting
// that backwards on a counter is the trap `applyVcAttributes()` writes its
// second rule about: an entry that accumulated one `appAuthentications` per
// sign-in would be the visible symptom of a bug nobody could locate.
// ---------------------------------------------------------------------------
/**
 * The published schema of an `ou=applications` entry: its object classes, and
 * every attribute with its kind (single or multi), whether it is editable, the
 * families it applies to and a sentence on what it holds.
 */
// **THE TABLE IS NOT IN THIS FILE (#1390).** It is written in TypeSpec, in
// models/directory/application.tsp, with the reasoning for each row. The image
// build compiles that and writes the file read here. A row is added there, and
// common/compiled_tree.js refuses a tree that does not have this file.
const SCHEMA = ModelTables.schema('application');

// WHAT A CONSOLE MAY CHANGE is each row's `editable` (`set`, `multi` or
// false), written in the model beside the row with the reasoning that used to
// head a table here (#1579). One table answers "what is this attribute?" and
// "may I change it?": the console builds its two selects from it and the
// action validates against the same thing.

const ATTRIBUTE_BY_NAME = {};
SCHEMA.attributes.forEach(function (row) {
  ATTRIBUTE_BY_NAME[row.name] = row;
});

/**
 * Returns the schema rows that may be edited, optionally only those editable in
 * one mode.
 *
 * @param mode - the editing mode to match; any editable row when omitted
 * @returns the rows
 */
function editableAttributes(mode) {
  log.debug("Entering editableAttributes().");
  log.debug("Leaving editableAttributes().");
  return SCHEMA.attributes.filter(function (row) {
    return mode ? row.editable === mode : !!row.editable;
  });
}

// ---------------------------------------------------------------------------
// AN ATTRIBUTE THAT ONLY MEANS SOMETHING TO SOME FAMILIES, AND THE TWO
// FUNCTIONS THAT ARE THE WHOLE MECHANISM.
//
// A SCHEMA row may carry `families: ['oauth2', 'oidc']`. Fifteen do today —
// `oauthTokenExchangeRefreshToken`, whose own block argues why it is the first,
// `ssfAllowedEvents` (2026-09-12), which carries its own `familyWhy` so the
// refusal names what IT does rather than the token endpoint, RFC 9701's three
// `oauthIntrospection*` attributes (2026-09-13), each with its own, and the
// RFC 9101, RFC 9126, RFC 9396 and RFC 9470 attributes of the same day — and
// the rule it declares is that the attribute may be WRITTEN only onto an entry
// declared for at least one of those families.
//
// IT IS A TABLE AND NOT A SPECIAL CASE, deliberately, and for the reason
// OVERRIDE_ATTRIBUTES is built from the rows rather than written out: a second
// family-scoped attribute must cost a member on its row and nothing else. The
// alternative — an `if (attribute === ...)` in updateApplication() beside the
// permission rules — would have been shorter today and would be the place the
// console's idea of what it may offer eventually disagrees with the action's.
//
// THE TEST IS `appAllowedProtocol` AND NOT `appProtocol`, which is the
// declared-versus-derived line the editability header draws, applied to a
// refusal. What somebody DECLARED the application is for is a statement they
// made and can change; what this service has SEEN it do is a fact about the
// past, and an application that has been ticked for OAuth 2.0 and has never yet
// made a request is exactly the entry somebody is configuring when they reach
// for this. Testing the derived attribute would refuse every write until after
// the first token request, which is the wrong way round.
// ---------------------------------------------------------------------------
/**
 * Returns the protocol families an application was declared for
 * (`appAllowedProtocol`), lower-cased.
 *
 * @param record - the application record or view
 * @returns the family ids
 */
function declaredFamiliesOf(record) {
  log.debug("Entering declaredFamiliesOf().");
  log.debug("Leaving declaredFamiliesOf().");
  return valuesOf((record && record.fields || {}).appAllowedProtocol)
    .map(function (one) { return String(one).trim().toLowerCase(); })
    .filter(function (one) { return !!one; });
}

// ---------------------------------------------------------------------------
// THE DID DOCUMENT'S VALUES (2026-10-01): '' when a value of didPublicKeyJwk,
// didService or didAlsoKnownAs is one the document can publish, and the
// sentence to refuse it with otherwise (STS-REG-0204). Checked as a resolver
// would read it, because a value this service accepts is one it then
// publishes to anybody:
//
//   * a KEY is imported by node's crypto (an EC point off its curve, an RSA
//     key with no modulus, does not import), must be a SIGNING key (the
//     document lists it under authentication and assertionMethod, so X25519
//     and X448 are refused), RSA at 2048 bits or more, ML-DSA's three sets
//     for AKP, no private member, `use` sig where given, and an `alg` that
//     belongs to the key where given;
//   * a SERVICE's type is one the W3C DID Specification Registries define, or
//     an absolute URI (a private type named so it collides with nobody's) —
//     which is what refuses a typo of a registered type; its endpoint is an
//     absolute http(s) URL with a host, https for anything but localhost, and
//     for LinkedDomains an ORIGIN, as the DIF Well-Known DID Configuration
//     reads it;
//   * an alsoKnownAs is an absolute http(s) URL, a URN or a DID.
//
// A value already on the entry is refused a second time (didDuplicateProblem).
// ---------------------------------------------------------------------------
const DID_PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k',
                                 'priv'];

/** The service types the W3C DID Specification Registries define. */
const DID_SERVICE_TYPES = ['LinkedDomains', 'DIDCommMessaging',
                           'LinkedVerifiablePresentation',
                           'DecentralizedWebNode', 'CredentialRegistry',
                           'WotThing', 'WotDirectory'];

// The algorithms a JWK's `alg` may name, by what the key is.
const DID_KEY_ALGS = {
  'EC P-256': ['ES256'], 'EC P-384': ['ES384'], 'EC P-521': ['ES512'],
  'EC secp256k1': ['ES256K'], 'OKP Ed25519': ['EdDSA', 'Ed25519'],
  'OKP Ed448': ['EdDSA', 'Ed448'],
  RSA: ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']
};

/**
 * The algorithms an AKP key may name: the ML-DSA parameter sets and, since
 * #2685, every JOSE composite (the two hybrids since #2634), whose `pub` is
 * the concatenation draft-ietf-jose-pq-composite-sigs section 4 defines.
 */
const DID_AKP_ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
  .concat(algorithmRegistry.compositeJoseNames());

// An absolute http(s) URL with a host, parsed rather than matched; null when
// it is not one.
function didUrlOf(text) {
  log.debug("Entering didUrlOf().");
  let url = null;
  try {
    url = new URL(String(text));
  } catch (e) {
    log.debug("Caught in didUrlOf(): " + ((e && e.message) || e));
    url = null;
  }
  const ok = url && (url.protocol === 'https:' || url.protocol === 'http:') &&
    !!url.hostname && !/\s/.test(String(text)) ? url : null;
  log.debug("Leaving didUrlOf().");
  return ok;
}

// Whether a URL's host is this machine, where plain http is allowed.
function didLocalHost(url) {
  log.debug("Entering didLocalHost().");
  log.debug("Leaving didLocalHost().");
  return ['localhost', '127.0.0.1', '[::1]'].indexOf(url.hostname) >= 0;
}

// The key problem, or ''.
function didKeyProblem(jwk) {
  log.debug("Entering didKeyProblem().");
  const kty = String(jwk.kty || '');
  if (['EC', 'OKP', 'RSA', 'AKP'].indexOf(kty) < 0) {
    log.debug("Leaving didKeyProblem(). No usable kty.");
    return 'didPublicKeyJwk takes an EC, OKP, RSA or AKP key; this one\'s ' +
           'kty is "' + kty + '".';
  }
  const secret = DID_PRIVATE_JWK_MEMBERS.filter(function (member) {
    return jwk[member] !== undefined;
  });
  if (secret.length) {
    log.debug("Leaving didKeyProblem(). A private member.");
    return 'didPublicKeyJwk takes the PUBLIC half of a key only, because ' +
           'the DID document is published to anybody; this one carries ' +
           secret.join(', ') + '.';
  }
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    log.debug("Leaving didKeyProblem(). Not a signing use.");
    return 'didPublicKeyJwk keys are listed for authentication and ' +
           'assertionMethod, so their use is "sig"; this one says "' +
           String(jwk.use) + '".';
  }
  if (kty === 'AKP') {
    const ok = DID_AKP_ALGS.indexOf(String(jwk.alg)) >= 0 &&
      typeof jwk.pub === 'string' && /^[A-Za-z0-9_-]+$/.test(jwk.pub);
    log.debug("Leaving didKeyProblem(). AKP " + (ok ? 'ok' : 'refused') + ".");
    return ok ? '' : 'An AKP key in didPublicKeyJwk needs an alg of ' +
      DID_AKP_ALGS.join(', ') + ' and a base64url pub.';
  }
  if (kty === 'OKP' && ['Ed25519', 'Ed448'].indexOf(String(jwk.crv)) < 0) {
    log.debug("Leaving didKeyProblem(). Not a signing curve.");
    return 'An OKP key in didPublicKeyJwk must be Ed25519 or Ed448, a ' +
           'signing curve; "' + String(jwk.crv || '') + '" is not.';
  }
  let key = null;
  try {
    key = stsCrypto.publicKeyFromJwk(jwk);
  } catch (e) {
    log.debug("Caught in didKeyProblem(): " + ((e && e.message) || e));
    key = null;
  }
  if (!key) {
    log.debug("Leaving didKeyProblem(). Does not import.");
    return 'didPublicKeyJwk could not read this key: its members do not ' +
           'make a valid ' + kty + (jwk.crv ? ' ' + String(jwk.crv) : '') +
           ' public key.';
  }
  if (kty === 'RSA') {
    const bits = (key.asymmetricKeyDetails || {}).modulusLength || 0;
    if (bits < 2048) {
      log.debug("Leaving didKeyProblem(). RSA too short.");
      return 'An RSA key in didPublicKeyJwk must be 2048 bits or more; this ' +
             'one is ' + bits + '.';
    }
  }
  const shape = kty === 'RSA' ? 'RSA' : kty + ' ' + String(jwk.crv || '');
  const algs = DID_KEY_ALGS[shape];
  if (!algs) {
    log.debug("Leaving didKeyProblem(). An unsupported curve.");
    return 'didPublicKeyJwk takes EC keys on P-256, P-384, P-521 or ' +
           'secp256k1; "' + String(jwk.crv || '') + '" is not one.';
  }
  if (jwk.alg !== undefined && algs.indexOf(String(jwk.alg)) < 0) {
    log.debug("Leaving didKeyProblem(). An alg the key does not have.");
    return 'This ' + shape + ' key cannot be used with alg "' +
           String(jwk.alg) + '"; it takes ' + algs.join(', ') + '.';
  }
  log.debug("Leaving didKeyProblem(). A public signing key.");
  return '';
}

// AN APPLICATION'S OWN CLAIM ROWS (2026-10-01), held at the write to the
// rules the realm's sets are: `admin_stats.checkClaimEntries()`, required
// lazily because that module requires this one.
const CLAIM_ROW_SETS = {
  oauthClaimsAccessToken: 'access_token',
  oauthClaimsIdToken: 'id_token',
  oauthClaimsUserinfo: 'userinfo',
  saml2CustomAttributes: 'saml2',
  saml11CustomAttributes: 'saml11',
  krb5ClaimsPac: 'kerberos-pac',
  gnapClaimsAccessToken: 'gnap_access_token'
};

/**
 * Says whether a value of one of an application's claim-set attributes is
 * acceptable: a JSON array of rows the claim-set rules accept.
 *
 * @param attribute - the attribute being written
 * @param value - the value
 * @returns '' when it is, the refusal sentence otherwise
 */
function claimRowsProblem(attribute, value) {
  log.debug("Entering claimRowsProblem(). attribute=" + attribute);
  const setId = CLAIM_ROW_SETS[attribute];
  const text = String(value == null ? '' : value).trim();
  if (!setId || !text) {
    log.debug("Leaving claimRowsProblem(). Not a claim-set value.");
    return '';
  }
  let rows = null;
  try {
    rows = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in claimRowsProblem(): " + ((e && e.message) || e));
    rows = null;
  }
  if (!Array.isArray(rows)) {
    log.debug("Leaving claimRowsProblem(). Not an array.");
    return attribute + ' holds a JSON array of claim rows.';
  }
  const checked = require('./admin_stats').checkClaimEntries(setId, rows);
  log.debug("Leaving claimRowsProblem(). " + (checked.ok ? 'ok' : 'refused'));
  return checked.ok ? '' : checked.errors.join(' ');
}

// AN APPLICATION'S OWN ATTRIBUTE SELECTIONS (#495), held at the write to the
// catalogue: `claim_attributes.ts` and `vc_claims.ts`, required lazily because
// both reach this module through `admin_stats.js`. Shared by the two (one
// catalogue), each asked through its own module so a rename there is
// followed here.
const CLAIM_SELECTION_ATTRIBUTES = [
  'oauthClaimAttributesAccessToken', 'oauthClaimAttributesIdToken',
  'oauthClaimAttributesUserinfo', 'saml2ClaimAttributes',
  'saml11ClaimAttributes', 'vcCredentialClaimAttributes'
];

/**
 * Says whether a value of one of an application's attribute-selection
 * attributes is acceptable: a JSON array of catalogue attribute names.
 *
 * @param attribute - the attribute being written
 * @param value - the value
 * @returns '' when it is, the refusal sentence otherwise
 */
function claimSelectionProblem(attribute, value) {
  log.debug("Entering claimSelectionProblem(). attribute=" + attribute);
  const text = String(value == null ? '' : value).trim();
  if (CLAIM_SELECTION_ATTRIBUTES.indexOf(attribute) < 0 || !text) {
    log.debug("Leaving claimSelectionProblem(). Not a selection value.");
    return '';
  }
  let names = null;
  try {
    names = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in claimSelectionProblem(): " +
              ((e && e.message) || e));
    names = null;
  }
  if (!Array.isArray(names)) {
    log.debug("Leaving claimSelectionProblem(). Not an array.");
    return attribute + ' holds a JSON array of attribute names.';
  }
  const checker = attribute === 'vcCredentialClaimAttributes'
    ? require('../oid4vc/vc_claims') : require('./claim_attributes');
  const checked = checker.checkNames(names);
  log.debug("Leaving claimSelectionProblem(). " +
            (checked.ok ? 'ok' : 'refused'));
  return checked.ok ? '' : checked.errors.join(' ');
}

// A RESOURCE SERVER'S CLAIMS PER PERMISSION (2026-10-09), held at the write:
// keys are permissions the entry exposes, values catalogue names. Asked of
// `claim_attributes.ts` lazily, for claimSelectionProblem()'s reason.
/**
 * Says whether an `oauthPermissionClaims` value is acceptable for an entry.
 *
 * @param value - the JSON text
 * @param record - the entry it would be written to (record or view)
 * @returns '' when it is, the refusal sentence otherwise
 */
function permissionClaimsProblem(value, record) {
  log.debug("Entering permissionClaimsProblem().");
  const exposed = permissionsOf(record).map(function (one) {
    return one.name;
  });
  const out = require('./claim_attributes').permissionClaimsProblem(value,
                                                                    exposed);
  log.debug("Leaving permissionClaimsProblem(). " + (out ? 'refused' : 'ok'));
  return out;
}

/**
 * Says whether a value of one of the DID document attributes can be
 * published.
 *
 * @param attribute - the attribute being written
 * @param value - one value
 * @returns '' when it can, the refusal sentence otherwise
 */
function didValueProblem(attribute, value) {
  log.debug("Entering didValueProblem(). attribute=" + attribute);
  const text = String(value == null ? '' : value).trim();
  if (!text || ['didPublicKeyJwk', 'didService', 'didAlsoKnownAs',
                'didPrivateKeys'].indexOf(attribute) < 0) {
    log.debug("Leaving didValueProblem(). Not a DID value.");
    return '';
  }
  if (attribute === 'didPrivateKeys') {
    let keys = null;
    try {
      keys = isSealed(text) ? [] : JSON.parse(text);
    } catch (e) {
      log.debug("Caught in didValueProblem(): " + ((e && e.message) || e));
      keys = null;
    }
    // An EC or OKP key's private member is `d`; a post-quantum one's
    // (#2714) is an AKP JWK whose `priv` is the seed (RFC 9964 section 3),
    // for one of the algorithms Generate a key pair makes.
    const ok = Array.isArray(keys) && keys.every(function (one) {
      if (!one || typeof one !== 'object') {
        return false;
      }
      if (String(one.kty) === 'AKP') {
        return typeof one.priv === 'string' &&
          stsCrypto.PQ_SIGNING_JWK_PAIR_ALGS.indexOf(String(one.alg)) >= 0;
      }
      return typeof one.d === 'string' &&
        ['EC', 'OKP'].indexOf(String(one.kty)) >= 0;
    });
    log.debug("Leaving didValueProblem(). Private keys " +
              (ok ? 'ok' : 'refused') + ".");
    return ok ? '' : 'didPrivateKeys holds a JSON array of private EC, ' +
      'OKP or AKP JWKs, written by Generate a key pair.';
  }
  if (attribute === 'didPublicKeyJwk') {
    let jwk = null;
    try {
      jwk = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in didValueProblem(): " + ((e && e.message) || e));
      jwk = null;
    }
    if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) {
      log.debug("Leaving didValueProblem(). Not a JSON object.");
      return 'didPublicKeyJwk takes one JWK as a JSON object per value, such ' +
             'as {"kty":"EC","crv":"P-256","x":"…","y":"…"}.';
    }
    const problem = didKeyProblem(jwk);
    log.debug("Leaving didValueProblem(). Key " +
              (problem ? 'refused' : 'ok') + ".");
    return problem;
  }
  if (attribute === 'didService') {
    const bar = text.indexOf('|');
    const type = bar > 0 ? text.slice(0, bar).trim() : '';
    const endpoint = bar > 0 ? text.slice(bar + 1).trim() : '';
    const form = 'didService takes <type>|<serviceEndpoint>, such as ' +
                 'LinkedDomains|https://app.example.com';
    if (!type || !endpoint) {
      log.debug("Leaving didValueProblem(). Not type|endpoint.");
      return form + '; "' + text + '" is not.';
    }
    const registered = DID_SERVICE_TYPES.indexOf(type) >= 0;
    if (!registered && !/^[A-Za-z][A-Za-z0-9+.-]*:\S+$/.test(type)) {
      const near = DID_SERVICE_TYPES.filter(function (one) {
        return one.toLowerCase() === type.toLowerCase() ||
          one.toLowerCase().indexOf(type.toLowerCase()) >= 0 ||
          type.toLowerCase().indexOf(one.toLowerCase()) >= 0;
      });
      log.debug("Leaving didValueProblem(). An unregistered type.");
      return 'The service type "' + type + '" is not one the W3C DID ' +
             'Specification Registries define (' +
             DID_SERVICE_TYPES.join(', ') + '); a type of your own must be ' +
             'an absolute URI.' +
             (near.length ? ' Did you mean ' + near.join(' or ') + '?' : '');
    }
    const url = didUrlOf(endpoint);
    if (!url) {
      log.debug("Leaving didValueProblem(). Not a URL endpoint.");
      return form + '; the endpoint "' + endpoint + '" is not an absolute ' +
             'http or https URL.';
    }
    if (url.protocol !== 'https:' && !didLocalHost(url)) {
      log.debug("Leaving didValueProblem(). Plain http.");
      return 'A service endpoint must be https, except on localhost; "' +
             endpoint + '" is not.';
    }
    if (url.username || url.password) {
      log.debug("Leaving didValueProblem(). Credentials in the URL.");
      return 'A service endpoint may not carry a user name or password; "' +
             endpoint + '" does.';
    }
    if (type === 'LinkedDomains' &&
        (url.pathname !== '/' || url.search || url.hash)) {
      log.debug("Leaving didValueProblem(). LinkedDomains not an origin.");
      return 'A LinkedDomains endpoint is an origin — scheme, host and ' +
             'port, with no path — such as https://app.example.com; "' +
             endpoint + '" is not.';
    }
    log.debug("Leaving didValueProblem(). A service.");
    return '';
  }
  const asUrl = /^https?:/i.test(text) ? didUrlOf(text) : null;
  const ok = asUrl ||
    /^urn:[A-Za-z0-9][A-Za-z0-9-]{0,31}:\S+$/i.test(text) ||
    /^did:[a-z0-9]+:[A-Za-z0-9._:%-]*[A-Za-z0-9._-]$/.test(text);
  if (!ok) {
    log.debug("Leaving didValueProblem(). Not a URI.");
    return 'didAlsoKnownAs takes an absolute https URL, a URN or a DID, ' +
           'such as https://app.example.com; "' + text + '" is not.';
  }
  log.debug("Leaving didValueProblem(). A URI.");
  return '';
}

// What makes two values of a DID attribute the same: a key's RFC 7638
// thumbprint (so the same key with another kid or member order is the same
// key), and otherwise the trimmed text, case-folded for a URL's host.
function didSameness(attribute, value) {
  log.debug("Entering didSameness().");
  const text = String(value == null ? '' : value).trim();
  if (attribute === 'didPublicKeyJwk') {
    let thumb = text;
    try {
      const jwk = JSON.parse(text);
      thumb = 'jkt:' + require('./crypto').jwkThumbprint(jwk);
    } catch (e) {
      log.debug("Caught in didSameness(): " + ((e && e.message) || e));
      thumb = text;
    }
    log.debug("Leaving didSameness().");
    return thumb;
  }
  log.debug("Leaving didSameness().");
  return text.toLowerCase();
}

/**
 * Says whether a DID document value is already among an entry's values.
 *
 * @param attribute - the attribute being written
 * @param value - the value being added
 * @param existing - the values already there
 * @returns '' when it is new, the refusal sentence otherwise
 */
function didDuplicateProblem(attribute, value, existing) {
  log.debug("Entering didDuplicateProblem(). attribute=" + attribute);
  if (['didPublicKeyJwk', 'didService', 'didAlsoKnownAs']
        .indexOf(attribute) < 0) {
    log.debug("Leaving didDuplicateProblem(). Not a DID value.");
    return '';
  }
  const mine = didSameness(attribute, value);
  const twice = [].concat(existing || []).some(function (one) {
    return didSameness(attribute, one) === mine;
  });
  log.debug("Leaving didDuplicateProblem(). " + (twice ? 'Twice.' : 'New.'));
  return twice ? attribute + ' already holds ' +
    (attribute === 'didPublicKeyJwk' ? 'this key' : '"' +
      String(value).trim() + '"') + '; each value appears once.' : '';
}

/**
 * Returns the protocol families the application with this identifier is
 * declared for, or none when it is unknown.
 *
 * @param identifier - the application's identifier
 * @returns the family ids
 */
function declaredFamiliesFor(identifier) {
  log.debug("Entering declaredFamiliesFor().");
  const loaded = load(identifier);
  log.debug("Leaving declaredFamiliesFor().");
  return loaded.known ? declaredFamiliesOf(loaded.record) : [];
}

// '' when the write is allowed, and the sentence to refuse it with otherwise.
// `declared` is a list of family ids — from the entry for an update, and from
// what the create is about to write for a create, which is why it is a
// parameter rather than being read in here.
/**
 * Says whether a write of an attribute is refused because the application is
 * declared for none of the families the attribute belongs to.
 *
 * @param attributeName - the attribute being written
 * @param declared - the family ids the entry is (or is about to be) declared
 *   for
 * @param identifier - the application's identifier, for the sentence
 * @returns the refusal sentence, or ''
 */
function familyRefusal(attributeName, declared, identifier) {
  log.debug("Entering familyRefusal(). attribute=" + attributeName);
  const row = ATTRIBUTE_BY_NAME[attributeName];
  if (!row || !row.families || !row.families.length) {
    log.debug("Leaving familyRefusal(). Not family-scoped.");
    return '';
  }
  const held = (declared || []).map(function (one) {
    return String(one).trim().toLowerCase();
  });
  const matched = row.families.filter(function (id) {
    return held.indexOf(id) >= 0;
  });
  if (matched.length) {
    log.debug("Leaving familyRefusal(). Declared for " + matched.join(', ') +
              ".");
    return '';
  }
  const labels = row.families.map(function (id) {
    const family = PROTOCOL_BY_ID[id];
    return family ? family.label : id;
  });
  log.debug("Leaving familyRefusal(). Refused.");
  return '"' + attributeName + '" applies to the ' + labels.join(' and ') +
         ' ' + (labels.length === 1 ? 'family' : 'families') + ', and "' +
         String(identifier) + '" is declared for ' +
         (held.length ? held.join(', ') : 'no family at all') + '. ' +
         (row.familyWhy || 'It decides what the TOKEN ENDPOINT does for one ' +
          'client_id, so on an entry no token request can ever name it would ' +
          'sit there looking like a policy that was in force.') + ' Add ' +
         labels.join(' or ') + ' to `appAllowedProtocol` first — that is the ' +
         'tick box on /admin/applications/new and the `protocols` member of ' +
         'the create — and then set this. An `ldapmodify` reaches the ' +
         'attribute like every other and is not checked.';
}

// ---------------------------------------------------------------------------
// THE ATTRIBUTES A DECLARATION IS MADE OF, ONE ROW PER ATTRIBUTE AND NOT ONE
// PER FAMILY.
//
// `/admin/applications/new` draws a field for each of these and `GET
// /admin-api/applications/new` publishes them, so the form and the document a
// caller reads to learn what it may send come off ONE walk of the PROTOCOLS
// table. Building the list in the console instead was the obvious thing and it
// is exactly the drift this module exists to prevent: the page would have had
// its own idea of which attribute a family's identifier goes in, and
// `createApplication()` would have had another.
//
// **IT IS DEDUPED BY ATTRIBUTE**, which is why there are fewer identifier
// rows than families (eleven for sixteen today). Three
// families name `oauthClientId` and two name `samlEntityId`, because the
// specifications genuinely share those identifiers — see the PROTOCOLS header —
// so a row carries the LIST of families it serves and the form says so under
// the field. Two inputs writing one attribute would be a form that silently
// dropped whichever the reader filled in second.
//
// The order is first appearance in the PROTOCOLS table, with a family's
// identifier ahead of its redirect URI, so the fields read in the order the
// checkboxes above them do.
// ---------------------------------------------------------------------------
/**
 * Returns the identifier and redirect-URI attributes the create form is built
 * from, one per attribute, each with the families it serves.
 *
 * @returns the rows, in the order the PROTOCOLS table first names them
 */
function declarationAttributes() {
  log.debug("Entering declarationAttributes().");
  const rows = [];
  const byAttribute = {};
  function note(attribute, role, family) {
    log.debug("Entering note().");
    if (!attribute) {
      log.debug("Leaving note().");
      return;
    }
    const schemaRow = ATTRIBUTE_BY_NAME[attribute];
    if (!schemaRow) {
      // A family naming an attribute the schema does not have. It cannot be
      // written — setField() refuses it — so drawing a field for it would be
      // offering a control whose only outcome is a silent no. Warned rather
      // than thrown for the reason setField() warns: this is a table somebody
      // edited, and the service starting is more useful than it not.
      log.warn('applications: the protocol table names "' + attribute + '" ' +
               'as an attribute and SCHEMA.attributes has no such row. No ' +
               'field is offered for it. Add the row rather than removing ' +
               'the reference.');
      log.debug("Leaving note().");
      return;
    }
    if (!byAttribute[attribute]) {
      byAttribute[attribute] = {
        attribute: attribute,
        role: role,
        kind: schemaRow.kind,
        editable: schemaRow.editable,
        sensitive: !!schemaRow.sensitive,
        what: schemaRow.what,
        families: []
      };
      rows.push(byAttribute[attribute]);
    }
    byAttribute[attribute].families.push({ id: family.id,
                                           label: family.label });
    log.debug("Leaving note().");
  }
  PROTOCOLS.forEach(function (family) {
    note(family.identifierAttribute, 'identifier', family);
    note(family.redirectAttribute, 'redirect', family);
    // WHERE A SIGN-OUT GOES, for the four families that have one. SAML 1.1 is
    // the interesting absence and it is not an oversight: 1.1 has no Single
    // Logout at all — that arrived with SAML 2.0 — so a field for it would be
    // a control whose value nothing could ever read. The same is true of
    // WS-Trust, Kerberos, LDAP, SCIM, SPIFFE, mTLS and the two OID4VC
    // families, and of federation, which does not consume a federated
    // sign-out either.
    note(family.logoutAttribute, 'logout', family);
    // WHERE AN EVENT GOES, for the one family that has one. It is a fourth
    // ROLE rather than being folded into `redirectAttribute` above, and the
    // distinction is not pedantry: a redirect is where a BROWSER is sent back
    // to after a protocol hop, and this is a URL THIS SERVICE OPENS A
    // CONNECTION TO. Calling it a redirect would make a table this repository
    // reads literally say something false about the one attribute here with
    // an outbound request behind it.
    note(family.deliveryAttribute, 'delivery', family);
    // WHICH EVENTS A RECEIVER MAY BE SENT, for the same one family
    // (2026-09-12). A role of its own because it is the only attribute on this
    // walk that LIMITS a protocol rather than describing an application — see
    // the `ssfAllowedEvents` schema row.
    note(family.eventsAttribute, 'events', family);
    // The client secret, which only the two OAuth families have. It is on this
    // walk rather than being special-cased on the form for the reason the
    // redirect URI is: the form, `GET /admin-api/applications/new` and
    // `createApplication()`'s accepted set all read this one list, so a field
    // that exists on one of them exists on all three.
    note(family.secretAttribute, 'secret', family);
  });
  // THE CORS ORIGINS (2026-09-18) — the one declaration that belongs to NO
  // family, and so the one row this walk cannot reach through PROTOCOLS.
  //
  // `appCorsOrigin` configures CORS on EVERY endpoint this service publishes:
  // `common/cors.js` asks it for a request that names this application as its
  // client, whatever the family, and asks every application's list for one
  // that names nobody (discovery, a JWKS, a DID document, every preflight).
  // The schema row says so by carrying no `families`, and familyRefusal() lets
  // it through on an entry declared for nothing at all.
  //
  // IT WAS ON NO FORM UNTIL THIS ROW. `createApplication()` accepted it and
  // the management API took it — both read `fields` whole — but the create
  // form draws a section PER ROLE out of this list, and an attribute that was
  // not in the list was a field nobody could type into from the console. A
  // row here puts it in all three readers at once, which is the reason this
  // is a table rather than a form.
  //
  // `families: []` and `everyFamily: true`, rather than every family listed:
  // an empty list is what makes the form's section UNCONDITIONAL (a section
  // carries the union of its rows' families, and none means no `pf` class, so
  // it is shown whatever is ticked), and `everyFamily` is what lets a reader
  // tell "applies to all" from "applies to none" without inferring it.
  const cors = ATTRIBUTE_BY_NAME.appCorsOrigin;
  if (cors) {
    rows.push({ attribute: 'appCorsOrigin', role: 'cors', kind: cors.kind,
                editable: cors.editable, sensitive: !!cors.sensitive,
                what: cors.what, families: [], everyFamily: true });
  }
  log.debug("Leaving declarationAttributes(). " + rows.length + " " +
      "attribute(s) for " +
            PROTOCOLS.length + " family/families.");
  return rows;
}

/**
 * The names of the attributes `declarationAttributes()` returns.
 */
const DECLARATION_ATTRIBUTE_NAMES = declarationAttributes().map(function (row) {
  return row.attribute;
});

// The identifier half of that table, computed ONCE rather than per call. Every
// caller of identifiersOf() below asks the same question of the same closed
// table, and declarationAttributes() walks PROTOCOLS and can WARN while it does
// — a page that asked it per box would print that warning once per box.
const IDENTIFIER_ATTRIBUTES = declarationAttributes().filter(function (row) {
  return row.role === 'identifier';
});

// ---------------------------------------------------------------------------
// A PRIMARY NAME IS THE REGISTRY IDENTIFIER (#393).
//
// The create form used to ask for three strings that were usually one: the
// registry identifier, a display name, and the ticked family's identifier
// attribute. The display name was already optional (`blankRecord()` names the
// entry after its identifier, and a create overwrites that only when a name
// is given). The family's identifier attribute is the same kind of default.
//
// **THREE ATTRIBUTES ARE A DIFFERENT KIND OF NAME AND ARE NEVER FILLED.**
// `oauthTlsClientAuthSubjectDn` is the certificate subject RFC 8705 matches,
// one DN, and writing a client_id into it would make mutual TLS match a
// subject nobody has. `ldapBindDn` is the DN a client binds as, not the key
// this entry is filed under. `spiffeWorkloadId` is a `spiffe://` URI, and a
// SPIFFE identity lives under `ou=spiffe` rather than here. Each stays a
// field of its own on both views of the form.
//
// Everything else a family names as its identifier — a client_id, an
// entityID, a wtrealm, an AppliesTo, an SPN, a GNAP instance id — is the
// string a sighting already files the entry under. A hand-made entry that
// left the attribute empty was the odd one out.
// ---------------------------------------------------------------------------
const NOT_THE_REGISTRY_IDENTIFIER = [
  'oauthTlsClientAuthSubjectDn',
  'ldapBindDn',
  'spiffeWorkloadId'
];

/**
 * Returns the identifier attributes whose primary value is the registry
 * identifier.
 *
 * @returns the attribute names, in protocol-table order
 */
function primaryNameAttributeNames() {
  log.debug("Entering primaryNameAttributeNames().");
  const names = [];
  PROTOCOLS.forEach(function (family) {
    const attribute = family.identifierAttribute;
    if (!attribute ||
        NOT_THE_REGISTRY_IDENTIFIER.indexOf(attribute) >= 0 ||
        names.indexOf(attribute) >= 0) {
      return;
    }
    names.push(attribute);
  });
  log.debug("Leaving primaryNameAttributeNames(). " + names.length +
            " attribute(s).");
  return names;
}

const PRIMARY_NAME_ATTRIBUTES = primaryNameAttributeNames();

/**
 * Returns the primary-name attributes of the families named.
 *
 * One attribute shared by several families is returned once. An attribute
 * that is not the registry identifier is not returned.
 *
 * @param protocols - the family ids
 * @returns the attribute names, in protocol-table order
 */
function primaryNameAttributes(protocols) {
  log.debug("Entering primaryNameAttributes().");
  const declared = protocols || [];
  const wanted = [];
  PROTOCOLS.forEach(function (family) {
    if (declared.indexOf(family.id) < 0) {
      return;
    }
    const attribute = family.identifierAttribute;
    if (!attribute ||
        NOT_THE_REGISTRY_IDENTIFIER.indexOf(attribute) >= 0 ||
        wanted.indexOf(attribute) >= 0) {
      return;
    }
    wanted.push(attribute);
  });
  log.debug("Leaving primaryNameAttributes(). " +
            (wanted.length ? wanted.join(', ') : 'none') + ".");
  return wanted;
}

// ---------------------------------------------------------------------------
// EVERY PER-APPLICATION FIELD, TYPED, FOR THE CONSOLE'S FIELD GRID
// (2026-09-30).
//
// `/admin/applications/new` and an application's own page draw one grid of
// every attribute whose row is `editable`, each with the control its TYPE
// needs: a pair of true/false radio buttons for a boolean, a text box for a
// string, and a list of text boxes with a "+" and a delete button for an array
// of strings. The grid is drawn from `applicationFields()` below, so the two
// pages and `GET /admin-api/applications/new` cannot offer different fields.
//
// **THE TYPE OF AN ARRAY IS THE SCHEMA'S `multi`**; nothing else is needed.
// **A BOOLEAN IS NAMED HERE**, because the schema records an LDAP shape
// (`single`) and not a vocabulary: every attribute in BOOLEAN_ATTRIBUTES is
// read as TRUE or FALSE by the code that uses it (its schema row says so),
// and an attribute that overrides a `bool` setting is one too, which the
// console works out from the setting's own row. A load-time check below warns
// about a name here that is not a single-valued editable attribute, for the
// reason `declarationAttributes()` warns.
//
// **WHICH FAMILIES A FIELD BELONGS TO** is what decides whether the grid shows
// it for an application declared for a given set of protocols. Three sources,
// most specific first: the schema row's own `families` (the rule
// `familyRefusal()` enforces), then the families whose PROTOCOLS row names
// the attribute, then the attribute's prefix (FIELD_FAMILY_PREFIXES). An
// `app…` attribute with none of the three belongs to every family.
// ---------------------------------------------------------------------------
/**
 * The single-valued attributes that take TRUE or FALSE.
 */
const BOOLEAN_ATTRIBUTES = [
  // #552: whether an outbound SCIM client pushes.
  'scimClientEnabled',
  'oauthFrontchannelLogoutSessionRequired',
  'oauthBackchannelLogoutSessionRequired', 'oauthNativeSso',
  'oauthBackchannelUserCodeParameter', 'oauthRequireSignedRequestObject',
  'oauthRequirePushedAuthorizationRequests', 'oauthHttpSignedRequests',
  'oauthTlsClientCertificateBoundAccessTokens',
  'saml2EncryptAssertion', 'saml2EncryptLogoutNameId',
  'oauthRevokeRefreshOnLogout', 'appNotDelegated', 'appGroupsClaim',
  // #693: the did claim to a pairwise or ephemeral client.
  'oauthDidClaimWithPairwise',
  'krb5TrustedForDelegation',
  'saml2SignAssertion', 'saml2SignResponse', 'saml11SignAssertion',
  'saml11SignResponse', 'gnapBearerTokens', 'gnapSkipInteraction',
  'gnapScopedSignals', 'appFederationAutoRedirect',
  'ssfCaepIncludeReasons', 'ssfCaepOmitEventTimestamp',
  'ssfRiscIncludeReasons', 'ssfRiscOmitEventTimestamp',
  // Who may start a sign-in (#426, #710).
  'saml2IdpInitiatedSso', 'saml2SpInitiatedSso', 'saml11IdpInitiatedSso',
  'saml11SpInitiatedSso', 'wsfedIdpInitiatedSso', 'wsfedSpInitiatedSso',
  'oauthThirdPartyInitiatedLogin', 'oauthSpInitiatedSso',
  // ASVS 5.0.0 7.6.2: whether single sign-on asks first.
  'saml2SsoConsent', 'saml11SsoConsent', 'wsfedSsoConsent',
  // UMA 2.0 (#1168): whether the resource server may own resources itself.
  'umaOwnsResources',
  // #1072: whether dynamic selectable roles are offered on its sign-ins.
  'appDynamicRoleSelection'
];

/**
 * The single-valued attributes that hold a document (JSON, PEM, XML) and so
 * get a box of several lines rather than one.
 */
// ---------------------------------------------------------------------------
// THE ATTRIBUTES WHOSE VALUES ARE A CLOSED SET (2026-10-01).
//
// rcbj asked for the field grid to offer such a field's values to choose from
// rather than a text box. The schema rows hold prose, so the lists are here,
// each read from the SAME constant the validator or the protocol module
// checks against, so the form cannot offer what the service refuses. A
// function rather than a value, because several depend on the realm (the
// ML-KEM and HPKE algorithms follow keys.*) and two live in modules that
// require this one (read when asked, never at load).
//
// `oauthGrantType` and `oauthResponseType` are here since #706 (rcbj: a
// checkbox per value, no free text). They were open text until then, on the
// argument that an extension grant is a URI nobody lists in advance (RFC 6749
// section 4.5) — but the token endpoint answers `unsupported_grant_type` to
// any grant it does not implement, so declaring one is declaring nothing a
// client could use. The two lists are FLOW_GRANT_TYPES and
// FLOW_RESPONSE_TYPES below. The setting overrides take their lists from their
// setting (`config.js`'s enumValues), in the console.
// ---------------------------------------------------------------------------
// THE TWO DELEGATION SEMANTICS (#108, #186), one list for the two places that
// need it: the field grid's choices below — so the Configuration tab offers a
// checkbox per value for `appDelegationSemantics` and a choice of one for
// `appDefaultDelegationSemantics` rather than a free text box — and the check
// at the write, delegationAttributeProblem().
const DELEGATION_SEMANTICS = ['delegation', 'impersonation'];

// THE PROTOCOLS /launch/{app} CAN START (#426, #713), for the field grid's
// choices and the check at the write of `appLaunchProtocol`.
const LAUNCH_PROTOCOLS = ['saml2', 'saml11', 'wsfed', 'oidc'];

// WHAT A CLIENT MAY DECLARE IN `oauthResponseType` AND `oauthGrantType`
// (#706): every response type the authorization endpoint issues and every
// grant the token endpoint implements — the metadata's
// `response_types_supported` and `grant_types_supported` with every switch
// on, which `tests/flow_type_choices.js` holds them to. EVERY grant, not the
// realm's advertised ones: a declaration names what the client may use, and a
// client declaring the device grant while `oauth2.deviceAuthorization` is off
// is refused by the endpoint's own switch, which is the right refusal. A
// response type is written with its words in this order, which is the
// metadata's (canonicalResponseType()).
const FLOW_RESPONSE_TYPES = ['code', 'token', 'id_token', 'code token',
  'code id_token', 'id_token token', 'code id_token token', 'none'];
// THE FOUR OF THEM THAT ISSUE AN ACCESS TOKEN FROM THE AUTHORIZATION
// ENDPOINT (RFC 9700 section 2.1.2), in the same word order: the closed set
// of `oauthAllowedTokenResponseTypes` and of the setting
// `oauth2.dynamicRegistrationTokenResponseTypes` (#1296).
const TOKEN_RESPONSE_TYPES = ['token', 'code token', 'id_token token',
  'code id_token token'];
// WHAT A CLIENT MAY LIST IN `oauthResponseMode` (#2247): every response mode
// the authorization endpoint performs — the three plain ones and JARM's four,
// `response_modes_supported` with JARM on, which `tests/response_modes.js`
// holds this to. Written out here because `oauth-oidc/jarm.ts` is not a
// module this library may require.
const FLOW_RESPONSE_MODES = ['query', 'fragment', 'form_post', 'jwt',
  'query.jwt', 'fragment.jwt', 'form_post.jwt'];
const FLOW_GRANT_TYPES = ['authorization_code', 'implicit', 'refresh_token',
  'client_credentials', 'password',
  'urn:ietf:params:oauth:grant-type:token-exchange',
  'urn:ietf:params:oauth:grant-type:pre-authorized_code',
  'urn:ietf:params:oauth:grant-type:jwt-bearer',
  'urn:ietf:params:oauth:grant-type:saml2-bearer',
  'urn:openid:params:grant-type:ciba',
  'urn:ietf:params:oauth:grant-type:device_code',
  // UMA 2.0 (#1168): a client that presents permission tickets declares it,
  // and the realm's uma-authorization policy refuses one that does not.
  'urn:ietf:params:oauth:grant-type:uma-ticket'];

/**
 * A response_type value with its words sorted, the order every member of
 * FLOW_RESPONSE_TYPES is written in — so `id_token code` is stored as the
 * `code id_token` the console ticks, and the two cannot be two values.
 *
 * @param value - the value as given
 * @returns the value, its words single-spaced and sorted
 */
function canonicalResponseType(value) {
  log.debug("Entering canonicalResponseType().");
  const out = String(value === undefined || value === null ? '' : value)
    .split(/\s+/).filter(Boolean).sort().join(' ');
  log.debug("Leaving canonicalResponseType().");
  return out;
}

// ---------------------------------------------------------------------------
// AN APPLICATION MAY LIST A TOKEN RESPONSE TYPE ONLY WHILE ITS REALM ALLOWS
// THEM (#1296, rcbj's decision 2). `oauthAllowedTokenResponseTypes` is a
// permission the authorization endpoint honours only where the realm waives
// RFC 9700 section 2.1.2, so a value written while it does not is a
// permission nothing would ever honour — and one that would come into force,
// unseen, the day an administrator turned the realm's waiver on. REFUSED
// rather than recorded (the choice the ticket left open): the same reasoning
// as the registration endpoint's mirror rule (oauth-oidc/CLAUDE.md rule 3f),
// that a stored permission the server will refuse is a promise broken, and a
// refusal names the attribute and the setting so the administrator knows
// which switch comes first. Asked of `oauth2_bcp.js` LAZILY: it requires this
// module at load.
// ---------------------------------------------------------------------------
/**
 * Refuses token response types the ambient realm does not allow.
 *
 * @param values - the values being written; nothing is refused when empty
 * @returns the refusal, or '' when allowed
 */
function tokenResponseTypesProblem(values) {
  log.debug("Entering tokenResponseTypesProblem().");
  const asked = valuesOf(values).map(function (one) {
    return String(one).trim();
  }).filter(Boolean);
  if (!asked.length ||
      require('../oauth-oidc/oauth2_bcp').tokenResponsesAllowed()) {
    log.debug("Leaving tokenResponseTypesProblem(). Allowed.");
    return '';
  }
  log.debug("Leaving tokenResponseTypesProblem(). Not in this realm.");
  return 'oauthAllowedTokenResponseTypes cannot list ' + asked.join(', ') +
    ': this realm does not allow the response types that issue an access ' +
    'token from the authorization endpoint (RFC 9700 section 2.1.2). An ' +
    'administrator allows them with oauth2.allowImplicitTokenResponses, ' +
    'which OAuth 2.1 mode and the FAPI profiles override.';
}

const ATTRIBUTE_CHOICES = {
  oauthGrantType: function () {
    return FLOW_GRANT_TYPES.slice(0);
  },
  oauthResponseType: function () {
    return FLOW_RESPONSE_TYPES.slice(0);
  },
  // #2247: the response modes the authorization endpoint performs.
  oauthResponseMode: function () {
    return FLOW_RESPONSE_MODES.slice(0);
  },
  // #1296: the four token response types.
  oauthAllowedTokenResponseTypes: function () {
    return TOKEN_RESPONSE_TYPES.slice(0);
  },
  // #426: the protocols /launch/{app} can start.
  appLaunchProtocol: function () {
    return LAUNCH_PROTOCOLS.slice(0);
  },
  appDelegationSemantics: function () {
    return DELEGATION_SEMANTICS.slice(0);
  },
  appDefaultDelegationSemantics: function () {
    return DELEGATION_SEMANTICS.slice(0);
  },
  // #430: what a service says of a TGT delegated to it across a trust.
  krb5ForeignTgtDelegation: function () {
    return ['inherit', 'deny'];
  },
  oauthTokenEndpointAuthMethod: function () {
    return require('../oauth-oidc/client_auth').METHODS.slice(0);
  },
  oauthBackchannelTokenDeliveryMode: function () {
    return ['poll', 'ping', 'push'];
  },
  // The JWS lists below are narrowed to the classical algorithms while
  // `keys.postQuantumSigning` is off (helpers.offeredJwsAlgs(), 2026-10-23),
  // as the registration checks they come from are.
  oauthBackchannelAuthenticationRequestSigningAlg: function () {
    return helpers.offeredJwsAlgs(stsCrypto.JWS_ASYMMETRIC_ALGS);
  },
  oauthSubjectType: function () {
    return ['public', 'pairwise', 'ephemeral'];
  },
  oauthTokenEndpointAuthSigningAlg: function () {
    return helpers.offeredJwsAlgs(stsCrypto.JWS_SIGNING_ALGS);
  },
  // What this realm SIGNS a response with: EdDSA left out too while
  // `keys.eddsaSigning` is off (helpers.signableJwsAlgs(), #1292).
  oauthIntrospectionSignedResponseAlg: function () {
    return helpers.signableJwsAlgs(INTROSPECTION_SIGNING_ALGS);
  },
  oauthIntrospectionEncryptedResponseAlg: function () {
    return helpers.offeredJweAlgs(INTROSPECTION_ENCRYPTION_ALGS);
  },
  oauthIntrospectionEncryptedResponseEnc: function () {
    return permittedEncs(INTROSPECTION_ENCRYPTION_ENCS).slice(0);
  },
  oauthRequestObjectSigningAlg: function () {
    return helpers.offeredJwsAlgs(REQUEST_OBJECT_SIGNING_ALGS).concat(
      mode.acceptsUnsignedRequestObjects() ? ['none'] : []);
  },
  oauthRequestObjectEncryptionAlg: function () {
    return helpers.decryptableJweAlgs(REQUEST_OBJECT_ENCRYPTION_ALGS);
  },
  oauthRequestObjectEncryptionEnc: function () {
    return permittedEncs(REQUEST_OBJECT_ENCRYPTION_ENCS).slice(0);
  },
  // #290's nine algorithms, from the lists clientResponseMetadataProblem()
  // checks.
  oauthIdTokenSignedResponseAlg: function () {
    return helpers.signableJwsAlgs(stsCrypto.JWS_SIGNING_ALGS);
  },
  oauthIdTokenEncryptedResponseAlg: function () {
    return helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS);
  },
  oauthIdTokenEncryptedResponseEnc: function () {
    return permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).slice(0);
  },
  oauthUserinfoSignedResponseAlg: function () {
    return helpers.signableJwsAlgs(USERINFO_SIGNING_ALGS);
  },
  oauthUserinfoEncryptedResponseAlg: function () {
    return helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS);
  },
  oauthUserinfoEncryptedResponseEnc: function () {
    return permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).slice(0);
  },
  oauthAuthorizationSignedResponseAlg: function () {
    return helpers.signableJwsAlgs(stsCrypto.JWS_SIGNING_ALGS);
  },
  oauthAuthorizationEncryptedResponseAlg: function () {
    return helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS);
  },
  oauthAuthorizationEncryptedResponseEnc: function () {
    return permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).slice(0);
  },
  gnapMtlsTrust: function () {
    return GNAP_MTLS_TRUSTS.slice(0);
  },
  // RFC 9635 section 7.1.1: a key reference is bound to one proofing method,
  // and a shared secret cannot be proved by mutual TLS.
  gnapKeyProof: function () {
    return ['httpsig', 'jwsd', 'jws'];
  },
  gnapSymmetricAlg: function () {
    return ['HS256', 'HS384', 'HS512', 'hmac-sha256'];
  },
  gnapInteractionStartModes: function () {
    return settingValues('gnap.interactionStartModes');
  },
  gnapAccessTokenFormat: function () {
    return settingValues('gnap.accessTokenFormat');
  },
  // `default` and this realm's named authentication policies (#1148), read
  // when asked: a policy saved a moment ago is a choice at once.
  appAuthnPolicy: function () {
    return ['default'].concat(require('./authn_policy').named()
      .map(function (one) { return one.name; }));
  },
  // `default` and this realm's named passkey policies (#1235), read when
  // asked, for the same reason.
  appPasskeyPolicy: function () {
    return ['default'].concat(require('./passkey_policy').list()
      .map(function (one) { return String(one.name); })
      .filter(function (one) { return one !== 'default'; }));
  },
  // `default` and this realm's named locale policies (#1238), the same way.
  appLocalePolicy: function () {
    return ['default'].concat(require('./locale_policy').list()
      .map(function (one) { return String(one.name); })
      .filter(function (one) { return one !== 'default'; }));
  },
  // `default` and this realm's named password policies (#1236).
  appPasswordPolicy: function () {
    return ['default'].concat(require('./password_policy').list()
      .map(function (one) { return String(one.name); })
      .filter(function (one) { return one !== 'default'; }));
  },
  // `default` and this realm's named post-login policies (#1239), the same.
  appPostLoginPolicy: function () {
    return ['default'].concat(require('./post_login_policy').list()
      .map(function (one) { return String(one.name); })
      .filter(function (one) { return one !== 'default'; }));
  },
  acmeAllowedProfiles: function () {
    return enrollmentProfileChoices(false);
  },
  acmeDefaultProfile: function () {
    return enrollmentProfileChoices(false);
  },
  estAllowedProfiles: function () {
    return enrollmentProfileChoices(true);
  },
  estDefaultProfile: function () {
    return enrollmentProfileChoices(true);
  },
  scepAllowedProfiles: function () {
    return enrollmentProfileChoices(true);
  },
  scepDefaultProfile: function () {
    return enrollmentProfileChoices(true);
  },
  // A secret push destination (#221 P3), from the module that pushes.
  secretDestProvider: function () {
    return require('./secrets').DESTINATION_PROVIDERS.slice(0);
  },
  secretDestPayload: function () {
    return require('./secrets').DESTINATION_PAYLOADS.slice(0);
  },
  // An outbound SCIM client (#552), from the module that pushes.
  scimClientAuthMethod: function () {
    return require('../scim/scim_client_rules').AUTH_METHODS.slice(0);
  },
  scimClientOAuthClientAuth: function () {
    return require('../scim/scim_client_rules').OAUTH_CLIENT_AUTH.slice(0);
  },
  scimClientTlsSource: function () {
    return require('../scim/scim_client_rules').TLS_SOURCES.slice(0);
  },
  scimClientScopeMode: function () {
    return require('../scim/scim_client_rules').SCOPE_MODES.slice(0);
  },
  scimClientGroupMode: function () {
    return require('../scim/scim_client_rules').GROUP_MODES.slice(0);
  },
  scimClientDeprovision: function () {
    return require('../scim/scim_client_rules').DEPROVISION.slice(0);
  },
  // #395, from `scope_claims.ts`: how two sets of claims are combined, and
  // the OpenID Connect section 5.4 claims a resource server may declare.
  oauthClaimsCombineAccessToken: realmCombineModes,
  oauthClaimsCombineIdToken: realmCombineModes,
  oauthClaimsCombineUserinfo: realmCombineModes,
  saml2ClaimsCombine: realmCombineModes,
  saml11ClaimsCombine: realmCombineModes,
  oauthAccessTokenClaim: function () {
    return require('./scope_claims').DECLARABLE_CLAIMS.slice(0);
  },
  oauthAccessTokenClaimsCombine: function () {
    return require('./scope_claims').RESOURCE_MODES.slice(0);
  }
};

// The closed sets nothing checked at a console or API write until 2026-10-01
// (the others have a validator of their own, which says more). A value
// outside one is refused (STS-REG-0203). `appAuthnMechanism` joined them
// with #457, and `appMfaMechanism` with #475: enforced, a misspelt mechanism
// would allow nothing. Both gave way to `appAuthnPolicy` (#1148), held to
// `default` and this realm's named authentication policies.
// The realm-vs-application combine modes (#395), lazily for the reason the
// rest of this table reads its modules lazily.
function realmCombineModes() {
  log.debug("Entering realmCombineModes().");
  log.debug("Leaving realmCombineModes().");
  return require('./scope_claims').REALM_MODES.slice(0);
}

// The certificate profiles an enrollment family issues, from the module that
// defines them (lazily: it is loaded after this one); `device` over EST and
// SCEP only, as `cert_enrollment.ts` has it.
function enrollmentProfileChoices(withDevice) {
  log.debug("Entering enrollmentProfileChoices().");
  const ids = require('./enrollment_profiles').PROFILE_IDS.slice(0);
  log.debug("Leaving enrollmentProfileChoices().");
  return withDevice ? ids.concat(['device']) : ids;
}

// THE ATTRIBUTES BY WHICH AN APPLICATION NAMES A POLICY (#1235, rule 3cx),
// one per kind that an application selects: indexed by the kept listing and
// asked by `applicationsNamingPolicy()`.
const POLICY_REFERENCES = ['appAuthnPolicy', 'appPasskeyPolicy',
  'appLocalePolicy', 'appPasswordPolicy', 'appPostLoginPolicy'];

const CHOICES_CHECKED_HERE = ['oauthTokenEndpointAuthMethod',
  'oauthBackchannelTokenDeliveryMode',
  'oauthBackchannelAuthenticationRequestSigningAlg', 'gnapKeyProof',
  'gnapSymmetricAlg', 'gnapInteractionStartModes', 'gnapAccessTokenFormat',
  'acmeAllowedProfiles', 'acmeDefaultProfile', 'estAllowedProfiles',
  'estDefaultProfile', 'scepAllowedProfiles', 'scepDefaultProfile',
  'secretDestProvider', 'secretDestPayload', 'appAuthnPolicy',
  // #1235: a policy reference names a policy the realm holds.
  'appPasskeyPolicy',
  // #1238: the same, for the locale policy.
  'appLocalePolicy',
  // #1236: the password policy's.
  'appPasswordPolicy',
  // #1239: the post-login activity policy's, the same.
  'appPostLoginPolicy',
  'scimClientAuthMethod', 'scimClientOAuthClientAuth', 'scimClientTlsSource',
  'scimClientScopeMode', 'scimClientGroupMode', 'scimClientDeprovision',
  // #395: a misspelt mode would silently be the default, and a misspelt
  // claim would be one no token ever carries.
  'oauthClaimsCombineAccessToken', 'oauthClaimsCombineIdToken',
  'oauthClaimsCombineUserinfo', 'saml2ClaimsCombine', 'saml11ClaimsCombine',
  'oauthAccessTokenClaim', 'oauthAccessTokenClaimsCombine',
  // #426: a misspelt protocol would launch nothing.
  'appLaunchProtocol',
  // #706: a grant or response type this service does not implement is one
  // no request could ever be allowed by.
  'oauthGrantType', 'oauthResponseType',
  // #2247: a response mode the endpoint does not perform restricts nothing
  // a request could be allowed by.
  'oauthResponseMode',
  // #1296: only the four token response types.
  'oauthAllowedTokenResponseTypes',
  // #430: a misspelt word would be `inherit`, which widens.
  'krb5ForeignTgtDelegation'];

/**
 * The values a setting's own closed set allows (enumValues or csvValues),
 * without the empty one.
 *
 * @param key - the setting
 * @returns the values
 */
function settingValues(key) {
  log.debug("Entering settingValues(). " + key);
  /** @type {any} */
  const row = config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0] || {};
  log.debug("Leaving settingValues().");
  return [].concat(row.enumValues || row.csvValues || [])
    .filter(function (one) { return one !== ''; });
}

/**
 * The values an attribute may hold, where they are a closed set.
 *
 * @param attribute - the attribute
 * @returns the values, or null for an attribute whose values are open
 */
function attributeChoices(attribute) {
  log.debug("Entering attributeChoices(). " + attribute);
  const source = Object.prototype.hasOwnProperty.call(ATTRIBUTE_CHOICES,
                                                      attribute)
    ? ATTRIBUTE_CHOICES[attribute] : null;
  if (!source) {
    log.debug("Leaving attributeChoices(). Open.");
    return null;
  }
  try {
    const out = source().map(String);
    log.debug("Leaving attributeChoices(). " + out.length + " value(s).");
    return out;
  } catch (e) {
    log.debug("Caught in attributeChoices(): " + ((e && e.message) || e));
    // A source that cannot be read leaves the field a text box, which is
    // what it was; the validator, where there is one, still decides.
    log.debug("Leaving attributeChoices(). Unreadable.");
    return null;
  }
}

/**
 * Refuses a value outside an attribute's closed set, for the attributes no
 * other validator checks at a write.
 *
 * @param attribute - the attribute
 * @param value - the value written
 * @returns the refusal, or '' when allowed
 */
function choiceProblem(attribute, value) {
  log.debug("Entering choiceProblem(). " + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (CHOICES_CHECKED_HERE.indexOf(attribute) < 0 || text === '') {
    log.debug("Leaving choiceProblem(). Not checked here.");
    return '';
  }
  const choices = attributeChoices(attribute);
  if (!choices || choices.indexOf(text) >= 0) {
    log.debug("Leaving choiceProblem(). Allowed.");
    return '';
  }
  log.debug("Leaving choiceProblem(). Not one of the values.");
  return '"' + text + '" is not a value ' + attribute + ' takes. It is one ' +
    'of ' + choices.join(', ') + '.';
}

// ---------------------------------------------------------------------------
// oauthConfidential IS THE DETERMINATION THE METHODS MAKE (#466).
//
// Found on 2026-10-06 while provisioning applications in product mode: a
// create wrote oauthConfidential TRUE on an entry whose only method was
// `none`. The attribute is a cache of what RFC 9700 reads off the method
// (`oauth2_bcp.js`'s `isConfidential()`, through `clientConfigOf()`), and a
// cache that can disagree with the method is a second answer. The registry
// writes the flag so the answer can be read. A caller may state the same
// value; a value that disagrees is refused rather than overwritten, because
// overwriting would hide the provisioning mistake. It is not edited on its
// own afterwards: changing the method changes the flag.
//
// THE FIRST METHOD IS THE ONE THAT COUNTS, which is all `isConfidential()`
// needs, because `none` is never held beside another method. An empty list
// on a REGISTERED client is RFC 7591 section 2's client_secret_basic, and
// an empty list on an application created by hand is FALSE — the same split
// `clientConfigOf()` already makes. A confidential method is TRUE even when
// the secret is missing: authentication then fails for lack of a credential,
// and the flag does not pretend the client is public.
// ---------------------------------------------------------------------------

/**
 * The token endpoint authentication methods in a value, trimmed, with
 * duplicates and blanks dropped, in the order they were given.
 *
 * @param value - one method, a list, or nothing
 * @returns the methods
 */
function authMethodList(value) {
  log.debug("Entering authMethodList().");
  const methods = valuesOf(value).map(function (one) {
    return String(one).trim();
  }).filter(function (one, index, all) {
    return one !== '' && all.indexOf(one) === index;
  });
  log.debug("Leaving authMethodList().");
  return methods;
}

/**
 * The method a create infers when an OAuth or OpenID Connect application
 * names none: a secret is client_secret_basic, a JWK Set or its URI is
 * private_key_jwt, and no credential is `none`.
 *
 * @param fields - the fields the create carries
 * @returns the method
 */
function credentialAuthMethod(fields) {
  log.debug("Entering credentialAuthMethod().");
  const bag = fields || {};
  const present = function (name) {
    log.debug("Entering present().");
    const found = valuesOf(bag[name]).some(function (one) {
      return String(one).trim() !== '';
    });
    log.debug("Leaving present().");
    return found;
  };
  let method = 'none';
  if (present('oauthClientSecret')) {
    method = 'client_secret_basic';
  } else if (present('oauthJwks') || present('oauthJwksUri')) {
    method = 'private_key_jwt';
  }
  log.debug("Leaving credentialAuthMethod(). " + method);
  return method;
}

/**
 * The methods a hand-create will hold: the ones it named, or the one method
 * inferred for an OAuth or OpenID Connect application that named none.
 *
 * @param protocols - the families the create declared
 * @param fields - the fields the create carries
 * @returns the methods
 */
function previewAuthMethods(protocols, fields) {
  log.debug("Entering previewAuthMethods().");
  const declared = authMethodList(fields &&
    fields.oauthTokenEndpointAuthMethod);
  if (declared.length) {
    log.debug("Leaving previewAuthMethods(). Declared.");
    return declared;
  }
  const ids = valuesOf(protocols);
  if (ids.indexOf('oauth2') >= 0 || ids.indexOf('oidc') >= 0) {
    log.debug("Leaving previewAuthMethods(). Inferred.");
    return [credentialAuthMethod(fields)];
  }
  log.debug("Leaving previewAuthMethods(). None.");
  return [];
}

/**
 * TRUE or FALSE when the text is one of those words, ignoring case, and ''
 * otherwise.
 *
 * @param value - the text a caller supplied
 * @returns 'TRUE', 'FALSE' or ''
 */
function statedConfidential(value) {
  log.debug("Entering statedConfidential().");
  const text = String(value == null ? '' : value).trim().toUpperCase();
  const out = text === 'TRUE' || text === 'FALSE' ? text : '';
  log.debug("Leaving statedConfidential().");
  return out;
}

/**
 * The determination `isConfidential()` would make of this record.
 *
 * The first method wins. A registered client that names no method is
 * client_secret_basic (RFC 7591 section 2). No method on an application
 * created by hand, and `none`, are FALSE.
 *
 * @param record - an application record, or a preview with `registered` and
 *   `fields`
 * @returns 'TRUE' or 'FALSE'
 */
function oauthConfidentialOf(record) {
  log.debug("Entering oauthConfidentialOf().");
  const held = record || {};
  const fields = held.fields || {};
  const methods = authMethodList(fields.oauthTokenEndpointAuthMethod);
  let method = '';
  if (methods.length) {
    method = methods[0];
  } else if (held.registered) {
    method = 'client_secret_basic';
  }
  const flag = method !== '' && method !== 'none' ? 'TRUE' : 'FALSE';
  log.debug("Leaving oauthConfidentialOf(). " + flag);
  return flag;
}

/**
 * Why a supplied oauthConfidential may not be written, or '' when it was
 * omitted or it is the determination.
 *
 * @param raw - the supplied value; empty means omitted
 * @param determination - 'TRUE' or 'FALSE', from `oauthConfidentialOf()`
 * @returns the refusal, or ''
 */
function confidentialDisagreement(raw, determination) {
  log.debug("Entering confidentialDisagreement().");
  const text = String(raw == null ? '' : raw).trim();
  if (!text) {
    log.debug("Leaving confidentialDisagreement(). Omitted.");
    return '';
  }
  const stated = statedConfidential(text);
  if (!stated) {
    log.debug("Leaving confidentialDisagreement(). Not TRUE or FALSE.");
    return 'oauthConfidential is TRUE or FALSE, and "' + text + '" is ' +
      'neither. The registry writes it from ' +
      'oauthTokenEndpointAuthMethod: none, or no method on an ' +
      'application created by hand, is FALSE, and any other method is ' +
      'TRUE.';
  }
  if (stated === determination) {
    log.debug("Leaving confidentialDisagreement(). It agrees.");
    return '';
  }
  log.debug("Leaving confidentialDisagreement(). It disagrees.");
  return 'oauthConfidential ' + stated + ' does not match the token ' +
    'endpoint authentication method, which makes this client ' +
    determination + '. none, or no method on an application created by ' +
    'hand, is FALSE, and any other method is TRUE. Change ' +
    'oauthTokenEndpointAuthMethod to change it.';
}

/**
 * The refusal for clearing oauthConfidential.
 *
 * @returns the sentence
 */
function confidentialClearSentence() {
  log.debug("Entering confidentialClearSentence().");
  log.debug("Leaving confidentialClearSentence().");
  return 'oauthConfidential cannot be cleared. It is written from ' +
    'oauthTokenEndpointAuthMethod: none, or no method on an application ' +
    'created by hand, is FALSE, and any other method is TRUE. Change ' +
    'the method to change it.';
}

/**
 * The refusal for adding to or removing from oauthConfidential.
 *
 * @returns the sentence
 */
function confidentialModeSentence() {
  log.debug("Entering confidentialModeSentence().");
  log.debug("Leaving confidentialModeSentence().");
  return 'oauthConfidential is written as a whole from ' +
    'oauthTokenEndpointAuthMethod, so it is not added to or removed ' +
    'from. Change the method to change it.';
}

/**
 * Whether this entry's flag is the registry's to keep: an OAuth client, a
 * registered client, one that already names a method or the flag, or a
 * caller that supplied the flag.
 *
 * @param record - the application record
 * @returns true when the flag belongs on the entry
 */
function carriesOauthClient(record) {
  log.debug("Entering carriesOauthClient().");
  const fields = (record && record.fields) || {};
  const families = valuesOf(fields.appAllowedProtocol).map(function (one) {
    return String(one).trim();
  });
  const carries = !!record && (
    families.indexOf('oauth2') >= 0 || families.indexOf('oidc') >= 0 ||
    families.indexOf('oid4vci') >= 0 || !!record.registered ||
    authMethodList(fields.oauthTokenEndpointAuthMethod).length > 0 ||
    fields.oauthConfidential !== undefined);
  log.debug("Leaving carriesOauthClient(). " + carries);
  return carries;
}

/**
 * Writes the determination onto the record when the entry is an OAuth
 * client, or when the caller supplied the flag. A SAML-only application
 * that said nothing about it is left without the attribute.
 *
 * @param record - the application record
 * @param options - `supplied` when the caller stated the flag
 * @returns whether the record changed
 */
function recordOauthConfidential(record, options) {
  log.debug("Entering recordOauthConfidential().");
  const supplied = !!(options && options.supplied);
  if (!carriesOauthClient(record) && !supplied) {
    log.debug("Leaving recordOauthConfidential(). Not an OAuth client.");
    return false;
  }
  const changed = setField(record, 'oauthConfidential',
                           oauthConfidentialOf(record));
  log.debug("Leaving recordOauthConfidential(). " +
            (changed ? 'Written.' : 'Already said that.'));
  return changed;
}

/**
 * Writes the determination of an application's methods onto its entry, when
 * that changes the stored flag.
 *
 * @param identifier - the application's identifier
 * @returns `ok`, `changed` and the application
 */
function writeOauthConfidential(identifier) {
  log.debug("Entering writeOauthConfidential(). identifier=" + identifier);
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving writeOauthConfidential(). No such application.");
    return { ok: false, changed: false, application: null };
  }
  const record = loaded.record;
  const changed = recordOauthConfidential(record);
  if (changed) {
    record.lastAt = record.lastAt || Date.now();
    save(record);
    audit.audit({
      action: 'application.update', actor: '', protocol: 'console',
      channel: 'internal', target: String(identifier),
      summary: 'Application "' + identifier + '": oauthConfidential is ' +
               'now "' + record.fields.oauthConfidential + '"',
      detail: { identifier: String(identifier),
                attribute: 'oauthConfidential', mode: 'set',
                editedByHand: true }
    });
  }
  log.debug("Leaving writeOauthConfidential(). " +
            (changed ? 'Written.' : 'Already said that.'));
  return { ok: true, changed: changed,
           application: viewAfterWrite(identifier, record) };
}

// ---------------------------------------------------------------------------
// `none` STANDS ALONE AMONG THE TOKEN ENDPOINT AUTHENTICATION METHODS
// (2026-10-01). Several methods may be declared — a client holding a secret
// and a key pair may present either — but `none` is the declaration that a
// client is PUBLIC and has no credential at all, and every reader of
// "public or confidential" (`oauth2_bcp.js`'s `isConfidential()` and
// `declaredPublic()`, PKCE, product mode's gate) would otherwise have two
// answers for one client. Asked of the WHOLE list, before any of it is
// written, so a save cannot leave half of a contradiction behind.
// ---------------------------------------------------------------------------
/**
 * Refuses a list of token endpoint authentication methods that holds `none`
 * beside any other method.
 *
 * @param values - the methods the entry would hold
 * @returns the refusal, or '' when allowed
 */
function authMethodsProblem(values) {
  log.debug("Entering authMethodsProblem().");
  // A method named twice is one method: an `add` of a value the entry
  // already holds (the parent suite's reconcile adds `none` to a wallet that
  // has it) must not read as `none` beside another method.
  const methods = valuesOf(values).map(function (one) {
    return String(one).trim();
  }).filter(function (one, i, all) {
    return one !== '' && all.indexOf(one) === i;
  });
  if (methods.indexOf('none') < 0 || methods.length < 2) {
    log.debug("Leaving authMethodsProblem(). Allowed.");
    return '';
  }
  log.debug("Leaving authMethodsProblem(). `none` beside another method.");
  return 'oauthTokenEndpointAuthMethod "none" declares a PUBLIC client, one ' +
    'with no credential, so it cannot be held with ' +
    methods.filter(function (one) { return one !== 'none'; }).join(', ') +
    '. Choose "none" alone, or the methods the client authenticates with.';
}

// THE ATTRIBUTES AN APPLICATION'S PAGE EDITS ON A TAB OF THEIR OWN, which
// its Configuration grid therefore does not draw (#392). `appCorsOrigin` is
// the Browser origins tab's: each origin is shown with the one it is matched
// as and removed by the value as stored, which a grid box cannot show, and
// two controls over one list read as two settings with a precedence between
// them. The NEW-application form keeps it in its grid: that page has no such
// tab, and its grid is the only place an origin can be typed at creation.
//
// `appRequiredRole` is the Roles tab's (#458): the roles a person must hold
// to use the application sit beside the roles it holds as itself, each row
// shown with what it resolves to (a built-in role, a realm-wide one, this
// application's own, or nothing at all — a requirement nobody can satisfy),
// which a grid box cannot show, and chosen from the roles that could meet it
// rather than typed. The new-application form keeps it in its grid for
// appCorsOrigin's reason: no Roles tab there, and an application may need to
// be narrowed from the moment it exists.
const PAGE_TAB_ATTRIBUTES = ['appCorsOrigin', 'appRequiredRole'];

const LONG_TEXT_ATTRIBUTES = [
  'oauthJwks', 'samlSpMetadata', 'samlEncryptionCertificate',
  'samlSpMetadataSigningCertificate', 'oauthSamlAssertionSigningCertificate',
  'gnapKey', 'gnapJweKey', 'oauthResourceMetadata',
  'secretDestCaCertificates',
  'scimClientTlsCertificate', 'scimClientCaCertificates'
];

// THE ATTRIBUTES THE GRID DOES NOT DRAW, because a control of their own does:
// the name and the declared families (the page's own fields above the grid),
// the rotation bookkeeping of a client secret, and every attribute of a
// managed key pair (the Credentials section issues, uploads and takes off a
// pair whole — a text box over one of its seven attributes would be a way to
// leave a pair half-replaced). The software statement this realm issued is
// its own section's too.
/**
 * Editable attributes the field grid leaves to a control of their own.
 *
 * @returns the attribute names
 */
function gridExcludedAttributes() {
  log.debug("Entering gridExcludedAttributes().");
  // `oauthScope` (2026-10-01) is what the client has ASKED FOR, written as
  // the service sees it ask, so an administrator has nothing to type there;
  // the page's entry table shows it.
  const out = ['appName', 'appAllowedProtocol',
               'oauthIssuedSoftwareStatement', 'appRegistrationAccessToken',
               'oauthScope', 'didPrivateKeys',
               // A secret destination's write credential (#221 P3): set on
               // Directory → Secret destinations, where the box is
               // write-only; a grid cell would draw the withheld sentence
               // as its value and save it back.
               'secretDestCredential',
               // An outbound SCIM client's three credentials (#552): set on
               // its own page under Protocols → SCIM → Clients, write-only.
               'scimClientPassword', 'scimClientOAuthClientSecret',
               'scimClientTlsPrivateKey',
               // Drawn by their own Custom claims and Custom SAML
               // attributes sections (2026-10-01): a JSON array is not a
               // text box.
               'oauthClaimsAccessToken', 'oauthClaimsIdToken',
               'oauthClaimsUserinfo', 'saml2CustomAttributes',
               'saml11CustomAttributes',
               // And the Kerberos PAC claims section (#493).
               'krb5ClaimsPac',
               // And the GNAP access-token JWT's Custom claims section
               // (#1250).
               'gnapClaimsAccessToken'].concat(
                 // And their attribute selections (#495), drawn as the
                 // catalogue's checkboxes — and a resource server's claims
                 // per permission, drawn on the Scope claims tab.
                 CLAIM_SELECTION_ATTRIBUTES, ['oauthPermissionClaims']);
  Object.keys(KEY_PAIR_ATTRIBUTES).forEach(function (profile) {
    const row = KEY_PAIR_ATTRIBUTES[profile];
    ['certificate', 'chain', 'privateKey', 'handle', 'expires', 'source',
     'jwks'].forEach(function (member) {
      if (row[member] && out.indexOf(row[member]) < 0) {
        out.push(row[member]);
      }
    });
  });
  log.debug("Leaving gridExcludedAttributes().");
  return out;
}

// ---------------------------------------------------------------------------
// THE CHOICES THE CONSOLE OFFERS (rcbj, 2026-10-01): one checkbox per family,
// except that OpenID4VCI and OpenID4VP are ONE checkbox, Verifiable
// Credentials, which declares both. The families stay two in the data — the
// issuance policy reads them apart, and an access token for a wallet is
// OpenID4VCI's while a verifier's client_id is OpenID4VP's — so the choice is
// a console vocabulary and nothing more: a ticked `vc` is expanded to both by
// `familiesOfChoices()` where a console form is read, and the API takes the
// two family ids as it always did. A choice is checked when the entry is
// declared for any of its families.
// ---------------------------------------------------------------------------
const COMBINED_CHOICES = [
  { id: 'vc', label: 'Verifiable Credentials',
    families: ['oid4vci', 'oid4vp'],
    what: 'OpenID4VCI and OpenID4VP together: a wallet collecting a ' +
          'verifiable credential from the issuer (it authenticates as an ' +
          'OAuth client), and a verifier client_id in an Authorization ' +
          'Request asking for a presentation. Ticking it declares both ' +
          'families.' }
];

/**
 * The protocol choices the console draws as checkboxes: one per family, with
 * the families a combined choice stands for drawn as that one choice, where
 * the first of them is.
 */
const FAMILY_CHOICES = (function () {
  const out = [];
  PROTOCOLS.forEach(function (family) {
    const combined = COMBINED_CHOICES.filter(function (choice) {
      return choice.families.indexOf(family.id) >= 0;
    })[0];
    if (!combined) {
      out.push({ id: family.id, label: family.label, families: [family.id],
                 kind: family.kind || '', what: family.what });
      return;
    }
    if (combined.families[0] === family.id) {
      out.push({ id: combined.id, label: combined.label,
                 families: combined.families.slice(),
                 kind: PROTOCOLS.filter(function (one) {
                   return combined.families.indexOf(one.id) >= 0 && one.kind;
                 }).map(function (one) { return one.kind; }).join(', '),
                 what: combined.what });
    }
  });
  return out;
})();

/**
 * Expands the console's protocol choices into family ids: a combined choice
 * becomes its families, a family id stays itself, and each id appears once.
 *
 * @param values - the posted choices
 * @returns the family ids
 */
function familiesOfChoices(values) {
  log.debug("Entering familiesOfChoices().");
  const out = [];
  [].concat(values || []).forEach(function (value) {
    const id = String(value).trim().toLowerCase();
    const combined = COMBINED_CHOICES.filter(function (choice) {
      return choice.id === id;
    })[0];
    (combined ? combined.families : [id]).forEach(function (one) {
      if (one && out.indexOf(one) < 0) {
        out.push(one);
      }
    });
  });
  log.debug("Leaving familiesOfChoices().");
  return out;
}

// WHAT A CREATE MAY NAME (#446): every family id, and every combined choice
// the console's checkbox column posts — the static console sends that form
// to `/admin-api/applications/create` as it is, and the request schema's
// enum is checked before `familiesOfChoices()` expands it there.
const CHOICE_IDS = PROTOCOL_IDS.concat(COMBINED_CHOICES.map(function (one) {
  return one.id;
}));

// ---------------------------------------------------------------------------
// AN EXAMPLE OF A VALID VALUE FOR EVERY FIELD A PERSON TYPES INTO (rcbj,
// 2026-10-01): the console draws it as the box's placeholder — grey, gone as
// soon as somebody types — so a reader sees the SHAPE a value takes before
// the server has to refuse one. One value each, as it would be stored; a list
// field shows the shape of ONE of its values. A field drawn as radios or
// checkboxes (a boolean, a closed set) needs none. `tests/application_
// form_roles.js` fails when a text field has no example, so a field added to
// the schema arrives with one.
// ---------------------------------------------------------------------------
const FIELD_EXAMPLES = {
  appRequiredRole: 'claims-readers',
  appAllowedToDelegateTo: 'api-backend',
  appAllowedToActOnBehalfOf: 'web-frontend',
  appDelegationSubjectGroup: 'cn=delegable,ou=groups,dc=example,dc=com',
  appDelegationSemantics: 'delegation',
  appDefaultDelegationSemantics: 'delegation',
  appMayAct: 'uid=alice,ou=users,dc=example,dc=com',
  krb5S4uSelfRealm: 'PARTNER.EXAMPLE',
  oauthClientId: 'my-web-app',
  oauthAudience: 'https://api.example.com',
  oauthClientSecret: 'press Generate Secret, or 32+ random characters',
  oauthNativeSsoGroup: 'acme-mobile-suite',
  oauthBackchannelClientNotificationEndpoint:
    'https://app.example.com/ciba/notify',
  oauthCommandEndpoint: 'https://app.example.com/op-commands',
  oauthSectorIdentifierUri: 'https://app.example.com/sector-uris.json',
  oauthJwks: '{"keys":[{"kty":"EC","crv":"P-256","x":"…","y":"…"}]}',
  oauthJwksUri: 'https://app.example.com/jwks.json',
  oauthRequestUri: 'https://app.example.com/requests/signin.jwt',
  oauthAuthorizationDetailsType: 'payment_initiation',
  oauthAuthorizationDetailsTypes: 'payment_initiation',
  authzenAttribute: '{"object":"resource","property":"classification",' +
    '"attributeId":"urn:example:classification"}',
  appAuthzenApplication: 'engineering-portal',
  appAuthzenCallbackUri: 'https://pep.example.com/callbacks/access-requests',
  appAuthzenCallbackConfig:
    'https://pep.example.com/callbacks/access-requests attempts=3 backoff=120',
  oauthStepUpAcrValues: 'mfa',
  oauthStepUpMaxAge: '600',
  oauthDefaultAcrValues: 'mfa 1',
  oauthDefaultMaxAge: '3600',
  oauthAssertionIssuer: 'https://issuer.example.com',
  oauthSamlAssertionIssuer: 'https://idp.example.com/saml',
  oauthSamlAssertionSigningCertificate:
    '-----BEGIN CERTIFICATE-----\nMIIC…\n-----END CERTIFICATE-----',
  oauthSoftwareStatementIssuer: 'https://publisher.example.com',
  oauthTlsClientAuthSubjectDn: 'CN=my-web-app,O=Example Corp,C=US',
  oauthTlsClientAuthSanDns: 'app.example.com',
  oauthTlsClientAuthSanUri: 'https://app.example.com',
  oauthTlsClientAuthSanIp: '192.0.2.10',
  oauthTlsClientAuthSanEmail: 'app@example.com',
  oauthTlsClientCertificateThumbprint:
    'base64url SHA-256 of the DER, 43 characters',
  samlEntityId: 'https://sp.example.com/saml/metadata',
  samlSigningCertificate: '-----BEGIN CERTIFICATE----- MIIC… -----END ' +
                          'CERTIFICATE-----',
  samlSingleLogoutService: 'https://sp.example.com/saml/slo',
  samlSpMetadataSigningCertificate:
    '-----BEGIN CERTIFICATE-----\nMIIC…\n-----END CERTIFICATE-----',
  saml2AssertionLifetimeMin: '5',
  saml2NameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:' +
                     'emailAddress',
  saml2ArtifactTtlS: '60',
  saml11AssertionLifetimeMin: '5',
  saml11NameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:' +
                      'emailAddress',
  saml11ArtifactTtlS: '60',
  oauthAccessTokenTtlS: '3600',
  oauthIdTokenTtlS: '3600',
  oauthRefreshTokenTtlS: '86400',
  oauthRefreshIdleSeconds: '1800',
  oauthMaxAuthAgeS: '3600',
  oauthTokenExchangeRefreshToken: 'true',
  appGroupsClaimName: 'groups',
  appGroupsClaimValue: 'cn',
  wsfedAssertionLifetimeMin: '60',
  samlSpMetadataUrl: 'https://sp.example.com/saml/metadata',
  samlSpMetadata: '<md:EntityDescriptor entityID="https://sp.example.com">' +
                  '…</md:EntityDescriptor>',
  samlEncryptionCertificate:
    '-----BEGIN CERTIFICATE-----\nMIIC…\n-----END CERTIFICATE-----',
  saml2EncryptionAlgorithm: 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
  saml2KeyTransportAlgorithm: 'http://www.w3.org/2009/xmlenc11#rsa-oaep',
  wsfedRealm: 'urn:example:my-app',
  wstrustAppliesTo: 'https://service.example.com/',
  wstrustJwtScope: 'api.read',
  // XML Encryption of a WS-Trust exchange (#1668): an expression of the
  // subset each map takes, and the response's recipient.
  wstrustEncryptRequestElements: '//wsse:Security/wsse:UsernameToken',
  wstrustEncryptResponseElements: "//*[local-name()='Assertion']",
  wstrustEncryptionCertificate: '-----BEGIN CERTIFICATE----- MIIC… ' +
    '-----END CERTIFICATE-----',
  wstrustResponseRecipientXPath: '//wsse:Security/wsse:BinarySecurityToken',
  // WS-Security message integrity (#1917): the console's Body preset for
  // each map, and the switches.
  wstrustSignRequestElements: '/soap11:Envelope/soap11:Body | ' +
    '/soap12:Envelope/soap12:Body',
  wstrustSignResponseElements: '/soap11:Envelope/soap11:Body | ' +
    '/soap12:Envelope/soap12:Body',
  wstrustSignRequest: 'true',
  wstrustSignResponse: 'true',
  wstrustResponseProtectionOrder: 'sign-then-encrypt',
  wstrustEncryptSignature: 'false',
  wstrustRecipientIgnoresKeyUsage: 'false',
  krb5ServicePrincipalName: 'HTTP/app.example.com@EXAMPLE.COM',
  oid4vpClientId: 'x509_san_dns:verifier.example.com',
  federationPartnerId: 'partner-idp',
  appFederationRelationship: 'partner-idp',
  appHomePageUrl: 'https://app.example.com',
  appCorsOrigin: 'https://app.example.com',
  ldapBindDn: 'cn=my-app,ou=applications,dc=example,dc=com',
  scimClientId: 'hr-provisioning',
  spiffeWorkloadId: 'spiffe://example.com/ns/prod/sa/web',
  ssfReceiverId: 'https://receiver.example.com',
  ssfDeliveryEndpoint: 'https://receiver.example.com/events',
  didPublicKeyJwk: '{"kty":"EC","crv":"P-256","x":"…","y":"…"} — or ' +
                   'Generate a key pair above',
  didService: 'LinkedDomains|https://app.example.com',
  didAlsoKnownAs: 'https://app.example.com',
  // A secret push destination (#221 P3).
  secretDestRegion: 'us-east-1',
  secretDestProject: 'my-project',
  secretDestEndpoint: 'https://vault.example.com:8200',
  secretDestMount: 'secret',
  secretDestField: 'value',
  secretDestDirectory: '/run/sts-test-secrets',
  secretDestCaCertificates: '-----BEGIN CERTIFICATE-----',
  // An outbound SCIM client (#552).
  scimClientBaseUrl: 'https://idp.example.com/scim/v2',
  scimClientUsername: 'iya-sts-provisioner',
  scimClientTokenEndpoint: 'https://idp.example.com/oauth2/token',
  scimClientOAuthClientId: 'iya-sts-provisioner',
  scimClientOAuthScope: 'scim:write',
  scimClientOAuthResource: 'https://idp.example.com/scim/v2',
  scimClientTlsCertificate: '-----BEGIN CERTIFICATE-----',
  scimClientCaCertificates: '-----BEGIN CERTIFICATE-----',
  scimClientScopeGroups: 'staff',
  scimClientScopeFilter: '(department=Sales)',
  scimClientGroups: 'staff',
  scimClientReconcileMinutes: '0',
  scimClientJurisdiction: 'eu',
  scimClientCells: 'euc1',
  scimClientMaxRequestsPerSecond: '10',
  ssfAllowedEvents: 'https://schemas.openid.net/secevent/caep/event-type/' +
                    'session-revoked',
  ssfCaepReasonLanguage: 'en',
  ssfRiscReasonLanguage: 'en',
  ssfSigningAlgorithm: 'ES256',
  ssfMinVerificationInterval: '60',
  ssfInactivityTimeoutS: '86400',
  ssfInactivityAction: 'pause',
  ssfVerificationEveryS: '3600',
  ssfStreamStatusOnCreate: 'enabled',
  ssfMaxStreams: '5',
  ssfMaxSubjectsPerStream: '1000',
  ssfMaxQueuedEvents: '1000',
  ssfPollMaxEvents: '100',
  ssfDeadLetterMaxPerStream: '100',
  ssfPushTimeoutMs: '5000',
  ssfPushRetries: '3',
  ssfPushRetryDelayMs: '1000',
  gnapInstanceId: 'my-client-instance',
  gnapKey: '{"proof":"httpsig","jwk":{"kty":"EC","crv":"P-256","x":"…",' +
           '"y":"…"}}',
  gnapKeyReference: 'key-1',
  gnapSymmetricKey: '32+ random bytes, base64url',
  gnapClassId: 'urn:example:client-class',
  gnapDisplayUri: 'https://app.example.com',
  gnapLogoUri: 'https://app.example.com/logo.png',
  gnapFinishUri: 'https://app.example.com/gnap/finish',
  gnapAllowedAccess: 'photo-api',
  gnapAccessTokenLifetimeS: '600',
  gnapResourceServerUri: 'https://rs.example.com',
  gnapOwnerLookupUri: 'https://rs.example.com/owners/{identifier}',
  gnapJweKey: '{"kty":"EC","crv":"P-256","use":"enc","x":"…","y":"…"}',
  oauthRedirectUri: 'https://app.example.com/callback',
  // UMA 2.0 (#1194): the claims interaction's return address.
  oauthClaimsRedirectUri: 'https://app.example.com/uma/claims-callback',
  oauthPostLogoutRedirectUri: 'https://app.example.com/signed-out',
  oauthFrontchannelLogoutUri: 'https://app.example.com/frontchannel-logout',
  oauthBackchannelLogoutUri: 'https://app.example.com/backchannel-logout',
  // #426: OpenID Connect Core section 4's initiate_login_uri, https only.
  oauthInitiateLoginUri: 'https://app.example.com/login/initiate',
  // #1300: what the sign-in and consent screens show, https only.
  oauthLogoUri: 'https://app.example.com/logo.png',
  oauthPolicyUri: 'https://app.example.com/privacy',
  oauthTosUri: 'https://app.example.com/terms',
  oauthGrantType: 'authorization_code',
  oauthResponseType: 'code',
  oauthResponseMode: 'form_post',
  oauthAllowedTokenResponseTypes: 'id_token token',
  oauthAllowedScope: 'profile',
  oauthPermissionBaseUri: 'https://api.example.com/',
  oauthPermission: 'read|Read your widgets',
  // #1329: kind, key, language tag, then the sentence a page draws.
  oauthLocalizedDescription: 'permission read fr Read the records',
  // #1329: member, language tag, then the client_name or https URI.
  oauthLocalizedClientMetadata: 'client_name fr Example application',
  oauthRoleGatedPermission: 'write',
  oauthDelegatedPermission: 'https://api.example.com/read',
  oauthGlobalConsent: 'openid',
  oauthResourceMetadata: '{"resource":"https://api.example.com",' +
                         '"authorization_servers":[…]}',
  oauthResourceMetadataUrl:
    'https://api.example.com/.well-known/oauth-protected-resource',
  samlAssertionConsumerService: 'https://sp.example.com/saml/acs',
  wsfedReplyUrl: 'https://app.example.com/wsfed',
  wsfedSignOutUri: 'https://app.example.com/wsfed/signout',
  description: 'What this application is, in a sentence'
};

/**
 * Returns the example value the console shows in an empty box for an
 * attribute, or '' where it has none.
 *
 * @param attribute - the attribute's name
 * @returns the example
 */
function fieldExample(attribute) {
  log.debug("Entering fieldExample().");
  log.debug("Leaving fieldExample().");
  return Object.prototype.hasOwnProperty.call(FIELD_EXAMPLES, attribute)
    ? FIELD_EXAMPLES[attribute] : '';
}

/**
 * The attribute-name prefixes that say which families a field belongs to,
 * most specific first.
 */
const FIELD_FAMILY_PREFIXES = [
  ['oauthTls', ['oauth2', 'oidc', 'mtls']],
  ['oauth', ['oauth2', 'oidc', 'oid4vci']],
  ['saml2', ['saml2']],
  ['saml11', ['saml11']],
  ['saml', ['saml2', 'saml11']],
  ['wsfed', ['wsfed']],
  ['wstrust', ['wstrust']],
  ['krb5', ['krb5']],
  ['oid4vp', ['oid4vp']],
  ['federation', ['federation']],
  ['ldap', ['ldap']],
  ['scimClient', ['scim-client']],
  ['scim', ['scim']],
  ['spiffe', ['spiffe']],
  ['ssf', ['ssf']],
  ['gnap', ['gnap']],
  ['uma', ['uma']],
  ['did', ['did']],
  ['acme', ['acme']],
  ['est', ['est']],
  ['scep', ['scep']],
  ['enroll', ['acme', 'est', 'scep']],
  ['secretDest', ['secret-destination']]
];

/**
 * The groups the field grid draws its fields in, in order. A field is put in
 * the first group one of whose families it belongs to.
 */
const FIELD_GROUPS = [
  { id: 'every', label: 'Every protocol', families: [] },
  { id: 'oauth', label: 'OAuth 2.0 / OpenID Connect',
    families: ['oauth2', 'oidc', 'oid4vci'] },
  { id: 'mtls', label: 'TLS / mutual TLS', families: ['mtls'] },
  { id: 'saml', label: 'SAML 2.0 and SAML 1.1',
    families: ['saml2', 'saml11'] },
  { id: 'wsfed', label: 'WS-Federation', families: ['wsfed'] },
  { id: 'wstrust', label: 'WS-Trust', families: ['wstrust'] },
  { id: 'krb5', label: 'Kerberos v5', families: ['krb5'] },
  { id: 'vc', label: 'Verifiable Credentials',
    families: ['oid4vci', 'oid4vp'] },
  { id: 'federation', label: 'Federation', families: ['federation'] },
  { id: 'ldap', label: 'LDAP', families: ['ldap'] },
  { id: 'scim', label: 'SCIM 2.0', families: ['scim'] },
  { id: 'spiffe', label: 'SPIFFE', families: ['spiffe'] },
  { id: 'ssf', label: 'Shared Signals', families: ['ssf'] },
  { id: 'gnap', label: 'GNAP', families: ['gnap'] },
  { id: 'uma', label: 'User-Managed Access', families: ['uma'] },
  { id: 'did', label: 'Decentralized Identifier (DID)', families: ['did'] },
  { id: 'enroll', label: 'Certificate enrollment',
    families: ['acme', 'est', 'scep'] },
  { id: 'secret-destination', label: 'Secret push destination',
    families: ['secret-destination'] },
  { id: 'scim-client', label: 'SCIM client (outbound provisioning)',
    families: ['scim-client'] }
];

// ---------------------------------------------------------------------------
// SECTIONS WITHIN A GROUP (#463, rcbj 2026-10-06): fields of one sub-tab drawn
// under a heading of their own, after the rest of it and saved by the same
// Save. The first is the delegation policy's seven per-application facts,
// which sat among the Every protocol fields with nothing to say they were one
// subject. `krb5TrustedForDelegation` is not here: it is Kerberos's, on that
// sub-tab, shown only for an application declared for it (rcbj).
// ---------------------------------------------------------------------------
/**
 * The headed sections fields are drawn under inside their group, each with
 * the attributes it holds, in drawing order.
 */
const FIELD_SECTIONS = [
  { id: 'delegation', label: 'Delegation / Impersonation',
    attributes: ['appAllowedToDelegateTo', 'appAllowedToActOnBehalfOf',
                 'appNotDelegated', 'appDelegationSemantics',
                 'appDefaultDelegationSemantics', 'appDelegationSubjectGroup',
                 'appMayAct'] },
  // #395: which claims a token carries — the realm's set against this
  // application's own, per token type, and what it wants as a resource
  // server — on the OAuth and SAML sub-tabs.
  { id: 'token-claims', label: 'Claims in tokens',
    attributes: ['oauthClaimsCombineAccessToken', 'oauthClaimsCombineIdToken',
                 'oauthClaimsCombineUserinfo', 'oauthAccessTokenClaim',
                 'oauthAccessTokenClaimsCombine'] },
  { id: 'assertion-claims', label: 'Attributes in assertions',
    attributes: ['saml2ClaimsCombine', 'saml11ClaimsCombine'] },
  // #426: who may start a sign-in, on each browser protocol's sub-tab — the
  // identity provider, the relying party, or both — and where a third party
  // starts an OpenID Connect one.
  { id: 'sign-on-initiation', label: 'Who may start a sign-in',
    attributes: ['saml2IdpInitiatedSso', 'saml2SpInitiatedSso',
                 'saml11IdpInitiatedSso', 'saml11SpInitiatedSso',
                 'wsfedIdpInitiatedSso', 'wsfedSpInitiatedSso',
                 'oauthThirdPartyInitiatedLogin', 'oauthSpInitiatedSso',
                 'oauthInitiateLoginUri'] },
  // ASVS 5.0.0 7.6.2: whether single sign-on asks the person first.
  { id: 'sso-consent', label: 'Asking before single sign-on',
    attributes: ['saml2SsoConsent', 'saml11SsoConsent', 'wsfedSsoConsent'] }
];

// ---------------------------------------------------------------------------
// THE SIMPLE VIEW (#500, rcbj 2026-10-07): the fields each sub-tab of an
// application's Configuration tab shows before its advanced view is asked
// for, and that `/admin/applications/new`'s simplified view offers beside the
// declarations. A sub-tab of six fields or more has the two views; one of
// fewer has no advanced view and draws everything.
//
// HOW THE TWO SETS WERE CHOSEN, because a reader adding an attribute has to
// choose again. Every protocol and OAuth 2.0 / OpenID Connect are the
// fields two working applications on rcbj's own instance hold (and, on Every
// protocol, the second factors, which rcbj asked for beside them — a
// policy reference, `appAuthnPolicy`, since #1148) — a web
// application that delegates to an API (rcbj0002) and that API (rcbj0003) —
// so the simple view is what configuring a real client and resource server
// took, and everything else on those sub-tabs is advanced. The other
// sub-tabs were inferred on that model: the identifiers and addresses the
// protocol cannot work without, and the one or two choices nearly every
// deployment makes, never a tuning knob, a lifetime or a policy override.
// `appCorsOrigin` and `appRequiredRole` were held too, and are drawn on tabs
// of their own.
// ---------------------------------------------------------------------------
const SIMPLE_FIELD_ATTRIBUTES = [
  // Every protocol (rcbj0002, rcbj0003), and the authentication policy an
  // application names (#1148; its two lists were here since #457 and #475).
  'description', 'appHomePageUrl', 'appAuthnPolicy',
  'appAllowedToDelegateTo', 'appAllowedToActOnBehalfOf',
  'appDelegationSubjectGroup', 'appDelegationSemantics',
  // OAuth 2.0 / OpenID Connect (rcbj0002, rcbj0003).
  'oauthClientId', 'oauthTokenEndpointAuthMethod',
  'oauthRedirectUri', 'oauthPostLogoutRedirectUri', 'oauthGrantType',
  'oauthResponseType', 'oauthAllowedScope', 'oauthAudience',
  'oauthPermissionBaseUri', 'oauthPermission', 'oauthDelegatedPermission',
  'oauthGlobalConsent',
  // SAML 2.0 and SAML 1.1: who the provider is, where its assertions go and
  // what it signs and encrypts with.
  'samlEntityId', 'samlAssertionConsumerService', 'samlSingleLogoutService',
  'samlSpMetadataUrl', 'samlSigningCertificate', 'samlEncryptionCertificate',
  'saml2NameIdFormat', 'saml2SignAssertion', 'saml2EncryptAssertion',
  // #426: whether this identity provider may start a sign-in. Not the
  // OAuth pair (`oauthThirdPartyInitiatedLogin`, `oauthInitiateLoginUri`):
  // that sub-tab's simple set is rcbj's two working applications' fields,
  // no more (tests/subtab_views.js), so they are under Advanced there.
  'saml2IdpInitiatedSso', 'saml11IdpInitiatedSso', 'wsfedIdpInitiatedSso',
  // WS-Federation, WS-Trust, Kerberos: their identifiers and addresses.
  'wsfedRealm', 'wsfedReplyUrl', 'wsfedSignOutUri', 'wstrustAppliesTo',
  'krb5ServicePrincipalName',
  // WS-Trust's JWT scopes (#2046, rcbj): the simple view is every WS-Trust
  // field that is not about signing or encrypting a message.
  'wstrustJwtScope',
  // Shared Signals: the receiver, where its events go and which.
  'ssfReceiverId', 'ssfDeliveryEndpoint', 'ssfAllowedEvents',
  'ssfSigningAlgorithm',
  // GNAP: the instance and its key, and how it interacts and finishes.
  'gnapInstanceId', 'gnapKey', 'gnapKeyProof', 'gnapFinishUri',
  'gnapInteractionStartModes', 'gnapAllowedAccess', 'gnapAccessTokenFormat',
  // Certificate enrollment: which certificates each protocol may issue.
  'acmeAllowedProfiles', 'acmeDefaultProfile', 'estAllowedProfiles',
  'estDefaultProfile', 'scepAllowedProfiles', 'scepDefaultProfile',
  // A secret push destination: which provider, and where.
  'secretDestProvider', 'secretDestEndpoint', 'secretDestRegion',
  'secretDestProject'
];

/**
 * Says which headed section a field is drawn under, if any.
 *
 * @param name - the attribute
 * @returns the section row, or null
 */
function fieldSectionOf(name) {
  log.debug("Entering fieldSectionOf().");
  const found = FIELD_SECTIONS.filter(function (one) {
    return one.attributes.indexOf(name) >= 0;
  })[0] || null;
  log.debug("Leaving fieldSectionOf(). " + (found ? found.id : 'None.'));
  return found;
}

/**
 * Says which protocol families a field belongs to.
 *
 * @param name - the attribute
 * @returns `{ families, everyFamily }`
 */
function fieldFamiliesOf(name) {
  log.debug("Entering fieldFamiliesOf(). name=" + name);
  const row = ATTRIBUTE_BY_NAME[name];
  if (row && Array.isArray(row.families) && row.families.length) {
    log.debug("Leaving fieldFamiliesOf(). From the schema row.");
    return { families: row.families.slice(0), everyFamily: false };
  }
  const declared = [];
  declarationAttributesOnce().forEach(function (one) {
    if (one.attribute === name) {
      one.families.forEach(function (family) {
        if (declared.indexOf(family.id) < 0) {
          declared.push(family.id);
        }
      });
    }
  });
  if (declared.length) {
    log.debug("Leaving fieldFamiliesOf(). From the protocol table.");
    return { families: declared, everyFamily: false };
  }
  const prefix = FIELD_FAMILY_PREFIXES.filter(function (one) {
    return name.indexOf(one[0]) === 0;
  })[0];
  if (prefix) {
    log.debug("Leaving fieldFamiliesOf(). From the prefix.");
    return { families: prefix[1].slice(0), everyFamily: false };
  }
  log.debug("Leaving fieldFamiliesOf(). Every family.");
  return { families: [], everyFamily: true };
}

// declarationAttributes() walks PROTOCOLS and can warn; the grid asks it once
// per field, so it is computed once.
let declarationRowsCache = null;

/**
 * Returns `declarationAttributes()`, computed once.
 *
 * @returns the rows
 */
function declarationAttributesOnce() {
  log.debug("Entering declarationAttributesOnce().");
  if (!declarationRowsCache) {
    declarationRowsCache = declarationAttributes();
  }
  log.debug("Leaving declarationAttributesOnce().");
  return declarationRowsCache;
}

/**
 * Returns every field the console's field grid offers: each editable
 * attribute not left to a control of its own, with its type, the families it
 * belongs to and the group it is drawn in.
 *
 * `type` is `array` (a multi-valued attribute), `boolean` (BOOLEAN_ATTRIBUTES)
 * or `string`; an attribute that overrides a setting carries `overrides`, and
 * the console refines its type from the setting's row.
 *
 * @returns the rows, in schema order
 */
function applicationFields() {
  log.debug("Entering applicationFields().");
  const excluded = gridExcludedAttributes();
  const declared = DECLARATION_ATTRIBUTE_NAMES;
  const rows = SCHEMA.attributes.filter(function (row) {
    return !!row.editable && excluded.indexOf(row.name) < 0;
  }).map(function (row) {
    const scope = fieldFamiliesOf(row.name);
    const group = scope.everyFamily ? FIELD_GROUPS[0]
      : FIELD_GROUPS.filter(function (one) {
        return one.families.some(function (id) {
          return scope.families.indexOf(id) >= 0;
        });
      })[0] || FIELD_GROUPS[0];
    return {
      attribute: row.name,
      // A list is a list of boxes — unless it is only ever SET, which is
      // one value: `oauthClientSecret` (2026-10-01) holds several records
      // and a set writes the one secret typed (the create page's box).
      type: row.kind === 'multi' && row.editable !== 'set' ? 'array'
        : (BOOLEAN_ATTRIBUTES.indexOf(row.name) >= 0 ? 'boolean' : 'string'),
      long: LONG_TEXT_ATTRIBUTES.indexOf(row.name) >= 0,
      editable: row.editable,
      sensitive: !!row.sensitive,
      overrides: row.overrides || '',
      choices: attributeChoices(row.name),
      example: fieldExample(row.name),
      what: row.what || '',
      families: scope.families,
      everyFamily: scope.everyFamily,
      declaration: declared.indexOf(row.name) >= 0,
      // The registry identifier, so the simplified create form does not
      // draw a second box for it (#393). The advanced view still does.
      primaryName: PRIMARY_NAME_ATTRIBUTES.indexOf(row.name) >= 0,
      // Shown by its sub-tab's simple view (#500).
      simple: SIMPLE_FIELD_ATTRIBUTES.indexOf(row.name) >= 0,
      group: group.id,
      // The headed section inside the group it is drawn under (#463), or
      // none.
      section: (fieldSectionOf(row.name) || { id: '' }).id,
      sectionLabel: (fieldSectionOf(row.name) || { label: '' }).label
    };
  });
  log.debug("Leaving applicationFields(). " + rows.length + " field(s).");
  return rows;
}

// THE CHECK THE TABLES ABOVE ARE HELD TO, at load: a boolean that is not a
// single-valued editable attribute would draw a pair of radio buttons whose
// value the action refuses or silently mangles.
BOOLEAN_ATTRIBUTES.concat(LONG_TEXT_ATTRIBUTES).forEach(function (name) {
  const row = ATTRIBUTE_BY_NAME[name];
  if (!row || row.kind !== 'single' || row.editable !== 'set') {
    log.warn(errorCodes.tag('STS-ADMIN-0833') + 'applications: "' + name +
             '" is named as a boolean or a document field and is not a ' +
             'single-valued editable attribute, so the field grid draws it ' +
             'as an ordinary one. Correct the table in applications.js.');
  }
});

// ---------------------------------------------------------------------------
// WHAT THIS APPLICATION ANSWERS TO, AND WHAT EACH PROTOCOL CALLS THAT NAME.
//
// Added 2026-08-27 for the delegation pictures, which draw an application by
// the name somebody GAVE it — a `cn`, an `appName` — and until now said nowhere
// on the diagram what a protocol would have to present to reach that box. A
// rectangle labelled `Acme Web` is unusable in a request you are about to
// build; `client_id: acme-web` under it is the whole point of looking.
//
// **IT IS HERE RATHER THAN IN THE RENDERER**, and that is the rule this module
// already lives by: which attribute holds a family's identifier is the
// PROTOCOLS table's statement, and `identifierName` — what the specification
// spells it — is the SCHEMA row's. A picture that built either list for itself
// would be a second opinion about the store, and the first time a family was
// added it would be a second opinion that disagreed.
//
// Rows come back in table order and only where the entry actually carries a
// value, so an application that has only ever been an OAuth client gets ONE
// row rather than eleven, ten of them empty. The FAMILIES are labels rather
// than ids because the only caller prints them, and because several families
// share one attribute (see the PROTOCOLS header) — `oauthClientId` is the
// identifier of OAuth 2.0, OpenID Connect and OpenID4VCI at once, so naming
// only the first would be picking one of three true answers.
//
// It takes a `view()`, a record, or a bare fields object, because those are the
// three shapes a caller has in hand and making them convert first would put
// this module's own layout in the caller.
// ---------------------------------------------------------------------------
/**
 * Returns what an application answers to in each family, with the protocol's
 * own word for it.
 *
 * @param source - a `view()`, a record, or a bare fields object
 * @returns one row per identifier: the attribute, its name and its values
 */
function identifiersOf(source) {
  log.debug("Entering identifiersOf().");
  const holder = source || {};
  const fields = holder.fields || holder;
  const rows = [];
  IDENTIFIER_ATTRIBUTES.forEach(function (row) {
    const values = valuesOf(fields[row.attribute]);
    if (!values.length) {
      return;
    }
    const schemaRow = ATTRIBUTE_BY_NAME[row.attribute];
    rows.push({
      attribute: row.attribute,
      // The protocol's own word for it. Falling back to the ATTRIBUTE rather
      // than to nothing: a row added to PROTOCOLS whose schema row forgot
      // `identifierName` should read as `oauthClientId: acme-web`, which is
      // ugly and correct, rather than as a bare value that says nothing about
      // what kind of name it is.
      name: (schemaRow && schemaRow.identifierName) || row.attribute,
      families: row.families.map(function (one) { return one.label; }),
      values: values
    });
  });
  log.debug("Leaving identifiersOf(). " + rows.length + " identifier " +
                                                        "attribute(s).");
  return rows;
}

// ---------------------------------------------------------------------------
// THE APPLICATION'S OWN HOME PAGE, AND THE ONE THING THAT MAY BE DONE WITH IT.
//
// Added 2026-09-10 with `appHomePageUrl`, whose schema row above argues why the
// fact is DECLARED rather than computed from the redirect URIs beside it.
// These two functions are the whole of the rule that value obeys.
//
// **`homePageProblem()` IS THE WRITE-TIME REFUSAL AND `homePageOf()` IS THE
// READ-TIME ONE, AND BOTH ARE NEEDED.** The doors that go through
// normaliseFields() and updateApplication() are checked, and `ldapmodify` on
// TCP 389 is not — it reaches this attribute exactly as it reaches every other
// one here, which is a property this directory has on purpose and which
// `ldap/CLAUDE.md` argues. So the reader checks again rather than trusting the
// store, because the one thing this service does with the value is put it in
// an `href` on a page somebody is signed in to.
//
// **http AND https AND NOTHING ELSE.** That refuses three real cases and one
// dangerous one. A native client's private-use scheme
// (`com.example.app:/oauth2redirect`) is not somewhere a browser can be sent
// from a page; a `urn:` is a NAME rather than an address; a `mailto:` is not a
// home page. And `javascript:` is the reason the check is a scheme allowlist
// rather than a blocklist — a registry this service will accept a registration
// into must not be a way to get a scheme of somebody's choosing into an
// attribute a page renders as a link.
//
// A loopback address is allowed and is the ordinary case here rather than an
// oversight: this is a mock, and the application being exercised is usually on
// the same machine as the browser reading the page.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// AN `ssfAllowedEvents` VALUE: `caep`, `risc`, or an event type URI this
// transmitter knows. '' when it is one of those, the sentence to refuse it with
// otherwise. A value nothing could ever match would be a limit that silently
// allows nothing of what its author meant, which is the failure a refusal here
// exists to turn into a message. `ssf/ssf_events.js` is required lazily: it is
// a library, and this module is loaded long before any SSF code is.
// ---------------------------------------------------------------------------
/**
 * Says whether an `ssfAllowedEvents` value is refused: it must be `caep`,
 * `risc` or an event type this transmitter knows.
 *
 * @param value - the value
 * @returns the refusal sentence, or ''
 */
function ssfAllowedEventProblem(value) {
  log.debug("Entering ssfAllowedEventProblem().");
  const word = String(value == null ? '' : value).trim();
  if (!word) {
    log.debug("Leaving ssfAllowedEventProblem().");
    return '"ssfAllowedEvents" was given an empty value.';
  }
  if (word.toLowerCase() === 'caep' || word.toLowerCase() === 'risc') {
    log.debug("Leaving ssfAllowedEventProblem().");
    return '';
  }
  let events;
  try {
    events = require('../ssf/ssf_events');
  } catch (e) {
    // No SSF vocabulary in this process; nothing can say the URI is wrong.
    log.debug("ssfAllowedEventProblem(): the SSF vocabulary is not loadable: " +
              e.message);
    log.debug("Leaving ssfAllowedEventProblem().");
    return '';
  }
  if (events.EVENT_BY_URI[word]) {
    log.debug("Leaving ssfAllowedEventProblem().");
    return '';
  }
  log.debug("Leaving ssfAllowedEventProblem().");
  return '"' + word + '" is not an event type this transmitter knows. An ' +
         'ssfAllowedEvents value is `caep`, `risc`, or one event type URI ' +
         '— ' + events.CAEP_PREFIX +
         '<name> for a session event, ' + events.RISC_PREFIX + '<name> for ' +
             'an account event.';
}

// ---------------------------------------------------------------------------
// THE TWO RFC 9728 ATTRIBUTES, CHECKED WHERE THEY ARE WRITTEN (2026-09-13).
//
// The document is held to the one thing that makes it the document it claims
// to be — a JSON object carrying a `resource` string — and no further: the
// member-by-member reading is `oauth-oidc/protected_resource_metadata.ts`'s,
// which this module cannot require (it requires this one), and a declaration
// nothing reads is not the place for a second opinion about RFC 9728.
// ---------------------------------------------------------------------------
function resourceMetadataProblem(value) {
  log.debug("Entering resourceMetadataProblem().");
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    log.debug("Leaving resourceMetadataProblem().");
    return '';
  }
  let document = null;
  try {
    document = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in resourceMetadataProblem(): " +
              ((e && e.message) || e));
    log.debug("Leaving resourceMetadataProblem().");
    return '`oauthResourceMetadata` is not JSON (' + e.message + '). It ' +
           'holds an RFC 9728 protected resource metadata document, which ' +
           'is a JSON object.';
  }
  if (!document || typeof document !== 'object' || Array.isArray(document) ||
      typeof document.resource !== 'string' || !document.resource.trim()) {
    log.debug("Leaving resourceMetadataProblem().");
    return '`oauthResourceMetadata` must be a JSON object carrying a ' +
           '`resource` string — the one member RFC 9728 section 2 makes ' +
           'REQUIRED.';
  }
  log.debug("Leaving resourceMetadataProblem().");
  return '';
}

function resourceMetadataUrlProblem(value) {
  log.debug("Entering resourceMetadataUrlProblem().");
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    log.debug("Leaving resourceMetadataUrlProblem().");
    return '';
  }
  try {
    const parsed = new URL(text);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      log.debug("Leaving resourceMetadataUrlProblem().");
      return '';
    }
  } catch (e) {
    log.debug("Caught in resourceMetadataUrlProblem(): " +
              ((e && e.message) || e));
  }
  log.debug("Leaving resourceMetadataUrlProblem().");
  return '"' + text + '" is not an http or https URL, and ' +
         '`oauthResourceMetadataUrl` records where an RFC 9728 document was ' +
         'fetched from.';
}

// ---------------------------------------------------------------------------
// A RESOURCE SERVER'S OWNER LOOKUP (#432 phase 5, `gnap/gnap_ownership.ts`).
// The one outbound URL a GNAP client can influence, and only through the
// identifier it puts in a right — so everything else about the URL is held
// here, when an administrator writes it: https (the outbound policy then
// verifies the certificate), a host, no user information, no query and no
// fragment (nothing a caller's identifier could be spliced into beside the
// path), and `{identifier}` exactly once, as a WHOLE path segment, so the
// percent-encoded identifier can be nothing but that segment.
// ---------------------------------------------------------------------------
/**
 * Says whether a `gnapOwnerLookupUri` template is refused.
 *
 * @param value - the template
 * @returns the refusal sentence, or '' (also for an empty value)
 */
function ownerLookupUriProblem(value) {
  log.debug("Entering ownerLookupUriProblem().");
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    log.debug("Leaving ownerLookupUriProblem(). Empty.");
    return '';
  }
  const why = 'gnapOwnerLookupUri must be an https URL with a host, no ' +
    'user information, query or fragment, and {identifier} exactly once ' +
    'as a whole path segment (https://rs.example.com/owners/{identifier})';
  if (text.split('{identifier}').length !== 2 ||
      /[{}]/.test(text.replace('{identifier}', '')) ||
      !/\/\{identifier\}(\/|$)/.test(text)) {
    log.debug("Leaving ownerLookupUriProblem(). The placeholder.");
    return why;
  }
  let parsed = null;
  try {
    parsed = new URL(text.replace('{identifier}', 'x'));
  } catch (e) {
    log.debug("Caught in ownerLookupUriProblem(): " +
              ((e && e.message) || e));
    parsed = null;
  }
  if (!parsed || parsed.protocol !== 'https:' || !parsed.hostname ||
      parsed.username || parsed.password || parsed.search || parsed.hash ||
      text.indexOf('?') >= 0 || text.indexOf('#') >= 0 ||
      parsed.pathname.indexOf('/x') < 0) {
    log.debug("Leaving ownerLookupUriProblem(). Not such a URL.");
    return why;
  }
  log.debug("Leaving ownerLookupUriProblem().");
  return '';
}

/**
 * Says whether a home page value is refused: it must be an absolute http or
 * https URL.
 *
 * @param value - the value
 * @returns the refusal sentence, or '' (also for an empty value)
 */
function homePageProblem(value) {
  log.debug("Entering homePageProblem().");
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    log.debug("Leaving homePageProblem().");
    return '';
  }
  let parsed = null;
  try {
    parsed = new URL(text);
  } catch (e) {
    log.debug("Caught in homePageProblem(): " + ((e && e.message) || e));
    log.debug("Leaving homePageProblem().");
    // Not an absolute URI at all. The message names what was sent rather than
    // the exception, which says only "Invalid URL" and would send somebody
    // looking at their own client.
    return '"' + text + '" is not an absolute URL. A home page is what ' +
           '/portal/applications links this application to, so it has to be ' +
           'somewhere a browser can be sent — ' +
           '`https://expenses.example.com/` is the shape. A path on its own ' +
           'is relative to whichever page it is drawn on, which would be ' +
           'this service.';
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    log.debug("Leaving homePageProblem().");
    return '"' + text + '" has the scheme `' + parsed.protocol + '` and a ' +
           'home page must be http or https. This value becomes a link on a ' +
           'page somebody is signed in to, so the schemes are an allowlist ' +
           'rather than a list of the ones to avoid: a private-use scheme ' +
           'like `com.example.app:/callback` is a native client\'s redirect ' +
           'URI and not a web page, and a `urn:` is a name rather than an ' +
           'address.';
  }
  log.debug("Leaving homePageProblem().");
  return '';
}

// The home page this entry carries, or '' — which is a state every caller has
// to DRAW rather than hide, because an entry without one is the ordinary shape
// of an application nobody has told this registry where to find.
//
// It takes a `view()`, a record, or a bare fields object, the three shapes
// identifiersOf() takes and for its reason.
/**
 * Returns an application's home page.
 *
 * @param source - a `view()`, a record, or a bare fields object
 * @returns the URL, or ''
 */
function homePageOf(source) {
  log.debug("Entering homePageOf().");
  const holder = source || {};
  const fields = holder.fields || holder;
  const text = String(fields.appHomePageUrl == null
    ? '' : fields.appHomePageUrl).trim();
  if (!text || homePageProblem(text)) {
    log.debug("Leaving homePageOf().");
    return '';
  }
  log.debug("Leaving homePageOf().");
  return text;
}

// ---------------------------------------------------------------------------
// OPENID CONNECT CORE SECTION 4, `initiate_login_uri` (#120): where a third
// party — /launch/{app} and the user portal — may start a sign-in AT the
// relying party. It is a registration member (OpenID Connect Registration
// section 2) and, since #426, the attribute `oauthInitiateLoginUri`, which
// registration writes and the console and the management API edit; it lived
// only inside `appRegistrationJson` before, so a client an administrator made
// could not have one. Held to https with no fragment when it is written
// (initiateLoginUriProblem(), STS-REG-0188) and again here, because
// `ldapmodify` reaches the attribute unchecked. '' where there is none.
// ---------------------------------------------------------------------------
/**
 * Returns an application's OpenID Connect `initiate_login_uri`, held to https.
 *
 * @param source - a `view()`, a record, or a bare fields object
 * @returns the URI, or '' when there is none or it is not https
 */
function initiateLoginUriOf(source) {
  log.debug("Entering initiateLoginUriOf().");
  const holder = source || {};
  const fields = holder.fields || holder;
  const text = String(valuesOf(fields.oauthInitiateLoginUri)[0] || '').trim();
  const usable = initiateLoginUriProblem(text) ? '' : text;
  log.debug("Leaving initiateLoginUriOf().");
  return usable;
}

/**
 * Says what is wrong with a value for `oauthInitiateLoginUri`: OpenID Connect
 * Registration section 2 requires https, and a fragment cannot be carried
 * through the query Core section 4 appends.
 *
 * @param value - the value
 * @returns the problem, or '' when it is usable
 */
function initiateLoginUriProblem(value) {
  log.debug("Entering initiateLoginUriProblem().");
  const text = String(value == null ? '' : value).trim();
  let problem = '';
  try {
    const parsed = new URL(text);
    if (parsed.protocol !== 'https:') {
      problem = 'oauthInitiateLoginUri must be an https URL (OpenID Connect ' +
                'Registration section 2).';
    } else if (parsed.hash) {
      problem = 'oauthInitiateLoginUri may not carry a fragment: OpenID ' +
                'Connect Core section 4 appends a query to it.';
    }
  } catch (e) {
    log.debug("Caught in initiateLoginUriProblem(): " +
              ((e && e.message) || e));
    // Not a URL at all.
    problem = 'oauthInitiateLoginUri must be an absolute https URL.';
  }
  log.debug("Leaving initiateLoginUriProblem().");
  return problem;
}

// ---------------------------------------------------------------------------
// WHAT THE SIGN-IN AND CONSENT SCREENS SHOW ABOUT A CLIENT (#1300): OpenID
// Connect Registration section 2's `logo_uri`, `policy_uri` and `tos_uri`,
// the registration member and the attribute each is written to. Held to an
// absolute https URL with a host and no credentials wherever it is written
// (clientDisplayUriProblem(), STS-REG-0365: registration, RFC 7592 update,
// a create and an attribute write) and again where it is read
// (clientDisplayOf()), because `ldapmodify` reaches the attributes
// unchecked. A value that fails on the read is not drawn — the screen shows
// what it can rather than refusing a sign-in over a picture.
// ---------------------------------------------------------------------------
const CLIENT_DISPLAY_MEMBERS = [
  ['logo_uri', 'oauthLogoUri'],
  ['policy_uri', 'oauthPolicyUri'],
  ['tos_uri', 'oauthTosUri']
];
const CLIENT_DISPLAY_ATTRIBUTES = CLIENT_DISPLAY_MEMBERS.map(function (row) {
  return row[1];
});

/**
 * Says what is wrong with a value for `oauthLogoUri`, `oauthPolicyUri` or
 * `oauthTosUri` (or the registration member each is written from): it must
 * be an absolute https URL with a host and no credentials in it.
 *
 * @param name - the attribute or member, for the sentence
 * @param value - the value
 * @returns the problem, or '' when it is usable
 */
function clientDisplayUriProblem(name, value) {
  log.debug("Entering clientDisplayUriProblem(). " + name);
  const text = String(value == null ? '' : value);
  let problem = '';
  if (typeof value !== 'string' || !text || /\s/.test(text)) {
    problem = name + ' must be an absolute https URL with no spaces ' +
              '(OpenID Connect Registration section 2).';
  } else {
    try {
      const parsed = new URL(text);
      if (parsed.protocol !== 'https:' || !parsed.hostname) {
        problem = name + ' must be an https URL: the sign-in and consent ' +
                  'screens are served over https and draw it there ' +
                  '(OpenID Connect Registration section 2).';
      } else if (parsed.username || parsed.password) {
        problem = name + ' may not carry a user name or password.';
      }
    } catch (e) {
      log.debug("Caught in clientDisplayUriProblem(): " +
                ((e && e.message) || e));
      // Not a URL at all.
      problem = name + ' must be an absolute https URL (OpenID Connect ' +
                'Registration section 2).';
    }
  }
  log.debug("Leaving clientDisplayUriProblem().");
  return problem;
}

/**
 * What the sign-in and consent screens show about an OAuth client (#1300,
 * #1329): its name, its logo and the origin a page's `img-src` must name
 * for the untagged logo, and its privacy policy and terms of service —
 * each held to https again here, a value that fails left out. Language-
 * tagged members are lists the browser picks from (`names`, `logos`,
 * `policies`, `terms`); an empty list is omitted so a client with only
 * the untagged three still answers `{ name, logo, logoOrigin, policy,
 * tos }`. Null for a client_id no application answers to, and for one
 * with none of the three and no translation that parses.
 *
 * @param clientId - the client_id the sign-in or consent is for
 * @returns the display, or null
 */
function clientDisplayOf(clientId) {
  log.debug("Entering clientDisplayOf().");
  const id = String(clientId == null ? '' : clientId).trim();
  const entry = id ? forClientId(id) : null;
  if (!entry) {
    log.debug("Leaving clientDisplayOf(). No such client.");
    return null;
  }
  const fields = entry.fields || {};
  const usable = function (attribute) {
    log.debug("Entering usable(). " + attribute);
    const text = String(valuesOf(fields[attribute])[0] || '');
    log.debug("Leaving usable().");
    return text && !clientDisplayUriProblem(attribute, text) ? text : '';
  };
  const logo = usable('oauthLogoUri');
  const policy = usable('oauthPolicyUri');
  const tos = usable('oauthTosUri');
  const lists = LocalizedText.metadataLists(
    fields.oauthLocalizedClientMetadata);
  if (!logo && !policy && !tos && !lists.names.length &&
      !lists.logos.length && !lists.policies.length && !lists.terms.length) {
    log.debug("Leaving clientDisplayOf(). Nothing to show.");
    return null;
  }
  const shown = {
    name: String(entry.name || valuesOf(fields.appName)[0] || id),
    logo: logo, logoOrigin: logo ? new URL(logo).origin : '',
    policy: policy, tos: tos
  };
  if (lists.names.length) {
    shown.names = lists.names;
  }
  if (lists.logos.length) {
    shown.logos = lists.logos;
  }
  if (lists.policies.length) {
    shown.policies = lists.policies;
  }
  if (lists.terms.length) {
    shown.terms = lists.terms;
  }
  log.debug("Leaving clientDisplayOf(). " + entry.identifier);
  return shown;
}

/**
 * Every https origin a sign-in or consent shell must name in `img-src`
 * for one client display (#1329): the untagged logo and every language-
 * tagged logo. The document is not reloaded when the page's language
 * changes, so every origin is named when the shell is drawn. This service
 * never fetches a logo. The walk is anonymous: a named inner function
 * would need its own entry and exit on a path that runs once per shell.
 *
 * @param display - `clientDisplayOf()`'s object, or null
 * @returns origins, each once
 */
function clientDisplayImageOrigins(display) {
  log.debug("Entering clientDisplayImageOrigins().");
  const origins = [];
  if (!display) {
    log.debug("Leaving clientDisplayImageOrigins(). Nothing.");
    return origins;
  }
  const uris = [];
  if (display.logo) {
    uris.push(display.logo);
  }
  (display.logos || []).forEach(function (row) {
    if (row && row.uri) {
      uris.push(row.uri);
    }
  });
  uris.forEach(function (uri) {
    if (clientDisplayUriProblem('logo_uri', uri)) {
      return;
    }
    let origin = '';
    try {
      origin = new URL(String(uri)).origin;
    } catch (e) {
      log.debug("Caught in clientDisplayImageOrigins(): " +
                ((e && e.message) || e));
      // Already accepted as https; a URL that still throws is left out
      // rather than failing the page.
      return;
    }
    if (origin && origins.indexOf(origin) < 0) {
      origins.push(origin);
    }
  });
  log.debug("Leaving clientDisplayImageOrigins(). " + origins.length);
  return origins;
}

/**
 * The translations a consent, portal or GNAP page draws for one scope
 * (#1329). A permission's rows come only from the resource that defines
 * it, so a catalog sentence never overrides that permission's own
 * description, and a delegated permission shows the same rows. Any other
 * scope is the asking client's scope-kind rows, and for the six OpenID
 * Connect scopes those are merged with the consent catalog (an
 * administrator's tag wins over the same catalog tag).
 *
 * @param clientId - the client that asked
 * @param scope - the scope token
 * @param permission - `forPermission()`'s object, or null
 * @returns `{ tag, text }` rows, possibly none
 */
function scopeDescriptions(clientId, scope, permission) {
  log.debug("Entering scopeDescriptions().");
  const token = String(scope == null ? '' : scope);
  if (permission) {
    const fields = (permission.application &&
                    permission.application.fields) || {};
    const rows = LocalizedText.descriptionRows(
      fields.oauthLocalizedDescription, 'permission',
      String(permission.name || ''));
    log.debug("Leaving scopeDescriptions(). A permission.");
    return rows;
  }
  const client = clientId ? forClientId(clientId) : null;
  const admin = client
    ? LocalizedText.descriptionRows(
        (client.fields || {}).oauthLocalizedDescription, 'scope', token)
    : [];
  const rows = LocalizedText.merge(admin,
                                    LocalizedText.oidcCatalogRows(token));
  log.debug("Leaving scopeDescriptions(). " + rows.length);
  return rows;
}

// A usable type definition read WITHOUT compiling its schema. The same
// skips authorizationDetailsTypeOf() makes before it compiles one: empty,
// too long, not JSON, not an object, a stray member, a bad name, a
// built-in type, a description that is not a string, a location that is
// not an absolute URI. A consent page walks every application's
// definitions, and compiling each schema would be the cost this exists
// to avoid.
/**
 * Reads one `oauthAuthorizationDetailsType` value as a name, a description
 * and its locations, or null when the engine would skip it.
 *
 * @param value - the attribute value
 * @returns `{ type, description, locations }`, or null
 */
function typeDefinitionBrief(value) {
  log.debug("Entering typeDefinitionBrief().");
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!text || text.length > AUTHORIZATION_DETAILS_DEFINITION_MAX) {
    log.debug("Leaving typeDefinitionBrief(). Empty or too long.");
    return null;
  }
  let definition = null;
  if (text.charAt(0) === '{') {
    try {
      definition = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in typeDefinitionBrief(): " +
                ((e && e.message) || e));
      log.debug("Leaving typeDefinitionBrief(). Not JSON.");
      return null;
    }
  } else {
    definition = { type: text };
  }
  if (!definition || typeof definition !== 'object' ||
      Array.isArray(definition)) {
    log.debug("Leaving typeDefinitionBrief(). Not an object.");
    return null;
  }
  const stray = Object.keys(definition).some(function (name) {
    return AUTHORIZATION_DETAILS_DEFINITION_MEMBERS.indexOf(name) < 0;
  });
  if (stray || authorizationDetailsTypeNameProblem(definition.type) ||
      AUTHORIZATION_DETAILS_BUILT_IN.indexOf(definition.type) >= 0) {
    log.debug("Leaving typeDefinitionBrief(). Unusable.");
    return null;
  }
  if (definition.description !== undefined &&
      typeof definition.description !== 'string') {
    log.debug("Leaving typeDefinitionBrief(). description.");
    return null;
  }
  const locations = [];
  if (definition.locations !== undefined) {
    if (!Array.isArray(definition.locations)) {
      log.debug("Leaving typeDefinitionBrief(). locations.");
      return null;
    }
    for (let i = 0; i < definition.locations.length; i++) {
      if (authorizationDetailsLocationProblem(definition.locations[i])) {
        log.debug("Leaving typeDefinitionBrief(). A location.");
        return null;
      }
      locations.push(definition.locations[i]);
    }
  }
  log.debug("Leaving typeDefinitionBrief().");
  return { type: definition.type,
           description: definition.description || '',
           locations: locations };
}

/**
 * The untagged description and the translations of one RFC 9396 type
 * (#1329). The application is the first preferred id that declares the
 * type — a client id, an audience, a GNAP resource-server URI, a
 * permission base, the registry identifier, or one of the type's own
 * locations — and, within one id, the declaration whose application
 * identifier sorts first. When none of the preferred ids declare it, the
 * first declaration in identifier order is the one, the same rule
 * `AuthorizationDetails.declaredTypes` keeps. An empty untagged
 * description on the chosen application falls back to that first
 * declaration's text. The translations come from the chosen application
 * only.
 *
 * @param typeName - the access type's name
 * @param preferredIds - client id, then the right's or detail's locations
 * @returns `{ description, descriptions }`
 */
function typePresentation(typeName, preferredIds) {
  log.debug("Entering typePresentation().");
  const name = String(typeName || '');
  const empty = { description: '', descriptions: [] };
  if (!name || authorizationDetailsTypeNameProblem(name)) {
    log.debug("Leaving typePresentation(). Not a type name.");
    return empty;
  }
  const kept = listing();
  if (!kept) {
    log.debug("Leaving typePresentation(). No listing.");
    return empty;
  }
  const found = [];
  kept.items.forEach(function (item) {
    const record = item.record;
    valuesOf((record.fields || {}).oauthAuthorizationDetailsType)
      .forEach(function (one) {
        const brief = typeDefinitionBrief(one);
        if (brief && brief.type === name) {
          found.push({ record: record, brief: brief });
        }
      });
  });
  if (!found.length) {
    log.debug("Leaving typePresentation(). Undeclared.");
    return empty;
  }
  found.sort(function (a, b) {
    return String(a.record.identifier)
      .localeCompare(String(b.record.identifier));
  });
  const ids = (preferredIds || []).map(function (one) {
    return String(one == null ? '' : one);
  }).filter(function (one) {
    return !!one;
  });
  let chosen = null;
  ids.forEach(function (id) {
    if (chosen) {
      return;
    }
    found.forEach(function (row) {
      if (chosen) {
        return;
      }
      const fields = row.record.fields || {};
      const answers = row.record.identifier === id ||
        valuesOf(fields.oauthClientId).indexOf(id) >= 0 ||
        valuesOf(fields.oauthAudience).indexOf(id) >= 0 ||
        valuesOf(fields.gnapResourceServerUri).indexOf(id) >= 0 ||
        permissionBaseOf(fields.oauthPermissionBaseUri) === id ||
        row.brief.locations.indexOf(id) >= 0;
      if (answers) {
        chosen = row;
      }
    });
  });
  if (!chosen) {
    chosen = found[0];
  }
  const descriptions = LocalizedText.descriptionRows(
    (chosen.record.fields || {}).oauthLocalizedDescription, 'type', name);
  const description = chosen.brief.description ||
    found[0].brief.description || '';
  log.debug("Leaving typePresentation(). " +
            String(chosen.record.identifier || ''));
  return { description: description, descriptions: descriptions };
}

// ---------------------------------------------------------------------------
// THE CORS ORIGINS, WRITTEN AND READ (2026-09-13).
//
// The grammar is `common/validation.js`'s — `originProblem()` and
// `normaliseOrigin()` from one parse — and this is the registry's half: the
// sentence a write door refuses with, and the two readers `common/cors.js`
// asks. See the `appCorsOrigin` row for what the attribute means.
//
// **THE READERS WALK THE DIRECTORY'S ENTRIES AND NOT `list()`**, and that is
// the point of them rather than a shortcut. They run for every browser request
// whose Origin is not this service's own, and `list()` builds a `view()` of
// every entry — which OPENS the sealed signing key on each one that holds one.
// A CORS decision that decrypted every application's private key per request
// would be the most expensive header this service sends. So they read the one
// or two attributes they need off `allApplications()`, whose listing the
// directory keeps until something under ou=applications is written.
//
// **A VALUE THAT IS NOT AN ORIGIN IS DROPPED ON THE WAY OUT**, and normalised
// otherwise: `ldapmodify` reaches this attribute unchecked, and a stored
// `https://App.Example.com` should match the header a browser sends for it
// rather than silently never matching.
// ---------------------------------------------------------------------------
function corsOriginWriteProblem(value) {
  log.debug("Entering corsOriginWriteProblem().");
  const problem = validation.originProblem(String(value == null ? ''
                                                                : value));
  log.debug("Leaving corsOriginWriteProblem().");
  return problem ? '"' + value + '" cannot be appCorsOrigin: it ' + problem +
                   '.' : null;
}

function readableOrigins(values) {
  log.debug("Entering readableOrigins().");
  const out = [];
  valuesOf(values).forEach(function (one) {
    const origin = validation.normaliseOrigin(String(one));
    if (origin && out.indexOf(origin) < 0) {
      out.push(origin);
    }
  });
  log.debug("Leaving readableOrigins().");
  return out;
}

// The origins one application lists, from a view(), a record or its fields.
/**
 * Returns the CORS origins one application lists.
 *
 * @param source - a `view()`, a record, or a bare fields object
 * @returns the origins
 */
function corsOriginsOf(source) {
  log.debug("Entering corsOriginsOf().");
  const holder = source || {};
  const fields = holder.fields || holder;
  log.debug("Leaving corsOriginsOf().");
  return readableOrigins(fields.appCorsOrigin);
}

// THE APPLICATION A REQUEST NAMED, and the origins it lists.
//
// `name` is the string the request presented and `attributes` the identifier
// attributes that kind of name is looked for in — `common/cors.js` decides
// which, because it is the module that knows whether the name came out of a
// `client_id` or a GNAP instance reference. The match is exact and not
// case-folded, `forClientId()`'s rule for its reason: a client_id is
// case-sensitive. Answers `{ known: false }` when no entry carries the name,
// which the caller reads as a request naming a client this realm does not
// have. Two entries claiming one name are forClientId()'s configuration
// mistake; the first is taken, as it is there.
/**
 * Returns the CORS origins of the application a request named, matched exactly
 * on the given identifier attributes.
 *
 * @param name - the name the request presented
 * @param attributes - the identifier attributes to look for it in
 * @returns `known`, the entry's identifier and its origins; `known: false` when
 *   no entry carries the name
 */
function corsOriginsForClient(name, attributes) {
  log.debug("Entering corsOriginsForClient(). name=" + name);
  const wanted = String(name == null ? '' : name).trim();
  const backing = wanted ? store() : null;
  if (!backing) {
    log.debug("Leaving corsOriginsForClient(). Nothing to look in.");
    return { known: false, identifier: '', origins: [] };
  }
  const names = (attributes && attributes.length ? attributes
                                                 : ['oauthClientId'])
    .map(function (one) { return String(one).toLowerCase(); });
  const entries = backing.allApplications();
  for (let i = 0; i < entries.length; i++) {
    const indexed = byLowerName(entries[i].attributes);
    const matched = names.some(function (attribute) {
      return valuesOf(indexed[attribute]).indexOf(wanted) >= 0;
    });
    if (matched) {
      const identifier = firstValue(indexed, 'appIdentifier') ||
                         firstValue(indexed, 'cn');
      log.debug("Leaving corsOriginsForClient(). " + identifier + ".");
      return { known: true, identifier: identifier,
               origins: readableOrigins(indexed.appcorsorigin) };
    }
  }
  log.debug("Leaving corsOriginsForClient(). No application carries it.");
  return { known: false, identifier: '', origins: [] };
}

// ---------------------------------------------------------------------------
// WHAT A SHARED SIGNALS STREAM'S OWNER IS ALLOWED, WITHOUT BUILDING A VIEW
// (2026-09-14). `ssf/ssf_streams.ts` asks this for every event on every stream,
// and it used `get()` and then `list()` — a whole `view()` of EVERY application
// in the realm, sealed signing keys opened, to read one attribute. A session
// sweep that expired 2,412 sessions sent a session-revoked for each, and on a
// realm holding a suite's worth of applications that was 58 seconds with the
// event loop blocked: an LDAP modify sent in that minute timed out.
//
// The same two matches in the same order: the owner's application identifier
// (what `readApplication()` resolves), then an entry listing the name among its
// `ssfReceiverId` values. Raw attributes, as the CORS readers above read them.
// ---------------------------------------------------------------------------
// **AND THE ANSWER IS KEPT UNTIL ou=applications CHANGES.** The owner of this
// service's own console and portal streams is `internal`, which names no
// application, so every lookup fell through to reading every entry — 4ms a
// session with 300 applications registered. Per realm, keyed on the store's
// `applicationsVersion()`; a store without that hook is asked every time.
const ssfAllowedCache = realms.keyed(function () {
  return { version: -1, answers: new Map() };
});
// The answers kept per realm (2026-09-18). One per principal a Shared Signals
// event has been about, so it grew with the people; at the bound the oldest
// answer goes and is looked up again when next needed.
const CommonProperties = require('./properties');
const MAX_SSF_ALLOWED_ANSWERS = CommonProperties.MAX_SSF_ALLOWED_ANSWERS;

// Described to `/admin/caches` (#74, rule 3ap). A realm's answers are current
// while its ou=applications has not changed since they were kept; the
// version is AMBIENT, so each realm's is read inside that realm.
const ssfAllowedCount = cacheRegistry.register({
  name: 'applications.ssf-allowed-events',
  title: 'Shared Signals receiver permissions',
  description: 'Which application owns a Shared Signals stream and which ' +
    'events it may receive, per principal, so a session event does not ' +
    'walk every registered application.',
  owner: 'common/applications.js',
  scope: 'realm',
  maxEntries: function () {
    return MAX_SSF_ALLOWED_ANSWERS;
  },
  bound: 'Enforced: ' + MAX_SSF_ALLOWED_ANSWERS + ' answers per realm, the ' +
    'oldest dropped and looked up again when next needed.',
  lifetime: function () {
    return 'Until anything under the realm\'s ou=applications changes; ' +
      'the next lookup then empties that realm\'s answers.';
  },
  entries: function () {
    const out = [];
    ssfAllowedCache.existing().forEach(function (held, id) {
      let current = false;
      try {
        current = realms.run(realms.get(id), function () {
          const backing = store();
          return !!backing &&
            typeof backing.applicationsVersion === 'function' &&
            backing.applicationsVersion() === held.version;
        });
      } catch (e) {
        log.debug("Caught in the ssf-allowed-events entries(): " +
                  ((e && e.message) || e));
        current = false;
      }
      held.answers.forEach(function (found, principal) {
        out.push({ realm: id, key: principal + ' → ' +
                     (found ? 'an application' : 'nobody'),
                   validUntil: null, valid: current,
                   basis: 'ou=applications version' });
      });
    });
    return out;
  }
});

/**
 * Returns which Shared Signals events a stream's owner may receive, without
 * building a view; the answer is cached until `ou=applications` changes.
 *
 * @param principal - the stream owner's name
 * @returns the owning application's identifier, receiver ids, allowed
 *   events, family identifiers (`names`) and kinds, or null when no
 *   application owns it
 */
function ssfAllowedEventsFor(principal) {
  log.debug("Entering ssfAllowedEventsFor().");
  const wanted = String(principal == null ? '' : principal);
  const backing = wanted ? store() : null;
  if (!backing) {
    log.debug("Leaving ssfAllowedEventsFor(). Nothing to look in.");
    return null;
  }
  const version = typeof backing.applicationsVersion === 'function'
    ? backing.applicationsVersion() : null;
  const cache = version === null ? null : ssfAllowedCache();
  if (cache) {
    if (cache.version !== version) {
      cache.version = version;
      cache.answers.clear();
    }
    if (cache.answers.has(wanted)) {
      ssfAllowedCount.hit();
      log.debug("Leaving ssfAllowedEventsFor(). Cached.");
      return cache.answers.get(wanted);
    }
    ssfAllowedCount.miss();
  }
  const found = findSsfOwner(backing, wanted);
  if (cache) {
    cacheRegistry.makeRoom(cache.answers, MAX_SSF_ALLOWED_ANSWERS,
                           { counter: ssfAllowedCount });
    cache.answers.set(wanted, found);
  }
  log.debug("Leaving ssfAllowedEventsFor().");
  return found;
}

// ---------------------------------------------------------------------------
// ONE caep.*, risc.* OR ssf.* SETTING AS IT APPLIES TO ONE STREAM OWNER
// (2026-10-01). The owner's application entry may override it; otherwise the
// setting decides. Read off ssfAllowedEventsFor()'s cached answer and never
// through get(), because it is asked per event per stream — the cost that
// answer's comment records. A stored value that no longer parses (an
// ldapmodify, a narrowed enum) falls back to the setting with a warning.
// ---------------------------------------------------------------------------
/**
 * Returns a Shared Signals setting's value for the streams one principal
 * owns: its application's override where it carries one, else the setting.
 *
 * @param principal - the stream owner's name
 * @param settingKey - the setting
 * @returns `{ value, source, application }`: `source` is `application` or
 *   `setting`
 */
function ssfSettingFor(principal, settingKey) {
  log.debug("Entering ssfSettingFor(). setting=" + settingKey);
  const fallback = { value: mode.inForce(settingKey,
                                         config.value(settingKey),
                                         settingKey),
                     source: 'setting', application: '' };
  const owner = principal ? ssfAllowedEventsFor(principal) : null;
  const raw = owner && owner.overrides ? owner.overrides[settingKey] : null;
  if (!owner || raw === undefined || raw === null) {
    if (owner) {
      fallback.application = owner.identifier;
    }
    log.debug("Leaving ssfSettingFor(). The setting decides.");
    return fallback;
  }
  fallback.application = owner.identifier;
  const parsed = config.parseAs(settingKey, raw);
  if (!parsed.ok) {
    log.warn(errorCodes.tag('STS-REG-0025') + 'applications: ' +
             owner.identifier + ' overrides ' + settingKey + ' with "' + raw +
             '", which is not usable — ' + parsed.problem + '. The ' +
             'service-wide value is used.');
    log.debug("Leaving ssfSettingFor(). Unusable; the setting decides.");
    return fallback;
  }
  log.debug("Leaving ssfSettingFor(). " + owner.identifier + " overrides it.");
  return { value: mode.inForce(settingKey, parsed.value,
                               OVERRIDE_ATTRIBUTES[settingKey] || settingKey),
           source: 'application', application: owner.identifier };
}

/**
 * Lists the per-receiver Shared Signals overrides: each attribute with the
 * setting it overrides, in schema order.
 *
 * @returns `{ attribute, setting }` rows
 */
function ssfOverrideRows() {
  log.debug("Entering ssfOverrideRows().");
  const out = SCHEMA.attributes.filter(function (row) {
    return !!(row.strictOverride && row.overrides);
  }).map(function (row) {
    return { attribute: row.name, setting: row.overrides };
  });
  log.debug("Leaving ssfOverrideRows(). " + out.length + " row(s).");
  return out;
}

function findSsfOwner(backing, wanted) {
  log.debug("Entering findSsfOwner().");
  const answer = function (entry) {
    const indexed = byLowerName(entry.attributes);
    // `receiverIds` (#144): the other names the receiver is associated
    // with, which `ssf_streams.ts` offers as a stream's `aud`.
    // `overrides` (2026-10-01): the per-receiver Shared Signals settings
    // this entry carries, raw, by setting key — what ssfSettingFor() reads.
    const overrides = {};
    SCHEMA.attributes.forEach(function (row) {
      if (row.strictOverride && row.overrides) {
        const raw = valuesOf(indexed[row.name.toLowerCase()])[0];
        if (raw !== undefined && raw !== null && String(raw).trim() !== '') {
          overrides[row.overrides] = String(raw).trim();
        }
      }
    });
    // `names` (#2234): every identifier the entry answers to in a family
    // (`identifiersOf()`'s attributes — a client_id, an entityID, a
    // wtrealm, a GNAP instance id), which is what a sign-on session records
    // a relying party under; and `kinds`, what it has been seen as. Read
    // here so `ssf/application_sessions.ts` asks the registry nothing more
    // per event than this cached answer.
    const names = [];
    IDENTIFIER_ATTRIBUTES.forEach(function (row) {
      valuesOf(indexed[row.attribute.toLowerCase()]).forEach(function (one) {
        if (one && names.indexOf(String(one)) < 0) {
          names.push(String(one));
        }
      });
    });
    return { identifier: firstValue(indexed, 'appIdentifier') ||
                         firstValue(indexed, 'cn') || wanted,
             values: valuesOf(indexed.ssfallowedevents),
             receiverIds: valuesOf(indexed.ssfreceiverid),
             names: names,
             kinds: valuesOf(indexed.appkind),
             overrides: overrides };
  };
  const direct = backing.readApplication(wanted);
  if (direct) {
    log.debug("Leaving findSsfOwner(). By identifier.");
    return answer(direct);
  }
  const entries = backing.allApplications();
  for (let i = 0; i < entries.length; i++) {
    const indexed = byLowerName(entries[i].attributes);
    if (valuesOf(indexed.ssfreceiverid).indexOf(wanted) >= 0) {
      log.debug("Leaving findSsfOwner(). By ssfReceiverId.");
      return answer(entries[i]);
    }
  }
  log.debug("Leaving findSsfOwner(). No application.");
  return null;
}

// THE CERTIFICATES AN APPLICATION'S XML SIGNATURES ARE VERIFIED AGAINST
// (#2404): its registered SAML signing certificates, its metadata signing
// certificate and its stored `userCertificate` (a WS-Trust signer, #521),
// read off the directory's attributes as `corsOriginsOfRealm()` reads, so no
// view is built and no sealed key opened. `common/xml_rsa_grandfathered.js`
// asks it once per realm.
/**
 * Lists every certificate an application in the ambient realm verifies XML
 * signatures with.
 *
 * @returns `[{ identifier, attribute, value }]`
 */
function xmlSigningCertificatesOfRealm() {
  log.debug("Entering xmlSigningCertificatesOfRealm().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving xmlSigningCertificatesOfRealm(). No directory.");
    return [];
  }
  const names = ['samlsigningcertificate',
                 'samlspmetadatasigningcertificate',
                 'oauthsamlassertionsigningcertificate', 'usercertificate',
                 'usercertificate;binary'];
  const out = [];
  backing.allApplications().forEach(function (entry) {
    const attributes = byLowerName(entry.attributes);
    const identifier = String(firstValue(attributes, 'appIdentifier') ||
                              entry.dn || '');
    names.forEach(function (name) {
      [].concat(attributes[name] || []).forEach(function (value) {
        out.push({ identifier: identifier, attribute: name,
                   value: Buffer.isBuffer(value) ? value.toString('base64')
                                                 : String(value) });
      });
    });
  });
  log.debug("Leaving xmlSigningCertificatesOfRealm(). " + out.length + ".");
  return out;
}

/**
 * Lists every JWKS an application in the ambient realm stores
 * (`oauthJwks`, `oauthAssertionJwks`). A `jwks_uri` is not stored here and
 * is not returned: a key this realm has not kept is a new key. Read off the
 * directory, as `xmlSigningCertificatesOfRealm()` is.
 *
 * @returns `[{ identifier, attribute, value }]`
 */
function storedJwksOfRealm() {
  log.debug("Entering storedJwksOfRealm().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving storedJwksOfRealm(). No directory.");
    return [];
  }
  const names = ['oauthjwks', 'oauthassertionjwks'];
  const out = [];
  backing.allApplications().forEach(function (entry) {
    const attributes = byLowerName(entry.attributes);
    const identifier = String(firstValue(attributes, 'appIdentifier') ||
                              entry.dn || '');
    names.forEach(function (name) {
      [].concat(attributes[name] || []).forEach(function (value) {
        out.push({ identifier: identifier, attribute: name,
                   value: Buffer.isBuffer(value) ? value.toString('utf8')
                                                 : String(value) });
      });
    });
  });
  log.debug("Leaving storedJwksOfRealm(). " + out.length + ".");
  return out;
}

// Every origin any application in the ambient realm lists — what a request
// that names no client is judged against.
/**
 * Returns every CORS origin any application in the ambient realm lists.
 *
 * @returns the origins
 */
function corsOriginsOfRealm() {
  log.debug("Entering corsOriginsOfRealm().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving corsOriginsOfRealm(). No directory.");
    return [];
  }
  const out = [];
  backing.allApplications().forEach(function (entry) {
    readableOrigins(byLowerName(entry.attributes).appcorsorigin)
      .forEach(function (origin) {
        if (out.indexOf(origin) < 0) {
          out.push(origin);
        }
      });
  });
  log.debug("Leaving corsOriginsOfRealm(). " + out.length + " origin(s).");
  return out;
}

// The origin of every http or https redirect URI any application in the
// ambient realm registered — the relying parties OpenID Connect Session
// Management's OP iframe may be framed by (#121, `frame-ancestors`). Read off
// the directory's attributes, `corsOriginsOfRealm()`'s reason: no view is
// built and no sealed key opened. A private-use scheme has no web origin and
// cannot frame anything, so it is left out, as is anything that does not
// parse.
/**
 * Returns the origin of every http or https redirect URI any application in the
 * ambient realm registered: the relying parties the OP iframe may be framed by.
 *
 * @returns the origins
 */
function redirectOriginsOfRealm() {
  log.debug("Entering redirectOriginsOfRealm().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving redirectOriginsOfRealm(). No directory.");
    return [];
  }
  const out = [];
  backing.allApplications().forEach(function (entry) {
    valuesOf(byLowerName(entry.attributes).oauthredirecturi)
      .forEach(function (uri) {
        let origin = '';
        try {
          const parsed = new URL(String(uri));
          origin = /^https?:$/.test(parsed.protocol) ? parsed.origin : '';
        } catch (e) {
          log.debug("Caught in redirectOriginsOfRealm(): " +
                    ((e && e.message) || e));
          // Not a URL: no origin to frame from.
          origin = '';
        }
        if (origin && out.indexOf(origin) < 0) {
          out.push(origin);
        }
      });
  });
  out.sort();
  log.debug("Leaving redirectOriginsOfRealm(). " + out.length +
            " origin(s).");
  return out;
}

// ===========================================================================
// THE ONE ATTRIBUTE IN THIS TABLE THAT IS A PRIVATE KEY, AND WHAT IS DONE
// WITH IT (2026-09-10).
//
// `/admin/pki` issues an application a signing key pair for RFC 7521 / RFC
// 7523 and writes it onto that application's own entry, because
// `common/pki.js` hands one over ONCE and keeps no copy — `ou=applications` is
// the only place the answer exists. Five of the six attributes it wrote then
// are public by construction (the seventh, the key source of 2026-09-13, is
// public too): a certificate, a chain, a JWKS, a kid and an expiry
// are all things a relying party is MEANT to be given, and `client_auth.js`
// and `assertion_grant.js` read the JWKS to verify what the key signs. **The
// sixth is the private half**, and it is sealed at rest under the same
// key-encryption key as everything else private this service holds.
//
// **IT IS THE SAME MECHANISM AND DELIBERATELY NOT A NEW ONE.**
// `keystore.seal()` and `keystore.open()` — AES-256-GCM under a key this
// service never generates and never stores, read from a mounted file or one of
// four secret managers (`common/secrets.js`). That is what seals this
// service's own signing keys, what seals `common/pki.js`'s three CA key pairs
// in the `sts_keys` row family, what seals every minted row in product mode,
// and what `common/credentials.ts` seals an authenticator's shared secret
// with. A key pair issued FROM that hierarchy being the one piece of private
// key material left in the clear was the gap this closes.
//
// **`keystore.persists()` AND NOT `keystore.sealed()`**, which is
// `writeTotpRecord()`'s rule word for word and for its reason: the question is
// whether the KEY outlives the process, not whether there is one. Development
// mode has a key-encryption key — an ephemeral one, so that the request-worker
// pool can share minted rows — and sealing a DIRECTORY attribute under it
// would be worse than leaving it clear: the entry survives a restart in the
// `ldif` and `postgres` stores and the key does not, so the certificate and
// the chain would come back and the private half would be permanent garbage.
// So development writes the PEM as it always did, which is also the mode whose
// whole promise is that nothing it minted survives a restart.
//
// **THE VALUE SAYS WHICH IT IS AND NOTHING HAS TO REMEMBER.** A sealed value
// is `crypto.encryptWithDek()`'s own envelope, which begins `$aesgcm$`; a PEM
// begins `-----BEGIN`. So `isSealed()` is a prefix test rather than a marker
// attribute beside it — a second attribute would be a second fact to keep in
// step, and an entry carried between two modes would be read wrongly the first
// time the two disagreed.
//
// ---------------------------------------------------------------------------
// SEALED AT REST, OPENED FOR A READER THAT ASKED THIS MODULE.
//
// The split is `view()`'s existing one and needed no new shape: `fields` is
// what THIS MODULE has recorded about the application, and `attributes` is
// what the ENTRY carries. So `/admin/applications` and
// `GET /admin-api/applications` — both of which read `fields`, both behind a
// credential — hand over the PEM exactly as they did, and a dump of the store
// hands over the ciphertext, because ciphertext is what the store holds. That
// is every surface that was giving the key away without asking this module:
// `/admin/ldap/directory`, an `ldapsearch` on TCP 389 where every bind
// succeeds (a search no longer returns the attribute at all —
// `ldap/ldap_server.js`'s `SECRET_ATTRIBUTES`), an `ldif` file on disk, a
// `postgres` row, a backup of either.
//
// **A VALUE THAT WILL NOT OPEN IS LEFT AS IT IS AND REPORTED.** Rotating the
// key-encryption key is what produces one, the key pair is unusable either
// way, and a reader seeing `$aesgcm$…` where a PEM belongs plus a line in the
// log naming the application is a truer answer than an empty attribute —
// which would read as *no key pair was ever issued* and is the same
// distinction `totpOf()` draws about an enrolment.
// ===========================================================================

// One member. It is a LIST rather than an `if` because the question "is this
// attribute private key material" is one somebody adding a row to SCHEMA has
// to answer, and a list is where they will look for it.
/**
 * The application attributes held sealed (encrypted) at rest: private key
 * material.
 */
const SEALED_FIELDS = ['oauthAssertionPrivateKey',
                       'oauthSamlAssertionPrivateKey',
                       // GNAP's two credentials (2026-09-12): a client's shared
                       // secret for a key reference, and a resource server's
                       // macaroon root key. Sealed under the PROCESS
                       // key-encryption key — the user's decision, over a
                       // per-realm derivation that does not exist yet.
                       'gnapSymmetricKey',
                       'gnapMacaroonKey',
                       // An application DID's private keys (2026-10-01),
                       // kept to sign its Domain Linkage Credentials.
                       'didPrivateKeys',
                       // A secret destination's write credential (#221 P3).
                       // WITHHELD as well (below): sealed so no dump holds
                       // it, and withheld so no reader opens it — the only
                       // reader is `secretDestinationCredentialOf()`.
                       'secretDestCredential',
                       // An outbound SCIM client's credentials (#552),
                       // sealed and withheld the same way; the reader is
                       // `scimClientCredentialOf()`.
                       'scimClientPassword', 'scimClientOAuthClientSecret',
                       'scimClientTlsPrivateKey',
                       // An application's own WS-Trust decryption key
                       // (#1668), sealed and withheld the same way; the
                       // reader is `wstrustDecryptionKeyOf()`.
                       'wstrustDecryptionPrivateKey'];

// The label each sealed field is sealed under, which is what
// /admin/encryption counts by (admin-ui/encryption_admin.ts DATA_CLASSES). One
// label per KIND of secret, so the page can say what it is looking at.
const SEAL_LABELS = {
  oauthAssertionPrivateKey: 'application-private-key',
  oauthSamlAssertionPrivateKey: 'application-private-key',
  gnapSymmetricKey: 'gnap-shared-key',
  gnapMacaroonKey: 'gnap-macaroon-key',
  secretDestCredential: 'secret-destination-credential',
  scimClientPassword: 'scim-client-credential',
  scimClientOAuthClientSecret: 'scim-client-credential',
  scimClientTlsPrivateKey: 'scim-client-credential',
  wstrustDecryptionPrivateKey: 'wstrust-decryption-key',
  // Not in SEALED_FIELDS: it is multi-valued and each value is sealed WHOLE,
  // as a record — see sealClientSecretText().
  oauthClientSecret: 'client-secret',
  // Not in SEALED_FIELDS either: sealed in setField() under a durable key
  // only — see registrationAccessTokenOf().
  appRegistrationAccessToken: 'registration-access-token'
};

function sealLabelOf(name) {
  log.debug("Entering sealLabelOf().");
  log.debug("Leaving sealLabelOf().");
  return SEAL_LABELS[name] || 'application-private-key';
}

// ---------------------------------------------------------------------------
// WITHHELD, WHICH IS A STRONGER CLAIM THAN SEALED (2026-09-12).
//
// A SEALED_FIELDS value is OPENED for a reader that came through this module,
// because an application's signing key is something an operator collects from
// `/admin/applications`. A Kerberos service key is not: it leaves this service
// exactly once, as the keytab `/admin/kerberos/principals` hands over when it
// is made, and after that no page and no `/admin-api` reply may carry it in any
// form — ciphertext included, because a sealed value copied onto another entry
// is how a key would be planted. So `view()` replaces the value, in `fields`
// and in `attributes` alike, with a sentence saying how many bytes were kept
// back. The ENTRY still holds it; that is what the KDC reads, through the
// directory and not through here.
// ---------------------------------------------------------------------------
/**
 * The application attributes never shown in any form, not even as ciphertext:
 * Kerberos service keys.
 */
const WITHHELD_FIELDS = ['krb5ServiceKeys',
                         // Certificate enrollment (2026-09-13): a private key
                         // this service generated, and two working credentials.
                         'appEnrolledPrivateKey', 'appAcmeEabKey',
                         'appScepChallenge',
                         // A secret destination's write credential (#221
                         // P3): it leaves this service only on the wire to
                         // its own secrets manager.
                         'secretDestCredential',
                         // An outbound SCIM client's credentials (#552):
                         // they leave only on the wire to its service
                         // provider and its token endpoint.
                         'scimClientPassword', 'scimClientOAuthClientSecret',
                         'scimClientTlsPrivateKey',
                         // An application's WS-Trust decryption key
                         // (#1668): it never leaves this service.
                         'wstrustDecryptionPrivateKey'];

// ---------------------------------------------------------------------------
// WHERE A MANAGED KEY PAIR CAME FROM (2026-09-13) — the closed vocabulary of
// `oauthAssertionKeySource` and `oauthSamlAssertionKeySource`. A table rather
// than a check at the one writer, because `updateApplication()` is the door
// the console's generic Set and `POST /admin-api/applications/set` go through
// too, and a value this table does not hold would be a page drawing a
// provenance nothing in this service produces.
// ---------------------------------------------------------------------------
/**
 * Where a managed key pair came from: issued here, or uploaded under the
 * realm's CA or an external one.
 */
const KEY_SOURCES = ['issued', 'uploaded-realm-ca', 'uploaded-external-ca'];

// ---------------------------------------------------------------------------
// WHICH ATTRIBUTE HOLDS WHICH HALF OF A MANAGED KEY PAIR, PER PROFILE
// (2026-09-13). The two sets share no name — the RFC 7522 block in SCHEMA
// argues why — and three modules have to agree on them: `admin-ui/pki_admin.ts`
// writes them, the application page and `GET /admin-api/applications` read
// them, and `/admin/pki` lists them. This module owns the schema, so it owns
// the answer; a second copy in any of the three is the one that would go
// stale when an attribute is added.
// ---------------------------------------------------------------------------
/**
 * Which attribute holds which half of a managed key pair, for the RFC 7523
 * (`jwt`) and RFC 7522 (`saml`) profiles.
 */
const KEY_PAIR_ATTRIBUTES = {
  jwt: { issuer: 'oauthAssertionIssuer',
         certificate: 'oauthAssertionCertificate',
         chain: 'oauthAssertionCertificateChain',
         privateKey: 'oauthAssertionPrivateKey',
         handle: 'oauthAssertionKid', handleLabel: 'kid',
         expires: 'oauthAssertionExpiresAt',
         source: 'oauthAssertionKeySource',
         jwks: 'oauthAssertionJwks',
         // What the party registered ITSELF, by value, beside the managed pair.
         registered: 'oauthJwks' },
  saml: { issuer: 'oauthSamlAssertionIssuer',
          certificate: 'oauthSamlAssertionCertificate',
          chain: 'oauthSamlAssertionCertificateChain',
          privateKey: 'oauthSamlAssertionPrivateKey',
          handle: 'oauthSamlAssertionThumbprint', handleLabel: 'thumbprint',
          expires: 'oauthSamlAssertionExpiresAt',
          source: 'oauthSamlAssertionKeySource',
          jwks: '',
          registered: 'oauthSamlAssertionSigningCertificate' }
};
// Derived rather than written out, from the table above.
/**
 * The attributes that record a managed key pair's source, one per profile.
 */
const KEY_SOURCE_ATTRIBUTES = Object.keys(KEY_PAIR_ATTRIBUTES).map(
    function (id) {
  return KEY_PAIR_ATTRIBUTES[id].source;
});


function withheldSentence(value, name) {
  log.debug("Entering withheldSentence().");
  if (name === 'secretDestCredential') {
    // NOT EVEN ITS LENGTH: a token's length says which kind of credential
    // it is, and nothing about this one is anybody's business but its
    // secrets manager's (#221 P3).
    log.debug("Leaving withheldSentence(). A destination credential.");
    return '(withheld: a secret destination\'s write credential, set, ' +
           'never shown)';
  }
  if (name === 'scimClientPassword' || name === 'scimClientOAuthClientSecret' ||
      name === 'scimClientTlsPrivateKey') {
    // Nor its length, for the reason above (#552).
    log.debug("Leaving withheldSentence(). A SCIM client credential.");
    return '(withheld: a SCIM client credential, set, never shown)';
  }
  if (name === 'wstrustDecryptionPrivateKey') {
    // Nor its length (#1668): the length of a PEM says the key's size.
    log.debug("Leaving withheldSentence(). A WS-Trust decryption key.");
    return '(withheld: a WS-Trust decryption private key, set, never shown)';
  }
  log.debug("Leaving withheldSentence().");
  return '(withheld: Kerberos key material, ' + String(value || '').length +
         ' characters, never shown)';
}

/**
 * Replaces every withheld attribute's value with a sentence saying how many
 * characters were kept back.
 *
 * @param fields - the fields
 * @returns the fields, copied when anything was replaced
 */
function withholdFields(fields) {
  log.debug("Entering withholdFields().");
  let out = fields;
  WITHHELD_FIELDS.forEach(function (name) {
    if (!out || out[name] === undefined) {
      return;
    }
    if (out === fields) {
      out = Object.assign({}, fields);
    }
    out[name] = Array.isArray(out[name])
      ? out[name].map(function (one) { return withheldSentence(one, name); })
      : withheldSentence(out[name], name);
  });
  log.debug("Leaving withholdFields().");
  return out;
}

/**
 * Says whether a stored value is sealed ciphertext.
 *
 * @param value - the stored value
 * @returns true for a `$aesgcm$` or `$aessiv$` value
 */
function isSealed(value) {
  log.debug("Entering isSealed().");
  log.debug("Leaving isSealed().");
  // Either envelope (#391): `crypto.js` is the one place that knows them.
  return stsCrypto.isEncryptedWithKek(String(value == null ? '' : value));
}

// Seal on the way in, where this process holds a key-encryption key that will
// still be there after a restart. Returns the value to store, or null when
// sealing was required and failed — which the callers turn into a refusal
// rather than a write, for `writeTotpRecord()`'s reason: storing a private key
// in the clear in product mode would put a working signing credential in every
// directory dump, and doing it silently after being asked not to is worse than
// refusing.
function sealFieldValue(name, value) {
  log.debug("Entering sealFieldValue().");
  if (SEALED_FIELDS.indexOf(name) < 0 || !value) {
    log.debug("Leaving sealFieldValue().");
    return String(value == null ? '' : value);
  }
  if (isSealed(value)) {
    log.debug("Leaving sealFieldValue().");
    // ALREADY SEALED. A value copied off one entry onto another through the
    // console's `set` or `POST /admin-api/applications/set` arrives like this,
    // and sealing it twice would produce something that opens to ciphertext.
    return String(value);
  }
  if (!keystore.persists()) {
    log.debug("Leaving sealFieldValue().");
    return String(value);
  }
  const out = keystore.seal(String(value), sealLabelOf(name));
  if (!out) {
    log.debug("Leaving sealFieldValue().");
    return null;
  }
  log.debug("Leaving sealFieldValue().");
  return out;
}

// And open on the way out, for `view()`.
//
// **OPENED WHEN READ, NOT WHEN LISTED (#352, 2026-09-29).** `view()` used to
// open every sealed value as it built the view, so `list()` — which builds one
// per application — ran a `keystore.open` for every key pair in the realm to
// draw a page of twenty-five rows, and every `forClientId()` at the token
// endpoint did the same because it was a filter over `list()`. Now each sealed
// member of `fields` is an accessor that opens the value when something READS
// it: a caller that wants the PEM (the application page, `/admin/pki`, the
// GNAP resource server) gets it exactly as before, and `JSON.stringify` reads
// it, so a reply carries the opened value for the rows it actually carries —
// the page, not the population. **Nothing opened is kept**: a second read
// opens again, for `key-material-residency`'s reason — a decrypted private key
// lives for the statement that needed it, not for as long as a cache does.
// A write to the member replaces the accessor with the value written, which is
// what an ordinary object would have done.
function openSealedValue(name, value, identifier) {
  log.debug("Entering openSealedValue().");
  const opened = keystore.open(String(value), sealLabelOf(name));
  if (!opened) {
    log.warn(errorCodes.tag('STS-REG-0023') +
             'applications: the private key on "' + identifier + '" is ' +
             'sealed and will not open under this process\'s ' +
             'key-encryption key — it was written under a different one. ' +
             'It is reported as it is stored rather than as absent, ' +
             'because absent would read as no key pair having been issued. ' +
             'Issue again on /admin/pki.');
    log.debug("Leaving openSealedValue(). It will not open.");
    return String(value);
  }
  log.debug("Leaving openSealedValue().");
  return opened;
}

// Takes the whole fields object and returns it unchanged where there is
// nothing sealed in it, so that the ordinary entry — which carries none of
// these attributes at all — pays a property lookup and not a copy.
function openSealedFields(fields, identifier) {
  log.debug("Entering openSealedFields().");
  let out = fields;
  // THE CLIENT SECRETS (2026-10-01): each value a sealed record. Opened on
  // read like the private keys, so `/admin/applications` and `GET
  // /admin-api/applications` show the records as they always did and an
  // LDAP read, a database row and a backup hold `$aesgcm$…`.
  // THE REGISTRATION ACCESS TOKEN (2026-10-01), likewise.
  const token = out.appRegistrationAccessToken;
  if (token && isSealed(token)) {
    out = Object.assign({}, fields);
    Object.defineProperty(out, 'appRegistrationAccessToken', {
      configurable: true,
      enumerable: true,
      get: function () {
        return registrationAccessTokenOf({ appRegistrationAccessToken:
                                            token }) || String(token);
      },
      set: function (next) {
        Object.defineProperty(this, 'appRegistrationAccessToken', {
          configurable: true, enumerable: true, writable: true, value: next });
      }
    });
  }
  const secrets = out.oauthClientSecret;
  if (Array.isArray(secrets) && secrets.some(isSealed)) {
    out = out === fields ? Object.assign({}, fields) : out;
    Object.defineProperty(out, 'oauthClientSecret', {
      configurable: true,
      enumerable: true,
      get: function () {
        return secrets.map(function (value) {
          // One that will not open is reported as it is stored rather than
          // as absent, for openSealedValue()'s reason.
          return isSealed(value)
            ? (openClientSecretText(String(value)) || String(value)) : value;
        });
      },
      set: function (next) {
        Object.defineProperty(this, 'oauthClientSecret', {
          configurable: true, enumerable: true, writable: true, value: next });
      }
    });
  }
  SEALED_FIELDS.forEach(function (name) {
    const value = out[name];
    if (!value || !isSealed(value)) {
      return;
    }
    if (out === fields) {
      out = Object.assign({}, fields);
    }
    Object.defineProperty(out, name, {
      configurable: true,
      enumerable: true,
      get: function () {
        return openSealedValue(name, value, identifier);
      },
      set: function (next) {
        Object.defineProperty(this, name, { configurable: true,
                                            enumerable: true, writable: true,
                                            value: next });
      }
    });
  });
  log.debug("Leaving openSealedFields().");
  return out;
}

// ---------------------------------------------------------------------------
// A SECRET DESTINATION'S WRITE CREDENTIAL, OPENED FOR THE ONE READER THAT
// USES IT (#221 P3, 2026-10-06).
//
// `secretDestCredential` is in SEALED_FIELDS and in WITHHELD_FIELDS, so every
// view — `fields` and `attributes` alike — carries a sentence in its place
// and `reveal-secret` has nothing to hand over. `common/secret_destinations
// .ts` needs the credential itself, at the moment it pushes, and asks here
// rather than reading the entry around this module: this module owns the
// seal and so owns the open. The plaintext is returned to the caller and
// kept nowhere (`key-material-residency`).
// ---------------------------------------------------------------------------
/**
 * Returns a secret destination's write credential, opened, for the push
 * that uses it. Never drawn and never returned by any view.
 *
 * @param identifier - the destination application's identifier
 * @returns the credential, or '' when there is none or it will not open
 */
function secretDestinationCredentialOf(identifier) {
  log.debug("Entering secretDestinationCredentialOf().");
  const loaded = load(identifier);
  const stored = loaded.known
    ? String([].concat(loaded.record.fields.secretDestCredential || [])[0] ||
             '')
    : '';
  if (!stored) {
    log.debug("Leaving secretDestinationCredentialOf(). None.");
    return '';
  }
  if (!isSealed(stored)) {
    log.debug("Leaving secretDestinationCredentialOf(). Stored clear.");
    return stored;
  }
  const opened = keystore.open(stored, sealLabelOf('secretDestCredential'));
  if (!opened) {
    log.warn(errorCodes.tag('STS-REG-0023') +
             'applications: the write credential on secret destination "' +
             identifier + '" is sealed and will not open under this ' +
             'process\'s key-encryption key. Set it again on Directory → ' +
             'Secret destinations.');
    log.debug("Leaving secretDestinationCredentialOf(). Will not open.");
    return '';
  }
  log.debug("Leaving secretDestinationCredentialOf(). Opened.");
  return opened;
}

// ---------------------------------------------------------------------------
// THE VALUES A CREATE MAY CARRY, validated whole before anything is written.
//
// Same rule the protocol families go through one function above and for the
// same reason: a create that half-succeeded — the entry there, one field
// silently dropped — is worse than a refusal, because what is left reads as a
// complete declaration of what somebody typed.
//
// **THE GATE IS A ROW'S `editable`, NOT ITS PRESENCE.** An attribute has to
// be in the table AND declared rather than derived: a create that could set
// `appAuthentications` or `appProtocol` would let a form assert that things
// had happened, which is the line application.tsp's editability header draws
// and the one `updateApplication()` already refuses at. So this refuses the
// derived ones by name and says which they are, rather than writing them and
// leaving the page to lie.
//
// A `single` attribute given several values is REFUSED rather than truncated.
// Taking the first would be a form quietly keeping one of two things a person
// typed, and the only single-valued identifier here is the one an RFC 8705
// check compares by exact string — where quietly keeping one is precisely the
// wrong answer.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// WHICH DECLARED RETURN ADDRESSES MAY BE WRITTEN (2026-09-13).
//
// `oauthRedirectUri` and `oauthPostLogoutRedirectUri` are addresses a browser
// is SENT to, and `oauthFrontchannelLogoutUri` is one a sign-out page FRAMES.
// `oauthBackchannelLogoutUri` (2026-09-17, #36) is one this service POSTs a
// Logout Token to, and takes the same http(s)-only rule.
// `samlAssertionConsumerService` (2026-10-10, #291) is where a signed SAML
// assertion is sent; the SAML 1.1 registration action now writes it with the
// relying party and this same check applies to every other write.
// Until this date none of the three was checked on the way in — at
// registration, at a console `add` or at `/admin-api` — so `javascript:` could
// be stored in all of them. The two redirect attributes were caught again at
// the endpoints, which type what a request presents; the front-channel one was
// not, and is drawn as an iframe and a link.
//
// One function, so the create walk, the update door and both RFC 7591 routes
// ask the same question: `validation.redirectUriProblem()` for the redirect
// pair (http or https with a host, or a private-use scheme named for a domain
// in reverse), and `frontchannelUriProblem()` — http or https only — for the
// framed one. A private-use post-logout address may be held; the logout
// endpoint decides when one is followed.
//
// `ldapmodify` still reaches all three, which is why the endpoints keep their
// own checks and `frontchannel_logout.js` checks again when it reads.
// ---------------------------------------------------------------------------
const ADDRESS_ATTRIBUTES = {
  samlAssertionConsumerService: 'saml',
  oauthRedirectUri: 'redirect',
  oauthPostLogoutRedirectUri: 'redirect',
  oauthFrontchannelLogoutUri: 'frontchannel',
  oauthBackchannelLogoutUri: 'backchannel',
  // OpenID Provider Commands (#151): https, no fragment, at every door.
  oauthCommandEndpoint: 'command'
};

function addressProblem(attribute, value) {
  log.debug("Entering addressProblem(). attribute=" + attribute);
  const kind = ADDRESS_ATTRIBUTES[attribute];
  if (!kind) {
    log.debug("Leaving addressProblem(). Not an address attribute.");
    return null;
  }
  const commandProblem = kind === 'command'
    ? commandMetadataProblem({ command_endpoint: String(value) }) : null;
  if (kind === 'command') {
    log.debug("Leaving addressProblem(). A command endpoint.");
    return commandProblem ? '"' + value + '" cannot be ' + attribute +
      ': it must be an https URL with no fragment.' : null;
  }
  const problem = kind === 'saml'
    ? validation.redirectUriProblem(String(value), { privateUse: false })
    : kind === 'frontchannel'
    ? validation.frontchannelUriProblem(String(value))
    : kind === 'backchannel'
      ? validation.backchannelUriProblem(String(value))
      : validation.redirectUriProblem(String(value));
  log.debug("Leaving addressProblem().");
  return problem ? '"' + value + '" cannot be ' + attribute + ': it ' +
                   problem + '.' : null;
}

// ---------------------------------------------------------------------------
// FRONT-CHANNEL LOGOUT 1.0 SECTION 2's ORIGIN RULE (#122, 2026-09-22): "The
// domain, port, and scheme of this URL MUST be the same as that of a
// registered Redirection URI value." The scheme rule above is about what a
// sign-out page may frame; this one is about WHOSE page it frames — without
// it a client could have a sign-out load an address on a host that is not
// its own, in the person's browser, with the session's `sid` on it.
//
// Asked at every door, in every mode: RFC 7591 registration and update
// (STS-REG-0170, through registrationUriProblem()), a console or /admin-api
// write of the attribute (STS-REG-0171), and when a sign-out reads the stored
// value (`frontchannel_logout.ts`, STS-OAUTH-0572), because `ldapmodify`
// passes neither of the first two. Returns the sentence, or null.
// ---------------------------------------------------------------------------
/**
 * Says whether a front-channel logout URI is refused because it is not on the
 * origin of one of the client's redirect URIs.
 *
 * Asked at every door and when a sign-out reads the stored value.
 *
 * @param uri - the `frontchannel_logout_uri`
 * @param redirectUris - the client's redirect URIs
 * @returns the refusal sentence, or null
 */
function frontchannelOriginProblem(uri, redirectUris) {
  log.debug("Entering frontchannelOriginProblem().");
  let origin = '';
  try {
    origin = new URL(String(uri)).origin;
  } catch (e) {
    log.debug("Caught in frontchannelOriginProblem(): " +
              ((e && e.message) || e));
    // Not a URL: the scheme rule refuses it with a better sentence.
    origin = '';
  }
  if (!origin || origin === 'null') {
    log.debug("Leaving frontchannelOriginProblem(). Not a URL.");
    return '"' + uri + '" is not a URL with a scheme, host and port.';
  }
  const origins = valuesOf(redirectUris).map(function (one) {
    try {
      return new URL(String(one)).origin;
    } catch (e) {
      log.debug("Caught in frontchannelOriginProblem(): " +
                ((e && e.message) || e));
      // A redirect URI that is not a URL has no origin to match.
      return '';
    }
  });
  if (origins.indexOf(origin) >= 0) {
    log.debug("Leaving frontchannelOriginProblem(). Matched.");
    return null;
  }
  log.debug("Leaving frontchannelOriginProblem(). No redirect URI there.");
  return '"' + uri + '" is at ' + origin + ', and ' +
    (origins.filter(function (one) { return !!one; }).length
      ? 'no registered redirect URI is (the scheme, host and port must be ' +
        'the same as one of them)'
      : 'the client registers no redirect URI for it to match') +
    ' — Front-Channel Logout 1.0 section 2.';
}

// ---------------------------------------------------------------------------
// BACK-CHANNEL LOGOUT 1.0 SECTION 2.2's SCHEME RULE (#123, 2026-09-23): the
// `backchannel_logout_uri` "SHOULD use the https scheme ... however, it MAY
// use the http scheme, provided that the Client Type is confidential". Two
// refusals, both of an http URI, in every mode:
//
//   * a PUBLIC client's (STS-REG-0189) — the specification's own rule;
//   * anybody's that the outbound policy would refuse to dial
//     (STS-REG-0190) — `federation.outboundAllowHttp` off, or product mode,
//     which never sends over plain http (#171) — so the registration would
//     be a promise that goes straight to the dead-letter queue. Refused where
//     the client can still be told, with the policy's own reason: the
//     question is ASKED of `federation_http.ts` (lazily, for #120's reason),
//     so this refusal and the delivery cannot disagree.
//
// `publicClient` is the caller's reading of the client's type: an explicit
// `none` at registration, and a create or an entry declaring none.
// ---------------------------------------------------------------------------
/**
 * Says whether a back-channel logout URI is refused for its scheme: http for a
 * confidential client, or an address the outbound policy would never deliver
 * to.
 *
 * @param uri - the `backchannel_logout_uri`
 * @param publicClient - whether the client is public
 * @returns the error code, OAuth error and description, or null
 */
function backchannelSchemeProblem(uri, publicClient) {
  log.debug("Entering backchannelSchemeProblem().");
  if (!/^http:/i.test(String(uri || ''))) {
    log.debug("Leaving backchannelSchemeProblem(). Not http.");
    return null;
  }
  if (publicClient) {
    log.debug("Leaving backchannelSchemeProblem(). A public client.");
    return { errorCode: 'STS-REG-0189', error: 'invalid_client_metadata',
             description: 'backchannel_logout_uri: an http URI is allowed ' +
               'only to a confidential client (Back-Channel Logout 1.0 ' +
               'section 2.2); this client authenticates with none. Use ' +
               'https.' };
  }
  const undeliverable = require('../federation/federation_http')
    .urlProblem(String(uri));
  if (undeliverable) {
    log.debug("Leaving backchannelSchemeProblem(). Undeliverable.");
    return { errorCode: 'STS-REG-0190', error: 'invalid_client_metadata',
             description: 'backchannel_logout_uri: every Logout Token to ' +
               'this address would be dead-lettered — ' + undeliverable +
               '. Use https.' };
  }
  log.debug("Leaving backchannelSchemeProblem(). Allowed.");
  return null;
}

// THE JSON TYPE OF A CLIENT METADATA MEMBER IS THE MODEL'S (#1579).
// `models/oauth/oauth_members.tsp`'s RegistrationRequest states each member
// RFC 7591 section 2, OpenID Connect Registration section 2 and the extension
// specifications define, with its type; every refusal below that tests a
// member's type asks this, and keeps its own words and its own error code.
/**
 * Whether a client metadata member's value is of the JSON type the model
 * gives it.
 *
 * @param {string} member - the registration member
 * @param {unknown} value - its value
 * @returns {boolean} true when it is
 */
function registrationTypeFits(member, value) {
  log.debug("Entering registrationTypeFits().");
  log.debug("Leaving registrationTypeFits().");
  return OAuthModel.memberFits('registration-request', member, value);
}

/**
 * Whether one value of an array member is of the JSON type the model gives
 * the array's values.
 *
 * @param {string} member - the registration member, an array
 * @param {unknown} value - one of its values
 * @returns {boolean} true when it is
 */
function registrationItemFits(member, value) {
  log.debug("Entering registrationItemFits().");
  log.debug("Leaving registrationItemFits().");
  return OAuthModel.itemFits('registration-request', member, value);
}

// The same question about an RFC 7591 document, before any of it is written.
// Answers null or `{ errorCode, error, description }` in RFC 7591 section
// 3.2.2's vocabulary — `invalid_redirect_uri` for a redirect URI, and
// `invalid_client_metadata` for the other two.
/**
 * Checks the addresses in an RFC 7591 document (redirect, logout and similar
 * URIs) before any of it is written.
 *
 * @param metadata - the registration document
 * @returns null, or the error code, the RFC 7591 error and a description
 */
function registrationUriProblem(metadata) {
  log.debug("Entering registrationUriProblem().");
  const meta = metadata || {};
  const members = [
    ['redirect_uris', 'oauthRedirectUri', 'invalid_redirect_uri'],
    ['post_logout_redirect_uris', 'oauthPostLogoutRedirectUri',
     'invalid_client_metadata'],
    ['frontchannel_logout_uri', 'oauthFrontchannelLogoutUri',
     'invalid_client_metadata'],
    ['backchannel_logout_uri', 'oauthBackchannelLogoutUri',
     'invalid_client_metadata']
  ];
  for (let i = 0; i < members.length; i++) {
    // AN EMPTY STRING IN A LIST OF URIS IS NOT A URI (2026-11-14, found by
    // #444's D12). `valuesOf()` drops it, as it should for a value read off
    // an entry, so `redirect_uris: [""]` reached no check and a development
    // realm registered it (201, echoed back) — while the allowlist and
    // RFC 9700 mode refuse it. A list member that is empty is refused here,
    // in every mode, as any other address that is not one is.
    const raw = meta[members[i][0]];
    if (Array.isArray(raw) && raw.some(function (one) {
      return one === null || one === undefined || String(one).trim() === '';
    })) {
      log.debug("Leaving registrationUriProblem(). An empty " +
                members[i][0] + " member.");
      return { errorCode: 'STS-REG-0070', error: members[i][2],
               description: members[i][0] + ': an empty string is not a ' +
                            'URI.' };
    }
    const values = valuesOf(meta[members[i][0]]);
    for (let j = 0; j < values.length; j++) {
      const problem = addressProblem(members[i][1], values[j]);
      if (problem) {
        log.debug("Leaving registrationUriProblem(). " + members[i][0] + ".");
        return { errorCode: 'STS-REG-0070', error: members[i][2],
                 description: members[i][0] + ': ' + problem };
      }
    }
  }
  const backchannel = valuesOf(meta.backchannel_logout_uri)[0];
  if (backchannel) {
    // RFC 7591 section 2: an omitted method is client_secret_basic, so only
    // an explicit `none` is a public client here.
    const schemeProblem = backchannelSchemeProblem(backchannel,
      String(meta.token_endpoint_auth_method || '') === 'none');
    if (schemeProblem) {
      log.debug("Leaving registrationUriProblem(). The back-channel scheme.");
      return schemeProblem;
    }
  }
  const frontchannel = valuesOf(meta.frontchannel_logout_uri)[0];
  if (frontchannel) {
    const originProblem = frontchannelOriginProblem(frontchannel,
                                                    meta.redirect_uris);
    if (originProblem) {
      log.debug("Leaving registrationUriProblem(). The front-channel " +
                "origin.");
      return { errorCode: 'STS-REG-0170', error: 'invalid_client_metadata',
               description: 'frontchannel_logout_uri: ' + originProblem };
    }
  }
  log.debug("Leaving registrationUriProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// RFC 9701 SECTION 6: WHAT THE THREE INTROSPECTION RESPONSE MEMBERS MAY HOLD.
//
// Here, because this module owns what a value of one of its attributes may be
// — `consent.js` delegates the scope grammar here for the same reason — and
// because every write door comes through here: RFC 7591 registration and RFC
// 7592 update (`register()`, `updateRegistration()`, and the endpoint's own 400
// in front of them), the console's create and set, and `/admin-api`.
// `oauth-oidc/introspection_jwt.ts` asks the same function when it answers, for
// a value an `ldapmodify` put on the entry.
//
// **THE LISTS ARE `common/crypto.js`'s**, so a value this service cannot sign
// or encrypt with cannot be stored and the metadata cannot advertise one it
// would refuse. Signing is every algorithm in the JWS table — which has no `none`,
// and section 5 says the response MUST be cryptographically secured. Encryption
// is the ASYMMETRIC list only, for the UserInfo response's reason: the key is
// the one the client registered, and a symmetric family there would be a key
// derived from the JSON of a public key.
//
// Answers null, or `{ errorCode, error, description }` in RFC 7591 section
// 3.2.2's vocabulary. `values` holds any of the three members by their
// REGISTRATION names; an absent or empty member is "not registered".
// ---------------------------------------------------------------------------
/**
 * The algorithm a JWT introspection response is signed with when the client
 * registered none.
 */
const INTROSPECTION_DEFAULT_SIGNING_ALG = 'RS256';

/**
 * The content encryption a JWT introspection response uses when the client
 * names an algorithm and no `enc`.
 */
// WHAT JWE MAY USE HERE (#1486, ASVS 5.0.0 11.3.2): in product CBC-HMAC is
// offered and accepted only where an operator opted in, and a client that names
// no `enc` gets AES-GCM. RFC 7591 section 2 lets a server replace a value, and
// the JWE header says which was used.
/**
 * The content encryptions of a list that are available here.
 *
 * @param list - the content encryptions
 * @returns those in force
 */
function permittedEncs(list) {
  log.debug("Entering permittedEncs().");
  log.debug("Leaving permittedEncs().");
  return mode.allowsCbcJwe() ? list.slice(0) : list.filter(function (one) {
    return !/CBC/.test(one);
  });
}

/**
 * The content encryption used where a client names an algorithm and no `enc`.
 *
 * @returns A128CBC-HS256 as the specifications say, or A256GCM where CBC is
 *   withdrawn
 */
function defaultJweEnc() {
  log.debug("Entering defaultJweEnc().");
  log.debug("Leaving defaultJweEnc().");
  return mode.allowsCbcJwe() ? 'A128CBC-HS256' : 'A256GCM';
}

const INTROSPECTION_DEFAULT_ENC = 'A128CBC-HS256';

/**
 * The algorithms a JWT introspection response may be signed with.
 */
const INTROSPECTION_SIGNING_ALGS = stsCrypto.JWS_SIGNING_ALGS.slice(0);

/**
 * The key-management algorithms a JWT introspection response may be encrypted
 * with: the asymmetric families.
 */
const INTROSPECTION_ENCRYPTION_ALGS = stsCrypto.JWE_ASYMMETRIC_ALGS.slice(0);

/**
 * The content encryptions a JWT introspection response may be encrypted with.
 */
const INTROSPECTION_ENCRYPTION_ENCS = Object.keys(stsCrypto.JWE_ENCS);

// The attribute each member is stored in, in section 6's order.
/**
 * The attribute each RFC 9701 registration member is stored in.
 */
const INTROSPECTION_ATTRIBUTES = {
  introspection_signed_response_alg: 'oauthIntrospectionSignedResponseAlg',
  introspection_encrypted_response_alg:
    'oauthIntrospectionEncryptedResponseAlg',
  introspection_encrypted_response_enc:
    'oauthIntrospectionEncryptedResponseEnc'
};

/**
 * Checks a client's RFC 9701 introspection response members: the signing
 * algorithm, and the encryption algorithm and content encryption.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function introspectionResponseProblem(values) {
  log.debug("Entering introspectionResponseProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0072', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const text = {};
  const names = Object.keys(INTROSPECTION_ATTRIBUTES);
  for (let i = 0; i < names.length; i++) {
    const value = asked[names[i]];
    if (value !== undefined && value !== null &&
        !registrationTypeFits(names[i], value)) {
      log.debug("Leaving introspectionResponseProblem(). Not a string.");
      return refusal(names[i], 'must be a string naming one algorithm.');
    }
    text[names[i]] = String(value || '').trim();
  }
  const sign = text.introspection_signed_response_alg;
  const alg = text.introspection_encrypted_response_alg;
  const enc = text.introspection_encrypted_response_enc;
  // The classical algorithms alone while `keys.postQuantumSigning` is off
  // (helpers.offeredJwsAlgs(), 2026-10-23) — what discovery advertises —
  // and without EdDSA while `keys.eddsaSigning` is off (#1292).
  const signable = helpers.signableJwsAlgs(INTROSPECTION_SIGNING_ALGS);
  if (sign && signable.indexOf(sign) < 0) {
    log.debug("Leaving introspectionResponseProblem(). Signing alg.");
    return refusal('introspection_signed_response_alg', '"' + sign + '" ' +
      (sign.toLowerCase() === 'none'
        ? 'is refused: RFC 9701 section 5 says an introspection response ' +
          'MUST be cryptographically secured, so there is no unsigned one.'
        : 'is not an algorithm this service signs with. It signs with ' +
          signable.join(', ') + ' (see ' +
          'introspection_signing_alg_values_supported).'));
  }
  // The ML-KEM and HPKE ones only where `keys.offerKemEncryption` is on
  // (helpers.offeredJweAlgs(), 2026-09-28) — what discovery advertises.
  if (alg && helpers.offeredJweAlgs(INTROSPECTION_ENCRYPTION_ALGS)
    .indexOf(alg) < 0) {
    log.debug("Leaving introspectionResponseProblem(). Encryption alg.");
    return refusal('introspection_encrypted_response_alg', '"' + alg + '" is ' +
      'not an algorithm this service encrypts a response with. It encrypts ' +
      'with ' + helpers.offeredJweAlgs(INTROSPECTION_ENCRYPTION_ALGS)
        .join(', ') + ' (see ' +
      'introspection_encryption_alg_values_supported). The symmetric ' +
      'families are for a document encrypted TO this service; a response is ' +
      'encrypted to the key you registered.');
  }
  if (enc && !alg) {
    log.debug("Leaving introspectionResponseProblem(). enc without alg.");
    return refusal('introspection_encrypted_response_enc', 'RFC 9701 section ' +
      '6 says it MUST NOT be specified without ' +
      'introspection_encrypted_response_alg, and none is registered.');
  }
  if (enc && permittedEncs(INTROSPECTION_ENCRYPTION_ENCS).indexOf(enc) < 0) {
    log.debug("Leaving introspectionResponseProblem(). Content encryption.");
    return refusal('introspection_encrypted_response_enc', '"' + enc + '" is ' +
      'not a content encryption algorithm this service has. It has ' +
      permittedEncs(INTROSPECTION_ENCRYPTION_ENCS).join(', ') + ' (see ' +
      'introspection_encryption_enc_values_supported).');
  }
  log.debug("Leaving introspectionResponseProblem(). Nothing refused.");
  return null;
}

// The same question about ONE attribute written through the console or
// `/admin-api`, with the entry's (or the create's) other two attributes read
// beside it — the enc-without-alg rule is about the pair. A CLEAR is never
// refused, which is every check in updateApplication()'s rule: an entry left
// holding an `enc` alone is refused where it is read, by name.
function introspectionAttributeProblem(attribute, value, fields) {
  log.debug("Entering introspectionAttributeProblem(). attribute=" +
            attribute);
  const members = Object.keys(INTROSPECTION_ATTRIBUTES);
  const member = members.filter(function (name) {
    return INTROSPECTION_ATTRIBUTES[name] === attribute;
  })[0];
  if (!member || !String(value || '').trim()) {
    log.debug("Leaving introspectionAttributeProblem(). Not asked.");
    return '';
  }
  const beside = fields || {};
  const values = {};
  members.forEach(function (name) {
    const held = valuesOf(beside[INTROSPECTION_ATTRIBUTES[name]])[0];
    values[name] = held === undefined ? '' : String(held);
  });
  values[member] = String(value);
  const problem = introspectionResponseProblem(values);
  log.debug("Leaving introspectionAttributeProblem().");
  return problem
    ? problem.description.replace(problem.member,
                                  INTROSPECTION_ATTRIBUTES[problem.member])
    : '';
}

// ---------------------------------------------------------------------------
// OPENID CONNECT REGISTRATION SECTION 2: WHAT A CLIENT MAY REGISTER ABOUT THE
// ENCRYPTION OF ITS ID TOKENS (2026-09-17, #36 follow-up).
//
// `id_token_encrypted_response_alg` and `_enc`, which OpenID Connect Core
// section 10.2 turns into a Nested JWT and Back-Channel Logout section 2.4
// applies to a Logout Token too. The grammar is here for the introspection
// members' reason — this module owns what a registration may say, and every
// write door (`register()`, `updateRegistration()`, the registration endpoint's
// own 400) asks it. Since #290 they are ATTRIBUTES, as the introspection
// members are (`oauthIdTokenEncryptedResponseAlg` / `Enc`, beside
// `oauthIdTokenSignedResponseAlg`) — see CLIENT_RESPONSE_ATTRIBUTES below.
// Whether the client's `jwks` holds a key to encrypt to is asked by
// `oauth-oidc/id_token_encryption.ts`, which owns the key selection and
// cannot be required from here.
//
// The lists are the introspection response's: the ASYMMETRIC families only,
// every content encryption `common/crypto.js` has, A128CBC-HS256 by default,
// and an `enc` with no `alg` refused (Registration section 2: "If
// id_token_encrypted_response_enc is included,
// id_token_encrypted_response_alg MUST also be provided").
// ---------------------------------------------------------------------------
/**
 * The content encryption an encrypted ID Token uses when a client names an
 * algorithm and no `enc`.
 */
const ID_TOKEN_DEFAULT_ENC = 'A128CBC-HS256';

/**
 * The key-management algorithms an ID Token may be encrypted with: the
 * asymmetric families.
 */
const ID_TOKEN_ENCRYPTION_ALGS = stsCrypto.JWE_ASYMMETRIC_ALGS.slice(0);

/**
 * The content encryptions an ID Token may be encrypted with.
 */
const ID_TOKEN_ENCRYPTION_ENCS = Object.keys(stsCrypto.JWE_ENCS);

/**
 * Checks a client's ID Token encryption members (OIDC Registration section 2).
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function idTokenEncryptionMetadataProblem(values) {
  log.debug("Entering idTokenEncryptionMetadataProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0164', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const names = ['id_token_encrypted_response_alg',
                 'id_token_encrypted_response_enc'];
  for (let i = 0; i < names.length; i++) {
    const value = asked[names[i]];
    if (value !== undefined && value !== null &&
        !registrationTypeFits(names[i], value)) {
      log.debug("Leaving idTokenEncryptionMetadataProblem(). Not a string.");
      return refusal(names[i], 'must be a string naming one algorithm.');
    }
  }
  const alg = String(asked.id_token_encrypted_response_alg || '').trim();
  const enc = String(asked.id_token_encrypted_response_enc || '').trim();
  if (alg && helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS)
    .indexOf(alg) < 0) {
    log.debug("Leaving idTokenEncryptionMetadataProblem(). Encryption alg.");
    return refusal(names[0], '"' + alg + '" is not an algorithm this ' +
      'service encrypts an ID Token with. It encrypts with ' +
      helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS).join(', ') + ' (see ' +
      'id_token_encryption_alg_values_supported). The symmetric families ' +
      'are for a document encrypted TO this service; an ID Token is ' +
      'encrypted to the key you registered in "jwks".');
  }
  if (enc && !alg) {
    log.debug("Leaving idTokenEncryptionMetadataProblem(). enc without alg.");
    return refusal(names[1], 'OpenID Connect Dynamic Client Registration ' +
      'section 2 says id_token_encrypted_response_alg MUST also be provided, ' +
      'and none is.');
  }
  if (enc && permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).indexOf(enc) < 0) {
    log.debug("Leaving idTokenEncryptionMetadataProblem(). Content " +
              "encryption.");
    return refusal(names[1], '"' + enc + '" is not a content encryption ' +
      'algorithm this service has. It has ' +
      permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).join(', ') + ' (see ' +
      'id_token_encryption_enc_values_supported).');
  }
  log.debug("Leaving idTokenEncryptionMetadataProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// JARM SECTION 3: WHAT A CLIENT MAY REGISTER ABOUT ITS JWT-SECURED
// AUTHORIZATION RESPONSES (#139, #143).
//
// `authorization_signed_response_alg` (RS256 by default — JARM's own default;
// PS256 under FAPI 1.0 Advanced, which `oauth-oidc/jarm.ts` decides), and
// `authorization_encrypted_response_alg` / `_enc` (no encryption by default,
// A128CBC-HS256 when only the alg is named). Like the ID Token's, they are
// attributes since #290 (`oauthAuthorization*`). The grammar is here for the
// ID Token members' reason; whether the client's `jwks` holds a key to encrypt
// to is `jarm.ts`'s.
//
// `none` is refused (JARM section 3: "The algorithm none is not allowed"); an
// HMAC algorithm is allowed and keyed by the client secret, as the ID Token's
// is; the encryption list is the asymmetric one, as for every response this
// service encrypts to a client.
// ---------------------------------------------------------------------------
/**
 * Checks a client's JARM members: `none` is refused and the encryption list is
 * the asymmetric one.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function jarmMetadataProblem(values) {
  log.debug("Entering jarmMetadataProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0179', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const names = ['authorization_signed_response_alg',
                 'authorization_encrypted_response_alg',
                 'authorization_encrypted_response_enc'];
  for (let i = 0; i < names.length; i++) {
    const value = asked[names[i]];
    if (value !== undefined && value !== null &&
        !registrationTypeFits(names[i], value)) {
      log.debug("Leaving jarmMetadataProblem(). Not a string.");
      return refusal(names[i], 'must be a string naming one algorithm.');
    }
  }
  const signAlg = String(asked.authorization_signed_response_alg || '').trim();
  // Classical only while `keys.postQuantumSigning` is off (2026-10-23), and
  // no EdDSA while `keys.eddsaSigning` is off (#1292).
  const signable = helpers.signableJwsAlgs(stsCrypto.JWS_SIGNING_ALGS);
  if (signAlg && signable.indexOf(signAlg) < 0) {
    log.debug("Leaving jarmMetadataProblem(). Signing alg.");
    return refusal(names[0], '"' + signAlg + '" is not an algorithm this ' +
      'service signs an authorization response with' + (signAlg === 'none'
        ? ' — JARM section 3 does not allow none' : '') + '. It signs with ' +
      signable.join(', ') + ' (see ' +
      'authorization_signing_alg_values_supported).');
  }
  const alg = String(asked.authorization_encrypted_response_alg || '').trim();
  const enc = String(asked.authorization_encrypted_response_enc || '').trim();
  if (alg && helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS)
    .indexOf(alg) < 0) {
    log.debug("Leaving jarmMetadataProblem(). Encryption alg.");
    return refusal(names[1], '"' + alg + '" is not an algorithm this ' +
      'service encrypts an authorization response with. It encrypts with ' +
      helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS).join(', ') +
      ', to the key registered in ' +
      '"jwks".');
  }
  if (enc && !alg) {
    log.debug("Leaving jarmMetadataProblem(). enc without alg.");
    return refusal(names[2], 'JARM section 3 says ' +
      'authorization_encrypted_response_alg MUST also be provided, and none ' +
      'is.');
  }
  if (enc && permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).indexOf(enc) < 0) {
    log.debug("Leaving jarmMetadataProblem(). Content encryption.");
    return refusal(names[2], '"' + enc + '" is not a content encryption ' +
      'algorithm this service has. It has ' +
      permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).join(', ') + '.');
  }
  log.debug("Leaving jarmMetadataProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// OPENID CONNECT REGISTRATION SECTION 2: WHAT A CLIENT MAY REGISTER ABOUT THE
// ENCRYPTION OF ITS USERINFO RESPONSES (#290, 2026-10-08).
//
// `userinfo_encrypted_response_alg` and `_enc` were checked only when the
// UserInfo endpoint answered — a registration naming `A128KW` was accepted
// and every UserInfo request after it failed. They are refused at the write
// now, with the ID Token's lists for the ID Token's reason: the ASYMMETRIC
// families only (a response is encrypted to the key the client registered),
// every content encryption `common/crypto.js` has, and an `enc` with no `alg`
// refused (Registration section 2). `oauth2.ts`'s `protectUserinfo()` still
// checks what it reads, for a value an `ldapmodify` left. STS-REG-0339.
// ---------------------------------------------------------------------------
/**
 * Checks a client's UserInfo encryption members (OIDC Registration section 2).
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function userinfoEncryptionMetadataProblem(values) {
  log.debug("Entering userinfoEncryptionMetadataProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0339', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const names = ['userinfo_encrypted_response_alg',
                 'userinfo_encrypted_response_enc'];
  for (let i = 0; i < names.length; i++) {
    const value = asked[names[i]];
    if (value !== undefined && value !== null &&
        !registrationTypeFits(names[i], value)) {
      log.debug("Leaving userinfoEncryptionMetadataProblem(). Not a string.");
      return refusal(names[i], 'must be a string naming one algorithm.');
    }
  }
  const alg = String(asked.userinfo_encrypted_response_alg || '').trim();
  const enc = String(asked.userinfo_encrypted_response_enc || '').trim();
  const offered = helpers.offeredJweAlgs(ID_TOKEN_ENCRYPTION_ALGS);
  if (alg && offered.indexOf(alg) < 0) {
    log.debug("Leaving userinfoEncryptionMetadataProblem(). Encryption " +
              "alg.");
    return refusal(names[0], '"' + alg + '" is not an algorithm this ' +
      'service encrypts a UserInfo response with. It encrypts with ' +
      offered.join(', ') + ' (see userinfo_encryption_alg_values_supported). ' +
      'The symmetric families are for a document encrypted TO this ' +
      'service; a response is encrypted to the key you registered.');
  }
  if (enc && !alg) {
    log.debug("Leaving userinfoEncryptionMetadataProblem(). enc without " +
              "alg.");
    return refusal(names[1], 'OpenID Connect Dynamic Client Registration ' +
      'section 2 says userinfo_encrypted_response_alg MUST also be ' +
      'provided, and none is.');
  }
  if (enc && permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).indexOf(enc) < 0) {
    log.debug("Leaving userinfoEncryptionMetadataProblem(). Content " +
              "encryption.");
    return refusal(names[1], '"' + enc + '" is not a content encryption ' +
      'algorithm this service has. It has ' +
      permittedEncs(ID_TOKEN_ENCRYPTION_ENCS).join(', ') + ' (see ' +
      'userinfo_encryption_enc_values_supported).');
  }
  log.debug("Leaving userinfoEncryptionMetadataProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// RFC 9101 AND OPENID CONNECT REGISTRATION: WHAT A CLIENT MAY REGISTER ABOUT
// ITS REQUEST OBJECTS (2026-09-13).
//
// The introspection check's shape, for its reason — this module owns what a
// value of one of its attributes may be, and every write door comes through
// here. `oauth-oidc/request_object.ts` reads the same tables when it verifies.
//
//   request_uris                   absolute URLs, https — or http where
//                                  `mode.acceptsLooseRequestUris()` — with no
//                                  credentials in them, at most 2048 characters
//   request_object_signing_alg     a JWS algorithm this service verifies, or
//                                  `none` where an unsigned object is accepted
//   request_object_encryption_alg  a JWE algorithm this service DECRYPTS: the
//                                  asymmetric ones to this realm's published
//                                  key, the symmetric ones to the client secret
//   request_object_encryption_enc  a content encryption; not without an alg
//   require_signed_request_object  a boolean
// ---------------------------------------------------------------------------
/**
 * The content encryption a request object is expected in when a client names an
 * algorithm and no `enc`.
 */
const REQUEST_OBJECT_DEFAULT_ENC = 'A128CBC-HS256';

/**
 * The algorithms a request object may be signed with.
 */
const REQUEST_OBJECT_SIGNING_ALGS = stsCrypto.JWS_SIGNING_ALGS.slice(0);

/**
 * The key-management algorithms a request object may be encrypted with: the
 * ones this service decrypts.
 */
const REQUEST_OBJECT_ENCRYPTION_ALGS = stsCrypto.JWE_DECRYPT_ALGS.slice(0);

/**
 * The content encryptions a request object may be encrypted with.
 */
const REQUEST_OBJECT_ENCRYPTION_ENCS = Object.keys(stsCrypto.JWE_ENCS);

/**
 * The attribute each RFC 9101 registration member is stored in.
 */
const REQUEST_OBJECT_ATTRIBUTES = {
  request_uris: 'oauthRequestUri',
  request_object_signing_alg: 'oauthRequestObjectSigningAlg',
  request_object_encryption_alg: 'oauthRequestObjectEncryptionAlg',
  request_object_encryption_enc: 'oauthRequestObjectEncryptionEnc',
  require_signed_request_object: 'oauthRequireSignedRequestObject'
};

// One registered request_uri, as a sentence naming what is wrong, or ''.
/**
 * Checks one registered RFC 9101 `request_uri`: an absolute https URL of
 * bounded length with no credentials in it.
 *
 * @param value - the URI
 * @returns the refusal sentence, or ''
 */
function requestUriProblem(value) {
  log.debug("Entering requestUriProblem().");
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!text) {
    log.debug("Leaving requestUriProblem(). Empty.");
    return 'a request_uri is empty';
  }
  if (text.length > 2048) {
    log.debug("Leaving requestUriProblem(). Too long.");
    return 'a request_uri is ' + text.length + ' characters, and RFC 9101 ' +
           'section 5.2 says one SHOULD NOT exceed 512 (2048 is the most this ' +
           'service stores)';
  }
  let parsed = null;
  try {
    parsed = new URL(text);
  } catch (e) {
    log.debug("Caught in requestUriProblem(): " + ((e && e.message) || e));
    log.debug("Leaving requestUriProblem(). Not a URL.");
    return '"' + text + '" is not an absolute URL';
  }
  if (parsed.username || parsed.password) {
    log.debug("Leaving requestUriProblem(). Credentials in it.");
    return '"' + text + '" carries a user name or password, which this ' +
           'service will not send anywhere';
  }
  if (parsed.protocol === 'https:') {
    log.debug("Leaving requestUriProblem(). https.");
    return '';
  }
  if (parsed.protocol === 'http:' && mode.acceptsLooseRequestUris()) {
    log.debug("Leaving requestUriProblem(). http, development.");
    return '';
  }
  log.debug("Leaving requestUriProblem(). Wrong scheme.");
  return '"' + text + '" is ' + parsed.protocol.replace(':', '') + ', and ' +
         'RFC 9101 section 5.2 makes a request_uri https' +
         (parsed.protocol === 'http:'
           ? ' — plain http is accepted in development mode only' : '');
}

/**
 * Checks a client's RFC 9101 request object members: `request_uris` and the
 * signing and encryption algorithms.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function requestObjectMetadataProblem(values) {
  log.debug("Entering requestObjectMetadataProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0100', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  if (asked.request_uris !== undefined && asked.request_uris !== null) {
    if (!registrationTypeFits('request_uris', asked.request_uris)) {
      log.debug("Leaving requestObjectMetadataProblem(). Not an array.");
      return refusal('request_uris', 'must be an array of URLs.');
    }
    for (let i = 0; i < asked.request_uris.length; i++) {
      if (!registrationItemFits('request_uris', asked.request_uris[i])) {
        log.debug("Leaving requestObjectMetadataProblem(). Not a string.");
        return refusal('request_uris', 'every member must be a string.');
      }
      const problem = requestUriProblem(asked.request_uris[i]);
      if (problem) {
        log.debug("Leaving requestObjectMetadataProblem(). A request_uri.");
        return refusal('request_uris', problem + '.');
      }
    }
  }
  const text = {};
  const strings = ['request_object_signing_alg',
                   'request_object_encryption_alg',
                   'request_object_encryption_enc'];
  for (let i = 0; i < strings.length; i++) {
    const value = asked[strings[i]];
    if (value !== undefined && value !== null &&
        !registrationTypeFits(strings[i], value)) {
      log.debug("Leaving requestObjectMetadataProblem(). Not a string.");
      return refusal(strings[i], 'must be a string naming one algorithm.');
    }
    text[strings[i]] = String(value || '').trim();
  }
  const required = asked.require_signed_request_object;
  if (required !== undefined && required !== null &&
      !registrationTypeFits('require_signed_request_object', required)) {
    log.debug("Leaving requestObjectMetadataProblem(). Not a boolean.");
    return refusal('require_signed_request_object', 'must be true or false.');
  }
  const sign = text.request_object_signing_alg;
  if (sign === 'none') {
    if (!mode.acceptsUnsignedRequestObjects() || required === true) {
      log.debug("Leaving requestObjectMetadataProblem(). none refused.");
      return refusal('request_object_signing_alg', '`none` is refused: ' +
        (required === true
          ? 'this registration also sets require_signed_request_object'
          : 'this realm is in product mode, where RFC 9101 section 4\'s ' +
            'signed request object is required') + '.');
    }
  } else if (sign && helpers.offeredJwsAlgs(REQUEST_OBJECT_SIGNING_ALGS)
               .indexOf(sign) < 0) {
    // Classical only while `keys.postQuantumSigning` is off (2026-10-23):
    // the verification would refuse the rest (STS-KEYS-0157).
    log.debug("Leaving requestObjectMetadataProblem(). Signing alg.");
    return refusal('request_object_signing_alg', '"' + sign + '" is not an ' +
      'algorithm this service verifies. It verifies ' +
      helpers.offeredJwsAlgs(REQUEST_OBJECT_SIGNING_ALGS).join(', ') +
      ' (see ' +
      'request_object_signing_alg_values_supported).');
  }
  const alg = text.request_object_encryption_alg;
  const enc = text.request_object_encryption_enc;
  // An ML-KEM or HPKE alg is decrypted only where the realm holds a key for
  // it (#82, `keys.encryptionKemAlgs`), so the list a client may register
  // from is the realm's, as discovery says.
  const decryptable = helpers.decryptableJweAlgs(
    REQUEST_OBJECT_ENCRYPTION_ALGS);
  if (alg && decryptable.indexOf(alg) < 0) {
    log.debug("Leaving requestObjectMetadataProblem(). Encryption alg.");
    return refusal('request_object_encryption_alg', '"' + alg + '" is not an ' +
      'algorithm this service decrypts a request object with. It decrypts ' +
      decryptable.join(', ') + ' (see ' +
      'request_object_encryption_alg_values_supported)' +
      (stsCrypto.describeJweKemAlg(alg) ? '; an ML-KEM or HPKE algorithm ' +
        'is decrypted only where the realm holds a key for it ' +
        '(keys.encryptionKemAlgs)' : '') + '.');
  }
  if (enc && !alg) {
    log.debug("Leaving requestObjectMetadataProblem(). enc without alg.");
    return refusal('request_object_encryption_enc', 'it may not be ' +
      'registered without request_object_encryption_alg, and none is.');
  }
  if (enc && permittedEncs(REQUEST_OBJECT_ENCRYPTION_ENCS).indexOf(enc) < 0) {
    log.debug("Leaving requestObjectMetadataProblem(). Content encryption.");
    return refusal('request_object_encryption_enc', '"' + enc + '" is not a ' +
      'content encryption algorithm this service has. It has ' +
      permittedEncs(REQUEST_OBJECT_ENCRYPTION_ENCS).join(', ') + '.');
  }
  log.debug("Leaving requestObjectMetadataProblem(). Nothing refused.");
  return null;
}

// The same question about ONE attribute written through the console or
// `/admin-api`, with the entry's other attributes beside it. A request URI is
// checked alone (an `add` or a create's value); the boolean holds TRUE or
// FALSE, the directory's spelling; the algorithms are read as the registration
// members they are. A CLEAR is never refused.
function requestObjectAttributeProblem(attribute, value, fields) {
  log.debug("Entering requestObjectAttributeProblem(). attribute=" +
            attribute);
  const member = Object.keys(REQUEST_OBJECT_ATTRIBUTES).filter(function (name) {
    return REQUEST_OBJECT_ATTRIBUTES[name] === attribute;
  })[0];
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!member || !text) {
    log.debug("Leaving requestObjectAttributeProblem(). Not asked.");
    return '';
  }
  if (member === 'request_uris') {
    const uri = requestUriProblem(text);
    log.debug("Leaving requestObjectAttributeProblem(). A request URI.");
    return uri ? attribute + ': ' + uri + '.' : '';
  }
  const beside = fields || {};
  const heldOf = function (name) {
    log.debug("Entering heldOf().");
    const held = valuesOf(beside[REQUEST_OBJECT_ATTRIBUTES[name]])[0];
    log.debug("Leaving heldOf().");
    return held === undefined ? '' : String(held);
  };
  if (member === 'require_signed_request_object' &&
      ['TRUE', 'FALSE'].indexOf(text.toUpperCase()) < 0) {
    log.debug("Leaving requestObjectAttributeProblem(). Not a boolean.");
    return attribute + ': "' + text + '" is not TRUE or FALSE.';
  }
  const values = {
    request_object_signing_alg: heldOf('request_object_signing_alg'),
    request_object_encryption_alg: heldOf('request_object_encryption_alg'),
    request_object_encryption_enc: heldOf('request_object_encryption_enc'),
    require_signed_request_object: heldOf('require_signed_request_object')
      .toUpperCase() === 'TRUE'
  };
  values[member] = member === 'require_signed_request_object'
    ? text.toUpperCase() === 'TRUE' : text;
  const problem = requestObjectMetadataProblem(values);
  log.debug("Leaving requestObjectAttributeProblem().");
  return problem
    ? problem.description.replace(problem.member,
                                  REQUEST_OBJECT_ATTRIBUTES[problem.member])
    : '';
}

// ---------------------------------------------------------------------------
// OPENID CONNECT DYNAMIC CLIENT REGISTRATION SECTION 2, AND RFC 7591 SECTION 2
// — WHAT THE REST OF A REGISTRATION MAY SAY (#120, 2026-09-22).
//
// The members nothing checked until this date, each refused
// `invalid_client_metadata` (or `invalid_redirect_uri`) at the registration
// and RFC 7592 update that names it, in every mode, because a registration is
// a document the client keeps and acts on:
//
//   * `application_type` — `web` (the default) or `native`. A native client's
//     redirect URIs are a private-use scheme or http on a loopback address; a
//     web client using the implicit grant registers https only, and never
//     localhost. (`STS-REG-0181`, `0182`)
//   * `grant_types` against `response_types` — RFC 7591 section 2.1's table: a
//     response type with `code` needs `authorization_code`, one with `token`
//     or `id_token` needs `implicit`, and each of those two grants needs a
//     response type that uses it. (`0183`)
//   * `redirect_uris` — required of a client that uses either redirect-based
//     grant. (`0184`)
//   * `id_token_signed_response_alg` and `userinfo_signed_response_alg` —
//     algorithms this service signs with (an ID Token is never `none`).
//     They failed at issuance as a 500 until this. (`0185`)
//   * `jwks` and `jwks_uri` — never both (RFC 7591 section 2), and a
//     `jwks_uri` is https: it is FETCHED since #120
//     (`oauth-oidc/client_jwks.js`).
//     (`0186`)
//   * `default_max_age` (a non-negative integer), `require_auth_time` (a
//     boolean) and `default_acr_values` (acr values). (`0187`)
//   * `initiate_login_uri` — https (Core section 4). (`0188`)
//
// `grantsAndResponseTypesOf()` is the same reading with RFC 7591's defaults
// applied — `authorization_code` and `code` — which the registration response
// returns and the endpoints enforce.
// ---------------------------------------------------------------------------
const APPLICATION_TYPES = ['web', 'native'];
const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];
const ACR_VALUE_SHAPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;

// The registration's grant and response types with RFC 7591 section 2's
// defaults applied, each response type in a fixed word order. `code` is the
// response_types default only where the grants include one that redirects:
// a client registering `client_credentials` alone and omitting
// response_types would otherwise be refused as inconsistent (section 2.1)
// for a member it never sent, and every back-channel client does exactly
// that. It gets no response type, which is what it can use.
/**
 * Returns a registration's grant and response types with RFC 7591 section 2's
 * defaults applied; `code` is the default response type only where a grant
 * redirects.
 *
 * @param values - the registration document
 * @returns the grant types and response types
 */
function grantsAndResponseTypesOf(values) {
  log.debug("Entering grantsAndResponseTypesOf().");
  const asked = values || {};
  const grants = Array.isArray(asked.grant_types) && asked.grant_types.length
    ? asked.grant_types.map(String) : ['authorization_code'];
  const redirects = grants.indexOf('authorization_code') >= 0 ||
                    grants.indexOf('implicit') >= 0;
  const types = (Array.isArray(asked.response_types)
    ? asked.response_types.map(String) : (redirects ? ['code'] : []))
    .map(function (one) {
      return one.split(/\s+/).filter(Boolean).sort().join(' ');
    });
  log.debug("Leaving grantsAndResponseTypesOf().");
  return { grant_types: grants, response_types: types };
}

/**
 * Checks an OpenID Connect registration's cross-member rules: the application
 * type against the redirect URIs, and the grant and response types being
 * consistent.
 *
 * @param values - the registration document
 * @returns null, or the error code, error, member and description
 */
function oidcRegistrationProblem(values) {
  log.debug("Entering oidcRegistrationProblem().");
  const asked = values || {};
  const refusal = function (code, member, description, error) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: code, error: error || 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const type = asked.application_type === undefined ? 'web'
    : asked.application_type;
  if (APPLICATION_TYPES.indexOf(type) < 0) {
    log.debug("Leaving oidcRegistrationProblem(). application_type.");
    return refusal('STS-REG-0181', 'application_type', JSON.stringify(type) +
      ' is not web or native (OpenID Connect Registration section 2).');
  }
  const lists = grantsAndResponseTypesOf(asked);
  const uris = Array.isArray(asked.redirect_uris) ? asked.redirect_uris : [];
  const implicit = lists.grant_types.indexOf('implicit') >= 0;
  for (let i = 0; i < uris.length; i++) {
    let url = null;
    try {
      url = new URL(String(uris[i]));
    } catch (e) {
      log.debug("Caught in oidcRegistrationProblem(): " +
                ((e && e.message) || e));
      // Refused for its shape by registrationUriProblem(), asked first.
      url = null;
    }
    if (!url) {
      continue;
    }
    const loopback = LOOPBACK_HOSTS.indexOf(url.hostname) >= 0;
    if (type === 'native' && (url.protocol === 'https:' ||
        (url.protocol === 'http:' && !loopback))) {
      log.debug("Leaving oidcRegistrationProblem(). A native redirect URI.");
      return refusal('STS-REG-0182', 'redirect_uris', '"' + uris[i] + '" ' +
        'is not a private-use scheme or an http loopback address, which is ' +
        'what a native client registers (OpenID Connect Registration ' +
        'section 2).', 'invalid_redirect_uri');
    }
    if (type === 'web' && implicit &&
        (url.protocol !== 'https:' || url.hostname === 'localhost')) {
      log.debug("Leaving oidcRegistrationProblem(). An implicit web URI.");
      return refusal('STS-REG-0182', 'redirect_uris', '"' + uris[i] + '" ' +
        'is not an https URL off localhost, which a web client using the ' +
        'implicit grant must register (OpenID Connect Registration section ' +
        '2).', 'invalid_redirect_uri');
    }
  }
  const usesCode = lists.response_types.some(function (one) {
    return one.split(' ').indexOf('code') >= 0;
  });
  // `token` is what makes a response type the implicit GRANT: an access token
  // from the authorization endpoint. RFC 7591's table also files `id_token`
  // under implicit, but RFC 9700 mode refuses the implicit grant at
  // registration and allows `code id_token` — the hybrid response FAPI 1.0
  // Advanced asks for — so holding an ID Token to that row would make the
  // one registration FAPI requires impossible. Section 2.1 lets a server
  // decide how strict it is about the table; this is the one leniency.
  const usesToken = lists.response_types.some(function (one) {
    return one.split(' ').indexOf('token') >= 0;
  });
  const usesImplicit = usesToken || lists.response_types.some(function (one) {
    return one.split(' ').indexOf('id_token') >= 0;
  });
  const has = function (grant) {
    return lists.grant_types.indexOf(grant) >= 0;
  };
  // `response_type=none` (#125) issues nothing, so it needs no grant and
  // contradicts none: a client registering only it is not refused for the
  // authorization_code grant RFC 7591 defaults it to.
  const onlyNone = lists.response_types.length > 0 &&
    lists.response_types.every(function (one) { return one === 'none'; });
  const clash = usesCode && !has('authorization_code')
    ? 'a response type with code needs the authorization_code grant'
    : usesToken && !has('implicit')
      ? 'a response type with token needs the implicit grant'
      : has('authorization_code') && !usesCode && !onlyNone
        ? 'the authorization_code grant needs a response type with code'
        : has('implicit') && !usesImplicit
          ? 'the implicit grant needs a response type with token or id_token'
          : '';
  if (clash) {
    log.debug("Leaving oidcRegistrationProblem(). The lists disagree.");
    return refusal('STS-REG-0183', 'grant_types', clash + ' (RFC 7591 ' +
      'section 2.1); this registration says grant_types ' +
      JSON.stringify(lists.grant_types) + ' and response_types ' +
      JSON.stringify(lists.response_types) + '.');
  }
  if ((has('authorization_code') || has('implicit')) && !uris.length) {
    log.debug("Leaving oidcRegistrationProblem(). No redirect URI.");
    return refusal('STS-REG-0184', 'redirect_uris', 'a client using the ' +
      'authorization_code or implicit grant must register at least one ' +
      '(RFC 7591 section 2).', 'invalid_redirect_uri');
  }
  const algProblem = signedResponseAlgProblem(asked);
  if (algProblem) {
    log.debug("Leaving oidcRegistrationProblem(). A signing alg.");
    return algProblem;
  }
  if (asked.jwks !== undefined && asked.jwks_uri !== undefined) {
    log.debug("Leaving oidcRegistrationProblem(). jwks and jwks_uri.");
    return refusal('STS-REG-0186', 'jwks_uri', 'a registration carries ' +
      'jwks or jwks_uri, never both (RFC 7591 section 2).');
  }
  if (asked.jwks_uri !== undefined && !/^https:\/\/[^\s]+$/i.test(
      String(asked.jwks_uri))) {
    log.debug("Leaving oidcRegistrationProblem(). jwks_uri is not https.");
    return refusal('STS-REG-0186', 'jwks_uri', 'must be an https URL.');
  }
  const defaultsProblem = requestDefaultsProblem(asked);
  if (defaultsProblem) {
    log.debug("Leaving oidcRegistrationProblem(). A request default.");
    return defaultsProblem;
  }
  if (asked.initiate_login_uri !== undefined && !/^https:\/\/[^\s]+$/i.test(
      String(asked.initiate_login_uri))) {
    log.debug("Leaving oidcRegistrationProblem(). initiate_login_uri.");
    return refusal('STS-REG-0188', 'initiate_login_uri', 'must be an https ' +
      'URL (OpenID Connect Registration section 2).');
  }
  // #1300: what the sign-in and consent screens show — clientDisplayOf().
  // The plain members. A language-tagged one (`client_name#fr`,
  // Registration section 2.1) is checked just below (#1329) and stored
  // by applyRegistrationFields(); the registration JSON still echoes it.
  for (let i = 0; i < CLIENT_DISPLAY_MEMBERS.length; i++) {
    const member = CLIENT_DISPLAY_MEMBERS[i][0];
    if (asked[member] === undefined) {
      continue;
    }
    const displayProblem = clientDisplayUriProblem(member, asked[member]);
    if (displayProblem) {
      log.debug("Leaving oidcRegistrationProblem(). " + member + ".");
      return { errorCode: 'STS-REG-0365', error: 'invalid_client_metadata',
               member: member, description: displayProblem };
    }
  }
  const taggedProblem = LocalizedText.registrationProblem(asked);
  if (taggedProblem) {
    log.debug("Leaving oidcRegistrationProblem(). A language tag.");
    return { errorCode: taggedProblem.errorCode,
             error: 'invalid_client_metadata',
             member: taggedProblem.member,
             description: taggedProblem.description };
  }
  log.debug("Leaving oidcRegistrationProblem(). Nothing refused.");
  return null;
}

// The two signing algorithms of Registration section 2, the one piece of
// oidcRegistrationProblem() a lone member can be held to without the rest of
// a registration (#290: the console and the API ask it about one attribute).
/**
 * Checks `id_token_signed_response_alg` and `userinfo_signed_response_alg`.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function signedResponseAlgProblem(values) {
  log.debug("Entering signedResponseAlgProblem().");
  const asked = values || {};
  /** @type {Array<{ member: string, algs: string[] }>} */
  // Classical only while `keys.postQuantumSigning` is off (2026-10-23), and
  // no EdDSA while `keys.eddsaSigning` is off (#1292).
  const algs = [{ member: 'id_token_signed_response_alg',
                  algs: helpers.signableJwsAlgs(stsCrypto.JWS_SIGNING_ALGS) },
                { member: 'userinfo_signed_response_alg',
                  algs: helpers.signableJwsAlgs(USERINFO_SIGNING_ALGS) }];
  for (let i = 0; i < algs.length; i++) {
    const value = asked[algs[i].member];
    if (value !== undefined && value !== null &&
        algs[i].algs.indexOf(String(value)) < 0) {
      log.debug("Leaving signedResponseAlgProblem(). " + algs[i].member +
                ".");
      return { errorCode: 'STS-REG-0185', error: 'invalid_client_metadata',
               member: algs[i].member,
               description: algs[i].member + ': ' + JSON.stringify(value) +
                 ' is not an algorithm this service signs with; it signs ' +
                 'with ' + algs[i].algs.join(', ') + '.' };
    }
  }
  log.debug("Leaving signedResponseAlgProblem(). Nothing refused.");
  return null;
}

// Registration section 2's three request defaults, the same way.
/**
 * Checks `default_max_age`, `require_auth_time` and `default_acr_values`.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function requestDefaultsProblem(values) {
  log.debug("Entering requestDefaultsProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0187', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  if (asked.default_max_age !== undefined &&
      !(registrationTypeFits('default_max_age', asked.default_max_age) &&
        asked.default_max_age >= 0)) {
    log.debug("Leaving requestDefaultsProblem(). default_max_age.");
    return refusal('default_max_age', 'must be a non-negative whole number ' +
      'of seconds.');
  }
  if (asked.require_auth_time !== undefined &&
      !registrationTypeFits('require_auth_time', asked.require_auth_time)) {
    log.debug("Leaving requestDefaultsProblem(). require_auth_time.");
    return refusal('require_auth_time', 'must be a boolean.');
  }
  if (asked.default_acr_values !== undefined &&
      !(registrationTypeFits('default_acr_values',
                             asked.default_acr_values) &&
        asked.default_acr_values.every(function (one) {
          return registrationItemFits('default_acr_values', one) &&
                 ACR_VALUE_SHAPE.test(one);
        }))) {
    log.debug("Leaving requestDefaultsProblem(). default_acr_values.");
    return refusal('default_acr_values', 'must be an array of acr values.');
  }
  log.debug("Leaving requestDefaultsProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// #290: THE ELEVEN RESPONSE AND REQUEST-DEFAULT MEMBERS AS ATTRIBUTES.
//
// OpenID Connect Registration section 2's ID Token and UserInfo signing and
// encryption members and its two request defaults, and JARM section 3's
// three. Until #290 they lived only in `appRegistrationJson`, so neither the
// console nor `/admin-api` could set them and a client created there could
// not have an ES256 ID Token without registering again through RFC 7591 —
// a hole in rule 7.
//
// ONE GRAMMAR AT EVERY DOOR. `clientResponseMetadataProblem()` is the
// registration's own five checks, so a registration, a console write and an
// `/admin-api` write refuse the same value; the attribute check reads the
// entry's (or the create's) other members beside the one written, because
// an `enc` without its `alg` is a rule about the pair. A CLEAR is never
// refused, the rule every check here keeps.
//
// ONE PLACE THEY ARE READ. `clientConfigOf()` carries them under their
// registration names, and every reader — the ID Token, the UserInfo
// response, JARM, the back-channel Logout Token, the Command Token, step-up's
// defaults and the `jwks_uri` prefetch — reads that, so an application with
// no registration document behind it is honoured like one with. A
// registration REPLACES them (`applyRegistrationFields()`), and
// `registrationOf()` hands them back from the attributes.
// ---------------------------------------------------------------------------
/**
 * The algorithms a UserInfo response may be signed with, `none` (plain JSON)
 * included — Registration section 2's list as `oauth2.ts` signs it.
 */
const USERINFO_SIGNING_ALGS = stsCrypto.JWS_SIGNING_ALGS.concat(['none']);

/**
 * The attribute each #290 registration member is stored in.
 */
const CLIENT_RESPONSE_ATTRIBUTES = {
  id_token_signed_response_alg: 'oauthIdTokenSignedResponseAlg',
  id_token_encrypted_response_alg: 'oauthIdTokenEncryptedResponseAlg',
  id_token_encrypted_response_enc: 'oauthIdTokenEncryptedResponseEnc',
  userinfo_signed_response_alg: 'oauthUserinfoSignedResponseAlg',
  userinfo_encrypted_response_alg: 'oauthUserinfoEncryptedResponseAlg',
  userinfo_encrypted_response_enc: 'oauthUserinfoEncryptedResponseEnc',
  authorization_signed_response_alg: 'oauthAuthorizationSignedResponseAlg',
  authorization_encrypted_response_alg:
    'oauthAuthorizationEncryptedResponseAlg',
  authorization_encrypted_response_enc:
    'oauthAuthorizationEncryptedResponseEnc',
  default_acr_values: 'oauthDefaultAcrValues',
  default_max_age: 'oauthDefaultMaxAge'
};

/**
 * Checks a client's #290 members as a registration states them: the ID
 * Token's and UserInfo's signing and encryption, JARM's, and the request
 * defaults.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function clientResponseMetadataProblem(values) {
  log.debug("Entering clientResponseMetadataProblem().");
  const problem = idTokenEncryptionMetadataProblem(values) ||
                  userinfoEncryptionMetadataProblem(values) ||
                  jarmMetadataProblem(values) ||
                  signedResponseAlgProblem(values) ||
                  requestDefaultsProblem(values);
  log.debug("Leaving clientResponseMetadataProblem(). " +
            (problem ? problem.errorCode : 'Nothing refused.'));
  return problem;
}

// One stored value as the registration member it stands for: the acr values
// split into the list the member is, the max age a number where it is a
// whole one (and left as text otherwise, for the grammar to refuse).
/**
 * Turns one #290 attribute value into the registration member's shape.
 *
 * @param member - the registration member
 * @param text - the attribute's value, trimmed
 * @returns the member's value
 */
function clientResponseMemberValue(member, text) {
  log.debug("Entering clientResponseMemberValue(). " + member);
  if (member === 'default_acr_values') {
    log.debug("Leaving clientResponseMemberValue(). A list.");
    return text.split(/\s+/).filter(Boolean);
  }
  if (member === 'default_max_age') {
    log.debug("Leaving clientResponseMemberValue(). A number, or not.");
    return /^\d{1,15}$/.test(text) ? Number(text) : text;
  }
  log.debug("Leaving clientResponseMemberValue(). A string.");
  return text;
}

// The same question about ONE attribute written through the console or
// `/admin-api`, with the entry's (or the create's) others read beside it.
/**
 * Checks one #290 attribute written through the console or the API, against
 * the registration grammar, with the entry's other members beside it.
 *
 * @param attribute - the attribute
 * @param value - the value written
 * @param fields - the entry's (or the create's) other attributes
 * @returns the refusal sentence, naming the attribute, or ''
 */
function clientResponseAttributeProblem(attribute, value, fields) {
  log.debug("Entering clientResponseAttributeProblem(). attribute=" +
            attribute);
  const members = Object.keys(CLIENT_RESPONSE_ATTRIBUTES);
  const member = members.filter(function (name) {
    return CLIENT_RESPONSE_ATTRIBUTES[name] === attribute;
  })[0];
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!member || !text) {
    log.debug("Leaving clientResponseAttributeProblem(). Not asked.");
    return '';
  }
  // The member written, and for an `enc` the `alg` it qualifies as the entry
  // holds it — nothing else, so a malformed neighbour an `ldapmodify` left
  // does not block an unrelated write.
  const asked = {};
  asked[member] = clientResponseMemberValue(member, text);
  const pairs = { id_token_encrypted_response_enc:
                    'id_token_encrypted_response_alg',
                  userinfo_encrypted_response_enc:
                    'userinfo_encrypted_response_alg',
                  authorization_encrypted_response_enc:
                    'authorization_encrypted_response_alg' };
  if (pairs[member]) {
    const alg = String(valuesOf((fields || {})[
      CLIENT_RESPONSE_ATTRIBUTES[pairs[member]]])[0] || '').trim();
    if (alg) {
      asked[pairs[member]] = alg;
    }
  }
  const problem = clientResponseMetadataProblem(asked);
  log.debug("Leaving clientResponseAttributeProblem().");
  return problem
    ? problem.description.replace(problem.member,
                                  CLIENT_RESPONSE_ATTRIBUTES[problem.member])
    : '';
}

// The members as `clientConfigOf()` and `registrationOf()` hand them on: a
// string for each algorithm that is set, the acr values as a list of the
// well-formed ones, the max age as a number. A value the grammar refuses —
// only an `ldapmodify` can leave one — is left out with a warning rather
// than handed to a reader: an acr nobody can meet would refuse every sign-in
// with nothing on the page to say why. The algorithms are handed on as they
// are, because each reader refuses a bad one BY NAME at issuance.
/**
 * Reads a client's #290 attributes as registration members.
 *
 * @param fields - the entry's attributes
 * @param identifier - the entry, for the warning
 * @returns the members that are set, by registration name
 */
function clientResponseMembersOf(fields, identifier) {
  log.debug("Entering clientResponseMembersOf().");
  const out = {};
  Object.keys(CLIENT_RESPONSE_ATTRIBUTES).forEach(function (member) {
    const attribute = CLIENT_RESPONSE_ATTRIBUTES[member];
    const text = String(valuesOf((fields || {})[attribute])[0] || '').trim();
    if (!text) {
      return;
    }
    const value = clientResponseMemberValue(member, text);
    if ((member === 'default_acr_values' || member === 'default_max_age') &&
        requestDefaultsProblem({ [member]: value })) {
      log.warn(errorCodes.tag('STS-REG-0341') + 'applications: "' +
               identifier + '" holds ' + JSON.stringify(text.slice(0, 60)) +
               ' in ' + attribute + ', which is not a usable ' + member +
               '; it is ignored.');
      return;
    }
    out[member] = value;
  });
  log.debug("Leaving clientResponseMembersOf(). " +
            Object.keys(out).length + " member(s).");
  return out;
}

// ---------------------------------------------------------------------------
// OPENID CONNECT CORE SECTIONS 8 AND 9: WHAT A CLIENT MAY REGISTER ABOUT ITS
// SUBJECT AND ITS ASSERTION ALGORITHM (#118, 2026-09-22).
//
// The SHAPE of three members, checked without a network — `subject_type` is
// `public`, `pairwise` or `ephemeral` (#149), `sector_identifier_uri` is an
// https URL, and
// `token_endpoint_auth_signing_alg` is a JWS algorithm this service verifies
// that the registered authentication method can use (never `none`, an HMAC
// only for client_secret_jwt). And one rule about the set: a pairwise client
// with no sector_identifier_uri must have every redirect URI on ONE host,
// because that host IS its sector (section 8.1). What the sector URI SERVES
// is `oauth-oidc/pairwise_subjects.ts`'s, asynchronously, at the registration
// endpoint. Registration answers STS-REG-0167; a console or API write
// STS-REG-0168.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// OPENID CONNECT CIBA CORE 1.0 SECTION 4 (#131): the four registration
// members, their attributes, and what a registration may say. A mode of
// poll, ping or push; ping and push need an https notification endpoint
// (section 4 says https, whatever the outbound policy would dial); a signing
// algorithm is asymmetric; the user code is a boolean. STS-REG-0197.
// ---------------------------------------------------------------------------
const CIBA_ATTRIBUTES = {
  backchannel_token_delivery_mode: 'oauthBackchannelTokenDeliveryMode',
  backchannel_client_notification_endpoint:
    'oauthBackchannelClientNotificationEndpoint',
  backchannel_authentication_request_signing_alg:
    'oauthBackchannelAuthenticationRequestSigningAlg'
};

/**
 * Checks a client's CIBA members: a delivery mode of poll, ping or push, an
 * https notification endpoint for ping and push, an asymmetric signing
 * algorithm and a boolean user code.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function cibaMetadataProblem(values) {
  log.debug("Entering cibaMetadataProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0197', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const mode = asked.backchannel_token_delivery_mode;
  if (mode !== undefined &&
      ['poll', 'ping', 'push'].indexOf(String(mode)) < 0) {
    log.debug("Leaving cibaMetadataProblem(). An unknown mode.");
    return refusal('backchannel_token_delivery_mode', 'must be poll, ping ' +
                   'or push (CIBA Core section 4).');
  }
  const endpoint = asked.backchannel_client_notification_endpoint;
  if ((mode === 'ping' || mode === 'push') && !endpoint) {
    log.debug("Leaving cibaMetadataProblem(). No endpoint.");
    return refusal('backchannel_client_notification_endpoint', 'is ' +
                   'required for the ' + mode + ' mode (CIBA Core section 4).');
  }
  if (endpoint !== undefined &&
      !/^https:\/\/[^\s#]+$/i.test(String(endpoint))) {
    log.debug("Leaving cibaMetadataProblem(). Not https.");
    return refusal('backchannel_client_notification_endpoint', 'must be an ' +
                   'https URL with no fragment (CIBA Core section 4).');
  }
  const alg = asked.backchannel_authentication_request_signing_alg;
  // Classical only while `keys.postQuantumSigning` is off (2026-10-23).
  if (alg !== undefined &&
      helpers.offeredJwsAlgs(stsCrypto.JWS_ASYMMETRIC_ALGS || [])
        .indexOf(String(alg)) < 0) {
    log.debug("Leaving cibaMetadataProblem(). The algorithm.");
    return refusal('backchannel_authentication_request_signing_alg', '"' +
                   alg + '" is not an asymmetric JWS algorithm this service ' +
                   'verifies (CIBA Core section 4 forbids none).');
  }
  const userCode = asked.backchannel_user_code_parameter;
  if (userCode !== undefined &&
      !registrationTypeFits('backchannel_user_code_parameter', userCode)) {
    log.debug("Leaving cibaMetadataProblem(). Not a boolean.");
    return refusal('backchannel_user_code_parameter', 'must be a boolean.');
  }
  log.debug("Leaving cibaMetadataProblem(). Nothing refused.");
  return null;
}

// What a client registered for CIBA: `{ mode, endpoint, signingAlg,
// userCode }`, with mode '' for a client that registered none.
/**
 * Returns what a client registered for CIBA.
 *
 * @param clientId - the client id
 * @returns `mode` ('' when none), `endpoint`, `signingAlg` and `userCode`
 */
function cibaOf(clientId) {
  log.debug("Entering cibaOf().");
  const who = String(clientId == null ? '' : clientId).trim();
  const found = who ? (forClientId(who) || get(who)) : null;
  // What it registered is its OAuthClient's (#1579).
  const client = DomainClasses.OAuthClient.fromEntry(
    (found && found.fields) || {});
  const one = function (value) {
    return String(valuesOf(value)[0] || '').trim();
  };
  const mode = one(client.backchannelTokenDeliveryMode);
  log.debug("Leaving cibaOf(). " + (mode || 'none'));
  return {
    mode: ['poll', 'ping', 'push'].indexOf(mode) >= 0 ? mode : '',
    endpoint: one(client.backchannelClientNotificationEndpoint),
    signingAlg: one(client.backchannelAuthenticationRequestSigningAlg),
    userCode: one(client.backchannelUserCodeParameter).toUpperCase() ===
      'TRUE'
  };
}

// ---------------------------------------------------------------------------
// OPENID PROVIDER COMMANDS 1.0 (#151): `command_endpoint`, "MUST use the
// https scheme; MUST NOT include a fragment". STS-REG-0199.
// ---------------------------------------------------------------------------
/**
 * Checks a client's OpenID Provider Commands `command_endpoint`: https, with no
 * fragment.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function commandMetadataProblem(values) {
  log.debug("Entering commandMetadataProblem().");
  const endpoint = (values || {}).command_endpoint;
  if (endpoint !== undefined && endpoint !== null && endpoint !== '' &&
      !/^https:\/\/[^\s#]+$/i.test(String(endpoint))) {
    log.debug("Leaving commandMetadataProblem(). Not https.");
    return { errorCode: 'STS-REG-0199', error: 'invalid_client_metadata',
             member: 'command_endpoint',
             description: 'command_endpoint: must be an https URL with no ' +
                          'fragment (OpenID Provider Commands 1.0).' };
  }
  log.debug("Leaving commandMetadataProblem(). Nothing refused.");
  return null;
}

// The `command_endpoint` a client registered, or ''.
/**
 * Returns the command endpoint a client registered.
 *
 * @param clientId - the client id
 * @returns the endpoint, or ''
 */
function commandEndpointOf(clientId) {
  log.debug("Entering commandEndpointOf().");
  const who = String(clientId == null ? '' : clientId).trim();
  const found = who ? (forClientId(who) || get(who)) : null;
  const fields = (found && found.fields) || {};
  log.debug("Leaving commandEndpointOf().");
  return String(valuesOf(fields.oauthCommandEndpoint)[0] || '').trim();
}

// Every client in the ambient realm that registered a command endpoint:
// `[{ clientId, name, endpoint }]`.
/**
 * Lists every client in the ambient realm that registered a command endpoint.
 *
 * @returns each client's id, name and endpoint
 */
function commandClients() {
  log.debug("Entering commandClients().");
  const out = [];
  list().forEach(function (entry) {
    const fields = (entry && entry.fields) || {};
    const endpoint = String(valuesOf(fields.oauthCommandEndpoint)[0] || '')
      .trim();
    const clientId = String(valuesOf(fields.oauthClientId)[0] ||
                            entry.identifier || '').trim();
    if (endpoint && clientId) {
      out.push({ clientId: clientId,
                 name: String(valuesOf(fields.appName)[0] || clientId),
                 endpoint: endpoint });
    }
  });
  log.debug("Leaving commandClients(). " + out.length + ".");
  return out;
}

/**
 * The attribute each OpenID Connect subject registration member is stored in.
 */
const OIDC_SUBJECT_ATTRIBUTES = {
  subject_type: 'oauthSubjectType',
  sector_identifier_uri: 'oauthSectorIdentifierUri',
  token_endpoint_auth_signing_alg: 'oauthTokenEndpointAuthSigningAlg'
};

/**
 * Checks a client's subject members: `subject_type`, `sector_identifier_uri`,
 * and that a pairwise client without a sector URI has every redirect URI on one
 * host.
 *
 * @param values - the members, by registration name
 * @returns null, or the error code, error, member and description
 */
function oidcSubjectMetadataProblem(values) {
  log.debug("Entering oidcSubjectMetadataProblem().");
  const asked = values || {};
  const refusal = function (member, description) {
    log.debug("Entering refusal(). member=" + member);
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0167', error: 'invalid_client_metadata',
             member: member, description: member + ': ' + description };
  };
  const text = {};
  const members = Object.keys(OIDC_SUBJECT_ATTRIBUTES);
  for (let i = 0; i < members.length; i++) {
    const value = asked[members[i]];
    if (value !== undefined && value !== null &&
        !registrationTypeFits(members[i], value)) {
      log.debug("Leaving oidcSubjectMetadataProblem(). Not a string.");
      return refusal(members[i], 'must be a string.');
    }
    text[members[i]] = String(value || '').trim();
  }
  if (text.subject_type &&
      ['public', 'pairwise', 'ephemeral'].indexOf(text.subject_type) < 0) {
    log.debug("Leaving oidcSubjectMetadataProblem(). An unknown type.");
    return refusal('subject_type', '"' + text.subject_type + '" is not ' +
                   'one this service supports; subject_types_supported is ' +
                   '["public", "pairwise", "ephemeral"] (OIDC Core section ' +
                   '8; the Ephemeral Subject Identifier draft, #149).');
  }
  if (text.sector_identifier_uri) {
    let parsed = null;
    try {
      parsed = new URL(text.sector_identifier_uri);
    } catch (e) {
      log.debug("Caught in oidcSubjectMetadataProblem(): " +
                ((e && e.message) || e));
      // Not a URL; refused just below.
      parsed = null;
    }
    if (!parsed || parsed.protocol !== 'https:' || parsed.hash) {
      log.debug("Leaving oidcSubjectMetadataProblem(). Not an https URL.");
      return refusal('sector_identifier_uri', '"' +
                     text.sector_identifier_uri + '" is not an https URL ' +
                     'with no fragment (OIDC Core section 8.1 and Dynamic ' +
                     'Client Registration section 5).');
    }
  }
  if (text.subject_type === 'pairwise' && !text.sector_identifier_uri) {
    const hosts = {};
    valuesOf(asked.redirect_uris).forEach(function (uri) {
      try {
        hosts[new URL(String(uri)).host] = true;
      } catch (e) {
        log.debug("Caught in oidcSubjectMetadataProblem(): " +
                  ((e && e.message) || e));
        // Refused elsewhere for its shape; it names no host here.
      }
    });
    if (Object.keys(hosts).length > 1) {
      log.debug("Leaving oidcSubjectMetadataProblem(). Several hosts.");
      return refusal('sector_identifier_uri', 'a pairwise client whose ' +
                     'redirect_uris are on ' + Object.keys(hosts).length +
                     ' hosts (' + Object.keys(hosts).join(', ') + ') must ' +
                     'register a sector_identifier_uri: with none, the ' +
                     'sector is the one host they share (OIDC Core ' +
                     'section 8.1).');
    }
  }
  if (text.token_endpoint_auth_signing_alg) {
    const alg = text.token_endpoint_auth_signing_alg;
    const method = String(asked.token_endpoint_auth_method || '').trim();
    // Classical only while `keys.postQuantumSigning` is off (2026-10-23).
    const verifiable = helpers.offeredJwsAlgs(stsCrypto.JWS_SIGNING_ALGS);
    if (verifiable.indexOf(alg) < 0) {
      log.debug("Leaving oidcSubjectMetadataProblem(). Unknown algorithm.");
      return refusal('token_endpoint_auth_signing_alg', '"' + alg + '" is ' +
                     'not a JWS algorithm this service verifies (' +
                     verifiable.join(', ') + '); `none` is ' +
                     'never one (OIDC Core section 9).');
    }
    const hmac = /^HS/.test(alg);
    if ((method === 'client_secret_jwt' && !hmac) ||
        (method === 'private_key_jwt' && hmac)) {
      log.debug("Leaving oidcSubjectMetadataProblem(). The wrong family.");
      return refusal('token_endpoint_auth_signing_alg', '"' + alg + '" ' +
                     'cannot sign a ' + method + ' assertion: ' +
                     (hmac ? 'private_key_jwt is asymmetric'
                           : 'client_secret_jwt is an HMAC (HS256, HS384 ' +
                             'or HS512)') + '.');
    }
  }
  log.debug("Leaving oidcSubjectMetadataProblem(). Nothing refused.");
  return null;
}

// The same question about ONE attribute written through the console or
// `/admin-api`, with the entry's other attributes beside it. A CLEAR is never
// refused.
function oidcSubjectAttributeProblem(attribute, value, fields) {
  log.debug("Entering oidcSubjectAttributeProblem(). attribute=" + attribute);
  const member = Object.keys(OIDC_SUBJECT_ATTRIBUTES).filter(function (name) {
    return OIDC_SUBJECT_ATTRIBUTES[name] === attribute;
  })[0];
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!member || !text) {
    log.debug("Leaving oidcSubjectAttributeProblem(). Not asked.");
    return '';
  }
  const beside = fields || {};
  const values = {
    token_endpoint_auth_method:
      String(valuesOf(beside.oauthTokenEndpointAuthMethod)[0] || ''),
    redirect_uris: valuesOf(beside.oauthRedirectUri)
  };
  Object.keys(OIDC_SUBJECT_ATTRIBUTES).forEach(function (name) {
    const held = valuesOf(beside[OIDC_SUBJECT_ATTRIBUTES[name]])[0];
    values[name] = held === undefined ? '' : String(held);
  });
  values[member] = text;
  const problem = oidcSubjectMetadataProblem(values);
  log.debug("Leaving oidcSubjectAttributeProblem().");
  return problem
    ? problem.description.replace(problem.member,
                                  OIDC_SUBJECT_ATTRIBUTES[problem.member])
    : '';
}

// ---------------------------------------------------------------------------
// RFC 9126 SECTION 6: WHAT A CLIENT MAY REGISTER ABOUT PUSHING (2026-09-13).
//
// One member, a boolean, and the one check is that it IS one — a string
// "true" in a registration document is refused rather than read, because a
// client that thinks it registered a requirement and did not is a client whose
// authorization requests are quietly not held to it. Asked by the registration
// endpoint (`STS-REG-0120`, RFC 7591's invalid_client_metadata) and, for a
// console or `/admin-api` write, by `pushedAuthorizationAttributeProblem()`
// (`STS-REG-0121`).
// ---------------------------------------------------------------------------
/**
 * Checks a registration's `require_pushed_authorization_requests`: it must be a
 * boolean.
 *
 * @param values - the registration document
 * @returns null, or the error code, error, member and description
 */
function pushedAuthorizationMetadataProblem(values) {
  log.debug("Entering pushedAuthorizationMetadataProblem().");
  const asked = values || {};
  const value = asked.require_pushed_authorization_requests;
  if (value !== undefined && value !== null &&
      !registrationTypeFits('require_pushed_authorization_requests', value)) {
    log.debug("Leaving pushedAuthorizationMetadataProblem(). Not a boolean.");
    return { errorCode: 'STS-REG-0120', error: 'invalid_client_metadata',
             member: 'require_pushed_authorization_requests',
             description: 'require_pushed_authorization_requests must be ' +
               'true or false (RFC 9126 section 6), and this registration ' +
               'gives ' + JSON.stringify(value) + '.' };
  }
  log.debug("Leaving pushedAuthorizationMetadataProblem(). Nothing refused.");
  return null;
}

// The same question about the attribute, written through the console or
// `/admin-api`: TRUE or FALSE, the directory's spelling. A CLEAR is never
// refused.
/**
 * Checks the PAR requirement attribute, and the FAPI 2.0 HTTP Signatures one
 * (#178), written through the console or the API: TRUE or FALSE. A clear is
 * never refused.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @returns the refusal sentence, or ''
 */
function pushedAuthorizationAttributeProblem(attribute, value) {
  log.debug("Entering pushedAuthorizationAttributeProblem().");
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  // FAPI 2.0 HTTP Signatures' flag (#178) is the same grammar, asked here so
  // a write of it is refused for the same reason in the same two places.
  if ((attribute !== 'oauthRequirePushedAuthorizationRequests' &&
       attribute !== 'oauthHttpSignedRequests') || !text) {
    log.debug("Leaving pushedAuthorizationAttributeProblem(). Not asked.");
    return '';
  }
  if (['TRUE', 'FALSE'].indexOf(text.toUpperCase()) < 0) {
    log.debug("Leaving pushedAuthorizationAttributeProblem(). Not a boolean.");
    return attribute + ': "' + text + '" is not TRUE or FALSE.';
  }
  log.debug("Leaving pushedAuthorizationAttributeProblem(). Nothing refused.");
  return '';
}

// ---------------------------------------------------------------------------
// THE DELEGATION POLICY'S TWO GRAMMARS (#108): the flag is TRUE or FALSE, and
// a subject group is a DN. The two lists of identifiers take any string — an
// audience or an AppliesTo nobody registered is an ordinary target — so they
// are not checked here. STS-REG-0194. A CLEAR is never refused.
// ---------------------------------------------------------------------------
/**
 * Checks a delegation policy attribute written through the console or the API:
 * the flag is TRUE or FALSE and a subject group is a DN. A clear is never
 * refused.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @returns the refusal sentence, or ''
 */
// ---------------------------------------------------------------------------
// A REALM A SERVICE MAY OBTAIN S4U2SELF TICKETS FOR MUST BE ONE THIS REALM'S
// TRUSTS ACCEPT (#430 Phase 3), checked at the write: a trust holding an
// incoming key from it, or a transitive one whose namespace routes it
// (`kerberos/krb5_trusts.ts`'s acceptsRealm()). The register is required
// LAZILY — it is reached through the KDC, and a process with no Kerberos has
// no trusts, which refuses every value. STS-REG-0362. A clear is never
// refused.
// ---------------------------------------------------------------------------
/**
 * Checks a value of krb5S4uSelfRealm against the realm's trusts.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @returns the refusal sentence, or ''
 */
function kerberosTrustAttributeProblem(attribute, value) {
  log.debug("Entering kerberosTrustAttributeProblem(). " + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (attribute !== 'krb5S4uSelfRealm' || !text) {
    log.debug("Leaving kerberosTrustAttributeProblem(). Not checked here.");
    return '';
  }
  let accepted = false;
  try {
    accepted = !!require('../kerberos/krb5_trusts').acceptsRealm(text);
  } catch (e) {
    log.debug("Caught in kerberosTrustAttributeProblem(): " +
              ((e && e.message) || e));
    accepted = false;
  }
  log.debug("Leaving kerberosTrustAttributeProblem(). " + accepted);
  return accepted ? '' : attribute + ': "' + text + '" is not a Kerberos ' +
    'realm this realm\'s trusts accept tickets from. Add a trust holding an ' +
    'incoming key from it (ou=kerberosTrusts), or one a transitive trust ' +
    'routes, first.';
}

function delegationAttributeProblem(attribute, value) {
  log.debug("Entering delegationAttributeProblem(). attribute=" + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!text) {
    log.debug("Leaving delegationAttributeProblem(). A clear.");
    return '';
  }
  if ((attribute === 'appNotDelegated' ||
       attribute === 'krb5TrustedForDelegation') &&
      ['TRUE', 'FALSE'].indexOf(text.toUpperCase()) < 0) {
    log.debug("Leaving delegationAttributeProblem(). Not a boolean.");
    return attribute + ': "' + text + '" is not TRUE or FALSE.';
  }
  if ((attribute === 'appDelegationSemantics' ||
       attribute === 'appDefaultDelegationSemantics') &&
      DELEGATION_SEMANTICS.indexOf(text.toLowerCase()) < 0) {
    log.debug("Leaving delegationAttributeProblem(). Not a semantics.");
    return attribute + ': "' + text + '" is not delegation or ' +
           'impersonation.';
  }
  if ((attribute === 'appDelegationSubjectGroup' ||
       attribute === 'appMayAct') &&
      !/^[A-Za-z][A-Za-z0-9-]*=[^,]+(,\s*[A-Za-z][A-Za-z0-9-]*=[^,]+)*$/
        .test(text)) {
    log.debug("Leaving delegationAttributeProblem(). Not a DN.");
    return attribute + ': "' + text + '" is not a DN. Name the ' +
           (attribute === 'appMayAct' ? 'delegate' : 'group') + ' by ' +
           'its distinguished name.';
  }
  log.debug("Leaving delegationAttributeProblem(). Nothing refused.");
  return '';
}

// ---------------------------------------------------------------------------
// AN APPLICATION MAY NOT NAME ITSELF IN ITS OWN DELEGATION LISTS (#459, rcbj
// 2026-10-06). `appAllowedToDelegateTo` and `appAllowedToActOnBehalfOf` name
// the OTHER party of a delegation — the target an intermediary may obtain a
// token for, the intermediary a target accepts — and an application acting
// for somebody towards itself is not a delegation at all: it is the
// application's own token, which needs no entry here. A value naming the
// entry it is on is therefore always a mistake, and it is refused where it is
// written rather than left to read as a permission it does not grant.
//
// WHAT "ITSELF" MEANS is what `delegation_policy.ts`'s resolution would turn
// the value back into this entry by: its `appIdentifier`, any identifier it
// answers to in any family (`identifiersOf()` — a client_id, an entityID, an
// SPN …), and an audience it registered (`oauthAudience`, which
// `forAudience()` resolves). Compared EXACTLY, as every one of those lookups
// compares — an identifier here is case-sensitive.
//
// BOTH MODES and every console and API door: `updateApplication()`'s `add`
// and `set` (so `set-attribute` and `update-fields` too) and
// `createApplication()`. An `ldapmodify` is not policed, as for every other
// attribute here (`ldap/CLAUDE.md`), and READS ARE NOT FILTERED: a
// self-reference written that way grants nothing, since the policy's question
// is always about two different parties, so hiding it would only hide what
// the entry holds. STS-REG-0335.
//
// `appMayAct` TOO (#461): the one party this application names as its
// delegate, by DN. Naming its own entry is meaningless — a token about it
// would say it may act for itself — so it is refused by the same code. Its
// value is a DN and is compared as LDAP compares one (case, and the spaces
// after a comma, do not matter) with the entry's DN, or, at a create, with
// the DN the entry is about to be given (`cn=<labelFor()>,` the container).
// ---------------------------------------------------------------------------
/**
 * The attributes whose values name another application of the realm, and
 * may not name the application they are on (#459). The console's field grid
 * offers an application search on each.
 */
const APPLICATION_REFERENCE_ATTRIBUTES = ['appAllowedToDelegateTo',
                                          'appAllowedToActOnBehalfOf'];

/**
 * The list attributes the console's field grid offers a search on (#459),
 * and what each searches: the realm's applications for the two lists of
 * identifiers, its groups for `appDelegationSubjectGroup`, whose values are
 * group DNs. One table, so the console and this module cannot disagree
 * about which cells have one.
 */
//
// `parties` (#461) is `appMayAct`'s: ONE person or application, by the DN of
// its entry, searched as either kind and chosen to REPLACE the one value.
const FIELD_SEARCHES = {
  appAllowedToDelegateTo: 'applications',
  appAllowedToActOnBehalfOf: 'applications',
  appDelegationSubjectGroup: 'groups',
  appMayAct: 'parties'
};

/**
 * A DN as LDAP compares one, near enough for an equality between two DNs
 * this directory wrote: lower case, no spaces around a comma.
 *
 * @param dn - the DN
 * @returns the comparable form
 */
function comparableDn(dn) {
  log.debug("Entering comparableDn().");
  log.debug("Leaving comparableDn().");
  return String(dn || '').trim().toLowerCase().replace(/\s*,\s*/g, ',');
}

/**
 * Checks that a value of `appAllowedToDelegateTo`,
 * `appAllowedToActOnBehalfOf` or `appMayAct` does not name the application
 * it is written on.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @param identifier - the application's identifier
 * @param fields - the application's fields (what it answers to)
 * @param entryDn - optional; the entry's DN, where it has one already
 * @returns the refusal sentence, or ''
 */
function selfReferenceProblem(attribute, value, identifier, fields,
                              entryDn) {
  log.debug("Entering selfReferenceProblem(). attribute=" + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (attribute === 'appMayAct' && text) {
    const container = containerDn();
    const ownDns = [entryDn || '',
                    container ? 'cn=' + labelFor(identifier) + ',' +
                                container : '']
      .filter(function (one) { return !!one; })
      .map(comparableDn);
    if (ownDns.indexOf(comparableDn(text)) < 0) {
      log.debug("Leaving selfReferenceProblem(). Another party.");
      return '';
    }
    log.debug("Leaving selfReferenceProblem(). appMayAct names itself.");
    return attribute + ': "' + text + '" is this application\'s own entry. ' +
           'It names the OTHER party that may act for it, and an ' +
           'application acting for itself is not a delegation.';
  }
  if (APPLICATION_REFERENCE_ATTRIBUTES.indexOf(attribute) < 0 || !text) {
    log.debug("Leaving selfReferenceProblem(). Not asked.");
    return '';
  }
  const own = [String(identifier || '').trim()];
  identifiersOf(fields || {}).forEach(function (row) {
    row.values.forEach(function (one) {
      own.push(String(one).trim());
    });
  });
  valuesOf((fields || {}).oauthAudience).forEach(function (one) {
    own.push(String(one).trim());
  });
  if (own.indexOf(text) < 0) {
    log.debug("Leaving selfReferenceProblem(). Another application.");
    return '';
  }
  log.debug("Leaving selfReferenceProblem(). It names itself.");
  return attribute + ': "' + text + '" names this application itself. ' +
         'It lists the OTHER applications of a delegation, and an ' +
         'application acting towards itself is not one.';
}

// ---------------------------------------------------------------------------
// RFC 8705: WHAT A CLIENT MAY REGISTER ABOUT ITS CERTIFICATE (2026-09-13).
//
// Section 2.1.2's five subject parameters, of which a `tls_client_auth` client
// uses "exactly one", and section 3.4's
// `tls_client_certificate_bound_access_tokens`. **AT MOST ONE, NOT EXACTLY
// ONE**, and that is a decision rather than a leniency: a client with none is
// authenticated here by a certificate this realm issued to THIS application
// (the implicit mapping `client_auth.js` argues), so none is a registration
// with a meaning. Two is a client that does not know which subject it will
// present, and the check it would get is "any of these", which the RFC does
// not describe — so it is refused rather than chosen between.
//
// The grammar of each value is `certificate_subject.js`'s, so a spelling the
// verifier cannot match is refused where it is written.
//
//   STS-REG-0130  a value is not what its member says it is
//   STS-REG-0131  more than one subject parameter
//   STS-REG-0132  the section 3.4 flag is not a boolean
//
// and the console's and `/admin-api`'s writes of the attributes, through
// `mtlsAttributeProblem()`: 0134 for a value, 0135 for a second parameter and
// 0136 for a flag that is not TRUE or FALSE. 0133 is the registration
// endpoint's — a client asking for bound tokens from a service whose main port
// is not TLS — and is decided in `oauth-oidc/oauth2.ts`, which knows the port.
// ---------------------------------------------------------------------------
/**
 * The attributes the five RFC 8705 subject parameters are stored in, in member
 * order.
 */
const TLS_SUBJECT_ATTRIBUTES = certificateSubject.MEMBER_NAMES.map(
  function (member) {
    return certificateSubject.MEMBERS[member].attribute;
  });
/**
 * The attribute RFC 8705 section 3.4's
 * `tls_client_certificate_bound_access_tokens` is stored in.
 */
const TLS_BOUND_TOKENS_ATTRIBUTE =
  'oauthTlsClientCertificateBoundAccessTokens';

/**
 * Checks a registration's RFC 8705 members: at most one of the five subject
 * parameters, each in its member's grammar, and a boolean bound-tokens flag.
 *
 * @param values - the registration document
 * @returns null, or the error code, error, member and description
 */
function mtlsMetadataProblem(values) {
  log.debug("Entering mtlsMetadataProblem().");
  const asked = values || {};
  const present = certificateSubject.MEMBER_NAMES.filter(function (member) {
    return asked[member] !== undefined && asked[member] !== null;
  });
  for (let i = 0; i < present.length; i++) {
    const said = certificateSubject.valueProblem(present[i], asked[present[i]]);
    if (said) {
      log.debug("Leaving mtlsMetadataProblem(). A value.");
      return { errorCode: 'STS-REG-0130', error: 'invalid_client_metadata',
               member: present[i], description: 'RFC 8705 section 2.1.2: ' +
                 said };
    }
  }
  if (present.length > 1) {
    log.debug("Leaving mtlsMetadataProblem(). More than one.");
    return { errorCode: 'STS-REG-0131', error: 'invalid_client_metadata',
             member: present[1],
             description: 'RFC 8705 section 2.1.2: a client uses exactly ' +
               'one certificate subject parameter, and this registration ' +
               'gives ' + present.length + ' (' + present.join(', ') + '). ' +
               'Register the one subject the certificate will carry.' };
  }
  const flag = asked.tls_client_certificate_bound_access_tokens;
  if (flag !== undefined && flag !== null &&
      !registrationTypeFits('tls_client_certificate_bound_access_tokens',
                            flag)) {
    log.debug("Leaving mtlsMetadataProblem(). Not a boolean.");
    return { errorCode: 'STS-REG-0132', error: 'invalid_client_metadata',
             member: 'tls_client_certificate_bound_access_tokens',
             description: 'tls_client_certificate_bound_access_tokens must ' +
               'be true or false (RFC 8705 section 3.4), and this ' +
               'registration gives ' + JSON.stringify(flag) + '.' };
  }
  log.debug("Leaving mtlsMetadataProblem(). Nothing refused.");
  return null;
}

// The same questions about an attribute written through the console or
// `/admin-api`, read against what the entry already holds. A CLEAR is never
// refused, and a SET of the parameter already held replaces it — only a
// DIFFERENT second parameter is refused, with the one to take off named.
// Answers `{ code, message }` or null.
/**
 * Checks an RFC 8705 attribute written through the console or the API against
 * what the entry already holds; only a different second subject parameter is
 * refused. A clear is never refused.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @param fields - the entry's current fields
 * @returns the error code and message, or null
 */
function mtlsAttributeProblem(attribute, value, fields) {
  log.debug("Entering mtlsAttributeProblem(). attribute=" + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!text) {
    log.debug("Leaving mtlsAttributeProblem(). Not asked.");
    return null;
  }
  if (attribute === TLS_BOUND_TOKENS_ATTRIBUTE) {
    if (['TRUE', 'FALSE'].indexOf(text.toUpperCase()) < 0) {
      log.debug("Leaving mtlsAttributeProblem(). Not a boolean.");
      return { code: 'STS-REG-0136',
               message: attribute + ': "' + text + '" is not TRUE or FALSE.' };
    }
    log.debug("Leaving mtlsAttributeProblem(). A usable flag.");
    return null;
  }
  const index = TLS_SUBJECT_ATTRIBUTES.indexOf(attribute);
  if (index < 0) {
    log.debug("Leaving mtlsAttributeProblem(). Not an RFC 8705 attribute.");
    return null;
  }
  const member = certificateSubject.MEMBER_NAMES[index];
  const said = certificateSubject.valueProblem(member, text);
  if (said) {
    log.debug("Leaving mtlsAttributeProblem(). A value.");
    return { code: 'STS-REG-0134',
             message: attribute + ': ' + said.replace(member + ' ', '') };
  }
  const beside = fields || {};
  const other = TLS_SUBJECT_ATTRIBUTES.filter(function (name) {
    return name !== attribute && valuesOf(beside[name]).some(function (one) {
      return String(one).trim() !== '';
    });
  })[0];
  if (other) {
    log.debug("Leaving mtlsAttributeProblem(). A second parameter.");
    return { code: 'STS-REG-0135',
             message: attribute + ': this application already registers ' +
               other + ', and RFC 8705 section 2.1.2 gives a client exactly ' +
               'one certificate subject parameter. Clear ' + other +
               ' first.' };
  }
  log.debug("Leaving mtlsAttributeProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// GNAP MUTUAL TLS: WHICH TRUST MODEL A CLIENT'S CERTIFICATE IS HELD TO (#107,
// 2026-09-23).
//
// The realm's `gnap.mtlsTrust` (`auto` asks `mode.requiresPkiForGnapMtls()`)
// and an entry's `gnapMtlsTrust`, combined in ONE place so the proof, the
// grant engine and the write door below cannot disagree about which is in
// force. The combination is the stricter of the two: an operator may hold one
// client to a PKI in a realm that pins, and no client may pin itself in a
// realm that requires a PKI — that would be a client choosing to be checked
// less, which is not a client's choice. `gnap/gnap_proof.ts` argues the two
// models.
//
//   STS-REG-0195  gnapMtlsTrust is neither pki nor pinned
//   STS-REG-0196  gnapMtlsTrust=pinned in a realm whose setting is pki
// ---------------------------------------------------------------------------
const GNAP_MTLS_TRUSTS = ['pki', 'pinned'];

function gnapRealmMtlsTrust() {
  log.debug("Entering gnapRealmMtlsTrust().");
  const set = String(config.value('gnap.mtlsTrust') || 'auto');
  if (GNAP_MTLS_TRUSTS.indexOf(set) >= 0) {
    log.debug("Leaving gnapRealmMtlsTrust(). " + set);
    return set;
  }
  log.debug("Leaving gnapRealmMtlsTrust(). auto.");
  return mode.requiresPkiForGnapMtls() ? 'pki' : 'pinned';
}

// `fields` is an entry's fields (or null for a caller with no entry yet).
// Answers `{ trust, realm, entry }`, `entry` being what the entry asked for
// ('' for nothing, or a value that is not honoured).
/**
 * Returns how a GNAP client's mutual-TLS key is trusted: `pki` when the realm
 * or the entry says so, else `pinned`.
 *
 * @param fields - the entry's fields, or null for a caller with no entry yet
 * @returns the trust model, the realm's setting and what the entry asked for
 */
function gnapMtlsTrustFor(fields) {
  log.debug("Entering gnapMtlsTrustFor().");
  const realm = gnapRealmMtlsTrust();
  const asked = String(valuesOf((fields || {}).gnapMtlsTrust)[0] || '')
    .trim().toLowerCase();
  const trust = realm === 'pki' || asked === 'pki' ? 'pki' : 'pinned';
  log.debug("Leaving gnapMtlsTrustFor(). " + trust);
  return { trust: trust, realm: realm, entry: asked };
}

// The write door's question about `gnapMtlsTrust`. A clear is never refused.
// Answers `{ code, message }` or null.
/**
 * Checks `gnapMtlsTrust` written through the console or the API: `pki` or
 * `pinned`, and never `pinned` in a realm whose setting is `pki`. A clear is
 * never refused.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @returns the error code and message, or null
 */
function gnapMtlsTrustProblem(attribute, value) {
  log.debug("Entering gnapMtlsTrustProblem(). attribute=" + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (attribute !== 'gnapMtlsTrust' || !text) {
    log.debug("Leaving gnapMtlsTrustProblem(). Not asked.");
    return null;
  }
  if (GNAP_MTLS_TRUSTS.indexOf(text) < 0) {
    log.debug("Leaving gnapMtlsTrustProblem(). Not a trust model.");
    return { code: 'STS-REG-0195',
             message: 'gnapMtlsTrust: "' + text + '" is not pki or pinned.' };
  }
  if (text === 'pinned' && gnapRealmMtlsTrust() === 'pki') {
    log.debug("Leaving gnapMtlsTrustProblem(). Weaker than the realm.");
    return { code: 'STS-REG-0196',
             message: 'gnapMtlsTrust: this realm holds every GNAP key ' +
               'proved by mutual TLS to a PKI (gnap.mtlsTrust resolves to ' +
               'pki), and an application may make that stricter for itself, ' +
               'never weaker. A pinned certificate cannot be revoked or ' +
               'rotated at a certificate authority (RFC 9635 section 11.4).' };
  }
  log.debug("Leaving gnapMtlsTrustProblem(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// RFC 9396: WHAT AN ENTRY MAY SAY ABOUT authorization_details (2026-09-13).
//
// This module owns what a value of its attributes may be, for the introspection
// check's reason, so the TYPE DEFINITION a resource writes is read here — and
// `oauth-oidc/authorization_details.ts` reads it back through
// `authorizationDetailsTypeOf()` rather than parsing it a second way.
//
//   a type name                    1 to 512 printable characters with no
//                                  space; `openid_credential` is OpenID4VCI's
//                                  and is built in, so no entry may declare it
//   a definition                   the name alone, or a JSON object of `type`
//                                  (required), `description` (a string),
//                                  `locations` (absolute URIs, no fragment)
//                                  and `schema` (a JSON Schema that COMPILES) —
//                                  and, since #432 phase 4, the CATALOGUE
//                                  members below — nothing else, so a misspelt
//                                  member is refused rather than ignored
//   authorization_details_types    a client's registration member: an array of
//                                  type names
//
// THE ACCESS-TYPE CATALOGUE (#432 phase 4, 2026-10-03). RFC 9396's
// authorization detail grew out of GNAP's access right (RFC 9635 section 8),
// and the two share their five common fields, so ONE declaration on the
// resource application serves both protocols: `oauth-oidc/
// authorization_details.ts` reads it for RAR at the OAuth endpoints and
// `gnap/gnap_rights.ts` for GNAP access rights. The declaring application
// OWNS the type — the resource server a token carrying it is for. The members
// a definition may add, each optional:
//
//   actions, datatypes,            the values a right of this type may name in
//   privileges                     that common field (absent: any)
//   required                       member names a right of this type must carry
//   interaction                    `always`, `default` or `never`, and
//   consentActions                 the actions that force consent — for
//                                  GNAP, rules of the issuance policy (#432
//                                  phase 6, `gnap/gnap_approval.ts`) that
//                                  replaced gnapSkipInteraction's switch
//   acr                            the authentication level a right of this
//                                  type needs — GNAP's approval page steps
//                                  the person up to it (#432 phase 6)
//   bearer                         false: a token carrying the type must be
//                                  sender-constrained (absent: no rule of its
//                                  own, the client's and the realm's apply)
//   maxLifetimeS                   the longest a token carrying it may live
//   derivableFrom                  types a right of this type may be DERIVED
//                                  from at RFC 9767 section 4 (rcbj's
//                                  decision 3)
//   introspectionClaims            the person's claims the owning resource
//                                  server is told at introspection
//   limits                         a JSON Schema (a SUBSET, below) a right's
//                                  `limits` member must meet; a type that
//                                  declares none refuses `limits` (phase 5
//                                  uses it)
//
// AND, SINCE #564 (application-scoped fine-grained authorization), the two
// members that say how a detail of the type reaches the owning application's
// XACML policy — read by `xacml/fga_map.ts`'s `mappingOf()`, required
// LAZILY and only for a definition that carries one of them, so a definition
// without either reads exactly as before:
//
//   xacml                          rows of member path -> attributeId,
//                                  category, dataType, single or bag:
//                                  AuthZEN's catalogue grammar, its
//                                  reserved-identifier refusal shared rather
//                                  than copied (`xacml/xacml_attribute_rows
//                                  .ts`), so a detail can never forge a
//                                  trusted attribute
//   notForPolicy                   member paths deliberately NOT mapped
//
// The five common data fields need neither: a built-in row maps each.
// ---------------------------------------------------------------------------
/**
 * The RFC 9396 authorization details types this service defines itself.
 * `agent_transaction` (#3028) is the payment an agent asks a person to
 * approve, read by `agent_approvals.ts` and taken only in a token exchange.
 */
const AUTHORIZATION_DETAILS_BUILT_IN = ['openid_credential',
                                        'agent_transaction'];

// THE DEFINITION'S MEMBERS ARE THE MODEL'S (#1579): `models/gnap/gnap.tsp`'s
// `AccessTypeDefinition`, each with its citation, in the order a refusal
// lists them. What each member MEANS is checked below, because a list's
// grammar, a member naming another and a sentence a console shows are not
// shapes.
const ACCESS_TYPE_DEFINITION = ModelTables.file('gnap.json').members
  .find(function (set) {
    return set.id === 'access-type-definition';
  });

const AUTHORIZATION_DETAILS_DEFINITION_MEMBERS =
  ACCESS_TYPE_DEFINITION.list.map(function (member) {
    return member.name;
  });

// The three values `interaction` may take (#432 phase 4; enforced by phase
// 6), the model's: `always` asks the resource owner whatever the client is,
// `never` lets a client that may skip the page skip it, `default` leaves it
// to the client.
const ACCESS_TYPE_INTERACTIONS = ACCESS_TYPE_DEFINITION.list
  .find(function (member) {
    return member.name === 'interaction';
  }).values;

// The members an introspection response already carries, which no type may
// name as a claim to add beside them: RFC 7662 section 2.2's, RFC 9767
// section 3.3's and the ones this service adds (`act`, `format`,
// `instance_id`, `authorization_details`, `acr`, `device_id`, and — #432
// phase 5 — `grant_id`, the grant a token's limits are counted against).
const INTROSPECTION_RESERVED = ['active', 'access', 'iss', 'sub', 'aud', 'exp',
                                'iat', 'nbf', 'jti', 'flags', 'key', 'label',
                                'act', 'instance_id', 'format', 'scope',
                                'client_id', 'username', 'token_type', 'cnf',
                                'authorization_details', 'acr', 'auth_time',
                                'device_id', 'may_act', 'status', 'grant_id'];

// The JSON Schema keywords a `limits` schema may use (#432 phase 4). A
// SUBSET, because a limit is a number, a currency, a count, a receiver, an
// interval or a window, and every one of those is a typed member with
// bounds: no `$ref` (nothing is fetched), no combinators (`anyOf` and the
// rest make a schema whose meaning nobody can read off the approval page),
// no conditionals. Every other keyword is refused when the definition is
// written, so a limit's shape is always one a person can be shown.
const LIMITS_SCHEMA_KEYWORDS = ['type', 'properties', 'required',
                                'additionalProperties', 'items', 'enum',
                                'const', 'minimum', 'maximum',
                                'exclusiveMinimum', 'exclusiveMaximum',
                                'multipleOf', 'minLength', 'maxLength',
                                'pattern', 'format', 'minItems', 'maxItems',
                                'uniqueItems', 'description', 'title'];
const LIMITS_SCHEMA_TYPES = ['object', 'string', 'number', 'integer',
                             'boolean', 'array'];

// The longest maxLifetimeS a type may declare: a year, past which "maximum"
// says nothing a token lifetime setting does not.
const ACCESS_TYPE_MAX_LIFETIME_S = CommonProperties.ACCESS_TYPE_MAX_LIFETIME_S;

// The largest definition an entry may hold: a schema is data a person wrote,
// and every authorization request carrying the type compiles it once.
const AUTHORIZATION_DETAILS_DEFINITION_MAX =
  CommonProperties.AUTHORIZATION_DETAILS_DEFINITION_MAX;

let authorizationDetailsAjv = null;

// One Ajv for every definition this process reads, made on first use so that a
// process that never meets a rich authorization request never loads it. Not
// strict, because a schema is somebody else's document and Ajv's strict mode
// refuses keywords that are merely unusual; the draft is 2020-12.
function authorizationDetailsSchemaCompiler() {
  log.debug("Entering authorizationDetailsSchemaCompiler().");
  if (!authorizationDetailsAjv) {
    // `any`: both are CommonJS modules whose declared types are ES defaults.
    const Ajv2020 = /** @type {any} */ (require('ajv/dist/2020'));
    authorizationDetailsAjv = new Ajv2020({ strict: false, allErrors: false,
                                            coerceTypes: false });
    /** @type {any} */ (require('ajv-formats'))(authorizationDetailsAjv);
  }
  log.debug("Leaving authorizationDetailsSchemaCompiler().");
  return authorizationDetailsAjv;
}

// A type NAME, as a sentence naming what is wrong, or ''.
/**
 * Checks one RFC 9396 type name.
 *
 * @param value - the type name
 * @returns the refusal sentence, or ''
 */
function authorizationDetailsTypeNameProblem(value) {
  log.debug("Entering authorizationDetailsTypeNameProblem().");
  const text = typeof value === 'string' ? value : '';
  if (!text) {
    log.debug("Leaving authorizationDetailsTypeNameProblem(). Empty.");
    return 'a type is not a non-empty string';
  }
  if (text.length > 512 || !/^[\x21-\x7e]+$/.test(text)) {
    log.debug("Leaving authorizationDetailsTypeNameProblem(). Shape.");
    return '"' + text.slice(0, 80) + '" is not a type name: 1 to 512 ' +
           'printable ASCII characters with no space';
  }
  log.debug("Leaving authorizationDetailsTypeNameProblem().");
  return '';
}

// One `oauthAuthorizationDetailsType` value read as a definition:
// `{ type, description, locations, schema, validate, problem }`. `problem` is ''
// for a usable one; `validate` is the compiled schema, or null where there is
// none. NEVER throws.
/**
 * Reads one `oauthAuthorizationDetailsType` value as a definition: a bare type
 * name, or a JSON object of `type`, `description`, `locations` and a JSON
 * Schema that compiles. Never throws.
 *
 * @param value - the attribute value
 * @returns the type, description, locations, schema, the compiled validator (or
 *   null) and `problem` ('' when usable)
 */
function authorizationDetailsTypeOf(value) {
  log.debug("Entering authorizationDetailsTypeOf().");
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  const out = { type: '', description: '', locations: [], schema: null,
                validate: null, problem: '',
                // WHAT A WRITE WOULD REFUSE TODAY (#2220): '' or the
                // sentence. Never a refusal here — see
                // `accessTypeWriteProblem()`.
                schemaProblem: '',
                // THE CATALOGUE (#432 phase 4): null or [] where the
                // definition says nothing — see the block's header.
                actions: null, datatypes: null, privileges: null,
                required: [], interaction: 'default', consentActions: [],
                bearer: null, maxLifetimeS: null, acr: '',
                derivableFrom: [], introspectionClaims: [], limits: null,
                validateLimits: null,
                // FINE-GRAINED AUTHORIZATION (#564): the type's rows and
                // the members it deliberately leaves out, and the
                // definition object itself, which `fga_map.ts` digests.
                xacml: [], notForPolicy: [], source: null };
  if (!text) {
    out.problem = 'the definition is empty';
    log.debug("Leaving authorizationDetailsTypeOf(). Empty.");
    return out;
  }
  if (text.length > AUTHORIZATION_DETAILS_DEFINITION_MAX) {
    out.problem = 'the definition is ' + text.length + ' characters, and at ' +
      'most ' + AUTHORIZATION_DETAILS_DEFINITION_MAX + ' are stored';
    log.debug("Leaving authorizationDetailsTypeOf(). Too long.");
    return out;
  }
  let definition = null;
  if (text.charAt(0) === '{') {
    try {
      definition = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in authorizationDetailsTypeOf(): " +
                ((e && e.message) || e));
      out.problem = 'the definition starts with "{" and is not readable ' +
                    'JSON: ' + e.message;
      log.debug("Leaving authorizationDetailsTypeOf(). Not JSON.");
      return out;
    }
  } else {
    definition = { type: text };
  }
  if (!definition || typeof definition !== 'object' ||
      Array.isArray(definition)) {
    out.problem = 'the definition is not a JSON object';
    log.debug("Leaving authorizationDetailsTypeOf(). Not an object.");
    return out;
  }
  const stray = Object.keys(definition).filter(function (name) {
    return AUTHORIZATION_DETAILS_DEFINITION_MEMBERS.indexOf(name) < 0;
  });
  if (stray.length) {
    out.problem = 'the definition carries ' + stray.join(', ') + ', and a ' +
      'definition holds only ' +
      AUTHORIZATION_DETAILS_DEFINITION_MEMBERS.join(', ');
    log.debug("Leaving authorizationDetailsTypeOf(). A stray member.");
    return out;
  }
  const nameProblem = authorizationDetailsTypeNameProblem(definition.type);
  if (nameProblem) {
    out.problem = nameProblem;
    log.debug("Leaving authorizationDetailsTypeOf(). The type name.");
    return out;
  }
  out.type = definition.type;
  if (AUTHORIZATION_DETAILS_BUILT_IN.indexOf(out.type) >= 0) {
    out.problem = '"' + out.type + '" is OpenID4VCI\'s type, which this ' +
      'service understands itself and no application may declare';
    log.debug("Leaving authorizationDetailsTypeOf(). Built in.");
    return out;
  }
  if (definition.description !== undefined &&
      typeof definition.description !== 'string') {
    out.problem = 'description must be a string';
    log.debug("Leaving authorizationDetailsTypeOf(). description.");
    return out;
  }
  out.description = definition.description || '';
  if (definition.locations !== undefined) {
    if (!Array.isArray(definition.locations)) {
      out.problem = 'locations must be an array of absolute URIs';
      log.debug("Leaving authorizationDetailsTypeOf(). locations.");
      return out;
    }
    for (let i = 0; i < definition.locations.length; i++) {
      const location = authorizationDetailsLocationProblem(
        definition.locations[i]);
      if (location) {
        out.problem = 'locations: ' + location;
        log.debug("Leaving authorizationDetailsTypeOf(). A location.");
        return out;
      }
    }
    out.locations = definition.locations.slice(0);
  }
  if (definition.schema !== undefined) {
    if (!definition.schema || typeof definition.schema !== 'object' ||
        Array.isArray(definition.schema)) {
      out.problem = 'schema must be a JSON Schema object';
      log.debug("Leaving authorizationDetailsTypeOf(). schema shape.");
      return out;
    }
    try {
      out.validate = authorizationDetailsSchemaCompiler()
        .compile(definition.schema);
    } catch (e) {
      log.debug("Caught in authorizationDetailsTypeOf(): " +
                ((e && e.message) || e));
      out.problem = 'schema does not compile as a JSON Schema: ' + e.message;
      log.debug("Leaving authorizationDetailsTypeOf(). schema compile.");
      return out;
    }
    out.schema = definition.schema;
  }
  const catalogue = accessTypeCatalogueProblem(definition, out);
  if (catalogue) {
    out.problem = catalogue;
    log.debug("Leaving authorizationDetailsTypeOf(). A catalogue member.");
    return out;
  }
  if (definition.xacml !== undefined ||
      definition.notForPolicy !== undefined) {
    // Lazily: the mapping is a library over the XACML engine's model, and
    // this module is required long before the XACML family — and only a
    // definition that asks for it pays for loading it.
    const mapping = require('../xacml/fga_map').mappingOf(definition);
    if (mapping.problem) {
      out.problem = mapping.problem;
      log.debug("Leaving authorizationDetailsTypeOf(). The FGA mapping.");
      return out;
    }
    out.xacml = mapping.xacml;
    out.notForPolicy = mapping.notForPolicy;
  }
  out.source = definition;
  out.schemaProblem = accessTypeWriteProblem(definition);
  log.debug("Leaving authorizationDetailsTypeOf(). " + out.type + ".");
  return out;
}

// ---------------------------------------------------------------------------
// WHAT A WRITE HOLDS A DEFINITION TO, AND A READ DOES NOT (#2220, ASVS 5.0.0
// 1.3.12).
//
// A definition's `schema` is compiled by Ajv and run against every
// authorization_details a client sends, and JSON Schema's `pattern` is a
// JavaScript regular expression: one of the exponential shape is a request
// that holds the event loop. So a WRITE holds the main `schema` to the
// keyword subset its `limits` schema already uses (LIMITS_SCHEMA_KEYWORDS —
// no `$ref`, no combinators, no conditionals, nothing whose meaning a
// person cannot read off the page) and every `pattern` in either schema to
// `common/pattern_safety.js`'s bound: at most ACCESS_TYPE_PATTERN_MAX
// characters, no backreference, no quantified group that is itself
// quantified or an alternation, compiling with the `u` flag Ajv uses.
//
// **A DEFINITION STORED BEFORE #2220 KEEPS WORKING** (backwards
// compatibility): `authorizationDetailsTypeOf()` answers it as usable, with
// the sentence in `schemaProblem`, so requests are validated against it as
// they were. Only `authorizationDetailsAttributeProblem()` refuses —
// STS-REG-0374, at a create, an add, or a set of a value the entry does not
// already hold — and the console's Access types tab and /admin/mode's
// `access-type-schemas` row show every stored one that fails.
// ---------------------------------------------------------------------------
const ACCESS_TYPE_PATTERN_MAX = CommonProperties.ACCESS_TYPE_PATTERN_MAX;

// Every `pattern` keyword of a schema in the subset, each held to the bound.
// As a sentence naming the path, or ''.
function schemaPatternProblem(node, path, depth) {
  log.debug("Entering schemaPatternProblem(). " + path);
  if (!node || typeof node !== 'object' || Array.isArray(node) ||
      depth > 8) {
    log.debug("Leaving schemaPatternProblem(). Not a schema.");
    return '';
  }
  if (node.pattern !== undefined) {
    const pattern = String(node.pattern);
    const PatternSafety = require('./pattern_safety');
    let problem = PatternSafety.problem(pattern, ACCESS_TYPE_PATTERN_MAX);
    if (!problem) {
      try {
        new RegExp(pattern, 'u');
      } catch (e) {
        log.debug("Caught in schemaPatternProblem(): " +
                  ((e && e.message) || e));
        problem = 'it does not compile: ' + e.message;
      }
    }
    if (problem) {
      log.debug("Leaving schemaPatternProblem(). Refused.");
      return path + '.pattern "' + pattern.slice(0, 80) + '" is refused: ' +
        problem;
    }
  }
  const inner = [];
  if (node.properties && typeof node.properties === 'object') {
    Object.keys(node.properties).forEach(function (name) {
      inner.push([node.properties[name], path + '.properties.' + name]);
    });
  }
  if (node.items !== undefined) {
    inner.push([node.items, path + '.items']);
  }
  for (let i = 0; i < inner.length; i++) {
    const found = schemaPatternProblem(inner[i][0], inner[i][1], depth + 1);
    if (found) {
      log.debug("Leaving schemaPatternProblem(). Below.");
      return found;
    }
  }
  log.debug("Leaving schemaPatternProblem().");
  return '';
}

/**
 * Says what a write would refuse today of a definition that reads (#2220):
 * a main `schema` outside the keyword subset of a `limits` schema, or a
 * `pattern` in either that `common/pattern_safety.js` refuses.
 *
 * @param definition - the definition object, already read as usable
 * @returns the sentence, or '' when a write accepts it
 */
function accessTypeWriteProblem(definition) {
  log.debug("Entering accessTypeWriteProblem().");
  if (definition.schema !== undefined) {
    const shape = limitsSchemaProblem(definition.schema, 'schema', 0,
                                      'a type\'s schema');
    if (shape) {
      log.debug("Leaving accessTypeWriteProblem(). The schema's keywords.");
      return shape;
    }
    const pattern = schemaPatternProblem(definition.schema, 'schema', 0);
    if (pattern) {
      log.debug("Leaving accessTypeWriteProblem(). A schema pattern.");
      return pattern;
    }
  }
  if (definition.limits !== undefined) {
    const pattern = schemaPatternProblem(definition.limits, 'limits', 0);
    if (pattern) {
      log.debug("Leaving accessTypeWriteProblem(). A limits pattern.");
      return pattern;
    }
  }
  log.debug("Leaving accessTypeWriteProblem().");
  return '';
}

// A list member of a definition: an array of distinct non-empty printable
// strings, at most 256 of them. As a sentence, or ''.
function accessTypeListProblem(name, value) {
  log.debug("Entering accessTypeListProblem(). " + name);
  if (!Array.isArray(value)) {
    log.debug("Leaving accessTypeListProblem(). Not an array.");
    return name + ' must be an array of strings';
  }
  if (value.length > 256) {
    log.debug("Leaving accessTypeListProblem(). Too many.");
    return name + ' lists ' + value.length + ' values, and at most 256 are ' +
      'kept';
  }
  for (let i = 0; i < value.length; i++) {
    const one = value[i];
    if (typeof one !== 'string' || !one || one.length > 512 ||
        /[\u0000-\u001f\u007f]/.test(one)) {
      log.debug("Leaving accessTypeListProblem(). A value.");
      return name + '[' + i + '] is not a non-empty string of at most 512 ' +
        'characters with no control character';
    }
    if (value.indexOf(one) !== i) {
      log.debug("Leaving accessTypeListProblem(). Repeated.");
      return name + ' names "' + one.slice(0, 80) + '" twice';
    }
  }
  log.debug("Leaving accessTypeListProblem().");
  return '';
}

// A `limits` schema held to the SUBSET (LIMITS_SCHEMA_KEYWORDS), walked
// node by node: `properties` and `items` are schemas again, every other
// keyword is a value. As a sentence naming the path, or ''.
function limitsSchemaProblem(node, path, depth, noun) {
  log.debug("Entering limitsSchemaProblem(). " + path);
  // Which schema the sentence names (#2220): a `limits` schema, or the
  // definition's own, which a write holds to the same subset.
  const kind = noun || 'a limits schema';
  if (depth > 8) {
    log.debug("Leaving limitsSchemaProblem(). Too deep.");
    return path + ' nests more than eight schemas deep';
  }
  if (!node || typeof node !== 'object' || Array.isArray(node)) {
    log.debug("Leaving limitsSchemaProblem(). Not an object.");
    return path + ' is not a schema object';
  }
  const keys = Object.keys(node);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    if (LIMITS_SCHEMA_KEYWORDS.indexOf(key) < 0) {
      log.debug("Leaving limitsSchemaProblem(). " + key + ".");
      return path + ' uses "' + key.slice(0, 60) + '", and ' + kind +
        ' may use only ' + LIMITS_SCHEMA_KEYWORDS.join(', ');
    }
  }
  if (node.type !== undefined) {
    const types = Array.isArray(node.type) ? node.type : [node.type];
    if (!types.length || types.some(function (one) {
      return LIMITS_SCHEMA_TYPES.indexOf(one) < 0;
    })) {
      log.debug("Leaving limitsSchemaProblem(). type.");
      return path + '.type must be one or more of ' +
        LIMITS_SCHEMA_TYPES.join(', ');
    }
  }
  if (node.properties !== undefined) {
    if (!node.properties || typeof node.properties !== 'object' ||
        Array.isArray(node.properties)) {
      log.debug("Leaving limitsSchemaProblem(). properties.");
      return path + '.properties must be an object of schemas';
    }
    const names = Object.keys(node.properties);
    for (let j = 0; j < names.length; j++) {
      const inner = limitsSchemaProblem(node.properties[names[j]],
                                        path + '.properties.' + names[j],
                                        depth + 1, kind);
      if (inner) {
        log.debug("Leaving limitsSchemaProblem(). A property.");
        return inner;
      }
    }
  }
  if (node.items !== undefined) {
    const items = limitsSchemaProblem(node.items, path + '.items', depth + 1,
                                      kind);
    if (items) {
      log.debug("Leaving limitsSchemaProblem(). items.");
      return items;
    }
  }
  if (node.additionalProperties !== undefined &&
      typeof node.additionalProperties !== 'boolean') {
    log.debug("Leaving limitsSchemaProblem(). additionalProperties.");
    return path + '.additionalProperties must be true or false (a schema ' +
      'there is outside the subset)';
  }
  if (node.required !== undefined &&
      accessTypeListProblem(path + '.required', node.required)) {
    log.debug("Leaving limitsSchemaProblem(). required.");
    return accessTypeListProblem(path + '.required', node.required);
  }
  log.debug("Leaving limitsSchemaProblem().");
  return '';
}

// ---------------------------------------------------------------------------
// THE CATALOGUE MEMBERS OF ONE DEFINITION (#432 phase 4), read onto `out`.
// As a sentence, or '' for a usable definition. Every member is optional;
// what is checked is that a member present means one thing and only one.
// ---------------------------------------------------------------------------
function accessTypeCatalogueProblem(definition, out) {
  log.debug("Entering accessTypeCatalogueProblem().");
  const lists = ['actions', 'datatypes', 'privileges', 'required',
                 'consentActions', 'derivableFrom', 'introspectionClaims'];
  for (let i = 0; i < lists.length; i++) {
    const name = lists[i];
    if (definition[name] === undefined) {
      continue;
    }
    const problem = accessTypeListProblem(name, definition[name]);
    if (problem) {
      log.debug("Leaving accessTypeCatalogueProblem(). " + name + ".");
      return problem;
    }
    out[name] = definition[name].slice(0);
  }
  if (out.required.indexOf('type') >= 0) {
    log.debug("Leaving accessTypeCatalogueProblem(). required type.");
    return 'required need not name "type", which every right carries';
  }
  if (out.actions && out.consentActions.some(function (one) {
    return out.actions.indexOf(one) < 0;
  })) {
    log.debug("Leaving accessTypeCatalogueProblem(). consentActions.");
    return 'consentActions names an action the type does not list in ' +
      'actions';
  }
  for (let j = 0; j < out.derivableFrom.length; j++) {
    const name = authorizationDetailsTypeNameProblem(out.derivableFrom[j]);
    if (name) {
      log.debug("Leaving accessTypeCatalogueProblem(). derivableFrom.");
      return 'derivableFrom: ' + name;
    }
    if (out.derivableFrom[j] === out.type) {
      log.debug("Leaving accessTypeCatalogueProblem(). derivableFrom self.");
      return 'derivableFrom names the type itself, and a right of a type ' +
        'is derivable from its own type only as a subset, which needs no ' +
        'declaration';
    }
  }
  for (let k = 0; k < out.introspectionClaims.length; k++) {
    const claim = out.introspectionClaims[k];
    if (!/^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/.test(claim)) {
      log.debug("Leaving accessTypeCatalogueProblem(). A claim name.");
      return 'introspectionClaims: "' + claim.slice(0, 80) + '" is not a ' +
        'claim name';
    }
    if (INTROSPECTION_RESERVED.indexOf(claim) >= 0) {
      log.debug("Leaving accessTypeCatalogueProblem(). A reserved claim.");
      return 'introspectionClaims: "' + claim + '" is a member every ' +
        'introspection response already carries or reserves';
    }
  }
  if (definition.interaction !== undefined) {
    if (ACCESS_TYPE_INTERACTIONS.indexOf(definition.interaction) < 0) {
      log.debug("Leaving accessTypeCatalogueProblem(). interaction.");
      return 'interaction must be one of ' +
        ACCESS_TYPE_INTERACTIONS.join(', ');
    }
    out.interaction = definition.interaction;
  }
  if (definition.bearer !== undefined) {
    if (typeof definition.bearer !== 'boolean') {
      log.debug("Leaving accessTypeCatalogueProblem(). bearer.");
      return 'bearer must be true or false';
    }
    out.bearer = definition.bearer;
  }
  if (definition.maxLifetimeS !== undefined) {
    const life = definition.maxLifetimeS;
    if (typeof life !== 'number' || !Number.isInteger(life) || life < 1 ||
        life > ACCESS_TYPE_MAX_LIFETIME_S) {
      log.debug("Leaving accessTypeCatalogueProblem(). maxLifetimeS.");
      return 'maxLifetimeS must be a whole number of seconds from 1 to ' +
        ACCESS_TYPE_MAX_LIFETIME_S;
    }
    out.maxLifetimeS = life;
  }
  if (definition.acr !== undefined) {
    if (typeof definition.acr !== 'string' ||
        !/^[\x21-\x7e]{1,256}$/.test(definition.acr)) {
      log.debug("Leaving accessTypeCatalogueProblem(). acr.");
      return 'acr must be one authentication context class reference, 1 ' +
        'to 256 printable characters with no space';
    }
    out.acr = definition.acr;
  }
  if (definition.limits !== undefined) {
    const shape = limitsSchemaProblem(definition.limits, 'limits', 0);
    if (shape) {
      log.debug("Leaving accessTypeCatalogueProblem(). limits.");
      return shape;
    }
    try {
      out.validateLimits = authorizationDetailsSchemaCompiler()
        .compile(definition.limits);
    } catch (e) {
      log.debug("Caught in accessTypeCatalogueProblem(): " +
                ((e && e.message) || e));
      log.debug("Leaving accessTypeCatalogueProblem(). limits compile.");
      return 'limits does not compile as a JSON Schema: ' + e.message;
    }
    out.limits = definition.limits;
  }
  log.debug("Leaving accessTypeCatalogueProblem().");
  return '';
}

// One location, as RFC 9396 section 2.2 describes one: an absolute URI with no
// fragment. As a sentence, or ''.
/**
 * Checks one RFC 9396 location: an absolute URI with no fragment.
 *
 * @param value - the location
 * @returns the refusal sentence, or ''
 */
function authorizationDetailsLocationProblem(value) {
  log.debug("Entering authorizationDetailsLocationProblem().");
  if (typeof value !== 'string' || !value) {
    log.debug("Leaving authorizationDetailsLocationProblem(). Not a string.");
    return 'a location is not a non-empty string';
  }
  let parsed = null;
  try {
    parsed = new URL(value);
  } catch (e) {
    log.debug("Caught in authorizationDetailsLocationProblem(): " +
              ((e && e.message) || e));
    log.debug("Leaving authorizationDetailsLocationProblem(). Not a URI.");
    return '"' + value.slice(0, 200) + '" is not an absolute URI';
  }
  if (parsed.hash || value.indexOf('#') >= 0) {
    log.debug("Leaving authorizationDetailsLocationProblem(). A fragment.");
    return '"' + value.slice(0, 200) + '" carries a fragment';
  }
  log.debug("Leaving authorizationDetailsLocationProblem().");
  return '';
}

// A registration's `authorization_details_types`, as an RFC 7591 refusal or
// null (`STS-REG-0110`).
/**
 * Checks a registration's `authorization_details_types`: an array of type
 * names.
 *
 * @param values - the registration document
 * @returns null, or the error code, error, member and description
 */
function authorizationDetailsMetadataProblem(values) {
  log.debug("Entering authorizationDetailsMetadataProblem().");
  const asked = values || {};
  const types = asked.authorization_details_types;
  if (types === undefined || types === null) {
    log.debug("Leaving authorizationDetailsMetadataProblem(). Not asked.");
    return null;
  }
  const refusal = function (description) {
    log.debug("Entering refusal().");
    log.debug("Leaving refusal().");
    return { errorCode: 'STS-REG-0110', error: 'invalid_client_metadata',
             member: 'authorization_details_types',
             description: 'authorization_details_types: ' + description };
  };
  if (!registrationTypeFits('authorization_details_types', types)) {
    log.debug("Leaving authorizationDetailsMetadataProblem(). Not an array.");
    return refusal('must be an array of type names (RFC 9396 section 10).');
  }
  for (let i = 0; i < types.length; i++) {
    const problem = authorizationDetailsTypeNameProblem(types[i]);
    if (problem) {
      log.debug("Leaving authorizationDetailsMetadataProblem(). A name.");
      return refusal(problem + '.');
    }
  }
  log.debug("Leaving authorizationDetailsMetadataProblem(). Nothing refused.");
  return null;
}

// The same questions about ONE attribute value written through the console or
// `/admin-api`: a type name for a client's list (`STS-REG-0111`), a definition
// for a resource's (`STS-REG-0112`). As `{ code, message }`, or null. A CLEAR
// is never refused.
/**
 * Checks an authorization details attribute written through the console or the
 * API: a type name for a client's list, a definition for a resource's. A clear
 * is never refused.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @param held - optional; the values the entry already holds, which are
 *   not held to what only a write checks (#2220)
 * @returns the error code and message, or null
 */
function authorizationDetailsAttributeProblem(attribute, value, held) {
  log.debug("Entering authorizationDetailsAttributeProblem(). attribute=" +
            attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!text) {
    log.debug("Leaving authorizationDetailsAttributeProblem(). A clear.");
    return null;
  }
  if (attribute === 'oauthAuthorizationDetailsTypes') {
    const problem = authorizationDetailsTypeNameProblem(text);
    log.debug("Leaving authorizationDetailsAttributeProblem(). A name.");
    return problem ? { code: 'STS-REG-0111',
                       message: attribute + ': ' + problem + '.' } : null;
  }
  if (attribute === 'oauthAuthorizationDetailsType') {
    const definition = authorizationDetailsTypeOf(text);
    if (definition.problem) {
      log.debug("Leaving authorizationDetailsAttributeProblem(). Not a " +
                "definition.");
      return { code: 'STS-REG-0112',
               message: attribute + ': ' + definition.problem + '.' };
    }
    // #2220: what a write holds a definition to and a read does not. A
    // value the entry already holds is not refused, so a definition stored
    // before the rule survives a save that sends it back unchanged.
    const already = (held || []).some(function (one) {
      return String(one == null ? '' : one).trim() === text;
    });
    if (definition.schemaProblem && !already) {
      log.debug("Leaving authorizationDetailsAttributeProblem(). Outside " +
                "what a write accepts.");
      return { code: 'STS-REG-0374',
               message: attribute + ': ' + definition.schemaProblem + '.' };
    }
    log.debug("Leaving authorizationDetailsAttributeProblem(). A definition.");
    return null;
  }
  log.debug("Leaving authorizationDetailsAttributeProblem(). Not asked.");
  return null;
}

// FINE-GRAINED AUTHORIZATION'S COVERAGE AT THE WRITE (#564, P3): a type
// definition written to an application whose `appFgaEnforced` is TRUE must
// leave no member path uncovered (`xacml/fga_map.ts`'s `uncovered()`).
// `fga_map.ts` is required LAZILY and only for an enforcing application —
// the arrangement `authorizationDetailsTypeOf()` takes for the mapping
// grammar — so nothing reaches for it unless an administrator switched
// enforcement on, which no process without the console (the parent
// project's in-process Kerberos jobs among them) ever does; and it is a pure
// library that registers nothing and fills no slot, so loading it here
// moves nothing. The lifecycle's slot (`setFgaLifecycle()`) is not the
// door for this: the question is about a definition, not a policy.
/**
 * Refuses a type definition that would be uncovered on an application that
 * enforces fine-grained authorization.
 *
 * @param fields - the application entry's fields as they stand
 * @param value - the definition being written
 * @returns the sentence naming the uncovered paths, or ''
 */
function fgaCoverageProblem(fields, value) {
  log.debug("Entering fgaCoverageProblem().");
  const enforced = String(valuesOf((fields || {}).appFgaEnforced)[0] || '')
    .toUpperCase() === 'TRUE';
  if (!enforced) {
    log.debug("Leaving fgaCoverageProblem(). Not enforced.");
    return '';
  }
  const definition = authorizationDetailsTypeOf(value);
  if (definition.problem) {
    // Refused by the STS-REG-0112 check above, which runs first.
    log.debug("Leaving fgaCoverageProblem(). Not a definition.");
    return '';
  }
  const paths = require('../xacml/fga_map').uncovered(definition);
  log.debug("Leaving fgaCoverageProblem(). " + paths.length + " uncovered.");
  return paths.length
    ? 'oauthAuthorizationDetailsType: this application enforces ' +
      'fine-grained authorization, and the type "' + definition.type +
      '" would leave ' + paths.join(', ') + ' neither mapped (xacml) nor ' +
      'listed in notForPolicy, so every detail carrying one would be ' +
      'refused. Map each, list it in notForPolicy, or close the schema ' +
      '(additionalProperties: false) where "*" is shown — or switch ' +
      'enforcement off first.'
    : '';
}

// AN AUTHZEN CATALOGUE ROW (#563), checked by the catalogue's own grammar —
// the one place a row is read, so the write and every request read it alike.
// A clear is never refused; the identifier list of `appAuthzenApplication`
// is any non-empty value, as `appAllowedToDelegateTo`'s is.
/**
 * Checks an AuthZEN catalogue row written through the console or the API.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @returns the error code and message, or null
 */
function authzenAttributeProblem(attribute, value) {
  log.debug("Entering authzenAttributeProblem(). attribute=" + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (attribute !== 'authzenAttribute' || !text) {
    log.debug("Leaving authzenAttributeProblem(). Not asked.");
    return null;
  }
  // Lazily: the catalogue is a library over the engine's model and this
  // module is required long before the XACML family.
  const catalogue = require('../authzen/authzen_catalogue');
  // Before the grammar: its sentences can quote the value, and a quoted
  // code in a 400 body is sent (#3020, #1426).
  const coded = catalogue.operatorCodeProblem(text);
  if (coded) {
    log.debug("Leaving authzenAttributeProblem(). An operator code.");
    return { code: 'STS-AUTHZEN-0172', message: attribute + ': ' + coded +
             '.' };
  }
  const parsed = catalogue.parse(text);
  log.debug("Leaving authzenAttributeProblem(). " +
            (parsed.row ? 'A row.' : parsed.code));
  return parsed.row ? null
    : { code: parsed.code, message: attribute + ': ' + parsed.problem + '.' };
}

// ---------------------------------------------------------------------------
// RFC 9470: WHAT A RESOURCE MAY REQUIRE (2026-09-13).
//
// The grammar of the two attributes, here because this module owns them (the
// rule `authorizationDetailsTypeOf()` keeps). `oauth-oidc/step_up.ts` holds
// the same acr pattern for what arrives in a request, and cannot be required
// from here without `common/` reaching into a protocol directory, so the
// pattern is repeated and `tests/rfc9470_step_up.js` holds the two equal.
// ---------------------------------------------------------------------------
const STEP_UP_ACR_VALUE = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;

const STEP_UP_MAX_AGE_LIMIT = CommonProperties.STEP_UP_MAX_AGE_LIMIT;

// One attribute value written through the console or `/admin-api`, as
// `{ code, message }` or null. A CLEAR is never refused.
/**
 * Checks an RFC 9470 step-up attribute written through the console or the API:
 * well-formed acr values, or a bounded max age in seconds. A clear is never
 * refused.
 *
 * @param attribute - the attribute's name
 * @param value - the value written
 * @returns the error code and message, or null
 */
function stepUpAttributeProblem(attribute, value) {
  log.debug("Entering stepUpAttributeProblem(). attribute=" + attribute);
  const text = String(value === undefined || value === null ? '' : value)
    .trim();
  if (!text) {
    log.debug("Leaving stepUpAttributeProblem(). A clear.");
    return null;
  }
  if (attribute === 'oauthStepUpAcrValues') {
    const bad = text.split(/\s+/).filter(function (one) {
      return !STEP_UP_ACR_VALUE.test(one);
    });
    log.debug("Leaving stepUpAttributeProblem(). acr values.");
    return bad.length
      ? { code: 'STS-REG-0140',
          message: attribute + ': ' + bad.map(function (one) {
            return JSON.stringify(one.slice(0, 60));
          }).join(', ') + ' cannot be an acr value. A value is printable ' +
          'ASCII with no double quote or backslash, because it is repeated ' +
          'in a WWW-Authenticate challenge (RFC 9470 section 3).' }
      : null;
  }
  if (attribute === 'oauthStepUpMaxAge') {
    const ok = /^\d{1,9}$/.test(text) && Number(text) <= STEP_UP_MAX_AGE_LIMIT;
    log.debug("Leaving stepUpAttributeProblem(). max age.");
    return ok ? null
      : { code: 'STS-REG-0141',
          message: attribute + ': "' + text.slice(0, 60) + '" is not a ' +
          'whole number of seconds between 0 and ' + STEP_UP_MAX_AGE_LIMIT +
          '.' };
  }
  log.debug("Leaving stepUpAttributeProblem(). Not asked.");
  return null;
}

// What an entry requires, in `step_up.js`'s shape. A value an `ldapmodify`
// left that the grammar refuses is dropped with a warning rather than
// enforced: a requirement no token could meet would lock the resource with
// nothing on its page to say why.
/**
 * Returns what an application requires of a token's authentication (RFC 9470),
 * in `step_up.js`'s shape; a stored value the grammar refuses is dropped with a
 * warning.
 *
 * @param entry - the application's view
 * @returns the acr values, the max age (or null) and whether anything is
 *   required
 */
function stepUpRequirementOf(entry) {
  log.debug("Entering stepUpRequirementOf().");
  const fields = (entry && entry.fields) || {};
  const acrText = String(valuesOf(fields.oauthStepUpAcrValues)[0] || '');
  const acrValues = [];
  acrText.split(/\s+/).forEach(function (one) {
    if (!one) {
      return;
    }
    if (!STEP_UP_ACR_VALUE.test(one)) {
      log.warn(errorCodes.tag('STS-OAUTH-0508') + 'applications: "' +
               (entry && entry.identifier) + '" holds ' +
               JSON.stringify(one.slice(0, 60)) + ' in oauthStepUpAcrValues, ' +
               'which cannot be an acr value; it is ignored.');
      return;
    }
    if (acrValues.indexOf(one) < 0) {
      acrValues.push(one);
    }
  });
  const ageText = String(valuesOf(fields.oauthStepUpMaxAge)[0] || '').trim();
  let maxAge = null;
  if (ageText) {
    if (/^\d{1,9}$/.test(ageText) &&
        Number(ageText) <= STEP_UP_MAX_AGE_LIMIT) {
      maxAge = Number(ageText);
    } else {
      log.warn(errorCodes.tag('STS-OAUTH-0508') + 'applications: "' +
               (entry && entry.identifier) + '" holds "' +
               ageText.slice(0, 60) + '" in oauthStepUpMaxAge, which is not ' +
               'a whole number of seconds; it is ignored.');
    }
  }
  log.debug("Leaving stepUpRequirementOf().");
  return { acrValues: acrValues, maxAge: maxAge,
           present: acrValues.length > 0 || maxAge !== null };
}

// WHETHER AN ACCESS TOKEN'S `aud` NAMES THIS ENTRY AS A RESOURCE: its
// identifier, an `oauthClientId`, an `oauthAudience`, or its permission base
// URI normalised on both sides — the four spellings `accessTokenPlan()`
// addresses a token to an application by, and the ones RFC 9701's
// "intended for" check in `introspection_jwt.js` reads.
/**
 * Says whether an access token's `aud` names an application as a resource: its
 * identifier, a client id, an audience, or its permission base URI.
 *
 * @param entry - the application's view
 * @param aud - the token's `aud`, a string or a list
 * @returns true when one of them matches
 */
function audienceNamesEntry(entry, aud) {
  log.debug("Entering audienceNamesEntry().");
  if (!entry) {
    log.debug("Leaving audienceNamesEntry(). No entry.");
    return false;
  }
  const fields = entry.fields || {};
  const audiences = (Array.isArray(aud) ? aud : [aud])
    .filter(function (one) {
      return one !== undefined && one !== null && String(one) !== '';
    }).map(String);
  const names = [String(entry.identifier)]
    .concat(valuesOf(fields.oauthClientId).map(String))
    .concat(valuesOf(fields.oauthAudience).map(String));
  const base = permissionBaseOf(valuesOf(fields.oauthPermissionBaseUri)[0] ||
                                '');
  const named = audiences.some(function (one) {
    return names.indexOf(one) >= 0 ||
           (!!base && permissionBaseOf(one) === base);
  });
  log.debug("Leaving audienceNamesEntry(). " + named);
  return named;
}

/**
 * Validates the fields a create was given against the published schema.
 *
 * An empty value is skipped. An unknown, derived, or repeated single-valued
 * attribute is refused, as is a value its attribute's own check refuses.
 *
 * @param value - the fields, by attribute name
 * @returns `ok` and the normalised fields, or `ok: false` with `errors`
 */
function normaliseFields(value) {
  log.debug("Entering normaliseFields().");
  const asked = (value && typeof value === 'object') ? value : {};
  const errors = [];
  const fields = {};
  // The condition the FIRST refusal was for, which is the one a caller shows
  // first — see errorCodes.mark() on the result at the foot.
  let code = '';
  Object.keys(asked).forEach(function (name) {
    const values = valuesOf(asked[name]);
    if (!values.length) {
      // An empty box is not a value and is not an error either. Every field on
      // the create form is optional, so most of them arrive empty on every
      // post.
      return;
    }
    const row = ATTRIBUTE_BY_NAME[name];
    if (!row) {
      errors.push('"' + name + '" is not in the published schema. GET ' +
                  '/admin/ldap/applications lists every attribute an entry ' +
                  'may carry; adding one that is not there means adding a ' +
                  'row to models/directory/application.tsp, not writing it through this.');
      code = code || 'STS-REG-0006';
      return;
    }
    // oauthConfidential is derived from the method and is not editable
    // (#466). A create may still state TRUE or FALSE when that is the
    // determination, the same way a seed may state oauthScope. The
    // agreement is checked in createApplication(), which knows the method
    // this create will infer. A bad token is refused here.
    if (!row.editable && name !== 'oauthConfidential') {
      errors.push('"' + name + '" cannot be given here. It is DERIVED — what ' +
                  'has happened to this application rather than what it may ' +
                  'do — and an entry created with one would be asserting a ' +
                  'past it does not have. It is accumulated by the protocol ' +
                  'endpoints as they accept this identifier.');
      code = code || 'STS-REG-0007';
      return;
    }
    if (row.kind !== 'multi' && values.length > 1) {
      errors.push('"' + name + '" holds ONE value and ' + values.length + ' ' +
                  'were given. It is single-valued in the published schema, ' +
                  'so the alternative to refusing this is keeping one of ' +
                  'them and discarding the rest silently.');
      code = code || 'STS-REG-0008';
      return;
    }
    if (name === 'oauthConfidential') {
      const stated = statedConfidential(values[0]);
      if (!stated) {
        errors.push(confidentialDisagreement(values[0], 'FALSE'));
        code = code || 'STS-REG-0363';
        return;
      }
      fields[name] = stated;
      return;
    }
    // THE ONE VALUE CHECK ON THIS WALK, and it is here rather than left to
    // updateApplication() because a create goes through this function and not
    // through that one. An entry created with a home page nothing may link to
    // would sit there looking configured while /portal/applications drew it
    // greyed out, which is the silent half-success this whole function exists
    // to refuse.
    //
    // THE PERMISSION ATTRIBUTES, CHECKED HERE AS WELL AS IN
    // updateApplication() (2026-09-13). A create never reached that function,
    // so a create carrying `oauthPermission` wrote names no `scope` could carry
    // and duplicates `permissionsOf()` lists twice — which an RFC 9728 import,
    // which creates an entry WITH its permissions, would have done for any
    // document naming an unusable scope. The same rules and the same codes as
    // the update: the base absolute, each name a scope token, no name twice,
    // no operator error code in the name or the description (#1426), and no
    // permission on an entry with no base to identify it by.
    // UNDER THE REALM'S XML RSA FLOOR (#2404): a create registers a key on
    // a NEW entry, so only the exempt list admits a small one; a digest
    // grandfathered for another partner does not (the review's S4).
    if (XML_SIGNER_ATTRIBUTES.indexOf(name) >= 0) {
      const weak = values.map(function (one) {
        return stsCrypto.xmlRsaFloorRegistrationProblem(
          samlCertificateBase64(one));
      }).filter(Boolean)[0];
      if (weak) {
        errors.push('"' + name + '" is refused: ' + weak + '.');
        code = code || 'STS-KEYS-0256';
        return;
      }
    }
    if (name === 'oauthPermissionBaseUri') {
      const problem = permissionBaseProblem(values[0]);
      if (problem) {
        errors.push(problem);
        code = code || 'STS-REG-0012';
        return;
      }
    }
    if (name === 'oauthPermission') {
      const names = {};
      const permissionProblems = [];
      values.forEach(function (one) {
        const parsed = parsePermissionValue(one);
        // Before the name check: its illegal-token sentence quotes the
        // name, and a quoted code in a 400 body is sent (#1426).
        const coded = permissionOperatorCodeProblem(parsed.name,
                                                    parsed.description);
        if (coded) {
          permissionProblems.push(coded);
          code = code || 'STS-REG-0367';
          return;
        }
        const problem = permissionNameProblem(parsed.name);
        if (problem) {
          permissionProblems.push(problem);
          code = code || 'STS-REG-0013';
        } else if (names[parsed.name]) {
          permissionProblems.push('The permission "' + parsed.name + '" is ' +
                                  'given twice. A permission has one ' +
                                  'description, so give it once.');
          code = code || 'STS-REG-0014';
        }
        names[parsed.name] = true;
      });
      if (!permissionProblems.length &&
          !permissionBaseOf(valuesOf(asked.oauthPermissionBaseUri)[0])) {
        permissionProblems.push('A permission is named by the base URI ' +
                                'followed by its name, and this create ' +
                                'carries no `oauthPermissionBaseUri` — give ' +
                                'one with the permissions.');
        code = code || 'STS-REG-0015';
      }
      if (permissionProblems.length) {
        permissionProblems.forEach(function (one) { errors.push(one); });
        return;
      }
    }
    // A GATED PERMISSION MUST BE ONE THIS CREATE DEFINES (#303), for the
    // update's reason below.
    if (name === 'oauthRoleGatedPermission') {
      const defined = valuesOf(asked.oauthPermission).map(function (one) {
        return parsePermissionValue(one).name;
      });
      const undefinedHere = values.filter(function (one) {
        return defined.indexOf(String(one)) < 0;
      });
      if (undefinedHere.length) {
        errors.push(roleGatedProblem(undefinedHere[0]));
        code = code || 'STS-REG-0090';
        return;
      }
    }
    if (name === 'oauthResourceMetadata' ||
        name === 'oauthResourceMetadataUrl') {
      const problem = name === 'oauthResourceMetadata'
        ? resourceMetadataProblem(values[0])
        : resourceMetadataUrlProblem(values[0]);
      if (problem) {
        errors.push(problem);
        code = code || 'STS-REG-0089';
        return;
      }
    }
    if (name === 'appHomePageUrl') {
      const problem = homePageProblem(values[0]);
      if (problem) {
        errors.push(problem);
        code = code || 'STS-REG-0011';
        return;
      }
    }
    if (name === 'oauthInitiateLoginUri' && values[0]) {
      const problem = initiateLoginUriProblem(values[0]);
      if (problem) {
        errors.push(problem);
        code = code || 'STS-REG-0188';
        return;
      }
    }
    if (CLIENT_DISPLAY_ATTRIBUTES.indexOf(name) >= 0 && values[0]) {
      const problem = clientDisplayUriProblem(name, values[0]);
      if (problem) {
        errors.push(problem);
        code = code || 'STS-REG-0365';
        return;
      }
    }
    if (name === 'gnapOwnerLookupUri') {
      const problem = ownerLookupUriProblem(values[0]);
      if (problem) {
        errors.push(problem);
        code = code || 'STS-REG-0334';
        return;
      }
    }
    // The addresses, every value, because a create adds every one of them.
    if (ADDRESS_ATTRIBUTES[name]) {
      const addressProblems = values.map(function (one) {
        return addressProblem(name, one);
      }).filter(function (one) {
        return !!one;
      });
      if (addressProblems.length) {
        addressProblems.forEach(function (one) { errors.push(one); });
        code = code || 'STS-REG-0071';
        return;
      }
      // Back-Channel Logout section 2.2's scheme (#123). A create naming no
      // method and carrying no credential declares `none` (the method
      // createApplication() writes for it).
      if (name === 'oauthBackchannelLogoutUri') {
        const method = String(
          valuesOf(asked.oauthTokenEndpointAuthMethod)[0] || '');
        const schemeProblem = backchannelSchemeProblem(values[0],
          method === 'none' ||
          (!method && !asked.oauthClientSecret && !asked.oauthJwks &&
           !asked.oauthJwksUri));
        if (schemeProblem) {
          errors.push(schemeProblem.description);
          code = code || schemeProblem.errorCode;
          return;
        }
      }
      // Front-Channel Logout section 2, against the create's redirect URIs.
      if (name === 'oauthFrontchannelLogoutUri') {
        const originProblem = frontchannelOriginProblem(values[0],
                                                        asked.oauthRedirectUri);
        if (originProblem) {
          errors.push(originProblem);
          code = code || 'STS-REG-0171';
          return;
        }
      }
    }
    // The CORS origins, every value, and STORED NORMALISED — see
    // corsOriginWriteProblem(). A create with one value that is not an origin
    // is refused whole rather than written with the rest.
    if (name === 'appCorsOrigin') {
      const originProblems = values.map(corsOriginWriteProblem)
                                   .filter(function (one) {
        return !!one;
      });
      if (originProblems.length) {
        originProblems.forEach(function (one) { errors.push(one); });
        code = code || 'STS-REG-0150';
        return;
      }
      fields[name] = values.map(validation.normaliseOrigin)
                           .filter(function (one, index, all) {
        return all.indexOf(one) === index;
      });
      return;
    }
    // #706: a response type STORED in the console's word order, as the CORS
    // origins above are stored normalised. The closed set is checked by
    // createApplication() after this walk.
    if (name === 'oauthResponseType' ||
        name === 'oauthAllowedTokenResponseTypes') {
      fields[name] = values.map(canonicalResponseType)
                           .filter(function (one, index, all) {
        return one !== '' && all.indexOf(one) === index;
      });
      return;
    }
    // #110: a declared scope is a scope token, the rule oauthGlobalConsent
    // has, for its reason — a value that is not one can never be asked for.
    if (name === 'oauthAllowedScope') {
      const scopeProblems = values.map(scopeTokenProblem)
                                  .filter(function (one) {
        return !!one;
      });
      if (scopeProblems.length) {
        scopeProblems.forEach(function (one) { errors.push(one); });
        code = code || 'STS-REG-0172';
        return;
      }
    }
    if (name === 'ssfAllowedEvents') {
      const problems = values.map(ssfAllowedEventProblem)
                             .filter(function (one) {
        return !!one;
      });
      if (problems.length) {
        problems.forEach(function (one) { errors.push(one); });
        code = code || 'STS-REG-0053';
        return;
      }
    }
    // RFC 9701's three, read against the create's OTHER two, because a create
    // may carry the `enc` and the `alg` together and the rule is about the
    // pair.
    const introspectionProblem = introspectionAttributeProblem(name,
                                                               values[0],
                                                               asked);
    if (introspectionProblem) {
      errors.push(introspectionProblem);
      code = code || 'STS-REG-0073';
      return;
    }
    // RFC 9101's five, every value — a create may carry several request URIs.
    const requestObjectProblems = values.map(function (one) {
      return requestObjectAttributeProblem(name, one, asked);
    }).filter(function (one) {
      return !!one;
    });
    if (requestObjectProblems.length) {
      requestObjectProblems.forEach(function (one) { errors.push(one); });
      code = code || 'STS-REG-0101';
      return;
    }
    // The delegation policy's two grammars (#108), every value.
    const delegationProblems = values.map(function (one) {
      return delegationAttributeProblem(name, one);
    }).filter(function (one) {
      return !!one;
    });
    if (delegationProblems.length) {
      delegationProblems.forEach(function (one) { errors.push(one); });
      code = code || 'STS-REG-0194';
      return;
    }
    // The realms a service may obtain S4U2Self tickets for (#430), every
    // value, against this realm's trusts.
    const trustProblems = values.map(function (one) {
      return kerberosTrustAttributeProblem(name, one);
    }).filter(function (one) {
      return !!one;
    });
    if (trustProblems.length) {
      trustProblems.forEach(function (one) { errors.push(one); });
      code = code || 'STS-REG-0362';
      return;
    }
    // RFC 9126's one.
    const pushedProblem = pushedAuthorizationAttributeProblem(name, values[0]);
    if (pushedProblem) {
      errors.push(pushedProblem);
      code = code || 'STS-REG-0121';
      return;
    }
    // OIDC Core sections 8 and 9 (#118), read against the create's others.
    const subjectProblem = oidcSubjectAttributeProblem(name, values[0], asked);
    if (subjectProblem) {
      errors.push(subjectProblem);
      code = code || 'STS-REG-0168';
      return;
    }
    // GNAP's mutual TLS trust model (#107): a value, and never weaker than
    // the realm.
    const gnapTrustProblem = gnapMtlsTrustProblem(name, values[0]);
    if (gnapTrustProblem) {
      errors.push(gnapTrustProblem.message);
      code = code || gnapTrustProblem.code;
      return;
    }
    // RFC 8705's six, read against the create's OTHER subject parameters,
    // because a create may carry two at once and the rule is about the set.
    const mtlsProblem = mtlsAttributeProblem(name, values[0], asked);
    if (mtlsProblem) {
      errors.push(mtlsProblem.message);
      code = code || mtlsProblem.code;
      return;
    }
    // #290's eleven, read against the create's other members.
    const responseProblem = clientResponseAttributeProblem(name, values[0],
                                                           asked);
    if (responseProblem) {
      errors.push(responseProblem);
      code = code || 'STS-REG-0340';
      return;
    }
    // RFC 9470's two.
    const stepUpProblem = stepUpAttributeProblem(name, values[0]);
    if (stepUpProblem) {
      errors.push(stepUpProblem.message);
      code = code || stepUpProblem.code;
      return;
    }
    // AuthZEN's catalogue (#563), every value.
    const authzenProblems = values.map(function (one) {
      return authzenAttributeProblem(name, one);
    }).filter(function (one) {
      return !!one;
    });
    if (authzenProblems.length) {
      authzenProblems.forEach(function (one) { errors.push(one.message); });
      code = code || authzenProblems[0].code;
      return;
    }
    // RFC 9396's two, every value.
    const detailsProblems = values.map(function (one) {
      return authorizationDetailsAttributeProblem(name, one);
    }).filter(function (one) {
      return !!one;
    });
    if (detailsProblems.length) {
      detailsProblems.forEach(function (one) { errors.push(one.message); });
      code = code || detailsProblems[0].code;
      return;
    }
    // #1329: a translation, and language-tagged client metadata. Stored
    // with the tag canonical, so fr-fr and fr-FR are one value. A second
    // value of the same kind, key and tag (or member and tag) is refused
    // among the values of this create. The whole value is scanned for an
    // operator code before any sentence quotes a token.
    if (name === 'oauthLocalizedDescription' ||
        name === 'oauthLocalizedClientMetadata') {
      const descriptions = name === 'oauthLocalizedDescription';
      const stored = [];
      const seen = Object.create(null);
      for (let i = 0; i < values.length; i++) {
        const one = values[i];
        const problem = descriptions
          ? LocalizedText.descriptionProblem(one)
          : LocalizedText.metadataProblem(one);
        if (problem) {
          errors.push(problem.problem);
          code = code || problem.code;
          return;
        }
        const spelled = descriptions
          ? LocalizedText.descriptionStored(one)
          : LocalizedText.metadataStored(one);
        const id = descriptions
          ? LocalizedText.descriptionIdentity(spelled)
          : LocalizedText.metadataIdentity(spelled);
        if (seen[id]) {
          // Each sentence takes its own parse. One variable would be the
          // union of the two, which neither function accepts.
          errors.push(descriptions
            ? LocalizedText.duplicateDescriptionSentence(
                LocalizedText.parseDescription(spelled))
            : LocalizedText.duplicateMetadataSentence(
                LocalizedText.parseMetadata(spelled)));
          code = code || (descriptions ? 'STS-REG-0376' : 'STS-REG-0377');
          return;
        }
        seen[id] = true;
        stored.push(spelled);
      }
      fields[name] = stored;
      return;
    }
    if (row.kind !== 'multi' && SEALED_FIELDS.indexOf(name) >= 0) {
      // PRIVATE KEY MATERIAL. Sealed here as well as in updateApplication()
      // because a create goes through this function and not through that one —
      // the same reason the home page is checked here.
      const sealedValue = sealFieldValue(name, values[0]);
      if (sealedValue === null) {
        errors.push('"' + name + '" is private key material and this service ' +
                    'could not encrypt it, so it was not stored. Storing a ' +
                    'signing key in the clear in product mode would put a ' +
                    'working credential in every directory dump. The ' +
                    'key-encryption key is the one /admin/persistence ' +
                    'reports on.');
        code = code || 'STS-REG-0019';
        return;
      }
      fields[name] = sealedValue;
      return;
    }
    fields[name] = row.kind === 'multi' ? values : values[0];
  });
  log.debug("Leaving normaliseFields(). " + Object.keys(fields).length + " " +
      "field(s), " +
            errors.length + " error(s).");
  const normalised = { ok: !errors.length, fields: fields, errors: errors };
  log.debug("Leaving normaliseFields().");
  return code ? errorCodes.mark(normalised, code) : normalised;
}

// ---------------------------------------------------------------------------
// THE STORE IS THE DIRECTORY. These are the only ways in and out of it.
//
// `ldap_server.js` fills this at its require time. The four the store is
// made of:
//
//   readApplication(identifier)   the entry, or null
//   writeApplication(identifier, attributes, { owned })  create or update
//                                 it, replacing the owned attributes and
//                                 keeping every other one (#1230)
//   allApplications()             every entry, in tree order
//   countApplications()           how many there are, for the cap message
//
// and, beside them, `deleteApplication`, `containerDn`, `maxApplications` and
// `applicationsVersion` (when anything under ou=applications last changed).
//
// The two directions are DELIBERATELY NOT SYMMETRICAL, which is worth saying
// because it looks like an oversight. A WRITE speaks in ATTRIBUTE OBJECTS
// ({name: [values]}) — that is all a record has to say, and the conversion is
// this module's because this module owns the schema. A READ hands back the
// whole ENTRY:
//
//   { dn, origin, createdAt, modifiedAt, operational: [...], attributes: {...} }
//
// the same shape ldap_server.js's objectFor() gives the console for a person.
// It has to be the entry rather than the attributes, because THE DN IS NOT AN
// ATTRIBUTE — it is the key the entry is stored under — so a caller handed only
// `attributes` had no way to learn where in the tree the application lives, and
// every applications page could show the `cn` and nothing else. That was the
// bug. `attributes` now also arrives CANONICALLY SPELLED and with the
// operational attributes included, `entryDN` among them, which is why every
// lookup below goes through byLowerName() rather than indexing the map.
// ---------------------------------------------------------------------------
let directory = null;
let warnedAboutNoDirectory = false;

/**
 * Installs the directory functions the registry reads and writes
 * `ou=applications` through; filled by `ldap_server.js`.
 *
 * @param fns - the directory's functions, or null to remove them
 */
function setDirectory(fns) {
  log.debug("Entering setDirectory().");
  directory = fns || null;
  log.debug("Leaving setDirectory(). The registry " +
            (directory ? "is now backed by the directory." : "has no store."));
}

// WHAT IS INSTALLED, so that something which replaces it can put it back.
//
// It exists for the in-process tests and says so rather than pretending to be
// general: several of them stub this slot to answer without a directory, a
// socket or a realm, and the slot is ONE REFERENCE FOR THE WHOLE PROCESS —
// `tests/run.js` runs every file in one — so a stub left installed answers
// every later question about the registry with that file's fixtures. Two of
// them "restored" it by setting `null`, which is only right in a process where
// `ldap_server.js` was never required, and node's module cache means whether
// that is true depends on which test file happened to require it first. A test
// cannot re-run the fill (a cached module does not re-execute), so the only
// honest restore is putting back what was there.
//
// Nothing in the SERVICE calls this: `ldap_server.js` fills the slot once at
// its require time and no code path replaces it.
/**
 * Returns the installed directory functions, so a test that stubs the slot can
 * put back what was there.
 *
 * @returns the functions, or null
 */
function directoryInstalled() {
  log.debug("Entering directoryInstalled().");
  log.debug("Leaving directoryInstalled().");
  return directory;
}

// Every read and every write goes through here, so the "there is no store"
// case is answered in one place and complained about once rather than per call.
function store() {
  log.debug("Entering store().");
  if (directory) {
    log.debug("Leaving store().");
    return directory;
  }
  if (!warnedAboutNoDirectory) {
    warnedAboutNoDirectory = true;
    log.warn(errorCodes.tag('STS-REG-0002') +
             'applications: ldap_server.js was never required, so there is ' +
             'no ou=applications container and therefore no application ' +
             'registry. This module keeps no store of its own on purpose — a ' +
             'fallback Map would be a second source of truth, and it would ' +
             'be the one that silently disagreed. Every query answers empty ' +
             'until that module is loaded.');
  }
  log.debug("Leaving store().");
  return null;
}

// Is there a registry at all? False in a process that never loaded the
// directory (the parent project's in-process Kerberos jobs), where every
// query answers empty — `kerberos/krb5_delegation.ts` waits for one before
// writing the development fixtures' seeds (#186).
/**
 * Says whether the application registry has a store behind it.
 *
 * @returns true once the directory has installed itself
 */
function registryAvailable() {
  log.debug("Entering registryAvailable().");
  log.debug("Leaving registryAvailable().");
  return !!directory;
}

function generalizedTime(when) {
  log.debug("Entering generalizedTime().");
  const d = when ? new Date(when) : new Date();
  const pad = function (n) {
    log.debug("Entering pad().");
    log.debug("Leaving pad().");
    return String(n).padStart(2, '0');
  };
  log.debug("Leaving generalizedTime().");
  return d.getUTCFullYear() + pad(d.getUTCMonth() + 1) + pad(d.getUTCDate()) +
         pad(d.getUTCHours()) + pad(d.getUTCMinutes()) +
         pad(d.getUTCSeconds()) + 'Z';
}

// ---------------------------------------------------------------------------
// AN ISSUED RFC 7523 KEY PAIR, ONTO ITS APPLICATION'S ENTRY (#138): the seven
// attributes `/admin/pki` writes, in the order it writes them, as one list so
// the console and this service's own surfaces (`oidc_rp.ts`, which issues its
// console, portal and debugger their private_key_jwt keys) cannot disagree
// about what an issued key pair is. `record` is `pki.issueSigningKeyPair()`'s
// `issued`.
// ---------------------------------------------------------------------------
/**
 * Returns the seven attribute writes that put an issued RFC 7523 key pair onto
 * its application's entry, in the order `/admin/pki` writes them.
 *
 * @param record - `pki.issueSigningKeyPair()`'s `issued`
 * @returns the attribute and value pairs
 */
function issuedJwtKeyPairValues(record) {
  log.debug("Entering issuedJwtKeyPairValues().");
  log.debug("Leaving issuedJwtKeyPairValues().");
  return [
    ['oauthAssertionJwks', JSON.stringify(record.jwks)],
    ['oauthAssertionCertificate', record.certificatePem],
    ['oauthAssertionCertificateChain', (record.chainPem || []).join('')],
    ['oauthAssertionPrivateKey', record.privateKeyPem],
    ['oauthAssertionKid', record.kid],
    ['oauthAssertionExpiresAt', generalizedTime(new Date(record.notAfter))],
    // `issued` for a key pair generated here; an upload's record says which
    // kind of upload it was. See KEY_SOURCES.
    ['oauthAssertionKeySource', record.source || 'issued']
  ];
}

// Writes them, all or a report of which failed. A failure loses the private
// key — common/pki.js keeps no copy — so the caller must issue again.
/**
 * Writes an issued RFC 7523 key pair onto an application's entry.
 *
 * A failure loses the private key, which `pki.js` keeps no copy of; the caller
 * must issue again.
 *
 * @param identifier - the application's identifier
 * @param record - `pki.issueSigningKeyPair()`'s `issued`
 * @returns `ok`, or the attribute that failed and its errors
 */
function storeIssuedJwtKeyPair(identifier, record) {
  log.debug("Entering storeIssuedJwtKeyPair(). " + identifier);
  const writes = issuedJwtKeyPairValues(record);
  for (let i = 0; i < writes.length; i++) {
    const done = updateApplication(identifier, {
      attribute: writes[i][0], mode: 'set', value: writes[i][1] });
    if (!done || done.ok === false) {
      log.debug("Leaving storeIssuedJwtKeyPair(). " + writes[i][0] +
                " failed.");
      return { ok: false, failed: writes[i][0],
               errors: (done && done.errors) || [] };
    }
  }
  log.debug("Leaving storeIssuedJwtKeyPair(). Stored.");
  return { ok: true };
}

function fromGeneralizedTime(value) {
  log.debug("Entering fromGeneralizedTime().");
  const text = String(value || '');
  const m = text.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
  if (!m) {
    log.debug("Leaving fromGeneralizedTime().");
    return 0;
  }
  log.debug("Leaving fromGeneralizedTime().");
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
}

// A short, stable name for an identifier too long to be a readable RDN. The
// same device didUid() uses on a DID, for the same reason and with the same
// consequence: the cn is then NOT the identity — `appIdentifier` is, and that
// is the attribute every lookup here searches on.
function shortName(identifier) {
  log.debug("Entering shortName().");
  log.debug("Leaving shortName().");
  return 'app-' + stsCrypto.digest('sha256', String(identifier), 'hex')
    .slice(0, 12);
}

const MAX_RDN_LENGTH = CommonProperties.MAX_RDN_LENGTH;

/**
 * Returns the `cn` for an identifier: itself, or a short stable name when it is
 * too long to be a readable RDN.
 *
 * @param identifier - the application's identifier
 * @returns the label
 */
function labelFor(identifier) {
  log.debug("Entering labelFor().");
  const text = String(identifier);
  log.debug("Leaving labelFor().");
  return text.length <= MAX_RDN_LENGTH ? text : shortName(text);
}

// ---------------------------------------------------------------------------
// THE TWO CONVERSIONS, which are the whole of what "a schema" means here.
//
// A record is the convenient shape; the attributes are what is stored. Both are
// built by WALKING `SCHEMA.attributes` rather than by naming each one, so a row
// added to that table reaches the directory, the page and the JSON view with no
// second edit. That property is the reason to have a table at all — it is the
// lesson vc_claims.js writes down about an issuer advertising five claims and
// minting fourteen.
// ---------------------------------------------------------------------------
function valuesOf(value) {
  log.debug("Entering valuesOf().");
  if (value === undefined || value === null || value === '') {
    log.debug("Leaving valuesOf().");
    return [];
  }
  log.debug("Leaving valuesOf().");
  return (Array.isArray(value) ? value : [value])
    .map(function (one) { return String(one); })
    .filter(function (one) { return one !== ''; });
}

/**
 * Converts a record into the attributes stored on its `ou=applications` entry,
 * by walking the schema.
 *
 * @param record - the application record
 * @returns the attributes
 */
function attributesFor(record) {
  log.debug("Entering attributesFor(). identifier=" + record.identifier);
  const attributes = {
    objectClass: SCHEMA.objectClasses.map(function (one) { return one.name; }),
    cn: [labelFor(record.identifier)],
    appIdentifier: [record.identifier],
    appName: [record.name || record.identifier],
    appKind: record.kinds.slice(0),
    appProtocol: record.protocols.slice(0),
    appFirstSeen: [generalizedTime(record.firstAt)],
    appLastSeen: [generalizedTime(record.lastAt)],
    appAuthentications: [String(record.authentications)],
    // THE COUNTS, NOT THE LENGTH OF A LIST (2026-10-21): `seen()` sized
    // `sessions` and `users` to the counts as sparse arrays so this read
    // their length — on 8081, two arrays of 345,000 holes allocated at every
    // sign-in for the load test's one client, and copied by every
    // `copyRecord()`. The counts are the numbers; the lists stay empty.
    appSessions: [String(countOf(record, 'sessionCount', 'sessions'))],
    appUsers: [String(countOf(record, 'userCount', 'users'))],
    appRegistered: [record.registered ? 'TRUE' : 'FALSE'],
    description: record.description ? [record.description] : []
  };
  // The protocol-specific half, from the table. Anything not in the table was
  // refused at setField() and cannot get here.
  Object.keys(record.fields).forEach(function (name) {
    if (attributes[name] === undefined) {
      attributes[name] = valuesOf(record.fields[name]);
    }
  });
  // Two operational counts that are NOT attributes and must not become them:
  // the distinct session and user ids themselves. An application used by two
  // thousand people would otherwise put two thousand values on one entry, and
  // the count is the fact anybody wanted. An attribute with NO VALUES is not an
  // attribute. LDAP has no such thing — the last value takes the attribute with
  // it, which is what the modify handler in ldap_server.js does for every other
  // entry — so an empty list is dropped here rather than stored. Without this a
  // hand-created application carries an `appProtocol` with nothing in it, which
  // reads on every page and in every ldapsearch as a protocol whose name went
  // missing.
  Object.keys(attributes).forEach(function (name) {
    const values = attributes[name];
    if (Array.isArray(values) && !values.length) {
      delete attributes[name];
    }
  });
  log.debug("Leaving attributesFor(). " + Object.keys(attributes).length + " " +
      "attribute(s).");
  return attributes;
}

// ---------------------------------------------------------------------------
// THE ATTRIBUTES THIS REGISTRY OWNS ON AN ENTRY (#1230), handed to the store
// with every write so that it can tell the two kinds of attribute on an
// application's entry apart.
//
// `writeApplication()` REPLACES the attributes named here from the record,
// which is what lets a value removed with ldapmodify stay removed (its
// comment argues it). Everything ELSE on the entry was written by a door
// that does not go through this module — a certificate stored by
// `add-certificate` (#1061, #1227), an attribute an operator added with
// ldapmodify — and the record never carried it, so a replace erased it at
// the next sighting. The store keeps those now, and needs this list to know
// which they are.
//
// LOWER-CASED BASE NAMES: LDAP attribute descriptions are case-insensitive
// (RFC 4512 section 2.5) and an option (`;binary`, `;lang-en`) does not make
// another attribute, so `userCertificate;binary` is owned exactly when
// `userCertificate` is. `objectClass` is owned too: `attributesFor()` writes
// it. Built once, because SCHEMA does not change while the process runs.
// ---------------------------------------------------------------------------
let ownedNames = null;

/**
 * Returns the attributes this registry writes onto an application's entry,
 * as lower-cased base names (no LDAP options).
 *
 * @returns the names
 */
function ownedAttributeNames() {
  log.debug("Entering ownedAttributeNames().");
  if (!ownedNames) {
    const names = ['objectclass'];
    SCHEMA.attributes.forEach(function (row) {
      names.push(String(row.name).split(';')[0].toLowerCase());
    });
    ownedNames = Object.freeze(Array.from(new Set(names)));
  }
  log.debug("Leaving ownedAttributeNames(). " + ownedNames.length + ".");
  return ownedNames;
}

// Attribute names arrive from the directory in one of TWO spellings and every
// lookup here has to survive both. The store lower-cases them, because
// @ldapjs/attribute lower-cases a type on the way in; readApplication() then
// puts the CANONICAL spelling back so that a page does not show `oauthclientid`
// beside a published schema that says `oauthClientId`. So an index that assumed
// either one would silently find nothing — and finding nothing here does not
// throw, it produces a record with an empty identifier and no fields, which
// reads as an application that lost its attributes rather than as a lookup that
// missed. LDAP attribute descriptions are case-insensitive anyway (RFC 4512
// section 2.5), so folding is the correct answer and not merely the defensive
// one.
function byLowerName(attributes) {
  log.debug("Entering byLowerName().");
  const index = {};
  Object.keys(attributes || {}).forEach(function (name) {
    index[String(name).toLowerCase()] = attributes[name];
  });
  log.debug("Leaving byLowerName().");
  return index;
}

function firstValue(attributes, name) {
  log.debug("Entering firstValue().");
  const values = attributes[String(name).toLowerCase()];
  log.debug("Leaving firstValue().");
  return (values && values.length) ? String(values[0]) : '';
}

function allValues(attributes, name) {
  log.debug("Entering allValues().");
  const values = attributes[String(name).toLowerCase()];
  log.debug("Leaving allValues().");
  return (values || []).map(function (one) { return String(one); });
}

/**
 * Converts an entry's attributes into a record, reading attribute names
 * case-insensitively.
 *
 * @param attributes - the entry's attributes
 * @returns the record
 */
function recordFromAttributes(attributes) {
  log.debug("Entering recordFromAttributes().");
  const attrs = byLowerName(attributes);
  const record = {
    identifier: firstValue(attrs, 'appIdentifier'),
    label: firstValue(attrs, 'cn'),
    name: firstValue(attrs, 'appName'),
    kinds: allValues(attrs, 'appKind'),
    protocols: allValues(attrs, 'appProtocol'),
    description: firstValue(attrs, 'description') || '',
    firstAt: fromGeneralizedTime(firstValue(attrs, 'appFirstSeen')),
    lastAt: fromGeneralizedTime(firstValue(attrs, 'appLastSeen')),
    authentications: parseInt(firstValue(attrs, 'appAuthentications') || '0',
                              10) || 0,
    // Read back as COUNTS. The identities behind them are not on the entry (see
    // attributesFor()), so a record reconstructed from the directory can add to
    // these numbers but cannot tell whether a session it is now seeing was
    // already counted — which is stated in seen() where it matters.
    sessions: [],
    users: [],
    sessionCount: parseInt(firstValue(attrs, 'appSessions') || '0', 10) || 0,
    userCount: parseInt(firstValue(attrs, 'appUsers') || '0', 10) || 0,
    registered: firstValue(attrs, 'appRegistered') === 'TRUE',
    fields: {}
  };
  SCHEMA.attributes.forEach(function (row) {
    // The computed ones above are not fields; reading them back as fields would
    // put two copies of appKind on the next write.
    if (['appIdentifier', 'cn', 'appName', 'appKind', 'appProtocol',
         'description',
         'appFirstSeen', 'appLastSeen', 'appAuthentications', 'appSessions',
         'appUsers', 'appRegistered'].indexOf(row.name) >= 0) {
      return;
    }
    const values = allValues(attrs, row.name);
    if (!values.length) {
      return;
    }
    record.fields[row.name] = row.kind === 'multi' ? values : values[0];
  });
  // What its credentials were when it was read, for save() to compare with
  // (#221 P5). Not enumerable: it is not a field and never written.
  Object.defineProperty(record, CREDENTIAL_SNAPSHOT, {
    value: credentialSnapshotOf(record.fields), enumerable: false,
    writable: true, configurable: true });
  log.debug("Leaving recordFromAttributes(). identifier=" + record.identifier);
  return record;
}

function blankRecord(identifier) {
  log.debug("Entering blankRecord().");
  log.debug("Leaving blankRecord().");
  return {
    identifier: String(identifier),
    label: labelFor(identifier),
    name: String(identifier),
    kinds: [],
    protocols: [],
    description: '',
    firstAt: 0,
    lastAt: 0,
    authentications: 0,
    sessions: [],
    users: [],
    sessionCount: 0,
    userCount: 0,
    registered: false,
    fields: {}
  };
}

// Read one application out of the directory, or a blank record if it is not
// there yet. `known` says which, because the caller has to tell a first sight
// from a repeat and cannot infer it from an empty record.
//
// `entry` is the third thing it returns and it is NOT derivable from the other
// two: it carries the DN, the origin and the timestamps, none of which is an
// attribute of the record. Callers that only want to write ignore it — a write
// is built from the record — and the two callers that render an application
// read it, because "where does this entry live" is the question the pages could
// not answer. It is null when there is no directory, which is a different state
// from an entry with nothing on it and the pages say so.
function load(identifier) {
  log.debug("Entering load().");
  const backing = store();
  const version = backing && typeof backing.applicationsVersion === 'function'
    ? backing.applicationsVersion() : null;
  if (version === null || version === undefined) {
    log.debug("Leaving load(). No clock.");
    return loadNow(identifier);
  }
  const held = loadMemo();
  if (held.version !== version) {
    held.version = version;
    held.byIdentifier.clear();
  }
  const key = String(identifier);
  let kept = held.byIdentifier.get(key);
  if (kept) {
    loadCount.hit();
  } else {
    loadCount.miss();
    kept = loadNow(identifier);
    if (held.byIdentifier.size >= MAX_LOAD_MEMO) {
      held.byIdentifier.clear();
    }
    held.byIdentifier.set(key, kept);
  }
  log.debug("Leaving load(). " + (kept.known ? 'Known.' : 'Not known.'));
  return { record: copyRecord(kept.record), known: kept.known,
           entry: copyEntry(kept.entry) };
}

// What `load()` read before #758, every call: one entry out of the directory
// and its attributes parsed into a record.
function loadNow(identifier) {
  log.debug("Entering loadNow().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving loadNow(). No store.");
    return { record: blankRecord(identifier), known: false, entry: null };
  }
  const entry = backing.readApplication(String(identifier));
  if (!entry) {
    log.debug("Leaving loadNow(). Not there.");
    return { record: blankRecord(identifier), known: false, entry: null };
  }
  log.debug("Leaving loadNow().");
  return { record: recordFromAttributes(entry.attributes), known: true,
           entry: entry };
}

// ---------------------------------------------------------------------------
// ONE APPLICATION, KEPT BY THE REGISTRY'S CLOCK (#758).
//
// `load()` read the entry out of the directory and parsed it on every call,
// and a sign-in calls it a few dozen times — `clientConfigOf()` at each of
// the authorize, resume and token steps, `settingFor()`, the role and
// issuance checks: about 5% of a request worker under a sign-in load. The
// answer is kept per realm by `applicationsVersion()`, the clock the
// listing below is kept by (every write under ou=applications, a write
// naming no DN, a row another process wrote that this one applied), so the
// first call after the clock moves reads the directory exactly as before
// and the rest are answered from that read. Absence is kept too (`known:
// false`), by the same clock.
//
// **EVERY CALLER STILL GETS A RECORD OF ITS OWN** (`copyRecord()`): writers
// change the record and hand it to `save()`, so the kept one is never handed
// out — the listing's rule. The credential snapshot `save()` compares with
// is copied with it.
//
// Bounded at MAX_LOAD_MEMO identifiers per realm per clock: past it the
// kept answers are dropped and read again.
// ---------------------------------------------------------------------------
const MAX_LOAD_MEMO = CommonProperties.MAX_LOAD_MEMO;

const loadMemo = realms.keyed(function () {
  return { version: null, byIdentifier: new Map() };
});

// Described to `/admin/caches` (rule 3ap).
const loadCount = cacheRegistry.register({
  name: 'applications.load',
  title: 'Application entries read by identifier',
  description: 'One application\'s entry and its parsed record, by ' +
    'identifier, so the checks a sign-in makes do not read and parse the ' +
    'entry per question.',
  owner: 'common/applications.js',
  scope: 'realm',
  maxEntries: function () {
    return MAX_LOAD_MEMO;
  },
  bound: 'Enforced: MAX_LOAD_MEMO (' + MAX_LOAD_MEMO + ') identifiers per ' +
    'realm; past it the kept answers are dropped.',
  lifetime: function () {
    return 'Until anything under the realm\'s ou=applications changes; ' +
      'the next read then asks the directory again.';
  },
  entries: function () {
    const out = [];
    loadMemo.existing().forEach(function (held, id) {
      held.byIdentifier.forEach(function (kept, identifier) {
        out.push({ realm: id, key: identifier, validUntil: null,
                   valid: true, basis: 'ou=applications version' });
      });
    });
    return out;
  }
});

// A record's count of sessions or users: the counter where it has one, the
// length of an older record's list otherwise.
function countOf(record, counter, list) {
  log.debug("Entering countOf().");
  const n = Number(record && record[counter]);
  log.debug("Leaving countOf().");
  if (Number.isFinite(n) && n >= 0) {
    return n;
  }
  return Array.isArray(record && record[list]) ? record[list].length : 0;
}

// A record that shares nothing with the one kept: the lists copied, each
// field's values copied, and the credential snapshot carried, as
// `recordFromAttributes()` would have made it.
function copyRecord(record) {
  log.debug("Entering copyRecord().");
  const out = Object.assign({}, record, {
    kinds: (record.kinds || []).slice(0),
    protocols: (record.protocols || []).slice(0),
    sessions: (record.sessions || []).slice(0),
    users: (record.users || []).slice(0),
    fields: copyValues(record.fields)
  });
  const snapshot = record[CREDENTIAL_SNAPSHOT];
  if (snapshot) {
    Object.defineProperty(out, CREDENTIAL_SNAPSHOT, {
      value: JSON.parse(JSON.stringify(snapshot)), enumerable: false,
      writable: true, configurable: true });
  }
  log.debug("Leaving copyRecord().");
  return out;
}

// The entry `readApplication()` answered, with its attributes copied.
function copyEntry(entry) {
  log.debug("Entering copyEntry().");
  if (!entry) {
    log.debug("Leaving copyEntry(). None.");
    return null;
  }
  const out = Object.assign({}, entry, {
    attributes: copyValues(entry.attributes),
    operational: Array.isArray(entry.operational)
      ? entry.operational.slice(0) : entry.operational
  });
  log.debug("Leaving copyEntry().");
  return out;
}

function save(record, how) {
  log.debug("Entering save().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving save().");
    return false;
  }
  // WITH THE NAMES IT OWNS (#1230): the store replaces those and keeps
  // whatever else is on the entry. See ownedAttributeNames().
  const written = !!backing.writeApplication(record.identifier,
                                             attributesFor(record), {
                                               owned: ownedAttributeNames(),
                                               observation: !!(how &&
                                                 how.observation)
                                             });
  if (written && !(how && how.quiet)) {
    noteCredentialWrite(record, how);
  }
  log.debug("Leaving save().");
  return written;
}

// ---------------------------------------------------------------------------
// AN APPLICATION'S CREDENTIALS CHANGED, SAID OVER CAEP (#221 P5).
//
// #145's rule is that a credential change is sent from the ONE function every
// door writes it through, and for an application entry that function is
// save(): the console's and `/admin-api`'s attribute edits
// (updateApplication()), the four client-secret acts (finishClientSecretWrite),
// the expiry sweep, RFC 7591 / 7592 registration and its update, `/admin/pki`'s
// key pair issue and upload (storeIssuedJwtKeyPair() and the upload's
// writes, each through updateApplication()), a SAML provider's metadata, and
// the seeded applications all end there. So the record carries what its
// credentials were when it was READ (recordFromAttributes() hangs the
// snapshot on it), save() compares that with what it is writing, and each
// credential that moved is one CAEP `credential-change` about the
// APPLICATION (`ssf/account_signals.ts`, `application:`):
//
//   credential                        credential_type (urn:iya:sts:...)
//   oauthClientSecret (by secret id)  ...:credential-type:client-secret
//   oauthJwks / oauthJwksUri          ...:credential-type:jwk
//   the RFC 7523 key pair               x509 (with its certificate), else jwk
//   the RFC 7522 key pair, and its
//     registered signing certificate    x509
//   samlSigningCertificate (each),
//     samlEncryptionCertificate         x509
//
// `change_type`: a credential that appears is `create`, one that goes is
// `revoke`, one replaced is `update`. Client secrets are read by id: a new id
// alone is `create` (add-secret), an id gone alone `revoke` (remove-secret,
// the sweep), and a new id beside one gone or one whose expiry moved is
// `update` (regenerate, and a rotation, which shortens the live ones).
//
// **ONE EVENT PER ACT, NOT PER WRITE.** A key pair issued on `/admin/pki` is
// seven updateApplication() calls, each a save(); reported per save it would
// be a `jwk` change and then an `x509` one about the same key. So a write is
// QUEUED, keyed by realm and application, keeping the FIRST snapshot and the
// LAST state, and the queue is flushed once the door's synchronous act has
// finished (a microtask — `oauth-oidc/oauth_grant_signals.ts`'s arrangement;
// nothing waits and nothing repeats).
//
// **CHEAP ON THE HOT PATH.** seen() saves on every authentication; the
// snapshot is the raw stored strings, compared as they are, and a sealed
// client secret is opened only when its stored values moved.
//
// Nothing here throws into the write, and nothing is sent where Shared
// Signals is not loaded (account_signals.ts answers that). `how.actor`
// (the console's or the API's principal) makes the initiating entity
// `admin`; a write with no actor — a registration, the sweep, a seed — is
// `system`. ONE WRITE IS QUIET: the seeding of this service's own
// applications (seedInternalApplication()), when a realm or the process
// starts — the service provisioning its own clients, which no receiver
// could have known before they existed and which a development process
// would otherwise announce on every start. A change to one AFTER it is
// seeded is announced like any other. An ACME, EST or SCEP certificate for
// an application is NOT here
// (`appEnrolledCertificate`): `common/cert_enrollment.ts` reports it, with
// its own reasons, as it does a person's.
// ---------------------------------------------------------------------------
const CREDENTIAL_SNAPSHOT = Symbol.for('sts.applications.credentialSnapshot');

// The single-valued credential attributes, compared as strings, and the
// multi-valued certificate one, compared as a set.
const SNAPSHOT_SINGLE = ['oauthJwks', 'oauthJwksUri', 'oauthAssertionJwks',
  'oauthAssertionCertificate', 'oauthSamlAssertionCertificate',
  'oauthSamlAssertionSigningCertificate', 'samlEncryptionCertificate'];

// realm id + '\n' + identifier -> { realmId, identifier, before, after, how }
const pendingCredentialWrites = new Map();
let credentialFlushQueued = false;

/**
 * Returns what an application's credential attributes hold, as the raw
 * stored strings, for save() to compare.
 *
 * @param fields - the record's fields
 * @returns the snapshot
 */
function credentialSnapshotOf(fields) {
  log.debug("Entering credentialSnapshotOf().");
  const f = fields || {};
  const out = { secrets: valuesOf(f.oauthClientSecret).map(String).sort(),
                samlSigning: valuesOf(f.samlSigningCertificate).map(String)
                  .sort() };
  SNAPSHOT_SINGLE.forEach(function (name) {
    out[name] = String(valuesOf(f[name])[0] || '');
  });
  log.debug("Leaving credentialSnapshotOf().");
  return out;
}

// Queues the comparison save() makes, merging writes of one act.
function noteCredentialWrite(record, how) {
  log.debug("Entering noteCredentialWrite().");
  try {
    const before = record[CREDENTIAL_SNAPSHOT] ||
      credentialSnapshotOf({});
    const after = credentialSnapshotOf(record.fields);
    // The record has now been written as `after`; a second save() of the
    // same object compares with that.
    Object.defineProperty(record, CREDENTIAL_SNAPSHOT, {
      value: after, enumerable: false, writable: true, configurable: true });
    const realmId = String(realms.currentId() || '');
    const key = realmId + '\n' + String(record.identifier);
    const held = pendingCredentialWrites.get(key);
    if (!held && JSON.stringify(before) === JSON.stringify(after)) {
      log.debug("Leaving noteCredentialWrite(). No credential moved.");
      return;
    }
    pendingCredentialWrites.set(key, {
      realmId: realmId, identifier: String(record.identifier),
      before: held ? held.before : before, after: after,
      how: Object.assign({}, held ? held.how : {}, how || {}) });
    if (!credentialFlushQueued) {
      credentialFlushQueued = true;
      Promise.resolve().then(flushCredentialWrites).catch(function (e) {
        log.debug("Caught in noteCredentialWrite(): " +
                  ((e && e.message) || e));
        log.warn(errorCodes.tag('STS-SSF-0141') + 'applications: the ' +
                 'credential-change of an application could not be ' +
                 'announced: ' + ((e && e.message) || e));
      });
    }
  } catch (e) {
    log.debug("Caught in noteCredentialWrite(): " + ((e && e.message) || e));
    log.warn(errorCodes.tag('STS-SSF-0141') + 'applications: whether "' +
             record.identifier + '"\'s credentials moved could not be ' +
             'decided, so no credential-change is sent: ' +
             ((e && e.message) || e));
  }
  log.debug("Leaving noteCredentialWrite(). Queued.");
}

// ---------------------------------------------------------------------------
// A WRITE THAT DID NOT COME THROUGH save() (#221, the gap P5 left): an LDAP
// add or modify of an application entry over the socket, which the directory
// commits itself. The directory hands the entry's attributes as they were and
// as they are, and the SAME comparison save() makes decides what moved — one
// queue, so an act that also passed through save() is announced once. A
// delete is not handed here: the application is gone, and RISC
// account-purged (`noteApplicationRemoved()` in ldap_server.js) says so.
// ---------------------------------------------------------------------------
/**
 * Announces the credential changes of an application entry written over the
 * LDAP socket, compared as `save()` compares them.
 *
 * @param before - the entry's attributes before the write, or null for an add
 * @param after - its attributes after the write
 * @param how - `actor` (the bound DN, which makes the entity `admin`) and
 *   `via`
 */
function noteDirectoryWrite(before, after, how) {
  log.debug("Entering noteDirectoryWrite().");
  try {
    const now = recordFromAttributes(after || {});
    const was = before ? recordFromAttributes(before) : null;
    if (!now.identifier && was) {
      now.identifier = was.identifier;
    }
    if (!now.identifier) {
      log.debug("Leaving noteDirectoryWrite(). No identifier.");
      return;
    }
    Object.defineProperty(now, CREDENTIAL_SNAPSHOT, {
      value: was ? credentialSnapshotOf(was.fields)
                 : credentialSnapshotOf({}),
      enumerable: false, writable: true, configurable: true });
    noteCredentialWrite(now, how || {});
  } catch (e) {
    log.debug("Caught in noteDirectoryWrite(): " + ((e && e.message) || e));
    log.warn(errorCodes.tag('STS-SSF-0141') + 'applications: whether an ' +
             'LDAP write moved an application\'s credentials could not be ' +
             'decided, so no credential-change is sent: ' +
             ((e && e.message) || e));
  }
  log.debug("Leaving noteDirectoryWrite().");
}

// Sends what the queued writes changed, each inside its realm. Answers the
// number of events handed over (for a test).
/**
 * Announces every queued application credential change, each inside its own
 * realm. Called once the act that queued them has finished.
 *
 * @returns the number of credential-change events handed over
 */
function flushCredentialWrites() {
  log.debug("Entering flushCredentialWrites().");
  credentialFlushQueued = false;
  const due = Array.from(pendingCredentialWrites.values());
  pendingCredentialWrites.clear();
  let handed = 0;
  due.forEach(function (one) {
    const realm = realms.get(one.realmId);
    const run = function () {
      log.debug("Entering run(). " + one.identifier);
      handed += announceCredentialChanges(one.identifier, one.before,
                                          one.after, one.how);
      log.debug("Leaving run().");
    };
    try {
      if (realm) {
        realms.run(realm, run);
      } else {
        run();
      }
    } catch (e) {
      log.debug("Caught in flushCredentialWrites(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-SSF-0141') + 'applications: the ' +
               'credential-change of "' + one.identifier + '" could not be ' +
               'announced: ' + ((e && e.message) || e));
    }
  });
  log.debug("Leaving flushCredentialWrites(). " + handed + " event(s).");
  return handed;
}

// The ids and expiries of a list of stored client secret values, opened.
function secretIdsOf(stored) {
  log.debug("Entering secretIdsOf().");
  const out = {};
  (stored || []).map(parseClientSecretValue).forEach(function (one) {
    if (one) {
      out[one.id] = one.expiresAt || 0;
    }
  });
  log.debug("Leaving secretIdsOf().");
  return out;
}

// create / update / revoke for a credential that was `from` and is `to`.
function changeTypeOf(from, to) {
  log.debug("Entering changeTypeOf().");
  const out = !from && to ? 'create' : (from && !to ? 'revoke'
    : (from !== to ? 'update' : ''));
  log.debug("Leaving changeTypeOf(). " + (out || 'none'));
  return out;
}

/**
 * Compares two credential snapshots of an application and reports each
 * credential that moved as a CAEP credential-change about the application.
 *
 * @param identifier - the application's identifier
 * @param before - the snapshot before the act
 * @param after - the snapshot after it
 * @param how - `actor`, or `initiatingEntity`
 * @returns the number of events handed over
 */
function announceCredentialChanges(identifier, before, after, how) {
  log.debug("Entering announceCredentialChanges(). " + identifier);
  const b = before || credentialSnapshotOf({});
  const a = after || credentialSnapshotOf({});
  const said = how || {};
  const entity = said.initiatingEntity
    ? String(said.initiatingEntity) : (said.actor ? 'admin' : 'system');
  const signals = require('../ssf/account_signals');
  const base = { application: String(identifier), initiatingEntity: entity,
                 via: String(said.via || 'the application registry') };
  const changes = [];
  // CLIENT SECRETS, by id — opened only when the stored values moved.
  if (JSON.stringify(b.secrets) !== JSON.stringify(a.secrets)) {
    const was = secretIdsOf(b.secrets);
    const now = secretIdsOf(a.secrets);
    const added = Object.keys(now).filter(function (id) {
      return !(id in was);
    });
    const removed = Object.keys(was).filter(function (id) {
      return !(id in now);
    });
    const moved = Object.keys(now).some(function (id) {
      return (id in was) && was[id] !== now[id];
    });
    const type = added.length && (removed.length || moved) ? 'update'
      : (added.length ? 'create' : (removed.length ? 'revoke' : ''));
    if (type) {
      changes.push({ credentialType: signals.CLIENT_SECRET_CREDENTIAL_TYPE,
        changeType: type,
        friendlyName: 'client secret ' + (added.length ? added : removed)
          .join(', '),
        reasonAdmin: 'A client secret of the application ' + identifier +
          ' was ' + (type === 'create' ? 'added'
            : type === 'revoke' ? 'removed' : 'replaced') + '.' });
    }
  }
  // THE REGISTERED KEY SET: jwks or jwks_uri, one credential.
  const keysWere = b.oauthJwks || b.oauthJwksUri;
  const keysAre = a.oauthJwks || a.oauthJwksUri;
  const keysType = changeTypeOf(keysWere ? b.oauthJwks + '\n' +
                                b.oauthJwksUri : '',
                                keysAre ? a.oauthJwks + '\n' +
                                a.oauthJwksUri : '');
  if (keysType) {
    changes.push({ credentialType: signals.JWK_CREDENTIAL_TYPE,
      changeType: keysType,
      friendlyName: (a.oauthJwksUri || (!a.oauthJwks && b.oauthJwksUri))
        ? 'jwks_uri' : 'jwks',
      reasonAdmin: 'The registered keys (jwks / jwks_uri) of the ' +
        'application ' + identifier + ' changed.' });
  }
  // THE RFC 7523 KEY PAIR: x509 where a certificate is beside it.
  const pairWas = b.oauthAssertionCertificate || b.oauthAssertionJwks;
  const pairIs = a.oauthAssertionCertificate || a.oauthAssertionJwks;
  const pairType = changeTypeOf(pairWas, pairIs);
  if (pairType) {
    const pem = pairType === 'revoke' ? b.oauthAssertionCertificate
                                      : a.oauthAssertionCertificate;
    changes.push({ pem: pem,
      credentialType: pem ? 'x509' : signals.JWK_CREDENTIAL_TYPE,
      changeType: pairType, friendlyName: 'RFC 7523 signing key pair',
      reasonAdmin: 'The RFC 7523 signing key pair of the application ' +
        identifier + ' was ' + (pairType === 'create' ? 'issued'
          : pairType === 'revoke' ? 'removed' : 'replaced') + '.' });
  }
  // EACH CERTIFICATE-SHAPED CREDENTIAL, one by one.
  [['oauthSamlAssertionCertificate', 'RFC 7522 signing key pair'],
   ['oauthSamlAssertionSigningCertificate',
    'RFC 7522 registered signing certificate'],
   ['samlEncryptionCertificate', 'SAML encryption certificate']]
    .forEach(function (pair) {
      const type = changeTypeOf(b[pair[0]], a[pair[0]]);
      if (type) {
        changes.push({ pem: type === 'revoke' ? b[pair[0]] : a[pair[0]],
          credentialType: 'x509', changeType: type, friendlyName: pair[1],
          reasonAdmin: 'The ' + pair[1] + ' of the application ' +
            identifier + ' changed.' });
      }
    });
  a.samlSigning.filter(function (one) {
    return b.samlSigning.indexOf(one) < 0;
  }).forEach(function (one) {
    changes.push({ pem: one, credentialType: 'x509', changeType: 'create',
      friendlyName: 'SAML signing certificate',
      reasonAdmin: 'A SAML signing certificate was registered for the ' +
        'application ' + identifier + '.' });
  });
  b.samlSigning.filter(function (one) {
    return a.samlSigning.indexOf(one) < 0;
  }).forEach(function (one) {
    changes.push({ pem: one, credentialType: 'x509', changeType: 'revoke',
      friendlyName: 'SAML signing certificate',
      reasonAdmin: 'A SAML signing certificate of the application ' +
        identifier + ' was removed.' });
  });
  changes.forEach(function (change) {
    const notice = Object.assign({}, base, change, {
      reasonUser: 'A credential of this application changed.' });
    // A SAML certificate is often stored as bare base64 DER (the metadata's
    // own form); the identifiers are read off a PEM.
    if (change.pem && String(change.pem).indexOf('-----BEGIN') < 0) {
      notice.pem = '-----BEGIN CERTIFICATE-----\n' +
        (String(change.pem).replace(/\s+/g, '').match(/.{1,64}/g) || [])
          .join('\n') + '\n-----END CERTIFICATE-----\n';
    }
    if (change.pem) {
      signals.certificateChanged(notice);
    } else {
      delete notice.pem;
      signals.credentialChanged(notice);
    }
  });
  log.debug("Leaving announceCredentialChanges(). " + changes.length +
            " change(s).");
  return changes.length;
}

function addTo(list, value) {
  log.debug("Entering addTo().");
  const text = String(value == null ? '' : value).trim();
  if (!text || list.indexOf(text) >= 0) {
    log.debug("Leaving addTo().");
    return false;
  }
  list.push(text);
  log.debug("Leaving addTo().");
  return true;
}

// THE REGISTRY'S OWN NOTE ON AN ENTRY (#456): how it first got here, written
// only where the description is EMPTY. The description is one value an
// administrator may write, so a note that added a second would turn the box
// back into a list, and one that overwrote would undo what they wrote.
/**
 * Writes the registry's note as the description when it has none.
 *
 * @param record - the application's record
 * @param value - the note
 * @returns whether the record changed
 */
function noteDescription(record, value) {
  log.debug("Entering noteDescription().");
  const text = String(value == null ? '' : value).trim();
  if (!text || record.description) {
    log.debug("Leaving noteDescription(). Nothing to write.");
    return false;
  }
  record.description = text;
  log.debug("Leaving noteDescription().");
  return true;
}

// Set a schema field, honouring the row's `kind`: multi accumulates, single is
// assigned. The one place that distinction is applied, so a caller cannot get
// it wrong per attribute — and an attribute that is not in the table is REFUSED
// rather than written, which is what keeps the published schema true.
function setField(record, name, value) {
  log.debug("Entering setField().");
  const row = ATTRIBUTE_BY_NAME[name];
  if (!row) {
    log.warn(errorCodes.tag('STS-REG-0006') +
             'applications: "' + name + '" is not in the schema and was not ' +
             'recorded. Add a row to models/directory/application.tsp rather than writing ' +
             'an attribute nothing publishes.');
    log.debug("Leaving setField().");
    return false;
  }
  if (value === undefined || value === null || value === '') {
    log.debug("Leaving setField().");
    return false;
  }
  // THE DESCRIPTION IS ON THE RECORD, NOT IN `fields` (#456): attributesFor()
  // writes it from `record.description`, so a create's typed description
  // lands there, one value.
  if (name === 'description') {
    const text = String(Array.isArray(value) ? value[0] || '' : value).trim();
    const changed = !!text && record.description !== text;
    if (text) {
      record.description = text;
    }
    log.debug("Leaving setField(). The description.");
    return changed;
  }
  // THE CLIENT SECRET IS RECORDS (2026-10-01): a value written here is THE
  // secret, wrapped — see putClientSecret().
  if (name === 'oauthClientSecret') {
    log.debug("Leaving setField(). A client secret.");
    return putClientSecret(record, value);
  }
  // THE REGISTRATION ACCESS TOKEN IS SEALED HERE (2026-10-01), the one door
  // every write of it goes through; a value already sealed (copied off
  // another entry) is kept as it is. See registrationAccessTokenOf().
  if (name === 'appRegistrationAccessToken' && !isSealed(value)) {
    value = sealCredentialText(String(value), REGISTRATION_TOKEN_LABEL,
                               'A registration access token');
  }
  if (row.kind === 'multi') {
    if (!record.fields[name]) record.fields[name] = [];
    let changed = false;
    (Array.isArray(value) ? value : [value]).forEach(function (one) {
      if (addTo(record.fields[name], one)) changed = true;
    });
    log.debug("Leaving setField().");
    return changed;
  }
  const text = String(value);
  if (record.fields[name] === text) {
    log.debug("Leaving setField().");
    return false;
  }
  record.fields[name] = text;
  log.debug("Leaving setField().");
  return true;
}

// ---------------------------------------------------------------------------
// A PRIMARY NAME IS THE REGISTRY IDENTIFIER (#393).
//
// A hand-made entry that left a family's identifier attribute empty was the
// odd one out: `seen()` and `recordAuthentication()` already file the
// presented string as both the registry identifier and that attribute.
// `fillPrimaryNames()` writes the identifier when the create left the
// attribute empty. An explicit value has already been written by the caller
// and wins, including a list — that list is the whole list, and the
// identifier is not forced in beside it. The attribute stays multi (or
// `set`, for the one primary name that holds a single value). Nothing here
// rewrites an entry that already exists; a later save fills only a family
// that save newly declared, and only when the body did not name the
// attribute (`updateApplicationFields()`).
//
// Three attributes are a different kind of fact and are not in
// `primaryNameAttributes()`: a certificate subject, a bind DN and a SPIFFE
// ID. Defaulting any of them to a short name would record a subject a
// security check could trust, or a name that is not the entry's key.
// ---------------------------------------------------------------------------
/**
 * Writes the registry identifier into each declared family's primary name
 * when that attribute is empty.
 *
 * @param record - the application record being created
 * @param protocols - the families the create declared
 * @returns the attributes that were filled
 */
function fillPrimaryNames(record, protocols) {
  log.debug("Entering fillPrimaryNames().");
  const filled = [];
  primaryNameAttributes(protocols).forEach(function (attribute) {
    if (valuesOf(record.fields[attribute]).length) {
      log.debug("fillPrimaryNames(): " + attribute + " was given.");
      return;
    }
    setField(record, attribute, record.identifier);
    filled.push(attribute);
  });
  if (filled.indexOf('samlEntityId') >= 0) {
    log.debug('applications: "' + record.identifier + '" is declared for ' +
              'SAML and carried no entityID, so its identifier is being ' +
              'used as one. Its per-service-provider metadata is live from ' +
              'now. Set samlEntityId explicitly to use a different name.');
  }
  log.debug("Leaving fillPrimaryNames(). " +
            (filled.length ? filled.join(', ') : 'Nothing to fill.'));
  return filled;
}

// ---------------------------------------------------------------------------
// WHO PUT A RETURN ADDRESS ON THE ENTRY, AND THE ONE FUNCTION THAT DECIDES
// WHETHER IT COUNTS AS REGISTERED (2026-09-12).
//
// Development mode writes the return address a request NAMED — a SAML ACS URL,
// a SAML 1.1 `shire`, a WS-Federation `wreply`, the callback the console and
// portal learn from a Host header — onto the very attribute product mode
// checks a request against. That is fine while nothing trusts it. It stopped
// being fine the moment a realm could be switched to product: every address
// development had learnt came across as though an operator had registered it,
// and the root CLAUDE.md's answer was a sentence — "review them before the
// switch" — which is documentation and not enforcement.
//
// **SO THE ENTRY RECORDS PROVENANCE**, on `appReturnAddressObserved`, one
// value per marked address, `<attribute> <address>`. A development sighting
// that ADDS an address marks it; an operator who confirms it, discards it or
// writes it explicitly removes the mark.
//
// **`returnAddressesOf()` IS THE WHOLE RULE AND EVERY CHECK ASKS IT.** Four
// places decide whether a return address is registered — both SAML profiles,
// WS-Federation, and the console's and portal's own OIDC client through
// `clientConfigOf()` — and teaching four call sites to read a mark would be
// four places for one of them to forget. They ask for an attribute's addresses
// and get two lists back: `registered`, what the check may believe in the mode
// this realm is in, and `unconfirmed`, what it refused to believe because the
// mark is still there, so that a refusal can say how to confirm it rather than
// reading as though the address were not on the entry at all.
//
// **DEVELOPMENT BELIEVES EVERYTHING, MARKED OR NOT**, which is the
// development behaviour this change is not allowed to move: `unconfirmed` is
// always empty there. **PRODUCT BELIEVES ONLY THE UNMARKED.**
//
// **WHAT IT CANNOT DO IS TELL AN ADDRESS RECORDED BEFORE THE MARK EXISTED
// FROM A REGISTERED ONE.** Neither carries a mark, and guessing — "anything a
// sighting could have written" — would refuse addresses operators really did
// register. That half stays a review, and every surface that describes this
// says so.
// ---------------------------------------------------------------------------
function observedMarkFor(attribute, value) {
  log.debug("Entering observedMarkFor().");
  log.debug("Leaving observedMarkFor().");
  return String(attribute) + ' ' + String(value);
}

// One stored mark back into its two halves, or null for a value this service
// did not write — an `ldapmodify` reaches this attribute like every other, and
// a mark naming an attribute that is not a return address, or naming nothing,
// is not a mark on anything. It is skipped rather than refused because a
// READ must not fail over something only a write could have prevented.
function parseObservedMark(text) {
  log.debug("Entering parseObservedMark().");
  const raw = String(text == null ? '' : text);
  const at = raw.indexOf(' ');
  if (at <= 0) {
    log.debug("Leaving parseObservedMark().");
    return null;
  }
  const attribute = raw.slice(0, at);
  const value = raw.slice(at + 1).trim();
  if (RETURN_ADDRESS_ATTRIBUTES.indexOf(attribute) < 0 || !value) {
    log.debug("Leaving parseObservedMark().");
    return null;
  }
  log.debug("Leaving parseObservedMark().");
  return { attribute: attribute, value: value };
}

// A `view()`, a record or a bare fields object — the three shapes a caller has
// in hand, which is identifiersOf()'s reason for taking all three.
function fieldsOfSource(source) {
  log.debug("Entering fieldsOfSource().");
  const holder = source || {};
  log.debug("Leaving fieldsOfSource().");
  return holder.fields || holder;
}

// Every readable mark on an entry, with whether the address it marks is still
// ON the attribute. A mark whose address is gone (an `ldapmodify` removed the
// value and left the mark) is `held: false`: it decides nothing, because there
// is no address for it to withhold, and it is listed so that it can be tidied.
/**
 * Lists every observed-address mark on an entry, with whether the address it
 * marks is still on the attribute.
 *
 * @param source - a `view()`, a record, or a bare fields object
 * @returns the marks
 */
function observedReturnAddresses(source) {
  log.debug("Entering observedReturnAddresses().");
  const fields = fieldsOfSource(source);
  const rows = [];
  valuesOf(fields[OBSERVED_ADDRESS_ATTRIBUTE]).forEach(function (mark) {
    const parsed = parseObservedMark(mark);
    if (!parsed) {
      return;
    }
    rows.push({ attribute: parsed.attribute, value: parsed.value,
                held: valuesOf(fields[parsed.attribute]).indexOf(
                    parsed.value) >= 0 });
  });
  log.debug("Leaving observedReturnAddresses(). " + rows.length + " mark(s).");
  return rows;
}

/**
 * Splits the return addresses an attribute holds into those registered and
 * those only observed.
 *
 * In development every address counts; in product an observed one is withheld
 * until confirmed.
 *
 * @param source - a `view()`, a record, or a bare fields object
 * @param attribute - the return-address attribute
 * @returns the attribute, the registered addresses and the unconfirmed ones
 */
function returnAddressesOf(source, attribute) {
  log.debug("Entering returnAddressesOf(). attribute=" + attribute);
  const fields = fieldsOfSource(source);
  const values = valuesOf(fields[attribute]);
  const marked = observedReturnAddresses(fields)
    .filter(function (row) { return row.attribute === attribute; })
    .map(function (row) { return row.value; });
  if (mode.acceptsUnregisteredAddresses()) {
    log.debug("Leaving returnAddressesOf(). Development believes all " +
              values.length + ".");
    return { attribute: attribute, registered: values, unconfirmed: [] };
  }
  const registered = values.filter(function (one) {
    return marked.indexOf(one) < 0;
  });
  const unconfirmed = values.filter(function (one) {
    return marked.indexOf(one) >= 0;
  });
  log.debug("Leaving returnAddressesOf(). Product: " + registered.length +
            " registered, " + unconfirmed.length + " still marked observed.");
  return { attribute: attribute, registered: registered,
           unconfirmed: unconfirmed };
}

// Mark what a sighting ADDED. `before` is the attribute's values before the
// write, so an address that was already on the entry — registered by hand, or
// recorded before the mark existed — is never marked by being seen again: a
// sighting may not demote a registration.
function markObservedAddresses(record, attribute, before) {
  log.debug("Entering markObservedAddresses().");
  let changed = false;
  valuesOf(record.fields[attribute]).forEach(function (one) {
    if (before.indexOf(one) >= 0) {
      return;
    }
    if (setField(record, OBSERVED_ADDRESS_ATTRIBUTE,
                 observedMarkFor(attribute, one))) {
      changed = true;
    }
  });
  log.debug("Leaving markObservedAddresses().");
  return changed;
}

// Take one mark off, whatever it holds. Answers whether anything was there.
// The last mark takes the attribute with it, which is what the remove branch
// of updateApplication() does for every other multi-valued attribute.
function clearObservedMark(record, attribute, value) {
  log.debug("Entering clearObservedMark().");
  const have = valuesOf(record.fields[OBSERVED_ADDRESS_ATTRIBUTE]);
  const left = have.filter(function (mark) {
    const parsed = parseObservedMark(mark);
    return !(parsed && parsed.attribute === attribute &&
             parsed.value === String(value));
  });
  if (left.length === have.length) {
    log.debug("Leaving clearObservedMark().");
    return false;
  }
  if (left.length) {
    record.fields[OBSERVED_ADDRESS_ATTRIBUTE] = left;
  } else {
    delete record.fields[OBSERVED_ADDRESS_ATTRIBUTE];
  }
  log.debug("Leaving clearObservedMark().");
  return true;
}

// The mode question, under a name of its own for the one function that needs
// it: updateApplication() has a local called `mode` (the change's verb) that
// shadows this module's `mode`, and reaching through the shadow is a bug that
// reads correctly.
function acceptsSightedAddresses() {
  log.debug("Entering acceptsSightedAddresses().");
  log.debug("Leaving acceptsSightedAddresses().");
  return mode.acceptsUnregisteredAddresses();
}

// ---------------------------------------------------------------------------
// SEEN — the one way an application gets into this registry.
//
// Called wherever a protocol ACCEPTS an application identifier, which is not
// the same moment as accepting a credential and therefore not the same funnel.
// That is worth stating because the user side has exactly one funnel and this
// side cannot: `admin_stats.recordAuthentication()` is reached when a PERSON is
// authenticated, and in the authorization code flow that happens in `authn.js`,
// which knows nothing about OAuth by design — the sign-in screen never reads a
// client_id. So the application is recorded where its own protocol decides it
// is real, and each of those points is named in the module that owns it.
//
// `detail` carries whatever that protocol knows:
//
//   identifier  REQUIRED — the client_id, wtrealm, AppliesTo, SPN, entityID
//   kind        one of KIND_IDS, or a LIST of them where an application is
//               genuinely several things at once — a wtrealm is both a
//               WS-Federation application and the audience of the assertion it
//               was handed. A list is one sighting and counts once
//   protocol    the family name, as /admin/users spells it
//   name        a friendly name, where there is one
//   fields      {schemaAttribute: value}, applied through setField()
//   sessionId   the sign-on session this happened on, when there is one
//   user        the identity key of whoever authenticated, when there is one
//   counts      false to record the appearance WITHOUT counting an
//               authentication — an authorization request is not an
//               authentication, and counting one there would double every
//               code flow
//
// ON THE DISTINCT COUNTS. `appSessions` and `appUsers` are counts of distinct
// ids, and the ids themselves are deliberately not kept on the entry — so this
// function cannot check whether the session it is looking at was already
// counted. It increments when the caller passes one that differs from the LAST
// one recorded, which is right for the ordinary case (a session signs in to an
// application once) and undercounts a person who alternates between two
// applications and back. That is the honest trade for not putting an unbounded
// list of session ids in a directory entry, and it is why the schema calls
// these counts rather than lists.
// ---------------------------------------------------------------------------
/**
 * Records a sighting of an application at a protocol endpoint, creating its
 * entry on first sight and accumulating what it did.
 *
 * @param detail - `identifier`, `kind`, `protocol` and what the endpoint
 *   observed (redirect URIs, scopes, the session)
 * @returns the record, or null for an empty identifier
 */
function seen(detail) {
  log.debug("Entering seen().");
  const info = detail || {};
  const identifier = String(info.identifier == null ? '' :
                            info.identifier).trim();
  // Normalised ONCE, because three lines below print it and a bare `info.kind`
  // renders a list as "a,b" in one of them and not in the others.
  const statedKinds = (Array.isArray(info.kind) ? info.kind : [info.kind])
    .filter(Boolean).map(function (one) { return String(one); });
  const kindPhrase = statedKinds.length ? ' (' + statedKinds.join(', ') + ')' :
                     '';
  log.debug("Entering seen(). identifier=" + (identifier || '(none)') +
            ", kind=" + (statedKinds.join(', ') || '(unstated)'));
  if (!identifier) {
    log.debug("Leaving seen(). There was no identifier to record.");
    log.debug("Leaving seen().");
    return null;
  }
  const loaded = load(identifier);
  const record = loaded.record;
  const known = loaded.known;
  // **PRODUCT MODE RECORDS A SIGHTING AND CREATES NOTHING** (2026-09-06). An
  // application entry appearing because a protocol ACCEPTED an identifier is
  // the behaviour that lets a client point at this service with any client_id
  // and get a working exchange — which is most of what makes it a mock, and
  // exactly what product mode removes.
  //
  // **IT RETURNS NULL RATHER THAN THROWING, AND THE CALLER DECIDES.** This
  // function is reached from a score of protocol sites, all of them in the
  // middle of an exchange, and none of them wants the registry to be able to
  // fail a request: the REFUSAL belongs at the protocol's own door, where it
  // can be said in that protocol's own vocabulary. What this guarantees is
  // only that nothing was written.
  if (!known && !mode.autoCreates()) {
    log.info('applications: product mode, so "' + identifier + '"' +
             kindPhrase +
             ' was NOT created on sight. An application must be registered ' +
             'ahead of time, through the console, /admin-api, RFC 7591 or ' +
             'an LDAP add under ou=applications (which registers it); an ' +
             'entry a sighting filed is not a registration.');
    log.debug("Leaving seen(). Product mode creates nothing.");
    return null;
  }
  const now = Date.now();
  let changed = !known;
  // A COUNTER ON AN APPLICATION THAT ALREADY EXISTS IS NOT A RECORD THE NEXT
  // REQUEST READS (#878). The authorization response's sighting increments
  // appAuthentications and, when the session or the user is new, the session
  // and user counts. The token endpoint does not read them. They are still
  // written, and another node still sees them through the change log, but
  // the response is not held for the commit: a crash of postgres can lose
  // the last fraction of a second of them, the same trade as the rate-limit
  // windows (#856). A new application, and a new kind, protocol, name, note
  // or any other field — a scope, a redirect, an authorization server, a
  // grant type, an observed return address — stays a durable write. The
  // password rehash is not this and stays held.
  let structural = !known;

  // ONE SIGHTING MAY NAME SEVERAL KINDS, and two protocols need it to. A
  // wtrealm handed a SAML 1.1 assertion is a WS-Federation application AND the
  // audience of that assertion — both are true of the same request, and the
  // registry accumulates rather than choosing. Passing a list rather than
  // calling seen() twice matters: a second call would count a second
  // authentication for one act, which is the trap `counts: false` exists for
  // one field over.
  statedKinds.forEach(function (kind) {
    if (KIND_IDS.indexOf(kind) < 0) {
      log.warn('applications: "' + kind + '" is not one of the kinds this ' +
               'registry knows ' +
               '(' + KIND_IDS.join(', ') + '). It is recorded as ' +
               'given, which is how one application comes to be listed under ' +
               'two spellings — fix the caller or add a row to KINDS.');
    }
    if (addTo(record.kinds, kind)) {
      changed = true;
      structural = true;
    }
  });
  if (info.protocol && addTo(record.protocols, info.protocol)) {
    changed = true;
    structural = true;
  }
  if (info.name) {
    const name = String(info.name);
    if (record.name !== name) {
      record.name = name;
      changed = true;
      structural = true;
    }
  }
  if (info.note && noteDescription(record, info.note)) {
    changed = true;
    structural = true;
  }

  // **A SIGHTING MAY NOT WRITE A RETURN ADDRESS WHERE ONLY A REGISTERED ONE IS
  // BELIEVED** (2026-09-12). A family's `redirectAttribute` — an ACS URL, a
  // wreply, a redirect URI — is what product mode checks a request's return
  // address AGAINST (`mode.acceptsUnregisteredAddresses()`). Development writes
  // what it observed into that same attribute, and that is fine while nothing
  // trusts it; in product it would make the check circular, since the request
  // being judged would be the one that put the address on the list. So a
  // sighting's value for any of those attributes is dropped here, in the one
  // funnel every protocol site reaches, and the entry holds only what was
  // DECLARED.
  //
  // **AND WHAT DEVELOPMENT DOES WRITE IS MARKED AS OBSERVED (2026-09-12).**
  // This comment used to end: "What this does not undo is a realm switched from
  // development to product, whose entries still carry the addresses development
  // observed — … the thing an operator has to review by hand before the
  // switch." Every address a development sighting ADDS now gets a mark on
  // `appReturnAddressObserved`, and returnAddressesOf() — which every
  // return-address check asks — withholds a marked address in product until an
  // operator confirms it. What is still a review by hand is an address recorded
  // before the mark existed, because nothing can tell it from a registration.
  const guarded = mode.acceptsUnregisteredAddresses() ? [] :
                  RETURN_ADDRESS_ATTRIBUTES;
  Object.keys(info.fields || {}).forEach(function (name) {
    if (guarded.indexOf(name) >= 0) {
      log.info('applications: product mode, so a sighting of "' + identifier +
               '" ' +
               'did not write ' + name + ' — a return address is registered, ' +
               'never learnt from the request it would be checked against.');
      return;
    }
    const isAddress = RETURN_ADDRESS_ATTRIBUTES.indexOf(name) >= 0;
    const before = isAddress ? valuesOf(record.fields[name]) : [];
    if (setField(record, name, info.fields[name])) {
      changed = true;
      structural = true;
    }
    if (isAddress && markObservedAddresses(record, name, before)) {
      log.info('applications: a sighting of "' + identifier + '" wrote a new ' +
               name +
               ' and marked it OBSERVED. Development uses it as it is; ' +
               'product will refuse it until it is confirmed on the ' +
               'application\'s page.');
      changed = true;
      structural = true;
    }
  });

  record.firstAt = record.firstAt || now;
  record.lastAt = now;
  if (info.counts !== false) {
    record.authentications++;
    changed = true;
  }
  // See the note above about what these can and cannot know.
  if (info.sessionId &&
      record.fields.appLastSession !== String(info.sessionId)) {
    record.sessionCount++;
    setField(record, 'appLastSession', info.sessionId);
    changed = true;
  }
  if (info.user && record.fields.appLastUser !== String(info.user)) {
    record.userCount++;
    setField(record, 'appLastUser', info.user);
    changed = true;
  }

  if (!changed) {
    log.debug("Leaving seen(). It was already known and said nothing new.");
    log.debug("Leaving seen().");
    return record;
  }
  // Counter-only: the entry was already there and nothing but the counts
  // moved. `appLastSession` and `appLastUser` travel with those counts.
  const observation = known && !structural;
  if (!save(record, observation ? { observation: true } : undefined) &&
      store()) {
    // A directory is there and would not take the entry — the container is at
    // applications.max. Nothing else records it: the protocol exchange that
    // made this sighting goes on regardless, and the audit row below describes
    // what was SEEN rather than what was written.
    audit.failure('STS-REG-0020', {
      protocol: String(info.protocol || 'unstated'), channel: 'internal',
      actor: info.user || '', target: identifier,
      summary: 'The application registry could not write "' + identifier +
               '": the ou=applications container is full (applications.max) ' +
               'or the directory refused the entry.',
      outcome: 'error'
    });
  }

  if (!known) {
    log.debug('applications: first sight of "' + identifier + '"' +
              kindPhrase + '. ' + count() +
              ' application(s) in the directory.');
  }

  // The audit row. `application.create` on first sight and
  // `application.update` when an existing record learned something — never for
  // a repeat that changed nothing, or every token request would produce a row
  // saying nothing happened.
  //
  // audit() cannot throw (see its header) and carries no credential: neither
  // the client secret nor the registration access token that may be on this
  // record is ever a field here.
  audit.audit({
    action: known ? 'application.update' : 'application.create',
    actor: info.user || '',
    protocol: String(info.protocol || 'unstated'),
    channel: 'internal',
    target: identifier,
    summary: (known ? 'Application "' : 'A new application "') + identifier +
             (known ? '" recorded something new' : '" was seen for the first ' +
                                                   'time') +
             kindPhrase,
    detail: {
      identifier: identifier,
      kinds: record.kinds.join(', '),
      protocols: record.protocols.join(', '),
      authentications: record.authentications,
      registered: record.registered
    }
  });
  log.debug("Leaving seen(). " +
            (known ? "It was already known." : "It is new."));
  log.debug("Leaving seen().");
  return record;
}

// ---------------------------------------------------------------------------
// DYNAMIC CLIENT REGISTRATION (RFC 7591) LIVES IN THE DIRECTORY.
//
// It used to be a `registeredClients` Map in oauth2.js. It moved for the
// one-store rule: this registry would otherwise hold half of what is known
// about a client and that Map the other half, and the first time the two
// disagreed about a redirect URI it would be an RFC 9700 refusal nobody could
// explain. oauth2.js now reads through `registrationOf()` and writes through
// these three functions, which is the same number of call sites it had.
//
// The document is stored WHOLE in `appRegistrationJson` — see that row in the
// schema for why an attribute set cannot replace it — and the members that DO
// have attributes are written to them as well, because those attributes are
// what the checks read and what an operator edits.
// ---------------------------------------------------------------------------
// `options.created` says the entry is new with this registration, which is
// when its response modes are derived (below).
function applyRegistrationFields(record, registration, statement, options) {
  log.debug("Entering applyRegistrationFields().");
  const meta = registration || {};
  // HOW A SOFTWARE STATEMENT LET IT IN (RFC 7591 section 2.3, 2026-09-13), as
  // three facts `oauth-oidc/software_statement.ts` verified — never read off
  // the document, whose `software_statement` member is only the string the
  // client sent. An ABSENT statement CLEARS all three, for RFC 9701's reason
  // below: RFC 7592 section 2.2 replaces the whole registration.
  softwareStatementFactNames().forEach(function (name) {
    delete record.fields[name];
  });
  if (statement && statement.issuer) {
    setField(record, 'appSoftwareStatementIssuer', statement.issuer);
    setField(record, 'appSoftwareStatementTrusted',
             statement.trusted ? 'TRUE' : 'FALSE');
    setField(record, 'appSoftwareStatementPublisher', statement.publisher);
  }
  setField(record, 'appRegistrationJson', JSON.stringify(meta));
  setField(record, 'appRegistrationAccessToken',
           meta.registration_access_token);
  setField(record, 'oauthClientId', record.identifier);
  // The registration's secret, with the expiry its document publishes.
  putClientSecret(record, meta.client_secret,
    { expiresAt: Number(meta.client_secret_expires_at) || 0 });
  // RFC 7591's key members. `jwks` is stored as text because that is what the
  // verifier parses and what an operator edits; `jwks_uri` is recorded and,
  // since #120, fetched when a key is needed (see its schema row).
  if (meta.jwks) {
    setField(record, 'oauthJwks',
             typeof meta.jwks === 'string' ? meta.jwks :
             JSON.stringify(meta.jwks));
  }
  setField(record, 'oauthJwksUri', meta.jwks_uri);
  // RFC 8705 section 2.1.2's five subject parameters and section 3.4's flag,
  // and an ABSENT member is CLEARED — the RFC 9701 rule below, for its reason:
  // RFC 7592 section 2.2 replaces the whole registration, and a client that
  // moved from one subject parameter to another must not end up holding both,
  // which `mtlsMetadataProblem()` refuses and the verifier refuses again.
  certificateSubject.MEMBER_NAMES.forEach(function (member) {
    const attribute = certificateSubject.MEMBERS[member].attribute;
    delete record.fields[attribute];
    if (typeof meta[member] === 'string' && meta[member].trim()) {
      setField(record, attribute, meta[member].trim());
    }
  });
  if (typeof meta.tls_client_certificate_bound_access_tokens === 'boolean') {
    setField(record, TLS_BOUND_TOKENS_ATTRIBUTE,
             meta.tls_client_certificate_bound_access_tokens ? 'TRUE' :
                                                              'FALSE');
  } else {
    delete record.fields[TLS_BOUND_TOKENS_ATTRIBUTE];
  }
  // RFC 9701 section 6's three, and an ABSENT member is CLEARED rather than
  // left alone — unlike the members above, and on purpose. RFC 7592 section
  // 2.2 replaces the whole registration, so a client that updates without
  // `introspection_encrypted_response_alg` has withdrawn it; keeping the stored
  // one would go on encrypting responses to a key the client may have retired,
  // which it would see as introspection having stopped working.
  Object.keys(INTROSPECTION_ATTRIBUTES).forEach(function (member) {
    const attribute = INTROSPECTION_ATTRIBUTES[member];
    const value = String(meta[member] || '').trim();
    if (value) {
      setField(record, attribute, value);
    } else {
      delete record.fields[attribute];
    }
  });
  // RFC 9101's five, CLEARED when absent for the introspection members'
  // reason: an RFC 7592 update replaces the registration, and a request_uri
  // the client withdrew must stop being one this service will fetch.
  delete record.fields.oauthRequestUri;
  if (Array.isArray(meta.request_uris) && meta.request_uris.length) {
    setField(record, 'oauthRequestUri', meta.request_uris.map(function (one) {
      return String(one).trim();
    }));
  }
  ['request_object_signing_alg', 'request_object_encryption_alg',
   'request_object_encryption_enc'].forEach(function (member) {
    const attribute = REQUEST_OBJECT_ATTRIBUTES[member];
    const value = String(meta[member] || '').trim();
    if (value) {
      setField(record, attribute, value);
    } else {
      delete record.fields[attribute];
    }
  });
  if (typeof meta.require_signed_request_object === 'boolean') {
    setField(record, 'oauthRequireSignedRequestObject',
             meta.require_signed_request_object ? 'TRUE' : 'FALSE');
  } else {
    delete record.fields.oauthRequireSignedRequestObject;
  }
  // RFC 9126 section 6, the same way: an update that omits it clears it.
  if (typeof meta.require_pushed_authorization_requests === 'boolean') {
    setField(record, 'oauthRequirePushedAuthorizationRequests',
             meta.require_pushed_authorization_requests ? 'TRUE' : 'FALSE');
  } else {
    delete record.fields.oauthRequirePushedAuthorizationRequests;
  }
  // OIDC Core sections 8 and 9 (#118), the same way: an update that omits
  // one clears it.
  Object.keys(OIDC_SUBJECT_ATTRIBUTES).forEach(function (member) {
    const value = String(meta[member] || '').trim();
    if (value) {
      setField(record, OIDC_SUBJECT_ATTRIBUTES[member], value);
    } else {
      delete record.fields[OIDC_SUBJECT_ATTRIBUTES[member]];
    }
  });
  // NATIVE SSO (#130): ONLY FROM A TRUSTED SOFTWARE STATEMENT. The group is
  // the boundary between apps that may share a device session, so a client
  // that could name its own would join any vendor's apps. A registration
  // without such a statement leaves what an administrator set alone; one
  // with it writes what the statement's issuer said.
  if (statement && statement.trusted &&
      Object.prototype.hasOwnProperty.call(statement, 'nativeSso')) {
    setField(record, 'oauthNativeSso', statement.nativeSso ? 'TRUE' : 'FALSE');
    if (statement.nativeSsoGroup) {
      setField(record, 'oauthNativeSsoGroup', statement.nativeSsoGroup);
    } else {
      delete record.fields.oauthNativeSsoGroup;
    }
  }
  // CIBA section 4 (#131), the same way: an update that omits one clears it.
  Object.keys(CIBA_ATTRIBUTES).forEach(function (member) {
    const value = String(meta[member] || '').trim();
    if (value) {
      setField(record, CIBA_ATTRIBUTES[member], value);
    } else {
      delete record.fields[CIBA_ATTRIBUTES[member]];
    }
  });
  // OpenID Provider Commands (#151), the same way.
  if (String(meta.command_endpoint || '').trim()) {
    setField(record, 'oauthCommandEndpoint',
             String(meta.command_endpoint).trim());
  } else {
    delete record.fields.oauthCommandEndpoint;
  }
  if (typeof meta.backchannel_user_code_parameter === 'boolean') {
    setField(record, 'oauthBackchannelUserCodeParameter',
             meta.backchannel_user_code_parameter ? 'TRUE' : 'FALSE');
  } else {
    delete record.fields.oauthBackchannelUserCodeParameter;
  }
  // #290's eleven, the same way: an update that omits one clears it. The acr
  // values go in as one space-separated value, in the registration's order.
  Object.keys(CLIENT_RESPONSE_ATTRIBUTES).forEach(function (member) {
    const attribute = CLIENT_RESPONSE_ATTRIBUTES[member];
    const given = meta[member];
    const value = Array.isArray(given)
      ? given.map(function (one) { return String(one).trim(); })
        .filter(Boolean).join(' ')
      : String(given === undefined || given === null ? '' : given).trim();
    if (value) {
      setField(record, attribute, value);
    } else {
      delete record.fields[attribute];
    }
  });
  // RFC 9396 section 10, the same way: an update that omits it clears it.
  delete record.fields.oauthAuthorizationDetailsTypes;
  if (Array.isArray(meta.authorization_details_types) &&
      meta.authorization_details_types.length) {
    setField(record, 'oauthAuthorizationDetailsTypes',
             meta.authorization_details_types.map(String));
  }
  setField(record, 'oauthRedirectUri', meta.redirect_uris);
  // A REGISTRATION IS AN EXPLICIT STATEMENT, so a redirect URI it names is
  // registered however it first got onto the entry — the same rule an
  // explicit `add` follows in updateApplication(). Without this a client that
  // re-registered through RFC 7592 the callback development had learnt would
  // still be refused in product for a mark its own registration contradicts.
  valuesOf(meta.redirect_uris).forEach(function (uri) {
    clearObservedMark(record, 'oauthRedirectUri', uri);
  });
  setField(record, 'oauthPostLogoutRedirectUri',
           meta.post_logout_redirect_uris);
  // Front-Channel Logout 1.0 section 2. The boolean is written as the string
  // TRUE/FALSE the directory holds, and only when the registration SAID
  // something: RFC 7591 section 2 makes an omitted member false, but "false"
  // and "not stated" are different facts about a client and this registry
  // records which one happened. clientConfigOf() below applies the default.
  setField(record, 'oauthFrontchannelLogoutUri', meta.frontchannel_logout_uri);
  if (meta.frontchannel_logout_session_required !== undefined) {
    setField(record, 'oauthFrontchannelLogoutSessionRequired',
             meta.frontchannel_logout_session_required ? 'TRUE' : 'FALSE');
  }
  // Back-Channel Logout 1.0 section 2.2, the same way (2026-09-17, #36).
  setField(record, 'oauthBackchannelLogoutUri', meta.backchannel_logout_uri);
  if (meta.backchannel_logout_session_required !== undefined) {
    setField(record, 'oauthBackchannelLogoutSessionRequired',
             meta.backchannel_logout_session_required ? 'TRUE' : 'FALSE');
  }
  // RFC 7591 section 2 `client_uri`: "URL string of a web page providing
  // information about the client". That is the application's home page, which
  // is the fact appHomePageUrl holds, so a registered client arrives with one
  // already set and /portal/applications can link it without anybody editing
  // the entry. Unchecked here on purpose — applyRegistrationFields() records
  // what a registration SAID, and homePageOf() refuses to draw a link to
  // anything that is not http or https when it reads.
  setField(record, 'appHomePageUrl', meta.client_uri);
  // OpenID Connect Core section 4's `initiate_login_uri` (#426): an attribute
  // of its own, so /launch/{app} and the console read and edit it where they
  // read every other fact about the client. Held to https by
  // oidcRegistrationProblem() before this runs, and REPLACED rather than
  // kept, for #289's reason below: an RFC 7592 update that drops it means it.
  delete record.fields.oauthInitiateLoginUri;
  setField(record, 'oauthInitiateLoginUri', meta.initiate_login_uri);
  // OpenID Connect Registration section 2's `logo_uri`, `policy_uri` and
  // `tos_uri` (#1300), each an attribute the sign-in and consent screens
  // read (clientDisplayOf()), held to https by oidcRegistrationProblem()
  // before this runs, and REPLACED for the same reason: an update that drops
  // one means the client no longer has it.
  CLIENT_DISPLAY_MEMBERS.forEach(function (row) {
    delete record.fields[row[1]];
    if (typeof meta[row[0]] === 'string') {
      setField(record, row[1], meta[row[0]]);
    }
  });
  // #1329: the language-tagged members, the whole set replaced the way the
  // three untagged URIs are. A document that names none clears the
  // attribute. The registration JSON above still echoes the keys as sent;
  // this attribute is what the screens read. A tagged client_name does
  // not replace the application's name.
  delete record.fields.oauthLocalizedClientMetadata;
  const taggedMeta = LocalizedText.registrationValues(meta);
  if (taggedMeta.length) {
    setField(record, 'oauthLocalizedClientMetadata', taggedMeta);
  }
  // REPLACED, NOT ADDED TO (#289): the endpoints hold the client to these two
  // lists, and RFC 7592 section 2.2 replaces the whole registration, so an
  // update that narrows grant_types must narrow what the client may use. A
  // `multi` setField() only adds.
  const responseTypesBefore = valuesOf(record.fields.oauthResponseType);
  delete record.fields.oauthGrantType;
  delete record.fields.oauthResponseType;
  setField(record, 'oauthGrantType', meta.grant_types);
  setField(record, 'oauthResponseType', meta.response_types);
  // THE RESPONSE MODES IT NEEDS (ASVS 5.0.0 10.4.12, rcbj's decision):
  // derived from the response types just written when this registration
  // CREATES the entry — a dynamic registration, an OpenID Federation one, a
  // seed — unless the entry already holds a list. On an entry that existed
  // (an RFC 7592 update, a registration of an entry somebody made first) a
  // list follows the new response types only where it was the derivation
  // of the old ones: an administrator's list is kept, and an empty one
  // stays empty, so no client stored before this change is restricted by a
  // registration it makes. RFC 7591 and the IANA client-metadata registry
  // have no member naming a response mode, so nothing in the document is
  // read for it.
  if ((options || {}).created) {
    const derivedModes = responseModesFor(record.fields.oauthResponseType);
    if (!valuesOf(record.fields.oauthResponseMode).length &&
        derivedModes.length) {
      setField(record, 'oauthResponseMode', derivedModes);
    }
  } else {
    followDerivedResponseModes(record, responseTypesBefore);
  }
  // #1296: the token response types the registration asked for are ALSO
  // the client's permission to use them, `oauthAllowedTokenResponseTypes`
  // — REPLACED for the same reason. The registration endpoint has already
  // refused any outside `oauth2.dynamicRegistrationTokenResponseTypes`
  // where RFC 9700 mode is in force (`oauth2_bcp.js`'s
  // checkClientRegistration(), STS-OAUTH-0999), so what reaches this line
  // is what the realm let a client enable for itself; outside that mode the
  // attribute is read by nothing and records what was asked.
  delete record.fields.oauthAllowedTokenResponseTypes;
  setField(record, 'oauthAllowedTokenResponseTypes',
           (Array.isArray(meta.response_types) ? meta.response_types : [])
             .map(canonicalResponseType)
             .filter(function (one, index, all) {
               return TOKEN_RESPONSE_TYPES.indexOf(one) >= 0 &&
                      all.indexOf(one) === index;
             }));
  // RFC 7591 section 2's `scope` is a DECLARATION — "the list that the
  // client can use when requesting access tokens" — so it goes on the
  // declared attribute and never on `oauthScope`, which is what the client
  // has ASKED for (#110). CLEARED when absent, for RFC 9701's reason above:
  // RFC 7592 section 2.2 replaces the whole registration. The registration
  // endpoint has already refused a protected scope in it
  // (`common/scope_policy.ts`); a seeded row is this service's own and may
  // declare one.
  delete record.fields.oauthAllowedScope;
  const declaredScope = String(meta.scope || '').split(/\s+/)
    .filter(function (one) { return !!one; });
  if (declaredScope.length) {
    setField(record, 'oauthAllowedScope', declaredScope);
  }
  // RFC 7591 section 2: an omitted method means client_secret_basic, so the
  // attribute states the EFFECTIVE value rather than the absence. An entry
  // saying nothing here would read as "unknown", and RFC 9700 mode's answer for
  // this client is not unknown — it is confidential.
  // REPLACED, NOT ADDED TO, for the grant types' reason above (#466). The
  // flag is the determination of the FIRST method, and a `multi` setField()
  // only adds, so an update that names a method must not leave `none` in
  // front of it. An empty string — the member present and blank — is not an
  // omission and does not clear methods the entry already holds.
  if (meta.token_endpoint_auth_method === undefined) {
    delete record.fields.oauthTokenEndpointAuthMethod;
    setField(record, 'oauthTokenEndpointAuthMethod', 'client_secret_basic');
  } else {
    const statedMethod = String(meta.token_endpoint_auth_method).trim();
    if (statedMethod) {
      delete record.fields.oauthTokenEndpointAuthMethod;
      setField(record, 'oauthTokenEndpointAuthMethod', statedMethod);
    }
  }
  recordOauthConfidential(record);
  log.debug("Leaving applyRegistrationFields().");
}

// `options.softwareStatement` is `software_statement.resolve()`'s account of a
// statement the registration carried — see applyRegistrationFields().
/**
 * Records an RFC 7591 dynamic client registration onto the client's entry,
 * creating it if needed.
 *
 * A document a metadata check refuses is not written.
 *
 * @param clientId - the client id
 * @param registration - the registration document
 * @param options - `softwareStatement` (`software_statement.resolve()`'s
 *   account of it) and `federation` (an OpenID Federation registration)
 * @returns the record, or null when refused
 */
function register(clientId, registration, options) {
  log.debug("Entering register(). client_id=" + clientId);
  // THE BACKSTOP. The registration endpoint asks registrationUriProblem() and
  // introspectionResponseProblem() and answers 400 before calling this; a
  // caller that did not is refused here rather than writing an address or an
  // algorithm nothing would then check.
  const uriProblem = registrationUriProblem(registration) ||
                     introspectionResponseProblem(registration) ||
                     clientResponseMetadataProblem(registration) ||
                     requestObjectMetadataProblem(registration) ||
                     pushedAuthorizationMetadataProblem(registration) ||
                     oidcSubjectMetadataProblem(registration) ||
                     cibaMetadataProblem(registration) ||
                     commandMetadataProblem(registration) ||
                     mtlsMetadataProblem(registration) ||
                     authorizationDetailsMetadataProblem(registration);
  if (uriProblem) {
    log.warn(errorCodes.tag(uriProblem.errorCode) + 'applications: client "' +
             clientId + '" was not registered: ' + uriProblem.description);
    log.debug("Leaving register(). An unusable address.");
    return null;
  }
  const loaded = load(clientId);
  const record = loaded.record;
  const now = Date.now();
  // AN ENTRY ONLY A SIGHTING MADE (ASVS 5.0.0 10.4.12): `seen()` files a
  // client_id the moment a request names it — an OpenID Federation client's
  // first authorization request does, before its automatic registration —
  // and writes no `appRegisteredBy`. A registration turning that into a
  // registered client is its creation for the response modes below; an
  // entry an administrator, a seed or an earlier registration made is not.
  const sightingOnly = loaded.known && !record.registered &&
    !valuesOf(record.fields.appRegisteredBy).length;
  record.registered = true;
  // Only when nobody registered it first: an administrator's entry that later
  // registers through RFC 7591 was still put here by the administrator.
  // A FEDERATION REGISTRATION (#134) says so, and when it ends — replacing
  // whatever an earlier one of the same client said (12.2.2: an existing
  // registration is invalidated by a new one).
  const federated = (options || {}).federation;
  if (federated) {
    setField(record, 'appRegisteredBy', 'oidfed-' + federated.type);
    setField(record, 'appFederationRegistration', String(federated.type));
    setField(record, 'appFederationExpiresAt', String(federated.expiresAt));
    setField(record, 'appFederationTrustAnchor',
             String(federated.trustAnchor));
  } else if (!record.fields.appRegisteredBy) {
    setField(record, 'appRegisteredBy', 'rfc7591');
  }
  record.firstAt = record.firstAt || now;
  record.lastAt = now;
  addTo(record.kinds, 'oauth2-client');
  addTo(record.protocols, 'OAuth 2.0');
  noteDescription(record, federated
    ? 'registered through an OpenID Federation Trust Chain (' +
      federated.type + ')'
    : 'registered through RFC 7591 dynamic client registration');
  if (registration.client_name) record.name = String(registration.client_name);
  applyRegistrationFields(record, registration,
                          (options || {}).softwareStatement,
                          { created: !loaded.known || sightingOnly });
  const written = save(record);
  audit.audit({
    action: loaded.known ? 'application.update' : 'application.create',
    actor: '', protocol: 'OAuth 2.0', channel: 'internal',
    target: String(clientId),
    summary: 'Client "' + clientId + '" registered through ' +
             (federated ? 'OpenID Federation (' + federated.type + ')'
                        : 'RFC 7591'),
    detail: { identifier: String(clientId), registered: true,
              redirectUris: (registration.redirect_uris || []).length,
              storedInDirectory: written }
  });
  if (!written) {
    log.warn(errorCodes.tag(store() ? 'STS-REG-0020' : 'STS-REG-0002') +
             'applications: client "' + clientId + '" was registered but ' +
             'could not be stored — there is no directory (see store()) or ' +
             'it is full. The response to the client is still correct; the ' +
             'RFC 7592 management operations on it will answer 404, because ' +
             'the directory is where they read from.');
  }
  log.debug("Leaving register().");
  return record;
}

/**
 * Replaces a registered client's registration (RFC 7592).
 *
 * @param clientId - the client id
 * @param registration - the new registration document
 * @param options - as for `register()`
 * @returns the record, or null when the client is unknown or the document is
 *   refused
 */
function updateRegistration(clientId, registration, options) {
  log.debug("Entering updateRegistration(). client_id=" + clientId);
  // The same backstop as register().
  const uriProblem = registrationUriProblem(registration) ||
                     introspectionResponseProblem(registration) ||
                     clientResponseMetadataProblem(registration) ||
                     requestObjectMetadataProblem(registration) ||
                     pushedAuthorizationMetadataProblem(registration) ||
                     commandMetadataProblem(registration) ||
                     mtlsMetadataProblem(registration) ||
                     authorizationDetailsMetadataProblem(registration);
  if (uriProblem) {
    log.warn(errorCodes.tag(uriProblem.errorCode) + 'applications: client "' +
             clientId + '" was not updated: ' + uriProblem.description);
    log.debug("Leaving updateRegistration(). An unusable address.");
    return null;
  }
  const loaded = load(clientId);
  if (!loaded.known) {
    log.debug("Leaving updateRegistration(). No such application.");
    return null;
  }
  const record = loaded.record;
  record.lastAt = Date.now();
  if (registration.client_name) record.name = String(registration.client_name);
  applyRegistrationFields(record, registration,
                          (options || {}).softwareStatement);
  save(record);
  log.debug("Leaving updateRegistration().");
  return record;
}

// RFC 7592's delete. The REGISTRATION goes; the application entry stays, with
// `appRegistered` back to FALSE. That is not a half-measure — this registry
// records what this service has SEEN, and deleting the history of an
// application because its registration was withdrawn would lose the fact that
// it was ever here. What RFC 9700 mode reads afterwards is the ATTRIBUTES, not
// this flag: the redirect URIs the registration wrote stay on the entry and
// are still what the client is judged against, and with the secret gone an
// entry declaring a confidential method has nothing on file to check.
//
// The secret and the registration access token are REMOVED with it rather than
// left on the entry: they are credentials for a registration that no longer
// exists, and an entry that kept them would let the deleted client go on
// authenticating in RFC 9700 mode.
/**
 * Deletes a client's registration (RFC 7592), removing its secret and
 * registration access token with it.
 *
 * The redirect URIs the registration wrote stay on the entry.
 *
 * @param clientId - the client id
 * @returns true when a registration was forgotten
 */
function forgetRegistration(clientId) {
  log.debug("Entering forgetRegistration(). client_id=" + clientId);
  const loaded = load(clientId);
  if (!loaded.known) {
    log.debug("Leaving forgetRegistration(). No such application.");
    return false;
  }
  const record = loaded.record;
  record.registered = false;
  if (record.fields.appRegisteredBy === 'rfc7591') {
    delete record.fields.appRegisteredBy;
  }
  delete record.fields.appRegistrationJson;
  delete record.fields.appRegistrationAccessToken;
  delete record.fields.oauthClientSecret;
  // How a software statement let the registration in is a fact about the
  // registration, and goes with it.
  softwareStatementFactNames().forEach(function (name) {
    delete record.fields[name];
  });
  // The flag follows the methods that remain (#466). Forcing FALSE here
  // while a confidential method stayed was the same contradiction the other
  // way round: the entry said public and still authenticated. The method is
  // left as the registration wrote it; what changes is `registered`, which
  // is what an empty method list is read against.
  recordOauthConfidential(record);
  noteDescription(record, 'its RFC 7592 registration was deleted');
  record.lastAt = Date.now();
  save(record);
  log.debug("Leaving forgetRegistration(). The registration is gone; the " +
            "entry stays.");
  return true;
}

// The three attributes applyRegistrationFields() writes about a software
// statement, named once.
function softwareStatementFactNames() {
  log.debug("Entering softwareStatementFactNames().");
  log.debug("Leaving softwareStatementFactNames().");
  return ['appSoftwareStatementIssuer', 'appSoftwareStatementTrusted',
          'appSoftwareStatementPublisher'];
}

// ---------------------------------------------------------------------------
// HOW A REGISTERED CLIENT GOT IN, as far as a software statement goes, or null
// when it presented none. `oauth2.js` asks it before an RFC 7592 update, which
// must carry a statement from the same issuer where the endpoint is closed
// (`software_statement.updateProblem()`), and the application's page draws it.
// ---------------------------------------------------------------------------
/**
 * Returns how a registered client got in as far as a software statement goes:
 * the statement's issuer and what it said.
 *
 * @param clientId - the client id
 * @returns the facts, or null when it presented none
 */
function softwareStatementFactsOf(clientId) {
  log.debug("Entering softwareStatementFactsOf().");
  const loaded = load(clientId);
  // The facts are the Application's (#1579).
  const app = DomainClasses.Application.fromEntry(
    loaded.known ? (loaded.record.fields || {}) : {});
  const one = function (value) {
    log.debug("Entering one().");
    const values = valuesOf(value);
    log.debug("Leaving one().");
    return values.length ? String(values[0]) : '';
  };
  const issuer = one(app.softwareStatementIssuer);
  if (!issuer) {
    log.debug("Leaving softwareStatementFactsOf(). None.");
    return null;
  }
  log.debug("Leaving softwareStatementFactsOf().");
  return { issuer: issuer,
           trusted: one(app.softwareStatementTrusted) === 'TRUE',
           publisher: one(app.softwareStatementPublisher) };
}

// Has a federation registration ended (#134, 12.3)? Its expiry is checked
// at the read, whenever the job that removes it last ran.
/**
 * Says whether an OpenID Federation registration has ended, checked at the
 * read.
 *
 * @param fields - the entry's fields
 * @returns true when the entry was registered through a federation and its
 *   expiry has passed
 */
function federationExpired(fields) {
  log.debug("Entering federationExpired().");
  const at = Number((fields || {}).appFederationExpiresAt);
  log.debug("Leaving federationExpired().");
  return !!(fields && fields.appFederationRegistration) &&
         !(at > Math.floor(Date.now() / 1000));
}

// How a client was registered through an OpenID Federation — 'automatic',
// 'explicit' — or '' for any other client or one whose registration ended
// (#187: a request object from an automatically registered relying party is
// held to OpenID Federation 1.1 section 12.1.1.1 on every request).
/**
 * Returns how a client was registered through an OpenID Federation.
 *
 * @param clientId - the client id
 * @returns `automatic` or `explicit`, or '' for any other client or one whose
 *   registration ended
 */
function federationRegistrationTypeOf(clientId) {
  log.debug("Entering federationRegistrationTypeOf().");
  const loaded = load(clientId);
  const fields = (loaded.known && loaded.record && loaded.record.fields) || {};
  const out = fields.appFederationRegistration && !federationExpired(fields)
    ? String(fields.appFederationRegistration) : '';
  log.debug("Leaving federationRegistrationTypeOf(). " + (out || 'none'));
  return out;
}

// Every application registered through an OpenID Federation, for the job
// that removes the ones past their expiry and for the console.
/**
 * Lists every application registered through an OpenID Federation, for the
 * expiry job and the console.
 *
 * @returns each one's identifier, registration type, expiry and Trust Anchor
 */
function federatedRegistrations() {
  log.debug("Entering federatedRegistrations().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving federatedRegistrations(). No directory.");
    return [];
  }
  const out = [];
  backing.allApplications().forEach(function (entry) {
    const record = recordFromAttributes(entry.attributes);
    const f = record.fields;
    if (f.appFederationRegistration) {
      out.push({ identifier: String(record.identifier || f.oauthClientId ||
                                    ''),
                 type: String(f.appFederationRegistration),
                 expiresAt: Number(f.appFederationExpiresAt) || 0,
                 trustAnchor: String(f.appFederationTrustAnchor || ''),
                 expired: federationExpired(f) });
    }
  });
  log.debug("Leaving federatedRegistrations(). " + out.length);
  return out;
}

// What oauth2.js's `registeredClients.get(id)` used to answer: the RFC 7591
// record, or null for an application that merely turned up. "Registered" is the
// distinction RFC 9700 mode's redirect URI and client authentication rules turn
// on, so an application with no registration must answer null rather than a
// half-filled object.
//
// THE ATTRIBUTES WIN. The stored document is the starting point — it is the
// only thing that can carry a member with no attribute of its own — and then
// every member that has one is overwritten from it. That is what makes an
// `ldapmodify` of `oauthRedirectUri` a configuration change rather than a note.
/**
 * Returns the registration document a client holds, with every member that has
 * an attribute read from that attribute.
 *
 * @param clientId - the client id
 * @returns the document, or null for an application that merely turned up
 */
function registrationOf(clientId) {
  log.debug("Entering registrationOf().");
  const loaded = load(clientId);
  if (!loaded.known || !loaded.record.registered ||
      federationExpired(loaded.record.fields)) {
    log.debug("Leaving registrationOf().");
    return null;
  }
  const record = loaded.record;
  /** @type {any} */
  let document = {};
  const raw = record.fields.appRegistrationJson;
  if (raw) {
    try {
      document = JSON.parse(raw);
    } catch (e) {
      // Somebody edited the attribute by hand and left it unparseable. The
      // attributes below still describe this client, so the registration is
      // rebuilt from them alone rather than the client being told it does not
      // exist — and the reason is logged, because a hand-edited entry silently
      // losing half its members is worse than either outcome.
      log.warn(errorCodes.tag('STS-REG-0024') +
               'applications: appRegistrationJson on "' + clientId + '" is ' +
               'not valid JSON and was ignored; the registration is rebuilt ' +
               'from the attributes beside it. ' + e.message);
      document = {};
    }
  }
  const fields = record.fields;
  // The PRIMARY secret and its expiry — RFC 7591 publishes one.
  const primarySecret = primaryClientSecretOf(fields);
  if (primarySecret) {
    document.client_secret = primarySecret.secret;
    document.client_secret_expires_at = primarySecret.expiresAt;
  }
  if (fields.appRegistrationAccessToken !== undefined) {
    document.registration_access_token = registrationAccessTokenOf(fields);
  }
  if (fields.oauthRedirectUri) document.redirect_uris =
      fields.oauthRedirectUri.slice(0);
  if (fields.oauthPostLogoutRedirectUri) {
    document.post_logout_redirect_uris =
        fields.oauthPostLogoutRedirectUri.slice(0);
  }
  if (fields.oauthFrontchannelLogoutUri !== undefined) {
    document.frontchannel_logout_uri = fields.oauthFrontchannelLogoutUri;
  }
  if (fields.oauthFrontchannelLogoutSessionRequired !== undefined) {
    document.frontchannel_logout_session_required =
      String(fields.oauthFrontchannelLogoutSessionRequired).toUpperCase() === 'TRUE';
  }
  if (fields.oauthBackchannelLogoutUri !== undefined) {
    document.backchannel_logout_uri = fields.oauthBackchannelLogoutUri;
  }
  if (fields.oauthBackchannelLogoutSessionRequired !== undefined) {
    document.backchannel_logout_session_required =
      String(fields.oauthBackchannelLogoutSessionRequired)
        .toUpperCase() === 'TRUE';
  }
  // OpenID Provider Commands (#151).
  if (valuesOf(fields.oauthCommandEndpoint)[0]) {
    document.command_endpoint =
      String(valuesOf(fields.oauthCommandEndpoint)[0]);
  }
  if (fields.oauthGrantType) document.grant_types = fields.oauthGrantType.slice(
      0);
  if (fields.oauthResponseType) document.response_types =
      fields.oauthResponseType.slice(0);
  // RFC 7591's member is ONE string, so a client declaring several methods
  // reports the first (2026-10-01).
  if (valuesOf(fields.oauthTokenEndpointAuthMethod).length) {
    document.token_endpoint_auth_method =
      String(valuesOf(fields.oauthTokenEndpointAuthMethod)[0]);
  }
  // RFC 7591 section 3.2.1 returns the registered `scope`, and the
  // attribute is what an operator edits (#110) — so it is read from there,
  // and a list cleared on the console is a member the document no longer
  // carries.
  const allowedScope = valuesOf(fields.oauthAllowedScope).map(String)
    .filter(function (one) { return !!one.trim(); });
  if (allowedScope.length) {
    document.scope = allowedScope.join(' ');
  } else {
    delete document.scope;
  }
  // RFC 9701's three, from the attributes, so an operator's edit is what RFC
  // 7592's read hands back — and an attribute cleared on the console is a
  // member the document no longer carries.
  Object.keys(INTROSPECTION_ATTRIBUTES).forEach(function (member) {
    const held = fields[INTROSPECTION_ATTRIBUTES[member]];
    if (held !== undefined && String(held).trim()) {
      document[member] = String(held);
    } else {
      delete document[member];
    }
  });
  // OIDC Core sections 8 and 9's three (#118), the same way.
  Object.keys(OIDC_SUBJECT_ATTRIBUTES).forEach(function (member) {
    const held = fields[OIDC_SUBJECT_ATTRIBUTES[member]];
    if (held !== undefined && String(held).trim()) {
      document[member] = String(held);
    } else {
      delete document[member];
    }
  });
  // #290's eleven, the same way, in their registration shapes.
  const responseMembers = clientResponseMembersOf(fields, clientId);
  Object.keys(CLIENT_RESPONSE_ATTRIBUTES).forEach(function (member) {
    if (responseMembers[member] !== undefined) {
      document[member] = responseMembers[member];
    } else {
      delete document[member];
    }
  });
  // And RFC 9101's five, the same way.
  const requestUris = valuesOf(fields.oauthRequestUri).map(String);
  if (requestUris.length) {
    document.request_uris = requestUris;
  } else {
    delete document.request_uris;
  }
  ['request_object_signing_alg', 'request_object_encryption_alg',
   'request_object_encryption_enc'].forEach(function (member) {
    const held = fields[REQUEST_OBJECT_ATTRIBUTES[member]];
    if (held !== undefined && String(held).trim()) {
      document[member] = String(held);
    } else {
      delete document[member];
    }
  });
  if (fields.oauthRequireSignedRequestObject !== undefined &&
      String(fields.oauthRequireSignedRequestObject).trim()) {
    document.require_signed_request_object =
      String(fields.oauthRequireSignedRequestObject).toUpperCase() === 'TRUE';
  } else {
    delete document.require_signed_request_object;
  }
  if (fields.oauthRequirePushedAuthorizationRequests !== undefined &&
      String(fields.oauthRequirePushedAuthorizationRequests).trim()) {
    document.require_pushed_authorization_requests =
      String(fields.oauthRequirePushedAuthorizationRequests).toUpperCase() ===
      'TRUE';
  } else {
    delete document.require_pushed_authorization_requests;
  }
  // And RFC 8705's six, the same way (2026-09-13).
  certificateSubject.MEMBER_NAMES.forEach(function (member) {
    const held = fields[certificateSubject.MEMBERS[member].attribute];
    if (held !== undefined && String(held).trim()) {
      document[member] = String(held);
    } else {
      delete document[member];
    }
  });
  if (fields[TLS_BOUND_TOKENS_ATTRIBUTE] !== undefined &&
      String(fields[TLS_BOUND_TOKENS_ATTRIBUTE]).trim()) {
    document.tls_client_certificate_bound_access_tokens =
      String(fields[TLS_BOUND_TOKENS_ATTRIBUTE]).toUpperCase() === 'TRUE';
  } else {
    delete document.tls_client_certificate_bound_access_tokens;
  }
  const detailsTypes = valuesOf(fields.oauthAuthorizationDetailsTypes)
    .map(String);
  if (detailsTypes.length) {
    document.authorization_details_types = detailsTypes;
  } else {
    delete document.authorization_details_types;
  }
  document.client_id = record.identifier;
  log.debug("Leaving registrationOf().");
  return document;
}

// ---------------------------------------------------------------------------
// WHAT RFC 9700 MODE READS, normalised into one object.
//
// `registrationOf()` above answers "what did this client REGISTER", which is an
// RFC 7591/7592 question. This answers a different one: "what is this client
// ALLOWED to do", which is what the security checks need — and the two stopped
// being the same question the moment the console could create an application
// and give it redirect URIs without a registration behind it.
//
// So this is built from the ATTRIBUTES and not from the registration document.
// That is the same precedence rule `registrationOf()` follows and it is the
// whole point of the directory being the source of truth: an `oauthRedirectUri`
// added by `ldapmodify`, by the console, by the management API or by
// registration is the same attribute, and the check cannot tell — or care —
// which put it there. `appRegistered` records HOW an application got here, not
// whether what it holds counts.
//
// `known: false` means this service has never seen the identifier at all, which
// is a different answer from an entry with nothing on it: the first falls back
// to the `oauth2.redirectUris` setting, the second is a client somebody has
// begun configuring and has not finished.
// ---------------------------------------------------------------------------
function declaredClient(record, fields, redirectCount) {
  log.debug("Entering declaredClient().");
  const has = function (name) {
    return valuesOf(fields[name]).some(function (one) {
      return String(one).trim() !== '';
    });
  };
  const allowed = valuesOf(fields.appAllowedProtocol).map(String);
  const declared = !!record.registered || redirectCount > 0 ||
    ['oauthTokenEndpointAuthMethod', 'oauthClientSecret', 'oauthJwks',
     'oauthJwksUri', 'oauthAssertionJwks', 'oauthAssertionIssuer',
     'oauthSamlAssertionIssuer', 'oauthSamlAssertionSigningCertificate',
     'oauthSamlAssertionCertificate',
     'oauthTlsClientCertificateThumbprint', TLS_BOUND_TOKENS_ATTRIBUTE,
     // Declarations since #289, when the sightings moved to *Observed.
     'oauthGrantType', 'oauthResponseType']
      .concat(TLS_SUBJECT_ATTRIBUTES).some(has) ||
    allowed.indexOf('oauth2') >= 0 || allowed.indexOf('oidc') >= 0 ||
    allowed.indexOf('oid4vci') >= 0;
  log.debug("Leaving declaredClient(). " + declared);
  return declared;
}

/**
 * Returns what a client is allowed to do, as the security checks read it:
 * redirect URIs (confirmed ones only in product), authentication method, logout
 * URIs, subject type and the rest, from the attributes.
 *
 * @param identifier - the client id
 * @returns the configuration; `known: false` for a client never seen or whose
 *   federation registration ended
 */
function clientConfigOf(identifier) {
  log.debug("Entering clientConfigOf(). identifier=" + identifier);
  const loaded = load(identifier);
  // A FEDERATION REGISTRATION PAST ITS CHAIN (#134, 12.3) is no registration:
  // the client is answered as unknown everywhere until it registers again.
  if (!loaded.known || federationExpired(loaded.record.fields)) {
    log.debug("Leaving clientConfigOf(). Never seen, or a federation " +
              "registration that has ended.");
    return { known: false, registered: false, declared: false,
             redirect_uris: [],
             post_logout_redirect_uris: [], token_endpoint_auth_method: '',
             token_endpoint_auth_methods: [],
             frontchannel_logout_uri: '',
             frontchannel_logout_session_required: false,
             backchannel_logout_uri: '',
             backchannel_logout_session_required: false,
             subject_type: 'public', sector_identifier_uri: '',
             token_endpoint_auth_signing_alg: '',
             client_secret: '' };
  }
  const fields = loaded.record.fields;
  // RFC 7591 section 2 makes client_secret_basic the default when a
  // REGISTRATION omits the member — so an omission means confidential for a
  // registered client and says nothing at all for one that was created by hand.
  // The two are told apart here rather than at the check, because this is where
  // both facts are.
  //
  // SEVERAL METHODS SINCE 2026-10-01: `token_endpoint_auth_methods` is every
  // one, and `token_endpoint_auth_method` the first — which is all that a
  // reader asking "public or confidential" needs, since `none` is never
  // held beside another (`authMethodsProblem()`). A reader asking WHICH
  // method to verify asks `client_auth.methodFor()`.
  const declaredMethods = valuesOf(fields.oauthTokenEndpointAuthMethod)
    .map(function (one) { return String(one).trim(); })
    .filter(function (one) { return one !== ''; });
  const methods = declaredMethods.length ? declaredMethods
    : (loaded.record.registered ? ['client_secret_basic'] : []);
  const method = methods.length ? methods[0] : '';
  // THE REDIRECT URIs GO THROUGH returnAddressesOf() (2026-09-12), so that a
  // callback development LEARNT — `common/oidc_rp.ts` teaches the console's and
  // portal's own clients the address they were reached at — is not a registered
  // redirect URI in product until somebody confirms it. That is what every
  // reader of this member gets, RFC 9700 mode's exact-match check included,
  // and `unconfirmed_redirect_uris` is beside it so a refusal can say why. In
  // development the two lists are what they always were: all of them, and none.
  const redirects = returnAddressesOf(fields, 'oauthRedirectUri');
  const config = {
    known: true,
    registered: loaded.record.registered,
    // WHETHER ANYTHING ON THE ENTRY WAS DECLARED rather than SIGHTED
    // (2026-09-13). OAuth 2.1 mode refuses a token request from a client that
    // declares nothing, and "has an entry" cannot be the test: every client_id
    // that ever reached an endpoint here has one, written by `seen()`. What a
    // sighting writes for OAuth is `oauthClientId`, `appAuthorizationServer`,
    // `oauthScope`, `oauthResponseTypeObserved`, `oauthGrantTypeObserved` and
    // `appRedirectUriObserved` — so declared is anything else that says what
    // this client IS: a registration, a redirect URI of its own, an
    // authentication method, a credential, an assertion issuer, the grant or
    // response types it may use (#289), or a declared OAuth protocol family.
    declared: declaredClient(loaded.record, fields,
                             redirects.registered.length +
                             redirects.unconfirmed.length),
    redirect_uris: redirects.registered.slice(0),
    // Not an RFC 7591 member, and spelled like one only so that it sits beside
    // the member it qualifies. Nothing serialises this object to a client.
    unconfirmed_redirect_uris: redirects.unconfirmed.slice(0),
    post_logout_redirect_uris: (fields.oauthPostLogoutRedirectUri || []).slice(
        0),
    // Where a sign-out notifies this client, and whether it wants to be told
    // WHICH session ended. The boolean defaults FALSE per RFC 7591 section 2's
    // rule for an omitted member — the same rule the auth method above follows
    // — so a client that registered a URI and said nothing else is notified
    // without iss and sid, which is what it asked for.
    frontchannel_logout_uri: fields.oauthFrontchannelLogoutUri === undefined
      ? '' : String(fields.oauthFrontchannelLogoutUri),
    frontchannel_logout_session_required:
      String(fields.oauthFrontchannelLogoutSessionRequired ||
             '').toUpperCase() === 'TRUE',
    // Where a sign-out POSTs this client a Logout Token (Back-Channel Logout
    // 1.0, 2026-09-17), and whether it asked for `sid` in it — defaulted
    // FALSE by the same RFC 7591 rule.
    backchannel_logout_uri: fields.oauthBackchannelLogoutUri === undefined
      ? '' : String(fields.oauthBackchannelLogoutUri),
    backchannel_logout_session_required:
      String(fields.oauthBackchannelLogoutSessionRequired ||
             '').toUpperCase() === 'TRUE',
    token_endpoint_auth_method: method,
    // Not an RFC 7591 member (that one is a single string, above), spelt
    // beside it like `unconfirmed_redirect_uris`.
    token_endpoint_auth_methods: methods.slice(0),
    // THE PRIMARY SECRET (2026-10-01): the newest unexpired one, which every
    // reader that needs exactly one — a symmetric signature or key, the
    // registration's client_secret — takes; and its expiry (seconds, 0 for
    // never).
    client_secret: (primaryClientSecretOf(fields) || { secret: '' }).secret,
    client_secret_expires_at: secretExpiryOf(fields),
    // EVERY SECRET, for the verifiers (`client_auth.js`, the request object
    // and id_token_hint checks), newest first, each with its expiry. Which of
    // them a mode accepts is the verifier's decision.
    client_secrets: clientSecretRecordsOf(fields).map(function (one) {
      return { id: one.id, secret: one.secret, expiresAt: one.expiresAt };
    }),
    // What an ASYMMETRIC method verifies against. Public key material and two
    // certificate facts — none of them a secret, which is the property RFC 9700
    // section 2.5 is recommending them for.
    jwks: fields.oauthJwks === undefined ? '' : String(fields.oauthJwks),
    jwks_uri: fields.oauthJwksUri === undefined ? '' :
              String(fields.oauthJwksUri),
    // THE JWKS THIS SERVICE ISSUED, from its own certificate authority
    // (2026-09-10). A SECOND member beside `jwks` rather than a fallback into
    // it: the issue path must not overwrite keys a client registered, and a
    // client holding both was given both deliberately. `client_auth.js` ORs
    // them and `assertion_grant.js` does the same for the other half of RFC
    // 7523.
    assertion_jwks: fields.oauthAssertionJwks === undefined
      ? '' : String(fields.oauthAssertionJwks),
    // RFC 7522's two, and they are two MORE members rather than a fallback
    // into either of the three above: a SAML assertion is verified only
    // against a certificate registered under these names, and a client that
    // holds a JWT key pair and no SAML one has nothing registered for that
    // profile. `saml_assertion_grant.js`'s header argues why the sets may not
    // be merged.
    saml_signing_certificate:
      fields.oauthSamlAssertionSigningCertificate === undefined
      ? '' : String(fields.oauthSamlAssertionSigningCertificate),
    saml_assertion_certificate:
      fields.oauthSamlAssertionCertificate === undefined
      ? '' : String(fields.oauthSamlAssertionCertificate),
    // The chain above it (2026-09-13): for an external authority's
    // certificate uploaded in place of an issued one, the issuers are held
    // nowhere else, and the revocation check needs them to verify a list.
    saml_assertion_certificate_chain:
      fields.oauthSamlAssertionCertificateChain === undefined
      ? '' : String(fields.oauthSamlAssertionCertificateChain),
    tls_client_auth_subject_dn: fields.oauthTlsClientAuthSubjectDn === undefined
      ? '' : String(fields.oauthTlsClientAuthSubjectDn),
    // RFC 8705 section 2.1.2's other four, spelled as the registration members
    // because `certificate_subject.registeredOf()` reads them by those names.
    tls_client_auth_san_dns: fields.oauthTlsClientAuthSanDns === undefined
      ? '' : String(fields.oauthTlsClientAuthSanDns),
    tls_client_auth_san_uri: fields.oauthTlsClientAuthSanUri === undefined
      ? '' : String(fields.oauthTlsClientAuthSanUri),
    tls_client_auth_san_ip: fields.oauthTlsClientAuthSanIp === undefined
      ? '' : String(fields.oauthTlsClientAuthSanIp),
    tls_client_auth_san_email: fields.oauthTlsClientAuthSanEmail === undefined
      ? '' : String(fields.oauthTlsClientAuthSanEmail),
    // RFC 8705 section 3.4. RFC 7591 section 2's rule for an omitted boolean:
    // FALSE.
    tls_client_certificate_bound_access_tokens:
      String(fields[TLS_BOUND_TOKENS_ATTRIBUTE] || '').toUpperCase() ===
      'TRUE',
    // THE ENTRY'S OWN NAME (2026-09-13), for RFC 8705's implicit mapping: a
    // certificate this realm issued names an application by the identifier the
    // registry holds, which need not be the client_id this request presented —
    // an application answers to several.
    identifier: String(loaded.record.identifier || ''),
    // OIDC Core sections 8 and 9 (#118), spelled as the registration members.
    // An empty subject_type is `public`, the section 8 default.
    subject_type: String(fields.oauthSubjectType || '').trim() || 'public',
    sector_identifier_uri: fields.oauthSectorIdentifierUri === undefined
      ? '' : String(fields.oauthSectorIdentifierUri),
    token_endpoint_auth_signing_alg:
      fields.oauthTokenEndpointAuthSigningAlg === undefined
      ? '' : String(fields.oauthTokenEndpointAuthSigningAlg),
    certificate_thumbprint:
      fields.oauthTlsClientCertificateThumbprint === undefined
      ? '' : String(fields.oauthTlsClientCertificateThumbprint),
    // RFC 9701 section 6, spelled as the registration members because
    // `oauth-oidc/introspection_jwt.ts` reads them by those names. Empty is
    // "not registered", and that file applies the section's defaults.
    introspection_signed_response_alg:
      fields.oauthIntrospectionSignedResponseAlg === undefined
      ? '' : String(fields.oauthIntrospectionSignedResponseAlg),
    introspection_encrypted_response_alg:
      fields.oauthIntrospectionEncryptedResponseAlg === undefined
      ? '' : String(fields.oauthIntrospectionEncryptedResponseAlg),
    introspection_encrypted_response_enc:
      fields.oauthIntrospectionEncryptedResponseEnc === undefined
      ? '' : String(fields.oauthIntrospectionEncryptedResponseEnc),
    // RFC 9101 / OpenID Connect Registration, spelled as the registration
    // members because `oauth-oidc/request_object.ts` reads them by those names.
    request_uris: valuesOf(fields.oauthRequestUri).map(String),
    request_object_signing_alg:
      fields.oauthRequestObjectSigningAlg === undefined
      ? '' : String(fields.oauthRequestObjectSigningAlg),
    request_object_encryption_alg:
      fields.oauthRequestObjectEncryptionAlg === undefined
      ? '' : String(fields.oauthRequestObjectEncryptionAlg),
    request_object_encryption_enc:
      fields.oauthRequestObjectEncryptionEnc === undefined
      ? '' : String(fields.oauthRequestObjectEncryptionEnc),
    require_signed_request_object:
      String(fields.oauthRequireSignedRequestObject || '').toUpperCase() ===
      'TRUE',
    // RFC 9126 section 6, read by `pushedRequestPolicyRefusal()`.
    require_pushed_authorization_requests:
      String(fields.oauthRequirePushedAuthorizationRequests || '')
        .toUpperCase() === 'TRUE',
    // RFC 9396 section 10, read by `oauth-oidc/authorization_details.ts`.
    // Empty is "any type this authorization server supports".
    authorization_details_types:
      valuesOf(fields.oauthAuthorizationDetailsTypes).map(String)
  };
  // #290's eleven, spelled as the registration members because every reader
  // — the ID Token, UserInfo, JARM, the Logout and Command Tokens, step-up's
  // defaults — reads them by those names. A member that is not set is
  // ABSENT, which each reader takes as "not registered" and applies its
  // specification's default to.
  Object.assign(config, clientResponseMembersOf(fields,
                                                loaded.record.identifier));
  log.debug("Leaving clientConfigOf(). " + config.redirect_uris.length +
            " redirect URI(s), method=" + (method || '(unstated)') + ".");
  return config;
}

// ---------------------------------------------------------------------------
// The authentication funnel's half of it. `admin_stats.recordAuthentication()`
// calls this for every accepted credential that names an application, which
// covers the grants where the client IS the identity (client_credentials) and
// every protocol that passes a client_id along. The protocols whose application
// identifier never reaches that funnel call `seen()` directly — see its header.
// ---------------------------------------------------------------------------
/**
 * Records the application half of an accepted credential that names a client;
 * called by `admin_stats.recordAuthentication()`.
 *
 * @param info - the authentication's detail, with `client_id` and optionally
 *   `applicationKind`
 * @returns the record, or null when no client is named
 */
function recordAuthentication(info) {
  log.debug("Entering recordAuthentication().");
  const detail = info || {};
  const identifier = String(detail.client_id || '').trim();
  if (!identifier) {
    log.debug("Leaving recordAuthentication().");
    return null;
  }
  log.debug("Entering recordAuthentication(). client_id=" + identifier);
  const kind = detail.applicationKind || 'oauth2-client';
  // Which ATTRIBUTE the identifier lands in follows the kind, because these are
  // three different things that happen to arrive through one field: a client_id
  // at the token endpoint, the Verifier's own client_id, and a service
  // principal name. Writing all three to `oauthClientId` would put an SPN in
  // the attribute RFC 9700 mode reads, which is the sort of thing that looks
  // harmless until something enforces it.
  const fields = {};
  if (kind === 'oid4vp-verifier') {
    fields.oid4vpClientId = identifier;
  } else if (kind === 'kerberos-service') {
    fields.krb5ServicePrincipalName = identifier;
  } else {
    fields.oauthClientId = identifier;
  }
  const record = seen({
    identifier: identifier,
    kind: kind,
    protocol: detail.protocol || 'OAuth 2.0',
    sessionId: detail.sessionId || '',
    user: detail.user || '',
    note: detail.note || '',
    fields: fields
  });
  log.debug("Leaving recordAuthentication().");
  log.debug("Leaving recordAuthentication().");
  return record;
}

// ---------------------------------------------------------------------------
// WRITING — the console's and the management API's half.
//
// Every one of these does the same read-modify-write `seen()` does, through the
// same two conversions, so the console is not a second door onto this registry:
// it is the same door with a form in front of it. That is what keeps the
// one-store rule intact now that there are three ways in — the protocol
// endpoints, LDAP, and these — rather than three stores that agree until they
// do not.
//
// None of them counts an authentication. `seen()` is the only thing that does,
// because only a protocol accepting a credential is one; an operator adding a
// redirect URI has not authenticated anybody, and a counter that moved when
// somebody edited a form would make the number mean nothing.
// ---------------------------------------------------------------------------

// A name that could be a person, a group, or this service's own container. The
// registry is not the place to file one, and an entry created here with a DN
// that collides with something else in the tree is a directory problem rather
// than a refusal somebody can act on — so the shapes are refused by name.
function identifierProblem(identifier) {
  log.debug("Entering identifierProblem().");
  const text = String(identifier || '').trim();
  if (!text) {
    log.debug("Leaving identifierProblem().");
    return 'An identifier is required — the client_id, wtrealm, AppliesTo, ' +
           'entityID or service principal name this application is known by.';
  }
  if (text.length > 512) {
    log.debug("Leaving identifierProblem().");
    return 'That identifier is ' + text.length + ' characters. The longest ' +
           'this registry will hold is 512, which is already far past ' +
           'anything a client_id or an entityID should be.';
  }
  if (/[\r\n\0]/.test(text)) {
    log.debug("Leaving identifierProblem().");
    return 'An identifier cannot contain a line break or a NUL.';
  }
  log.debug("Leaving identifierProblem().");
  return null;
}

/**
 * Creates an application entry by hand, the console's and the API's create.
 *
 * Counts no authentication. Refused for an unusable identifier, one already
 * registered, no directory, or fields the schema refuses.
 *
 * @param detail - `identifier`, `name`, `kind`, `protocols`, `fields`,
 *   `lifetimeDays` (the first client secret's lifetime in days, 0 for never;
 *   `oauth2.clientSecretLifetimeDays` when empty, #394) and `actor`
 * @returns `ok` and the application as the directory now holds it, or `ok:
 *   false` with `errors`
 */
function createApplication(detail) {
  log.debug("Entering createApplication().");
  const info = detail || {};
  const identifier = String(info.identifier || '').trim();
  log.debug("Entering createApplication(). identifier=" + identifier);
  // A CERTIFICATE AT THE CREATE DOOR, under paranoid PKI mode, as at the update
  // door (#1360). Lazily: the door reaches the authority.
  const certificateTrust = require('./certificate_trust');
  for (const attribute of SAML_CERTIFICATE_ATTRIBUTES
    .concat(['samlEncryptionCertificate'])) {
    for (const one of valuesOf((info.fields || {})[attribute])) {
      const refused = String(one || '') && certificateTrust.registrationProblem(
        attribute === 'samlEncryptionCertificate' ? 'encryption-recipient' :
          'saml-signer',
        Buffer.from(samlCertificateBase64(String(one)), 'base64'));
      if (refused) {
        log.debug("Leaving createApplication(). Paranoid: " + refused.code);
        return errorCodes.mark({ ok: false, errors: ['`' + attribute + '` is ' +
                                 'refused: ' + refused.why + '.'] },
                               refused.code);
      }
    }
  }
  const problem = identifierProblem(identifier);
  if (problem) {
    log.debug("Leaving createApplication(). " + problem);
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0001');
  }
  if (!store()) {
    log.debug("Leaving createApplication(). There is no directory to create " +
              "it in.");
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: ['There is no directory ' +
                                 'loaded in this process, so there is no ' +
                                 'ou=applications container and nothing to ' +
                                 'create. The registry has no store of its ' +
                                 'own on purpose.'] }, 'STS-REG-0002');
  }
  const loaded = load(identifier);
  if (loaded.known) {
    log.debug("Leaving createApplication(). It is already here.");
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: ['"' + identifier + '" is ' +
                                 'already in this registry. Change what it ' +
                                 'holds instead of creating it again — an ' +
                                 'identifier names one application here ' +
                                 'whatever protocol brought it.'] },
                           'STS-REG-0003');
  }
  const kind = String(info.kind || '').trim();
  if (kind && KIND_IDS.indexOf(kind) < 0) {
    log.debug("Leaving createApplication(). Unknown kind.");
    // The count comes from the list, not from a word typed beside it. It said
    // "eight" over nine kinds from the day `kerberos-service` was added — a
    // sentence that is wrong about the one thing it exists to explain, in the
    // reply somebody reads precisely when they are guessing at the vocabulary.
    return errorCodes.mark({ ok: false, errors: ['"' + kind + '" is not one ' +
                                 'of the kinds this registry knows. ' +
                                 'The ' + numberWord(KIND_IDS.length) +
                                 ' are: ' + KIND_IDS.join(', ') + '.'] },
                           'STS-REG-0004');
  }
  // THE DECLARED PROTOCOL FAMILIES, validated before anything is written, for
  // the reason the kind above is: a create that half-succeeded — the entry
  // there, one of the ticked boxes silently dropped — is worse than a refusal,
  // because the entry then reads as a complete declaration.
  const asked = normaliseProtocols(info.protocols === undefined ? [] :
                                   info.protocols);
  if (!asked.ok) {
    log.debug("Leaving createApplication(). Unknown protocol family.");
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: asked.errors }, 'STS-REG-0005');
  }
  // THE ATTRIBUTES THE CREATE CARRIES — the per-family identifiers and the
  // redirect URIs the form asks for, and anything else editable a caller sends.
  // Validated before the entry exists, for the reason the families above are:
  // an entry created with a client_id and without the redirect URI somebody
  // typed beside it is an entry that reads as finished.
  //
  // THIS PARAMETER WAS BEING IGNORED. `saml2Action()` and `saml11Action()` in
  // admin.js have passed `fields: { samlEntityId: identifier }` since they were
  // written and it went nowhere — so registering a service provider from the
  // console produced an entry with no entityID on it, and the attribute only
  // appeared later when a real AuthnRequest arrived and seen() wrote it. Both
  // now work, which is a change in what those two buttons produce.
  const given = normaliseFields(info.fields);
  if (!given.ok) {
    log.debug("Leaving createApplication(). " + given.errors.length + " bad " +
        "field(s).");
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: given.errors },
                           errorCodes.codeOf(given));
  }
  // AND THE FAMILY RULE, against the families this create is ABOUT TO WRITE
  // rather than against an entry that does not exist yet. That is the whole
  // reason familyRefusal() takes the list as a parameter: an update reads it
  // off `appAllowedProtocol` and a create has not written that attribute at
  // this point, and one function has to answer both or the form that ticks
  // OAuth 2.0 and fills the field in one submission would be refused by a check
  // reading an empty entry.
  const wrongFamily = Object.keys(given.fields).map(function (name) {
    return familyRefusal(name, asked.protocols, identifier);
  }).filter(function (one) { return !!one; });
  if (wrongFamily.length) {
    log.debug("Leaving createApplication(). " + wrongFamily.length +
              " field(s) do not apply to the families declared.");
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: wrongFamily }, 'STS-REG-0010');
  }
  // A DID document value (2026-10-01), every value of a list.
  const didProblems = [];
  Object.keys(given.fields).forEach(function (name) {
    const seen = [];
    valuesOf(given.fields[name]).forEach(function (one) {
      const problem = didValueProblem(name, one) ||
        claimRowsProblem(name, one) ||
        claimSelectionProblem(name, one) ||
        (name === 'oauthPermissionClaims'
          ? permissionClaimsProblem(one, { fields: given.fields }) : '') ||
        didDuplicateProblem(name, one, seen);
      if (problem) {
        didProblems.push(problem);
      }
      seen.push(one);
    });
  });
  if (didProblems.length) {
    log.debug("Leaving createApplication(). Not a DID document value.");
    return errorCodes.mark({ ok: false, errors: didProblems },
                           'STS-REG-0204');
  }
  // A closed set's value (2026-10-01), every value of a list.
  const choiceProblems = [];
  Object.keys(given.fields).forEach(function (name) {
    valuesOf(given.fields[name]).forEach(function (one) {
      const problem = choiceProblem(name, one);
      if (problem) {
        choiceProblems.push(problem);
      }
    });
  });
  if (choiceProblems.length) {
    log.debug("Leaving createApplication(). Not one of the values.");
    return errorCodes.mark({ ok: false, errors: choiceProblems },
                           'STS-REG-0203');
  }
  // #1296: a token response type only while the realm allows them.
  const tokenTypesProblem = tokenResponseTypesProblem(
    valuesOf(given.fields.oauthAllowedTokenResponseTypes));
  if (tokenTypesProblem) {
    log.debug("Leaving createApplication(). The realm does not allow the " +
              "token response types.");
    return errorCodes.mark({ ok: false, errors: [tokenTypesProblem] },
                           'STS-REG-0364');
  }
  const methodsProblem =
    authMethodsProblem(given.fields.oauthTokenEndpointAuthMethod);
  if (methodsProblem) {
    log.debug("Leaving createApplication(). `none` beside another method.");
    return errorCodes.mark({ ok: false, errors: [methodsProblem] },
                           'STS-REG-0207');
  }
  // THE DELEGATION LISTS MAY NOT NAME THE NEW APPLICATION ITSELF (#459),
  // read against the identifier and the identifiers this create is about to
  // write, for familyRefusal()'s reason: the entry does not exist yet.
  const selfProblems = [];
  APPLICATION_REFERENCE_ATTRIBUTES.concat(['appMayAct'])
    .forEach(function (name) {
      valuesOf(given.fields[name]).forEach(function (one) {
        const problem = selfReferenceProblem(name, one, identifier,
                                             given.fields);
        if (problem) {
          selfProblems.push(problem);
        }
      });
    });
  if (selfProblems.length) {
    log.debug("Leaving createApplication(). A delegation list names the " +
              "application itself.");
    return errorCodes.mark({ ok: false, errors: selfProblems },
                           'STS-REG-0335');
  }
  // The strict overrides' parse (2026-10-01), for the same reason.
  const strictProblems = Object.keys(given.fields).map(function (name) {
    return strictOverrideProblem(name, valuesOf(given.fields[name])[0]);
  }).filter(function (one) { return !!one; });
  if (strictProblems.length) {
    log.debug("Leaving createApplication(). An override that does not " +
              "parse.");
    return errorCodes.mark({ ok: false, errors: strictProblems },
                           'STS-REG-0202');
  }
  // And the mode rule `updateApplication()` applies (#181): a create is the
  // other door an override attribute can be written through.
  const modeProblems = Object.keys(given.fields).map(function (name) {
    return overrideModeProblem(name, valuesOf(given.fields[name])[0]);
  }).filter(function (one) { return !!one; });
  if (modeProblems.length) {
    log.debug("Leaving createApplication(). A development-only value.");
    return errorCodes.mark({ ok: false, errors: modeProblems },
                           'STS-REG-0193');
  }
  // THE FIRST CLIENT SECRET'S LIFETIME (#394). Until then a create took
  // only `oauth2.clientSecretLifetimeDays`, so the expiry of a new
  // application's first secret could be chosen only afterwards, on its page.
  // `lifetimeDays` is the add form's field, read by the add form's function,
  // and it applies to whatever secret the create carries — one Generate
  // Secret minted or one somebody typed, which this function cannot tell
  // apart and should not. Validated here, before the entry exists, for the
  // reason everything above is.
  const lifetime = clientSecretLifetimeOf(info.lifetimeDays);
  if (!lifetime.ok) {
    log.debug("Leaving createApplication(). Not a client secret lifetime.");
    return errorCodes.mark({ ok: false, errors: ['The client secret\'s ' +
      'lifetime is a whole number of days from 0 (never expires) to 730, ' +
      'or empty for oauth2.clientSecretLifetimeDays (' +
      (Number(config.value('oauth2.clientSecretLifetimeDays')) > 0
        ? Number(config.value('oauth2.clientSecretLifetimeDays')) + ' days'
        : 'never expires') +
      '). "' + String(info.lifetimeDays).trim() + '" is not one.'] },
      'STS-REG-0359');
  }
  // A LIFETIME WITH NOTHING TO STAMP IT ON is refused rather than dropped:
  // the entry would then read as holding a secret that expires when it was
  // asked to, and it holds none — or holds a record handed in whole, which
  // keeps the expiry it carries (putClientSecret()).
  if (lifetime.days !== null) {
    const secretText = givenSecretText(given.fields.oauthClientSecret);
    if (!secretText ||
        isWholeSecretRecord(secretText, parseClientSecretValue(secretText))) {
      log.debug("Leaving createApplication(). A lifetime and no secret.");
      return errorCodes.mark({ ok: false, errors: ['A client secret ' +
        'lifetime of ' + lifetime.days + ' day(s) was given and there is ' +
        'no new client secret for it to apply to: ' +
        (secretText ? 'the oauthClientSecret given is a whole record, ' +
          'which keeps the expiry it carries.'
          : 'oauthClientSecret is empty. Generate or type a secret, or ' +
            'leave the lifetime empty.')] }, 'STS-REG-0360');
    }
  }
  // THE FLAG AND THE METHOD ARE ONE ANSWER (#466). A stated
  // oauthConfidential is accepted when it is the determination the methods
  // make — the ones named, or the one this create is about to infer for an
  // OAuth or OpenID Connect application — and refused when it is not.
  // Asked before the record is touched: a refusal must not leave a
  // half-written entry. A hand-create is not a registration, so an omitted
  // method is not yet client_secret_basic.
  if (given.fields.oauthConfidential !== undefined) {
    const determination = oauthConfidentialOf({
      registered: false,
      fields: {
        oauthTokenEndpointAuthMethod: previewAuthMethods(asked.protocols,
                                                         given.fields)
      }
    });
    const flagProblem = confidentialDisagreement(
      given.fields.oauthConfidential, determination);
    if (flagProblem) {
      log.debug("Leaving createApplication(). oauthConfidential disagrees.");
      log.debug("Leaving createApplication().");
      return errorCodes.mark({ ok: false, errors: [flagProblem] },
                             'STS-REG-0363');
    }
  }
  const record = loaded.record;
  const now = Date.now();
  record.firstAt = now;
  record.lastAt = now;
  if (info.name) record.name = String(info.name);
  if (kind) addTo(record.kinds, kind);
  // Registered by an operator — see appRegisteredBy's row for why this is not
  // appRegistered, which would make the entry an RFC 7591 client.
  setField(record, 'appRegisteredBy', 'administrator');
  // The declaration goes on `appAllowedProtocol` and DELIBERATELY NOT on
  // `appKind` or `appProtocol`, even though every row of the PROTOCOLS table
  // names the kind its family would produce. Ticking SAML 2.0 is a statement
  // about what this application is FOR; writing `saml2-service-provider` into
  // its kinds would be this registry claiming it has SEEN one, which is the
  // derived-versus-declared line the editability header draws, and the kinds
  // are on the wrong side of it. So the page shows what the kind WOULD be and
  // the entry says nothing until a protocol actually recognises the identifier.
  if (asked.protocols.length) {
    setField(record, 'appAllowedProtocol', asked.protocols);
  }
  // Through setField(), so a `multi` attribute accumulates and a `single` one
  // is assigned exactly as they would on any other write. The record is blank
  // here so nothing can be accumulated ONTO — but going round setField() would
  // be a second place that decision is made, and the first time the two
  // disagreed would be the first time somebody created an application over one
  // that had just been deleted.
  //
  // The client secret goes the way setField() would send it, to
  // putClientSecret(), with the lifetime this create was given (#394).
  Object.keys(given.fields).forEach(function (name) {
    // Written from the methods after they are inferred, below (#466).
    // Copying the caller's value here would store it and then overwrite it.
    if (name === 'oauthConfidential') {
      return;
    }
    if (name === 'oauthClientSecret' && lifetime.days !== null) {
      putClientSecret(record, given.fields[name],
                      { expiresAt: expiryOfLifetime(lifetime.days,
                                                    nowSec()) });
    } else {
      setField(record, name, given.fields[name]);
    }
  });
  // A declared family's primary name is the identifier when the create left
  // the attribute empty (#393). An explicit value, including a list, is
  // already on the record and is the whole list. SAML metadata is live from
  // the moment samlEntityId is filled, for the reason fillPrimaryNames() logs.
  fillPrimaryNames(record, asked.protocols);
  // ---------------------------------------------------------------------
  // AN APPLICATION DECLARED FOR OAUTH 2.0 OR OIDC GETS A CLIENT
  // AUTHENTICATION METHOD, added 2026-09-18.
  //
  // A create that ticked OAuth 2.0 or OpenID Connect and named no
  // `oauthTokenEndpointAuthMethod` used to write none at all, and an entry
  // with no method is read two ways: `oauth2_bcp.js`'s `isConfidential()`
  // calls it public (it cannot SEE a confidential client), while product
  // mode's gate applies RFC 7591 section 2's default, client_secret_basic,
  // and requires a credential. So a browser application created by hand with
  // no secret was refused `invalid_client` at the token endpoint on its
  // first code exchange, by a log line calling it public — found on
  // test-idp.iyasec.io the day product mode began allowing public clients.
  //
  // THE METHOD FOLLOWS THE CREDENTIAL THE CREATE CARRIED, because that is
  // what the person filling in the form said: a secret is
  // client_secret_basic (RFC 7591's own default for a client that has one),
  // a JWK Set or its URI is private_key_jwt, and NOTHING is `none` — a public
  // client, held to PKCE and RFC 9700 in product mode rather than refused.
  // An explicit `oauthTokenEndpointAuthMethod` wins, as a primary name's
  // does above; this only fills a gap, so every entry this create writes for
  // those families says what it will be held to.
  const declaredOauth = asked.protocols.filter(function (id) {
    return id === 'oauth2' || id === 'oidc';
  });
  if (declaredOauth.length &&
      !valuesOf(record.fields.oauthTokenEndpointAuthMethod).length) {
    const method = credentialAuthMethod(record.fields);
    setField(record, 'oauthTokenEndpointAuthMethod', method);
    log.debug('applications: "' + identifier + '" is declared for ' +
              declaredOauth.join(' and ') + ' and named no ' +
              'token_endpoint_auth_method, so it is ' + method +
              (method === 'none' ?
               ' — a PUBLIC client, since the create carried no credential' :
               ', from the credential the create carried') +
              '. Set oauthTokenEndpointAuthMethod explicitly to change it.');
  }
  // THE RESPONSE MODES IT NEEDS (ASVS 5.0.0 10.4.12, rcbj's decision): a
  // create that declares response types and names no `oauthResponseMode`
  // gets the list they derive (responseModesFor()), so a client created
  // here is held to the modes it needs without a second edit. A list the
  // create names is the whole list; a create that declares no response
  // type declares nothing to derive from, and its list stays empty — it is
  // not held to a response type either.
  if (!Object.prototype.hasOwnProperty.call(given.fields,
                                            'oauthResponseMode')) {
    const derivedModes = responseModesFor(record.fields.oauthResponseType);
    if (derivedModes.length) {
      setField(record, 'oauthResponseMode', derivedModes);
      log.debug('applications: "' + identifier + '" declares response ' +
                'types and named no oauthResponseMode, so it may use ' +
                derivedModes.join(', ') + '.');
    }
  }
  // The flag is that determination, including a value the caller stated
  // when it agreed. An application that is not an OAuth client, and that
  // did not state the flag, is left without the attribute.
  recordOauthConfidential(record, {
    supplied: Object.prototype.hasOwnProperty.call(given.fields,
                                                   'oauthConfidential')
  });
  // WHERE IT CAME FROM, said on the entry itself. An application created here
  // has never authenticated anything and its counters are zero; without this
  // line a reader would have to infer that from the zeros, and "created by
  // hand" and "turned up once and never again" would look alike.
  noteDescription(record, 'created from the console; nothing has ' +
                          'authenticated for it yet');
  if (!save(record)) {
    log.debug("Leaving createApplication(). The container would not take it.");
    log.debug("Leaving createApplication().");
    return errorCodes.mark({ ok: false, errors: ['The ou=applications ' +
                                 'container is full (applications.max) or ' +
                                 'the directory is. Nothing was ' +
                                 'created.'] }, 'STS-REG-0020');
  }
  audit.audit({
    action: 'application.create', actor: info.actor || '', protocol: 'console',
    channel: 'internal', target: identifier,
    summary: 'Application "' + identifier + '" was created from the console' +
             (kind ? ' (' + kind + ')' : ''),
    detail: { identifier: identifier, kind: kind || '', createdByHand: true,
              protocols: asked.protocols.join(', '),
              // The NAMES only. One of the editable attributes a create can
              // carry is oauthClientSecret, and audit.js's no-credential rule
              // is not something this caller gets to make an exception to.
              attributes: Object.keys(given.fields).join(', ') }
  });
  log.debug('applications: "' + identifier + '" was created by hand' +
            (asked.protocols.length ?
             ', declared for ' + asked.protocols.join(', ') : '') +
            '. ' + count() + ' application(s) in the directory.');
  // ITS DEFAULT FINE-GRAINED POLICY (#564, decision 2), after the entry and
  // its audit row exist, so the policy's own row follows the create's.
  fgaHook('created', identifier, info.actor || '');
  log.debug("Leaving createApplication(). Created.");
  log.debug("Leaving createApplication().");
  return { ok: true, application: viewAfterWrite(identifier, record) };
}

// What an action hands back about the application it just wrote: the ENTRY as
// the directory now holds it, re-read rather than reconstructed from the record
// in hand. Re-reading is not ceremony — the record does not know the DN, the
// origin or modifyTimestamp, all three of which the directory decides, so a
// reply built from it would be missing exactly the facts this shape was widened
// to carry. The fallback covers the one case where the write did not land (no
// directory attached, or the container full): the caller still gets the
// application it asked about, with `dn` null saying why.
function viewAfterWrite(identifier, record) {
  log.debug("Entering viewAfterWrite().");
  log.debug("Leaving viewAfterWrite().");
  return get(identifier) || view(record, null);
}

// One attribute changed, in the mode its schema row allows. `mode` is checked
// against the row rather than trusted, because a `set` on a multi-valued
// attribute would replace a list of redirect URIs with one and read afterwards
// as the others having been forgotten.
// ---------------------------------------------------------------------------
// AN OVERRIDE THE MODE DOES NOT ALLOW (#181). An attribute that overrides a
// setting whose row carries `onlyWhile` — `saml2SignAssertion`,
// `saml11SignAssertion`, `saml11SignResponse`, `saml2KeyTransportAlgorithm` —
// may not be set to a development-only value in a product realm, for the
// reason `config.js`'s `modeWriteProblem()` refuses the setting itself: the
// value would be ignored where it is read (`settingFor()`), and a write that
// is accepted and then ignored is a console that lies. A value that does not
// parse is left to `settingFor()`'s own warning, as before; a clear is never
// refused. Answers the sentence, or ''.
// ---------------------------------------------------------------------------
function overrideModeProblem(attribute, value) {
  log.debug("Entering overrideModeProblem(). attribute=" + attribute);
  const row = ATTRIBUTE_BY_NAME[attribute];
  const key = row && row.overrides;
  if (!key || !value) {
    log.debug("Leaving overrideModeProblem(). Not an override, or a clear.");
    return '';
  }
  const parsed = config.parseAs(key, value);
  if (!parsed.ok || mode.allowsValue(key, parsed.value)) {
    log.debug("Leaving overrideModeProblem(). Allowed.");
    return '';
  }
  const setting = config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0];
  log.debug("Leaving overrideModeProblem(). Refused.");
  return '"' + attribute + '" cannot be set to ' + value + ' here: it ' +
    'overrides ' + key + ', and this realm is in product mode ' +
    '(global.mode=product), where that value is ignored — ' +
    mode.writeRefusalReason(setting ? setting.onlyWhile : '');
}

// ---------------------------------------------------------------------------
// AN OVERRIDE WHOSE VALUE DOES NOT PARSE (2026-10-01). The rows carrying
// `strictOverride` — the per-receiver Shared Signals settings — are refused
// at the write when the value is not one the setting takes, where the older
// overrides are written and then ignored with a warning when read. A wrong
// language tag or algorithm here is a SET a receiver cannot read, so it is
// caught where somebody can still fix it. A reason language must also be a
// BCP 47 tag, which the setting's own type (a string) does not check. A clear
// is never refused. Answers the sentence, or ''.
// ---------------------------------------------------------------------------
const BCP47_TAG = /^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/;

/**
 * Says why a value may not be written to a strictly checked override
 * attribute, or answers '' when it may.
 *
 * @param attribute - the attribute
 * @param value - the value to be written
 * @returns the refusal, or ''
 */
function strictOverrideProblem(attribute, value) {
  log.debug("Entering strictOverrideProblem(). attribute=" + attribute);
  const row = ATTRIBUTE_BY_NAME[attribute];
  if (!row || !row.strictOverride || !row.overrides || value === undefined ||
      value === null || String(value).trim() === '') {
    log.debug("Leaving strictOverrideProblem(). Not checked, or a clear.");
    return '';
  }
  const parsed = config.parseAs(row.overrides, String(value).trim());
  if (!parsed.ok) {
    log.debug("Leaving strictOverrideProblem(). Does not parse.");
    return '"' + attribute + '" overrides ' + row.overrides + ' and ' +
      'cannot hold "' + value + '": ' + parsed.problem;
  }
  if (/\.reasonLanguage$/.test(row.overrides) &&
      !BCP47_TAG.test(String(parsed.value))) {
    log.debug("Leaving strictOverrideProblem(). Not a language tag.");
    return '"' + attribute + '" must be a BCP 47 language tag such as en ' +
      'or fr-CA; "' + value + '" is not one.';
  }
  log.debug("Leaving strictOverrideProblem(). Allowed.");
  return '';
}

// ---------------------------------------------------------------------------
// A GUARDED WRITE OF AN APPLICATION'S ATTRIBUTES (#2714): the store's
// compare-and-swap, `ldap_server.js`'s `guardDirectoryWrite()` through the
// directory slot. Call it in the SAME synchronous turn as the
// `updateApplication()` calls it guards, after them: it answers a promise of
// `{ held, conflicts }` once the flush carrying those writes has been
// decided against the stored row, `held: false` meaning another request
// worker or node changed a compared attribute first, whose values are then
// already back in this process's memory (persistence/CLAUDE.md, *A guarded
// directory write*). A slot without the guard (a test's stub) and a store no
// other process writes answer `held: true` at once, as one process always
// did; an application that is not there answers `held: false`.
// ---------------------------------------------------------------------------
/**
 * Asks the store whether an application's attributes, just written, were
 * still what this process read when the write met the stored row.
 *
 * @param identifier - the application
 * @param compared - the attributes the write read and replaced
 * @returns a promise of `{ held, conflicts }`
 */
function guardApplicationWrite(identifier, compared) {
  log.debug("Entering guardApplicationWrite(). identifier=" + identifier);
  const backing = store();
  if (!backing || typeof backing.guardWrite !== 'function') {
    log.debug("Leaving guardApplicationWrite(). No guard; one process.");
    return Promise.resolve({ held: true, conflicts: [] });
  }
  const entry = backing.readApplication(String(identifier));
  if (!entry || !entry.dn) {
    log.debug("Leaving guardApplicationWrite(). No entry.");
    return Promise.resolve({ held: false, conflicts: [],
                             error: 'no entry' });
  }
  log.debug("Leaving guardApplicationWrite(). " + entry.dn);
  return backing.guardWrite(entry.dn, compared || [], []);
}

/**
 * Changes one attribute of an application, in the mode its schema row allows:
 * the door every console and API edit, and the delegated-permission actions, go
 * through.
 *
 * Each attribute's own grammar, family and mode checks apply; the change is
 * audited.
 *
 * @param identifier - the application's identifier
 * @param change - `attribute`, `mode` (`set`, `add`, `remove` or `clear`),
 *   `value`, `actor` and `consentRegister`
 * @returns `ok`, `changed`, the application and a message, or `ok: false` with
 *   `errors`
 */
function updateApplication(identifier, change) {
  log.debug("Entering updateApplication().");
  const asked = change || {};
  const attribute = String(asked.attribute || '');
  const mode = String(asked.mode || '');
  log.debug("Entering updateApplication(). identifier=" + identifier +
            ", attribute=" + attribute + ", mode=" + mode);
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving updateApplication(). No such application.");
    log.debug("Leaving updateApplication().");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                                                 'called ' +
                                                 '"' + identifier + '" ' +
                                 'in this registry. An entry appears when an ' +
                                 'identifier is ACCEPTED by a protocol, or ' +
                                 'when one is created ' +
                                 'here.'] }, 'STS-REG-0021');
  }
  const row = ATTRIBUTE_BY_NAME[attribute];
  if (!row) {
    log.debug("Leaving updateApplication(). Not in the schema.");
    log.debug("Leaving updateApplication().");
    return errorCodes.mark({ ok: false, errors: ['"' + attribute + '" is not ' +
                                 'in the published schema. GET ' +
                                 '/admin/ldap/applications lists every ' +
                                 'attribute an entry may carry; adding one ' +
                                 'that is not there means adding a row to ' +
                                 'models/directory/application.tsp, not writing it through ' +
                                 'this.'] }, 'STS-REG-0006');
  }
  // #825: removing a hosted session bound is a clear by another door.
  // The single-value check below answers STS-REG-0008 for these three,
  // because each is set rather than added, so the refusal that names the
  // bound has to come first. A confirmed remove is still refused: a
  // longer realm setting would lengthen the console, the portal or the
  // reports application. A set or a clear is judged later, after an
  // unchanged value has been allowed through without a confirmation.
  if (mode === 'remove' && isHostedSessionClient(identifier) &&
      hostedBoundAttribute(attribute)) {
    log.debug("Leaving updateApplication(). A hosted session bound " +
              "cannot be removed.");
    return errorCodes.mark({ ok: false,
      errors: ['"' + attribute + '" is this application\'s own ' +
               'session bound. Removing it is refused, the same as ' +
               'clearing it: a longer realm setting would lengthen ' +
               'the admin console, the user portal or the reports ' +
               'application.'] }, 'STS-REG-0369');
  }
  // oauthConfidential is not editable (#466). A set that states
  // the determination heals a stale flag; anything else is refused with
  // the sentence that names the method, which the generic derived-attribute
  // refusal would misdescribe.
  if (!row.editable && attribute !== 'oauthConfidential') {
    log.debug("Leaving updateApplication(). Not editable.");
    log.debug("Leaving updateApplication().");
    return errorCodes.mark({ ok: false, errors: ['"' + attribute + '" is not ' +
                                 'editable here. It is DERIVED — what ' +
                                 'happened rather than what this application ' +
                                 'may do — and a form that could rewrite it ' +
                                 'would make this page lie about the ' +
                                 'service\'s own behaviour. The ' +
                                 editableAttributes().length + ' that are ' +
                                     'editable are: ' +
                                 editableAttributes().map(function (one) {
                                   return one.name;
                                 }).join(', ') + '.'] }, 'STS-REG-0007');
  }
  if (row.editable === 'set' && mode !== 'set') {
    log.debug("Leaving updateApplication().");
    return errorCodes.mark({ ok: false, errors: ['"' + attribute + '" holds ' +
                                 'ONE value, so it is set rather than added ' +
                                 'to or removed from.'] }, 'STS-REG-0008');
  }
  if (row.editable === 'multi' && mode !== 'add' && mode !== 'remove') {
    log.debug("Leaving updateApplication().");
    return errorCodes.mark({ ok: false, errors: ['"' + attribute + '" holds ' +
                                 'a LIST, so values are added and removed ' +
                                 'rather than set — a set would replace the ' +
                                 'list with one value and read afterwards as ' +
                                 'the others having been ' +
                                 'forgotten.'] }, 'STS-REG-0008');
  }
  let value = String(asked.value == null ? '' : asked.value);
  if (attribute === 'oauthConfidential') {
    if (mode !== 'set') {
      log.debug("Leaving updateApplication(). Not set as a whole.");
      log.debug("Leaving updateApplication().");
      return errorCodes.mark({ ok: false,
                               errors: [confidentialModeSentence()] },
                             'STS-REG-0363');
    }
    if (!value.trim()) {
      log.debug("Leaving updateApplication(). Cannot be cleared.");
      log.debug("Leaving updateApplication().");
      return errorCodes.mark({ ok: false,
                               errors: [confidentialClearSentence()] },
                             'STS-REG-0363');
    }
    const determination = oauthConfidentialOf(loaded.record);
    const flagProblem = confidentialDisagreement(value, determination);
    if (flagProblem) {
      log.debug("Leaving updateApplication(). The flag disagrees.");
      log.debug("Leaving updateApplication().");
      return errorCodes.mark({ ok: false, errors: [flagProblem] },
                             'STS-REG-0363');
    }
    value = determination;
  }
  if (mode !== 'set' && !value) {
    log.debug("Leaving updateApplication().");
    return errorCodes.mark({ ok: false,
                             errors: ['A value is required to ' + mode + '.'] },
                           'STS-REG-0009');
  }
  // #708: `oauthScope` IS A SIGHTING (what the client asked for), so an
  // update may not add one — the attribute an administrator means is
  // `oauthAllowedScope`. (A set of a list is refused above, STS-REG-0008.) A
  // REMOVE stays open, the tidy-up door every derived list keeps. A CREATE
  // still accepts it as a seed, because several protocol jobs create
  // their clients with one; nothing reads it as a
  // permission either way. The OID4VC wallet, which RECONCILES one shared
  // entry, declares its scopes on `oauthAllowedScope` instead.
  if (attribute === 'oauthScope' && mode === 'add') {
    log.debug("Leaving updateApplication(). oauthScope is a sighting.");
    return errorCodes.mark({ ok: false, errors: ['"oauthScope" records the ' +
                                 'scopes this client has ASKED FOR, written ' +
                                 'as its requests arrive, so it cannot be ' +
                                 'added by hand. What it may be ' +
                                 'issued is oauthAllowedScope.'] },
                           'STS-REG-0361');
  }
  // #706: an added response type is stored in the console's word order, and
  // read in it by the closed-set check below. A REMOVE takes the value as
  // typed or, when that is not on the entry, its canonical spelling — the
  // CORS origins' rule, so a value an `ldapmodify` wrote can still go.
  if ((attribute === 'oauthResponseType' ||
       attribute === 'oauthAllowedTokenResponseTypes') && (mode === 'add' ||
      (mode === 'remove' &&
       valuesOf(loaded.record.fields[attribute]).indexOf(value) < 0))) {
    value = canonicalResponseType(value);
  }
  // THE ONE EDITABLE ATTRIBUTE WITH A CLOSED VOCABULARY, checked here so that
  // this edit and the create form cannot disagree about what a protocol family
  // is — a `create` that refuses "saml-2" beside an `add` that records it would
  // leave the registry holding two spellings of one family, which is the exact
  // failure the KINDS table's comment describes.
  //
  // ONLY AN ADD IS CHECKED, deliberately. A remove has to name a value that is
  // ALREADY on the entry, and `ldapmodify` reaches this attribute like every
  // other — so refusing to remove a value this table does not recognise would
  // shut the one door that could tidy up what LDAP had put there.
  if (attribute === 'appAllowedProtocol' && mode === 'add') {
    const known = normaliseProtocols(value);
    if (!known.ok) {
      log.debug("Leaving updateApplication(). Unknown protocol family.");
      return errorCodes.mark({ ok: false, errors: known.errors },
                             'STS-REG-0005');
    }
  }

  // ---------------------------------------------------------------------------
  // AND THE RULE THAT READS THAT ATTRIBUTE BACK: an attribute scoped to a
  // protocol family may only be written onto an entry declared for one of them.
  // See familyRefusal() and the block above `oauthTokenExchangeRefreshToken`,
  // the first row to carry `families` (fifteen do today).
  //
  // HERE rather than in the console for the reason every rule in this function
  // is: this is the ONE door the form and the generic `POST
  // /admin-api/applications/set`, `/add`, `/remove` and `/update-fields` all
  // go through, and a refusal enforced in either alone is a refusal the
  // other walks around.
  //
  // A CLEAR IS ALWAYS ALLOWED — `mode === 'set'` with an empty value — which is
  // the same asymmetry the permission rules and `appAllowedProtocol` have, read
  // one step further. A value can arrive here by `ldapmodify`, or be left
  // behind by a family being untimed from the entry after it was set, and
  // refusing to remove it would shut the one door that could tidy it up.
  if ((mode === 'set' || mode === 'add') && value) {
    const didProblem = didValueProblem(attribute, value) ||
      (mode === 'add' ? didDuplicateProblem(attribute, value,
        valuesOf(loaded.record.fields[attribute])) : '');
    if (didProblem) {
      log.debug("Leaving updateApplication(). Not a DID document value.");
      return errorCodes.mark({ ok: false, errors: [didProblem] },
                             'STS-REG-0204');
    }
    const claimProblem = claimRowsProblem(attribute, value);
    if (claimProblem) {
      log.debug("Leaving updateApplication(). Claim rows refused.");
      return errorCodes.mark({ ok: false, errors: [claimProblem] },
                             'STS-REG-0206');
    }
    const selectionProblem = claimSelectionProblem(attribute, value);
    if (selectionProblem) {
      log.debug("Leaving updateApplication(). Selection refused.");
      return errorCodes.mark({ ok: false, errors: [selectionProblem] },
                             'STS-REG-0215');
    }
    if (attribute === 'oauthPermissionClaims') {
      const mappingProblem = permissionClaimsProblem(value, loaded.record);
      if (mappingProblem) {
        log.debug("Leaving updateApplication(). Permission claims refused.");
        return errorCodes.mark({ ok: false, errors: [mappingProblem] },
                               'STS-REG-0344');
      }
    }
    const notAChoice = choiceProblem(attribute, value);
    if (notAChoice) {
      log.debug("Leaving updateApplication(). Not one of the values.");
      return errorCodes.mark({ ok: false, errors: [notAChoice] },
                             'STS-REG-0203');
    }
    // #1296: a token response type only while the realm allows them. A
    // remove is not here, so it is never refused — the tidy-up door every
    // list keeps, which matters most for this one: a realm that withdrew
    // its waiver leaves values behind that an administrator must be able
    // to take off.
    const tokenTypesProblem = attribute === 'oauthAllowedTokenResponseTypes'
      ? tokenResponseTypesProblem([value]) : '';
    if (tokenTypesProblem) {
      log.debug("Leaving updateApplication(). The realm does not allow the " +
                "token response types.");
      return errorCodes.mark({ ok: false, errors: [tokenTypesProblem] },
                             'STS-REG-0364');
    }
    if (attribute === 'oauthTokenEndpointAuthMethod' && mode === 'add') {
      const methodsProblem = authMethodsProblem(
        valuesOf(loaded.record.fields[attribute]).concat([value]));
      if (methodsProblem) {
        log.debug("Leaving updateApplication(). `none` beside another " +
                  "method.");
        return errorCodes.mark({ ok: false, errors: [methodsProblem] },
                               'STS-REG-0207');
      }
    }
  }
  if (mode === 'set' && value) {
    const strictProblem = strictOverrideProblem(attribute, value);
    if (strictProblem) {
      log.debug("Leaving updateApplication(). Not a value the setting takes.");
      return errorCodes.mark({ ok: false, errors: [strictProblem] },
                             'STS-REG-0202');
    }
    const modeProblem = overrideModeProblem(attribute, value);
    if (modeProblem) {
      log.debug("Leaving updateApplication(). Development-only value.");
      return errorCodes.mark({ ok: false, errors: [modeProblem] },
                             'STS-REG-0193');
    }
  }
  if ((mode === 'set' && value) || mode === 'add') {
    const wrongFamily = familyRefusal(attribute,
                                      declaredFamiliesOf(loaded.record),
                                      identifier);
    if (wrongFamily) {
      log.debug("Leaving updateApplication(). The attribute does not apply " +
                "to this entry.");
      return errorCodes.mark({ ok: false, errors: [wrongFamily] },
                             'STS-REG-0010');
    }
  }

  // ---------------------------------------------------------------------------
  // THE DELEGATED PERMISSION RULES, AND THEY ARE HERE FOR THE REASON THE
  // PROTOCOL FAMILY CHECK ABOVE IS: this function is the ONE door the console
  // form and the generic `POST /admin-api/applications/*` writes all go
  // through, and a rule
  // enforced in either of them alone would be a rule the other could walk
  // around. `common/app_permissions.ts`'s five actions call this function too,
  // so there is one implementation of each rule and not five.
  //
  // Three rules, and each of them is about something that would otherwise fail
  // silently rather than loudly:
  //
  //   * A BASE URI MUST BE ABSOLUTE, because it becomes an access token's
  //     `aud`.
  //   * A PERMISSION NEEDS A BASE URI ALREADY ON THE ENTRY, because base + name
  //     is the identifier and a permission with no base is one no client can
  //     ever name — it would sit on the entry looking defined and match
  //     nothing.
  //   * A GRANT MUST NAME A PERMISSION THAT EXISTS. This is the ordering rule
  //     the feature was asked for: define the permission, then grant it.
  //
  // ONLY AN ADD OR A SET IS CHECKED, the same asymmetry `appAllowedProtocol`
  // has above and for the same reason: a remove names a value already on the
  // entry, and refusing to remove what an `ldapmodify` put there would shut the
  // one door that could tidy it up. Clearing the base is likewise allowed even
  // where permissions still hang off it — the console reports those as having
  // no identifier, which is the honest state, and refusing the clear would mean
  // an entry could not be dismantled in any order.
  // THE HOME PAGE, checked for the reason the base URI below it is: this
  // function is the ONE door the console form and
  // the generic `POST /admin-api/applications/*` writes all go through.
  // Only a `set`
  // carrying a value — clearing it is how an entry stops naming a home page,
  // and that is a state /portal/applications draws rather than an error.
  if (attribute === 'ssfAllowedEvents' &&
      (mode === 'add' || (mode === 'set' && value))) {
    const problem = ssfAllowedEventProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not an event type or profile.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0053');
    }
  }
  // RFC 9701's three: an algorithm this service can sign or encrypt with, and
  // no `enc` onto an entry with no `alg`. A clear is never refused.
  if (mode === 'set' && value) {
    const problem = introspectionAttributeProblem(attribute, value,
                                                  loaded.record.fields);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable introspection " +
                "response algorithm.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0073');
    }
  }
  // RFC 9101's five, on an ADD or a SET that carries a value.
  if ((mode === 'set' || mode === 'add') && value) {
    const problem = requestObjectAttributeProblem(attribute, value,
                                                  loaded.record.fields);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable request object " +
                "setting.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0101');
    }
  }
  // The delegation policy's two grammars (#108), on an ADD or a SET.
  if ((mode === 'set' || mode === 'add') && value) {
    const problem = delegationAttributeProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable delegation " +
                "policy value.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0194');
    }
  }
  // A realm S4U2Self may name must be one this realm's trusts accept (#430).
  if ((mode === 'set' || mode === 'add') && value) {
    const problem = kerberosTrustAttributeProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a realm a trust accepts.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0362');
    }
  }
  // Nor may the two delegation lists name the application itself (#459).
  if ((mode === 'set' || mode === 'add') && value) {
    const problem = selfReferenceProblem(attribute, value, identifier,
                                         loaded.record.fields,
                                         loaded.entry && loaded.entry.dn);
    if (problem) {
      log.debug("Leaving updateApplication(). It names itself.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0335');
    }
  }
  // RFC 9126's one, on a SET that carries a value.
  if (mode === 'set' && value) {
    const problem = pushedAuthorizationAttributeProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not TRUE or FALSE.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0121');
    }
  }
  // OIDC Core sections 8 and 9 (#118), on a SET that carries a value.
  if (mode === 'set' && value) {
    const problem = oidcSubjectAttributeProblem(attribute, value,
                                                loaded.record.fields);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable subject or " +
                "signing setting.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0168');
    }
  }
  // RFC 8705's six, on a SET that carries a value: the value's grammar, and no
  // second certificate subject parameter beside the one the entry holds.
  if (mode === 'set' && value) {
    const problem = mtlsAttributeProblem(attribute, value,
                                         loaded.record.fields);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable RFC 8705 value.");
      return errorCodes.mark({ ok: false, errors: [problem.message] },
                             problem.code);
    }
  }
  // GNAP's mutual TLS trust model (#107), on a SET that carries a value.
  if (mode === 'set' && value) {
    const problem = gnapMtlsTrustProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable GNAP mutual TLS " +
                "trust model.");
      return errorCodes.mark({ ok: false, errors: [problem.message] },
                             problem.code);
    }
  }
  // AuthZEN's catalogue (#563), on an ADD or a SET that carries a value.
  if ((mode === 'set' || mode === 'add') && value) {
    const problem = authzenAttributeProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not an AuthZEN catalogue " +
                "row.");
      return errorCodes.mark({ ok: false, errors: [problem.message] },
                             problem.code);
    }
  }
  // RFC 9396's two, on an ADD or a SET that carries a value.
  if ((mode === 'set' || mode === 'add') && value) {
    const problem = authorizationDetailsAttributeProblem(
      attribute, value, valuesOf(loaded.record.fields[attribute]));
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable authorization " +
                "details value.");
      return errorCodes.mark({ ok: false, errors: [problem.message] },
                             problem.code);
    }
  }
  // FINE-GRAINED AUTHORIZATION'S COVERAGE (#564, P3), on an ADD or a SET of
  // a type definition to an application that ENFORCES it: enabling was
  // refused while a declared type was uncovered (`fga_policies.ts`'s
  // `enable()`, STS-FGA-0018), and this is the same rule at the other door
  // — a definition written afterwards that left a member neither mapped nor
  // in notForPolicy would make every detail of it refused (STS-FGA-0103).
  if ((mode === 'set' || mode === 'add') && value &&
      attribute === 'oauthAuthorizationDetailsType') {
    const problem = fgaCoverageProblem(loaded.record.fields, value);
    if (problem) {
      log.debug("Leaving updateApplication(). An uncovered type on an " +
                "application that enforces fine-grained authorization.");
      return errorCodes.mark({ ok: false, errors: [problem] },
                             'STS-FGA-0019');
    }
  }
  // #290's eleven, on a SET that carries a value: the registration's own
  // grammar, and no `enc` onto an entry with no `alg`.
  if (mode === 'set' && value) {
    const problem = clientResponseAttributeProblem(attribute, value,
                                                   loaded.record.fields);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable response or " +
                "request-default setting.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0340');
    }
  }
  // RFC 9470's two, on a SET that carries a value.
  if (mode === 'set' && value) {
    const problem = stepUpAttributeProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable step-up " +
                "requirement.");
      return errorCodes.mark({ ok: false, errors: [problem.message] },
                             problem.code);
    }
  }
  if (KEY_SOURCE_ATTRIBUTES.indexOf(attribute) >= 0 && mode === 'set' &&
      value && KEY_SOURCES.indexOf(value) < 0) {
    log.debug("Leaving updateApplication(). Not a key source.");
    return errorCodes.mark({ ok: false, errors: ['"' + value + '" is not a ' +
                             'key source. `' + attribute + '` records where ' +
                             'a key pair came from and holds one of ' +
                             KEY_SOURCES.join(', ') + '.'] }, 'STS-REG-0060');
  }
  // THE ADDRESSES, on an ADD or a SET that carries a value — and for a SET only
  // a value not already on the entry, so an address an `ldapmodify` put there
  // before this check existed does not block every later edit of the list.
  // A remove and a clear are never refused (the rule every check here keeps).
  if (ADDRESS_ATTRIBUTES[attribute] && value &&
      (mode === 'add' || mode === 'set') &&
      valuesOf(loaded.record.fields[attribute]).indexOf(value) < 0) {
    const problem = addressProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable address.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0071');
    }
    // Back-Channel Logout section 2.2's scheme (#123), for the entry's type.
    if (attribute === 'oauthBackchannelLogoutUri') {
      const schemeProblem = backchannelSchemeProblem(value,
        valuesOf(loaded.record.fields.oauthTokenEndpointAuthMethod)
          .indexOf('none') >= 0);
      if (schemeProblem) {
        log.debug("Leaving updateApplication(). The back-channel scheme.");
        return errorCodes.mark({ ok: false,
                                 errors: [schemeProblem.description] },
                               schemeProblem.errorCode);
      }
    }
    // Front-Channel Logout section 2, against the entry's redirect URIs.
    if (attribute === 'oauthFrontchannelLogoutUri') {
      const originProblem = frontchannelOriginProblem(value,
        loaded.record.fields.oauthRedirectUri);
      if (originProblem) {
        log.debug("Leaving updateApplication(). The front-channel origin.");
        return errorCodes.mark({ ok: false, errors: [originProblem] },
                               'STS-REG-0171');
      }
    }
  }
  if ((attribute === 'oauthResourceMetadata' ||
       attribute === 'oauthResourceMetadataUrl') && mode === 'set' && value) {
    const problem = attribute === 'oauthResourceMetadata'
      ? resourceMetadataProblem(value) : resourceMetadataUrlProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable RFC 9728 value.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0089');
    }
  }
  // THE CORS ORIGINS. An ADD is checked and the value it stores is the
  // normalised one, so `HTTPS://App.Example.com/` and `https://app.example.com`
  // are one value rather than two that look different and match the same
  // header. A REMOVE is never refused, and removes the value as typed or, when
  // that is not on the entry, its normalised spelling — so an origin an
  // `ldapmodify` wrote in another case can still be taken off.
  if (attribute === 'appCorsOrigin' && mode === 'add') {
    const problem = corsOriginWriteProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable origin.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0150');
    }
    value = validation.normaliseOrigin(value);
  }
  if (attribute === 'appCorsOrigin' && mode === 'remove' &&
      valuesOf(loaded.record.fields[attribute]).indexOf(value) < 0 &&
      validation.normaliseOrigin(value)) {
    value = validation.normaliseOrigin(value);
  }
  if (attribute === 'appHomePageUrl' && mode === 'set' && value) {
    const problem = homePageProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). The home page is not a usable " +
                "URL.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0011');
    }
  }
  if (attribute === 'oauthInitiateLoginUri' && mode === 'set' && value) {
    const problem = initiateLoginUriProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable " +
                "initiate_login_uri.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0188');
    }
  }
  if (CLIENT_DISPLAY_ATTRIBUTES.indexOf(attribute) >= 0 && mode === 'set' &&
      value) {
    const problem = clientDisplayUriProblem(attribute, value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable display URI.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0365');
    }
  }
  // #1329: a translation, and language-tagged client metadata. An add is
  // checked and stored with the tag canonical. A remove names a value
  // already on the entry and is not checked, the same asymmetry
  // oauthPermission has. The audit sentence below quotes the canonical
  // value, and only after this scan has passed.
  if ((attribute === 'oauthLocalizedDescription' ||
       attribute === 'oauthLocalizedClientMetadata') && mode === 'add') {
    const descriptions = attribute === 'oauthLocalizedDescription';
    const problem = descriptions
      ? LocalizedText.descriptionProblem(value)
      : LocalizedText.metadataProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable translation.");
      return errorCodes.mark({ ok: false, errors: [problem.problem] },
                             problem.code);
    }
    value = descriptions
      ? LocalizedText.descriptionStored(value)
      : LocalizedText.metadataStored(value);
    const id = descriptions
      ? LocalizedText.descriptionIdentity(value)
      : LocalizedText.metadataIdentity(value);
    const clash = valuesOf(loaded.record.fields[attribute]).some(
      function (one) {
        const other = descriptions
          ? LocalizedText.descriptionIdentity(one)
          : LocalizedText.metadataIdentity(one);
        return !!other && other === id;
      });
    if (clash) {
      // Each sentence takes its own parse. One variable would be the
      // union of the two, which neither function accepts.
      const sentence = descriptions
        ? LocalizedText.duplicateDescriptionSentence(
            LocalizedText.parseDescription(value))
        : LocalizedText.duplicateMetadataSentence(
            LocalizedText.parseMetadata(value));
      log.debug("Leaving updateApplication(). That translation is already " +
                "held.");
      return errorCodes.mark({ ok: false, errors: [sentence] },
                             descriptions ? 'STS-REG-0376' : 'STS-REG-0377');
    }
  }
  if (attribute === 'gnapOwnerLookupUri' && mode === 'set' && value) {
    const problem = ownerLookupUriProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). Not a usable owner lookup.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0334');
    }
  }
  if (attribute === 'oauthPermissionBaseUri' && mode === 'set' && value) {
    const problem = permissionBaseProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). The base URI is not absolute.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0012');
    }
  }
  if (attribute === 'oauthPermission' && mode === 'add') {
    const parsed = parsePermissionValue(value);
    // Before the name check: its illegal-token sentence quotes the name,
    // and a quoted code in a 400 body is sent (#1426).
    const coded = permissionOperatorCodeProblem(parsed.name,
                                                parsed.description);
    if (coded) {
      log.debug("Leaving updateApplication(). The permission carries an " +
                "operator error code.");
      return errorCodes.mark({ ok: false, errors: [coded] }, 'STS-REG-0367');
    }
    const problem = permissionNameProblem(parsed.name);
    if (problem) {
      log.debug("Leaving updateApplication(). The permission name is not " +
                "usable.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0013');
    }
    const already = permissionsOf(loaded.record).filter(function (one) {
      return one.name === parsed.name;
    })[0];
    if (already) {
      // REFUSED RATHER THAN MERGED, because the two values would be two
      // descriptions of one permission and `permissionsOf()` returns both — so
      // the console would list `write` twice and the second row would be
      // unreachable. Remove and re-add is how a description is changed, and the
      // message says so rather than leaving somebody to discover it.
      log.debug("Leaving updateApplication(). That permission is already " +
                "defined.");
      return errorCodes.mark({ ok: false, errors: ['This application already ' +
                                                   'defines a permission ' +
                                                   'called "' +
                                   parsed.name + '"' +
                                   (already.description ?
                                    ' (' + already.description + ')' : '') +
                                   '. A permission has one description, so ' +
                                   'change it by removing ' +
                                   '"' + already.raw + '" and ' +
                                   'adding the new value — adding a second ' +
                                   'would put two rows with one name on ' +
                                   'every page that lists ' +
                                   'them.'] }, 'STS-REG-0014');
    }
    if (!permissionBaseOf((loaded.record.fields ||
                           {}).oauthPermissionBaseUri)) {
      log.debug("Leaving updateApplication(). No base URI on the entry.");
      return errorCodes.mark({ ok: false, errors: ['This application has no ' +
                                   '`oauthPermissionBaseUri`, so a ' +
                                   'permission on it would have no ' +
                                   'identifier: a permission is named by its ' +
                                   'base URI followed by its name, and a ' +
                                   'client asks for it by putting that whole ' +
                                   'string in a `scope`. Set the base first ' +
                                   '— `https://example.com/` is the shape, ' +
                                   'and Entra ID spells the same thing ' +
                                   '`api://<guid>`.'] }, 'STS-REG-0015');
    }
  }
  if (attribute === 'oauthRoleGatedPermission' && mode === 'add') {
    const defined = permissionsOf(loaded.record).some(function (one) {
      return one.name === String(value);
    });
    if (!defined) {
      log.debug("Leaving updateApplication(). Gating a permission this " +
                "entry does not define.");
      return errorCodes.mark({ ok: false, errors: [roleGatedProblem(value)] },
                             'STS-REG-0090');
    }
  }
  if (attribute === 'oauthDelegatedPermission' && mode === 'add') {
    const defines = forPermission(value);
    if (!defines) {
      log.debug("Leaving updateApplication(). No application defines that " +
                "permission.");
      return errorCodes.mark({ ok: false, errors: ['No application in this ' +
                                                   'registry defines the ' +
                                                   'permission "' +
                                   value + '", and a permission must be ' +
                                   'DEFINED before it can be GRANTED — that ' +
                                   'is the one ordering rule this feature ' +
                                   'has. Give the resource application an ' +
                                   '`oauthPermissionBaseUri` and an ' +
                                   '`oauthPermission`, then grant the two ' +
                                   'joined together. The identifier is an ' +
                                   'exact match rather than a prefix of a ' +
                                   'registered base, so that a client cannot ' +
                                   'address a token to somebody\'s API by ' +
                                   'inventing a word after their base URI. ' +
                                   '`ldapmodify` reaches this attribute like ' +
                                   'every other and is not checked, which is ' +
                                   'what /admin/delegation reports as a ' +
                                   'DANGLING grant.'] },
                             'STS-REG-0016');
    }
    if (defines.identifier === identifier) {
      // AN APPLICATION GRANTING ITSELF ITS OWN PERMISSION. Refused because the
      // token it would produce is a token addressed to itself — which is what
      // an ID Token already is — and because the picture would draw a line from
      // a box back to the same box. The same decision audienceScopes() makes
      // about a client naming its own client_id as a scope, made here so that
      // the two cannot disagree.
      log.debug("Leaving updateApplication(). An application cannot grant " +
                "itself.");
      return errorCodes.mark({ ok: false, errors: ['"' + identifier + '" is ' +
          'the application that DEFINES "' +
                                   value + '", so granting it to itself ' +
                                   'would address a token to its own API — ' +
                                   'which is what an ID Token already is, ' +
                                   'and which draws as a line from a box ' +
                                   'back to the same box. A grant is between ' +
                                   'two applications.'] }, 'STS-REG-0017');
    }
  }
  // A GLOBAL CONSENT MUST BE A LEGAL SCOPE TOKEN, and that is the whole of the
  // rule — there is no ordering rule here and deliberately not. A grant has to
  // name a permission that EXISTS because the identifier is composed from two
  // attributes and a value that resolves to nothing can never be asked for; a
  // consent names whatever a client will put in its `scope`, and most scopes
  // are not permissions this registry has heard of. Refusing an unrecognised
  // one would make it impossible to consent `openid`.
  //
  // ONLY AN ADD IS CHECKED, the same asymmetry the two rules above have and for
  // their reason: a remove names a value already on the entry, and an
  // `ldapmodify` reaches this attribute like every other.
  // A GLOBAL CONSENT IS TAKEN AWAY ONLY BY THE CONSENT REGISTER (#172).
  // `consent.revokeGlobal()` records WHEN and revokes every token issued
  // under the override; a remove through this generic door did neither, so
  // it left every refresh token standing on it renewable for its whole life.
  // The register passes `consentRegister`, and it is the one caller that
  // does. Refused rather than routed, because this module cannot require
  // the register (it requires this one), and a door that silently did half a
  // withdrawal would be worse than one that says where the whole one is.
  if (attribute === 'oauthGlobalConsent' && mode === 'remove' &&
      asked.consentRegister !== true) {
    log.debug("Leaving updateApplication(). A global consent is withdrawn " +
              "through the consent register.");
    return errorCodes.mark({ ok: false, errors: ['A global consent is ' +
      'withdrawn through the consent register — the ' +
      '`revoke-global-consent` action at /admin/consent or `POST ' +
      '/admin-api/consent/revoke-global-consent` — and not by removing the ' +
      'value here: withdrawing it also revokes every token issued under it ' +
      'and records when, so that adding it back revives nothing. Nothing ' +
      'was changed.'] }, 'STS-REG-0191');
  }
  if (attribute === 'oauthGlobalConsent' && mode === 'add') {
    const problem = scopeTokenProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). The consented scope is not a " +
                "scope token.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0018');
    }
  }
  // A DECLARED SCOPE (#110) the same way, and only an add for the same
  // asymmetry: a remove names a value already on the entry.
  if (attribute === 'oauthAllowedScope' && mode === 'add') {
    const problem = scopeTokenProblem(value);
    if (problem) {
      log.debug("Leaving updateApplication(). The declared scope is not a " +
                "scope token.");
      return errorCodes.mark({ ok: false, errors: [problem] }, 'STS-REG-0172');
    }
  }
  // ---------------------------------------------------------------------------
  // A SAML SIGNING CERTIFICATE IS A TRUST ANCHOR SINCE 2026-09-17 (#37), so
  // it is normalised to base64 DER — PEM armour and whitespace off, which is
  // what `ds:X509Certificate` carries and what every reader compares — and a
  // value whose key signs nothing this service verifies (any key
  // `common/crypto.js` section 1a knows, not only RSA) is refused at the door
  // rather than at the next signed request, where the only symptom would be
  // every signature from that service provider being refused. A REMOVE is
  // normalised and not checked, the asymmetry every rule here has: it names a
  // value already on the entry.
  // ---------------------------------------------------------------------------
  // The encryption certificate's own use case, at the door (#1360).
  if (attribute === 'samlEncryptionCertificate' && value && mode !== 'remove') {
    const refused = require('./certificate_trust').registrationProblem(
      'encryption-recipient',
      Buffer.from(samlCertificateBase64(value), 'base64'));
    if (refused) {
      log.debug("Leaving updateApplication(). Paranoid: " + refused.code);
      return errorCodes.mark({ ok: false, errors: ['`' + attribute + '` is ' +
                               'refused: ' + refused.why +
                               '. Nothing was written.'] }, refused.code);
    }
  }
  // THE RFC 7522 ISSUER'S CERTIFICATE IS AN XML SIGNER TOO (the review of
  // #2408, B2): the same floor, the same code, this entry as the partner.
  if (attribute === 'oauthSamlAssertionSigningCertificate' && value &&
      mode !== 'remove') {
    const weak = stsCrypto.xmlRsaFloorRegistrationProblem(
      samlCertificateBase64(value),
      { kind: 'application', name: String(identifier) });
    if (weak) {
      log.debug("Leaving updateApplication(). Under the RSA floor.");
      return errorCodes.mark({ ok: false, errors: ['`' + attribute + '` ' +
                               'is refused: ' + weak +
                               '. Nothing was written.'] }, 'STS-KEYS-0256');
    }
  }
  if (SAML_CERTIFICATE_ATTRIBUTES.indexOf(attribute) >= 0 && value) {
    value = samlCertificateBase64(value);
    if (mode !== 'remove') {
      // UNDER THE REALM'S RSA FLOOR FOR XML SIGNATURES (ASVS 5.0.0 11.2.3):
      // refused by name, before the general check, so the operator reads
      // which setting decides and how to exempt this one key. Only the
      // exempt list, or this entry's own grandfathered key, admits one.
      const partner = { kind: 'application', name: String(identifier) };
      const weak = stsCrypto.xmlRsaFloorRegistrationProblem(value, partner);
      if (weak) {
        log.debug("Leaving updateApplication(). Under the RSA floor.");
        return errorCodes.mark({ ok: false, errors: ['`' + attribute + '` ' +
                                 'is refused: ' + weak +
                                 '. Nothing was written.'] },
                               'STS-KEYS-0256');
      }
      const problem = samlCertificateProblem(value, partner);
      if (problem) {
        log.debug("Leaving updateApplication(). Not a usable certificate.");
        return errorCodes.mark({ ok: false, errors: ['`' + attribute + '` ' +
                                 'must be an X.509 certificate whose key ' +
                                 'makes an XML signature this service ' +
                                 'verifies, ' +
                                 'base64 DER or PEM, and this one is not: ' +
                                 problem +
                                 '. Nothing was written.'] },
                               'STS-REG-0160');
      }
    }
  }
  // ---------------------------------------------------------------------------
  // PRIVATE KEY MATERIAL IS SEALED HERE, WHICH IS BEFORE ANYTHING ELSE IN THIS
  // FUNCTION TOUCHES THE VALUE — including the sentence that goes to the audit
  // log, which quotes it. See SEALED_FIELDS: this is the ONE door the console
  // form, `POST /admin-api/applications/set`, `POST /admin-api/pki/issue` and
  // `admin-ui/pki_admin.ts`'s Issue control all go through, so there is one
  // place a signing key can be written and one place it is encrypted.
  //
  // A CLEAR IS UNTOUCHED — an empty value takes the attribute off, and there is
  // nothing to seal. A REMOVE cannot reach here with one of these: they are
  // single-valued, so `mode` is `set`.
  // ---------------------------------------------------------------------------
  if (SEALED_FIELDS.indexOf(attribute) >= 0 && value) {
    const sealedValue = sealFieldValue(attribute, value);
    if (sealedValue === null) {
      log.error(errorCodes.tag('STS-REG-0019') +
                'applications: a private key for "' + identifier + '" could ' +
                'not be sealed, so it was NOT written. Storing it in the ' +
                'clear in product mode would put a working signing ' +
                'credential in every directory dump.');
      log.debug("Leaving updateApplication(). The private key could not be " +
                "sealed.");
      return errorCodes.mark({ ok: false,
               errors: ['`' + attribute + '` is private key material and ' +
                        'this service could not encrypt it, so it was not ' +
                        'stored. Nothing was written and no key pair is on ' +
                        'the entry. The key-encryption key is the one ' +
                        '/admin/persistence reports on; product mode cannot ' +
                        'run without it.'] }, 'STS-REG-0019');
    }
    value = sealedValue;
  }

  const record = loaded.record;
  let changed = false;
  let what = '';
  // The response types before the write, for the derived response modes
  // that follow them (followDerivedResponseModes()).
  const responseTypesBefore = valuesOf(record.fields.oauthResponseType);

  // `appName` and `description` are not schema FIELDS — they are computed from
  // the record in attributesFor() — so they are written to the record itself.
  // Everything else is a field. This is the one place that distinction leaks
  // out of the two conversions, and it leaks here rather than into the caller.
  if (attribute === 'appName') {
    changed = record.name !== value;
    record.name = value;
    what = 'appName is now "' + value + '"';
  } else if (attribute === 'description') {
    // ONE VALUE (#456): set, and an empty one clears it.
    changed = record.description !== value;
    record.description = value;
    what = value ? 'the description is now "' + value + '"'
                 : 'the description was cleared';
  } else if (mode === 'set') {
    changed = setField(record, attribute, value);
    // setField() ignores an empty value, which is how a caller CLEARS one — so
    // the clear is done here rather than left as a silent no-op that reads as
    // the form not working.
    if (!value && record.fields[attribute] !== undefined) {
      delete record.fields[attribute];
      changed = true;
    }
    // A CREDENTIAL'S VALUE IS NEVER QUOTED (2026-09-13). `what` goes into the
    // audit row's summary, the log line below and the reply, and the comment
    // on the audit call already says the value is kept out of the DETAIL
    // because two of these attributes are credentials — while this sentence
    // put it back into the summary beside it. So a secret set from the
    // console landed in the audit ring and the service log in the clear.
    what = !value ? attribute + ' was cleared'
      : (row.sensitive || row.secret)
        ? attribute + ' was set (a credential; its value is not repeated here)'
        : attribute + ' is now "' + value + '"';
  } else if (mode === 'add') {
    const before = valuesOf(record.fields[attribute]);
    changed = setField(record, attribute, value);
    what = 'added "' + value + '" to ' + attribute;
    // -----------------------------------------------------------------------
    // PROVENANCE, for the three return-address attributes. See
    // returnAddressesOf(). Two callers reach this branch meaning opposite
    // things, and `asked.observed` is how they are told apart:
    //
    //   * an OPERATOR — the console form, `POST /admin-api/applications/add`,
    //     every caller that does not pass the flag — is REGISTERING the
    //     address, so a mark on it is taken off. Adding an address that is
    //     already on the entry as observed is therefore how an explicit write
    //     confirms it, and it is a change even though the value was there.
    //   * `common/oidc_rp.ts` teaching its own client the address it was
    //     reached at, which is a SIGHTING wearing an update's shape. It passes
    //     `observed: true` and the address is marked — but only where it was
    //     newly added (a sighting may not demote a registration) and only in a
    //     mode that accepts unregistered addresses, since product learns
    //     nothing and a flag arriving there must not be able to mark anything.
    //
    // Neither admin door passes the flag through: `applicationsAction()`
    // builds the change from `mode`, `attribute` and `value` alone, so a body
    // carrying `observed` cannot demote a registration from outside.
    // -----------------------------------------------------------------------
    // AN EXPLICIT ADD OF THE OBSERVED SIGNING CERTIFICATE CONFIRMS IT — the
    // same rule an explicit add of an observed return address follows, for
    // the same reason: writing it by hand is a registration.
    if (attribute === 'samlSigningCertificate' &&
        String(record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE] || '') === value) {
      delete record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE];
      changed = true;
      what = 'registered "' + attribute + '" from the certificate the last ' +
             'signed request carried (it was OBSERVED and is trusted now)';
    }
    if (RETURN_ADDRESS_ATTRIBUTES.indexOf(attribute) >= 0) {
      if (asked.observed === true && acceptsSightedAddresses()) {
        if (markObservedAddresses(record, attribute, before)) {
          changed = true;
          what += ', marked as OBSERVED rather than registered';
        }
      } else if (clearObservedMark(record, attribute, value)) {
        changed = true;
        what = before.indexOf(value) >= 0
          ? 'confirmed "' + value + '" on ' + attribute + ' (it was there as ' +
            'an OBSERVED address and is registered now)'
          : what;
      }
    }
  } else {
    // A REMOVE TAKES THE ADDRESS'S PROVENANCE MARK WITH IT — which is what
    // makes a discard and a plain remove one outcome — before the value itself
    // goes, so that a mark is never left naming an address that is not there.
    const unmarked = RETURN_ADDRESS_ATTRIBUTES.indexOf(attribute) >= 0 &&
      clearObservedMark(record, attribute, value);
    const have = record.fields[attribute] || [];
    const left = have.filter(function (one) { return one !== value; });
    changed = unmarked || left.length !== have.length;
    if (left.length) {
      record.fields[attribute] = left;
    } else {
      // The last value takes the attribute with it, which is what the LDAP
      // modify handler in ldap_server.js does for every other entry (result
      // code 16 territory) and what an operator reading this directory with an
      // LDAP client will expect to see.
      delete record.fields[attribute];
    }
    what = 'removed "' + value + '" from ' + attribute;
  }

  // A DERIVED RESPONSE MODE LIST FOLLOWS ITS RESPONSE TYPES (ASVS 5.0.0
  // 10.4.12): where `oauthResponseMode` holds exactly what the old response
  // types derive, it is derived again from the new ones. A list an
  // administrator wrote, and an empty one, are left as they are.
  if (attribute === 'oauthResponseType' && changed &&
      followDerivedResponseModes(record, responseTypesBefore)) {
    what += ', and oauthResponseMode, derived from them, is now ' +
      (valuesOf(record.fields.oauthResponseMode).join(', ') || 'empty');
  }

  // The stored flag follows the method (#466). Asked even when the method
  // itself did not change, so putting the same method back heals a flag an
  // ldapmodify left disagreeing with it.
  if (attribute === 'oauthTokenEndpointAuthMethod' &&
      recordOauthConfidential(record)) {
    changed = true;
    what = (what ? what + ', and ' : '') + 'oauthConfidential is now "' +
      record.fields.oauthConfidential + '"';
  }

  if (!changed) {
    log.debug("Leaving updateApplication(). Nothing changed.");
    log.debug("Leaving updateApplication().");
    return { ok: true, changed: false,
             application: viewAfterWrite(identifier, record),
             message: 'Nothing changed: ' + attribute + ' already said that.' };
  }
  // #825: the three hosted surfaces cannot be cleared or set to 0, and a
  // different number is written only when the save confirms it. Checked
  // after the unchanged return, so a form that re-posts the current bound
  // does not have to confirm it. A remove was refused above, before the
  // single-value check. The copy load() returned is not saved.
  if (isHostedSessionClient(identifier) &&
      hostedBoundAttribute(attribute)) {
    const bound = hostedSessionBoundRefusal(String(identifier), attribute,
                                             value, asked.confirm, config);
    if (bound) {
      log.debug("Leaving updateApplication(). The hosted session bound " +
                "was refused.");
      return errorCodes.mark({ ok: false, errors: bound.errors },
                             bound.code);
    }
  }
  record.lastAt = record.lastAt || Date.now();
  save(record, { actor: asked.actor || '' });
  // The ATTRIBUTE is named and the value is not, because two of the editable
  // attributes are credentials. That is the same rule every LDAP row in this
  // service follows and it is why it is applied here rather than judged per
  // attribute — a rule with an exception in it is one somebody will get wrong
  // when the next credential attribute is added. hostedSessionBound names
  // the #825 write without naming the number.
  const detail = { identifier: String(identifier), attribute: attribute,
                   mode: mode, editedByHand: true };
  if (isHostedSessionClient(identifier) && hostedBoundAttribute(attribute)) {
    detail.hostedSessionBound = true;
  }
  audit.audit({
    action: 'application.update', actor: asked.actor || '', protocol: 'console',
    channel: 'internal', target: String(identifier),
    summary: 'Application "' + identifier + '": ' + what,
    detail: detail
  });
  log.info('applications: "' + identifier + '" — ' + what + '.');
  if (mode === 'remove') {
    announceScopeRemoval(String(identifier), record, attribute, value);
  }
  if (GNAP_KEY_ATTRIBUTES.indexOf(attribute) >= 0) {
    endGnapGrants(String(identifier), true, asked.actor || '');
  }
  log.debug("Leaving updateApplication(). " + what + ".");
  log.debug("Leaving updateApplication().");
  return { ok: true, changed: true,
           application: viewAfterWrite(identifier, record),
           message: what + '.' };
}

// ---------------------------------------------------------------------------
// A GNAP CLIENT'S GRANTS END WITH ITS ENTRY, OR WITH ITS KEY (#432).
//
// An application entry DELETED, or its `gnapKey`, `gnapKeyReference` or
// `gnapKeyIdentity` REMOVED or REPLACED through the operator's door, ends
// every GNAP grant of that client the entry no longer names a key for —
// `gnap/gnap_revocation.ts`'s acts, each the client's own section 5.4
// revocation performed for it (tokens revoked, the grant finalized, CAEP
// session-revoked with `admin` as the initiating entity). A key ROTATED keeps
// its grants: RFC 9635 section 6.1.1's rotation never writes the entry, and
// a mutual TLS client rotated at its authority has its new thumbprint written
// through `seen()`, not here. There is no "disabled" application to watch:
// the registry has no such state.
//
// FOUND IN `require.cache`, NEVER REQUIRED — `account_state.ts`'s rule for
// the logout family: this file is loaded long before GNAP, and a process
// without the family holds no grant to end. A door that does not come
// through here (an `ldapmodify` of the entry, a delete over LDAP) is caught at
// the grant's next use instead (`gnap_revocation.ts`, the check at use).
// Never throws into the write.
// ---------------------------------------------------------------------------
const GNAP_KEY_ATTRIBUTES = ['gnapKey', 'gnapKeyReference', 'gnapKeyIdentity'];

function endGnapGrants(identifier, keyChanged, actor) {
  log.debug("Entering endGnapGrants(). " + identifier);
  let found = null;
  try {
    found = require.cache[require.resolve('../gnap/gnap_revocation')] || null;
  } catch (e) {
    log.debug("Caught in endGnapGrants(): " + ((e && e.message) || e));
    found = null;
  }
  if (!found || !found.exports) {
    log.debug("Leaving endGnapGrants(). GNAP is not loaded here.");
    return 0;
  }
  let ended = 0;
  try {
    const how = { why: keyChanged
                    ? 'its client\'s key was removed or replaced on its ' +
                      'application entry'
                    : 'its client\'s application entry was deleted',
                  actor: actor, via: 'the application registry',
                  initiatingEntity: 'admin' };
    ended = keyChanged
      ? found.exports.endForClientKeyChange(identifier, how)
      : found.exports.endForClient(identifier, how);
    if (ended) {
      log.info('applications: ' + ended + ' GNAP grant(s) of "' + identifier +
               '" ended (' + how.why + ').');
    }
  } catch (e) {
    log.warn(errorCodes.tag('STS-GNAP-0737') + 'applications: the GNAP ' +
             'grants of "' + identifier + '" could not be ended: ' +
             ((e && e.message) || e));
  }
  log.debug("Leaving endGnapGrants(). " + ended);
  return ended;
}

// ---------------------------------------------------------------------------
// A SCOPE THAT TOKENS ALREADY ISSUED CARRY, NO LONGER GRANTED (#238) — CAEP
// token-claims-change to every person holding one, through
// `ssf/account_signals.ts`'s claimsFanOut(). Three removals move `scope`:
//
//   * `oauthDelegatedPermission` on a client: a permission REVOKED from it.
//     Only where a grant is enforced (`mode.honoursUngrantedPermissions()`,
//     or `oauth2.delegatedPermissionsEnforced` in development) — otherwise the
//     next request is issued exactly what the last one was, and nothing any
//     token carries has changed. The tokens are the client's, audienced to
//     the permission's base and carrying its name.
//   * `oauthPermission` on a resource: the permission no longer EXISTS, so no
//     request names it (forPermission() matches only a defined one) in either
//     mode. Every client's tokens audienced to the base and carrying the name.
//   * `oauthAllowedScope` on a client: the scope policy is asked whether it
//     would still grant it (`scope_policy.ts`'s judge()) — a protected scope
//     in both modes, any scope in product — and only a scope it now refuses
//     moved. The client's tokens carrying it.
//
// The claim is `scope` as the holder's newest such token carries it, less
// the value that went. Adding a grant or a scope moves no token already
// issued — a token carries what was asked for — and `appRequiredRole` changes
// who may be ISSUED a token, which is no claim in one (#238's decision).
// LAZILY required, both of them: `scope_policy.ts` requires this module, and
// the signals library is SSF's. Never throws into the write — and never
// waits on it: the fan-out runs after this write has returned.
// ---------------------------------------------------------------------------
function announceScopeRemoval(identifier, record, attribute, value) {
  log.debug("Entering announceScopeRemoval(). " + attribute);
  const has = function (scope, name) {
    return String(scope || '').split(/\s+/).indexOf(name) >= 0;
  };
  const audiences = function (token, base) {
    return String(token.audience || '').split(/\s+/).indexOf(base) >= 0;
  };
  let match = null;
  let removed = '';
  // THE SAME REMOVAL, AS THE TOKEN RECORDS IT REVOKES (ASVS 5.0.0 8.3.2):
  // the clients whose tokens may carry it and what they carry, for
  // `oauth-oidc/authorization_revocation.ts`, which reads each client's
  // `cs:<client> <scope value>` index rows for exactly that — never every
  // token the client was issued. Plain JSON, because a large change keeps
  // it in a pending row.
  let clients = [];
  let carried = null;
  try {
    switch (attribute) {
      case 'oauthDelegatedPermission': {
        const enforced = !mode.honoursUngrantedPermissions() ||
          !!config.value('oauth2.delegatedPermissionsEnforced');
        const defined = enforced ? forPermission(value) : null;
        if (defined && defined.baseUri) {
          removed = defined.name;
          match = function (token) {
            return token.claimSet === 'access_token' &&
                   token.client_id === identifier &&
                   audiences(token, defined.baseUri) && has(token.scope,
                     removed);
          };
          clients = [identifier];
          carried = { scopes: [removed, String(value)],
                      audience: defined.baseUri };
        }
        break;
      }
      case 'oauthPermission': {
        const base = permissionBaseOf((record.fields || {})
          .oauthPermissionBaseUri);
        removed = parsePermissionValue(value).name;
        if (base && removed) {
          match = function (token) {
            return token.claimSet === 'access_token' &&
                   audiences(token, base) && has(token.scope, removed);
          };
          const id = permissionIdOf(base, removed);
          const kept = listing();
          clients = kept ? (kept.byDelegatedPermission.get(id) || [])
            .map(function (item) {
              return String(item.record.identifier || '');
            }).filter(Boolean) : [];
          carried = { scopes: [removed, id], audience: base };
        }
        break;
      }
      case 'oauthAllowedScope': {
        const judged = require('./scope_policy').judge(value, identifier);
        if (judged.kept.indexOf(value) < 0) {
          removed = value;
          match = function (token) {
            return token.claimSet === 'access_token' &&
                   token.client_id === identifier && has(token.scope, removed);
          };
          clients = [identifier];
          carried = { scopes: [removed] };
        }
        break;
      }
    }
    if (!match) {
      log.debug("Leaving announceScopeRemoval(). No issued claim moved.");
      return;
    }
    if (carried && clients.length) {
      require('../oauth-oidc/authorization_revocation').clientTokensNarrowed({
        clients: clients, carried: carried,
        change: attribute + ' remove', target: String(identifier),
        why: '"' + removed + '" is no longer granted through ' + attribute +
             ' on "' + identifier + '"' });
    }
    require('../ssf/account_signals').claimsFanOut({
      protocol: 'Applications', initiatingEntity: 'admin', match: match,
      reasonAdmin: '"' + removed + '" is no longer granted through ' +
                   attribute + ' on "' + identifier + '"',
      reasonUser: 'A permission that tokens already issued to you carry ' +
                  'was withdrawn.',
      claimsFor: function (bearer) {
        return { scope: String(bearer.record.scope || '').split(/\s+/)
          .filter(function (one) {
            return one && one !== removed;
          }).join(' ') };
      } });
  } catch (e) {
    log.warn('applications: a token-claims-change for the removal of "' +
             value + '" from ' + attribute + ' on "' + identifier +
             '" could not be started: ' + ((e && e.message) || e));
  }
  log.debug("Leaving announceScopeRemoval().");
}

// ---------------------------------------------------------------------------
// WHAT A CLIENT SECRET LOOKS LIKE, decided once (2026-09-18).
//
// `oauth2.registeredSecretBytes` random bytes, base64url — the way `POST
// /oauth2/register` mints one. It was a line inside regenerateClientSecret()
// until /admin/applications/new grew a *Generate Secret* button, which needs
// a secret for an application that does not exist yet; two copies of that
// line would be two definitions of a client secret, which is what the header
// below says this module exists to prevent. It writes nothing: the caller
// decides where the value goes.
// ---------------------------------------------------------------------------
function clientSecretBytes() {
  log.debug("Entering clientSecretBytes().");
  log.debug("Leaving clientSecretBytes().");
  return Number(config.value('oauth2.registeredSecretBytes'));
}

/**
 * Mints a random client secret of the configured length.
 *
 * @returns the secret
 */
function mintClientSecret() {
  log.debug("Entering mintClientSecret().");
  log.debug("Leaving mintClientSecret().");
  return randomId(clientSecretBytes());
}

// ---------------------------------------------------------------------------
// A NEW CLIENT SECRET, MINTED HERE (2026-09-13).
//
// The console's Set could always write `oauthClientSecret`, but only with a
// value somebody TYPED — and a secret an operator makes up is the weakest one
// this service ever holds. This mints it the way `POST /oauth2/register` does,
// at `oauth2.registeredSecretBytes`, and REPLACES what is there: the old
// secret stops authenticating at the token endpoint on the very next request,
// wherever that endpoint checks a secret at all (RFC 9700 mode, or product
// mode).
//
// **THE REPLY CARRIES THE NEW SECRET, AND NOTHING ELSE DOES.** The audit row
// names the attribute and not the value, the log line says it was regenerated,
// and the registration document is updated in place so that RFC 7592's read
// returns the secret a client now needs. `client_secret_expires_at` is
// recomputed from `oauth2.clientSecretLifetimeDays` where the document
// carries one, because a secret minted now with an expiry counted from the
// original registration would be published as already partly spent.
//
// It is here rather than in the console's action for the reason every write
// in this registry is: an `ldapmodify`, the console and the management API are
// three doors onto one entry, and minting in one of them would be a second
// definition of what a client secret looks like.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// SEVERAL CLIENT SECRETS PER APPLICATION (2026-10-01, rcbj).
//
// `oauthClientSecret` is MULTI-VALUED and each value is a RECORD — Entra ID's
// shape: `{"id","secret","created","expires","description"}`, `created` and
// `expires` in SECONDS since the epoch (RFC 7591 section 3.2.1's unit), and
// `expires` 0 for never. rcbj's four decisions, and where each is applied:
//
//   * THE RECORD HOLDS ITS OWN EXPIRY. `oauthClientSecretExpiresAt` and the
//     rotation's `oauthClientSecretPrevious` / `…PreviousUntil` are gone,
//     with no migration: a rotation's old secret is simply a second record
//     whose expiry is the overlap's end.
//   * THE NEWEST UNEXPIRED SECRET IS THE PRIMARY — the one used wherever
//     exactly one is needed: an HS256 ID Token, JARM, a symmetric request
//     object or ID Token key, and the `client_secret` RFC 7591 and 7592
//     return. `clientConfigOf()` publishes it as `client_secret`, so those
//     readers changed nothing. VERIFICATION accepts any secret the mode
//     allows (`client_secrets`): every unexpired one, and in development an
//     expired one too, with a warning, as before.
//   * ROTATION IS ADD-AND-SHORTEN: a new secret, and every live one's expiry
//     moved to now + `oauth2.clientSecretOverlapS` (never later than it was).
//     The daily job removes expired secrets — every one but the last, so a
//     client is never silently left holding none.
//   * `oauth2.clientSecretsMax` caps how many an application holds, and a new
//     secret takes `oauth2.clientSecretLifetimeDays` unless the add form
//     names another lifetime — or, for an application's first secret, the
//     create form (#394).
//
// A VALUE THAT IS NOT A RECORD IS A SECRET. A bare string arrives from three
// places — a caller of `create` or `set` handing the secret itself (the
// console's typed value, every test, RFC 7591's registration), an
// `ldapmodify`, and a store written before records existed — and all three
// mean "this is the secret". The write door wraps one into a record
// (`putClientSecret()`); a reader meets one only from the last two, and reads
// it as a secret with no expiry, named by a digest of itself so its id is
// stable across reads.
// ---------------------------------------------------------------------------
/**
 * A stable id for a secret that arrived without one: a digest, so the same
 * bare value has the same id on every read and nothing about it is shown.
 *
 * @param secret - the secret
 * @returns `cs-` and twelve hex digits
 */
function digestSecretId(secret) {
  log.debug("Entering digestSecretId().");
  log.debug("Leaving digestSecretId().");
  return 'cs-' + stsCrypto.digest('sha256', String(secret), 'hex')
    .slice(0, 12);
}

/**
 * A fresh id for a secret this service is writing now.
 *
 * @returns `cs-` and twelve random hex digits
 */
function newSecretId() {
  log.debug("Entering newSecretId().");
  log.debug("Leaving newSecretId().");
  return 'cs-' + stsCrypto.randomBytes(6).toString('hex');
}

/**
 * Reads one stored value of `oauthClientSecret` as a record.
 *
 * @param value - the stored value
 * @returns `{ id, secret, createdAt, expiresAt, description }`, or null for
 *   an empty value
 */
function parseClientSecretValue(value) {
  log.debug("Entering parseClientSecretValue().");
  const stored = String(value == null ? '' : value).trim();
  const text = isSealed(stored) ? openClientSecretText(stored).trim()
                                : stored;
  if (!text) {
    log.debug("Leaving parseClientSecretValue(). Empty, or will not open.");
    return null;
  }
  if (text.charAt(0) === '{') {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.secret === 'string' && parsed.secret) {
        log.debug("Leaving parseClientSecretValue(). A record.");
        return {
          id: String(parsed.id || digestSecretId(parsed.secret)),
          secret: parsed.secret,
          createdAt: Math.max(0, Math.floor(Number(parsed.created) || 0)),
          expiresAt: Math.max(0, Math.floor(Number(parsed.expires) || 0)),
          description: String(parsed.description || '')
        };
      }
    } catch (e) {
      // Not a record after all: a secret that happens to begin with a brace
      // is still a secret, so it falls through to the bare reading.
      log.debug("Caught in parseClientSecretValue(): " +
                ((e && e.message) || e));
    }
  }
  log.debug("Leaving parseClientSecretValue(). A bare secret.");
  return { id: digestSecretId(text), secret: text, createdAt: 0,
           expiresAt: 0, description: '' };
}

/**
 * Writes a record as the stored value.
 *
 * @param record - a client secret record
 * @returns the JSON text
 */
function formatClientSecretRecord(record) {
  log.debug("Entering formatClientSecretRecord().");
  const out = { id: record.id, secret: record.secret,
                created: record.createdAt || 0,
                expires: record.expiresAt || 0 };
  if (record.description) {
    out.description = record.description;
  }
  log.debug("Leaving formatClientSecretRecord().");
  return sealClientSecretText(JSON.stringify(out));
}

// A CLIENT SECRET IS SEALED AT REST (2026-10-01, rcbj), the way an issued
// private key is (SEALED_FIELDS). The WHOLE RECORD is sealed, one value of the
// multi-valued attribute each, so the id, the expiry and the description are
// as private as the secret beside them and every reader meets one shape:
// `parseClientSecretValue()` opens what it is handed.
//
// **SEALED ONLY UNDER A DURABLE KEY-ENCRYPTION KEY**, which is one question
// stricter than the private keys' `keystore.persists()`. That predicate reads
// the AMBIENT realm's mode, so a product-mode realm inside a development
// process — the way a product-only behaviour is exercised on a development
// container, and what the suite's product realms are — answers yes while the
// process holds no key, or only development's EPHEMERAL one. Refusing there
// would refuse every client registration in such a realm; sealing under the
// ephemeral key would leave a secret that opens to nothing after a restart.
// So the secret is written as it is unless keys persist AND the key held is
// not ephemeral. A product-mode PROCESS cannot start without a durable key,
// so a real deployment always seals. A seal that fails under a durable key
// is a refusal (STS-REG-0213), never a clear write.
function sealsClientSecrets() {
  log.debug("Entering sealsClientSecrets().");
  log.debug("Leaving sealsClientSecrets().");
  return keystore.persists() && keystore.sealed() &&
         !keystore.hasEphemeralKek();
}

function sealClientSecretText(text) {
  log.debug("Entering sealClientSecretText().");
  log.debug("Leaving sealClientSecretText().");
  return sealCredentialText(text, 'client-secret', 'A client secret');
}

// The same rule for any credential this module seals under a DURABLE key:
// the text as it is where there is none (sealsClientSecrets()), the sealed
// text otherwise, and a marked refusal (STS-REG-0213) where a durable key
// will not seal it. `what` names the credential in that refusal.
function sealCredentialText(text, label, what) {
  log.debug("Entering sealCredentialText(). label=" + label);
  if (!sealsClientSecrets()) {
    log.debug("Leaving sealCredentialText(). No durable key.");
    return text;
  }
  const sealed = keystore.seal(text, label);
  if (!sealed) {
    log.debug("Leaving sealCredentialText(). It would not seal.");
    throw errorCodes.mark(new Error(what + ' could not be encrypted, so it ' +
      'was not stored. Storing it in the clear where keys persist would put ' +
      'a working credential in every directory dump. The key-encryption key ' +
      'is the one /admin/persistence reports on.'), 'STS-REG-0213');
  }
  log.debug("Leaving sealCredentialText().");
  return sealed;
}

// And open, for parseClientSecretValue(). A value that will not open was
// written under another key-encryption key: it authenticates nothing, and
// is said once per value rather than per request.
const unopenedSecretsReported = new Set();
function openClientSecretText(text) {
  log.debug("Entering openClientSecretText().");
  log.debug("Leaving openClientSecretText().");
  return openCredentialText(text, 'client-secret', 'a client secret');
}

function openCredentialText(text, label, what) {
  log.debug("Entering openCredentialText(). label=" + label);
  const opened = keystore.open(text, label);
  if (!opened && !unopenedSecretsReported.has(text)) {
    if (unopenedSecretsReported.size > 1000) {
      unopenedSecretsReported.clear();
    }
    unopenedSecretsReported.add(text);
    log.warn(errorCodes.tag('STS-REG-0212') + 'applications: ' + what +
             ' is sealed and will not open under this process\'s ' +
             'key-encryption key; it authenticates nothing. Issue a new one ' +
             'on /admin/applications.');
  }
  log.debug("Leaving openCredentialText().");
  return opened || '';
}

// THE RFC 7592 REGISTRATION ACCESS TOKEN IS SEALED TOO (2026-10-01, rcbj):
// whoever holds it reads, changes or deletes the registration, and the read
// hands back the client secret. Sealed in setField() — the one door every
// write goes through: a registration, a seed, a create, a console Set — and
// opened by registrationAccessTokenOf() for every reader.
const REGISTRATION_TOKEN_LABEL = 'registration-access-token';

/**
 * Returns an entry's RFC 7592 registration access token, opened.
 *
 * @param fields - the entry's fields
 * @returns the token, or '' for none (or one that will not open)
 */
function registrationAccessTokenOf(fields) {
  log.debug("Entering registrationAccessTokenOf().");
  const stored = String(valuesOf((fields || {})
    .appRegistrationAccessToken)[0] || '');
  log.debug("Leaving registrationAccessTokenOf().");
  return isSealed(stored)
    ? openCredentialText(stored, REGISTRATION_TOKEN_LABEL,
                         'a registration access token')
    : stored;
}

/**
 * Returns an entry's client secrets, newest first.
 *
 * Several values with one secret are one record: the first, in stored
 * order.
 *
 * @param fields - the entry's fields
 * @returns the records
 */
function clientSecretRecordsOf(fields) {
  log.debug("Entering clientSecretRecordsOf().");
  const seen = {};
  const records = valuesOf((fields || {}).oauthClientSecret)
    .map(parseClientSecretValue)
    .filter(function (one) {
      if (!one || seen[one.secret]) {
        return false;
      }
      seen[one.secret] = true;
      return true;
    });
  // NEWEST FIRST, by creation; a bare value (created 0) is the oldest, and
  // ties keep the stored order — which is the order they were added in.
  const ordered = records.map(function (one, index) {
    return { one: one, index: index };
  }).sort(function (a, b) {
    return (b.one.createdAt - a.one.createdAt) || (a.index - b.index);
  }).map(function (pair) { return pair.one; });
  log.debug("Leaving clientSecretRecordsOf(). " + ordered.length + ".");
  return ordered;
}

/**
 * Whether a record has expired at a moment.
 *
 * @param record - a client secret record
 * @param nowS - the moment, in seconds since the epoch
 * @returns true when its expiry has passed
 */
function clientSecretExpired(record, nowS) {
  log.debug("Entering clientSecretExpired().");
  log.debug("Leaving clientSecretExpired().");
  return record.expiresAt > 0 && record.expiresAt <= nowS;
}

/**
 * Returns the PRIMARY client secret: the newest unexpired one, or — where
 * every one has expired — the newest, so a development-mode service that
 * accepts an expired secret still signs with something.
 *
 * @param fields - the entry's fields
 * @param nowS - the moment, in seconds; now when omitted
 * @returns the record, or null for an entry with none
 */
function primaryClientSecretOf(fields, nowS) {
  log.debug("Entering primaryClientSecretOf().");
  const at = nowS === undefined ? nowSec() : nowS;
  const records = clientSecretRecordsOf(fields);
  const live = records.filter(function (one) {
    return !clientSecretExpired(one, at);
  });
  log.debug("Leaving primaryClientSecretOf().");
  return live[0] || records[0] || null;
}

// The expiry a new secret takes by default: `oauth2.clientSecretLifetimeDays`
// days from now, or 0 (never) where it is 0.
function defaultClientSecretExpiry(nowS) {
  log.debug("Entering defaultClientSecretExpiry().");
  const days = Number(config.value('oauth2.clientSecretLifetimeDays'));
  log.debug("Leaving defaultClientSecretExpiry().");
  return isFinite(days) && days > 0 ? nowS + Math.floor(days) * 86400 : 0;
}

/**
 * Builds a new record for a secret.
 *
 * @param secret - the secret
 * @param options - `expiresAt` (seconds; the default lifetime when
 *   omitted), `description`
 * @returns the record
 */
function newClientSecretRecord(secret, options) {
  log.debug("Entering newClientSecretRecord().");
  const opts = options || {};
  const at = nowSec();
  log.debug("Leaving newClientSecretRecord().");
  return {
    id: newSecretId(), secret: String(secret), createdAt: at,
    expiresAt: opts.expiresAt === undefined ? defaultClientSecretExpiry(at)
                                            : Number(opts.expiresAt) || 0,
    description: String(opts.description || '')
  };
}

// Writes the records onto an application record, newest first, or removes
// the attribute when there are none. Throws a marked error when a record
// would not seal (sealClientSecretText()); the three Admin Write doors turn
// that into a refusal through sealRefusal().
function writeClientSecretRecords(record, records) {
  log.debug("Entering writeClientSecretRecords(). " + records.length + ".");
  if (records.length) {
    record.fields.oauthClientSecret = records.map(formatClientSecretRecord);
  } else {
    delete record.fields.oauthClientSecret;
  }
  log.debug("Leaving writeClientSecretRecords().");
}

// Whether a value handed to putClientSecret() is a record handed in whole,
// which keeps its own expiry, rather than a secret to be wrapped in a new one.
function isWholeSecretRecord(given, parsed) {
  log.debug("Entering isWholeSecretRecord().");
  log.debug("Leaving isWholeSecretRecord().");
  return String(given).charAt(0) === '{' && !!parsed && parsed.createdAt > 0;
}

// The first value of a client secret given to a write, trimmed: the one
// putClientSecret() takes.
function givenSecretText(value) {
  log.debug("Entering givenSecretText().");
  log.debug("Leaving givenSecretText().");
  return (Array.isArray(value) ? value : [value]).map(function (one) {
    return String(one == null ? '' : one).trim();
  }).filter(Boolean)[0] || '';
}

/**
 * Makes `secret` the application's client secret — the meaning of a `set`
 * or a `create` naming one. A secret already on the entry changes nothing
 * (so an RFC 7592 update that sends the current secret back keeps the
 * others); any other value replaces every secret with a record of it.
 *
 * @param record - the application record
 * @param value - a bare secret or a record's JSON; an array takes its first
 *   non-empty value
 * @param options - `expiresAt`, for a registration that publishes one
 * @returns whether anything changed
 */
function putClientSecret(record, value, options) {
  log.debug("Entering putClientSecret().");
  const given = givenSecretText(value);
  const parsed = parseClientSecretValue(given);
  if (!parsed) {
    log.debug("Leaving putClientSecret(). Nothing to write.");
    return false;
  }
  const held = clientSecretRecordsOf(record.fields);
  // Compared in constant time (ASVS 5.0.0 11.2.4): a `===` on a secret
  // returns at the first differing character.
  if (held.some(function (one) {
    return stsCrypto.constantTimeEquals(one.secret, parsed.secret);
  })) {
    log.debug("Leaving putClientSecret(). Already held.");
    return false;
  }
  // A RECORD handed in whole (a value copied off another entry, an
  // ldapmodify-shaped add) keeps what it says; a bare secret is wrapped.
  const wrapped = isWholeSecretRecord(given, parsed)
    ? parsed
    : newClientSecretRecord(parsed.secret, options);
  writeClientSecretRecords(record, [wrapped]);
  log.debug("Leaving putClientSecret(). Replaced.");
  return true;
}

/**
 * Returns when an entry's PRIMARY client secret expires.
 *
 * @param fields - the entry's fields
 * @returns seconds since the epoch, or 0 for never or for no secret
 */
function secretExpiryOf(fields) {
  log.debug("Entering secretExpiryOf().");
  const primary = primaryClientSecretOf(fields);
  log.debug("Leaving secretExpiryOf().");
  return primary ? primary.expiresAt : 0;
}

/**
 * Returns an entry's client secrets for display: no secret value, the id,
 * the expiry and whether each is the primary or has expired.
 *
 * @param fields - the entry's fields
 * @param nowS - the moment, in seconds; now when omitted
 * @returns `{ id, createdAt, expiresAt, description, expired, primary }`
 */
function clientSecretSummariesOf(fields, nowS) {
  log.debug("Entering clientSecretSummariesOf().");
  const at = nowS === undefined ? nowSec() : nowS;
  const primary = primaryClientSecretOf(fields, at);
  log.debug("Leaving clientSecretSummariesOf().");
  return clientSecretRecordsOf(fields).map(function (one) {
    return { id: one.id, createdAt: one.createdAt, expiresAt: one.expiresAt,
             description: one.description,
             expired: clientSecretExpired(one, at),
             primary: !!primary && primary.id === one.id };
  });
}

// THE DAILY CLIENT-SECRET SWEEP (#49 P5, rcbj's answer), which the scheduler
// job `oauth2.client-secret-expiry` runs in each realm. Per SECRET since
// 2026-10-01: an audit row and a warning for every application holding one
// that expires within oauth2.clientSecretExpiryWarningDays, one for every
// application whose PRIMARY has expired (the secret it authenticates and
// signs with), and every EXPIRED secret REMOVED — except the last one an
// application holds, so a client is never silently left with none; that one
// stays and is reported expired, and product refuses it at the token
// endpoint. Answers the three lists of identifiers.
/**
 * Runs the daily client-secret sweep in the ambient realm: warns of secrets
 * expiring soon and expired ones, and removes expired secrets an application
 * holds another beside.
 *
 * @param nowMs - the time in milliseconds; now when omitted
 * @returns the identifiers expiring, expired and cleared
 */
function sweepClientSecrets(nowMs) {
  log.debug("Entering sweepClientSecrets().");
  const at = clientSecretSweepClock(nowMs);
  const out = { expiring: [], expired: [], cleared: [] };
  list().forEach(function (row) {
    sweepClientSecretOf(row, at, out);
  });
  reportClientSecretSweep(out);
  log.debug("Leaving sweepClientSecrets(). " + JSON.stringify({
    expiring: out.expiring.length, expired: out.expired.length,
    cleared: out.cleared.length }));
  return out;
}

// THE SAME, IN SLICES (#704): what `oauth2.client-secret-expiry` runs. Every
// application's secrets are unsealed to be judged, and a realm's every
// application in one turn held the loop of the process running the job;
// this gives it a turn every CLIENT_SECRET_SWEEP_SLICE applications. The
// decisions are `sweepClientSecretOf()`'s, the same as the form above.
/** Applications judged between two turns of the event loop (#704). */
const CLIENT_SECRET_SWEEP_SLICE = CommonProperties.CLIENT_SECRET_SWEEP_SLICE;

/**
 * `sweepClientSecrets()`, a turn of the event loop every
 * CLIENT_SECRET_SWEEP_SLICE applications (#704).
 *
 * @param nowMs - the time in milliseconds; now when omitted
 * @returns a promise of the identifiers expiring, expired and cleared
 */
async function sweepClientSecretsInSlices(nowMs) {
  log.debug("Entering sweepClientSecretsInSlices().");
  const at = clientSecretSweepClock(nowMs);
  // THE AUTOMATIC ROTATIONS FIRST (#2220), so an application that has just
  // been given a new secret is not then warned about the old one.
  const rotation = await autoRotateClientSecrets(at.nowS);
  const out = { expiring: [], expired: [], cleared: [],
                rotated: rotation.rotated, rotationFailed: rotation.failed };
  await loopSlices.eachInSlices(list(), function (row) {
    sweepClientSecretOf(row, at, out);
  }, CLIENT_SECRET_SWEEP_SLICE);
  reportClientSecretSweep(out);
  log.debug("Leaving sweepClientSecretsInSlices(). " + JSON.stringify({
    expiring: out.expiring.length, expired: out.expired.length,
    cleared: out.cleared.length }));
  return out;
}

// ---------------------------------------------------------------------------
// AUTOMATIC ROTATION, OPT-IN PER CLIENT (#2220).
//
// A secret that expires and is never replaced leaves the client to notice,
// and the daily job's warning was all this service did. Now an application
// named in `oauth2.clientSecretAutoRotate` (a realm setting: each entry is
// `client_id`, or `client_id=destination/secret-name`) is ROTATED by that
// job once its primary secret expires within
// `oauth2.clientSecretAutoRotateDays`: a new secret is added and the old one
// goes on authenticating for `oauth2.clientSecretOverlapS` (never past its
// own expiry), exactly as Rotate secret on the console does.
//
// **DELIVERY NEEDS THE CLIENT, AND THERE ARE TWO WAYS IT COOPERATES.**
//
//   * A SECRET DESTINATION (#221 P3, `common/secret_destinations.ts`): the
//     new secret is PUSHED to the named secret in the operator's secrets
//     manager BEFORE it is committed here — the service accounts' rule — so
//     a push that fails rotates nothing, is audited (STS-REG-0375), and is
//     tried again at the next run while the old secret still works; the
//     client reads its secret from that store.
//   * RFC 7592 CLIENT CONFIGURATION: without a destination the new secret
//     is the `client_secret` a read of the client's configuration endpoint
//     returns (with its registration access token), so a client that reads
//     its configuration inside the overlap picks it up.
//
// A client that does neither is not rotated unless it is listed: opt-in,
// because rotating a secret a client cannot fetch is an outage made on a
// schedule. Everybody else keeps the existing warning ahead of expiry.
// `sts-api-client` is never rotated here: its secret is pinned by
// `adminApi.clientSecret`, which only the operator can change.
// ---------------------------------------------------------------------------
/**
 * Reads `oauth2.clientSecretAutoRotate` in the ambient realm: which
 * applications are rotated automatically, and the secret destination and
 * secret name each one's new secret is pushed to, if any.
 *
 * @returns a Map from identifier to `{ destination, secretName }`
 */
function clientSecretAutoRotation() {
  log.debug("Entering clientSecretAutoRotation().");
  const out = new Map();
  const raw = config.value('oauth2.clientSecretAutoRotate');
  (Array.isArray(raw) ? raw : String(raw || '').split(',')).forEach(
    function (entry) {
      const text = String(entry || '').trim();
      if (!text) {
        return;
      }
      const eq = text.indexOf('=');
      const id = (eq < 0 ? text : text.slice(0, eq)).trim();
      const where = eq < 0 ? '' : text.slice(eq + 1).trim();
      const slash = where.indexOf('/');
      out.set(id, {
        destination: slash < 0 ? where : where.slice(0, slash).trim(),
        secretName: slash < 0 ? '' : where.slice(slash + 1).trim()
      });
    });
  log.debug("Leaving clientSecretAutoRotation(). " + out.size + ".");
  return out;
}

/**
 * Rotates, in the ambient realm, every listed application whose primary
 * client secret expires within `oauth2.clientSecretAutoRotateDays`, pushing
 * the new secret to its destination first where one is named.
 *
 * @param nowS - the moment, in seconds
 * @returns a promise of `{ rotated, failed }`, two lists of identifiers
 */
async function autoRotateClientSecrets(nowS) {
  log.debug("Entering autoRotateClientSecrets().");
  const out = { rotated: [], failed: [] };
  const listed = clientSecretAutoRotation();
  if (!listed.size) {
    log.debug("Leaving autoRotateClientSecrets(). None listed.");
    return out;
  }
  const days = Number(config.value('oauth2.clientSecretAutoRotateDays'));
  const leadS = (isFinite(days) && days > 0 ? Math.floor(days) : 30) * 86400;
  for (const entry of listed) {
    const identifier = entry[0];
    const where = entry[1];
    const loaded = load(identifier);
    if (!loaded.known || pinnedSecretOf(identifier)) {
      continue;
    }
    const primary = primaryClientSecretOf(loaded.record.fields, nowS);
    if (!primary || !(primary.expiresAt > 0) ||
        primary.expiresAt - nowS > leadS) {
      continue;
    }
    const secret = mintClientSecret();
    if (where.destination) {
      const pushed = await pushRotatedClientSecret(identifier, where, secret);
      if (!pushed.ok) {
        out.failed.push(identifier);
        continue;
      }
    }
    const done = rotateClientSecret(identifier,
      { actor: 'scheduler', secret: secret });
    if (done && done.ok) {
      out.rotated.push(identifier);
      audit.audit({ action: 'application.secret-rotated', actor: 'scheduler',
        protocol: 'console', channel: 'internal', target: String(identifier),
        summary: 'Application "' + identifier + '": its client secret was ' +
                 'rotated before it expired' + (where.destination
                   ? ', and the new one pushed to ' + where.destination
                   : '; the client reads it from its RFC 7592 configuration'),
        detail: { identifier: String(identifier), mode: 'auto',
                  destination: where.destination || '',
                  overlapUntil: done.overlapUntil || 0 } });
    } else {
      out.failed.push(identifier);
      log.warn(errorCodes.tag('STS-REG-0375') + 'applications: the client ' +
               'secret of "' + identifier + '" was not rotated: ' +
               ((done && done.errors) || []).join(' '));
    }
  }
  log.debug("Leaving autoRotateClientSecrets(). " + out.rotated.length +
            " rotated, " + out.failed.length + " failed.");
  return out;
}

// The push before the commit (#2220): never throws; `{ ok }`. The module is
// required LAZILY, because it requires this one.
async function pushRotatedClientSecret(identifier, where, secret) {
  log.debug("Entering pushRotatedClientSecret().");
  let answer = null;
  try {
    answer = await require('./secret_destinations').push(where.destination,
      where.secretName || identifier,
      { username: String(identifier), password: secret,
        realm: realms.currentId(), rotatedAt: new Date().toISOString() });
  } catch (e) {
    log.debug("Caught in pushRotatedClientSecret(): " +
              ((e && e.message) || e));
    answer = { ok: false, error: String((e && e.message) || e) };
  }
  if (!answer || !answer.ok) {
    log.warn(errorCodes.tag('STS-REG-0375') + 'applications: the new client ' +
             'secret of "' + identifier + '" could not be pushed to ' +
             where.destination + ', so it was not rotated; the old one ' +
             'still authenticates. ' + String((answer && answer.error) || ''));
    audit.audit({ action: 'application.secret-rotated', actor: 'scheduler',
      protocol: 'console', channel: 'internal', target: String(identifier),
      outcome: 'failure', errorCode: 'STS-REG-0375',
      summary: 'Application "' + identifier + '": the automatic rotation ' +
               'did not happen, because the new secret could not be pushed ' +
               'to ' + where.destination,
      detail: { identifier: String(identifier), mode: 'auto',
                destination: where.destination } });
    log.debug("Leaving pushRotatedClientSecret(). Not pushed.");
    return { ok: false };
  }
  log.debug("Leaving pushRotatedClientSecret(). Pushed.");
  return { ok: true };
}

// The sweep's clock and warning window, read once per sweep in its realm.
function clientSecretSweepClock(nowMs) {
  log.debug("Entering clientSecretSweepClock().");
  const now = Number(nowMs) || Date.now();
  log.debug("Leaving clientSecretSweepClock().");
  return { nowS: Math.floor(now / 1000),
           warnS: Number(config.value(
             'oauth2.clientSecretExpiryWarningDays')) * 86400 };
}

// One application's secrets judged, and its expired ones removed where the
// sweep may: the identifier joins `out`'s lists.
function sweepClientSecretOf(row, at, out) {
  log.debug("Entering sweepClientSecretOf().");
  const nowS = at.nowS;
  const warnS = at.warnS;
  const records = clientSecretRecordsOf(row.fields || {});
  if (!records.length) {
    log.debug("Leaving sweepClientSecretOf(). None held.");
    return;
  }
  const expired = records.filter(function (one) {
    return clientSecretExpired(one, nowS);
  });
  const live = records.filter(function (one) {
    return !clientSecretExpired(one, nowS);
  });
  if (!live.length) {
    out.expired.push(row.identifier);
  } else if (live.some(function (one) {
    return one.expiresAt > 0 && one.expiresAt - nowS <= warnS;
  })) {
    out.expiring.push(row.identifier);
  }
  // The expired secrets an application holds another beside: removed. With
  // none live, every expired one but the newest.
  const removable = live.length ? expired : expired.slice(1);
  if (removable.length) {
    const loaded = load(row.identifier);
    if (loaded.known) {
      const gone = removable.map(function (one) { return one.id; });
      try {
        writeClientSecretRecords(loaded.record,
          clientSecretRecordsOf(loaded.record.fields).filter(function (one) {
            return gone.indexOf(one.id) < 0;
          }));
        save(loaded.record);
        out.cleared.push(row.identifier);
      } catch (e) {
        // The expired secrets stay until a later sweep can seal what is
        // left: they authenticate nothing meanwhile, being expired.
        log.debug("Caught in sweepClientSecretOf(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-REG-0213') + 'applications: the ' +
                  'expired client secrets of "' + row.identifier + '" ' +
                  'were not removed. ' + e.message);
      }
    }
  }
  log.debug("Leaving sweepClientSecretOf().");
}

// The audit rows and the warning a sweep owes, once it has judged them all.
function reportClientSecretSweep(out) {
  log.debug("Entering reportClientSecretSweep().");
  out.expiring.forEach(function (id) {
    audit.audit({ action: 'application.secret-expiring', actor: 'scheduler',
      protocol: 'console', channel: 'internal', target: String(id),
      summary: 'Application "' + id + '": a client secret expires within ' +
               'oauth2.clientSecretExpiryWarningDays; add or rotate one on ' +
               '/admin/applications', detail: { identifier: String(id) } });
  });
  out.expired.forEach(function (id) {
    audit.audit({ action: 'application.secret-expired', actor: 'scheduler',
      protocol: 'console', channel: 'internal', target: String(id),
      outcome: 'failure', errorCode: 'STS-REG-0166',
      summary: 'Application "' + id + '": every client secret it holds has ' +
               'expired', detail: { identifier: String(id) } });
  });
  out.cleared.forEach(function (id) {
    audit.audit({ action: 'application.update', actor: 'scheduler',
      protocol: 'console', channel: 'internal', target: String(id),
      summary: 'Application "' + id + '": expired client secrets were ' +
               'removed, another secret being held beside them',
      detail: { identifier: String(id),
                attribute: 'oauthClientSecret', mode: 'expired-removed' } });
  });
  if (out.expiring.length || out.expired.length) {
    log.warn(errorCodes.tag('STS-REG-0166') + 'applications: ' +
             out.expired.length + ' application(s) hold only expired client ' +
             'secrets (' + out.expired.join(', ') + ') and ' +
             out.expiring.length + ' hold one that expires soon (' +
             out.expiring.join(', ') + '). Add or rotate one on ' +
             '/admin/applications.');
  }
  log.debug("Leaving reportClientSecretSweep().");
}

// THE BOOTSTRAP CLIENT, WHILE ITS SECRET IS PINNED — `sts-api-client` since
// #1139, `sts-management-api` until that identifier became the management
// API's resource object. Seeding writes
// `adminApi.clientSecret` onto a FRESH entry and never over an existing one,
// so a secret regenerated, rotated out or removed here would go on
// disagreeing with the setting every launcher and deployment mints its API
// token with — and wherever a secret is checked, nobody could obtain one.
// Adding a second secret beside it is allowed: the pinned one still
// authenticates.
function pinnedSecretOf(identifier) {
  log.debug("Entering pinnedSecretOf().");
  log.debug("Leaving pinnedSecretOf().");
  return String(identifier) === 'sts-api-client' && realms.isDefault()
    ? String(config.value('adminApi.clientSecret') || '') : '';
}

// The refusal for an application this registry does not hold.
function unknownApplication(identifier) {
  log.debug("Entering unknownApplication().");
  log.debug("Leaving unknownApplication().");
  return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                                               'called "' + identifier +
                                               '" in this registry.'] },
                         'STS-REG-0021');
}

// What every secret write does after the records are decided: a method that
// uses a secret, the registration document's client_secret and its expiry
// (the PRIMARY's), save, and one audit row naming the attribute and never a
// value.
function finishClientSecretWrite(identifier, record, opts, detail, summary) {
  log.debug("Entering finishClientSecretWrite().");
  // A SECRET NEEDS A METHOD THAT USES IT (2026-10-01). An entry naming no
  // token_endpoint_auth_method, or `none`, would leave the new secret with
  // nothing to present it by, so it takes RFC 7591 section 2's default,
  // client_secret_basic. A method somebody chose (a JWT, a certificate) is
  // theirs and is left alone. Only when a secret is held.
  const primary = primaryClientSecretOf(record.fields);
  const methodBefore = String(valuesOf(
      record.fields.oauthTokenEndpointAuthMethod)[0] || '').trim();
  const methodSet = !!primary &&
    (methodBefore === '' || methodBefore === 'none');
  if (methodSet) {
    // setField on a multi attribute only ADDS. A method of `none` would
    // stay FIRST, so isConfidential() would still read the client as
    // public and `none` would sit beside client_secret_basic. The new
    // method replaces `none` (#466).
    if (methodBefore === 'none') {
      delete record.fields.oauthTokenEndpointAuthMethod;
    }
    setField(record, 'oauthTokenEndpointAuthMethod', 'client_secret_basic');
  }
  recordOauthConfidential(record);
  if (record.fields.appRegistrationJson) {
    try {
      const document = JSON.parse(record.fields.appRegistrationJson);
      if (primary) {
        document.client_secret = primary.secret;
        document.client_secret_expires_at = primary.expiresAt;
      } else {
        delete document.client_secret;
        delete document.client_secret_expires_at;
      }
      if (methodSet) {
        document.token_endpoint_auth_method = 'client_secret_basic';
      }
      setField(record, 'appRegistrationJson', JSON.stringify(document));
    } catch (e) {
      log.debug("Caught in finishClientSecretWrite(): " +
                ((e && e.message) || e));
      // A hand-edited document that no longer parses: the attribute is what
      // the checks read and it is written, and registrationOf() already
      // rebuilds a document it cannot parse from the attributes beside it.
      log.warn(errorCodes.tag('STS-REG-0024') + 'applications: ' +
               'appRegistrationJson on "' + identifier + '" is not valid ' +
               'JSON, so the client secret is on the attribute and not in ' +
               'the stored document. ' + e.message);
    }
  }
  record.lastAt = record.lastAt || Date.now();
  save(record, { actor: opts.actor || '' });
  audit.audit({
    action: 'application.update', actor: opts.actor || '',
    protocol: 'console', channel: 'internal', target: String(identifier),
    summary: 'Application "' + identifier + '": ' + summary,
    // The attribute and never the value — see updateApplication()'s row.
    detail: Object.assign({ identifier: String(identifier),
                            attribute: 'oauthClientSecret',
                            tokenEndpointAuthMethod:
                              methodSet ? 'client_secret_basic' : '' },
                          detail)
  });
  log.info('applications: "' + identifier + '" — ' + summary + '.');
  log.debug("Leaving finishClientSecretWrite().");
  return { methodSet: methodSet, methodBefore: methodBefore };
}

// The sentence every reply about a new secret ends with.
function mintedSentence(written) {
  log.debug("Entering mintedSentence().");
  log.debug("Leaving mintedSentence().");
  return ' It is ' + clientSecretBytes() + ' random bytes, base64url, ' +
    'minted the way a registration mints one.' + (written.methodSet
      ? ' Its token endpoint authentication method was ' +
        (written.methodBefore ? written.methodBefore : 'not set') +
        ' and is now client_secret_basic, the default for a client with a ' +
        'secret.'
      : '');
}

// The refusal a client secret write that would not seal answers with, or
// null for any other error, which is rethrown.
function sealRefusal(e) {
  log.debug("Entering sealRefusal().");
  if (errorCodes.codeOf(e) !== 'STS-REG-0213') {
    log.debug("Leaving sealRefusal(). Not a sealing failure.");
    throw e;
  }
  log.error(errorCodes.tag('STS-REG-0213') + 'applications: ' + e.message);
  log.debug("Leaving sealRefusal().");
  return errorCodes.mark({ ok: false, errors: [e.message] }, 'STS-REG-0213');
}

// The cap on how many secrets one application holds.
function clientSecretsMax() {
  log.debug("Entering clientSecretsMax().");
  log.debug("Leaving clientSecretsMax().");
  return Math.max(1, Number(config.value('oauth2.clientSecretsMax')) || 1);
}

// A CLIENT SECRET'S LIFETIME AS A FORM GIVES IT (#394): the add form's
// `lifetimeDays`, and since #394 the create's, read by one function so the
// two cannot accept different things. Whole days from 0 (never expires) to
// 730 — `oauth2.clientSecretLifetimeDays`' own `max` — and empty (or absent)
// for that setting. A lifetime in days has no "date in the past" to refuse,
// which is why the create takes days and not a date: the add form's field,
// so one lifetime is asked the same way on both screens.
/**
 * Reads a client secret's lifetime as a form or a caller gives it.
 *
 * @param raw - days, a string of days, empty, or absent
 * @returns `{ ok: true, days }`, `days` null for the default; or
 *   `{ ok: false }`
 */
function clientSecretLifetimeOf(raw) {
  log.debug("Entering clientSecretLifetimeOf().");
  const text = raw === undefined || raw === null ? '' : String(raw).trim();
  if (text === '') {
    log.debug("Leaving clientSecretLifetimeOf(). The default.");
    return { ok: true, days: null };
  }
  const days = Number(text);
  if (!isFinite(days) || days < 0 || days > 730 ||
      Math.floor(days) !== days) {
    log.debug("Leaving clientSecretLifetimeOf(). Not one.");
    return { ok: false, days: null };
  }
  log.debug("Leaving clientSecretLifetimeOf().");
  return { ok: true, days: days };
}

// The `expiresAt` a lifetime gives a secret made at `at` (seconds): 0 for
// never, and undefined for the default, which newClientSecretRecord()
// reads as `oauth2.clientSecretLifetimeDays`.
function expiryOfLifetime(days, at) {
  log.debug("Entering expiryOfLifetime().");
  log.debug("Leaving expiryOfLifetime().");
  return days === null ? undefined : (days > 0 ? at + days * 86400 : 0);
}

/**
 * Adds a client secret beside the ones an application holds. The new secret
 * is the newest, so it becomes the primary.
 *
 * @param identifier - the application's identifier
 * @param options - `actor`; `lifetimeDays` (days, 0 for never; the default
 *   lifetime when omitted or empty); `description`
 * @returns `ok`, the new secret (shown once), its id and expiry, the
 *   application and a message; or `ok: false` with `errors`
 */
function addClientSecret(identifier, options) {
  log.debug("Entering addClientSecret(). identifier=" + identifier);
  const opts = options || {};
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving addClientSecret(). No such application.");
    return unknownApplication(identifier);
  }
  const description = String(opts.description || '').trim();
  const lifetime = clientSecretLifetimeOf(opts.lifetimeDays);
  if (description.length > 200 || /[\r\n\0]/.test(description) ||
      !lifetime.ok) {
    log.debug("Leaving addClientSecret(). Bad lifetime or description.");
    return errorCodes.mark({ ok: false, errors: ['A client secret\'s ' +
      'lifetime is a whole number of days from 0 (never expires) to ' +
      '730, or empty for oauth2.clientSecretLifetimeDays; ' +
      'its description is one line of at most 200 characters.'] },
      'STS-REG-0211');
  }
  const record = loaded.record;
  const held = clientSecretRecordsOf(record.fields);
  const max = clientSecretsMax();
  if (held.length >= max) {
    log.debug("Leaving addClientSecret(). At the cap.");
    return errorCodes.mark({ ok: false, errors: ['"' + identifier + '" ' +
      'already holds ' + held.length + ' client secret(s), and ' +
      'oauth2.clientSecretsMax is ' + max + '. Remove one before adding ' +
      'another.'] }, 'STS-REG-0208');
  }
  const at = nowSec();
  const secret = mintClientSecret();
  const added = newClientSecretRecord(secret, {
    expiresAt: expiryOfLifetime(lifetime.days, at),
    description: description });
  try {
    writeClientSecretRecords(record, [added].concat(held));
  } catch (e) {
    log.debug("Caught in addClientSecret(): " + ((e && e.message) || e));
    log.debug("Leaving addClientSecret(). It would not seal.");
    return sealRefusal(e);
  }
  const written = finishClientSecretWrite(identifier, record, opts,
    { mode: 'add', secretId: added.id, expiresAt: added.expiresAt },
    'a client secret was added (' + added.id + ')');
  log.debug("Leaving addClientSecret().");
  return { ok: true, changed: true, clientSecret: secret, secretId: added.id,
           expiresAt: added.expiresAt,
           application: viewAfterWrite(identifier, record),
           message: 'A client secret was added beside the ' + held.length +
             ' already held; it is the newest, so it is the one this ' +
             'service signs and encrypts with, and every unexpired secret ' +
             'still authenticates. ' + (added.expiresAt
               ? 'It expires at ' +
                 new Date(added.expiresAt * 1000).toISOString() + '.'
               : 'It does not expire.') + mintedSentence(written) };
}

/**
 * Removes one client secret, by id.
 *
 * @param identifier - the application's identifier
 * @param options - `actor`, `id` (the secret's id)
 * @returns `ok`, how many are left, the application and a message; or
 *   `ok: false` with `errors`
 */
function removeClientSecret(identifier, options) {
  log.debug("Entering removeClientSecret(). identifier=" + identifier);
  const opts = options || {};
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving removeClientSecret(). No such application.");
    return unknownApplication(identifier);
  }
  const record = loaded.record;
  const held = clientSecretRecordsOf(record.fields);
  const wanted = String(opts.id || '').trim();
  const target = held.filter(function (one) { return one.id === wanted; })[0];
  if (!target) {
    log.debug("Leaving removeClientSecret(). No such secret.");
    return errorCodes.mark({ ok: false, errors: ['"' + identifier + '" ' +
      'holds no client secret with the id "' + wanted + '". Its secrets ' +
      'are: ' + (held.map(function (one) { return one.id; }).join(', ') ||
                 'none') + '.'] }, 'STS-REG-0209');
  }
  const pinned = pinnedSecretOf(identifier);
  if (pinned && target.secret === pinned) {
    log.debug("Leaving removeClientSecret(). The pinned secret.");
    return errorCodes.mark({ ok: false, errors: ['That client secret of ' +
      '"sts-api-client" is pinned by the adminApi.clientSecret ' +
      'setting, which is what every token for /admin-api is minted with. ' +
      'Change the setting instead.'] }, 'STS-REG-0210');
  }
  const left = held.filter(function (one) { return one.id !== wanted; });
  try {
    writeClientSecretRecords(record, left);
  } catch (e) {
    log.debug("Caught in removeClientSecret(): " + ((e && e.message) || e));
    log.debug("Leaving removeClientSecret(). It would not seal.");
    return sealRefusal(e);
  }
  finishClientSecretWrite(identifier, record, opts,
    { mode: 'remove', secretId: wanted },
    'a client secret was removed (' + wanted + ')');
  log.debug("Leaving removeClientSecret().");
  return { ok: true, changed: true, left: left.length,
           application: viewAfterWrite(identifier, record),
           message: 'The client secret ' + wanted + ' was removed and stops ' +
             'authenticating at the token endpoint now. ' + (left.length
               ? left.length + ' secret(s) remain.'
               : 'The application holds no client secret now.') };
}

// ROTATE — a new secret, with the live ones still accepted for
// oauth2.clientSecretOverlapS (#49 P5, rcbj's answer; ADD-AND-SHORTEN since
// 2026-10-01). The Admin Write act the console and `POST
// /admin-api/applications/rotate-secret` share.
/**
 * Rotates a client secret: a new one, with every live one still accepted
 * for `oauth2.clientSecretOverlapS`.
 *
 * @param identifier - the application's identifier
 * @param options - `actor`
 * @returns what `regenerateClientSecret()` answers
 */
function rotateClientSecret(identifier, options) {
  log.debug("Entering rotateClientSecret(). identifier=" + identifier);
  const out = regenerateClientSecret(identifier,
    Object.assign({}, options || {}, { keepPrevious: true }));
  log.debug("Leaving rotateClientSecret().");
  return out;
}

/**
 * Mints a new client secret for an application. A regeneration REPLACES
 * every secret; a rotation (`keepPrevious`) adds the new one and moves every
 * live one's expiry to the end of `oauth2.clientSecretOverlapS` (removing
 * them where that is 0).
 *
 * @param identifier - the application's identifier
 * @param options - `actor`, and `keepPrevious` for a rotation
 * @returns `ok`, the new secret (shown once), the application, when the overlap
 *   ends and a message; or `ok: false` with `errors`
 */
function regenerateClientSecret(identifier, options) {
  log.debug("Entering regenerateClientSecret(). identifier=" + identifier);
  const opts = options || {};
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving regenerateClientSecret(). No such application.");
    return unknownApplication(identifier);
  }
  // A ROTATION OF THE PINNED SECRET IS ALLOWED (#2220): it adds the new
  // secret and keeps the pinned one for oauth2.clientSecretOverlapS, which is
  // the time an operator has to put the new one in adminApi.clientSecret. A
  // REGENERATION is still refused: it would remove the secret every token
  // for /admin-api is minted with, at once.
  const pinned = pinnedSecretOf(identifier);
  if (pinned && !opts.keepPrevious) {
    log.debug("Leaving regenerateClientSecret(). The secret is pinned.");
    return errorCodes.mark({ ok: false, errors: ['The client secret of ' +
                             '"sts-api-client" is pinned by the ' +
                             'adminApi.clientSecret setting, which is what ' +
                             'every token for /admin-api is minted with. ' +
                             'Regenerating it here would leave the entry and ' +
                             'the setting disagreeing, and the management ' +
                             'API unreachable wherever the secret is ' +
                             'checked. Change the setting instead.'] },
                           'STS-REG-0061');
  }
  const record = loaded.record;
  const held = clientSecretRecordsOf(record.fields);
  const at = nowSec();
  const overlapS = Math.max(0,
    Math.floor(Number(config.value('oauth2.clientSecretOverlapS')) || 0));
  const keeps = !!opts.keepPrevious && overlapS > 0 &&
    held.some(function (one) { return !clientSecretExpired(one, at); });
  // A ROTATION keeps the live secrets, each until the overlap ends (or its
  // own earlier expiry); the expired ones it leaves to the daily job. A
  // regeneration — or a rotation with no overlap — keeps none.
  const kept = keeps
    ? held.filter(function (one) {
      return !clientSecretExpired(one, at);
    }).map(function (one) {
      const until = at + overlapS;
      return Object.assign({}, one, {
        expiresAt: one.expiresAt > 0 ? Math.min(one.expiresAt, until)
                                     : until });
    })
    : [];
  const max = clientSecretsMax();
  if (kept.length + 1 > max) {
    log.debug("Leaving regenerateClientSecret(). At the cap.");
    return errorCodes.mark({ ok: false, errors: ['A rotation would leave "' +
      identifier + '" holding ' + (kept.length + 1) + ' client secrets, ' +
      'and oauth2.clientSecretsMax is ' + max + '. Remove one first, or ' +
      'regenerate, which replaces them all.'] }, 'STS-REG-0208');
  }
  const replaced = held.length > 0;
  // A SECRET MINTED AHEAD (#2220): the automatic rotation pushes the new
  // secret to its destination BEFORE it is committed here, so it mints it
  // first and hands it in.
  const secret = opts.secret ? String(opts.secret) : mintClientSecret();
  const added = newClientSecretRecord(secret);
  try {
    writeClientSecretRecords(record, [added].concat(kept));
  } catch (e) {
    log.debug("Caught in regenerateClientSecret(): " +
              ((e && e.message) || e));
    log.debug("Leaving regenerateClientSecret(). It would not seal.");
    return sealRefusal(e);
  }
  const overlapUntil = keeps ? (at + overlapS) * 1000 : 0;
  const written = finishClientSecretWrite(identifier, record, opts,
    { mode: keeps ? 'rotate' : 'regenerate', replaced: replaced,
      secretId: added.id, overlapUntil: overlapUntil },
    'the client secret was ' + (keeps ? 'rotated'
      : replaced ? 'regenerated' : 'generated'));
  log.debug("Leaving regenerateClientSecret().");
  return { ok: true, changed: true, replaced: replaced, clientSecret: secret,
           secretId: added.id, expiresAt: added.expiresAt,
           application: viewAfterWrite(identifier, record),
           overlapUntil: overlapUntil,
           message: (keeps
             ? 'A new client secret was added, and the ' + kept.length +
               ' it replaces go on authenticating at the token endpoint ' +
               'until ' + new Date(overlapUntil).toISOString() +
               ' (oauth2.clientSecretOverlapS), so the client can change ' +
               'over.'
             : replaced
             ? 'A new client secret replaced every secret the application ' +
               'held, which stop authenticating at the token endpoint now.'
             : 'A client secret was generated.') + mintedSentence(written) +
             (pinned
               ? ' This client\'s secret is pinned by adminApi.clientSecret ' +
                 '(ADMIN_API_CLIENT_SECRET): set it to the new secret and ' +
                 'restart every node before ' + (keeps
                   ? new Date(overlapUntil).toISOString()
                   : 'the next token is minted') + ', when the old one ' +
                 'stops authenticating.'
               : '') };
}

// ---------------------------------------------------------------------------
// THE PINNED SECRET, ADOPTED AT START (#2220).
//
// Seeding writes `adminApi.clientSecret` onto a FRESH `sts-api-client` and
// never over an existing one, so until #2220 a changed setting reached the
// entry only in a store that kept nothing: on postgres the entry kept the
// old secret, the new setting authenticated nothing, and "change the setting
// and restart" locked the management API out. Now every start of the
// default realm ADOPTS the setting's value where the entry does not hold it:
// it is added as a new secret, with `oauth2.clientSecretLifetimeDays`, and
// every other live secret is kept for `oauth2.clientSecretOverlapS` — a
// rotation, made by the setting. A value the entry already holds (the
// secret a console rotation minted, copied into the setting) changes
// nothing, so this is idempotent and safe on every node at once.
// ---------------------------------------------------------------------------
/**
 * Adds the `adminApi.clientSecret` value to `sts-api-client` in the default
 * realm when the entry does not hold it, keeping its other live secrets for
 * `oauth2.clientSecretOverlapS`.
 *
 * @returns whether the entry changed
 */
function adoptPinnedSecret() {
  log.debug("Entering adoptPinnedSecret().");
  const pinned = pinnedSecretOf('sts-api-client');
  if (!pinned) {
    log.debug("Leaving adoptPinnedSecret(). Nothing pinned.");
    return false;
  }
  const loaded = load('sts-api-client');
  if (!loaded.known) {
    log.debug("Leaving adoptPinnedSecret(). No entry.");
    return false;
  }
  const record = loaded.record;
  const held = clientSecretRecordsOf(record.fields);
  if (held.some(function (one) { return one.secret === pinned; })) {
    log.debug("Leaving adoptPinnedSecret(). Already held.");
    return false;
  }
  const at = nowSec();
  const overlapS = Math.max(0,
    Math.floor(Number(config.value('oauth2.clientSecretOverlapS')) || 0));
  const kept = held.filter(function (one) {
    return !clientSecretExpired(one, at) && overlapS > 0;
  }).map(function (one) {
    const until = at + overlapS;
    return Object.assign({}, one, {
      expiresAt: one.expiresAt > 0 ? Math.min(one.expiresAt, until) : until });
  }).slice(0, Math.max(0, clientSecretsMax() - 1));
  const added = newClientSecretRecord(pinned,
    { description: 'adminApi.clientSecret' });
  try {
    writeClientSecretRecords(record, [added].concat(kept));
  } catch (e) {
    log.debug("Caught in adoptPinnedSecret(): " + ((e && e.message) || e));
    log.error(errorCodes.tag('STS-REG-0213') + 'applications: the ' +
              'adminApi.clientSecret value could not be written to ' +
              '"sts-api-client": ' + e.message);
    log.debug("Leaving adoptPinnedSecret(). It would not seal.");
    return false;
  }
  finishClientSecretWrite('sts-api-client', record, { actor: 'startup' },
    { mode: 'adopt-pinned', secretId: added.id,
      overlapUntil: kept.length ? (at + overlapS) * 1000 : 0 },
    'the adminApi.clientSecret value was adopted as a new client secret' +
    (kept.length ? ', and the ' + kept.length + ' it replaces go on ' +
                   'authenticating for oauth2.clientSecretOverlapS' : ''));
  log.debug("Leaving adoptPinnedSecret(). Adopted.");
  return true;
}

// ---------------------------------------------------------------------------
// CONFIRM AND DISCARD: WHAT AN OPERATOR DOES WITH AN OBSERVED RETURN ADDRESS
// (2026-09-12).
//
// Two actions rather than one with a flag, because they are opposite answers
// to one question — *is this address this application's?* — and a console
// that drew them as one control with a checkbox would be a control whose
// wrong setting is the dangerous one. CONFIRM takes the mark off and keeps the
// address, so product believes it from the next request. DISCARD takes both
// off, so no mode believes it.
//
// **BOTH REFUSE AN ADDRESS THAT IS NOT MARKED**, by name. Confirming a
// registered address would be a no-op that reads as having done something,
// and discarding one would be a REMOVE of a registration by a control labelled
// as tidying up a sighting — `remove` is the door for that and says so.
//
// **A MARK WHOSE ADDRESS HAS GONE IS DISCARDABLE AND CONFIRMABLE ALIKE**, and
// both just take the mark off: an `ldapmodify` can remove the value and leave
// the mark, and a confirm that refused would leave the one row nothing else
// could tidy. The message says the address is not on the entry.
//
// They go through the same load, save and audit as updateApplication(), and
// are not branches of it because neither is a write of the attribute's own
// value in any mode that function has.
// ---------------------------------------------------------------------------
function observedAddressRequest(identifier, change, verb) {
  log.debug("Entering observedAddressRequest(). verb=" + verb);
  const asked = change || {};
  const attribute = String(asked.attribute || '').trim();
  const value = String(asked.value == null ? '' : asked.value).trim();
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving observedAddressRequest(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                                                 'called "' + identifier +
                             '" in this registry.'] }, 'STS-REG-0021');
  }
  if (RETURN_ADDRESS_ATTRIBUTES.indexOf(attribute) < 0) {
    log.debug("Leaving observedAddressRequest(). Not a return-address " +
              "attribute.");
    return errorCodes.mark({ ok: false,
                             errors: ['"' + (attribute || '(none)') + '" ' +
                             'is not a return-address attribute, so nothing ' +
                             'on it is ever marked as observed. ' +
                             'The ' + numberWord(
                                 RETURN_ADDRESS_ATTRIBUTES.length) +
                             ' that are: ' + RETURN_ADDRESS_ATTRIBUTES.join(
                                 ', ') + '.'] },
                           'STS-REG-0051');
  }
  if (!value) {
    log.debug("Leaving observedAddressRequest(). No address named.");
    return errorCodes.mark({ ok: false,
                             errors: ['A value is required to ' + verb + ': ' +
                             'the address, exactly as ' +
                             'appReturnAddressObserved holds it.'] },
                           'STS-REG-0052');
  }
  const row = observedReturnAddresses(loaded.record.fields).filter(
      function (one) {
    return one.attribute === attribute && one.value === value;
  })[0];
  if (!row) {
    const marked = observedReturnAddresses(loaded.record.fields).map(
        function (one) {
      return observedMarkFor(one.attribute, one.value);
    });
    const onEntry = valuesOf(loaded.record.fields[attribute]).indexOf(
        value) >= 0;
    log.debug("Leaving observedAddressRequest(). That address is not marked.");
    return errorCodes.mark({ ok: false,
                             errors: ['"' + value + '" on ' + attribute + ' ' +
        'of "' +
                             identifier + '" is not marked as observed, so ' +
                             'there is nothing to ' + verb + '. ' +
                             (onEntry
                               ? 'It is on the entry with no mark, which is ' +
                                 'what a registered address looks like — ' +
                                 (verb === 'discard'
                                   ? 'take it off with `remove` if it should ' +
                                     'not be there.'
                                   : 'product mode already believes it.')
                               : 'It is not on the entry either.') +
                             (marked.length
                               ? ' The addresses marked observed are: ' +
                                 marked.join(', ') + '.'
                               : ' Nothing on this entry is marked ' +
                                 'observed.')] },
                           'STS-REG-0050');
  }
  log.debug("Leaving observedAddressRequest(). Marked, held=" + row.held + ".");
  return { ok: true, loaded: loaded, attribute: attribute, value: value,
           held: row.held };
}

function saveObservedAddressChange(identifier, found, record, verb, what,
                                   actor) {
  log.debug("Entering saveObservedAddressChange().");
  record.lastAt = record.lastAt || Date.now();
  save(record);
  audit.audit({
    action: 'application.update', actor: actor || '', protocol: 'console',
    channel: 'internal', target: String(identifier),
    summary: 'Application "' + identifier + '": ' + what,
    // The attribute and the verb, and — unlike updateApplication(), which
    // names no value because two editable attributes are credentials — the
    // address too: a return address is never a credential, and an audit row
    // that said "an observed address was confirmed" without saying which would
    // be the one row an operator reviewing a mode switch could not use.
    detail: { identifier: String(identifier), attribute: found.attribute,
              mode: verb + '-address', address: found.value,
              editedByHand: true }
  });
  log.info('applications: "' + identifier + '" — ' + what + '.');
  log.debug("Leaving saveObservedAddressChange().");
  return { ok: true, changed: true,
           application: viewAfterWrite(identifier, record),
           message: what + '.' };
}

/**
 * Confirms an observed return address: takes the mark off and keeps the
 * address, so product believes it.
 *
 * Refused for an address that is not marked.
 *
 * @param identifier - the application's identifier
 * @param change - `attribute`, `value` and `actor`
 * @returns `ok`, the application and a message, or `ok: false` with `errors`
 */
function confirmReturnAddress(identifier, change) {
  log.debug("Entering confirmReturnAddress(). identifier=" + identifier);
  const found = observedAddressRequest(identifier, change, 'confirm');
  if (!found.ok) {
    log.debug("Leaving confirmReturnAddress(). Refused.");
    return found;
  }
  const record = found.loaded.record;
  clearObservedMark(record, found.attribute, found.value);
  const what = found.held
    ? 'confirmed "' + found.value + '" on ' + found.attribute + '. It was ' +
      'recorded from a request in development mode and is now a registered ' +
      'address, which product mode believes from the next request'
    : 'took the observed mark off "' + found.value + '" on ' + found.attribute +
      '. The address itself is no longer on the entry, so there was nothing ' +
      'to confirm and nothing is registered by this';
  const answer = saveObservedAddressChange(identifier, found, record, 'confirm',
                                           what,
                                           (change || {}).actor);
  log.debug("Leaving confirmReturnAddress(). held=" + found.held + ".");
  return answer;
}

/**
 * Discards an observed return address: takes both the address and its mark off.
 *
 * Refused for an address that is not marked.
 *
 * @param identifier - the application's identifier
 * @param change - `attribute`, `value` and `actor`
 * @returns `ok`, the application and a message, or `ok: false` with `errors`
 */
function discardReturnAddress(identifier, change) {
  log.debug("Entering discardReturnAddress(). identifier=" + identifier);
  const found = observedAddressRequest(identifier, change, 'discard');
  if (!found.ok) {
    log.debug("Leaving discardReturnAddress(). Refused.");
    return found;
  }
  const record = found.loaded.record;
  clearObservedMark(record, found.attribute, found.value);
  const left = valuesOf(record.fields[found.attribute]).filter(function (one) {
    return one !== found.value;
  });
  if (left.length) {
    record.fields[found.attribute] = left;
  } else {
    delete record.fields[found.attribute];
  }
  const what = 'discarded "' + found.value + '" from ' + found.attribute +
    '. ' +
    'It was recorded from a request in development mode and nobody confirmed ' +
    'it, so it is gone from the entry: product mode refuses it, and ' +
    'development records it again, marked, if a request names it again' +
    (found.held ? '' :
     ' (the address had already gone; only its mark was left)');
  const answer = saveObservedAddressChange(identifier, found, record, 'discard',
                                           what,
                                           (change || {}).actor);
  log.debug("Leaving discardReturnAddress().");
  return answer;
}

// ---------------------------------------------------------------------------
// A SAML SIGNING CERTIFICATE: ITS ONE SPELLING, AND WHETHER IT IS USABLE
// (2026-09-17, #37).
//
// base64 DER with no whitespace is what a `ds:X509Certificate` carries, what
// metadata publishes and what `samlObservedSigningCertificate` is compared
// against, so every value is brought to it before it is stored or compared. A
// PEM is accepted and its armour taken off; anything else is left for the
// check to refuse.
// ---------------------------------------------------------------------------
/**
 * Brings a SAML signing certificate to base64 DER with no whitespace, taking a
 * PEM's armour off.
 *
 * @param value - the certificate, PEM or base64
 * @returns the base64
 */
function samlCertificateBase64(value) {
  log.debug("Entering samlCertificateBase64().");
  log.debug("Leaving samlCertificateBase64().");
  return String(value == null ? '' : value)
    .replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, '');
}

// '' for an X.509 certificate whose key makes an XML signature this service
// verifies, and otherwise a sentence. Until the #37 follow-up that meant RSA
// only, because nothing verified anything else; `common/crypto.js` section 1a
// now verifies EC, EdDSA, DSA and the post-quantum families too, and asking
// it keeps the door and the verifier from disagreeing.
/**
 * Says whether a value is refused as a SAML signing certificate: it must be
 * base64 of an X.509 certificate whose key makes an XML signature this service
 * verifies.
 *
 * @param value - the certificate, PEM or base64
 * @returns the refusal sentence, or ''
 */
function samlCertificateProblem(value, partner) {
  log.debug("Entering samlCertificateProblem().");
  const der = samlCertificateBase64(value);
  if (!der) {
    log.debug("Leaving samlCertificateProblem(). Empty.");
    return 'it is empty';
  }
  if (!/^[A-Za-z0-9+/]+=*$/.test(der)) {
    log.debug("Leaving samlCertificateProblem(). Not base64.");
    return 'it is not base64';
  }
  // ANY KEY `common/crypto.js` VERIFIES AN XML SIGNATURE WITH (section 1a,
  // since the #37 follow-up): RSA, EC, Ed25519, Ed448, DSA, ML-DSA, SLH-DSA.
  const problem = stsCrypto.xmlSignatureKeyProblem(der,
    { partner: partner || null });
  if (problem) {
    log.debug("Leaving samlCertificateProblem(). " + problem);
    return problem;
  }
  // ITS FIELDS, AT THE DOOR, under paranoid PKI mode (#1360): every write of a
  // SAML certificate comes through here. Lazily: the door reaches the authority.
  const paranoid = require('./certificate_trust')
    .registrationProblem('saml-signer', Buffer.from(der, 'base64'));
  if (paranoid) {
    log.debug("Leaving samlCertificateProblem(). Paranoid: " + paranoid.code);
    return paranoid.why;
  }
  log.debug("Leaving samlCertificateProblem(). Usable.");
  return '';
}

// ---------------------------------------------------------------------------
// WRITE WHAT CONSUMING A SERVICE PROVIDER'S METADATA FOUND, IN ONE SAVE
// (2026-09-17, #37).
//
// `replacements` maps an attribute in SAML_METADATA_FIELDS to its new value:
// a string or a list REPLACES the attribute, '' or an empty list REMOVES it,
// and an attribute not named is left alone. Two members are not plain
// replacements, because what metadata says about them is only PART of what
// the entry holds:
//
//   * `samlAssertionConsumerService` and `samlSingleLogoutService` also hold
//     addresses an operator declared and — for the first — addresses a
//     development request recorded. So `retire` names the locations the LAST
//     consumption wrote, which are taken off unless the new document names
//     them again, and the new ones are ADDED. An address written here is an
//     explicit registration, so its observed mark goes, as `add` does.
//
// It is NOT a door: no console form or API operation reaches it with a
// caller's attribute names. `saml/sp_metadata.ts`'s `consume()` is the one
// caller, and the attributes it writes are derived from a document the
// operator chose.
// ---------------------------------------------------------------------------
/**
 * Replaces the attributes a consumed SAML metadata document wrote with those of
 * a new one; called by `saml/sp_metadata.ts` alone.
 *
 * Only `SAML_METADATA_FIELDS` may be written.
 *
 * @param identifier - the application's identifier
 * @param replacements - the new values, by attribute
 * @param options - `actor`
 * @returns `ok` and the application, or `ok: false` with `errors`
 */
function replaceSamlMetadataFields(identifier, replacements, options) {
  log.debug("Entering replaceSamlMetadataFields(). identifier=" + identifier);
  const opts = options || {};
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving replaceSamlMetadataFields(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                             'called "' + identifier + '" in this ' +
                             'registry.'] }, 'STS-REG-0021');
  }
  const wanted = replacements || {};
  const stray = Object.keys(wanted).filter(function (name) {
    return SAML_METADATA_FIELDS.indexOf(name) < 0;
  });
  if (stray.length) {
    // A programming error rather than a caller's, and refused loudly so that
    // it is found in a test rather than in a directory.
    log.debug("Leaving replaceSamlMetadataFields(). Not metadata fields.");
    return errorCodes.mark({ ok: false, errors: ['Consuming metadata may not ' +
                             'write ' + stray.join(', ') + '.'] },
                           'STS-REG-0161');
  }
  const record = loaded.record;
  const retire = opts.retire || {};
  Object.keys(wanted).forEach(function (name) {
    const row = ATTRIBUTE_BY_NAME[name];
    const list = valuesOf(wanted[name]);
    if (name === 'samlAssertionConsumerService' ||
        name === 'samlSingleLogoutService') {
      const leaving = valuesOf(retire[name]).filter(function (one) {
        return list.indexOf(one) < 0;
      });
      const kept = valuesOf(record.fields[name]).filter(function (one) {
        return leaving.indexOf(one) < 0;
      });
      leaving.forEach(function (one) {
        clearObservedMark(record, name, one);
      });
      list.forEach(function (one) {
        if (kept.indexOf(one) < 0) {
          kept.push(one);
        }
        if (RETURN_ADDRESS_ATTRIBUTES.indexOf(name) >= 0) {
          clearObservedMark(record, name, one);
        }
      });
      if (kept.length) {
        record.fields[name] = kept;
      } else {
        delete record.fields[name];
      }
      return;
    }
    if (!list.length) {
      delete record.fields[name];
      return;
    }
    record.fields[name] = row && row.kind === 'multi' ? list : list[0];
  });
  // A certificate the metadata now registers is no longer merely observed.
  const observed = String(record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE] || '');
  if (observed &&
      valuesOf(record.fields.samlSigningCertificate).indexOf(observed) >= 0) {
    delete record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE];
  }
  record.lastAt = record.lastAt || Date.now();
  if (!save(record) && store()) {
    log.debug("Leaving replaceSamlMetadataFields(). The entry would not " +
              "take it.");
    return errorCodes.mark({ ok: false, errors: ['The application entry ' +
                             'would not take the consumed metadata.'] },
                           'STS-REG-0162');
  }
  audit.audit({
    action: 'application.update', actor: opts.actor || '',
    protocol: opts.protocol || 'SAML 2.0', channel: 'internal',
    target: String(identifier),
    summary: 'Application "' + identifier + '": its service provider ' +
             'metadata was consumed (' + (opts.how || 'unstated') + ')',
    detail: { identifier: String(identifier),
              attributes: Object.keys(wanted), mode: 'consume-metadata' }
  });
  log.info('applications: "' + identifier + '" — service provider metadata ' +
           'consumed (' + (opts.how || 'unstated') + ').');
  log.debug("Leaving replaceSamlMetadataFields().");
  return { ok: true, changed: true,
           application: viewAfterWrite(identifier, record) };
}

// ---------------------------------------------------------------------------
// WRITE WHAT A WS-FEDERATION RELYING PARTY'S METADATA SAYS, IN ONE SAVE
// (#2993). `ws-federation/rp_metadata.ts`'s `consume()` is the one caller,
// with values it derived from a document an administrator chose, so this is
// not a door either: no form or operation reaches it with a caller's
// attribute names. It writes two things and nothing else:
//
//   * `certificate` REPLACES `samlEncryptionCertificate` — the relying
//     party's own statement of the key it decrypts with, as SAML 2.0
//     metadata consumption replaces it. It is held to the paranoid
//     registration check (#1360) every other write of the attribute meets,
//     `createApplication()`'s and `updateApplication()`'s, so the metadata
//     is not a way round it.
//   * `replyUrl` is ADDED to `wsfedReplyUrl` ONLY WHERE THE ENTRY HAS NONE
//     (rcbj on #2993): an address an operator registered is never displaced
//     by a document, and an entry with one keeps it. The question is asked
//     of the record loaded for this save, inside the same synchronous turn,
//     so two consumptions cannot both find the attribute empty and leave
//     two addresses (concurrency is a default requirement). Written here it
//     is an explicit registration, so an observed mark on it goes, as
//     `updateApplication()`'s `add` does.
// ---------------------------------------------------------------------------
/**
 * Writes a WS-Federation relying party's metadata onto its entry, in one save:
 * the encryption certificate, and the reply address where the entry has none.
 * Called by `ws-federation/rp_metadata.ts` alone.
 *
 * @param identifier - the application's identifier
 * @param found - `certificate` (base64 DER or PEM) and `replyUrl`, each
 *   optional
 * @param options - `actor` and `how`
 * @returns `ok`, `replyUrl` (`added`, `present`, `kept` or `none`) and
 *   `certificate` (`written` or `none`), or `ok: false` with `errors`
 */
function consumeWsFedMetadataFields(identifier, found, options) {
  log.debug("Entering consumeWsFedMetadataFields(). identifier=" +
            identifier);
  const opts = options || {};
  const want = found || {};
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving consumeWsFedMetadataFields(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                             'called "' + identifier + '" in this ' +
                             'registry.'] }, 'STS-REG-0021');
  }
  const record = loaded.record;
  const certificate = samlCertificateBase64(want.certificate);
  if (certificate) {
    const refused = require('./certificate_trust').registrationProblem(
      'encryption-recipient', Buffer.from(certificate, 'base64'));
    if (refused) {
      log.debug("Leaving consumeWsFedMetadataFields(). Paranoid: " +
                refused.code);
      return errorCodes.mark({ ok: false, errors: ['The metadata\'s ' +
                               'encryption certificate is refused: ' +
                               refused.why + '. Nothing on the entry was ' +
                               'changed.'] }, refused.code);
    }
  }
  const attributes = [];
  let certificateState = 'none';
  if (certificate) {
    certificateState = 'written';
    if (String(record.fields.samlEncryptionCertificate || '') !==
        certificate) {
      record.fields.samlEncryptionCertificate = certificate;
      attributes.push('samlEncryptionCertificate');
    }
  }
  let replyState = 'none';
  const reply = String(want.replyUrl || '').trim();
  if (reply) {
    const have = valuesOf(record.fields.wsfedReplyUrl);
    if (!have.length) {
      record.fields.wsfedReplyUrl = [reply];
      clearObservedMark(record, 'wsfedReplyUrl', reply);
      attributes.push('wsfedReplyUrl');
      replyState = 'added';
    } else {
      replyState = have.indexOf(reply) >= 0 ? 'present' : 'kept';
    }
  }
  if (!attributes.length) {
    log.debug("Leaving consumeWsFedMetadataFields(). Nothing changed.");
    return { ok: true, changed: false, certificate: certificateState,
             replyUrl: replyState };
  }
  record.lastAt = record.lastAt || Date.now();
  if (!save(record) && store()) {
    log.debug("Leaving consumeWsFedMetadataFields(). The entry would not " +
              "take it.");
    return errorCodes.mark({ ok: false, errors: ['The application entry ' +
                             'would not take the consumed metadata.'] },
                           'STS-REG-0162');
  }
  audit.audit({
    action: 'application.update', actor: opts.actor || '',
    protocol: 'WS-Federation', channel: 'internal',
    target: String(identifier),
    summary: 'Application "' + identifier + '": its WS-Federation relying ' +
             'party metadata was consumed (' + (opts.how || 'unstated') + ')',
    detail: { identifier: String(identifier), attributes: attributes,
              mode: 'consume-wsfed-metadata' }
  });
  log.info('applications: "' + identifier + '" — WS-Federation relying ' +
           'party metadata consumed (' + (opts.how || 'unstated') + '): ' +
           attributes.join(', ') + '.');
  log.debug("Leaving consumeWsFedMetadataFields().");
  return { ok: true, changed: true, certificate: certificateState,
           replyUrl: replyState,
           application: viewAfterWrite(identifier, record) };
}

// ---------------------------------------------------------------------------
// THE OBSERVED SIGNING CERTIFICATE: CONFIRM IT, OR DISCARD IT (2026-09-17,
// #37). confirmReturnAddress()'s pair for the one thing a SAML request brings
// with it that could become a trust anchor. Confirming MOVES it onto
// `samlSigningCertificate` — one save, so it is never on both or neither —
// and is refused for a certificate that is not RSA, for updateApplication()'s
// reason. Discarding takes it off.
// ---------------------------------------------------------------------------
function observedCertificateRequest(identifier, verb) {
  log.debug("Entering observedCertificateRequest(). verb=" + verb);
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving observedCertificateRequest(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                             'called "' + identifier + '" in this ' +
                             'registry.'] }, 'STS-REG-0021');
  }
  const observed = String(
    loaded.record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE] || '');
  if (!observed) {
    log.debug("Leaving observedCertificateRequest(). Nothing observed.");
    return errorCodes.mark({ ok: false, errors: ['"' + identifier + '" has ' +
                             'no observed signing certificate, so there is ' +
                             'nothing to ' + verb + '. One is recorded when ' +
                             'a signed request carries a certificate in its ' +
                             'ds:KeyInfo that is not already registered.'] },
                           'STS-REG-0163');
  }
  log.debug("Leaving observedCertificateRequest().");
  return { ok: true, loaded: loaded, observed: observed };
}

function saveObservedCertificateChange(identifier, record, verb, what, actor) {
  log.debug("Entering saveObservedCertificateChange().");
  record.lastAt = record.lastAt || Date.now();
  save(record);
  audit.audit({
    action: 'application.update', actor: actor || '', protocol: 'console',
    channel: 'internal', target: String(identifier),
    summary: 'Application "' + identifier + '": ' + what,
    detail: { identifier: String(identifier),
              attribute: OBSERVED_CERTIFICATE_ATTRIBUTE,
              mode: verb + '-certificate', editedByHand: true }
  });
  log.info('applications: "' + identifier + '" — ' + what + '.');
  log.debug("Leaving saveObservedCertificateChange().");
  return { ok: true, changed: true,
           application: viewAfterWrite(identifier, record),
           message: what + '.' };
}

/**
 * Confirms the observed SAML signing certificate, moving it onto
 * `samlSigningCertificate` in one save.
 *
 * Refused for a certificate whose key this service cannot verify an XML
 * signature with.
 *
 * @param identifier - the application's identifier
 * @param options - `actor`
 * @returns `ok`, the application and a message, or `ok: false` with `errors`
 */
function confirmSigningCertificate(identifier, options) {
  log.debug("Entering confirmSigningCertificate(). identifier=" + identifier);
  const found = observedCertificateRequest(identifier, 'confirm');
  if (!found.ok) {
    log.debug("Leaving confirmSigningCertificate(). Refused.");
    return found;
  }
  const partner = { kind: 'application', name: String(identifier) };
  const weak = stsCrypto.xmlRsaFloorRegistrationProblem(found.observed,
                                                        partner);
  if (weak) {
    log.debug("Leaving confirmSigningCertificate(). Under the RSA floor.");
    return errorCodes.mark({ ok: false, errors: ['The observed certificate ' +
                             'cannot be registered: ' + weak + '. Discard ' +
                             'it instead.'] }, 'STS-KEYS-0256');
  }
  const problem = samlCertificateProblem(found.observed, partner);
  if (problem) {
    log.debug("Leaving confirmSigningCertificate(). Not usable.");
    return errorCodes.mark({ ok: false, errors: ['The observed certificate ' +
                             'cannot be registered: ' + problem + '. ' +
                             'Discard it instead.'] }, 'STS-REG-0160');
  }
  const record = found.loaded.record;
  const registered = valuesOf(record.fields.samlSigningCertificate);
  if (registered.indexOf(found.observed) < 0) {
    registered.push(found.observed);
  }
  record.fields.samlSigningCertificate = registered;
  delete record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE];
  const answer = saveObservedCertificateChange(identifier, record, 'confirm',
    'confirmed the observed signing certificate: it is on ' +
    'samlSigningCertificate now, and this service provider\'s signatures ' +
    'are verified against it from the next request',
    (options || {}).actor);
  log.debug("Leaving confirmSigningCertificate().");
  return answer;
}

/**
 * Discards the observed SAML signing certificate.
 *
 * @param identifier - the application's identifier
 * @param options - `actor`
 * @returns `ok`, the application and a message, or `ok: false` with `errors`
 */
function discardSigningCertificate(identifier, options) {
  log.debug("Entering discardSigningCertificate(). identifier=" + identifier);
  const found = observedCertificateRequest(identifier, 'discard');
  if (!found.ok) {
    log.debug("Leaving discardSigningCertificate(). Refused.");
    return found;
  }
  const record = found.loaded.record;
  delete record.fields[OBSERVED_CERTIFICATE_ATTRIBUTE];
  const answer = saveObservedCertificateChange(identifier, record, 'discard',
    'discarded the observed signing certificate. It was never trusted; a ' +
    'signed request carrying it again records it again',
    (options || {}).actor);
  log.debug("Leaving discardSigningCertificate().");
  return answer;
}

// The entry goes entirely. Different from forgetRegistration(), which keeps it
// and takes only the registration away: this is for an application that should
// not be in the registry at all — a client_id somebody typed wrong, a realm
// from a test that is over. It is the one operation here that LOSES a fact, so
// it says so in the message rather than reporting a tidy success.
//
// A SEEDED APPLICATION OF THIS SERVICE IS THE EXCEPTION (#1393). Forgetting
// sts-admin-console takes the console offline until a restart could reseed
// it, and the same is true of every identifier internalApplications() names.
// The refusal is recorded as STS-REG-0380 and the entry stays. What remains
// allowed is a change of its attributes — redirect URIs, the secret and its
// rotation, scopes, grant types, response types, session bounds,
// certificates, protocols, delegated permissions, consent, the description —
// and withdrawing its dynamic registration (forgetRegistration()), which
// leaves the entry and its redirect URIs. `undo: true` does not bypass this:
// an undone create of one of these identifiers is the same removal. An
// identifier that is not in the directory is still STS-REG-0021, asked
// first, so a name that was never seeded says there is nothing to delete.
// applications.seedInternal off does not make the names deletable.
// sts-debugger-api is not one of these; retireDebuggerApiApplication() still
// removes a seeded copy of that retired name. Inbound SCIM declares User and
// Group only, so it never reaches an application entry; the outbound SCIM
// client's removal calls this function and meets the same refusal.
/**
 * Deletes an application's entry entirely; audited.
 *
 * A seeded application of this service is refused (STS-REG-0380, #1393).
 *
 * @param identifier - the application's identifier
 * @param options - `actor`; `undo` does not bypass a seeded application
 * @returns `ok` and a message, or `ok: false` with `errors`
 */
function deleteApplication(identifier, options) {
  log.debug("Entering deleteApplication().");
  const opts = options || {};
  log.debug("Entering deleteApplication(). identifier=" + identifier);
  const backing = store();
  if (!backing || !backing.deleteApplication) {
    log.debug("Leaving deleteApplication(). There is no directory.");
    log.debug("Leaving deleteApplication().");
    return errorCodes.mark({ ok: false, errors: ['There is no directory ' +
                                 'loaded in this process, so there is ' +
                                 'nothing to delete from.'] }, 'STS-REG-0002');
  }
  const loaded = load(identifier);
  if (!loaded.known) {
    log.debug("Leaving deleteApplication(). No such application.");
    log.debug("Leaving deleteApplication().");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
                                                 'called ' +
                                                 '"' + identifier + '" ' +
        'here.'] },
                           'STS-REG-0021');
  }
  // After the unknown check, so a name that is not here is still
  // STS-REG-0021. The directory slot refuses the same identifiers unless
  // absentForReseed() asks it to stand in for an entry a restored store
  // never held; this door never passes that flag, undo included.
  if (isInternalIdentifier(identifier)) {
    // Recorded here, not only by the HTTP funnel: the outbound SCIM client,
    // an OpenID Federation undo and a metadata refresh call this directly.
    const sentence = protectedApplicationSentence(identifier);
    audit.failure('STS-REG-0380', {
      action: 'application.delete', actor: opts.actor || '',
      protocol: 'console', channel: 'internal',
      target: String(identifier), summary: sentence
    });
    log.warn(errorCodes.tag('STS-REG-0380') + 'applications: "' +
      identifier + '" is one of this service\'s own applications ' +
      'and was not deleted.');
    log.debug("Leaving deleteApplication(). A seeded application.");
    log.debug("Leaving deleteApplication().");
    return errorCodes.mark({ ok: false, errors: [sentence] },
                           'STS-REG-0380');
  }
  // Read BEFORE the entry goes: the retirement below needs the reference.
  const fgaPolicy = String(valuesOf(loaded.record.fields.appFgaPolicy)[0] ||
                           '');
  const gone = backing.deleteApplication(String(identifier));
  if (!gone) {
    log.debug("Leaving deleteApplication().");
    return errorCodes.mark({ ok: false, errors: ['The directory would not ' +
                                                 'delete ' +
                                                 '"' + identifier + '".'] },
                           'STS-REG-0022');
  }
  // An UNDONE create is marked as the compensation it is (#1590's smaller
  // option): the row names the act it undoes, so the create row before it
  // reads as one pair, not as an application that existed.
  audit.audit({
    action: 'application.delete', actor: opts.actor || '', protocol: 'console',
    channel: 'internal', target: String(identifier),
    summary: opts.undo
      ? 'Application "' + identifier + '" was removed again: ' +
        String(opts.undo)
      : 'Application "' + identifier + '" was deleted from the registry',
    detail: Object.assign({ identifier: String(identifier),
              authentications: loaded.record.authentications,
              registered: loaded.record.registered },
            opts.undo ? { compensation: true,
                          undoes: String(opts.undoes || ''),
                          why: String(opts.undo) } : {})
  });
  log.info('applications: "' + identifier + '" was deleted. ' + count() + ' ' +
      'left.');
  endGnapGrants(String(identifier), false, opts.actor || '');
  // ITS FINE-GRAINED POLICY IS RETIRED, NOT DELETED (#564, decision 3):
  // disabled and marked orphaned, kept for audit until an administrator
  // removes it.
  // An UNDONE create's policy is removed, not retired (#1590's smaller
  // option; FgaPolicies.discard()), where the installed lifecycle can.
  fgaHook(opts.undo && fgaLifecycle && fgaLifecycle.undone ? 'undone'
    : 'deleted', String(identifier), opts.actor || '', fgaPolicy);
  log.debug("Leaving deleteApplication(). Gone.");
  log.debug("Leaving deleteApplication().");
  return { ok: true,
           message: '"' + identifier + '" is gone from the registry, along ' +
                    'with what it had ' +
                    'recorded: ' + loaded.record.authentications + ' ' +
                    'authentication(s) and whatever attributes it carried. ' +
                    'It will reappear, empty, the next time that identifier ' +
                    'is accepted by a protocol.' };
}

// ---------------------------------------------------------------------------
// AN APPLICATION AS AN LDIF FILE, OUT AND BACK IN (#546, 2026-10-09).
//
// rcbj's four decisions, and each is a rule below:
//
//   1. RFC 2849 content records, one per application, through the codec
//      `persistence/persistence_ldif.js` already holds for the ldif store —
//      one reading of LDIF in this service, not two.
//   2. CREDENTIAL MATERIAL IS LEFT OUT unless asked for, and when asked for
//      it goes out UNENCRYPTED: a sealed value is opened and written in the
//      clear, because a file sealed under this process's key-encryption key
//      opens nowhere else. The console and the API say so beside the option.
//   3. AN IMPORT NEVER OVERWRITES. An identifier already recorded in the
//      realm is refused by name (STS-REG-0349).
//   4. DECLARED ATTRIBUTES ONLY, BOTH WAYS: what an administrator configures
//      (the `editable` rows, the key-pair certificates among it) and what names
//      the entry. What this service RECORDED — counters, sightings, observed
//      scopes and return addresses, the kinds — is not exported, and an import
//      carrying one is refused by name (STS-REG-0350), so a copy starts with no
//      history it did not have.
//
// THE PORTABLE CREDENTIALS are the editable ones (below). Five credentials on
// an application entry are not editable — a Kerberos service key, an
// enrollment key and challenge, an EAB key, a GNAP macaroon key — because
// each is minted by its own subsystem and written by nothing an operator
// types; no import could write one through any door, so none is exported and
// an import naming one is refused (STS-REG-0351) rather than half-applied.
//
// THE DN: the export writes the entry's own DN, so the file is ordinary LDIF
// an `ldapadd` could load back into the same realm; the import reads only
// that it is `cn=…,ou=applications,…` and creates the entry in the realm it is
// imported INTO, under that realm's base. So a file moves an application from
// one realm to another as it stands.
// ---------------------------------------------------------------------------
// AN OUTBOUND SCIM CLIENT'S CREDENTIAL, OPENED FOR THE ONE REQUEST THAT USES
// IT (#552) — `secretDestinationCredentialOf()`'s reason, for the client's
// password, OAuth client secret and TLS private key. `scim/scim_client.ts`
// asks at the moment it sends and keeps nothing (`key-material-residency`).
// ---------------------------------------------------------------------------
/**
 * Returns one of an outbound SCIM client's credentials, opened, for the
 * request that uses it. Never drawn and never returned by any view.
 *
 * @param identifier - the client application's identifier
 * @param attribute - scimClientPassword, scimClientOAuthClientSecret or
 *   scimClientTlsPrivateKey
 * @returns the credential, or '' when there is none or it will not open
 */
function scimClientCredentialOf(identifier, attribute) {
  log.debug("Entering scimClientCredentialOf(). " + attribute);
  if (['scimClientPassword', 'scimClientOAuthClientSecret',
       'scimClientTlsPrivateKey'].indexOf(attribute) < 0) {
    log.debug("Leaving scimClientCredentialOf(). Not a credential.");
    return '';
  }
  const loaded = load(identifier);
  const stored = loaded.known
    ? String([].concat(loaded.record.fields[attribute] || [])[0] || '')
    : '';
  if (!stored) {
    log.debug("Leaving scimClientCredentialOf(). None.");
    return '';
  }
  if (!isSealed(stored)) {
    log.debug("Leaving scimClientCredentialOf(). Stored clear.");
    return stored;
  }
  const opened = keystore.open(stored, sealLabelOf(attribute));
  if (!opened) {
    log.warn(errorCodes.tag('STS-REG-0023') +
             'applications: the ' + attribute + ' on SCIM client "' +
             identifier + '" is sealed and will not open under this ' +
             'process\'s key-encryption key. Set it again on Protocols → ' +
             'SCIM → Clients.');
    log.debug("Leaving scimClientCredentialOf(). Will not open.");
    return '';
  }
  log.debug("Leaving scimClientCredentialOf(). Opened.");
  return opened;
}

// ---------------------------------------------------------------------------
// AN APPLICATION'S OWN WS-TRUST DECRYPTION KEY PAIR (#1668, rcbj's request
// of 2026-11-19).
//
// Four attributes, written together by `setWstrustDecryptionKey()` and by
// nothing else — none is editable, because a certificate set by hand beside
// a private key it does not match would decrypt nothing and say so only at
// the first request. `ws-trust/ws_decryption_key.ts` decides what is
// written (issued from the realm's CA, or a pair uploaded and checked);
// this module seals the private key, as it seals every private key on an
// entry, and WITHHOLDS it as it withholds a SCIM client's: no view, page or
// `/admin-api` answer carries it in any form, and the one reader is
// `wstrustDecryptionKeyOf()`, for the request it opens. The certificate is
// indexed by the handles a requester's EncryptedKey names it by
// (`crypto.wssCertificateHandles()`), so `forDecryptionKey()` finds the
// application without a walk of the registry.
// ---------------------------------------------------------------------------
/**
 * The attributes of an application's WS-Trust decryption key pair.
 */
const DECRYPTION_KEY_ATTRIBUTES = Object.freeze({
  certificate: 'wstrustDecryptionCertificate',
  chain: 'wstrustDecryptionCertificateChain',
  privateKey: 'wstrustDecryptionPrivateKey',
  source: 'wstrustDecryptionKeySource'
});

/**
 * Where a WS-Trust decryption key pair came from.
 */
const DECRYPTION_KEY_SOURCES = Object.freeze(['issued', 'uploaded']);

/**
 * Writes, or with no pair clears, an application's WS-Trust decryption key
 * pair: the four attributes in one write, the private key sealed where keys
 * persist.
 *
 * @param identifier - the application
 * @param pair - `{ certificate, chain, privateKey, source }`, or null to
 *   clear
 * @param options - `actor`
 * @returns `{ ok: true, changed }`, or `{ ok: false, errors }` with its code
 *   marked: STS-REG-0370 for an unknown application, 0371 for a private key
 *   that could not be sealed, 0372 for a write the directory refused
 */
function setWstrustDecryptionKey(identifier, pair, options) {
  log.debug("Entering setWstrustDecryptionKey(). identifier=" + identifier);
  const opts = options || {};
  const loaded = load(String(identifier));
  if (!loaded.known) {
    log.debug("Leaving setWstrustDecryptionKey(). Unknown.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
      'called "' + identifier + '" in this realm.'] }, 'STS-REG-0370');
  }
  const record = loaded.record;
  const names = DECRYPTION_KEY_ATTRIBUTES;
  const had = !!valuesOf(record.fields[names.certificate])[0] ||
              !!valuesOf(record.fields[names.privateKey])[0];
  if (!pair) {
    if (!had) {
      log.debug("Leaving setWstrustDecryptionKey(). Nothing to clear.");
      return { ok: true, changed: false };
    }
    Object.keys(names).forEach(function (key) {
      delete record.fields[names[key]];
    });
  } else {
    const sealed = sealFieldValue(names.privateKey, String(pair.privateKey));
    if (sealed === null) {
      log.debug("Leaving setWstrustDecryptionKey(). Not sealed.");
      return errorCodes.mark({ ok: false, errors: ['The private key could ' +
        'not be sealed under the key-encryption key, and a private key is ' +
        'never written in the clear where keys persist.'] },
        'STS-REG-0371');
    }
    record.fields[names.certificate] = String(pair.certificate);
    record.fields[names.privateKey] = sealed;
    record.fields[names.source] = String(pair.source);
    if (pair.chain) {
      record.fields[names.chain] = String(pair.chain);
    } else {
      delete record.fields[names.chain];
    }
  }
  if (!save(record, { actor: opts.actor || '' })) {
    log.debug("Leaving setWstrustDecryptionKey(). The directory refused it.");
    return errorCodes.mark({ ok: false, errors: ['The directory would not ' +
      'write the WS-Trust decryption key pair on "' + identifier + '".'] },
      'STS-REG-0372');
  }
  log.debug("Leaving setWstrustDecryptionKey(). " +
            (pair ? 'Written.' : 'Cleared.'));
  return { ok: true, changed: true };
}

/**
 * Returns an application's WS-Trust decryption key pair, the private key
 * opened, for the request it decrypts. Never drawn and never returned by any
 * view; the opened key is kept nowhere.
 *
 * @param identifier - the application
 * @returns `{ certificate, privateKey }`, or null when it holds none or the
 *   key will not open (logged under STS-REG-0023)
 */
function wstrustDecryptionKeyOf(identifier) {
  log.debug("Entering wstrustDecryptionKeyOf().");
  const loaded = load(String(identifier || ''));
  const fields = loaded.known ? loaded.record.fields : {};
  const certificate =
    String(valuesOf(fields[DECRYPTION_KEY_ATTRIBUTES.certificate])[0] || '');
  const stored =
    String(valuesOf(fields[DECRYPTION_KEY_ATTRIBUTES.privateKey])[0] || '');
  if (!certificate || !stored) {
    log.debug("Leaving wstrustDecryptionKeyOf(). None.");
    return null;
  }
  if (!isSealed(stored)) {
    log.debug("Leaving wstrustDecryptionKeyOf(). Stored clear.");
    return { certificate: certificate, privateKey: stored };
  }
  const opened = keystore.open(stored,
                               sealLabelOf(DECRYPTION_KEY_ATTRIBUTES
                                             .privateKey));
  if (!opened) {
    log.warn(errorCodes.tag('STS-REG-0023') +
             'applications: the WS-Trust decryption key on "' + identifier +
             '" is sealed and will not open under this process\'s ' +
             'key-encryption key. Issue or upload it again on the ' +
             'application\'s page.');
    log.debug("Leaving wstrustDecryptionKeyOf(). Will not open.");
    return null;
  }
  log.debug("Leaving wstrustDecryptionKeyOf(). Opened.");
  return { certificate: certificate, privateKey: String(opened) };
}

/**
 * What an application's entry holds of its WS-Trust decryption key pair,
 * without the key: whether the certificate and the private key are there,
 * and whether the key is sealed.
 *
 * @param identifier - the application
 * @returns `{ held, privateKeyHeld, sealed }`
 */
function wstrustDecryptionKeyFacts(identifier) {
  log.debug("Entering wstrustDecryptionKeyFacts().");
  const loaded = identifier ? load(String(identifier)) : { known: false };
  const fields = loaded.known ? loaded.record.fields : {};
  const stored =
    String(valuesOf(fields[DECRYPTION_KEY_ATTRIBUTES.privateKey])[0] || '');
  const out = {
    held: !!valuesOf(fields[DECRYPTION_KEY_ATTRIBUTES.certificate])[0],
    privateKeyHeld: !!stored,
    sealed: isSealed(stored)
  };
  log.debug("Leaving wstrustDecryptionKeyFacts(). " + out.held);
  return out;
}

/**
 * Finds the application whose WS-Trust decryption certificate a handle
 * names (`crypto.wssCertificateHandles()`'s forms), through the listing's
 * index.
 *
 * @param handle - `sha1:`, `ski:` or `is:` handle
 * @returns the identifier, or '' when none or more than one holds it
 */
function forDecryptionKey(handle) {
  log.debug("Entering forDecryptionKey().");
  const found = handle ? lookedUp('byDecryptionKey', String(handle)) : [];
  if (found.length > 1) {
    // Two entries holding one certificate: neither is chosen, because the
    // key would then decide whose request it was.
    log.warn(errorCodes.tag('STS-REG-0373') + 'applications: ' +
             found.length + ' applications hold one WS-Trust decryption ' +
             'certificate (' + found.map(function (row) {
               return row.identifier;
             }).join(', ') + '); a request encrypted to it is opened by ' +
             'none of them.');
    log.debug("Leaving forDecryptionKey(). Held twice.");
    return '';
  }
  log.debug("Leaving forDecryptionKey(). " + (found.length ? 'Found.' :
                                                'None.'));
  return found.length ? String(found[0].identifier) : '';
}

// ---------------------------------------------------------------------------
/**
 * The credential attributes an export may carry and an import may write:
 * the editable ones that hold a secret or a private key.
 */
const PORTABLE_CREDENTIALS = ['oauthClientSecret',
                              'appRegistrationAccessToken',
                              'oauthAssertionPrivateKey',
                              'oauthSamlAssertionPrivateKey',
                              'didPrivateKeys', 'secretDestCredential',
                              'gnapSymmetricKey', 'scimClientPassword',
                              'scimClientOAuthClientSecret',
                              'scimClientTlsPrivateKey'];

// The attributes that name the entry, written by the create itself rather than
// through `fields`.
const LDIF_NAMING = ['appIdentifier', 'appName', 'appAllowedProtocol',
                     'description'];

// What an import reads past without a word: the entry's structure, which the
// create writes for itself in the realm it is imported into.
const LDIF_STRUCTURAL = ['objectclass', 'cn', 'entrydn', 'createtimestamp',
                         'modifytimestamp'];

function ldifCodec() {
  log.debug("Entering ldifCodec().");
  log.debug("Leaving ldifCodec().");
  // Required when used: the codec is the ldif store's, and the store is
  // loaded by persistence.js at its own place in the order.
  return require('../persistence/persistence_ldif');
}

// A credential's stored values as the file carries them: opened. Null where a
// sealed one will not open, which refuses the whole export (STS-REG-0346)
// rather than writing ciphertext nobody else can read beside a clear value.
function openedCredentialValues(name, values, identifier) {
  log.debug("Entering openedCredentialValues(). " + name);
  const out = [];
  for (let i = 0; i < values.length; i++) {
    const stored = String(values[i]);
    let opened = stored;
    if (isSealed(stored)) {
      if (name === 'oauthClientSecret') {
        opened = openClientSecretText(stored);
      } else if (name === 'appRegistrationAccessToken') {
        opened = registrationAccessTokenOf({
          appRegistrationAccessToken: stored }) || '';
      } else {
        const tried = keystore.open(stored, sealLabelOf(name));
        opened = tried ? String(tried) : '';
      }
    }
    if (!opened || isSealed(opened)) {
      log.warn(errorCodes.tag('STS-REG-0346') +
               'applications: "' + identifier + '"\'s ' + name + ' will not ' +
               'open under this process\'s key-encryption key, so it cannot ' +
               'be exported in the clear.');
      log.debug("Leaving openedCredentialValues(). Will not open.");
      return null;
    }
    out.push(opened);
  }
  log.debug("Leaving openedCredentialValues().");
  return out;
}

/**
 * Writes one application's entry as an RFC 2849 LDIF document: its declared
 * attributes, and its portable credentials in the clear when asked.
 *
 * @param identifier - the application's identifier
 * @param options - `credentials` (true to include credential material,
 *   UNENCRYPTED), `actor`
 * @returns `{ ok, ldif, fileName, attributes, credentials, leftOut }`, or a
 *   marked refusal
 */
function exportApplicationLdif(identifier, options) {
  log.debug("Entering exportApplicationLdif(). " + identifier);
  const opts = options || {};
  const id = String(identifier || '').trim();
  const loaded = id ? load(id) : null;
  if (!loaded || !loaded.known || !loaded.entry) {
    log.debug("Leaving exportApplicationLdif(). Not recorded.");
    return errorCodes.mark({ ok: false, errors: ['No application called "' +
                                 id + '" is recorded in this realm, so ' +
                                 'there is nothing to export.'] },
                           'STS-REG-0345');
  }
  const withCredentials = opts.credentials === true;
  const attrs = byLowerName(loaded.entry.attributes);
  const out = {
    objectClass: SCHEMA.objectClasses.map(function (one) { return one.name; }),
    cn: [loaded.record.label || labelFor(id)],
    appIdentifier: [id]
  };
  const leftOut = [];
  let refused = false;
  SCHEMA.attributes.forEach(function (row) {
    if (refused || row.name === 'appIdentifier' || row.name === 'cn') {
      return;
    }
    const values = allValues(attrs, row.name);
    if (!values.length || !row.editable) {
      return;
    }
    if (PORTABLE_CREDENTIALS.indexOf(row.name) >= 0) {
      if (!withCredentials) {
        leftOut.push(row.name);
        return;
      }
      const opened = openedCredentialValues(row.name, values, id);
      if (!opened) {
        refused = true;
        return;
      }
      out[row.name] = opened;
      return;
    }
    out[row.name] = values;
  });
  if (refused) {
    log.debug("Leaving exportApplicationLdif(). A credential will not open.");
    return errorCodes.mark({ ok: false, errors: ['A credential on "' + id +
                                 '" is sealed under a key-encryption key ' +
                                 'this process does not hold, so it cannot ' +
                                 'be written in the clear. Nothing was ' +
                                 'exported. Export without credential ' +
                                 'material, or issue the credential ' +
                                 'again.'] }, 'STS-REG-0346');
  }
  const realmId = String(realms.currentId() || 'default');
  const header = [
    'One application of this identity service, exported ' +
      new Date().toISOString() + ' from the "' + realmId + '" realm.',
    'Its declared attributes only: nothing this service recorded about ' +
      'its use.',
    withCredentials
      ? 'CREDENTIAL MATERIAL IS INCLUDED, UNENCRYPTED. Keep this file as ' +
        'you would keep the secrets in it.'
      : 'No credential material: ' +
        (leftOut.length ? leftOut.join(', ') : 'it held none') + '.',
    'Import it on Directory > Applications > Import / export, or POST ' +
      '/admin-api/applications/import-ldif, in any realm.'
  ];
  const ldif = ldifCodec().toLdif([{ dn: loaded.entry.dn, attributes: out }],
                                  header);
  audit.audit({
    action: 'application.export', actor: opts.actor || '',
    protocol: 'console', channel: 'internal', target: id,
    summary: 'Application "' + id + '" was exported to LDIF' +
             (withCredentials ? ', WITH its credential material in the clear'
                              : ', without credential material'),
    detail: { identifier: id, credentials: withCredentials,
              attributes: Object.keys(out).join(', ') }
  });
  log.debug("Leaving exportApplicationLdif(). " + Object.keys(out).length +
            " attribute(s).");
  return { ok: true, ldif: ldif,
           fileName: labelFor(id).replace(/[^A-Za-z0-9._-]+/g, '_') + '.ldif',
           attributes: Object.keys(out), credentials: withCredentials,
           leftOut: leftOut };
}

/**
 * Creates an application from an LDIF document holding one record, through
 * the same checks a console create makes. Never overwrites.
 *
 * @param text - the LDIF document
 * @param options - `actor`
 * @returns `{ ok, application, identifier }` or a marked refusal
 */
function importApplicationLdif(text, options) {
  log.debug("Entering importApplicationLdif().");
  const opts = options || {};
  let records = [];
  try {
    records = ldifCodec().fromLdif(String(text == null ? '' : text), log);
  } catch (e) {
    log.debug("Caught in importApplicationLdif(): " + ((e && e.message) || e));
    records = [];
  }
  if (records.length !== 1) {
    log.debug("Leaving importApplicationLdif(). " + records.length +
              " record(s).");
    return errorCodes.mark({ ok: false, errors: ['An import reads LDIF ' +
                                 'holding exactly one application record, ' +
                                 'as an export writes it; this holds ' +
                                 records.length + '.'] }, 'STS-REG-0347');
  }
  const record = records[0];
  const rdns = String(record.dn || '').split(',').map(function (part) {
    return part.trim().toLowerCase();
  });
  const attrs = record.attributes || {};
  const identifier = String((attrs.appidentifier || [])[0] || '').trim();
  if (rdns.length < 2 || rdns[0].indexOf('cn=') !== 0 ||
      rdns[1] !== 'ou=applications' || !identifier) {
    log.debug("Leaving importApplicationLdif(). Not an application entry.");
    return errorCodes.mark({ ok: false, errors: ['That record is not an ' +
                                 'application entry: its DN must be ' +
                                 'cn=…,ou=applications,… and it must carry ' +
                                 'appIdentifier. It names "' +
                                 String(record.dn || '') + '".'] },
                           'STS-REG-0348');
  }
  if (load(identifier).known) {
    log.debug("Leaving importApplicationLdif(). Already recorded.");
    return errorCodes.mark({ ok: false, errors: ['"' + identifier + '" is ' +
                                 'already recorded in this realm, and an ' +
                                 'import never overwrites. Delete it, or ' +
                                 'change the file\'s appIdentifier, and ' +
                                 'import again.'] }, 'STS-REG-0349');
  }
  // Every attribute named by its schema spelling, and sorted into what the
  // create takes, what it reads past, and what it refuses.
  const byLower = {};
  SCHEMA.attributes.forEach(function (row) {
    byLower[row.name.toLowerCase()] = row;
  });
  const derived = [];
  const unknown = [];
  const fields = {};
  let secrets = [];
  Object.keys(attrs).forEach(function (lower) {
    if (LDIF_STRUCTURAL.indexOf(lower) >= 0) {
      return;
    }
    const row = byLower[lower];
    if (!row) {
      unknown.push(lower);
      return;
    }
    if (!row.editable && LDIF_NAMING.indexOf(row.name) < 0) {
      (WITHHELD_FIELDS.indexOf(row.name) >= 0 ||
       SEALED_FIELDS.indexOf(row.name) >= 0 ? unknown : derived)
        .push(row.name);
      return;
    }
    const values = (attrs[lower] || []).map(function (one) {
      return String(one);
    });
    if (row.name === 'oauthClientSecret') {
      secrets = values;
      return;
    }
    if (LDIF_NAMING.indexOf(row.name) < 0) {
      fields[row.name] = row.kind === 'multi' ? values : values[0];
    }
  });
  if (derived.length) {
    log.debug("Leaving importApplicationLdif(). Derived attributes.");
    return errorCodes.mark({ ok: false, errors: ['The record carries ' +
                                 'what this service records about an ' +
                                 'application\'s use, which an import may ' +
                                 'not assert: ' + derived.join(', ') +
                                 '. Remove them, or export the application ' +
                                 'again (an export leaves them out).'] },
                           'STS-REG-0350');
  }
  if (unknown.length) {
    log.debug("Leaving importApplicationLdif(). Unknown attributes.");
    return errorCodes.mark({ ok: false, errors: ['The record carries what ' +
                                 'no import can write: ' + unknown.join(', ') +
                                 '. An attribute must be one of the ' +
                                 'application schema\'s editable ones; a ' +
                                 'Kerberos service key, an enrollment key ' +
                                 'or challenge and a GNAP macaroon key are ' +
                                 'minted by their own subsystems.'] },
                           'STS-REG-0351');
  }
  const created = createApplication({
    identifier: identifier,
    name: String((attrs.appname || [])[0] || identifier),
    protocols: (attrs.appallowedprotocol || []).map(String),
    fields: Object.assign(fields,
      (attrs.description || []).length
        ? { description: String(attrs.description[0]) } : {}),
    actor: opts.actor || ''
  });
  if (!created || created.ok === false) {
    log.debug("Leaving importApplicationLdif(). The create refused it.");
    return created;
  }
  if (secrets.length) {
    // THE CLIENT SECRETS AS THE FILE HOLDS THEM: each a record (an export
    // writes the records, with their ids and expiries) or a bare secret,
    // sealed as every stored secret is. Through the create they would
    // collapse into one, because a create's secret REPLACES.
    const after = load(identifier).record;
    const seen = {};
    const kept = secrets.map(parseClientSecretValue).filter(function (one) {
      if (!one || seen[one.secret]) {
        return false;
      }
      seen[one.secret] = true;
      return true;
    }).map(function (one) {
      return one.createdAt > 0 ? one : newClientSecretRecord(one.secret);
    });
    let written = false;
    try {
      // Throws, marked STS-REG-0213, where a durable key will not seal one.
      writeClientSecretRecords(after, kept);
      written = save(after);
    } catch (e) {
      log.debug("Caught in importApplicationLdif(): " +
                ((e && e.message) || e));
      written = false;
    }
    if (!written) {
      // THE CREATE IS UNDONE (ASVS 5.0.0 2.3.3, #1590's smaller option). An
      // application left without the secrets the file gave it is not the
      // application that was imported: a client configured from the same
      // file would fail to authenticate against it, and a second import of
      // the file would be refused as a duplicate (STS-REG-0349). So the
      // entry goes again, and the refusal says nothing was imported.
      //
      // THE UNIT FIRST (#1590 P8): where it holds the entry's image, its
      // rollback undoes the create, the policy made for it and anything
      // else the import wrote, and writes the persistence.unit-rolled-back
      // row; the delete below, with its compensation row, is for where it
      // cannot.
      const backingNow = store();
      const appDn = backingNow && backingNow.applicationDnOf
        ? String(backingNow.applicationDnOf(identifier) || '') : '';
      const undone = appDn && writeScope.undoOperation(
        'its client secrets could not be written, so the import that ' +
        'created "' + identifier + '" was undone', [['d', appDn]])
        ? { ok: true }
        : deleteApplication(identifier, {
          actor: opts.actor || '',
          undo: 'its client secrets could not be written, so the import ' +
                'that created it was undone',
          undoes: 'application.import' });
      log.debug("Leaving importApplicationLdif(). Secrets not written; " +
                (undone.ok ? "the create was undone." : "the undo failed."));
      return errorCodes.mark({ ok: false, errors: [undone.ok
        ? 'Nothing was imported: the client secrets in the file could not ' +
          'be written (they would not seal, or the directory refused the ' +
          'write), so "' + identifier + '" was not kept without them.'
        : '"' + identifier + '" was created, but its client secrets could ' +
          'not be written, and it could not be removed again: delete it ' +
          'and import the file once more.'] }, 'STS-REG-0352');
    }
  }
  audit.audit({
    action: 'application.import', actor: opts.actor || '',
    protocol: 'console', channel: 'internal', target: identifier,
    summary: 'Application "' + identifier + '" was imported from LDIF' +
             (secrets.length || Object.keys(fields).some(function (name) {
               return PORTABLE_CREDENTIALS.indexOf(name) >= 0;
             }) ? ', with credential material' : ''),
    // The NAMES only, for createApplication()'s reason.
    detail: { identifier: identifier,
              attributes: Object.keys(fields).concat(
                secrets.length ? ['oauthClientSecret'] : []).join(', ') }
  });
  log.debug("Leaving importApplicationLdif(). Imported.");
  return { ok: true, identifier: identifier,
           application: viewAfterWrite(identifier, load(identifier).record) };
}

// ---------------------------------------------------------------------------
// Reading the registry. Every one of these is a directory read; there is no
// cache, which is what keeps an ldapmodify effective on the next request rather
// than after a restart.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ONE APPLICATION AS EVERY PAGE AND EVERY API REPLY SEES IT.
//
// `record` is what this module understands about it; `entry` is what the
// directory holds. Both, because they are not the same set and the difference
// was invisible from outside:
//
//   * `attributes` IS THE WHOLE ENTRY now, canonically spelled, operational
//     attributes and `entryDN` included. It used to be `record.fields`, which
//     is the schema half MINUS the twelve names recordFromAttributes() reads
//     into named members instead — so `objectClass`, `cn`, `appIdentifier`,
//     `appName`, `appKind`, `appProtocol`, `description`, both timestamps, the
//     three counters and `appRegistered` were all missing from a table headed
//     "every attribute the entry carries", and so was anything an ldapmodify
//     had written by hand. The named members are still here beside it: a caller
//     that wants the identifier should not have to know which attribute holds
//     it.
//   * `dn` is where the entry IS. Not an attribute — the key it is stored under
//     — so it could not have appeared in the old map however complete that map
//     was. It is repeated inside `attributes` as `entryDN`, the RFC 5020 name,
//     because that is the name an ldapsearch filter matches it by here and a
//     dump that called the same fact two things would teach the reader a wrong
//     one.
//   * `operational` names which attributes a SEARCH would have withheld unless
//     asked for by name (RFC 4511 section 4.5.1.8), so a page can mark them
//     rather than pretend the distinction does not exist. This is a dump of the
//     store and not a search, so it shows them always.
//
// `entry` is absent — null — only when no directory is loaded in this process,
// which is the state store() warns about once and in which there is no registry
// at all. It is not the same as an entry carrying nothing.
// ---------------------------------------------------------------------------
function view(record, entry) {
  log.debug("Entering view().");
  log.debug("Leaving view().");
  return {
    identifier: record.identifier,
    dnLabel: record.label,
    dn: entry ? entry.dn : null,
    name: record.name,
    kinds: record.kinds.slice(0),
    protocols: record.protocols.slice(0),
    // The DECLARED families, beside the observed ones above. It is lifted out
    // of `fields` — where it also still appears, because every schema attribute
    // does — so that a caller reading this shape does not have to know that one
    // of the two protocol lists is a top-level member and the other is not.
    // `recordedProtocols` is the same vocabulary again, worked out from the
    // KINDS this record carries rather than from `protocols` — see the
    // PROTOCOLS table's header, where matching on the protocol LABELS is
    // recorded as the wrong answer and why: a federation partner's sighting is
    // written under the protocol its relationship speaks, so by label every
    // OAuth client read as a federation partner.
    //
    // IT IS NOT "HAS AUTHENTICATED", and the name says so. A kind is usually
    // written when a protocol recognises the identifier, but
    // createApplication() takes one as well — so a hand-made entry can be
    // recorded in a family it has never connected in, and `authentications` is
    // the number that answers whether anything has actually happened.
    allowedProtocols: valuesOf(record.fields.appAllowedProtocol),
    recordedProtocols: protocolIdsForKinds(record.kinds),
    // THE KINDS THE DECLARATION AMOUNTS TO (2026-09-18), beside `kinds` and
    // not in it: `kinds` stays what was recorded, and GNAP's grants read it
    // to decide things, so folding a declaration in would change behaviour
    // rather than a page. The console shows the two together — an
    // application declared for SAML 2.0 IS a service provider, and "Kind:
    // unstated" beside that declaration read as the create having lost it.
    declaredKinds: declaredKindsOf(record.fields),
    // How it was registered, or '' for one that merely turned up. An RFC 7591
    // registration from before the attribute existed still answers.
    registeredBy: String(record.fields.appRegisteredBy ||
                         (record.registered ? 'rfc7591' : '')),
    // THE RETURN ADDRESSES A DEVELOPMENT-MODE REQUEST PUT HERE AND NOBODY HAS
    // CONFIRMED (2026-09-12), lifted out of `fields` for the reason
    // `allowedProtocols` is: a caller should not have to parse
    // `<attribute> <address>` to learn which addresses product will refuse.
    // `trusted` is the answer in THIS realm's mode, from returnAddressesOf() —
    // true in development, false in product — so a reader never has to know
    // which mode decides it.
    returnAddressesObserved: observedReturnAddresses(record.fields).map(
        function (row) {
      return { attribute: row.attribute, value: row.value, held: row.held,
               trusted: row.held &&
                 returnAddressesOf(record.fields, row.attribute).registered
                   .indexOf(row.value) >= 0 };
    }),
    registered: record.registered,
    firstSeen: record.firstAt ? new Date(record.firstAt).toISOString() : '',
    lastSeen: record.lastAt ? new Date(record.lastAt).toISOString() : '',
    authentications: record.authentications,
    sessions: record.sessionCount,
    users: record.userCount,
    description: record.description,
    // The entry's own facts, which are facts about the ENTRY rather than about
    // the application: when the directory created it, when it last changed, and
    // whether this service wrote it or a client did.
    origin: entry ? entry.origin : null,
    createdAt: entry ? entry.createdAt : null,
    modifiedAt: entry ? entry.modifiedAt : null,
    operational: entry ? entry.operational.slice(0) : [],
    // WITHHELD as well as spelled canonically — see WITHHELD_FIELDS.
    attributes: entry ? withholdFields(entry.attributes) : {},
    // The schema half on its own, kept because it is a different question —
    // "what has this module recorded about it" rather than "what does the entry
    // carry" — and because dropping it would silently change what a caller of
    // this API had already parsed.
    // OPENED, for the one attribute in this table that is private key
    // material. See SEALED_FIELDS: `fields` is what this module has recorded
    // about the application and `attributes` above is what the ENTRY carries,
    // so a caller that came through this module gets the PEM and a dump of the
    // store gets the ciphertext the store holds.
    // Withheld FIRST: `withholdFields()` copies with Object.assign, which
    // would read — and so open — every accessor the other order put there.
    fields: fieldsWithDescription(
      openSealedFields(withholdFields(record.fields), record.identifier),
      record)
  };
}

// THE DESCRIPTION AMONG THE FIELDS (#456). It lives on the record rather than
// in `fields` (setField()), but the field grid shows and compares every
// editable attribute out of `fields`, so it is put there — one value, or
// absent when the entry carries none.
/**
 * Adds the record's description to a view's fields.
 *
 * @param fields - the view's fields
 * @param record - the application's record
 * @returns the same fields
 */
function fieldsWithDescription(fields, record) {
  log.debug("Entering fieldsWithDescription().");
  if (record.description) {
    fields.description = record.description;
  }
  log.debug("Leaving fieldsWithDescription().");
  return fields;
}

// ---------------------------------------------------------------------------
// WHAT A CLIENT DECLARED IT WOULD USE: its `oauthGrantType` and
// `oauthResponseType`, which the token and authorization endpoints hold it to
// in every mode. #120 held a client that REGISTERED (rcbj's decision) to the
// `grant_types` and `response_types` of its registration document; #289
// (rcbj, 2026-10-07) holds every client to the same two lists however they
// were written — a registration writes them (applyRegistrationFields()), and
// so does an administrator on the console or `/admin-api`. That became
// possible only when a sighting stopped writing them: it writes
// `oauthGrantTypeObserved` and `oauthResponseTypeObserved` now, because a list
// that grows with use is no restriction. An EMPTY list restricts nothing
// (rcbj's answer), as for a client_id nobody declared anything about.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE RESPONSE MODES A CLIENT MAY ASK FOR (#2247, ASVS 5.0.0 10.4.12), held
// by the authorization endpoint in every mode beside the server's own
// `response_modes_supported`. This answers the STORED list: an EMPTY one is
// null here, and what it stands for is the endpoint's question — in product
// the derivation (derivedResponseModesOf(), below), in development any mode.
// Read by stored name: this module is the application register's codec.
// ---------------------------------------------------------------------------
/**
 * Returns the response modes a client may ask for (`oauthResponseMode`).
 *
 * @param clientId - the client id
 * @returns the list, or null when the client lists none (or is unknown)
 */
function allowedResponseModesOf(clientId) {
  log.debug("Entering allowedResponseModesOf().");
  const loaded = load(String(clientId || ''));
  if (!loaded.known) {
    log.debug("Leaving allowedResponseModesOf(). Not known.");
    return null;
  }
  const modes = valuesOf((loaded.record.fields || {}).oauthResponseMode)
    .map(function (one) {
      return String(one).trim();
    })
    .filter(function (one, index, all) {
      return one !== '' && all.indexOf(one) === index;
    });
  log.debug("Leaving allowedResponseModesOf(). " + modes.length + ".");
  return modes.length ? modes : null;
}

// ---------------------------------------------------------------------------
// THE RESPONSE MODES A CLIENT NEEDS, FROM THE RESPONSE TYPES IT DECLARES
// (ASVS 5.0.0 10.4.12, rcbj's decision: a client REGISTERED or SEEDED gets
// `oauthResponseMode` derived from what it registered, so a new client is
// held to the modes it needs without an administrator writing a list). ONE
// FUNCTION, asked by every door that writes the list: a registration that
// creates the entry and a seed (applyRegistrationFields()), the console's
// and `/admin-api`'s create (createApplication()), and the doors that change
// the response types of a client whose list was derived
// (followDerivedResponseModes()).
//
// THE DERIVATION, a response type's default mode and the two that deliver
// the same response no less safely:
//
//   * `query` where a declared type is `code` or `none` — their default
//     (OAuth 2.0 Multiple Response Type Encoding Practices sections 2.1 and
//     5). `fragment` where one is anything else — the default of every type
//     carrying `token` or `id_token`, which section 2.1 says MUST NOT use
//     the query.
//   * `form_post` ALWAYS (OAuth 2.0 Form Post Response Mode applies to every
//     response type). It carries the same parameters in a POST body, out of
//     the URL, the history and the Referer, so it widens nothing the default
//     mode exposes — and RFC 7591 has no member a client could ask for it
//     with: the OpenID Foundation's form post profiles register their
//     response types and then ask for `form_post`.
//   * JARM's twin of each of those, and `jwt`, which is the default's twin
//     (JARM section 2.3). A JARM mode delivers through the same channel as
//     its plain mode, signed, so it widens nothing either; and JARM section
//     2.2 makes `authorization_signed_response_alg` default to RS256, so a
//     client that registered no algorithm is still a JARM client by the
//     specification — FAPI 2.0 Message Signing and FAPI 1.0 Advanced
//     clients ask for `jwt` without registering one.
//
// So what a derived list REFUSES is the other family: a `code` client is
// never answered in a fragment (or `fragment.jwt`), and a client of the
// fragment types never in a query string. A client of both gets every mode.
// NO DECLARED RESPONSE TYPE DERIVES NOTHING — an empty list, which restricts
// nothing, `oauthResponseType`'s own rule: a client that declares no
// response type is not held to one either, and a back-channel client
// (`response_types: []`) never reaches the authorization endpoint.
// ---------------------------------------------------------------------------
/**
 * Returns the response modes a client declaring these response types needs,
 * in `FLOW_RESPONSE_MODES`' order.
 *
 * @param responseTypes - the response types (a list, or one value)
 * @returns the modes; empty when no response type is declared
 */
function responseModesFor(responseTypes) {
  log.debug("Entering responseModesFor().");
  const types = valuesOf(responseTypes).map(canonicalResponseType)
    .filter(Boolean);
  if (!types.length) {
    log.debug("Leaving responseModesFor(). No response type.");
    return [];
  }
  const queryDefault = function (type) {
    return type === 'code' || type === 'none';
  };
  const query = types.some(queryDefault);
  const fragment = types.some(function (type) {
    return !queryDefault(type);
  });
  const wanted = ['form_post', 'jwt', 'form_post.jwt']
    .concat(query ? ['query', 'query.jwt'] : [])
    .concat(fragment ? ['fragment', 'fragment.jwt'] : []);
  const out = FLOW_RESPONSE_MODES.filter(function (mode) {
    return wanted.indexOf(mode) >= 0;
  });
  log.debug("Leaving responseModesFor(). " + out.join(' ') + ".");
  return out;
}

/**
 * Whether two lists of response modes hold the same values, in any order.
 *
 * @param one - a list
 * @param other - another
 * @returns true when they hold the same values
 */
function sameResponseModes(one, other) {
  log.debug("Entering sameResponseModes().");
  const a = valuesOf(one).map(String).sort();
  const b = valuesOf(other).map(String).sort();
  log.debug("Leaving sameResponseModes().");
  return a.length === b.length && a.every(function (value, index) {
    return value === b[index];
  });
}

// ---------------------------------------------------------------------------
// A DERIVED LIST FOLLOWS ITS RESPONSE TYPES; ANY OTHER LIST IS LEFT ALONE.
// When a client's response types change — an RFC 7592 update replacing its
// registration, or an administrator's edit of `oauthResponseType` — its
// `oauthResponseMode` is derived again only where it holds EXACTLY what the
// old response types derive, which is what responseModesFor() wrote. A list
// an administrator wrote or edited is theirs and is kept, and an EMPTY list
// stays empty: every client stored before the derivation existed is
// unrestricted, and BACKWARDS COMPATIBILITY (rcbj, 2026-11-11) keeps it so
// until somebody writes a list for it. No migration writes one.
// ---------------------------------------------------------------------------
/**
 * Derives a client's response modes again after its response types changed,
 * where the list it held was the derivation of the old ones.
 *
 * @param record - the application record, its new response types on it
 * @param typesBefore - the response types it declared before the change
 * @returns true when the list was rewritten
 */
function followDerivedResponseModes(record, typesBefore) {
  log.debug("Entering followDerivedResponseModes().");
  const held = valuesOf(record.fields.oauthResponseMode);
  const derivedBefore = responseModesFor(typesBefore);
  if (!held.length || !derivedBefore.length ||
      !sameResponseModes(held, derivedBefore)) {
    log.debug("Leaving followDerivedResponseModes(). Not a derived list.");
    return false;
  }
  const after = responseModesFor(record.fields.oauthResponseType);
  if (sameResponseModes(held, after)) {
    log.debug("Leaving followDerivedResponseModes(). Unchanged.");
    return false;
  }
  delete record.fields.oauthResponseMode;
  if (after.length) {
    setField(record, 'oauthResponseMode', after);
  }
  log.debug("Leaving followDerivedResponseModes(). " +
            (after.join(' ') || "Cleared") + ".");
  return true;
}

// ---------------------------------------------------------------------------
// AN EMPTY LIST, DERIVED AT REQUEST TIME (rcbj's decision on ASVS 5.0.0
// 10.4.12, 2026-11-30: "Derive at request time"). Where `mode.js`'s
// derivesEmptyResponseModes() says so — product, unless
// `oauth2.emptyResponseModesMeanAny` is on — a client whose
// `oauthResponseMode` lists nothing is held at the authorization endpoint
// (and PAR, which vets the same request) to what responseModesFor() would
// have written for it: the derivation of its declared response types.
// NOTHING STORED CHANGES — the list stays empty, and writing one is still
// the administrator's. A client that declares NO response type is given RFC
// 7591 section 2's default, `code`, as registration defaults it
// (grantsAndResponseTypesOf()) and as the endpoint already holds it in
// product (#1479, narrowsUndeclaredGrants()) — and from `code` alone even
// where that check would let it ask for the implicit types (rcbj on #2374:
// the restriction wins). A client nobody knows
// is not held here: the endpoint's earlier checks decide it.
//
// NO CLIENT IS AN EXCEPTION HERE (rcbj on #2374). The three static surfaces
// sign in with `code` and ask for `fragment` (#1454), which `code`'s
// derivation does not hold; an entry of theirs seeded before its list
// existed is given the list at start instead
// (fillStaticSurfaceResponseModes(), run by the seed before anything
// binds), so this reading never meets one with an empty list.
// ---------------------------------------------------------------------------
/**
 * Returns the response modes an EMPTY `oauthResponseMode` list stands for,
 * derived from the client's declared response types (RFC 7591's `code`
 * where it declares none).
 *
 * @param clientId - the client id
 * @returns the derived modes, or null when the client is unknown
 */
function derivedResponseModesOf(clientId) {
  log.debug("Entering derivedResponseModesOf().");
  const loaded = load(String(clientId || ''));
  if (!loaded.known) {
    log.debug("Leaving derivedResponseModesOf(). Not known.");
    return null;
  }
  const modes = responseModesForFields(loaded.record.fields || {});
  log.debug("Leaving derivedResponseModesOf(). " + modes.join(' ') + ".");
  return modes;
}

/**
 * Says what an application's EMPTY `oauthResponseMode` stands for, for the
 * console's OAuth block and `/admin-api`'s application view: null where the
 * list names any mode; otherwise whether this realm derives it
 * (mode.derivesEmptyResponseModes()) and, if so, the modes.
 *
 * @param fields - the application's stored fields
 * @returns null, or `{ derived, modes }`
 */
function emptyResponseModesOf(fields) {
  log.debug("Entering emptyResponseModesOf().");
  const held = valuesOf((fields || {}).oauthResponseMode)
    .map(function (one) {
      return String(one).trim();
    })
    .filter(Boolean);
  if (held.length) {
    log.debug("Leaving emptyResponseModesOf(). A list is held.");
    return null;
  }
  const derived = !!mode.derivesEmptyResponseModes();
  log.debug("Leaving emptyResponseModesOf(). derived=" + derived + ".");
  return { derived: derived,
           modes: derived ? responseModesForFields(fields || {}) : [] };
}

/**
 * Returns the response modes an empty `oauthResponseMode` stands for, from
 * an application's stored fields (derivedResponseModesOf()'s reading, for a
 * view that already holds the entry).
 *
 * @param fields - the application's stored fields
 * @returns the derived modes
 */
function responseModesForFields(fields) {
  log.debug("Entering responseModesForFields().");
  const declared = valuesOf((fields || {}).oauthResponseType)
    .map(canonicalResponseType).filter(Boolean);
  let types = declared;
  if (!types.length) {
    // RFC 7591's default, `code`, ONLY (rcbj on #2374, 2026-11-30: properly
    // restricted) — even where #1479's check lets such a client ask for the
    // implicit types (the `implicit` grant declared, or
    // `oauth2.allowUndeclaredGrants` on). The restriction wins: such a
    // client asking for a fragment is refused here, and an operator declares
    // its response types or an explicit list, or turns on
    // `oauth2.emptyResponseModesMeanAny`.
    types = ['code'];
  }
  const modes = responseModesFor(types);
  log.debug("Leaving responseModesForFields(). " + modes.length + ".");
  return modes;
}

/**
 * Returns the grant and response types a client declares, which the endpoints
 * hold it to in every mode.
 *
 * @param clientId - the client id
 * @returns the two lists, each null when the client declares none; null when
 *   it declares neither
 */
function declaredFlowsOf(clientId) {
  log.debug("Entering declaredFlowsOf().");
  const loaded = load(String(clientId || ''));
  if (!loaded.known) {
    log.debug("Leaving declaredFlowsOf(). Not known.");
    return null;
  }
  // The declared flows are the OAuthClient's (#1579).
  const client = DomainClasses.OAuthClient.fromEntry(
    loaded.record.fields || {});
  const listOf = function (value) {
    log.debug("Entering listOf().");
    const values = valuesOf(value)
      .map(function (one) {
        return String(one).split(/\s+/).filter(Boolean).sort().join(' ');
      })
      .filter(function (one) {
        return one !== '';
      });
    log.debug("Leaving listOf().");
    return values.length ? values : null;
  };
  const grants = listOf(client.grantTypes);
  const responses = listOf(client.responseTypes);
  if (!grants && !responses) {
    log.debug("Leaving declaredFlowsOf(). Nothing declared.");
    return null;
  }
  log.debug("Leaving declaredFlowsOf().");
  return { grant_types: grants, response_types: responses };
}

// THE TOKEN RESPONSE TYPES A CLIENT IS ALLOWED (#1296): its
// `oauthAllowedTokenResponseTypes`, in the canonical word order. Unlike the
// declared lists above, AN EMPTY LIST MEANS NONE — see the attribute's SCHEMA
// row. Asked by `oauth2_bcp.js`'s checkAuthorizationRequest() only where RFC
// 9700 mode is in force and the realm waives section 2.1.2.
/**
 * Returns the token response types a client may use, as its
 * `oauthAllowedTokenResponseTypes` lists them.
 *
 * @param clientId - the client id
 * @returns the canonical values; empty for a client unknown or listing none
 */
function allowedTokenResponseTypesOf(clientId) {
  log.debug("Entering allowedTokenResponseTypesOf().");
  const loaded = load(String(clientId || ''));
  if (!loaded.known || federationExpired(loaded.record.fields)) {
    log.debug("Leaving allowedTokenResponseTypesOf(). Not known.");
    return [];
  }
  const values = valuesOf(loaded.record.fields.oauthAllowedTokenResponseTypes)
    .map(canonicalResponseType)
    .filter(function (one, index, all) {
      return one !== '' && all.indexOf(one) === index;
    });
  log.debug("Leaving allowedTokenResponseTypesOf(). " + values.length +
            " value(s).");
  return values;
}

// RFC 7592 SECTION 2 (#120): a registration access token presented for a
// client that does not exist "SHOULD be immediately revoked" — it is some
// OTHER client's, being tried where it does not belong. This finds the client
// holding it (compared in constant time) and takes the token off its entry.
// Answers the client_id it was revoked from, or ''.
/**
 * Takes a registration access token off the entry of the client holding it, as
 * RFC 7592 section 2 asks for a token presented for a client that does not
 * exist.
 *
 * @param token - the presented token, compared in constant time
 * @returns the client id it was revoked from, or ''
 */
function revokeRegistrationAccessToken(token) {
  log.debug("Entering revokeRegistrationAccessToken().");
  const presented = String(token || '');
  if (!presented) {
    log.debug("Leaving revokeRegistrationAccessToken(). No token.");
    return '';
  }
  const holder = list().filter(function (row) {
    const held = registrationAccessTokenOf((row && row.fields) || {});
    return held !== '' && stsCrypto.constantTimeEquals(presented, held);
  })[0];
  if (!holder) {
    log.debug("Leaving revokeRegistrationAccessToken(). Nobody holds it.");
    return '';
  }
  // A SET TO NOTHING, not a remove of the presented value: the stored value
  // is sealed and would never equal it.
  updateApplication(holder.identifier, { attribute:
    'appRegistrationAccessToken', mode: 'set', value: '' });
  log.warn(errorCodes.tag('STS-OAUTH-0596') + 'applications: a registration ' +
           'access token of "' + holder.identifier + '" was presented for ' +
           'another client, and is revoked (RFC 7592 section 2).');
  log.debug("Leaving revokeRegistrationAccessToken(). Revoked.");
  return holder.identifier;
}

// ---------------------------------------------------------------------------
// THE LISTING, KEPT UNTIL ou=applications CHANGES (#352, 2026-09-29).
//
// `list()` read every entry, rebuilt a record from each (a pass over the whole
// SCHEMA per entry), built a view of each and opened every sealed key — and
// FIVE lookups here were a filter over it: `forClientId()`, `forAudience()`,
// `forAppliesTo()` (twice), `forPermission()` and `forPermissionBase()`. So a
// page that asked one of them per row was quadratic in the registry, with a
// `keystore.open` per application inside the square: `/admin/consent` asked
// `forPermission()` per scope and `holdsPermission()` per grant,
// `/admin/roles` per permission, the delegation policy per target.
//
// **WHAT IS KEPT IS THE PARSE, NOT THE VIEW.** Per realm, the entries and the
// records rebuilt from them, in `list()`'s order, and a Map per lookup from
// the value asked for to the applications carrying it — keyed on the store's
// `applicationsVersion()`, the subtree clock every write under the container
// moves: `writeApplication()`, a delete, an LDAP modify (which moves every
// container), and a write REPLICATED from another process, whose applier runs
// in the row's realm and calls `touchDirectory()` with the DN (ldap_server.js
// `applyEntry()`). So it is correct across request workers and nodes by the
// rule the root CLAUDE.md states: it is keyed on something that replicates.
// A store with no such hook (a test's stub) is read every time.
//
// **EVERY CALLER STILL GETS OBJECTS OF ITS OWN.** A view is built per call
// from a COPY of the kept record and entry — the kept ones are frozen and
// never handed out — because two hundred call sites read these views and
// "nothing mutates what list() returned" is not a property anybody checked.
// The copy is of values already parsed, which is the cheap part; the schema
// pass and the unsealing were the expensive one, and the second is gone from
// every view (see `openSealedFields()`).
//
// **THE MODE IS NOT IN THE KEY**, because nothing kept depends on it: the one
// mode-dependent member of a view, `returnAddressesObserved[].trusted`, is
// computed when the view is built.
//
// `get()` does not use it: one entry by its DN is cheaper than a rebuild after
// a sighting moved the clock, which every authentication does.
// ---------------------------------------------------------------------------
const listingMemo = realms.keyed(function () {
  return { version: null, listing: null };
});

// Described to `/admin/caches` (#74, rule 3ap). One listing per realm.
const listingCount = cacheRegistry.register({
  name: 'applications.listing',
  title: 'Application registry listing',
  description: 'Every application entry in a realm, parsed, with a lookup ' +
    'per client_id, audience, AppliesTo and permission — so a page or a ' +
    'token request does not parse the whole registry per question.',
  owner: 'common/applications.js',
  scope: 'realm',
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one listing per realm, the size of ou=applications ' +
    '(itself capped by applications.max).',
  lifetime: function () {
    return 'Until anything under the realm\'s ou=applications changes; ' +
      'the next read then parses it again.';
  },
  entries: function () {
    const out = [];
    listingMemo.existing().forEach(function (held, id) {
      if (!held.listing) {
        return;
      }
      let current = false;
      try {
        current = realms.run(realms.get(id), function () {
          const backing = store();
          return !!backing &&
            typeof backing.applicationsVersion === 'function' &&
            backing.applicationsVersion() === held.version;
        });
      } catch (e) {
        log.debug("Caught in the applications.listing entries(): " +
                  ((e && e.message) || e));
        current = false;
      }
      out.push({ realm: id, key: held.listing.items.length +
                   ' application(s)',
                 validUntil: null, valid: current,
                 basis: 'ou=applications version' });
    });
    return out;
  }
});

// A HOT PATH: once per value of every kept application, recursively, so no
// Entering/Leaving pair — it would drown the log.
function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    Object.keys(value).forEach(function (key) {
      deepFreeze(value[key]);
    });
  }
  return value;
}

// A copy of a map of attribute values, each list copied too.
function copyValues(map) {
  log.debug("Entering copyValues().");
  const out = {};
  Object.keys(map || {}).forEach(function (name) {
    const value = map[name];
    out[name] = Array.isArray(value) ? value.slice(0) : value;
  });
  log.debug("Leaving copyValues().");
  return out;
}

// A view of a kept item that shares nothing with it. `view()` copies the
// record's lists itself; `fields` and the entry's attributes are what it
// hands on as they are, so those are the two copied here.
function viewOfItem(item) {
  log.debug("Entering viewOfItem().");
  const record = Object.assign({}, item.record,
                               { fields: copyValues(item.record.fields) });
  const entry = Object.assign({}, item.entry,
                              { attributes: copyValues(item.entry.attributes) });
  log.debug("Leaving viewOfItem().");
  return view(record, entry);
}

// A HOT PATH: once per indexed value of every application, so no
// Entering/Leaving pair — it would drown the log.
function indexInto(map, key, item) {
  if (!map.has(key)) {
    map.set(key, []);
  }
  const held = map.get(key);
  if (held.indexOf(item) < 0) {
    held.push(item);
  }
}

function buildListing(backing) {
  log.debug("Entering buildListing().");
  const items = backing.allApplications().map(function (entry) {
    const record = recordFromAttributes(entry.attributes);
    return { entry: entry, record: record,
             lastSeen: record.lastAt ? new Date(record.lastAt).toISOString()
                                     : '' };
  });
  // Newest activity first. `lastSeen` comes off the entry as GeneralizedTime,
  // which has ONE-SECOND resolution, so applications touched in the same second
  // tie — and a tie keeps directory order, which is the order they were created
  // in. That is stable and it is why a burst of client_ids registered together
  // reads in the order they arrived rather than jumbled; it is not the sort
  // failing to work.
  items.sort(function (a, b) {
    return String(b.lastSeen).localeCompare(String(a.lastSeen));
  });
  const listing = {
    items: items,
    byClientId: new Map(),
    byAudience: new Map(),
    byAppliesTo: { wstrustAppliesTo: new Map(), samlEntityId: new Map() },
    // #493: the KDC finds the application a service ticket is for by SPN.
    byServicePrincipal: new Map(),
    // #1668: a WS-Trust request's EncryptedKey names the application whose
    // decryption key it was encrypted to, by a handle of its certificate.
    byDecryptionKey: new Map(),
    byPermission: new Map(),
    byPermissionBase: new Map(),
    // ASVS 5.0.0 8.3.2: the clients HOLDING each delegated permission, so a
    // permission removed from its resource finds the clients whose tokens
    // carry it without a walk of the listing.
    byDelegatedPermission: new Map(),
    // #1235: the applications naming each policy, by reference attribute
    // and the name lower-case — what refuses a policy's delete and lists
    // its applications, without a walk of the listing per question.
    byPolicyReference: POLICY_REFERENCES.reduce(function (all, attribute) {
      all[attribute] = new Map();
      return all;
    }, {})
  };
  // Each Map holds the applications in `list()`'s order, so the first is the
  // one the filter over `list()` found first, and the length is the count
  // its duplicate warning reported.
  items.forEach(function (item) {
    const fields = item.record.fields;
    valuesOf(fields.oauthClientId).forEach(function (value) {
      indexInto(listing.byClientId, String(value), item);
    });
    valuesOf(fields.oauthAudience).forEach(function (value) {
      indexInto(listing.byAudience, String(value), item);
    });
    Object.keys(listing.byAppliesTo).forEach(function (attribute) {
      valuesOf(fields[attribute]).forEach(function (value) {
        indexInto(listing.byAppliesTo[attribute], String(value), item);
      });
    });
    valuesOf(fields.krb5ServicePrincipalName).forEach(function (value) {
      indexInto(listing.byServicePrincipal, String(value), item);
    });
    const decryptionCertificate =
      String(valuesOf(fields.wstrustDecryptionCertificate)[0] || '');
    if (decryptionCertificate) {
      stsCrypto.wssCertificateHandles(decryptionCertificate)
        .forEach(function (handle) {
          indexInto(listing.byDecryptionKey, handle, item);
        });
    }
    permissionsOf(item.record).forEach(function (one) {
      if (one.id && !listing.byPermission.has(one.id)) {
        listing.byPermission.set(one.id, { item: item, permission: one });
      }
    });
    const base = permissionBaseOf(fields.oauthPermissionBaseUri);
    if (base) {
      indexInto(listing.byPermissionBase, base, item);
    }
    valuesOf(fields.oauthDelegatedPermission).forEach(function (value) {
      indexInto(listing.byDelegatedPermission, String(value), item);
    });
    POLICY_REFERENCES.forEach(function (attribute) {
      const named = String(valuesOf(fields[attribute])[0] || '').trim()
        .toLowerCase();
      if (named) {
        indexInto(listing.byPolicyReference[attribute], named, item);
      }
    });
  });
  items.forEach(deepFreeze);
  log.debug("Leaving buildListing(). " + items.length + " application(s).");
  return listing;
}

// The ambient realm's listing: kept, or parsed now. Null with no store.
function listing() {
  log.debug("Entering listing().");
  const backing = store();
  if (!backing) {
    log.debug("Leaving listing(). No store.");
    return null;
  }
  if (typeof backing.applicationsVersion !== 'function') {
    log.debug("Leaving listing(). A store with no version; parsed now.");
    return buildListing(backing);
  }
  const version = backing.applicationsVersion();
  const held = listingMemo();
  if (held.listing && held.version === version) {
    listingCount.hit();
    log.debug("Leaving listing(). Kept.");
    return held.listing;
  }
  listingCount.miss();
  held.listing = buildListing(backing);
  held.version = version;
  log.debug("Leaving listing(). Parsed.");
  return held.listing;
}

// ---------------------------------------------------------------------------
// THE CLOCK THE LISTING IS KEPT BY, FOR A CALLER THAT KEEPS SOMETHING OF ITS
// OWN BUILT FROM `list()` (#625): the store's `applicationsVersion()` — the
// subtree clock of ou=applications in the ambient realm, moved by every write
// there, by a write that names no DN, and by a row another process wrote
// that this one applied — or null where the store has no such hook (a
// test's stub), which means "keep nothing". The outbound SCIM client asked
// `list()` on every directory change, a view of every application built per
// change, and keeps its own clients by this instead.
// ---------------------------------------------------------------------------
/**
 * The version `list()`'s answer is kept by in the ambient realm.
 *
 * @returns the version, or null when nothing may be kept
 */
function listingVersion() {
  log.debug("Entering listingVersion().");
  const backing = store();
  if (!backing || typeof backing.applicationsVersion !== 'function') {
    log.debug("Leaving listingVersion(). No version.");
    return null;
  }
  const version = backing.applicationsVersion();
  log.debug("Leaving listingVersion(). " + version);
  return version;
}

/**
 * Lists every application in the ambient realm, most recently seen first.
 *
 * @returns the views
 */
function list() {
  log.debug("Entering list().");
  const kept = listing();
  if (!kept) {
    log.debug("Leaving list().");
    return [];
  }
  const rows = kept.items.map(viewOfItem);
  log.debug("Leaving list().");
  return rows;
}

// ---------------------------------------------------------------------------
// THE APPLICATIONS NAMING A POLICY (#1148 for the authentication policy,
// generalised by #1235, rule 3cx): what refuses a named policy's delete and
// what Directory > Policies lists beside it. Every attribute by which an
// application names a policy of some kind is a row of POLICY_REFERENCES, and
// the kept listing indexes it (`byPolicyReference`), so a question costs the
// applications that name the policy rather than a walk of every one.
// Compared lower-case, as every kind names a policy.
//
// A KIND ADOPTING A REFERENCE adds its attribute here, a declaration above,
// an `editable` row, an ATTRIBUTE_CHOICES source and a CHOICES_CHECKED_HERE
// entry — `appPasskeyPolicy`'s five lines.
// ---------------------------------------------------------------------------
/**
 * Lists the applications whose policy-reference attribute names a policy,
 * in the ambient realm, in `list()`'s order.
 *
 * @param attribute - the reference attribute, one of POLICY_REFERENCES
 * @param name - the policy's name
 * @returns the applications' identifiers
 */
function applicationsNamingPolicy(attribute, name) {
  log.debug("Entering applicationsNamingPolicy(). " + attribute);
  const wanted = String(name == null ? '' : name).trim().toLowerCase();
  if (!wanted || POLICY_REFERENCES.indexOf(attribute) < 0) {
    log.debug("Leaving applicationsNamingPolicy(). Not a question.");
    return [];
  }
  const out = lookedUp('byPolicyReference', wanted, attribute)
    .map(function (row) {
      return row.identifier;
    });
  log.debug("Leaving applicationsNamingPolicy(). " + out.length + ".");
  return out;
}

/**
 * Lists the applications whose `appAuthnPolicy` names an authentication
 * policy, in the ambient realm (#1148).
 *
 * @param name - the policy's name
 * @returns the applications' identifiers
 */
function applicationsNamingAuthnPolicy(name) {
  log.debug("Entering applicationsNamingAuthnPolicy().");
  const out = applicationsNamingPolicy('appAuthnPolicy', name);
  log.debug("Leaving applicationsNamingAuthnPolicy(). " + out.length + ".");
  return out;
}

// Every application's `appOwner` values, read off the kept listing with no
// view built (#759): `ownership.ownsAnything()` asks it on every scope
// decision, and read the owners out of `list()`, a view of every
// application, to find them. Strings, in `list()`'s order, one list per
// application that names an owner.
/**
 * Returns the owners every application in the ambient realm names.
 *
 * @returns one list of owner values per application that has any
 */
function ownerValues() {
  log.debug("Entering ownerValues().");
  const kept = listing();
  if (!kept) {
    log.debug("Leaving ownerValues(). No store.");
    return [];
  }
  const out = [];
  kept.items.forEach(function (item) {
    const owners = valuesOf(item.record.fields.appOwner).map(String);
    if (owners.length) {
      out.push(owners);
    }
  });
  log.debug("Leaving ownerValues(). " + out.length);
  return out;
}

// The applications carrying one value, as views, in `list()`'s order — what
// the lookups below used to get by filtering the whole of `list()`.
function lookedUp(mapName, wanted, attribute) {
  log.debug("Entering lookedUp(). " + mapName);
  const kept = listing();
  if (!kept) {
    log.debug("Leaving lookedUp(). No store.");
    return [];
  }
  const map = attribute ? kept[mapName][attribute] : kept[mapName];
  const found = (map.get(wanted) || []).map(viewOfItem);
  log.debug("Leaving lookedUp(). " + found.length + ".");
  return found;
}

// ---------------------------------------------------------------------------
// THE PER-APPLICATION SETTING OVERRIDE, added 2026-08-27.
//
// `settingFor('urn:sp', 'saml2.signAssertion', config)` answers what THAT
// application should get: the value on its entry if it carries one, and the
// setting's own value if it does not. It is the whole of what makes the ten
// `saml2*`/`saml11*` attributes above mean anything — and every override row
// added since, in the OAuth, WS-Federation and group-claim groups.
//
// THREE PROPERTIES WORTH KNOWING BEFORE CHANGING IT.
//
// **The attribute is found from the SCHEMA, not from a second table.** Each
// override row carries `overrides: '<setting key>'`, and this scans for it. A
// map here from key to attribute name would be the second place that mapping
// lived, and the first thing to disagree with the schema when somebody added an
// eleventh.
//
// **`config` is PASSED IN.** This module requires `config.js` itself by now
// (see the header), so the parameter no longer keeps its require list short;
// what it still does is keep this function testable with a stub, which is how
// the bounds behaviour below was checked.
//
// **A value that will not parse is IGNORED and logged, never thrown.** An
// `ldapmodify` can put "yes" on `saml2SignAssertion`, and an identity provider
// that stopped issuing because of it would be a service that stopped answering.
// The setting's own value is used and the log names the entry, the attribute
// and the reason, which is the only way somebody finds out that the exception
// they typed is not in force.
// THE LARGEST VALUE a per-application setting takes across this realm's
// entries, or the setting's own value when no entry overrides it higher —
// for a question about EVERY client at once, such as how long the longest
// token a key signed can live (`common/signing_rotation.ts`, #42).
/**
 * Returns the largest value a per-application setting takes across the realm's
 * entries, or the setting's own when no entry overrides it higher.
 *
 * @param settingKey - the setting's key
 * @param config - the settings module
 * @returns the largest value
 */
function largestSetting(settingKey, config) {
  log.debug("Entering largestSetting(). setting=" + settingKey);
  let most = Number(config.value(settingKey)) || 0;
  if (!OVERRIDE_ATTRIBUTES[settingKey]) {
    log.debug("Leaving largestSetting(). Not per-application.");
    return most;
  }
  list().forEach(function (record) {
    const v = Number(settingFor(record.identifier, settingKey, config)) || 0;
    if (v > most) {
      most = v;
    }
  });
  log.debug("Leaving largestSetting(). " + most);
  return most;
}

// **A DEVELOPMENT-ONLY VALUE IS NOT IN FORCE IN PRODUCT, WHEREVER IT CAME
// FROM** (#181). A setting whose row carries `onlyWhile` —
// `saml2.signAssertion` off, `saml2.keyTransportAlgorithm` `rsa-1_5`, … — is read as `mode.js`
// says: the setting through `valueInForce()`, and an entry's override of it
// through `inForce()`, which answers the row's default in a product realm and
// says so once per setting and attribute (STS-CORE-0106). Checked HERE,
// because every per-application read comes through this function; a check at
// each caller would be the one a new caller forgets. `updateApplication()`
// refuses to write such a value (STS-REG-0193).
/**
 * Returns a setting's value for one application: the entry's override where it
 * holds one, else the setting's own.
 *
 * A development-only value is not in force in product, wherever it came from.
 *
 * @param identifier - the application's identifier
 * @param settingKey - the setting's key
 * @param config - the settings module
 * @returns the value in force
 */
function settingFor(identifier, settingKey, config) {
  log.debug("Entering settingFor(). identifier=" + (identifier || '(none)') +
            ", setting=" + settingKey);
  const fallback = mode.inForce(settingKey, config.value(settingKey),
                                settingKey);
  if (!identifier) {
    log.debug("Leaving settingFor(). No application named; the setting " +
              "decides.");
    return fallback;
  }
  const attribute = OVERRIDE_ATTRIBUTES[settingKey];
  if (!attribute) {
    // Not an overridable setting. Not an error: it is what every caller asking
    // about a setting with no per-application row gets, and the answer is the
    // setting, which is what it would have used anyway.
    log.debug("Leaving settingFor(). " + settingKey +
              " is not per-application.");
    return fallback;
  }
  const record = get(identifier);
  if (!record) {
    log.debug("Leaving settingFor(). No entry for it; the setting decides.");
    return fallback;
  }
  const raw = valuesOf(record.fields[attribute])[0];
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    log.debug("Leaving settingFor(). Nothing on the entry; the setting " +
              "decides.");
    return fallback;
  }
  const parsed = config.parseAs(settingKey, raw);
  if (!parsed.ok) {
    log.warn(errorCodes.tag('STS-REG-0025') +
             'applications: ' + identifier + ' carries ' + attribute + '="' +
             raw +
             '", which is not usable — ' + parsed.problem + '. The ' +
                 'service-wide ' +
             settingKey + ' is being used instead. Fix the attribute or ' +
             'remove it; nothing here refuses an assertion over it.');
    log.debug("Leaving settingFor(). Unusable; the setting decides.");
    return fallback;
  }
  log.debug("Leaving settingFor(). " + identifier + " overrides " + settingKey +
            ".");
  return mode.inForce(settingKey, parsed.value, attribute);
}

// Which attribute overrides which setting, built ONCE from the schema rows'
// own `overrides` member. Built rather than written so that adding an
// eleventh override is a row in SCHEMA and nothing else.
const OVERRIDE_ATTRIBUTES = {};
SCHEMA.attributes.forEach(function (attribute) {
  if (attribute.overrides) {
    OVERRIDE_ATTRIBUTES[attribute.overrides] = attribute.name;
  }
});

// The reverse, for a page that has an application and wants to know which of
// its settings it is answering for. Both directions come off the one table.
/**
 * Lists the settings an application entry may override, each with the attribute
 * that holds the override.
 *
 * @returns the setting and attribute pairs
 */
function overridableSettings() {
  log.debug("Entering overridableSettings().");
  log.debug("Leaving overridableSettings().");
  return Object.keys(OVERRIDE_ATTRIBUTES).map(function (key) {
    return { setting: key, attribute: OVERRIDE_ATTRIBUTES[key] };
  });
}

// ---------------------------------------------------------------------------
// THE HOSTED SURFACES' OWN SESSION BOUNDS (#825).
//
// The console, the portal and the reports application share one browser
// sign-on session. Raising authn.sessionLifetimeS, oauth2.refreshTokenTtlS
// or oauth2.refreshIdleSeconds would otherwise lengthen all three. Each
// carries its own maximum authentication age, refresh lifetime and refresh
// idle, and the value in force is the SHORTER of that positive number and
// the matching positive realm limit. 0 means no limit from that side.
//
// The shorter-of applies ONLY to these three, and only at enforcement.
// settingFor() is unchanged, so an ordinary client follows the realm, and
// largestSetting() and the refresh-family revocation window keep the
// client's own stored lifetime. The debugger is a hosted surface and is
// not in this list: sessions-1m replaces its settings on purpose.
//
// An absent, unparseable or non-positive stored value uses the SHIPPED
// number rather than the realm, so a raised realm cannot lengthen these
// three in the window before the next start fills an empty attribute.
// A stored positive number is kept, then shortened by the cap. Clearing
// or storing 0 is refused at updateApplication(); fill-if-absent restores
// a value removed outside that door. The bound is not on
// /admin/token-lifetimes.
// ---------------------------------------------------------------------------
const HOSTED_SESSION_CLIENTS = Object.freeze([
  'sts-admin-console', 'sts-user-portal', 'sts-report']);

// Reports uses the console's numbers: it is an administrative surface
// (REPORT_USE / REPORT_ADMIN). The portal is a person's own day.
const HOSTED_SESSION_BOUNDS = Object.freeze({
  'sts-admin-console': Object.freeze({
    oauthMaxAuthAgeS: '3600',
    oauthRefreshTokenTtlS: '3600',
    oauthRefreshIdleSeconds: '900'
  }),
  'sts-user-portal': Object.freeze({
    oauthMaxAuthAgeS: '28800',
    oauthRefreshTokenTtlS: '28800',
    oauthRefreshIdleSeconds: '3600'
  }),
  'sts-report': Object.freeze({
    oauthMaxAuthAgeS: '3600',
    oauthRefreshTokenTtlS: '3600',
    oauthRefreshIdleSeconds: '900'
  })
});

const HOSTED_BOUND_ATTRIBUTES = Object.freeze({
  oauthMaxAuthAgeS: 'oauth2.maxAuthAgeS',
  oauthRefreshTokenTtlS: 'oauth2.refreshTokenTtlS',
  oauthRefreshIdleSeconds: 'oauth2.refreshIdleSeconds'
});

// The maximum authentication age is capped by the sign-on session's
// lifetime, which is not the setting the attribute overrides. The other
// two are capped by the setting itself.
const HOSTED_REALM_CAP = Object.freeze({
  'oauth2.maxAuthAgeS': 'authn.sessionLifetimeS',
  'oauth2.refreshTokenTtlS': 'oauth2.refreshTokenTtlS',
  'oauth2.refreshIdleSeconds': 'oauth2.refreshIdleSeconds'
});

/**
 * Whether this identifier is the console, the portal or the reports
 * application.
 *
 * @param identifier - the application's identifier
 * @returns whether it keeps a hosted session bound
 */
function isHostedSessionClient(identifier) {
  log.debug("Entering isHostedSessionClient().");
  const yes = HOSTED_SESSION_CLIENTS.indexOf(String(identifier || '')) >= 0;
  log.debug("Leaving isHostedSessionClient(). " + yes + ".");
  return yes;
}

/**
 * Whether the attribute is one of the three hosted session bounds.
 *
 * @param name - the attribute
 * @returns whether a hosted client refuses to clear it
 */
function hostedBoundAttribute(name) {
  log.debug("Entering hostedBoundAttribute().");
  const yes = Object.prototype.hasOwnProperty.call(HOSTED_BOUND_ATTRIBUTES,
                                                    String(name || ''));
  log.debug("Leaving hostedBoundAttribute(). " + yes + ".");
  return yes;
}

/**
 * A positive finite limit, or null when the number adds no limit.
 *
 * @param value - the candidate
 * @returns the number, or null
 */
function positiveLimit(value) {
  log.debug("Entering positiveLimit().");
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) {
    log.debug("Leaving positiveLimit(). Unlimited.");
    return null;
  }
  log.debug("Leaving positiveLimit(). " + n + ".");
  return n;
}

/**
 * The shorter of two limits. A non-positive side is unlimited. Both
 * unlimited answers 0, which is what the settings use for "no limit".
 *
 * @param left - one limit
 * @param right - the other
 * @returns the shorter positive limit, or 0
 */
function shorterLimit(left, right) {
  log.debug("Entering shorterLimit().");
  const a = positiveLimit(left);
  const b = positiveLimit(right);
  let out = 0;
  if (a !== null && b !== null) {
    out = Math.min(a, b);
  } else if (a !== null) {
    out = a;
  } else if (b !== null) {
    out = b;
  }
  log.debug("Leaving shorterLimit(). " + out + ".");
  return out;
}

/**
 * The value in force for one client. The three hosted surfaces take the
 * shorter of their own positive bound and the realm cap; every other
 * client is settingFor().
 *
 * @param identifier - the application's identifier
 * @param settingKey - the setting
 * @param settings - the settings module
 * @returns the value in force
 */
function hostedEffective(identifier, settingKey, settings) {
  log.debug("Entering hostedEffective(). identifier=" +
            (identifier || '(none)') + ", setting=" + settingKey);
  const use = settings || config;
  if (!isHostedSessionClient(identifier) ||
      !Object.prototype.hasOwnProperty.call(HOSTED_REALM_CAP, settingKey)) {
    const plain = settingFor(identifier, settingKey, use);
    log.debug("Leaving hostedEffective(). The setting decides.");
    return plain;
  }
  const attribute = OVERRIDE_ATTRIBUTES[settingKey];
  const record = get(identifier);
  const raw = record ? valuesOf(record.fields[attribute])[0] : undefined;
  let base = null;
  if (raw !== undefined && String(raw).trim() !== '') {
    const parsed = use.parseAs(settingKey, raw);
    if (parsed.ok) {
      base = positiveLimit(parsed.value);
    }
  }
  if (base === null) {
    const shipped = HOSTED_SESSION_BOUNDS[String(identifier)][attribute];
    const parsedShip = use.parseAs(settingKey, shipped);
    base = parsedShip.ok ? positiveLimit(parsedShip.value)
                          : positiveLimit(shipped);
  }
  const cap = use.value(HOSTED_REALM_CAP[settingKey]);
  const out = shorterLimit(base, cap);
  log.debug("Leaving hostedEffective(). " + out + ".");
  return out;
}

/**
 * Folds a hosted or realm maximum authentication age into a step-up
 * requirement. Does not mutate the requirement it was given.
 *
 * @param clientId - the client
 * @param requirement - requirementOf()'s answer
 * @param settings - the settings module
 * @returns a requirement whose maxAge is the shorter bound, when there is one
 */
function applyClientMaxAge(clientId, requirement, settings) {
  log.debug("Entering applyClientMaxAge().");
  const need = requirement || {};
  const acrValues = Array.isArray(need.acrValues) ? need.acrValues : [];
  const copy = {
    acrValues: acrValues,
    maxAge: need.maxAge === undefined ? null : need.maxAge,
    present: !!need.present
  };
  const bound = positiveLimit(hostedEffective(clientId,
    'oauth2.maxAuthAgeS', settings || config));
  if (bound === null) {
    log.debug("Leaving applyClientMaxAge(). No bound.");
    return copy;
  }
  const asked = copy.maxAge === null || copy.maxAge === undefined
    ? null : Number(copy.maxAge);
  copy.maxAge = asked === null || !Number.isFinite(asked)
    ? bound : Math.min(asked, bound);
  copy.present = acrValues.length > 0 || copy.maxAge !== null;
  log.debug("Leaving applyClientMaxAge(). maxAge=" + copy.maxAge + ".");
  return copy;
}

/**
 * Whether a save said it meant to change a hosted session bound.
 *
 * @param value - the confirm member
 * @returns whether it is true, "true", "on" or "1"
 */
function confirmAsked(value) {
  log.debug("Entering confirmAsked().");
  if (value === true) {
    log.debug("Leaving confirmAsked(). Yes.");
    return true;
  }
  const text = String(value === undefined || value === null ? '' : value);
  const yes = text === 'true' || text === 'on' || text === '1';
  log.debug("Leaving confirmAsked(). " + yes + ".");
  return yes;
}

/**
 * The refusal for clearing or changing a hosted session bound, or null
 * when the write may proceed. A non-positive or unusable value is refused
 * before a missing confirmation, so a confirmed clear still says why.
 *
 * @param identifier - the application
 * @param attribute - the attribute
 * @param value - the value being stored
 * @param confirm - the save's confirm member
 * @param settings - the settings module
 * @returns null, or `{ code, errors }`
 */
function hostedSessionBoundRefusal(identifier, attribute, value, confirm,
                                   settings) {
  log.debug("Entering hostedSessionBoundRefusal().");
  if (!isHostedSessionClient(identifier) ||
      !hostedBoundAttribute(attribute)) {
    log.debug("Leaving hostedSessionBoundRefusal(). Not a hosted bound.");
    return null;
  }
  const settingKey = HOSTED_BOUND_ATTRIBUTES[attribute];
  const text = String(value == null ? '' : value).trim();
  const use = settings || config;
  const parsed = text ? use.parseAs(settingKey, text) : { ok: false };
  if (!text || !parsed.ok || positiveLimit(parsed.value) === null) {
    log.debug("Leaving hostedSessionBoundRefusal(). Not a positive bound.");
    return {
      code: 'STS-REG-0369',
      errors: ['"' + attribute + '" is this application\'s own session ' +
               'bound. It cannot be cleared, and 0 is refused: either ' +
               'would let a longer realm setting lengthen the admin ' +
               'console, the user portal or the reports application. ' +
               'Store a positive number of seconds.']
    };
  }
  if (!confirmAsked(confirm)) {
    log.debug("Leaving hostedSessionBoundRefusal(). Not confirmed.");
    return {
      code: 'STS-REG-0368',
      errors: ['"' + attribute + '" is this application\'s own session ' +
               'bound. Changing it needs confirm set to true, so a save ' +
               'that did not mean to change the bound is refused and ' +
               'nothing is written.']
    };
  }
  log.debug("Leaving hostedSessionBoundRefusal(). Accepted.");
  return null;
}

// ---------------------------------------------------------------------------
// THE INSTANT A GLOBAL CONSENT WAS WITHDRAWN (#172), written by
// `common/consent.ts`'s `revokeGlobal()` and by nothing else — the schema row
// above says why it is not editable. `stamp` is the register's, so this
// module knows nothing about its grammar beyond "a value per scope, the scope
// after the first space". Returns whether it was written.
// ---------------------------------------------------------------------------
/**
 * Records the instant a global consent for a scope was withdrawn; written by
 * `consent.ts`'s `revokeGlobal()` alone.
 *
 * @param identifier - the application's identifier
 * @param scope - the scope
 * @param stamp - the consent register's value for it
 * @returns whether it was written
 */
function noteGlobalConsentWithdrawn(identifier, scope, stamp) {
  log.debug("Entering noteGlobalConsentWithdrawn(). identifier=" +
            identifier);
  const loaded = load(String(identifier || ''));
  const leaf = String(scope || '').trim();
  if (!loaded.known || !leaf || !stamp) {
    log.debug("Leaving noteGlobalConsentWithdrawn(). No entry or no scope.");
    return false;
  }
  const record = loaded.record;
  const name = 'oauthGlobalConsentWithdrawn';
  const kept = (record.fields[name] || []).filter(function (one) {
    const text = String(one);
    return text.slice(text.indexOf(' ') + 1) !== leaf;
  });
  record.fields[name] = kept;
  setField(record, name, String(stamp) + ' ' + leaf);
  const saved = save(record);
  log.debug("Leaving noteGlobalConsentWithdrawn(). saved=" + saved);
  return saved;
}

// ---------------------------------------------------------------------------
// AN APPLICATION'S OWNERS (#604, rcbj: "Go ahead and [add] the owner pattern
// to a new tab under Directory->Applications->Application"). The group's and
// the role's rules: each owner a PERSON or a GROUP of this realm, resolved by
// the directory's `resolveOwner` (the service account's resolver); one that
// names nobody is refused when added and reported, never dropped, when it is
// deleted since; at most MAX_OWNERS. Written onto `appOwner` with
// noteGlobalConsentWithdrawn()'s load-and-save, and quietly: an owner is not
// a credential. AN OWNER GRANTS NOTHING.
// ---------------------------------------------------------------------------
/** The most owners an application may name; for more, name a group. */
const MAX_OWNERS = 25;

function ownerLower(dn) {
  log.debug("Entering ownerLower().");
  log.debug("Leaving ownerLower().");
  return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',');
}

/**
 * Describes an application's owners, each resolved to a person or a group
 * of this realm, or `kind: ''` where it names nobody now.
 *
 * @param source - a view, a record, or the identifier
 * @returns `[{ dn, kind, name, present }]`, in the order the entry holds them
 */
function ownersOf(source) {
  log.debug("Entering ownersOf().");
  let fields = source && typeof source === 'object'
    ? (source.fields || {}) : null;
  if (!fields) {
    const loaded = load(String(source || ''));
    fields = loaded.known ? loaded.record.fields : {};
  }
  const resolve = directory && typeof directory.resolveOwner === 'function'
    ? directory.resolveOwner : null;
  const out = valuesOf(fields.appOwner).map(function (dn) {
    const found = resolve ? resolve(dn) : { kind: '', dn: '', name: '' };
    return { dn: found.kind ? found.dn : dn, kind: found.kind || '',
             name: found.name || '', present: !!found.kind };
  });
  log.debug("Leaving ownersOf(). " + out.length);
  return out;
}

/**
 * Adds one owner to an application, writing at once (#604). An owner
 * already listed answers ok with `changed: false`.
 *
 * @param identifier - the application's identifier
 * @param owner - a person (username, DN or `urn:uuid:` subject) or a group
 *   (cn or DN) of this realm
 * @returns `{ ok: true, changed, application, owner, owners, message }`, or
 *   `{ ok: false, errors }` carrying an error code
 */
function addOwner(identifier, owner) {
  log.debug("Entering addOwner(). identifier=" + identifier);
  const loaded = load(String(identifier || ''));
  if (!loaded.known) {
    log.debug("Leaving addOwner(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
             '"' + identifier + '".'] }, 'STS-REG-0353');
  }
  const wanted = String(owner == null ? '' : owner).trim();
  if (!wanted) {
    log.debug("Leaving addOwner(). No owner.");
    return errorCodes.mark({ ok: false, errors: ['Who? Send `owner` with a ' +
             'person (a username or DN) or a group (its cn or DN) of this ' +
             'realm.'] }, 'STS-REG-0354');
  }
  const resolve = directory && typeof directory.resolveOwner === 'function'
    ? directory.resolveOwner : null;
  const resolved = resolve ? resolve(wanted) : { kind: '' };
  if (!resolved.kind) {
    log.debug("Leaving addOwner(). Names nobody.");
    return errorCodes.mark({ ok: false, errors: ['"' + wanted.slice(0, 128) +
             '" names no person and no group in this realm. An owner ' +
             'answers for the application, so it must name somebody.'] },
             'STS-REG-0355');
  }
  const record = loaded.record;
  const before = ownersOf(record);
  const values = valuesOf(record.fields.appOwner);
  if (values.some(function (dn) {
    return ownerLower(dn) === ownerLower(resolved.dn);
  })) {
    log.debug("Leaving addOwner(). Already an owner.");
    return { ok: true, changed: false, application: record.identifier,
             owner: resolved.dn, owners: before,
             message: (resolved.name || resolved.dn) + ' was already an ' +
                      'owner of ' + record.identifier + '.' };
  }
  if (values.length >= MAX_OWNERS) {
    log.debug("Leaving addOwner(). Too many.");
    return errorCodes.mark({ ok: false, errors: [record.identifier +
             ' already names ' + values.length + ' owners, the most an ' +
             'application may name (' + MAX_OWNERS + '). Name a group of ' +
             'them instead.'] }, 'STS-REG-0356');
  }
  record.fields.appOwner = values.concat([resolved.dn]);
  if (!save(record, { quiet: true })) {
    log.debug("Leaving addOwner(). Not written.");
    return errorCodes.mark({ ok: false, errors: ['The owner could not be ' +
             'written onto ' + record.identifier + '.'] }, 'STS-REG-0358');
  }
  log.debug("Leaving addOwner(). Added.");
  return { ok: true, changed: true, application: record.identifier,
           owner: resolved.dn, owners: ownersOf(record.identifier),
           message: (resolved.name || resolved.dn) + ' is now an owner of ' +
                    record.identifier + '.' };
}

/**
 * Takes one owner off an application, writing at once (#604). Refused for a
 * value it does not list; the last owner may go.
 *
 * @param identifier - the application's identifier
 * @param owner - the owner's DN, as the application lists it
 * @returns `{ ok: true, changed: true, application, owner, owners, message }`,
 *   or `{ ok: false, errors }` carrying an error code
 */
function removeOwner(identifier, owner) {
  log.debug("Entering removeOwner(). identifier=" + identifier);
  const loaded = load(String(identifier || ''));
  if (!loaded.known) {
    log.debug("Leaving removeOwner(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
             '"' + identifier + '".'] }, 'STS-REG-0353');
  }
  const record = loaded.record;
  const wanted = String(owner == null ? '' : owner).trim();
  const values = valuesOf(record.fields.appOwner);
  const kept = values.filter(function (dn) {
    return ownerLower(dn) !== ownerLower(wanted);
  });
  if (!wanted || kept.length === values.length) {
    log.debug("Leaving removeOwner(). Not an owner.");
    return errorCodes.mark({ ok: false, errors: ['"' + wanted.slice(0, 128) +
             '" is not one of ' + record.identifier + '\'s owners.'] },
             'STS-REG-0357');
  }
  record.fields.appOwner = kept;
  if (!save(record, { quiet: true })) {
    log.debug("Leaving removeOwner(). Not written.");
    return errorCodes.mark({ ok: false, errors: ['The owners could not be ' +
             'written onto ' + record.identifier + '.'] }, 'STS-REG-0358');
  }
  log.debug("Leaving removeOwner(). Removed.");
  return { ok: true, changed: true, application: record.identifier,
           owner: wanted, owners: ownersOf(record.identifier),
           message: wanted + ' is no longer an owner of ' +
                    record.identifier + '.' };
}

// ---------------------------------------------------------------------------
// A DELETED OWNER OWNS NOTHING; A RENAMED ONE STILL OWNS IT (2026-11-13,
// #1612's review). `appOwner` holds the DNs of people and groups, and under
// #607 an owner is issued owner:write. A person deleted and made again at
// the same DN was an owner of every application the first one owned, so the
// directory's delete of a person or a group calls forgetOwner(), and its
// rename renameOwner(). The applications are found off the kept listing
// (`ownerValues()`'s source), not by a view of each, and each one named is
// written as removeOwner() writes it. Returns the identifiers changed, for
// the caller's audit row.
// ---------------------------------------------------------------------------
function replaceOwner(from, to) {
  log.debug("Entering replaceOwner().");
  const was = ownerLower(String(from || '').trim());
  const now = String(to || '').trim();
  const kept = listing();
  if (!was || was === ownerLower(now) || !kept) {
    log.debug("Leaving replaceOwner(). Nothing to change.");
    return [];
  }
  const named = [];
  kept.items.forEach(function (item) {
    if (valuesOf(item.record.fields.appOwner).some(function (one) {
      return ownerLower(String(one).trim()) === was;
    })) {
      named.push(item.record.identifier);
    }
  });
  const changed = [];
  named.forEach(function (identifier) {
    const loaded = load(identifier);
    if (!loaded.known) {
      return;
    }
    const record = loaded.record;
    const owners = [];
    valuesOf(record.fields.appOwner).forEach(function (one) {
      const value = ownerLower(String(one).trim()) === was ? now : String(one);
      if (value && !owners.some(function (other) {
        return ownerLower(other) === ownerLower(value);
      })) {
        owners.push(value);
      }
    });
    record.fields.appOwner = owners;
    if (save(record, { quiet: true })) {
      changed.push(identifier);
    } else {
      // The old DN stays on the application; the line names both, so an
      // administrator can take it off by hand (remove-owner).
      log.error(errorCodes.tag('STS-ADMIN-0922') + 'applications: could ' +
                'not ' + (now ? 'move the owner ' + from + ' to ' + now +
                                ' on'
                              : 'take the deleted owner ' + from + ' off') +
                ' ' + identifier + '.');
    }
  });
  log.debug("Leaving replaceOwner(). " + changed.length + " application(s).");
  return changed;
}

/**
 * Takes a deleted person's or group's DN off the owners of every application
 * in the ambient realm.
 *
 * @param dn - the deleted entry's DN
 * @returns the identifiers of the applications it was taken off
 */
function forgetOwner(dn) {
  log.debug("Entering forgetOwner().");
  const changed = replaceOwner(dn, '');
  log.debug("Leaving forgetOwner(). " + changed.length);
  return changed;
}

/**
 * Moves a renamed person's or group's DN on the owners of every application
 * in the ambient realm.
 *
 * @param from - the DN it had
 * @param to - the DN it has now
 * @returns the identifiers of the applications changed
 */
function renameOwner(from, to) {
  log.debug("Entering renameOwner().");
  const changed = String(to || '').trim() ? replaceOwner(from, to) : [];
  log.debug("Leaving renameOwner(). " + changed.length);
  return changed;
}

/**
 * Tells whether an application is closed to its owners (#607).
 *
 * @param identifier - the application's identifier
 * @returns true where `stsOwnerProtected` is TRUE on its entry
 */
function ownerProtected(identifier) {
  log.debug("Entering ownerProtected().");
  const loaded = load(String(identifier || ''));
  const answer = loaded.known &&
    String(valuesOf(loaded.record.fields.stsOwnerProtected)[0] || '')
      .toUpperCase() === 'TRUE';
  log.debug("Leaving ownerProtected().");
  return answer;
}

/**
 * Marks an application closed to its owners, or opens it again (#607,
 * rcbj's decision 4), writing at once.
 *
 * @param identifier - the application's identifier
 * @param flag - true closes it to its owners
 * @returns `{ ok: true, changed, application, ownerProtected }`, or
 *   `{ ok: false, errors }` carrying an error code
 */
function setOwnerProtected(identifier, flag) {
  log.debug("Entering setOwnerProtected().");
  const loaded = load(String(identifier || ''));
  if (!loaded.known) {
    log.debug("Leaving setOwnerProtected(). No such application.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
             '"' + identifier + '".'] }, 'STS-REG-0353');
  }
  const record = loaded.record;
  const wanted = flag === true;
  if (ownerProtected(record.identifier) === wanted) {
    log.debug("Leaving setOwnerProtected(). Unchanged.");
    return { ok: true, changed: false, application: record.identifier,
             ownerProtected: wanted };
  }
  record.fields.stsOwnerProtected = wanted ? ['TRUE'] : [];
  if (!save(record, { quiet: true })) {
    log.debug("Leaving setOwnerProtected(). Not written.");
    return errorCodes.mark({ ok: false, errors: ['The mark could not be ' +
             'written onto ' + record.identifier + '.'] }, 'STS-REG-0358');
  }
  log.debug("Leaving setOwnerProtected(). Written.");
  return { ok: true, changed: true, application: record.identifier,
           ownerProtected: wanted };
}

// THIS SERVICE'S OWN APPLICATIONS' IDENTIFIERS (#607), which the
// access-control policy's owner rule closes to their owners: the console's,
// the portal's, the management API's and the debugger's clients. Read off
// `internalApplications()` once — its rows mint secrets, so it is not asked
// per decision — because the identifiers are fixed by this file. The same
// list is what a removal is refused against (#1393): one list, not a second
// copy that could drift.
let internalIdentifierList = null;

function ensureInternalIdentifiers() {
  log.debug("Entering ensureInternalIdentifiers().");
  if (!internalIdentifierList) {
    internalIdentifierList = internalApplications().map(function (one) {
      return String(one.identifier);
    });
  }
  log.debug("Leaving ensureInternalIdentifiers().");
  return internalIdentifierList;
}

/**
 * Tells whether an identifier is one of this service's own seeded
 * applications (#607).
 *
 * @param identifier - an application identifier
 * @returns true for a seeded application's identifier
 */
function isInternalIdentifier(identifier) {
  log.debug("Entering isInternalIdentifier().");
  const list = ensureInternalIdentifiers();
  log.debug("Leaving isInternalIdentifier().");
  return list.indexOf(String(identifier || '')) >= 0;
}

/**
 * The seeded applications' identifiers, a copy of the cached list.
 *
 * The directory compares a renamed or stripped entry's DN against each
 * one (#1393). Asking `internalApplications()` again would mint another
 * set of secrets.
 *
 * @returns the identifiers
 */
function internalIdentifiers() {
  log.debug("Entering internalIdentifiers().");
  const list = ensureInternalIdentifiers().slice(0);
  log.debug("Leaving internalIdentifiers().");
  return list;
}

/**
 * The sentence every door says when a seeded application is refused
 * removal (#1393). One sentence, so the console, the management API and
 * an LDAP client say the same thing.
 *
 * @param name - the identifier, or the DN when the identifier is gone
 * @returns the refusal sentence
 */
function protectedApplicationSentence(name) {
  log.debug("Entering protectedApplicationSentence().");
  log.debug("Leaving protectedApplicationSentence().");
  return '"' + name + '" is one of this service\'s own applications, ' +
    'seeded in this realm, and it cannot be removed. Removing it, or ' +
    'renaming it, or taking its identifier off the entry, takes the ' +
    'surface it names offline. Its redirect URIs, secret, scopes and ' +
    'other attributes can still be changed, and withdrawing its dynamic ' +
    'registration leaves the entry.';
}

// THE STAND-IN FOR "THIS ENTRY WAS NOT IN A RESTORED DIRECTORY" (#1393).
// Production reseed never deletes: seedInternalApplications writes an entry
// only where the identifier is free. The debugger seed tests manufacture the
// absence a restored store would have, and they cannot go through
// deleteApplication, which refuses these identifiers. This calls the
// directory slot with absentFromStore so the slot's own refusal — the one
// that stops it being a second operator door — lets this one caller
// through. It is not wired to HTTP, LDAP or the console, it writes no
// application.delete audit, and it refuses an identifier that is not one
// of these.
/**
 * Removes a seeded application's entry so a test can reseed it, as a
 * restored directory that never held the entry would.
 *
 * @param identifier - a seeded application's identifier
 * @returns whether the entry was removed
 */
function absentForReseed(identifier) {
  log.debug("Entering absentForReseed(). identifier=" + identifier);
  const name = String(identifier || '');
  if (!isInternalIdentifier(name)) {
    log.debug("Leaving absentForReseed(). Not a seeded application.");
    return false;
  }
  const backing = store();
  if (!backing || !backing.deleteApplication) {
    log.debug("Leaving absentForReseed(). There is no directory.");
    return false;
  }
  const gone = backing.deleteApplication(name, { absentFromStore: true });
  log.debug("Leaving absentForReseed(). " + (gone ? "Gone." : "Not here."));
  return !!gone;
}

/**
 * Returns one application by its registry identifier.
 *
 * @param identifier - the identifier
 * @returns the view, or null
 */
function get(identifier) {
  log.debug("Entering get().");
  const loaded = load(identifier);
  log.debug("Leaving get().");
  return loaded.known ? view(loaded.record, loaded.entry) : null;
}

// ---------------------------------------------------------------------------
// DELEGATED PERMISSIONS: THE SCHEMA'S HALF OF THE FEATURE.
//
// The MODEL — the register, both directions, the actions and the picture — is
// `common/app_permissions.ts`, and it is a separate file for the reason
// `delegation_map.js` is separate from `delegation.js`: this module owns the
// SCHEMA and therefore owns how a permission is spelled on an entry and how a
// spelling is read back, and that module owns what the two halves MEAN when
// read against each other. What is here is everything a reader of one entry
// needs; what is there is everything that needs two.
//
// Five functions and they are all this module contributes:
//
//   * `permissionIdOf(base, name)` — the concatenation, in ONE place, because
//     a second copy of it in the console and a third at the token endpoint is
//     three chances for `https://example.comwrite`.
//   * `permissionsOf(record)` — the permissions one entry DEFINES.
//   * `forPermission(id)` — which application defines this identifier, the
//     fourth lookup beside forAudience(), forClientId() and forAppliesTo() and
//     built the same way, for the same reason and with the same three
//     disclaimers: it is a LOOKUP and not a permission, it is not case-folded,
//     and it walks the container.
//   * `forPermissionBase(base)` — which application exposes its API under this
//     base URI, the FIFTH lookup. `forPermission()` asked one level up, for a
//     reader holding an ISSUED token: the base is what such a token carries as
//     its `aud`, and none of the four above can turn that back into an entry.
//   * `holdsPermission(clientId, id)` — whether a client has been GRANTED it.
//     Separate from the above because the two answer different questions and
//     collapsing them is how "this permission exists" comes to be read as
//     "this client may have it", which is the whole distinction this feature
//     is about.
// ---------------------------------------------------------------------------

// The one place base and name are joined. A base that does not end in a
// separator gets a `/`, which is what makes `https://example.com` + `write`
// produce `https://example.com/write` rather than one word — see the
// attribute's own row, which says that an ldapmodify is not normalised and
// therefore means exactly what it says.
/**
 * Normalises a permission base URI: a `/` is added unless it ends in a
 * separator.
 *
 * @param value - the base URI
 * @returns the base, or ''
 */
function permissionBaseOf(value) {
  log.debug("Entering permissionBaseOf().");
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    log.debug("Leaving permissionBaseOf().");
    return '';
  }
  log.debug("Leaving permissionBaseOf().");
  return /[/#:]$/.test(text) ? text : text + '/';
}

/**
 * Composes a permission's identifier from its base URI and name.
 *
 * @param base - the base URI
 * @param name - the permission name
 * @returns the identifier, or '' when either is empty
 */
function permissionIdOf(base, name) {
  log.debug("Entering permissionIdOf().");
  const prefix = permissionBaseOf(base);
  const leaf = String(name == null ? '' : name).trim();
  log.debug("Leaving permissionIdOf().");
  return (prefix && leaf) ? prefix + leaf : '';
}

// `write` or `write|Change widgets on somebody's behalf`. The FIRST `|` is the
// delimiter and every later one is part of the description, which is why this
// is an indexOf and not a split — a split would silently drop the tail of a
// description that contained the character, and the value would still look
// right on the entry.
/**
 * Reads one `oauthPermission` value: the name, and a description after the
 * first `|`.
 *
 * @param value - the value
 * @returns the name and description
 */
function parsePermissionValue(value) {
  log.debug("Entering parsePermissionValue().");
  const text = String(value == null ? '' : value);
  const at = text.indexOf('|');
  const name = (at < 0 ? text : text.slice(0, at)).trim();
  const description = at < 0 ? '' : text.slice(at + 1).trim();
  log.debug("Leaving parsePermissionValue().");
  return { name: name, description: description };
}

/**
 * Composes an `oauthPermission` value from a name and a description.
 *
 * @param name - the permission name
 * @param description - its description
 * @returns the value
 */
function permissionValueOf(name, description) {
  log.debug("Entering permissionValueOf().");
  const leaf = String(name == null ? '' : name).trim();
  const what = String(description == null ? '' : description).trim();
  log.debug("Leaving permissionValueOf().");
  return what ? leaf + '|' + what : leaf;
}

// RFC 6749 section 3.3's `scope-token`: %x21 / %x23-5B / %x5D-7E — every
// printable ASCII character except space, double quote and backslash. Checked
// because the name IS what a client sends in a `scope` parameter and what comes
// back on the token's `scope` claim, and a name with a space in it would arrive
// at the token endpoint as two scopes neither of which is a permission.
//
// `|` is refused BEYOND the RFC, because it is this schema's own delimiter and
// a name carrying one could never be read back as the name that was written.
/**
 * Checks a permission name: an RFC 6749 scope token, with no surrounding
 * whitespace and no `|`.
 *
 * @param name - the name
 * @returns the refusal sentence, or ''
 */
function permissionNameProblem(name) {
  log.debug("Entering permissionNameProblem().");
  const text = String(name == null ? '' : name);
  if (!text.trim()) {
    log.debug("Leaving permissionNameProblem().");
    return 'A permission needs a name — the word a client will put in its ' +
           '`scope`, such as `read` or `Widgets.ReadWrite.All`.';
  }
  if (text !== text.trim()) {
    log.debug("Leaving permissionNameProblem().");
    return 'A permission name may not begin or end with whitespace: it is ' +
           'sent as one word in an OAuth `scope` parameter, which is ' +
           'space-delimited.';
  }
  if (text.indexOf('|') >= 0) {
    log.debug("Leaving permissionNameProblem().");
    return 'A permission name may not contain "|". That character separates ' +
           'the name from the description in the `oauthPermission` ' +
           'attribute, so a name carrying one could never be read back as ' +
           'the name that was written — put the text after the first "|" and ' +
           'it becomes the description.';
  }
  if (!/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(text)) {
    log.debug("Leaving permissionNameProblem().");
    return '"' + text + '" is not a legal OAuth scope token. RFC 6749 ' +
           'section 3.3 allows any printable ASCII except space, double ' +
           'quote and backslash, because a scope list is space-delimited — a ' +
           'name outside that set cannot survive the round trip through a ' +
           '`scope` parameter.';
  }
  log.debug("Leaving permissionNameProblem().");
  return '';
}

// AN OPERATOR ERROR CODE IN THE NAME OR THE DESCRIPTION IS REFUSED (#1426).
//
// Both are returned on every page that lists the permission — the register,
// the delegation picture, the directory read — so a code stored in one is
// SENT, which this service never does. A setting's own description is
// allowed to name a code, and a paste of that sentence lands in a permission
// description; the name can be a code too, because `STS-AUTHN-0294` is a
// legal scope token, so `permissionNameProblem()` accepts it. The sentence
// below quotes neither value: a refusal body is scanned raw, and a quoted
// code is the same finding as a stored one. Checked BEFORE
// `permissionNameProblem()`, whose illegal-token sentence quotes the name.
//
// An `ldapmodify` still writes the attribute unchecked, as the schema row
// says. The two doors that do check are the add in `updateApplication()` and
// the create walk, which never reaches that function.
/**
 * Refuses a permission whose name or description contains an operator
 * error code.
 *
 * @param name - the name
 * @param description - the description
 * @returns the refusal sentence, or ''
 */
function permissionOperatorCodeProblem(name, description) {
  log.debug("Entering permissionOperatorCodeProblem().");
  const text = String(name == null ? '' : name) + '\n' +
               String(description == null ? '' : description);
  if (/STS-[A-Z]+-[0-9]{4}/.test(text)) {
    log.debug("Leaving permissionOperatorCodeProblem(). A code.");
    return 'A permission name or description may not contain an operator ' +
           'error code. That value is returned on every page that lists ' +
           'the permission, and a code is recorded rather than sent.';
  }
  log.debug("Leaving permissionOperatorCodeProblem().");
  return '';
}

// ---------------------------------------------------------------------------
// RFC 6749 SECTION 3.3'S `scope-token`, ON ITS OWN, BECAUSE TWO ATTRIBUTES NOW
// NEED IT AND THEY NEED DIFFERENT THINGS AROUND IT.
//
// `permissionNameProblem()` above is this rule PLUS a refusal of `|`, because a
// permission name shares an attribute value with its description. A globally
// consented scope has no delimiter to protect and may legitimately be a whole
// permission identifier, so it gets the RFC's rule and nothing more.
//
// It lives HERE rather than in `common/consent.ts` for the reason the ordering
// rule lives in updateApplication(): this module owns the SCHEMA, so it owns
// what a value of one of its attributes may be, and a second copy of the
// grammar over there would be the thing that eventually disagreed. That module
// calls this one; the dependency already runs in that direction.
// ---------------------------------------------------------------------------
/**
 * Checks a value against RFC 6749 section 3.3's scope-token grammar.
 *
 * @param value - the scope
 * @returns the refusal sentence, or ''
 */
function scopeTokenProblem(value) {
  log.debug("Entering scopeTokenProblem().");
  const text = String(value == null ? '' : value);
  if (!text.trim()) {
    log.debug("Leaving scopeTokenProblem().");
    return 'Which scope? It is the word a client puts in its `scope` ' +
           'parameter — `openid`, `profile`, or a whole delegated permission ' +
           'identifier such as `https://example.com/write`.';
  }
  if (text !== text.trim()) {
    log.debug("Leaving scopeTokenProblem().");
    return 'A scope may not begin or end with whitespace: a `scope` ' +
           'parameter is space-delimited, so the value would arrive at the ' +
           'authorization endpoint as a different word from the one written ' +
           'here and would never match.';
  }
  if (!/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(text)) {
    log.debug("Leaving scopeTokenProblem().");
    return '"' + text + '" is not a legal OAuth scope token. RFC 6749 ' +
           'section 3.3 allows any printable ASCII except space, double ' +
           'quote and backslash, because a scope list is space-delimited. A ' +
           'value outside that set can never match a scope a client asked ' +
           'for, so consenting it would consent nothing.';
  }
  log.debug("Leaving scopeTokenProblem().");
  return '';
}

// A base URI has to be absolute, for the reason RFC 8707 gives about `resource`
// and for one of this feature's own: it becomes the `aud` of an access token,
// and a relative string there is an audience nothing can compare against.
// A FRAGMENT IS ALLOWED where RFC 8707 refuses one, and that is deliberate
// rather than an oversight — this is not a resource indicator, it is a name
// this service concatenates onto, and `https://example.com/api#` is a perfectly
// readable base whose permissions are `https://example.com/api#read`.
/**
 * Checks a permission base URI: it must be absolute.
 *
 * @param value - the base URI
 * @returns the refusal sentence, or '' (also for an empty value)
 */
function permissionBaseProblem(value) {
  log.debug("Entering permissionBaseProblem().");
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    log.debug("Leaving permissionBaseProblem().");
    return '';
  }
  let parsed = null;
  try {
    parsed = new URL(text);
  } catch (e) {
    log.debug("Caught in permissionBaseProblem(): " + ((e && e.message) || e));
    log.debug("Leaving permissionBaseProblem().");
    // Not a URI at all. The message names what was sent rather than the
    // exception, which says only "Invalid URL" and would send somebody looking
    // at their client.
    return '"' + text + '" is not an absolute URI. A permission base is what ' +
           'an access token asking for one of this application\'s ' +
           'permissions is AUDIENCED to, and an audience that is not ' +
           'absolute is one nothing can compare against. Microsoft Entra ID ' +
           'spells this `api://<guid>`; anything absolute works here.';
  }
  if (!parsed.protocol) {
    log.debug("Leaving permissionBaseProblem().");
    return '"' + text + '" has no scheme.';
  }
  log.debug("Leaving permissionBaseProblem().");
  return '';
}

// The permissions ONE ENTRY defines, in the order the attribute holds them.
// Takes a record (what load() returns) or a view (what get() and list()
// return) — both carry `fields`, which is the whole of what this reads, so one
// function serves the pages and the token endpoint rather than two that could
// come to disagree about what a permission is.
/**
 * Returns the permissions one entry defines, in the order the attribute holds
 * them.
 *
 * @param source - a record or a view
 * @returns each permission's name, description, identifier ('' without a base)
 *   and raw value
 */
function permissionsOf(source) {
  log.debug("Entering permissionsOf().");
  const fields = (source && source.fields) || {};
  const base = permissionBaseOf(fields.oauthPermissionBaseUri);
  log.debug("Leaving permissionsOf().");
  return valuesOf(fields.oauthPermission).map(function (value) {
    const parsed = parsePermissionValue(value);
    return {
      name: parsed.name,
      description: parsed.description,
      // EMPTY WHERE THERE IS NO BASE, and that is a state worth carrying rather
      // than hiding: an entry can hold `oauthPermission` with no
      // `oauthPermissionBaseUri` — an ldapmodify can write one without the
      // other, and so can somebody who removed the base afterwards — and a
      // permission with no identifier is one no client can ever ask for. The
      // console says so; a computed id here would invent one.
      id: base ? base + parsed.name : '',
      raw: String(value)
    };
  });
}

// WHICH APPLICATION DEFINES THIS PERMISSION IDENTIFIER, or null.
//
// The fourth lookup in this module, and it is the same shape as the three
// further down (forAudience(), forClientId(), forAppliesTo()) for the same
// reasons — it walks the container, it is not case-folded, and it
// REFUSES NOTHING. What it adds over them is that the answer names two things:
// the application AND which of its permissions was matched, because the caller
// needs both (the base becomes the audience, the name becomes the scope) and a
// caller that had to re-derive the second from the first would be the second
// place `base + name` was taken apart.
//
// The match is EXACT against the composed identifier rather than a prefix test
// on the base. A prefix test would match `https://example.com/write` against a
// base of `https://example.com/` even where no `write` permission was ever
// defined, which is precisely the case this feature exists to distinguish: a
// scope naming a permission that does not exist is an ordinary scope, and
// turning it into an audience would let any client address a token to any
// registered base by inventing a word.
// The sentence a gate naming no defined permission is refused with (#303).
function roleGatedProblem(value) {
  log.debug("Entering roleGatedProblem().");
  log.debug("Leaving roleGatedProblem().");
  return '"' + value + '" is not one of this application\'s own ' +
         'permissions, and only a permission it defines (`oauthPermission`) ' +
         'can be gated by role. Give the NAME, as `oauthPermission` holds it ' +
         '(`write`), not the full identifier.';
}

// IS THIS PERMISSION GATED BY ROLE (#303)? `id` is the full identifier a
// client asks for (base + name). Answers the defining application's lookup
// with `gated`, or null where no application defines the identifier — which
// is an ordinary scope and nothing this relation decides.
/**
 * Says whether a permission is gated by role (#303).
 *
 * @param id - the permission's full identifier (base and name)
 * @returns the defining application's lookup with `gated`, or null when no
 *   application defines it
 */
function roleGatingFor(id) {
  log.debug("Entering roleGatingFor().");
  const found = forPermission(id);
  if (!found) {
    log.debug("Leaving roleGatingFor(). Not an application permission.");
    return null;
  }
  const gated = valuesOf((found.application.fields || {})
    .oauthRoleGatedPermission).indexOf(found.name) >= 0;
  log.debug("Leaving roleGatingFor(). " + gated);
  return Object.assign({ gated: gated }, found);
}

/**
 * Returns the application that defines a permission, matched exactly on its
 * full identifier.
 *
 * @param id - the permission's identifier
 * @returns the application, its identifier, base URI and the permission's name,
 *   description and identifier; or null
 */
function forPermission(id) {
  log.debug("Entering forPermission(). id=" + id);
  const wanted = String(id == null ? '' : id).trim();
  if (!wanted) {
    log.debug("Leaving forPermission(). Nothing was asked for.");
    return null;
  }
  // The first application in `list()`'s order defining it — the Map was built
  // in that order and keeps the first (#352).
  const kept = listing();
  const hit = kept ? kept.byPermission.get(wanted) : null;
  let answer = null;
  if (hit) {
    const row = viewOfItem(hit.item);
    answer = {
      identifier: row.identifier,
      application: row,
      baseUri: permissionBaseOf(row.fields.oauthPermissionBaseUri),
      name: hit.permission.name,
      description: hit.permission.description,
      id: hit.permission.id
    };
  }
  if (!answer) {
    log.debug("Leaving forPermission(). No application defines it.");
    return null;
  }
  log.debug("Leaving forPermission(). " + answer.identifier + " defines " +
            answer.name + ".");
  return answer;
}

// WHICH APPLICATION EXPOSES ITS API UNDER THIS BASE URI, or null.
//
// The FIFTH lookup, and it is `forPermission()` above asked one level up: that
// one takes a whole identifier and answers which application defines it, and
// this one takes the BASE ALONE and answers which application the base belongs
// to. It exists because of what `oauth2.js`'s `audienceScopes()` writes onto a
// token — the base URI becomes the `aud` and the bare names become the `scope`
// — so a reader holding an ISSUED token holds the base and nothing else, and
// the other four lookups cannot turn it back into an application:
// `forAudience()` reads `oauthAudience`, which is a DIFFERENT attribute that a
// resource is under no obligation to have set; `forClientId()` reads a bare
// name; and `forPermission()` needs a name on the end that the reader is trying
// to work out.
//
// `common/user_graph.ts` is the caller and its `permissionsAddressedTo()` says
// what it does with the answer. Doing it there instead would have meant a
// second walk of the container per scope value — one `forPermission()` call per
// name — where this is one walk per audience and then a read of the entry the
// caller already has.
//
// IT NORMALISES BOTH SIDES AND MATCHES EXACTLY OTHERWISE. `permissionBaseOf()`
// is what added the trailing separator when the identifier was composed, so a
// base stored by an `ldapmodify` as `https://example.com` and an `aud` carrying
// `https://example.com/` are the same API and must land on the same entry —
// that is the one difference this lookup has from `forAudience()`, and it is
// not a softening of the rule but the same rule applied to a value THIS module
// composed. It is still not case-folded, for `forAudience()`'s reason.
//
// AN ENTRY WITH NO BASE IS NEVER MATCHED, because `permissionBaseOf('')` is the
// empty string and an empty base would otherwise match every entry that has
// none. That is the state `permissionsOf()`'s `id` comment describes.
/**
 * Returns the application whose permission base URI is a given base, both sides
 * normalised; an entry with no base never matches.
 *
 * @param base - the base URI
 * @returns the view, or null
 */
function forPermissionBase(base) {
  log.debug("Entering forPermissionBase(). base=" + base);
  const wanted = permissionBaseOf(base);
  if (!wanted) {
    log.debug("Leaving forPermissionBase(). Nothing was asked for.");
    return null;
  }
  const found = lookedUp('byPermissionBase', wanted);
  if (!found.length) {
    log.debug("Leaving forPermissionBase(). No application exposes it.");
    return null;
  }
  if (found.length > 1) {
    // Two entries exposing one base is a configuration mistake rather than a
    // state to resolve here — the same sentence forAudience() and forClientId()
    // say about their own attributes, with this consequence: a permission
    // identifier is base + name, so two entries under one base means one string
    // naming two permissions and `forPermission()` answering with whichever it
    // walked into first.
    log.warn(errorCodes.tag('STS-REG-0026') +
             'applications: ' + found.length + ' applications expose their ' +
             'permissions under the base URI "' + wanted + '" (' +
             found.map(function (row) { return row.identifier; }).join(', ') +
             '). A base URI names one API; a permission identifier is that ' +
             'base followed by a name, so two entries under one base are two ' +
             'permissions that cannot be told apart. Remove it from the ' +
             'others.');
  }
  log.debug("Leaving forPermissionBase(). " + found[0].identifier + ".");
  return found[0];
}

// WHETHER A CLIENT HAS BEEN GRANTED A PERMISSION.
//
// The client is named the way a token request names it — by `client_id` — so
// this goes through forClientId() rather than through get(): an application
// created from the console under one name and registered under another answers
// to both, and a lookup by identifier would find the grant on only one of them.
// It falls back to get() for a caller holding the registry identifier itself,
// because those are the same entry in the ordinary case and a caller should not
// have to know which spelling it is holding.
//
// IT IS A QUESTION AND NOT A GATE. Nothing in this module refuses anything for
// its answer; oauth2.ts's permissionRefusal() turns a false into a refusal —
// always in product mode, and in development when
// `oauth2.delegatedPermissionsEnforced` is on (#110).
/**
 * Says whether a client has been granted a permission; a question, not a gate.
 *
 * @param clientId - the client id, or the registry identifier
 * @param id - the permission's identifier
 * @returns true when granted
 */
function holdsPermission(clientId, id) {
  log.debug("Entering holdsPermission().");
  const wanted = String(id == null ? '' : id).trim();
  const who = String(clientId == null ? '' : clientId).trim();
  if (!wanted || !who) {
    log.debug("Leaving holdsPermission(). Nothing was asked for.");
    return false;
  }
  const found = forClientId(who) || get(who);
  if (!found) {
    log.debug("Leaving holdsPermission(). No such client in the registry.");
    return false;
  }
  const held = valuesOf((found.fields || {}).oauthDelegatedPermission)
    .indexOf(wanted) >= 0;
  log.debug("Leaving holdsPermission(). " + (held ? 'held' : 'not held') + ".");
  return held;
}

// ---------------------------------------------------------------------------
// THE SCOPES A CLIENT DECLARED (#110, 2026-09-22): its `oauthAllowedScope`,
// or NULL when it declares none — and the difference between an empty list and
// no list is the whole of what `common/scope_policy.ts` reads it for. A client
// that lists nothing gets the documented default set in product; a client that
// lists something gets exactly that.
//
// Looked up the way holdsPermission() looks a grant up, and for its reason:
// by `client_id` first, because that is what a token names, and then by the
// registry identifier, which is what a GNAP token names (its instanceId is the
// application's identifier). IN THE AMBIENT REALM: a client_id names a client
// in one realm, and the caller runs this inside the realm whose token it is.
//
// A QUESTION AND NOT A GATE, like its neighbour: nothing here refuses.
// ---------------------------------------------------------------------------
/**
 * Returns the scopes a client declared (`oauthAllowedScope`); a question, not a
 * gate.
 *
 * @param clientId - the client id, or the registry identifier
 * @returns the scopes, or null when the client declared none or is unknown
 */
function allowedScopesOf(clientId) {
  log.debug("Entering allowedScopesOf().");
  const who = String(clientId == null ? '' : clientId).trim();
  if (!who) {
    log.debug("Leaving allowedScopesOf(). No client named.");
    return null;
  }
  const found = forClientId(who) || get(who);
  if (!found) {
    log.debug("Leaving allowedScopesOf(). No such client in the registry.");
    return null;
  }
  const held = valuesOf((found.fields || {}).oauthAllowedScope).map(String)
    .map(function (one) { return one.trim(); })
    .filter(function (one) { return !!one; });
  log.debug("Leaving allowedScopesOf(). " +
            (held.length ? held.length + " declared." : "None declared."));
  return held.length ? held : null;
}

// ---------------------------------------------------------------------------
// WHICH APPLICATION ANSWERS TO THIS AUDIENCE, or null.
//
// The first lookup in this module that is not by identifier, and the only
// thing in this service that READS `oauthAudience`. The token endpoint calls
// it when it records a delegation: a client exchanging a token for
// `https://esb1.example.com` has named a resource rather than a client_id, and
// a register that filed the act under the URL would draw a box in
// /admin/delegation/map that nothing else in the picture ever mentions — while
// the application it means is sitting in this registry two rows away.
//
// THREE THINGS IT DELIBERATELY IS NOT.
//
// It is not a PERMISSION. An audience nobody registered returns null and the
// caller records what was asked for, verbatim; nothing is refused, because a
// mock that refused would remove a test case rather than add one. It is not
// CASE-FOLDED or normalised: RFC 8693 leaves an audience as an opaque string
// the authorization server understands, and an audience that differs by a
// character is a different audience — quietly matching `HTTPS://ESB1` to
// `https://esb1` would be this registry deciding a URI comparison rule on the
// caller's behalf. And it does not fall back to the IDENTIFIER:
// `applications.get(audience)` already answers that question, and a lookup that
// tried both would make `audience=esb1` and `audience=https://esb1.example.com`
// indistinguishable in the one place the difference is the point.
//
// It walked the container, a linear read per exchange, until #352: the
// consoles asked it (and its four neighbours) once per ROW, which made a page
// quadratic in the registry. It now reads the Map `listing()` keeps beside the
// parsed entries — built from the directory and thrown away the moment
// anything under ou=applications changes, so it is not a second store, only
// the directory read once per version instead of once per question.
// ---------------------------------------------------------------------------
/**
 * Returns the application whose `oauthAudience` lists a value, matched exactly.
 *
 * @param audience - the audience
 * @returns the view, or null
 */
function forAudience(audience) {
  log.debug("Entering forAudience(). audience=" + audience);
  const wanted = String(audience == null ? '' : audience).trim();
  if (!wanted) {
    log.debug("Leaving forAudience(). Nothing was asked for.");
    return null;
  }
  const found = lookedUp('byAudience', wanted);
  if (!found.length) {
    log.debug("Leaving forAudience(). No application has registered it.");
    return null;
  }
  if (found.length > 1) {
    // Two entries claiming one audience is a configuration mistake rather than
    // a state to resolve here, and the first is as good an answer as any — but
    // it is said out loud, because the consequence is a delegation filed under
    // one of two applications with nothing on the page to say the other exists.
    log.warn(errorCodes.tag('STS-REG-0026') +
             'applications: ' + found.length + ' applications have ' +
             'registered the audience "' + wanted + '" (' +
             found.map(function (row) { return row.identifier; }).join(', ') +
             '). The first is what a token exchange for it will be recorded ' +
             'against. An audience names one resource; remove it from the ' +
             'others.');
  }
  log.debug("Leaving forAudience(). " + found[0].identifier + ".");
  return found[0];
}

// ---------------------------------------------------------------------------
// WHICH APPLICATION ANSWERS TO THIS CLIENT_ID, or null.
//
// The SECOND lookup here that is not by identifier, and it exists because a
// client_id and an identifier are not the same thing even though they are equal
// on almost every entry in this registry: `seen()` files an OAuth client under
// its client_id, so the two agree for anything that turned up on its own — and
// an entry CREATED from the console gets whatever `cn` somebody typed, with the
// client_id in `oauthClientId` beside it. `load()` would find the first and
// miss the second, which is the whole reason this reads the attribute.
//
// It is `forAudience()`'s shape and not `forAudience()` itself, for the reason
// that function's header gives: `oauthAudience` and `oauthClientId` are two
// different registrations and one lookup answering to both would make
// `apigw1` and `https://apigw1.example.com` indistinguishable in the one place
// the difference is the point. The CALLER decides which question it is asking;
// oauth2.js's `audienceScopes()` asks this one, because a scope value is a bare
// name and never a URI.
//
// Same three properties as its neighbour, for the same reasons: it is not a
// permission (an unmatched name returns null and nothing is refused), it is not
// case-folded, and it walks the container rather than keeping an index.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// MAY THIS CLIENT TAKE PART IN NATIVE SSO, AND IN WHICH GROUP? (#130)
// `{ enabled, group }`: enabled only when the flag is TRUE and the group is a
// well-formed name — a flag with no group would be a client in a group of
// one, which the exchange could never use, and saying so here keeps the
// scope from being granted to it at all.
// ---------------------------------------------------------------------------
const NATIVE_SSO_GROUP = /^[A-Za-z0-9._:-]{1,64}$/;

/**
 * Says whether a client may take part in Native SSO, and in which group.
 *
 * @param clientId - the client id
 * @returns `enabled` (the flag is TRUE and the group well formed) and the group
 */
function nativeSsoOf(clientId) {
  log.debug("Entering nativeSsoOf().");
  const who = String(clientId == null ? '' : clientId).trim();
  const found = who ? (forClientId(who) || get(who)) : null;
  const fields = (found && found.fields) || {};
  const flag = String(valuesOf(fields.oauthNativeSso)[0] || '')
    .toUpperCase() === 'TRUE';
  const group = String(valuesOf(fields.oauthNativeSsoGroup)[0] || '').trim();
  const enabled = flag && NATIVE_SSO_GROUP.test(group);
  log.debug("Leaving nativeSsoOf(). " + enabled);
  return { enabled: enabled, group: enabled ? group : '' };
}

// ---------------------------------------------------------------------------
// WHAT FAPI 2.0 HTTP SIGNATURES NEEDS OF A CLIENT (#178): whether it requires
// signed requests of itself, and its entry's fields, from which
// `assertion_grant.keysForParty()` reads the keys it signs with (its jwks, its
// assertion jwks, or its fetched jwks_uri). `known` is false for a client_id
// no entry claims, which has no keys a signature could verify against.
// ---------------------------------------------------------------------------
/**
 * Says whether a client requires signed resource requests of itself, and
 * returns its entry's fields for its keys.
 *
 * @param clientId - the client id
 * @returns `{ known, required, fields }`
 */
function httpSignaturesOf(clientId) {
  log.debug("Entering httpSignaturesOf().");
  const who = String(clientId == null ? '' : clientId).trim();
  const found = who ? (forClientId(who) || get(who)) : null;
  const fields = (found && found.fields) || {};
  const required = String(valuesOf(fields.oauthHttpSignedRequests)[0] || '')
    .toUpperCase() === 'TRUE';
  log.debug("Leaving httpSignaturesOf(). known=" + !!found + ", required=" +
            required);
  return { known: !!found, required: required, fields: fields };
}

// THE `did` CLAIM AGAINST A PAIRWISE SUBJECT (#693): whether the client's
// entry opts in to being told the person's DID although its `sub` is
// pairwise or ephemeral. FALSE for anything but TRUE, and for a client
// nobody registered.
/**
 * Says whether a client opts in to the `did` claim although it uses
 * pairwise or ephemeral subject identifiers (`oauthDidClaimWithPairwise`).
 *
 * @param clientId - the client id
 * @returns true only for TRUE on a known client
 */
function didClaimWithPairwiseOf(clientId) {
  log.debug("Entering didClaimWithPairwiseOf().");
  const who = String(clientId == null ? '' : clientId).trim();
  const found = who ? (forClientId(who) || get(who)) : null;
  const fields = (found && found.fields) || {};
  const on = String(valuesOf(fields.oauthDidClaimWithPairwise)[0] || '')
    .trim().toUpperCase() === 'TRUE';
  log.debug("Leaving didClaimWithPairwiseOf(). " + on);
  return on;
}

// AN API AS A RESOURCE, NEVER A CLIENT (#1139): whether the entry a client_id
// (or registry identifier) names is an `oauth2-resource-server` and NOT an
// OAuth client as well. `oauth-oidc/oauth2.ts` refuses such a client_id at
// every endpoint a client presents itself at, in every mode. An entry
// carrying both kinds is a client that also defines an API, which RFC 9767
// allows a GNAP resource server and nothing here forbids an OAuth one.
/**
 * Says whether a client_id names a resource object that is no client.
 *
 * @param clientId - a client_id or registry identifier
 * @returns true for an `oauth2-resource-server` without `oauth2-client`
 */
function isResourceServer(clientId) {
  log.debug("Entering isResourceServer().");
  const id = String(clientId == null ? '' : clientId).trim();
  if (!id) {
    log.debug("Leaving isResourceServer(). Nothing was asked for.");
    return false;
  }
  const entry = forClientId(id) || get(id);
  const kinds = (entry && entry.kinds) || [];
  const resource = kinds.indexOf('oauth2-resource-server') >= 0 &&
    kinds.indexOf('oauth2-client') < 0;
  log.debug("Leaving isResourceServer(). " + resource);
  return resource;
}

/**
 * Returns the application whose `oauthClientId` lists a value, matched exactly.
 *
 * @param clientId - the client id
 * @returns the view, or null
 */
function forClientId(clientId) {
  log.debug("Entering forClientId(). clientId=" + clientId);
  const wanted = String(clientId == null ? '' : clientId).trim();
  if (!wanted) {
    log.debug("Leaving forClientId(). Nothing was asked for.");
    return null;
  }
  const found = lookedUp('byClientId', wanted);
  if (!found.length) {
    log.debug("Leaving forClientId(). No application has registered it.");
    return null;
  }
  if (found.length > 1) {
    // Two entries claiming one client_id is a configuration mistake rather than
    // a state to resolve here — the same sentence forAudience() says about an
    // audience, and with a sharper consequence: a client_id is what a Token
    // Request authenticates as, so two entries answering to one mean two sets
    // of registration facts for one caller.
    log.warn(errorCodes.tag('STS-REG-0026') +
             'applications: ' + found.length + ' applications have ' +
             'registered the client_id "' + wanted + '" (' +
             found.map(function (row) { return row.identifier; }).join(', ') +
             '). The first is the one anything looking a client up by id ' +
             'will find. A client_id names one client; remove it from the ' +
             'others.');
  }
  log.debug("Leaving forClientId(). " + found[0].identifier + ".");
  return found[0];
}

// EVERY APPLICATION THAT REGISTERS A client_id, in `forClientId()`'s order,
// for a caller that has to choose among them by something the client_id does
// not say. Development's token endpoint files a sighting under the bare
// client_id (`seen()`), so a client_id an administrator put on an entry named
// otherwise — a Kerberos service's `SPN@REALM`, say — is registered twice
// once the client has asked for a token, and which of the two
// `forClientId()` answers is decided by `list()`'s order: the newest
// activity first, at one-second resolution. The token exchange's Kerberos
// output asks this for the one that is a Kerberos service, and until it did
// it named the sighting in the PAC on a second boundary (kerberos_tokens X2).
/**
 * Lists every application whose `oauthClientId` lists a value, matched
 * exactly, in `forClientId()`'s order.
 *
 * @param clientId - the client id
 * @returns the views, possibly none
 */
function everyForClientId(clientId) {
  log.debug("Entering everyForClientId().");
  const wanted = String(clientId == null ? '' : clientId).trim();
  if (!wanted) {
    log.debug("Leaving everyForClientId(). Nothing was asked for.");
    return [];
  }
  const found = lookedUp('byClientId', wanted);
  log.debug("Leaving everyForClientId(). " + found.length + ".");
  return found;
}

// ---------------------------------------------------------------------------
// WHICH APPLICATION ANSWERS TO THIS AppliesTo, or null.
//
// The THIRD lookup here that is not by identifier, and it is the WS-Trust and
// SAML spelling of the question `forAudience()` asks for OAuth. An RST naming
// `https://esb.example.com` in <wsp:AppliesTo> has named a SERVICE, and the
// assertion that comes back carries that string as its <saml:Audience> — so a
// delegation act filed under the URI draws a box on /admin/delegation/map that
// nothing else in the picture ever mentions, while the application it means is
// sitting in this registry two rows away. That is the failure forAudience()'s
// header describes, arriving through a different protocol.
//
// IT READS TWO ATTRIBUTES, IN THIS ORDER, AND THAT IS DELIBERATE. The schema
// keeps `wstrustAppliesTo` and `samlEntityId` apart because they are two
// registrations and not two spellings of one — an application may be a WS-Trust
// relying party and no SAML service provider, or the other way about. But this
// caller has ONE string that is both at once: WS-Trust issues a SAML 2.0
// assertion whose audience IS the AppliesTo, which is why wstrust.js's own
// `seen()` call writes the value into both attributes. So the narrower
// registration is asked first and the SAML one stands in behind it, and the
// caller is told WHICH answered — `matchedAttribute` on the reply — because a
// row saying only "the registry named this application" cannot be checked
// against what somebody actually registered.
//
// THE SAME THREE THINGS IT IS NOT, for the same reasons forAudience() gives:
// not a permission (an AppliesTo nobody registered comes back null and the
// caller records the URI verbatim — nothing is refused, because a mock that
// refused would remove a test case rather than add one), not case-folded (an
// AppliesTo is an opaque string the STS understands, and one that differs by a
// character is a different service), and not a fallback to the IDENTIFIER,
// which `get()` already answers.
// ---------------------------------------------------------------------------
/**
 * Returns the application a WS-Trust or SAML AppliesTo names, by
 * `wstrustAppliesTo` and then `samlEntityId`, matched exactly.
 *
 * @param appliesTo - the AppliesTo
 * @returns the view with the attribute that matched, or null
 */
function forAppliesTo(appliesTo) {
  log.debug("Entering forAppliesTo(). appliesTo=" + appliesTo);
  const wanted = String(appliesTo == null ? '' : appliesTo).trim();
  if (!wanted) {
    log.debug("Leaving forAppliesTo(). Nothing was asked for.");
    return null;
  }
  const attributes = ['wstrustAppliesTo', 'samlEntityId'];
  for (let i = 0; i < attributes.length; i++) {
    const attribute = attributes[i];
    const found = lookedUp('byAppliesTo', wanted, attribute)
        .filter(function (row) {
      // THE ENTRY NAMED BY THE ADDRESS ITSELF IS SKIPPED, and this is the one
      // way this lookup differs from forAudience() in behaviour rather than in
      // wording. Nothing creates an entry named after an OAuth `audience`, but
      // wstrust.js's own seen() files every AppliesTo it accepts as an
      // identifier — writing the address into BOTH of these attributes on the
      // way — so this registry always holds an entry called
      // `https://esb.example.com` a moment after the first request for it, and
      // a lookup that could return that one would answer "the application for
      // this address is the address", which is what the caller already does
      // when nothing is found. Skipping it makes the question the useful one:
      // is there an application, known here by ANOTHER name, that has declared
      // this address? Verified the hard way — without this, a two-hop chain
      // still drew as two halves and the log carried only a duplicate warning.
      return row.identifier !== wanted;
    });
    if (!found.length) {
      continue;
    }
    if (found.length > 1) {
      // Said out loud for the reason its two neighbours say it: the act is
      // filed against one of two applications and nothing on the page says the
      // other exists.
      log.warn(errorCodes.tag('STS-REG-0026') +
               'applications: ' + found.length + ' applications have ' +
               'registered "' + wanted + '" on ' + attribute + ' (' +
               found.map(function (row) { return row.identifier; }).join(', ') +
               '). The first is what a token issued for it will be recorded ' +
               'against. An AppliesTo names one service; remove it from the ' +
               'others.');
    }
    log.debug("Leaving forAppliesTo(). " + found[0].identifier + " via " +
              attribute + ".");
    // A COPY with one member added rather than the row itself: the caller wants
    // to say which registration answered, and mutating what list() handed back
    // would put that member on a record other readers share.
    return Object.assign({}, found[0], { matchedAttribute: attribute });
  }
  log.debug("Leaving forAppliesTo(). No application has registered it.");
  return null;
}

// ---------------------------------------------------------------------------
// WHICH APPLICATION ANSWERS TO THIS KERBEROS SERVICE PRINCIPAL NAME (#493).
//
// The KDC names the service a ticket is for as `service/host@REALM`, which is
// the identifier this registry files a Kerberos service under when it first
// sees one — but an operator may have registered the service under another
// identifier and listed the SPN on `krb5ServicePrincipalName`, so this asks
// that attribute when `get()` answers nothing. Matched exactly, as a ticket's
// sname and realm are.
// ---------------------------------------------------------------------------
/**
 * Returns the application whose `krb5ServicePrincipalName` lists an SPN,
 * matched exactly.
 *
 * @param spn - the service principal name, `service/host@REALM`
 * @returns the view, or null
 */
function forServicePrincipal(spn) {
  log.debug("Entering forServicePrincipal(). spn=" + spn);
  const wanted = String(spn == null ? '' : spn).trim();
  if (!wanted) {
    log.debug("Leaving forServicePrincipal(). Nothing was asked for.");
    return null;
  }
  // ONE ANSWER FOR EVERY KERBEROS READER (#2737). A service principal is
  // resolved by `kerberosServiceOf()` (#2668), the KDC's and the delegation
  // policy's resolution: either spelling, an `SPN@REALM` entry of its own
  // winning, and an SPN two applications list naming NONE of them
  // (STS-REG-0379). This answered the first exact lister, so the PAC's
  // application claims and the dynamic-role eligibility read an application
  // the KDC did not serve — the outcome #2668 refuses.
  if (wanted.indexOf('/') >= 0) {
    const resolved = kerberosServiceOf(wanted);
    log.debug("Leaving forServicePrincipal(). " + (resolved.application
      ? resolved.identifier + " (" + resolved.via + ")" : "None, " +
        resolved.conflicting.length + " conflicting") + ".");
    return resolved.application;
  }
  const found = lookedUp('byServicePrincipal', wanted);
  if (!found.length) {
    log.debug("Leaving forServicePrincipal(). None has registered it.");
    return null;
  }
  if (found.length > 1) {
    log.warn(errorCodes.tag('STS-REG-0026') +
             'applications: ' + found.length + ' applications have ' +
             'registered the name "' + wanted + '" (' +
             found.map(function (row) { return row.identifier; }).join(', ') +
             '). None of them is answered for it; a name names one ' +
             'service, so remove it from all but one.');
    log.debug("Leaving forServicePrincipal(). Claimed twice.");
    return null;
  }
  log.debug("Leaving forServicePrincipal(). " + found[0].identifier + ".");
  return found[0];
}

// ---------------------------------------------------------------------------
// WHICH APPLICATION *IS* THIS KERBEROS SERVICE (#2668, rcbj 2026-12-12).
//
// ONE APPLICATION ENTRY IS THE WHOLE APPLICATION ACROSS PROTOCOLS. Until
// #2668 a Kerberos service was always an entry of its own whose identifier
// is its `SPN@REALM`: `create-service` made it, the KDC's sighting made it,
// the delegation side named a service by it — so an application `webapp1`
// used over OAuth, WS-Trust or GNAP had to be duplicated as
// `HTTP/webapp1.example.com@REALM` for Kerberos, with delegation attributes
// of its own and a second box on the map. Now an application that lists the
// SPN on `krb5ServicePrincipalName` IS that service: its keys, its
// delegation attributes, its role requirement, its PAC rows and its box.
//
// THIS IS THE ONE ANSWER, and every Kerberos reader asks it — the key
// register (`kerberos/krb5_person_keys.ts`), the KDC's delegation side
// (`kerberos/krb5_delegation.ts`), the KDC's register rows and sighting
// (`kerberos/krb5_kdc.js`), the policy table (`krb5_principals.js`), the
// issuance gate, the delegation policy and the register's map — so that
// no two of them can disagree about which entry a service is.
//
// THE PRECEDENCE, and why it is this way round:
//
//   1. AN ENTRY WHOSE IDENTIFIER IS `SPN@REALM` wins. It is what every
//      deployment before #2668 has, what the development fixtures seed and
//      what `create-service` still makes when no application lists the
//      SPN, so nothing that worked before changes. An application that
//      ALSO lists the SPN is then not the Kerberos service; that is a
//      conflict, said once at warn (STS-REG-0378), and refused at the
//      key-management doors (STS-ADMIN-1103) so that no key is ever put on
//      either of two entries that both claim one principal.
//   2. Otherwise ONE application listing `SPN@REALM` — or, for the KDC's
//      own realm, the bare SPN, which is how `krb5ServicePrincipalName` is
//      often written — is the service.
//   3. TWO OR MORE applications listing it, and no entry of its own, is
//      NOBODY: the principal resolves to its own name, which no entry
//      holds, so the KDC finds no stored key for it and the policy finds no
//      registered service. Refused rather than guessed (STS-REG-0379):
//      choosing the first would put one application's delegation rules on
//      the other's tickets.
//
// NOT A SERVICE AT ALL: a name of one component (a person's) answers
// `via: 'none'` at once, so a caller may ask about any principal.
// Matched exactly, as a ticket's sname and realm are.
// ---------------------------------------------------------------------------
// The conflicts already said at warn, so a KDC answering the same
// principal all day says it once per process (and once more after the
// set is cleared at its bound).
const kerberosConflictsSaid = new Set();
const KERBEROS_CONFLICTS_SAID_MAX =
  CommonProperties.KERBEROS_CONFLICTS_SAID_MAX;

/**
 * Says a Kerberos service conflict at warn, once per process.
 *
 * @param code - the error code
 * @param key - what identifies this conflict
 * @param sentence - what to say
 */
function sayKerberosConflict(code, key, sentence) {
  log.debug("Entering sayKerberosConflict().");
  if (kerberosConflictsSaid.has(key)) {
    log.debug("Leaving sayKerberosConflict(). Said before.");
    return;
  }
  if (kerberosConflictsSaid.size >= KERBEROS_CONFLICTS_SAID_MAX) {
    kerberosConflictsSaid.clear();
  }
  kerberosConflictsSaid.add(key);
  log.warn(errorCodes.tag(code) + sentence);
  log.debug("Leaving sayKerberosConflict().");
}

/**
 * Resolves a Kerberos service principal to the application entry that is
 * that service (#2668): an entry whose identifier is `SPN@REALM` first,
 * else the one application listing it on `krb5ServicePrincipalName`.
 *
 * @param principal - `service/host@REALM`, or the bare SPN for the local
 *   realm
 * @param localRealm - the Kerberos realm of the ambient KDC; `krb5.realm`
 *   when omitted
 * @returns `{ principal, spn, realm, identifier, via, application,
 *   conflicting }`: `via` is `entry` (the `SPN@REALM` entry), `listed` (an
 *   application listing the SPN) or `none`, when `identifier` is the
 *   principal itself and `application` null; `conflicting` names the other
 *   entries claiming it
 */
function kerberosServiceOf(principal, localRealm) {
  log.debug("Entering kerberosServiceOf(). principal=" + principal);
  const text = String(principal == null ? '' : principal).trim();
  let local = '';
  if (localRealm !== undefined && localRealm !== null) {
    local = String(localRealm);
  } else {
    local = String(config.value('krb5.realm') || '');
  }
  const at = text.lastIndexOf('@');
  const spn = at >= 0 ? text.slice(0, at) : text;
  const realm = at >= 0 ? text.slice(at + 1) : local;
  const full = realm ? spn + '@' + realm : spn;
  const out = { principal: full, spn: spn, realm: realm, identifier: full,
                via: 'none', application: null, conflicting: [] };
  if (!spn || spn.indexOf('/') < 0) {
    log.debug("Leaving kerberosServiceOf(). Not a service principal.");
    return out;
  }
  const names = [full];
  if (realm && realm === local && spn !== full) {
    names.push(spn);
  }
  const listers = [];
  names.forEach(function (name) {
    lookedUp('byServicePrincipal', name).forEach(function (row) {
      const id = String(row.identifier);
      if (id !== full && !listers.some(function (one) {
        return String(one.identifier) === id;
      })) {
        listers.push(row);
      }
    });
  });
  const ids = listers.map(function (row) {
    return String(row.identifier);
  });
  const own = get(full);
  if (own) {
    out.via = 'entry';
    out.application = own;
    out.conflicting = ids;
    if (ids.length) {
      sayKerberosConflict('STS-REG-0378', 'entry|' + full + '|' + ids.join(),
        'applications: ' + full + ' has an entry of its own AND ' +
        ids.join(', ') + ' list' + (ids.length === 1 ? 's' : '') +
        ' it on krb5ServicePrincipalName. The entry ' + full + ' is the ' +
        'Kerberos service (its keys, its delegation, its box); the ' +
        'application listing it is not. Delete the ' + full + ' entry to ' +
        'make the application the service, or remove the SPN from the ' +
        'application.');
    }
    log.debug("Leaving kerberosServiceOf(). Its own entry.");
    return out;
  }
  if (listers.length === 1) {
    out.via = 'listed';
    out.identifier = ids[0];
    out.application = listers[0];
    log.debug("Leaving kerberosServiceOf(). " + ids[0] + ".");
    return out;
  }
  if (listers.length > 1) {
    out.conflicting = ids;
    sayKerberosConflict('STS-REG-0379', 'listed|' + full + '|' + ids.join(),
      'applications: ' + ids.length + ' applications list ' + full +
      ' on krb5ServicePrincipalName (' + ids.join(', ') + '), so it is ' +
      'NONE of them: the KDC holds no key for it and the delegation policy ' +
      'knows no such service until all but one of them drop it. An SPN ' +
      'names one service.');
  }
  log.debug("Leaving kerberosServiceOf(). No application.");
  return out;
}

// ---------------------------------------------------------------------------
// THE ROLES AN APPLICATION REQUIRES.
//
// The one reader of `appRequiredRole`, so that "absent means EVERYBODY" is a
// property of this function rather than a convention four callers have to
// remember — and the fourth caller is always the one that reads an empty list
// as "require nothing", which is the same words and the opposite meaning.
//
// AN UNKNOWN APPLICATION ALSO REQUIRES EVERYBODY. This service registers an
// application on first sight, so the very first request from a new client
// arrives before its entry exists; refusing it would make this service refuse
// every client once, which is precisely the permissiveness it is for.
// ---------------------------------------------------------------------------
/**
 * Returns the roles an application requires of a person before anything is
 * issued to them.
 *
 * An application that requires nothing, or is unknown, requires the default
 * role (everybody).
 *
 * @param identifier - the application's identifier
 * @returns the role names, never empty
 */
function requiredRolesOf(identifier) {
  log.debug("Entering requiredRolesOf(). identifier=" + identifier);
  const loaded = load(identifier);
  log.debug("Leaving requiredRolesOf().");
  return requiredRolesFrom(loaded.known ? loaded.record : null);
}

// The same answer read off a view or a record already in hand (#352) — what
// `/admin/roles` has for every application after one `list()`, where asking
// `requiredRolesOf()` by identifier read each entry out of the directory a
// second time. Null (an unknown application) requires EVERYBODY, as above.
/**
 * Returns the roles an application requires, read off a view or record the
 * caller already holds.
 *
 * @param source - a view or a record, or null for an unknown application
 * @returns the role names, never empty
 */
function requiredRolesFrom(source) {
  log.debug("Entering requiredRolesFrom().");
  const values = source
    ? valuesOf((source.fields || {}).appRequiredRole)
        .map(function (one) { return String(one).trim(); })
        .filter(function (one) { return one.length > 0; })
    : [];
  if (!values.length) {
    log.debug("Leaving requiredRolesFrom(). None named, so EVERYBODY.");
    return [roles.DEFAULT_REQUIRED_ROLE];
  }
  log.debug("Leaving requiredRolesFrom(). " + values.length + " role(s).");
  return values;
}

/**
 * Says whether a required-roles list asks for anything beyond the permissive
 * default role.
 *
 * @param required - what `requiredRolesOf()` or `requiredRolesFrom()` answered
 * @returns true when narrowed
 */
function narrowedRoles(required) {
  log.debug("Entering narrowedRoles().");
  log.debug("Leaving narrowedRoles().");
  return !(required.length === 1 &&
           required[0] === roles.DEFAULT_REQUIRED_ROLE);
}

// Whether this application has been NARROWED — whether somebody has asked for
// anything beyond the permissive default. The console draws it, and the
// embedded PEP uses it to decide how to behave when the issuance policy is
// missing: an application that requires only EVERYBODY loses nothing by the
// policy being absent, and one that requires `staff` loses the whole point of
// having said so. See `xacml/xacml_role_pep.ts`, which argues that split.
/**
 * Says whether an application requires anything beyond the permissive default
 * role.
 *
 * @param identifier - the application's identifier
 * @returns true when narrowed
 */
function requiresNarrowedRoles(identifier) {
  log.debug("Entering requiresNarrowedRoles().");
  const required = requiredRolesOf(identifier);
  log.debug("Leaving requiresNarrowedRoles().");
  return narrowedRoles(required);
}

/**
 * Returns how many applications the ambient realm's container holds.
 *
 * @returns the count, or 0 with no directory
 */
function count() {
  log.debug("Entering count().");
  const backing = store();
  log.debug("Leaving count().");
  return backing ? backing.countApplications() : 0;
}

// Two facts about the STORE rather than about an application, asked for by the
// console and by the management API so that a reply can say where these entries
// live and how many the container will hold. They are ldap_server.js's answers
// — this module does not know where the container is, which is the division the
// header describes — so they are absent when no directory is attached, and the
// callers render that as null rather than as a guess.
/**
 * Returns the DN of the ambient realm's `ou=applications` container.
 *
 * @returns the DN, or null with no directory
 */
function containerDn() {
  log.debug("Entering containerDn().");
  const backing = store();
  log.debug("Leaving containerDn().");
  return (backing && backing.containerDn && backing.containerDn()) || null;
}

/**
 * Returns how many entries the container will hold.
 *
 * @returns the maximum, or null with no directory
 */
function maxApplications() {
  log.debug("Entering maxApplications().");
  const backing = store();
  log.debug("Leaving maxApplications().");
  return (backing && backing.maxApplications &&
          backing.maxApplications()) || null;
}

// ---------------------------------------------------------------------------
// THIS SERVICE'S OWN APPLICATIONS, SEEDED AT STARTUP — TWO WHEN THIS WAS
// WRITTEN; THE USER PORTAL AND THE EMBEDDED DEBUGGER'S TWO HAVE JOINED THEM.
//
// Every other entry in this registry arrives because somebody PRESENTED an
// identifier — a client_id at the authorization endpoint, a wtrealm on a
// wsignin1.0, an SPN in a TGS request. Two applications never do, and they are
// the two a reader is most likely to go looking for: the ADMIN CONSOLE at
// /admin and the MANAGEMENT API at /admin-api. They are surfaces of THIS
// process, so no caller ever names them from outside, and until this ran the
// one question the registry exists to answer — what applications have you
// seen? — came back with everything except the two things the reader was
// standing in.
//
// THEY ARE SEEDED AS FULL RFC 7591 REGISTRATIONS AND NOT AS LABELS, which is
// the decision here. A descriptive entry would be a row on a page; a
// registration is a CLIENT: its secret is what RFC 9700 mode (section 2.5)
// checks, its redirect URI is what that mode matches by exact string, and GET
// /oauth2/register/sts-admin-console answers with the document below to
// whoever holds the registration access token on the entry. So the two rows
// are drivable by the thing this service exists for rather than merely
// visible.
//
// **`/admin/callback` IS SERVED SINCE 2026-09-06, AND THIS PARAGRAPH USED TO
// SAY NOTHING SERVED IT.** It read: *the console's gate is a sign-on session
// and two directory groups, not an OAuth flow, so the redirect URI below is
// what the console WOULD use if that gate ever moved onto OIDC.* That gate has
// moved. `/admin` and `/portal` are RELYING PARTIES of this service's own
// authorization server now: an unauthenticated request is sent to
// `/oauth2/authorize` with the client_id below, comes back to the redirect URI
// below with a code, and the code is redeemed with the secret below at
// `/oauth2/token`. `common/oidc_rp.ts` is the client and argues the whole of
// it. **These rows stopped being descriptions and became load-bearing**, which
// is what the paragraph above was already reaching for when it said a
// registration is a CLIENT rather than a row on a page.
//
// It is ON THE ENTRY rather than in a comment because this container IS the
// registry: an `ldapmodify` of an attribute, a form on /admin/applications or
// a PUT to /oauth2/register/{id} changes it, and the change is what the checks
// then read. **Removing the entry is refused (#1393, STS-REG-0380).**
// Forgetting one through the console or POST /admin-api/applications/forget,
// an LDAP delete or rename, or deleting or replacing appIdentifier, would
// take the surface it names offline, so those are refused and the entry
// stays. Redirect URIs, the secret, scopes and the other attributes can
// still be changed, and withdrawing its dynamic registration leaves the
// entry. The two scopes on the API's
// registration (`admin:read`, `admin:write`) said here that they GRANT
// NOTHING, because nothing under /admin-api was gated; since 2026-09-09 they
// are what `/admin-api`'s access token is checked for (`mgmt-api/CLAUDE.md`).
//
// THE SECRETS ARE MINTED WHEN AN ENTRY IS SEEDED — except the management
// API's in the default realm, which `adminApi.clientSecret` pins where it is
// set (see its row) — and sit on the entry. That is the decision
// `oauthClientSecret` argues in its schema row, made once more here and for
// the same reason; neither is ever written to the audit log.
//
// SEEDED ONLY WHERE THE IDENTIFIER IS FREE, so an entry that is already there
// is left as it is: an edit of its redirect URIs, secret or scopes survives
// the next start, and re-writing it would throw that edit away. The entry
// cannot be deleted. An entry whose DN and identifier were both already
// changed before this refusal cannot be recognised, and a restart seeds a
// new one beside that orphan; nothing here tries to heal that.
//
// **WHAT A RESTART DOES WITH AN EDIT DEPENDS ON persistence.mode SINCE
// 2026-08-27, AND BOTH ANSWERS ARE THE RIGHT ONE.** In the default `memory`
// mode nothing is written down, so the next start seeds any identifier that
// is free again — an edit lasted for the life of the process. With a store
// on, the seeding still runs (it happens as `ldap_server.js` fills the
// directory slot, at require time) and is then REPLACED:
// `persistence.start()` runs after every require and swaps each realm's
// directory for what was written down, so an edit of an existing entry
// survives the restart. A missing entry — seeding was off, or the store
// predates it — is seeded then.
//
// `applications.seedInternal` turns the whole of this off. It does not make
// the names deletable. It is restart-only because it runs once, as
// `ldap_server.js` fills the directory slot above.
// ---------------------------------------------------------------------------

// Where this service answers, as a URL, at a moment when THERE IS NO REQUEST to
// read a Host header from — `helpers.js` and `vc_did.js` fall back to
// 'localhost:' + PORT at the same wall. It is a starting value and not a fact:
// a deployment behind a proxy wants its own name, and putting one there is an
// ldapmodify of oauthRedirectUri.
//
// **`global.publicBaseUrl` IS THAT NAME WHEN IT IS SET** (2026-09-12), with the
// ambient realm's prefix — `seedInternalApplications()` runs inside
// `realms.run()` for a realm being built, so the prefix is the realm's. That
// matters in product mode, where `common/oidc_rp.ts` no longer LEARNS a
// callback from a request: a seeded entry naming `localhost` would be a console
// nobody reaching the service by its real name could sign in to. Unset, this is
// the localhost starting value it always was, prefix and all left off, which is
// what development then learns past.
function internalBaseUrl() {
  log.debug("Entering internalBaseUrl().");
  const pinned = helpers.pinnedBaseUrl();
  if (pinned) {
    const realmBase = pinned + realms.currentPrefix();
    log.debug("Leaving internalBaseUrl(). base=" + realmBase + " " +
        "(global.publicBaseUrl)");
    return realmBase;
  }
  const scheme = config.value('global.https') ? 'https' : 'http';
  const base = scheme + '://localhost:' + config.value('global.port');
  log.debug("Leaving internalBaseUrl(). base=" + base);
  return base;
}

// ---------------------------------------------------------------------------
// THE EMBEDDED PROTOCOL DEBUGGER'S ENTRY (2026-09-13), in the default realm
// only — its listener has no realm prefix, and the console roster that
// decides who may use it is the default realm's.
//
// **SEEDED IN EVERY INSTALL SINCE #541 (2026-10-09)**, whether or not this
// process embeds the debugger — rcbj: "Add a debugger application object by
// default to new installs. Model it after the admin console application
// object." It grants nothing by existing: the debugger's gate lets in a
// console administrator and nobody else (`debugger/debugger_access.ts`), and
// with the debugger off nothing listens at its redirect URI.
//
// **ONE ENTRY SINCE #1717 (2026-11-13), AND IT WAS TWO.** `sts-debugger-api`
// was a RESOURCE SERVER exposing one delegated permission,
// `urn:sts:debugger-api:debugger`, and `sts-debugger-ui` the client holding a
// grant of it; the gate checked an access token for it, on the session or on
// the request's own `Authorization` header. That header is the debugger's to
// send to its api — a UserInfo Bearer token, introspection's Basic credentials
// — so the gate is the relying-party session alone now, the UI and its api are
// one confidential client signing in by `private_key_jwt`, and there is no
// separate api to register. The id stays `sts-debugger-ui`, so what an install
// already holds under it survives. `retireDebuggerApiApplication()` below
// removes a SEEDED copy of the old resource row from an existing install.
//
// **THE SCOPES CARRY GLOBAL CONSENT**, for the reason the console's entry
// carries them: the person signing in to their own debugger would otherwise
// be asked whether they consent to it, which has one sensible answer.
// ---------------------------------------------------------------------------
function debuggerBaseUrl() {
  log.debug("Entering debuggerBaseUrl().");
  const pinned = String(config.value('debugger.publicBaseUrl') || '').trim()
    .replace(/\/+$/, '');
  if (pinned) {
    log.debug("Leaving debuggerBaseUrl(). base=" + pinned + " (pinned)");
    return pinned;
  }
  const scheme = config.value('global.https') ? 'https' : 'http';
  const base = scheme + '://localhost:' + config.value('debugger.port');
  log.debug("Leaving debuggerBaseUrl(). base=" + base);
  return base;
}

// THE RESPONSE MODES THE THREE STATIC SURFACES ASK FOR (ASVS 5.0.0
// 10.4.12): `common/web_spa_client.ts`'s `authorizationRequestUrl()` asks
// for `fragment` (#1454: a browser sends no fragment to a server), `jwt` or
// `query.jwt` where the realm offers only JWT-secured modes, and nothing —
// the query — where it offers neither. Seeded as exactly those four, not
// as their `code` response type's derivation, which has no `fragment`; an
// entry seeded before this keeps the empty list it was seeded with.
const STATIC_SURFACE_RESPONSE_MODES = Object.freeze(['query', 'fragment',
  'jwt', 'query.jwt']);
// The clients seeded with them; an entry of theirs seeded before the list
// existed is given it at start (fillStaticSurfaceResponseModes()).
const STATIC_SURFACE_CLIENT_IDS = Object.freeze(['sts-admin-console',
  'sts-user-portal', 'sts-report']);

function debuggerApplications() {
  log.debug("Entering debuggerApplications().");
  const base = debuggerBaseUrl();
  const issued = nowSec();
  log.debug("Leaving debuggerApplications().");
  return [
    { identifier: 'sts-debugger-ui',
      name: 'Protocol debugger',
      kinds: ['oauth2-client', 'oidc-relying-party'],
      protocols: ['OAuth 2.0 / OIDC'],
      realmScope: 'default',
      description: 'seeded at startup: the embedded identity protocol ' +
                   'debugger at ' + base + ', its UI and its api ' +
                   '(debugger.enabled)',
      attributes: {
        oauthGlobalConsent: ['openid', 'profile', 'email', 'offline_access'],
        // ASVS 5.0.0 10.4.12: `common/oidc_rp.ts` asks for no response mode
        // (the query), or `jwt` under FAPI 1.0 Advanced or 2.0 Message
        // Signing — its response types' derivation would also allow
        // `form_post`, which it never uses.
        oauthResponseMode: ['query', 'jwt']
      },
      registration: {
        client_id: 'sts-debugger-ui',
        client_name: 'Protocol debugger',
        client_id_issued_at: issued,
        registration_access_token: randomId(24),
        registration_client_uri: internalBaseUrl() +
                                 '/oauth2/register/sts-debugger-ui',
        client_uri: base + '/',
        application_type: 'web',
        redirect_uris: [base + '/_sts/callback'],
        post_logout_redirect_uris: [base + '/'],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: 'openid profile email offline_access',
        token_endpoint_auth_method: 'private_key_jwt'
      } }
  ];
}

// THE RETIRED DEBUGGER API ROW (#1717). An install seeded before #1717 holds
// `sts-debugger-api`, a resource server whose one permission nothing asks for
// any more, and a `sts-debugger-ui` holding a grant of that permission. The
// first is DELETED and the grant, the consent and the declaration are taken
// off the second — but only where the start wrote them (`appRegisteredBy:
// startup`): an entry an operator made or edited by hand under either name is
// theirs and is left exactly as it is, which is the seed's own rule.
// Idempotent: on a second start there is nothing to find.
/**
 * Removes the seeded pre-#1717 debugger api resource row and the seeded
 * client's grant of its permission, from an install that has them.
 *
 * @returns how many entries were changed or removed
 */
function retireDebuggerApiApplication() {
  log.debug("Entering retireDebuggerApiApplication().");
  const permission = 'urn:sts:debugger-api:debugger';
  let changed = 0;
  const api = load('sts-debugger-api');
  if (api.known &&
      valuesOf(api.record.fields.appRegisteredBy)[0] === 'startup' &&
      valuesOf(api.record.fields.oauthPermissionBaseUri)[0] ===
        'urn:sts:debugger-api:') {
    const gone = deleteApplication('sts-debugger-api', { actor: '' });
    if (gone.ok) {
      log.info('applications: the seeded "sts-debugger-api" resource row ' +
               'was removed — the debugger\'s UI and api are one client, ' +
               '"sts-debugger-ui", since #1717.');
      changed++;
    }
  }
  const ui = load('sts-debugger-ui');
  if (ui.known &&
      valuesOf(ui.record.fields.appRegisteredBy)[0] === 'startup') {
    const record = ui.record;
    let touched = false;
    ['oauthDelegatedPermission', 'oauthGlobalConsent',
     'oauthAllowedScope'].forEach(function (name) {
      const held = valuesOf(record.fields[name]);
      const kept = held.filter(function (one) {
        return String(one) !== permission;
      });
      if (kept.length === held.length) {
        return;
      }
      delete record.fields[name];
      if (kept.length) {
        setField(record, name, kept);
      }
      touched = true;
    });
    if (touched && save(record, { quiet: true })) {
      audit.audit({
        action: 'application.update', actor: '', protocol: 'internal',
        channel: 'internal', target: 'sts-debugger-ui',
        summary: 'Application "sts-debugger-ui" no longer holds the ' +
                 'retired debugger api permission (#1717)',
        detail: { identifier: 'sts-debugger-ui', attribute: permission,
                  seeded: true }
      });
      changed++;
    }
  }
  log.debug("Leaving retireDebuggerApiApplication(). " + changed + ".");
  return changed;
}

// ---------------------------------------------------------------------------
// THIS SERVICE'S OWN APIS, AS OAUTH 2.0 RESOURCES (#1139, 2026-10-29).
//
// rcbj: "They represent the APIs as an OAuth2 Resource. They hold the
// audience and scope information that is valid. To call this API, a separate
// application object must be created that is configured to call the desired
// API object." Until #1139 none of these APIs was an object: the audiences
// were recognised by code (`common/registered_targets.ts`'s
// `ownResourceServer()`), and `sts-management-api` was a client. Four rows,
// in every realm:
//
//   * `sts-management-api` — `/admin-api`. The identifier was the bootstrap
//     CLIENT until #1139; that client is `sts-api-client` now (above).
//   * `sts-account-api` — `/account-api`, the user portal's only door.
//   * `sts-report-api` — `/report-api`, the reports application's. A resource
//     object of this name existed until #1030 deleted it for a grant that
//     decided nothing (`report/CLAUDE.md`); this is the object back, as the
//     API's representation rather than a grant's home.
//   * `sts-resource` — `<issuer base>/resource`, the default resource
//     indicator RFC 9068 section 3 requires for a request that names none,
//     which UserInfo, SCIM, Shared Signals, OpenID4VCI and Grant Management
//     accept (`jwt_access_token.ts`'s `isOwnResourceAudience()`).
//
// **THE AUDIENCE IS THE PINNED NAME** (rcbj's decision on #1139): the
// seeded base (`internalBaseUrl()`: `global.publicBaseUrl` with the realm's
// prefix, else `localhost:<port>`), moved onto the listener that serves the
// API (`helpers.rebaseTo()`). The default realm's management API carries
// `adminApi.audience` as well, which is what `/admin-api` has always
// required a token to name; it is the same value unless an operator pinned
// another.
//
// **A RESOURCE IS NEVER A CLIENT.** Its kind is `oauth2-resource-server`
// and nothing else, and `oauth-oidc/oauth2.ts` refuses its client_id at
// every endpoint a client presents itself at, in every mode
// (STS-OAUTH-0985). Emptying the grant-type lists would not have done it: an
// entry declaring no grant type is held to none (`declaredFlowsOf()`), and
// development verifies no client credential. So it carries no secret, no
// registration access token, no redirect URI and no grant type.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE PERMISSIONS EACH OF THIS SERVICE'S APIS DEFINES (#1141, 2026-10-29),
// and the one table both their seeding and `common/scope_policy.ts` read.
//
// rcbj's decision on #1141: for these three APIs a DELEGATED PERMISSION GRANT
// on the API's object is the client's half of "may this client ask for this
// scope" — Microsoft Entra ID's `requiredResourceAccess`, the shape
// `common/app_permissions.ts` already keeps for the debugger — replacing the
// registration's `scope` (`oauthAllowedScope`, #110), which listing one of
// these words no longer satisfies. ROLES ARE UNCHANGED as the subject's half
// (`common/role_permissions.ts`): a delegated permission grant says what a
// client may ASK for, never whether the person or application holds the
// right. "Grant" in this file's #1141 prose is always a delegated permission
// grant, never RFC 6749's authorization grant (rcbj, 2026-10-29).
//
// **A FIXED `urn:sts:` BASE, NOT THE API'S URL.** A permission is identified
// by its base followed by its name (`urn:sts:admin-api:admin:read`), and the
// delegated permission grant is that string on the client's
// `oauthDelegatedPermission`. The API's audience is a URL under whatever name
// this service is reached by (#1140), so a URL base would make every
// delegated permission grant depend on a host name; the debugger's
// `urn:sts:debugger-api:` was the precedent (retired by #1717). A client still asks for the BARE
// word with `resource` naming the API — what the console, the portal and the
// reports application send — and `scope_policy.ts` reads the delegated
// permission grant for it.
// ---------------------------------------------------------------------------
/**
 * The permissions this service's own APIs define, by resource object (#1141).
 */
const API_PERMISSIONS = Object.freeze({
  'sts-management-api': Object.freeze({ base: 'urn:sts:admin-api:',
    permissions: Object.freeze([
      ['admin:read', 'Every read on /admin-api (ADMIN_READ)'],
      ['admin:write', 'Every /admin-api operation that changes anything ' +
                      '(ADMIN_WRITE), except what changes security'],
      // #645: what changes security, in place of admin:write.
      ['admin:security', 'The /admin-api operations that change security: ' +
                         'policies, the policies an object names, the ' +
                         'Security Administrator role and its holders\' ' +
                         'accounts (SECURITY_ADMIN)'],
      ['admin:console', 'The admin console\'s own operations under ' +
                        '/admin-api/console (ADMIN_CONSOLE)'],
      ['owner:read', 'Read what the person owns, through /admin-api ' +
                     '(OWNER_READ)'],
      ['owner:write', 'Change what the person owns, through /admin-api ' +
                      '(OWNER_WRITE)'],
      // #1827: a remote PEP pushing the records of what it decided.
      ['xacml:pep-audit', 'A remote PEP pushing the records of the ' +
                          'decisions it made to the audit log, at ' +
                          '/admin-api/pep-audit (REMOTE_PEPS)']]) }),
  'sts-account-api': Object.freeze({ base: 'urn:sts:account-api:',
    permissions: Object.freeze([
      ['account:manage', 'The person\'s own account, through /account-api'],
      // #2168: what the portal signs in with, a read and nothing else.
      ['account:read', 'Read the person\'s own account, through ' +
                       '/account-api, and change nothing'],
      // The #1955 review: an SSH command line's narrower grant, taken only
      // by the SSH certificate operations.
      ['ssh:certificate', 'The person\'s SSH user certificates, through ' +
                          '/account-api/ssh/certificates']
    ]) }),
  'sts-report-api': Object.freeze({ base: 'urn:sts:report-api:',
    permissions: Object.freeze([
      ['report:use', 'Reports as a user (REPORT_USE)'],
      ['report:admin', 'Reports as an administrator (REPORT_ADMIN)'],
      // #2168: what the reports application signs in with.
      ['report:read', 'Read reports, with the report role held ' +
                      '(REPORT_USE or REPORT_ADMIN), and change nothing']]) }),
  // THE AUTHZEN AUTHORIZATION API (#563). AuthZEN defines no scope (section
  // 11.2 leaves the PEP's authentication to the deployment), so the word is
  // this service's. A client asks for it on client_credentials with
  // `resource` naming the realm's /access/v1; AUTHZEN_PEPS is asked at the
  // API, not at issuance.
  'sts-authzen-api': Object.freeze({ base: 'urn:sts:authzen-api:',
    permissions: Object.freeze([
      ['authzen:evaluate', 'AuthZEN access evaluations at /access/v1 ' +
                           '(AUTHZEN_PEPS)']]) }),
  // THE REMOTE PEP'S OWN API (#1827's follow-up, rcbj-approved,
  // 2026-11-16): everything under the realm's /xacml/pep and POST
  // /xacml/pip, which a remote PEP reaches on a DPoP-bound access token
  // from `sts-remote-pep` instead of a client certificate. The word is this
  // service's; REMOTE_PEPS authorizes it, at issuance and on every call
  // (`xacml/pep_token.ts`).
  'sts-xacml-pep-api': Object.freeze({ base: 'urn:sts:xacml-pep-api:',
    permissions: Object.freeze([
      ['xacml:pep', 'A remote PEP registering, pulling the policies and the ' +
                    'catalogues, reporting heartbeats and asking the PIP at ' +
                    '/xacml/pep and /xacml/pip (REMOTE_PEPS)']]) }),
  // THE UMA 2.0 PROTECTION API (#1168, rcbj's decision 4): Federated
  // Authorization section 2's `uma_protection` scope, the one word the
  // specification itself names. A resource server's client obtains a PAT
  // carrying it — by the code flow, where the resource owner is the person
  // consenting, or by client_credentials where the application owns
  // resources (umaOwnsResources) — and holds a delegated permission grant
  // of it on this object, written when UMA is switched on for it.
  'sts-uma-protection-api': Object.freeze({
    base: 'urn:sts:uma-protection-api:',
    permissions: Object.freeze([
      ['uma_protection', 'Register resources and ask permission tickets ' +
                         'on the resource owner\'s behalf at /uma (UMA ' +
                         '2.0 protection API)']]) })
});

// The delegated permission grants a seeded client holds, as
// `oauthDelegatedPermission` values, from the table: `{ api: [names] }`.
function delegatedPermissionGrants(wanted) {
  log.debug("Entering delegatedPermissionGrants().");
  const out = [];
  Object.keys(wanted).forEach(function (api) {
    wanted[api].forEach(function (name) {
      out.push(API_PERMISSIONS[api].base + name);
    });
  });
  log.debug("Leaving delegatedPermissionGrants(). " + out.length +
            " delegated permission grant(s).");
  return out;
}

/**
 * The resource objects for this service's own APIs, one row each.
 *
 * @param base - the seeded base, with the realm's prefix
 * @returns the rows
 */
function apiResourceApplications(base) {
  log.debug("Entering apiResourceApplications().");
  const issued = nowSec();
  // `internalBaseUrl()` carries the realm's prefix only where
  // `global.publicBaseUrl` is pinned (its own comment says why: development
  // LEARNS a surface's callback past it). An audience is learnt from
  // nothing, so a realm's must carry its prefix either way, or every realm's
  // management API would answer to the default realm's.
  const realmBase = helpers.pinnedBaseUrl() ? base
    : base + realms.currentPrefix();
  const row = function (identifier, name, audiences, what) {
    const unique = [];
    const defined = API_PERMISSIONS[identifier];
    audiences.forEach(function (one) {
      const text = String(one || '').trim();
      if (text && unique.indexOf(text) < 0) {
        unique.push(text);
      }
    });
    return {
      identifier: identifier,
      name: name,
      kinds: ['oauth2-resource-server'],
      protocols: ['OAuth 2.0'],
      realmScope: 'every',
      description: 'seeded at startup: ' + what + ', as an OAuth 2.0 ' +
                   'resource (applications.seedInternal)',
      attributes: Object.assign({ appAllowedProtocol: ['oauth2'],
                                  oauthAudience: unique },
        // THE SCOPES IT DEFINES (#1141), as permissions under its fixed base;
        // the default resource defines none.
        defined ? {
          oauthPermissionBaseUri: defined.base,
          oauthPermission: defined.permissions.map(function (one) {
            return permissionValueOf(one[0], one[1]);
          })
        } : {}),
      registration: {
        client_id: identifier,
        client_name: name,
        client_id_issued_at: issued,
        client_uri: unique[0],
        application_type: 'web',
        redirect_uris: [],
        grant_types: [],
        response_types: [],
        scope: ''
      }
    };
  };
  const adminApi = helpers.rebaseTo(realmBase, 'management-api') +
    '/admin-api';
  const rows = [
    row('sts-management-api', 'Management API',
        [adminApi].concat(realms.isDefault()
          ? [String(config.value('adminApi.audience') || '')] : []),
        'this service\'s own management API at /admin-api'),
    row('sts-account-api', 'Account API',
        [helpers.rebaseTo(realmBase, 'portal') + '/account-api'],
        'this service\'s own account API at /account-api, the user ' +
        'portal\'s'),
    row('sts-report-api', 'Reporting API',
        [helpers.rebaseTo(realmBase, 'report') + '/report-api'],
        'this service\'s own reports API at /report-api'),
    // The AuthZEN Authorization API (#563): its audience, its one permission,
    // and the realm's attribute catalogue as `authzenAttribute` values,
    // which an administrator adds (none is seeded: no property means
    // anything until somebody says what).
    row('sts-authzen-api', 'AuthZEN API',
        [helpers.rebaseTo(realmBase, 'authzen') + '/access/v1'],
        'this service\'s own AuthZEN Authorization API at /access/v1'),
    // The remote PEP's API (#1827's follow-up): its audience, the realm's
    // `/xacml/pep`, and its one permission, `xacml:pep`.
    row('sts-xacml-pep-api', 'Remote PEP API',
        [helpers.rebaseTo(realmBase, 'xacml') + '/xacml/pep'],
        'this service\'s own remote PEP API at /xacml/pep and POST ' +
        '/xacml/pip'),
    // The UMA 2.0 protection API (#1168): its audience, the realm's `/uma`,
    // and its one permission, `uma_protection`.
    row('sts-uma-protection-api', 'UMA protection API',
        [helpers.rebaseTo(realmBase, 'uma') + '/uma'],
        'this service\'s own UMA 2.0 protection API at /uma'),
    row('sts-resource', 'Default resource',
        [helpers.rebaseTo(realmBase, 'oauth-oidc') + '/resource'],
        'this service\'s default resource indicator (UserInfo, SCIM, ' +
        'Shared Signals, OpenID4VCI, Grant Management)')
  ];
  log.debug("Leaving apiResourceApplications(). " + rows.length +
            " row(s).");
  return rows;
}

// THE CLIENTS THIS SERVICE'S OWN HOSTED SURFACES SIGN IN AS — the three rows
// above and below, by identifier, and `common/oidc_rp.ts`'s SURFACES by
// clientId (`tests/oidc_core_units.js` holds the two lists equal). Each is
// granted `offline_access` by the register's own global consent (#118): a
// surface's session is meant to outlive the sign-on session RUNNING OUT, which
// is what OIDC Core section 11 says the scope is for. What a SIGN-OUT does is
// different, and `authn.ts` reads this list to revoke these clients' refresh
// tokens with the session anyway: the relying-party session holding each one
// ends in the same cascade, so the token is nobody's any more.
/**
 * The client ids this service's own hosted surfaces (the console, the portal,
 * the reports application and the debugger) sign in as.
 */
const HOSTED_SURFACE_CLIENT_IDS = Object.freeze(['sts-admin-console',
  'sts-user-portal', 'sts-report', 'sts-debugger-ui']);

// The rows, built fresh on each call because each carries a credential that is
// generated rather than declared — a registration access token, and a client
// secret for the management API alone: the three hosted surfaces authenticate
// by private_key_jwt with a key `oidc_rp.ts` has issued (#138).
function internalApplications() {
  log.debug("Entering internalApplications().");
  const base = internalBaseUrl();
  const issued = nowSec();
  // THE API OBJECTS FIRST (#1141): a permission is defined before anything
  // holds a delegated permission grant of it, the debugger's rule, and the
  // clients below hold delegated permission grants of them.
  // Two shapes in one list (a resource and a client), which the checker would
  // otherwise type by the first; an edit for the checker, the same program.
  const rows = /** @type {any[]} */ (apiResourceApplications(base)).concat([
    { identifier: 'sts-admin-console',
      name: 'Admin console',
      kinds: ['oauth2-client', 'oidc-relying-party'],
      protocols: ['OAuth 2.0 / OIDC'],
      // EVERY REALM SINCE 2026-09-11, AND IT WAS THE DEFAULT REALM AND NOWHERE
      // ELSE. The old comment read: *the console's gate reads the default
      // realm's session in every realm, so one entry is the whole of what it
      // needs and one per realm would be a client nothing signs in to.* The
      // first clause is still exactly true — `oidc_rp.js`'s `sessionRealm` for
      // this surface is `default`, so one console session is still found by the
      // gate from every realm — and the conclusion stopped following when the
      // console's CODE FLOW moved to the ambient realm.
      //
      // It moved so that `/realm/acme/admin` and `/realm/acme/portal` share a
      // sign-on session: the authorization endpoint can only answer out of the
      // realm it is reached in, so a console authorizing in the default realm
      // meant two sign-ins for one person in one browser. That flow presents
      // `client_id=sts-admin-console` at `/realm/acme/oauth2/authorize`, and an
      // authorization server has to be able to find the client — so the entry
      // has to be there. The last clause of the old comment is therefore
      // reversed: a realm WITHOUT this entry is the one nothing can sign in to.
      //
      // **THIS IS NOT WHAT MAKES SOMEBODY AN ADMINISTRATOR.** The client is
      // what the flow authenticates AS; the ROLE is read by `admin_rbac.js` —
      // the default realm's `ou=groups` for the service roster, the realm's
      // own for its administrators (2026-09-14, #32), who are confined to that
      // realm. Somebody who creates a realm gets a client entry in it and no
      // access outside it.
      realmScope: 'every',
      description: 'seeded at startup: this service\'s own admin console at ' +
                   '/admin (applications.seedInternal)',
      // `admin:read admin:write` WITH THE REST since the cutover (#446): the
      // console asks for them on every sign-in, and asking an administrator
      // whether their own console may use the API it is drawn from is a
      // question with one answer. The scopes are still narrowed to the roles
      // the person holds.
      // `admin:console` (#454) beside them: ADMIN_CONSOLE, which this client
      // confers on everybody signing in through it, authorizes it.
      // DECLARED FOR WHAT IT IS (2026-10-08): an OAuth 2.0 client and an
      // OpenID Connect relying party. `protocols` above is the DERIVED
      // `appProtocol`; the console's protocol checkboxes and the issuance
      // policy read `appAllowedProtocol`, which nothing seeded, so the
      // service's own client read as declared for nothing.
      // THE DELEGATED PERMISSION GRANTS ARE THE CLIENT'S HALF (#1141): of
      // the four admin permissions (admin:security since #645) on
      // `sts-management-api`, which `scope_policy.ts` reads where
      // `oauthAllowedScope` used to list the words.
      attributes: { appAllowedProtocol: ['oauth2', 'oidc'],
                    oauthResponseMode: STATIC_SURFACE_RESPONSE_MODES.slice(0),
                    // #825: this surface's own session bound. The shorter of
                    // each and the realm is what is enforced.
                    oauthMaxAuthAgeS: '3600',
                    oauthRefreshTokenTtlS: '3600',
                    oauthRefreshIdleSeconds: '900',
                    oauthDelegatedPermission: delegatedPermissionGrants({
                      'sts-management-api': ['admin:read', 'admin:write',
                                             'admin:security',
                                             'admin:console'] }),
                    oauthGlobalConsent: ['openid', 'profile', 'email',
                                         'offline_access', 'admin:read',
                                         'admin:write', 'admin:security',
                                         'admin:console'] },
      registration: {
        client_id: 'sts-admin-console',
        client_name: 'Admin console',
        client_id_issued_at: issued,
        registration_access_token: randomId(24),
        registration_client_uri: helpers.rebaseTo(base, 'oauth-oidc') +
                                 '/oauth2/register/sts-admin-console',
        client_uri: helpers.rebaseTo(base, 'admin-console') + '/admin',
        application_type: 'web',
        redirect_uris: [helpers.rebaseTo(base, 'admin-console') +
                        '/admin/callback'],
        post_logout_redirect_uris: [helpers.rebaseTo(base, 'admin-console') +
                                    '/admin'],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        // `admin:read admin:write` (#110): the console asks for both, and
        // /admin-api asks whether the client declared them; issuance narrows
        // them to the roles the person holds. `admin:console` (#454) is the
        // console's own operations', authorized by the ADMIN_CONSOLE role
        // this client confers.
        scope: 'openid profile email offline_access',
        // A PUBLIC CLIENT SINCE THE CUTOVER (#446, rcbj's decision 1): the
        // console is a static application signing in in the browser with
        // PKCE, so it holds no credential — and every token issued to it is
        // DPoP-bound to a key the browser cannot export
        // (`sender_constraints.js`, DPOP_BOUND_PUBLIC_CLIENTS). It was
        // private_key_jwt while the server signed in for it.
        token_endpoint_auth_method: 'none'
      } },
    // THE USER PORTAL, ADDED 2026-09-06 WITH THE MOVE ONTO THE CODE FLOW. It
    // was the admin console's row with one difference, `realmScope: 'every'`,
    // argued against a console seeded in the default realm only; the console's
    // row is `every` too since 2026-09-11 (its own comment says why). The
    // portal's reason stands on its own: `/portal` reads the AMBIENT realm's
    // session, a person in `acme` is a different person from the one in the
    // default realm, and a realm whose portal had no client could not sign
    // anybody in at all.
    { identifier: 'sts-user-portal',
      name: 'User portal',
      kinds: ['oauth2-client', 'oidc-relying-party'],
      protocols: ['OAuth 2.0 / OIDC'],
      realmScope: 'every',
      description: 'seeded at startup: this service\'s own user portal at ' +
                   '/portal (applications.seedInternal)',
      // GLOBAL CONSENT, SEEDED, AND IT IS THE ONE DECISION ON THIS ROW WORTH
      // ARGUING. `oauth2.consentRequired` is ON by default and is the only
      // policy here that is, so without this a person signing in to look at
      // their own account would first be asked whether they consent to this
      // service reading their own profile — a question with one sensible
      // answer, asked in front of every sign-in, whose Deny button makes the
      // portal unreachable. It is an ATTRIBUTE rather than an exemption in
      // `consent.js`: the entry is the register, so an operator who wants the
      // screen removes the values and gets it, which is what makes this a
      // default rather than a special case.
      // Declared OAuth 2.0 and OpenID Connect, the console's reason.
      // `account:manage` (#568) beside the OpenID scopes: the portal asks
      // for it on every sign-in, and asking a person whether their own
      // account page may show them their own account is the question this
      // row's argument already answered. `owner:read` and `owner:write`
      // (#607) for the same reason: what a person owns is theirs to
      // administer, and the policy's owner rule — not a consent screen —
      // is what bounds it.
      // Delegated permission grants of `account:manage` on
      // `sts-account-api` and the owner pair on `sts-management-api`
      // (#1141), the client's half of each.
      attributes: { appAllowedProtocol: ['oauth2', 'oidc'],
                    oauthResponseMode: STATIC_SURFACE_RESPONSE_MODES.slice(0),
                    // #825: eight hours, eight hours, one hour.
                    oauthMaxAuthAgeS: '28800',
                    oauthRefreshTokenTtlS: '28800',
                    oauthRefreshIdleSeconds: '3600',
                    oauthDelegatedPermission: delegatedPermissionGrants(
                      PORTAL_GRANTS),
                    oauthGlobalConsent: ['openid', 'profile', 'email',
                                         'offline_access',
                                         'account:manage', 'account:read',
                                         'owner:read', 'owner:write'] },
      registration: {
        client_id: 'sts-user-portal',
        client_name: 'User portal',
        client_id_issued_at: issued,
        registration_access_token: randomId(24),
        registration_client_uri: helpers.rebaseTo(base, 'oauth-oidc') +
                                 '/oauth2/register/sts-user-portal',
        client_uri: helpers.rebaseTo(base, 'portal') + '/portal',
        application_type: 'web',
        redirect_uris: [helpers.rebaseTo(base, 'portal') + '/portal/callback'],
        post_logout_redirect_uris: [helpers.rebaseTo(base, 'portal') +
                                    '/portal'],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        // `account:manage` (#568): the one scope `/account-api` takes,
        // declared by this client alone among the seeded ones — and an
        // owner's two on `/admin-api` (#607), which the authorization server
        // issues only to a person who owns something (OWNER_READ,
        // OWNER_WRITE).
        scope: 'openid profile email offline_access',
        // A PUBLIC CLIENT SINCE #568 (rcbj's decision 1, the console's
        // #446 pattern): the portal is a static application signing in in
        // the browser with PKCE, so it holds no credential — and every token
        // issued to it is DPoP-bound to a key the browser cannot export
        // (`sender_constraints.js`, DPOP_BOUND_PUBLIC_CLIENTS). It was
        // private_key_jwt while the server signed in for it.
        token_endpoint_auth_method: 'none'
      } },
    // THE REPORTS APPLICATION (#956). The portal's pattern: a static
    // application signing in in the browser as the public client
    // `sts-report`, PKCE, every token DPoP-bound. `/report` reads the
    // ambient realm's session, so a realm without this entry could not
    // sign anybody in. It holds delegated permission grants of the two
    // report scopes (#1141), as the console holds them of `admin:read` and
    // `admin:write`, and the native roles REPORT_USE and REPORT_ADMIN
    // decide at issuance who is issued them (`common/roles.js`,
    // `common/role_permissions.ts`). Until #1030 (2026-10-27) a resource
    // application `sts-report-api` DEFINED the two as delegated permissions
    // and this client held delegated permission grants of them, but the
    // browser asks for the bare words with `resource`, which then never
    // consulted a delegated permission grant, so it decided nothing and both
    // went. #1141 brought both back and made that path consult it.
    { identifier: 'sts-report',
      name: 'Reports',
      kinds: ['oauth2-client', 'oidc-relying-party'],
      protocols: ['OAuth 2.0 / OIDC'],
      realmScope: 'every',
      description: 'seeded at startup: this service\'s own reports at ' +
                   '/report (applications.seedInternal)',
      // Delegated permission grants of both report permissions on
      // `sts-report-api` (#1141).
      attributes: { appAllowedProtocol: ['oauth2', 'oidc'],
                    oauthResponseMode: STATIC_SURFACE_RESPONSE_MODES.slice(0),
                    // #825: the same bound as the console. Reports is an
                    // administrative surface.
                    oauthMaxAuthAgeS: '3600',
                    oauthRefreshTokenTtlS: '3600',
                    oauthRefreshIdleSeconds: '900',
                    oauthDelegatedPermission: delegatedPermissionGrants(
                      REPORT_GRANTS),
                    // `email` and `offline_access` are not
                    // pre-approved: the page does not read email,
                    // and a refresh during the sign-on session
                    // does not need offline_access (ASVS 10.2.3).
                    oauthGlobalConsent: ['openid', 'profile', 'report:use',
                                         'report:admin', 'report:read'] },
      registration: {
        client_id: 'sts-report',
        client_name: 'Reports',
        client_id_issued_at: issued,
        registration_access_token: randomId(24),
        registration_client_uri: helpers.rebaseTo(base, 'oauth-oidc') +
                                 '/oauth2/register/sts-report',
        client_uri: helpers.rebaseTo(base, 'report') + '/report',
        application_type: 'web',
        redirect_uris: [helpers.rebaseTo(base, 'report') +
                        '/report/callback'],
        post_logout_redirect_uris: [helpers.rebaseTo(base, 'report') +
                                    '/report'],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        // What the browser asks on the first request. `profile` supplies
        // preferred_username. The report words are delegated permissions,
        // not this string (ASVS 10.2.3).
        scope: 'openid profile',
        token_endpoint_auth_method: 'none'
      } },
    // THE CLIENT EVERY MACHINE CALLER HERE STARTS AS (#1139, 2026-10-29). It
    // was `sts-management-api` until #1139 made that identifier the
    // management API ITSELF, as a resource (`apiResourceApplications()`,
    // below): rcbj, "The API application object ... will never be used to
    // authenticate an application. A separate application object has to be
    // created for any API client." This is that separate object, and it took
    // over everything the old client carried — `adminApi.clientSecret`, the
    // OpenBao seeding, the test launchers, the companion, the AWS reset.
    //
    // It calls `/admin-api` and `/report-api`: a member of ADMIN_READ,
    // ADMIN_WRITE and REPORT_USE (`common/roles.js`'s `seedApplications`),
    // declaring the three scopes those roles authorize. NOT `/account-api`,
    // which acts only on a person (rcbj's decision on #1139): a
    // client_credentials token has no account there to act on.
    // THE CLIENT A REMOTE PEP GETS ITS MANAGEMENT API TOKEN AS (#1827). rcbj:
    // "Every log event pushed to iya-sts must be through an authenticated
    // request on the mgmt API. Tie access to the built in group of remote
    // PEPs", and the route he chose reuses what exists: a remote PEP is
    // already a PERSON-kind entry in the `remote-peps` group holding its
    // client certificate (`xacml/CLAUDE.md`), so it signs an RFC 7523
    // assertion about ITSELF with that certificate's key
    // (`person_assertions.js`, 3ab — a person may assert only about
    // themselves) and presents it as a jwt-bearer grant through this client.
    //
    // * PUBLIC, because the credential is the PEP's own assertion and this
    //   client is only what the grant is presented through; every PEP in the
    //   realm uses the same one, and none holds a secret for it.
    // * ONE DELEGATED PERMISSION GRANT, `xacml:pep-audit` on
    //   `sts-management-api` — the client's half. The person's half is
    //   REMOTE_PEPS, asked at issuance and on every call (`roles.js`).
    // * BOUND TOKENS (RFC 8705 section 3): a PEP speaks to this service over
    //   mutual TLS already, so its token is bound to the certificate it
    //   presented and is worth nothing off that connection — which is also
    //   what the token endpoint asks of a client naming `/admin-api`
    //   (#1050).
    // * EVERY REALM: a PEP registers to the realm whose policy it pulls.
    //
    // **AND THE TOKEN CREDENTIAL (#1827's follow-up, rcbj-approved,
    // 2026-11-16).** Every call a PEP makes to this service is to carry a
    // DPoP-bound (RFC 9449) access token from this client in place of its
    // client certificate, one per audience: `xacml:pep` on
    // `sts-xacml-pep-api` (/xacml/pep/* and POST /xacml/pip) and
    // `authzen:evaluate` on `sts-authzen-api` (the edge PDP's forward to
    // /access/v1) beside `xacml:pep-audit`. Every token to this client is
    // DPoP-bound (`sender_constraints.js`). PHASE 4 DROPPED ITS RFC 8705
    // FLAG (rcbj, 2026-11-16): `tls_client_certificate_bound_access_tokens`
    // was declared from #1827 through phase 3, while a PEP still presented
    // its client certificate, and a DPoP binding stood for it. The PEP no
    // longer presents a certificate to this service, so there is nothing to
    // declare, and an entry an earlier build seeded with it has it cleared
    // at start (`fillRetiredClientFlags()`).
    { identifier: 'sts-remote-pep',
      name: 'Remote PEP',
      kinds: ['oauth2-client'],
      protocols: ['OAuth 2.0'],
      realmScope: 'every',
      description: 'seeded at startup: the client a remote XACML PEP ' +
                   'presents its RFC 7523 self-assertion through, for a ' +
                   'token to push its decision records to /admin-api ' +
                   '(applications.seedInternal)',
      attributes: { appAllowedProtocol: ['oauth2'],
                    oauthDelegatedPermission: delegatedPermissionGrants(
                      REMOTE_PEP_GRANTS),
                    oauthGlobalConsent: ['xacml:pep-audit', 'xacml:pep',
                                         'authzen:evaluate'] },
      registration: {
        client_id: 'sts-remote-pep',
        client_name: 'Remote PEP',
        client_id_issued_at: issued,
        registration_access_token: randomId(24),
        registration_client_uri: helpers.rebaseTo(base, 'oauth-oidc') +
                                 '/oauth2/register/sts-remote-pep',
        application_type: 'web',
        // No redirect URI and no response type: a back-channel client on one
        // grant, sts-api-client's reason.
        redirect_uris: [],
        grant_types: ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
        response_types: [],
        scope: '',
        token_endpoint_auth_method: 'none'
      } },
    { identifier: 'sts-api-client',
      name: 'API client',
      kinds: ['oauth2-client'],
      protocols: ['OAuth 2.0'],
      // EVERY REALM SINCE 2026-09-14 (#32), and it was the default realm only.
      // A trust realm has administrators of its own now, and rule 7 owes each
      // of them the machine door to their realm: a token this realm's
      // authorization server issues to this realm's copy of the client works
      // at `/realm/<id>/admin-api` and nowhere else, and never at a
      // service-wide operation (`mgmt-api/admin_api.ts`'s gate and
      // `admin-ui/admin_scope.ts`). The default realm's copy is still the
      // service's and works everywhere. (Written of `sts-management-api`;
      // carried over with the rest by #1139.)
      realmScope: 'every',
      description: 'seeded at startup: the client this service\'s own ' +
                   'management API (/admin-api) and reports API ' +
                   '(/report-api) are called as (applications.seedInternal)',
      // Declared OAuth 2.0 alone, the console's reason: a client_credentials
      // client with no ID Token, so not OpenID Connect.
      // Delegated permission grants of admin:read, admin:write,
      // admin:security (#645) and report:use (#1141).
      attributes: { appAllowedProtocol: ['oauth2'],
                    oauthDelegatedPermission: delegatedPermissionGrants({
                      'sts-management-api': ['admin:read', 'admin:write',
                                             'admin:security'],
                      'sts-report-api': ['report:use'] }) },
      registration: {
        client_id: 'sts-api-client',
        client_name: 'API client',
        client_id_issued_at: issued,
        // CONFIGURED WHERE THERE IS ONE, and minted otherwise. Since
        // `/admin-api` began requiring an access token, a secret that is
        // regenerated on every start is a bootstrap hole rather than a
        // convenience: it is readable only THROUGH the API it unlocks, so a
        // restart would leave nobody able to get a token.
        // `adminApi.clientSecret` is how a deployment — and every test launcher
        // — pins it.
        // The PINNED secret is the default realm's alone (2026-09-14, #32): a
        // realm's copy is a different client, and one secret opening every
        // realm's management API would be one credential for every realm.
        client_secret: (realms.isDefault() &&
                        String(config.value('adminApi.clientSecret') || '')) ||
                       randomId(24),
        // A LIFETIME, AS EVERY OTHER SECRET HAS (#2220): it expires
        // oauth2.clientSecretLifetimeDays after it is seeded (0 means
        // never), the daily client-secret job warns before then, and a
        // rotation — the console's, or a new adminApi.clientSecret
        // adopted at start — replaces it. An entry seeded before #2220
        // keeps the 0 it was written with.
        client_secret_expires_at: defaultClientSecretExpiry(issued),
        registration_access_token: randomId(24),
        registration_client_uri: helpers.rebaseTo(base, 'oauth-oidc') +
                                 '/oauth2/register/sts-api-client',
        client_uri: helpers.rebaseTo(base, 'admin-console') +
                    '/admin/api-explorer',
        application_type: 'web',
        // NO redirect URI and no response type: this one is a back-channel
        // client on client_credentials, and a redirect URI on it would be a
        // registration saying it can do a flow it cannot.
        redirect_uris: [],
        grant_types: ['client_credentials'],
        response_types: [],
        scope: '',
        token_endpoint_auth_method: 'client_secret_basic'
      } }
  ]);
  rows.push.apply(rows, /** @type {any} */ (debuggerApplications()));
  log.debug("Leaving internalApplications(). " + rows.length + " row(s).");
  return rows;
}

// One of them. Returns whether an entry was CREATED, which is not the same as
// whether all is well: an identifier already in the registry is the ordinary
// outcome of an operator having made one by hand, and it is left exactly as it
// is rather than overwritten.
function seedInternalApplication(spec) {
  log.debug("Entering seedInternalApplication(). identifier=" +
            spec.identifier);
  const loaded = load(spec.identifier);
  if (loaded.known) {
    log.debug("Leaving seedInternalApplication(). It is already here and was " +
              "left alone.");
    return false;
  }
  const record = loaded.record;
  const now = Date.now();
  record.registered = true;
  setField(record, 'appRegisteredBy', 'startup');
  record.firstAt = now;
  record.lastAt = now;
  record.name = spec.name;
  spec.kinds.forEach(function (kind) {
    addTo(record.kinds, kind);
  });
  spec.protocols.forEach(function (protocol) {
    addTo(record.protocols, protocol);
  });
  noteDescription(record, spec.description);
  applyRegistrationFields(record, spec.registration, undefined,
                          { created: true });
  // A SEED THAT NAMES ITS RESPONSE MODES (ASVS 5.0.0 10.4.12) names exactly
  // the ones its surface asks for, which may not be its response types'
  // derivation — the static surfaces use `fragment` with `code` (#1454) —
  // so the list REPLACES the derived one rather than adding to it, which
  // is what a `multi` setField() below would do.
  if (spec.attributes && spec.attributes.oauthResponseMode) {
    delete record.fields.oauthResponseMode;
  }
  // ANYTHING THAT IS NOT AN RFC 7591 MEMBER, and today that is one attribute:
  // `oauthGlobalConsent`. It goes through `setField()` like every other write
  // here, so a name that is not in the schema is REFUSED with a warning rather
  // than written as an attribute nothing publishes — which is the check that
  // makes a typo here visible instead of quietly producing a client that
  // prompts for consent forever.
  Object.keys(spec.attributes || {}).forEach(function (name) {
    setField(record, name, spec.attributes[name]);
  });
  // A seed's own attributes must not leave the flag disagreeing with the
  // method the registration wrote (#466).
  recordOauthConfidential(record);
  // QUIET (#221 P5): the service provisioning its own clients when a realm
  // or the process starts is not a change to a principal anybody could have
  // known — see save()'s header.
  if (!save(record, { quiet: true })) {
    log.warn(errorCodes.tag('STS-REG-0020') +
             'applications: "' + spec.identifier + '" was not seeded — the ' +
             'ou=applications container is full (applications.max) or the ' +
             'directory is. Nothing else is affected; the surface it names ' +
             'answers exactly as it did.');
    log.debug("Leaving seedInternalApplication(). The container would not " +
              "take it.");
    return false;
  }
  // The same row an RFC 7591 registration writes, with the channel saying
  // where it came from. NO CREDENTIAL IS NAMED — audit.js's rule, and this is
  // one of the two places in this module that holds one.
  audit.audit({
    action: 'application.create', actor: '', protocol: 'internal',
    channel: 'internal', target: spec.identifier,
    summary: 'Application "' + spec.identifier + '" was seeded at startup (' +
             spec.name + ')',
    detail: { identifier: spec.identifier, kinds: spec.kinds.join(', '),
              registered: true, seeded: true }
  });
  log.debug("Leaving seedInternalApplication(). Created.");
  return true;
}

// THE PERMISSIONS ADDED TO A SEEDED API AFTER IT WAS FIRST SEEDED (#1827),
// filled where they are ABSENT. A seeded entry that already exists is left
// exactly as it is by `seedInternalApplication()`, so without this a service
// upgraded from 1.1.0 would hold an `sts-management-api` that defines no
// `xacml:pep-audit`: the delegated permission grant the new `sts-remote-pep`
// is seeded with would name nothing, and no PEP could ever be issued the
// scope. Backwards compatibility is required from 1.0.0 (rcbj, 2026-11-11),
// and this is the upgrade, in #825's shape above: only a NAME the entry does
// not define is added, a description an administrator wrote is kept, and the
// list names each addition rather than filling every row of the table, so a
// permission somebody took off before this release does not come back.
const PERMISSIONS_ADDED_SINCE_SEED = Object.freeze({
  'sts-management-api': Object.freeze(['xacml:pep-audit']),
  // #2168: the two read scopes the portal and the reports application now
  // sign in with.
  'sts-account-api': Object.freeze(['account:read']),
  'sts-report-api': Object.freeze(['report:read'])
});

// THE DELEGATED PERMISSION GRANTS THE PORTAL AND THE REPORTS APPLICATION ARE
// SEEDED WITH, one table each for the seed and the fill below (#2168): each
// signs in with a READ scope (`account:read`, `report:read`) and asks a
// second authorization for the scope that writes the first time it writes,
// so an entry seeded before 1.2.0 is given the read one on the next start.
const PORTAL_GRANTS = Object.freeze({
  'sts-account-api': Object.freeze(['account:manage', 'account:read']),
  'sts-management-api': Object.freeze(['owner:read', 'owner:write'])
});
const REPORT_GRANTS = Object.freeze({
  'sts-report-api': Object.freeze(['report:use', 'report:admin',
                                   'report:read'])
});

// THE DELEGATED PERMISSION GRANTS `sts-remote-pep` IS SEEDED WITH (#1827 and
// its follow-up), one table for the seed and the fill below.
const REMOTE_PEP_GRANTS = Object.freeze({
  'sts-management-api': Object.freeze(['xacml:pep-audit']),
  'sts-xacml-pep-api': Object.freeze(['xacml:pep']),
  'sts-authzen-api': Object.freeze(['authzen:evaluate'])
});

// THE DELEGATED PERMISSION GRANTS AND GLOBAL CONSENTS ADDED TO A SEEDED
// CLIENT AFTER IT WAS FIRST SEEDED (#1827's follow-up), filled where ABSENT,
// for `PERMISSIONS_ADDED_SINCE_SEED`'s reason: an `sts-remote-pep` seeded by
// a build before the token credential holds `xacml:pep-audit` alone, so its
// PEP could never be issued the two scopes a token-holding PEP asks for. A
// value already held is left as it is, and only the NAMES listed here are
// added — one an administrator took off before this release is added again,
// which is the cost of a list that cannot tell "never had" from "removed".
const CLIENT_GRANTS_ADDED_SINCE_SEED = Object.freeze({
  'sts-user-portal': Object.freeze({
    grants: Object.freeze({
      'sts-account-api': Object.freeze(['account:read'])
    }),
    consents: Object.freeze(['account:read'])
  }),
  'sts-report': Object.freeze({
    grants: Object.freeze({
      'sts-report-api': Object.freeze(['report:read'])
    }),
    consents: Object.freeze(['report:read'])
  }),
  'sts-remote-pep': Object.freeze({
    grants: Object.freeze({
      'sts-xacml-pep-api': Object.freeze(['xacml:pep']),
      'sts-authzen-api': Object.freeze(['authzen:evaluate'])
    }),
    consents: Object.freeze(['xacml:pep', 'authzen:evaluate'])
  })
});

function fillClientGrants() {
  log.debug("Entering fillClientGrants().");
  let wrote = 0;
  Object.keys(CLIENT_GRANTS_ADDED_SINCE_SEED).forEach(function (identifier) {
    const loaded = load(identifier);
    if (!loaded.known) {
      return;
    }
    const record = loaded.record;
    const wanted = CLIENT_GRANTS_ADDED_SINCE_SEED[identifier];
    const held = valuesOf(record.fields.oauthDelegatedPermission)
      .map(String);
    const missing = delegatedPermissionGrants(wanted.grants)
      .filter(function (one) {
        return held.indexOf(one) < 0;
      });
    const consented = valuesOf(record.fields.oauthGlobalConsent).map(String);
    const unconsented = wanted.consents.filter(function (one) {
      return consented.indexOf(one) < 0;
    });
    if (!missing.length && !unconsented.length) {
      return;
    }
    // Multi-valued fields: setField() ADDS these to what is held.
    const ok = (!missing.length ||
                setField(record, 'oauthDelegatedPermission', missing)) &&
      (!unconsented.length ||
       setField(record, 'oauthGlobalConsent', unconsented)) &&
      save(record, { quiet: true });
    if (!ok) {
      log.warn(errorCodes.tag('STS-REG-0020') +
               'applications: "' + identifier + '" was not given the ' +
               'delegated permission grant(s) ' +
               missing.concat(unconsented).join(', ') + ' — the directory ' +
               'would not take the write. Its PEPs are issued nothing for ' +
               'them until it holds them.');
      return;
    }
    audit.audit({
      action: 'application.update', actor: '', protocol: 'internal',
      channel: 'internal', target: identifier,
      summary: 'Application "' + identifier + '" was given the delegated ' +
               'permission grant(s) ' +
               (missing.join(', ') || '(none)') + ' and the global ' +
               'consent(s) ' + (unconsented.join(', ') || '(none)') +
               ' this release seeds it with',
      detail: { identifier: identifier,
                attribute: 'oauthDelegatedPermission',
                added: missing.concat(unconsented).join(', '),
                seeded: true }
    });
    wrote++;
  });
  log.debug("Leaving fillClientGrants(). " + wrote + " written.");
  return wrote;
}

// THE RFC 8705 FLAG A SEEDED CLIENT NO LONGER DECLARES (#1827's follow-up,
// phase 4, rcbj 2026-11-16), CLEARED WHERE IT IS `TRUE`. `sts-remote-pep`
// was seeded with `tls_client_certificate_bound_access_tokens` from #1827
// through phase 3, by builds no release carried (1.0.0 has no such client),
// and a DPoP binding stood for it at the token endpoint, at the management
// API and at its binding rule. Phase 4 drops both the flag and that
// exception, so an entry still holding the flag would have its PEPs'
// token requests refused (STS-OAUTH-0487: no certificate to bind to) —
// every remote PEP of a development or test deployment upgraded across
// this change. The flag is removed rather than kept beside an exception:
// every token to this client is DPoP-bound, and its PEPs present no
// certificate to this service, so `TRUE` here can only ever refuse them.
// Cleared at every start, as the seed itself is applied at every start;
// `FALSE` and an absent flag are left as they are.
const CLIENT_FLAGS_RETIRED_SINCE_SEED = Object.freeze({
  'sts-remote-pep': Object.freeze([TLS_BOUND_TOKENS_ATTRIBUTE])
});

function fillRetiredClientFlags() {
  log.debug("Entering fillRetiredClientFlags().");
  let wrote = 0;
  Object.keys(CLIENT_FLAGS_RETIRED_SINCE_SEED).forEach(function (identifier) {
    const loaded = load(identifier);
    if (!loaded.known) {
      return;
    }
    const record = loaded.record;
    const cleared = CLIENT_FLAGS_RETIRED_SINCE_SEED[identifier].filter(
      function (name) {
        return String(valuesOf(record.fields[name])[0] || '')
          .toUpperCase() === 'TRUE';
      });
    if (!cleared.length) {
      return;
    }
    cleared.forEach(function (name) {
      delete record.fields[name];
    });
    if (!save(record, { quiet: true })) {
      log.warn(errorCodes.tag('STS-REG-0020') +
               'applications: "' + identifier + '" still declares ' +
               cleared.join(', ') + ' — the directory would not take the ' +
               'write. Its token requests without a client certificate are ' +
               'refused (STS-OAUTH-0487) until the flag is removed.');
      return;
    }
    audit.audit({
      action: 'application.update', actor: '', protocol: 'internal',
      channel: 'internal', target: identifier,
      summary: 'Application "' + identifier + '" no longer declares ' +
               cleared.join(', ') + ', which this release does not seed it ' +
               'with',
      detail: { identifier: identifier, attribute: cleared.join(', '),
                removed: cleared.join(', '), seeded: true }
    });
    wrote++;
  });
  log.debug("Leaving fillRetiredClientFlags(). " + wrote + " written.");
  return wrote;
}

// THE RESPONSE MODES THE THREE STATIC SURFACES ASK FOR, WRITTEN ONCE INTO
// AN ENTRY SEEDED BEFORE THEY WERE (rcbj on #2374, ASVS 5.0.0 10.4.12). The
// console, the portal and the reports application are seeded with
// STATIC_SURFACE_RESPONSE_MODES since #2340, and an entry seeded before
// that holds an EMPTY `oauthResponseMode` — which product mode now derives
// at request time from `code`, a list with no `fragment`, the mode their
// runtime asks for (#1454). Unfilled, every administrator of a product
// deployment would be locked out of the console on its first start after
// the upgrade. So an EMPTY list is given the seeded one here; a list with
// anything in it is an administrator's choice and is never touched.
//
// WHEN, AND WHY THAT IS SOON ENOUGH: this runs inside
// seedInternalApplications() — AHEAD of its `applications.seedInternal`
// return, because a deployment that turned seeding off after an older seed
// still holds these three entries with an empty list, and would otherwise
// be refused 1016 at every console, portal and reports sign-in — which `ldap_server.js` calls at load, every
// realm's builder calls when a realm is made, and
// `service_state.ts`'s reseedAfterRestore() calls in every realm once the
// store has restored the directory — a step of the start chain, after
// coordination and before the signing keys settle, and so before the front
// process binds any listener and before a request worker answers (each
// worker runs the same chain). No sign-in can reach the request check
// first.
//
// SEVERAL NODES AT ONCE: the write is conditional on the list being empty
// and writes the same value wherever it runs, so two nodes filling one
// entry write the same list, and a second run finds it filled and writes
// nothing. Quiet, audited and logged as the other fills are.
function fillStaticSurfaceResponseModes() {
  log.debug("Entering fillStaticSurfaceResponseModes().");
  let wrote = 0;
  STATIC_SURFACE_CLIENT_IDS.forEach(function (identifier) {
    const loaded = load(identifier);
    if (!loaded.known) {
      return;
    }
    const record = loaded.record;
    const held = valuesOf(record.fields.oauthResponseMode)
      .map(function (one) {
        return String(one).trim();
      })
      .filter(Boolean);
    if (held.length) {
      return;
    }
    const modes = STATIC_SURFACE_RESPONSE_MODES.slice(0);
    delete record.fields.oauthResponseMode;
    // The start wrote this, as it wrote the entry: an entry seeded before
    // `appRegisteredBy` existed is marked as the seed's; one somebody else
    // registered keeps its mark.
    if (!valuesOf(record.fields.appRegisteredBy).length) {
      setField(record, 'appRegisteredBy', 'startup');
    }
    if (!setField(record, 'oauthResponseMode', modes) ||
        !save(record, { quiet: true })) {
      log.warn(errorCodes.tag('STS-REG-0020') +
               'applications: "' + identifier + '" was not given the ' +
               'response modes ' + modes.join(', ') + ' — the directory ' +
               'would not take the write. In product mode its empty list ' +
               'is derived from code, which holds no fragment, so its ' +
               'sign-in is refused (STS-OAUTH-1016) until it holds them.');
      return;
    }
    audit.audit({
      action: 'application.update', actor: '', protocol: 'internal',
      channel: 'internal', target: identifier,
      summary: 'Application "' + identifier + '" was given the response ' +
               'modes ' + modes.join(', ') + ' this release seeds it with',
      detail: { identifier: identifier, attribute: 'oauthResponseMode',
                added: modes.join(', '), seeded: true }
    });
    wrote++;
  });
  log.debug("Leaving fillStaticSurfaceResponseModes(). " + wrote +
            " written.");
  return wrote;
}

function fillApiPermissions() {
  log.debug("Entering fillApiPermissions().");
  let wrote = 0;
  Object.keys(PERMISSIONS_ADDED_SINCE_SEED).forEach(function (identifier) {
    const loaded = load(identifier);
    if (!loaded.known) {
      return;
    }
    const record = loaded.record;
    const have = valuesOf(record.fields.oauthPermission).map(function (one) {
      return String(one).split('|')[0].trim();
    });
    const defined = API_PERMISSIONS[identifier].permissions;
    const missing = PERMISSIONS_ADDED_SINCE_SEED[identifier].filter(
      function (name) {
        return have.indexOf(name) < 0;
      });
    if (!missing.length) {
      return;
    }
    // A multi-valued field: setField() ADDS these to what is held.
    const values = missing.map(function (name) {
      const row = defined.filter(function (one) {
        return one[0] === name;
      })[0];
      return permissionValueOf(name, row ? row[1] : '');
    });
    if (!setField(record, 'oauthPermission', values) ||
        !save(record, { quiet: true })) {
      log.warn(errorCodes.tag('STS-REG-0020') +
               'applications: "' + identifier + '" was not given the ' +
               'permission(s) ' + missing.join(', ') + ' — the directory ' +
               'would not take the write. A client holding a delegated ' +
               'permission grant of one is issued nothing for it until it ' +
               'is defined.');
      return;
    }
    audit.audit({
      action: 'application.update', actor: '', protocol: 'internal',
      channel: 'internal', target: identifier,
      summary: 'Application "' + identifier + '" was given the ' +
               'permission(s) ' + missing.join(', ') + ' this release ' +
               'defines on it',
      detail: { identifier: identifier, attribute: 'oauthPermission',
                added: missing.join(', '), seeded: true }
    });
    wrote++;
  });
  log.debug("Leaving fillApiPermissions(). " + wrote + " written.");
  return wrote;
}

// Writes a hosted session bound only where the attribute is ABSENT. A
// stored number, including one an administrator confirmed, is kept. A
// value removed with ldapmodify is absent and comes back as the shipped
// number. Quiet, because a start that fills what the seed already stated
// is not a change a person made. Does not go through updateApplication(),
// so it does not ask for confirm.
function fillHostedSessionBounds() {
  log.debug("Entering fillHostedSessionBounds().");
  let wrote = 0;
  HOSTED_SESSION_CLIENTS.forEach(function (identifier) {
    const loaded = load(identifier);
    if (!loaded.known) {
      return;
    }
    const record = loaded.record;
    const bounds = HOSTED_SESSION_BOUNDS[identifier];
    const filled = [];
    Object.keys(bounds).forEach(function (name) {
      const have = valuesOf(record.fields[name])[0];
      if (have !== undefined && String(have).trim() !== '') {
        return;
      }
      if (setField(record, name, bounds[name])) {
        filled.push(name);
      }
    });
    if (!filled.length) {
      return;
    }
    if (!save(record, { quiet: true })) {
      log.warn(errorCodes.tag('STS-REG-0020') +
               'applications: "' + identifier + '" was not given its ' +
               'hosted session bound — the directory would not take the ' +
               'write. The shipped number is still what enforcement uses.');
      return;
    }
    audit.audit({
      action: 'application.update', actor: '', protocol: 'internal',
      channel: 'internal', target: identifier,
      summary: 'Application "' + identifier + '" was given its hosted ' +
               'session bound (' + filled.join(', ') + ')',
      detail: { identifier: identifier, attribute: filled.join(', '),
                hostedSessionBound: true, seeded: true }
    });
    wrote++;
  });
  log.debug("Leaving fillHostedSessionBounds(). " + wrote + ".");
  return wrote;
}

// Called by `ldap_server.js` the moment it has filled setDirectory() — which is
// the earliest point at which there is a container to write into, and the
// latest at which the entries are there before anything can ask for them.
/**
 * Seeds the applications this service's own surfaces sign in as; called by
 * `ldap_server.js` once it has filled the directory slot.
 *
 * @param options - `scope`: `default` seeds every row, anything else only the
 *   rows for every realm
 * @returns how many entries were made
 */
function seedInternalApplications(options) {
  log.debug("Entering seedInternalApplications(). scope=" +
            String((options || {}).scope || 'default'));
  if (!config.value('applications.seedInternal')) {
    // #2374: the static surfaces' empty response-mode lists are filled even
    // with seeding off — an entry an older seed wrote is still here, and in
    // product an empty list would refuse its sign-in (STS-OAUTH-1016).
    if (store()) {
      fillStaticSurfaceResponseModes();
    }
    log.info('applications: the console and the management API were not ' +
             'seeded as applications; applications.seedInternal is off.');
    log.debug("Leaving seedInternalApplications(). The setting is off.");
    return 0;
  }
  if (!store()) {
    log.warn(errorCodes.tag('STS-REG-0002') +
             'applications: the console and the management API were not ' +
             'seeded — there is no directory in this process, so there is no ' +
             'ou=applications container to put them in. See store().');
    log.debug("Leaving seedInternalApplications(). There is no directory.");
    return 0;
  }
  // WHICH OF THEM BELONG IN THE REALM BEING SEEDED. `scope` is 'default' when
  // this is the process starting up and 'every' when a trust realm is being
  // built, and each row says which realms it belongs in — see the rows
  // themselves, where the answers are argued separately rather than
  // together. A realm gets the console, the portal, the reports client
  // and the management API. The debugger's stays in the default realm.
  const wanted = String((options || {}).scope || 'default');
  const rows = internalApplications().filter(function (one) {
    return wanted === 'default' || one.realmScope === 'every';
  });
  let made = 0;
  rows.forEach(function (one) {
    if (seedInternalApplication(one)) made++;
  });
  // #1717: the debugger's api is no longer an application of its own.
  if (wanted === 'default') {
    retireDebuggerApiApplication();
    // #2220: a changed adminApi.clientSecret, adopted as a rotation.
    adoptPinnedSecret();
  }
  // #825: an entry that already existed is left alone by the seed above.
  // Fill only the bound attributes that are absent, and never a number
  // already stored.
  const filled = fillHostedSessionBounds();
  // #1827: a permission this release added to a seeded API, where absent.
  fillApiPermissions();
  // #1827's follow-up: a delegated permission grant this release added to a
  // seeded client, where absent.
  fillClientGrants();
  // #1827's follow-up, phase 4: a flag this release no longer seeds a
  // client with, where an earlier build set it.
  fillRetiredClientFlags();
  // #2374: the static surfaces' response modes, where an entry seeded
  // before them holds none (ASVS 5.0.0 10.4.12).
  fillStaticSurfaceResponseModes();
  log.info('applications: ' + made + ' of this service\'s own ' + rows.length +
           ' application(s) were seeded' +
           (wanted === 'default' ? '' : ' into this realm') +
           '. An existing entry is left as it is, so an edit survives a ' +
           'restart, and none of these can be deleted. ' + filled +
           ' hosted session bound(s) were filled where absent.');
  log.debug("Leaving seedInternalApplications(). " + made + " created.");
  return made;
}

// ---------------------------------------------------------------------------
// APPLICATION-SCOPED FINE-GRAINED AUTHORIZATION (#564): THE APPLICATION'S
// HALF, AND THE LIFECYCLE SLOT.
//
// Every application CREATED gets a default fine-grained policy and every
// application DELETED has its policy retired — disabled, kept, marked
// orphaned (rcbj's decisions 2 and 3). The policy and its lifecycle are
// `xacml/fga_policies.ts`'s; this module only says WHEN, through a slot that
// module fills at 23c (`setFgaLifecycle()`), and keeps the two attributes
// on the entry (`fgaStateOf()`, `setFgaState()`).
//
// **A SLOT AND NOT A REQUIRE, AND RULE 3e'S TEST ANSWERS YES BOTH WAYS
// ROUND.** A require from here to `xacml/fga_policies` at load would close a
// cycle — that module requires this one, to read and write the two
// attributes — and would load the XACML store and templates into whatever
// first requires this module, which is nearly everything and long before
// 23c: their `InstanceSlot`s would build default instances there and the
// composition root's install would then be refused. (It would also have put
// the XACML family into the parent project's Kerberos COPY closure, which
// reached this module through `kerberos/krb5_delegation.ts` — an obligation
// until #1280, and the reason a LAZY require at the write, as
// `authzenAttributeProblem()` takes, was not enough; that one avoids the
// cycle and the early build.) The slot adds no require at all, and the
// arrangement stands. The other way round is the natural direction and is
// what `fga_policies.ts` does.
//
// **WHAT IS CALLED, AND WHAT IS NOT.** `createApplication()` — the console,
// `/admin-api` and an LDIF import, which creates through it — and
// `deleteApplication()`, which every deletion goes through. NOT a
// development-mode sighting (`seen()`), an RFC 7591 registration, or this
// service's own seeded applications: each of those files an entry nobody
// with the console created, the first two at an unauthenticated caller's
// request, and a policy written per entry there would let such a caller
// fill `ou=policies` to `xacml.maxPolicies` and lock administrators out of
// writing policies at all. Every one of them gets its policy the first time
// fine-grained authorization is enabled on it — decision 2's own fallback —
// and so does an application created before the slot was filled.
//
// VALIDATED WHOLE: `created` without `deleted` would make policies that are
// never retired, and without `undone` an import's undo would retire a
// policy whose create did not stand (#1590). That is the half of decision
// 3 an audit depends on.
// Nothing a hook does may fail the create or the delete it follows — the
// application is already written or gone — so a throw is logged under
// STS-FGA-0010 and the act stands.
// ---------------------------------------------------------------------------
let fgaLifecycle = null;

/**
 * Installs the fine-grained authorization lifecycle hooks; filled by
 * `xacml/fga_policies.ts` when it is wired at 23c.
 *
 * @param hooks - `created(identifier, actor)`, `deleted(identifier, actor,
 *   policy)` and `undone(identifier, actor, policy)` — `policy` the
 *   deleted entry's appFgaPolicy, read before the entry went — all three
 *   or none; null removes them
 */
function setFgaLifecycle(hooks) {
  log.debug("Entering setFgaLifecycle().");
  const whole = !!hooks && typeof hooks.created === 'function' &&
                typeof hooks.deleted === 'function' &&
                typeof hooks.undone === 'function';
  if (hooks && !whole) {
    log.warn(errorCodes.tag('STS-FGA-0011') +
             'applications: the fine-grained authorization lifecycle slot ' +
             'was offered without created, deleted and undone, and was ' +
             'not installed. Applications created now get their policy ' +
             'when fine-grained authorization is first enabled on them.');
  }
  fgaLifecycle = whole ? hooks : null;
  log.debug("Leaving setFgaLifecycle(). " +
            (fgaLifecycle ? "Installed." : "Not installed."));
}

/**
 * Returns the installed lifecycle hooks, so that a test which replaces them
 * can put back what was there.
 *
 * @returns the hooks, or null
 */
function fgaLifecycleInstalled() {
  log.debug("Entering fgaLifecycleInstalled().");
  log.debug("Leaving fgaLifecycleInstalled().");
  return fgaLifecycle;
}

// Calls one hook, and never lets it fail the act it follows.
function fgaHook(which, identifier, actor, policy) {
  log.debug("Entering fgaHook(). " + which + " " + identifier);
  if (!fgaLifecycle) {
    log.debug("Leaving fgaHook(). No lifecycle installed.");
    return;
  }
  try {
    const answer = fgaLifecycle[which](String(identifier), actor || '',
                                       policy || '');
    if (answer && answer.ok === false) {
      log.warn(errorCodes.tag('STS-FGA-0010') +
               'applications: "' + identifier + '" was ' + which + ', and ' +
               'its fine-grained authorization policy was not ' +
               (which === 'created' ? 'created'
                 : (which === 'undone' ? 'removed' : 'retired')) + ': ' +
               (answer.why || (answer.errors || []).join(' ') ||
                'no reason given') + '.');
    }
  } catch (e) {
    log.debug("Caught in fgaHook(): " + ((e && e.message) || e));
    // Logged and not rethrown: the application is already written or
    // already gone, and a 500 for an act that happened would be a lie.
    log.warn(errorCodes.tag('STS-FGA-0010') +
             'applications: the fine-grained authorization ' + which +
             ' hook threw for "' + identifier + '": ' +
             ((e && e.message) || e));
  }
  log.debug("Leaving fgaHook().");
}

/**
 * Reads an application's fine-grained authorization attributes.
 *
 * @param identifier - the application's identifier
 * @returns `{ known, policy, enforced }`: whether the registry holds it, its
 *   appFgaPolicy ('' when none) and whether appFgaEnforced is TRUE
 */
function fgaStateOf(identifier) {
  log.debug("Entering fgaStateOf(). identifier=" + identifier);
  const loaded = load(String(identifier));
  if (!loaded.known) {
    log.debug("Leaving fgaStateOf(). Unknown.");
    return { known: false, policy: '', enforced: false };
  }
  const fields = loaded.record.fields;
  const policy = String(valuesOf(fields.appFgaPolicy)[0] || '');
  const enforced = String(valuesOf(fields.appFgaEnforced)[0] || '')
    .toUpperCase() === 'TRUE';
  log.debug("Leaving fgaStateOf(). policy=" + policy + " enforced=" +
            enforced);
  return { known: true, policy: policy, enforced: enforced };
}

// THE APPLICATIONS THAT ENFORCE FINE-GRAINED AUTHORIZATION (#564, P7), for
// the AuthZEN catalogue a remote PEP pulls (`xacml/xacml.ts`'s
// `authzenCatalogue()`): the edge PDP forwards an evaluation about one of
// these to the service rather than deciding it from the root. Read off the
// kept listing with no view built, as `ownerValues()` is, and SORTED, so the
// catalogue's sync token moves when the set changes and only then. A store
// that cannot be read THROWS rather than answering an empty list: an empty
// list would tell the edge to decide every enforcing application from the
// root, which is the restriction silently not applying.
/**
 * Lists the applications in the ambient realm whose `appFgaEnforced` is
 * TRUE.
 *
 * @returns their identifiers, sorted
 */
// THE APPLICATIONS DECLARED FOR A PROTOCOL FAMILY (#1168): what the UMA
// surface draws as the realm's resource servers, and what its discovery
// says. Read off the kept listing with no view built, as
// `applicationsEnforcingFga()` below is, and SORTED. A store that cannot be
// read answers an empty list here rather than throwing: this is a listing
// for a page and a document, never a decision — the policy decides a
// resource server's standing from the declaration on ITS entry.
/**
 * Lists the applications in the ambient realm declared for a protocol
 * family (`appAllowedProtocol`).
 *
 * @param family - the family id, as PROTOCOLS names it
 * @returns their identifiers, sorted
 */
function applicationsDeclaredFor(family) {
  log.debug("Entering applicationsDeclaredFor(). family=" + family);
  const wanted = String(family || '').trim().toLowerCase();
  const kept = listing();
  if (!kept || !wanted) {
    log.debug("Leaving applicationsDeclaredFor(). No store or no family.");
    return [];
  }
  const out = [];
  kept.items.forEach(function (item) {
    if (item.record.identifier &&
        declaredFamiliesOf(item.record).indexOf(wanted) >= 0) {
      out.push(String(item.record.identifier));
    }
  });
  out.sort();
  log.debug("Leaving applicationsDeclaredFor(). " + out.length + ".");
  return out;
}

function applicationsEnforcingFga() {
  log.debug("Entering applicationsEnforcingFga().");
  const kept = listing();
  if (!kept) {
    log.debug("Leaving applicationsEnforcingFga(). No store.");
    return [];
  }
  const out = [];
  kept.items.forEach(function (item) {
    const enforced = String(valuesOf(item.record.fields.appFgaEnforced)[0] ||
                            '').toUpperCase() === 'TRUE';
    if (enforced && item.record.identifier) {
      out.push(String(item.record.identifier));
    }
  });
  out.sort();
  log.debug("Leaving applicationsEnforcingFga(). " + out.length + ".");
  return out;
}

/**
 * Writes an application's fine-grained authorization attributes; the one
 * door `xacml/fga_policies.ts` writes them through. Audited as an
 * `application.update` naming the attributes.
 *
 * @param identifier - the application's identifier
 * @param change - `policy` (an entry name, '' to clear) and/or `enforced`
 *   (a boolean); a member left out is left as it is
 * @param options - `actor`
 * @returns `ok` and whether anything changed, or `ok: false` with `errors`
 */
function setFgaState(identifier, change, options) {
  log.debug("Entering setFgaState(). identifier=" + identifier);
  const asked = change || {};
  const opts = options || {};
  const loaded = load(String(identifier));
  if (!loaded.known) {
    log.debug("Leaving setFgaState(). Unknown.");
    return errorCodes.mark({ ok: false, errors: ['There is no application ' +
      'called "' + identifier + '" in this realm.'] }, 'STS-FGA-0009');
  }
  const record = loaded.record;
  const touched = [];
  if (asked.policy !== undefined) {
    const policy = String(asked.policy || '');
    if (String(valuesOf(record.fields.appFgaPolicy)[0] || '') !== policy) {
      if (policy) {
        record.fields.appFgaPolicy = policy;
      } else {
        delete record.fields.appFgaPolicy;
      }
      touched.push('appFgaPolicy');
    }
  }
  if (asked.enforced !== undefined) {
    const enforced = asked.enforced ? 'TRUE' : 'FALSE';
    if (String(valuesOf(record.fields.appFgaEnforced)[0] || 'FALSE')
          .toUpperCase() !== enforced) {
      record.fields.appFgaEnforced = enforced;
      touched.push('appFgaEnforced');
    }
  }
  if (!touched.length) {
    log.debug("Leaving setFgaState(). Nothing changed.");
    return { ok: true, changed: false };
  }
  if (!save(record, { actor: opts.actor || '' })) {
    log.debug("Leaving setFgaState(). The directory refused it.");
    return errorCodes.mark({ ok: false, errors: ['The directory would not ' +
      'write ' + touched.join(' and ') + ' on "' + identifier + '".'] },
      'STS-FGA-0012');
  }
  audit.audit({
    action: 'application.update', actor: opts.actor || '',
    protocol: 'console', channel: 'internal', target: String(identifier),
    summary: 'Application "' + identifier + '": fine-grained ' +
             'authorization ' + (touched.indexOf('appFgaEnforced') >= 0
               ? (asked.enforced ? 'enforced' : 'not enforced')
               : 'policy ' + (asked.policy ? 'set to "' + asked.policy + '"'
                                           : 'cleared')),
    detail: { identifier: String(identifier), attributes: touched,
              mode: 'fga' }
  });
  log.debug("Leaving setFgaState(). " + touched.join(', '));
  return { ok: true, changed: true };
}

// THE CONSOLE'S PROSE (#543 phase 2b). The `/admin-api` routes whose
// answers carry this module's tables: the directory's own page
// (`/admin-api/ldap/applications`: KINDS and SCHEMA), the Applications list
// and drill-down (`/admin-api/applications`: KINDS, PROTOCOLS, and a schema
// row's `what` as each attribute's note), and the create form's vocabulary
// (`/admin-api/applications/new`: KINDS, PROTOCOLS, and `what` again on
// every row of declarationAttributes()).
const PROSE_ROUTES = Object.freeze([
  '/admin-api/ldap/applications',
  '/admin-api/applications',
  '/admin-api/applications/new'
]);

/**
 * Extracts this module's console prose (#543 phase 2b): each kind's label
 * and sentence, each protocol family's label and sentence, and each object
 * class's and attribute's `what`.
 *
 * `from` is NOT extracted: it is where a value comes from, written mostly as
 * a route, a menu path or a protocol name ('POST /oauth2/register',
 * 'Protocols → SCIM → Clients'), which a translation would have to keep.
 * `familyWhy` is NOT extracted, though the schema answer carries it: it is
 * the reason in familyRefusal()'s refusal, and refusals stay English (#539).
 * `identifierName`, `overrides`, `where` and `kind` name identifiers.
 *
 * @returns {Record<string, string>} key → English
 */
function prose() {
  log.debug("Entering prose().");
  // Lazily, for the reason every module of this namespace gives: required
  // only when the extractor asks, so loading this module loads nothing new.
  const harvest = require('./server_prose').harvest;
  const out = Object.assign({},
    harvest('applications.kinds', KINDS, ['label', 'what']),
    harvest('applications.protocols', PROTOCOLS, ['label', 'what']),
    harvest('applications.schema', SCHEMA, ['what']));
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * Every application this service has ever been asked about, in one place: the
 * registry of `ou=applications`.
 *
 * The schema, the doors that write an entry (sightings, registration, the
 * console and the API), and the lookups and checks every protocol reads.
 *
 * @namespace
 */
module.exports = {
  // #2634: what an AKP key in didPublicKeyJwk may name, for
  // `tests/hybrid_surfaces.js`.
  DID_AKP_ALGS: DID_AKP_ALGS,
  // #543 phase 2b: the routes whose answers carry this module's prose, and
  // the prose by key.
  PROSE_ROUTES: PROSE_ROUTES,
  // #564: the fine-grained authorization lifecycle slot and the two
  // attributes' reader and writer.
  setFgaLifecycle: setFgaLifecycle,
  fgaLifecycleInstalled: fgaLifecycleInstalled,
  fgaStateOf: fgaStateOf,
  setFgaState: setFgaState,
  applicationsEnforcingFga: applicationsEnforcingFga,
  prose: prose,
  HOSTED_SURFACE_CLIENT_IDS: HOSTED_SURFACE_CLIENT_IDS,
  issuedJwtKeyPairValues: issuedJwtKeyPairValues,
  storeIssuedJwtKeyPair: storeIssuedJwtKeyPair,
  // #221 P5: the application credential-change diff, for its test.
  flushCredentialWrites: flushCredentialWrites,
  noteDirectoryWrite: noteDirectoryWrite,
  credentialSnapshotOf: credentialSnapshotOf,
  frontchannelOriginProblem: frontchannelOriginProblem,
  backchannelSchemeProblem: backchannelSchemeProblem,
  requiredRolesOf: requiredRolesOf,
  requiredRolesFrom: requiredRolesFrom,
  narrowedRoles: narrowedRoles,
  requiresNarrowedRoles: requiresNarrowedRoles,
  KINDS: KINDS,
  KIND_IDS: KIND_IDS,
  // The DECLARED protocol vocabulary, exported whole rather than as a list of
  // ids: the console draws a checkbox per row from the label and the prose, the
  // management API turns the ids into an `enum` in its document, and both read
  // one table — which is what stops a form offering a family the create would
  // refuse, the same property editableAttributes() gives the two edit selects.
  PROTOCOLS: PROTOCOLS,
  PROTOCOL_IDS: PROTOCOL_IDS,
  protocolRow: protocolRow,
  // The kind-to-family translation, exported because the pages compare the
  // declared list with what happened and a second copy of that map would be a
  // second answer to "has this family ever been seen".
  protocolIdsForKinds: protocolIdsForKinds,
  normaliseProtocols: normaliseProtocols,
  // The identifier and redirect-URI attributes the create form is built from,
  // deduped by attribute and carrying the families each one serves. One walk of
  // the PROTOCOLS table serves the console's fields and the management API's
  // document, so neither can offer a field the other has never heard of.
  declarationAttributes: declarationAttributes,
  DECLARATION_ATTRIBUTE_NAMES: DECLARATION_ATTRIBUTE_NAMES,
  // The identifier attributes a declared family presents as the registry
  // identifier (#393). A create fills an empty one; a certificate subject,
  // a bind DN and a SPIFFE ID are not in the list.
  primaryNameAttributes: primaryNameAttributes,
  // What an application answers to in each family, with the protocol's own
  // word for it. Exported for the delegation pictures — see its header for why
  // the list is built here and not in the renderer.
  identifiersOf: identifiersOf,
  // THE HOME PAGE, and the rule its value obeys. Both exported: the portal
  // READS it and the two write doors REFUSE a value nothing may link to, and a
  // second spelling of "http or https" in the page would be the second opinion
  // this module exists to prevent.
  homePageOf: homePageOf,
  initiateLoginUriOf: initiateLoginUriOf,
  clientDisplayOf: clientDisplayOf,
  clientDisplayImageOrigins: clientDisplayImageOrigins,
  clientDisplayUriProblem: clientDisplayUriProblem,
  initiateLoginUriProblem: initiateLoginUriProblem,
  LAUNCH_PROTOCOLS: LAUNCH_PROTOCOLS,
  homePageProblem: homePageProblem,
  ownerLookupUriProblem: ownerLookupUriProblem,
  // THE CORS ORIGINS (2026-09-13): the one entry's list, the entry a request
  // named, and the realm's union — the three questions `common/cors.js` asks.
  corsOriginsOf: corsOriginsOf,
  corsOriginsForClient: corsOriginsForClient,
  ssfAllowedEventsFor: ssfAllowedEventsFor,
  ssfSettingFor: ssfSettingFor,
  ssfOverrideRows: ssfOverrideRows,
  strictOverrideProblem: strictOverrideProblem,
  attributeChoices: attributeChoices,
  // #706: what the console offers for the two declared flow lists.
  FLOW_GRANT_TYPES: FLOW_GRANT_TYPES,
  FLOW_RESPONSE_TYPES: FLOW_RESPONSE_TYPES,
  canonicalResponseType: canonicalResponseType,
  authMethodsProblem: authMethodsProblem,
  oauthConfidentialOf: oauthConfidentialOf,
  confidentialDisagreement: confidentialDisagreement,
  confidentialClearSentence: confidentialClearSentence,
  confidentialModeSentence: confidentialModeSentence,
  writeOauthConfidential: writeOauthConfidential,
  choiceProblem: choiceProblem,
  corsOriginsOfRealm: corsOriginsOfRealm,
  xmlSigningCertificatesOfRealm: xmlSigningCertificatesOfRealm,
  storedJwksOfRealm: storedJwksOfRealm,
  redirectOriginsOfRealm: redirectOriginsOfRealm,
  ssfAllowedEventProblem: ssfAllowedEventProblem,
  // THE SEALED ATTRIBUTE AND THE PREFIX TEST THAT RECOGNISES ONE. Exported for
  // `admin-ui/admin.ts`, whose application page dumps `attributes` — the entry
  // as the directory holds it — and therefore meets the ciphertext. It shows
  // the opened value from `fields` beside a note saying the store holds it
  // encrypted, which is the one place the two halves of view() are drawn
  // together. `/admin/ldap/applications` deliberately does NOT do that: that
  // page is headed "the registry as the directory sees it", and an opened
  // value there would be a page lying about its own subject.
  SEALED_FIELDS: SEALED_FIELDS,
  WITHHELD_FIELDS: WITHHELD_FIELDS,
  withholdFields: withholdFields,
  isSealed: isSealed,
  normaliseFields: normaliseFields,
  SCHEMA: SCHEMA,
  seen: seen,
  register: register,
  updateRegistration: updateRegistration,
  softwareStatementFactsOf: softwareStatementFactsOf,
  forgetRegistration: forgetRegistration,
  registrationOf: registrationOf,
  clientConfigOf: clientConfigOf,
  registrationUriProblem: registrationUriProblem,
  // RFC 9701 section 6 — the check, the tables it checks against, and which
  // attribute holds which member. `oauth-oidc/introspection_jwt.ts` and the
  // registration endpoint read them; nothing else should keep a copy.
  introspectionResponseProblem: introspectionResponseProblem,
  idTokenEncryptionMetadataProblem: idTokenEncryptionMetadataProblem,
  jarmMetadataProblem: jarmMetadataProblem,
  // #290: the eleven response and request-default members as attributes.
  userinfoEncryptionMetadataProblem: userinfoEncryptionMetadataProblem,
  clientResponseMetadataProblem: clientResponseMetadataProblem,
  clientResponseAttributeProblem: clientResponseAttributeProblem,
  CLIENT_RESPONSE_ATTRIBUTES: CLIENT_RESPONSE_ATTRIBUTES,
  permittedEncs: permittedEncs,
  defaultJweEnc: defaultJweEnc,
  ID_TOKEN_DEFAULT_ENC: ID_TOKEN_DEFAULT_ENC,
  ID_TOKEN_ENCRYPTION_ALGS: ID_TOKEN_ENCRYPTION_ALGS,
  ID_TOKEN_ENCRYPTION_ENCS: ID_TOKEN_ENCRYPTION_ENCS,
  INTROSPECTION_ATTRIBUTES: INTROSPECTION_ATTRIBUTES,
  INTROSPECTION_DEFAULT_SIGNING_ALG: INTROSPECTION_DEFAULT_SIGNING_ALG,
  INTROSPECTION_DEFAULT_ENC: INTROSPECTION_DEFAULT_ENC,
  INTROSPECTION_SIGNING_ALGS: INTROSPECTION_SIGNING_ALGS,
  INTROSPECTION_ENCRYPTION_ALGS: INTROSPECTION_ENCRYPTION_ALGS,
  INTROSPECTION_ENCRYPTION_ENCS: INTROSPECTION_ENCRYPTION_ENCS,
  // RFC 9101 — the check, its tables, and which attribute holds which member.
  // `oauth-oidc/request_object.ts` and the registration endpoint read them.
  requestObjectMetadataProblem: requestObjectMetadataProblem,
  oidcSubjectMetadataProblem: oidcSubjectMetadataProblem,
  cibaMetadataProblem: cibaMetadataProblem,
  commandMetadataProblem: commandMetadataProblem,
  commandEndpointOf: commandEndpointOf,
  commandClients: commandClients,
  cibaOf: cibaOf,
  oidcRegistrationProblem: oidcRegistrationProblem,
  revokeRegistrationAccessToken: revokeRegistrationAccessToken,
  declaredFlowsOf: declaredFlowsOf,
  allowedResponseModesOf: allowedResponseModesOf,
  // ASVS 5.0.0 10.4.12, derived at request time: what an empty list means.
  derivedResponseModesOf: derivedResponseModesOf,
  responseModesForFields: responseModesForFields,
  emptyResponseModesOf: emptyResponseModesOf,
  fillStaticSurfaceResponseModes: fillStaticSurfaceResponseModes,
  FLOW_RESPONSE_MODES: FLOW_RESPONSE_MODES,
  // ASVS 5.0.0 10.4.12: the one derivation every door writes the list with.
  responseModesFor: responseModesFor,
  STATIC_SURFACE_RESPONSE_MODES: STATIC_SURFACE_RESPONSE_MODES,
  // #1296: the token response types a client is allowed, and the four.
  allowedTokenResponseTypesOf: allowedTokenResponseTypesOf,
  TOKEN_RESPONSE_TYPES: TOKEN_RESPONSE_TYPES,
  grantsAndResponseTypesOf: grantsAndResponseTypesOf,
  OIDC_SUBJECT_ATTRIBUTES: OIDC_SUBJECT_ATTRIBUTES,
  pushedAuthorizationMetadataProblem: pushedAuthorizationMetadataProblem,
  pushedAuthorizationAttributeProblem: pushedAuthorizationAttributeProblem,
  delegationAttributeProblem: delegationAttributeProblem,
  selfReferenceProblem: selfReferenceProblem,
  APPLICATION_REFERENCE_ATTRIBUTES: APPLICATION_REFERENCE_ATTRIBUTES,
  FIELD_SEARCHES: FIELD_SEARCHES,
  mtlsMetadataProblem: mtlsMetadataProblem,
  mtlsAttributeProblem: mtlsAttributeProblem,
  gnapMtlsTrustFor: gnapMtlsTrustFor,
  gnapMtlsTrustProblem: gnapMtlsTrustProblem,
  TLS_SUBJECT_ATTRIBUTES: TLS_SUBJECT_ATTRIBUTES,
  TLS_BOUND_TOKENS_ATTRIBUTE: TLS_BOUND_TOKENS_ATTRIBUTE,
  // RFC 9396 — what an entry may say about authorization_details, and the
  // definition reader `oauth-oidc/authorization_details.ts` uses.
  AUTHORIZATION_DETAILS_BUILT_IN: AUTHORIZATION_DETAILS_BUILT_IN,
  authorizationDetailsTypeOf: authorizationDetailsTypeOf,
  ACCESS_TYPE_INTERACTIONS: ACCESS_TYPE_INTERACTIONS,
  INTROSPECTION_RESERVED: INTROSPECTION_RESERVED,
  LIMITS_SCHEMA_KEYWORDS: LIMITS_SCHEMA_KEYWORDS,
  authorizationDetailsLocationProblem: authorizationDetailsLocationProblem,
  authorizationDetailsTypeNameProblem: authorizationDetailsTypeNameProblem,
  authorizationDetailsMetadataProblem: authorizationDetailsMetadataProblem,
  authorizationDetailsAttributeProblem: authorizationDetailsAttributeProblem,
  accessTypeWriteProblem: accessTypeWriteProblem,
  stepUpAttributeProblem: stepUpAttributeProblem,
  stepUpRequirementOf: stepUpRequirementOf,
  audienceNamesEntry: audienceNamesEntry,
  requestUriProblem: requestUriProblem,
  REQUEST_OBJECT_ATTRIBUTES: REQUEST_OBJECT_ATTRIBUTES,
  REQUEST_OBJECT_DEFAULT_ENC: REQUEST_OBJECT_DEFAULT_ENC,
  REQUEST_OBJECT_SIGNING_ALGS: REQUEST_OBJECT_SIGNING_ALGS,
  REQUEST_OBJECT_ENCRYPTION_ALGS: REQUEST_OBJECT_ENCRYPTION_ALGS,
  REQUEST_OBJECT_ENCRYPTION_ENCS: REQUEST_OBJECT_ENCRYPTION_ENCS,
  recordAuthentication: recordAuthentication,
  setDirectory: setDirectory,
  // For a test that stubs the slot and has to put back what was there. See
  // directoryInstalled().
  directoryInstalled: directoryInstalled,
  // The two conversions, exported because ldap_server.js seeds and reads
  // entries with them and this module owns the schema they encode.
  attributesFor: attributesFor,
  // What the store replaces on a write and what it keeps (#1230).
  ownedAttributeNames: ownedAttributeNames,
  nativeSsoOf: nativeSsoOf,
  httpSignaturesOf: httpSignaturesOf,
  didClaimWithPairwiseOf: didClaimWithPairwiseOf,
  recordFromAttributes: recordFromAttributes,
  labelFor: labelFor,
  editableAttributes: editableAttributes,
  // The console's field grid (2026-09-30): every field, typed, with the
  // families and group each is drawn under.
  applicationFields: applicationFields,
  FIELD_SECTIONS: FIELD_SECTIONS,
  SIMPLE_FIELD_ATTRIBUTES: SIMPLE_FIELD_ATTRIBUTES,
  PAGE_TAB_ATTRIBUTES: PAGE_TAB_ATTRIBUTES,
  // An application's owners (#604).
  MAX_OWNERS: MAX_OWNERS,
  ownersOf: ownersOf,
  addOwner: addOwner,
  removeOwner: removeOwner,
  // A deleted owner owns nothing; a renamed one still does (2026-11-13).
  forgetOwner: forgetOwner,
  renameOwner: renameOwner,
  // Closed to its owners (#607).
  ownerProtected: ownerProtected,
  setOwnerProtected: setOwnerProtected,
  isInternalIdentifier: isInternalIdentifier,
  // The same list, for the directory's DN comparison (#1393).
  internalIdentifiers: internalIdentifiers,
  protectedApplicationSentence: protectedApplicationSentence,
  FIELD_GROUPS: FIELD_GROUPS,
  FAMILY_CHOICES: FAMILY_CHOICES,
  CHOICE_IDS: CHOICE_IDS,
  fieldExample: fieldExample,
  familiesOfChoices: familiesOfChoices,
  BOOLEAN_ATTRIBUTES: BOOLEAN_ATTRIBUTES,
  LONG_TEXT_ATTRIBUTES: LONG_TEXT_ATTRIBUTES,
  // The family scope, exported so that the console can leave a field out of the
  // two selects on an entry the action would refuse it on — "a form cannot
  // offer a field the action would refuse", which is the rule
  // editableAttributes() itself exists for. Both halves come off the SCHEMA
  // row's `families` member.
  declaredFamiliesOf: declaredFamiliesOf,
  applicationsDeclaredFor: applicationsDeclaredFor,
  declaredFamiliesFor: declaredFamiliesFor,
  didValueProblem: didValueProblem,
  secretDestinationCredentialOf: secretDestinationCredentialOf,
  scimClientCredentialOf: scimClientCredentialOf,
  DECRYPTION_KEY_ATTRIBUTES: DECRYPTION_KEY_ATTRIBUTES,
  DECRYPTION_KEY_SOURCES: DECRYPTION_KEY_SOURCES,
  setWstrustDecryptionKey: setWstrustDecryptionKey,
  wstrustDecryptionKeyOf: wstrustDecryptionKeyOf,
  wstrustDecryptionKeyFacts: wstrustDecryptionKeyFacts,
  forDecryptionKey: forDecryptionKey,
  claimRowsProblem: claimRowsProblem,
  didDuplicateProblem: didDuplicateProblem,
  DID_SERVICE_TYPES: DID_SERVICE_TYPES,
  familyRefusal: familyRefusal,
  createApplication: createApplication,
  seedInternalApplications: seedInternalApplications,
  // One row by its spec; for tests/debugger_access.js, which seeds the
  // pre-#1717 debugger rows to retire them.
  seedInternalApplication: seedInternalApplication,
  // Removes a seeded entry so those tests can stand in for a store that
  // never held it (#1393). Not an operator door.
  absentForReseed: absentForReseed,
  retireDebuggerApiApplication: retireDebuggerApiApplication,
  roleGatingFor: roleGatingFor,
  updateApplication: updateApplication,
  guardApplicationWrite: guardApplicationWrite,
  noteGlobalConsentWithdrawn: noteGlobalConsentWithdrawn,
  regenerateClientSecret: regenerateClientSecret,
  rotateClientSecret: rotateClientSecret,
  addClientSecret: addClientSecret,
  removeClientSecret: removeClientSecret,
  sweepClientSecrets: sweepClientSecrets,
  sweepClientSecretsInSlices: sweepClientSecretsInSlices,
  autoRotateClientSecrets: autoRotateClientSecrets,
  clientSecretAutoRotation: clientSecretAutoRotation,
  adoptPinnedSecret: adoptPinnedSecret,
  secretExpiryOf: secretExpiryOf,
  clientSecretRecordsOf: clientSecretRecordsOf,
  registrationAccessTokenOf: registrationAccessTokenOf,
  clientSecretSummariesOf: clientSecretSummariesOf,
  primaryClientSecretOf: primaryClientSecretOf,
  mintClientSecret: mintClientSecret,
  KEY_SOURCES: KEY_SOURCES,
  KEY_SOURCE_ATTRIBUTES: KEY_SOURCE_ATTRIBUTES,
  KEY_PAIR_ATTRIBUTES: KEY_PAIR_ATTRIBUTES,
  // THE PROVENANCE OF A RETURN ADDRESS (2026-09-12). `returnAddressesOf()` is
  // the one decision every return-address check asks — both SAML profiles,
  // WS-Federation and `clientConfigOf()` — and the two actions are what an
  // operator does with an address it withholds. See the block above
  // observedMarkFor().
  RETURN_ADDRESS_ATTRIBUTES: RETURN_ADDRESS_ATTRIBUTES,
  OBSERVED_ADDRESS_ATTRIBUTE: OBSERVED_ADDRESS_ATTRIBUTE,
  returnAddressesOf: returnAddressesOf,
  observedReturnAddresses: observedReturnAddresses,
  confirmReturnAddress: confirmReturnAddress,
  // THE SAML SIGNING-CERTIFICATE PAIR AND METADATA CONSUMPTION (2026-09-17,
  // #37). See the functions.
  confirmSigningCertificate: confirmSigningCertificate,
  discardSigningCertificate: discardSigningCertificate,
  replaceSamlMetadataFields: replaceSamlMetadataFields,
  consumeWsFedMetadataFields: consumeWsFedMetadataFields,
  samlCertificateBase64: samlCertificateBase64,
  samlCertificateProblem: samlCertificateProblem,
  SAML_METADATA_FIELDS: SAML_METADATA_FIELDS,
  discardReturnAddress: discardReturnAddress,
  deleteApplication: deleteApplication,
  list: list,
  applicationsNamingAuthnPolicy: applicationsNamingAuthnPolicy,
  applicationsNamingPolicy: applicationsNamingPolicy,
  POLICY_REFERENCES: POLICY_REFERENCES,
  // The clock `list()` is kept by (#625).
  listingVersion: listingVersion,
  ownerValues: ownerValues,
  // OpenID Federation registrations (#134).
  federatedRegistrations: federatedRegistrations,
  federationExpired: federationExpired,
  federationRegistrationTypeOf: federationRegistrationTypeOf,
  get: get,
  settingFor: settingFor,
  largestSetting: largestSetting,
  overridableSettings: overridableSettings,
  // #825: the console, the portal and the reports application.
  HOSTED_SESSION_CLIENTS: HOSTED_SESSION_CLIENTS,
  isHostedSessionClient: isHostedSessionClient,
  hostedBoundAttribute: hostedBoundAttribute,
  hostedEffective: hostedEffective,
  applyClientMaxAge: applyClientMaxAge,
  confirmAsked: confirmAsked,
  hostedSessionBoundRefusal: hostedSessionBoundRefusal,
  // The audience lookup, exported for the token endpoint. See its header for
  // why it is a lookup and not a check.
  forAudience: forAudience,
  registryAvailable: registryAvailable,
  // The client_id lookup beside it, exported for oauth2.js's audienceScopes().
  // Two lookups rather than one that tries both — see forClientId()'s header.
  forClientId: forClientId,
  // Every entry registering it, for a caller choosing among them (the token
  // exchange's Kerberos output, which wants the Kerberos service).
  everyForClientId: everyForClientId,
  isResourceServer: isResourceServer,
  API_PERMISSIONS: API_PERMISSIONS,
  // And the WS-Trust / SAML spelling of forAudience(), exported for
  // wstrust.js's delegation act. Its header says why it reads two attributes
  // where the other two read one.
  forAppliesTo: forAppliesTo,
  forServicePrincipal: forServicePrincipal,
  kerberosServiceOf: kerberosServiceOf,
  // ---------------------------------------------------------------------------
  // THE DELEGATED PERMISSION HALF. Everything a reader of ONE entry needs; what
  // needs two entries is common/app_permissions.ts, which requires this module
  // and is where the register, the actions and the picture live.
  //
  // `permissionIdOf()` and `permissionBaseOf()` are exported rather than kept
  // private because base + name is composed in four places — this module's
  // lookups, that module's register, the console's tables and the token
  // endpoint — and four spellings of a concatenation is four chances for
  // `https://example.comwrite`.
  // ---------------------------------------------------------------------------
  permissionBaseOf: permissionBaseOf,
  permissionIdOf: permissionIdOf,
  parsePermissionValue: parsePermissionValue,
  permissionValueOf: permissionValueOf,
  permissionNameProblem: permissionNameProblem,
  // #1426: the name or the description, before any sentence that quotes it.
  permissionOperatorCodeProblem: permissionOperatorCodeProblem,
  // The RFC 6749 section 3.3 grammar on its own, for common/consent.ts — see
  // the block above it for why the schema owner owns this rule.
  scopeTokenProblem: scopeTokenProblem,
  permissionBaseProblem: permissionBaseProblem,
  permissionsOf: permissionsOf,
  // The fourth lookup, exported for oauth2.js's audienceScopes(). Its header
  // says why the match is exact rather than a prefix test on the base.
  forPermission: forPermission,
  // #1329: the translations a page draws, and the type a rich
  // authorization or a GNAP right is shown as. Both read the listing; a
  // reader skips a value it cannot parse.
  scopeDescriptions: scopeDescriptions,
  typePresentation: typePresentation,
  // The FIFTH, exported for user_graph.js's `permissionsAddressedTo()`. Its
  // header says why the four above it cannot answer the question it answers —
  // an ISSUED token carries the base URI and nothing else.
  forPermissionBase: forPermissionBase,
  // And the question the lookup deliberately does not answer: whether the
  // client asking has been GRANTED what it is naming.
  holdsPermission: holdsPermission,
  allowedScopesOf: allowedScopesOf,
  count: count,
  containerDn: containerDn,
  maxApplications: maxApplications,
  // #546: one application out to an LDIF file and back in.
  exportApplicationLdif: exportApplicationLdif,
  importApplicationLdif: importApplicationLdif,
  PORTABLE_CREDENTIALS: PORTABLE_CREDENTIALS
};
