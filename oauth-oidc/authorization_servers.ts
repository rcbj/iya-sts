// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authorization_servers.ts
//
// ===========================================================================
// MORE THAN ONE AUTHORIZATION SERVER, OUT OF ONE PROCESS.
//
// RFC 9700 section 2.6 says an authorization server SHOULD publish RFC 8414
// metadata and a client SHOULD consume it, and the point behind that is worth
// stating in the form the BCP puts it: **do not make clients hard-code security
// capabilities the server can advertise**. A client that has `S256` compiled
// into it works until it meets a server that only does `plain`; a client that
// reads `code_challenge_methods_supported` works against both, and — the part
// that matters for a mock — can be SHOWN to work against both.
//
// This service published one document describing itself. That is enough to be
// compliant and not enough to be useful, because the interesting question about
// a client is not "does it read the metadata" but "what does it do when the
// metadata says something else". So the document is now a PROFILE, selected by
// the path component the two discovery shapes already carry:
//
//   /.well-known/oauth-authorization-server            the `default` profile
//   /.well-known/oauth-authorization-server/tenant1    the `tenant1` profile
//   /tenant1/.well-known/openid-configuration          the same one
//
// Those two URLs existed already — RFC 8414 section 3.1 INSERTS the path and
// OpenID Connect Discovery section 4 APPENDS it, which is the single commonest
// reason a discovery fetch 404s, and this service has answered both for a long
// time. What is new is that the path now selects a CONFIGURATION rather than
// only an issuer identifier.
//
// ---------------------------------------------------------------------------
// ANY CONFIGURATION IS VALID, AND THAT IS THE FEATURE.
//
// A profile is a set of member overrides applied to the document this service
// would otherwise publish. There is no schema on it and there must not be: a
// member this service has never heard of is stored and published, because half
// the value of a mock is answering with something a client did not expect. The
// catalogue below is help for whoever is filling the form, not a constraint —
// it is what `/admin/authorization-servers` offers as suggestions and what it
// explains, and an override outside it is accepted with a note saying it is not
// one this service recognises.
//
// **THE DEFAULTS ARE WHAT THIS SERVICE ALREADY DID.** A profile with no
// overrides publishes exactly the document `asMetadata()` builds, so an
// unconfigured profile — and the `default` one, and any path nobody has
// configured — behaves as this service always has. That is the same contract
// `oauth2.rfc9700` has and it is kept for the same reason.
//
// ---------------------------------------------------------------------------
// resource_authorization IS NOT A METADATA MEMBER (#3028, 2026-12-26).
//
// An identity assertion (ID-JAG) is redeemed at the authorization server
// whose issuer identifier is the assertion's audience. That server is a
// Resource Authorization Server. It has its own issuer, its own token
// endpoint and its own policy, and it does not inherit the identity
// provider's allow merely because both live in this process. Which identity
// providers it trusts, which federation relationship resolves the subject,
// and whether it narrows or refuses, are configuration of THIS server.
//
// The same `set` action stores it, under the reserved name
// `resource_authorization`, on the profile rather than in `overrides`. A
// value in `overrides` is published. The draft's section 9.7 says an
// authorization server must not disclose its issuer allow list through the
// discovery document, so this name never enters `overrides` or `removed`,
// and `view()` does not return it. `remove` and `reset` of the name clear
// it and publish nothing. An unknown member is still stored and published;
// this name is the exception because publishing it would be the disclosure
// the draft forbids, and because it changes what the token endpoint does.
//
// `protectedResources` on that same object is publication configuration
// (#3028). It is not the object `resource_authorization`, and it is not a
// discovery member of its own. Absent, or an empty list, this server
// publishes no protected resource metadata. Each entry is one resource
// identifier and the RFC 9728 members an administrator set for it. The
// well-known document and `protected_resources` on this server's own
// discovery document are built from it. The trust list stays unpublished,
// and `view()` still does not return this configuration.
//
// `identity_assertion_targets` (#3513) is the third such name, on the server
// that ISSUES: what it records about each server it issues identity
// assertions for. `identity_assertion_targets.ts` owns what it may say.
//
// ---------------------------------------------------------------------------
// A PROFILE IS THE AUTHORIZATION SERVER, NOT A DOCUMENT ABOUT ONE.
//
// This started as a way to publish a different discovery document per path, and
// that was half a feature: the document said one thing and every endpoint went
// on behaving identically, so a client configured from `tenant1`'s metadata was
// configured from a description of somebody else. **The capabilities in the
// document now DRIVE the endpoints.** A profile advertising
// `code_challenge_methods_supported: ["S256"]` refuses `plain` at its own
// authorization endpoint; one advertising `grant_types_supported` without
// `refresh_token` refuses that grant at its own token endpoint. The document is
// the source of truth for both, so it cannot describe an authorization server
// that is not there.
//
// Which endpoints are "its own" is the path: a named authorization server lives
// under `/{id}/oauth2/…`, which is the shape its own document advertises, and
// the unprefixed endpoints are the `default` one. That is the same path
// component OpenID Connect Discovery already appends the well-known segment to,
// so a client that fetched `/{id}/.well-known/openid-configuration` finds
// endpoints beside it rather than somewhere else. The console lists that
// default server even when no profile is stored for it (`defaultListed()`).
// A stored profile whose id is `default` is that same unprefixed server.
//
// EVERY AUTHORIZATION SERVER STARTS EQUAL. A profile that has never been
// configured has the defaults `asMetadata()` builds — the same capabilities the
// default one has — so `tenant1` and `tenant2` behave identically until
// somebody makes them differ. And a path nobody has configured is CREATED on
// first sight with those defaults rather than 404'd, so an arbitrary name works
// immediately and can then be changed.
//
// ---------------------------------------------------------------------------
// WHAT DRIFT MEANS NOW, because the word changed meaning with the design.
//
// It used to mean "this document lies about this service". That cannot happen
// any more for the members that drive behaviour — the document IS the
// behaviour. What it means now is narrower and more useful: **a member this
// service cannot honour**. `id_token_signing_alg_values_supported: ["ES256"]`
// when this service signs RS256 and nothing else; a `token_endpoint` pointing
// at another host. Those are still publishable, because producing a
// misconfigured document on purpose is a thing a client author needs, and they
// are still reported — `enforces` on the catalogue row is what tells the two
// kinds apart.
//
// ---------------------------------------------------------------------------
// WHERE THE PROFILES LIVE, and why it is not the directory.
//
// `applications.js` keeps its registry in `ou=applications` because an
// application is an OBJECT other systems have opinions about — a relying party
// is a thing in the world, and an LDAP client asking what relying parties exist
// is a reasonable question. An authorization server profile is this service's
// own CONFIGURATION, in the same family as the custom claim sets and the
// verifier's request: a persisted store (`persistence/CLAUDE.md` — gone on
// restart in development mode, kept in product mode on postgres), changed
// through the console and the management API. Putting it in the directory would
// make `ou=` a place where this service keeps its settings, which is what
// `config.js` is for.
//
// It is a LIBRARY (rule 3): it registers no route and requires only
// `helpers.js`, `config.js`, `realms.js` and `mode.js`, none of which requires
// it back, so it cannot join a cycle and its position in the require order
// does not matter.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `AuthorizationServers` takes the settings and the logger through its
// constructor. The catalogue (`MEMBERS`, `GROUPS`) and the profile store stay
// module-level, declared at load as before (a store becomes per realm at its
// declaration). The module still exports every name it exported — `get` is
// still the VIEW of a profile, and `MAX_PROFILES` still a getter over the
// setting. Since R2 the functions are FACADES over the instance the
// composition root builds and installs; a process that loads this module
// without the root builds a default instance at load, as it always did.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');

// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and nothing else here, so it cannot join a cycle and it registers
// no route, so its position is not a position at all.
import realms = require('../common/realms');
// The mode. A LEAF (rule 3): registers nothing, requires only `config`.
import mode = require('../common/mode');
// For `oauth2.maxAuthorizationServerProfiles`. A leaf that requires nothing
// here.
import config = require('../common/config');
// #138: the FAPI profiles a named server may carry, and the refusal's code.
// Both leaves.
import fapi = require('./fapi');

// The registry's views. A LEAF that requires nothing of this service.
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');

// The algorithms an access token may be signed with —
// `oauth2.accessTokenSigningAlg`'s list less its `default` (#139): every
// asymmetric JWS algorithm since #2685, ML-DSA, SLH-DSA and the composites
// included, read from the registry so the two lists cannot drift.
const ACCESS_TOKEN_ALGS: string[] = algorithmRegistry.asymmetricJoseNames();
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import clusterClaims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');

// THE REFRESH TOKEN'S JWE CHOICES (#2712): the realm settings' own enum
// lists, `oauth2.refreshTokenEncryptionAlg` and `…Enc`, read from the
// settings table so a named server is offered exactly what its realm is and
// the two cannot drift. PBES2 and RSA1_5 are absent there, and so here.
function settingValues(key: string): string[] {
  helpers.log.debug("Entering settingValues(). " + key);
  const row = config.SETTINGS.filter(function (one: Json): boolean {
    return one.key === key;
  })[0];
  helpers.log.debug("Leaving settingValues().");
  return ((row && row.enumValues) || []).slice();
}
const REFRESH_TOKEN_ENCRYPTION_ALGS: string[] =
  settingValues('oauth2.refreshTokenEncryptionAlg');
const REFRESH_TOKEN_ENCRYPTION_ENCS: string[] =
  settingValues('oauth2.refreshTokenEncryptionEnc');

// A loose JSON-shaped object: a profile, a document, a result.
type Json = any;

interface AuthorizationServersDeps {
  config: typeof config;
  log: typeof helpers.log;
  profiles: Json;
  loadPersistence: () => { syncNow(): Promise<unknown> };
}

// A catalogue row.
interface MemberRow {
  name: string;
  group: string;
  kind: string;
  what: string;
  enforces?: string;
  document?: string;
}

// Required for the order it was always required in; nothing here reads it.
void mode;

// The profile a request selects when its URL carries no path component. Named
// rather than empty-stringed because it is a value people type into a form and
// read on a page, and "" is not a thing anybody can type.
const DEFAULT_ID = 'default';

// ---------------------------------------------------------------------------
// THE CATALOGUE — help, not schema.
//
// One row per metadata member this service has something to say about, grouped
// so the page can put the SECURITY capabilities RFC 9700 section 2.6 is about
// where a reader will find them. `what` is why a client cares, which is the
// half a bare member name does not carry.
//
// A member that is NOT here is still settable. That is the difference between a
// catalogue and a schema and it is deliberate: `applications.js` REFUSES an
// attribute outside its table because that table is a published contract about
// what an entry carries, and this one accepts anything because the whole point
// is to be able to publish something a client did not expect.
// ---------------------------------------------------------------------------
const MEMBERS: MemberRow[] = [
  // --- what RFC 9700 section 2.6 is actually about ------------------------
  { name: 'code_challenge_methods_supported', group: 'Security capabilities',
    kind: 'list', enforces: 'which PKCE challenge methods the authorization ' +
                            'endpoint accepts',
    what: 'THE ONE THE BCP NAMES OUTRIGHT. A client discovers PKCE support ' +
          'here and nowhere else — there is no other signal — so a server ' +
          'that supports PKCE and does not advertise it will simply never be ' +
          'asked for it. Publish ["S256"] to say S256 only, ["plain"] to ' +
          'make a conforming client downgrade, or remove the member entirely ' +
          'to see what a client does when it cannot tell.' },
  { name: 'dpop_signing_alg_values_supported', group: 'Security capabilities',
    kind: 'list', enforces: 'which algorithms a DPoP proof may be signed with',
    what: 'RFC 9449 section 5.1. Its presence is how a wallet learns DPoP is ' +
          'on offer at all. Narrow it to one algorithm to see whether a ' +
          'client honours the list or signs with whatever it has.' },
  { name: 'token_endpoint_auth_methods_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which client authentication methods the token ' +
                            'endpoint accepts',
    what: 'Which of the six this server will verify. RFC 9700 section 2.5 ' +
          'RECOMMENDS the asymmetric ones, so a profile that advertises only ' +
          'private_key_jwt is how you find out whether a client can do it.' },
  // RFC 7662 and RFC 9701 (2026-09-13). Four members `/oauth2/introspect`
  // READS for the authorization server a request selected, so narrowing one in
  // a profile narrows what that server's introspection endpoint does — the same
  // contract as the token endpoint's row above. A removed member means the
  // check does not run, as everywhere in this table.
  { name: 'introspection_endpoint_auth_methods_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which client authentication methods the ' +
                            'introspection endpoint accepts',
    what: 'The token endpoint\'s list, asked of a resource server calling ' +
          '/oauth2/introspect wherever it must authenticate — an RFC 9701 ' +
          'JWT request in every mode, a JSON one in product mode. A client ' +
          'whose entry declares a method not listed here is refused before ' +
          'its credential is read.' },
  // RFC 7009 (#102, 2026-09-22): the same contract for `/oauth2/revoke`,
  // which authenticates its caller through the same function introspection
  // does.
  { name: 'revocation_endpoint_auth_methods_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which client authentication methods the ' +
                            'revocation endpoint accepts',
    what: 'The token endpoint\'s list and `none`, asked of a client calling ' +
          '/oauth2/revoke wherever it must authenticate — every request in ' +
          'product mode, one presenting a credential in development. A ' +
          'client whose entry declares a method not listed here is refused ' +
          'before its credential is read.' },
  { name: 'introspection_signing_alg_values_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which algorithms an RFC 9701 JWT introspection ' +
                            'response is signed with',
    what: 'RFC 9701 section 7. A resource server whose registered ' +
          'introspection_signed_response_alg — RS256 when it registered ' +
          'none — is not listed is refused rather than answered in an ' +
          'algorithm it did not choose. Publish ["PS256"] to see whether a ' +
          'resource server registers what the document says or assumes the ' +
          'default.' },
  { name: 'introspection_encryption_alg_values_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which key management algorithms an RFC 9701 JWT ' +
                            'introspection response is encrypted with',
    what: 'RFC 9701 section 7. Only asked of a resource server that ' +
          'registered introspection_encrypted_response_alg; one that did not ' +
          'gets a signed response whatever this lists.' },
  { name: 'introspection_encryption_enc_values_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which content encryption algorithms an RFC 9701 ' +
                            'JWT introspection response uses',
    what: 'RFC 9701 section 7, read against the registered ' +
          'introspection_encrypted_response_enc — A128CBC-HS256 when a ' +
          'resource server registered an alg and no enc.' },
  // RFC 9101 (2026-09-13). Six members `/oauth2/authorize` READS for the
  // authorization server a request selected — see `request_object.ts`. A
  // removed member means the check does not run.
  { name: 'request_parameter_supported', group: 'Security capabilities',
    kind: 'boolean', enforces: 'whether the authorization endpoint accepts a ' +
                               'request object by value',
    what: 'RFC 9101 section 5.1 / OpenID Connect Discovery. FALSE refuses ' +
          '`request` with request_not_supported. Publish it false to see ' +
          'whether a client falls back to plain parameters or to ' +
          'request_uri.' },
  { name: 'request_uri_parameter_supported', group: 'Security capabilities',
    kind: 'boolean', enforces: 'whether the authorization endpoint accepts a ' +
                               'request object by reference',
    what: 'RFC 9101 section 5.2. FALSE refuses `request_uri` with ' +
          'request_uri_not_supported.' },
  { name: 'require_signed_request_object', group: 'Security capabilities',
    kind: 'boolean', enforces: 'whether every authorization request must be ' +
                               'a signed request object',
    what: 'RFC 9101 section 10.5. TRUE refuses a request with no request ' +
          'object, and one signed with `none`, with invalid_request — for ' +
          'this authorization server alone, where ' +
          'oauth2.requireSignedRequestObject does it for all of them.' },
  { name: 'request_object_signing_alg_values_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which algorithms a request object may be signed ' +
                            'with',
    what: 'A request object signed with an algorithm not listed is refused. ' +
          'Take `none` off to refuse an unsigned request object in ' +
          'development mode for this authorization server only.' },
  { name: 'request_object_encryption_alg_values_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which key management algorithms an encrypted ' +
                            'request object may use',
    what: 'RFC 9101 section 6.1. Only asked of a request object that is ' +
          'encrypted; a signed one is not refused for what this lists.' },
  { name: 'request_object_encryption_enc_values_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which content encryption an encrypted request ' +
                            'object may use',
    what: 'The content encryption half of the list above.' },
  { name: 'authorization_details_types_supported', group: 'Security ' +
      'capabilities',
    kind: 'list', enforces: 'which RFC 9396 authorization_details types the ' +
                            'authorization, token and pushed authorization ' +
                            'request endpoints accept',
    what: 'RFC 9396 section 10. openid_credential and every type an ' +
          'application in this realm declares; a narrower list refuses a ' +
          'detail of any other type with invalid_authorization_details. ' +
          'Removing the member leaves every supported type accepted.' },
  { name: 'tls_client_certificate_bound_access_tokens', group: 'Security ' +
      'capabilities',
    kind: 'boolean',
    what: 'RFC 8705 section 3.3. Whether this deployment will bind an access ' +
          'token to the client certificate the connection was made with.' },
  { name: 'authorization_response_iss_parameter_supported', group: 'Security ' +
      'capabilities',
    kind: 'boolean',
    what: 'RFC 9207. A client may only REQUIRE the iss parameter — and so ' +
          'refuse a mix-up attacker\'s response that lacks it — if the ' +
          'metadata says the server sends it. Setting this false while the ' +
          'responses still carry iss is a way to test the client\'s side of ' +
          'that.' },
  // THE FAPI PROFILE OF THIS SERVER (#138). Not a discovery member: it is
  // published in NO document (`document: 'server'`), and oauth2.ts reads it
  // to run every request to this server inside that profile. Absent follows
  // the realm's oauth2.fapi; `off` opts this server out of it.
  { name: 'fapi', group: 'Security capabilities', kind: 'string',
    document: 'server',
    enforces: 'which FAPI profile this authorization server enforces',
    what: 'The FAPI security profile of this authorization server alone: ' +
          '1-baseline (FAPI 1.0 Part 1), 1-advanced (Part 2), or off to opt ' +
          'out of a profile its ' +
          'realm carries. Absent, it follows oauth2.fapi. Every profile ' +
          'turns RFC 9700 mode on for this server\'s requests. Published ' +
          'in no document — GET /{id}/oauth2/fapi reports it.' },
  // THE ALGORITHM THIS SERVER'S ACCESS TOKENS ARE SIGNED WITH (#139). Not a
  // discovery member either: RFC 8414 defines none for it. Absent follows
  // oauth2.accessTokenSigningAlg.
  { name: 'access_token_signing_alg', group: 'Security capabilities',
    kind: 'string', document: 'server',
    enforces: 'the JWS algorithm of the access tokens it issues, and of ' +
              'its refresh tokens by default',
    what: 'The JWS algorithm this authorization server signs its access ' +
          'tokens with, and its refresh tokens while neither ' +
          'refresh_token_signing_alg nor oauth2.refreshTokenSigningAlg ' +
          'names one — RS256, PS256, ES256 and the rest of ' +
          'the classical table, ML-DSA, SLH-DSA or a composite ML-DSA ' +
          'algorithm, by this realm\'s key for it. Absent, it ' +
          'follows oauth2.accessTokenSigningAlg. Under FAPI 1.0 Advanced ' +
          'anything but PS256 or ES256 is replaced by PS256, and with ' +
          'keys.postQuantumSigning off a post-quantum one by the realm\'s ' +
          'default.' },
  // THE ALGORITHM OF THE JWS INSIDE THIS SERVER'S REFRESH TOKENS (#2694),
  // the member beside the one above and for the same reasons: published in
  // no document (no specification names one; a refresh token is opaque to
  // its client) and read by `oauth2.ts`'s `refreshTokenAlg()`. Absent
  // follows oauth2.refreshTokenSigningAlg, whose default is the access
  // token's algorithm.
  { name: 'refresh_token_signing_alg', group: 'Security capabilities',
    kind: 'string', document: 'server',
    enforces: 'the JWS algorithm of the signed JWT inside the refresh ' +
              'tokens it issues',
    what: 'The JWS algorithm of the signed JWT inside every refresh token ' +
          'this authorization server issues — RS256, PS256, ES256 and the ' +
          'rest of the classical table, ML-DSA, SLH-DSA or a composite ' +
          'ML-DSA algorithm, by this realm\'s key for it. The JWE around ' +
          'it is the realm\'s oauth2.refreshTokenEncryptionAlg and Enc. ' +
          'Absent, it follows oauth2.refreshTokenSigningAlg (by default the ' +
          'access token\'s algorithm). Under FAPI 1.0 Advanced anything ' +
          'but PS256 or ES256 is replaced by PS256, and with ' +
          'keys.postQuantumSigning off a post-quantum one by the realm\'s ' +
          'default.' },
  // THE JWE AROUND THIS SERVER'S REFRESH TOKENS (#2712), the two members
  // beside the signing one and for its reasons: published in no document and
  // read by `oauth2.ts`'s `refreshTokenEncryption()`, which hands the pair to
  // `refresh_token_crypto.ts`'s `seal()`. Each is held to its realm
  // setting's list. Absent follows the realm's setting, whose default is
  // CNSA 1.0's (A256KW, A256GCM). Opening needs neither: `open()` reads the
  // alg and enc each token names, and the realm holds a key of every kind,
  // so a change here, or removing the member, strands no token.
  { name: 'refresh_token_encryption_alg', group: 'Security capabilities',
    kind: 'string', document: 'server',
    enforces: 'the JWE key management algorithm of the refresh tokens it ' +
              'issues',
    what: 'The JWE key management algorithm the refresh tokens this ' +
          'authorization server issues are encrypted under, to this ' +
          'realm\'s own keys — any oauth2.refreshTokenEncryptionAlg offers, ' +
          'the ML-KEM and HPKE algorithms included. Absent, it follows ' +
          'oauth2.refreshTokenEncryptionAlg (A256KW by default, CNSA ' +
          '1.0\'s AES-256). A refresh token is opaque to its client, so ' +
          'nothing a client sees changes, and a token already issued still ' +
          'opens.' },
  { name: 'refresh_token_encryption_enc', group: 'Security capabilities',
    kind: 'string', document: 'server',
    enforces: 'the JWE content encryption of the refresh tokens it issues',
    what: 'The JWE content encryption of the refresh tokens this ' +
          'authorization server issues — any ' +
          'oauth2.refreshTokenEncryptionEnc offers; a CBC-HMAC one needs ' +
          'crypto.allowCbcJwe. Absent, it ' +
          'follows oauth2.refreshTokenEncryptionEnc (A256GCM by default, ' +
          'CNSA 1.0\'s AES-256).' },
  // RFC 9126 (2026-09-13). /oauth2/authorize READS it for the authorization
  // server a request selected — see `pushedRequestPolicyRefusal()` in
  // `oauth2.ts`. A removed member means the check does not run.
  { name: 'require_pushed_authorization_requests', group: 'Security ' +
      'capabilities',
    kind: 'boolean', enforces: 'whether the authorization endpoint accepts ' +
                               'only a request_uri issued at /oauth2/par',
    what: 'RFC 9126 section 5. TRUE refuses, with invalid_request, every ' +
          'authorization request at this authorization server that was not ' +
          'pushed first — for this authorization server alone, where ' +
          'oauth2.requirePushedAuthorizationRequests does it for all of ' +
          'them. Publish it to see whether a client reads the requirement ' +
          'and pushes, or sends the browser with plain parameters and meets ' +
          'the refusal.' },
  { name: 'response_types_supported', group: 'Security capabilities',
    kind: 'list',
    enforces: 'which response_type values the authorization endpoint answers',
    what: 'RFC 9700 section 2.1.2 rules out the ones that issue an access ' +
          'token from the authorization endpoint. RFC 9700 mode removes ' +
          'them; a profile can put them back in the document without putting ' +
          'them back in the endpoint.' },
  { name: 'response_modes_supported', group: 'Security capabilities',
    kind: 'list',
    enforces: 'which response_mode values the authorization endpoint answers',
    what: 'How the authorization response gets back to the client: `query`, ' +
          '`fragment`, or `form_post` — which puts it in a request body so ' +
          'it is in no URL, no browser history entry and no Referer (RFC ' +
          '9700 section 4.3). NOT here: `web_message`, the postMessage-based ' +
          'mode SPAs use for silent renewal. This service has no browser ' +
          'messaging of any kind, and a mode it advertised and did not ' +
          'perform would leave a client waiting for a message that never ' +
          'arrives — which is what asking for one it does not advertise is ' +
          'now refused for.' },
  { name: 'grant_types_supported', group: 'Security capabilities', kind: 'list',
    enforces: 'which grants the token endpoint performs',
    what: 'Section 2.4 rules out `password`. Advertising a grant this server ' +
          'refuses is a promise broken at the token endpoint, which is a ' +
          'client error path worth running.' },

  // --- endpoints ----------------------------------------------------------
  { name: 'issuer', group: 'Identity', kind: 'string',
    what: 'A conforming client MUST reject a document whose issuer is not ' +
          'the identifier it fetched from. Overriding it here produces that ' +
          'refusal deliberately — the same thing oauth2.issuer does ' +
          'globally, per profile.' },
  { name: 'authorization_endpoint', group: 'Endpoints', kind: 'string',
    what: 'Point it elsewhere to produce a misconfigured document. RFC 9700 ' +
          'section 2.6 asks clients to use metadata to REDUCE endpoint ' +
          'misconfiguration; this is how to check that a client actually ' +
          'follows what it read rather than a path it hard-coded.' },
  { name: 'token_endpoint', group: 'Endpoints', kind: 'string',
    what: 'As above. A client that hard-codes /oauth2/token will not notice ' +
          'this changed.' },
  { name: 'userinfo_endpoint', group: 'Endpoints', kind: 'string',
    what: 'OpenID Connect Discovery. Present in the OIDC document only.' },
  { name: 'introspection_endpoint', group: 'Endpoints', kind: 'string',
    what: 'RFC ' +
      '7662.' },
  { name: 'revocation_endpoint', group: 'Endpoints', kind: 'string',
    what: 'RFC ' +
      '7009.' },
  { name: 'pushed_authorization_request_endpoint', group: 'Endpoints',
    kind: 'string',
    what: 'RFC 9126 section 5. Its presence is how a client learns it may ' +
          'push at all. Remove it to see whether a client falls back to a ' +
          'plain authorization request; the endpoint itself still answers, ' +
          'and a request_uri it issued is usable "regardless of other ' +
          'authorization server metadata".' },
  { name: 'registration_endpoint', group: 'Endpoints', kind: 'string',
    what: 'RFC ' +
      '7591.' },
  { name: 'end_session_endpoint', group: 'Endpoints', kind: 'string',
    what: 'RP-Initiated Logout. OIDC document only.' },

  // --- keys ---------------------------------------------------------------
  { name: 'jwks_uri', group: 'Keys', kind: 'string',
    what: 'KEY ROTATION AND AGILITY is the third thing RFC 9700 section 2.6 ' +
          'wants metadata for: a client that fetches the JWKS every time ' +
          'survives a key change, and one that cached a PEM does not. This ' +
          'service regenerates its signing key on every start, so a client ' +
          'that caches is already going to fail here — pointing this at a ' +
          'second URL is how to test the same thing on purpose.' },
  { name: 'id_token_signing_alg_values_supported', group: 'Keys', kind: 'list',
    what: 'What this server will sign an ID Token with. It signs RS256 ' +
          'whatever this says, so advertising ES256 is a way to find out ' +
          'whether a client checks `alg` against the list or against the ' +
          'token.' },

  // --- documents ----------------------------------------------------------
  { name: 'scopes_supported', group: 'Documents and limits', kind: 'list',
    what: 'RFC 9700 section 2.3 is about least privilege; this is the list a ' +
          'client picks from.' },
  { name: 'service_documentation', group: 'Documents and limits',
    kind: 'string', what: '' },
  { name: 'op_policy_uri', group: 'Documents and limits', kind: 'string',
    what: '' },
  { name: 'op_tos_uri', group: 'Documents and limits', kind: 'string',
    what: '' },
  { name: 'ui_locales_supported', group: 'Documents and limits', kind: 'list',
    what: '' },

  // --- GNAP (RFC 9635 section 9, RFC 9767 section 3.1), 2026-09-12 --------
  // THE SAME PROFILE, A SECOND DOCUMENT. A named authorization server answers
  // GNAP at `/{id}/gnap` as well as OAuth at `/{id}/oauth2/*`, and these are
  // the members of the GNAP discovery document its OPTIONS request returns.
  // They carry `document: 'gnap'`, and that marker is the whole of the change
  // here: `apply()` and `capabilitiesOf()` keep each document's members to that
  // document, so an override of `key_proofs_supported` never appears in the RFC
  // 8414 metadata and an override of `grant_types_supported` never appears in
  // GNAP's. Like the OAuth rows marked `enforces`, the ones marked here are
  // what `gnap/gnap_grants.ts` checks a request against.
  { name: 'interaction_start_modes_supported', group: 'GNAP', kind: 'list',
    document: 'gnap',
    enforces: 'which interaction start modes the GNAP grant endpoint offers',
    what: 'Section 9. Remove `redirect` to see whether a web client falls ' +
          'back to a user code.' },
  { name: 'interaction_finish_methods_supported', group: 'GNAP', kind: 'list',
    document: 'gnap',
    enforces: 'which interaction finish methods are honoured',
    what: 'Section 9. A client whose finish method is not listed gets no ' +
          '`finish` nonce and has to poll.' },
  { name: 'key_proofs_supported', group: 'GNAP', kind: 'list', document: 'gnap',
    enforces: 'which key proofing methods the grant endpoint accepts',
    what: 'Section 9 and RFC 9767 section 3.1. A request proved by an ' +
          'unlisted method is refused with invalid_client.' },
  { name: 'sub_id_formats_supported', group: 'GNAP', kind: 'list',
    document: 'gnap',
    enforces: 'which Subject Identifier formats are released',
    what: 'Section 9, RFC 9493 spellings.' },
  { name: 'assertion_formats_supported', group: 'GNAP', kind: 'list',
    document: 'gnap',
    enforces: 'which subject assertion formats are released',
    what: 'Section 9: id_token and saml2.' },
  { name: 'key_rotation_supported', group: 'GNAP', kind: 'boolean',
    document: 'gnap',
    enforces: 'whether an access token\'s key may be rotated',
    what: 'Section 9 and 6.1.1. False answers key_rotation_not_supported.' },
  { name: 'token_formats_supported', group: 'GNAP', kind: 'list',
    document: 'gnap',
    enforces: 'which RFC 9767 token formats are issued',
    what: 'RFC 9767 section 3.1. A format not listed is never issued by this ' +
          'authorization server.' }
];

const MEMBER_BY_NAME: Record<string, MemberRow> = {};
MEMBERS.forEach(function (row) {
  MEMBER_BY_NAME[row.name] = row;
});

const GROUPS: string[] = MEMBERS.reduce(function (out, row) {
  if (out.indexOf(row.group) < 0) {
    out.push(row.group);
  }
  return out;
}, []);

// ---------------------------------------------------------------------------
// The store. Persisted like any minted store — gone on restart in development
// mode, kept in product mode on postgres — exactly like the custom claim sets
// and the verifier's request; see the header for why this is not in the
// directory.
// ---------------------------------------------------------------------------
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
// id -> { id, label, description, overrides, removed, at, rev, deleted,
//         askedAt }
// `editedInPlace` (#1590): `setMember()` and its siblings edit the profile
// and set it, so a rolled-back change of the signing algorithm stayed on.
//
// SEVERAL NODES CHANGE ONE PROFILE (#1590). Each change writes the whole row
// from the copy this process holds, so of two made at once the second dropped
// the first, and one made behind a deletion brought the profile back with the
// defaults. Three parts, and each needs the others:
//
//   * `rev` counts the changes an administrator made. `change()` claims the
//     step from one count to the next, so two nodes never make the same one:
//     who comes second waits for the first change and makes its own on top.
//   * `mergeRow`, at the save and at the apply: the copy with more changes
//     stands. A row a caller's URL made here (`ensure()`) counts none, so it
//     never replaces one an administrator configured elsewhere.
//   * A DELETED PROFILE LEAVES A MARKER (`deleted`, no members), or a copy
//     older than the deletion could not be told from a new profile. Nothing
//     but `create()` ends it, and every reader leaves it out. A client still
//     asking for the name keeps its marker (`askedAt`, refreshed at most
//     once an hour by `ensure()`), and `remove()` drops a marker only when
//     it is a day old AND nobody has asked for the name for a day — or the
//     next request would create the name again with the defaults.
const profiles = realms.map({
  persist: 'authorization_servers.profiles',
  editedInPlace: true,
  mergeRow: function (mine: Json, theirs: Json): Json {
    return AuthorizationServers.mergeProfiles(mine, theirs);
  },
  mergeOnApply: true
});

const CHANGE_SCOPE = 'oauth2.authorization-server-change';

// An id has to survive being a URL path segment and being typed into a form.
// Refused by NAME rather than sanitised, because a profile silently renamed
// from `tenant 1` to `tenant%201` is one nobody can find again.
const ID_SHAPE = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,63}$/;

// ---------------------------------------------------------------------------
// `oauth2.maxAuthorizationServerProfiles` since 2026-09-12; the constant is its
// default and the export below is a getter over the setting. See `ensure()`.
// ---------------------------------------------------------------------------
import OauthOidcProperties = require('./properties');
import IdentityAssertionTargets = require('./identity_assertion_targets');
import TrustedIssuers = require('./trusted_issuers');
import AssertionIssuerTrust = require('./assertion_issuer_trust');
const MAX_PROFILES = OauthOidcProperties.MAX_PROFILES;
// The reserved name of a Resource Authorization Server's configuration.
// It is not a discovery member. See the file header.
const RESOURCE_AUTHORIZATION = 'resource_authorization';
// RFC 9728 section 4. Refused as an override: the list is computed from
// `protectedResources`, not stored in the document by name.
const PROTECTED_RESOURCES_MEMBER = 'protected_resources';
// RFC 9728 section 3. The same path `protected_resource_metadata.ts` reads.
// Not imported from there: that module requires this one.
const PROTECTED_RESOURCE_WELL_KNOWN =
  '/.well-known/oauth-protected-resource';
const CHANGE_CLAIM_MS = OauthOidcProperties.PROFILE_CHANGE_CLAIM_MS;
const CHANGE_READS = OauthOidcProperties.PROFILE_CHANGE_READS;
const CHANGE_READ_MS = OauthOidcProperties.PROFILE_CHANGE_READ_MS;
const MARKER_KEPT_MS = OauthOidcProperties.PROFILE_MARKER_KEPT_MS;
const MARKER_ASKED_MS = OauthOidcProperties.PROFILE_MARKER_ASKED_MS;

// One value's JSON with every object's keys sorted, so that two copies equal
// in content compare equal whatever order their members were written in.
// A hot path: no debug pair.
function canonical(value: unknown): string {
  return JSON.stringify(value, function (_key: string, v: unknown): unknown {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const sorted: Record<string, unknown> = {};
      Object.keys(v as Record<string, unknown>).sort()
        .forEach(function (name: string): void {
          sorted[name] = (v as Record<string, unknown>)[name];
        });
      return sorted;
    }
    return v;
  });
}

/**
 * Several authorization servers out of one process: each a profile, selected by
 * a path component, that overrides or removes members of the metadata this
 * service would publish (RFC 9700 section 2.6).
 */
class AuthorizationServers {
  /**
   * The profile a request selects when its URL carries no path component.
   */
  static readonly DEFAULT_ID = DEFAULT_ID;
  /**
   * The shape a profile id must have to be a URL path segment.
   */
  static readonly ID_SHAPE = ID_SHAPE;
  /**
   * The metadata members a profile can override or remove, with how each is
   * read and checked.
   */
  static readonly MEMBERS = MEMBERS;
  /**
   * The member groups, each once, in the order `MEMBERS` names them.
   */
  static readonly GROUPS = GROUPS;

  /**
   * Builds the register from its dependencies.
   *
   * @param deps - the logger and settings
   */
  constructor(private readonly deps: AuthorizationServersDeps) {
    deps.log.debug("Entering AuthorizationServers.constructor().");
    deps.log.debug("Leaving AuthorizationServers.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AuthorizationServersDeps {
    helpers.log.debug("Entering AuthorizationServers.defaultDeps().");
    helpers.log.debug("Leaving AuthorizationServers.defaultDeps().");
    return {
      config: config,
      log: helpers.log,
      profiles: profiles,
      // Required when asked for: the store requires half the service.
      loadPersistence: () => require('../persistence/persistence')
    };
  }

  // Pure, and the same answer whichever side is `mine`. An older build's row
  // has no count and is ranked by when it was last changed.
  /**
   * Merges two nodes' copies of one profile: the one with more changes.
   *
   * @param mine - this process's copy
   * @param theirs - the other copy
   * @returns the copy that stands
   */
  static mergeProfiles(mine: Json, theirs: Json): Json {
    helpers.log.debug("Entering AuthorizationServers.mergeProfiles().");
    const rank = function (row: Json): any[] {
      return [Number(row.rev) || 0, row.deleted ? 1 : 0, Number(row.at) || 0,
              Number(row.askedAt) || 0, row.autoCreated ? 0 : 1,
              canonical(row)];
    };
    if (!mine || !theirs) {
      helpers.log.debug("Leaving AuthorizationServers.mergeProfiles().");
      return mine || theirs;
    }
    const a = rank(mine);
    const b = rank(theirs);
    for (let i = 0; i < a.length; i += 1) {
      if (a[i] !== b[i]) {
        helpers.log.debug("Leaving AuthorizationServers.mergeProfiles().");
        return a[i] > b[i] ? mine : theirs;
      }
    }
    helpers.log.debug("Leaving AuthorizationServers.mergeProfiles(). Equal.");
    return mine;
  }

  // How many changes the row under an id counts, a deletion's marker included.
  private revOf(id: string): number {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.revOf().");
    const row = this.deps.profiles.get(id);
    log.debug("Leaving AuthorizationServers.revOf().");
    return (row && Number(row.rev)) || 0;
  }

  // Writes a changed profile back THROUGH THE STORE (2026-09-07). `profiles`
  // is a `realms.map({persist})` and its proxy sees `set`, not a mutation of
  // the object `get` handed back — so changing `profile.overrides` in place
  // left the store unmarked, unjournalled and unreplicated: the process that
  // took the call had the override and no other did. Same shape as
  // `admin_stats.js`'s CLAIM_SETS, and the same one-line answer.
  private save(id: unknown, profile: Json): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.save().");
    profile.at = Date.now();
    profile.rev = (Number(profile.rev) || 0) + 1;
    this.deps.profiles.set(String(id || ''), profile);
    log.debug("Leaving AuthorizationServers.save(). rev=" + profile.rev);
  }

  // -------------------------------------------------------------------------
  // ONE ADMINISTRATOR'S CHANGE, MADE ONCE ACROSS EVERY NODE (#1590).
  //
  // `act` is one of the write operations below. It runs holding the claim on
  // the step it makes, and reads the profile again when it runs — so a change
  // that waited is made on top of the one it waited for, and one that waited
  // for a deletion finds no profile and says so.
  // -------------------------------------------------------------------------
  /**
   * Makes one change of a profile while no other node changes it.
   *
   * @param id - the profile id
   * @param act - the write operation to run
   * @returns what `act` answered, or a refusal with `status` 409 when other
   *   changes kept coming first, or 503 when the claim store cannot be asked
   */
  async change(id: unknown, act: () => Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.change().");
    const key = String(id || '').trim();
    // ONE CHANGE IN THE REALM AT A TIME (2026-12-28). A protected resource
    // is published by one profile of the realm, and that rule reads every
    // profile: two administrators putting one identifier on two profiles at
    // once each claimed only their own and both saved. The realm's claim is
    // held while the store is read again and the change is saved, and given
    // back at once, never at the commit: a request that changes two
    // profiles would otherwise refuse itself. Should two profiles still hold
    // one identifier, `findProtectedResource()` takes the lowest profile id,
    // so every node answers the same server for it.
    const realmClaim = await this.claimRealmChange();
    if (realmClaim.refused) {
      log.debug("Leaving AuthorizationServers.change(). The realm.");
      return realmClaim.refused;
    }
    let made: Json;
    try {
      made = await this.changeHeld(key, act);
    } finally {
      await clusterClaims.release(realmClaim.handle);
    }
    log.debug("Leaving AuthorizationServers.change().");
    return made;
  }

  // `change()`'s own work, under the realm's claim.
  private async changeHeld(key: string, act: () => Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.changeHeld().");
    for (let i = 0; i < CHANGE_READS; i += 1) {
      if (i) {
        await this.catchUp();
      }
      const rev = this.revOf(key);
      const claimed = await clusterClaims.claim({
        scope: CHANGE_SCOPE, value: key + '|' + rev, ttlMs: CHANGE_CLAIM_MS });
      if (!claimed.ok && claimed.reason !== 'used') {
        log.debug("Leaving AuthorizationServers.changeHeld(). No claim " +
                  "store.");
        return errorCodes.mark({ ok: false,
          status: HttpStatus.SERVICE_UNAVAILABLE,
          errors: ['The change could not be recorded, so "' + key + '" is ' +
                   'as it was. Try again.'] }, 'STS-ADMIN-0990');
      }
      if (!claimed.ok) {
        continue;
      }
      if (this.revOf(key) !== rev) {
        // Another node's change arrived while this one was claiming.
        await clusterClaims.release(claimed.handle);
        continue;
      }
      const result = act();
      if (this.revOf(key) === rev) {
        // Refused, or there was nothing to change.
        await clusterClaims.release(claimed.handle);
      } else {
        // Undone with the operation, the step can be made again.
        writeScope.compensate(function () {
          return Promise.resolve(clusterClaims.release(claimed.handle));
        });
      }
      log.debug("Leaving AuthorizationServers.changeHeld(). Made or " +
                "refused.");
      return result;
    }
    log.debug("Leaving AuthorizationServers.changeHeld(). Others came " +
              "first.");
    return errorCodes.mark({ ok: false, status: HttpStatus.CONFLICT,
      errors: ['Somebody else is changing "' + key + '" at this moment, so ' +
               'your change was not made. Read it again and repeat the ' +
               'change if you still want it.'] }, 'STS-ADMIN-0989');
  }

  // The realm's claim on changing its profiles, and the store read again
  // under it, or the refusal `change()` answers.
  private async claimRealmChange(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.claimRealmChange().");
    for (let i = 0; i < CHANGE_READS; i += 1) {
      if (i) {
        await this.catchUp();
      }
      const claimed = await clusterClaims.claim({
        scope: CHANGE_SCOPE + '.realm',
        value: String(realms.current().id), ttlMs: CHANGE_CLAIM_MS });
      if (!claimed.ok && claimed.reason !== 'used') {
        log.debug("Leaving AuthorizationServers.claimRealmChange(). No " +
                  "claim store.");
        return { refused: errorCodes.mark({ ok: false,
          status: HttpStatus.SERVICE_UNAVAILABLE,
          errors: ['The change could not be recorded, so the ' +
                   'authorization servers are as they were. Try again.'] },
          'STS-ADMIN-0990') };
      }
      if (claimed.ok) {
        try {
          await this.deps.loadPersistence().syncNow();
        } catch (e) {
          // Not caught up: the profile's own claim, below, still refuses a
          // change made on top of a revision this process has not read.
          log.debug("Caught in AuthorizationServers.claimRealmChange(): " +
                    ((e && e.message) || e));
        }
        log.debug("Leaving AuthorizationServers.claimRealmChange().");
        return { handle: claimed.handle };
      }
    }
    log.debug("Leaving AuthorizationServers.claimRealmChange(). Others " +
              "came first.");
    return { refused: errorCodes.mark({ ok: false,
      status: HttpStatus.CONFLICT,
      errors: ['Somebody else is changing an authorization server of this ' +
               'realm at this moment, so your change was not made. Read it ' +
               'again and repeat the change if you still want it.'] },
      'STS-ADMIN-0989') };
  }

  // One short wait for another node's change, a step of this one answer.
  private async catchUp(): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.catchUp().");
    await new Promise(function (resolve) {
      setTimeout(resolve, CHANGE_READ_MS);
    });
    try {
      await this.deps.loadPersistence().syncNow();
    } catch (e) {
      // Not caught up: the next claim says whether it mattered.
      log.debug("Caught in AuthorizationServers.catchUp(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving AuthorizationServers.catchUp().");
  }

  // Which document a member belongs to: 'gnap' for the rows marked so, and
  // 'oauth' for everything else — including a member no row describes,
  // because every override made before GNAP existed was an OAuth one.
  /**
   * Tells which document a member belongs to.
   *
   * @param member - the member name
   * @returns `gnap` for a GNAP member, `oauth` for everything else
   */
  documentOf(member: string): string {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.documentOf().");
    const row = MEMBERS.filter(function (one) {
      return one.name === member;
    })[0];
    log.debug("Leaving AuthorizationServers.documentOf().");
    return row && row.document ? row.document : 'oauth';
  }

  private idProblem(id: unknown): string | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.idProblem().");
    const text = String(id || '').trim();
    if (!text) {
      log.debug("Leaving AuthorizationServers.idProblem().");
      return 'An id is required: it is the path component that selects this ' +
             'profile — /.well-known/oauth-authorization-server/<id>.';
    }
    if (!ID_SHAPE.test(text)) {
      log.debug("Leaving AuthorizationServers.idProblem().");
      return '"' + text + '" cannot be a profile id. It has to be a single ' +
             'URL path segment: 1 to 64 characters of letters, digits, dot, ' +
             'dash, underscore or tilde, starting with a letter or a digit. ' +
             'A profile whose id had to be escaped to appear in a URL would ' +
             'be one nobody could find again.';
    }
    log.debug("Leaving AuthorizationServers.idProblem().");
    return null;
  }

  private blank(id: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.blank().");
    log.debug("Leaving AuthorizationServers.blank().");
    return { id: String(id), label: '', description: '',
             overrides: {}, removed: [], at: 0, rev: 0,
             // When this authorization server was first ASKED FOR, and how
             // many times. An auto-created one has been asked for once by
             // definition; the count is what /admin/sts-metadata lists the
             // accessed ones by.
             createdAt: Date.now(), seenAt: 0, seen: 0, autoCreated: false,
             // Null until somebody configures this server as a Resource
             // Authorization Server. Absent from the discovery document.
             resourceAs: null,
             // What this server records about each server it issues identity
             // assertions for (`identity_assertion_targets.ts`), or null.
             assertionTargets: null };
  }

  /**
   * Returns how many profiles may be recorded
   * (`oauth2.maxAuthorizationServerProfiles`).
   *
   * @returns the cap
   */
  maxProfiles(): number {
    const { log, config } = this.deps;
    log.debug("Entering AuthorizationServers.maxProfiles().");
    const count = Number(config.value('oauth2.maxAuthorizationServerProfiles'));
    log.debug("Leaving AuthorizationServers.maxProfiles().");
    return isFinite(count) && count > 0 ? Math.floor(count) : MAX_PROFILES;
  }

  // -------------------------------------------------------------------------
  // EVERY NAME IS AN AUTHORIZATION SERVER, whether or not anybody configured
  // one.
  //
  // A path nobody has configured used to publish the ordinary document and
  // behave as the default one; now it is CREATED, with the defaults, on first
  // sight. The difference is that it can then be configured, appear on a page
  // and be told apart from its neighbours — an authorization server somebody
  // is using and cannot see is worse than one that exists with nothing special
  // about it.
  //
  // It is marked `autoCreated` so the console can say which ones a caller
  // invented and which somebody chose, and the two are otherwise identical:
  // EVERY AUTHORIZATION SERVER STARTS EQUAL, with the capabilities the default
  // one has, and differs only where somebody has made it differ.
  //
  // Bounded, because the id comes off a URL path and any caller can invent
  // one. Past the cap a name is still SERVED — with the defaults, which is what
  // it would have had anyway — and simply not recorded, so a load generator
  // cannot take the feature away from the names that matter.
  // -------------------------------------------------------------------------
  /**
   * Returns the profile an id names, creating it with the defaults on first
   * sight; past the cap a name is served with the defaults and not recorded.
   *
   * @param id - the profile id, from a URL path
   * @param options - `autoCreated`, and `seen` to count a use
   * @returns the profile, or null for an unusable id or one past the cap
   */
  ensure(id: unknown, options?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.ensure().");
    const opts = options || {};
    const key = String(id || '').trim();
    log.debug("Entering AuthorizationServers.ensure(). id=" + key);
    if (!key || this.idProblem(key)) {
      log.debug("Leaving AuthorizationServers.ensure(). Not a usable id.");
      log.debug("Leaving AuthorizationServers.ensure().");
      return null;
    }
    let profile = this.get(key);
    if (!profile && this.revOf(key)) {
      // Deleted: served with the defaults, and not recorded because a client
      // still asks for it. `create()` makes it again. The asking keeps the
      // marker (`dropOldMarkers()`), recorded at most once an hour so that a
      // busy name does not write on every request.
      const marker = this.deps.profiles.get(key);
      if (marker && Date.now() - (Number(marker.askedAt) || 0) >=
          MARKER_ASKED_MS) {
        this.deps.profiles.set(key, Object.assign({}, marker,
                                                  { askedAt: Date.now() }));
      }
      log.debug("Leaving AuthorizationServers.ensure(). It was deleted.");
      return null;
    }
    if (!profile) {
      if (this.count() >= this.maxProfiles()) {
        // Warned rather than thrown: the request that named it is answered
        // with the defaults, which is what an unconfigured name has always
        // produced.
        log.warn('authorization_servers: not recording "' + key + '"; ' +
                 this.maxProfiles() +
                 ' profiles are held (the id comes off a URL path, so any ' +
                 'caller can invent one). It is still served, with the ' +
                 'defaults.');
        log.debug("Leaving AuthorizationServers.ensure(). The registry is " +
                  "full.");
        log.debug("Leaving AuthorizationServers.ensure().");
        return null;
      }
      profile = this.blank(key);
      profile.autoCreated = !!opts.autoCreated;
      this.deps.profiles.set(key, profile);
      log.info('authorization_servers: "' + key + '" ' +
               (opts.autoCreated ? 'was asked for and did not exist, so it ' +
                                   'now does'
                                 : 'created') + ', with the default ' +
                                                'capabilities. ' +
               this.count() + ' authorization server(s).');
    }
    if (opts.seen) {
      profile.seen++;
      profile.seenAt = Date.now();
    }
    log.debug("Leaving AuthorizationServers.ensure(). seen=" + profile.seen);
    log.debug("Leaving AuthorizationServers.ensure().");
    return profile;
  }

  // The stored profile itself. NOT the exported `get`, which is `view()`.
  private get(id: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.get().");
    const row = this.deps.profiles.get(String(id || ''));
    log.debug("Leaving AuthorizationServers.get().");
    return row && !row.deleted ? row : null;
  }

  /**
   * Tells whether a profile is recorded.
   *
   * @param id - the profile id
   * @returns true when it is
   */
  has(id: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.has().");
    log.debug("Leaving AuthorizationServers.has().");
    return !!this.get(id);
  }

  /**
   * Counts the recorded profiles.
   *
   * @returns the count
   */
  count(): number {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.count().");
    let live = 0;
    this.deps.profiles.forEach(function (row) {
      live += row.deleted ? 0 : 1;
    });
    log.debug("Leaving AuthorizationServers.count().");
    return live;
  }

  // -------------------------------------------------------------------------
  // APPLYING a profile to the document this service would otherwise publish.
  //
  // Three operations and the order matters: REMOVALS happen after overrides,
  // so a member can be both set and removed and the removal wins — which is
  // what a reader of the form expects, and the alternative (a removal a later
  // override silently resurrects) is a control that does nothing.
  //
  // `null` is not special here. A member overridden to null is PUBLISHED as
  // null, because JSON has a null and a client that mishandles one is a client
  // worth finding out about; removing a member is what the removals list is
  // for.
  // -------------------------------------------------------------------------
  /**
   * Applies a profile to the metadata this service would otherwise publish:
   * overrides, then removals, so a removal wins.
   *
   * @param metadata - the document this service would publish
   * @param id - the profile id
   * @returns the published document
   */
  apply(metadata: Json, id?: string): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AuthorizationServers.apply(). profile=" +
              (id || DEFAULT_ID));
    const profile = self.get(id || DEFAULT_ID);
    if (!profile) {
      // Not an error: an unconfigured path component publishes the document
      // this service always published, with the issuer built from the path.
      // That is what every existing caller sees and it must stay true.
      log.debug("Leaving AuthorizationServers.apply(). No profile by that " +
                "name; the document is unchanged.");
      return metadata;
    }
    Object.keys(profile.overrides).forEach(function (member) {
      if (self.documentOf(member) === 'oauth') {
        metadata[member] = profile.overrides[member];
      }
    });
    profile.removed.forEach(function (member) {
      if (self.documentOf(member) === 'oauth') {
        delete metadata[member];
      }
    });
    log.debug("Leaving AuthorizationServers.apply(). " +
              Object.keys(profile.overrides).length + " override(s), " +
              profile.removed.length + " removal(s).");
    return metadata;
  }

  // -------------------------------------------------------------------------
  // THE CAPABILITIES OF ONE AUTHORIZATION SERVER — one function, read by the
  // endpoints AND by the document, which is the whole of how the two are kept
  // in step.
  //
  // `defaults` is the document this service builds for itself; the profile's
  // overrides and removals are applied on top; the result is what gets
  // published AND what the endpoints enforce. There is no second table of
  // "what tenant1 does" that could disagree with what tenant1 advertises,
  // because there is no second table.
  //
  // A REMOVED member is `undefined` rather than an empty list, and the callers
  // treat that as "this server has nothing to say about it" — which for an
  // enforceable member means the check does not run. That is the honest
  // reading: a client cannot learn from an absent
  // `code_challenge_methods_supported` that PKCE is unavailable, so a server
  // that refused every method on the strength of having removed the member
  // would be enforcing something it never said.
  // -------------------------------------------------------------------------
  /**
   * Returns what a profile publishes of the members that drive a check; a
   * removed member is `undefined`, and its check does not run.
   *
   * @param id - the profile id
   * @param defaults - the values this service would publish
   * @param document - `oauth` or `gnap`
   * @returns the capabilities
   */
  capabilitiesOf(id: unknown, defaults?: Json, document?: string): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AuthorizationServers.capabilitiesOf().");
    const wanted = document || 'oauth';
    const merged = Object.assign({}, defaults || {});
    const profile = self.get(id);
    if (!profile) {
      log.debug("Leaving AuthorizationServers.capabilitiesOf().");
      return merged;
    }
    Object.keys(profile.overrides).forEach(function (member) {
      if (self.documentOf(member) === wanted) {
        merged[member] = profile.overrides[member];
      }
    });
    profile.removed.forEach(function (member) {
      if (self.documentOf(member) === wanted) {
        delete merged[member];
      }
    });
    log.debug("Leaving AuthorizationServers.capabilitiesOf().");
    return merged;
  }

  // One capability as a LIST, for the four members that are lists and drive a
  // check. `null` means the server said nothing — see above — and every
  // caller distinguishes that from an empty list, which means it said "none".
  /**
   * Returns one list capability of a profile.
   *
   * @param id - the profile id
   * @param defaults - the values this service would publish
   * @param member - the member
   * @returns the list, or null where the server said nothing
   */
  capabilityList(id: unknown, defaults: Json, member: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.capabilityList().");
    const merged = this.capabilitiesOf(id, defaults, this.documentOf(member));
    const value = merged[member];
    if (value === undefined) {
      log.debug("Leaving AuthorizationServers.capabilityList().");
      return null;
    }
    log.debug("Leaving AuthorizationServers.capabilityList().");
    return Array.isArray(value) ? value.map(String) : [String(value)];
  }

  // -------------------------------------------------------------------------
  // WHAT THE PROFILE MAKES THIS DOCUMENT SAY THAT IS NOT TRUE.
  //
  // Every surface reports this, because a mock that let somebody publish a
  // misleading document is useful and one that did it quietly is a trap. It
  // is computed by comparing the profile's overrides against the document this
  // service would have published — so it needs no list of its own and cannot
  // go stale as the real document grows members.
  //
  // A REMOVAL is drift too, and the subtler kind: a client that cannot find
  // `code_challenge_methods_supported` does not know PKCE is unavailable, it
  // knows nothing, and section 2.6's whole argument is about that difference.
  // -------------------------------------------------------------------------
  /**
   * Lists where a profile's published document differs from what this service
   * would publish, removals included.
   *
   * @param id - the profile id
   * @param truth - the document this service would publish
   * @returns the drift rows
   */
  driftOf(id: unknown, truth: Json): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AuthorizationServers.driftOf(). profile=" + id);
    const profile = self.get(id);
    if (!profile) {
      log.debug("Leaving AuthorizationServers.driftOf(). No such profile.");
      return [];
    }
    const rows = [];
    Object.keys(profile.overrides).forEach(function (member) {
      // A GNAP member is not drift in the OAuth document it never appears in.
      if (self.documentOf(member) !== 'oauth') {
        return;
      }
      const published = profile.overrides[member];
      const actual = truth ? truth[member] : undefined;
      if (JSON.stringify(published) === JSON.stringify(actual)) {
        return;
      }
      const spec = MEMBER_BY_NAME[member];
      // AN ENFORCEABLE MEMBER IS NOT DRIFT. It used to be — the document said
      // one thing and every endpoint did another — and now the endpoints read
      // this value, so a difference from the DEFAULT document is this
      // authorization server being configured rather than lying. What is left
      // as drift is the rest: a member this service cannot honour however it
      // is set.
      if (spec && spec.enforces) {
        return;
      }
      rows.push({
        member: member, published: published, actual: actual,
        kind: actual === undefined ? 'invented' : 'not-enforceable',
        what: actual === undefined
          ? 'Not a member this service builds, so nothing here backs it — ' +
            'which is allowed, and is how a document a client did not ' +
            'expect gets published.'
          : 'This service cannot make this true: it does not read this ' +
            'member, and would otherwise ' +
            'publish ' + JSON.stringify(actual) + '. A client ' +
            'configured from it will behave as though it were.'
      });
    });
    profile.removed.forEach(function (member) {
      if (!truth || truth[member] === undefined ||
          self.documentOf(member) !== 'oauth') {
        return;
      }
      const spec = MEMBER_BY_NAME[member];
      rows.push({
        member: member, published: undefined, actual: truth[member],
        kind: 'removed',
        what: spec && spec.enforces
          ? 'Removed, so this server says nothing about it — and the check ' +
            'it drives (' +
            spec.enforces + ') does not run. A client cannot learn from an ' +
            'absent member that a capability is unavailable; it learns ' +
            'nothing, which is what section 2.6 is about.'
          : 'Removed from the document. A client cannot then tell that this ' +
            'server supports it — which is not the same as learning that it ' +
            'does not.'
      });
    });
    log.debug("Leaving AuthorizationServers.driftOf(). " + rows.length +
              " member(s) this service cannot honour.");
    return rows;
  }

  // -------------------------------------------------------------------------
  // The write operations. Each returns { ok } or { ok: false, errors } in the
  // shape every other console action uses, so `admin.js` renders them the
  // same way without knowing what a profile is.
  // -------------------------------------------------------------------------
  // ROOM FOR A PROFILE AN ADMINISTRATOR MAKES (2026-12-22). A name in a URL
  // makes a row here (`ensure()`), so a stranger naming enough of them filled
  // the registry, and `create()` was then refused until somebody deleted
  // theirs one by one. A row nobody has configured says nothing its absence
  // would not — the name is served with the defaults either way — so the one
  // asked for longest ago gives way. No marker: nothing was deleted that
  // anybody made, and the name may be recorded again. `ensure()` never makes
  // room, or a stranger could push out the names clients really use.
  private makeRoom(): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.makeRoom().");
    let oldest: string | null = null;
    let at = Infinity;
    this.deps.profiles.forEach(function (row, id) {
      const seen = Number(row.seenAt) || Number(row.createdAt) || 0;
      if (row.autoCreated && !row.deleted && !(Number(row.rev) > 0) &&
          seen < at) {
        oldest = id;
        at = seen;
      }
    });
    if (oldest === null) {
      log.debug("Leaving AuthorizationServers.makeRoom(). None to spare.");
      return false;
    }
    this.deps.profiles.delete(oldest);
    log.info('authorization_servers: "' + oldest + '", which a request had ' +
             'named and nobody configured, was dropped to make room for a ' +
             'new profile. It is still served, with the defaults.');
    log.debug("Leaving AuthorizationServers.makeRoom().");
    return true;
  }

  /**
   * Creates a profile, for the console and the API.
   *
   * @param detail - `id`, `label` and `description`
   * @returns `{ ok: true, ... }`, or `{ ok: false, errors }`
   */
  create(detail: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.create().");
    const info = detail || {};
    const id = String(info.id || '').trim();
    log.debug("Entering AuthorizationServers.create(). id=" + id);
    const problem = this.idProblem(id);
    if (problem) {
      log.debug("Leaving AuthorizationServers.create(). " + problem);
      log.debug("Leaving AuthorizationServers.create().");
      return { ok: false, errors: [problem] };
    }
    if (this.has(id)) {
      log.debug("Leaving AuthorizationServers.create(). It exists already.");
      log.debug("Leaving AuthorizationServers.create().");
      return { ok: false, errors: ['There is already an authorization ' +
                                   'server profile called "' +
                                   id + '". Change it rather than creating ' +
                                   'it again.'] };
    }
    if (this.count() >= this.maxProfiles() && !this.makeRoom()) {
      log.debug("Leaving AuthorizationServers.create().");
      return { ok: false,
               errors: ['This service is holding its maximum of ' +
                        this.maxProfiles() +
                        ' authorization servers ' +
                        '(oauth2.maxAuthorizationServerProfiles). ' +
                        'Delete one first, or raise the setting.'] };
    }
    const profile = this.blank(id);
    profile.label = String(info.label || '');
    profile.description = String(info.description || '');
    // Past a deletion's marker, so that no older copy stands over this one.
    profile.rev = this.revOf(id);
    this.save(id, profile);
    log.info('authorization_servers: profile "' + id + '" created. ' +
             this.count() +
             ' profile(s). It is served at ' +
             '/.well-known/oauth-authorization-server/' + id +
             ' and /' + id + '/.well-known/openid-configuration.');
    log.debug("Leaving AuthorizationServers.create(). Created.");
    log.debug("Leaving AuthorizationServers.create().");
    return { ok: true, profile: this.view(id) };
  }

  // A non-empty string within the bound, or null.
  private resourceText(value: unknown): string | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceText().");
    const text = typeof value === 'string' ? value.trim() : '';
    const ok = !!text && text.length <= OauthOidcProperties.RESOURCE_TEXT_MAX;
    log.debug("Leaving AuthorizationServers.resourceText(). " + ok);
    return ok ? text : null;
  }

  // Every element a non-empty string, within the cap, or null.
  private resourceStrings(value: unknown, cap: number): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceStrings().");
    if (!Array.isArray(value) || value.length > cap) {
      log.debug("Leaving AuthorizationServers.resourceStrings(). No.");
      return null;
    }
    const out: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const text = this.resourceText(value[i]);
      if (!text) {
        log.debug("Leaving AuthorizationServers.resourceStrings(). No.");
        return null;
      }
      out.push(text);
    }
    log.debug("Leaving AuthorizationServers.resourceStrings().");
    return out;
  }

  // Why `resource_authorization` cannot be stored, or null when it can.
  // `null` and `false` clear the role.
  private resourceAuthorizationProblem(value: unknown): string | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceAuthorizationProblem().");
    if (value === null || value === false) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationProblem(). Cleared.");
      return null;
    }
    const bad = 'resource_authorization is this server\'s own ' +
      'configuration, not a discovery member. It is an object whose ' +
      'issuers are ' + TrustedIssuers.SHAPE + ', with an optional policy of ' +
      'deny, scopes and resources, an optional protectedResources ' +
      'list, an optional defaultResource (what an assertion that names no ' +
      'resource is for) or requireResource (true refuses one), an optional ' +
      'trustPolicy of ' + AssertionIssuerTrust.SHAPE +
      ', or null to clear it.';
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationProblem(). Not an object.");
      return bad;
    }
    const row = value as Json;
    const names = Object.keys(row);
    if (!names.every(function (one: string): boolean {
      return one === 'issuers' || one === 'policy' ||
        one === 'protectedResources' || one === 'trustPolicy' ||
        one === 'defaultResource' || one === 'requireResource';
    }) || !Array.isArray(row.issuers)) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationProblem(). The shape.");
      return bad;
    }
    if (row.issuers.length > OauthOidcProperties.RESOURCE_ISSUERS_MAX) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationProblem(). Too many issuers.");
      return bad;
    }
    const seen: Record<string, boolean> = {};
    for (let i = 0; i < row.issuers.length; i++) {
      const one = TrustedIssuers.stored(row.issuers[i],
        this.resourceText.bind(this));
      if (!one || seen[one.issuer]) {
        log.debug("Leaving AuthorizationServers." +
                  "resourceAuthorizationProblem(). An issuer.");
        return bad;
      }
      seen[one.issuer] = true;
    }
    if (row.policy !== undefined) {
      const policy = row.policy;
      if (!policy || typeof policy !== 'object' || Array.isArray(policy) ||
          !Object.keys(policy).every(function (key: string): boolean {
            return key === 'deny' || key === 'scopes' || key === 'resources';
          }) || (policy.deny !== undefined &&
            typeof policy.deny !== 'boolean') ||
          (policy.scopes !== undefined && !this.resourceStrings(policy.scopes,
            OauthOidcProperties.RESOURCE_VALUES_MAX)) ||
          (policy.resources !== undefined && this.resourceStrings(
            policy.resources, OauthOidcProperties.RESOURCE_VALUES_MAX) ===
            null)) {
        log.debug("Leaving AuthorizationServers." +
                  "resourceAuthorizationProblem(). The policy.");
        return bad;
      }
    }
    if ((row.defaultResource !== undefined && !this.resourceStrings(
      [row.defaultResource], 1)) || (row.requireResource !== undefined &&
        typeof row.requireResource !== 'boolean') ||
        (row.requireResource === true && row.defaultResource !== undefined)) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationProblem(). The resource.");
      return bad;
    }
    if (row.trustPolicy !== undefined && !this.trustPolicy(row.trustPolicy)) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationProblem(). The trust policy.");
      return bad;
    }
    log.debug("Leaving AuthorizationServers.resourceAuthorizationProblem().");
    return null;
  }

  // A trust policy as it is stored, or null for one that cannot be.
  private trustPolicy(value: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.trustPolicy().");
    const text = this.resourceText.bind(this);
    log.debug("Leaving AuthorizationServers.trustPolicy().");
    return AssertionIssuerTrust.stored(value, function (one): Json | null {
      return TrustedIssuers.stored(one, text);
    });
  }

  // The stored copy. `null` and `false` clear the role.
  private resourceAuthorizationStored(value: unknown,
                                      id: unknown): Json | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceAuthorizationStored().");
    if (value === null || value === false) {
      log.debug("Leaving AuthorizationServers." +
                "resourceAuthorizationStored(). Cleared.");
      return null;
    }
    const row = value as Json;
    const issuers = row.issuers.map((one: Json) =>
      TrustedIssuers.stored(one, this.resourceText.bind(this)));
    const stored: Json = { issuers: issuers };
    if (row.policy) {
      const policy: Json = {};
      if (row.policy.deny !== undefined) {
        policy.deny = row.policy.deny === true;
      }
      if (row.policy.scopes) {
        policy.scopes = this.resourceStrings(row.policy.scopes,
          OauthOidcProperties.RESOURCE_VALUES_MAX);
      }
      if (row.policy.resources) {
        policy.resources = this.resourceStrings(row.policy.resources,
          OauthOidcProperties.RESOURCE_VALUES_MAX);
      }
      stored.policy = policy;
    }
    const read = this.readProtectedResources(value, String(id || ''));
    if (read.entries.length) {
      stored.protectedResources = read.entries;
    }
    if (row.defaultResource) {
      stored.defaultResource = this.resourceStrings([row.defaultResource],
                                                    1)?.[0];
    }
    if (row.requireResource) {
      stored.requireResource = true;
    }
    if (row.trustPolicy) {
      stored.trustPolicy = this.trustPolicy(row.trustPolicy);
    }
    log.debug("Leaving AuthorizationServers.resourceAuthorizationStored(). " +
              issuers.length);
    return stored;
  }

  // Why `protectedResources` cannot be stored, or null when it can. A
  // missing list, and `null` or `false` for the whole configuration, are
  // not this failure: the first publishes nothing and the second clears
  // the role.
  private protectedResourceProblem(value: unknown, id: string): string | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.protectedResourceProblem().");
    const read = this.readProtectedResources(value, id);
    log.debug("Leaving AuthorizationServers.protectedResourceProblem().");
    return read.problem;
  }

  // The validated list, or the reason it was refused. Entries are the
  // stored shape: camelCase, empty lists omitted, a boolean kept when set.
  private readProtectedResources(value: unknown, id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.readProtectedResources().");
    if (value === null || value === false || !value ||
        typeof value !== 'object' || Array.isArray(value) ||
        (value as Json).protectedResources === undefined) {
      log.debug("Leaving AuthorizationServers.readProtectedResources()." +
                " None.");
      return { problem: null, entries: [] };
    }
    const list = (value as Json).protectedResources;
    if (!Array.isArray(list)) {
      log.debug("Leaving AuthorizationServers.readProtectedResources()." +
                " Not a list.");
      return { problem: this.protectedResourceRefusal('shape'),
               entries: [] };
    }
    if (list.length > OauthOidcProperties.PROTECTED_RESOURCES_MAX) {
      log.debug("Leaving AuthorizationServers.readProtectedResources()." +
                " Too many.");
      return { problem: this.protectedResourceRefusal('cap'), entries: [] };
    }
    const seen: Record<string, boolean> = {};
    const entries: Json[] = [];
    for (let i = 0; i < list.length; i++) {
      const one = this.oneProtectedResource(list[i], seen, id);
      if (typeof one === 'string') {
        log.debug("Leaving AuthorizationServers.readProtectedResources()." +
                  " An entry.");
        return { problem: one, entries: [] };
      }
      entries.push(one);
    }
    log.debug("Leaving AuthorizationServers.readProtectedResources(). " +
              entries.length);
    return { problem: null, entries: entries };
  }

  // One stored entry, or the sentence that refuses it.
  private oneProtectedResource(entry: unknown, seen: Record<string, boolean>,
                               id: string): Json | string {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.oneProtectedResource().");
    const bad = this.protectedResourceRefusal('shape');
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                " Shape.");
      return bad;
    }
    const row = entry as Json;
    const allowed = ['resource', 'scopes', 'bearerMethods', 'resourceName',
                     'authorizationDetailsTypes',
                     'tlsClientCertificateBoundAccessTokens',
                     'dpopBoundAccessTokensRequired',
                     'actorProfileRequired'];
    if (!Object.keys(row).every(function (key: string): boolean {
      return allowed.indexOf(key) >= 0;
    })) {
      log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                " A key.");
      return bad;
    }
    const resource = this.canonicalResource(row.resource);
    if (!resource) {
      log.debug("Leaving AuthorizationServers.oneProtectedResource(). URL.");
      return bad;
    }
    if (!this.resourceServedHere(resource)) {
      log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                " Realm.");
      return this.protectedResourceRefusal('realm', resource);
    }
    if (seen[resource]) {
      log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                " Duplicate.");
      return this.protectedResourceRefusal('duplicate');
    }
    const owner = this.resourceOwner(resource, id);
    if (owner) {
      log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                " Owned.");
      return this.protectedResourceRefusal('owner', owner);
    }
    const stored: Json = { resource: resource };
    if (row.scopes !== undefined) {
      const scopes = this.resourceStrings(row.scopes,
        OauthOidcProperties.RESOURCE_VALUES_MAX);
      if (!scopes) {
        log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                  " Scopes.");
        return bad;
      }
      if (scopes.length) {
        stored.scopes = scopes;
      }
    }
    if (row.bearerMethods !== undefined) {
      const methods = this.resourceStrings(row.bearerMethods,
        OauthOidcProperties.RESOURCE_VALUES_MAX);
      // RFC 9728 section 2 names three ways a bearer token is sent (RFC
      // 6750 section 2); anything else would publish a method no client
      // knows.
      if (!methods || methods.some(function (one: string): boolean {
        return ['header', 'body', 'query'].indexOf(one) < 0;
      })) {
        log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                  " Bearer methods.");
        return bad;
      }
      if (methods.length) {
        stored.bearerMethods = methods;
      }
    }
    if (row.resourceName !== undefined) {
      const name = this.resourceText(row.resourceName);
      if (!name) {
        log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                  " Name.");
        return bad;
      }
      stored.resourceName = name;
    }
    if (row.authorizationDetailsTypes !== undefined) {
      const types = this.resourceStrings(row.authorizationDetailsTypes,
        OauthOidcProperties.RESOURCE_VALUES_MAX);
      if (!types) {
        log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                  " Authorization details.");
        return bad;
      }
      if (types.length) {
        stored.authorizationDetailsTypes = types;
      }
    }
    if (row.tlsClientCertificateBoundAccessTokens !== undefined &&
        typeof row.tlsClientCertificateBoundAccessTokens !== 'boolean') {
      log.debug("Leaving AuthorizationServers.oneProtectedResource()." +
                " Certificate binding.");
      return bad;
    }
    if (typeof row.tlsClientCertificateBoundAccessTokens === 'boolean') {
      stored.tlsClientCertificateBoundAccessTokens =
        row.tlsClientCertificateBoundAccessTokens;
    }
    if (row.dpopBoundAccessTokensRequired !== undefined &&
        typeof row.dpopBoundAccessTokensRequired !== 'boolean') {
      log.debug("Leaving AuthorizationServers.oneProtectedResource(). DPoP.");
      return bad;
    }
    if (typeof row.dpopBoundAccessTokensRequired === 'boolean') {
      stored.dpopBoundAccessTokensRequired =
        row.dpopBoundAccessTokensRequired;
    }
    if (row.actorProfileRequired !== undefined &&
        typeof row.actorProfileRequired !== 'boolean') {
      log.debug("Leaving AuthorizationServers.oneProtectedResource(). Actor.");
      return bad;
    }
    if (typeof row.actorProfileRequired === 'boolean') {
      stored.actorProfileRequired = row.actorProfileRequired;
    }
    seen[resource] = true;
    log.debug("Leaving AuthorizationServers.oneProtectedResource().");
    return stored;
  }

  // The https identifier RFC 9728 section 3 builds a URL from, or null.
  // The stored string is that identifier, so a default port or a
  // mixed-case host is written the way a client will ask for it.
  private canonicalResource(value: unknown): string | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.canonicalResource().");
    const text = this.resourceText(value);
    if (!text) {
      log.debug("Leaving AuthorizationServers.canonicalResource(). Empty.");
      return null;
    }
    let url: URL;
    try {
      url = new URL(text);
    } catch (e) {
      log.debug("Caught in AuthorizationServers.canonicalResource(): " +
                ((e && (e as Error).message) || e));
      log.debug("Leaving AuthorizationServers.canonicalResource()." +
                " Not a URL.");
      return null;
    }
    const path = url.pathname;
    const originOnly = path === '/';
    const canonical = originOnly ? url.origin : url.origin + path;
    const segments = originOnly ? [] : path.slice(1).split('/');
    const dotted = segments.some(function (one: string): boolean {
      return one === '' || one === '.' || one === '..';
    });
    const wellKnown = PROTECTED_RESOURCE_WELL_KNOWN;
    if (url.protocol !== 'https:' || url.username || url.password ||
        url.search || url.hash || (!originOnly &&
          path.charAt(path.length - 1) === '/') || dotted ||
        path === wellKnown || path.indexOf(wellKnown + '/') === 0 ||
        text !== canonical) {
      log.debug("Leaving AuthorizationServers.canonicalResource(). No.");
      return null;
    }
    log.debug("Leaving AuthorizationServers.canonicalResource().");
    return canonical;
  }

  // The realm whose well-known URL reconstructs this identifier. A path
  // under `/realm/<id>` of a realm that exists is that realm. Anything
  // else, including a host this process does not answer, is the default
  // realm: the host is not dialled, and a foreign origin is stored and
  // then left out of every document.
  private servingRealmId(identifier: string): string {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.servingRealmId().");
    let path = '/';
    try {
      path = new URL(identifier).pathname;
    } catch (e) {
      log.debug("Caught in AuthorizationServers.servingRealmId(): " +
                ((e && (e as Error).message) || e));
      path = '/';
    }
    const segments = path === '/' ? [] :
      path.replace(/^\/+|\/+$/g, '').split('/');
    if (segments[0] === 'realm' && segments.length >= 2 &&
        segments[1] !== realms.DEFAULT_ID && realms.get(segments[1])) {
      log.debug("Leaving AuthorizationServers.servingRealmId(). " +
                segments[1]);
      return segments[1];
    }
    log.debug("Leaving AuthorizationServers.servingRealmId(). The default.");
    return realms.DEFAULT_ID;
  }

  // Whether the ambient realm is the one the well-known request will
  // search. A resource configured in the wrong realm would be stored and
  // never served.
  private resourceServedHere(identifier: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceServedHere().");
    const ok = this.servingRealmId(identifier) === realms.current().id;
    log.debug("Leaving AuthorizationServers.resourceServedHere(). " + ok);
    return ok;
  }

  // Another profile in this realm that already publishes the identifier,
  // or null. This profile's current list is replaced, so it is not an
  // owner of its own resource.
  private resourceOwner(identifier: string, exceptId: string): string | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceOwner().");
    let owner: string | null = null;
    this.deps.profiles.forEach(function (row: Json, profileId: string) {
      if (owner || row.deleted || String(profileId) === exceptId) {
        return;
      }
      const list = row.resourceAs && row.resourceAs.protectedResources;
      if (!Array.isArray(list)) {
        return;
      }
      for (let i = 0; i < list.length; i++) {
        if (list[i] && list[i].resource === identifier) {
          owner = String(profileId);
        }
      }
    });
    log.debug("Leaving AuthorizationServers.resourceOwner(). " +
              (owner || 'none'));
    return owner;
  }

  // The sentence a refused list is answered with. No error code, and not
  // the name of the trust-list configuration.
  private protectedResourceRefusal(kind: string, extra?: string): string {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.protectedResourceRefusal().");
    let text = 'protectedResources was not stored. Each entry needs an ' +
      'https resource identifier with no userinfo, query, fragment or ' +
      'trailing slash, and may name scopes, bearer methods, a resource ' +
      'name, authorization detail types and the two token-binding ' +
      'flags. Nothing was changed.';
    if (kind === 'cap') {
      text = 'A Resource Authorization Server publishes at most ' +
        OauthOidcProperties.PROTECTED_RESOURCES_MAX +
        ' protected resources. Nothing was changed.';
    } else if (kind === 'realm') {
      const served = this.servingRealmId(String(extra || ''));
      const here = realms.current().id;
      text = 'That resource is served in the "' + served +
        '" realm, and this authorization server is in the "' + here +
        '" realm. Nothing was changed.';
    } else if (kind === 'duplicate') {
      text = 'That resource is already in this list. Nothing was changed.';
    } else if (kind === 'owner') {
      text = 'That resource is already published by the authorization ' +
        'server "' + extra + '". One resource has one server. Nothing ' +
        'was changed.';
    }
    log.debug("Leaving AuthorizationServers.protectedResourceRefusal().");
    return text;
  }

  // `protected_resources` is not a member an administrator sets by name.
  private protectedResourcesMemberRefusal(): string {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers." +
              "protectedResourcesMemberRefusal().");
    log.debug("Leaving AuthorizationServers." +
              "protectedResourcesMemberRefusal().");
    return 'protected_resources is published from a Resource ' +
      'Authorization Server\'s configuration. It is not set, removed ' +
      'or reset as a discovery member. Nothing was changed.';
  }

  // Stores or clears what identity assertions are issued with, and answers
  // as `setMember()` does. The records are not in the view.
  private storeTargets(id: unknown, profile: Json, targets: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.storeTargets().");
    profile.assertionTargets = targets;
    this.save(id, profile);
    const count = targets ? targets.length : 0;
    log.info('authorization_servers: profile "' + id + '" records ' + count +
             ' authorization server(s) it issues identity assertions for.');
    log.debug("Leaving AuthorizationServers.storeTargets().");
    return { ok: true, profile: this.view(id),
             message: '"' + id + '" records ' + count + ' authorization ' +
                      'server(s) for its identity assertions. They are not ' +
                      'published.' };
  }

  // Clears the role and any copy that was published by mistake. Returns
  // whether anything was there.
  private dropResourceAuthorization(profile: Json, name: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.dropResourceAuthorization().");
    if (name !== RESOURCE_AUTHORIZATION) {
      log.debug("Leaving AuthorizationServers." +
                "dropResourceAuthorization(). Not that name.");
      return false;
    }
    const had = !!profile.resourceAs ||
      Object.prototype.hasOwnProperty.call(profile.overrides || {}, name) ||
      (profile.removed || []).indexOf(name) >= 0;
    profile.resourceAs = null;
    if (profile.overrides) {
      delete profile.overrides[name];
    }
    profile.removed = (profile.removed || []).filter(function (one) {
      return one !== name;
    });
    log.debug("Leaving AuthorizationServers.dropResourceAuthorization(). " +
              had);
    return had;
  }

  /**
   * The Resource Authorization Server configuration of one profile, or null
   * when this server is not one. A copy: the caller cannot publish it by
   * editing the stored row.
   *
   * @param id - the profile id; the default server when it is empty
   * @returns the stored issuers and policy, or null.
   *   `protectedResources` is included only when any are published
   */
  resourceAuthorization(id: unknown): Json | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resourceAuthorization().");
    const key = String(id || DEFAULT_ID).trim() || DEFAULT_ID;
    const profile = this.get(key);
    const row = profile && profile.resourceAs;
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      log.debug("Leaving AuthorizationServers.resourceAuthorization(). No.");
      return null;
    }
    log.debug("Leaving AuthorizationServers.resourceAuthorization().");
    return JSON.parse(JSON.stringify(row));
  }

  /**
   * What one profile records of the servers it issues identity assertions
   * for (`identity_assertion_targets.ts`). A copy, as above.
   *
   * @param id - the profile id; the default server when it is empty
   * @returns the records, or an empty list
   */
  assertionTargets(id: unknown): Json[] {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.assertionTargets().");
    const key = String(id || DEFAULT_ID).trim() || DEFAULT_ID;
    const profile = this.get(key);
    const rows = (profile && profile.assertionTargets) || [];
    log.debug("Leaving AuthorizationServers.assertionTargets(). " +
              rows.length);
    return JSON.parse(JSON.stringify(rows));
  }

  /**
   * Whether this profile redeems an identity assertion as a Resource
   * Authorization Server.
   *
   * @param id - the profile id
   * @returns true when that role is configured
   */
  isResourceAuthorization(id: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.isResourceAuthorization().");
    const out = !!this.resourceAuthorization(id);
    log.debug("Leaving AuthorizationServers.isResourceAuthorization(). " +
              out);
    return out;
  }

  /**
   * Whether this profile issues an identity assertion. The default server
   * always does, including when it is also a Resource Authorization Server.
   * A named server does unless it is one: that server redeems, and
   * advertising issuance there would describe a server that is not there.
   *
   * @param id - the profile id
   * @returns true when this server issues
   */
  issuesIdentityAssertion(id: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.issuesIdentityAssertion().");
    const key = String(id || DEFAULT_ID).trim() || DEFAULT_ID;
    const out = key === DEFAULT_ID || !this.isResourceAuthorization(key);
    log.debug("Leaving AuthorizationServers.issuesIdentityAssertion(). " +
              out);
    return out;
  }

  /**
   * The protected resource configured under an identifier in this realm,
   * or null. A copy of the entry: the caller cannot edit the stored row.
   *
   * @param identifier - the resource identifier, exactly as stored
   * @returns `{ profileId, entry }`, or null
   */
  findProtectedResource(identifier: unknown): Json | null {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.findProtectedResource().");
    const want = String(identifier || '');
    let found: Json | null = null;
    // The lowest profile id, should two ever hold one identifier, so that
    // every node answers the same server for it.
    this.deps.profiles.forEach(function (row: Json, profileId: string) {
      if (row.deleted || (found && String(profileId) >= found.profileId)) {
        return;
      }
      const list = row.resourceAs && row.resourceAs.protectedResources;
      if (!Array.isArray(list)) {
        return;
      }
      for (let i = 0; i < list.length; i++) {
        if (list[i] && list[i].resource === want) {
          found = { profileId: String(profileId),
                    entry: JSON.parse(JSON.stringify(list[i])) };
        }
      }
    });
    log.debug("Leaving AuthorizationServers.findProtectedResource(). " +
              (found ? 'yes' : 'no'));
    return found;
  }

  /**
   * The resource identifiers one profile publishes, or an empty list when
   * it is not a Resource Authorization Server or the list is off.
   *
   * @param id - the profile id
   * @returns the identifiers, copied
   */
  protectedResourceIdentifiers(id: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers." +
              "protectedResourceIdentifiers().");
    const row = this.resourceAuthorization(id);
    const list = row && row.protectedResources;
    const out: string[] = [];
    if (Array.isArray(list)) {
      for (let i = 0; i < list.length; i++) {
        if (list[i] && typeof list[i].resource === 'string') {
          out.push(list[i].resource);
        }
      }
    }
    log.debug("Leaving AuthorizationServers." +
              "protectedResourceIdentifiers(). " + out.length);
    return out;
  }

  /**
   * The RFC 9728 document for one stored entry. `authorization_servers`
   * is the issuer the caller supplies, which is this profile's own.
   * Empty lists are omitted. A boolean is included when it was set,
   * including false. No URL from the entry is added beyond `resource`.
   *
   * @param entry - the stored entry
   * @param issuer - this authorization server's issuer identifier
   * @returns the document
   */
  protectedResourceDocument(entry: Json, issuer: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.protectedResourceDocument().");
    const doc: Json = {
      resource: entry && entry.resource,
      authorization_servers: [String(issuer || '')]
    };
    if (entry && entry.scopes && entry.scopes.length) {
      doc.scopes_supported = entry.scopes.slice();
    }
    if (entry && entry.bearerMethods && entry.bearerMethods.length) {
      doc.bearer_methods_supported = entry.bearerMethods.slice();
    }
    if (entry && entry.resourceName) {
      doc.resource_name = entry.resourceName;
    }
    if (entry && entry.authorizationDetailsTypes &&
        entry.authorizationDetailsTypes.length) {
      doc.authorization_details_types_supported =
        entry.authorizationDetailsTypes.slice();
    }
    if (entry &&
        typeof entry.tlsClientCertificateBoundAccessTokens === 'boolean') {
      doc.tls_client_certificate_bound_access_tokens =
        entry.tlsClientCertificateBoundAccessTokens;
    }
    if (entry && typeof entry.dpopBoundAccessTokensRequired === 'boolean') {
      doc.dpop_bound_access_tokens_required =
        entry.dpopBoundAccessTokensRequired;
    }
    if (entry && typeof entry.actorProfileRequired === 'boolean') {
      doc.actor_profile_required = entry.actorProfileRequired;
    }
    log.debug("Leaving AuthorizationServers.protectedResourceDocument().");
    return doc;
  }

  /**
   * Overrides one member of a profile.
   *
   * @param id - the profile id
   * @param member - the member name
   * @param rawValue - the value as submitted, read by the member's row
   * @returns `{ ok: true, ... }`, or `{ ok: false, errors }`
   */
  setMember(id: unknown, member: unknown, rawValue: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.setMember(). id=" + id +
              ", member=" + member);
    const profile = this.get(id);
    if (!profile) {
      log.debug("Leaving AuthorizationServers.setMember().");
      return { ok: false, errors: ['There is no authorization server ' +
                                   'profile called "' + id +
                                   '".'] };
    }
    const name = String(member || '').trim();
    if (!name) {
      log.debug("Leaving AuthorizationServers.setMember().");
      return { ok: false, errors: ['Which member? Any RFC 8414 member name ' +
                                   'is accepted, and so is one this service ' +
                                   'has never heard of — publishing ' +
                                   'something a client did not expect is ' +
                                   'half the point.'] };
    }
    // JSON FIRST, then the raw string. A form field carrying `["S256"]` means
    // a list and one carrying `S256` means a string, and guessing from the
    // member's catalogue `kind` instead would be wrong for every member not in
    // the catalogue — which is the case this file exists to allow.
    let value = rawValue;
    if (typeof rawValue === 'string') {
      const text = rawValue.trim();
      try {
        value = JSON.parse(text);
      } catch (e) {
        log.debug("Caught in AuthorizationServers.setMember(): " +
                  ((e && e.message) || e));
        // Not JSON, so it is a plain string. Not an error and not worth a log
        // line: `https://example.com/token` is the ordinary case.
        value = rawValue;
      }
    }
    // RFC 9728 section 4. The name is computed from a Resource
    // Authorization Server's protectedResources. Storing it here would
    // let an override replace that list.
    if (name === PROTECTED_RESOURCES_MEMBER) {
      log.debug("Leaving AuthorizationServers.setMember(). Not a " +
                "discovery member.");
      return errorCodes.mark({ ok: false, errors: [
        this.protectedResourcesMemberRefusal()] }, 'STS-ADMIN-1145');
    }
    // THE RESOURCE AUTHORIZATION SERVER (#3028). Not a discovery member:
    // storing it in overrides would publish the issuer allow list, which
    // the draft forbids, and would leave the token endpoint unchanged.
    // Cleared by null or false. A copy that was published by an earlier
    // mistake is taken out of overrides and removed. Both refusals are
    // decided before anything is dropped, so a bad list leaves the role
    // as it was.
    if (name === RESOURCE_AUTHORIZATION) {
      const problem = this.resourceAuthorizationProblem(value);
      if (problem) {
        log.debug("Leaving AuthorizationServers.setMember(). Not a " +
                  "Resource Authorization Server configuration.");
        return errorCodes.mark({ ok: false, errors: [problem] },
                                'STS-ADMIN-1143');
      }
      const resources = this.protectedResourceProblem(value,
        String(id || ''));
      if (resources) {
        log.debug("Leaving AuthorizationServers.setMember(). The " +
                  "protected resources.");
        return errorCodes.mark({ ok: false, errors: [resources] },
                                'STS-ADMIN-1144');
      }
      this.dropResourceAuthorization(profile, name);
      profile.resourceAs = this.resourceAuthorizationStored(value, id);
      this.save(id, profile);
      const trusted = profile.resourceAs
        ? profile.resourceAs.issuers.length : 0;
      const published = profile.resourceAs &&
        Array.isArray(profile.resourceAs.protectedResources)
        ? profile.resourceAs.protectedResources.length : 0;
      log.info('authorization_servers: profile "' + id + '" ' +
               (profile.resourceAs
                 ? 'is a Resource Authorization Server, trusting ' +
                   trusted + ' identity provider(s). The trust list is ' +
                   'not published. Publishing ' + published +
                   ' protected resource(s).'
                 : 'is not a Resource Authorization Server.'));
      log.debug("Leaving AuthorizationServers.setMember(). Resource " +
                "authorization.");
      return { ok: true, profile: this.view(id),
               message: profile.resourceAs
                 ? '"' + id + '" redeems an identity assertion as a ' +
                   'Resource Authorization Server. The trusted issuers ' +
                   'are not a discovery member and are not published.' +
                   (published
                     ? ' ' + published + ' protected resource(s) are ' +
                       'published.'
                     : '')
                 : '"' + id + '" is not a Resource Authorization Server. ' +
                   'Nothing about that role is published.' };
    }
    // WHOM THIS SERVER ISSUES IDENTITY ASSERTIONS FOR (#3513): configuration
    // too, and for the same reason never in `overrides`.
    if (name === IdentityAssertionTargets.MEMBER) {
      const problem = IdentityAssertionTargets.problem(value);
      if (problem) {
        log.debug("Leaving AuthorizationServers.setMember(). Not the " +
                  "targets of identity assertions.");
        return errorCodes.mark({ ok: false, errors: [problem] },
                               'STS-ADMIN-1160');
      }
      log.debug("Leaving AuthorizationServers.setMember(). The targets.");
      return this.storeTargets(id, profile,
                               IdentityAssertionTargets.stored(value));
    }
    // THE FAPI MEMBER IS A SWITCH, NOT A DOCUMENT (#138): a value this
    // service has no profile for is refused rather than stored, because a
    // stored one would read as enforcing something while enforcing nothing.
    if (name === 'fapi' && (typeof value !== 'string' ||
        (value !== fapi.NONE && fapi.PROFILES.indexOf(value) < 0))) {
      log.debug("Leaving AuthorizationServers.setMember(). Not a FAPI " +
                "profile.");
      return errorCodes.mark({ ok: false, errors: [JSON.stringify(value) +
        ' is not a FAPI profile this service enforces: it is one of ' +
        fapi.PROFILES.join(', ') + ', or ' + fapi.NONE + ' to opt this ' +
        'server out of its realm\'s oauth2.fapi.'] }, 'STS-ADMIN-0795');
    }
    // So is the access-token algorithm (#139): one this realm holds no key
    // for would fail every token request on this server.
    // The refresh token's (#2694) is held to the same list, and refused
    // under its own code, so an audit row says which member it was.
    if (name === 'refresh_token_signing_alg' &&
        ACCESS_TOKEN_ALGS.indexOf(String(value)) < 0) {
      log.debug("Leaving AuthorizationServers.setMember(). Not an " +
                "algorithm refresh tokens are signed with.");
      return errorCodes.mark({ ok: false, errors: [JSON.stringify(value) +
        ' is not an algorithm this service signs refresh tokens with: it ' +
        'is one of ' + ACCESS_TOKEN_ALGS.join(', ') + '.'] },
        'STS-ADMIN-1120');
    }
    // The refresh token's JWE (#2712), each held to its realm setting's
    // list under a code of its own. A CBC-HMAC enc is refused while
    // crypto.allowCbcJwe is off, as the realm setting's is (#1486): stored,
    // it would fail every refresh token this server sealed.
    if (name === 'refresh_token_encryption_alg' &&
        REFRESH_TOKEN_ENCRYPTION_ALGS.indexOf(String(value)) < 0) {
      log.debug("Leaving AuthorizationServers.setMember(). Not an " +
                "algorithm refresh tokens are encrypted under.");
      return errorCodes.mark({ ok: false, errors: [JSON.stringify(value) +
        ' is not a key management algorithm this service encrypts refresh ' +
        'tokens under: it is one of ' +
        REFRESH_TOKEN_ENCRYPTION_ALGS.join(', ') + '.'] }, 'STS-ADMIN-1130');
    }
    if (name === 'refresh_token_encryption_enc' &&
        (REFRESH_TOKEN_ENCRYPTION_ENCS.indexOf(String(value)) < 0 ||
         (/CBC/.test(String(value)) && !mode.allowsCbcJwe()))) {
      log.debug("Leaving AuthorizationServers.setMember(). Not a content " +
                "encryption refresh tokens are encrypted with.");
      return errorCodes.mark({ ok: false, errors: [JSON.stringify(value) +
        ' is not a content encryption this service encrypts refresh tokens ' +
        'with: it is one of ' + REFRESH_TOKEN_ENCRYPTION_ENCS.filter(
          function (enc: string): boolean {
            return !/CBC/.test(enc) || mode.allowsCbcJwe();
          }).join(', ') +
        (mode.allowsCbcJwe() ? '' : ' (the CBC-HMAC ones need ' +
                                    'crypto.allowCbcJwe on)') + '.'] },
        'STS-ADMIN-1131');
    }
    if (name === 'access_token_signing_alg' &&
        ACCESS_TOKEN_ALGS.indexOf(String(value)) < 0) {
      log.debug("Leaving AuthorizationServers.setMember(). Not an " +
                "algorithm access tokens are signed with.");
      return errorCodes.mark({ ok: false, errors: [JSON.stringify(value) +
        ' is not an algorithm this service signs access tokens with: it is ' +
        'one of ' + ACCESS_TOKEN_ALGS.join(', ') + '.'] }, 'STS-ADMIN-0799');
    }
    profile.overrides[name] = value;
    // A member being set is a member not being removed. Without this, setting
    // one that had been removed would leave it removed and the form would
    // appear to have done nothing.
    profile.removed = profile.removed.filter(function (one) {
      return one !== name;
    });
    this.save(id, profile);
    log.info('authorization_servers: profile "' + id + '" now publishes ' +
             name + '=' +
             JSON.stringify(value) + '.');
    log.debug("Leaving AuthorizationServers.setMember(). Set.");
    return { ok: true, profile: this.view(id),
             message: name + ' is now ' + JSON.stringify(value) + ' in the "' +
                      id +
                      '" document.' + (MEMBER_BY_NAME[name] ? '' :
                      ' That is not a member this service recognises, which ' +
                      'is allowed: any configuration is valid here.') };
  }

  /**
   * Publishes a member as absent from a profile's document.
   *
   * @param id - the profile id
   * @param member - the member name
   * @returns `{ ok: true, ... }`, or `{ ok: false, errors }`
   */
  removeMember(id: unknown, member: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.removeMember(). id=" + id +
              ", member=" + member);
    const profile = this.get(id);
    if (!profile) {
      log.debug("Leaving AuthorizationServers.removeMember().");
      return { ok: false, errors: ['There is no authorization server ' +
                                   'profile called "' + id +
                                   '".'] };
    }
    const name = String(member || '').trim();
    if (!name) {
      log.debug("Leaving AuthorizationServers.removeMember().");
      return { ok: false, errors: ['Which member?'] };
    }
    if (name === PROTECTED_RESOURCES_MEMBER) {
      log.debug("Leaving AuthorizationServers.removeMember(). Not a " +
                "discovery member.");
      return errorCodes.mark({ ok: false, errors: [
        this.protectedResourcesMemberRefusal()] }, 'STS-ADMIN-1145');
    }
    // Not an absence in the document: the role is server configuration,
    // and publishing "this member is absent" would still name it.
    if (name === RESOURCE_AUTHORIZATION) {
      const had = this.dropResourceAuthorization(profile, name);
      this.save(id, profile);
      log.info('authorization_servers: profile "' + id + '" is not a ' +
               'Resource Authorization Server.');
      log.debug("Leaving AuthorizationServers.removeMember(). Resource " +
                "authorization.");
      return { ok: true, profile: this.view(id),
               message: had
                 ? '"' + id + '" is not a Resource Authorization Server. ' +
                   'That is not published: resource_authorization is not ' +
                   'a discovery member.'
                 : '"' + id + '" was not a Resource Authorization Server, ' +
                   'so nothing changed.' };
    }
    if (name === IdentityAssertionTargets.MEMBER) {
      log.debug("Leaving AuthorizationServers.removeMember(). The targets.");
      return this.storeTargets(id, profile, null);
    }
    delete profile.overrides[name];
    if (profile.removed.indexOf(name) < 0) {
      profile.removed.push(name);
    }
    this.save(id, profile);
    log.info('authorization_servers: profile "' + id + '" no longer ' +
             'publishes ' + name + '.');
    log.debug("Leaving AuthorizationServers.removeMember(). Removed.");
    return { ok: true, profile: this.view(id),
             message: name + ' is gone from the "' + id + '" document. A ' +
                      'client reading it cannot tell that this server ' +
                      'supports it — which is not the same as learning that ' +
                      'it does not.' };
  }

  // One member back to what this service would publish. Different from
  // removing it, and the difference is the whole reason both exist: this
  // UNDOES an override, that PUBLISHES an absence.
  /**
   * Undoes a profile's override or removal of one member.
   *
   * @param id - the profile id
   * @param member - the member name
   * @returns `{ ok: true, ... }`, or `{ ok: false, errors }`
   */
  resetMember(id: unknown, member: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.resetMember(). id=" + id +
              ", member=" + member);
    const profile = this.get(id);
    if (!profile) {
      log.debug("Leaving AuthorizationServers.resetMember().");
      return { ok: false, errors: ['There is no authorization server ' +
                                   'profile called "' + id +
                                   '".'] };
    }
    const name = String(member || '').trim();
    if (name === PROTECTED_RESOURCES_MEMBER) {
      log.debug("Leaving AuthorizationServers.resetMember(). Not a " +
                "discovery member.");
      return errorCodes.mark({ ok: false, errors: [
        this.protectedResourcesMemberRefusal()] }, 'STS-ADMIN-1145');
    }
    if (name === IdentityAssertionTargets.MEMBER) {
      log.debug("Leaving AuthorizationServers.resetMember(). The targets.");
      return this.storeTargets(id, profile, null);
    }
    if (name === RESOURCE_AUTHORIZATION) {
      const had = this.dropResourceAuthorization(profile, name);
      this.save(id, profile);
      log.debug("Leaving AuthorizationServers.resetMember(). Resource " +
                "authorization.");
      return { ok: true, profile: this.view(id),
               message: had
                 ? '"' + id + '" is not a Resource Authorization Server. ' +
                   'That configuration is not a discovery member, so ' +
                   'there is nothing to put back into the document.'
                 : name + ' was not configured on "' + id +
                   '", so nothing changed.' };
    }
    const had = Object.prototype.hasOwnProperty.call(profile.overrides,
                                                     name) ||
                profile.removed.indexOf(name) >= 0;
    delete profile.overrides[name];
    profile.removed = profile.removed.filter(function (one) {
      return one !== name;
    });
    this.save(id, profile);
    log.debug("Leaving AuthorizationServers.resetMember(). " +
              (had ? "Reset." : "It was not overridden."));
    return { ok: true, profile: this.view(id),
             message: had
               ? name + ' is back to what this service publishes for it.'
               : name + ' was not overridden in "' + id +
                 '", so nothing changed.' };
  }

  // The markers no node can still hold an older copy of the profile for, and
  // no client has asked for in as long.
  private dropOldMarkers(): void {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.dropOldMarkers().");
    const old: string[] = [];
    this.deps.profiles.forEach(function (row, id) {
      const before = Date.now() - MARKER_KEPT_MS;
      if (row.deleted && row.at < before &&
          (Number(row.askedAt) || 0) < before) {
        old.push(id);
      }
    });
    const { profiles } = this.deps;
    old.forEach(function (id) {
      profiles.delete(id);
    });
    log.debug("Leaving AuthorizationServers.dropOldMarkers(). " + old.length);
  }

  /**
   * Deletes a profile.
   *
   * @param id - the profile id
   * @returns `{ ok: true, ... }`, or `{ ok: false, errors }`
   */
  remove(id: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.remove(). id=" + id);
    if (!this.has(id)) {
      log.debug("Leaving AuthorizationServers.remove().");
      return { ok: false, errors: ['There is no authorization server ' +
                                   'profile called "' + id +
                                   '".'] };
    }
    const marker = this.blank(id);
    marker.deleted = true;
    marker.rev = this.revOf(String(id));
    this.save(id, marker);
    this.dropOldMarkers();
    log.info('authorization_servers: profile "' + id + '" deleted. ' +
        this.count() + ' ' +
        'left.');
    log.debug("Leaving AuthorizationServers.remove(). Deleted.");
    return { ok: true,
             message: '"' + id + '" is gone. The two discovery URLs that ' +
                      'carried it still answer — with the document this ' +
                      'service builds, and the issuer taken from the path — ' +
                      'because an unconfigured path component has always ' +
                      'been served that way rather than 404\'d.' };
  }

  // What the module exports as `get`.
  /**
   * Describes one profile for a page or the API; exported as `get`.
   *
   * @param id - the profile id
   * @returns the view, or null
   */
  view(id: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.view().");
    const profile = this.get(id);
    if (!profile) {
      log.debug("Leaving AuthorizationServers.view().");
      return null;
    }
    log.debug("Leaving AuthorizationServers.view().");
    return {
      id: profile.id,
      label: profile.label,
      description: profile.description,
      overrides: Object.assign({}, profile.overrides),
      removed: profile.removed.slice(0),
      changedAt: profile.at ? new Date(profile.at).toISOString() : '',
      memberCount: Object.keys(profile.overrides).length +
        profile.removed.length,
      // The two URLs this profile is served at, spelt out rather than left to
      // be assembled: the whole reason both shapes exist is that people get
      // them wrong, and a page that made somebody derive them would be
      // repeating the problem it documents.
      autoCreated: profile.autoCreated,
      seen: profile.seen,
      seenAt: profile.seenAt ? new Date(profile.seenAt).toISOString() : '',
      createdAt: profile.createdAt
        ? new Date(profile.createdAt).toISOString() : '',
      // ITS OWN ENDPOINTS, which is what makes it an authorization server
      // rather than a document about one. They are what its metadata
      // advertises, so a client that read that document is already using
      // them. The id `default` is the unprefixed server.
      urls: this.urlsOf(profile.id)
    };
  }

  // The discovery and token URLs of one profile. `default` is the
  // unprefixed server; a prefixed URL for that id would name a different
  // authorization server than the one the path selects.
  private urlsOf(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.urlsOf().");
    log.debug("Leaving AuthorizationServers.urlsOf().");
    if (id === DEFAULT_ID) {
      return {
        oauth: '/.well-known/oauth-authorization-server',
        oidc: '/.well-known/openid-configuration',
        authorize: '/oauth2/authorize',
        token: '/oauth2/token'
      };
    }
    return {
      oauth: '/.well-known/oauth-authorization-server/' + id,
      oidc: '/' + id + '/.well-known/openid-configuration',
      authorize: '/' + id + '/oauth2/authorize',
      token: '/' + id + '/oauth2/token'
    };
  }

  /**
   * The realm's default authorization server, for the console list.
   * A stored profile named `default` is that server. When none is stored,
   * the unprefixed endpoints are still that server. This view says so
   * without writing a profile. An empty `createdAt` is that case: the
   * page draws the row and offers no set, remove or delete.
   *
   * @returns the view
   */
  defaultListed(): Json {
    const { log } = this.deps;
    log.debug("Entering AuthorizationServers.defaultListed().");
    const stored = this.view(DEFAULT_ID);
    if (stored) {
      log.debug("Leaving AuthorizationServers.defaultListed(). Stored.");
      return stored;
    }
    log.debug("Leaving AuthorizationServers.defaultListed(). Unprefixed.");
    return {
      id: DEFAULT_ID, label: '', description: '',
      overrides: {}, removed: [], changedAt: '', memberCount: 0,
      autoCreated: false, seen: 0, seenAt: '', createdAt: '',
      urls: this.urlsOf(DEFAULT_ID)
    };
  }

  /**
   * Lists every profile, sorted by id.
   *
   * @returns the views
   */
  list(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AuthorizationServers.list().");
    const rows = [];
    this.deps.profiles.forEach(function (profile) {
      if (!profile.deleted) {
        rows.push(self.view(profile.id));
      }
    });
    rows.sort(function (a, b) {
      return a.id.localeCompare(b.id);
    });
    log.debug("Leaving AuthorizationServers.list().");
    return rows;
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
const slot = new InstanceSlot<AuthorizationServers>(
  'oauth-oidc/authorization_servers',
  () => new AuthorizationServers(AuthorizationServers.defaultDeps()),
  null,
  helpers.log);
const log = helpers.log;

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Several authorization servers out of one process, as metadata profiles.
 *
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  AuthorizationServers: AuthorizationServers,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: AuthorizationServers): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  documentOf: slot.forward('documentOf'),
  DEFAULT_ID: AuthorizationServers.DEFAULT_ID,
  // For `jwt_access_token.ts`, which recognises an issuer or an audience under
  // `<base>/<id>` as a named authorization server's only if the id is one this
  // module would have accepted — the same shape, not a second regex.
  ID_SHAPE: AuthorizationServers.ID_SHAPE,
  /**
   * How many profiles may be recorded, read from the installed instance.
   */
  get MAX_PROFILES() {
    log.debug("Entering MAX_PROFILES().");
    log.debug("Leaving MAX_PROFILES().");
    return slot.get().maxProfiles();
  },
  ensure: slot.forward('ensure'),
  capabilitiesOf: slot.forward('capabilitiesOf'),
  capabilityList: slot.forward('capabilityList'),
  MEMBERS: AuthorizationServers.MEMBERS,
  GROUPS: AuthorizationServers.GROUPS,
  apply: slot.forward('apply'),
  driftOf: slot.forward('driftOf'),
  change: slot.forward('change'),
  mergeProfiles: AuthorizationServers.mergeProfiles,
  create: slot.forward('create'),
  resourceAuthorization: slot.forward('resourceAuthorization'),
  isResourceAuthorization: slot.forward('isResourceAuthorization'),
  issuesIdentityAssertion: slot.forward('issuesIdentityAssertion'),
  findProtectedResource: slot.forward('findProtectedResource'),
  protectedResourceIdentifiers:
    slot.forward('protectedResourceIdentifiers'),
  protectedResourceDocument: slot.forward('protectedResourceDocument'),
  defaultListed: slot.forward('defaultListed'),
  setMember: slot.forward('setMember'),
  removeMember: slot.forward('removeMember'),
  resetMember: slot.forward('resetMember'),
  remove: slot.forward('remove'),
  get: slot.forward('view'),
  assertionTargets: slot.forward('assertionTargets'),
  has: slot.forward('has'),
  list: slot.forward('list'),
  count: slot.forward('count')
};
