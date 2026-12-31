// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_actions.ts
//
// ===========================================================================
// WHAT THE ADMIN CONSOLE AND THE MANAGEMENT API BOTH DO, WITH NEITHER OF THEM
// IN IT.
//
// Every control on /admin has an operation on /admin-api behind it — rule 7 —
// and until 2026-09-12 the way the two were kept from disagreeing was that
// `mgmt-api/admin_api.ts` REQUIRED `admin-ui/admin.ts` and called its action
// functions. That worked, and it made the API depend on the console: the
// surface a machine drives sat downstream of the surface a person reads, and
// the console was the home of logic that was never the console's.
//
// **THE FUNCTIONS WERE NEVER THE PROBLEM, WHICH IS THE WHOLE REASON THIS WAS
// CHEAP.** Not one of the thirty touched `req`, `res` or markup: each took a
// parsed body and an actor, called the domain module that owns the change,
// wrote its audit row and returned `{ ok, errors, ... }`. They were already a
// shared logic layer. What was wrong was where they lived. So this file is a
// MOVE and not a rewrite — every function below is the one that was in
// `admin-ui/admin.ts`, carrying the comment that argued it, and the behaviour
// is intended to be identical to the line.
//
// ---------------------------------------------------------------------------
// WHAT MAY BE IN THIS FILE, AND WHAT MAY NOT.
//
// MAY: a decision. Validate what was sent, call the domain module that owns
// the change, write the audit row, return a result object.
//
// MAY NOT — and every one of these has an owner already:
//
//   * HTML, or anything that builds it. The console renders; this decides.
//   * `req` or `res`. An action is handed what was parsed and never the
//     request, which is why `applicationsAction(body, protocols)` takes the
//     repeated checkbox values as a PARAMETER rather than reading them:
//     `listField()` is the console's, it sits at the transport edge, and it
//     stays there. That boundary is what made this move possible at all.
//   * A ROUTE. Requiring a module registered its endpoints (rule 1, until
//     #50's R1 moved registration into `common/protocol_stack.ts`), and this
//     file is required by two modules — so a route here would have been
//     registered twice, once from the console and once from the management
//     API; and since R1 a route here would belong to neither surface's
//     `registerRoutes()`. It registers none, and
//     `tests/admin_actions_layer.js` fails if that stops being true.
//   * A SESSION, or anything read from one. The actor arrives in `context`,
//     and `via` says which door it came through.
//
// ---------------------------------------------------------------------------
// WHY THIS IS NOT IN common/, WHICH IS WHERE A SHARED LIBRARY NORMALLY GOES.
//
// Because of what it requires. The domain modules below include `oauth2`,
// `saml2`, `saml11` and `federation`, every one of which REGISTERED ROUTES when
// it was required — so anything that loads this file loads them too. That is
// harmless where this file stands, because the console (18) and the management
// API (19) both come after all of them in the require order, and every one of
// these requires is therefore a cache hit.
//
// **Since #50's R1 (2026-09-16) the converted ones register nothing when
// required**: `common/protocol_stack.ts` calls each one's `registerRoutes(app)`
// at its own place, so an early require can no longer reorder the router. It
// can still run their load-time work — stores declared, slots filled, the
// authorization server's tables built — ahead of everything the stack
// argues must come first, which is why the rule below is kept.
//
// It would NOT be harmless from `common/`, which reads as *anything may
// require this, at any point in the order*. The first module to do so from
// position 4 would pull the authorization server and both SAML profiles in
// ahead of themselves, and rule 1 said the require order IS the route order —
// so the symptom would have been a handler winning that should not have,
// somewhere else entirely. (Since R1 the route order is the order of the
// `register()` calls in `common/protocol_stack.ts`, and the symptom would be
// a load-time effect out of order instead.)
//
// **SO THE DIRECTORY IS THE WARNING.** This file may be required at 18 or
// later and nowhere earlier. `tests/admin_actions_layer.js` pins that as well.
//
// ---------------------------------------------------------------------------
// THE SEVEN COLLABORATORS, AND WHY THEY ARE STILL THE CONSOLE'S.
//
// Seven of these actions need something that is filled by a module further
// down the require order: the logout reader, the directory and group writers,
// the three Shared Signals reporters, and the XACML pages. Those are INVERTED
// HOOKS on `admin-ui/admin.ts` (rule 3e), filled at require time by
// `ldap/ldap_server.js`, `ssf/ssf.ts`, `logout/logout.ts` and
// `xacml/xacml_admin.ts` — and every one of those fillers, along with every
// sentence of CLAUDE.md that explains why the hook has to exist, names that
// module.
//
// Moving the slots here would have meant editing four fillers and rewriting
// that prose to say something no less true and no more useful. So the slot
// stays where it is, and the console FORWARDS what it was handed into this
// file from inside the setter it already had. One statement, two destinations,
// and a filler that has never heard of this file.
//
// **THAT IS ONE DECIDER WITH TWO CACHES, WHICH IS NOT THE SAME AS TWO ANSWERS
// — and the difference is worth stating because this repository refuses the
// second.** Nothing here is ever assigned from anywhere but the console's own
// setter, so the two cannot drift apart; what would make them two answers is a
// second writer, and `tests/admin_actions_layer.js` asserts that each of the
// seven setters in `admin-ui/admin.ts` writes both — and the eighth,
// `setTruststore()`, filled by `common/protocol_stack.ts` since 2026-09-12
// (below).
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `AdminActions` takes every module this file used to require, and the
// three helpers it destructured, through its constructor, typed as `typeof`
// each; `oauth2` is among them although no action calls it, so that its
// require stays where it was. Every action is a method. Since R2 the
// composition root (`common/protocol_stack.ts`) builds the instance, and the
// module's old names are FACADES that forward to it, for
// `admin-ui/admin.ts`, `mgmt-api/admin_api.ts`, `admin_views.ts` and the
// tests; a process without the root builds a default at load.
// `AdminActions` is exported beside them for the root.
//
// **THE EIGHT FORWARDED COLLABORATORS STAY MODULE-LEVEL `let`s**, each with
// ONE writer — its setter, now a method the console still calls through the
// module's exports. That is the arrangement `tests/admin_actions_layer.js`
// asserts, and the tables the views share stay module-level data beside them.
// ---------------------------------------------------------------------------

// The helpers this layer reaches for, and no more. `numberWord` builds the
// count in applicationsAction()'s refusal sentence and `signJwt` is reached
// from one action that mints; both were missed on the first pass of this move
// because the destructure they came from in admin-ui/admin.ts is spread over
// thirty comment-interleaved lines. The symptom was a 500 with
// `numberWord is not defined` on exactly one refusal path — which is the kind
// of thing only a test that drives the surface can find, and
// tests/protocol/sts_admin_api_operations.js did, on the first run after.
import helpers = require('../common/helpers');
import configDump = require('./config_dump');
import SettingsForms = require('../admin-ui/web_settings');
import SettingEntries = require('../admin-ui/web_setting_entries');
import DomainClasses = require('../common/domain_classes');
import DomainMap = require('../common/domain_map');
import InstanceSlot = require('../common/instance_slot');
// A policy save's or reset's message is filled from `policy_kinds.ts`'s
// templates, so the server can translate it (#543).
import serverProse = require('../common/server_prose');
import config = require('../common/config');
// The store's own status, for what a settings write's reply says about
// whether the override is kept across a restart (rcbj, 2026-10-07). A
// library, required in the ordinary direction, as `admin_views.ts` does.
import persistence = require('../persistence/persistence');
import writeScope = require('../persistence/write_scope');
import credentials = require('../common/credentials');
import DirectorySecrets = require('../ldap/directory_secrets');
import realms = require('../common/realms');
import SecurityOperations = require('../common/security_operations');
import stats = require('../common/admin_stats');
import rbac = require('../admin-ui/admin_rbac');
// THE MODE, for the one product-mode step a realm's creation takes: its
// bootstrap administrator's generated password. A leaf (rule 3).
import mode = require('../common/mode');
import vcClaims = require('../oid4vc/vc_claims');
import vpConfig = require('../oid4vc/vc_verifier_config');
import claimAttributes = require('../common/claim_attributes');
import auditLog = require('../common/audit');
import applications = require('../common/applications');
import spMetadata = require('../saml/sp_metadata');
// A WS-Federation relying party's metadata (#2993). A library over
// sp_metadata's verifier, requiring nothing that reaches back here.
import wsfedRpMetadata = require('../ws-federation/rp_metadata');
import saml2 = require('../saml/saml2_sso');
import saml11 = require('../saml/saml11_sso');
import authorizationServers = require('../oauth-oidc/authorization_servers');
// The refresh-token JWE, so a pasted refresh token can be revoked by its jti.
import refreshTokenCrypto = require('../oauth-oidc/refresh_token_crypto');
// RFC 9728 protected resource metadata, for `load-resource-metadata`. A
// library: it registers nothing and requires nothing that reaches back here.
import resourceMetadata = require('../oauth-oidc/protected_resource_metadata');
// OAuth Client ID Metadata Documents (#3516), for the four client-document
// actions.
import clientIdMetadata = require('../oauth-oidc/client_id_metadata');
import ClientIdUrl = require('../oauth-oidc/client_id_url');
// RFC 7591 SECTION 2.3 (2026-09-13): a LIBRARY (rule 3) registering no route,
// which signs a software statement as this realm and writes it onto the entry.
import softwareStatement = require('../oauth-oidc/software_statement');
// RFC 8705 (2026-09-13): a TLS client certificate issued TO an application,
// packaged once, and revoked among that application's own. A LIBRARY (rule 3)
// that registers no route.
import tlsClientCertificates = require('../common/tls_client_certificates');
import federation = require('../federation/federation');
// The link between a partner's subject and a person (#109): its format and
// the one place a requested link is checked, shared with SCIM. A static
// utility class; it registers nothing.
import fedLinks = require('../federation/federation_links');
// A relationship's encryption key (#168): issued at create, rotated on
// request or when its key type changes. A static utility class; it registers
// nothing.
import fedEncryption = require('../federation/federation_encryption');
// A FAPI 1.0 Advanced relationship's TLS client certificate (#931): issued
// when fedFapi becomes 1-advanced. A static utility class; requiring it
// registers its scheduler job and no route.
import fedClientCert = require('../federation/federation_client_certificate');
import spiffeCa = require('../spiffe/spiffe_ca');
import spiffeRegistry = require('../spiffe/spiffe_registry');
import spiffeIdLib = require('../spiffe/spiffe_id');
// The SPIFFE Broker API's broker list (#170): its parser, so the console,
// /admin-api and the endpoint read `spiffe.brokers` one way. A library that
// `admin_views.ts` already loaded, so the require moves nothing.
import spiffeAuth = require('../spiffe/spiffe_auth');
import signals = require('../ssf/ssf_receivers');
// WHAT A CREDENTIAL CHANGE SAYS OVER CAEP AND RISC (2026-09-13). A LIBRARY that
// requires only the logger and reads `ssf/ssf.ts` out of the require cache when
// an event is due, so requiring it here moves no route — see its header.
import accountSignals = require('../ssf/account_signals');
// A DISABLED ACCOUNT, and the back-channel delivery a dead letter is retried
// on (2026-09-17, #36 follow-up). Two libraries loaded long before this file,
// neither of which requires anything back.
import accountState = require('../common/account_state');
// A PERSON'S ATTRIBUTES, ONE AT A TIME (#228). A library whose directory is
// filled through its own slot by `ldap_server.js`, so requiring it here loads
// no route module.
import personEditor = require('../ldap/person_editor');
// A person out to an LDIF file and back in (2026-11-14). A library that
// reads the directory out of the require cache at request time, so requiring
// it here loads no route module either.
import personLdif = require('../ldap/person_ldif');
import identityAssurance = require('../common/identity_assurance');
import siop = require('../oid4vc/siop');
import devices = require('../common/devices');
// #221: the service-account flag and the policy that governs it.
import serviceAccounts = require('../common/service_accounts');
import serviceAccountPolicy = require('../common/service_account_policy');
import serviceAccountRotation = require('../common/service_account_rotation');
import ciba = require('../oauth-oidc/ciba');
import backchannel = require('../oauth-oidc/backchannel_logout');
import oauth2 = require('../oauth-oidc/oauth2');
import appPermissions = require('../common/app_permissions');
import consent = require('../common/consent');
// An application's DID key pair (2026-10-01): generated by crypto.js, the one
// place this service makes keys, and the DID named by vc_did.ts, which owns
// the did:web shape. Neither registers a route when required.
import stsCrypto = require('../common/crypto');
import vcDid = require('../oid4vc/vc_did');
import roles = require('../common/roles');
// THE PASSWORD POLICY REGISTER (2026-09-12). A leaf that registers no route, so
// requiring it here moves nothing; the rules it holds are what both the action
// below and `credentials.setPassword()` ask.
import passwordPolicy = require('../common/password_policy');
// THE KINDS OF POLICY ON /admin/policies (#64). A library over the policy
// modules, which are leaves; `policiesAction()` hands each action to its kind.
import policyKinds = require('./policy_kinds');
// POLICY EXPORT AND IMPORT (#1713). A library over the kinds above, the
// realm's Policy Export Signing CA and the validation door; no route.
import policyTransfer = require('./policy_transfer');
// THE ERROR CODES (common/error_codes.js, a leaf). An action has no response to
// mark, so a refusal's code goes on the RESULT, under the same non-enumerable
// Symbol `mark()` writes on a response. JSON.stringify never sees a Symbol key,
// so `/admin-api` sends exactly the bytes it did and the console redirects with
// exactly the sentence it did; whichever surface answers reads the code back
// with `errorCodes.codeOf(result)`. A code is never sent to a client.
import errorCodes = require('../common/error_codes');

// WHAT A CREATE THAT NAMES NO CREDENTIAL GETS (2026-09-12). Declared HERE, in
// the action layer, because the action is what applies it and the require
// between the two halves goes one way, views to actions: `admin_views.ts`
// re-exports it for the form that preselects it.
/**
 * What a create that names no credential gets: `generate`.
 */
const DEFAULT_CREDENTIAL = 'generate';
import krb5Principals = require('../kerberos/krb5_principals');
// STORED KERBEROS KEYS (2026-09-12). A LIBRARY (rule 3) that registers no
// route, and everything it requires is loaded above this line by the time the
// console reaches it — the principal database and the codec at 15, the
// credential store at 8, the registry and the keystore further up still — so
// this require moves no route and closes no cycle, which is rule 3e's test
// answered NO: a plain require rather than an eighth forwarded collaborator.
import krb5PersonKeys = require('../kerberos/krb5_person_keys');

// ---------------------------------------------------------------------------
// THE SEVEN, AS THE CONSOLE HANDS THEM OVER. See the header: this file does
// not own them and does not ask for them — `admin-ui/admin.ts` forwards each
// one from inside the setter the filler already calls. They are `let` and not
// `const` because every one of them is filled AFTER this file is required.
// ---------------------------------------------------------------------------
let logoutReader = null;
let directoryWriter = null;
let groupWriter = null;
let signalsReporter = null;
let caepReporter = null;
let riscReporter = null;
let xacmlPages = null;
// THE EIGHTH, AND THE ONE NOT FILLED BY THE MODULE THAT OWNS IT (2026-09-12):
// the client-certificate truststore, whose array is `tls/tls_server.js`'s and
// whose slot `common/protocol_stack.ts` fills. `admin-ui/admin.ts`'s
// `setTruststore()` carries the argument.
let truststore = null;

// THE FIELDS EVERY FORM ON THIS CONSOLE CARRIES THAT ARE NOT SETTINGS.
//
// Several action handlers refuse a field they do not recognise BY NAME rather
// than ignoring it, which is the right behaviour and is why this table has to
// exist: `action` has always been furniture, and since 2026-09-06 so is
// `csrf_token`, which `withCsrf()` puts into every POST form this shell draws.
// Without this the token — added to protect those forms — was refused BY them,
// and the failure read as though the caller had misspelt a setting.
//
// `back` and `from` are here for the same reason: they are how a form says
// where the reader was, and a handler that treated them as settings would
// refuse every button that keeps somebody's place.
/**
 * The form fields that are never settings: `action`, `csrf_token`, `back` and
 * `from`.
 */
const FORM_FURNITURE = {
  action: true,
  csrf_token: true,
  back: true,
  from: true
};

// BUILT FROM THE SWITCH BELOW RATHER THAN TYPED, for the reason
// APPLICATION_ACTIONS gives at its own site: this repository's own
// tests/protocol/admin_api.js READS the refusal sentence to check that every
// console action has an /admin-api operation, so a list that is short by one is
// a list that turns the parity check off for that action.
/**
 * The actions `permissionsAction()` answers.
 */
const PERMISSION_ACTIONS = ['set-permission-base', 'define-permission',
                            'remove-permission', 'grant-permission',
                            'revoke-permission'];

// ---------------------------------------------------------------------------
// THE ATTRIBUTES A CREATE CARRIES, IN THE TWO SPELLINGS THIS ACTION IS REACHED
// IN. The same shape `applicationFieldsFrom()` has one section down, and the
// same argument: the console's form posts one flat `field.<attribute>` per box
// and a JSON caller of `POST /admin-api/users/create` sends one `attributes`
// object, and two doors onto one action must not be two readings of what was
// sent.
//
// **IT VALIDATES NOTHING AND THAT IS THE POINT.** Which names are a person's
// attributes is `ldap_server.js`'s `personAttributesFrom()`, over
// `vc_claims.js`'s catalogue — the same place an `ldapadd` and a SCIM create
// are answered from. A check here would be a second opinion, and the one that
// said yes would be the one that produced the entry nothing else expects.
//
// **NO SPLIT ON NEWLINES**, which is where this differs from the applications
// version beside it and is worth saying rather than leaving as an apparent
// omission: every one of these attributes is a single-valued fact about a
// person — a given name, a postal code, a date of birth — so the whole value
// is the value, and a `postalAddress` legitimately containing a `$` separator
// would be cut into pieces by anything cleverer.
// ---------------------------------------------------------------------------
/**
 * The prefix of a form field that names a person's attribute, `field.`.
 */
const USER_FIELD_PREFIX = 'field.';

// ---------------------------------------------------------------------------
// THE ONE THING THIS PAGE CAN CHANGE.
//
// Everything else on /admin/users is a report: who has authenticated, what they
// were issued, what the directory holds about them. This creates a person in
// the directory, and it is here rather than on /admin/groups or
// /admin/ldap/directory because this is the page a reader is on when they
// discover that somebody is missing.
//
// IT DECIDES NOTHING. Every rule about what a username may be, and the refusal
// of one that already exists, is in ldap_server.js's createUser() — reached
// through the slot above. This function reads the form and phrases the answer,
// which is the same split /admin/applications keeps with applications.js and
// the reason POST /admin-api/users/create can call straight into this without a
// second reading of any of it.
//
// WHAT IT DOES NOT DO is make the person appear in the list on this page. That
// list is identities this service has SEEN authenticate; the entry is in the
// DIRECTORY. The two are different questions — it is the same distinction
// /admin/groups draws when it marks a member "never here" — and the message
// says so outright, because an operator who created a user and could not find
// them in the table above would reasonably conclude the button was broken.
// ---------------------------------------------------------------------------
// The actions this resource accepts, built from the switch below rather than
// typed — the same arrangement MFA_ACTIONS had on the page this absorbed, and
// for the same reason: `tests/protocol/sts_admin_api_operations.js` reads the
// refusal sentence to discover what to check for, so a list that is short by
// one turns the parity check off for that action.
/**
 * The actions `usersAction()` answers.
 */
const USERS_ACTIONS = ['create', 'set-password', 'issue-activation',
                       'clear-totp', 'clear-key', 'clear-backup-codes',
                       // A one-time code token (#1955 P4).
                       'clear-hotp',
                       // A YubiKey OTP (#1955 P5).
                       'clear-yubi',
                       // A passkey's name (#470, rcbj's decision D).
                       'rename-key',
                       // A legacy U2F credential imported (#1955 P7).
                       'import-u2f-key',
                       // The emailed second factor, and the address
                       // (#64, 2026-09-23).
                       'clear-email-factor', 'set-mail',
                       // Sign-in names a person can use in place of their
                       // uid (#644).
                       'set-pseudonyms',
                       // A language of a name, address, profile or website
                       // (#1328).
                       'set-localized-claims',
                       // The account id a client knows the person by
                       // (#148, Enterprise Extensions `aud_sub`).
                       'set-aud-sub',
                       // What an administrator does to somebody's
                       // credentials from their page (2026-09-13).
                       'reset-password', 'issue-password-reset',
                       'disable-primary-keys', 'disable-mfa',
                       'require-mfa', 'stop-requiring-mfa',
                       // A disabled account (2026-09-17).
                       'disable', 'enable',
                       // The person deleted (rcbj, 2026-11-16).
                       'delete',
                       // A partner's subject linked to, or unlinked from,
                       // a person (#109, 2026-09-22).
                       'federation-link', 'federation-unlink',
                       // App passwords (#101, 2026-09-22).
                       'create-app-password', 'revoke-app-password',
                       // Who may act for them (#108, 2026-09-23).
                       'set-not-delegated', 'set-may-act',
                       'set-delegation-semantics',
                       // Identity verifications (#127, 2026-09-23).
                       'record-verification', 'remove-verification',
                       // Self-issued subjects (#129, 2026-09-23).
                       'enrol-self-issued-subject',
                       'remove-self-issued-subject',
                       // The preferred DID (#693, phase 2).
                       'set-preferred-self-issued-subject',
                       // A DID this realm published for them, deactivated
                       // (#1291).
                       'deactivate-published-did',
                       // Devices (#130, 2026-09-23).
                       'remove-device',
                       // CIBA's test control (#131, 2026-09-23).
                       'answer-ciba-request',
                       // One attribute of their entry (#228, 2026-09-26).
                       'set-attribute', 'add-attribute',
                       'remove-attribute',
                       // Several at once, a person's field grid's Save
                       // (2026-10-01).
                       'update-fields',
                       // A service account (#221, 2026-10-06), and its
                       // password rotated now; one owner added or taken
                       // off, at once (#602).
                       'set-service-account', 'rotate-password',
                       'add-service-account-owner',
                       'remove-service-account-owner',
                       'set-service-account-destination',
                       // A classical passkey upgraded to ML-DSA (#939).
                       'begin-passkey-upgrade', 'prove-passkey-upgrade',
                       'finish-passkey-upgrade', 'cancel-passkey-upgrade',
                       // An administrator enrols a passkey (#945).
                       'begin-passkey-enrolment',
                       'finish-passkey-enrolment',
                       // A certificate from an outside authority, stored
                       // on the entry it is to sign in as, and taken off
                       // (#1061).
                       'add-certificate', 'remove-certificate',
                       // A message-signing certificate issued to the
                       // person by an administrator, and revoked (#521).
                       'issue-signing-certificate',
                       'revoke-signing-certificate',
                       // A TLS client certificate issued to the person
                       // from this realm's CA, and revoked. The subject
                       // is the directory entry's.
                       'issue-tls-client-certificate',
                       'revoke-tls-client-certificate',
                       // The person as an LDIF file, out and back in: the
                       // Import / export tab of their page (2026-11-14).
                       'export-ldif', 'import-ldif'];

// ---------------------------------------------------------------------------
// WHAT AN ADMINISTRATOR DOES TO SOMEBODY'S CREDENTIALS FROM THEIR PAGE
// (2026-09-13): six actions on the Users resource, drawn on a person's
// /admin/users page and mirrored at POST /admin-api/users/{action}.
//
//   reset-password         a generated password, returned ONCE; the person
//                          must change it at their next sign-in (pwdReset);
//                          they are signed out of everything.
//   issue-password-reset   a single-use link, returned ONCE; the password they
//                          had is REMOVED and they are signed out of
//                          everything, so the link is their way back.
//   disable-primary-keys   every passkey off (until #1135, every PRIMARY
//                          one; a key has no role since), so passkeys no
//                          longer sign them in; refused where that leaves no
//                          way in (STS-AUTHN-0161). The sessions each removed
//                          key signed in end (#963); every other session
//                          stays.
//   disable-mfa            every second factor off: authenticator app, every
//                          passkey (until #1135, the `mfa` ones), recovery
//                          codes; refused as the one above is where the keys
//                          are the person's way in. The sessions each removed
//                          factor signed in end (#963); a session only a
//                          password signed in stays.
//   require-mfa            a second factor required of them at the sign-in
//   stop-requiring-mfa     screen, and the requirement taken away.
//
// **EACH SAYS WHAT HAPPENED OVER SHARED SIGNALS**, through
// `ssf/account_signals.ts`: a CAEP credential-change for every credential that
// changed, RISC account-credential-change-required for a reset, RISC
// recovery-information-changed for cleared recovery codes. The sign-out's own
// sessions each say session-revoked through `dropSession()`, as every sign-out
// does. Nothing waits for any of it.
//
// **THE STORE DECIDES WHAT HAPPENS TO THE ENTRY** (`common/credentials.ts`);
// this decides who asked, what is audited and what is said. Answers null for
// an action that is not one of the six, so `usersAction()` carries on.
// ---------------------------------------------------------------------------
//
// **AND TWO FOR APP PASSWORDS (#101, 2026-09-22)**: `create-app-password`
// makes one for the person — named, scoped to one or more of the five
// password-only doors, generated, and returned ONCE — and
// `revoke-app-password` takes one away by its id. Each says so with a CAEP
// credential-change (`password`, with the app password's name as
// `friendly_name`). `common/credentials.ts` keeps the records.
const CREDENTIAL_ADMIN_ACTIONS = ['reset-password', 'issue-password-reset',
  'disable-primary-keys', 'disable-mfa', 'require-mfa', 'stop-requiring-mfa',
  'create-app-password', 'revoke-app-password',
  // WHO MAY ACT FOR THEM (#108, 2026-09-23): `set-not-delegated` writes
  // `stsNotDelegated` (`value` TRUE or FALSE) — Kerberos's NOT_DELEGATED, on
  // the person — and `set-may-act` writes `stsMayAct` (`delegate`, a DN of a
  // person or application; empty clears), the one party whose `sub` becomes
  // the `may_act` claim of their access tokens (RFC 8693 section 4.4).
  // `common/delegation_policy.ts` decides what both mean.
  'set-not-delegated', 'set-may-act',
  // AND AS WHAT (#186): `set-delegation-semantics` writes the semantics the
  // person allows (`semantics`: delegation and/or impersonation, a list or
  // comma separated; empty clears) and their default (`default`).
  'set-delegation-semantics',
  // IDENTITY VERIFICATIONS (#127, 2026-09-23): `record-verification` keeps
  // one — OpenID Connect for Identity Assurance's `verification` element, as
  // JSON or as the console's flat fields, and the `claims` it covered — and
  // `remove-verification` takes one away by its `id`.
  // `common/identity_assurance.ts` checks and keeps them.
  'record-verification', 'remove-verification',
  // SELF-ISSUED SUBJECTS (#129, 2026-09-23): `enrol-self-issued-subject`
  // enrols a DID or JWK thumbprint (`subject`, with an optional `label`)
  // whose SIOPv2 ID Token then signs the person in, and
  // `remove-self-issued-subject` takes one away. `oid4vc/siop.ts` keeps
  // them; a person enrols their own by proving the key on the portal.
  'enrol-self-issued-subject', 'remove-self-issued-subject',
  // THE PREFERRED DID (#693, phase 2): `set-preferred-self-issued-subject`
  // marks one subject the person PROVED, a DID, as the one the `did` claim
  // releases (`subject`; empty clears the mark). `siop.setPreferred()`.
  'set-preferred-self-issued-subject',
  // A PUBLISHED DID (#1291): `deactivate-published-did` deactivates one of
  // the did:web this realm publishes for the person (`did`, the DID or its
  // random id): its address answers 410 Gone for good, its history stays
  // resolvable, and it no longer signs them in, nor is it preferred or
  // released. An administrator never creates or changes one — that is the
  // person's act on /portal/self-issued. `oid4vc/person_did.ts` decides and
  // audits it (`admin.did.deactivated`).
  'deactivate-published-did',
  // A DEVICE (#130, 2026-09-23): `remove-device` deletes one of the person's
  // device entries (`id`), and its Native SSO secret with it — the apps on
  // it are asked to sign in again. `common/devices.ts` keeps them.
  'remove-device',
  // CIBA'S TEST CONTROL (#131, 2026-09-23): `answer-ciba-request` approves
  // (`approve` true) or denies a backchannel authentication request (`id`,
  // its auth_req_id) waiting for the person, as they would on /portal/ciba —
  // DEVELOPMENT ONLY (`mode.opensTestControls()`): in product only the
  // person answers.
  'answer-ciba-request',
  // A SERVICE ACCOUNT (#221, 2026-10-06): `set-service-account` makes the
  // person one (`serviceAccount` true, the default), changes its `owners`
  // (#600: the whole list), `destination` and `secretName`; it never makes
  // one a person again (rcbj, 2026-11-15: `serviceAccount` false on one is
  // refused, STS-SVCACCT-0060). `common/service_accounts.ts` checks and keeps
  // it; where the realm's policy refuses a service account every browser
  // sign-in, becoming one ends the person's sessions. `rotate-password`
  // QUEUES a rotation of a service account's password on the scheduler's
  // leader (`common/service_account_rotation.ts`): pushed first, committed
  // after; the answer is the run's id, never a password.
  'set-service-account', 'rotate-password',
  // ONE OWNER AT A TIME (#602, rcbj: the owners table is saved the moment
  // an owner is added): `add-service-account-owner` and
  // `remove-service-account-owner` (`owner`) write at once and keep the
  // destination; the last owner cannot go while the policy requires one.
  'add-service-account-owner', 'remove-service-account-owner',
  // And `set-service-account-destination` (`destination`, `secretName`,
  // both or neither) writes the push destination at once and keeps the
  // owners.
  'set-service-account-destination'];

// ---------------------------------------------------------------------------
// POST /admin/applications — the actions in APPLICATION_ACTIONS below.
//
// **The console is not a second door onto this registry**, and that is the
// whole design of these: every one calls a function in `applications.js` which
// does the same read-modify-write `seen()` does, through the same two
// conversions, against the same `ou=applications` entries. The store stays one
// store; what is added here is a set of controls in front of it. An
// `ldapmodify` and a form post are the same act arriving by two routes, and
// both are visible to the other immediately because nothing caches.
//
// **What may be changed is DECLARED and not DERIVED**, and that line is drawn
// in the application table's `editable` rows rather than here: redirect URIs,
// grant types, scopes, the secret, whether the client is confidential —
// configuration, which is what RFC 9700 mode reads — but never the counters,
// the sightings, the kinds or the protocols, which are what happened. LDAP can
// still reach those; the difference between offering an operation and merely
// not preventing it is the point. This handler renders and decides nothing: it
// validates that an action exists and hands the rest over, exactly as the
// console does for groups.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE ATTRIBUTE VALUES A CREATE CARRIES, IN THE TWO SPELLINGS THIS FUNCTION IS
// REACHED IN.
//
// The console's form posts one flat field per attribute, named
// `field.<attribute>`, with a multi-valued one holding its values on separate
// lines in a textarea. A JSON caller of POST /admin-api/applications/create
// sends one `fields` object instead, whose members are strings or arrays. Both
// land here as the same object and `applications.normaliseFields()` is the one
// place either is validated — the same arrangement `listField()` gives the
// protocol checkboxes one field up, and for the same reason: two doors onto one
// action must not be two readings of what was sent.
//
// **THE SPLIT IS ON NEWLINES AND DELIBERATELY NOT ON COMMAS OR SPACES.** A
// redirect URI may legally contain both and may not contain a newline, so
// splitting on anything else would cut one URI into two that each fail to match
// — silently, and only in RFC 9700 mode, which is the worst possible place for
// it to surface. `protocols` splits on spaces and commas because a family id is
// a short lower-case word; these are URLs, DNs and URNs.
//
// The prefix is stripped rather than the whole body being scanned for schema
// names, so a future field called `name` or `action` cannot be mistaken for an
// attribute.
// ---------------------------------------------------------------------------
/**
 * The prefix of a form field that names an application's attribute, `field.`.
 */
const FIELD_PREFIX = 'field.';

// The actions this handler answers, in the order the switch below takes them.
// It exists so that the refusal at the bottom of that switch can be BUILT from
// it rather than typed beside it — see the comment there, and rule 7 in
// ../mgmt-api/CLAUDE.md, which is the rule that sentence serves.
/**
 * The actions `applicationsAction()` answers, in the order its switch takes
 * them.
 */
const APPLICATION_ACTIONS = ['create', 'set', 'add', 'remove',
                             'update-fields', 'confirm-address',
                             'discard-address',
                             'regenerate-secret', 'rotate-secret',
                             'add-secret', 'remove-secret',
                             'reveal-secret', 'generate-secret',
                             'issue-software-statement',
                             'issue-tls-client-certificate',
                             'revoke-tls-client-certificate',
                             'issue-signing-certificate',
                             'revoke-signing-certificate',
                             'add-certificate', 'remove-certificate',
                             'issue-wstrust-decryption-key',
                             'upload-wstrust-decryption-key',
                             'remove-wstrust-decryption-key',
                             'revoke-registration', 'refresh-metadata',
                             'load-resource-metadata',
                             'refresh-client-document',
                             'register-client-document',
                             'publish-client-document',
                             'unpublish-client-document', 'generate-did-key',
                             'sign-domain-linkage', 'set-custom-claim',
                             'remove-custom-claim', 'set-claim-attributes',
                             'set-claim-selections',
                             'inherit-claim-attributes', 'set-access-type',
                             'remove-access-type', 'set-access-type-row',
                             'remove-access-type-row', 'set-not-for-policy',
                             'fga-enable', 'fga-disable',
                             'fga-create-policy', 'fga-reset-policy',
                             'add-mcp-gateway-rules',
                             'set-permission-claims',
                             'clear-permission-claims', 'export-ldif',
                             'import-ldif', 'forget', 'add-owner',
                             'remove-owner'];

// ---------------------------------------------------------------------------
// GET /admin/saml2, POST /admin/saml2 — THE SAML 2.0 IDENTITY PROVIDER.
//
// This page exists for ONE question that nothing else here can answer: WHICH
// METADATA DOCUMENT DO I CONFIGURE THIS SERVICE PROVIDER FROM? The profile
// publishes a document PER APPLICATION — a distinct identity provider entityID
// and its own SSO, SLO and artifact endpoints, the way Okta and Ping do it — so
// "the metadata URL" is not one URL, and somebody who has just been handed an
// entityID has no way to derive the slug in its path by hand.
//
// **IT HOLDS NOTHING.** Every row on it comes out of the applications registry,
// which is the embedded directory, and both of its writes go through
// `applications.updateApplication()` — the same function `/admin/applications`
// posts to and the same one an `ldapmodify` reaches. That is the one-store rule
// this console follows everywhere it has been tempted otherwise: a page keeping
// its own copy of a service provider's logout address would be a second answer
// to "where does the LogoutResponse go" that the profile could not see.
//
// **WHY IT IS NOT JUST A FILTER ON /admin/applications**, which was the obvious
// objection and is worth answering rather than leaving: that page reports what
// an application IS and what it has DONE, in the vocabulary of eight protocols
// at once. What a person configuring a service provider needs is four URLs, one
// entityID, and the two settings that decide whether the assertion they are
// about to receive is signed — none of which is a fact about the application at
// all. Three of them are facts about THIS SERVICE. So the drill-down here links
// to that page for the entry and does not reproduce it.
// ---------------------------------------------------------------------------
/**
 * The application kind a SAML 2.0 service provider is registered as.
 */
const SAML2_SP_KIND = 'saml2-service-provider';

// ---------------------------------------------------------------------------
// GET /admin/saml11, POST /admin/saml11 — THE SAML 1.1 IDENTITY PROVIDER.
//
// The same question /admin/saml2 exists for — WHICH METADATA DOCUMENT DO I
// CONFIGURE THIS RELYING PARTY FROM — and a second question that page never has
// to answer: **WHAT IS THIS RELYING PARTY CALLED?** SAML 1.1 has no request
// message, so nothing in the protocol makes a relying party identify itself.
// The profile takes the name from Shibboleth's `providerId` parameter, from the
// path segment, or it GUESSES from the origin of the TARGET. A guessed audience
// is the one thing on this page that is not a fact, and it is marked as such,
// because an assertion whose audience is `https://app.example.com` when the
// relying party expected `urn:example:app` fails inside a signature check with
// nothing saying why.
//
// **IT IS A SEPARATE PAGE FROM /admin/saml2 AND THAT IS NOT SYMMETRY FOR ITS
// OWN SAKE**, which was the obvious objection: half of what that page reports
// has no spelling here. There is no Single Logout in SAML 1.1, so there is no
// logout return address to declare and no `saml11.defaultSingleLogoutService`
// to fall back to. There is no request, so there is no request signature to
// record and no signing certificate to hold. What this page has instead is the
// artifact profile's own state and an attribute authority the 2.0 profile does
// not offer. One page with two modes would have been a page whose every row
// needed a footnote.
//
// **IT HOLDS NOTHING**, like every page in this console: every row comes out of
// the applications registry, which is the embedded directory, and its one write
// goes through `applications.createApplication()` — the same function
// /admin/applications posts to and the same one an `ldapadd` reaches.
// ---------------------------------------------------------------------------
/**
 * The application kind a SAML 1.1 relying party is registered as.
 */
const SAML11_RP_KIND = saml11.RP_KIND;

// The two acts, through the one switch that has them — **BEHIND A GUARD OF ITS
// OWN, and that guard is not ceremony.**
//
// `tests/protocol/sts_admin_api_operations.js` compares an action resource's
// REFUSAL SENTENCE against the operations the OpenAPI document declares for it,
// in both directions, because `tests/protocol/admin_api.js`'s parity check
// reads that sentence to discover what to look for. A bare delegation to
// `usersAction()` therefore answered `/admin-api/mfa/no-such-action` by naming
// all five actions the USERS resource had then — so this resource claimed to
// offer `create`, `set-password` and `issue-activation`, which it does not and
// must not. It went red on the first full run, which is exactly what that
// assertion is for.
//
// So the repertoire is stated here and the WORK is not duplicated: an action
// outside these two is refused in this resource's own words, and the two that
// belong to it are handed to the one switch that performs them.
/**
 * The actions the MFA resource answers, all of them handed to `usersAction()`.
 */
const MFA_ACTIONS = ['clear-totp', 'clear-key', 'clear-email-factor',
                     // #1955 P4: a one-time code token.
                     'clear-hotp',
                     // #1955 P5: a YubiKey OTP.
                     'clear-yubi'];

// The shortest statement of how a person's identity was verified (#1504).
// The number is `AdminCoreProperties.MIN_EVIDENCE_LENGTH`.
import AdminCoreProperties = require('./properties');
import CallerIdentity = require('../common/caller_identity');
const MIN_EVIDENCE_LENGTH = AdminCoreProperties.MIN_EVIDENCE_LENGTH;

// BUILT FROM THE SWITCH BELOW RATHER THAN TYPED, for the reason
// PERMISSION_ACTIONS gives at its own site: this repository's own
// tests/protocol/admin_api.js READS the refusal sentence to check that every
// console action has an /admin-api operation, so a list that is short by one is
// a list that turns the parity check off for that action.
/**
 * The actions `consentAction()` answers.
 */
const CONSENT_ACTIONS = ['grant-global-consent', 'revoke-global-consent',
                         'revoke-consent', 'revoke-application-consent',
                         'forget-user-consent'];

// BUILT FROM THE SWITCH BELOW RATHER THAN TYPED, for CONSENT_ACTIONS' reason:
// this repository's own tests/protocol/admin_api.js READS the refusal sentence
// to check that every console action has an /admin-api operation, so a list
// that is short by one turns the parity check off for that action.
/**
 * The actions `rolesAction()` answers.
 */
const ROLE_ACTIONS = ['create-role', 'delete-role', 'add-member',
                      'remove-member', 'describe-role', 'add-permission',
                      'remove-permission', 'add-conferring-client',
                      'remove-conferring-client', 'add-owner',
                      'remove-owner', 'set-membership-mode',
                      'set-selection', 'set-eligibility-policy'];

// The three kinds of thing that can hold a role, in one table because four
// places have to agree about them — the two member actions, the console's
// select, the management API's enum and the register's own attribute names.
/**
 * The three kinds of thing that can hold a role — a person, a group, an
 * application — each with its label, field and description.
 */
const ROLE_MEMBER_KINDS = [
  { kind: 'user', label: 'a person', field: 'users',
    what: 'A username. The person need not exist yet: this service creates a ' +
          'directory entry for any name on first sight, so a role can be ' +
          'granted before its holder has ever signed in.' },
  { kind: 'group', label: 'a group', field: 'groups',
    what: 'A group in ou=groups. Every member of it holds the role, resolved ' +
          'at DECISION TIME rather than expanded on write — so an ldapmodify ' +
          'adding somebody to the group changes the very next token.' },
  { kind: 'application', label: 'an application', field: 'applications',
    what: 'An application that holds the role AS ITSELF. This is what a ' +
          'client_credentials grant is decided on, where there is no person ' +
          'at all, and it is the reason an application is a first-class ' +
          'member of a role here.' }
];

// THE ROLES NAMESPACE'S PART OF THIS MODULE (#543 phase 2b): the member
// kinds' labels and sentences, which `/admin-api/roles` carries as
// `memberKinds`. A label ('a person') is also substituted into the console's
// own catalog messages by `web_roles.ts`; it is translated here all the same,
// so the substituted word is the reader's language too.
/** The routes whose answers carry this module's roles prose. */
const PROSE_ROUTES = ['/admin-api/roles'];

/**
 * Extracts this module's part of the roles namespace (#543): the member
 * kinds' `label` and `what`.
 *
 * @returns key → English
 */
function prose(): Record<string, string> {
  helpers.log.debug("Entering prose().");
  const out = serverProse.harvest('roles.memberKinds', ROLE_MEMBER_KINDS,
                                  ['label', 'what']);
  helpers.log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

// ---------------------------------------------------------------------------
// THE POLICIES' WRITES (2026-09-12; every kind since #64), behind
// /admin/policies and POST /admin-api/policies/{action}.
//
// Every rule — which profile names may exist, what each field may be, how two
// fields relate — is in the kind's own module (`common/password_policy.ts`,
// `common/authn_policy.ts`), so this reads a body and decides nothing, which
// is the division `rolesAction()` has with `roles.js`. Each kind answers two
// actions, `save-<kind>-policy` and `reset-<kind>-policy`, and the list is
// `policy_kinds.ts`'s — so the refusal of an unknown one names every kind's.
//
// **A SAVE REPLACES THE WHOLE PROFILE AND THE BODY CARRIES EVERY FIELD.** The
// console's form always does; an API caller that leaves one out is refused by
// name rather than having it reset to a default, because a save that quietly
// loosened a rule nobody mentioned is the one mistake here that nobody sees.
// `form: 'console'` is what tells the module an absent checkbox means "no".
// ---------------------------------------------------------------------------

// The six keys, in the order the page draws them: the three lifetimes, the
// refresh token's idle limit and its revoke-on-logout switch, then the
// allowance applied when reading one back. Written once, and every part of
// this page and its two API operations is derived from it, so a seventh
// setting is one entry here.
/**
 * The settings `/admin/token-lifetimes` owns, in the order the page draws them.
 */
const TOKEN_LIFETIME_KEYS = ['oauth2.accessTokenTtlS', 'oauth2.idTokenTtlS',
                             'oauth2.refreshTokenTtlS',
                             'oauth2.refreshIdleSeconds',
                             'oauth2.revokeRefreshOnLogout',
                             'oauth2.clockSkewS'];

// THE SIXTEEN SETTINGS THIS PAGE OWNS: five per profile, SAML 2.0's four
// encryption rows, WS-Federation's lifetime, and the skew all of them share.
// `unit` is what an int row's number means; `kind` is the artifact kind whose
// count belongs beside it (only the two profile lifetimes have one, because
// only they govern how long an assertion of that kind lives); `profile` and
// `field` name the per-application attribute that OVERRIDES the row, which is
// what makes these fifteen defaults rather than settings. Written once, and
// every part of this page, its two API operations and the per-application
// resolver's documentation is derived from it.
/**
 * The settings `/admin/saml-assertions` owns, each with its unit, the artifact
 * kind it governs and the per-application attribute that overrides it.
 */
const SAML_ASSERTION_SETTINGS = [
  { key: 'saml2.assertionLifetimeMin', unit: 'min', kind: 'SAML 2.0',
    profile: 'saml2', field: 'saml2AssertionLifetimeMin' },
  { key: 'saml2.signAssertion', unit: '', kind: null,
    profile: 'saml2', field: 'saml2SignAssertion' },
  { key: 'saml2.signResponse', unit: '', kind: null,
    profile: 'saml2', field: 'saml2SignResponse' },
  { key: 'saml2.nameIdFormat', unit: '', kind: null,
    profile: 'saml2', field: 'saml2NameIdFormat' },
  { key: 'saml2.artifactTtlS', unit: 's', kind: null,
    profile: 'saml2', field: 'saml2ArtifactTtlS' },
  // ENCRYPTION, added 2026-08-27. They are `saml2.*` and per application like
  // the five above, so they are drawn in the same section — a reader deciding
  // what a service provider receives should not have to visit two pages to see
  // that it is signed AND encrypted.
  { key: 'saml2.encryptAssertion', unit: '', kind: null,
    profile: 'saml2', field: 'saml2EncryptAssertion' },
  { key: 'saml2.encryptionAlgorithm', unit: '', kind: null,
    profile: 'saml2', field: 'saml2EncryptionAlgorithm' },
  { key: 'saml2.keyTransportAlgorithm', unit: '', kind: null,
    profile: 'saml2', field: 'saml2KeyTransportAlgorithm' },
  { key: 'saml2.encryptLogoutNameId', unit: '', kind: null,
    profile: 'saml2', field: 'saml2EncryptLogoutNameId' },
  { key: 'saml11.assertionLifetimeMin', unit: 'min', kind: 'SAML 1.1',
    profile: 'saml11', field: 'saml11AssertionLifetimeMin' },
  { key: 'saml11.signAssertion', unit: '', kind: null,
    profile: 'saml11', field: 'saml11SignAssertion' },
  { key: 'saml11.signResponse', unit: '', kind: null,
    profile: 'saml11', field: 'saml11SignResponse' },
  { key: 'saml11.nameIdFormat', unit: '', kind: null,
    profile: 'saml11', field: 'saml11NameIdFormat' },
  { key: 'saml11.artifactTtlS', unit: 's', kind: null,
    profile: 'saml11', field: 'saml11ArtifactTtlS' },
  // WS-FEDERATION'S ONE, and it is on this page rather than on /admin/wsfed
  // because a WS-Federation sign-in response carries a SAML 1.1 assertion built
  // by the same function the profile above uses. See SETTING_HOMES, where the
  // same argument is made about the group.
  { key: 'wsfed.assertionLifetimeMin', unit: 'min', kind: null,
    profile: 'wsfed', field: 'wsfedAssertionLifetimeMin' },
  // The one row with no `profile` and no per-application field, and that is
  // the whole of what distinguishes it: a skew is a fact about the clocks in
  // the estate this service issues into, which is decided once and not per
  // relying party. The fifteen above are per application because two service
  // providers in one estate legitimately want different answers.
  { key: 'saml.clockSkewS', unit: 's', kind: null, profile: '', field: '' }
];

/**
 * The keys of `SAML_ASSERTION_SETTINGS`.
 */
const SAML_ASSERTION_KEYS = SAML_ASSERTION_SETTINGS.map(function (row) {
  return row.key;
});

// The one control. It empties this console's inbox and DOES NOT touch the
// stream — see `clearFor()`: clearing what a receiver has been shown and
// tearing down the agreement to send it more are two different acts, and the
// second one is `/admin/ssf`'s.
/**
 * The actions `signalsAction()` answers: `clear`.
 */
const SIGNALS_CONSOLE_ACTIONS = ['clear'];

// ---------------------------------------------------------------------------
// THE CLIENT-CERTIFICATE TRUSTSTORE: ADD, AND REMOVE ONE (2026-09-12).
//
// What `/admin/tls/trust` posts and `POST /admin-api/tls/trust/{action}`
// calls. It decides nothing about a certificate — whether a block is one,
// whether OpenSSL can read it, whether it is already held and whether the
// truststore is full are all `tls/tls_server.js`'s answers, reached through the
// slot — and what it adds is the vocabulary, the audit row and the sentences.
//
// **THERE IS NO `clear`, AND THAT IS A REFUSAL RATHER THAN AN OMISSION.**
// `POST /tls/trust/clear` was a development test control until #597 deleted
// it; a bulk
// clear on a GATED door is the one operation here whose blast radius is every
// client certificate every other caller relies on — `tests/CLAUDE.md` records
// a single unguarded clear costing a remote PEP its identity for the rest of a
// run. Removing is one row at a time, by the fingerprint on the row.
//
// **AN ADD IS PERSISTED WHERE A STORE IS INSTALLED, AND BOTH RESULTS SAY
// WHICH** (2026-09-12; this read *neither action persists anything* until
// then). `tls/tls_server.js` writes a runtime anchor to ou=trustAnchors as it
// adds it, so it survives a restart wherever the directory does; `persisted` is
// read off the truststore's own answer rather than asserted here. An anchor
// from `tls.trustAnchorsFile` still comes back at the next start however it was
// removed.
// ---------------------------------------------------------------------------
/**
 * The actions `truststoreAction()` answers: `add` and `remove`.
 */
const TRUSTSTORE_ACTIONS = ['add', 'remove'];

/**
 * The actions `pkiTrustAction()` answers (#1360).
 */
const PKI_TRUST_ACTIONS = ['add', 'remove', 'recheck', 'set-row'];

/**
 * The actions `namedTruststoresAction()` answers (#2118): named truststores
 * and the use cases assigned them.
 */
// `set-keys` (#2149): a key-set truststore's keys, pasted or a jwks_uri.
const NAMED_TRUSTSTORE_ACTIONS = ['show', 'create', 'delete', 'add', 'remove',
                                  'assign', 'unassign', 'set-keys'];

/**
 * The actions `spiffeEntriesAction()` answers.
 */
const SPIFFE_ENTRY_ACTIONS = ['create', 'update', 'delete'];

/**
 * The actions `spiffeAgentsAction()` answers.
 */
// `join-token` mints a credential; it does not name an agent that already
// attested, so the id check below stays on the three that do.
const SPIFFE_AGENT_ID_ACTIONS = ['ban', 'unban', 'delete'];
const SPIFFE_AGENT_ACTIONS = SPIFFE_AGENT_ID_ACTIONS.concat(['join-token']);
// WHAT EVERY TOKEN REVOCATION ON `/admin/tokens` AND `/admin-api/tokens`
// STATES (#239): an administrator's act, which CAEP's `session-revoked` about
// the grant it ends reports as `initiating_entity: admin`
// (`oauth-oidc/oauth_grant_signals.ts`).
const ADMIN_ACT = Object.freeze({ initiatingEntity: 'admin' });

const SPIFFE_BROKER_ACTIONS = ['set', 'remove'];

// The console names a field the way the record does and the EDITABLE table
// names it the way the DIRECTORY does. One map, here, rather than two
// vocabularies that drift: a form offering `dnsNames` while the table says
// `spiffeDnsName` would refuse every edit the form offers.
/**
 * The directory attribute each registration entry form field names.
 */
const SPIFFE_FIELD_ATTRIBUTES = {
  spiffeId: 'spiffeId', parentId: 'spiffeParentId', selectors: 'spiffeSelector',
  dnsNames: 'spiffeDnsName', federatesWith: 'spiffeFederatesWith',
  x509SvidTtl: 'spiffeX509SvidTtl', jwtSvidTtl: 'spiffeJwtSvidTtl',
  hint: 'spiffeHint', expiresAt: 'spiffeEntryExpiresAt', admin: 'spiffeAdmin',
  downstream: 'spiffeDownstream', storeSvid: 'spiffeStoreSvid'
};

// The three the SPIFFE page offers. It travels with spiffeAction() because
// that is the only thing that dispatches on it, and the page draws its
// buttons from the same array.
/**
 * The actions `spiffeAction()` answers.
 */
const SPIFFE_ACTIONS = ['rotate', 'federation-set', 'federation-remove'];

// ---------------------------------------------------------------------------
// THE KERBEROS PRINCIPALS, AS `/admin/kerberos/principals` POSTS THEM AND
// `POST /admin-api/kerberos/principals/{action}` CALLS THEM (2026-09-12).
//
// Six actions and each is one function in `kerberos/krb5_person_keys.ts`,
// which decides everything: what an SPN may be, whether a key already exists,
// the random keys, the seal, the keytab, the audit row. What this adds is the
// vocabulary and the house refusal sentence.
//
// **A CREATE AND A ROTATE ANSWER WITH THE KEYTAB, AND IT IS THE ONLY TIME IT
// EXISTS OUTSIDE THE SEAL.** The result carries it base64-encoded; the console
// draws it on a page marked shown-once and `/admin-api` returns it in the JSON.
// Nothing reads a stored key back out afterwards, so a keytab that was lost is
// replaced by rotating, never re-downloaded.
//
// **THEY ACT ON THE TRUST REALM THE CALL IS IN** (2026-09-15), and the result
// says which. This read *they act on the DEFAULT trust realm whatever prefix a
// call carries … a service principal "in acme" would be a key nothing ever asks
// for*: acme now has a Kerberos realm and a KDC of its own, so a service
// principal there is a key that realm's KDC issues tickets for. A realm whose
// Kerberos is off has no database to put one in, and the register refuses.
// ---------------------------------------------------------------------------
// The last two (2026-09-12) end the PREVIOUS-KEY-VERSION window early — a
// rotation or a password change keeps the version it replaced for as long as a
// ticket under it can be presented, and after a compromise an operator wants
// that to stop now. They drop the previous versions and nothing else: the
// current key, and so the person's sign-in or the service's current keytab, is
// untouched.
//
// **AND A SEVENTH (#59, 2026-09-22): `reset-person-keytab`**, the one of them
// that is ASYNCHRONOUS (string-to-key is Web Crypto) and the one that is also
// a credential act. An administrator SETS the person's password — typed, or
// generated and never shown — and gets the keytab derived from it, once. It
// is a password reset in every respect but one: the person is NOT made to
// change it at their next sign-in, because a forced change would strand the
// keytab it was set to produce. `resetPersonKeytab()` below argues the order.
//
// **AND AN EIGHTH AND NINTH (#169, 2026-09-23): `rotate-krbtgt` and
// `rotate-krbtgt-invalidate`**, the realm's krbtgt key. Neither rotates in the
// request: each QUEUES a run of `krb5.krbtgt-rotate-now` on the scheduler
// (`kerberos/krb5_krbtgt_rotation.ts`), which runs once, on the leader, and
// answers with the run's id. The second keeps nothing — every TGT in the
// realm is refused afterwards — and needs `confirm: "invalidate"`.
// `drop-previous-service-keys` takes the krbtgt's own name as well.
/**
 * The actions `kerberosPrincipalsAction()` answers.
 */
const KERBEROS_PRINCIPAL_ACTIONS = ['create-service', 'rotate-service',
                                    'delete-service', 'clear-person-keys',
                                    'drop-previous-service-keys',
                                    'drop-previous-person-keys',
                                    'reset-person-keytab', 'rotate-krbtgt',
                                    'rotate-krbtgt-invalidate'];

// THE KERBEROS TRUSTS (#430 Phase 4): seven acts on the realm's trust
// records, each one function of `kerberos/krb5_trusts.ts`, which validates,
// seals and writes; this adds the form's shapes, the confirmation a removal
// needs, the house sentence and the audit row. `pair` writes the matching
// record on ANOTHER trust realm, so it is a service administrator's act
// (`admin-ui/admin_scope.ts`), and so is `rotate-key` with `mirror`.
/**
 * The actions `kerberosTrustsAction()` answers.
 */
const KERBEROS_TRUST_ACTIONS = ['add', 'update', 'enable', 'disable',
                                'rotate-key', 'remove', 'pair'];

/**
 * How `eachFieldAtomic()` reads an attribute back and writes it back by
 * hand, for what a savepoint could not undo (#1590 P7).
 */
interface FieldGuard {
  read(name: string): string[] | null;
  restore(name: string, held: string[]): boolean;
}

interface AdminActionsDeps {
  log: typeof helpers.log;
  b64uDecode: typeof helpers.b64uDecode;
  verifyOwnCompactJws: typeof helpers.verifyOwnCompactJws;
  numberWord: typeof helpers.numberWord;
  config: typeof config;
  // Whether a settings override is written down (`overrideDurability()`).
  persistence: typeof persistence;
  credentials: typeof credentials;
  realms: typeof realms;
  stats: typeof stats;
  rbac: typeof rbac;
  mode: typeof mode;
  vcClaims: typeof vcClaims;
  vpConfig: typeof vpConfig;
  claimAttributes: typeof claimAttributes;
  auditLog: typeof auditLog;
  applications: typeof applications;
  spMetadata: typeof spMetadata;
  wsfedRpMetadata: typeof wsfedRpMetadata;
  saml2: typeof saml2;
  saml11: typeof saml11;
  authorizationServers: typeof authorizationServers;
  refreshTokenCrypto: typeof refreshTokenCrypto;
  // The opaque access tokens (#501), lazily: a pasted handle is looked up
  // there (#2863), and a require at load would close a cycle through
  // `admin_stats`.
  loadOpaqueAccessToken: () => any;
  resourceMetadata: typeof resourceMetadata;
  softwareStatement: typeof softwareStatement;
  tlsClientCertificates: typeof tlsClientCertificates;
  federation: typeof federation;
  fedLinks: typeof fedLinks;
  fedEncryption: typeof fedEncryption;
  // A federation partner's Shared Signals (#373), lazily: the receiver
  // registers a scheduler job when built, which is not admin-core's to start.
  loadSignals: () => any;
  spiffeCa: typeof spiffeCa;
  spiffeRegistry: typeof spiffeRegistry;
  spiffeIdLib: typeof spiffeIdLib;
  spiffeAuth: typeof spiffeAuth;
  signals: typeof signals;
  accountSignals: typeof accountSignals;
  accountState: typeof accountState;
  personEditor: typeof personEditor;
  personLdif: typeof personLdif;
  identityAssurance: typeof identityAssurance;
  siop: typeof siop;
  devices: typeof devices;
  serviceAccounts: typeof serviceAccounts;
  serviceAccountPolicy: typeof serviceAccountPolicy;
  serviceAccountRotation: typeof serviceAccountRotation;
  ciba: typeof ciba;
  backchannel: typeof backchannel;
  oauth2: typeof oauth2;
  appPermissions: typeof appPermissions;
  consent: typeof consent;
  roles: typeof roles;
  passwordPolicy: typeof passwordPolicy;
  policyKinds: typeof policyKinds;
  policyTransfer: typeof policyTransfer;
  errorCodes: typeof errorCodes;
  krb5Principals: typeof krb5Principals;
  krb5PersonKeys: typeof krb5PersonKeys;
  // THE KRBTGT ROTATION (#169), LAZILY: it is built by the composition root at
  // 23b-iii, long after this file is required, and requiring it here would
  // build a default instance in a process that loads the console without the
  // root.
  krbtgtRotation: () => any;
  // The Kerberos trust records (#430 Phase 4), lazily.
  krb5Trusts: () => any;
}

// THE GATEWAY RULES OF ONE APPLICATION ARE WRITTEN IN TURN IN THIS PROCESS
// (#3257). The act writes, waits for the store's verdict, and writes again
// where another node was first. A second act on the same entry that wrote in
// that wait stands on the first one's write, and the first one's second write
// then on the second's: a cycle, which the store ends by rolling one back
// (STS-STORE-0195, a 503). So nothing is written while another one's verdict
// is out. By realm and application, so no application waits for another; an
// entry goes with the last in its line. A turn is held and waited for no
// longer than `MCP_RULES_TURN_MS`.
const mcpRulesInTurn: Map<string, Promise<void>> = new Map();

/**
 * What the admin console and the management API both do: every write behind a
 * control on `/admin` and an operation on `/admin-api` (rule 7).
 *
 * An action takes a parsed body and an actor, calls the domain module that owns
 * the change, writes the audit row and returns `{ ok, errors, … }`. It never
 * sees `req` or `res` and builds no HTML.
 */
class AdminActions {
  /**
   * Builds the actions over their dependencies.
   *
   * @param deps - the domain modules the actions call, the audit log, the
   *   logger and the helpers they share
   */
  constructor(private readonly deps: AdminActionsDeps) {
    deps.log.debug("Entering AdminActions.constructor().");
    deps.log.debug("Leaving AdminActions.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): AdminActionsDeps {
    helpers.log.debug("Entering AdminActions.defaultDeps().");
    helpers.log.debug("Leaving AdminActions.defaultDeps().");
    return {
      log: helpers.log,
      b64uDecode: helpers.b64uDecode,
      verifyOwnCompactJws: helpers.verifyOwnCompactJws,
      numberWord: helpers.numberWord,
      config: config,
      persistence: persistence,
      credentials: credentials,
      realms: realms,
      stats: stats,
      rbac: rbac,
      mode: mode,
      vcClaims: vcClaims,
      vpConfig: vpConfig,
      claimAttributes: claimAttributes,
      auditLog: auditLog,
      applications: applications,
      spMetadata: spMetadata,
      wsfedRpMetadata: wsfedRpMetadata,
      saml2: saml2,
      saml11: saml11,
      authorizationServers: authorizationServers,
      refreshTokenCrypto: refreshTokenCrypto,
      loadOpaqueAccessToken: function () {
        return require('../oauth-oidc/opaque_access_token');
      },
      resourceMetadata: resourceMetadata,
      softwareStatement: softwareStatement,
      tlsClientCertificates: tlsClientCertificates,
      federation: federation,
      fedLinks: fedLinks,
      fedEncryption: fedEncryption,
      loadSignals: function () {
        return require('../ssf/ssf_transmitters');
      },
      spiffeCa: spiffeCa,
      spiffeRegistry: spiffeRegistry,
      spiffeIdLib: spiffeIdLib,
      spiffeAuth: spiffeAuth,
      signals: signals,
      accountSignals: accountSignals,
      accountState: accountState,
      personEditor: personEditor,
      personLdif: personLdif,
      identityAssurance: identityAssurance,
      siop: siop,
      devices: devices,
      serviceAccounts: serviceAccounts,
      serviceAccountPolicy: serviceAccountPolicy,
      serviceAccountRotation: serviceAccountRotation,
      ciba: ciba,
      backchannel: backchannel,
      oauth2: oauth2,
      appPermissions: appPermissions,
      consent: consent,
      roles: roles,
      passwordPolicy: passwordPolicy,
      policyKinds: policyKinds,
      policyTransfer: policyTransfer,
      errorCodes: errorCodes,
      krb5Principals: krb5Principals,
      krb5PersonKeys: krb5PersonKeys,
      krbtgtRotation: function () {
        return require('../kerberos/krb5_krbtgt_rotation');
      },
      krb5Trusts: function () {
        return require('../kerberos/krb5_trusts');
      }
    };
  }

  // A refusal THIS LAYER decided. Returns the result, so it wraps the literal.
  // Why a token of a revoked OAuth grant is not un-revoked (#1590): the
  // grant's revocation refuses it, and nothing here undoes that.
  static grantRevokedSentence(jti: string): string {
    helpers.log.debug("Entering AdminActions.grantRevokedSentence().");
    helpers.log.debug("Leaving AdminActions.grantRevokedSentence().");
    return 'The token with jti ' + jti + ' was issued under an OAuth grant ' +
      'that was revoked, and every token of a revoked grant stays refused, ' +
      'so it cannot be restored. Nothing was changed.';
  }

  private refused(code, result) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AdminActions.refused().");
    log.debug("Leaving AdminActions.refused().");
    return errorCodes.mark(result, code);
  }

  // The code a domain module already put on its own result, in either of the
  // two ways one does: the non-enumerable mark, or an `errorCode` member on a
  // result that is internal to this layer and never sent (the truststore's is).
  private innerCode(result) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AdminActions.innerCode().");
    if (!result || typeof result !== 'object') {
      log.debug("Leaving AdminActions.innerCode().");
      return '';
    }
    log.debug("Leaving AdminActions.innerCode().");
    return errorCodes.codeOf(result) || String(result.errorCode || '');
  }

  // A result handed up from the domain module that owns the change. Its own
  // code wins, because the owner knows the specific condition; this layer's
  // names only the door it came through, and is used only when the owner gave
  // none.
  private refusedBy(code, result) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AdminActions.refusedBy().");
    if (result && result.ok === false) {
      errorCodes.mark(result, this.innerCode(result) || code);
    }
    log.debug("Leaving AdminActions.refusedBy().");
    return result;
  }

  /**
   * Fills the slot for the logout model (`logout/logout.ts`); a module that
   * cannot be required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setLogoutReader(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setLogoutReader().");
    logoutReader = value;
    log.debug("Leaving AdminActions.setLogoutReader().");
  }

  /**
   * Fills the slot for the directory writer (`ldap/ldap_server.js`); a module
   * that cannot be required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setDirectoryWriter(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setDirectoryWriter().");
    directoryWriter = value;
    log.debug("Leaving AdminActions.setDirectoryWriter().");
  }

  /**
   * Fills the slot for the directory group writer; a module that cannot be
   * required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setGroupWriter(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setGroupWriter().");
    groupWriter = value;
    log.debug("Leaving AdminActions.setGroupWriter().");
  }

  /**
   * Fills the slot for the Shared Signals console (`ssf/ssf.ts`); a module that
   * cannot be required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setSignalsReporter(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setSignalsReporter().");
    signalsReporter = value;
    log.debug("Leaving AdminActions.setSignalsReporter().");
  }

  /**
   * Fills the slot for the CAEP console (`ssf/ssf.ts`); a module that cannot be
   * required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setCaepReporter(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setCaepReporter().");
    caepReporter = value;
    log.debug("Leaving AdminActions.setCaepReporter().");
  }

  /**
   * Fills the slot for the RISC console (`ssf/ssf.ts`); a module that cannot be
   * required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setRiscReporter(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setRiscReporter().");
    riscReporter = value;
    log.debug("Leaving AdminActions.setRiscReporter().");
  }

  /**
   * Fills the slot for the XACML pages (`xacml/xacml_admin.ts`); a module that
   * cannot be required from here fills it (rule 3e).
   *
   * @param value - the filler
   */
  setXacmlPages(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setXacmlPages().");
    xacmlPages = value;
    log.debug("Leaving AdminActions.setXacmlPages().");
  }

  /**
   * Fills the slot for the client-certificate truststore; `protocol_stack.ts`
   * fills it (rule 3e).
   *
   * @param value - the truststore
   */
  setTruststore(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.setTruststore().");
    truststore = value;
    log.debug("Leaving AdminActions.setTruststore().");
  }

  // The jti a caller named, from whichever of the two forms they used. A jti is
  // accepted directly, and so is a whole token — because the thing somebody has
  // in their hand when they want to invalidate it is the token, not its jti.
  //
  // THE TOKEN HAS TO BE THIS REALM'S (#3219). A revocation counts only in the
  // realm that issued the token (`common/token_standing.ts`), so one stored
  // here for another realm's token would be read by nobody, and the answer
  // must not say it was done. A jti this realm recorded is its own, whatever
  // it was read out of; a JWT whose jti it does not hold (the register is
  // capped) is its own when this realm's key signed it. Any other JWT is
  // refused with the realm its issuer names, and changes nothing. It is not
  // revoked there from here: that realm's own door asks who may.
  // WHAT IS NOT READ IS NEVER KEPT (#2863, rcbj's rule of 2026-12-17: no
  // token is stored or logged unless a specification requires it). A pasted
  // value this realm cannot read a jti out of was taken as the jti itself,
  // so an opaque handle, another realm's encrypted token or a mangled JWT
  // became a key of the persisted `revokedJtis`, a line of the log and a
  // sentence of the answer, in full. A bare value is now a jti only when
  // this realm knows it as one (the register or the revoked set), and an
  // opaque access token this realm issued is read through its handle's
  // digest to the jti it carries. Anything else is refused with
  // `unread`, and neither the value nor any part of it goes anywhere.
  /**
   * Reads the `jti` out of what an administrator pasted: a jti this realm
   * knows, a JWT, an encrypted refresh token opened with this realm's keys,
   * or an opaque access token this realm issued.
   *
   * @param target - the pasted text
   * @returns `{ jti, how }`; `jti` is '' and `unread` true when nothing was
   *   read, and the text is then neither kept nor repeated; `jti` is '' and
   *   `elsewhere` true for a JWT this realm neither recorded nor signed
   */
  jtiFrom(target): { jti: string; how: string; claims?: any;
                    unread?: boolean; elsewhere?: boolean } {
    const { log, b64uDecode, refreshTokenCrypto, stats,
            verifyOwnCompactJws } = this.deps;
    log.debug("Entering AdminActions.jtiFrom().");
    const text = String(target || '').trim();
    if (!text) {
      log.debug("Leaving AdminActions.jtiFrom(). Nothing was given.");
      return { jti: '', how: 'nothing was given' };
    }
    const unread = { jti: '', unread: true as boolean,
                     how: 'not a jti or a token this realm can read' };
    const parts = text.split('.');
    // AN ENCRYPTED REFRESH TOKEN (2026-09-12) is five parts, and its jti is
    // inside the JWE, opened with this realm's keys.
    if (parts.length === 5) {
      const opened = refreshTokenCrypto.claimsOfIssued(text);
      if (opened && opened.jti) {
        log.debug("Leaving AdminActions.jtiFrom(). Read the jti out of an " +
                  "encrypted refresh token.");
        return { jti: String(opened.jti), claims: opened,
                 how:
                   'read out of an encrypted refresh token after decrypting ' +
                   'it' };
      }
      log.debug("Leaving AdminActions.jtiFrom(). Five parts that will not " +
                "open.");
      return unread;
    }
    if (parts.length === 3) {
      let claims = null;
      try {
        claims = JSON.parse(b64uDecode(parts[1]).toString('utf8'));
      } catch (e) {
        log.debug("Caught in AdminActions.jtiFrom(): " +
                  ((e && e.message) || e));
        claims = null;
      }
      if (claims && typeof claims === 'object' && claims.jti) {
        const jti = String(claims.jti);
        let ours = !!stats.tokenRecordOf(jti) || stats.isRevoked(jti);
        if (!ours) {
          try {
            verifyOwnCompactJws(text,
              { algorithms: stsCrypto.JWS_ASYMMETRIC_ALGS });
            ours = true;
          } catch (e) {
            log.debug("Caught in AdminActions.jtiFrom(): " +
                      ((e && e.message) || e));
            ours = false;
          }
        }
        log.debug("Leaving AdminActions.jtiFrom(). Read the jti out of a " +
                  "JWT" + (ours ? "." : " this realm did not issue."));
        return ours
          ? { jti: jti, how: 'read out of the JWT payload', claims: claims }
          : { jti: '', how: 'read out of a JWT this realm did not issue',
              claims: claims, elsewhere: true };
      }
      // Three parts, but no jti to read: a known jti that happens to hold
      // two dots is still one, below.
    }
    if (stats.tokenRecordOf(text) || stats.isRevoked(text)) {
      log.debug("Leaving AdminActions.jtiFrom(). A jti this realm knows.");
      return { jti: text, how: 'read as a jti' };
    }
    if (parts.length === 1) {
      const opaqueJti = this.deps.loadOpaqueAccessToken().jtiOf(text);
      if (opaqueJti) {
        log.debug("Leaving AdminActions.jtiFrom(). Read the jti of an " +
                  "opaque access token.");
        return { jti: opaqueJti, how: 'read from the opaque access token ' +
                                      'this realm issued' };
      }
    }
    log.debug("Leaving AdminActions.jtiFrom(). Not read.");
    return unread;
  }

  /**
   * Refuses to revoke or restore a token this realm did not issue, saying
   * which realm's administrator can.
   *
   * @param claims - the token's claims, not verified: only a realm id is
   *   taken from its issuer, and only where it has the shape of one
   * @returns the refusal
   */
  private refusedElsewhere(claims) {
    const { log, realms } = this.deps;
    log.debug("Entering AdminActions.refusedElsewhere().");
    const here = realms.currentId();
    const named = /\/realm\/([a-z0-9][a-z0-9-]{0,30})\/?$/.exec(
      String((claims && claims.iss) || ''));
    let where = 'No key of this realm signed it, and no token with its jti ' +
      'is recorded here.';
    if (named && named[1] !== here) {
      where = 'Its issuer is the realm "' + named[1] + '". An administrator ' +
        'of that realm does this there: on its Tokens page, or under ' +
        '/realm/' + named[1] + '/admin-api/tokens.';
    } else if (!named && here !== realms.DEFAULT_ID) {
      where = 'Its issuer is not a realm\'s address, so if this service ' +
        'issued it, the default realm did. An administrator of the default ' +
        'realm does this there: on its Tokens page, or under ' +
        '/admin-api/tokens.';
    }
    log.debug("Leaving AdminActions.refusedElsewhere().");
    return this.refused('STS-ADMIN-1137', { ok: false, errors: [
      'This realm did not issue that token, so nothing was changed: a token ' +
      'is revoked in the realm that issued it. ' + where] });
  }

  /**
   * Revokes or restores what `/admin/tokens` lists: one token or artifact, a
   * token set, a subject, a user, a kind, or everything.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param setWarmed - true on the second pass of a set action, once its
   *   members were read from the store (below); never from a request
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  tokenAction(body: IyaApi.AdminActionBody<
    '/admin-api/tokens'>, setWarmed?) {
    const { log, stats } = this.deps;
    log.debug("Entering AdminActions.tokenAction(). action=" + (body.action ||
                                                                '(none)'));
    const action = String(body.action || '');

    if (action === 'revoke' || action === 'restore') {
      const found = this.jtiFrom(body.target || body.jti || body.token);
      if (found.elsewhere) {
        log.debug("Leaving AdminActions.tokenAction(). Not this realm's.");
        return this.refusedElsewhere(found.claims);
      }
      if (found.unread) {
        log.debug("Leaving AdminActions.tokenAction(). Not read.");
        return this.refused('STS-ADMIN-1133', { ok: false, errors: ['That ' +
          'is not a jti this realm knows, nor a token it can read a jti out ' +
          'of, so nothing was changed. Paste the whole token as it was ' +
          'issued, or its jti as /admin/tokens lists it.'] });
      }
      if (!found.jti) {
        log.debug("Leaving AdminActions.tokenAction(). No jti was given.");
        return this.refused('STS-ADMIN-0502', { ok: false, errors: ['Give a ' +
                                     'jti, or paste the whole token and the ' +
                                          'jti will be read out of it.'] });
      }
      if (action === 'restore' && stats.revokedByGrant(found.jti)) {
        log.debug("Leaving AdminActions.tokenAction(). Its grant was revoked.");
        return this.refused('STS-ADMIN-1132', { ok: false,
          errors: [AdminActions.grantRevokedSentence(found.jti)] });
      }
      if (action === 'restore') {
        if (stats.endedWithEverySession(found.jti)) {
          log.debug("Leaving AdminActions.tokenAction(). Ended with every session.");
          return this.refused('STS-ADMIN-1162', { ok: false, errors: [
            'The token with jti ' + found.jti + ' ended when every session in ' +
            'this realm was ended, or cannot be read just now, so it cannot ' +
            'be restored. Sign in again for ' +
            'a new one.'] });
        }
        const was = stats.restore(found.jti);
        log.debug("Leaving AdminActions.tokenAction(). Restored.");
        return { ok: true, jti: found.jti,
                 message: was ? 'The token with jti ' + found.jti + ' is no ' +
                                'longer revoked (NON-SPEC — a real ' +
                                'authorization server cannot undo a ' +
                                'revocation).'
                              : 'The token with jti ' + found.jti + ' was ' +
                                  'not revoked, so nothing changed.' };
      }
      // CAEP's initiating_entity for every revocation on this page (#239).
      const first = stats.revoke(found.jti, 'the admin console', ADMIN_ACT);
      log.debug("Leaving AdminActions.tokenAction(). Revoked.");
      return { ok: true, jti: found.jti,
               message: (first ? 'Revoked ' :
                         'Already revoked: ') + found.jti + ' ' +
                   '(' + found.how +
                        '). Introspection now reports it inactive, UserInfo ' +
                        'refuses it, and it will not refresh.' };
    }

    // ONE ASSERTION, TICKET OR SVID — this service's own position on a
    // credential it cannot recall.
    //
    // **IT CHANGES NOTHING OUT THERE AND THE MESSAGE SAYS SO, EVERY TIME.**
    // That sentence is the whole reason this action can exist without being a
    // lie: a relying party validates a SAML assertion's signature and its
    // Conditions and asks nobody; a Kerberos service decrypts a ticket with a
    // key it already has; an X509-SVID chains to a bundle. None of them will
    // ever ask this service, so the credential goes on working until it
    // expires.
    //
    // What the mark buys is the three things that CAN carry it: a global logout
    // that reports what it disowned, a CAEP Security Event Token to a receiver
    // that subscribed, and SAML Single Logout for an assertion that came from a
    // browser profile. A WS-Trust assertion has neither channel and the mark is
    // all there is — which is exactly why it is worth having.
    //
    // Addressed by `artifact` (the row handle) rather than by the protocol's
    // own identifier, because a Kerberos ticket has none at all.
    if (action === 'revoke-artifact' || action === 'restore-artifact') {
      const handle = String(body.artifact || body.key || '').trim();
      if (!handle) {
        log.debug("Leaving AdminActions.tokenAction(). No artifact was named.");
        return this.refused('STS-ADMIN-0503', { ok: false, errors: ['Name ' +
                                     'the credential in `artifact`, as the ' +
                                     '`key` on every row of GET ' +
                                     '/admin-api/tokens gives it. It is this ' +
                                     'service\'s own handle rather than the ' +
                                     'protocol\'s, because a Kerberos ticket ' +
                                          'carries no identifier anybody can ' +
                                          'quote.'] });
      }
      const record = stats.artifactByKey(handle);
      if (!record) {
        log.debug("Leaving AdminActions.tokenAction(). No such artifact.");
        return this.refused('STS-ADMIN-0504', { ok: false, errors: ['Nothing ' +
            'here is called "' + handle + '" ' +
                                          'any more. Either it was never a ' +
                                     'credential in this register, or it has ' +
                                     'been forgotten to the cap since the ' +
                                     'page naming it was drawn — at which ' +
                                     'point this service has no position on ' +
                                          'it left to state.'] });
      }
      // A SAML assertion presented back to this service's own WS-Trust
      // endpoint is refused once revoked; every other relying party, and
      // every ticket and SVID, is not asked.
      const assertion = record.kind === 'SAML 2.0' ||
        record.kind === 'SAML 1.1';
      const notReached = ' THE HOLDER HAS NOT BEEN TOLD and cannot be by ' +
        'this action' +
        (assertion
          ? '. This service\'s own WS-Trust endpoint refuses it from now on ' +
            '(as a credential, as ActAs or OnBehalfOf, and in Validate), but ' +
            'no other relying party consults this service when it is ' +
            'presented, so there it goes on working until it expires.'
          : ': nothing consults this service when a ' + record.kind +
            ' is presented, so it goes on working until it expires.') +
        ' What this buys is that a global ' +
        'logout can report it, that CAEP can transmit it to a receiver that ' +
        'subscribed, and that SAML Single Logout can carry it for an ' +
        'assertion issued through a browser profile.';
      if (action === 'restore-artifact') {
        const was = stats.restoreArtifact(record);
        log.debug("Leaving AdminActions.tokenAction(). Restored an artifact.");
        return { ok: true, artifact: handle, kind: record.kind,
                 message: was
                   ? 'This service no longer disowns the ' + record.kind + ' ' +
                     (record.id || '(no identifier)') + '. NON-SPEC, like ' +
                                                        'every restore here.'
                   : 'The ' + record.kind + ' was not revoked, so nothing ' +
                                            'changed.' };
      }
      const first = stats.revokeArtifact(record, 'the admin console');
      log.debug("Leaving AdminActions.tokenAction(). Revoked an artifact.");
      return { ok: true, artifact: handle, kind: record.kind,
               revocationReach: 'record-only',
               message: (first ? 'Marked revoked: ' :
                         'Already revoked: ') + record.kind + ' ' +
                        (record.id || '(no identifier)') + '.' + notReached };
    }

    // ONE SET, IN ONE ACT — the button the tokens table draws on a grouped row.
    //
    // It is NOT a new kind of revocation and does not write anywhere new: each
    // revocable member goes through stats.revoke() exactly as its own button
    // would send it, into the same set of revoked jtis RFC 7009's
    // /oauth2/revoke writes to. What it saves is three clicks and, more to the
    // point, the mistake of revoking two of the three and believing the grant
    // is dead — a refresh token left behind mints a new access token, which is
    // the whole reason a set is worth being a row.
    //
    // THE MEMBERS ARE RE-READ HERE and never taken from the form, which is the
    // same rule terminate() follows and for the same reason: a page can be
    // posted an hour after it was drawn, and acting on the list it drew would
    // revoke a jti that has since been forgotten to the cap while missing one
    // issued since. The form carries the set KEY and nothing else.
    if (action === 'revoke-set' || action === 'restore-set') {
      const setKey = String(body.set || body.setKey || '').trim();
      if (!setKey) {
        log.debug("Leaving AdminActions.tokenAction(). No set was given.");
        return this.refused('STS-ADMIN-0505', { ok: false, errors: ['Give a ' +
                                          'set, as the `setKey` on every row ' +
                                          'of GET /admin-api/tokens names ' +
                                          'it.'] });
      }
      // THE SET'S MEMBERS ARE READ FROM THE STORE FIRST (2026-10-22, the
      // full run). The register is on demand (#820), so the process
      // answering — another node in a cluster, another worker — may hold
      // none of the set the list read from the store's `set:` index, and
      // `issuedSetByKey()` below asks only what is held: restore-set
      // answered "nothing here is called …" for a set the list had just
      // shown. So the set is read the way the list reads it and its
      // members warmed, and the act then runs as it always has.
      if (!setWarmed && typeof stats.issuedSetByKeyAsync === 'function' &&
          typeof stats.warmTokens === 'function') {
        const self = this;
        log.debug("Leaving AdminActions.tokenAction(). Reading the set " +
                  "first.");
        return stats.issuedSetByKeyAsync(setKey).then(function (found) {
          const jtis = found ? found.members.map(function (member) {
            return String(member.identifier || '');
          }).filter(Boolean) : [];
          return jtis.length ? stats.warmTokens(jtis) : null;
        }).catch(function (e) {
          log.debug("Caught in AdminActions.tokenAction(): " +
                    ((e && e.message) || e));
        }).then(function () {
          return self.tokenAction(body, true);
        });
      }
      const set = stats.issuedSetByKey(setKey);
      if (!set) {
        log.debug("Leaving AdminActions.tokenAction(). No such set.");
        return this.refused('STS-ADMIN-0506', { ok: false, errors: ['Nothing ' +
            'here is called "' + setKey + '" ' +
                                     'any more. Either it was never a set, ' +
                                     'or it has been forgotten to the cap ' +
                                     'since the page this button is on was ' +
                                          'drawn — the registry holds at ' +
                                          'most ' +
                                          stats.MAX_TOKENS + ' tokens.'] });
      }
      const revocable = set.members.filter(function (
          member) { return member.revocable; });
      if (!revocable.length) {
        // A REFUSAL RATHER THAN A SUCCESS THAT DID NOTHING. It is a narrower
        // case than it was before 2026-09-05, when it covered every assertion,
        // ticket and SVID: those are revocable now — in this service's own
        // record, which is a different claim from being honoured and is why
        // `revocationReach` exists. What is left here is a set holding only
        // credentials with NO HANDLE TO ACT ON, which is the signed UserInfo
        // response and the OID4VP Request Object: no jti, nothing to name.
        log.debug("Leaving AdminActions.tokenAction(). Nothing in the set " +
                  "can be revoked.");
        return this.refused('STS-ADMIN-0507', { ok: false, setKey: setKey,
                                                errors: [
          'Nothing in this set can be revoked. It holds ' +
          set.kinds.join(', ') +
          ', and none of those carries an identifier to act on — a signed ' +
          'UserInfo response has no jti, and the WS-Trust JWT is signed ' +
          'directly rather than through signJwt(). There is nothing to name ' +
          'in a revocation.'] });
      }
      // A SET HOLDING A TOKEN OF A REVOKED OAUTH GRANT IS NOT RESTORED AT
      // ALL (#1590): that token cannot be (`restore()`), and restoring the
      // rest while saying so would answer a half-done act. Nothing changes.
      const grantRevoked = action === 'restore-set'
        ? revocable.filter(function (member) {
          return member.revocationReach !== 'record-only' && member.jti &&
            stats.revokedByGrant(member.jti);
        }) : [];
      if (grantRevoked.length) {
        log.debug("Leaving AdminActions.tokenAction(). The set holds a " +
                  "token of a revoked grant.");
        return this.refused('STS-ADMIN-1132', { ok: false, setKey: setKey,
          errors: ['Nothing in this set was restored: it holds ' +
                   grantRevoked.length + ' token(s) of a revoked OAuth ' +
                   'grant, which stay revoked.'].concat(
            grantRevoked.map(function (member) {
              return AdminActions.grantRevokedSentence(member.jti);
            })) });
      }
      // Nor is one holding a token that ended with every session, for the
      // same reason.
      const endedWithAll = action === 'restore-set'
        ? revocable.filter(function (member) {
          return member.revocationReach !== 'record-only' && member.jti &&
            stats.endedWithEverySession(member.jti);
        }) : [];
      if (endedWithAll.length) {
        log.debug("Leaving AdminActions.tokenAction(). The set holds a " +
                  "token that ended with every session.");
        return this.refused('STS-ADMIN-1162', { ok: false, setKey: setKey,
          errors: ['Nothing in this set was restored: it holds ' +
                   endedWithAll.length + ' token(s) that ended when every ' +
                   'session in this realm was ended, and those cannot be ' +
                   'restored. Sign in again for new ones.'] });
      }
      // EACH MEMBER THROUGH ITS OWN MECHANISM, decided by `revocationReach` and
      // never by the family: a JWT goes into the revoked-jti set that
      // /oauth2/revoke writes to, and an assertion, ticket or SVID is marked in
      // this service's own record and reaches nobody. A set can hold both — a
      // WS-Federation sign-in produces an ID Token AND a SAML assertion — so
      // this cannot be one branch taken once for the whole set.
      let changed = 0;
      let reached = 0;
      let recordOnly = 0;
      revocable.forEach(function (member) {
        let moved;
        if (member.revocationReach === 'record-only') {
          recordOnly += 1;
          const record = stats.artifactByKey(member.key);
          moved = action === 'restore-set'
            ? stats.restoreArtifact(record)
            : stats.revokeArtifact(record,
                                   'the admin console (the whole set ' +
                                   setKey +
                                   ')');
        } else {
          reached += 1;
          moved = action === 'restore-set'
            ? stats.restore(member.jti)
            : stats.revoke(member.jti,
                           'the admin console (the whole set ' + setKey + ')',
                           ADMIN_ACT);
        }
        if (moved) changed += 1;
      });
      const verb = action === 'restore-set' ? 'restored' : 'revoked';
      log.debug("Leaving AdminActions.tokenAction(). " + verb + " " + changed +
                " of " +
                revocable.length + " in a set.");
      return { ok: true, setKey: setKey, set: setKey,
               revocable: revocable.length,
               revoked: action === 'restore-set' ? 0 : changed,
               restored: action === 'restore-set' ? changed : 0,
               // HOW MUCH OF THIS ACT ANYBODY OUTSIDE WILL NOTICE, reported as
               // two numbers rather than folded into one: the caller is
               // entitled to know that three of the four credentials it just
               // revoked go on working, and a single count would have hidden
               // it.
               reachedProtocol: reached, recordOnly: recordOnly,
               kinds: revocable.map(function (member) { return member.kind; }),
               message: (changed
                 ? (action === 'restore-set' ? 'Restored ' : 'Revoked ') +
                 changed
                 : 'Nothing changed: all ' + revocable.length +
                 ' were already ' +
                   verb) +
                 ' of the ' + revocable.length + ' revocable credential(s) ' +
                                                 'in this set (' +
                 revocable.map(function (member) { return member.kind; })
                          .join(', ') + ')' +
                 (set.size > revocable.length
                   ? '. The other ' + (set.size - revocable.length) +
                     ' carry no identifier to act on and were left alone.'
                   : '.') +
                 (recordOnly
                   ? ' ' + recordOnly + ' of them was marked IN THIS ' +
                     'SERVICE\'S RECORD ONLY — outside this service\'s own ' +
                     'WS-Trust endpoint, which refuses a revoked assertion, ' +
                     'nothing consults this service when an assertion, a ' +
                     'ticket or an SVID is presented, so those go on ' +
                     'working out there until they expire.'
                   : '') };
    }

    if (action === 'revoke-kind') {
      const kind = String(body.kind || '');
      if (stats.REVOCABLE_KINDS.indexOf(kind) < 0) {
        log.debug("Leaving AdminActions.tokenAction(). Not a revocable kind.");
        return this.refused('STS-ADMIN-0508', { ok: false, errors: ['"' + kind +
                                                                    '" ' +
            'is not a kind that can be revoked. The three are: ' +
                                     stats.REVOCABLE_KINDS.join(', ') + '.'] });
      }
      const byKind = function (record) {
        return record.kind === kind;
      };
      const kindAnswer = function (count: number) {
        return { ok: true, revoked: count,
                 message: 'Revoked ' + count + ' ' + kind + '(s).' };
      };
      // ON DEMAND (#820) a walk of the whole register, answered with a
      // promise so the process serves others between its pages.
      if (stats.tokensOnDemand()) {
        log.debug("Leaving AdminActions.tokenAction(). By kind, walking.");
        return stats.revokeWhereAsync(byKind, 'the admin console (every ' +
                                      kind + ')', ADMIN_ACT).then(kindAnswer);
      }
      const count = stats.revokeWhere(byKind,
                                      'the admin console (every ' + kind + ')',
                                      ADMIN_ACT);
      log.debug("Leaving AdminActions.tokenAction(). Revoked " + count +
                " by kind.");
      return kindAnswer(count);
    }

    if (action === 'revoke-subject') {
      const subject = String(body.subject || '').trim();
      if (!subject) {
        log.debug("Leaving AdminActions.tokenAction(). No subject was given.");
        return this.refused('STS-ADMIN-0509', { ok: false, errors: ['Give a ' +
            'subject or a username.'] });
      }
      const bySubject = function (record) {
        return record.sub === subject || record.username === subject ||
          (!!record.person && record.person === subject);
      };
      const via = 'the admin console (everything for ' + subject + ')';
      const subjectAnswer = function (count: number) {
        return { ok: true, revoked: count, message: 'Revoked ' + count +
                 ' token(s) for ' + subject + '.' };
      };
      // On demand, every page of exactly where those are filed (#820 part 3,
      // #2614), answered with a promise.
      if (stats.tokensOnDemand()) {
        log.debug("Leaving AdminActions.tokenAction(). A subject, walking.");
        return stats.revokeUnderAsync(['s:' + subject, 'u:' + subject], '',
          bySubject, via, ADMIN_ACT).then(subjectAnswer, (e) => {
          log.debug("Caught in AdminActions.tokenAction(): " +
                    ((e && e.message) || e));
          if (!e || e.unread !== true) {
            throw e;
          }
          return this.refused('STS-ADMIN-1139', { ok: false, errors: ['Not ' +
            'every token of ' + subject + ' could be read, so not all of ' +
            'them are revoked; ' + (Number(e.revoked) || 0) + ' are. Do it ' +
            'again.'] });
        });
      }
      const count = stats.revokeWhere(bySubject, via, ADMIN_ACT);
      log.debug("Leaving AdminActions.tokenAction(). Revoked " + count +
                " for a subject.");
      return subjectAnswer(count);
    }

    // The users page's button. It is not the same thing as revoke-subject
    // above, and the difference is the reason it exists: that one matches a
    // `sub` or a `username` EXACTLY, which is what somebody typing into the box
    // on the tokens page means, while a user on the users page is an identity
    // that has been seen under several spellings — `alice`,
    // `urn:uuid:<entryUUID>`, `alice@STS.MOCK`. Revoking "for alice" from that
    // page has to mean all of them, or the page would offer a button that
    // visibly missed half of its own table.
    if (action === 'revoke-user') {
      const key = String(body.user || '').trim();
      if (!key) {
        log.debug("Leaving AdminActions.tokenAction(). No user was given.");
        return this.refused('STS-ADMIN-0509', { ok: false, errors: ['Give a ' +
            'user, as the users page names them.'] });
      }
      const byUser = function (record) {
        return stats.holderOfRecord(record) === key;
      };
      const userAnswer = function (count: number) {
        return { ok: true, revoked: count, user: key,
                 message: 'Revoked ' + count + ' token(s) for ' + key + ' — ' +
                          'every spelling of that identity, not just the ' +
                          'one the row showed.' };
      };
      if (stats.tokensOnDemand()) {
        log.debug("Leaving AdminActions.tokenAction(). For a user, walking.");
        return stats.revokeWhereAsync(byUser, 'the admin console (everything ' +
                                      'for the user ' + key + ')', ADMIN_ACT)
          .then(userAnswer);
      }
      const count = stats.revokeWhere(byUser, 'the admin console (everything ' +
                                      'for the user ' + key + ')', ADMIN_ACT);
      log.debug("Leaving AdminActions.tokenAction(). Revoked " + count +
                " for a user.");
      return userAnswer(count);
    }

    if (action === 'revoke-all') {
      const everything = function () {
        return true;
      };
      const allAnswer = function (count: number) {
        return { ok: true, revoked: count,
                 message: 'Revoked ' + count + ' token(s) — every access ' +
                          'token, ID Token and refresh token this service ' +
                          'has issued and still remembers.' };
      };
      if (stats.tokensOnDemand()) {
        log.debug("Leaving AdminActions.tokenAction(). Everything, walking.");
        return stats.revokeWhereAsync(everything, 'the admin console ' +
                                      '(everything)', ADMIN_ACT)
          .then(allAnswer);
      }
      const count = stats.revokeWhere(everything, 'the admin console ' +
                                      '(everything)', ADMIN_ACT);
      log.debug("Leaving AdminActions.tokenAction(). Revoked everything: " +
                count + ".");
      return allAnswer(count);
    }

    log.debug("Leaving AdminActions.tokenAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                      'The ten are: revoke, restore, ' +
                                      'revoke-artifact, restore-artifact, ' +
                                      'revoke-set, restore-set, revoke-kind, ' +
                                 'revoke-subject, revoke-user, revoke-all.'] });
  }

  // EVERY SESSION, AND IN THE DEFAULT REALM EVERY REALM'S (rcbj, 2026-12-30).
  // The default realm's administrators administer the whole service, so their
  // act reaches every realm; a realm's own reaches that realm, and so does
  // theirs made at a realm's prefix. `setOverride()` puts the instant on the
  // service or on the realm by the same rule.
  /**
   * Ends every sign-on session: of the ambient realm, or of every realm when
   * that is the default one; and the tokens that end with a session.
   *
   * @param by - who is acting, for the audit rows
   * @returns `{ ok, message }`
   */
  private async endEverySession(by: string) {
    const { log, realms, config, auditLog } = this.deps;
    log.debug("Entering AdminActions.endEverySession().");
    const whole = realms.isDefault();
    const instant = Date.now();
    config.setOverride('authn.sessionsEndedBefore', String(instant));
    const reached = whole ? realms.list() : [realms.current()];
    // SAID IN EACH REALM'S OWN AUDIT LOG, before any walk begins.
    reached.forEach(function (realm: any): void {
      realms.run(realm, function (): void {
        auditLog.record({
          category: 'session', action: 'session.end',
          actor: by, target: 'every sign-on session',
          outcome: 'success',
          summary: whole
            ? 'ended every sign-on session in every realm'
            : 'ended every sign-on session in this realm',
          detail: { startedBefore: instant }
        });
      });
    });
    // THE TOKENS THOSE SESSIONS ENDED WITH, as a sign-out ends them. The
    // instant alone already has every door of this service refuse them
    // (`admin_stats.isRevoked()`); revoking each one puts it on its realm's
    // status list, which another cell and a resource server read. A register
    // that cannot all be read therefore loses only that, and is said; the
    // other realms are still walked.
    let count = 0;
    const unread: string[] = [];
    for (const realm of reached) {
      try {
        count += await realms.run(realm, function (): Promise<number> {
          return stats.revokeWhereAsync(function (record: any): boolean {
            return require('../authn/authn').endedWithEverySession(record);
          }, 'the admin console (every session ended)', ADMIN_ACT);
        });
      } catch (e) {
        log.debug("Caught in AdminActions.endEverySession(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-ADMIN-1163') + 'admin: not every ' +
                  'token of the sessions ended in realm "' + realm.id +
                  '" could be read to be put on the status list: ' +
                  ((e && e.message) || e));
        unread.push(String(realm.id));
      }
    }
    const said = 'Every sign-on session in ' +
      (whole ? 'every realm' : 'this realm') + ' has ended, and so have ' +
      'the tokens that end with a session. ';
    log.debug("Leaving AdminActions.endEverySession(). " + count);
    return { ok: true, message: said + (unread.length
      ? 'Not all of them could be put on the status list; use Revoke all ' +
        'on the Tokens page as well' +
        (whole ? ', in: ' + unread.join(', ') : '') + '.'
      : count + ' token(s) were revoked.') };
  }

  // THE ONE ACTION, AND IT IS `logout.terminate()` WITH A SELECTION OF ONE.
  //
  // Not a second implementation of what ending a session means: that function
  // re-collects from every family, ends what was named, writes the one audit
  // row for the act and reports what it could not end and why — all of which a
  // hand-written revoke here would have had to reproduce and would have
  // reproduced differently. `/admin/sessions` is a VIEW of that model with a
  // button on it.
  //
  // The `key` comes off the row rather than out of a name box, because
  // terminate() is keyed on an identity and the row already knows which one; a
  // posted key that names nobody simply ends nothing, and says so.
  /**
   * Ends a sign-on session from `/admin/sessions`, through the logout model's
   * `terminate()`; the one action is `revoke`.
   *
   * @param body - the parsed body, with `action` and the row's `key`
   * @param opts - who is acting (`actor`) and from where (`by`)
   * @returns `{ ok, errors, … }` reporting what was ended and what could not be
   */
  sessionsAction(body: IyaApi.AdminActionBody<
    '/admin-api/sessions'>, opts) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.sessionsAction().");
    if (!logoutReader) {
      log.debug("Leaving AdminActions.sessionsAction(). No logout reader.");
      return this.refused('STS-ADMIN-0501', { ok: false, errors: [
        'logout/logout.ts is not loaded in this process, so there is nothing ' +
        'to end.'] });
    }
    const asked = body || {};
    const action = String(asked.action || '');
    if (action === 'end-all') {
      return this.endEverySession((opts && (opts.actor || opts.by)) || '');
    }
    if (action !== 'revoke') {
      log.debug("Leaving AdminActions.sessionsAction(). Unknown action.");
      return this.refused('STS-ADMIN-0500',
                          { ok: false, errors: ['Unknown action "' + action +
        '". There are two: revoke, end-all.'] });
    }
    const key = String(asked.key || '').trim();
    const selected = String(asked.select || '').trim();
    if (!key || !selected) {
      log.debug("Leaving AdminActions.sessionsAction(). Nothing named.");
      return this.refused('STS-ADMIN-0510', { ok: false, errors: [
        'Both "key" (whose session it is) and "select" (the session id, in ' +
        'the form the sessions list gives it — "session:…", "ldap:…" or ' +
        '"krb5:…@REALM") are needed. GET /admin-api/sessions carries both on ' +
        'every row.'] });
    }
    const result = logoutReader.terminate(key, [selected], {
      actor: (opts && opts.actor) || '',
      initiatingEntity: 'admin',
      by: (opts && opts.by) || 'the sessions page',
      channel: 'http'
    });
    // terminate() reports per row. One row was named, so its sentence IS the
    // answer — and a refusal (a Kerberos row while logout.kerberosSignOut is
    // off, a stale id from a page drawn a minute ago) has to come back as a
    // refusal rather than as a success that did nothing.
    const done = (result.terminated || []).length;
    const unknown = (result.unknown || []).length;
    // #539: who ended them, as a message the mail channel words in the
    // person's own language (`mailValues`), not an English phrase.
    this.mailSessionsEnded(key, done, { i18n:
      'mailValues.by.administratorSessionsPage' });
    const said = []
      .concat((result.terminated || []).map(function (
          one) { return one.message; }))
      .concat((result.skipped || [])
        .map(function (one) { return one.message; }))
      .join(' ');
    if (done) {
      log.debug("Leaving AdminActions.sessionsAction(). Ended.");
      return { ok: true, message: said || 'the session was ended',
               result: result };
    }
    log.debug("Leaving AdminActions.sessionsAction(). Nothing was ended.");
    return this.refused(this.innerCode(result) || 'STS-ADMIN-0511',
                        { ok: false, result: result, errors: [
      said || (unknown
        ? 'Nothing here is called "' + selected + '" any more. It had ' +
          'already ended, or the list this button came from was drawn before ' +
          'it did.'
        : 'Nothing was ended.') ] });
  }

  // The action behind every control on this page, and behind
  // POST /admin-api/logout/{action}. Four of them, and the two NON-SPEC ones
  // are labelled as such wherever they appear — see the header.
  /**
   * Performs a `/admin/logout` action: end an identity's sessions, the global
   * sign-out, restore a token or Kerberos ticket, or retry a back-channel
   * delivery.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`), for a retried delivery's row
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  logoutAction(body: IyaApi.AdminActionBody<'/admin-api/logout'>,
               context?) {
    const { log, stats, krb5Principals, mode } = this.deps;
    log.debug("Entering AdminActions.logoutAction(). action=" + (body.action ||
                                                                 '(none)'));
    const action = String(body.action || '');
    const user = String(body.user || '').trim();
    // RESTORE-KERBEROS IS A DEVELOPMENT TEST CONTROL (#111, 2026-09-23), and
    // refused here — the one function the console form and `POST
    // /admin-api/logout/restore-kerberos` both reach (rule 7) — before the
    // person is even looked up. It re-admits every ticket-granting ticket
    // authenticated before a sign-out; a product deployment has no use for
    // that, and a real KDC has no such operation.
    if (action === 'restore-kerberos' && !mode.opensTestControls()) {
      log.debug("Leaving AdminActions.logoutAction(). restore-kerberos is " +
                "development-only.");
      return this.refused('STS-ADMIN-0804', { ok: false, errors: [
        'restore-kerberos is a development-only test control and is refused ' +
        'in product mode. A sign-out instant stands until its horizon — the ' +
        'latest a ticket from before it could still be valid; authenticate ' +
        'again (a fresh AS-REQ) for a ticket newer than it.'] });
    }
    // RETRY A DEAD BACK-CHANNEL DELIVERY (2026-09-17, #36 follow-up). It names
    // a delivery rather than a person — the list it is pressed from is every
    // delivery in the realm — so it is answered before the person is asked
    // for. A new generation, a new Logout Token, the client's current address;
    // `backchannel_logout.ts`'s retry() argues it.
    if (action === 'retry-backchannel') {
      const { backchannel } = this.deps;
      const id = String(body.delivery || '').trim();
      if (!id) {
        log.debug("Leaving AdminActions.logoutAction(). No delivery named.");
        return this.refused('STS-OAUTH-0550', { ok: false, errors: ['Name ' +
            'the dead delivery to retry in `delivery`.'] });
      }
      const answer = backchannel.retry(id,
        String((context || {}).actor || user || ''));
      log.debug("Leaving AdminActions.logoutAction(). retry-backchannel " +
                (answer.ok ? 'queued.' : 'refused.'));
      return answer.ok
        ? { ok: true, delivery: answer.row, message: answer.message }
        : this.refused(errorCodes.codeOf(answer) || 'STS-OAUTH-0550',
                       { ok: false, errors: [answer.message] });
    }
    if (!logoutReader) {
      log.debug("Leaving AdminActions.logoutAction(). No logout reader is " +
                "installed.");
      return this.refused('STS-ADMIN-0501', { ok: false, errors: ['The ' +
                                   'logout module is not loaded in this ' +
                                        'process, so there is nothing to ' +
                                        'end. ' +
                                        'See /admin/logout, which says ' +
                                        'why.'] });
    }
    if (!user) {
      log.debug("Leaving AdminActions.logoutAction(). No user was named.");
      return this.refused('STS-ADMIN-0512', { ok: false, errors: ['Name the ' +
                                   'identity to act on in `user`. This page ' +
                                   'always acts on somebody by name — it is ' +
                                   'the operator\'s door, and /logout is the ' +
                                   'one that defaults to whoever is signed ' +
                                        'in.'] });
    }
    const key = stats.personKeyOf(user, { principal: true });

    if (action === 'global') {
      const result = logoutReader.terminate(key, [], {
        actor: key, channel: 'console', initiatingEntity: 'admin',
        by: 'the admin console at /admin/logout'
      });
      // The account whose sessions ended, not the text that named it.
      this.mailSessionsEnded(key, result.terminated.length,
        { i18n: 'mailValues.by.administratorConsoleLogout' });
      log.debug("Leaving AdminActions.logoutAction(). A global logout ended " +
                result.terminated.length + ".");
      return { ok: true, result: result, message: result.message +
               ' The FRONT-CHANNEL notifications cannot be sent from here: ' +
               'each is an iframe in the signed-out person\'s browser, and ' +
               'this console is not that browser — /logout is where those ' +
               'load. The BACK-CHANNEL Logout Tokens need no browser and are ' +
               'sent by this service; the list below this form shows where ' +
               'each got to.' };
    }

    if (action === 'end') {
      const raw = body.select === undefined ? [] : body.select;
      const selection = (Array.isArray(raw) ? raw : [raw]).filter(Boolean)
        .map(String);
      if (!selection.length) {
        // Deliberately NOT treated as a global logout here, which is the one
        // place this console departs from /logout's default. A form posting an
        // empty selection is a reader who ticked nothing and pressed a button;
        // a POST to /logout with an empty body is a caller who asked for
        // everything. Same absence, opposite intent, and the difference is
        // which door it arrived at.
        log.debug("Leaving AdminActions.logoutAction(). Nothing was selected.");
        return this.refused('STS-ADMIN-0513', { ok: false, errors: ['Nothing ' +
                                     'was selected. Use the global logout ' +
                                     'button to end everything — this action ' +
                                     'ends only what it is given, so that an ' +
                                          'empty form cannot sign somebody ' +
                                          'out of everything by accident.'] });
      }
      const result = logoutReader.terminate(key, selection, {
        actor: key, channel: 'console', initiatingEntity: 'admin',
        by: 'the admin console at /admin/logout'
      });
      // The account whose sessions ended, not the text that named it.
      this.mailSessionsEnded(key, result.terminated.length,
        { i18n: 'mailValues.by.administratorConsoleLogout' });
      log.debug("Leaving AdminActions.logoutAction(). Ended " +
                result.terminated.length +
                ".");
      return { ok: true, result: result, message: result.message };
    }

    if (action === 'restore-token') {
      // NON-SPEC, and it is /admin/tokens' restore reached from here rather
      // than a second one: stats.restore() is the same function against the
      // same set. `jtiFrom()` answers an OBJECT — `{ jti, how }` — because it
      // also accepts a whole JWT and has to say where the jti came from. This
      // read the object itself as the jti: `stats.restore()` was handed one and
      // matched nothing, so the action ALWAYS reported "was not revoked, so
      // nothing changed" and put `[object Object]` in the sentence where the
      // jti belongs. It is the same call tokenAction() makes further up, where
      // it was always spelt `found.jti` — which is why /admin/tokens' restore
      // worked and this one did not.
      const found = this.jtiFrom(String(body.jti || ''));
      if (found.elsewhere) {
        log.debug("Leaving AdminActions.logoutAction(). Not this realm's.");
        return this.refusedElsewhere(found.claims);
      }
      if (found.unread) {
        log.debug("Leaving AdminActions.logoutAction(). Not read.");
        return this.refused('STS-ADMIN-1133', { ok: false, errors: ['That ' +
          'is not a jti this realm knows, nor a token it can read a jti out ' +
          'of, so nothing was changed. Paste the whole token as it was ' +
          'issued, or its jti as /admin/tokens lists it.'] });
      }
      if (!found.jti) {
        log.debug("Leaving AdminActions.logoutAction().");
        return this.refused('STS-ADMIN-0502', { ok: false, errors: ['Name ' +
            'the token to restore in `jti`.'] });
      }
      if (stats.revokedByGrant(found.jti)) {
        log.debug("Leaving AdminActions.logoutAction(). Its grant was " +
                  "revoked.");
        return this.refused('STS-ADMIN-1132', { ok: false,
          errors: [AdminActions.grantRevokedSentence(found.jti)] });
      }
      if (stats.endedWithEverySession(found.jti)) {
        log.debug("Leaving AdminActions.logoutAction(). Ended with every session.");
        return this.refused('STS-ADMIN-1162', { ok: false, errors: [
          'The token with jti ' + found.jti + ' ended when every session in ' +
          'this realm was ended, or cannot be read just now, so it cannot ' +
          'be restored. Sign in again for ' +
          'a new one.'] });
      }
      const was = stats.restore(found.jti);
      log.debug("Leaving AdminActions.logoutAction().");
      return { ok: true, jti: found.jti,
               message: 'NON-SPEC: the token with jti ' + found.jti +
               (was ? ' is no longer revoked.' : ' was not revoked, so ' +
                                                 'nothing changed.') +
               ' No authorization server could offer this — RFC 7009 has no ' +
               'such operation and a resource server may already have cached ' +
               'the refusal.' };
    }

    if (action === 'restore-kerberos') {
      // NON-SPEC in the same sense and for the same reason: it is what makes a
      // sign-out something a person can experiment with rather than restart out
      // of. DEVELOPMENT ONLY — refused at the top of this function in product.
      const was = krb5Principals.clearSignOut([key], krb5Principals.REALM);
      log.debug("Leaving AdminActions.logoutAction().");
      return { ok: true,
               message: 'NON-SPEC: the sign-out instant on ' + key + '@' +
               krb5Principals.REALM +
               (was ? ' (' + was.toISOString() + ') is cleared, so tickets ' +
                      'issued before it are accepted again.'
                    : ' was not set, so nothing changed.') +
               ' A real KDC has no such operation, and this one refuses it ' +
               'in product mode. A fresh AS-REQ gets a ticket newer than the ' +
               'instant but does NOT clear it: tickets from before it stay ' +
               'refused.' };
    }

    log.debug("Leaving AdminActions.logoutAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                 'There are five: global, end, ' +
                                      'restore-token, restore-kerberos, ' +
                                      'retry-backchannel.'] });
  }

  /**
   * Defines, removes, grants or revokes an application permission, or sets the
   * permission base, on `/admin/delegation`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  permissionsAction(body: IyaApi.AdminActionBody<'/admin-api/permissions'>,
                    context?) {
    const { log, numberWord, appPermissions } = this.deps;
    log.debug("Entering AdminActions.permissionsAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    const actor = String((context || {}).actor || '');
    const resource = String(body.resource || '').trim();
    const client = String(body.client || '').trim();

    // WHICH APPLICATION, ASKED ONCE FOR EACH SIDE. The two names are
    // deliberately different — `resource` for the application that EXPOSES a
    // permission and `client` for the one that HOLDS it — because this is the
    // one feature here where a body naming the wrong one still succeeds and
    // writes a grant onto the API instead of onto its caller. The refusals
    // below name the field that was missing rather than "an application".
    // (`application` was once accepted for either, and `value` for
    // `baseUri`; neither is in the model, and both were removed — rcbj on
    // #1579, 2026-11-11.)
    const needsResource = ['set-permission-base', 'define-permission',
                           'remove-permission'];
    const needsClient = ['grant-permission', 'revoke-permission'];
    if (needsResource.indexOf(action) >= 0 && !resource) {
      log.debug("Leaving AdminActions.permissionsAction(). No resource named.");
      return this.refused('STS-ADMIN-0514', { ok: false, errors: ['Which ' +
                                   'application exposes it? Send `resource` ' +
                                        'with the identifier exactly as the ' +
                                        'registry holds it — this is the ' +
                                   'application whose API the permission ' +
                                   'belongs to, not the one that will ask ' +
                                        'for it.'] });
    }
    if (needsClient.indexOf(action) >= 0 && !client) {
      log.debug("Leaving AdminActions.permissionsAction(). No client named.");
      return this.refused('STS-ADMIN-0515', { ok: false, errors: ['Which ' +
                                   'application holds it? Send `client` with ' +
                                   'the identifier exactly as the registry ' +
                                   'holds it — this is the application that ' +
                                   'will name the permission in a `scope`, ' +
                                        'not the one that exposes it.'] });
    }

    if (action === 'set-permission-base') {
      // The empty value is legal and CLEARS the base — see setBaseUri()'s
      // message, which says what that does to the permissions still on the
      // entry. It is the same convention every `set` on /admin/applications
      // follows.
      const result = appPermissions.setBaseUri(resource,
        String(body.baseUri === undefined ? '' : body.baseUri), actor);
      log.debug("Leaving AdminActions.permissionsAction(). " +
                "set-permission-base " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0516', result);
    }

    if (action === 'define-permission') {
      const result = appPermissions.definePermission(resource,
        String(body.name || ''),
        String(body.description || ''), actor);
      log.debug("Leaving AdminActions.permissionsAction(). define-permission " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0516', result);
    }

    if (action === 'remove-permission') {
      // BY NAME AND NOT BY THE RAW ATTRIBUTE VALUE, deliberately. The value on
      // the entry is `name|description` and a form that posted it back would
      // break the moment somebody edited the description in an LDAP client — so
      // the name is the handle and `removePermission()` looks the raw value up.
      const result = appPermissions.removePermission(resource,
                                                     String(body.name || ''),
                                                     actor);
      log.debug("Leaving AdminActions.permissionsAction(). remove-permission " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0516', result);
    }

    if (action === 'grant-permission') {
      const result = appPermissions.grant(client, String(body.permission || ''),
                                          actor);
      log.debug("Leaving AdminActions.permissionsAction(). grant-permission " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0516', result);
    }

    if (action === 'revoke-permission') {
      const result = appPermissions.revoke(client, String(body.permission ||
                                                          ''),
                                           actor);
      log.debug("Leaving AdminActions.permissionsAction(). revoke-permission " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0516', result);
    }

    log.debug("Leaving AdminActions.permissionsAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The ' +
                                      numberWord(PERMISSION_ACTIONS.length) +
        ' are: ' +
                                      PERMISSION_ACTIONS.join(', ') + '.'] });
  }

  /**
   * Returns the answer given when the XACML module is not loaded in this
   * process.
   *
   * @returns `xacml: false` and a message saying why
   */
  noXacml() {
    const { log } = this.deps;
    log.debug("Entering AdminActions.noXacml().");
    log.debug("Leaving AdminActions.noXacml().");
    return { xacml: false,
             message: 'The XACML module is not loaded in this process, so ' +
                      'there is no policy repository to report. ' +
                      'xacml/xacml_admin.ts fills this reader when it is ' +
                      'required.' };
  }

  // ---------------------------------------------------------------------------
  // THE CONSOLE SHAPE AND THE API SHAPE ARE NOT THE SAME, AND THIS IS THE
  // BOUNDARY BETWEEN THEM.
  //
  // `xacml_admin.js`'s action functions answer `{ ok, why }` because that is
  // what `respondToAction()` draws on a console page. **EVERY OTHER ACTION
  // RESOURCE ON `/admin-api` ANSWERS `{ ok, errors: [...] }`** — ssf,
  // permissions, realms, spiffe — and
  // `tests/protocol/sts_admin_api_operations.js` reads that array on every one
  // of them: it walks every documented POST resource, sends an unknown action,
  // and requires the refusal SENTENCE to name the actions, because
  // `admin_api.js`'s parity check reads that same sentence to find out what
  // actions a resource has. A resource answering `why` is invisible to both.
  //
  // So the conversion happens HERE, at the one function the management API
  // calls and the console does not — the console's own POST handlers call
  // `combinedAction()` directly. `why` is kept BESIDE `errors` rather than
  // being replaced, because a caller reading it is reading something true and a
  // rename would break it for nothing.
  //
  // It went unnoticed from phase three until phase five for the reason three
  // other XACML defects did: that job is this repository's OWN and had not been
  // run against the branch.
  // ---------------------------------------------------------------------------
  /**
   * Performs an XACML console action through `xacml_admin.ts`, converting its
   * `{ ok, why }` answer to the `{ ok, errors }` every other resource answers.
   *
   * @param body - the parsed body, whose `action` names the act
   * @param context - `security`: the door asked for a security administrator
   * @returns `{ ok, errors, why, … }`, or a promise of it
   */
  xacmlAction(body: IyaApi.AdminActionBody<
    '/admin-api/xacml'>, context?: { security?: boolean }) {
    const { log } = this.deps;
    const self = this;
    log.debug('Entering AdminActions.xacmlAction(). action=' + (body ||
                                                                {}).action);
    if (!xacmlPages) {
      log.debug('Leaving AdminActions.xacmlAction(). No XACML module.');
      return this.refused('STS-ADMIN-0501',
                          { ok: false, errors: [this.noXacml().message] });
    }
    const answered = xacmlPages.action(body,
                                       !!context && context.security === true);
    // `issue-pep-certificate` (2026-09-13) answers a PROMISE — a key pair and a
    // certificate are both asynchronous — and every other XACML action answers
    // a result. Settled here rather than by making every action asynchronous,
    // so that the in-process tests calling `combinedAction()` without awaiting
    // are unaffected; the caller of THIS function settles either shape with
    // `Promise.resolve()`.
    if (answered && typeof answered.then === 'function') {
      log.debug('Leaving AdminActions.xacmlAction(). Asynchronous.');
      return answered.then(converted);
    }
    log.debug('Leaving AdminActions.xacmlAction().');
    return converted(answered);

    function converted(result) {
      log.debug("Entering converted().");
      if (!result.ok && !result.errors && result.why) {
        log.debug('Leaving converted(). Refused.');
        return self.refused(self.innerCode(result) || 'STS-ADMIN-0517',
                       Object.assign({}, result, { errors: [result.why] }));
      }
      log.debug('Leaving converted(). ok=' + result.ok);
      return self.refusedBy('STS-ADMIN-0517', result);
    }
  }

  /**
   * Whether an XACML act would change a policy that decides standing
   * approvals (#3028), which only a security administrator may.
   *
   * @param body - the parsed body, whose `action` names the act
   * @returns whether it would; false where there is no XACML module
   */
  xacmlChangesStanding(body: Record<string, any>): boolean {
    const { log } = this.deps;
    log.debug('Entering AdminActions.xacmlChangesStanding().');
    const yes = !!xacmlPages && xacmlPages.changesStanding(body) === true;
    log.debug('Leaving AdminActions.xacmlChangesStanding(). ' + yes);
    return yes;
  }

  /**
   * Collects a person's attributes from a body: a JSON `attributes` object,
   * then every `field.`-prefixed form field.
   *
   * @param body - the parsed body
   * @returns the attributes by name
   */
  userFieldsFrom(body) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.userFieldsFrom().");
    const fields: Record<string, any> = {};
    // A JSON body's own `attributes` object first, so a caller sending both
    // gets the flat fields merged OVER it rather than one of the two silently
    // winning.
    const given = (body && typeof body.attributes === 'object' &&
                   body.attributes) || {};
    Object.keys(given).forEach(function (name) { fields[name] = given[name]; });
    Object.keys(body || {}).forEach(function (key) {
      if (key.indexOf(USER_FIELD_PREFIX) !== 0) {
        return;
      }
      const name = key.slice(USER_FIELD_PREFIX.length);
      if (!name) {
        return;
      }
      const value = String(body[key] === undefined ? '' : body[key]).trim();
      // A LIST'S BOXES (2026-10-01): the field grid posts one box per value
      // of a multi-valued attribute, `field.<attribute>.<n>`, gathered here
      // in box order.
      const box = /^(.+)\.(\d+)$/.exec(name);
      if (box) {
        if (value !== '') {
          const held = fields[box[1]];
          fields[box[1]] = (Array.isArray(held) ? held
            : (held === undefined ? [] : [held])).concat([value]);
        }
        return;
      }
      // AN EMPTY BOX IS NOT A VALUE. Every field on that form is drawn whether
      // or not it was filled in, so a create posts twenty-five of them and
      // typically means four — and "no value is recorded" is the promise the
      // page makes.
      if (value !== '') {
        fields[name] = value;
      }
    });
    log.debug("Leaving AdminActions.userFieldsFrom(). " +
              Object.keys(fields).length + " " +
        "field(s).");
    return fields;
  }

  // A form's yes. Checkboxes post `on`, this console's own hidden fields post
  // `yes` or `no`, and a JSON caller sends a real boolean — so all three are
  // read here rather than at the three call sites. Anything else is false,
  // including the empty string an unfilled hidden field posts.
  /**
   * Reads a form's yes: `true`, `on` or `yes`; anything else is false.
   *
   * @param value - the posted value
   * @returns whether it is yes
   */
  truthy(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.truthy().");
    if (value === true) {
      log.debug("Leaving AdminActions.truthy().");
      return true;
    }
    const text = String(value === undefined || value === null ? '' : value)
                   .trim().toLowerCase();
    log.debug("Leaving AdminActions.truthy().");
    return text === 'true' || text === 'yes' || text === 'on' || text === '1';
  }

  // Sign somebody out of everything, through the same `terminate()`
  // `/admin/logout`'s global button calls. A process without the logout module
  // is reported rather than refused: the credential change has happened either
  // way.
  // AN ADMINISTRATOR'S LINK, MAILED TO THE PERSON (#63) when the request
  // says `deliver: "mail"` — the reset link, the activation link, the one a
  // create issues. `null` when mail was not asked for; otherwise
  // `common/mail_uses.ts`'s answer, `{ ok, mailedTo }` or a refusal whose
  // reason the administrator is shown beside the link, which is then shown
  // as it always was.
  private mailedLink(kind, who, token, body, actor, via) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.mailedLink(). " + kind);
    if (String((body && body.deliver) || '') !== 'mail') {
      log.debug("Leaving AdminActions.mailedLink(). Not asked.");
      return null;
    }
    let answer = null;
    try {
      answer = require('../common/mail_uses').mailAdministratorLink(kind,
        who, token, String(actor || ''), String(via || 'the admin console'));
    } catch (e) {
      log.debug("Caught in AdminActions.mailedLink(): " +
                ((e && e.message) || e));
      answer = { ok: false, errors: ['the mail channel failed: ' +
                                     ((e && e.message) || e)] };
    }
    log.debug("Leaving AdminActions.mailedLink(). " + !!(answer && answer.ok));
    return answer;
  }

  // THE END OF AN ADMINISTRATOR'S PASSKEY ENROLMENT (#945): the audit row
  // either way, and on success what the person is told — a CAEP
  // credential-change (`create`, initiated by `admin`), which is also what
  // queues the security notice mail (`mail_uses.ts`'s `fromAccountSignal()`,
  // the path an administrator's password reset takes) — so a person who
  // did not expect a key on their account hears of it at once.
  private adminKeyEnrolled(who, done, ctx) {
    const { log, credentials, auditLog, accountSignals,
            errorCodes } = this.deps;
    log.debug("Entering AdminActions.adminKeyEnrolled().");
    if (!done || !done.ok) {
      auditLog.record({
        category: 'authentication', action: 'admin.passkey.enrolment-refused',
        errorCode: errorCodes.codeOf(done) || 'STS-AUTHN-0447',
        actor: ctx.actor, target: who, outcome: 'failure',
        summary: 'a passkey enrolment for ' + who + ' was not completed',
        detail: { username: who, via: ctx.via, stage: 'finish',
                  reason: (done && done.reason) || '',
                  errors: (done && done.errors) || [] } });
      log.debug("Leaving AdminActions.adminKeyEnrolled(). Refused.");
      return this.refusedBy('STS-AUTHN-0447', done || { ok: false,
        errors: ['The passkey could not be registered. Start again.'] });
    }
    const enrolled = credentials.keysOf(who).filter(function (one) {
      return one.credentialId === String(done.credentialId || '');
    })[0] || null;
    const algorithm = credentials.keyAlgorithm(enrolled || {});
    auditLog.record({
      category: 'authentication', action: 'admin.passkey.enrolled',
      actor: ctx.actor, target: who, outcome: 'success',
      summary: 'enrolled a passkey for ' + who,
      // NO ROLE ON THE ROW SINCE #1135: a key has none, and the realm's
      // settings decide at each sign-in how it may be used.
      detail: { username: who, via: ctx.via,
                lane: credentials.keyLane(enrolled || {}),
                algorithm: algorithm.text || algorithm.name || '',
                credentialId: String(done.credentialId || ''),
                aaguid: String((enrolled && enrolled.aaguid) || ''),
                enrolledBy: (done.enrolledBy || {}).username || '',
                held: done.held } });
    // THE AUDIT ROW BEFORE THE SIGNAL (ASVS 5.0.0 2.3.3): the key is already
    // enrolled, so a signal that throws must not leave it unrecorded.
    try {
      accountSignals.credentialChanged({ username: who,
        credentialType: accountSignals.keyCredentialType(enrolled),
        fido2Aaguid: String((enrolled && enrolled.aaguid) || ''),
        friendlyName: String((enrolled && enrolled.label) || ''),
        changeType: 'create', initiatingEntity: 'admin', via: ctx.via,
        reasonAdmin: 'An administrator (' + (ctx.actor || 'unnamed') +
                     ') enrolled a passkey for ' + who + '.',
        reasonUser: 'An administrator enrolled a passkey on your account.' });
    } catch (e) {
      log.error(errorCodes.tag('STS-ADMIN-0918') + 'admin: the passkey ' +
                'enrolled for "' + who + '" was recorded, and the account ' +
                'signal about it could not be sent: ' +
                ((e && e.message) || e));
    }
    log.info('admin: ' + (ctx.actor || 'an unnamed caller') + ' (' +
             ctx.via + ') enrolled a passkey for "' +
             who + '", who now holds ' + done.held + '.');
    log.debug("Leaving AdminActions.adminKeyEnrolled(). Enrolled.");
    // `role` LEFT THE ANSWER IN #1135: a key carries none, so there is no
    // "passwordless" or "second-factor" passkey to name.
    return { ok: true, username: who, lane: done.lane,
             credentialId: String(done.credentialId || ''),
             held: done.held, enrolledBy: done.enrolledBy || null,
             message: 'A passkey is enrolled for ' + who + ', marked as ' +
                      'enrolled by an administrator. They have been told; ' +
                      'hand the authenticator over.' };
  }

  // A PERSON WHOSE SESSIONS AN ADMINISTRATOR ENDED IS TOLD BY MAIL (#63): a
  // security notice they cannot decline. Only here, at the administrator's
  // two doors — a person's own sign-out tells nobody, and a reset or a
  // disable sends its own notice. Lazily required; never thrown into the act.
  private mailSessionsEnded(username, count, by) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.mailSessionsEnded(). " + count);
    if (!count || !username) {
      log.debug("Leaving AdminActions.mailSessionsEnded(). Nothing ended.");
      return;
    }
    try {
      require('../common/mail_uses').sessionsEnded(String(username), count,
                                                   by);
    } catch (e) {
      log.debug("Caught in AdminActions.mailSessionsEnded(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving AdminActions.mailSessionsEnded().");
  }

  private signOutEverywhere(who, ctx, why) {
    const { log, stats } = this.deps;
    log.debug("Entering AdminActions.signOutEverywhere(). who=" + who);
    if (!logoutReader) {
      log.debug("Leaving AdminActions.signOutEverywhere(). No logout module.");
      return { ended: false, terminated: 0,
               message: 'No sign-out module is loaded in this process, so no ' +
                        'session was ended.' };
    }
    const result = logoutReader.terminate(stats.personKeyOf(who), [], {
      actor: ctx.actor || who, channel: ctx.via, initiatingEntity: 'admin',
      by: why + ' (' + (ctx.via === 'api' ? '/admin-api/users'
                                           : 'the admin console') + ')'
    });
    log.debug("Leaving AdminActions.signOutEverywhere(). Ended " +
              (result.terminated || []).length + ".");
    return { ended: true, terminated: (result.terminated || []).length,
             message: result.message };
  }

  // ---------------------------------------------------------------------------
  // THE SESSIONS A REMOVED CREDENTIAL SIGNED IN (#722): ended, through the
  // logout model's `endFactorSessions()`, by each of the four per-credential
  // removals — a security key, the authenticator app, the recovery codes and
  // the emailed second factor — and by the two bulk disables (#963).
  // `disable-primary-keys` asks once per key it removed; `disable-mfa`
  // asks once per key it removed, and once for the
  // authenticator app and once for the recovery codes when those went.
  // Only the sessions that credential authenticated: unlike a password
  // reset (`signOutEverywhere()`), a removal leaves every session the
  // credential did not authenticate alone. Answered as a count for the
  // result and the audit row; a process with no logout model ends nothing
  // and says so (STS-ADMIN-0870), and nothing here undoes the removal.
  // ---------------------------------------------------------------------------
  private endFactorSessions(who, factor, ctx, what) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AdminActions.endFactorSessions(). who=" + who);
    if (!logoutReader || typeof logoutReader.endFactorSessions !==
        'function') {
      log.warn(errorCodes.tag('STS-ADMIN-0870') + 'admin: ' + what + ' of "' +
               who + '" was removed, and no sign-out module is loaded in ' +
               'this process, so no session it signed in was ended.');
      log.debug("Leaving AdminActions.endFactorSessions(). No logout module.");
      return { ok: false, sessionsEnded: 0, failed: 0,
               message: 'No sign-out module is loaded in this process, so ' +
                        'no session it signed in was ended.' };
    }
    const ended = logoutReader.endFactorSessions(who, factor, {
      actor: ctx.actor || who, channel: ctx.via, initiatingEntity: 'admin',
      by: 'an administrator removing ' + what + ' (' +
          (ctx.via === 'api' ? '/admin-api/users' : 'the admin console') + ')'
    });
    log.debug("Leaving AdminActions.endFactorSessions(). " +
              ended.sessionsEnded + " ended.");
    return ended;
  }

  // The sentence a removal's answer carries about the sessions it ended.
  private sessionsEndedSentence(ended) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.sessionsEndedSentence().");
    const n = Number((ended && ended.sessionsEnded) || 0);
    const failed = Number((ended && ended.failed) || 0);
    const words = (n === 1 ? ' 1 session it signed in was ended.'
                           : ' ' + n + ' sessions it signed in were ended.') +
      (failed ? ' ' + failed + ' could not be ended.' : '');
    log.debug("Leaving AdminActions.sessionsEndedSentence().");
    return words;
  }

  // One act that removed several credentials (#963). Each factor is one
  // call to `endFactorSessions()` and the counts are added, so the result
  // and the audit row carry one number the way one `clear-key` does. An
  // empty list is still one call, with no factor: that call matches
  // nothing and adds nothing, and it is not a sign-out of every session.
  // A process with no logout model answers 0 (STS-ADMIN-0870); the
  // removal has already been written and is not undone.
  private sumFactorSessions(who, factors, ctx, what) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.sumFactorSessions().");
    const list = (factors && factors.length) ? factors : [null];
    let sessionsEnded = 0;
    let failed = 0;
    const self = this;
    list.forEach(function (factor) {
      const ended = self.endFactorSessions(who, factor, ctx, what);
      sessionsEnded += Number(ended && ended.sessionsEnded) || 0;
      failed += Number(ended && ended.failed) || 0;
    });
    log.debug("Leaving AdminActions.sumFactorSessions(). " +
              sessionsEnded + " ended, " + failed + " failed.");
    return { sessionsEnded: sessionsEnded, failed: failed };
  }

  // ---------------------------------------------------------------------------
  // A CERTIFICATE STORED ON A PERSON'S ENTRY (#1061, rcbj 2026-10-27).
  //
  // A certificate from an outside certificate authority — one trusted through
  // the Client Truststores — signs its holder in only as the one entry that
  // stores it, byte for byte, in `userCertificate` (RFC 4523), at every door
  // that reads a client certificate as a person
  // (`common/tls_client_certificates.js`, STORED). This is how an operator
  // says ahead of time which certificate is whose: the person's page on the
  // console and `POST /admin-api/users/add-certificate` (rule 7), with
  // `remove-certificate` beside it and `GET /admin-api/users/certificates`
  // listing them. An LDAP client writing `userCertificate;binary` reaches the
  // same attribute, under product mode's write authorization.
  //
  // REFUSED HERE, AND NOT ONLY WHEN PRESENTED: a certificate already stored on
  // ANOTHER entry of the realm (STS-ADMIN-0899). Stored on two it names
  // nobody, and every door refuses it; storing it on the second through this
  // door would cut the first holder off with nothing on either page saying
  // why. The entry is never created (STS-ADMIN-0898). A renewed certificate
  // is a new DER and is stored again; the old one can stay until it expires.
  //
  // Each says so over Shared Signals, as an issued certificate does: a CAEP
  // credential-change of type x509.
  //
  // AN APPLICATION'S HALF (#1227, 2026-10-30). The directory and every door
  // already took a certificate stored on an APPLICATION's entry as that
  // application (`ldap_server.js`'s `changeStoredCertificate('application',
  // …)`, `{ stored: true }`), but the only door that wrote one was the
  // person's. `POST /admin-api/applications/add-certificate` and
  // `remove-certificate`, the Stored certificates block of the application
  // page's Credentials tab, and `credentials.stored` on
  // `GET /admin-api/applications?application=` are the same acts here, with
  // the same refusals (0897, 0899, 0900) — an application the registry does
  // not hold is STS-ADMIN-0906, since 0898 says person — and the CAEP
  // credential-change goes under the APPLICATION's subject (#221 P5), which
  // `accountSignals` reads off `application` and mails nobody about.
  // ---------------------------------------------------------------------------
  /**
   * The certificates stored on a person's entry in `userCertificate`, each
   * with its SHA-256, subject, issuer, serial and validity.
   *
   * @param who - the person
   * @returns `{ ok: true, user, dn, certificates }`, or a refusal
   */
  storedCertificatesOf(who) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.storedCertificatesOf().");
    const name = String(who || '').trim();
    if (!name) {
      log.debug("Leaving AdminActions.storedCertificatesOf(). Nobody.");
      return this.refused('STS-ADMIN-0518', { ok: false,
        errors: ['Name the person in `user`.'] });
    }
    log.debug("Leaving AdminActions.storedCertificatesOf().");
    return this.storedCertificatesFor('person', name);
  }

  /**
   * The certificates stored on an application's entry in `userCertificate`
   * (#1227), in `storedCertificatesOf()`'s shape with `application` for
   * `user`.
   *
   * @param identifier - the application, as the registry holds it
   * @returns `{ ok: true, application, dn, certificates }`, or a refusal
   */
  applicationStoredCertificatesOf(identifier) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.applicationStoredCertificatesOf().");
    const name = String(identifier || '').trim();
    if (!name) {
      log.debug("Leaving AdminActions.applicationStoredCertificatesOf(). " +
                "Nothing named.");
      return this.refused('STS-ADMIN-0529', { ok: false,
        errors: ['Name the application in `application`.'] });
    }
    log.debug("Leaving AdminActions.applicationStoredCertificatesOf().");
    return this.storedCertificatesFor('application', name);
  }

  // The two lists above, read off the entry of either kind.
  private storedCertificatesFor(kind, name) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.storedCertificatesFor(). " + kind);
    const application = kind === 'application';
    const held = require('../ldap/ldap_server')
      .storedCertificatesOf(kind, name);
    if (!held) {
      log.debug("Leaving AdminActions.storedCertificatesFor(). No entry.");
      return this.refused(application ? 'STS-ADMIN-0906' : 'STS-ADMIN-0898',
        { ok: false,
          errors: ['There is no ' + (application ? 'application' : 'person') +
                   ' called "' + name + '" here.'] });
    }
    const self = this;
    const rows = held.certificates.map(function (one) {
      return self.describeStoredCertificate(one.der, one.sha256);
    });
    // A PERSON'S S/MIME AND SSH USER CERTIFICATES (#2050), listed where the
    // stored ones are: both are on the entry, and neither signs anybody in.
    const extra = application ? {}
      : { smimeCertificates: this.describeSmimeCertificates(held.smime),
          sshCertificates: this.describeSshCertificates(held.ssh) };
    log.debug("Leaving AdminActions.storedCertificatesFor(). " +
              rows.length + ".");
    return Object.assign(application ? { ok: true, application: name }
                                     : { ok: true, user: name },
      extra,
      { dn: held.dn, certificates: rows,
        rule: 'A certificate from an outside certificate authority ' +
              (application ? 'authenticates this application'
                           : 'signs this person in') +
              ' only while it is stored here, byte for byte, and on no ' +
              'other entry of the realm. A renewed certificate is stored ' +
              'again.' });
  }

  // A person's S/MIME certificates (#2050), each value as stored: base64
  // DER or PEM, described as a stored one is; a value that holds no
  // certificate is listed unreadable rather than left out.
  private describeSmimeCertificates(values) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.describeSmimeCertificates().");
    const self = this;
    const codec = require('../persistence/directory_codec');
    const out = [].concat(values || []).map(function (value) {
      const der = codec.certificateDerOf(String(value));
      return der
        ? self.describeStoredCertificate(der,
            stsCrypto.digest('sha256', der, 'hex'))
        : { sha256: '', subject: '', issuer: '', serialNumber: '',
            notBefore: '', notAfter: '', expired: false, readable: false };
    });
    log.debug("Leaving AdminActions.describeSmimeCertificates(). " +
              out.length + ".");
    return out;
  }

  // A person's live SSH user certificates (#2050), as their entry carries
  // them (`common/ssh_issued.ts`); a value that module did not write is
  // left out, since the register drops it at the next reconcile.
  private describeSshCertificates(values) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.describeSshCertificates().");
    const sshIssued = require('../common/ssh_issued');
    const out = [];
    [].concat(values || []).forEach(function (value) {
      const read = sshIssued.readEntryValue(value);
      if (read) {
        out.push({
          serialHex: String(read.serialHex),
          keyType: String(read.keyType || ''),
          keyFingerprint: String(read.keyFingerprint || ''),
          principals: Array.isArray(read.principals)
            ? read.principals.map(String) : [],
          issuedAt: String(read.issuedAt || ''),
          notAfter: String(read.notAfter || ''),
          authority: String(read.authority || 'classical'),
          certificate: String(read.certificate || '')
        });
      }
    });
    log.debug("Leaving AdminActions.describeSshCertificates(). " +
              out.length + ".");
    return out;
  }

  // One stored certificate, described from its DER.
  private describeStoredCertificate(der, sha256) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.describeStoredCertificate().");
    let parsed: any = null;
    try {
      parsed = stsCrypto.parseCertificate(der);
    } catch (e) {
      log.debug("Caught in AdminActions.describeStoredCertificate(): " +
                ((e && e.message) || e));
      parsed = null;
    }
    log.debug("Leaving AdminActions.describeStoredCertificate().");
    return {
      sha256: String(sha256),
      subject: parsed ? String(parsed.subject || '').split('\n').join(', ')
                      : '',
      issuer: parsed ? String(parsed.issuer || '').split('\n').join(', ')
                     : '',
      serialNumber: parsed ? String(parsed.serialNumber || '') : '',
      notBefore: parsed ? String(parsed.validFrom || '') : '',
      notAfter: parsed ? String(parsed.validTo || '') : '',
      expired: parsed ? Date.parse(String(parsed.validTo || '')) < Date.now()
                      : false,
      readable: !!parsed
    };
  }

  // The DER of one certificate given as PEM or as base64 DER, or null.
  private certificateDerFrom(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.certificateDerFrom().");
    const text = String(value || '').trim();
    const blocks = text.match(/-----BEGIN CERTIFICATE-----/g) || [];
    if (blocks.length > 1) {
      log.debug("Leaving AdminActions.certificateDerFrom(). Several.");
      return null;
    }
    const der = require('../persistence/directory_codec')
      .certificateDerOf(text);
    if (!der) {
      log.debug("Leaving AdminActions.certificateDerFrom(). Not base64.");
      return null;
    }
    try {
      stsCrypto.parseCertificate(der);
    } catch (e) {
      log.debug("Caught in AdminActions.certificateDerFrom(): " +
                ((e && e.message) || e));
      log.debug("Leaving AdminActions.certificateDerFrom(). Not X.509.");
      return null;
    }
    log.debug("Leaving AdminActions.certificateDerFrom().");
    return der;
  }

  // Stores a certificate on a person's entry, or on an application's
  // (#1227) when `kind` is 'application' and `id` its identifier as the
  // registry holds it; a person is read off `body.user`.
  /**
   * Why a certificate offered for storing is under this realm's RSA floors
   * (#2602), or '' when it is not, it is not RSA, or
   * keys.storedCertificateRsaFloor is off. The floor is the stricter of
   * keys.peerRsaMinBits (never below 2048, as at a sign-in) and
   * saml.xmlSignatureMinRsaBits, read in the ambient realm.
   *
   * @param der - the certificate's DER
   * @returns the sentence, or ''
   */
  private storedCertificateFloorProblem(der) {
    const { log, config } = this.deps;
    log.debug("Entering AdminActions.storedCertificateFloorProblem().");
    if (config.value('keys.storedCertificateRsaFloor') === false) {
      log.debug("Leaving AdminActions.storedCertificateFloorProblem(). Off.");
      return '';
    }
    let bits = 0;
    try {
      const key: any = stsCrypto.parseCertificate(Buffer.from(der)).publicKey;
      bits = key.asymmetricKeyType === 'rsa' ||
             key.asymmetricKeyType === 'rsa-pss'
        ? Number((key.asymmetricKeyDetails || {}).modulusLength || 0) : 0;
    } catch (e) {
      log.debug("Caught in AdminActions.storedCertificateFloorProblem(): " +
                ((e && e.message) || e));
      bits = 0;
    }
    if (!bits) {
      log.debug("Leaving AdminActions.storedCertificateFloorProblem(). " +
                "Not RSA.");
      return '';
    }
    let floor = { name: 'keys.peerRsaMinBits',
                  bits: Math.max(2048, Math.floor(Number(
                    config.value('keys.peerRsaMinBits')) || 0)) };
    const xml = Math.floor(Number(
      config.value('saml.xmlSignatureMinRsaBits')) || 0);
    if (xml > floor.bits) {
      floor = { name: 'saml.xmlSignatureMinRsaBits', bits: xml };
    }
    if (bits >= floor.bits) {
      log.debug("Leaving AdminActions.storedCertificateFloorProblem(). At " +
                "the floor.");
      return '';
    }
    log.debug("Leaving AdminActions.storedCertificateFloorProblem(). Under.");
    return 'The certificate\'s key is a ' + bits + '-bit RSA key, and this ' +
      'realm refuses an RSA key under ' + floor.bits + ' bits (' +
      floor.name + ') at a certificate sign-in or on a signed WS-Trust ' +
      'request, so it was not stored. Store a certificate for a larger ' +
      'key, or turn keys.storedCertificateRsaFloor off for this realm.';
  }

  private storedCertificateAction(action, body, ctx, kind?, id?) {
    const { log, auditLog, accountSignals, config } = this.deps;
    log.debug("Entering AdminActions.storedCertificateAction(). " + action);
    const application = kind === 'application';
    const noun = application ? 'application' : 'person';
    const who = application ? String(id || '').trim()
                            : String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.storedCertificateAction(). Nobody.");
      return application
        ? this.refused('STS-ADMIN-0529', { ok: false,
            errors: ['Name the application in `application`.'] })
        : this.refused('STS-ADMIN-0518', { ok: false,
            errors: ['Name the person in `user`.'] });
    }
    // The refusal for an entry that is not there, by kind: 0898 names a
    // person, so an application has a code of its own (#1227).
    const noEntry = application ? 'STS-ADMIN-0906' : 'STS-ADMIN-0898';
    const ldap = require('../ldap/ldap_server');
    const before = ldap.storedCertificatesOf(noun, who);
    if (!before) {
      log.debug("Leaving AdminActions.storedCertificateAction(). No entry.");
      return this.refused(noEntry, { ok: false,
        errors: ['There is no ' + noun + ' called "' + who + '" here, and ' +
                 'storing a certificate creates nobody.'] });
    }
    let der: any = null;
    let sha256 = '';
    if (action === 'add-certificate') {
      der = this.certificateDerFrom(body.certificate);
      if (!der) {
        log.debug("Leaving AdminActions.storedCertificateAction(). Not a " +
                  "certificate.");
        return this.refused('STS-ADMIN-0897', { ok: false,
          errors: ['`certificate` is one X.509 certificate, as a PEM block ' +
                   '(-----BEGIN CERTIFICATE-----) or base64 DER. Only the ' +
                   'leaf: the authority that issued it goes in the Client ' +
                   'Truststores.'] });
      }
      sha256 = stsCrypto.digest('sha256', der, 'hex');
      // THE RSA FLOORS, AT A NEW REGISTRATION (#2602, rcbj 2026-12-10,
      // superseding his decision on the review of #2408, which stored any
      // size). A stored certificate is the certificate sign-in binding
      // (#1061), held to keys.peerRsaMinBits when presented, and a WS-Trust
      // signer (#521), held to saml.xmlSignatureMinRsaBits, so a key under
      // the stricter was a certificate every use of which was refused.
      // Behind keys.storedCertificateRsaFloor (on). A certificate already on
      // this entry is not a new registration and is never re-judged, so
      // one stored or grandfathered before stays as it is.
      const already = before.certificates.some(function (one) {
        return one.sha256 === sha256;
      });
      const floorProblem = already ? ''
        : this.storedCertificateFloorProblem(der);
      if (floorProblem) {
        log.debug("Leaving AdminActions.storedCertificateAction(). Under " +
                  "the RSA floor.");
        return this.refused('STS-ADMIN-1102', { ok: false,
          errors: [floorProblem] });
      }
      const elsewhere = (ldap.certificateHolders(sha256) || [])
        .filter(function (one) {
          return String(one.dn).toLowerCase() !==
                 String(before.dn).toLowerCase();
        });
      if (elsewhere.length) {
        log.debug("Leaving AdminActions.storedCertificateAction(). Stored " +
                  "elsewhere.");
        return this.refused('STS-ADMIN-0899', { ok: false,
          errors: ['That certificate is already stored on ' +
                   elsewhere.map(function (one) {
                     return String(one.dn);
                   }).join(', ') + '. Stored on two entries it signs ' +
                   'nobody in; take it off there first.'] });
      }
    } else {
      sha256 = String(body.sha256 || body.fingerprint || '')
        .replace(/:/g, '').trim().toLowerCase();
      const held = before.certificates.filter(function (one) {
        return one.sha256 === sha256;
      })[0];
      der = held ? held.der : null;
      if (!held) {
        log.debug("Leaving AdminActions.storedCertificateAction(). Not " +
                  "held.");
        return this.refused('STS-ADMIN-0900', { ok: false,
          errors: ['The entry of "' + who + '" stores no certificate with ' +
                   'the SHA-256 "' + sha256 + '". ' + (application
                     ? 'GET /admin-api/applications?application= lists ' +
                       'what it stores, under credentials.stored.'
                     : 'GET /admin-api/users/certificates lists what it ' +
                       'stores.')] });
      }
    }
    const done = ldap.changeStoredCertificate(noun, who,
      action === 'add-certificate' ? { add: der } : { remove: sha256 });
    if (!done || !done.ok) {
      if (done && done.code === 'STS-LDAP-0228') {
        log.debug("Leaving AdminActions.storedCertificateAction(). Cap.");
        const cap = Number(config.value('ldap.maxCertificatesPerEntry'));
        return this.refused('STS-LDAP-0228', { ok: false,
          errors: ['The entry already holds ' + cap +
                   ' certificates, which is ldap.maxCertificatesPerEntry. ' +
                   'The entry is unchanged.'] });
      }
      log.debug("Leaving AdminActions.storedCertificateAction(). No entry.");
      return this.refused(noEntry, { ok: false,
        errors: ['There is no ' + noun + ' called "' + who + '" here.'] });
    }
    const verb = action === 'add-certificate' ? 'stored' : 'removed';
    const label = application ? 'the application ' + who : who;
    auditLog.record({
      category: 'authentication',
      action: action === 'add-certificate' ? 'certificate.stored'
                                           : 'certificate.unstored',
      actor: ctx.actor, target: who, outcome: 'success',
      summary: 'a certificate (SHA-256 ' + sha256 + ') was ' + verb +
               (action === 'add-certificate' ? ' on ' : ' from ') +
               'the entry of ' + label,
      detail: Object.assign(application ? { application: who }
                                        : { username: who },
        { dn: done.dn, sha256: sha256, via: ctx.via,
          changed: done.changed })
    });
    if (done.changed) {
      // UNDER THE APPLICATION'S OWN SUBJECT for an application (#221 P5):
      // `application` in place of `username` is what makes the event about
      // it, and what tells `accountSignals` there is nobody to mail.
      accountSignals.certificateChanged(Object.assign(
        application ? { application: who } : { username: who },
        { initiatingEntity: 'admin', via: ctx.via,
          pem: '-----BEGIN CERTIFICATE-----\n' +
            Buffer.from(der).toString('base64').replace(/(.{64})/g, '$1\n')
              .replace(/\n$/, '') + '\n-----END CERTIFICATE-----\n',
          changeType: action === 'add-certificate' ? 'create' : 'delete',
          friendlyName: 'stored certificate',
          reasonAdmin: 'A certificate was ' + verb + ' for ' + label + '.',
          reasonUser: application
            ? (action === 'add-certificate'
              ? 'A certificate was stored on this application; it ' +
                'authenticates the application.'
              : 'A certificate stored on this application was removed.')
            : (action === 'add-certificate'
              ? 'A certificate was stored on your account; it signs you in.'
              : 'A certificate stored on your account was removed.') }));
    }
    const after = application ? this.applicationStoredCertificatesOf(who)
                              : this.storedCertificatesOf(who);
    log.debug("Leaving AdminActions.storedCertificateAction(). " + verb +
              ".");
    return Object.assign({}, after, {
      ok: true, changed: done.changed, sha256: sha256,
      message: done.changed
        ? 'The certificate (SHA-256 ' + sha256 + ') was ' + verb + '.'
        : (action === 'add-certificate'
          ? 'That certificate was already stored on this entry.'
          : 'That certificate was not stored on this entry.') });
  }

  // ---------------------------------------------------------------------------
  // A MESSAGE-SIGNING CERTIFICATE (#521, rcbj 2026-10-28): what a WS-Trust
  // requester signs its RST with, a WS-Security 1.1 signature over the SOAP
  // Body and Timestamp. rcbj's decision: an ADMINISTRATOR issues one, to a
  // person from their /admin/users page or to an application from the
  // Credentials section of its /admin/applications page, and through
  // `POST /admin-api/users/issue-signing-certificate` and
  // `POST /admin-api/applications/issue-signing-certificate` (rule 7) — never
  // the person on the user portal. `revoke-signing-certificate` beside each.
  //
  // `tls_client_certificates.js` decides everything about the certificate,
  // with `purpose: 'message-signing'` — the realm's `message-signing` Issuing
  // CA, digitalSignature and no extended key usage, the holder's urn:sts:
  // name, the cap `pki.messageSigningCertificateMax` (STS-PKI-0220), and the
  // PKCS#12 it is packaged as. The callers above have decided that the holder
  // exists; this decides that the file password is one.
  //
  // **THE REPLY IS THE ONLY COPY OF THE PRIVATE KEY**, as the application
  // TLS client certificate's is: nothing keeps it, and the password
  // protecting the files is neither stored nor audited.
  // ---------------------------------------------------------------------------
  /**
   * The message-signing certificates one holder has been issued in the
   * ambient realm, with the cap and what an issue form needs.
   *
   * @param kind - 'person' or 'application'
   * @param holder - the username or the application's identifier
   * @returns `{ ok: true, kind, holder, implicitName, certificates, active,
   *   max, keyAlgorithms, defaultKeyAlg, revocationReasons, passwordMin }`
   */
  signingCertificatesOf(kind, holder) {
    const { log, tlsClientCertificates } = this.deps;
    log.debug("Entering AdminActions.signingCertificatesOf(). " + kind);
    const purpose = tlsClientCertificates.MESSAGE_SIGNING_USE_CASE;
    const name = String(holder || '');
    let held = [];
    try {
      held = tlsClientCertificates.listFor(undefined, name, kind, purpose)
        .map(function (cert) {
          return { serialHex: cert.serialHex, label: cert.label,
                   subject: cert.subject, keyAlg: cert.keyAlg,
                   notBefore: cert.notBefore, notAfter: cert.notAfter,
                   thumbprint: cert.thumbprint, state: cert.state,
                   reason: cert.reason, revokedAt: cert.revokedAt,
                   certificatePem: cert.certificatePem };
        });
    } catch (e) {
      // No certificate authority in this process: nothing issued, nothing
      // held, which is what the section then says.
      log.debug("Caught in AdminActions.signingCertificatesOf(): " +
                ((e && e.message) || e));
      held = [];
    }
    log.debug("Leaving AdminActions.signingCertificatesOf(). " +
              held.length + " held.");
    return {
      ok: true, kind: kind, holder: name,
      // The name a leaf issued NOW would carry (#1827): a service
      // account's is `urn:sts:sa:`.
      implicitName: tlsClientCertificates.holderUrn(undefined, kind, name),
      certificates: held,
      active: held.filter(function (cert) {
        return cert.state === 'valid';
      }).length,
      max: tlsClientCertificates.maxPerHolder(kind, purpose),
      // Only the sizes the realm's floors admit for this purpose (#2595),
      // ML-DSA included (#2601): the picker offers nothing the issue
      // would refuse.
      keyAlgorithms: tlsClientCertificates.keyAlgorithmsFor(undefined,
                                                            purpose),
      defaultKeyAlg: tlsClientCertificates.defaultKeyAlgFor(undefined,
                                                            purpose),
      revocationReasons: tlsClientCertificates.REVOCATION_REASONS.slice(),
      passwordMin: tlsClientCertificates.PKCS12_PASSWORD_MIN
    };
  }

  /**
   * The TLS client certificates one person has been issued in the ambient
   * realm, and the subject the next one would carry.
   *
   * @param holder - the username
   * @returns the signing list's shape, plus `entryDn`, `subjectDn` and
   *   `caAvailable`
   */
  tlsClientCertificatesOf(holder) {
    const { log, tlsClientCertificates, personEditor } = this.deps;
    log.debug("Entering AdminActions.tlsClientCertificatesOf().");
    const name = String(holder || '');
    const purpose = 'tls-client';
    let held = [];
    try {
      held = tlsClientCertificates.listFor(undefined, name, 'person',
                                            purpose)
        .map(function (cert) {
          return { serialHex: cert.serialHex, label: cert.label,
                   subject: cert.subject, keyAlg: cert.keyAlg,
                   notBefore: cert.notBefore, notAfter: cert.notAfter,
                   thumbprint: cert.thumbprint, state: cert.state,
                   reason: cert.reason, revokedAt: cert.revokedAt,
                   certificatePem: cert.certificatePem };
        });
    } catch (e) {
      // No certificate authority in this process: nothing issued.
      log.debug("Caught in AdminActions.tlsClientCertificatesOf(): " +
                ((e && e.message) || e));
      held = [];
    }
    let entryDn = '';
    try {
      const editor = personEditor.editorFor(name);
      entryDn = editor ? String(editor.dn || '') : '';
    } catch (e) {
      log.debug("Caught in AdminActions.tlsClientCertificatesOf(): " +
                ((e && e.message) || e));
      entryDn = '';
    }
    const planned = tlsClientCertificates.plannedPersonSubject(
      undefined, name, entryDn);
    const subjectDn = planned
      ? planned.map(function (one) {
          return one.name + '=' + one.value;
        }).join(', ')
      : '';
    log.debug("Leaving AdminActions.tlsClientCertificatesOf(). " +
              held.length + " held.");
    return {
      ok: true, kind: 'person', holder: name,
      implicitName: tlsClientCertificates.holderUrn(undefined, 'person', name),
      certificates: held,
      active: held.filter(function (cert) {
        return cert.state === 'valid';
      }).length,
      max: tlsClientCertificates.maxPerHolder('person', purpose),
      // What this realm's floor admits (#2595).
      keyAlgorithms: tlsClientCertificates.keyAlgorithmsFor(undefined,
                                                            purpose),
      defaultKeyAlg: tlsClientCertificates.defaultKeyAlgFor(undefined,
                                                            purpose),
      revocationReasons: tlsClientCertificates.REVOCATION_REASONS.slice(),
      passwordMin: tlsClientCertificates.PKCS12_PASSWORD_MIN,
      caAvailable: !!planned,
      entryDn: entryDn,
      subjectDn: subjectDn
    };
  }

  private tlsClientCertificateAction(action, holder, body) {
    const { log, tlsClientCertificates, personEditor } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.tlsClientCertificateAction(). " +
              action);
    const whose = '"' + holder + '"';
    const standing = function () {
      log.debug("Entering standing().");
      log.debug("Leaving standing().");
      return { user: holder,
               tls: self.tlsClientCertificatesOf(holder) };
    };
    if (action === 'revoke-tls-client-certificate') {
      const done = tlsClientCertificates.revoke(undefined, holder,
        String(body.serialHex || ''), String(body.reason || ''), 'person',
        'tls-client');
      if (done.ok) {
        done.message = 'The TLS client certificate ' +
          done.certificate.serialHex + ' of ' + whose + ' was revoked (' +
          done.reason + '). A handshake that presents it is refused ' +
          'from now on.';
        Object.assign(done, standing());
      }
      log.debug("Leaving AdminActions.tlsClientCertificateAction(). " +
                "revoke " + (done.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0942', done);
    }
    const passwordSaid = tlsClientCertificates.pkcs12PasswordProblem(
      body.password, body.confirm === undefined ? undefined : body.confirm);
    if (passwordSaid) {
      log.debug("Leaving AdminActions.tlsClientCertificateAction(). The " +
                "file password.");
      return this.refused('STS-ADMIN-0940', { ok: false,
                                              errors: [passwordSaid] });
    }
    let entryDn = '';
    let email = '';
    try {
      const editor = personEditor.editorFor(holder);
      if (editor) {
        entryDn = String(editor.dn || '');
        email = String(editor.mail || '');
      }
    } catch (e) {
      // The entry was found a moment ago. A lookup that throws still
      // issues: the SAN names the person, and the subject falls back to
      // the common name, the UID and the organisation.
      log.debug("Caught in AdminActions.tlsClientCertificateAction(): " +
                ((e && e.message) || e));
    }
    return tlsClientCertificates.issue(undefined, {
      kind: 'person', username: holder,
      keyAlg: body.keyAlg || undefined, label: body.label || '',
      email: email,
      days: body.days ? Number(body.days) : undefined,
      directorySubject: true, entryDn: entryDn,
      replaces: Array.isArray(body.replaces) ? body.replaces : undefined,
      initiatingEntity: 'admin', via: '/admin/users'
    }).then(function (made) {
      if (!made.ok) {
        log.debug("Leaving AdminActions.tlsClientCertificateAction(). " +
                  "The issue was refused.");
        return self.refusedBy('STS-ADMIN-0941', made);
      }
      const issued = made.issued;
      return tlsClientCertificates.bundle(issued, String(body.password))
        .then(function (files) {
          log.debug("Leaving AdminActions.tlsClientCertificateAction(). " +
                    "A TLS client certificate was issued to " + holder +
                    ".");
          return Object.assign({
            ok: true,
            message: 'A TLS client certificate was issued to ' + whose +
                     ' (serial ' + issued.serialHex + '). This is the ' +
                     'only time its private key can be downloaded.',
            certificate: {
              serialHex: issued.serialHex, subject: issued.subject,
              keyAlg: issued.keyAlg, label: issued.label,
              notBefore: issued.notBefore, notAfter: issued.notAfter,
              thumbprint: issued.thumbprint,
              certificatePem: issued.certificatePem,
              chainPem: issued.chainPem,
              implicitName: issued.implicitName
            },
            files: files
          }, standing());
        });
    });
  }

  private signingCertificateAction(action, kind, holder, body) {
    const { log, applications, tlsClientCertificates } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.signingCertificateAction(). " + action +
              " " + kind);
    const purpose = tlsClientCertificates.MESSAGE_SIGNING_USE_CASE;
    const whose = kind === 'application'
      ? 'the application "' + holder + '"' : '"' + holder + '"';
    // What the answer carries about the holder as it now stands: the
    // application's entry, as the TLS client actions answer it, or the
    // person's certificates.
    const standing = function () {
      log.debug("Entering standing().");
      log.debug("Leaving standing().");
      return kind === 'application'
        ? { application: applications.get(holder) }
        : { user: holder,
            signing: self.signingCertificatesOf('person', holder) };
    };
    if (action === 'revoke-signing-certificate') {
      // Among THIS holder's message-signing certificates only: a serial
      // belonging to anybody else, or a TLS client certificate's, matches
      // nothing (STS-PKI-0221).
      const done = tlsClientCertificates.revoke(undefined, holder,
        String(body.serialHex || ''), String(body.reason || ''), kind,
        purpose);
      if (done.ok) {
        done.message = 'The message-signing certificate ' +
          done.certificate.serialHex + ' of ' + whose + ' was revoked (' +
          done.reason + '). A WS-Trust request signed with it is refused ' +
          'from now on.';
        Object.assign(done, standing());
      }
      log.debug("Leaving AdminActions.signingCertificateAction(). " +
                "revoke " + (done.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0903', done);
    }
    const passwordSaid = tlsClientCertificates.pkcs12PasswordProblem(
      body.password, body.confirm === undefined ? undefined : body.confirm);
    if (passwordSaid) {
      log.debug("Leaving AdminActions.signingCertificateAction(). The file " +
                "password.");
      return this.refused('STS-ADMIN-0902', { ok: false,
                                              errors: [passwordSaid] });
    }
    const spec: any = {
      kind: kind, keyAlg: body.keyAlg || undefined, label: body.label || '',
      days: body.days ? Number(body.days) : undefined, purpose: purpose,
      replaces: Array.isArray(body.replaces) ? body.replaces : undefined
    };
    spec[kind === 'application' ? 'application' : 'username'] = holder;
    return tlsClientCertificates.issue(undefined, spec)
      .then(function (made) {
        if (!made.ok) {
          log.debug("Leaving AdminActions.signingCertificateAction(). The " +
                    "issue was refused.");
          return self.refusedBy('STS-ADMIN-0901', made);
        }
        const issued = made.issued;
        return tlsClientCertificates.bundle(issued, String(body.password))
          .then(function (files) {
            log.debug("Leaving AdminActions.signingCertificateAction(). A " +
                      "message-signing certificate was issued to " + holder +
                      ".");
            return Object.assign({
              ok: true,
              message: 'A message-signing certificate was issued to ' +
                       whose + ' (serial ' + issued.serialHex + '). This ' +
                       'is the only time its private key can be downloaded.',
              purpose: purpose,
              certificate: {
                serialHex: issued.serialHex, subject: issued.subject,
                keyAlg: issued.keyAlg, label: issued.label,
                notBefore: issued.notBefore, notAfter: issued.notAfter,
                thumbprint: issued.thumbprint,
                certificatePem: issued.certificatePem,
                chainPem: issued.chainPem,
                implicitName: issued.implicitName
              },
              files: files
            }, standing());
          });
      });
  }

  private credentialAdminAction(action, body, ctx) {
    const { log, credentials, auditLog, accountSignals, errorCodes } =
      this.deps;
    log.debug("Entering AdminActions.credentialAdminAction(). action=" +
              action);
    if (CREDENTIAL_ADMIN_ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AdminActions.credentialAdminAction(). Not one of " +
                "them.");
      return null;
    }
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.credentialAdminAction(). No person " +
                "named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name the ' +
          'person in `user`.'] });
    }
    const self = this;
    const audited = function (name, summary, detail, outcome?) {
      log.debug("Entering audited().");
      auditLog.record({ category: 'admin', action: name, actor: ctx.actor,
        target: who, outcome: outcome || 'success', summary: summary,
        detail: Object.assign({ username: who, via: ctx.via,
          evidence: self.evidenceOf(body) || undefined }, detail || {}) });
      log.debug("Leaving audited().");
    };

    if (action === 'reset-password') {
      const password = credentials.generatePassword(who);
      const set = credentials.setPassword(who, password, { generated: true });
      if (!set.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). The " +
                  "password was refused.");
        return this.refusedBy('STS-ADMIN-0780', set);
      }
      // THE RECOVERY BEFORE THE RESET IS FINISHED (#962). A false
      // `noteRecovery()` is success when no hold is required — no passkey,
      // or the selected `recoveryAssurance` is `any` — and
      // `recoveryHoldRequired()` is that test, not a second copy of it.
      // When a hold is required and the write failed, the password just
      // stored would sign in with nothing pending. It is taken off, the
      // outstanding link is left, nobody is signed out, and the generated
      // password is not returned: the reset did not happen.
      const hold = credentials.recoveryHoldRequired(who);
      const noted = credentials.noteRecovery(who, 'admin-password');
      if (hold && !noted) {
        const removed = credentials.removePassword(who);
        const removal = removed.ok ? ''
          : ' Removing the password that was just stored also failed' +
            ((removed.errors && removed.errors.length)
              ? ': ' + removed.errors.join(' ') : '') + '.';
        // The write itself is already logged by setRecoveryPending
        // (STS-AUTHN-0382). This line is the reset that did not finish,
        // and the removal when that also failed.
        log.error(errorCodes.tag('STS-AUTHN-0382') + 'admin: the password ' +
                  'of "' + who + '" was not kept and the reset is not ' +
                  'complete.' + removal);
        auditLog.record({
          category: 'admin', action: 'admin.password.reset',
          errorCode: 'STS-AUTHN-0382', actor: ctx.actor, target: who,
          outcome: 'failure',
          summary: 'an administrator\'s password reset of ' + who +
                   ' was not completed: the recovery could not be recorded',
          detail: { username: who, via: ctx.via,
                    removed: !!(removed.ok && removed.removed) }
        });
        log.debug("Leaving AdminActions.credentialAdminAction(). The " +
                  "recovery was not recorded.");
        return this.refused('STS-AUTHN-0382', { ok: false, errors: [
          'The password was not kept and the reset is not complete.'] });
      }
      const forced = credentials.setPasswordResetRequired(who, true);
      // A LINK OUTSTANDING IS SPENT BY THIS: the administrator has just decided
      // what the password is, and a link left behind would let whoever holds it
      // replace that decision. Only once the recovery, where one is required,
      // has been recorded (#962).
      credentials.consumePasswordReset(who);
      const signedOut = this.signOutEverywhere(who, ctx, 'a password reset');
      audited('admin.password.reset',
              'an administrator reset the password of ' + who,
              { forcedChange: forced, sessionsEnded: signedOut.terminated });
      accountSignals.credentialChanged({ username: who,
        credentialType: 'password', changeType: 'update', via: ctx.via,
        reasonAdmin: 'An administrator reset the password of ' + who + '.',
        reasonUser: 'Your password was reset by an administrator and must be ' +
                    'changed when you next sign in.' });
      accountSignals.credentialChangeRequired({ username: who,
        reasonAdmin: 'An administrator reset the password of ' + who + '.' });
      // THE ADMINISTRATOR'S WORD THAT THIS WAS A COMPROMISE (#146). It is
      // one source of credential-compromise among several: risk scoring's
      // reaction (#62), and the detectors #231 added — a breached password
      // at sign-in, a security key's counter going backwards, a certificate
      // revoked for keyCompromise, the emailed factor's failure limit.
      if (body.compromised === true || body.compromised === 'true' ||
          body.compromised === 'on') {
        accountSignals.credentialCompromised({ username: who,
          credentialType: 'password',
          reasonAdmin: 'An administrator reset the password of ' + who +
                       ' because it was compromised.',
          reasonUser: 'Your password was compromised and has been reset.' });
      }
      log.info('admin: the password of "' + who + '" was reset by ' +
               (ctx.actor || 'an unnamed caller') + ' (' + ctx.via + ').');
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "reset-password.");
      return { ok: true, username: who, password: password,
               forcedChange: forced, signedOut: signedOut,
               message: 'The password of ' + who + ' was reset. IT IS SHOWN ' +
                        'ONCE — this service stores a scrypt hash and cannot ' +
                        'produce it again. Give it to them by a channel you ' +
                        'trust. ' + (forced
                          ? 'They must choose their own at their next sign-in. '
                          : 'The forced change could NOT be recorded, so ' +
                            'they will not be asked to choose their own. ') +
                        'They were signed out of everything: ' +
                        signedOut.message };
    }

    if (action === 'issue-password-reset') {
      const issued = credentials.issuePasswordReset(who);
      if (!issued.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). The link " +
                  "was refused.");
        return this.refusedBy('STS-ADMIN-0781', issued);
      }
      const removed = credentials.removePassword(who);
      if (!removed.ok) {
        // THE LINK IS WITHDRAWN AGAIN: a link issued beside a password that is
        // still there is not what was asked for, and the administrator is told.
        credentials.consumePasswordReset(who);
        log.debug("Leaving AdminActions.credentialAdminAction(). The " +
                  "password stayed.");
        return this.refusedBy('STS-ADMIN-0782', removed);
      }
      // A password they no longer hold cannot be one they must change.
      credentials.setPasswordResetRequired(who, false);
      const signedOut = this.signOutEverywhere(who, ctx,
                                               'a password reset link');
      const path = '/portal/reset-password?user=' + encodeURIComponent(who) +
                   '#token=' + encodeURIComponent(issued.token);
      audited('admin.password.reset-link',
              'an administrator issued a password reset link for ' + who,
              { expiresAt: issued.expiresAt, passwordRemoved: removed.removed,
                sessionsEnded: signedOut.terminated });
      if (removed.removed) {
        accountSignals.credentialChanged({ username: who,
          credentialType: 'password', changeType: 'revoke', via: ctx.via,
          reasonAdmin: 'An administrator revoked the password of ' + who +
                       ' and issued a reset link.',
          reasonUser: 'Your password was revoked. Use the reset link you ' +
                      'were sent to choose a new one.' });
      }
      accountSignals.credentialChangeRequired({ username: who,
        reasonAdmin: 'An administrator issued a password reset link for ' +
                     who +
                     '.' });
      // MAILED TO THE PERSON when asked (#63) — and then NOT shown here: an
      // administrator who never sees a person's reset link cannot be the one
      // who used it.
      const mailed = this.mailedLink('reset', who, issued.token, body,
                                     ctx.actor, ctx.via === 'api'
                                       ? '/admin-api/users' : 'the admin console');
      // A RESET LINK IS ACCOUNT RECOVERY STARTED (#146), which is RISC's
      // recovery-activated. A person's own start is `common/mail_uses.ts`'s.
      accountSignals.recoveryActivated({ username: who,
        mailed: !!(mailed && mailed.ok),
        reasonAdmin: 'An administrator started account recovery for ' + who +
                     ' with a password reset link.' });
      if (body.compromised === true || body.compromised === 'true' ||
          body.compromised === 'on') {
        accountSignals.credentialCompromised({ username: who,
          credentialType: 'password',
          reasonAdmin: 'An administrator revoked the password of ' + who +
                       ' because it was compromised.',
          reasonUser: 'Your password was compromised and has been revoked.' });
      }
      log.info('admin: a password reset link was issued for "' + who + '" by ' +
               (ctx.actor || 'an unnamed caller') + ' (' + ctx.via + ').');
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "issue-password-reset.");
      if (mailed && mailed.ok) {
        return { ok: true, username: who, mailedTo: mailed.mailedTo,
                 expiresAt: issued.expiresAt,
                 passwordRevoked: removed.removed, signedOut: signedOut,
                 message: 'A password reset link for ' + who + ', valid ' +
                          'until ' + issued.expiresAt + ', was MAILED to ' +
                          mailed.mailedTo + ' and is not shown here. ' +
                          (removed.removed ? 'Their old password was ' +
                            'removed, so until the link is used they cannot ' +
                            'sign in with a password. ' : '') +
                          'They were signed out of everything: ' +
                          signedOut.message };
      }
      return { ok: true, username: who,
               resetUrl: (ctx.base || '') + path, expiresAt: issued.expiresAt,
               passwordRevoked: removed.removed, signedOut: signedOut,
               mailError: mailed ? (mailed.errors || []).join(' ') : undefined,
               message: (mailed ? 'THE LINK WAS NOT MAILED: ' +
                          (mailed.errors || []).join(' ') + ' ' : '') +
                        'A password reset link for ' + who +
                        ' is valid until ' +
                        issued.expiresAt +
                        '. IT IS SHOWN ONCE — this service ' +
                        'stores only a hash. Send it to them by a channel ' +
                        'you trust: anybody holding it can set their ' +
                        'password. ' +
                        (removed.removed ? 'Their old password was removed, ' +
                          'so until the link is used they cannot sign in ' +
                          'with a password. ' : '') +
                        'They were signed out of everything: ' +
                        signedOut.message };
    }

    if (action === 'disable-primary-keys' || action === 'disable-mfa') {
      const unproved = this.evidenceRefusal(body);
      if (unproved) {
        log.debug("Leaving AdminActions.credentialAdminAction(). No evidence.");
        return unproved;
      }
    }
    if (action === 'disable-primary-keys') {
      const result = credentials.removePrimaryKeys(who);
      // A refusal leaves the keys where they are, so no session ends.
      // `removed` is absent on that answer (`removePrimaryKeys()`).
      if (!result.ok) {
        audited('admin.mfa.primary-keys.removed',
                'could not remove the passkeys of ' + who,
                { removed: (result.removed || []).length,
                  errors: result.errors || [] },
                'failure');
        log.debug("Leaving AdminActions.credentialAdminAction(). Keys " +
                  "refused.");
        return this.refusedBy('STS-ADMIN-0783', result);
      }
      const removed = result.removed || [];
      // ONE MAIL FOR THEM ALL (#2163): each key is still its own CAEP event.
      accountSignals.batch(function () {
        removed.forEach(function (one) {
          accountSignals.credentialChanged({ username: who,
            credentialType: accountSignals.keyCredentialType(one),
            fido2Aaguid: String((one && one.aaguid) || ''),
            changeType: 'delete', friendlyName: one.label, via: ctx.via,
            reasonAdmin: 'An administrator removed every passkey of ' +
                         who + '.',
            reasonUser: 'A passkey was removed from your account.' });
        });
      });
      // THE SESSIONS EACH REMOVED KEY SIGNED IN END (#963), and no other:
      // a password session stays. Since #1135 every key goes (a key has no
      // role), so "a session an mfa key signed in" is no longer a case that
      // survives this act. An empty list is still asked —
      // `sumFactorSessions()` calls once with no factor, which matches
      // nothing — and a missing sign-out module answers 0 (STS-ADMIN-0870)
      // without putting the keys back. The CAEP deletes above are unchanged.
      const ended = this.sumFactorSessions(who, removed.map(function (one) {
        return { kind: 'webauthn',
                 credentialId: String((one && one.credentialId) || '') };
      }), ctx, 'a security key');
      audited('admin.mfa.primary-keys.removed',
              'removed the passkeys of ' + who,
              { removed: removed.length,
                sessionsEnded: ended.sessionsEnded,
                failed: ended.failed },
              'success');
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "disable-primary-keys.");
      return { ok: true, username: who, removed: removed,
               sessionsEnded: ended.sessionsEnded,
               failed: ended.failed,
               message: removed.length + ' passkey(s) of ' + who +
                        ' removed. They sign in with their password ' +
                        'now.' + this.sessionsEndedSentence(ended) };
    }

    if (action === 'disable-mfa') {
      const result = credentials.removeSecondFactors(who);
      const removed = result.removed || { totp: false, keys: [],
                                          backupCodes: false };
      // SAID FOR WHATEVER WENT, even on a write that failed part way: those
      // credentials are gone, and a receiver not told would go on trusting
      // them. Sessions wait for a removal that finished: a partial write
      // is a refusal, and a factor that is still there must not lose the
      // sessions it signed in.
      // ONE MAIL FOR EVERY FACTOR (#2163): the person is told once, with a
      // line per factor; each is still its own CAEP or RISC event.
      accountSignals.batch(function () {
        if (removed.totp) {
          accountSignals.credentialChanged({ username: who,
            credentialType: accountSignals.TOTP_CREDENTIAL_TYPE,
            changeType: 'delete', via: ctx.via,
            reasonAdmin: 'An administrator disabled every second factor ' +
                         'of ' + who + '.',
            reasonUser: 'Your authenticator app was removed from your ' +
                        'account.' });
        }
        (removed.keys || []).forEach(function (one) {
          accountSignals.credentialChanged({ username: who,
            credentialType: accountSignals.keyCredentialType(one),
            fido2Aaguid: String((one && one.aaguid) || ''),
            changeType: 'delete', friendlyName: one.label, via: ctx.via,
            reasonAdmin: 'An administrator disabled every second factor ' +
                         'of ' + who + '.',
            reasonUser: 'A passkey was removed from your account.' });
        });
        if (removed.backupCodes) {
          accountSignals.recoveryInformationChanged({ username: who,
            changeType: 'delete', initiatingEntity: 'admin', via: ctx.via,
            reasonAdmin: 'An administrator disabled every second factor ' +
                         'of ' + who + ', recovery codes included.' });
        }
      });
      if (!result.ok) {
        audited('admin.mfa.disabled',
                'could not disable every second factor of ' + who,
                { totp: removed.totp, keys: (removed.keys || []).length,
                  backupCodes: removed.backupCodes,
                  errors: result.errors || [] },
                'failure');
        log.debug("Leaving AdminActions.credentialAdminAction(). Second " +
                  "factors refused.");
        return this.refusedBy('STS-ADMIN-0784', result);
      }
      // THE SESSIONS EACH REMOVED FACTOR SIGNED IN END (#963). A factor
      // that was not held is not asked, so its sessions — there are none
      // of its own — stay. The key list is asked even when empty: that
      // call names no credential and adds nothing. The counts are one
      // number, as one `clear-totp` reports one.
      const keysEnded = this.sumFactorSessions(who,
        (removed.keys || []).map(function (one) {
          return { kind: 'webauthn',
                   credentialId: String((one && one.credentialId) || '') };
        }), ctx, 'a security key');
      const totpEnded = removed.totp
        ? this.endFactorSessions(who, { kind: 'totp' }, ctx,
                                 'the authenticator app')
        : { sessionsEnded: 0, failed: 0 };
      const codesEnded = removed.backupCodes
        ? this.endFactorSessions(who, { kind: 'backup-code' }, ctx,
                                 'the recovery codes')
        : { sessionsEnded: 0, failed: 0 };
      const ended = {
        sessionsEnded: keysEnded.sessionsEnded + totpEnded.sessionsEnded +
                       codesEnded.sessionsEnded,
        failed: keysEnded.failed + totpEnded.failed + codesEnded.failed
      };
      audited('admin.mfa.disabled',
              'disabled every second factor of ' + who,
              { totp: removed.totp, keys: (removed.keys || []).length,
                backupCodes: removed.backupCodes,
                sessionsEnded: ended.sessionsEnded,
                failed: ended.failed },
              'success');
      const requirement = credentials.mfaRequirementFor(who);
      log.debug("Leaving AdminActions.credentialAdminAction(). disable-mfa.");
      return { ok: true, username: who, removed: removed,
               requirement: requirement,
               sessionsEnded: ended.sessionsEnded,
               failed: ended.failed,
               message: 'Every second factor of ' + who + ' was removed (' +
                        'authenticator app: ' + (removed.totp ? 'yes' : 'no') +
                        ', passkeys: ' + (removed.keys || []).length +
                        ', recovery codes: ' +
                        (removed.backupCodes ? 'yes' : 'no') + '). ' +
                        (requirement.required
                          ? 'A second factor is still REQUIRED of them (' +
                            (requirement.byUser ? 'on their account'
                              : 'by the realm') +
                            '), so their next sign-in asks them to enrol ' +
                            'a new one.'
                          : 'A password alone signs them in now.') +
                        this.sessionsEndedSentence(ended) };
    }

    if (action === 'create-app-password') {
      // A JSON `doors` array or comma-separated string, or the console's one
      // checkbox per door (`door_ldap=on`, ...) — a form parser keeps the
      // last of a repeated name, so the boxes are named apart.
      const doors = [].concat(body.doors === undefined ? [] : body.doors)
        .concat(['ldap', 'wstrust', 'scim', 'ssf', 'est',
                   'xacml-pep'].filter(function (
          door) {
          return ['on', 'true', '1', 'yes'].indexOf(
            String(body['door_' + door] || '')) >= 0;
        }));
      const made = credentials.createAppPassword(who, {
        name: body.name, doors: doors, createdBy: ctx.actor || ctx.via });
      audited('admin.app-password.created',
              (made.ok ? 'made' : 'could not make') + ' an app password for ' +
              who, { id: made.ok ? made.id : undefined,
                     name: made.ok ? made.name : String(body.name || ''),
                     doors: made.ok ? made.doors : undefined,
                     errors: made.ok ? undefined : (made.errors || []) },
              made.ok ? 'success' : 'failure');
      if (!made.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). The app " +
                  "password was refused.");
        return this.refusedBy('STS-ADMIN-0800', made);
      }
      accountSignals.credentialChanged({ username: who,
        credentialType: 'password', changeType: 'create',
        friendlyName: made.name, via: ctx.via,
        reasonAdmin: 'An administrator made the app password "' + made.name +
                     '" for ' + who + ', for ' + made.doors.join(', ') + '.',
        reasonUser: 'An app password called "' + made.name + '" was added ' +
                    'to your account.' });
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "create-app-password.");
      // `appPassword` and not `password`: this answer is not a reset, and
      // the console's one-time page tells the two apart by the member.
      const answer = Object.assign({}, made);
      delete answer.password;
      return Object.assign(answer, {
        appPassword: made.password,
        message: 'The app password "' + made.name + '" for ' + who + ' is ' +
                 'made, for ' + made.doors.join(', ') + '. IT IS SHOWN ONCE ' +
                 '— this service stores only a hash. Give it to them by a ' +
                 'channel you trust; it works at those doors only, never at ' +
                 'the sign-in screen.' });
    }

    if (action === 'revoke-app-password') {
      const gone = credentials.revokeAppPassword(who, String(body.id || ''));
      audited('admin.app-password.revoked',
              (gone.ok ? 'revoked' : 'could not revoke') + ' an app ' +
              'password of ' + who, { id: String(body.id || ''),
                name: gone.ok ? gone.revoked.name : undefined,
                errors: gone.ok ? undefined : (gone.errors || []) },
              gone.ok ? 'success' : 'failure');
      if (!gone.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). The " +
                  "revocation was refused.");
        return this.refusedBy('STS-ADMIN-0801', gone);
      }
      accountSignals.credentialChanged({ username: who,
        credentialType: 'password', changeType: 'revoke',
        friendlyName: gone.revoked.name, via: ctx.via,
        reasonAdmin: 'An administrator revoked the app password "' +
                     gone.revoked.name + '" of ' + who + '.',
        reasonUser: 'The app password called "' + gone.revoked.name +
                    '" was revoked.' });
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "revoke-app-password.");
      return { ok: true, username: who, revoked: gone.revoked,
               message: 'The app password "' + gone.revoked.name + '" of ' +
                        who + ' is revoked. A client still sending it is ' +
                        'refused at its next authentication.' };
    }

    if (action === 'set-not-delegated') {
      const flag = ['true', 'on', '1', 'yes'].indexOf(
        String(body.value === undefined ? 'true' : body.value).trim()
          .toLowerCase()) >= 0;
      const result = credentials.setNotDelegated(who, flag);
      audited('admin.delegation.not-delegated',
              (result.ok ? '' : 'could not ') + (flag ? 'mark ' : 'clear ') +
              who + (flag ? ' as one who cannot be delegated'
                          : '\'s stsNotDelegated'),
              { notDelegated: flag,
                errors: result.ok ? undefined : (result.errors || []) },
              result.ok ? 'success' : 'failure');
      if (!result.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "set-not-delegated was refused.");
        return this.refusedBy('STS-ADMIN-0805', result);
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "set-not-delegated.");
      return { ok: true, username: who, notDelegated: flag,
               message: flag
                 ? who + ' now carries stsNotDelegated: nobody may act for ' +
                   'them at WS-Trust or the token exchange, whatever any ' +
                   'application says (enforced in product mode).'
                 : who + ' no longer carries stsNotDelegated.' };
    }

    if (action === 'set-may-act') {
      const named = String(body.delegate || '').trim();
      const result = credentials.setMayAct(who, named);
      audited('admin.delegation.may-act',
              (result.ok ? '' : 'could not ') + (named ? 'name ' + named +
              ' as the party who may act for ' + who : 'clear the party who ' +
              'may act for ' + who),
              { delegate: named,
                errors: result.ok ? undefined : (result.errors || []) },
              result.ok ? 'success' : 'failure');
      if (!result.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "set-may-act was refused.");
        return this.refusedBy('STS-ADMIN-0806', result);
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). set-may-act.");
      return { ok: true, username: who, mayAct: named,
               message: named
                 ? named + ' may now act for ' + who + ': access tokens ' +
                   'about ' + who + ' carry may_act naming them (RFC 8693 ' +
                   'section 4.4), and an exchange of one by anybody else is ' +
                   'refused.'
                 : 'Nobody is named as acting for ' + who + ' now.' };
    }

    if (action === 'set-delegation-semantics') {
      const result = credentials.setDelegationSemantics(who, body.semantics,
                                                        body['default']);
      audited('admin.delegation.semantics',
              (result.ok ? 'set' : 'could not set') + ' the delegation ' +
              'semantics ' + who + ' allows',
              { semantics: result.ok ? result.semantics : body.semantics,
                defaultSemantics: result.ok ? result.defaultSemantics
                                            : body['default'],
                errors: result.ok ? undefined : (result.errors || []) },
              result.ok ? 'success' : 'failure');
      if (!result.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "set-delegation-semantics was refused.");
        return this.refusedBy('STS-ADMIN-0841', result);
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "set-delegation-semantics.");
      return { ok: true, username: who, semantics: result.semantics,
               defaultSemantics: result.defaultSemantics,
               message: who + ' allows ' + (result.semantics.length
                 ? result.semantics.join(' and ')
                 : 'what the issuance policy allows by default') +
                 (result.defaultSemantics ? ', and defaults to ' +
                   result.defaultSemantics : '') + '.' };
    }

    if (action === 'record-verification') {
      const { identityAssurance } = this.deps;
      const kept = identityAssurance.record(who,
        identityAssurance.fromForm(body), ctx.actor);
      const verification = kept.ok ? kept.record.verification : null;
      audited('admin.ida.recorded',
              (kept.ok ? 'recorded' : 'could not record') + ' an identity ' +
              'verification for ' + who,
              kept.ok ? { id: kept.record.id,
                          trustFramework: verification.trust_framework,
                          evidence: (verification.evidence || [])
                            .map(function (one) {
                              return one.type;
                            }),
                          claims: Object.keys(kept.record.claims) }
                      : { errors: [kept.error] },
              kept.ok ? 'success' : 'failure');
      if (!kept.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "record-verification was refused.");
        return this.refusedBy('STS-ADMIN-0807',
                              { ok: false, errors: [kept.error] });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "record-verification.");
      return { ok: true, username: who, verification: kept.record,
               message: 'An identity verification under ' +
                        verification.trust_framework + ' is recorded for ' +
                        who + ', covering ' +
                        Object.keys(kept.record.claims).join(', ') + '. A ' +
                        'client asking for verified_claims is answered ' +
                        'from it while the entry still holds those values.' };
    }

    if (action === 'remove-verification') {
      const { identityAssurance } = this.deps;
      const id = String(body.id || '').trim();
      const gone = identityAssurance.remove(who, id);
      audited('admin.ida.removed',
              (gone.ok ? 'removed' : 'could not remove') + ' identity ' +
              'verification ' + id + ' of ' + who,
              { id: id, errors: gone.ok ? undefined : [gone.error] },
              gone.ok ? 'success' : 'failure');
      if (!gone.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "remove-verification was refused.");
        return this.refusedBy('STS-ADMIN-0808',
                              { ok: false, errors: [gone.error] });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "remove-verification.");
      return { ok: true, username: who, removed: id,
               message: 'Identity verification ' + id + ' of ' + who +
                        ' is removed; nothing is released from it any ' +
                        'more.' };
    }

    if (action === 'answer-ciba-request') {
      const { ciba, mode } = this.deps;
      if (!mode.opensTestControls()) {
        log.debug("Leaving AdminActions.credentialAdminAction(). CIBA's " +
                  "test control is development-only.");
        return this.refused('STS-ADMIN-0812', { ok: false, errors: [
          'answer-ciba-request is a development-only test control and is ' +
          'refused in product mode: only the person answers a sign-in ' +
          'request, on /portal/ciba.'] });
      }
      const approve = body.approve === true || String(body.approve) === 'true';
      // The answer is claimed once across the cluster first (#2845), so it
      // is a promise, answered as the other asynchronous acts here are.
      const asked = ciba.answer(String(body.id || ''), who, approve,
        { acr: String(body.acr || ''), amr: ['user'],
          authTime: Math.floor(Date.now() / 1000) });
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "answer-ciba-request, asked.");
      return asked.then((answered) => {
        audited('admin.ciba.answered', (answered.ok ? '' : 'could not ') +
                (approve ? 'approve' : 'deny') + ' a CIBA request for ' +
                who + ' (test control)', { errors: answered.ok ? undefined :
                                           [answered.why] },
                answered.ok ? 'success' : 'failure');
        if (!answered.ok) {
          log.debug("AdminActions.credentialAdminAction(): " +
                    "answer-ciba-request was refused.");
          return this.refusedBy('STS-ADMIN-0813',
                                { ok: false, errors: [answered.why] });
        }
        ciba.notifyAnswered(answered.record).catch(function (e) {
          log.debug("Caught in AdminActions.credentialAdminAction(): " +
                    ((e && e.message) || e));
        });
        return { ok: true, username: who, state: answered.record.state,
                 message: 'The request is ' + answered.record.state + '.' };
      });
    }

    if (action === 'remove-device') {
      const { devices } = this.deps;
      const id = String(body.id || '').trim();
      // The person's own device, removed BY AN ADMINISTRATOR: the owner
      // check is `who`'s, and CAEP's initiating_entity is `admin` (#164).
      const gone = devices.remove(id, who, undefined,
                                  { initiatingEntity: 'admin' });
      audited('admin.device.removed',
              (gone.ok ? 'removed' : 'could not remove') + ' device ' + id +
              ' of ' + who,
              { id: id, errors: gone.ok ? undefined : [gone.error] },
              gone.ok ? 'success' : 'failure');
      if (!gone.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "remove-device was refused.");
        return this.refusedBy('STS-ADMIN-0811',
                              { ok: false, errors: [gone.error] });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "remove-device.");
      return { ok: true, username: who, removed: id,
               message: 'Device ' + id + ' of ' + who + ' is removed, with ' +
                        'its Native SSO secret; the apps on it sign in ' +
                        'again.' };
    }

    if (action === 'enrol-self-issued-subject' ||
        action === 'remove-self-issued-subject') {
      const { siop } = this.deps;
      const self = this;
      const enrolling = action === 'enrol-self-issued-subject';
      const subject = String(body.subject || '').trim();
      const answer = function (done) {
        log.debug("Entering answer(). " + action);
        audited(enrolling ? 'admin.siop.enrolled' : 'admin.siop.removed',
                (done.ok ? '' : 'could not ') +
                (enrolling ? 'enrol ' : 'remove ') + 'the self-issued ' +
                'subject ' + subject + (enrolling ? ' for ' : ' of ') + who +
                (enrolling ? ' by value (unproven)' : ''),
                { subject: subject, proof: enrolling ? 'admin' : undefined,
                  pinnedKeys: done.ok && done.enrolled &&
                    done.enrolled.pinnedKeys
                    ? done.enrolled.pinnedKeys.join(' ') : undefined,
                  errors: done.ok ? undefined : [done.error] },
                done.ok ? 'success' : 'failure');
        if (!done.ok) {
          log.debug("Leaving answer(). " + action + " was refused.");
          return self.refusedBy(done.code || (enrolling ? 'STS-ADMIN-0809'
                                                        : 'STS-ADMIN-0810'),
                                { ok: false, errors: [done.error] });
        }
        log.debug("Leaving answer(). " + action + ".");
        return enrolling
          ? { ok: true, username: who, enrolled: done.enrolled,
              message: done.enrolled.subject + ' is enrolled for ' + who +
                       ': a self-issued ID Token (SIOPv2) signed by that ' +
                       'key now signs them in.' +
                       (done.enrolled.pinnedKeys
                         ? ' Its document\'s authentication keys are ' +
                           'pinned; a key it names later signs nobody in ' +
                           'until the person proves it.' : '') }
          : { ok: true, username: who, removed: done.removed,
              message: done.removed + ' no longer signs ' + who + ' in.' };
      };
      // AN ENROLMENT ANSWERS LATER (#693): a did:web's document is fetched
      // to pin its keys (`siop.enrolByValue()`), so the act is a promise,
      // which `/admin-api`'s users handler waits for. It never rejects.
      if (enrolling) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                  ", answered when the enrolment settles.");
        return siop.enrolByValue(who, subject, body.label, ctx.actor)
          .then(answer);
      }
      // A DID THIS REALM PUBLISHED FOR THEM (#1291) is DEACTIVATED, never
      // just removed from the list: its address is kept and answers 410,
      // and the subject goes with it — `deactivate-published-did`'s act.
      const personDid = require('../oid4vc/person_did');
      if (personDid.isHosted(siop.normalise(subject))) {
        const done = personDid.deactivate(who, siop.normalise(subject),
                                          ctx.actor, 'admin');
        log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                  ", a published DID deactivated.");
        return answer(done.ok ? { ok: true, removed: done.record.did }
                              : { ok: false, code: done.code,
                                  error: done.error });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                ".");
      return answer(siop.remove(who, subject, ctx.actor));
    }

    if (action === 'deactivate-published-did') {
      // LAZILY: `person_did.ts` is built with the verifiable credentials
      // family, and this module is the console's.
      const personDid = require('../oid4vc/person_did');
      const asked = String(body.did == null ? '' : body.did).trim();
      if (!asked) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                  " named no DID.");
        return this.refusedBy('STS-VC-0172', { ok: false, errors: [
          'Which published DID? Send `did`: the DID, or its random id, as ' +
          'GET /admin-api/users/published-dids lists it.'] });
      }
      const done = personDid.deactivate(who, asked, ctx.actor, 'admin');
      if (!done.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                  " was refused.");
        // error-code: none — the library decided the code, on done.code
        return this.refusedBy(done.code, { ok: false, errors: [done.error] });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                ".");
      return { ok: true, username: who, deactivated: done.record.did,
               message: done.record.did + ' is deactivated: its address ' +
                        'answers 410 Gone, its history stays resolvable, ' +
                        'and it no longer signs ' + who + ' in.' };
    }

    if (action === 'set-preferred-self-issued-subject') {
      const { siop } = this.deps;
      const subject = String(body.subject == null ? '' : body.subject).trim();
      const done = siop.setPreferred(who, subject);
      audited('admin.siop.preferred',
              (done.ok ? '' : 'could not ') +
              (subject ? 'mark ' + subject + ' as ' + who + '\'s preferred ' +
                         'DID' : 'clear ' + who + '\'s preferred DID'),
              { subject: subject || undefined,
                was: done.ok ? (done.was || undefined) : undefined,
                errors: done.ok ? undefined : [done.error] },
              done.ok ? 'success' : 'failure');
      if (!done.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                  " was refused.");
        return this.refusedBy('STS-ADMIN-0872',
                              { ok: false, errors: [done.error] });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " + action +
                ".");
      return { ok: true, username: who, preferred: done.preferred,
               message: done.preferred
                 ? done.preferred + ' is ' + who + '\'s preferred DID: a ' +
                   'client allowed the did scope, and consented to, is told ' +
                   'it as the did claim where oauth2.didClaim is on.'
                 : who + ' has no preferred DID; the did claim is released ' +
                   'to nobody.' };
    }

    if (action === 'set-service-account') {
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "set-service-account.");
      return this.serviceAccountAction(who, body, ctx, audited);
    }

    if (action === 'set-service-account-destination') {
      const { serviceAccounts } = this.deps;
      const destination = String(body.destination == null ? ''
                                                         : body.destination)
        .trim();
      const secretName = String(body.secretName == null ? ''
                                                       : body.secretName)
        .trim();
      const result: any = serviceAccounts.setDestination(who, destination,
                                                         secretName);
      audited('admin.service-account.destination-set',
              (result.ok ? '' : 'could not ') +
              (destination ? 'set ' + who + '\'s push destination to ' +
                destination : 'clear ' + who + '\'s push destination'),
              { destination: destination, secretName: secretName,
                errors: result.ok ? undefined : (result.errors || []) },
              result.ok ? 'success' : 'failure');
      if (!result.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "Destination refused.");
        return this.refusedBy('STS-SVCACCT-0027', result);
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "Destination set.");
      return { ok: true, username: who, account: result.account,
               changed: !!result.changed,
               message: destination
                 ? who + '\'s rotated password is pushed to ' + destination +
                   ', secret "' + secretName + '".'
                 : who + ' has no push destination now; its password is ' +
                   'not rotated.' };
    }

    if (action === 'add-service-account-owner' ||
        action === 'remove-service-account-owner') {
      const { serviceAccounts } = this.deps;
      const adding = action === 'add-service-account-owner';
      const owner = String(body.owner == null ? '' : body.owner).trim();
      const caller = { caller: CallerIdentity.nameHere(ctx.admin) };
      const result: any = adding
        ? serviceAccounts.addOwner(who, owner, caller)
        : serviceAccounts.removeOwner(who, owner, caller);
      audited(adding ? 'admin.service-account.owner-added'
                     : 'admin.service-account.owner-removed',
              (result.ok ? '' : 'could not ') +
              (adding ? 'add ' + owner + ' to ' : 'take ' + owner +
                ' off ') + who + '\'s owners',
              { owner: owner,
                errors: result.ok ? undefined : (result.errors || []) },
              result.ok ? 'success' : 'failure');
      if (!result.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). Owner " +
                  "refused.");
        return this.refusedBy('STS-SVCACCT-0027', result);
      }
      const named = ((result.account && result.account.owners) || [])
        .filter(function (one) {
          return one.dn.toLowerCase() === owner.toLowerCase() ||
                 String(one.name).toLowerCase() === owner.toLowerCase();
        })[0];
      log.debug("Leaving AdminActions.credentialAdminAction(). Owner " +
                (adding ? 'added.' : 'removed.'));
      return { ok: true, username: who, account: result.account,
               changed: !!result.changed,
               message: adding
                 ? (result.changed
                   ? (named ? named.name || named.dn : owner) +
                     ' is now an owner of ' + who + '.'
                   : (named ? named.name || named.dn : owner) +
                     ' was already an owner of ' + who + '.')
                 : owner + ' is no longer an owner of ' + who + '.' };
    }

    if (action === 'rotate-password') {
      const { serviceAccountRotation } = this.deps;
      const queued = serviceAccountRotation.requestRotation(
        realms.currentId(), who,
        { requestedBy: ctx.actor, via: ctx.via, channel: ctx.via });
      audited('admin.service-account.rotate',
              (queued.ok ? 'queued' : 'could not queue') + ' a rotation of ' +
              'the password of ' + who,
              { runId: queued.runId || null,
                errors: queued.ok ? undefined : [queued.why] },
              queued.ok ? 'success' : 'failure');
      if (!queued.ok) {
        log.debug("Leaving AdminActions.credentialAdminAction(). " +
                  "rotate-password was refused.");
        return this.refusedBy(queued.errorCode || 'STS-SVCACCT-0040',
                              { ok: false, errors: [queued.why] });
      }
      log.debug("Leaving AdminActions.credentialAdminAction(). " +
                "rotate-password.");
      return { ok: true, username: who, runId: queued.runId,
               alreadyQueued: queued.alreadyQueued,
               message: 'A rotation of ' + who + '\'s password is queued ' +
                        '(run ' + queued.runId + '): the new password is ' +
                        'pushed to its destination first and committed ' +
                        'after. Monitoring → Scheduler shows the run.' };
    }

    // require-mfa and stop-requiring-mfa
    const wanted = action === 'require-mfa';
    const result = credentials.setMfaRequired(who, wanted);
    audited(wanted ? 'admin.mfa.required' : 'admin.mfa.unrequired',
            (result.ok ? '' : 'could not ') +
            (wanted ? 'required a second factor of ' : 'stopped requiring a ' +
                      'second factor of ') + who, {
              errors: result.ok ? undefined : (result.errors || []) },
            result.ok ? 'success' : 'failure');
    if (!result.ok) {
      log.debug("Leaving AdminActions.credentialAdminAction(). The " +
                "requirement was refused.");
      return this.refusedBy('STS-ADMIN-0785', result);
    }
    const mech = credentials.mechanismsFor(who);
    log.debug("Leaving AdminActions.credentialAdminAction(). " + action + ".");
    return { ok: true, username: who, required: wanted,
             requirement: mech.mfaRequirement,
             message: wanted
               ? 'A second factor is now required of ' + who + '. ' +
                 (mech.mfaRequired
                   ? 'They already hold one, so nothing changes at their ' +
                     'next sign-in.'
                   : 'They hold none, so their next sign-in at the sign-in ' +
                     'screen asks them to enrol an authenticator app or a ' +
                     'security key before it continues.')
               : 'A second factor is no longer required of ' + who + ' on ' +
                 'their account.' + (mech.mfaRequirement.byRealm
                   ? ' The REALM still requires one (the authentication ' +
                     'policy).' : '')
    };
  }

  // ---------------------------------------------------------------------------
  // A SERVICE ACCOUNT (#221): the flag, its owner and its push destination,
  // set. It is never cleared (rcbj, 2026-11-15): `set()` refuses
  // `serviceAccount` false on a service account, an owner list left empty
  // and the caller taking themselves off, so a refusal of those is audited
  // here like any other. The checks are `service_accounts.set()`'s; this
  // audits, and where the realm keeps service accounts out of every browser
  // it ends the sessions a person who has just become one still holds — the
  // policy would refuse them at the next sign-in, and a session already open
  // is the same browser.
  //
  // AND IT CLEARS A PENDING `pwdReset` (#2236, rcbj, 2026-11-25). A service
  // account's password is a program's, machine-managed and rotated, which is
  // why a typed one is never made temporary for it
  // (`typedPasswordIsTemporary()`). An account that was an ordinary person
  // when its password was typed still carries the flag, and a program has
  // no sign-in screen to clear it at: every door it uses would refuse its
  // right password (STS-AUTHN-0142). So becoming a service account clears
  // it, and the audit row says so (`passwordResetCleared`).
  // ---------------------------------------------------------------------------
  private serviceAccountAction(who, body, ctx, audited) {
    const { log, serviceAccounts, serviceAccountPolicy, credentials } =
      this.deps;
    log.debug("Entering AdminActions.serviceAccountAction().");
    const wanted = body.serviceAccount === undefined ? true
      : this.truthy(body.serviceAccount);
    const result = serviceAccounts.set(who, {
      serviceAccount: wanted,
      owners: body.owners,
      destination: body.destination,
      secretName: body.secretName
    }, { caller: CallerIdentity.nameHere(ctx.admin) });
    const ownersOf = function (account) {
      log.debug("Entering ownersOf().");
      log.debug("Leaving ownersOf().");
      return ((account && account.owners) || []).map(function (one) {
        return one.dn;
      });
    };
    // A PENDING CHANGE, CLEARED (#2236): see the header above.
    let resetCleared: boolean | undefined;
    if (wanted && result.ok) {
      const account = String((result as any).username || who);
      if (credentials.passwordResetRequired(account)) {
        resetCleared = credentials.setPasswordResetRequired(account, false);
        log.info('admin: ' + account + ' became a service account, so the ' +
                 'change of password it owed was ' +
                 (resetCleared ? 'cleared' : 'NOT cleared (the write ' +
                                 'failed, STS-AUTHN-0143)') + '.');
      }
    }
    audited(wanted ? 'admin.service-account.set'
                   : 'admin.service-account.cleared',
            (result.ok ? '' : 'could not ') +
            (wanted ? 'make ' + who + ' a service account'
                    : 'make ' + who + ' an ordinary person again'),
            { owners: result.ok ? ownersOf((result as any).account)
                                : [].concat(body.owners == null ? []
                                                               : body.owners)
                                    .map(String),
              destination: String(body.destination || ''),
              secretName: String(body.secretName || ''),
              passwordResetCleared: resetCleared,
              errors: result.ok ? undefined
                : ((result as any).errors || []) },
            result.ok ? 'success' : 'failure');
    if (!result.ok) {
      log.debug("Leaving AdminActions.serviceAccountAction(). Refused.");
      return this.refusedBy('STS-SVCACCT-0027', result);
    }
    const done = result as any;
    let signedOut = null;
    // ITS OWN PROFILE (#1240), the one the account names.
    if (wanted && done.changed &&
        !serviceAccountPolicy.allowsDoor('browser',
          serviceAccountPolicy.profileFor(done.username || who))) {
      signedOut = this.signOutEverywhere(who, ctx,
                                         'becoming a service account');
    }
    log.debug("Leaving AdminActions.serviceAccountAction().");
    return { ok: true, username: done.username || who,
             serviceAccount: wanted, account: done.account,
             signedOut: signedOut,
             message: wanted
               ? who + ' is ' + (done.changed ? 'now' : 'still') + ' a ' +
                 'service account' + (ownersOf(done.account).length
                   ? ', owned by ' + ownersOf(done.account).join('; ')
                   : '') + '.' +
                 (signedOut ? ' This realm refuses a service account every ' +
                   'browser sign-in, so their sessions were ended.' : '')
               : who + ' is an ordinary person' +
                 (done.changed ? ' again' : '') + '; the owner, the push ' +
                 'destination and the rotation state are gone from the ' +
                 'entry.' };
  }

  // ---------------------------------------------------------------------------
  // LINK OR UNLINK A PARTNER'S SUBJECT AND A PERSON (#109, 2026-09-22) — the
  // console's person page and `POST /admin-api/users/federation-link` and
  // `/federation-unlink`. What a link may be is
  // `federation/federation_links.ts`'s `resolveRequest()`, which SCIM asks
  // too; the refusal of one person's link on another is the directory's. An
  // UNLINK ends the sessions that partner signed the person in to — through
  // the directory, which hands every removal on whichever door made it.
  //
  // `relationship`, `subject` and optionally `issuer` (the relationship's
  // fedPeer when omitted) name a link; an unlink may name the stored value
  // instead, as `link`, which is how the console's Remove button posts.
  // ---------------------------------------------------------------------------
  private federationLinkAction(action, body, ctx) {
    const { log, federation, fedLinks, auditLog, errorCodes } = this.deps;
    log.debug("Entering AdminActions.federationLinkAction(). " + action);
    const add = action === 'federation-link';
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.federationLinkAction(). Nobody.");
      return this.refused('STS-FED-0104', { ok: false, errors: ['Name the ' +
        'person in `user`.'] });
    }
    let value = '';
    if (!add && String(body.link || '')) {
      value = String(body.link);
    } else {
      const resolved = fedLinks.resolveRequest({
        relationship: body.relationship, issuer: body.issuer,
        subject: body.subject });
      if (!resolved.ok) {
        log.debug("Leaving AdminActions.federationLinkAction(). " +
                  resolved.code);
        return this.refused(resolved.code, { ok: false,
                                             errors: [resolved.why] });
      }
      value = resolved.value;
    }
    const written = federation.writeFederationLink(who, value, add,
                                                   { via: ctx.via });
    if (!written.ok) {
      log.debug("Leaving AdminActions.federationLinkAction(). The " +
                "directory refused.");
      return this.refused(errorCodes.codeOf(written) || 'STS-FED-0109',
                          { ok: false, errors: written.errors ||
                            ['The directory would not write the link.'] });
    }
    const parsed = fedLinks.parse(value) || {};
    auditLog.record({
      category: 'admin', action: add ? 'federation.link.add' :
                                       'federation.link.remove',
      actor: ctx.actor, target: written.username, outcome: 'success',
      summary: written.username + ' was ' + (add ? 'linked to' :
                                             'unlinked from') +
               ' the subject ' + parsed.subject + ' of ' + parsed.issuer +
               ' through ' + parsed.relationship + ' (' + ctx.via + ')' +
               (written.changed ? '' : '; it already was'),
      detail: { username: written.username, via: ctx.via,
                relationship: String(parsed.relationship || ''),
                issuer: String(parsed.issuer || ''),
                subject: String(parsed.subject || ''),
                changed: written.changed ? 'yes' : 'no' }
    });
    log.debug("Leaving AdminActions.federationLinkAction(). " +
              (written.changed ? 'Changed.' : 'Unchanged.'));
    return { ok: true, username: written.username, link: value,
             changed: !!written.changed, links: written.links || [],
             message: add
               ? (written.changed
                   ? written.username + ' is linked to ' + parsed.subject +
                     ' at ' + parsed.issuer + ': that partner, through ' +
                     parsed.relationship + ', now signs them in.'
                   : written.username + ' already carried that link.')
               : written.username + ' is no longer linked to ' +
                 parsed.subject + ' at ' + parsed.issuer + '. The next ' +
                 'sign-in through ' + parsed.relationship + ' does not ' +
                 'find them, and every session that partner signed them in ' +
                 'to is being ended.' };
  }

  // WHAT THE ADMINISTRATOR DID TO PROVE WHO THIS IS (#1504, ASVS 5.0.0
  // 6.4.4). A factor is cleared for somebody who has lost it, and that request
  // is how an account is taken over, so product mode refuses to clear one until
  // the administrator has said how the person's identity was verified.
  private evidenceRefusal(body: any): any {
    const { log } = this.deps;
    log.debug("Entering AdminActions.evidenceRefusal().");
    if (!require('../common/mode').requiresEvidenceToClearFactor() ||
        this.evidenceOf(body).length >= MIN_EVIDENCE_LENGTH) {
      log.debug("Leaving AdminActions.evidenceRefusal(). Nothing owed.");
      return null;
    }
    log.debug("Leaving AdminActions.evidenceRefusal(). Refused.");
    return this.refused('STS-ADMIN-0916', { ok: false, errors: ['Say in ' +
      '`evidence` how this person\'s identity was verified, in at least ' +
      MIN_EVIDENCE_LENGTH + ' characters. It is recorded in the audit log.'] });
  }

  // The evidence as given, bounded because it goes on an audit row.
  private evidenceOf(body: any): string {
    const { log } = this.deps;
    log.debug("Entering AdminActions.evidenceOf().");
    log.debug("Leaving AdminActions.evidenceOf().");
    return String((body && body.evidence) || '').trim().slice(0, 500);
  }

  // The evidence as the end of a sentence, for a module that writes its own row.
  private evidenceNote(body: any): string {
    const { log } = this.deps;
    log.debug("Entering AdminActions.evidenceNote().");
    const evidence = this.evidenceOf(body);
    log.debug("Leaving AdminActions.evidenceNote().");
    return evidence ? '; identity verified by: ' + evidence : '';
  }

  // ---------------------------------------------------------------------------
  // A PERSON DELETED BY AN ADMINISTRATOR (rcbj, 2026-11-16: "Add a user
  // delete endpoint to the admin api"). `POST /admin-api/users/delete` and
  // the Delete control on the person's console page.
  //
  // **ONE DELETE.** The entry goes through the directory's `deletePerson()`,
  // the function SCIM's `DELETE /Users/{id}` calls, which takes the same
  // `removePersonEntry()` path an LDAP delete takes: the entry and its
  // indexes, the passkey report, every group and role that named it
  // (#1612/#1613), every owner list (a service account's last owner handed
  // to the realm's Admin Write group), the profile photo, the account
  // observers (RISC `account-purged`, OpenID Provider Commands), and — after
  // the answer — everything the person held ended as a disable ends it
  // (`account_state.ts`, #241). The bootstrap administrator (STS-LDAP-0077)
  // and an entry with children (STS-LDAP-0014) are refused there, for every
  // door. Nothing here deletes anything itself.
  //
  // **TWO REFUSALS ARE THIS DOOR'S OWN**, because they are about the
  // ADMINISTRATOR rather than the entry, and SCIM and LDAP have no console
  // in front of them to protect: the person whose token this is may not
  // delete their own entry (STS-ADMIN-0943), and nobody may delete the last
  // person a console role's roster lists for Admin Write or the Security
  // Administrator (STS-ADMIN-0944) — nobody would be left to grant the role
  // again. Neither is an authorization decision (the access-control policy
  // has made that before this runs, the Security Administrator's `holder`
  // kind among it, `common/security_operations.ts`): each is about the state
  // the act would leave, as the bootstrap administrator's rule is.
  // ---------------------------------------------------------------------------
  private deletePersonAction(body: any, ctx: any) {
    const { log, auditLog, errorCodes } = this.deps;
    log.debug("Entering AdminActions.deletePersonAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.deletePersonAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
          'the person in `user`.'] });
    }
    const audit = function (outcome, summary, code, dn) {
      auditLog.record({ category: 'directory', action: 'user.delete',
        actor: ctx.actor, target: dn || who, outcome: outcome,
        errorCode: code || '', protocol: 'Management API',
        channel: ctx.via === 'api' ? 'http' : 'internal',
        summary: summary, detail: { username: who, via: ctx.via } });
    };
    const ldap = require('../ldap/ldap_server');
    const located = ldap.locateEntry(who);
    const stored = located && located.stored;
    if (!stored || !ldap.isPersonEntry(stored)) {
      audit('refused', 'nobody called ' + who + ' was here to delete',
            'STS-LDAP-0013', '');
      log.debug("Leaving AdminActions.deletePersonAction(). Nobody.");
      return this.refused('STS-LDAP-0013', { ok: false, errors: ['Nobody ' +
        'called "' + who + '" is in this realm\'s directory, so nothing ' +
        'was deleted.'] });
    }
    const dn = String(stored.dn);
    const attrs = stored.attributes || {};
    const username = String([].concat(attrs.uid || [])[0] || who);
    // Any entry's UUID is DirectoryEntry's (#1579).
    const uuid = DomainMap.fieldOf('DirectoryEntry', 'entryUuid', attrs);
    const subject = uuid ? 'urn:uuid:' + String(uuid).toLowerCase() : '';
    // NOT THE PERSON THE CALLER MEANT (ASVS 5.0.0 14.2.7): a caller that
    // named a subject is refused, and nothing is deleted, when the entry
    // the name finds now is somebody else.
    if (ctx.expectSubject &&
        ctx.expectSubject.toLowerCase() !== subject.toLowerCase()) {
      audit('refused', who + ' is no longer the person ' +
            ctx.expectSubject + ' the delete was meant for',
            'STS-RETAIN-0009', dn);
      log.debug("Leaving AdminActions.deletePersonAction(). Another " +
                "person.");
      return this.refused('STS-RETAIN-0009', { ok: false, errors: ['"' +
        who + '" is not the person this delete was meant for, so nothing ' +
        'was deleted.'] });
    }
    // THE BOOTSTRAP ADMINISTRATOR is refused by `deletePerson()` below, for
    // every door, and that refusal is the one it meets here too: it holds
    // console roles, and would otherwise be told it is the last holder.
    const seeded = ldap.isBootstrapAdministratorEntry(stored);
    // THEMSELVES: the token's person, in the realm the token was issued in.
    const admin = ctx.admin;
    const sameRealm = CallerIdentity.isHere(admin);
    if (!seeded && sameRealm &&
        ((subject && String(admin.sub || '').toLowerCase() === subject) ||
         String(admin.username || '').toLowerCase() ===
           username.toLowerCase())) {
      audit('refused', ctx.actor + ' tried to delete their own entry',
            'STS-ADMIN-0943', dn);
      log.debug("Leaving AdminActions.deletePersonAction(). Themselves.");
      return this.refused('STS-ADMIN-0943', { ok: false, errors: ['You ' +
        'cannot delete your own entry: ask another administrator.'] });
    }
    const last = seeded ? '' : this.lastRoleHolder(username, dn);
    if (last) {
      audit('refused', username + ' is the last person holding ' + last,
            'STS-ADMIN-0944', dn);
      log.debug("Leaving AdminActions.deletePersonAction(). The last " +
                "holder.");
      return this.refused('STS-ADMIN-0944', { ok: false, errors: ['"' +
        username + '" is the last person holding ' + last + ' in this ' +
        'realm, and nobody would be left to grant it. Grant it to ' +
        'somebody else first.'] });
    }
    // `job`: `common/account_review.ts`'s optional delete of a dormant or
    // disabled account (ASVS 5.0.0 14.2.7), which comes through this door
    // so every refusal and clean-up here is its too.
    const removed = ldap.deletePerson(dn, { door: ctx.via === 'api'
      ? 'POST /admin-api/users/delete'
      : (ctx.via === 'job' ? 'a scheduler job' : 'the admin console') });
    if (!removed || !removed.ok) {
      const code = errorCodes.codeOf(removed) || 'STS-LDAP-0013';
      const reason = String((removed && removed.reason) || '');
      audit('refused', username + ' was not deleted (' + reason + ')', code,
            dn);
      log.debug("Leaving AdminActions.deletePersonAction(). Refused: " +
                reason);
      return this.refused(code, { ok: false, errors: [reason === 'protected'
        ? '"' + username + '" is this realm\'s bootstrap administrator, ' +
          'which no door may delete.'
        : (reason === 'notLeaf'
          ? 'The entry ' + dn + ' has entries beneath it, and this ' +
            'directory deletes only a leaf (RFC 4511 section 4.8). Delete ' +
            'what is under it first.'
          : 'Nobody called "' + who + '" is in this realm\'s directory, ' +
            'so nothing was deleted.')] });
    }
    audit('success', (ctx.actor || 'an unnamed caller') + ' deleted ' + dn,
          '', dn);
    log.info('admin: ' + (ctx.actor || 'an unnamed caller') + ' (' +
             ctx.via + ') deleted ' + dn + '.');
    log.debug("Leaving AdminActions.deletePersonAction(). Deleted.");
    return { ok: true, changed: true, username: username, dn: dn,
             message: '"' + username + '" was deleted. Every group and role ' +
                      'that named them has let them go, and everything ' +
                      'they held — sessions, tokens, codes, connections — ' +
                      'is being ended. Somebody made again under the name ' +
                      'starts with nothing.' };
  }

  // The console role a person is the last roster member of, as its label,
  // or '' (STS-ADMIN-0944). Admin Write and the Security Administrator only:
  // each can grant its role again, and Admin Read implies neither. A member
  // counts when the roster resolves them to an entry that is there
  // (`present`), by the group's own list or by their own `memberOf`.
  private lastRoleHolder(username: string, dn: string): string {
    const { log, rbac, realms } = this.deps;
    log.debug("Entering AdminActions.lastRoleHolder().");
    if (!rbac.available()) {
      log.debug("Leaving AdminActions.lastRoleHolder(). No roster.");
      return '';
    }
    const ldap = require('../ldap/ldap_server');
    const mine = ldap.normalizeDn(dn);
    // The roster of the realm this act is in, named rather than inherited.
    const realm = realms.currentId();
    const held = (rbac.rolesOf(username, realm).groups || []).map(function (
        one) {
      return String(one.role);
    });
    const last = ['write', 'security'].filter(function (id) {
      if (held.indexOf(id) < 0) {
        return false;
      }
      const roster = rbac.rosterFor(id, realm) || { members: [] };
      return !(roster.members || []).some(function (member) {
        return member.present && member.dn &&
               ldap.normalizeDn(member.dn) !== mine;
      });
    })[0];
    log.debug("Leaving AdminActions.lastRoleHolder(). " + (last || 'none'));
    return last ? (rbac.roleFor(last) || { label: last }).label : '';
  }

  // ---------------------------------------------------------------------------
  // A PASSWORD AN ADMINISTRATOR TYPED IS TEMPORARY (#2160, ASVS 5.0.0 6.4.6;
  // rcbj, 2026-11-24). The administrator knows it, so it must be changed at
  // the person's next sign-in, as a generated one already must (#1446). Two
  // exceptions:
  //
  //   * DEVELOPMENT MODE (`mode.verifiesCredentials()`): no door checks a
  //     password there, so a password the administrator knows opens nothing
  //     that any other password would not. `create`'s generated password
  //     has the same exception, for the same reason.
  //   * A SERVICE ACCOUNT (common/CLAUDE.md 3cd): its password is a
  //     program's, machine-managed and rotated, and a program has no sign-in
  //     screen to change it at. `pwdReset` would only make every door it
  //     uses refuse it (STS-AUTHN-0142).
  //
  // `set-password` and `create` ask it here, and the LDAP doors ask the same
  // question in `ldap/ldap_server.js` (`adminWrittenPasswordIsTemporary()`).
  // `reset-keytab` does not ask it, and says why.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a password an administrator typed for this person must be
   * changed at their next sign-in.
   *
   * @param who - the person's username
   * @returns true in product mode for anybody but a service account
   */
  typedPasswordIsTemporary(who: string): boolean {
    const { log, serviceAccounts } = this.deps;
    log.debug("Entering AdminActions.typedPasswordIsTemporary().");
    if (!mode.verifiesCredentials()) {
      log.debug("Leaving AdminActions.typedPasswordIsTemporary(). " +
                "Development checks no password.");
      return false;
    }
    let service = false;
    try {
      service = serviceAccounts.isServiceAccountName(who) === true;
    } catch (e) {
      log.debug("Caught in AdminActions.typedPasswordIsTemporary(): " +
                ((e && e.message) || e));
      // Unreadable: treated as a person, the stricter reading.
      service = false;
    }
    log.debug("Leaving AdminActions.typedPasswordIsTemporary(). " +
              (service ? "A service account." : "Temporary."));
    return !service;
  }

  // AN ADMINISTRATOR UPGRADES A PERSON'S CLASSICAL PASSKEY (#939). The
  // assertion and ML-DSA registration both run in the operator's browser;
  // credentials.ts spends the proof before issuing the registration
  // challenge and preserves the old key until that registration verifies.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private passkeyUpgradeAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.passkeyUpgradeAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.passkeyUpgradeAction(). Refused, " +
                "STS-ADMIN-0518.");
      return this.refused('STS-ADMIN-0518', { ok: false,
        errors: ['Name the person whose passkey is being upgraded.'] });
    }
    const authn = require('../authn/authn');
    const webauthnPolicy = require('../authn/webauthn_policy');
    const passkeyPolicy = require('../common/passkey_policy');
    const rpId = ctx.base ? authn.rpIdOf(ctx.base) : '';
    const audit = function (name, outcome, detail) {
      auditLog.record({ category: 'authentication', action: name,
        actor: ctx.actor, target: who, outcome: outcome,
        summary: 'administrator ' + (outcome === 'success' ?
          'advanced' : 'could not advance') + ' a passkey upgrade for ' +
          who, detail: Object.assign({ username: who, via: ctx.via },
                                     detail || {}) });
    };
    if (action === 'cancel-passkey-upgrade') {
      const pending = credentials.pendingKeyUpgradeFor(who);
      if (!pending || (body.upgradeId &&
          String(body.upgradeId) !== String(pending.id))) {
        log.debug("Leaving AdminActions.passkeyUpgradeAction(). Refused, " +
                  "STS-AUTHN-0454.");
        return this.refused('STS-AUTHN-0454', { ok: false,
          errors: ['There is no matching passkey upgrade in progress.'] });
      }
      credentials.abandonKeyEnrolment(who);
      audit('admin.passkey.upgrade-cancelled', 'success', {});
      log.debug("Leaving AdminActions.passkeyUpgradeAction(). Done.");
      return { ok: true,
               message: 'The pending passkey upgrade was cancelled.' };
    }
    if (action === 'begin-passkey-upgrade') {
      const rpRefusal = ctx.base ? authn.rpIdProblem(ctx.base) : '';
      if (rpRefusal) {
        log.debug("Leaving AdminActions.passkeyUpgradeAction(). Refused, " +
                  "STS-AUTHN-0446.");
        return this.refused('STS-AUTHN-0446', { ok: false,
          errors: [rpRefusal] });
      }
      const begun = passkeyPolicy.withSelection(who, '', function () {
        return credentials.beginKeyUpgrade(who,
          String(body.credentialId || ''));
      });
      if (!begun.ok) {
        audit('admin.passkey.upgrade-refused', 'failure',
          { stage: 'begin', errors: begun.errors || [] });
        log.debug("Leaving AdminActions.passkeyUpgradeAction(). Refused, " +
                  "STS-AUTHN-0450.");
        return this.refusedBy('STS-AUTHN-0450', begun);
      }
      audit('admin.passkey.upgrade-started', 'success', {
        stage: 'begin', mode: begun.mode, lane: begun.lane,
        previousAlgorithm: begun.previousAlgorithm });
      // THE ONE BUILDER OF AN ASSERTION'S OPTIONS (#1955 P7): its user
      // verification, and the `appid` extension where the key upgraded is
      // a permitted legacy U2F key — the two members this answer carries.
      const proofOptions = webauthnPolicy.assertionOptions(rpId,
        credentials.keysOf(who).filter(function (one) {
          return String(one.credentialId) === String(begun.credentialId);
        }));
      log.debug("Leaving AdminActions.passkeyUpgradeAction(). Done.");
      return { ok: true, upgradeId: begun.upgradeId,
        ceremony: { challenge: begun.challenge, rpId: rpId,
          allow: begun.credentialId,
          options: Object.assign({ userVerification:
            proofOptions.userVerification },
            proofOptions.appid ? { appid: proofOptions.appid } : {}) } };
    }
    let posted: any = null;
    try {
      posted = typeof body.credential === 'string'
        ? JSON.parse(body.credential || 'null') : body.credential;
    } catch (e) {
      // A credential that is not JSON is carried on as none at all.
      this.deps.log.debug("Caught in AdminActions.passkeyUpgradeAction(): " +
        ((e && e.message) || e));
      posted = null;
    }
    const upgradeId = String(body.upgradeId || '');
    if (action === 'prove-passkey-upgrade') {
      const checked = passkeyPolicy.withSelection(who, '', function () {
        return credentials.proveKeyUpgrade(who, upgradeId, posted, {
          origin: authn.expectedOriginFor(ctx.base, posted || {}),
          rpId: rpId });
      });
      const self = this;
      log.debug("Leaving AdminActions.passkeyUpgradeAction(). Answers when " +
                "the promise settles.");
      return Promise.resolve(checked).then(function (proven) {
        if (!proven.ok) {
          audit('admin.passkey.upgrade-refused', 'failure',
            { stage: 'proof', errors: proven.errors || [] });
          return self.refusedBy('STS-AUTHN-0455', proven);
        }
        const options = passkeyPolicy.withSelection(who, '', function () {
          const pending = credentials.pendingKeyUpgradeFor(who);
          return webauthnPolicy.upgradeCreationOptions(rpId,
            pending ? pending.kind : '');
        });
        const display = passkeyPolicy.withSelection(who, '', function () {
          return passkeyPolicy.displayNameFor(who, who);
        });
        const user = credentials.laneUser(who, display, proven.lane);
        audit('admin.passkey.upgrade-proved', 'success',
          { stage: 'proof', lane: proven.lane });
        return { ok: true, ceremony: { challenge: proven.challenge,
          rpId: rpId, user: { id: proven.userHandle, name: user.name,
                              displayName: user.displayName },
          exclude: proven.exclude, options: options } };
      });
    }
    const self = this;
    const finishing = passkeyPolicy.withSelection(who, '', function () {
      return credentials.confirmKeyUpgrade(who, upgradeId, posted, {
        origin: authn.expectedOriginFor(ctx.base, posted || {}), rpId: rpId });
    });
    log.debug("Leaving AdminActions.passkeyUpgradeAction(). Answers when the " +
              "promise settles.");
    return Promise.resolve(finishing).then(function (done) {
      if (!done.ok) {
        audit('admin.passkey.upgrade-refused', 'failure',
          { stage: 'registration', errors: done.errors || [] });
        return self.refusedBy('STS-AUTHN-0458', done);
      }
      const enrolled = credentials.keysOf(who).filter(function (one) {
        return String(one.credentialId) === String(done.credentialId);
      })[0] || null;
      accountSignals.credentialChanged({ username: who,
        credentialType: accountSignals.keyCredentialType(enrolled),
        fido2Aaguid: String((enrolled && enrolled.aaguid) || ''),
        friendlyName: String((enrolled && enrolled.label) || ''),
        changeType: done.mode === 'replace' ? 'update' : 'create',
        initiatingEntity: 'admin', via: 'admin passkey upgrade',
        reasonAdmin: ctx.actor + ' upgraded a classical passkey for ' + who,
        reasonUser: 'An administrator upgraded one of your passkeys.' });
      audit('admin.passkey.upgraded', 'success', { stage: 'registration',
        mode: done.mode, lane: done.lane,
        previousAlgorithm: done.previousAlgorithm,
        algorithm: done.algorithm });
      return { ok: true, message: 'The passkey was upgraded.',
        credentialId: done.credentialId, mode: done.mode,
        previousAlgorithm: done.previousAlgorithm,
        algorithm: done.algorithm, lane: done.lane };
    });
  }

  // DISABLE OR ENABLE AN ACCOUNT (2026-09-17, #36 follow-up). One call into
  // `common/account_state.ts`, which writes the lock and — for a disable —
  // ends everything the person holds through the global logout, so the
  // console, the API and a SCIM `active: false` have the same consequence.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private accountDisabledAction(action, body, context, ctx) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.accountDisabledAction().");
    const { accountState } = this.deps;
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.accountDisabledAction(). No person " +
                "named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
          'the person in `user`.'] });
    }
    const riscReason = String(body.riscReason || '');
    if (riscReason && ['hijacking', 'bulk-account'].indexOf(riscReason) < 0) {
      log.debug("Leaving AdminActions.accountDisabledAction(). Not a RISC " +
                "reason.");
      return this.refused('STS-ADMIN-0794', { ok: false, errors: ['"' +
        riscReason + '" is not a reason RISC account-disabled carries; ' +
        'it is hijacking or bulk-account (RISC 1.0 section 2.2), or ' +
        'none.'] });
    }
    // ONE PERSON, NAMED ONCE (#3215): the lock and the sign-out are for the
    // same entry, and a principal of this realm's own Kerberos realm is the
    // person it signs in. A subject names an entry whatever it is called.
    const person = this.deps.stats.personKeyOf(who, { principal: true });
    const answer = accountState.setDisabled(person, action === 'disable', {
      actor: ctx.actor, via: ctx.via,
      reason: String(body.reason || ''),
      // RISC account-disabled's `reason` (#146): `hijacking` or
      // `bulk-account`, or nothing — never invented.
      riscReason: riscReason });
    if (!answer.ok) {
      log.debug("Leaving AdminActions.accountDisabledAction(). The " + action +
                " was refused.");
      return this.refused(errorCodes.codeOf(answer) || 'STS-ADMIN-0793',
                          { ok: false, errors: answer.errors ||
                            ['The account could not be ' + action + 'd.'] });
    }
    log.debug("Leaving AdminActions.accountDisabledAction(). " + action + "d " +
              who + ".");
    return { ok: true, username: person, disabled: answer.disabled,
             changed: answer.changed, ended: answer.ended || null,
             message: answer.message };
  }

  // ONE OF A PERSON'S ATTRIBUTES, SET, ADDED TO OR REMOVED FROM (#228).
  // `ldap/person_editor.ts` decides everything — which attributes, what a
  // value may be, the audit row — and the directory writes it; this names
  // the three actions and the person. The same three the application
  // editor offers, with `-attribute` on each because this resource's other
  // actions are verbs about the PERSON.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private personAttributeAction(action, body, context, ctx) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.personAttributeAction().");
    const { personEditor } = this.deps;
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.personAttributeAction(). No person " +
                "named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
          'the person in `user`.'] });
    }
    const result = personEditor.update(who, {
      attribute: body.attribute,
      mode: action.slice(0, action.indexOf('-')),
      value: body.value
    }, { actor: ctx.actor, via: ctx.via });
    log.debug("Leaving AdminActions.personAttributeAction(). " + action + " " +
              (result.ok ? "ok." : "refused."));
    return this.refusedBy('STS-ADMIN-0819', result);
  }

  // A MESSAGE-SIGNING CERTIFICATE (#521), issued to the person or revoked.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private personSigningCertificateAction(action, body, _context, _ctx) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.personSigningCertificateAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.personSigningCertificateAction(). No " +
                "person named.");
      return this.refused('STS-ADMIN-0518', { ok: false,
        errors: ['Name the person in `user`.'] });
    }
    if (!require('../ldap/ldap_server').storedCertificatesOf('person',
                                                             who)) {
      log.debug("Leaving AdminActions.personSigningCertificateAction(). No " +
                "entry.");
      return this.refused('STS-ADMIN-0905', { ok: false,
        errors: ['There is no person called "' + who + '" here, and ' +
                 'issuing a certificate creates nobody.'] });
    }
    log.debug("Leaving AdminActions.personSigningCertificateAction(). A " +
              "message-signing certificate.");
    return this.signingCertificateAction(action, 'person', who, body);
  }

  // A TLS CLIENT CERTIFICATE, issued to the person from this realm's CA
  // and mapped to them by the register. The subject is rebuilt from the
  // entry. The same two names an application already has; this branch is
  // the person's.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private personTlsCertificateAction(action, body, _context, _ctx) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.personTlsCertificateAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.personTlsCertificateAction(). No " +
                "person named.");
      return this.refused('STS-ADMIN-0939', { ok: false,
        errors: ['Name the person in `user`.'] });
    }
    if (!require('../ldap/ldap_server').storedCertificatesOf('person',
                                                             who)) {
      log.debug("Leaving AdminActions.personTlsCertificateAction(). No entry.");
      return this.refused('STS-ADMIN-0939', { ok: false,
        errors: ['There is no person called "' + who + '" here, and ' +
                 'issuing a certificate creates nobody.'] });
    }
    log.debug("Leaving AdminActions.personTlsCertificateAction(). A TLS " +
              "client certificate.");
    return this.tlsClientCertificateAction(action, who, body);
  }

  // ISSUE AN ACTIVATION LINK (2026-09-06). How somebody provisioned through
  // /admin-api, SCIM or an LDAP add comes to have a way in.
  //
  // **THE LINK IS RETURNED ONCE AND NEVER AGAIN**, like the bootstrap
  // password and a client secret, because what is stored is a hash — this
  // service cannot produce it a second time, only replace it. Issuing again
  // invalidates the previous one, which is also how a link that expired or
  // was never delivered is replaced.
  //
  // It is an ADMIN act rather than a self-service one, deliberately. Before
  // #63 there was no mail channel, and a self-service "send me a link" form
  // would have had to show the link on screen — handing any visitor an
  // activation link for any unactivated account, an account takeover with a
  // username as the only input. There is a mail channel now, and the
  // administrator may send the link through it (`deliver: "mail"`); an
  // unactivated account still has no self-service door, because until it
  // is activated nobody has proved the address on it is theirs.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private issueActivationAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.issueActivationAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.issueActivationAction(). No user " +
                "was named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
                                   'the person to issue an activation link ' +
                                        'for.'] });
    }
    const issued = credentials.issueActivation(who);
    if (!issued.ok) {
      log.debug("Leaving AdminActions.issueActivationAction(). The " +
                "activation link was refused.");
      return this.refusedBy('STS-ADMIN-0519', issued);
    }
    auditLog.record({
      category: 'authentication', action: 'activation.issued',
      actor: ctx.actor, target: who, outcome: 'success',
      summary: 'an activation link was issued for ' + who,
      detail: { expiresAt: issued.expiresAt }
    });
    const mailed = this.mailedLink('activation', who, issued.token, body,
                                   ctx.actor, 'the users page');
    // AN ACTIVATION LINK FOR SOMEBODY WHO ALREADY EXISTS SETS THEIR
    // CREDENTIALS (#235), as its peer issue-password-reset does, and says
    // the same two RISC events: recovery-activated and
    // account-credential-change-required. A person CREATED with an
    // activation link (the `create` action) is a new account and sends
    // nothing — RISC has no event for one appearing.
    accountSignals.credentialChangeRequired({ username: who,
      reasonAdmin: 'An administrator issued an activation link for ' +
                   who + '.' });
    accountSignals.recoveryActivated({ username: who,
      mailed: !!(mailed && mailed.ok),
      reasonAdmin: 'An administrator started account recovery for ' + who +
                   ' with an activation link.' });
    if (mailed && mailed.ok) {
      log.debug("Leaving AdminActions.issueActivationAction(). Mailed.");
      return { ok: true, username: who, expiresAt: issued.expiresAt,
               mailedTo: mailed.mailedTo,
               message: 'An activation link for ' + who + ', valid until ' +
                        issued.expiresAt + ', was MAILED to ' +
                        mailed.mailedTo + ' and is not shown here. Issuing ' +
                        'another invalidates it.' };
    }
    log.debug("Leaving AdminActions.issueActivationAction().");
    return { ok: true, username: who, expiresAt: issued.expiresAt,
             mailError: mailed ? (mailed.errors || []).join(' ') : undefined,
             // THE ONLY TIME THIS VALUE EXISTS OUTSIDE THE PERSON'S BROWSER.
             activationUrl: '/portal/activate?user=' +
                            encodeURIComponent(who) + '#token=' +
                            encodeURIComponent(issued.token),
             message: 'An activation link for ' + who + ' is valid until ' +
                      issued.expiresAt +
                      '. IT IS SHOWN ONCE — this service ' +
                      'stores only a hash and cannot produce it again. ' +
                      'Send it to them by whatever channel you already ' +
                      'use; anybody who has it can complete the account ' +
                      'setup, so treat it as the credential it is. Issuing ' +
                      'another invalidates this one.' };
  }

  // ---------------------------------------------------------------------
  // THE TWO SECOND-FACTOR REMOVALS (2026-09-10). THEY WERE `POST /admin/mfa`.
  //
  // They are here rather than on a resource of their own because the buttons
  // are here: the roster moved onto this page's columns and the per-person
  // detail onto this page's drill-down, and an action resource whose page no
  // longer exists is exactly the console/API drift rule 7 is written against.
  //
  // **THEY ARE NOT THE SAME ACT AND THE DIFFERENCE IS WHICH ONE CAN LOCK
  // SOMEBODY OUT.** Clearing an authenticator app cannot: a one-time code is
  // never a primary credential here, so it drops the account to one factor
  // and never to none. Removing a KEY can — it may be the only credential on
  // the account — which is why it goes through `credentials.removeKey()`
  // rather than a write of its own: that function is where the last-way-in
  // refusal lives, and an operator must not be able to do what the person
  // themselves is stopped from doing.
  //
  // **THERE IS NO ENROL OF AN AUTHENTICATOR APP BESIDE THEM AND THERE
  // CANNOT BE.** Enrolling one means being shown a shared secret, and an
  // administrative door that handed one out would mint a working second
  // factor for any account. A PASSKEY is the one exception since #945,
  // and it is not that door: the ceremony runs in the administrator's own
  // browser against an authenticator THEY hold and hand over, nothing
  // secret is shown, the passkey policy must allow it (`adminEnrolment`,
  // off by default), the key records who enrolled it and the person is
  // told — `begin-passkey-enrolment` below. The person's own authenticator
  // is still enrolled where the person is: `/portal`, or an activation
  // link, which is itself a credential.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private clearTotpAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.clearTotpAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.clearTotpAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false,
                                              errors: ['Name the ' +
                                   'person whose authenticator app is ' +
                                        'being cleared.'] });
    }
    const unproved = this.evidenceRefusal(body);
    if (unproved) {
      log.debug("Leaving AdminActions.clearTotpAction(). No evidence.");
      return unproved;
    }
    const result = credentials.removeTotp(who);
    // THE SESSIONS THE APP'S CODES SIGNED IN END (#722) — before the
    // audit row below, which counts them.
    const ended = result.ok
      ? this.endFactorSessions(who, { kind: 'totp' }, ctx,
                               'the authenticator app')
      : null;
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.totp.cleared',
      actor: ctx.actor, target: who, outcome: result.ok ? 'success' :
                                              'failure',
      summary: (result.ok ? 'cleared' : 'could not clear') +
               ' the authenticator app enrolment for ' + who,
      detail: { username: who, via: ctx.via,
                evidence: this.evidenceOf(body),
                sessionsEnded: ended ? ended.sessionsEnded : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    if (result.ok) {
      accountSignals.credentialChanged({ username: who,
        credentialType: accountSignals.TOTP_CREDENTIAL_TYPE,
        changeType: 'delete', via: ctx.via,
        reasonAdmin: 'An administrator cleared the authenticator app of ' +
                     who + '.',
        reasonUser: 'Your authenticator app was removed from your ' +
                    'account.' });
      log.info('admin: the authenticator app for "' + who +
               '" was cleared by ' +
               (ctx.actor || 'an unnamed caller') + ' (' + ctx.via + '). ' +
               'That account is down to one factor and they can enrol ' +
               'again from /portal/mfa.');
    }
    if (ended) {
      result.sessionsEnded = ended.sessionsEnded;
      result.message = 'The authenticator app of ' + who + ' is ' +
        'cleared.' + this.sessionsEndedSentence(ended);
    }
    log.debug("Leaving AdminActions.clearTotpAction(). clear-totp " +
              (result.ok ? "ok." : "refused."));
    return this.refusedBy('STS-ADMIN-0520', result);
  }

  // ---------------------------------------------------------------------
  // A ONE-TIME CODE TOKEN (HOTP, #1955 P4): `clear-totp`'s act for the
  // other kind of code, under the same evidence rule and with the same
  // session ending. A token imported from a vendor's file and lost with
  // its YubiKey is better reported lost (Directory → Hardware tokens),
  // which retires every credential on it; this clears the one.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private clearHotpAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.clearHotpAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.clearHotpAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false,
        errors: ['Name the person whose one-time code token is being ' +
                 'cleared.'] });
    }
    const unproved = this.evidenceRefusal(body);
    if (unproved) {
      log.debug("Leaving AdminActions.clearHotpAction(). No evidence.");
      return unproved;
    }
    const result = credentials.removeHotp(who);
    const ended = result.ok
      ? this.endFactorSessions(who, { kind: 'hotp' }, ctx,
                               'the one-time code token')
      : null;
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.hotp.cleared',
      actor: ctx.actor, target: who,
      outcome: result.ok ? 'success' : 'failure',
      summary: (result.ok ? 'cleared' : 'could not clear') +
               ' the one-time code token of ' + who,
      detail: { username: who, via: ctx.via,
                evidence: this.evidenceOf(body),
                sessionsEnded: ended ? ended.sessionsEnded : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    if (result.ok) {
      accountSignals.credentialChanged({ username: who,
        credentialType: accountSignals.HOTP_CREDENTIAL_TYPE,
        changeType: 'delete', via: ctx.via,
        reasonAdmin: 'An administrator cleared the one-time code token ' +
                     'of ' + who + '.',
        reasonUser: 'Your one-time code token was removed from your ' +
                    'account.' });
      log.info('admin: the one-time code token of "' + who + '" was ' +
               'cleared by ' + (ctx.actor || 'an unnamed caller') + ' (' +
               ctx.via + ').');
      result.sessionsEnded = ended ? ended.sessionsEnded : 0;
      result.message = 'The one-time code token of ' + who + ' is ' +
        'cleared.' + (ended ? this.sessionsEndedSentence(ended) : '');
    }
    log.debug("Leaving AdminActions.clearHotpAction(). clear-hotp " +
              (result.ok ? "ok." : "refused."));
    return this.refusedBy('STS-ADMIN-0520', result);
  }

  // ---------------------------------------------------------------------
  // A YUBIKEY OTP (#1955 P5): the same act as clear-hotp. The AES key is
  // held here, so clearing takes it off the entry and retires the public
  // identity. A token lost with the key is better reported lost
  // (Directory → Hardware tokens), which retires every credential on it.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private clearYubiOtpAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.clearYubiOtpAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.clearYubiOtpAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false,
        errors: ['Name the person whose YubiKey OTP is being cleared.'] });
    }
    const unproved = this.evidenceRefusal(body);
    if (unproved) {
      log.debug("Leaving AdminActions.clearYubiOtpAction(). No evidence.");
      return unproved;
    }
    if (!credentials.yubiStatusOf(who)) {
      log.debug("Leaving AdminActions.clearYubiOtpAction(). No YubiKey OTP.");
      return this.refused('STS-YUBIOTP-0030', { ok: false,
        errors: ['No YubiKey OTP is enrolled for ' + who + '.'] });
    }
    const result = credentials.removeYubiOtp(who);
    const ended = result.ok
      ? this.endFactorSessions(who, { kind: 'yubiotp' }, ctx,
                               'the YubiKey OTP')
      : null;
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.yubiotp.cleared',
      actor: ctx.actor, target: who,
      outcome: result.ok ? 'success' : 'failure',
      summary: (result.ok ? 'cleared' : 'could not clear') +
               ' the YubiKey OTP of ' + who,
      detail: { username: who, via: ctx.via,
                evidence: this.evidenceOf(body),
                sessionsEnded: ended ? ended.sessionsEnded : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    if (result.ok) {
      accountSignals.credentialChanged({ username: who,
        credentialType: accountSignals.YUBIOTP_CREDENTIAL_TYPE,
        changeType: 'delete', via: ctx.via,
        reasonAdmin: 'An administrator cleared the YubiKey OTP of ' +
                     who + '.',
        reasonUser: 'Your YubiKey OTP was removed from your account.' });
      log.info('admin: the YubiKey OTP of "' + who + '" was cleared by ' +
               (ctx.actor || 'an unnamed caller') + ' (' + ctx.via + ').');
      result.sessionsEnded = ended ? ended.sessionsEnded : 0;
      result.message = 'The YubiKey OTP of ' + who + ' is cleared.' +
        (ended ? this.sessionsEndedSentence(ended) : '');
    }
    log.debug("Leaving AdminActions.clearYubiOtpAction(). clear-yubi " +
              (result.ok ? "ok." : "refused."));
    return this.refusedBy('STS-YUBIOTP-0010', result);
  }

  // ---------------------------------------------------------------------
  // THE THIRD REMOVAL (2026-09-10), AND IT STOPPED BEING AN ISSUING CONTROL
  // ON 2026-09-11.
  //
  // Clearing an authenticator app or a key takes a factor AWAY and that is
  // all it does. Clearing the recovery codes used to do something else as
  // well: it **re-armed the automatic issue**, because `ensureBackupCodes()`
  // did nothing while a set existed, so the next second factor the person
  // enrolled issued a new one. That was the whole path to a second set and it
  // was deliberately an operator's act.
  //
  // **THAT PATH IS GONE AND SO IS THE ARGUMENT FOR IT BEING AN OPERATOR'S.**
  // A person generates their own set from `/portal/mfa` now, as often as they
  // like, because there is no way to SEE a set they already have — so a
  // Replace control is the only answer to having lost one. This button is
  // therefore a plain removal again: it takes the way back away and nothing
  // re-arms.
  //
  // **IT IS KEPT BECAUSE THE OTHER REASON FOR IT NEVER WENT AWAY**: a set
  // this process cannot read, or one an operator has reason to believe has
  // been copied, is an operator's to remove — and unlike the person, an
  // operator can do it without being shown ten new strings.
  //
  // **IT CANNOT LOCK ANYBODY OUT** — a recovery code is never a way in on its
  // own, so the account keeps whatever it had. What it removes is the thing
  // that stops a lost phone being final, which is why it is audited like the
  // other two and why the button says so.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private clearBackupCodesAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.clearBackupCodesAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.clearBackupCodesAction(). No person " +
                "named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
                                   'the person whose recovery codes are ' +
                                        'being cleared.'] });
    }
    const unproved = this.evidenceRefusal(body);
    if (unproved) {
      log.debug("Leaving AdminActions.clearBackupCodesAction(). No evidence.");
      return unproved;
    }
    const result = credentials.removeBackupCodes(who);
    // THE SESSIONS A RECOVERY CODE SIGNED IN END (#722).
    const ended = result.ok
      ? this.endFactorSessions(who, { kind: 'backup-code' }, ctx,
                               'the recovery codes')
      : null;
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.backup-codes.cleared',
      actor: ctx.actor, target: who, outcome: result.ok ? 'success' :
                                              'failure',
      summary: (result.ok ? 'cleared' : 'could not clear') +
               ' the recovery codes for ' + who,
      detail: { username: who, via: ctx.via,
                evidence: this.evidenceOf(body),
                sessionsEnded: ended ? ended.sessionsEnded : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    if (result.ok) {
      accountSignals.recoveryInformationChanged({ username: who,
        changeType: 'delete', initiatingEntity: 'admin', via: ctx.via,
        reasonAdmin: 'An administrator cleared the recovery codes of ' + who +
                     '.' });
      log.info('admin: the recovery codes for "' + who +
               '" were cleared by ' +
               (ctx.actor || 'an unnamed caller') + ' (' + ctx.via + '). ' +
               'The next second factor they enrol issues a new set.');
    }
    if (ended) {
      result.sessionsEnded = ended.sessionsEnded;
      result.message = 'The recovery codes of ' + who + ' are cleared.' +
        this.sessionsEndedSentence(ended);
    }
    log.debug("Leaving AdminActions.clearBackupCodesAction(). " +
              "clear-backup-codes " + (result.ok ? "ok." : "refused."));
    return this.refusedBy('STS-ADMIN-0521', result);
  }

  // ---------------------------------------------------------------------
  // THE EMAILED SECOND FACTOR, TURNED OFF (#64). The fourth removal, and
  // like clearing an authenticator app it cannot lock anybody out: an
  // emailed factor is a second factor, and the account keeps its first.
  // There is no Turn On beside it: the opt-in is the person's (D8).
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private clearEmailFactorAction(action, body, context, ctx) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.clearEmailFactorAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.clearEmailFactorAction(). No person " +
                "named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
                                   'the person whose emailed second ' +
                                   'factor is being turned off.'] });
    }
    const unproved = this.evidenceRefusal(body);
    if (unproved) {
      log.debug("Leaving AdminActions.clearEmailFactorAction(). No evidence.");
      return unproved;
    }
    const result = require('../common/mail_factor').clear(who, ctx.actor,
      ctx.via, 'turned off by an administrator' + this.evidenceNote(body));
    // THE SESSIONS THE EMAILED SECOND FACTOR SIGNED IN END (#722), and
    // only when it was on: a person who had none has none to end.
    const ended = result.ok && result.removed
      ? this.endFactorSessions(who, { kind: 'email' }, ctx,
                               'the emailed second factor')
      : null;
    log.info('admin: the emailed second factor of "' + who + '" was ' +
             (result.removed ? 'turned off' : 'already off') + ' by ' +
             (ctx.actor || 'an unnamed caller') + ' (' + ctx.via + ').');
    log.debug("Leaving AdminActions.clearEmailFactorAction(). " +
              "clear-email-factor.");
    return result.ok
      ? { ok: true, removed: !!result.removed,
          sessionsEnded: ended ? ended.sessionsEnded : 0,
          message: result.removed
            ? 'The emailed second factor of ' + who + ' is off. They ' +
              'turn it on again at /portal/mfa.' +
              this.sessionsEndedSentence(ended)
            : who + ' had no emailed second factor.' }
      : this.refused('STS-ADMIN-0814', { ok: false, errors: ['The ' +
          'emailed second factor of ' + who + ' could not be turned ' +
          'off.'] });
  }

  // ---------------------------------------------------------------------
  // A PERSON'S ADDRESS, SET BY AN ADMINISTRATOR (#64). It is VERIFIED — an
  // administrator is one of the trusted sources the ticket names — and the
  // directory tells the former address it changed. Checked here for being
  // an address this service could send to; the directory writes it.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private setMailAction(action, body, context, ctx) {
    const { log, auditLog } = this.deps;
    log.debug("Entering AdminActions.setMailAction().");
    const who = String(body.user || body.username || '').trim();
    const address = String(body.mail || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.setMailAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
                                   'the person whose address is being ' +
                                   'set.'] });
    }
    const bad = address
      ? require('../common/mail_transports').addressProblem(address)
      : 'is empty';
    if (bad) {
      log.debug("Leaving AdminActions.setMailAction(). Not an address.");
      return this.refused('STS-ADMIN-0815', { ok: false, errors: ['"' +
        address.slice(0, 80) + '" is not an address this service can ' +
        'send to: it ' + bad + '.'] });
    }
    const dir = require('../common/mail').directory();
    const self = this;
    // writeAddress() is a promise (#644). Returning it from this
    // synchronous function is what the management API already awaits.
    log.debug("Leaving AdminActions.setMailAction(). Answers when the " +
              "promise settles.");
    return (async function () {
      const written = dir && typeof dir.writeAddress === 'function'
        ? await dir.writeAddress(who, address, 'admin') : null;
      const ok = written === true || (written && written.ok === true);
      auditLog.record({
        category: 'admin', action: 'admin.mail.set',
        actor: ctx.actor, target: who, outcome: ok ? 'success' : 'failure',
        summary: (ok ? 'set' : 'could not set') + ' the address of ' + who,
        detail: { username: who, via: ctx.via } });
      log.debug("Leaving AdminActions.setMailAction(). set-mail " +
                (ok ? "ok." : "refused."));
      return ok
        ? { ok: true, mail: address, verified: true,
            message: 'The address of ' + who + ' is ' + address + ', and ' +
                     'it is verified: an administrator set it.' }
        : self.refused('STS-ADMIN-0816', { ok: false, errors: ['There is ' +
            'no person called "' + who + '" in this realm, or the ' +
            'directory would not write the address.'] });
    })();
  }

  // ---------------------------------------------------------------------
  // A PERSON'S SIGN-IN NAMES (#644). An administrator stores an email
  // live, unless it is already somebody else's address. The directory
  // records that refusal on its own line; this answer marks 0909 and
  // does not repeat the name. The directory is reached through the
  // cache, so a call before it has loaded does not start a load.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private setPseudonymsAction(action, body, context, ctx) {
    const { log, auditLog } = this.deps;
    log.debug("Entering AdminActions.setPseudonymsAction().");
    const who = String(body.user || body.username || '').trim();
    const hasAdd = Object.prototype.hasOwnProperty.call(body, 'add');
    const hasRemove = Object.prototype.hasOwnProperty.call(body,
                                                            'remove');
    const hasCancel = Object.prototype.hasOwnProperty.call(body,
                                                            'cancelPending');
    const picked = (hasAdd ? 1 : 0) + (hasRemove ? 1 : 0) +
                   (hasCancel ? 1 : 0);
    const add = String(body.add == null ? '' : body.add).trim();
    const remove = String(body.remove == null ? '' : body.remove).trim();
    const cancelText = String(body.cancelPending == null ? ''
                               : body.cancelPending).trim().toLowerCase();
    const cancelYes = cancelText === 'true' || cancelText === 'on' ||
                      cancelText === '1' || cancelText === 'yes';
    if (!who || picked !== 1 || (hasAdd && !add) ||
        (hasRemove && !remove) || (hasCancel && !cancelYes)) {
      log.debug("Leaving AdminActions.setPseudonymsAction(). A malformed " +
                "set-pseudonyms.");
      return this.refused('STS-ADMIN-0908', { ok: false, errors: ['Name ' +
        'the person and exactly one of add, remove or cancelPending.'] });
    }
    const op = hasAdd ? 'add' : (hasRemove ? 'remove' : 'cancel');
    const value = hasAdd ? add : (hasRemove ? remove : '');
    const cached = require.cache[require.resolve('../ldap/ldap_server')];
    const dir = cached && cached.exports;
    const self = this;
    log.debug("Leaving AdminActions.setPseudonymsAction(). Answers when the " +
              "promise settles.");
    return (async function () {
      const written = dir && typeof dir.writePseudonyms === 'function'
        ? await dir.writePseudonyms(who, { op: op, value: value,
                                           source: 'admin' })
        : null;
      const ok = !!(written && written.ok === true);
      const names = ok && written.pseudonyms ? written.pseudonyms : [];
      const email = value
        ? require('../common/mail_transports').addressProblem(value) === ''
        : false;
      auditLog.record({
        category: 'admin', action: 'admin.pseudonym.set',
        actor: ctx.actor, target: who,
        outcome: ok ? 'success' : 'failure',
        summary: (ok ? 'changed' : 'could not change') +
                 ' the sign-in names of ' + who,
        detail: { username: who, via: ctx.via, op: op,
                  length: names.length, email: email } });
      log.debug("Leaving AdminActions.setPseudonymsAction(). set-pseudonyms " +
                (ok ? "ok." : "refused."));
      return ok
        ? { ok: true, pseudonyms: names,
            pending: written.pending === true ? null
                                              : (written.pending || null),
            message: 'The sign-in names of ' + who + ' were changed.' }
        : self.refused('STS-ADMIN-0909', { ok: false, errors: ['There is ' +
            'no person called "' + who + '" in this realm, or the ' +
            'directory would not write the name.'] });
    })();
  }

  // A LANGUAGE OF A NAME, ADDRESS, PROFILE OR WEBSITE (#1328). One cell
  // of stsLocalizedClaims. The directory is the claim-locales slot, not
  // a second write of the attribute, so the caps and the tag check are
  // the same door the portal uses. The value is not on the audit row.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private setLocalizedClaimsAction(action, body, context, ctx) {
    const { log, auditLog } = this.deps;
    log.debug("Entering AdminActions.setLocalizedClaimsAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.setLocalizedClaimsAction(). A " +
                "malformed set-localized-claims.");
      return this.refused('STS-ADMIN-1100', { ok: false, errors: [
        'Name the person.'] });
    }
    const locales = require('../common/claim_locales');
    const written = locales.writeCell(who, body);
    const ok = !!(written && written.ok === true);
    auditLog.record({
      category: 'admin', action: 'admin.localized-claims.set',
      actor: ctx.actor, target: who,
      outcome: ok ? 'success' : 'failure',
      summary: (ok ? 'changed' : 'could not change') +
               ' a language of ' + who,
      detail: { username: who, via: ctx.via,
                claim: String(body.claim || ''),
                locale: String(body.locale || '') } });
    if (ok) {
      log.debug("Leaving AdminActions.setLocalizedClaimsAction(). " +
                "set-localized-claims ok.");
      return { ok: true, claims: written.claims,
               offered: written.offered,
               message: 'The languages of ' + who + ' were changed.' };
    }
    const malformed = written && written.reason === 'malformed';
    log.debug("Leaving AdminActions.setLocalizedClaimsAction(). " +
              "set-localized-claims refused.");
    return this.refused(malformed ? 'STS-ADMIN-1100' : 'STS-ADMIN-1101',
      { ok: false, errors: [(written && written.error) ||
        'The directory would not write the language document.'] });
  }

  // ENTERPRISE EXTENSIONS SECTION 2.3 (#148): the account id a client
  // knows this person by, sent to that client as the ID Token's `aud_sub`.
  // An empty value removes it. Learned values arrive with Provider
  // Commands (#151); this is the administrator's door.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private setAudSubAction(action, body, context, ctx) {
    const { log, credentials, auditLog } = this.deps;
    log.debug("Entering AdminActions.setAudSubAction().");
    const who = String(body.user || body.username || '').trim();
    const client = String(body.client || '').trim();
    const value = String(body.value || '').trim();
    if (!who || !client || /\s/.test(client) || value.length > 255 ||
        /[\u0000-\u001f]/.test(value)) {
      log.debug("Leaving AdminActions.setAudSubAction(). A malformed aud_sub.");
      return this.refused('STS-ADMIN-0817', { ok: false, errors: ['Name ' +
        'the person and the client (a client_id, no spaces), and give an ' +
        'aud_sub of at most 255 characters with no control characters — ' +
        'or none, to remove it.'] });
    }
    const prefix = client + ' ';
    const kept = credentials.audSubsOf(who).filter(function (v) {
      return String(v).indexOf(prefix) !== 0;
    });
    const written = credentials.writeAudSubs(who, value
      ? kept.concat([prefix + value]) : kept);
    auditLog.record({
      category: 'admin', action: 'admin.aud-sub.set',
      actor: ctx.actor, target: who, outcome: written ? 'success'
                                                      : 'failure',
      summary: (written ? (value ? 'set' : 'removed') : 'could not set') +
               ' the aud_sub of ' + who + ' at ' + client,
      detail: { username: who, client: client, via: ctx.via } });
    log.debug("Leaving AdminActions.setAudSubAction(). set-aud-sub " +
              (written ? "ok." : "refused."));
    return written
      ? { ok: true, message: value ? 'The ID Tokens ' + client +
          ' is issued for ' + who + ' carry aud_sub "' + value + '".'
                                   : 'The aud_sub of ' + who + ' at ' +
          client + ' was removed.' }
      : this.refused('STS-ADMIN-0818', { ok: false, errors: ['There is ' +
          'no person called "' + who + '" in this realm, or the directory ' +
          'would not write the aud_sub.'] });
  }

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private clearKeyAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.clearKeyAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.clearKeyAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
                                   'the person whose security key is being ' +
                                        'removed.'] });
    }
    const unproved = this.evidenceRefusal(body);
    if (unproved) {
      log.debug("Leaving AdminActions.clearKeyAction(). No evidence.");
      return unproved;
    }
    // THROUGH `removeKey()` AND NOT A WRITE OF ITS OWN — see the header: that
    // function carries the refusal that matters.
    const going = credentials.keysOf(who).filter(function (one) {
      return one.credentialId === String(body.credentialId || '');
    })[0];
    const result = credentials.removeKey(who, String(body.credentialId ||
                                                     ''));
    if (result.ok) {
      accountSignals.credentialChanged({ username: who,
        credentialType: accountSignals.keyCredentialType(going),
        fido2Aaguid: String((going && going.aaguid) || ''),
        changeType: 'delete', via: ctx.via,
        friendlyName: going ? String(going.label || '') : '',
        reasonAdmin: 'An administrator removed a passkey of ' + who +
                     '.',
        reasonUser: 'A security key was removed from your account.' });
    }
    // THE SESSIONS THAT KEY SIGNED IN END (#722) — as the first factor or
    // as a step; every other session of theirs stays.
    const ended = result.ok
      ? this.endFactorSessions(who, { kind: 'webauthn',
          credentialId: String(body.credentialId || '') }, ctx,
          'a security key')
      : null;
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.key.cleared',
      actor: ctx.actor, target: who, outcome: result.ok ? 'success' :
                                              'failure',
      summary: (result.ok ? 'removed' : 'could not remove') +
               ' a security key for ' + who,
      detail: { evidence: this.evidenceOf(body), username: who, via: ctx.via,
                credentialId: String(body.credentialId || ''),
                sessionsEnded: ended ? ended.sessionsEnded : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    if (ended) {
      result.sessionsEnded = ended.sessionsEnded;
      result.message = 'The security key is removed from ' + who + '.' +
        this.sessionsEndedSentence(ended);
    }
    log.debug("Leaving AdminActions.clearKeyAction(). clear-key " +
              (result.ok ? "ok." : "refused."));
    return this.refusedBy('STS-ADMIN-0522', result);
  }

  // RENAMING SOMEBODY'S PASSKEY (#470, 2026-10-06; rcbj's decision D on
  // the ticket). THROUGH `credentials.renameKey()`, the one writer the
  // person's own `/portal/rename-key` also calls, so the two doors cannot
  // disagree about what a name may be; an empty name restores the default.
  // Audited, and no CAEP event: a name says nothing about what the key
  // proves.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private renameKeyAction(action, body, context, ctx) {
    const { log, credentials, auditLog } = this.deps;
    log.debug("Entering AdminActions.renameKeyAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.renameKeyAction(). No person named.");
      return this.refused('STS-ADMIN-0849', { ok: false, errors: ['Name ' +
        'the person whose passkey is being renamed.'] });
    }
    const result = credentials.renameKey(who,
      String(body.credentialId || ''), String(body.label || ''));
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.key.renamed',
      actor: ctx.actor, target: who,
      outcome: result.ok ? 'success' : 'failure',
      summary: (result.ok ? 'renamed' : 'could not rename') +
               ' a passkey of ' + who,
      detail: { username: who, via: ctx.via,
                credentialId: String(body.credentialId || ''),
                from: result.ok ? result.previous : undefined,
                to: result.ok ? result.label : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    log.debug("Leaving AdminActions.renameKeyAction(). rename-key " +
              (result.ok ? "ok." : "refused."));
    return result.ok
      ? { ok: true, message: 'The passkey of ' + who + ' is now called "' +
          result.label + '".', label: result.label }
      : this.refusedBy('STS-ADMIN-0850', result);
  }

  // A LEGACY FIDO U2F CREDENTIAL IMPORTED ONTO A PERSON (#1955 P7, rcbj's
  // reversal of the issue's D5). THROUGH `credentials.importU2fKey()`,
  // which checks the four values and writes through `addKey()`, the one
  // writer — so the duplicate check, the cap and the registration rules of
  // the person's passkey policy hold. Off until `webauthn.u2fAppIds` names
  // the AppID (STS-AUTHN-0561). The importer is the caller, recorded on the
  // key; audited, and no ceremony ran, so nothing about the key is
  // attested — the console says so.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private importU2fKeyAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.importU2fKeyAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.importU2fKeyAction(). No person named.");
      return this.refused('STS-ADMIN-0951', { ok: false, errors: ['Name ' +
        'the person the U2F security key is imported for, in `user`.'] });
    }
    const admin: any = (context && (context as any).admin) || {};
    const result = credentials.importU2fKey(who, {
      keyHandle: body.keyHandle, publicKey: body.publicKey,
      appId: body.appId, counter: body.counter, label: body.label
    }, { importedBy: { username: String(admin.username || ctx.actor ||
                                        'operator'),
                       sub: String(admin.sub || ''), at: Date.now() } });
    // A CREDENTIAL ADDED TO SOMEBODY BY AN ADMINISTRATOR IS TOLD (the #1955
    // review): CAEP credential-change `create` and, through the same
    // call, the person's own security notice by mail — as every other
    // administrator's change to how somebody signs in is.
    if (result.ok) {
      accountSignals.credentialChanged({ username: who,
        credentialType: 'fido-u2f', changeType: 'create',
        friendlyName: String(body.label || ''), via: ctx.via,
        initiatingEntity: 'admin',
        reasonAdmin: 'An administrator imported a U2F security key for ' +
                     who + '.',
        reasonUser: 'A security key was added to your account by an ' +
                    'administrator.' });
    }
    auditLog.record({
      category: 'authentication', action: 'admin.mfa.key.imported',
      actor: ctx.actor, target: who,
      outcome: result.ok ? 'success' : 'failure',
      summary: (result.ok ? 'imported' : 'could not import') +
               ' a U2F security key for ' + who,
      detail: { username: who, via: ctx.via,
                appId: String(body.appId || '').slice(0, 200),
                credentialId: result.ok
                  ? String(result.credentialId || '') : undefined,
                errors: result.ok ? undefined : (result.errors || []) }
    });
    log.debug("Leaving AdminActions.importU2fKeyAction(). import-u2f-key " +
              (result.ok ? "ok." : "refused."));
    return result.ok
      ? { ok: true, message: 'A U2F security key registered under ' +
          String(body.appId || '') + ' is imported for ' + who + '. It ' +
          'answers a second-factor step only.' }
      // THE ERRORS AND THE CODE ONLY: the writer's `reason` is a member
      // this operation's answer does not carry.
      : this.refusedBy('STS-ADMIN-0952', this.deps.errorCodes.mark(
          { ok: false, errors: (result.errors || []).slice() },
          this.deps.errorCodes.codeOf(result) || 'STS-ADMIN-0952'));
  }

  // ---------------------------------------------------------------------
  // AN ADMINISTRATOR ENROLS A PASSKEY ON SOMEBODY'S BEHALF (#945, rule
  // 3cv). Two acts, as the person's own enrolment is two steps: `begin`
  // mints a challenge bound to this administrator, the person and the
  // lane and answers the ceremony to run (`ceremony`); the console runs
  // it in the ADMINISTRATOR'S browser — `navigator.credentials.create()`
  // under the person's user handle, the realm's RP ID — and `finish`
  // posts what the browser produced, verified exactly as the person's own
  // registration is and written through the same writer, marked
  // `enrolledBy`. rcbj's decision on the ticket: no import of a
  // registration produced elsewhere, so there is no third act.
  //
  // The header above this block's siblings said there could be no enrol
  // here, because "this console is not that browser". That was an
  // argument about the PERSON'S authenticator, and it still holds: the
  // administrator cannot touch it. What changed is the case: a key the
  // organisation issues, which the administrator holds, registers in the
  // administrator's browser and is handed over — and the person is told
  // (CAEP and a security notice), the key says who enrolled it, and the
  // passkey policy must allow it (`adminEnrolment`, off by default).
  //
  // THE ADMINISTRATOR IS THE TOKEN'S SUBJECT, never a body field: the API
  // hands `admin` over from what its gate verified (`callerPersonOf()`),
  // so an enrolment cannot be recorded against a name a caller chose.
  // ---------------------------------------------------------------------

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private beginPasskeyEnrolmentAction(action, body, context, ctx) {
    const { log, credentials, auditLog } = this.deps;
    log.debug("Entering AdminActions.beginPasskeyEnrolmentAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.beginPasskeyEnrolmentAction(). No " +
                "person named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
        'the person the passkey is for, in `user`.'] });
    }
    // A NAME NO PERSON CAN HAVE IS REFUSED BEFORE THE PENDING RECORD
    // (the fuzz run on 7fc43a1de): it is keyed by the administrator and
    // the person joined with a newline, and a finish spends it before
    // anything else — so a NUL here was journalled into a store PostgreSQL
    // cannot hold (STS-STORE-0063), and a newline could name another
    // administrator's record.
    if (/[\u0000-\u001f\u007f]/.test(who) || config.unstorableText(who)) {
      log.debug("Leaving AdminActions.beginPasskeyEnrolmentAction(). A name " +
                "no person holds.");
      return this.refused('STS-AUTHN-0556', { ok: false, errors: ['The ' +
        'person\'s name holds a control character or text that cannot ' +
        'be stored, so no person has it. Nothing was started or spent.'] });
    }
    const authn = require('../authn/authn');
    const webauthnPolicy = require('../authn/webauthn_policy');
    const passkeyPolicy = require('../common/passkey_policy');
    // THE SAME ADDRESS RULE THE PERSON'S OWN CEREMONY APPLIES: an RP ID
    // that does not fit the address the console is on is refused before
    // anybody touches a key, rather than replaced.
    const rpRefusal = ctx.base ? authn.rpIdProblem(ctx.base) : '';
    if (rpRefusal) {
      log.debug("Leaving AdminActions.beginPasskeyEnrolmentAction(). The RP " +
                "ID does not fit.");
      return this.refused('STS-AUTHN-0446', { ok: false,
                                              errors: [rpRefusal] });
    }
    // THE SWITCH BEFORE THE MISSING ADMINISTRATOR (#945).
    // beginAdminKeyEnrolment() names the token's subject first
    // (STS-AUTHN-0445), so an open call while adminEnrolment is off
    // would never say so. This door asks the switch first — the order
    // the operation describes — and uses that method's own sentence.
    // The constant is not on the credentials module export.
    passkeyPolicy.select(who, '');
    let begun;
    if (!passkeyPolicy.adminEnrolmentAllowed()) {
      begun = this.refused('STS-AUTHN-0440', { ok: false,
        reason: 'admin-enrolment',
        errors: ['This person\'s passkey policy does not let an ' +
          'administrator enrol a passkey for them (adminEnrolment ' +
          'is off). Turn it on under Directory → Policies → ' +
          'Passkeys, or have them create one themselves on their ' +
          'account page.'] });
    } else {
      // `body.role` IS ACCEPTED AND IGNORED SINCE #1135: a key carries
      // no role, so the old field a caller may still send asks nothing.
      begun = credentials.beginAdminKeyEnrolment(who, context &&
        (context as any).admin, {
        kind: String(body.kind || ''),
        lane: String(body.lane || '') });
    }
    if (!begun.ok) {
      auditLog.record({
        category: 'authentication', action: 'admin.passkey.enrolment-refused',
        errorCode: errorCodes.codeOf(begun) || 'STS-AUTHN-0440',
        actor: ctx.actor, target: who, outcome: 'failure',
        summary: 'could not start enrolling a passkey for ' + who,
        detail: { username: who, via: ctx.via, stage: 'begin',
                  reason: begun.reason || '',
                  errors: begun.errors || [] } });
      log.debug("Leaving AdminActions.beginPasskeyEnrolmentAction(). The " +
                "begin was refused.");
      return this.refusedBy('STS-AUTHN-0440', begun);
    }
    const rpId = authn.rpIdOf(ctx.base);
    // THE OPTIONS THE PERSON'S OWN CEREMONY IS ARMED WITH (the realm's
    // attestation, user verification, resident key, hints, timeout), with
    // THE ALGORITHMS THE PENDING RECORD CARRIES — the one call site
    // `credentials.adminEnrolmentAlgorithms()` answered, and the list the
    // finish is held to.
    const options = webauthnPolicy.creationOptions(rpId, begun.kind,
                                                   begun.lane, false);
    options.algorithms = begun.algorithms.slice();
    // THE NAME THE PROMPT SHOWS (#533): the person's, by the passkey
    // policy's userDisplayName, the post-quantum lane's naming ML-DSA
    // (#643) — the person's own prompt's name, on the administrator's
    // screen.
    const display = passkeyPolicy.withSelection(who, '', function () {
      return passkeyPolicy.displayNameFor(who, who);
    });
    const user = credentials.laneUser(who, display, begun.lane);
    auditLog.record({
      category: 'authentication', action: 'admin.passkey.enrolment-started',
      actor: ctx.actor, target: who, outcome: 'success',
      summary: 'started enrolling a passkey for ' + who,
      detail: { username: who, via: ctx.via,
                lane: begun.lane, kind: begun.kind || 'any',
                excluded: begun.exclude.length } });
    log.info('admin: ' + (ctx.actor || 'an unnamed caller') + ' (' +
             ctx.via + ') started enrolling a passkey for "' + who +
             '".');
    log.debug("Leaving AdminActions.beginPasskeyEnrolmentAction(). " +
              "begin-passkey-enrolment minted a challenge.");
    return { ok: true, username: who, enrolmentId: begun.enrolmentId,
             lane: begun.lane, kind: begun.kind,
             expiresAt: begun.expiresAt,
             // WHAT THE CONSOLE'S SCRIPT HANDS
             // `navigator.credentials.create()`, every byte string as
             // base64url: the challenge, the person's user handle and
             // the keys excluded.
             ceremony: { challenge: begun.challenge, rpId: rpId,
                         user: { id: begun.userHandle, name: user.name,
                                 displayName: user.displayName },
                         exclude: begun.exclude.slice(),
                         options: options },
             message: 'A passkey enrolment for ' + who + ' is waiting ' +
                      'for your authenticator until ' + begun.expiresAt +
                      '.' };
  }

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private finishPasskeyEnrolmentAction(action, body, context, ctx) {
    const { log, credentials } = this.deps;
    log.debug("Entering AdminActions.finishPasskeyEnrolmentAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.finishPasskeyEnrolmentAction(). No " +
                "person named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
        'the person the passkey is for, in `user`.'] });
    }
    // A NAME NO PERSON CAN HAVE IS REFUSED BEFORE THE PENDING RECORD
    // (the fuzz run on 7fc43a1de): it is keyed by the administrator and
    // the person joined with a newline, and a finish spends it before
    // anything else — so a NUL here was journalled into a store PostgreSQL
    // cannot hold (STS-STORE-0063), and a newline could name another
    // administrator's record.
    if (/[\u0000-\u001f\u007f]/.test(who) || config.unstorableText(who)) {
      log.debug("Leaving AdminActions.finishPasskeyEnrolmentAction(). A name " +
                "no person holds.");
      return this.refused('STS-AUTHN-0556', { ok: false, errors: ['The ' +
        'person\'s name holds a control character or text that cannot ' +
        'be stored, so no person has it. Nothing was started or spent.'] });
    }
    const admin = context && (context as any).admin;
    let posted: any = null;
    try {
      posted = typeof body.credential === 'string'
        ? JSON.parse(body.credential || 'null')
        : (body.credential && typeof body.credential === 'object'
          ? body.credential : null);
    } catch (e) {
      log.debug("Caught in AdminActions.finishPasskeyEnrolmentAction(): " +
                ((e && e.message) || e));
      // Not JSON: a hand-made request, answered below.
      posted = null;
    }
    if (!posted || typeof posted !== 'object') {
      // SPENT ALL THE SAME: a finish is single use whatever it carries.
      const by = credentials.enrolledByOf(admin);
      if (by) {
        credentials.abandonAdminKeyEnrolment(by.username, who);
      }
      log.debug("Leaving AdminActions.finishPasskeyEnrolmentAction(). No " +
                "ceremony result.");
      return this.refused('STS-AUTHN-0448', { ok: false, errors: ['No ' +
        'ceremony result was sent: `credential` is the browser\'s ' +
        'registration as JSON. A passkey is created by a browser, and ' +
        'there is no form that can do it. Start again.'] });
    }
    const authn = require('../authn/authn');
    const rpRefusal = ctx.base ? authn.rpIdProblem(ctx.base) : '';
    if (rpRefusal) {
      const by = credentials.enrolledByOf(admin);
      if (by) {
        credentials.abandonAdminKeyEnrolment(by.username, who);
      }
      log.debug("Leaving AdminActions.finishPasskeyEnrolmentAction(). The RP " +
                "ID does not fit.");
      return this.refused('STS-AUTHN-0446', { ok: false,
                                              errors: [rpRefusal] });
    }
    const self = this;
    log.debug("Leaving AdminActions.finishPasskeyEnrolmentAction(). " +
              "finish-passkey-enrolment answers when the verification " +
              "settles.");
    return credentials.confirmAdminKeyEnrolment(who, admin,
      String(body.enrolmentId || ''), posted,
      { origin: authn.expectedOriginFor(ctx.base, posted),
        rpId: authn.rpIdOf(ctx.base) }).then(function (done) {
      return self.adminKeyEnrolled(who, done, ctx);
    }, function (e) {
      log.debug("Caught in AdminActions.finishPasskeyEnrolmentAction(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHN-0447') + 'admin: finishing a ' +
                'passkey enrolment for ' + who + ' threw: ' +
                ((e && e.message) || e));
      return self.refused('STS-AUTHN-0447', { ok: false, errors: ['The ' +
        'passkey could not be registered. Start again.'] });
    });
  }

  // SET A PASSWORD ON SOMEBODY WHO IS ALREADY HERE (2026-09-06).
  //
  // **IT EXISTED IN PROSE BEFORE IT EXISTED IN CODE**, which is the reason it
  // is here rather than only inside `create` below: `credentials.js` names
  // `POST /admin-api/users/set-password` twice — in the sentence a refused
  // sign-in gets, and in the product-mode bootstrap banner that tells an
  // operator to change the generated password — and no such operation was
  // ever written. Somebody following either instruction got a 404 naming an
  // endpoint this service documents.
  //
  // It is `credentials.setPassword()`: hashed there, never here, and never
  // written as an attribute — which is also why `userPassword` is refused
  // by the attribute door on `create`. A GENERATED password sets `pwdReset`
  // (#1446, ASVS 5.0.0 6.4.1): it may be used once, to choose another, and
  // cannot become the long-term password. **ONE THE ADMINISTRATOR TYPED
  // DOES TOO SINCE #2160** (ASVS 5.0.0 6.4.6, rcbj 2026-11-24), where
  // passwords are verified: the administrator knows it, so it is a
  // temporary password like a generated one (`typedPasswordIsTemporary()`
  // says where, and why not for a service account). Typed passwords are
  // still accepted. Neither signs the person out, which is what
  // `reset-password` does
  // besides the password. What it shares with that door, since #960, is
  // the recovery note: a passkey holder's next password sign-in is held
  // by `recoveryAssurance` until a passkey signs them in.
  // `noteRecovery()` writes nothing when they hold no passkey or the row
  // is `any`, and a failed write is already logged (STS-AUTHN-0382).
  // Either way this action still answers that the password was set.

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private setPasswordAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.setPasswordAction().");
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.setPasswordAction(). No user was named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
          'the person whose password to set.'] });
    }
    const wanted = String(body.password || '');
    const generate = this.truthy(body.generate);
    if (!wanted && !generate) {
      log.debug("Leaving AdminActions.setPasswordAction(). No password.");
      return this.refused('STS-ADMIN-0523', { ok: false, errors: ['Send ' +
                                   '`password` with the password to set, ' +
                                   'or `generate` to have one made up and ' +
                                        'returned once.'] });
    }
    // A CONFIRMATION IS CHECKED WHERE ONE WAS SENT AND NOT REQUIRED. The
    // console's form always sends it, because a mistyped password nobody can
    // read back is a locked-out person; an API caller sending one value has
    // nothing to mistype against.
    if (!generate && body.passwordConfirm !== undefined &&
        String(body.passwordConfirm) !== wanted) {
      log.debug("Leaving AdminActions.setPasswordAction(). The two passwords " +
                "differ.");
      return this.refused('STS-ADMIN-0524', { ok: false, errors: ['The two ' +
                                   'passwords do not match. Nothing was ' +
                                        'changed.'] });
    }
    const password = generate ? credentials.generatePassword(who) : wanted;
    const set = credentials.setPassword(who, password,
                                        { generated: generate });
    if (!set.ok) {
      log.debug("Leaving AdminActions.setPasswordAction(). The password was " +
                "refused.");
      return this.refusedBy('STS-ADMIN-0525', set);
    }
    const temporary = generate || this.typedPasswordIsTemporary(who);
    if (temporary) {
      credentials.setPasswordResetRequired(who, true);
    }
    // A passkey holder's recovery, noted the way `reset-password` notes
    // it (#960). False — no passkey, assurance `any`, or a write already
    // logged — does not fail the action: the password is set either way.
    credentials.noteRecovery(who, 'admin-password');
    accountSignals.credentialChanged({ username: who,
      credentialType: 'password', changeType: 'update', via: ctx.via,
      reasonAdmin: 'An administrator set the password of ' + who + '.',
      reasonUser: 'Your password was changed by an administrator.' });
    auditLog.record({
      category: 'authentication', action: 'password.set',
      // THE SUBJECT THE CALLER PASSED (#966), which for this API is the
      // verified token. The three create rows below record `ctx.actor` too.
      actor: ctx.actor, target: who, outcome: 'success',
      summary: 'a password was set for ' + who + ' by an administrator',
      // NO PASSWORD AND NO HASH IN THE AUDIT ROW, generated or typed. The row
      // records that it happened and by which door; the value existed in one
      // response and in one log line's absence.
      detail: { generated: generate, mustChange: temporary }
    });
    log.debug("Leaving AdminActions.setPasswordAction().");
    return { ok: true, username: who, generated: generate,
             // ONLY WHERE IT WAS GENERATED. Echoing a password the caller
             // already holds back to them buys nothing and puts it in a
             // second place — a proxy log, a browser history, a test fixture.
             password: generate ? password : undefined,
             message: generate
               ? 'A password for ' + who + ' has been generated and set. ' +
                 'IT IS SHOWN ONCE — this service stores a scrypt hash and ' +
                 'cannot produce it again, only replace it. It must be ' +
                 'changed at the next sign-in.'
               : 'The password for ' + who + ' is set. It is stored as a ' +
                 'hash and cannot be shown again.' + (temporary
                   ? ' It is a temporary password: they must choose ' +
                     'their own at their next sign-in.'
                   : '') };
  }

  // THE PERSON AS AN LDIF FILE (2026-11-14), the application page's #546
  // pattern on a person's page. `ldap/person_ldif.ts` decides what goes in
  // and what comes out; this is the transport — the file answered as a
  // named attachment the console saves (`files`) and as `ldif` for a
  // script, and an import read from the console's file input (`file`, its
  // name and text) or from `ldif` — and the Shared Signals an import of
  // credentials owes, as every other door that gives a person one says
  // (#145).

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private exportLdifAction(action, body, context, ctx) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.exportLdifAction().");
    const { personLdif } = this.deps;
    const who = String(body.user || body.username || '').trim();
    if (!who) {
      log.debug("Leaving AdminActions.exportLdifAction(). No person named.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
          'the person in `user`.'] });
    }
    const withCredentials = body.credentials === true ||
      ['true', 'on', '1'].indexOf(String(body.credentials || '')
        .toLowerCase()) >= 0;
    const exported: any = personLdif.exportPerson(who,
      { credentials: withCredentials, actor: ctx.actor });
    if (!exported || exported.ok === false) {
      log.debug("Leaving AdminActions.exportLdifAction(). export-ldif " +
                "refused.");
      return exported;
    }
    log.debug("Leaving AdminActions.exportLdifAction(). export-ldif.");
    return { ok: true, changed: false, username: exported.username,
             credentials: exported.credentials,
             attributes: exported.attributes, leftOut: exported.leftOut,
             ldif: exported.ldif,
             message: '"' + exported.username + '" exported to ' +
                      exported.fileName +
                      (exported.credentials
                        ? ', WITH their credential material, unencrypted.'
                        : ', without credential material.'),
             files: [{ name: exported.fileName, mime: 'text/plain',
                       base64: Buffer.from(exported.ldif, 'utf8')
                         .toString('base64') }] };
  }

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private importLdifAction(action, body, context, ctx) {
    const { log, accountSignals } = this.deps;
    log.debug("Entering AdminActions.importLdifAction().");
    const { personLdif } = this.deps;
    const given: any = body.file;
    const file = given && typeof given === 'object'
      ? String(given.text || '') : '';
    const text = String(body.ldif || '').trim() ? String(body.ldif) : file;
    const imported: any = personLdif.importPerson(text,
      { actor: ctx.actor });
    if (!imported || imported.ok === false) {
      log.debug("Leaving AdminActions.importLdifAction(). import-ldif " +
                "refused.");
      return this.refusedBy('STS-LDAP-0216', imported || { ok: false,
        errors: ['The import was refused.'] });
    }
    const who = imported.username;
    const said = { username: who, changeType: 'create',
                   initiatingEntity: 'admin', via: ctx.via,
                   reasonAdmin: 'An administrator imported ' + who +
                                ' from an LDIF file, with credentials.',
                   reasonUser: 'Your account was created with ' +
                               'credentials an administrator imported.' };
    const kinds = imported.credentialKinds || [];
    // ONE MAIL FOR THE IMPORT (#2163), a line per kind.
    accountSignals.batch(function () {
      if (kinds.indexOf('password') >= 0 ||
          kinds.indexOf('app-passwords') >= 0) {
        accountSignals.credentialChanged(Object.assign({},
          said, { credentialType: 'password' }));
      }
      if (kinds.indexOf('totp') >= 0) {
        accountSignals.credentialChanged(Object.assign({},
          said, { credentialType: accountSignals.TOTP_CREDENTIAL_TYPE }));
      }
      if (kinds.indexOf('passkey') >= 0) {
        accountSignals.credentialChanged(Object.assign({},
          said,
          { credentialType: accountSignals.keyCredentialType(null) }));
      }
      if (kinds.indexOf('certificate') >= 0) {
        accountSignals.credentialChanged(Object.assign({},
          said, { credentialType: 'x509' }));
      }
    });
    log.debug("Leaving AdminActions.importLdifAction(). import-ldif.");
    return { ok: true, changed: true, username: who, dn: imported.dn,
             attributes: imported.attributes,
             credentials: imported.credentials,
             kerberosKeys: false,
             message: '"' + who + '" was imported' +
                      (imported.credentials.length
                        ? ' with ' + imported.credentials.join(', ') +
                          '. No Kerberos key is derived from a stored ' +
                          'hash: set the password again for Kerberos.'
                        : ', with no credential.') };
  }

  // Split out of usersAction() so that function reads as a
  // dispatch. The lines below are the arm as it stood there,
  // including every Leaving line, now naming this method.
  private createPersonAction(action, body, context, ctx) {
    const { log, credentials, auditLog, accountSignals } = this.deps;
    log.debug("Entering AdminActions.createPersonAction().");
    if (!directoryWriter) {
      log.debug("Leaving AdminActions.createPersonAction(). No directory is " +
                "loaded.");
      return this.refused('STS-ADMIN-0501', { ok: false, errors: ['No LDAP ' +
                                   'directory is loaded in this process, ' +
                                   'so there is nowhere to put a person. ' +
                                   'The rest of this page is unaffected — ' +
                                   'it reports what this service has seen, ' +
                                        'which does not come from the ' +
                                        'directory.'] });
    }
    const username = String(body.username || body.user || '').trim();
    // WHAT THE OPERATOR TYPED, AND WHETHER TO MAKE UP THE REST.
    //
    // **`invent` DEFAULTS TO TRUE AND THAT IS BACKWARDS COMPATIBILITY RATHER
    // THAN A PREFERENCE.** Every caller that predates /admin/users/new — the
    // list page's own row, `POST /admin-api/users/create`, a test — asked for
    // a person and got the invented one, and the API's published description
    // still promises it. The new page sends `invent=no` explicitly, which is
    // the whole of how "no value is recorded" is expressed.
    const typed = this.userFieldsFrom(body);
    const invent = body.invent === undefined ? true :
                   this.truthy(body.invent);
    // A SERVICE ACCOUNT FROM THE START (#221): checked BEFORE the person
    // exists, so a refused owner or destination leaves nobody behind as an
    // ordinary person.
    const asServiceAccount = this.truthy(body.serviceAccount);
    // THE NAMED SERVICE-ACCOUNT POLICY A CREATE NAMES (#1240), a field
    // like any other on the form: held only by a service account, naming
    // one the realm holds, and the policy whose `requireOwner` the
    // precheck below asks.
    const typedReference = typed.stsServiceAccountPolicy;
    const policyReference = Array.isArray(typedReference)
      ? typedReference[0] : typedReference;
    const referenceRefused = this.deps.serviceAccountPolicy.writeRefusal({
      stsServiceAccount: asServiceAccount ? 'TRUE' : '',
      stsServiceAccountPolicy: policyReference === undefined ? ''
        : String(policyReference) });
    if (referenceRefused) {
      log.debug("Leaving AdminActions.createPersonAction(). The " +
                "service-account policy reference was refused before the " +
                "create.");
      return this.refusedBy(referenceRefused.code,
        { ok: false, errors: [referenceRefused.message] });
    }
    if (asServiceAccount) {
      const { serviceAccounts } = this.deps;
      const precheck = serviceAccounts.check(
        Object.assign({}, body, { policy: policyReference === undefined
          ? '' : String(policyReference) }), '');
      if (precheck.ok !== true) {
        log.debug("Leaving AdminActions.createPersonAction(). The service " +
                  "account was refused before the create.");
        return this.refusedBy('STS-SVCACCT-0027', precheck);
      }
    }
    const result = directoryWriter(username, {
      origin: 'console',
      note: String(body.note || '').trim() ||
            'created by hand on the admin console rather than by ' +
            'authenticating',
      channel: 'console',
      attributes: typed,
      invent: invent,
      // A SERVICE ACCOUNT IS NOT A PERSON BEING DESCRIBED (#396): the
      // attribute policy's given name and address are not asked of it.
      requiredExempt: asServiceAccount ? 'service account' : ''
    });
    if (!result.ok) {
      log.debug("Leaving AdminActions.createPersonAction(). create refused.");
      return this.refusedBy('STS-ADMIN-0526', result);
    }
    // ------------------------------------------------------------------
    // AND THE CREDENTIAL, WHICH IS A SECOND ACT ON A PERSON WHO NOW EXISTS.
    //
    // **THE ORDER IS LOAD-BEARING AND SO IS THE FAILURE MODE.** A password
    // can only be written onto an entry, so the entry has to be there first —
    // and that means a create whose credential step fails has ALREADY put
    // somebody in the directory. It is reported as a SUCCESS carrying a loud
    // failure rather than as a failure, because answering `ok: false` would
    // send an operator to press Create again and meet "that username is
    // taken", which is the least informative true sentence available.
    //
    // Four modes and **`generate` is the default since 2026-09-12**, on this
    // door and on the console's form alike. It was `none`, because that is
    // what this door did before there were any modes and development checks
    // no password; but a person created with nothing is, in product mode, a
    // person who cannot sign in, and rcbj asked for the default to be a
    // generated password drawn against the password policy and handed back
    // ONCE. A caller that wants nobody holding anything sends `none`.
    //
    // **WHAT IT COSTS IS ONE SCRYPT HASH PER CREATE** — about 70ms on the one
    // thread every socket is answered from — which is nothing for a person
    // and five minutes for a bulk load of five thousand; the bulk-load job
    // sends `none` for exactly that reason.
    // ------------------------------------------------------------------
    const credential = String(body.credential || DEFAULT_CREDENTIAL).trim() ||
                       DEFAULT_CREDENTIAL;
    const answer: Record<string, any> = { ok: true, dn: result.dn,
                                          username: result.username,
                     entry: result.entry, typed: result.typed || [],
                     invented: !!result.invented, credential: credential };
    let credentialSaid = '';
    if (asServiceAccount) {
      const { serviceAccounts } = this.deps;
      const flagged = serviceAccounts.set(result.username, {
        serviceAccount: true, owners: body.owners,
        destination: body.destination, secretName: body.secretName });
      answer.serviceAccount = !!flagged.ok;
      if (!flagged.ok) {
        // THE CREATE IS UNDONE (ASVS 5.0.0 2.3.3, #1590's smaller option).
        // The precheck above passed, so this is the directory refusing the
        // write. Kept, the entry would be an ORDINARY person under the
        // name a service account was asked for: no owner, and the
        // password policy and sign-in rules of a person. It is deleted
        // through the same door a person's delete takes, before any
        // credential is given to it, and the create is refused.
        const why = ((flagged as any).errors || []).join(' ');
        const ldap = require('../ldap/ldap_server');
        // THE UNIT FIRST (#1590 P8): where it holds the entry's image, its
        // rollback undoes the create and everything after it, telling no
        // observer. Otherwise `undo`: nothing outside is told of a person
        // who never stood — no RISC account-purged, no outbound SCIM
        // delete, no audit row (the create's row and this refusal's
        // call-log row are the pair).
        const undone = writeScope.undoOperation(
          'the account could not be made a service account',
          [['d', result.dn]])
          ? { ok: true }
          : ldap.deletePerson(result.dn, { undo: true,
            door: ctx.via === 'api' ? 'POST /admin-api/users/create'
                                    : 'the admin console' });
        log.error(this.deps.errorCodes.tag('STS-SVCACCT-0069') +
                  'admin: "' +
                  result.username + '" was created and could not be made ' +
                  'a service account (' + why + '); ' +
                  (undone && undone.ok ? 'the entry was deleted again.'
                    : 'the entry could NOT be deleted again.'));
        log.debug("Leaving AdminActions.createPersonAction(). Service " +
                  "account refused after the create; undone.");
        return this.refused('STS-SVCACCT-0069', { ok: false, errors: [
          (undone && undone.ok
            ? 'Nobody was created: "' + result.username + '" could not be ' +
              'made a service account (' + why + '), so the entry was ' +
              'removed again.'
            : '"' + result.username + '" was created and could not be ' +
              'made a service account (' + why + '), and the entry could ' +
              'not be removed again: delete it before creating it once ' +
              'more.')] });
      } else {
        auditLog.record({
          category: 'admin', action: 'admin.service-account.set',
          // `ctx.actor`: the subject the caller passed (#966).
          actor: ctx.actor, target: result.username,
          outcome: 'success',
          summary: result.username + ' was created as a service account',
          detail: { owners: (((flagged as any).account || {}).owners ||
                             []).map(function (one) {
                      return one.dn;
                    }),
                    destination: String(body.destination || ''),
                    via: ctx.via }
        });
      }
    }
    switch (credential) {
      case 'password':
      case 'generate': {
        const generated = credential === 'generate';
        if (!generated && String(body.password || '') === '') {
          answer.credentialError = 'No password was sent, so none was set.';
        } else if (!generated && body.passwordConfirm !== undefined &&
                   String(body.passwordConfirm) !== String(body.password ||
                                                           '')) {
          answer.credentialError = 'The two passwords do not match, so none ' +
                                   'was set.';
        } else {
          const password = generated ?
                           credentials.generatePassword(result.username)
                                     : String(body.password || '');
          const set = credentials.setPassword(result.username, password,
                                              { generated: generated });
          if (!set.ok) {
            answer.credentialError = (set.errors || []).join(' ');
          } else {
            auditLog.record({
              category: 'authentication', action: 'password.set',
              // `ctx.actor`: the subject the caller passed (#966).
              actor: ctx.actor, target: result.username,
              outcome: 'success',
              summary: 'a password was set for ' + result.username +
                       ' as they were created',
              detail: { generated: generated,
                        mustChange: generated
                          ? mode.verifiesCredentials()
                          : this.typedPasswordIsTemporary(result.username) }
            });
            // CAEP credential-change (#145): the person's first password.
            accountSignals.credentialChanged({ username: result.username,
              credentialType: 'password', changeType: 'create',
              initiatingEntity: 'admin', via: ctx.via,
              reasonAdmin: 'An administrator set a password for ' +
                           result.username + ' as they were created.',
              reasonUser: 'A password was set for your new account.' });
            answer.passwordSet = true;
            answer.generated = generated;
            if (generated) {
              // MUST BE CHANGED AT FIRST USE (#1446, ASVS 5.0.0 6.4.1), in
              // product; development keeps it, as every fixture signs
              // in with it.
              if (mode.verifiesCredentials()) {
                credentials.setPasswordResetRequired(result.username, true);
              }
              // THE ONLY TIME THIS VALUE EXISTS OUTSIDE THE HASH.
              answer.password = password;
              credentialSaid = ' A password has been GENERATED for them and ' +
                'is shown once: this service stores a scrypt hash and cannot ' +
                'produce it again, only replace it.';
            } else {
              credentialSaid = ' The password you typed is set, stored as a ' +
                'scrypt hash, and cannot be shown again by anybody including ' +
                'this console.';
              // A TYPED ONE IS TEMPORARY TOO (#2160, ASVS 5.0.0 6.4.6),
              // where passwords are verified: the administrator knows it.
              if (this.typedPasswordIsTemporary(result.username)) {
                credentials.setPasswordResetRequired(result.username, true);
                credentialSaid += ' It is a temporary password: they must ' +
                  'choose their own at their next sign-in.';
              }
            }
          }
        }
        break;
      }
      case 'activation': {
        const issued = credentials.issueActivation(result.username);
        if (!issued.ok) {
          answer.credentialError = (issued.errors || []).join(' ');
        } else {
          auditLog.record({
            category: 'authentication', action: 'activation.issued',
            // `ctx.actor`: the subject the caller passed (#966).
            actor: ctx.actor, target: result.username,
            outcome: 'success',
            summary: 'an activation link was issued for ' + result.username +
                     ' as they were created',
            detail: { expiresAt: issued.expiresAt }
          });
          answer.expiresAt = issued.expiresAt;
          const mailed = this.mailedLink('activation', result.username,
                                         issued.token, body, ctx.actor,
                                         'the new user screen');
          if (mailed && mailed.ok) {
            answer.mailedTo = mailed.mailedTo;
            credentialSaid = ' They have NO credential and an activation ' +
              'link instead, valid until ' + issued.expiresAt + ', which was ' +
              'MAILED to ' + mailed.mailedTo + ' and is not shown here.';
          } else {
            answer.activationUrl = '/portal/activate?user=' +
                                   encodeURIComponent(result.username) +
                                   '#token=' +
                                   encodeURIComponent(issued.token);
            if (mailed) {
              answer.mailError = (mailed.errors || []).join(' ');
            }
            credentialSaid = (mailed ? ' THE LINK WAS NOT MAILED: ' +
                answer.mailError : '') + ' They have NO credential and an ' +
              'activation link instead, valid until ' + issued.expiresAt +
              ' and shown once. They choose a password, a security key or ' +
              'both at it; nothing about this account is decided until they ' +
              'do.';
          }
        }
        break;
      }
      // `none` sets nothing. Any other value is refused
      // below.
      case 'none':
        break;
      default:
        answer.credentialError = 'Unknown credential option "' + credential +
          '". The four are: none, password, generate, activation. Nothing ' +
          'was set.';
        break;
    }
    if (answer.credentialError) {
      credentialSaid = ' THE PERSON EXISTS AND HAS NO CREDENTIAL: ' +
        answer.credentialError + ' Set one from their row on Users rather ' +
        'than creating them again — the name is taken now, by this entry.';
    }
    // THE ENTRY WITH ITS CREDENTIALS MASKED, AND MASKED HERE, LAST
    // (2026-11-14, found by #444's port). `result.entry` is the entry as
    // the directory holds it, so by now the credential step above has
    // written to it: `userPassword` and `pwdHistory` for a password, and
    // `stsActivationToken` for an activation link — a scrypt hash and a
    // token's hash this answer carried until then. Masked with the one
    // function every `GET /admin-api/ldap/*` answer uses, over the list
    // in `models/directory/names.tsp`; masked after the credential step
    // because a copy taken before it would still share the live entry.
    // The value an administrator hands over is not on the entry and is
    // untouched: a generated password stays in `password`, once, and an
    // activation link in `activationUrl`.
    answer.entry = result.entry
      ? DirectorySecrets.withoutSecrets(result.entry) : result.entry;
    log.debug("Leaving AdminActions.createPersonAction(). Created " +
              result.dn + ".");
    answer.message = result.dn + ' now exists in the directory' +
      (result.invented
        ? ', with the invented person behind that name written onto it — ' +
          'so a credential issued ' +
          'for ' + result.username + ' and an ldapsearch ' +
          'for that entry say the same thing.'
        : ', carrying ' + (answer.typed.length
            ? 'the ' + answer.typed.length + ' attribute(s) you typed and ' +
                                             'nothing else'
            : 'no attributes at all beyond its object classes and its uid') +
          '. Nothing was invented for it.') +
      credentialSaid +
      ' They will NOT appear in the table on the Users page until they ' +
      'authenticate somewhere: that list is who this service has seen, and ' +
      'the entry is what the directory HOLDS.';
    log.debug("Leaving AdminActions.createPersonAction().");
    return answer;
  }

  /**
   * Performs a `/admin/users` action on a person: create, set a password or
   * mail address, issue an activation link, clear a second factor, disable or
   * enable, edit an attribute, or link a federated identity.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`), through which door (`via`), and
   *   the base URL a reset link is built on (`base`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  usersAction(body: IyaApi.AdminActionBody<'/admin-api/users'>, context?) {
    const { log, numberWord } = this.deps;
    log.debug("Entering AdminActions.usersAction(). action=" + (body.action ||
                                                                '(none)'));
    const action = String(body.action || '');
    // WHO IS DOING IT, for the audit rows the two clears write. Read from the
    // caller rather than from a cookie in here, because the management API
    // calls this same function with an actor of its own — a function that
    // reached for a session would only work from one of the two doors. `via` is
    // the door. `base` (2026-09-13) is the address the request arrived on,
    // realm prefix included, so a password reset link can be handed back WHOLE
    // — the one thing an administrator does with it is send it to somebody.
    //
    // THE ACTOR IS THE CONTEXT'S AND NEVER THE BODY'S (#966; rcbj on #1579,
    // 2026-11-11). The management API passes the verified token's subject,
    // and '' means nobody was authenticated. Until #1579 a body's `actor`
    // was read when the context did not name one, and that is how a name
    // the request nominated once reached the row; no body member names who
    // acts now, so a caller that omits it records nobody.
    const given = context || {};
    const ctx = { via: given.via || 'console',
                  actor: String(given.actor || ''),
                  base: String(given.base || ''),
                  // THE PERSON ACTING, as the token named them (#945), for
                  // the service-account owner rules (rcbj, 2026-11-15): an
                  // owner may not take themselves off. Null for a client's
                  // token and for development's open API.
                  // And the realm the token was issued in, for the delete's
                  // "not yourself" (2026-11-16): '' where it was not said.
                  admin: given.admin && given.admin.username
                    ? { username: String(given.admin.username),
                        sub: String(given.admin.sub || ''),
                        realm: String(given.admin.realm || '') }
                    : null,
                  // THE SUBJECT A CALLER EXPECTS THE NAMED PERSON TO BE
                  // (ASVS 5.0.0 14.2.7): `common/account_review.ts`'s
                  // optional delete names a person by the name its index
                  // holds, and a name can have changed hands since — a
                  // rename, a delete and a new person under the old name.
                  // A delete whose entry is not this subject is refused
                  // (`deletePersonAction()`). The context's, never the
                  // body's: no API caller can set it.
                  expectSubject: String(given.expectSubject || '') };

    if (['begin-passkey-upgrade', 'prove-passkey-upgrade',
         'finish-passkey-upgrade', 'cancel-passkey-upgrade']
          .indexOf(action) >= 0) {
      log.debug("Leaving AdminActions.usersAction(). " +
                "A passkey upgrade: " + action + ".");
      return this.passkeyUpgradeAction(action, body, context, ctx);
    }

    if (action === 'disable' || action === 'enable') {
      log.debug("Leaving AdminActions.usersAction(). disable, enable.");
      return this.accountDisabledAction(action, body, context, ctx);
    }

    // THE PERSON DELETED (rcbj, 2026-11-16): the directory's one person
    // delete, behind this door's own two refusals. deletePersonAction().
    if (action === 'delete') {
      log.debug("Leaving AdminActions.usersAction(). delete.");
      return this.deletePersonAction(body, ctx);
    }

    if (action === 'set-attribute' || action === 'add-attribute' ||
        action === 'remove-attribute') {
      log.debug("Leaving AdminActions.usersAction(). " +
                "set-attribute, add-attribute, remove-attribute.");
      return this.personAttributeAction(action, body, context, ctx);
    }

    // SEVERAL OF A PERSON'S ATTRIBUTES AT ONCE (2026-10-01), the Save of a
    // tab of their field grid and `POST /admin-api/users/update-fields`.
    if (action === 'update-fields') {
      log.debug("Leaving AdminActions.usersAction(). update-fields.");
      return this.updatePersonFields(String(body.user || body.username || '')
        .trim(), body, ctx);
    }

    // A STORED CERTIFICATE (#1061), put on a person's entry or taken off.
    if (action === 'add-certificate' || action === 'remove-certificate') {
      log.debug("Leaving AdminActions.usersAction(). A stored certificate.");
      return this.storedCertificateAction(action, body, ctx);
    }

    if (action === 'issue-signing-certificate' ||
        action === 'revoke-signing-certificate') {
      log.debug("Leaving AdminActions.usersAction(). " +
                "issue-signing-certificate, revoke-signing-certificate.");
      return this.personSigningCertificateAction(action, body, context, ctx);
    }

    if (action === 'issue-tls-client-certificate' ||
        action === 'revoke-tls-client-certificate') {
      log.debug("Leaving AdminActions.usersAction(). " +
                "issue-tls-client-certificate, revoke-tls-client-certificate.");
      return this.personTlsCertificateAction(action, body, context, ctx);
    }

    // A FEDERATION LINK, MADE OR REMOVED BY AN ADMINISTRATOR (#109).
    if (action === 'federation-link' || action === 'federation-unlink') {
      log.debug("Leaving AdminActions.usersAction(). A federation link.");
      return this.federationLinkAction(action, body, ctx);
    }

    const credentialAnswer = this.credentialAdminAction(action, body, ctx);
    if (credentialAnswer) {
      log.debug("Leaving AdminActions.usersAction(). A credential action " +
                "answered.");
      return credentialAnswer;
    }

    if (action === 'issue-activation') {
      log.debug("Leaving AdminActions.usersAction(). issue-activation.");
      return this.issueActivationAction(action, body, context, ctx);
    }

    if (action === 'clear-totp') {
      log.debug("Leaving AdminActions.usersAction(). clear-totp.");
      return this.clearTotpAction(action, body, context, ctx);
    }

    if (action === 'clear-hotp') {
      log.debug("Leaving AdminActions.usersAction(). clear-hotp.");
      return this.clearHotpAction(action, body, context, ctx);
    }

    if (action === 'clear-yubi') {
      log.debug("Leaving AdminActions.usersAction(). clear-yubi.");
      return this.clearYubiOtpAction(action, body, context, ctx);
    }

    if (action === 'clear-backup-codes') {
      log.debug("Leaving AdminActions.usersAction(). clear-backup-codes.");
      return this.clearBackupCodesAction(action, body, context, ctx);
    }

    if (action === 'clear-email-factor') {
      log.debug("Leaving AdminActions.usersAction(). clear-email-factor.");
      return this.clearEmailFactorAction(action, body, context, ctx);
    }

    if (action === 'set-mail') {
      log.debug("Leaving AdminActions.usersAction(). set-mail.");
      return this.setMailAction(action, body, context, ctx);
    }

    if (action === 'set-pseudonyms') {
      log.debug("Leaving AdminActions.usersAction(). set-pseudonyms.");
      return this.setPseudonymsAction(action, body, context, ctx);
    }

    if (action === 'set-localized-claims') {
      log.debug("Leaving AdminActions.usersAction(). set-localized-claims.");
      return this.setLocalizedClaimsAction(action, body, context, ctx);
    }

    if (action === 'set-aud-sub') {
      log.debug("Leaving AdminActions.usersAction(). set-aud-sub.");
      return this.setAudSubAction(action, body, context, ctx);
    }

    if (action === 'clear-key') {
      log.debug("Leaving AdminActions.usersAction(). clear-key.");
      return this.clearKeyAction(action, body, context, ctx);
    }

    if (action === 'rename-key') {
      log.debug("Leaving AdminActions.usersAction(). rename-key.");
      return this.renameKeyAction(action, body, context, ctx);
    }

    if (action === 'import-u2f-key') {
      log.debug("Leaving AdminActions.usersAction(). import-u2f-key.");
      return this.importU2fKeyAction(action, body, context, ctx);
    }

    if (action === 'begin-passkey-enrolment') {
      log.debug("Leaving AdminActions.usersAction(). begin-passkey-enrolment.");
      return this.beginPasskeyEnrolmentAction(action, body, context, ctx);
    }

    if (action === 'finish-passkey-enrolment') {
      log.debug("Leaving AdminActions.usersAction(). " +
                "finish-passkey-enrolment.");
      return this.finishPasskeyEnrolmentAction(action, body, context, ctx);
    }

    if (action === 'set-password') {
      log.debug("Leaving AdminActions.usersAction(). set-password.");
      return this.setPasswordAction(action, body, context, ctx);
    }

    if (action === 'export-ldif') {
      log.debug("Leaving AdminActions.usersAction(). export-ldif.");
      return this.exportLdifAction(action, body, context, ctx);
    }

    if (action === 'import-ldif') {
      log.debug("Leaving AdminActions.usersAction(). import-ldif.");
      return this.importLdifAction(action, body, context, ctx);
    }

    if (action === 'create') {
      log.debug("Leaving AdminActions.usersAction(). create.");
      return this.createPersonAction(action, body, context, ctx);
    }

    log.debug("Leaving AdminActions.usersAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The ' +
                                 numberWord(USERS_ACTIONS.length) + ' are: ' +
                                      USERS_ACTIONS.join(', ') + '.'] });
  }

  // Three answers again, and the first of them — no directory in this process —
  // is the one an API caller is most likely to meet and least likely to expect,
  // because it answers 200 with `directory: false` rather than failing.
  // ---------------------------------------------------------------------------
  // THE TWO THINGS THIS PAGE CAN CHANGE (2026-09-06).
  //
  // Everything else on /admin/groups is a report, exactly as everything else on
  // /admin/users was until `create` arrived there. These two are here for the
  // same reason that one is on that page: this is the page a reader is on when
  // they discover that a group is missing, or that somebody is not in one.
  //
  // **IT DECIDES NOTHING.** Every rule about what a group may be called, the
  // refusal of one that is already there, what a membership value points at and
  // the refusal of one that names nothing (since #1612), are in
  // ldap_server.js's createGroup() and addGroupMember() — reached through the
  // slot above. This function reads the form and phrases the answer, which is
  // the same split usersAction() keeps with createUser() and the reason POST
  // /admin-api/groups/{action} can call straight into it without a second
  // reading of any of it.
  //
  // **WHAT IT DOES NOT DO is make the new group grant anything.** GROUPS_CAVEAT
  // says it on both halves of this page and it is worth repeating at the one
  // moment somebody has just made one: a group here changes what a directory
  // client sees and what a token SAYS, and changes nothing about what that
  // token can DO — with the three console roles as the only exceptions, and
  // those are granted on /admin/rbac rather than here.
  // ---------------------------------------------------------------------------
  /**
   * Creates a group or adds a member, on `/admin/groups`; a group grants
   * nothing by being a group.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  groupsAction(body: IyaApi.AdminActionBody<'/admin-api/groups'>,
               context?) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.groupsAction(). action=" + (body.action ||
                                                                 '(none)'));
    const action = String(body.action || '');
    // Who is acting, for the directory's rows: the context's (#1579).
    const actor = String((context || {}).actor || '');

    if (!groupWriter) {
      // ONE REFUSAL FOR BOTH ACTIONS, and it says which half of the page is
      // affected: the reads above it are answered by a different slot, so a
      // reader whose table is plainly full of groups needs telling that it is
      // the WRITES that are absent rather than the directory.
      log.debug("Leaving AdminActions.groupsAction(). No directory writer is " +
                "installed.");
      return this.refused('STS-ADMIN-0501', { ok: false, errors: ['No LDAP ' +
                                   'directory is loaded in this process, so ' +
                                   'there is nowhere to put a group. The ' +
                                   'rest of this page is unaffected — if it ' +
                                   'is showing you groups, they are being ' +
                                   'read through a different slot and only ' +
                                        'the writes are missing.'] });
    }

    if (action === 'create') {
      const name = String(body.group || body.displayName || '').trim();
      // THE MEMBERS BOX IS SPLIT ON NEWLINES AND COMMAS, which is where this
      // differs from userFieldsFrom() one section up and is worth saying rather
      // than leaving as an apparent inconsistency: a person's attributes are
      // single-valued facts and the whole value is the value, while `member` is
      // multi-valued by definition and a textarea is how a form offers a list.
      // A JSON caller sends a real array and it is taken as it stands.
      const listed = Array.isArray(body.members)
        ? body.members
        : String(body.members === undefined ? '' : body.members)
            .split(/[\r\n,]+/);
      const members = listed.map(function (one) {
        return String(one == null ? '' : one).trim();
      }).filter(function (one) { return one !== ''; });
      const result = groupWriter.createGroup(name, {
        origin: 'console',
        note: String(body.note || '').trim() ||
              'created by hand on the admin console rather than by a ' +
              'directory client',
        channel: 'console',
        actor: actor,
        members: members,
        // The group's own email address (#989), where a report shared
        // with it is sent; optional, checked by the directory.
        mail: String(body.mail || '').trim()
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.groupsAction(). create refused.");
        return this.refusedBy('STS-ADMIN-0527', result);
      }
      log.debug("Leaving AdminActions.groupsAction(). Created " + result.dn +
                ".");
      return Object.assign({}, result, {
        message: result.dn + ' now exists' +
          (result.members.length
            ? ', listing ' + result.members.length + ' member(s)'
            :
            ' with no members at all — an empty groupOfNames is something a ' +
              'real directory refuses (RFC 4519 makes `member` MUST) and ' +
              'this ' +
              'one has no schema, so it is here because you asked for it') +
              '.' +
          ' IT GRANTS NOTHING. No endpoint in this service checks a group, ' +
          'and the only ones that decide anything are the console roles on ' +
          '/admin/rbac. What it does change is what a directory client sees ' +
          'and what the groups claim in an issued token says.'
      });
    }

    if (action === 'add-member') {
      const group = String(body.group || '').trim();
      const member = String(body.member || body.user || body.username ||
                            '').trim();
      const result = groupWriter.addGroupMember(group, member, {
        origin: 'console',
        channel: 'console',
        actor: actor
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.groupsAction(). add-member refused.");
        return this.refusedBy('STS-ADMIN-0528', result);
      }
      log.debug("Leaving AdminActions.groupsAction(). " +
                (result.changed ? "Added." : "Already a member."));
      return result;
    }

    // A GROUP'S EMAIL ADDRESS (#989): set or cleared from the group page's
    // form and `POST /admin-api/groups/set-mail`, both reaching the
    // directory's one setter, which owns the shape rule and the refusals.
    if (action === 'set-mail') {
      const group = String(body.group || '').trim();
      const address = String(body.mail || '').trim();
      const result = groupWriter.setGroupMail(group, address, {
        origin: 'console',
        channel: 'console',
        actor: actor
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.groupsAction(). set-mail refused.");
        return this.refusedBy('STS-ADMIN-0896', result);
      }
      log.debug("Leaving AdminActions.groupsAction(). set-mail " +
                (result.changed ? "changed." : "already so."));
      return result;
    }

    // A GROUP NAMES ITS POLICY OF A KIND (#1235, rule 3cx): the group page's
    // picker and `POST /admin-api/groups/set-policy`, both reaching the
    // directory's one writer, which checks the attribute is a declared
    // reference and the value `default` or a named policy of the realm.
    if (action === 'set-policy') {
      const result = groupWriter.setGroupPolicy(
        String(body.group || '').trim(), String(body.attribute || '').trim(),
        String(body.policy || '').trim(),
        { origin: 'console', channel: 'console',
          actor: actor });
      if (!result.ok) {
        log.debug("Leaving AdminActions.groupsAction(). set-policy refused.");
        return this.refusedBy('STS-ADMIN-0907', result);
      }
      log.debug("Leaving AdminActions.groupsAction(). set-policy " +
                (result.changed ? "changed." : "already so."));
      return result;
    }

    // A GROUP'S OWNERS (#603): one added or taken off at a time, written at
    // once — the group page's Owners tab, and its two operations. Who may
    // be an owner and every refusal are ldap_server.js's.
    if (action === 'add-owner' || action === 'remove-owner') {
      const adding = action === 'add-owner';
      const group = String(body.group || '').trim();
      const owner = String(body.owner || '').trim();
      const options = { origin: 'console', channel: 'console',
                        actor: actor };
      const result: any = adding
        ? groupWriter.addGroupOwner(group, owner, options)
        : groupWriter.removeGroupOwner(group, owner, options);
      if (!result.ok) {
        log.debug("Leaving AdminActions.groupsAction(). " + action +
                  " refused.");
        return this.refusedBy(adding ? 'STS-ADMIN-0852' : 'STS-ADMIN-0853',
                              result);
      }
      log.debug("Leaving AdminActions.groupsAction(). " + action + ": " +
                (result.changed ? "changed." : "already so."));
      return result;
    }

    log.debug("Leaving AdminActions.groupsAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                 'The six are: create, add-member, ' +
                                 'set-mail, set-policy, add-owner, ' +
                                 'remove-owner. ' +
                                 'Removing ' +
                                 'a member is /admin/rbac for the three ' +
                                 'console roles, and an ldapmodify or a SCIM ' +
                                 'PATCH ' +
                                      'for every other group; deleting one ' +
                                      'is an ldapdelete or a SCIM DELETE.'] });
  }

  /**
   * Collects an application's attributes from a body: a JSON `fields` object,
   * then every `field.`-prefixed form field.
   *
   * @param body - the parsed body
   * @returns the attributes by name
   */
  applicationFieldsFrom(body) {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.applicationFieldsFrom().");
    const fields: Record<string, any> = {};
    // A JSON body's own `fields` object first, so a caller sending both gets
    // the flat fields merged over it rather than one of the two silently
    // winning.
    const given = (body && typeof body.fields === 'object' && body.fields) ||
                  {};
    Object.keys(given).forEach(function (name) { fields[name] = given[name]; });
    // THE FIELD GRID'S LISTS (2026-09-30) post one box per value, named
    // `field.<attribute>.<n>`, so they are gathered here in box order. An
    // empty box is dropped from the values; `emptyListBoxesIn()` is what
    // refuses a body carrying one, before this is reached.
    const indexed: Record<string, Array<{ n: number, value: string }>> = {};
    const long = applications.LONG_TEXT_ATTRIBUTES || [];
    Object.keys(body || {}).forEach(function (key) {
      if (key.indexOf(FIELD_PREFIX) !== 0) {
        return;
      }
      const name = key.slice(FIELD_PREFIX.length);
      if (!name) {
        return;
      }
      const box = /^(.+)\.(\d+)$/.exec(name);
      if (box) {
        (indexed[box[1]] = indexed[box[1]] || []).push({
          n: Number(box[2]),
          value: String(body[key] === undefined ? '' : body[key]).trim()
        });
        return;
      }
      // A DOCUMENT (JSON, PEM, XML) is one value whose lines belong
      // together; every other box holds one value per line.
      const whole = String(body[key] === undefined ? '' : body[key]);
      const values = long.indexOf(name) >= 0
        ? (whole.trim() ? [whole.trim()] : [])
        : whole.split(/\r?\n/)
          .map(function (one) { return one.trim(); })
          .filter(function (one) { return one !== ''; });
      if (values.length) {
        fields[name] = values;
      }
    });
    Object.keys(indexed).forEach(function (name) {
      const values = indexed[name].sort(function (a, b) {
        return a.n - b.n;
      }).map(function (one) { return one.value; })
        .filter(function (one) { return one !== ''; });
      if (values.length) {
        fields[name] = values;
      }
    });
    log.debug("Leaving AdminActions.applicationFieldsFrom(). " +
              Object.keys(fields).length +
        " " +
        "field(s).");
    return fields;
  }

  // A LIST BOX WITH NOTHING IN IT (2026-09-30). The field grid posts one box
  // per value of a multi-valued attribute, `field.<attribute>.<n>`, and every
  // box that is there must hold a value: an empty list is NO boxes, so an
  // empty one is a box somebody added and did not fill, and silently dropping
  // it would save a list one shorter than the page showed.
  /**
   * Returns the attributes whose list boxes include an empty one.
   *
   * @param body - the parsed body
   * @returns the attribute names, each once
   */
  emptyListBoxesIn(body) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.emptyListBoxesIn().");
    const out = [];
    Object.keys(body || {}).forEach(function (key) {
      if (key.indexOf(FIELD_PREFIX) !== 0) {
        return;
      }
      const box = /^(.+)\.(\d+)$/.exec(key.slice(FIELD_PREFIX.length));
      if (box && String(body[key] === undefined ? '' : body[key]).trim() ===
          '' && out.indexOf(box[1]) < 0) {
        out.push(box[1]);
      }
    });
    log.debug("Leaving AdminActions.emptyListBoxesIn(). " + out.length +
              " attribute(s).");
    return out;
  }

  /**
   * The refusal sentence for list boxes left empty.
   *
   * @param names - the attributes with an empty box
   * @returns the sentence
   */
  emptyListBoxesSentence(names) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.emptyListBoxesSentence().");
    log.debug("Leaving AdminActions.emptyListBoxesSentence().");
    return 'Every box shown for a list must hold a value. Fill in or delete ' +
           'the empty box' + (names.length === 1 ? '' : 'es') + ' of ' +
           names.join(', ') + '. A list with no values is a list with no ' +
           'boxes.';
  }

  // THE ATTRIBUTES A FIELD-GRID SAVE COVERS: the form's `present` list (it
  // names every field it drew, so a field emptied on the page is cleared),
  // the members of a JSON `fields` object, and every `field.` name posted.
  /**
   * Returns the attributes an `update-fields` body covers.
   *
   * @param body - the parsed body
   * @returns the attribute names, each once
   */
  fieldsCoveredBy(body) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.fieldsCoveredBy().");
    const out = [];
    const note = function (name) {
      const clean = String(name || '').trim();
      if (clean && out.indexOf(clean) < 0) {
        out.push(clean);
      }
    };
    [].concat(body && body.present !== undefined ? body.present : [])
      .forEach(function (one) {
        String(one).split(/[\s,]+/).forEach(note);
      });
    if (body && body.fields && typeof body.fields === 'object') {
      Object.keys(body.fields).forEach(note);
    }
    Object.keys(body || {}).forEach(function (key) {
      if (key.indexOf(FIELD_PREFIX) === 0) {
        note(key.slice(FIELD_PREFIX.length).replace(/\.\d+$/, ''));
      }
    });
    log.debug("Leaving AdminActions.fieldsCoveredBy(). " + out.length +
              " attribute(s).");
    return out;
  }

  /**
   * Saves every attribute a field-grid form or an `update-fields` body
   * covers: a single-valued attribute is set (empty clears it), and a
   * multi-valued one has the values taken out removed and those put in
   * added. An attribute whose values did not change is not written.
   *
   * @param identifier - the application
   * @param body - the parsed body
   * @param protocols - the declared families, when the body carries them
   * @returns `{ ok, changed, errors, message }`
   */
  updateApplicationFields(identifier, body, protocols, actor?) {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.updateApplicationFields(). " +
              "identifier=" + identifier);
    const empty = this.emptyListBoxesIn(body);
    if (empty.length) {
      log.debug("Leaving AdminActions.updateApplicationFields(). An empty " +
                "list box.");
      return this.refused('STS-ADMIN-0834', { ok: false,
        errors: [this.emptyListBoxesSentence(empty)] });
    }
    const entry = applications.get(identifier);
    if (!entry) {
      log.debug("Leaving AdminActions.updateApplicationFields(). No such " +
                "application.");
      return this.refused('STS-ADMIN-0531', { ok: false,
        errors: ['No application called "' + identifier + '" is in this ' +
                 'realm\'s registry.'] });
    }
    const given = this.applicationFieldsFrom(body);
    const covered = this.fieldsCoveredBy(body);
    // THE DECLARED FAMILIES, when the body says it carries them: the form's
    // checkbox column posts nothing when every box is unticked, so the form
    // says `protocolsPresent` and an empty list then means "none".
    const withProtocols = !!(body && (body.protocolsPresent ||
                                      body.protocols !== undefined));
    if (!covered.length && !withProtocols) {
      log.debug("Leaving AdminActions.updateApplicationFields(). Nothing " +
                "named.");
      return this.refused('STS-ADMIN-0835', { ok: false,
        errors: ['Name the attributes to change: `fields` (each member an ' +
                 'attribute, a string or an array of strings; empty clears ' +
                 'it), `protocols`, or both.'] });
    }
    const modes = {};
    applications.editableAttributes().forEach(function (row) {
      modes[row.name] = row.editable;
    });
    const valuesOf = function (value) {
      return [].concat(value === undefined || value === null ? [] : value)
        .map(function (one) { return String(one).trim(); })
        .filter(function (one) { return one !== ''; });
    };
    const changes = [];
    if (withProtocols) {
      changes.push({ attribute: 'appAllowedProtocol',
                     values: valuesOf(protocols && protocols.length
                       ? protocols : body.protocols) });
    }
    covered.forEach(function (name) {
      if (name !== 'appAllowedProtocol') {
        changes.push({ attribute: name, values: valuesOf(given[name]) });
      }
    });
    // oauthConfidential IS THE DETERMINATION THE METHODS MAKE (#466). The
    // field grid no longer edits it. A body that still names it is checked
    // against the methods THIS body leaves — the methods it posts when it
    // posts them, otherwise the ones on the entry — before any attribute is
    // written. Checking each write against the entry as it stands would
    // refuse a save that changes the method and the flag together, because
    // the flag would be compared with the old method. A value that agrees
    // is taken out of the list and written afterwards from the methods, so
    // a stale flag heals. The refusal is returned here so it keeps
    // STS-REG-0363; the batch's own code (STS-ADMIN-0836) would hide it.
    let syncConfidential = false;
    const confidentialChange = changes.filter(function (change) {
      return change.attribute === 'oauthConfidential';
    })[0];
    if (confidentialChange) {
      const methodChange = changes.filter(function (change) {
        return change.attribute === 'oauthTokenEndpointAuthMethod';
      })[0];
      const projected = methodChange ? methodChange.values
        : valuesOf(DomainClasses.OAuthClient.fromEntry(entry.fields)
          .tokenEndpointAuthMethods);
      const determination = applications.oauthConfidentialOf({
        registered: !!entry.registered,
        fields: { oauthTokenEndpointAuthMethod: projected }
      });
      const statedValues = confidentialChange.values;
      const problem = statedValues.length === 1
        ? applications.confidentialDisagreement(statedValues[0],
                                                determination)
        : (statedValues.length
          ? applications.confidentialDisagreement(statedValues.join(' '),
                                                  determination)
          : applications.confidentialClearSentence());
      if (problem) {
        log.debug("Leaving AdminActions.updateApplicationFields(). " +
                  "oauthConfidential disagrees.");
        return this.refused('STS-REG-0363', { ok: false, errors: [problem] });
      }
      syncConfidential = true;
      changes.splice(changes.indexOf(confidentialChange), 1);
    }
    // #825: a hosted session bound that this save would change is checked
    // BEFORE any attribute is written. A later refusal must not leave the
    // earlier fields of the same post already stored.
    const config = this.deps.config;
    const confirm = body && body.confirm;
    const boundRefusals = [];
    changes.forEach(function (change) {
      const name = change.attribute;
      if (modes[name] !== 'set' ||
          !applications.isHostedSessionClient(identifier) ||
          !applications.hostedBoundAttribute(name)) {
        return;
      }
      const current = valuesOf(entry.fields[name]);
      const wanted = change.values;
      const same = current.length === wanted.length &&
        current.every(function (one) { return wanted.indexOf(one) >= 0; });
      if (same) {
        return;
      }
      const refusal = applications.hostedSessionBoundRefusal(identifier,
        name, wanted[0] || '', confirm, config);
      if (refusal) {
        boundRefusals.push(refusal);
      }
    });
    if (boundRefusals.length) {
      const code = boundRefusals.some(function (one) {
        return one.code === 'STS-REG-0369';
      }) ? 'STS-REG-0369' : 'STS-REG-0368';
      log.debug("Leaving AdminActions.updateApplicationFields(). The " +
                "hosted session bound was refused.");
      return this.refused(code, { ok: false,
        errors: boundRefusals.map(function (one) {
          return one.errors[0];
        }) });
    }
    // THE RESPONSE MODES GO LAST (ASVS 5.0.0 10.4.12): a change of
    // `oauthResponseType` re-derives a derived `oauthResponseMode`
    // (`applications.js`'s followDerivedResponseModes()), so the modes this
    // save posts are written after it, against what the entry then holds.
    const modesChange = changes.filter(function (change) {
      return change.attribute === 'oauthResponseMode';
    })[0];
    if (modesChange) {
      changes.splice(changes.indexOf(modesChange), 1);
      changes.push(modesChange);
    }
    const changed = [];
    const errors = [];
    // A METADATA DOCUMENT IN THE SAVE is consumed after every other field
    // is written (the declared families above all, which decide which
    // descriptor is read), as `set` consumes one: consumeWrittenMetadata().
    let metadataDocument = '';
    // Each attribute its own savepoint (#1590 P7, rcbj's Q4): this save
    // keeps partial success, and an attribute it refused is left exactly
    // as it was, its removes and adds undone together. What the savepoint
    // could not undo (memory mode, or no unit) the guard puts back.
    const appSelf = this;
    const guard: FieldGuard = {
      read: function (name) {
        const now = applications.get(identifier);
        return now ? valuesOf(now.fields[name]).map(String) : null;
      },
      restore: function (name, held) {
        const now = guard.read(name) || [];
        return appSelf.putBack(now, held, modes[name] !== 'set',
                               function (verb, value) {
          return applications.updateApplication(identifier, {
            mode: verb, attribute: name, value: value, confirm: confirm });
        });
      }
    };
    this.eachFieldAtomic(changes, errors, function (change) {
      const name = change.attribute;
      const mode = modes[name];
      if (!mode) {
        errors.push(name + ' cannot be edited here.');
        return;
      }
      let current = valuesOf(entry.fields[name]);
      const wanted = change.values;
      if (name === 'samlSpMetadata' && wanted.length === 1 &&
          !(current.length === 1 && current[0] === wanted[0])) {
        metadataDocument = wanted[0];
        return;
      }
      // `none` BESIDE ANOTHER METHOD (2026-10-01) is refused for the whole
      // list before any of it is written: the removes and adds below go one
      // value at a time, and the first add would land before the second was
      // refused.
      const listProblem = name === 'oauthTokenEndpointAuthMethod'
        ? applications.authMethodsProblem(wanted) : '';
      if (listProblem) {
        errors.push(listProblem);
        return;
      }
      const same = current.length === wanted.length &&
        current.every(function (one) { return wanted.indexOf(one) >= 0; });
      if (same) {
        return;
      }
      // A response mode list the save CHANGED is the administrator's whole
      // list: its removes and adds are worked out against the entry as the
      // response types above left it, not as the form was drawn. One the
      // save posted unchanged was returned above, so a list the response
      // types re-derived is not put back.
      if (name === 'oauthResponseMode') {
        const now = applications.get(identifier);
        current = valuesOf(now ? now.fields[name] : entry.fields[name]);
      }
      if (mode === 'set') {
        if (wanted.length > 1) {
          errors.push(name + ' holds one value, and ' + wanted.length +
                      ' were given.');
          return;
        }
        const set = applications.updateApplication(identifier, {
          mode: 'set', attribute: name, value: wanted[0] || '',
          confirm: confirm });
        if (set.ok) {
          changed.push(name);
        } else {
          (set.errors || []).forEach(function (one) { errors.push(one); });
        }
        return;
      }
      let ok = true;
      current.filter(function (one) { return wanted.indexOf(one) < 0; })
        .forEach(function (value) {
          const removed = applications.updateApplication(identifier, {
            mode: 'remove', attribute: name, value: value });
          if (!removed.ok) {
            ok = false;
            (removed.errors || []).forEach(function (one) {
              errors.push(one);
            });
          }
        });
      wanted.filter(function (one) { return current.indexOf(one) < 0; })
        .forEach(function (value) {
          const added = applications.updateApplication(identifier, {
            mode: 'add', attribute: name, value: value });
          if (!added.ok) {
            ok = false;
            (added.errors || []).forEach(function (one) {
              errors.push(one);
            });
          }
        });
      if (ok) {
        changed.push(name);
      }
    }, guard);
    // A FAMILY THIS SAVE ADDED gets its primary name from the identifier
    // when the attribute is empty and this body did not name it (#393). A
    // re-save of the same families writes nothing, so an entry that
    // deliberately has no client_id keeps that. An explicit list, or an
    // explicit clear, is in `covered` and wins. The protocol change above
    // has already been written, which is what lets the family's own check
    // see the new declaration.
    if (!errors.length && withProtocols) {
      const previous = valuesOf(DomainClasses.Application
        .fromEntry(entry.fields).allowedProtocols);
      const posted = valuesOf(protocols && protocols.length
        ? protocols : body.protocols);
      const addedFamilies = posted.filter(function (id) {
        return previous.indexOf(id) < 0;
      });
      const fresh = applications.get(identifier);
      const names = fresh && addedFamilies.length
        ? applications.primaryNameAttributes(addedFamilies) : [];
      names.forEach(function (name) {
        if (covered.indexOf(name) >= 0 ||
            valuesOf(fresh.fields[name]).length) {
          return;
        }
        const verb = modes[name] === 'set' ? 'set' : 'add';
        const written = applications.updateApplication(identifier, {
          mode: verb, attribute: name,
          value: fresh.identifier || identifier });
        if (written.ok) {
          changed.push(name);
        } else {
          (written.errors || []).forEach(function (one) {
            errors.push(one);
          });
        }
      });
    }
    if (!errors.length && metadataDocument) {
      const consumed = this.consumeWrittenMetadata(identifier,
                                                   metadataDocument, actor);
      if (consumed.ok) {
        changed.push('samlSpMetadata');
      } else {
        (consumed.errors || []).forEach(function (one) {
          errors.push(one);
        });
      }
    }
    if (errors.length) {
      log.debug("Leaving AdminActions.updateApplicationFields(). " +
                errors.length + " refusal(s).");
      return this.refused('STS-ADMIN-0836', { ok: false, changed: changed,
        errors: (changed.length
          ? ['Saved ' + changed.join(', ') + '; the rest was refused:']
          : []).concat(errors) });
    }
    if (syncConfidential) {
      const synced = applications.writeOauthConfidential(identifier);
      if (synced && synced.errors) {
        log.debug("Leaving AdminActions.updateApplicationFields(). The " +
                  "client type was not stored.");
        return this.refusedBy('STS-REG-0020', synced);
      }
      if (synced && synced.changed) {
        changed.push('oauthConfidential');
      }
    }
    log.debug("Leaving AdminActions.updateApplicationFields(). " +
              changed.length + " attribute(s) changed.");
    return { ok: true, changed: changed,
             application: applications.get(identifier),
             message: changed.length
               ? 'Saved ' + changed.length + ' attribute(s) of "' +
                 identifier + '": ' + changed.join(', ') + '.'
               : 'Nothing changed: every field already held what was ' +
                 'submitted.' };
  }

  // ---------------------------------------------------------------------------
  // A SERVICE PROVIDER'S METADATA DOCUMENT WRITTEN TO ITS ENTRY, CONSUMED.
  //
  // `samlSpMetadata` is the document, and what the document REGISTERS — each
  // assertion consumer service with its binding (`samlAcsEndpoint`), each
  // single logout service, the signing and encryption certificates, the
  // flags — is written beside it by `spMetadata.consume()` in one save. A
  // `set`, an `add` or the field grid's save that stored the text alone left
  // an entry whose document said artifact-01 and whose endpoints said
  // nothing, so SAML 1.1's profileFor() fell back to saml11.defaultProfile
  // and a shire registered on the artifact profile got a Browser/POST form
  // (run 22, sts_saml11.js's Browser/Artifact section, on an entry a
  // development sighting had filed before the job registered it). The
  // create door and the upload already consumed; this is the third door,
  // and it answers as they do. Consuming writes the document itself, so a
  // refused one changes nothing on the entry (STS-ADMIN-0935).
  // ---------------------------------------------------------------------------
  private consumeWrittenMetadata(identifier, text, actor) {
    const { log, applications, spMetadata } = this.deps;
    log.debug("Entering AdminActions.consumeWrittenMetadata(). " +
              "identifier=" + identifier);
    const consumed = spMetadata.upload(identifier, text, actor || '');
    if (!consumed.ok) {
      log.debug("Leaving AdminActions.consumeWrittenMetadata(). Refused.");
      return this.refused('STS-ADMIN-0935', { ok: false,
        errors: ['The metadata document was not written, because it was ' +
                 'refused: '].concat(consumed.errors || []) });
    }
    log.debug("Leaving AdminActions.consumeWrittenMetadata(). Consumed.");
    return { ok: true, changed: true,
             application: applications.get(identifier),
             message: String(consumed.message || '') };
  }

  // ---------------------------------------------------------------------------
  // A SAVED WRITE THAT LEAVES A wstrustJwtScope VALUE THE SCOPE POLICY WILL
  // DROP (#488): the reply says so. The write stands (#485); the reply
  // carries `warnings`, the list `scopePolicy.configuredScopeWarnings()`
  // gives (the same list the application's GET view and the console's cell
  // carry, rule 7), and its sentences after the reply's `message`, which is
  // what the console's Save shows. A refused write and a clean one are
  // returned as they came.
  // ---------------------------------------------------------------------------
  private withScopeWarnings(identifier, result) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.withScopeWarnings().");
    if (!result || result.ok === false || !identifier) {
      log.debug("Leaving AdminActions.withScopeWarnings(). Not saved.");
      return result;
    }
    let warnings = [];
    try {
      warnings = require('../common/scope_policy')
        .configuredScopeWarnings(identifier) || [];
    } catch (e) {
      // A policy that cannot be asked costs the warning, never the write.
      log.debug("Caught in AdminActions.withScopeWarnings(): " +
                ((e && e.message) || e));
      warnings = [];
    }
    if (!warnings.length) {
      log.debug("Leaving AdminActions.withScopeWarnings(). None.");
      return result;
    }
    const said = warnings.map(function (one) {
      return String(one.text);
    }).join(' ');
    log.debug("Leaving AdminActions.withScopeWarnings(). " + warnings.length +
              ".");
    return Object.assign({}, result, {
      warnings: warnings,
      message: (result.message ? String(result.message) + ' ' : 'Saved. ') +
               'WARNING: ' + said });
  }

  // ---------------------------------------------------------------------------
  // A PERSON'S FIELD GRID SAVE (2026-10-01), `updateApplicationFields()`'s
  // shape for a person. Every attribute the body covers is brought to the
  // values given — a single-valued one SET (empty clears it), a multi-valued
  // one with the values taken out removed and those put in added — through
  // `ldap/person_editor.ts`'s `update()`, so every rule an edit of one
  // attribute holds (the allowlist, a value's shape, a MUST attribute, the
  // entry's own name, the audit row) holds here. An attribute whose values
  // did not change is not written. What one attribute refuses does not undo
  // another: the reply names what was saved and every refusal.
  // ---------------------------------------------------------------------------
  /**
   * Saves every attribute a person's field-grid form or an `update-fields`
   * body covers.
   *
   * @param who - the person, as /admin/users names them
   * @param body - the parsed body: `fields` (JSON), `field.<name>` and
   *   `field.<name>.<n>` boxes, and `present`
   * @param ctx - `actor` and `via`, for the audit rows
   * @returns `{ ok, changed, errors, message }`
   */
  // A SAVEPOINT OF A FIELD-GRID SAVE (ASVS 5.0.0 2.3.3, #1590 P7, rcbj's
  // Q4): `fn` runs as a savepoint of the request's unit, and when it calls
  // `writeScope.abort()` only its own writes are undone. Outside a unit (a
  // caller with none, or units switched off) it runs as it always did, and
  // `abort()` answers false, so a caller's own putting-back still runs.
  private fieldSavepoint(name: string, fn: () => any): any {
    const { log } = this.deps;
    log.debug("Entering AdminActions.fieldSavepoint(). " + name);
    if (!writeScope.current()) {
      log.debug("Leaving AdminActions.fieldSavepoint(). No unit.");
      return fn();
    }
    const out = writeScope.unit(name, fn);
    log.debug("Leaving AdminActions.fieldSavepoint().");
    return out;
  }

  // EACH ATTRIBUTE OF A FIELD-GRID SAVE IS ITS OWN SAVEPOINT (#1590 P7). A
  // list is edited by adds and removes, and a refusal of one of them after
  // another had been written left the attribute half-changed: an attribute
  // whose `edit` added to `errors` is rolled back whole, and only it.
  // An item is an attribute's name, or a change naming it (`attribute`).
  //
  // WHAT A SAVEPOINT CANNOT PUT BACK IS PUT BACK BY HAND. In memory mode
  // the directory keeps no before-image (persistence/CLAUDE.md, *What P1
  // does not close*), so an aborted savepoint leaves a directory write
  // standing, and outside a unit nothing is undone at all. With `guard`,
  // a refused attribute is read back after its savepoint and, where it no
  // longer holds what it held before, written back by hand; with a store
  // the rollback has already restored it and nothing is written. A value
  // that could not be put back is a refusal of its own.
  private eachFieldAtomic(items: any[], errors: string[],
                          edit: (item: any) => void,
                          guard?: FieldGuard): void {
    const { log } = this.deps;
    log.debug("Entering AdminActions.eachFieldAtomic(). " + items.length);
    const self = this;
    items.forEach(function (item) {
      const name = typeof item === 'string' ? item : String(item.attribute);
      const held = guard ? guard.read(name) : null;
      const before = errors.length;
      self.fieldSavepoint('field:' + name, function () {
        edit(item);
        if (errors.length > before) {
          writeScope.abort(name + ' was refused');
        }
      });
      if (guard && held && errors.length > before &&
          !self.sameValues(guard.read(name), held) &&
          !guard.restore(name, held)) {
        errors.push(name + ' was refused, and could not be put back.');
      }
    });
    log.debug("Leaving AdminActions.eachFieldAtomic().");
  }

  // Two lists of an attribute's values hold the same values, in any order.
  private sameValues(a: string[] | null, b: string[] | null): boolean {
    const { log } = this.deps;
    log.debug("Entering self.sameValues().");
    const sorted = function (list) {
      return (list || []).map(String).sort();
    };
    const x = sorted(a);
    const y = sorted(b);
    const same = x.length === y.length && x.every(function (one, i) {
      return one === y[i];
    });
    log.debug("Leaving self.sameValues().");
    return same;
  }

  // Writes `held` back over what an attribute holds now, by the editor's
  // own acts (`write(mode, value)`): one `set` for a single value, or the
  // missing values added and the extra ones removed for a list. Answers
  // whether every write was accepted.
  private putBack(now: string[], held: string[], multi: boolean,
                  write: (mode: string, value: string) => any): boolean {
    const { log } = this.deps;
    log.debug("Entering self.putBack().");
    const results = multi
      ? held.filter(function (one) {
        return now.indexOf(one) < 0;
      }).map(function (value) {
        return write('add', value);
      }).concat(now.filter(function (one) {
        return held.indexOf(one) < 0;
      }).map(function (value) {
        return write('remove', value);
      }))
      : [write('set', held[0] || '')];
    const ok = results.every(function (one) {
      return one && one.ok;
    });
    log.debug("Leaving self.putBack(). ok=" + ok);
    return ok;
  }

  updatePersonFields(who, body, ctx) {
    const { log, personEditor } = this.deps;
    log.debug("Entering AdminActions.updatePersonFields(). who=" + who);
    if (!who) {
      log.debug("Leaving AdminActions.updatePersonFields(). No person.");
      return this.refused('STS-ADMIN-0518', { ok: false, errors: ['Name ' +
          'the person in `user`.'] });
    }
    const empty = this.emptyListBoxesIn(body);
    if (empty.length) {
      log.debug("Leaving AdminActions.updatePersonFields(). An empty list " +
                "box.");
      return this.refused('STS-ADMIN-0834', { ok: false,
        errors: [this.emptyListBoxesSentence(empty)] });
    }
    const editor = personEditor.editorFor(who);
    if (!editor) {
      log.debug("Leaving AdminActions.updatePersonFields(). Nobody there.");
      return this.refused('STS-LDAP-0102', { ok: false, errors: ['There is ' +
          'no person called "' + who.slice(0, 80) + '" in this realm\'s ' +
          'directory.'] });
    }
    const given = this.applicationFieldsFrom(body);
    const covered = this.fieldsCoveredBy(body);
    if (!covered.length) {
      log.debug("Leaving AdminActions.updatePersonFields(). Nothing named.");
      return this.refused('STS-ADMIN-0838', { ok: false,
        errors: ['Name the attributes to change in `fields`: each member an ' +
                 'attribute, a string or an array of strings; empty clears ' +
                 'it.'] });
    }
    const rows = {};
    editor.attributes.forEach(function (row) {
      rows[row.name.toLowerCase()] = row;
    });
    const valuesOf = function (value) {
      return [].concat(value === undefined || value === null ? [] : value)
        .map(function (one) { return String(one).trim(); })
        .filter(function (one) { return one !== ''; });
    };
    const wantedFor = function (asked, row) {
      log.debug("Entering wantedFor().");
      const wanted = [];
      valuesOf(given[asked] !== undefined ? given[asked] : given[row.name])
        .forEach(function (one) {
          if (!wanted.some(function (held) {
            return held.toLowerCase() === one.toLowerCase();
          })) {
            wanted.push(one);
          }
        });
      log.debug("Leaving wantedFor().");
      return wanted;
    };
    const unchanged = function (current, wanted) {
      log.debug("Entering unchanged().");
      log.debug("Leaving unchanged().");
      return current.length === wanted.length &&
        current.every(function (one) { return wanted.indexOf(one) >= 0; });
    };
    // WHAT CAN BE REFUSED FROM THE EDITOR ALONE IS REFUSED BEFORE ANYTHING
    // IS WRITTEN (#3019): an attribute not edited here, and more than one
    // value for an attribute that holds one. A refused save must change
    // nothing, and where the directory keeps no before-image (memory mode)
    // the put-back below is a second write, which leaves the values right
    // and moves the entry's modifyTimestamp — what sts_unit_atomicity's
    // section B caught. The savepoint and the put-back remain for a refusal
    // only a write can find.
    const early = [];
    covered.forEach(function (asked) {
      const row = rows[asked.toLowerCase()];
      if (!row) {
        return;
      }
      const wanted = wantedFor(asked, row);
      if (unchanged(row.values.map(String), wanted)) {
        return;
      }
      if (!row.editable) {
        early.push(row.name + ' is not edited here. ' + row.why);
      } else if (!row.multi && wanted.length > 1) {
        early.push(row.name + ' holds one value, and ' + wanted.length +
                   ' were given.');
      }
    });
    if (early.length) {
      log.debug("Leaving AdminActions.updatePersonFields(). " +
                early.length + " refusal(s) before any write.");
      return this.refused('STS-ADMIN-0839', { ok: false, changed: [],
        errors: ['Nothing was saved, because part of it was refused:']
          .concat(early) });
    }
    const changed = [];
    const errors = [];
    const context = { actor: ctx && ctx.actor, via: ctx && ctx.via };
    const self = this;
    // THE WHOLE SAVE IS ONE SAVEPOINT, EACH ATTRIBUTE ONE INSIDE IT (#1590
    // P7): a refusal anywhere rolls the save back, which is what #1555 put
    // back by hand below — and a rollback cannot half-fail.
    this.fieldSavepoint('the field save of ' + who,
                                       function () {
      self.eachFieldAtomic(covered, errors, function (asked) {
        const row = rows[asked.toLowerCase()];
        if (!row) {
          // Refused by the editor, which names the door to use instead.
          const refusal = personEditor.update(who, { attribute: asked,
            mode: 'set', value: '' }, context);
          (refusal.errors || [asked + ' is not edited here.'])
            .forEach(function (one) { errors.push(one); });
          return;
        }
        const name = row.name;
        const current = row.values.map(String);
        const wanted = wantedFor(asked, row);
        if (unchanged(current, wanted)) {
          return;
        }
        if (!row.editable) {
          errors.push(name + ' is not edited here. ' + row.why);
          return;
        }
        if (!row.multi || wanted.length <= 1 && !current.length) {
          if (wanted.length > 1) {
            errors.push(name + ' holds one value, and ' + wanted.length +
                        ' were given.');
            return;
          }
          const set = personEditor.update(who, { attribute: name, mode: 'set',
                                                 value: wanted[0] || '' },
                                          context);
          if (set.ok) {
            changed.push(name);
          } else {
            (set.errors || []).forEach(function (one) { errors.push(one); });
          }
          return;
        }
        // A LIST: the values put in are ADDED before the ones taken out are
        // removed, so a MUST attribute (cn) changed from one value to another
        // is never empty in between.
        let ok = true;
        const lower = function (list) {
          return list.map(function (one) { return one.toLowerCase(); });
        };
        wanted.filter(function (one) {
          return lower(current).indexOf(one.toLowerCase()) < 0;
        }).forEach(function (value) {
          const added = personEditor.update(who, { attribute: name,
                                                   mode: 'add', value: value },
                                            context);
          if (!added.ok) {
            ok = false;
            (added.errors || []).forEach(function (one) { errors.push(one); });
          }
        });
        current.filter(function (one) {
          return lower(wanted).indexOf(one.toLowerCase()) < 0;
        }).forEach(function (value) {
          const removed = personEditor.update(who, { attribute: name,
                                                     mode: 'remove',
                                                     value: value }, context);
          if (!removed.ok) {
            ok = false;
            (removed.errors || []).forEach(function (one) {
              errors.push(one);
            });
          }
        });
        if (ok) {
          changed.push(name);
        }
      });
      return errors.length > 0 &&
        writeScope.abort('part of the field save of ' + who + ' was refused');
    });
    if (errors.length) {
      // ALL OR NOTHING (#1555, ASVS 5.0.0 2.3.3): a save that is partly refused
      // puts back what it had already changed. The savepoint's rollback
      // above does it where the directory keeps a before-image; what it
      // could not (memory mode, or no unit) is read back and put back here
      // by hand, every attribute the save covered, a half-changed list
      // included. With a store nothing differs and nothing is written.
      const now = {};
      (personEditor.editorFor(who) || { attributes: [] }).attributes
        .forEach(function (one) {
          now[one.name.toLowerCase()] = one.values.map(String);
        });
      const notRestored = covered.map(function (asked) {
        return rows[asked.toLowerCase()];
      }).filter(function (row, i, all) {
        return row && all.indexOf(row) === i;
      }).filter(function (row) {
        const held = row.values.map(String);
        const there = now[row.name.toLowerCase()] || [];
        if (self.sameValues(there, held)) {
          return false;
        }
        return !self.putBack(there, held, !!row.multi,
                                     function (mode, value) {
          return personEditor.update(who, { attribute: row.name, mode: mode,
                                            value: value }, context);
        });
      }).map(function (row) {
        return row.name;
      });
      log.debug("Leaving AdminActions.updatePersonFields(). " +
                errors.length + " refusal(s).");
      return this.refused('STS-ADMIN-0839', { ok: false,
        changed: notRestored,
        errors: (notRestored.length
          ? ['Part of this was refused, and these could not be put back: ' +
             notRestored.join(', ') + '.']
          : ['Nothing was saved, because part of it was refused:'])
          .concat(errors) });
    }
    log.debug("Leaving AdminActions.updatePersonFields(). " +
              changed.length + " attribute(s) changed.");
    return { ok: true, changed: changed, user: who,
             message: changed.length
               ? 'Saved ' + changed.length + ' attribute(s) of ' + who +
                 ': ' + changed.join(', ') + '.'
               : 'Nothing changed: every field already held what was ' +
                 'submitted.' };
  }

  // `context` is what an action may not derive from a parsed body: the
  // authorization servers of the realm the request arrived in, which
  // `load-resource-metadata` compares a document against and which are
  // addressed by the base URL of the REQUEST. The route computes it and hands
  // it down — `listField()`'s arrangement one argument along — so this function
  // still never sees `req`.
  // -------------------------------------------------------------------------
  // ONE CATALOGUE ENTRY, FROM NAMED FIELDS (#432 phase 4). A list field is a
  // JSON array or text with one value per line; `schema` and `limits` are
  // JSON (text or an object); `bearer` is true, false or empty for no rule;
  // `maxLifetimeS` a whole number or empty. What the definition may say is
  // `applications.authorizationDetailsTypeOf()`'s, asked before anything is
  // written.
  // -------------------------------------------------------------------------
  private accessTypeDefinitionFrom(body: any): any {
    const { log } = this.deps;
    log.debug("Entering AdminActions.accessTypeDefinitionFrom().");
    const out: any = { type: String(body.type || '').trim() };
    const text = function (name: string): string {
      log.debug("Entering text().");
      log.debug("Leaving text().");
      return body[name] === undefined || body[name] === null ? ''
        : String(body[name]).trim();
    };
    const list = function (name: string): string[] | null {
      log.debug("Entering list().");
      const value = body[name];
      if (value === undefined || value === null || value === '') {
        log.debug("Leaving list(). Absent.");
        return null;
      }
      log.debug("Leaving list().");
      return (Array.isArray(value) ? value : String(value).split(/\r?\n/))
        .map(function (one: any): string { return String(one).trim(); })
        .filter(function (one: string): boolean { return !!one; });
    };
    const json = function (name: string): any {
      log.debug("Entering json().");
      const value = body[name];
      if (value === undefined || value === null || value === '') {
        log.debug("Leaving json(). Absent.");
        return undefined;
      }
      if (typeof value === 'object') {
        log.debug("Leaving json(). An object.");
        return value;
      }
      try {
        log.debug("Leaving json().");
        return JSON.parse(String(value));
      } catch (e) {
        log.debug("Caught in AdminActions.accessTypeDefinitionFrom(): " +
                  ((e && e.message) || e));
        // Not JSON: handed on as text, which the grammar then refuses with
        // a sentence naming the member.
        log.debug("Leaving json(). Not JSON.");
        return String(value);
      }
    };
    if (text('description')) {
      out.description = text('description');
    }
    // `requiredMembers` is the body's name for the definition's `required`:
    // a body member called `required` would collide with the JSON Schema
    // keyword the management API's request schema is written in.
    // `notForPolicy` (#564, P5): the member paths a fine-grained policy
    // deliberately never sees, one per line like the others.
    ['locations', 'actions', 'datatypes', 'privileges', 'requiredMembers',
     'consentActions', 'derivableFrom', 'introspectionClaims',
     'notForPolicy']
      .forEach(function (name: string): void {
        const values = list(name);
        if (values && values.length) {
          out[name === 'requiredMembers' ? 'required' : name] = values;
        }
      });
    if (text('interaction')) {
      out.interaction = text('interaction');
    }
    const bearer = body.bearer === true || body.bearer === false
      ? String(body.bearer) : text('bearer');
    if (bearer === 'true' || bearer === 'false') {
      out.bearer = bearer === 'true';
    } else if (bearer) {
      out.bearer = bearer;
    }
    if (text('maxLifetimeS')) {
      const seconds = Number(text('maxLifetimeS'));
      out.maxLifetimeS = Number.isFinite(seconds) ? seconds
                                                  : text('maxLifetimeS');
    }
    if (text('acr')) {
      out.acr = text('acr');
    }
    const schema = json('schema');
    if (schema !== undefined) {
      out.schema = schema;
    }
    const limits = json('limits');
    if (limits !== undefined) {
      out.limits = limits;
    }
    // THE MAPPING'S ROWS (#564, P5): a JSON array, or its text from the
    // declare form. Written whole here; the tab's per-row forms are
    // `set-access-type-row` and `remove-access-type-row`.
    const xacml = json('xacml');
    if (xacml !== undefined) {
      out.xacml = xacml;
    }
    log.debug("Leaving AdminActions.accessTypeDefinitionFrom().");
    return out;
  }

  // The `set-access-type` and `remove-access-type` actions (see the switch).
  private accessTypeAction(action: string, identifier: string,
                           body: any): any {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.accessTypeAction(). " + action);
    const entry = applications.get(identifier);
    if (!entry) {
      log.debug("Leaving AdminActions.accessTypeAction(). No entry.");
      return this.refused('STS-REG-0294', { ok: false,
        errors: ['There is no application called "' + identifier + '".'] });
    }
    const type = String(body.type || '').trim();
    const held = [].concat((entry.fields || {}).oauthAuthorizationDetailsType ||
                           []).map(String);
    const mine = held.filter(function (value: string): boolean {
      return applications.authorizationDetailsTypeOf(value).type === type;
    });
    if (action === 'remove-access-type') {
      if (!mine.length) {
        log.debug("Leaving AdminActions.accessTypeAction(). Not held.");
        return this.refused('STS-REG-0295', { ok: false,
          errors: ['The application "' + identifier + '" declares no ' +
                   'access type "' + type.slice(0, 120) + '".'] });
      }
      for (let i = 0; i < mine.length; i++) {
        const gone = applications.updateApplication(identifier, {
          mode: 'remove', attribute: 'oauthAuthorizationDetailsType',
          value: mine[i] });
        if (!gone.ok) {
          log.debug("Leaving AdminActions.accessTypeAction(). Remove " +
                    "refused.");
          return this.refusedBy('STS-REG-0295', gone);
        }
      }
      log.debug("Leaving AdminActions.accessTypeAction(). Removed.");
      return { ok: true, application: identifier, type: type,
               message: 'The access type "' + type + '" was taken off "' +
                        identifier + '". A right of it is now refused by ' +
                        'RFC 9396 in every mode and by GNAP in product ' +
                        'mode.' };
    }
    const definition = this.accessTypeDefinitionFrom(body);
    const value = JSON.stringify(definition);
    const parsed = applications.authorizationDetailsTypeOf(value);
    if (parsed.problem) {
      log.debug("Leaving AdminActions.accessTypeAction(). Refused: " +
                parsed.problem);
      return this.refused('STS-REG-0294', { ok: false,
        errors: ['The access type was not saved: ' + parsed.problem + '.'] });
    }
    let added: any = { ok: true };
    for (let j = 0; added.ok && j < mine.length; j++) {
      added = applications.updateApplication(identifier, {
        mode: 'remove', attribute: 'oauthAuthorizationDetailsType',
        value: mine[j] });
    }
    // One that would not go leaves the rest as they were.
    added = !added.ok ? added : applications.updateApplication(identifier, {
      mode: 'add', attribute: 'oauthAuthorizationDetailsType', value: value });
    if (!added.ok) {
      // PUT BACK what was there, so a refused replacement does not leave the
      // type undeclared.
      mine.forEach(function (old: string): void {
        applications.updateApplication(identifier, {
          mode: 'add', attribute: 'oauthAuthorizationDetailsType',
          value: old });
      });
      log.debug("Leaving AdminActions.accessTypeAction(). Write refused.");
      return this.refusedBy('STS-REG-0294', added);
    }
    log.debug("Leaving AdminActions.accessTypeAction(). Saved.");
    return { ok: true, application: identifier, type: type,
             definition: definition,
             message: 'The access type "' + type + '" is ' +
                      (mine.length ? 'replaced' : 'declared') + ' on "' +
                      identifier + '": RFC 9396 authorization_details and ' +
                      'GNAP access rights of it are read against this ' +
                      'definition from the next request.' };
  }

  // -------------------------------------------------------------------------
  // A TYPE'S MAPPING, ONE ROW AT A TIME (#564, P5), from the Access types
  // tab's XACML mapping sub-tabs: `set-access-type-row` adds the row for a
  // member path or replaces the one already there, `remove-access-type-row`
  // takes it off, and `set-not-for-policy` replaces the list of paths the
  // policy deliberately never sees. AuthZEN's catalogue (`set-attribute`,
  // `remove-attribute` on `authzen_admin.ts`) is the model: a row keyed by
  // what it maps, replaced rather than doubled.
  //
  // **THE SAME DOOR AS `set-access-type`.** Each rewrites the one
  // `oauthAuthorizationDetailsType` value of the type through
  // `updateApplication()`, which holds the grammar (`STS-REG-0112`, the
  // reserved identifiers among it) and, on an application that enforces
  // fine-grained authorization, the coverage (`STS-FGA-0019`): a remove that
  // would leave a member uncovered there is refused with the paths named.
  //
  // **A ROW IS READ BEFORE IT IS WRITTEN**, by `fga_map.ts`'s `parseRow()`
  // — the grammar's own reader, not a copy — so a refusal can say which
  // FIELD of the form was wrong (`field`), and the console draws the
  // sentence beside that box rather than at the top of the page.
  // -------------------------------------------------------------------------
  /**
   * The field of the row form a mapping problem is about, read off the
   * grammar's sentence (`row.attributeId: …`, `xacml[2].category must…`).
   *
   * @param problem - the grammar's sentence
   * @returns `path`, `attributeId`, `category`, `dataType`,
   *   `multiplicity`, `notForPolicy`, or ''
   */
  private mappingFieldOf(problem: string): string {
    const { log } = this.deps;
    log.debug("Entering AdminActions.mappingFieldOf().");
    const text = String(problem || '');
    const row = /(?:^row|\])\.(path|attributeId|category|dataType|multiplicity|description)\b/
      .exec(text);
    const field = row ? row[1]
      : (/notForPolicy/.test(text) ? 'notForPolicy' : '');
    log.debug("Leaving AdminActions.mappingFieldOf(). " + (field || '-'));
    return field;
  }

  // The type's definition as an object to change: the stored JSON, or a
  // bare type name as `{ type }`. A value that is neither cannot be held,
  // since every write door refuses one; it is read as its name.
  private definitionObjectOf(stored: string): any {
    const { log } = this.deps;
    log.debug("Entering AdminActions.definitionObjectOf().");
    let parsed: any = null;
    try {
      parsed = JSON.parse(String(stored));
    } catch (e) {
      log.debug("Caught in AdminActions.definitionObjectOf(): " +
                ((e && e.message) || e));
      // A bare type name, which the grammar allows and JSON does not.
      parsed = null;
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      log.debug("Leaving AdminActions.definitionObjectOf(). An object.");
      return parsed;
    }
    log.debug("Leaving AdminActions.definitionObjectOf(). A name.");
    return { type: typeof parsed === 'string' ? parsed : String(stored) };
  }

  // Replaces the values `mine` with `value` on the entry, putting them back
  // when the new one is refused — `set-access-type`'s order, so a refused
  // write never leaves the type undeclared.
  private replaceAccessTypeValue(identifier: string, mine: string[],
                                 value: string): any {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.replaceAccessTypeValue().");
    let added: any = { ok: true };
    for (let j = 0; added.ok && j < mine.length; j++) {
      added = applications.updateApplication(identifier, {
        mode: 'remove', attribute: 'oauthAuthorizationDetailsType',
        value: mine[j] });
    }
    // One that would not go leaves the rest as they were.
    added = !added.ok ? added : applications.updateApplication(identifier, {
      mode: 'add', attribute: 'oauthAuthorizationDetailsType', value: value });
    if (!added.ok) {
      mine.forEach(function (old: string): void {
        applications.updateApplication(identifier, {
          mode: 'add', attribute: 'oauthAuthorizationDetailsType',
          value: old });
      });
      log.debug("Leaving AdminActions.replaceAccessTypeValue(). Refused.");
      return added;
    }
    log.debug("Leaving AdminActions.replaceAccessTypeValue().");
    return added;
  }

  // The `set-access-type-row`, `remove-access-type-row` and
  // `set-not-for-policy` actions (see the switch).
  private accessTypeMappingAction(action: string, identifier: string,
                                  body: any): any {
    const self = this;
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.accessTypeMappingAction(). " + action);
    // Lazy, as every reach from here into a family's library is: `fga_map`
    // is pure and loads nothing, but this file may be required at 18.
    const fgaMap = require('../xacml/fga_map');
    const entry = applications.get(identifier);
    if (!entry) {
      log.debug("Leaving AdminActions.accessTypeMappingAction(). No entry.");
      return this.refused('STS-REG-0295', { ok: false,
        errors: ['There is no application called "' + identifier + '".'] });
    }
    const type = String(body.type || '').trim();
    const held = [].concat((entry.fields || {}).oauthAuthorizationDetailsType ||
                           []).map(String);
    const mine = held.filter(function (value: string): boolean {
      return applications.authorizationDetailsTypeOf(value).type === type;
    });
    if (!mine.length) {
      log.debug("Leaving AdminActions.accessTypeMappingAction(). Not held.");
      return this.refused('STS-REG-0295', { ok: false, type: type,
        errors: ['The application "' + identifier + '" declares no ' +
                 'access type "' + type.slice(0, 120) + '".'] });
    }
    const definition = this.definitionObjectOf(mine[0]);
    const rows = Array.isArray(definition.xacml) ? definition.xacml : [];
    const text = function (name: string): string {
      log.debug("Entering text().");
      log.debug("Leaving text().");
      return body[name] === undefined || body[name] === null ? ''
        : String(body[name]).trim();
    };
    let said = '';
    if (action === 'set-access-type-row') {
      const row: any = { path: text('path'), attributeId: text('attributeId') };
      ['category', 'dataType', 'multiplicity', 'description']
        .forEach(function (name: string): void {
          if (text(name)) {
            row[name] = text(name);
          }
        });
      const checked = fgaMap.FgaMap.parseRow(row, 'row');
      if (!checked.row) {
        log.debug("Leaving AdminActions.accessTypeMappingAction(). The " +
                  "row does not read.");
        return this.refused('STS-FGA-0023', { ok: false, type: type,
          field: this.mappingFieldOf(checked.problem),
          errors: ['The row was not saved: ' + checked.problem + '.'] });
      }
      const path = checked.row.path;
      row.path = path;
      const kept = rows.filter(function (one: any): boolean {
        return !(one && String(one.path || '').trim() === path);
      });
      said = (kept.length < rows.length ? 'Replaced' : 'Added') +
        ' the row mapping ' + path + ' to ' + checked.row.attributeId;
      definition.xacml = kept.concat([row]);
    } else if (action === 'remove-access-type-row') {
      const path = text('path');
      const kept = rows.filter(function (one: any): boolean {
        return !(one && String(one.path || '').trim() === path);
      });
      if (kept.length === rows.length) {
        log.debug("Leaving AdminActions.accessTypeMappingAction(). No " +
                  "such row.");
        return this.refused('STS-FGA-0023', { ok: false, type: type,
          field: 'path',
          errors: ['The access type "' + type + '" of "' + identifier +
                   '" has no row mapping "' + path.slice(0, 120) + '".'] });
      }
      said = 'Took off the row mapping ' + path;
      if (kept.length) {
        definition.xacml = kept;
      } else {
        delete definition.xacml;
      }
    } else {
      const given = body.notForPolicy;
      const list = (Array.isArray(given) ? given
        : (given === undefined || given === null ? []
          : String(given).split(/[\r\n,]+/)))
        .map(function (one: any): string { return String(one).trim(); })
        .filter(function (one: string, n: number, all: string[]): boolean {
          return !!one && all.indexOf(one) === n;
        });
      said = list.length
        ? 'notForPolicy is now ' + list.join(', ')
        : 'notForPolicy is now empty';
      if (list.length) {
        definition.notForPolicy = list;
      } else {
        delete definition.notForPolicy;
      }
    }
    const value = JSON.stringify(definition);
    const parsed = applications.authorizationDetailsTypeOf(value);
    if (parsed.problem) {
      log.debug("Leaving AdminActions.accessTypeMappingAction(). The " +
                "definition does not read: " + parsed.problem);
      return this.refused('STS-FGA-0023', { ok: false, type: type,
        field: this.mappingFieldOf(parsed.problem),
        errors: ['The mapping was not saved: ' + parsed.problem + '.'] });
    }
    const written = this.replaceAccessTypeValue(identifier, mine, value);
    if (!written.ok) {
      log.debug("Leaving AdminActions.accessTypeMappingAction(). Write " +
                "refused.");
      // The coverage refusal (STS-FGA-0019) keeps its own code; its
      // sentence names the paths, and the field is the one the act was
      // about.
      written.type = type;
      written.field = action === 'set-not-for-policy' ? 'notForPolicy'
                                                     : 'path';
      return self.refusedBy('STS-FGA-0023', written);
    }
    log.debug("Leaving AdminActions.accessTypeMappingAction(). Saved.");
    return { ok: true, application: identifier, type: type,
             definition: definition,
             message: said + ' on the access type "' + type + '" of "' +
                      identifier + '". A fine-grained policy reads its ' +
                      'details through this mapping from the next ' +
                      'request.' };
  }

  // -------------------------------------------------------------------------
  // THE FINE-GRAINED AUTHORIZATION TAB'S FOUR ACTS (#564, P5): the switch
  // (`fga-enable`, `fga-disable`), *Create the default policy*
  // (`fga-create-policy`) and *Reset to the default policy*
  // (`fga-reset-policy`). Each is one call into `xacml/fga_policies.ts`,
  // which owns the policy and its lifecycle and holds every refusal —
  // enable's uncovered types (STS-FGA-0018, naming the paths), a disabled
  // or unparseable policy (0006, 0007), an unconfirmed reset (0020) — so
  // this layer only turns its `why` into the console's `errors` and keeps
  // its code. The audit rows are `fga_policies.ts`'s and the registry's
  // (`xacml.policy.write`, the entry's modify), as they are for the
  // lifecycle P1 wrote.
  //
  // Lazy for the reason `xacml_admin.ts` gives: the module is built by the
  // composition root at 23c, after this file's 18.
  // -------------------------------------------------------------------------
  private fgaAction(action: string, identifier: string, body: any,
                    actor: string): any {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AdminActions.fgaAction(). " + action);
    const fga = require('../xacml/fga_policies');
    const confirmed = body.confirm === true || body.confirm === 'true' ||
                      body.confirm === 'on';
    // `via` IS `api`: since #446 the console is a client of `/admin-api`,
    // and this is the one door both arrive through.
    const result = action === 'fga-enable'
      ? fga.enable(identifier, { actor: actor, via: 'api' })
      : (action === 'fga-disable'
        ? fga.disable(identifier, { actor: actor })
        : (action === 'fga-create-policy'
          ? fga.ensure(identifier, { actor: actor })
          : fga.reset(identifier, { actor: actor, confirm: confirmed })));
    if (!result.ok) {
      log.debug("Leaving AdminActions.fgaAction(). Refused: " +
                result.failure);
      return this.refused(errorCodes.codeOf(result) || 'STS-FGA-0012', {
        ok: false, application: identifier,
        failure: String(result.failure || ''),
        errors: [String(result.why || 'Refused.')] });
    }
    const policy = String(result.policy || '');
    let message;
    switch (action) {
      case 'fga-enable':
        message = 'Fine-grained authorization is enforced on "' + identifier +
          '": every authorization detail of its types, and every AuthZEN ' +
          'evaluation about it, is decided by its policy "' + policy +
          '" from the next request.' + AdminActions.pepGrantSentence(
            result.peps);
        break;
      case 'fga-disable':
        message = 'Fine-grained authorization is no longer enforced on "' +
          identifier + '". Its policy is kept as it is.';
        break;
      case 'fga-create-policy':
        message = result.created
          ? 'Created "' + policy + '", the fine-grained authorization ' +
            'policy of "' + identifier + '", from the fga-default template.'
          : '"' + identifier + '" already has its policy "' + policy + '".';
        break;
      default:
        message = 'The policy "' + policy + '" of "' + identifier + '" was ' +
          'reset to the fga-default template: one rule permitting every ' +
          'detail.' + (result.enforced
            ? ' It is enforced, so every detail of its types is permitted ' +
              'until that rule is narrowed.' : '');
        break;
    }
    log.debug("Leaving AdminActions.fgaAction().");
    return { ok: true, application: identifier, policy: policy,
             enforced: result.enforced === undefined ? undefined
                                                     : !!result.enforced,
             created: result.created === undefined ? undefined
                                                   : !!result.created,
             // WHAT THE ENABLE GRANTED THE REALM'S REMOTE PEPS (#1210):
             // `granted`, `held` and `failed`, each holder by name.
             peps: result.peps === undefined ? undefined : result.peps,
             message: message };
  }

  // The ready set of gateway rules for an MCP server at one path (#3257):
  // every one of them is asked about first, so that a refusal leaves the
  // application as it was. They permit nothing: the policy does. Each write
  // has the registry's own audit row.
  //
  // ALL OR NONE, ALSO WHEN TWO ACT AT ONCE. They are written in one turn and
  // under the store's guard, as `writeDidKeyPair()` does it. Overtaken, this
  // reads what is there now and adds to that, so that two sets both stay, and
  // one that would not stand beside the other is refused.
  private mcpGatewayRules(asked: string, body: any): any {
    const { log, realms, applications } = this.deps;
    log.debug("Entering AdminActions.mcpGatewayRules().");
    // The entry's own spelling: the directory finds it by any other as well,
    // and two spellings would be two lines, and two sets of rules.
    const found = applications.get(asked);
    const identifier = String((found && found.identifier) || asked);
    const key = realms.currentId() + '\n' + identifier;
    const ahead = mcpRulesInTurn.get(key);
    let giveBack: () => void = function (): void {
      // Replaced below, before anything can call it.
    };
    const mine = new Promise<void>(function (resolve): void {
      giveBack = resolve;
    });
    const write = (): any => {
      log.debug("Entering write().");
      // Held for so long only, whatever became of the store's verdict.
      const timer = setTimeout(giveBack, AdminCoreProperties.MCP_RULES_TURN_MS);
      timer.unref();
      const over = function (): void {
        log.debug("Entering over().");
        clearTimeout(timer);
        giveBack();
        log.debug("Leaving over().");
      };
      let said: any = null;
      try {
        said = this.writeMcpGatewayRules(identifier, body);
      } finally {
        if (!said || typeof said.then !== 'function') {
          over();
        } else {
          said.then(over, over);
        }
      }
      log.debug("Leaving write().");
      return said;
    };
    let said: any;
    if (ahead) {
      said = this.turnAfter(ahead).then((come: boolean): any => {
        if (!come) {
          giveBack();
        }
        return come ? write() : this.mcpRulesOvertaken(identifier);
      });
    } else {
      said = write();
      if (typeof said.then !== 'function') {
        log.debug("Leaving AdminActions.mcpGatewayRules(). At once.");
        return said;
      }
    }
    // The next one waits for this turn and for those before it, so one that
    // gave up waiting does not let anybody past.
    const line = (ahead || Promise.resolve()).then(() => mine);
    mcpRulesInTurn.set(key, line);
    line.then(function (): void {
      log.debug("Entering the end of a turn.");
      if (mcpRulesInTurn.get(key) === line) {
        mcpRulesInTurn.delete(key);
      }
      log.debug("Leaving the end of a turn.");
    });
    log.debug("Leaving AdminActions.mcpGatewayRules(). " + !!ahead);
    return said;
  }

  // Whether the turn came, within the bound.
  private turnAfter(ahead: Promise<void>): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AdminActions.turnAfter().");
    let timer: NodeJS.Timeout;
    const late = new Promise<boolean>(function (resolve): void {
      timer = setTimeout(() => resolve(false),
                         AdminCoreProperties.MCP_RULES_TURN_MS);
      timer.unref();
    });
    log.debug("Leaving AdminActions.turnAfter().");
    return Promise.race([ahead.then(() => true), late]).then((come) => {
      clearTimeout(timer);
      return come;
    });
  }

  // The refusal of an act that others kept from writing. It wrote nothing.
  private mcpRulesOvertaken(identifier: string): any {
    const { log } = this.deps;
    log.debug("Entering AdminActions.mcpRulesOvertaken().");
    log.debug("Leaving AdminActions.mcpRulesOvertaken().");
    return this.refused('STS-AUTHZEN-0199', { ok: false, errors: ['The ' +
      'gateway rules of "' + identifier + '" were changed by other ' +
      'requests at the same time, so nothing was added. Try again.'] });
  }

  // One turn of the act: read, judge, write, and ask the store.
  private writeMcpGatewayRules(identifier: string, body: any,
                               attempt = 1): any {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.writeMcpGatewayRules().");
    const rules = require('../authzen/ext_authz_rules');
    const entry = applications.get(identifier);
    const path = String(body.path === undefined ? '/mcp' : body.path).trim();
    const held = [].concat((entry && entry.fields &&
                            entry.fields.appExtAuthzRule) || []).map(String);
    const wanted = rules.mcpSet(path, identifier).map(rules.valueOf)
      .filter(function (one: string): boolean {
        return held.indexOf(one) < 0;
      });
    const read = rules.listOf(held.concat(wanted));
    if (!entry || read.problems.length) {
      log.debug("Leaving AdminActions.writeMcpGatewayRules(). Refused.");
      return this.refused('STS-AUTHZEN-0180', { ok: false, errors: [entry
        ? read.problems[0] : 'There is no application called "' +
          identifier + '".'] });
    }
    const change = function (mode: string, value: string): any {
      log.debug("Entering change(). " + mode);
      log.debug("Leaving change().");
      return applications.updateApplication(identifier, {
        mode: mode, attribute: 'appExtAuthzRule', value: value });
    };
    for (let i = 0; i < wanted.length; i += 1) {
      const added = change('add', wanted[i]);
      if (!added.ok) {
        wanted.slice(0, i).forEach(function (one: string): void {
          change('remove', one);
        });
        log.debug("Leaving AdminActions.writeMcpGatewayRules(). Not written.");
        return added;
      }
    }
    const done = { ok: true, application: identifier,
      changed: wanted.length > 0,
      message: '"' + identifier + '" has the gateway rules of an MCP server ' +
        'at ' + path + ': ' + wanted.length + ' added. They permit nothing ' +
        'by themselves. Create a policy from the template "mcp-server" on ' +
        'the XACML page, with this application and the tools that may be ' +
        'called, and make it the root policy or refer to it from there.' };
    if (!wanted.length) {
      log.debug("Leaving AdminActions.writeMcpGatewayRules(). There " +
                "already.");
      return done;
    }
    const self = this;
    // In the same turn as the writes.
    const decided = applications.guardApplicationWrite(identifier,
                                                       ['appExtAuthzRule']);
    log.debug("Leaving AdminActions.writeMcpGatewayRules(). " +
              wanted.length);
    return decided.then(function (verdict: any): any {
      log.debug("Entering writeMcpGatewayRules()'s verdict.");
      const held = !!verdict && verdict.held === true;
      log.debug("Leaving writeMcpGatewayRules()'s verdict. " + held);
      return held ? done : (attempt < AdminCoreProperties.MCP_RULES_ATTEMPTS
        ? self.writeMcpGatewayRules(identifier, body, attempt + 1)
        : self.mcpRulesOvertaken(identifier));
    });
  }

  // ---------------------------------------------------------------------
  // AN APPLICATION'S DID KEY PAIR, WRITTEN UNDER A GUARD (#2714).
  //
  // `didPrivateKeys` is ONE sealed value holding every kept private key, so
  // adding a key is a read, a merge and a set. Two generations at the same
  // moment on two request workers or two nodes each read the old array, each
  // set their own, and the flush that commits second used to win: the first
  // caller had been handed a private key this service no longer kept, and
  // its public half was published with nothing able to sign for it.
  //
  // So the write is the store's compare-and-swap, `guardDirectoryWrite()`
  // (persistence/CLAUDE.md, *A guarded directory write*): the act writes
  // both attributes in one synchronous turn, then asks whether
  // `didPrivateKeys` and `didPublicKeyJwk` were still what this process read
  // when the flush carrying the write met the stored row. On `held: false`
  // the store has already put the winner's values back in this process's
  // memory, so the act READS AGAIN, merges its key into what is there now
  // (or, with replace, takes off what is there now) and writes again — up
  // to `DID_KEY_ATTEMPTS` times, after which it is refused (STS-ADMIN-0837)
  // and nothing of it is kept. The same key pair is written on every
  // attempt: the reply hands back the one that was kept. A store no other
  // process writes (memory, ldif) decides at once, as one process always did.
  // ---------------------------------------------------------------------
  /**
   * Writes a generated DID key pair onto an application, under the store's
   * guard, retrying a lost race.
   *
   * @param identifier - the application
   * @param pair - `generateSigningJwkPair()`'s answer
   * @param replace - whether the keys there now are taken off
   * @param base - the realm's base URL, for the DID in the reply
   * @param attempt - this attempt's number, from 1
   * @returns a promise of the act's reply
   */
  writeDidKeyPair(identifier: string, pair: any, replace: boolean,
                  base: string, attempt: number): Promise<any> {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.writeDidKeyPair(). attempt=" + attempt);
    const self = this;
    const entry = applications.get(identifier);
    if (!entry) {
      log.debug("Leaving AdminActions.writeDidKeyPair(). Gone.");
      return Promise.resolve(this.refused('STS-ADMIN-0837', { ok: false,
        errors: ['There is no application called "' + identifier +
                 '".'] }));
    }
    // NOTHING OF A REFUSED PAIR IS KEPT (#2737), and nothing the act took
    // off either: until then a refused private-key write left the new
    // public half published with nothing to sign for it, and a refused
    // public-key write after `replace` left the application with no key at
    // all. `undo()` puts the public halves back as they were; the private
    // half is written last, so a refusal there has nothing of its own to
    // take back.
    const removed: string[] = replace
      ? [].concat((entry.fields || {}).didPublicKeyJwk || []).map(String)
      : [];
    const added = JSON.stringify(pair.publicJwk);
    const undo = function (publicAdded: boolean): void {
      log.debug("Entering AdminActions.writeDidKeyPair()'s undo().");
      if (publicAdded) {
        applications.updateApplication(identifier, {
          mode: 'remove', attribute: 'didPublicKeyJwk', value: added });
      }
      removed.forEach(function (old) {
        applications.updateApplication(identifier, {
          mode: 'add', attribute: 'didPublicKeyJwk', value: old });
      });
      log.debug("Leaving AdminActions.writeDidKeyPair()'s undo().");
    };
    let write: any = { ok: true };
    removed.forEach(function (old) {
      write = !write.ok ? write : applications.updateApplication(identifier, {
        mode: 'remove', attribute: 'didPublicKeyJwk', value: old });
    });
    write = !write.ok ? write : applications.updateApplication(identifier, {
      mode: 'add', attribute: 'didPublicKeyJwk', value: added });
    if (!write.ok) {
      undo(false);
      log.debug("Leaving AdminActions.writeDidKeyPair(). " +
                "The write was refused.");
      return Promise.resolve(this.refusedBy('STS-ADMIN-0837', write));
    }
    // THE PRIVATE HALF, KEPT. The keys already kept stay unless replace
    // took their public halves off; a kept key whose public half is gone
    // signs nothing (applicationDomainLinkage() matches on the document).
    let kept = [];
    try {
      kept = replace ? [] : JSON.parse(String(
        (entry.fields || {}).didPrivateKeys || '[]'));
    } catch (e) {
      log.debug("Caught in AdminActions.writeDidKeyPair(): " +
                ((e && e.message) || e));
      kept = [];
    }
    const keep = applications.updateApplication(identifier, {
      mode: 'set', attribute: 'didPrivateKeys',
      value: JSON.stringify([].concat(Array.isArray(kept) ? kept : [])
        .concat([pair.privateJwk])) });
    if (!keep.ok) {
      undo(true);
      log.debug("Leaving AdminActions.writeDidKeyPair(). " +
                "The private key was not kept.");
      return Promise.resolve(this.refusedBy('STS-ADMIN-0837', keep));
    }
    // In the SAME synchronous turn as the writes, or the flush that carries
    // them could be decided without the guard.
    const decided = applications.guardApplicationWrite(identifier,
      ['didPrivateKeys', 'didPublicKeyJwk']);
    log.debug("Leaving AdminActions.writeDidKeyPair(). Waiting for the " +
              "store.");
    return decided.then(function (verdict: any) {
      log.debug("Entering AdminActions.writeDidKeyPair()'s verdict.");
      if (verdict && verdict.held) {
        const did = vcDid.applicationDid(base, identifier);
        log.debug("Leaving AdminActions.writeDidKeyPair()'s verdict. " +
                  "Kept, kid=" + pair.kid);
        return {
          ok: true,
          did: did, kid: pair.kid, algorithm: pair.alg,
          verificationMethod: did + '#' + pair.kid,
          documentUrl: helpers.rebaseTo(base, 'oid4vc') + '/applications/' +
                       encodeURIComponent(identifier) + '/did.json',
          publicJwk: pair.publicJwk, privateJwk: pair.privateJwk,
          privateKeyPem: pair.privateKeyPem, replaced: replace,
          application: applications.get(identifier),
          why: 'A ' + pair.alg + ' key pair was generated for ' + did +
               '. Its public key is in the DID document; its private key ' +
               'is kept sealed so this service can sign the application\'s ' +
               'Domain Linkage Credentials.'
        };
      }
      if (attempt < AdminActions.DID_KEY_ATTEMPTS) {
        log.debug("Leaving AdminActions.writeDidKeyPair()'s verdict. " +
                  "Overtaken; again.");
        return self.writeDidKeyPair(identifier, pair, replace, base,
                                    attempt + 1);
      }
      log.debug("Leaving AdminActions.writeDidKeyPair()'s verdict. " +
                "Overtaken every time.");
      return self.refused('STS-ADMIN-0837', { ok: false,
        errors: ['The DID keys of "' + identifier + '" were changed by ' +
                 'another request ' + attempt + ' times while this key ' +
                 'pair was being kept, so it was not kept. Nothing of it ' +
                 'is in the document; generate it again.'] });
    });
  }

  /** How many times `writeDidKeyPair()` writes before it gives up. */
  static readonly DID_KEY_ATTEMPTS = 4;

  // THE ALGORITHMS AN APPLICATION'S DID KEY MAY BE GENERATED WITH (#2714):
  // the classical three, ES256 first because it is the default, then the
  // post-quantum ones `crypto.js` generates as AKP JWKs. `all` asks for
  // every algorithm the act knows; without it, the ones it takes NOW, which
  // leaves the post-quantum ones out while keys.postQuantumSigning is off.
  // One list, so the act's refusal and the console's choice cannot differ
  // (`admin_views.ts` draws `page.did.keyAlgorithms` from it).
  /**
   * The algorithms `generate-did-key` knows, or takes now.
   *
   * @param all - every algorithm, whatever keys.postQuantumSigning says
   * @returns the JOSE names, ES256 first
   */
  static didKeyAlgorithms(all: boolean): string[] {
    helpers.log.debug("Entering AdminActions.didKeyAlgorithms().");
    const classical = stsCrypto.SIGNING_JWK_PAIR_ALGS.slice();
    const out = all || stsCrypto.postQuantumSigningOn()
      ? classical.concat(stsCrypto.PQ_SIGNING_JWK_PAIR_ALGS) : classical;
    helpers.log.debug("Leaving AdminActions.didKeyAlgorithms(). " +
                      out.length);
    return out;
  }

  // THE GRANT IN ONE SENTENCE (#1210), English as every message here is:
  // who was granted, who already held it, and who could not be, with why.
  static pepGrantSentence(peps: any): string {
    helpers.log.debug("Entering AdminActions.pepGrantSentence().");
    if (!peps) {
      helpers.log.debug("Leaving AdminActions.pepGrantSentence(). " +
                        "No grant.");
      return '';
    }
    const names = function (list: any[]): string {
      helpers.log.debug("Entering names().");
      helpers.log.debug("Leaving names().");
      return (list || []).map(function (one: any) {
        return String(one.name || one.dn || '?');
      }).join(', ');
    };
    const parts: string[] = [];
    if ((peps.granted || []).length) {
      parts.push('Granted the remote PEP(s) ' + names(peps.granted) +
                 ' membership of ' + String(peps.authzenGroup || '') +
                 ' and this application in their AuthZEN scope.');
    }
    if ((peps.held || []).length) {
      parts.push('Already held: ' + names(peps.held) + '.');
    }
    (peps.failed || []).forEach(function (one: any) {
      parts.push('Not granted: ' + String(one.name || '?') + ' — ' +
                 String(one.why || ''));
    });
    if (!parts.length) {
      parts.push('No remote PEP holds REMOTE_PEPS in this realm (group "' +
                 String(peps.group || '') + '"), so none was granted.');
    }
    helpers.log.debug("Leaving AdminActions.pepGrantSentence().");
    return ' ' + parts.join(' ');
  }

  // WHAT A WITHDRAWN REGISTRATION MEANS, in the words of the kind it was
  // (#3426): which registration ended, whether the client is still
  // registered, how it comes back, and what keeps it out for good. The
  // effect is one for every kind; only the way back differs.
  private withdrawnMessage(identifier: string, before: string,
                           after: string, others: string[]): string {
    helpers.log.debug("Entering AdminActions.withdrawnMessage(). " + before);
    const federated = /^oidfed-/.test(before);
    let text = 'The ' + (before === 'oidfed-automatic'
      ? 'automatic OpenID Federation'
      : before === 'oidfed-explicit' ? 'explicit OpenID Federation'
        : 'RFC 7591') + ' registration of "' + identifier + '" is withdrawn, ' +
      'along with its client_secret and its registration access token if it ' +
      'had them. The ENTRY stays, with everything it had recorded and the ' +
      'redirect URIs and public keys it registered. ';
    if (after) {
      text += 'The application is still registered, because it was also put ' +
              'here another way (' + after + '); delete it to end that.';
    } else if (federated) {
      text += 'In product mode it is not a registered client now, and is ' +
        'refused where a registered client is asked for. It can register ' +
        'again through its Trust Chain: ' + (before === 'oidfed-automatic'
          ? 'automatically, with its next signed request, or explicitly'
          : 'explicitly, or automatically with a signed request') +
        ', in the ways oidfed.clientRegistrationTypes allows. To keep it out ' +
        'for good, end the trust as well: suspend or revoke it as a ' +
        'subordinate, or remove the Trust Anchor it is reached through. A ' +
        'Trust Chain it already holds is good until it expires.';
    } else {
      text += 'In product mode it is not a registered client now, and is ' +
        'refused where a registered client is asked for. Registering again ' +
        'at /oauth2/register gives it a new client_id; this one does not ' +
        'come back by itself.';
    }
    text += ' A token issued to it before now is good until it expires.';
    if (others.length) {
      // An administrator's listing is a registration of its own.
      text += ' The client_id "' + identifier + '" is still registered: it ' +
        'is also a client_id of ' + others.map(function (one) {
        return '"' + one + '"';
      }).join(', ') + '. Remove it there to end that.';
    }
    helpers.log.debug("Leaving AdminActions.withdrawnMessage().");
    return text;
  }

  // The LDIF an import posts: the text box, or the file's text.
  private static ldifOf(body: any): string {
    helpers.log.debug("Entering AdminActions.ldifOf().");
    const file = body.file && typeof body.file === 'object'
      ? String(body.file.text || '')
      : (typeof body.file === 'string' ? body.file : '');
    helpers.log.debug("Leaving AdminActions.ldifOf().");
    return String(body.ldif || '').trim() ? String(body.ldif) : file;
  }

  // The client_ids an act would put on an application that this realm would
  // also register from a Client ID Metadata Document (#3516). None, and
  // nothing waits, in a realm that takes no such documents.
  private documentClientIdsIn(action: string, identifier: string,
                              body: any): string[] {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.documentClientIdsIn().");
    if (['create', 'set', 'add', 'update-fields', 'import-ldif']
          .indexOf(action) < 0 ||
        !ClientIdUrl.enabled()) {
      log.debug("Leaving AdminActions.documentClientIdsIn(). None.");
      return [];
    }
    const named = action === 'create'
      ? [String(body.identifier || identifier)]
      : action === 'import-ldif'
        ? applications.identifiersInLdif(AdminActions.ldifOf(body)) : [];
    const listed = body.attribute === 'oauthClientId' ? body.value
      : (this.applicationFieldsFrom(body) as any).oauthClientId;
    ([] as unknown[]).concat(listed === undefined ? [] : listed)
      .forEach(function (one: unknown): void {
        named.push.apply(named, String(one).split(/\s+/));
      });
    log.debug("Leaving AdminActions.documentClientIdsIn().");
    return named.filter(function (one: string): boolean {
      return ClientIdUrl.accepts(one);
    });
  }

  /**
   * Runs an act on applications while no process is registering a client_id
   * it names from that client's own document (#3516). For a door that claims
   * the act's names itself (#3618): the document's claim is taken first, and
   * a claim refused inside it is that door's to answer.
   *
   * @param body - the act's body, with its `action`
   * @param run - the act, told whether that claim is held; it then passes
   *   `alone` in `applicationsAction()`'s context
   * @returns what `run` answers, or a promise of it or of the refusal
   */
  aloneForClientDocuments(body: any, run: (alone: boolean) => any): any {
    const { log } = this.deps;
    log.debug("Entering AdminActions.aloneForClientDocuments().");
    const contended = this.documentClientIdsIn(String(body.action || ''),
      String(body.application || '').trim(), body);
    log.debug("Leaving AdminActions.aloneForClientDocuments(). " +
              contended.length);
    return contended.length
      ? clientIdMetadata.alone(contended, function () {
        return run(true);
      })
      : run(false);
  }

  /**
   * Performs a `/admin/applications` action: create, edit attributes, confirm
   * or discard an observed address, manage secrets, software statements and TLS
   * client certificates, import RFC 9728 metadata, or forget one.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param protocols - the declared protocol families, read at the transport
   *   edge
   * @param context - the authorization servers of the request's realm, for
   *   `load-resource-metadata`
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  applicationsAction(body: IyaApi.AdminActionBody<
    '/admin-api/applications' | '/admin-api/console/applications'>,
    protocols, context) {
    const { log, numberWord, applications, spMetadata, resourceMetadata,
      softwareStatement, tlsClientCertificates } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.applicationsAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    // WHO IS ACTING, for every row an act writes: the context's, never a
    // member of the body (rcbj on #1579, 2026-11-11).
    const actor = String((context || {}).actor || '');
    const identifier = String(body.application || '').trim();
    const needsOne = ['set', 'add', 'remove', 'update-fields',
                      'add-owner', 'remove-owner',
                      'confirm-address',
                      'discard-address', 'regenerate-secret',
                      'rotate-secret', 'add-secret', 'remove-secret',
                      'reveal-secret', 'issue-software-statement',
                      'issue-tls-client-certificate',
                      'revoke-tls-client-certificate',
                      'issue-signing-certificate',
                      'revoke-signing-certificate',
                      'add-certificate', 'remove-certificate',
                      'issue-wstrust-decryption-key',
                      'upload-wstrust-decryption-key',
                      'remove-wstrust-decryption-key',
                      'revoke-registration', 'refresh-client-document',
                      'register-client-document',
                      'unpublish-client-document', 'generate-did-key',
                      'sign-domain-linkage', 'set-custom-claim',
                      'remove-custom-claim', 'set-claim-attributes',
                      'set-claim-selections',
                      'inherit-claim-attributes', 'set-access-type',
                      'remove-access-type', 'set-access-type-row',
                      'remove-access-type-row', 'set-not-for-policy',
                      'fga-enable', 'fga-disable', 'fga-create-policy',
                      'fga-reset-policy', 'add-mcp-gateway-rules',
                      'set-permission-claims',
                      'clear-permission-claims', 'export-ldif', 'forget'];
    if (needsOne.indexOf(action) >= 0 && !identifier) {
      log.debug("Leaving AdminActions.applicationsAction(). No application " +
                "named.");
      return this.refused('STS-ADMIN-0529', { ok: false, errors: ['Which ' +
                                   'application? Send `application` with the ' +
                                   'identifier exactly as this registry ' +
                                   'holds it — the client_id, wtrealm, ' +
                                   'AppliesTo, entityID or service principal ' +
                                   'name.'] });
    }

    // A client_id THIS REALM ALSO TAKES FROM A METADATA DOCUMENT (#3516) is
    // registered here while no process is registering it from there.
    const contended = (context || {}).alone ? []
      : this.documentClientIdsIn(action, identifier, body);
    if (contended.length) {
      log.debug("Leaving AdminActions.applicationsAction(). Waiting for the " +
                "client_id.");
      return clientIdMetadata.alone(contended, function () {
        return (self as any).applicationsAction(body, protocols,
          Object.assign({}, context || {}, { alone: true }));
      });
    }

    if (action === 'create') {
      // THE DECLARED PROTOCOL FAMILIES ARRIVE AS A SECOND ARGUMENT rather than
      // off `body`, and that is not ceremony — it is the same arrangement
      // claimsAction() has and it exists for the same reason. A checkbox column
      // is ONE FIELD REPEATED, and helpers.parseBody() builds a plain object,
      // so `body.protocol` is whichever box happened to be ticked last and
      // every other one is silently gone. listField() re-reads the raw body
      // with getAll(); the two routes that reach this function both call it, so
      // the console's form and a JSON body land here as the same list.
      //
      // The fallback to `body.protocols` is for a caller that did not go
      // through either route — a test requiring this module — and it is what
      // keeps the one-argument signature this function used to have working.
      const asked = protocols === undefined
        ? (body.protocols === undefined ? [] : body.protocols)
        : protocols;
      const empty = this.emptyListBoxesIn(body);
      if (empty.length) {
        log.debug("Leaving AdminActions.applicationsAction(). create carried " +
                  "an empty list box.");
        return this.refused('STS-ADMIN-0834', { ok: false,
          errors: [this.emptyListBoxesSentence(empty)] });
      }
      const result = applications.createApplication({
        identifier: String(body.identifier || body.application || ''),
        name: String(body.name || ''),
        // STILL TAKEN, though no form offers it any more: saml2Action() and
        // saml11Action() pass one when they register a service provider, and a
        // JSON caller may. What went was the select that asked a person to
        // guess.
        kind: String(body.kind || ''),
        protocols: asked,
        fields: this.applicationFieldsFrom(body),
        // The first client secret's lifetime (#394): the add form's field,
        // beside Generate Secret on the create form.
        lifetimeDays: body.lifetimeDays
      });
      log.debug("Leaving AdminActions.applicationsAction(). create " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.applicationsAction().");
        return this.refusedBy('STS-ADMIN-0530', result);
      }
      const declared = result.application.allowedProtocols || [];
      // A METADATA DOCUMENT GIVEN WITH THE CREATE IS CONSUMED (#37), exactly
      // as an upload on the SAML 2.0 page is, so the form's promise — paste
      // it here to configure a service provider this service cannot reach —
      // is kept. A document that is refused undoes the create (#1555, ASVS 5.0.0
      // 2.3.3): the application asked for was one configured by that document.
      const created = this.applicationFieldsFrom(body);
      const pasted = String(created.samlSpMetadata || '');
      let consumed = null;
      if (pasted.trim()) {
        consumed = spMetadata.consume(result.application.identifier, pasted,
                                      'upload');
      }
      if (consumed && !consumed.ok) {
        applications.deleteApplication(result.application.identifier);
        log.debug("Leaving AdminActions.applicationsAction(). Undone.");
        return this.refused('STS-ADMIN-0917', { ok: false, errors: ['Nothing was ' +
          'created, because the metadata document was refused: ' +
          (consumed.errors || []).join(' ')] });
      }
      const consumedSentence = consumed ? ' ' + consumed.message : '';
      log.debug("Leaving AdminActions.applicationsAction().");
      return { ok: true,
               application: consumed
                 ? (applications.get(result.application.identifier) ||
                    result.application)
                 : result.application,
               message: '"' + result.application.identifier + '" is in the ' +
                        'registry. It has authenticated nothing yet — the ' +
                        'counters are zero and the entry says it was created ' +
                        'by hand, so it cannot be mistaken for one that ' +
                        'turned up once. ' +
                        (declared.length
                          ? 'It is DECLARED for ' + declared.join(', ') + ', ' +
                            'which is a note on the entry and not a ' +
                            'permission: nothing in this service reads it, ' +
                            'and this application can still reach every ' +
                            'other protocol here. '
                          : 'No protocol family was declared for it, which ' +
                            'changes nothing about what it may reach — the ' +
                            'declaration is a record of intent. ') +
                        (Object.keys(this.applicationFieldsFrom(body)).length
                          ? 'The attributes given with it are on the entry ' +
                            'now: a redirect URI among them is what RFC 9700 ' +
                            'mode matches the next authorization request ' +
                            'against, by exact string comparison, and the ' +
                            'rest are recorded rather than checked.'
                          :
                          (declared.length
                            ? 'Where a ticked family\'s own identifier was ' +
                              'left empty, the identifier is that name. It ' +
                              'carries no redirect URI yet. '
                            : 'It carries no identifier and no redirect ' +
                              'URI yet. ') +
                            'Give it the ones it is allowed and RFC 9700 ' +
                            'mode will judge it against them; without them a ' +
                            'redirect_uri is judged against the ' +
                            'oauth2.redirectUris setting instead — and in ' +
                            'OAuth 2.1 mode it is refused.') +
                        consumedSentence };
    }

    if (action === 'set' || action === 'add' || action === 'remove') {
      // A METADATA DOCUMENT WRITTEN TO AN ENTRY THAT EXISTS IS CONSUMED, as
      // one given with the create is and as an upload is: the document is
      // the service provider's statement of its endpoints, their bindings
      // and its keys, and stored without being consumed it registered none
      // of them. Run 22 found it (sts_saml11.js): an entry a development
      // sighting had already filed took its metadata through `set`, so no
      // `samlAcsEndpoint` named the artifact-01 consumer, and the SAML 1.1
      // shire registered on it was answered with a Browser/POST form.
      // Clearing it (an empty `set`) is still the plain write.
      const metadataText = body.value === undefined ? ''
        : String(body.value);
      if (action !== 'remove' &&
          String(body.attribute || '') === 'samlSpMetadata' &&
          metadataText.trim()) {
        const consumed = this.consumeWrittenMetadata(identifier,
                                                     metadataText, actor);
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  " samlSpMetadata " + (consumed.ok ? 'consumed' :
                                                      'refused') + ".");
        return consumed;
      }
      const result = applications.updateApplication(identifier, {
        mode: action,
        attribute: String(body.attribute || ''),
        value: body.value === undefined ? '' : String(body.value),
        confirm: body.confirm
      });
      log.debug("Leaving AdminActions.applicationsAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531',
                            this.withScopeWarnings(identifier, result));
    }

    // ---------------------------------------------------------------------
    // THE FIELD GRID'S SAVE (2026-09-30): every attribute the form drew, at
    // once. It is `set`, `add` and `remove` above, applied per attribute —
    // a single-valued one is SET (empty clears it), a multi-valued one has
    // what was taken out removed and what was put in added — so every rule
    // `updateApplication()` holds still holds, value by value. An attribute
    // whose values did not change is not written at all, which is what lets
    // a form carry every field and still refuse nothing it did not touch.
    if (action === 'update-fields') {
      const result = this.withScopeWarnings(identifier,
        this.updateApplicationFields(identifier, body, protocols, actor));
      log.debug("Leaving AdminActions.applicationsAction(). update-fields " +
                (result.ok ? 'ok' : 'refused') + ".");
      return result;
    }

    // ---------------------------------------------------------------------
    // AN OBSERVED RETURN ADDRESS, CONFIRMED OR DISCARDED (2026-09-12).
    //
    // A development-mode request can put a return address on an entry, and
    // `applications.returnAddressesOf()` withholds it in product until it is
    // confirmed — see that function's block. These two are the only controls
    // that decide which way it goes, and they are ACTIONS of this resource
    // rather than a resource of their own because the mark is an attribute of
    // the application: `/admin-api/applications/confirm-address` sits beside
    // `/add` and `/remove`, which it is the provenance-aware sibling of.
    //
    // THE CHANGE IS BUILT FROM THREE NAMED FIELDS, as `set`/`add`/`remove`'s
    // is, so nothing else in the body — an `observed` flag above all — can
    // reach the registry.
    if (action === 'confirm-address' || action === 'discard-address') {
      const change = {
        attribute: String(body.attribute || ''),
        value: body.value === undefined ? '' : String(body.value)
      };
      const result = action === 'confirm-address'
        ? applications.confirmReturnAddress(identifier, change)
        : applications.discardReturnAddress(identifier, change);
      log.debug("Leaving AdminActions.applicationsAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531', result);
    }

    // ---------------------------------------------------------------------
    // A NEW CLIENT SECRET (2026-09-13), from the Credentials section of the
    // application's own page. Minted by `applications.regenerateClientSecret()`
    // — this action decides nothing about what a secret looks like — and the
    // reply carries it, which is what `/admin-api` hands a caller. The console
    // redirects with the MESSAGE only: the new value is on the page it lands
    // on, behind the same fold the old one was, and a secret in a query string
    // would be a secret in the browser history and every log on the way.
    // AN APPLICATION'S OWNERS (#604): one added or taken off at a time,
    // written at once — the application page's Owners tab, and its two
    // operations. Who may be an owner and every refusal are applications.js's.
    if (action === 'add-owner' || action === 'remove-owner') {
      const { auditLog } = this.deps;
      const adding = action === 'add-owner';
      const owner = String(body.owner || '').trim();
      const result: any = adding ? applications.addOwner(identifier, owner)
                                 : applications.removeOwner(identifier, owner);
      if (result.ok && result.changed) {
        auditLog.audit({
          action: adding ? 'application.add-owner'
                         : 'application.remove-owner',
          actor: actor, target: identifier,
          channel: 'http',
          detail: (adding ? 'made ' : 'took ') + result.owner +
                  (adding ? ' an owner of ' : ' off the owners of ') +
                  identifier });
      }
      log.debug("Leaving AdminActions.applicationsAction(). " + action +
                (result.ok ? ' ok.' : ' refused.'));
      return this.refusedBy(adding ? 'STS-ADMIN-0856' : 'STS-ADMIN-0857',
                            result);
    }

    if (action === 'regenerate-secret') {
      const result = applications.regenerateClientSecret(identifier,
        { actor: actor });
      log.debug("Leaving AdminActions.applicationsAction(). " +
                "regenerate-secret " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0620', result);
    }

    // ---------------------------------------------------------------------
    // A KEY PAIR FOR THE APPLICATION'S DID (2026-10-01). Generated here, the
    // PUBLIC half added to `didPublicKeyJwk` (and, with `replace`, the keys
    // already there taken off), and the PRIVATE half handed back in this
    // reply AND KEPT, sealed, in `didPrivateKeys` — rcbj's choice, so this
    // service can sign the application's Domain Linkage Credentials
    // (`sign-domain-linkage`), the way an application's RFC 7523 key pair is
    // kept. Refused for an application not declared for `did`, whose DID is
    // not advertised. The DID and its document's address are in the reply.
    // ---------------------------------------------------------------------
    // ---------------------------------------------------------------------
    // AN APPLICATION'S OWN CUSTOM CLAIMS AND SAML ATTRIBUTES (rcbj,
    // 2026-10-01), from the Custom claims section of its OAuth / OpenID
    // Connect tab, the Custom SAML attributes section of its SAML tab, and
    // the Custom claims section of its GNAP tab (#1250).
    // `set` names one of the claim sets; `set-custom-claim` adds a row
    // or replaces the row of the same name, `remove-custom-claim` takes one
    // off. The whole list is held to the realm's rules
    // (`stats.checkClaimEntries()`) before it is written as one JSON array,
    // and `updateApplication()` holds the family rule (an OAuth set on an
    // application declared for no OAuth family is refused).
    // ---------------------------------------------------------------------
    if (action === 'set-custom-claim' || action === 'remove-custom-claim') {
      const setId = String(body.set || '');
      const attribute = stats.APP_CLAIM_ATTRIBUTES[setId];
      if (!attribute) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": no such claim set.");
        return this.refused('STS-REG-0206', { ok: false,
          errors: ['set must be one of ' +
            Object.keys(stats.APP_CLAIM_ATTRIBUTES).join(', ') + ', not "' +
            setId.slice(0, 60) + '".'] });
      }
      const entry = applications.get(identifier);
      if (!entry) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": no such application.");
        return this.refused('STS-REG-0206', { ok: false,
          errors: ['There is no application called "' + identifier +
                   '".'] });
      }
      // THE SET'S PROTOCOL MUST BE DECLARED: an OAuth claim on an
      // application that is not an OAuth client would read like a policy in
      // force and reach nothing.
      const SET_FAMILIES = {
        access_token: ['oauth2', 'oidc', 'oid4vci'],
        id_token: ['oidc', 'oauth2'], userinfo: ['oidc', 'oauth2'],
        saml2: ['saml2'], saml11: ['saml11'],
        // #493: a Kerberos service's own PAC claims.
        'kerberos-pac': ['krb5'],
        // #1250: a GNAP client's own access-token JWT claims.
        gnap_access_token: ['gnap']
      };
      const declaredFamilies = applications.declaredFamiliesOf(entry);
      if (action === 'set-custom-claim' &&
          !SET_FAMILIES[setId].some(function (one) {
            return declaredFamilies.indexOf(one) >= 0;
          })) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": the set's protocol is not declared.");
        return this.refused('STS-REG-0206', { ok: false,
          errors: ['The application "' + identifier + '" is not declared ' +
            'for ' + SET_FAMILIES[setId].join(' or ') + ', so a ' + setId +
            ' claim would reach nothing. Tick the family first.'] });
      }
      const current = stats.applicationClaimSet(setId, entry);
      const name = String(body.name || '').trim();
      let next = null;
      if (action === 'remove-custom-claim') {
        if (!current.some(function (row) { return row.name === name; })) {
          log.debug("Leaving AdminActions.applicationsAction(). " +
                    "remove-custom-claim: not held.");
          return this.refused('STS-REG-0206', { ok: false,
            errors: ['The application "' + identifier + '" has no ' + setId +
                     ' claim called "' + name.slice(0, 120) + '".'] });
        }
        next = current.filter(function (row) { return row.name !== name; });
      } else {
        const attributeName = String(body.attribute || '').trim();
        const row: any = attributeName
          ? { name: name, attribute: attributeName,
              multi: body.multi === true ||
                     String(body.multi || '') === 'true' ||
                     String(body.multi || '') === 'yes',
              type: String(body.type || 'string') }
          : { name: name, value: String(body.value == null ? ''
                                                           : body.value) };
        // A Kerberos PAC row's type (#493); the other sets' typed rows have
        // none, and checkClaimEntries() keeps it for that set alone.
        if (!attributeName && body.type) {
          row.type = String(body.type);
        }
        if (body.nameFormat) {
          row.nameFormat = String(body.nameFormat);
        }
        if (body.namespace) {
          row.namespace = String(body.namespace);
        }
        next = current.filter(function (one) { return one.name !== name; })
          .concat([row]);
      }
      const checked = stats.checkClaimEntries(setId, next);
      if (!checked.ok) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": the rows were refused.");
        return this.refused('STS-REG-0206', { ok: false,
          errors: checked.errors });
      }
      const write = applications.updateApplication(identifier, {
        mode: 'set', attribute: attribute,
        value: checked.claims.length ? JSON.stringify(checked.claims) : '' });
      if (!write.ok) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": the write was refused.");
        return this.refusedBy('STS-REG-0206', write);
      }
      log.debug("Leaving AdminActions.applicationsAction(). " + action +
                " ok.");
      return { ok: true, application: identifier, set: setId,
               claims: checked.claims,
               message: (action === 'remove-custom-claim'
                 ? 'The ' + setId + ' claim "' + name + '" was taken off "' +
                   identifier + '".'
                 : 'The ' + setId + ' claim "' + name + '" is set on "' +
                   identifier + '"; it is added to the realm\'s set and wins ' +
                   'by name.') };
    }

    // ---------------------------------------------------------------------
    // AN APPLICATION'S OWN DIRECTORY-ATTRIBUTE SELECTIONS (#495), from the
    // catalogue sections of its OAuth / OpenID Connect, SAML and Verifiable
    // Credentials sub-tabs. `set` names one of the five claim sets or
    // `credential`; `set-claim-attributes` writes the application's own
    // selection (`attributes`, or a form's repeated `attribute`), which
    // REPLACES the realm's for that set — an empty one included, which
    // carries nothing; `inherit-claim-attributes` takes it off, and the
    // realm's selection is in force again. The names are held to the
    // catalogue by `updateApplication()` (`STS-REG-0215`).
    // ---------------------------------------------------------------------
    // ---------------------------------------------------------------------
    // THE OAUTH SUB-TAB'S ONE TABLE (#1144, rcbj 2026-10-29): the access
    // token, ID Token and UserInfo selections, a column each, under ONE Save
    // that writes only the columns that CHANGED. A column posted with exactly
    // the selection in force is left as it is — the realm's, if it was
    // inheriting it, so a Save that did not touch a column does not turn the
    // realm's ticks into this application's own copy of them. Every column
    // is held to the catalogue before any is written; a column not posted
    // at all is not asked about. `set-claim-attributes` and
    // `inherit-claim-attributes` still write one set each.
    // ---------------------------------------------------------------------
    if (action === 'set-claim-selections') {
      const COLUMNS = ['access_token', 'id_token', 'userinfo'];
      const entry = applications.get(identifier);
      if (!entry) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": no such application.");
        return this.refused('STS-REG-0215', { ok: false,
          errors: ['There is no application called "' + identifier +
                   '".'] });
      }
      const declaredFamilies = applications.declaredFamiliesOf(entry);
      if (!['oauth2', 'oidc'].some(function (one) {
        return declaredFamilies.indexOf(one) >= 0;
      })) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": not declared for OAuth.");
        return this.refused('STS-REG-0215', { ok: false,
          errors: ['The application "' + identifier + '" is not declared ' +
            'for OAuth 2.0 or OpenID Connect, so its access token, ID Token ' +
            'and UserInfo selections would reach nothing. Tick the family ' +
            'first.'] });
      }
      const posted = COLUMNS.filter(function (one) {
        return body[one] !== undefined;
      });
      const asked: any = {};
      for (const setId of posted) {
        const offered = body[setId];
        const list = (Array.isArray(offered) ? offered
          : (offered === null || offered === '' ? []
            : String(offered).split(/[\s,]+/)))
          .map(String).filter(function (one: string) { return one !== ''; });
        const checked = claimAttributes.checkNames(list);
        if (!checked.ok) {
          log.debug("Leaving AdminActions.applicationsAction(). " + action +
                    ": an attribute the catalogue does not hold.");
          return this.refused('STS-REG-0215', { ok: false,
            errors: checked.errors });
        }
        asked[setId] = checked.names;
      }
      const sameNames = function (a: string[], b: string[]): boolean {
        const norm = function (list: string[]): string {
          return list.map(function (one) { return one.toLowerCase(); })
            .sort().join(' ');
        };
        return norm(a) === norm(b);
      };
      const sets: any[] = [];
      for (const setId of posted) {
        const own = claimAttributes.applicationSelection(setId, entry);
        const inForce = own === null ? claimAttributes.selectedNames(setId)
                                     : own;
        if (sameNames(asked[setId], inForce)) {
          sets.push({ set: setId, changed: false, inherited: own === null,
                      attributes: inForce });
          continue;
        }
        const write = applications.updateApplication(identifier, {
          mode: 'set',
          attribute: claimAttributes.APP_SELECTION_ATTRIBUTES[setId],
          value: JSON.stringify(asked[setId]) });
        if (!write.ok) {
          log.debug("Leaving AdminActions.applicationsAction(). " + action +
                    ": the write was refused.");
          return this.refusedBy('STS-REG-0215', write);
        }
        sets.push({ set: setId, changed: true, inherited: false,
                    attributes: asked[setId] });
      }
      const changed = sets.filter(function (one) { return one.changed; })
        .map(function (one) { return one.set; });
      log.debug("Leaving AdminActions.applicationsAction(). " + action +
                " ok, " + changed.length + " changed.");
      return { ok: true, application: identifier, sets: sets,
               message: changed.length
                 ? '"' + identifier + '" now holds its own ' +
                   changed.join(', ') + ' selection' +
                   (changed.length === 1 ? '' : 's') + ', in place of the ' +
                   'realm\'s; the other columns are as they were.'
                 : 'Nothing changed: every column of "' + identifier +
                   '" is as it was.' };
    }

    if (action === 'set-claim-attributes' ||
        action === 'inherit-claim-attributes') {
      const setId = String(body.set || '');
      const SELECTION_FAMILIES = {
        access_token: ['oauth2', 'oidc', 'oid4vci'],
        id_token: ['oidc', 'oauth2'], userinfo: ['oidc', 'oauth2'],
        saml2: ['saml2'], saml11: ['saml11'], credential: ['oid4vci']
      };
      const attribute = setId === 'credential'
        ? vcClaims.APP_SELECTION_ATTRIBUTE
        : claimAttributes.APP_SELECTION_ATTRIBUTES[setId];
      if (!attribute || !SELECTION_FAMILIES[setId]) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": no such set.");
        return this.refused('STS-REG-0215', { ok: false,
          errors: ['set must be one of ' +
            Object.keys(SELECTION_FAMILIES).join(', ') + ', not "' +
            setId.slice(0, 60) + '".'] });
      }
      const entry = applications.get(identifier);
      if (!entry) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": no such application.");
        return this.refused('STS-REG-0215', { ok: false,
          errors: ['There is no application called "' + identifier +
                   '".'] });
      }
      // THE SET'S PROTOCOL MUST BE DECLARED, for set-custom-claim's reason:
      // a selection nothing can issue reads like a policy in force.
      const declaredFamilies = applications.declaredFamiliesOf(entry);
      if (action === 'set-claim-attributes' &&
          !SELECTION_FAMILIES[setId].some(function (one) {
            return declaredFamilies.indexOf(one) >= 0;
          })) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": the set's protocol is not declared.");
        return this.refused('STS-REG-0215', { ok: false,
          errors: ['The application "' + identifier + '" is not declared ' +
            'for ' + SELECTION_FAMILIES[setId].join(' or ') + ', so a ' +
            setId + ' selection would reach nothing. Tick the family ' +
            'first.'] });
      }
      let value = '';
      let names = null;
      if (action === 'set-claim-attributes') {
        const offered = body.attributes !== undefined ? body.attributes
                                                      : body.attribute;
        const list = Array.isArray(offered) ? offered
          : (offered === undefined || offered === null || offered === ''
            ? [] : String(offered).split(/[\s,]+/));
        const checked = setId === 'credential'
          ? vcClaims.checkNames(list) : claimAttributes.checkNames(list);
        if (!checked.ok) {
          log.debug("Leaving AdminActions.applicationsAction(). " + action +
                    ": an attribute the catalogue does not hold.");
          return this.refused('STS-REG-0215', { ok: false,
            errors: checked.errors });
        }
        names = checked.names;
        value = JSON.stringify(names);
      }
      const write = applications.updateApplication(identifier, {
        mode: 'set', attribute: attribute, value: value });
      if (!write.ok) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": the write was refused.");
        return this.refusedBy('STS-REG-0215', write);
      }
      log.debug("Leaving AdminActions.applicationsAction(). " + action +
                " ok.");
      return { ok: true, application: identifier, set: setId,
               inherited: names === null, attributes: names,
               message: names === null
                 ? '"' + identifier + '" uses the realm\'s ' + setId +
                   ' selection again.'
                 : '"' + identifier + '" now selects ' +
                   (names.length ? names.join(', ') : 'no attribute') +
                   ' for its ' + setId + ' set, in place of the realm\'s ' +
                   'selection.' };
    }

    // ---------------------------------------------------------------------
    // CLAIMS MAPPED TO A RESOURCE SERVER'S OWN SCOPES (2026-10-09), from its
    // Scope claims tab. `permission` names one of the permissions it exposes
    // (`oauthPermission`); `set-permission-claims` writes the catalogue
    // attributes (`attributes`, or a form's repeated `attribute`) an access
    // token addressed to it carries when that permission was granted — an
    // empty list maps none — and `clear-permission-claims` takes the
    // permission's mapping off. The whole map is one JSON object on the
    // entry, held at the write by `updateApplication()` (`STS-REG-0344`).
    // ---------------------------------------------------------------------
    if (action === 'set-permission-claims' ||
        action === 'clear-permission-claims') {
      const permission = String(body.permission || '').trim();
      const entry = applications.get(identifier);
      if (!entry) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": no such application.");
        return this.refused('STS-REG-0344', { ok: false,
          errors: ['There is no application called "' + identifier +
                   '".'] });
      }
      const declaredFamilies = applications.declaredFamiliesOf(entry);
      if (action === 'set-permission-claims' &&
          !['oauth2', 'oidc'].some(function (one) {
            return declaredFamilies.indexOf(one) >= 0;
          })) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": not an OAuth application.");
        return this.refused('STS-REG-0344', { ok: false,
          errors: ['The application "' + identifier + '" is not declared ' +
            'for oauth2 or oidc, so no access token is addressed to it. ' +
            'Tick the family first.'] });
      }
      const exposed = applications.permissionsOf(entry).map(function (one) {
        return one.name;
      });
      if (!permission || (action === 'set-permission-claims' &&
                          exposed.indexOf(permission) < 0)) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": not one of its permissions.");
        return this.refused('STS-REG-0344', { ok: false,
          errors: ['permission must name one of the permissions "' +
            identifier + '" exposes (' + (exposed.length
              ? exposed.join(', ') : 'it exposes none') + '), not "' +
            permission.slice(0, 60) + '".'] });
      }
      // The whole map, as held, so a save touches one permission only.
      let current: Record<string, unknown> = {};
      try {
        const raw = [].concat(entry.fields[
          claimAttributes.PERMISSION_CLAIMS_ATTRIBUTE] || [])[0];
        const parsed = raw ? JSON.parse(String(raw)) : {};
        current = parsed && typeof parsed === 'object' &&
          !Array.isArray(parsed) ? parsed : {};
      } catch (e) {
        log.debug("Caught in AdminActions.applicationsAction(): " +
                  ((e && e.message) || e));
        // A value only an ldapmodify could leave: replaced by this save,
        // which is the repair.
        current = {};
      }
      // Mappings of permissions it no longer exposes are dropped by any
      // save: the write is held to what it exposes, and they map nothing.
      Object.keys(current).forEach(function (name) {
        if (exposed.indexOf(name) < 0) {
          delete current[name];
        }
      });
      let names = null;
      if (action === 'set-permission-claims') {
        const offered = body.attributes !== undefined ? body.attributes
                                                      : body.attribute;
        const list = Array.isArray(offered) ? offered
          : (offered === undefined || offered === null || offered === ''
            ? [] : String(offered).split(/[\s,]+/));
        const checked = claimAttributes.checkNames(list);
        if (!checked.ok) {
          log.debug("Leaving AdminActions.applicationsAction(). " + action +
                    ": an attribute the catalogue does not hold.");
          return this.refused('STS-REG-0344', { ok: false,
            errors: checked.errors });
        }
        names = checked.names;
        current[permission] = names;
      } else {
        delete current[permission];
      }
      const write = applications.updateApplication(identifier, {
        mode: 'set', attribute: claimAttributes.PERMISSION_CLAIMS_ATTRIBUTE,
        value: Object.keys(current).length ? JSON.stringify(current) : '' });
      if (!write.ok) {
        log.debug("Leaving AdminActions.applicationsAction(). " + action +
                  ": the write was refused.");
        return this.refusedBy('STS-REG-0344', write);
      }
      log.debug("Leaving AdminActions.applicationsAction(). " + action +
                " ok.");
      return { ok: true, application: identifier, permission: permission,
               attributes: names, mappings: current,
               message: names === null
                 ? 'The permission "' + permission + '" of "' + identifier +
                   '" maps no claim now.'
                 : 'An access token for "' + identifier + '" granted "' +
                   permission + '" now carries ' + (names.length
                     ? names.join(', ') : 'no attribute') + '.' };
    }

    // ---------------------------------------------------------------------
    // THE ACCESS-TYPE CATALOGUE (#432 phase 4), from the Access types tab of
    // a resource application's page. A type IS one value of
    // `oauthAuthorizationDetailsType`, so these build that value from named
    // fields and write it through `updateApplication()` — the door every
    // other write of the attribute takes, which holds the grammar
    // (`STS-REG-0112`) and the family scope. `set-access-type` replaces the
    // entry's definition of the same type, or adds one; `remove-access-type`
    // takes it off.
    // ---------------------------------------------------------------------
    if (action === 'set-access-type' || action === 'remove-access-type') {
      const result = this.accessTypeAction(action, identifier, body);
      log.debug("Leaving AdminActions.applicationsAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return result;
    }

    // A TYPE'S MAPPING, ONE ROW AT A TIME (#564, P5): the Access types tab's
    // XACML mapping sub-tabs, through the same door.
    if (action === 'set-access-type-row' ||
        action === 'remove-access-type-row' ||
        action === 'set-not-for-policy') {
      const result = this.accessTypeMappingAction(action, identifier, body);
      log.debug("Leaving AdminActions.applicationsAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return result;
    }

    // THE FINE-GRAINED AUTHORIZATION TAB (#564, P5).
    if (action === 'fga-enable' || action === 'fga-disable' ||
        action === 'fga-create-policy' || action === 'fga-reset-policy') {
      const result = this.fgaAction(action, identifier, body, actor);
      log.debug("Leaving AdminActions.applicationsAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return result;
    }

    // THE GATEWAY RULES OF AN MCP SERVER (#3257). One rule is added and
    // removed with `add` and `remove`, as any value of the entry.
    if (action === 'add-mcp-gateway-rules') {
      const told = function (result: any): any {
        log.debug("Entering told().");
        log.debug("Leaving told(). " + action + " " +
                  (result.ok ? 'ok' : 'refused') + ".");
        return result;
      };
      const result = this.mcpGatewayRules(identifier, body);
      log.debug("Leaving AdminActions.applicationsAction(). " + action);
      // A promise once something was written.
      return typeof result.then === 'function' ? result.then(told)
        : told(result);
    }

    if (action === 'generate-did-key') {
      const entry = applications.get(identifier);
      if (!entry) {
        log.debug("Leaving AdminActions.applicationsAction(). " +
                  "generate-did-key: no such application.");
        return this.refused('STS-ADMIN-0837', { ok: false,
          errors: ['There is no application called "' + identifier +
                            '".'] });
      }
      if (applications.declaredFamiliesOf(entry).indexOf('did') < 0) {
        log.debug("Leaving AdminActions.applicationsAction(). " +
                  "generate-did-key: not declared for did.");
        return this.refused('STS-ADMIN-0837', { ok: false,
          errors: ['The application "' + identifier + '" is not ' +
          'declared for the Decentralized Identifier (DID) family. Tick it ' +
          'first; its DID is advertised only then.'] });
      }
      // THE ALGORITHM (#2714): ES256 by default, as before, or ES384,
      // EdDSA, ML-DSA-44/65/87 or one of the seven JOSE composites, an AKP
      // key (RFC 9964) that signs the Domain Linkage Credential as well.
      // A post-quantum choice while keys.postQuantumSigning is off is
      // REFUSED, not turned into ES256: this is one explicit act whose
      // reply shows the key it made, and a key of another algorithm than
      // the one asked for would be a surprise an administrator might not
      // read. (`did.personKeyAlgorithm` falls back instead, because it is
      // a SETTING read at every later generation, the access token's rule.)
      const alg = String(body.algorithm || 'ES256');
      const offered = AdminActions.didKeyAlgorithms(true);
      if (offered.indexOf(alg) < 0) {
        log.debug("Leaving AdminActions.applicationsAction(). " +
                  "generate-did-key: unknown algorithm.");
        return this.refused('STS-ADMIN-0837', { ok: false,
          errors: ['algorithm must be one of ' + offered.join(', ') +
          ', not "' + alg + '".'] });
      }
      if (AdminActions.didKeyAlgorithms(false).indexOf(alg) < 0) {
        log.debug("Leaving AdminActions.applicationsAction(). " +
                  "generate-did-key: post-quantum signing is off.");
        return this.refused('STS-ADMIN-0837', { ok: false,
          errors: [alg + ' is a post-quantum algorithm, and ' +
          'keys.postQuantumSigning is off, so this realm signs nothing ' +
          'with one. Turn it on, or choose ES256, ES384 or EdDSA.'] });
      }
      const replace = body.replace === true ||
        String(body.replace || '') === 'yes' ||
        String(body.replace || '') === 'true';
      // THE PAIR FIRST, THEN THE REPLACE (#2714): a post-quantum key can fail
      // to generate (a runtime without ML-DSA), and a replace that had
      // already taken the old keys off would leave the document with none.
      let pair = null;
      try {
        pair = stsCrypto.generateSigningJwkPair(alg);
      } catch (e) {
        log.debug("Caught in AdminActions.applicationsAction(): " +
                  ((e && e.message) || e));
        log.debug("Leaving AdminActions.applicationsAction(). " +
                  "generate-did-key: the key pair was not made.");
        return this.refused('STS-ADMIN-0837', { ok: false,
          errors: ['No ' + alg + ' key pair could be generated: ' +
          ((e && e.message) || e) + '.'] });
      }
      // THE WRITE, GUARDED (#2714): `writeDidKeyPair()` writes both
      // attributes and has the store decide whether another process changed
      // them first, retrying on a lost race. So this act answers a PROMISE,
      // which both surfaces already await (`refresh-metadata`'s note).
      log.debug("Leaving AdminActions.applicationsAction(). " +
                "generate-did-key: writing, guarded.");
      return this.writeDidKeyPair(identifier, pair, replace,
                                  String((context || {}).base || ''), 1);
    }

    // ---------------------------------------------------------------------
    // A DOMAIN LINKAGE CREDENTIAL (2026-10-01): the DID Configuration
    // resource for one of the application's LinkedDomains origins, signed
    // with a DID key whose private half this service kept. The reply carries
    // the document to host at https://<origin>/.well-known/
    // did-configuration.json; nothing is written. vc_did.ts builds it.
    // ---------------------------------------------------------------------
    if (action === 'sign-domain-linkage') {
      const base = String((context || {}).base || '');
      const result = vcDid.applicationDomainLinkage(base, identifier,
        String(body.origin || ''));
      log.debug("Leaving AdminActions.applicationsAction(). " +
                "sign-domain-linkage " + (result.ok ? 'ok' : 'refused') + ".");
      return result.ok ? Object.assign({
        why: 'A Domain Linkage Credential was signed for ' + result.origin +
             '. Host it at ' + result.hostAt + '.' }, result)
        : this.refusedBy('STS-VC-0115', result);
    }

    // A ROTATION (#49 P5): the same new secret, with the old one still
    // accepted for oauth2.clientSecretOverlapS so the client can change over.
    if (action === 'rotate-secret') {
      // THE ACTOR GOES WITH IT (2026-10-06): the register names the act's
      // initiating entity `admin` from it, and `system` without one — so a
      // rotation an administrator asked for was announced to Shared Signals
      // as the service's own (sts_application_signals found it).
      const result = applications.rotateClientSecret(identifier,
        { actor: actor });
      log.debug("Leaving AdminActions.applicationsAction(). rotate-secret " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0620', result);
    }

    // SEVERAL CLIENT SECRETS (2026-10-01, rcbj): one added beside the others
    // — with a lifetime and a description where given — and one removed by
    // its id. The registry decides everything (the cap, the record, the
    // primary); the reply carries a new secret once, as regenerate's does.
    if (action === 'add-secret') {
      const result = applications.addClientSecret(identifier, {
        lifetimeDays: body.lifetimeDays, description: body.description,
        actor: actor });
      log.debug("Leaving AdminActions.applicationsAction(). add-secret " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0620', result);
    }
    if (action === 'remove-secret') {
      const result = applications.removeClientSecret(identifier, {
        id: body.secret, actor: actor });
      log.debug("Leaving AdminActions.applicationsAction(). remove-secret " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0620', result);
    }

    // ---------------------------------------------------------------------
    // ONE CREDENTIAL'S VALUE, ON DEMAND (#446, rcbj 2026-10-05). The
    // application's page showed every client secret and the registration
    // access token behind folds, drawn by the server; a page drawn from
    // `GET /admin-api/applications` cannot, because that answer carries a
    // secret's id and expiry and never its value — and no GET here carries a
    // credential. So the fold asks for the one value it opens: `secret` is a
    // client secret's id, or `registration-access-token`. A WRITE ROLE'S
    // ACT, because handing out a credential is one, and AUDITED with what was
    // revealed and never the value.
    // THE APPLICATION AS AN LDIF FILE (#546). `applications.js` decides what
    // goes in and what comes out; this is the transport: the file answered
    // as a named attachment the console saves (`files`, as the key export
    // answers) and as `ldif` for a script, and an import read from the
    // console's file input (`file`, its name and text) or from `ldif`.
    if (action === 'export-ldif') {
      const credentials = body.credentials === true ||
        ['true', 'on', '1'].indexOf(String(body.credentials || '')
          .toLowerCase()) >= 0;
      const exported = applications.exportApplicationLdif(identifier,
        { credentials: credentials, actor: actor });
      if (!exported || exported.ok === false) {
        log.debug("Leaving AdminActions.applicationsAction(). export-ldif " +
                  "refused.");
        return exported;
      }
      log.debug("Leaving AdminActions.applicationsAction(). export-ldif.");
      return { ok: true, changed: false, application: identifier,
               credentials: exported.credentials,
               attributes: exported.attributes, leftOut: exported.leftOut,
               ldif: exported.ldif,
               message: '"' + identifier + '" exported to ' +
                        exported.fileName +
                        (exported.credentials
                          ? ', WITH its credential material, unencrypted.'
                          : ', without credential material.'),
               files: [{ name: exported.fileName, mime: 'text/plain',
                         base64: Buffer.from(exported.ldif, 'utf8')
                           .toString('base64') }] };
    }
    if (action === 'import-ldif') {
      const imported = applications.importApplicationLdif(
        AdminActions.ldifOf(body),
        { actor: actor });
      if (!imported || imported.ok === false) {
        log.debug("Leaving AdminActions.applicationsAction(). import-ldif " +
                  "refused.");
        return imported;
      }
      log.debug("Leaving AdminActions.applicationsAction(). import-ldif.");
      return { ok: true, changed: true, application: imported.identifier,
               message: '"' + imported.identifier + '" was imported.' };
    }

    if (action === 'reveal-secret') {
      const entry = applications.get(identifier);
      const fields = (entry && entry.fields) || {};
      const asked = String(body.secret || '').trim();
      let value = '';
      // `entry && asked` is the string only when both are present, so a
      // missing entry matches no case. `didPrivateKeys` is not sealed
      // here, so it falls through to the secret scan.
      switch (entry && asked) {
        case 'registration-access-token':
          value = String([].concat(
            fields.appRegistrationAccessToken || [])[0] || '');
          break;
        default:
          if (entry && asked !== 'didPrivateKeys' &&
              // A WITHHELD credential (a secret destination's, #221 P3)
              // is sealed too and is never revealed: it leaves this
              // service only on the wire to its own secrets manager.
              (applications.WITHHELD_FIELDS || []).indexOf(asked) < 0 &&
              (applications.SEALED_FIELDS || []).indexOf(asked) >= 0) {
            // A SEALED CREDENTIAL BY ITS ATTRIBUTE (#446): an RFC 7523
            // or RFC 7522 signing key an operator collects to sign the
            // assertions, GNAP's shared key or macaroon root key. The
            // registry opens it; the answers that list the application
            // never carry it. A DID's private keys are handed over when
            // they are generated, and only then.
            value = String([].concat(fields[asked] || [])[0] || '');
          } else if (entry && asked) {
            applications.clientSecretRecordsOf(fields).forEach(
              function (rec) {
                if (rec.id === asked) {
                  value = String(rec.secret || '');
                }
              });
          }
          break;
      }
      if (!value) {
        log.debug("Leaving AdminActions.applicationsAction(). reveal-secret " +
                  "found nothing to reveal.");
        return this.refused('STS-ADMIN-0842', { ok: false, errors: [
          !entry ? 'No application called "' + identifier + '" is recorded ' +
                   'here.'
                 : 'This application holds no ' +
                   (asked === 'registration-access-token'
                     ? 'registration access token.'
                     : (applications.SEALED_FIELDS || []).indexOf(asked) >= 0
                       ? asked + ' that can be revealed.'
                       : 'client secret with the id "' + asked + '". The ' +
                         'ids are in its credentials.clientSecret' +
                         '.secrets.')] });
      }
      auditLog.record({ category: 'application',
        action: 'application.secret-revealed',
        actor: actor, target: identifier, outcome: 'success',
        summary: 'A credential of ' + identifier + ' was revealed: ' + asked +
                 '.',
        detail: { application: identifier, secret: asked } });
      log.debug("Leaving AdminActions.applicationsAction(). reveal-secret.");
      return { ok: true, changed: false, application: identifier,
               secret: asked, value: value };
    }

    // ---------------------------------------------------------------------
    // A CLIENT SECRET FOR AN APPLICATION NOT YET CREATED (2026-09-18), the
    // *Generate Secret* button on /admin/applications/new. It names no
    // application and WRITES NOTHING: it hands back a value minted by
    // `applications.mintClientSecret()` — the one definition of a client
    // secret, which `regenerate-secret` above and `POST /oauth2/register`
    // share — and the value becomes a credential only when a `create`
    // carries it in `oauthClientSecret`. That create then writes
    // `client_secret_basic` as the method, as it does for a typed secret;
    // the token endpoint takes the secret by a Basic header or a form
    // parameter either way (`oauth-oidc/client_auth.js`). It cannot fail, so
    // it has no error code.
    if (action === 'generate-secret') {
      const secret = applications.mintClientSecret();
      log.debug("Leaving AdminActions.applicationsAction(). generate-secret.");
      return { ok: true, changed: false, clientSecret: secret,
               message: 'A client secret was generated. Nothing was ' +
                        'written: it becomes this application\'s credential ' +
                        'when the application is created with it.' };
    }

    // ---------------------------------------------------------------------
    // A SOFTWARE STATEMENT, SIGNED AS THIS REALM (RFC 7591 section 2.3,
    // 2026-09-13), from the Software statements section of the application's
    // own page. `software_statement.issue()` decides everything about it —
    // what it may fix, its lifetime, its `iss` — and this action decides only
    // that the base URL comes from the REQUEST's context and never the body,
    // because the `iss` it names is the issuer a registration must then match.
    // The reply carries the statement, which is not a secret.
    if (action === 'issue-software-statement') {
      const ctx = context || {};
      const asked = {
        identifier: identifier,
        metadata: body.metadata,
        lifetimeSeconds: body.lifetimeSeconds,
        base: ctx.base || ''
      };
      // Signed off the event loop where the realm's keys are in the HSM
      // (#1955 P8 follow-up), and where oauth2.softwareStatementSigningAlg
      // names a post-quantum algorithm (#2694), whose key is made and whose
      // signature is made on libuv's thread pool; the dispatchers take the
      // promise. A software realm signing a classical statement answers in
      // place, as it always did.
      if (helpers.keysInHsm() ||
          stsCrypto.isPqJwsAlg(softwareStatement.signingAlg())) {
        log.debug("Leaving AdminActions.applicationsAction(). " +
                  "issue-software-statement, off the event loop.");
        return softwareStatement.issueAsync(asked).then((result) => {
          return this.refusedBy('STS-ADMIN-0649', result);
        });
      }
      const result = softwareStatement.issue(asked);
      log.debug("Leaving AdminActions.applicationsAction(). " +
                "issue-software-statement " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0649', result);
    }

    // ---------------------------------------------------------------------
    // THE ONE ACTION HERE THAT IS ASYNCHRONOUS, and the only one in this
    // console that makes an outbound request.
    //
    // It returns a PROMISE where every other action returns an object, which
    // both dispatchers handle by checking for a `then`. That is a small
    // ugliness and it is deliberately smaller than the alternatives: making
    // every action async would put an `await` in front of forty call sites to
    // serve one, and giving this one its own route would mean a second door
    // onto the applications resource that the parity rule would then have to
    // describe twice.
    //
    // WHY IT IS AN ACTION AND NOT PART OF ISSUING: sp_metadata.ts's header
    // argues it at length — an assertion that had to wait on somebody else's
    // web server makes every sign-in as reliable as that server. This writes
    // the certificate onto the entry and issuing reads the entry.
    if (action === 'refresh-metadata') {
      log.debug("Leaving AdminActions.applicationsAction(). Fetching " +
                "metadata for " +
                identifier + ".");
      return spMetadata.refresh(identifier).then(function (result) {
        return self.refusedBy('STS-ADMIN-0532', result);
      });
    }

    // RFC 9728 (2026-09-13): READ a protected resource's metadata document —
    // pasted in `document`, uploaded as `file`, or fetched from `url` — and
    // answer with the application it describes. IT CREATES NOTHING; the create
    // is `create`, with the fields this answer proposes. It is an action and
    // not a view because the fetch is an outbound request an administrator
    // causes, and both admin surfaces gate a POST behind Admin Write. A
    // promise, like `refresh-metadata`, for that action's reason.
    if (action === 'load-resource-metadata') {
      const ctx = context || {};
      // `file` is the model's `{ name, text }`. A bare string beside a
      // `filename` was an older spelling, removed (rcbj on #1579,
      // 2026-11-11).
      const file = body.file && typeof body.file === 'object'
        ? body.file : null;
      log.debug("Leaving AdminActions.applicationsAction(). Loading RFC 9728 " +
                "metadata.");
      return resourceMetadata.load({ document: body.document, url: body.url,
                                     file: file },
                                   { authorizationServers:
                                       ctx.authorizationServers || [],
                                     actor: actor })
        .then(function (result) {
          return self.refusedBy('STS-ADMIN-0644', result);
        });
    }

    // ---------------------------------------------------------------------
    // OAUTH CLIENT ID METADATA DOCUMENTS (#3516): fetch one again, register a
    // client from one for good, and publish or withdraw one for a client
    // under development. `client_id_metadata.ts` decides everything about
    // them. Promises, for `refresh-metadata`'s reason.
    if (action === 'refresh-client-document') {
      log.debug("Leaving AdminActions.applicationsAction(). Fetching a " +
                "client document again.");
      return clientIdMetadata.expire(identifier).then(function (result) {
        return self.refusedBy('STS-OAUTH-1120', result);
      });
    }
    if (action === 'register-client-document') {
      log.debug("Leaving AdminActions.applicationsAction(). Registering a " +
                "client from its document.");
      return clientIdMetadata.preRegister((context || {}).request || {},
                                          identifier, actor)
        .then(function (result) {
          return self.refusedBy('STS-OAUTH-1121', result);
        });
    }
    if (action === 'publish-client-document') {
      log.debug("Leaving AdminActions.applicationsAction(). Publishing a " +
                "client document.");
      return this.refusedBy('STS-OAUTH-1122', clientIdMetadata.publish(
        (context || {}).request || {}, body.document, actor));
    }
    if (action === 'unpublish-client-document') {
      log.debug("Leaving AdminActions.applicationsAction(). Withdrawing a " +
                "client document.");
      return this.refusedBy('STS-OAUTH-1120',
                            clientIdMetadata.unpublish(identifier, actor));
    }

    // ---------------------------------------------------------------------
    // A TLS CLIENT CERTIFICATE FOR THE APPLICATION (RFC 8705, 2026-09-13), from
    // the Credentials section of its own page.
    // `tls_client_certificates.issue()` decides everything about the
    // certificate — the realm's `tls-client` Issuing CA, clientAuth, the
    // urn:sts:application: name the token endpoint's implicit mapping reads,
    // the cap — and packages it; this action decides that the application
    // exists and that the file password is one. A PROMISE, for
    // `refresh-metadata`'s reason: generating the key and exporting the PKCS#12
    // are asynchronous.
    //
    // **THE REPLY IS THE ONLY COPY OF THE PRIVATE KEY.** Nothing keeps it — not
    // the entry, not the certificate register — so the console draws the reply
    // as a page of downloads rather than redirecting, and `/admin-api` hands
    // the files back in the JSON. The password protecting them is neither
    // stored nor audited.
    if (action === 'issue-tls-client-certificate') {
      const target = applications.get(identifier);
      if (!target) {
        log.debug("Leaving AdminActions.applicationsAction(). No such " +
                  "application.");
        return this.refused('STS-ADMIN-0722', { ok: false, errors: ['There ' +
            'is no application called "' + identifier + '" here.'] });
      }
      const passwordSaid = tlsClientCertificates.pkcs12PasswordProblem(
        body.password, body.confirm === undefined ? undefined : body.confirm);
      if (passwordSaid) {
        log.debug("Leaving AdminActions.applicationsAction(). The file " +
                  "password.");
        return this.refused('STS-ADMIN-0721', { ok: false,
                                                errors: [passwordSaid] });
      }
      const holder = String(target.identifier);
      return tlsClientCertificates.issue(undefined, {
        kind: 'application', application: holder,
        keyAlg: body.keyAlg || undefined, label: body.label || '',
        days: body.days ? Number(body.days) : undefined,
        replaces: Array.isArray(body.replaces) ? body.replaces : undefined
      }).then(function (made) {
        if (!made.ok) {
          log.debug("Leaving AdminActions.applicationsAction(). The issue " +
                    "was refused.");
          return self.refusedBy('STS-ADMIN-0720', made);
        }
        const issued = made.issued;
        return tlsClientCertificates.bundle(issued, String(body.password))
          .then(function (files) {
            log.debug("Leaving AdminActions.applicationsAction(). A TLS " +
                      "client certificate was issued to " + holder + ".");
            return {
              ok: true,
              message: 'A TLS client certificate was issued to "' + holder +
                       '" (serial ' + issued.serialHex + '). This is the ' +
                       'only time its private key can be downloaded.',
              application: applications.get(holder),
              certificate: {
                serialHex: issued.serialHex, subject: issued.subject,
                keyAlg: issued.keyAlg, label: issued.label,
                notBefore: issued.notBefore, notAfter: issued.notAfter,
                thumbprint: issued.thumbprint,
                certificatePem: issued.certificatePem,
                chainPem: issued.chainPem,
                implicitName: tlsClientCertificates.APPLICATION_URN + holder
              },
              files: files
            };
          });
      });
    }

    // Revoked among THIS application's certificates only, which is
    // `tls_client_certificates.revoke()`'s rule: a serial belonging to anybody
    // else matches nothing.
    if (action === 'revoke-tls-client-certificate') {
      const target = applications.get(identifier);
      if (!target) {
        log.debug("Leaving AdminActions.applicationsAction(). No such " +
                  "application.");
        return this.refused('STS-ADMIN-0722', { ok: false, errors: ['There ' +
            'is no application called "' + identifier + '" here.'] });
      }
      const done = tlsClientCertificates.revoke(undefined,
        String(target.identifier), String(body.serialHex || ''),
        String(body.reason || ''), 'application');
      if (done.ok) {
        done.message = 'The TLS client certificate ' +
          done.certificate.serialHex + ' of "' + target.identifier + '" was ' +
          'revoked (' + done.reason + '). It no longer authenticates the ' +
          'application at the token endpoint. An access token already bound ' +
          'to it stays usable until it expires: a resource server checks the ' +
          'binding and not the certificate\'s revocation (RFC 8705 section ' +
          '6.2).';
        done.application = applications.get(String(target.identifier));
      }
      log.debug("Leaving AdminActions.applicationsAction(). " +
                "revoke-tls-client-certificate " +
                (done.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0723', done);
    }

    // ---------------------------------------------------------------------
    // A MESSAGE-SIGNING CERTIFICATE FOR THE APPLICATION (#521, rcbj's
    // decision: an administrator issues one, from the console or
    // /admin-api), from the Credentials section of its own page. The same
    // shape as the TLS client certificate above, and the same module decides
    // everything about it — here with `purpose: 'message-signing'`: the
    // realm's `message-signing` Issuing CA, digitalSignature only, the
    // urn:sts:application: name a WS-Trust request's signature maps back to
    // the entry, and `pki.messageSigningCertificateMax`. The reply is again
    // the only copy of the private key.
    if (action === 'issue-signing-certificate' ||
        action === 'revoke-signing-certificate') {
      const target = applications.get(identifier);
      if (!target) {
        log.debug("Leaving AdminActions.applicationsAction(). No such " +
                  "application.");
        return this.refused('STS-ADMIN-0904', { ok: false, errors: ['There ' +
            'is no application called "' + identifier + '" here.'] });
      }
      log.debug("Leaving AdminActions.applicationsAction(). A " +
                "message-signing certificate.");
      return this.signingCertificateAction(action, 'application',
        String(target.identifier), body);
    }

    // THE APPLICATION'S OWN WS-TRUST DECRYPTION KEY PAIR (#1668, rcbj's
    // request of 2026-11-19), from the Credentials section of its page:
    // issued from the realm's CA, uploaded as a certificate and private key,
    // or removed. `ws-trust/ws_decryption_key.ts` decides all of it, and the
    // private key is in no answer. Required when asked: a library, so the
    // require moves no route.
    if (action === 'issue-wstrust-decryption-key' ||
        action === 'upload-wstrust-decryption-key' ||
        action === 'remove-wstrust-decryption-key') {
      const keys = require('../ws-trust/ws_decryption_key');
      const how = { actor: actor,
                    via: String((context || {}).via || 'console') };
      log.debug("Leaving AdminActions.applicationsAction(). A WS-Trust " +
                "decryption key pair.");
      if (action === 'issue-wstrust-decryption-key') {
        return keys.issue(identifier, body, how).then(function (done) {
          return self.refusedBy('STS-ADMIN-0945', done);
        });
      }
      return this.refusedBy('STS-ADMIN-0950',
        action === 'upload-wstrust-decryption-key'
          ? keys.upload(identifier, body, how)
          : keys.remove(identifier, how));
    }

    // A STORED CERTIFICATE ON THE APPLICATION'S ENTRY (#1227): the person's
    // `add-certificate` and `remove-certificate` (#1061), on the entry a
    // certificate from an outside authority is to authenticate as. The
    // registry is asked first, so an identifier it does not hold is
    // STS-ADMIN-0906 and the entry is never created.
    if (action === 'add-certificate' || action === 'remove-certificate') {
      const target = applications.get(identifier);
      if (!target) {
        log.debug("Leaving AdminActions.applicationsAction(). No such " +
                  "application.");
        return this.refused('STS-ADMIN-0906', { ok: false, errors: ['There ' +
            'is no application called "' + identifier + '" here, and ' +
            'storing a certificate creates nothing.'] });
      }
      log.debug("Leaving AdminActions.applicationsAction(). A stored " +
                "certificate.");
      const asked = context || {};
      return this.storedCertificateAction(action, body,
        { actor: actor,
          via: String(asked.via || 'console') },
        'application', String(target.identifier));
    }

    if (action === 'revoke-registration') {
      // Not a delete: the entry stays and its history with it. This is RFC
      // 7592's delete reached from the console instead of from the client that
      // holds the registration access token — the same function, so the outcome
      // is the same one and not a second reading of what "unregistered" means.
      const before = applications.get(identifier);
      if (!before) {
        log.debug("Leaving AdminActions.applicationsAction().");
        return this.refused('STS-ADMIN-0533', { ok: false, errors: ['There ' +
            'is no application called "' + identifier + '" ' +
            'here.'] });
      }
      if (!before.registered) {
        log.debug("Leaving AdminActions.applicationsAction().");
        return this.refused('STS-ADMIN-0534',
                            { ok: false, errors: ['"' + identifier + '" ' +
                                     'has no registration to revoke. It is a ' +
                                     'client_id this service has seen rather ' +
                                          'than one that went through POST ' +
                                     '/oauth2/register, which RFC 9700 mode ' +
                                          'already treats as public.'] });
      }
      if (!applications.forgetRegistration(identifier)) {
        log.debug("Leaving AdminActions.applicationsAction(). The " +
                  "registration was not revoked.");
        return this.refusedBy('STS-REG-0020',
                              applications.notStored(identifier, true));
      }
      log.debug("Leaving AdminActions.applicationsAction(). The registration " +
                "was revoked.");
      return { ok: true, application: applications.get(identifier),
               message: this.withdrawnMessage(identifier,
                 String(before.registeredBy || ''),
                 String(applications.get(identifier).registeredBy || ''),
                 applications.listedElsewhere(identifier)) };
    }

    if (action === 'forget') {
      // A seeded application is refused by deleteApplication as
      // STS-REG-0380 (#1393). refusedBy keeps that code; STS-ADMIN-0535
      // is only the fallback when the owner marked nothing.
      const result = applications.deleteApplication(identifier);
      log.debug("Leaving AdminActions.applicationsAction(). forget " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0535', result);
    }

    log.debug("Leaving AdminActions.applicationsAction(). Unknown action.");
    // THE LIST IS BUILT FROM THE SWITCH ABOVE RATHER THAN TYPED, and the reason
    // is that it was typed and went stale: `refresh-metadata` was added on
    // 2026-08-27 and this sentence still said "The six are" and named six. That
    // is not a cosmetic drift — this repository's own
    // tests/protocol/admin_api.js READS this sentence to check that every
    // console action has an /admin-api operation, so an action missing from it
    // is an action the parity check cannot see, and the API could lose the
    // operation entirely with nothing failing. A generated list cannot be short
    // by one.
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The ' +
                                      numberWord(APPLICATION_ACTIONS.length) +
                                      ' are: ' + APPLICATION_ACTIONS.join(
                                          ', ') + '.'] });
  }

  /**
   * Creates, changes, resets or deletes one of the realm's named authorization
   * servers.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  async asAction(body: IyaApi.AdminActionBody<
    '/admin-api/authorization-servers'>) {
    const { log, authorizationServers } = this.deps;
    log.debug("Entering AdminActions.asAction(). action=" + (body.action ||
                                                             '(none)'));
    const action = String(body.action || '');
    const id = String(body.profile || body.id || '').trim();

    if (action === 'create') {
      const result = await authorizationServers.change(id, function () {
        return authorizationServers.create({
          id: id, label: String(body.label || ''),
          description: String(body.description || '')
        });
      });
      log.debug("Leaving AdminActions.asAction(). create " + (result.ok ? 'ok' :
                                                              'refused') +
                ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.asAction().");
        return this.refusedBy('STS-ADMIN-0536', result);
      }
      log.debug("Leaving AdminActions.asAction().");
      return { ok: true, profile: result.profile,
               message: 'The "' + result.profile.id + '" authorization ' +
                                                      'server is published ' +
                                                          'at ' +
                        result.profile.urls.oauth + ' and ' +
                                                      result.profile.urls.oidc +
                                                      '. ' +
                        'It has no overrides yet, so both documents say ' +
                        'exactly what this service says about itself — which ' +
                        'is the right place to start from.' };
    }
    if (action === 'set') {
      const result = await authorizationServers.change(id, function () {
        return authorizationServers.setMember(id, body.member, body.value);
      });
      log.debug("Leaving AdminActions.asAction(). set " + (result.ok ? 'ok' :
                                                           'refused') +
                ".");
      return this.refusedBy('STS-ADMIN-0536', result);
    }
    if (action === 'remove') {
      const result = await authorizationServers.change(id, function () {
        return authorizationServers.removeMember(id, body.member);
      });
      log.debug("Leaving AdminActions.asAction(). remove " + (result.ok ? 'ok' :
                                                              'refused') +
                ".");
      return this.refusedBy('STS-ADMIN-0536', result);
    }
    if (action === 'reset') {
      const result = await authorizationServers.change(id, function () {
        return authorizationServers.resetMember(id, body.member);
      });
      log.debug("Leaving AdminActions.asAction(). reset " + (result.ok ? 'ok' :
                                                             'refused') +
                ".");
      return this.refusedBy('STS-ADMIN-0536', result);
    }
    if (action === 'delete') {
      const result = await authorizationServers.change(id, function () {
        return authorizationServers.remove(id);
      });
      log.debug("Leaving AdminActions.asAction(). delete " + (result.ok ? 'ok' :
                                                              'refused') +
                ".");
      return this.refusedBy('STS-ADMIN-0536', result);
    }
    log.debug("Leaving AdminActions.asAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                 'The five are: create, set, remove, reset, ' +
                                      'delete.'] });
  }

  // The four writes. Every one of them goes through the applications registry —
  // see the header — so this function decides nothing except which attribute
  // and which mode, and the registry refuses an attribute that is derived
  // rather than declared without being asked twice.
  /**
   * Registers or configures a SAML 2.0 service provider: its logout service,
   * its signing certificates, its metadata by upload, refresh or MDQ import.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`), for the metadata rows
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  saml2Action(body: IyaApi.AdminActionBody<'/admin-api/saml2'>,
              context?): any {
    const { log, applications, saml2 } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.saml2Action(). action=" + (body.action ||
                                                                '(none)'));
    const action = String(body.action || '');
    const identifier = String(body.sp || '').trim();
    if (!identifier) {
      log.debug("Leaving AdminActions.saml2Action(). No service provider " +
                "named.");
      return this.refused('STS-ADMIN-0537', { ok: false, errors: ['Name the ' +
          'service provider by its entityID, in `sp`.'] });
    }

    if (action === 'register') {
      const result = applications.createApplication({
        identifier: identifier, kind: SAML2_SP_KIND, protocol: 'SAML 2.0',
        note: 'registered as a SAML 2.0 service provider from the admin ' +
              'console',
        fields: { samlEntityId: identifier }
      });
      log.debug("Leaving AdminActions.saml2Action(). register " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.saml2Action().");
        return this.refusedBy('STS-ADMIN-0530', result);
      }
      log.debug("Leaving AdminActions.saml2Action().");
      return { ok: true, application: result.application,
               message: 'Registered. Its identity provider metadata is at ' +
                        '/saml2/metadata/' +
                        encodeURIComponent(saml2.slugOf(identifier)) +
                        ', and ' +
                        'it would have been created by the first ' +
                        'AuthnRequest or metadata fetch anyway — registering ' +
                        'it early is what gives you a document to hand ' +
                        'somebody now.' };
    }
    if (action === 'set-logout-service' || action === 'remove-logout-service') {
      const result = applications.updateApplication(identifier, {
        attribute: 'samlSingleLogoutService',
        mode: action === 'set-logout-service' ? 'add' : 'remove',
        value: String(body.value || '')
      });
      log.debug("Leaving AdminActions.saml2Action(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531', result);
    }
    // ---------------------------------------------------------------------
    // THE SIGNING CERTIFICATES (#37). `samlSigningCertificate` is what a
    // service provider's request signatures are VERIFIED against since
    // 2026-09-17, and it is a list — a rollover publishes two keys.
    //
    // `set-signing-certificate` REPLACES the list with the one certificate
    // given (and an empty value clears it), which is what the action always
    // meant while the attribute held one value; `remove-signing-certificate`
    // takes one off by value. Both go through `updateApplication()`, which
    // strips PEM armour and whitespace — the schema holds base64 DER, what a
    // ds:X509Certificate carries — and refuses a certificate whose key signs
    // nothing `common/crypto.js` verifies before anything is written.
    // ---------------------------------------------------------------------
    if (action === 'set-signing-certificate') {
      const result = this.replaceSigningCertificates(identifier,
                                                     String(body.value || ''));
      log.debug("Leaving AdminActions.saml2Action(). set-signing-certificate " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531', result);
    }
    if (action === 'remove-signing-certificate') {
      const result = applications.updateApplication(identifier, {
        attribute: 'samlSigningCertificate', mode: 'remove',
        value: String(body.value || '')
      });
      log.debug("Leaving AdminActions.saml2Action(). " +
                "remove-signing-certificate " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531', result);
    }
    // THE OBSERVED CERTIFICATE — the one a signed request carried, which
    // verifies nothing until an operator says it is the service provider's.
    // `confirm-address`'s pair, for a key rather than an address.
    if (action === 'confirm-signing-certificate' ||
        action === 'discard-signing-certificate') {
      const result = action === 'confirm-signing-certificate'
        ? applications.confirmSigningCertificate(identifier)
        : applications.discardSigningCertificate(identifier);
      log.debug("Leaving AdminActions.saml2Action(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531', result);
    }
    // The certificate the service provider's METADATA must be signed with.
    if (action === 'set-metadata-signing-certificate') {
      const result = applications.updateApplication(identifier, {
        attribute: 'samlSpMetadataSigningCertificate', mode: 'set',
        value: String(body.value || '')
      });
      log.debug("Leaving AdminActions.saml2Action(). " +
                "set-metadata-signing-certificate " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0531', result);
    }
    // AN UPLOADED METADATA DOCUMENT, consumed exactly as a refresh consumes a
    // fetched one — `sp_metadata.ts`'s `consume()`. `document` is a pasted
    // document, as XML; `file` is what the console's file input carries,
    // `{ name, text }`. `family` makes the SAML 1.1/SAML 2.0 sub-tab
    // authoritative when one application is declared for both protocols.
    // Each in the model's one type: a `document` object and a bare-string
    // `file` were older shapes, removed (rcbj on #1579, 2026-11-11).
    if (action === 'upload-metadata') {
      const documentText = typeof body.document === 'string'
        ? body.document : '';
      const fileText = body.file && typeof body.file.text === 'string'
        ? body.file.text : '';
      const text = documentText || fileText;
      if (!text.trim()) {
        log.debug("Leaving AdminActions.saml2Action(). No document.");
        return this.refused('STS-ADMIN-0791', { ok: false, errors: ['Send ' +
                            'the metadata document in `document`.'] });
      }
      const result = spMetadata.upload(identifier, text,
                                       String((context || {}).actor || ''),
                                       body.family || '');
      log.debug("Leaving AdminActions.saml2Action(). upload-metadata " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0791', result);
    }
    // THE TWO THAT DIAL OUT (#37 follow-up), and so answer with a PROMISE,
    // as `applicationsAction()`'s `refresh-metadata` does: fetch this service
    // provider's metadata again now (its URL, or the MDQ responder), and
    // import one from the MDQ responder by entityID, creating its entry.
    if (action === 'refresh-metadata') {
      log.debug("Leaving AdminActions.saml2Action(). refresh-metadata.");
      return spMetadata.refresh(identifier,
                                { actor: String((context || {}).actor || '') })
        .then(function (result) {
          return self.refusedBy('STS-ADMIN-0532', result);
        });
    }
    if (action === 'mdq-import') {
      log.debug("Leaving AdminActions.saml2Action(). mdq-import.");
      // `origin: 'operator'` (#112): an administrator named this entityID,
      // which is what a lookup a request starts cannot claim.
      return spMetadata.mdqImport(identifier,
                                  { actor: String((context || {}).actor || ''),
                                               origin: 'operator' })
        .then(function (result) {
          return self.refusedBy('STS-ADMIN-0532', result);
        });
    }
    log.debug("Leaving AdminActions.saml2Action(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                 'The eleven are: register, ' +
                                      'set-logout-service, ' +
                                      'remove-logout-service, ' +
                                      'set-signing-certificate, ' +
                                      'remove-signing-certificate, ' +
                                      'confirm-signing-certificate, ' +
                                      'discard-signing-certificate, ' +
                                      'set-metadata-signing-certificate, ' +
                                      'upload-metadata, refresh-metadata, ' +
                                      'mdq-import.'] });
  }

  // ---------------------------------------------------------------------------
  // WS-FEDERATION'S ONE ACTION (#2993): a relying party's metadata, uploaded
  // or pasted on its application and consumed exactly as `saml2Action()`'s
  // `upload-metadata` consumes a service provider's —
  // `ws-federation/rp_metadata.ts`'s `upload()`. `document` is a pasted
  // document; `file` is what the console's file input carries,
  // `{ name, text }`, in the model's one type each. There is no
  // fetch-from-a-URL action beside it, for the reason that module's header
  // gives.
  // ---------------------------------------------------------------------------
  /**
   * Consumes a WS-Federation relying party's metadata onto its application:
   * the console's form on the application's WS-Federation tab and
   * `POST /admin-api/wsfed/upload-metadata`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  wsfedAction(body: IyaApi.AdminActionBody<'/admin-api/wsfed'>,
              context?): any {
    const { log, wsfedRpMetadata } = this.deps;
    log.debug("Entering AdminActions.wsfedAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    if (action !== 'upload-metadata') {
      log.debug("Leaving AdminActions.wsfedAction(). Unknown action.");
      return this.refused('STS-ADMIN-1134', { ok: false, errors: ['Unknown ' +
        'action "' + action + '". The one is: upload-metadata.'] });
    }
    const identifier = String(body.rp || '').trim();
    if (!identifier) {
      log.debug("Leaving AdminActions.wsfedAction(). No relying party.");
      return this.refused('STS-ADMIN-1134', { ok: false, errors: ['Name the ' +
        'relying party by its application identifier (its wtrealm), in ' +
        '`rp`.'] });
    }
    const documentText = typeof body.document === 'string'
      ? body.document : '';
    const fileText = body.file && typeof body.file.text === 'string'
      ? body.file.text : '';
    const text = documentText || fileText;
    if (!text.trim()) {
      log.debug("Leaving AdminActions.wsfedAction(). No document.");
      return this.refused('STS-ADMIN-1134', { ok: false, errors: ['Send ' +
        'the metadata document in `document`.'] });
    }
    const result = wsfedRpMetadata.upload(identifier, text,
      String((context || {}).actor || ''));
    log.debug("Leaving AdminActions.wsfedAction(). upload-metadata " +
              (result.ok ? 'ok' : 'refused') + ".");
    return this.refusedBy('STS-ADMIN-1134', result);
  }

  // Replace a service provider's registered signing certificates with one —
  // or with none, for an empty value. The NEW one is added first, so a
  // refused certificate leaves the old list exactly as it was.
  private replaceSigningCertificates(identifier, value) {
    const { log, applications } = this.deps;
    log.debug("Entering AdminActions.replaceSigningCertificates().");
    const row = applications.get(identifier);
    if (!row) {
      log.debug("Leaving AdminActions.replaceSigningCertificates(). No " +
                "such application.");
      return this.refused('STS-REG-0021', { ok: false, errors: ['There is ' +
        'no application called "' + identifier + '" in this registry. ' +
        'Register the service provider first.'] });
    }
    const wanted = applications.samlCertificateBase64(value);
    const current = row.fields ? DomainClasses.SamlServiceProvider
      .fromEntry(row.fields).signingCertificate || [] : [];
    let last = null;
    let changed = false;
    if (wanted) {
      last = applications.updateApplication(identifier, {
        attribute: 'samlSigningCertificate', mode: 'add', value: wanted
      });
      if (!last.ok) {
        log.debug("Leaving AdminActions.replaceSigningCertificates(). " +
                  "Refused.");
        return last;
      }
      changed = !!last.changed;
    }
    let removed = 0;
    current.forEach(function (one) {
      if (one === wanted) {
        return;
      }
      last = applications.updateApplication(identifier, {
        attribute: 'samlSigningCertificate', mode: 'remove', value: one
      });
      removed++;
      changed = true;
    });
    if (!last) {
      log.debug("Leaving AdminActions.replaceSigningCertificates(). Nothing " +
                "to change.");
      return { ok: true, changed: false, application: row,
               message: 'Nothing changed: samlSigningCertificate was ' +
                        'already empty.' };
    }
    log.debug("Leaving AdminActions.replaceSigningCertificates().");
    return Object.assign({}, last, {
      changed: changed,
      message: !changed
        ? 'Nothing changed: samlSigningCertificate already held exactly ' +
          'this certificate.'
        : wanted
          ? 'samlSigningCertificate now holds exactly this certificate' +
            (removed ? ' (' + removed + ' other(s) removed)' : '') +
            '. This service provider\'s signatures are verified against it.'
          : 'samlSigningCertificate was cleared (' + removed + ' removed). ' +
            'This service provider\'s signatures are now recorded and not ' +
            'verified.'
    });
  }


  // ONE action, where /admin/saml2 has four, and the three it does not have are
  // the three SAML 1.1 has no protocol for: a logout service to declare, a
  // request signature to record, and a signing certificate to hold it in.
  /**
   * Registers a SAML 1.1 relying party, the one action `/admin/saml11` has.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  saml11Action(body: IyaApi.AdminActionBody<'/admin-api/saml11'>) {
    const { log, applications, saml11 } = this.deps;
    log.debug("Entering AdminActions.saml11Action(). action=" + (body.action ||
                                                                 '(none)'));
    const action = String(body.action || '');
    const identifier = String(body.rp || '').trim();
    if (!identifier) {
      log.debug("Leaving AdminActions.saml11Action(). No relying party named.");
      return this.refused('STS-ADMIN-0538', { ok: false, errors: ['Name the ' +
          'relying party by its identifier, in `rp`.'] });
    }

    if (action === 'register') {
      const shire = String(body.shire || '').trim();
      if (!shire) {
        log.debug("Leaving AdminActions.saml11Action(). No shire named.");
        return this.refused('STS-ADMIN-0851', { ok: false, errors: [
          'Name the relying party\'s assertion consumer service URL in ' +
          '`shire`.'
        ] });
      }
      const result = applications.createApplication({
        identifier: identifier, kind: SAML11_RP_KIND, protocol: 'SAML 1.1',
        note: 'registered as a SAML 1.1 relying party from the admin console',
        fields: { samlEntityId: identifier,
                  samlAssertionConsumerService: shire }
      });
      log.debug("Leaving AdminActions.saml11Action(). register " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.saml11Action().");
        return this.refusedBy('STS-ADMIN-0530', result);
      }
      log.debug("Leaving AdminActions.saml11Action().");
      return { ok: true, application: result.application,
               message: 'Registered. Its identity provider metadata is at ' +
                        '/saml11/metadata/' +
                        encodeURIComponent(saml11.slugOf(identifier)) + ', ' +
                        'and it would have been created by the first flow or ' +
                        'metadata fetch anyway — registering it early is ' +
                        'what ' +
                        'gives you a document to hand somebody now, and a ' +
                        'name to put in providerId so that nothing has to be ' +
                        'guessed.' };
    }
    log.debug("Leaving AdminActions.saml11Action(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'There is one: register.'] });
  }

  /**
   * Clears a person's TOTP, security key or emailed factor, handing the action
   * to `usersAction()`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`) and through which door (`via`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  mfaAction(body: IyaApi.AdminActionBody<'/admin-api/mfa'>, context) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.mfaAction(). action=" + (body.action ||
                                                              '(none)'));
    const action = String(body.action || '');
    if (MFA_ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AdminActions.mfaAction(). Not an action of this " +
                "resource.");
      return this.refused('STS-ADMIN-0500',
                     { ok: false, errors: ['Unknown action "' + action + '". ' +
          'There are ' +
                                        MFA_ACTIONS.length + ': ' +
                                   MFA_ACTIONS.join(', ') + '. The rest ' +
                                        'of what can be done to a person is ' +
                                   'on /admin-api/users, which is also where ' +
                                        'these answer.'] });
    }
    log.debug("Leaving AdminActions.mfaAction(). Handing " + action +
              " to usersAction().");
    return this.usersAction(body, context);
  }

  // Both writes, and neither decides anything: admin_rbac.js holds the rules
  // and this reads two fields off a body. `actor` is threaded through so the
  // `admin.role.change` audit row can say WHO made the grant — the one question
  // an audit log of permissions changes exists to answer, and the one nothing
  // else on the row could reconstruct.
  /**
   * Grants or revokes a console role, through `admin_rbac.js`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`) and through which door (`via`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  rbacAction(body: IyaApi.AdminActionBody<'/admin-api/rbac'>, context) {
    const { log, realms, rbac } = this.deps;
    log.debug("Entering AdminActions.rbacAction(). action=" + (body.action ||
                                                               '(none)'));
    const action = String(body.action || '');
    const username = String(body.username || '').trim();
    const role = String(body.role || '').trim();
    // THE ROSTER OF THE REALM BEING READ (2026-09-14, #32): the default realm's
    // is the service roster, any other realm's its own. A realm administrator
    // reaches only their own realm's page, which the gate has decided before
    // this runs.
    const ctx = { via: (context || {}).via || 'console',
                  actor: (context || {}).actor || '',
                  realm: realms.currentId() };

    if (action === 'grant') {
      const result = rbac.grant(username, role, ctx);
      log.debug("Leaving AdminActions.rbacAction(). grant " +
                (result.ok ? "ok." : "refused."));
      return this.refusedBy('STS-ADMIN-0539', result);
    }
    if (action === 'revoke') {
      // A PROMISE (rcbj, 2026-12-19): the Security Administrator's role is
      // claimed across nodes before it is taken (`revokeOnce()`).
      const self = this;
      log.debug("Leaving AdminActions.rbacAction(). revoke, claimed.");
      return rbac.revokeOnce(username, role, ctx).then(function (result) {
        return self.refusedBy('STS-ADMIN-0539', result);
      });
    }

    log.debug("Leaving AdminActions.rbacAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                      'There are two: grant and revoke.'] });
  }

  /**
   * Grants or revokes global consent, or revokes or forgets a person's consent
   * records, on `/admin/consent`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  consentAction(body: IyaApi.AdminActionBody<'/admin-api/consent'>,
                context?) {
    const { log, numberWord, auditLog, consent } = this.deps;
    log.debug("Entering AdminActions.consentAction(). action=" + (body.action ||
                                                                  '(none)'));
    const action = String(body.action || '');
    const actor = String((context || {}).actor || '');
    // `client` for the application half and `username` for the person half,
    // named apart for `permissionsAction()`'s reason: this is another feature
    // where a body naming the wrong field still succeeds and writes the
    // right-looking thing onto the wrong entry. (`application` for `client`
    // and `user` for `username` were older spellings, not in the model, and
    // were removed — rcbj on #1579, 2026-11-11.)
    const client = String(body.client || '').trim();
    const username = String(body.username || '').trim();
    const scope = String(body.scope || '').trim();

    if (action === 'grant-global-consent') {
      const result = consent.grantGlobal(client, scope, actor);
      log.debug("Leaving AdminActions.consentAction(). grant-global-consent " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0540', result);
    }

    if (action === 'revoke-global-consent') {
      const result = consent.revokeGlobal(client, scope, actor);
      if (result.ok) {
        // The `application.update` row is the attribute's; this one is the
        // withdrawal's, and says what it revoked (#172).
        auditLog.audit({ action: 'consent.revoke', actor: actor, target: client,
                      protocol: 'OAuth 2.0 / OIDC', channel: 'http',
                      detail: 'withdrew the global consent to "' + scope +
                              '"; ' + (result.revoked || 0) + ' token(s) ' +
                              'issued under it revoked' });
      }
      log.debug("Leaving AdminActions.consentAction(). revoke-global-consent " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0540', result);
    }

    if (action === 'revoke-consent') {
      const result = consent.revoke(username, client, scope, actor);
      if (result.ok) {
        // THE AUDIT ROW IS WRITTEN HERE AND NOT IN consent.js, and that is the
        // same division `rbacAction()` has: the actor is the person whose
        // session got them through the gate, and the module underneath has no
        // request to read one from. `consent_screen.js` writes its own row for
        // the same reason from the other side — there the actor is the person
        // consenting.
        auditLog.audit({ action: 'consent.revoke', actor: actor, target: client,
                      protocol: 'OAuth 2.0 / OIDC', channel: 'http',
                      detail: 'revoked "' + scope + '" for ' + username +
                              '; ' + (result.revoked || 0) + ' token(s) ' +
                              'issued under it revoked (#172)' });
      }
      log.debug("Leaving AdminActions.consentAction(). revoke-consent " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0540', result);
    }

    // EVERY SCOPE ONE PERSON AGREED TO FOR ONE APPLICATION (#172) — what a
    // person does from /portal/consents, offered here so that the console and
    // /admin-api can do it for them (rule 7).
    if (action === 'revoke-application-consent') {
      const result = consent.revokeApplication(username, client, actor);
      if (result.ok) {
        auditLog.audit({ action: 'consent.revoke', actor: actor, target: client,
                      protocol: 'OAuth 2.0 / OIDC', channel: 'http',
                      detail: 'withdrew every consent (' + result.removed +
                              ') to "' + client + '" for ' + username +
                              '; ' + (result.revoked || 0) + ' token(s) ' +
                              'issued under them revoked' });
      }
      log.debug("Leaving AdminActions.consentAction(). " +
                "revoke-application-consent " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0540', result);
    }

    if (action === 'forget-user-consent') {
      const result = consent.forget(username, actor);
      if (result.ok) {
        auditLog.audit({ action: 'consent.revoke', actor: actor,
                         target: username,
                      protocol: 'OAuth 2.0 / OIDC', channel: 'http',
                      detail: 'forgot every consent (' + result.removed +
                              ') for ' + username + '; ' +
                              (result.revoked || 0) + ' token(s) issued ' +
                              'under them revoked' });
      }
      log.debug("Leaving AdminActions.consentAction(). forget-user-consent " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0540', result);
    }

    log.debug("Leaving AdminActions.consentAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The ' +
                                 numberWord(CONSENT_ACTIONS.length) + ' are: ' +
                                      CONSENT_ACTIONS.join(', ') + '.'] });
  }

  /**
   * Returns one of `ROLE_MEMBER_KINDS` by kind.
   *
   * @param kind - `user`, `group` or `application`
   * @returns the kind, or null
   */
  roleMemberKindOf(kind) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.roleMemberKindOf().");
    log.debug("Leaving AdminActions.roleMemberKindOf().");
    return ROLE_MEMBER_KINDS.filter(function (one) {
      return one.kind === String(kind);
    })[0] || null;
  }

  // ---------------------------------------------------------------------------
  // THE FIVE WRITES. Every one of them goes through `common/roles.js`, which
  // holds the rules — the name grammar, the refusal to shadow a built-in one,
  // and the cap — so this function reads fields off a body and decides nothing.
  // It is the same division `rbacAction()` has with `admin_rbac.js`.
  // ---------------------------------------------------------------------------
  /**
   * Creates, describes or deletes a role, or adds or removes a member or a
   * permission, through `common/roles.js`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  rolesAction(body: IyaApi.AdminActionBody<'/admin-api/roles'>, context?) {
    const { log, numberWord, auditLog, applications, roles } = this.deps;
    log.debug("Entering AdminActions.rolesAction(). action=" + (body.action ||
                                                                '(none)'));
    const action = String(body.action || '');
    const ctx = context || {};
    const actor = String(ctx.actor || '');
    const name = String(body.role || '').trim();
    const kind = String(body.kind || '').trim();
    // `member` for the thing being added and never `name`, which is the ROLE's.
    // Named apart for `permissionsAction()`'s reason: this is another feature
    // where a body naming the wrong field still succeeds and writes the
    // right-looking thing into the wrong place — here, a role called `alice`.
    const member = String(body.member || '').trim();
    const description = String(body.description || '');
    // WHO MAY HOLD IT AND WHAT PEOPLE CALL IT (#93). Read as given — a list,
    // or a comma- or space-separated string from a form — and checked by
    // `roles.write()`, the one place a role's members are known. `undefined`
    // where the body does not name them, so describe-role keeps what the role
    // has rather than clearing it for a caller that sent only a description.
    const memberTypes = body.memberTypes === undefined ? undefined
      : (Array.isArray(body.memberTypes) ? body.memberTypes.map(String)
        : String(body.memberTypes).split(/[\s,]+/).filter(Boolean));
    const displayName = body.displayName === undefined ? undefined
      : String(body.displayName).trim();

    if (action === 'create-role') {
      // AN APPLICATION'S OWN ROLE (#310, rcbj's decisions on #88's
      // follow-up): `application` names the one application it belongs to,
      // and the role is registered as `<role>@<application>` — unique per
      // application, as Entra's app roles are. Without it the role is
      // realm-wide, and its name may not contain the separator, which is
      // what keeps the two kinds of name from being mistaken for each other.
      const forApplication = String(body.application || '').trim();
      if (!forApplication && name.indexOf(roles.APPLICATION_SEPARATOR) >= 0) {
        log.debug("Leaving AdminActions.rolesAction(). A separator in a " +
                  "realm-wide role's name.");
        return this.refused('STS-ADMIN-0829', { ok: false, errors: ['A ' +
          'realm-wide role\'s name may not contain "' +
          roles.APPLICATION_SEPARATOR + '": that is how an application\'s ' +
          'role is named (<role>' + roles.APPLICATION_SEPARATOR +
          '<application>). To make a role for one application, give ' +
          '`application` and the role\'s own name.'] });
      }
      if (forApplication && !applications.get(forApplication)) {
        log.debug("Leaving AdminActions.rolesAction(). No such application.");
        return this.refused('STS-ADMIN-0830', { ok: false, errors: ['There ' +
          'is no application "' + forApplication + '" in this realm to ' +
          'make a role for.'] });
      }
      const fullName = forApplication
        ? name + roles.APPLICATION_SEPARATOR + forApplication : name;
      const existing = roles.read(fullName);
      if (existing) {
        log.debug("Leaving AdminActions.rolesAction(). create-role refused: " +
                  "it is there.");
        return this.refused('STS-ADMIN-0541', { ok: false, errors: ['There ' +
            'is already a role called "' + fullName +
                                     '". Roles are edited in place — add a ' +
                                     'member to it rather than creating it ' +
                                          'again.'] });
      }
      // A DYNAMIC ROLE MAY BE MADE AS ONE (#1072): it has no members to add
      // first, so nothing is gained by making it static and switching it.
      const result = roles.write(fullName, { description: description,
                                             application: forApplication,
                                             displayName: displayName || '',
                                             memberTypes: memberTypes || [],
                                             membershipMode:
                                               body.membershipMode ===
                                                 undefined ? 'static'
                                                 : String(body.membershipMode),
                                             selection: body.selection ===
                                               undefined ? 'optional'
                                               : String(body.selection),
                                             exclusiveGroup:
                                               String(body.exclusiveGroup ||
                                                      '') });
      if (result.ok) {
        auditLog.audit({ action: 'roles.create', actor: actor,
                      target: fullName, protocol: 'XACML', channel: 'http',
                      detail: 'created the role "' + fullName + '"' +
                              (forApplication ? ' for the application "' +
                                forApplication + '"' : '') });
      }
      log.debug("Leaving AdminActions.rolesAction(). create-role " +
                (result.ok ? 'ok.' : 'refused.'));
      return result.ok ? result
        : this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                       { ok: false, errors: [result.why] });
    }

    if (action === 'delete-role') {
      // WHAT STILL REQUIRES IT IS REPORTED AND THE DELETE STILL HAPPENS, which
      // is deliberate and is the more useful of the two behaviours. Refusing
      // would mean a role could not be removed until every application that
      // named it had been edited, and the application entries are the things
      // somebody is usually in the middle of changing. The reply names them, so
      // the consequence — those applications now require a role NOBODY holds,
      // and are therefore issued nothing — is said at the moment it is created
      // rather than discovered later as a service that stopped working.
      const stillRequired = applications.list().filter(function (row) {
        return applications.requiredRolesFrom(row)
          .some(function (one) { return one === name; });
      }).map(function (row) { return row.identifier; });
      // A DYNAMIC ROLE'S OWN ELIGIBILITY POLICY GOES WITH IT (#1072),
      // read before the role is: the reference is on the role's entry.
      const ownedPolicy = String((roles.read(name) || {}).eligibilityPolicy ||
                                 '');
      const result = roles.remove(name);
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). delete-role refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                            { ok: false, errors: [result.why] });
      }
      if (ownedPolicy) {
        require('../xacml/role_eligibility').removePolicy(name, ownedPolicy,
                                                         { actor: actor });
      }
      auditLog.audit({ action: 'roles.delete', actor: actor, target: name,
                    protocol: 'XACML', channel: 'http',
                    detail: 'deleted the role "' + name + '"' +
                            (stillRequired.length
                               ? '; still required by ' +
                               stillRequired.join(', ')
                               : '') });
      log.debug("Leaving AdminActions.rolesAction(). delete-role ok.");
      return { ok: true, name: name, stillRequired: stillRequired,
               message: 'The role "' + name + '" is gone.' +
                        (stillRequired.length
                           ? ' ' + numberWord(stillRequired.length) +
                             ' application(s) still require it and can now ' +
                             'be issued nothing: ' + stillRequired.join(', ') +
                             '. Clear appRequiredRole on each, or create the ' +
                             'role again.'
                           : '') };
    }

    if (action === 'describe-role') {
      const row = roles.read(name);
      if (!row) {
        log.debug("Leaving AdminActions.rolesAction(). describe-role refused.");
        return this.refused('STS-ADMIN-0543', { ok: false, errors: ['There ' +
            'is no role called "' + name + '".'] });
      }
      // THE WHOLE RECORD IS WRITTEN BACK and not just the description, because
      // `roles.write()` REPLACES an entry — a write carrying only the
      // description would empty the membership, which is the one mistake in
      // this file that would be silent and total.
      const result = roles.write(name, {
        description: description, users: row.users, groups: row.groups,
        applications: row.applications, permissions: row.permissions,
        application: row.application,
        displayName: displayName === undefined ? row.displayName : displayName,
        memberTypes: memberTypes === undefined ? row.memberTypes : memberTypes
      });
      if (result.ok) {
        // Audited since #93: who may hold a role is an authorization fact.
        auditLog.audit({ action: 'roles.describe', actor: actor, target: name,
                         protocol: 'XACML', channel: 'http',
                         detail: 'described the role "' + name + '"' +
                                 (memberTypes === undefined ? ''
                                   : '; it may be held by ' +
                                     (memberTypes.length
                                       ? memberTypes.join(' and ')
                                       : 'users and applications')) });
      }
      log.debug("Leaving AdminActions.rolesAction(). describe-role " +
                (result.ok ? 'ok.' : 'refused.'));
      return result.ok ? result
        : this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                       { ok: false, errors: [result.why] });
    }

    if (action === 'add-member' || action === 'remove-member') {
      const kindRow = this.roleMemberKindOf(kind);
      if (!kindRow) {
        log.debug("Leaving AdminActions.rolesAction(). Unknown member kind.");
        return this.refused('STS-ADMIN-0544', { ok: false, errors: ['"' + kind +
                                                                    '" ' +
                                     'is not a kind of member. There are ' +
                                          'three: ' +
                                          ROLE_MEMBER_KINDS.map(function (one) {
                                       return one.kind;
                                     }).join(', ') + '.'] });
      }
      if (!member) {
        log.debug("Leaving AdminActions.rolesAction(). No member named.");
        // A kind's label carries its article ("a person", "an
        // application"), so the sentence takes it as it is.
        return this.refused('STS-ADMIN-0545', { ok: false,
          errors: ['`member` names ' + kindRow.label + ' being ' +
                   (action === 'add-member' ? 'added to' : 'removed from') +
                   ' the role, and it is required. `role` is the role\'s ' +
                   'own name.'] });
      }
      const row = roles.read(name);
      if (!row) {
        // A BUILT-IN ROLE IS NAMED IN THE REFUSAL RATHER THAN FALLING THROUGH
        // TO "no such role", because that is the mistake somebody will actually
        // make: the six built-in roles are in every menu on this page, they
        // have no members and cannot be given any, and "there is no role called
        // ALL_AUTHENTICATED_USERS" would be a flatly false sentence about a
        // role the page had just drawn.
        if (roles.isBuiltIn(name)) {
          log.debug("Leaving AdminActions.rolesAction(). Built-in role.");
          return this.refused('STS-ADMIN-0546',
                              { ok: false, errors: ['"' + name + '" ' +
                                       'is a BUILT-IN role. It is COMPUTED ' +
                                       'from the context of each decision ' +
                                       'rather than stored, so it has no ' +
                                       'membership to edit — everybody who ' +
                                       'matches it holds it, always. Create ' +
                                       'a role of your own to give somebody ' +
                                       'something they do not already ' +
                                       'have.'] });
        }
        log.debug("Leaving AdminActions.rolesAction(). No such role.");
        return this.refused('STS-ADMIN-0543', { ok: false, errors: ['There ' +
            'is no role called "' + name +
                                          '". Create it first.'] });
      }
      const held = {
        users: row.users.slice(), groups: row.groups.slice(),
        applications: row.applications.slice()
      };
      const list = held[kindRow.field];
      // Case-insensitively, for `roles.js`'s reason: a username here arrives
      // from a login form, a SAML subject, a Kerberos principal and a
      // client_id, and this service has always treated those as one identity
      // however they were typed.
      const at = list.map(function (one) {
        return String(one).toLowerCase();
      }).indexOf(member.toLowerCase());
      if (action === 'add-member') {
        if (at >= 0) {
          log.debug("Leaving AdminActions.rolesAction(). Already a member.");
          return this.refused('STS-ADMIN-0547',
                              { ok: false, errors: ['"' + member + '" ' +
              'already holds "' +
                                       name + '" as ' + kindRow.label + '.'] });
        }
        list.push(member);
      } else {
        if (at < 0) {
          log.debug("Leaving AdminActions.rolesAction(). Not a member.");
          return this.refused('STS-ADMIN-0548',
                              { ok: false, errors: ['"' + member + '" ' +
              'does not hold "' +
                                       name + '" as ' + kindRow.label + '.'] });
        }
        list.splice(at, 1);
      }
      const result = roles.write(name, {
        description: row.description, users: held.users, groups: held.groups,
        applications: held.applications, permissions: row.permissions,
        application: row.application, displayName: row.displayName,
        memberTypes: row.memberTypes
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). The write was refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                            { ok: false, errors: [result.why] });
      }
      auditLog.audit({
        action: action === 'add-member' ? 'roles.grant' : 'roles.revoke',
        actor: actor, target: member, protocol: 'XACML', channel: 'http',
        detail: (action === 'add-member' ? 'gave ' : 'took ') + kindRow.label +
                ' "' + member + '" the role "' + name + '"' +
                (action === 'add-member' ? '' : ' away') });
      log.debug("Leaving AdminActions.rolesAction(). " + action + " ok.");
      return { ok: true, role: name, kind: kind, member: member,
               message: action === 'add-member'
                 ? '"' + member + '" now holds "' + name + '".'
                 : '"' + member + '" no longer holds "' + name + '".' };
    }

    // -------------------------------------------------------------------------
    // WHAT A ROLE AUTHORIZES (#303, part B of #88). `rolePermission` on the
    // role entry names the permissions a holder may be ISSUED, by the full
    // identifier a client asks for — a resource's `oauthPermissionBaseUri`
    // followed by the name. The same ordering rule as a delegated grant
    // (`applications.js`): a permission must be DEFINED before a role can
    // authorize it, so a typo cannot become a role authorizing nothing that
    // looks as if it authorized something. It matters only where the
    // resource GATES the permission (`oauthRoleGatedPermission`); the reply
    // says when it does not, because a role authorizing an ungated
    // permission changes nothing yet. A console role's permission is fixed,
    // and a native one (`admin:read`, `admin:write`) is authorized by those
    // two roles alone — see `common/roles.js`.
    // -------------------------------------------------------------------------
    if (action === 'add-permission' || action === 'remove-permission') {
      const permission = String(body.permission || '').trim();
      const row = roles.read(name);
      if (!row) {
        log.debug("Leaving AdminActions.rolesAction(). No such role.");
        return this.refused(roles.isBuiltIn(name) ? 'STS-ADMIN-0546'
                                                  : 'STS-ADMIN-0543',
          { ok: false, errors: [roles.isBuiltIn(name)
            ? '"' + name + '" is a BUILT-IN role. It is computed from the ' +
              'context of each decision and authorizes nothing by itself.'
            : 'There is no role called "' + name + '". Create it first.'] });
      }
      if (row.native) {
        log.debug("Leaving AdminActions.rolesAction(). A native role.");
        return this.refused('STS-ADMIN-0823', { ok: false, errors: ['"' +
          name + '" authorizes a permission of this service itself, and ' +
          'what it authorizes is fixed: ' + row.permissions.join(', ') +
          '. A native role authorizing anything else would make the ' +
          'service\'s own permissions mean something they do not.'] });
      }
      if (!permission) {
        log.debug("Leaving AdminActions.rolesAction(). No permission named.");
        return this.refused('STS-ADMIN-0824', { ok: false, errors: [
          '`permission` names what the role authorizes: the full ' +
          'identifier a client asks for, the resource\'s ' +
          'oauthPermissionBaseUri followed by the permission name ' +
          '(https://api.example/write).'] });
      }
      const at = row.permissions.indexOf(permission);
      let gated = null;
      if (action === 'add-permission') {
        const nativeRow = roles.NATIVE_ROLES.filter(function (one) {
          return one.permission === permission;
        })[0];
        if (nativeRow) {
          log.debug("Leaving AdminActions.rolesAction(). A native " +
                    "permission.");
          return this.refused('STS-ADMIN-0825', { ok: false, errors: ['"' +
            permission + '" is a native permission of this service and is ' +
            'authorized by ' + nativeRow.name + ' alone. Add the member to ' +
            nativeRow.name + (nativeRow.consoleRole
              ? ' — for a person, grant the console role on /admin/rbac'
              : '') + '.'] });
        }
        gated = applications.roleGatingFor(permission);
        if (gated && row.application &&
            gated.identifier !== row.application) {
          log.debug("Leaving AdminActions.rolesAction(). Another " +
                    "application's permission on an application's role.");
          return this.refused('STS-ADMIN-0831', { ok: false, errors: ['"' +
            name + '" belongs to the application "' + row.application +
            '", and may authorize only a permission that application ' +
            'defines; "' + permission + '" is "' + gated.identifier +
            '"\'s (#310).'] });
        }
        if (!gated) {
          log.debug("Leaving AdminActions.rolesAction(). Not a defined " +
                    "permission.");
          return this.refused('STS-ADMIN-0826', { ok: false, errors: [
            'No application in this realm defines the permission "' +
            permission + '", and a permission must be DEFINED before a ' +
            'role can authorize it. Give the resource application an ' +
            'oauthPermissionBaseUri and an oauthPermission, then name the ' +
            'two joined together.'] });
        }
        if (at >= 0) {
          log.debug("Leaving AdminActions.rolesAction(). Already there.");
          return this.refused('STS-ADMIN-0827', { ok: false, errors: ['"' +
            name + '" already authorizes "' + permission + '".'] });
        }
      } else if (at < 0) {
        log.debug("Leaving AdminActions.rolesAction(). Not there.");
        return this.refused('STS-ADMIN-0828', { ok: false, errors: ['"' +
          name + '" does not authorize "' + permission + '".'] });
      }
      const permissions = row.permissions.slice();
      if (action === 'add-permission') {
        permissions.push(permission);
      } else {
        permissions.splice(at, 1);
      }
      const result = roles.write(name, {
        description: row.description, users: row.users, groups: row.groups,
        applications: row.applications, permissions: permissions,
        application: row.application, displayName: row.displayName,
        memberTypes: row.memberTypes
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). The write was refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                            { ok: false, errors: [result.why] });
      }
      auditLog.audit({
        action: action === 'add-permission' ? 'roles.authorize'
                                             : 'roles.unauthorize',
        actor: actor, target: permission, protocol: 'XACML', channel: 'http',
        detail: 'the role "' + name + '" ' + (action === 'add-permission'
          ? 'now authorizes' : 'no longer authorizes') + ' "' + permission +
          '"' });
      const notGated = !!(gated && !gated.gated);
      log.debug("Leaving AdminActions.rolesAction(). " + action + " ok.");
      return { ok: true, role: name, permission: permission,
               gated: gated ? gated.gated : undefined,
               message: action === 'add-permission'
                 ? '"' + name + '" now authorizes "' + permission + '".' +
                   (notGated ? ' Its resource application, ' +
                     gated.identifier + ', does not gate it yet ' +
                     '(oauthRoleGatedPermission), so it is still issued to ' +
                     'anybody who may ask for it until it does.' : '')
                 : '"' + name + '" no longer authorizes "' + permission +
                   '".' };
    }

    // -------------------------------------------------------------------------
    // WHICH CLIENTS CONFER A ROLE (#454). `roleConferredBy` on the role entry
    // names the clients through which every person signing in holds the
    // role, on that client's token alone — the third way of holding a role,
    // beside a person's membership (or the console roster) and an
    // application's own. The client must be registered here, for the
    // ordering rule add-permission keeps: a typo must not become a role
    // conferred by nobody that looks conferred by somebody. Which roles may
    // be conferred at all is `roles.write()`'s to refuse.
    // -------------------------------------------------------------------------
    if (action === 'add-conferring-client' ||
        action === 'remove-conferring-client') {
      const client = String(body.client || '').trim();
      const row = roles.read(name);
      if (!row) {
        log.debug("Leaving AdminActions.rolesAction(). No such role.");
        return this.refused(roles.isBuiltIn(name) ? 'STS-ADMIN-0546'
                                                  : 'STS-ADMIN-0543',
          { ok: false, errors: [roles.isBuiltIn(name)
            ? '"' + name + '" is a BUILT-IN role, computed from the context ' +
              'of each decision; no client can confer it.'
            : 'There is no role called "' + name + '". Create it first.'] });
      }
      if (!client) {
        log.debug("Leaving AdminActions.rolesAction(). No client named.");
        return this.refused('STS-ADMIN-0845', { ok: false, errors: [
          '`client` names the application that confers the role: its ' +
          'client_id in this realm.'] });
      }
      const conferring = (row.conferredBy || []).slice();
      const at = conferring.indexOf(client);
      if (action === 'add-conferring-client') {
        if (!applications.get(client)) {
          log.debug("Leaving AdminActions.rolesAction(). No such client.");
          return this.refused('STS-ADMIN-0845', { ok: false, errors: [
            'There is no application "' + client + '" in this realm to ' +
            'confer "' + name + '".'] });
        }
        if (at >= 0) {
          log.debug("Leaving AdminActions.rolesAction(). Already conferred.");
          return this.refused('STS-ADMIN-0846', { ok: false, errors: ['"' +
            client + '" already confers "' + name + '".'] });
        }
        conferring.push(client);
      } else {
        if (at < 0) {
          log.debug("Leaving AdminActions.rolesAction(). Not conferred.");
          return this.refused('STS-ADMIN-0847', { ok: false, errors: ['"' +
            client + '" does not confer "' + name + '".'] });
        }
        conferring.splice(at, 1);
      }
      const result = roles.write(name, {
        description: row.description, users: row.users, groups: row.groups,
        applications: row.applications, permissions: row.permissions,
        application: row.application, displayName: row.displayName,
        memberTypes: row.memberTypes, conferredBy: conferring
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). The write was refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                            { ok: false, errors: [result.why] });
      }
      auditLog.audit({
        action: action === 'add-conferring-client' ? 'roles.confer'
                                                   : 'roles.unconfer',
        actor: actor, target: client, protocol: 'XACML', channel: 'http',
        detail: '"' + client + '" ' + (action === 'add-conferring-client'
          ? 'now confers' : 'no longer confers') + ' the role "' + name +
          '" on everybody signing in through it' });
      log.debug("Leaving AdminActions.rolesAction(). " + action + " ok.");
      return { ok: true, role: name, client: client,
               message: action === 'add-conferring-client'
                 ? '"' + client + '" now confers "' + name + '" on everybody ' +
                   'who signs in through it.'
                 : '"' + client + '" no longer confers "' + name + '".' };
    }

    // A ROLE'S OWNERS (#604): one added or taken off at a time, written at
    // once — the role page's Owners tab, and its two operations. Who may be
    // an owner and every refusal are `roles.js`'s.
    if (action === 'add-owner' || action === 'remove-owner') {
      const adding = action === 'add-owner';
      const owner = String(body.owner || '').trim();
      const result: any = adding ? roles.addOwner(name, owner)
                                 : roles.removeOwner(name, owner);
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). " + action +
                  " refused.");
        return this.refused(this.innerCode(result) ||
                            (adding ? 'STS-ADMIN-0854' : 'STS-ADMIN-0855'),
                            { ok: false, errors: [result.why] });
      }
      if (result.changed) {
        auditLog.audit({
          action: adding ? 'roles.add-owner' : 'roles.remove-owner',
          actor: actor, target: result.role, protocol: 'XACML',
          channel: 'http',
          detail: (adding ? 'made ' : 'took ') + result.owner +
                  (adding ? ' an owner of' : ' off the owners of') +
                  ' the role "' + result.role + '"' });
      }
      log.debug("Leaving AdminActions.rolesAction(). " + action + ": " +
                (result.changed ? "changed." : "already so."));
      return result;
    }

    // -------------------------------------------------------------------------
    // HOW A ROLE IS HELD, AND HOW A DYNAMIC ONE IS CHOSEN (#1072). Each is
    // the whole record written back with the one member changed, as every
    // act here is; `roles.write()` refuses a dynamic role with members, a
    // console or native role made dynamic, and an unknown value. Neither
    // adds or removes a member, a group or a permission (the ticket's "must
    // not unexpectedly alter existing assignments").
    // -------------------------------------------------------------------------
    if (action === 'set-membership-mode' || action === 'set-selection') {
      const row = roles.read(name);
      if (!row) {
        log.debug("Leaving AdminActions.rolesAction(). No such role.");
        return this.refused(roles.isBuiltIn(name) ? 'STS-ADMIN-0546'
                                                  : 'STS-ADMIN-0543',
          { ok: false, errors: [roles.isBuiltIn(name)
            ? '"' + name + '" is a BUILT-IN role, computed from the context ' +
              'of each decision; it cannot be offered at sign-in.'
            : 'There is no role called "' + name + '". Create it first.'] });
      }
      const changes: Record<string, any> = {};
      if (action === 'set-membership-mode') {
        changes.membershipMode = String(body.mode || '');
      } else {
        if (!roles.isDynamic(row)) {
          log.debug("Leaving AdminActions.rolesAction(). A static role.");
          return this.refused('STS-XACML-0309', { ok: false, errors: ['"' +
            name + '" is a static role, held by its members; only a ' +
            'dynamic selectable role is chosen at sign-in. Make it dynamic ' +
            'first (set-membership-mode).'] });
        }
        if (body.selection !== undefined) {
          changes.selection = String(body.selection);
        }
        if (body.exclusiveGroup !== undefined) {
          changes.exclusiveGroup = String(body.exclusiveGroup);
        }
      }
      const result = roles.write(name, Object.assign({
        description: row.description, users: row.users, groups: row.groups,
        applications: row.applications, permissions: row.permissions,
        application: row.application, displayName: row.displayName,
        memberTypes: row.memberTypes
      }, changes));
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). " + action +
                  " refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                            { ok: false, errors: [result.why] });
      }
      const after = roles.read(name) || row;
      auditLog.audit({
        action: action === 'set-membership-mode' ? 'roles.set-mode'
                                                 : 'roles.set-selection',
        actor: actor, target: name, protocol: 'XACML', channel: 'http',
        detail: action === 'set-membership-mode'
          ? 'the role "' + name + '" is now ' + after.membershipMode +
            ' (was ' + row.membershipMode + ')'
          : 'the dynamic role "' + name + '" is now ' + after.selection +
            (after.exclusiveGroup ? ', exclusive in "' +
              after.exclusiveGroup + '"' : '') });
      log.debug("Leaving AdminActions.rolesAction(). " + action + " ok.");
      return { ok: true, role: name, membershipMode: after.membershipMode,
               selection: after.selection,
               exclusiveGroup: after.exclusiveGroup,
               message: action === 'set-membership-mode'
                 ? '"' + name + '" is now ' + (roles.isDynamic(after)
                   ? 'a dynamic selectable role, offered at sign-in to ' +
                     'whoever its eligibility policy permits.'
                   : 'a static role, held by its members.')
                 : '"' + name + '" is ' + after.selection + ' at sign-in' +
                   (after.exclusiveGroup ? ', and at most one role of "' +
                     after.exclusiveGroup + '" may be chosen.' : '.') };
    }

    // -------------------------------------------------------------------------
    // A DYNAMIC ROLE'S ELIGIBILITY POLICY (#1072): written from XACML XML or
    // ALFA by `xacml/role_eligibility.ts`, which owns the lifecycle and every
    // refusal. Required here, lazily: the XACML family is built at 23c.
    // -------------------------------------------------------------------------
    if (action === 'set-eligibility-policy') {
      const result = require('../xacml/role_eligibility').setPolicy(name, {
        document: body.document === undefined ? undefined
          : String(body.document),
        alfa: body.alfa === undefined ? undefined : String(body.alfa)
      }, { actor: actor });
      if (!result.ok) {
        log.debug("Leaving AdminActions.rolesAction(). " +
                  "set-eligibility-policy refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0542',
                            { ok: false, errors: [result.why] });
      }
      log.debug("Leaving AdminActions.rolesAction(). " +
                "set-eligibility-policy ok.");
      return { ok: true, role: name, policy: result.policy,
               created: !!result.created,
               message: (result.created ? 'Created "' : 'Rewrote "') +
                 result.policy + '", the eligibility policy of "' + name +
                 '". Only a Permit from it makes a person eligible.' };
    }

    log.debug("Leaving AdminActions.rolesAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The ' +
                                 numberWord(ROLE_ACTIONS.length) + ' are: ' +
                                      ROLE_ACTIONS.join(', ') + '.'] });
  }

  /**
   * Saves or resets one kind of policy on Directory → Policies, the kind found
   * by its action's name (`policy_kinds.ts`).
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  policiesAction(body: IyaApi.AdminActionBody<'/admin-api/policies'>,
                 context?) {
    const { log, auditLog, policyKinds, numberWord } = this.deps;
    log.debug("Entering AdminActions.policiesAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    const ctx = context || {};
    // THE SUBJECT IS THE CONTEXT'S (#966), the same rule as `usersAction`:
    // the policies route passes the token's subject, '' means nobody was
    // authenticated, and no body member names who acts (rcbj on #1579,
    // 2026-11-11).
    const actor = String(ctx.actor || '');
    const found = policyKinds.forAction(action);
    if (!found) {
      const known = policyKinds.actions();
      log.debug("Leaving AdminActions.policiesAction(). Unknown action.");
      return this.refused('STS-ADMIN-0500',
                     { ok: false, errors: ['Unknown action "' + action +
                                           '". The ' +
                                           numberWord(known.length) +
                                           ' are: ' + known.join(', ') +
                                           '.'] });
    }
    const kind = found.kind;
    const module = kind.module;
    const noun = policyKinds.nounOf(kind);
    // The messages are `policy_kinds.ts`'s templates (#543), so the server
    // can refill them in the reader's language.
    const fill = serverProse.fill;
    const MESSAGES = policyKinds.MESSAGES;
    const submitted: Record<string, any> = Object.assign({}, body);
    // A NAME GIVEN AND EMPTY IS REFUSED, AND A NAME LEFT OUT IS THE DEFAULT
    // (the #1132 notes; rcbj's backwards-compatibility directive since
    // 1.0.0). A save that OMITS `profile` edits the default profile, as it
    // always has, so an API caller written against 1.0.0 is answered as it
    // was. What is refused is a name that is THERE and says nothing — null,
    // or blank after trim — and the console's new-policy create
    // (`newProfile`), which has no default to fall back on: either one
    // overwrote cn=default before. An explicit `default`, surrounding spaces
    // included, still writes the default; a present malformed name is the
    // kind's own refusal. `save-named-authn-policy` is not this check's:
    // its `name` is always required and never `default`, and its own
    // refusal (STS-AUTHN-0532) is what it always answered.
    const creatingNamedProfile = submitted.newProfile === true ||
      String(submitted.newProfile || '') === '1';
    if (found.verb === 'save') {
      const present = Object.prototype.hasOwnProperty.call(submitted,
                                                           'profile');
      const raw = submitted.profile;
      const blank = present && (raw === null ||
                                String(raw).trim() === '');
      if (blank || (creatingNamedProfile && !present)) {
        log.debug("Leaving AdminActions.policiesAction(). A name is " +
                  "required.");
        return this.refused('STS-ADMIN-0549', {
          ok: false, errors: ['A name is required.'] });
      }
    }
    const profileName = String(submitted.profile ||
                                module.DEFAULT_PROFILE).trim();
    // The profile the act is about (#535: a named passkey profile too).
    const before = module.read(profileName || module.DEFAULT_PROFILE);
    const valuesOf = function (profile) {
      log.debug("Entering valuesOf().");
      const out: Record<string, any> = {};
      module.FIELDS.forEach(function (field) {
        out[field.key] = profile[field.key];
      });
      log.debug("Leaving valuesOf().");
      return out;
    };

    // AN ACT OF THE KIND'S OWN (#396): the attribute policy's custom
    // attribute register, defined or removed. The module answers; this
    // records it, as a save is recorded.
    if (found.verb === 'act') {
      const result = module.act(action, Object.assign({}, body));
      if (!result.ok) {
        log.debug("Leaving AdminActions.policiesAction(). act refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0549',
                            Object.assign({}, result,
                                          { ok: false,
                                            errors: result.errors }));
      }
      auditLog.audit({
        action: found.extra.auditAction, actor: actor,
        target: String(result.dn || (result.definition &&
                                     result.definition.dn) || ''),
        channel: 'http',
        // `client` is the passkey policy's learned client (#1112).
        summary: action + ' ' + String(body.name || body.client || ''),
        detail: { via: ctx.via || '', kind: kind.id, action: action,
                  name: String(body.name || body.client || '') }
      });
      log.debug("Leaving AdminActions.policiesAction(). act " + action + ".");
      return Object.assign({ kind: kind.id }, result);
    }

    if (found.verb === 'save') {
      // `form` is no member of the body: it is this function telling the
      // policy module's `save()` which door the values came through, and the
      // copy is what carries it (#1579).
      const given: Record<string, any> = Object.assign({}, submitted);
      if (ctx.via === 'console') {
        given.form = 'console';
      }
      const result = module.save(profileName, given);
      if (!result.ok) {
        log.debug("Leaving AdminActions.policiesAction(). save refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0549',
                            { ok: false, errors: result.errors });
      }
      auditLog.audit({
        action: kind.auditAction, actor: actor,
        target: result.profile.dn, channel: 'http',
        summary: 'saved the ' + noun + ' "' + result.profile.name + '"',
        detail: { via: ctx.via || '', kind: kind.id,
                  before: valuesOf(before), after: valuesOf(result.profile) }
      });
      log.debug("Leaving AdminActions.policiesAction(). saved.");
      return { ok: true, kind: kind.id, profile: result.profile,
               rules: module.describe(result.profile),
               enforced: result.profile.enforced,
               message: fill(result.profile.enforced
                 ? MESSAGES.saved : MESSAGES.savedNotEnforced,
               { noun: noun, name: result.profile.name,
                 dn: result.profile.dn, appliesTo: kind.appliesTo }) };
    }

    // A RESET MAY ANSWER A PROMISE (#1241): the attribute policy asks who
    // names a named profile before removing it, and the people are a holder
    // question asked asynchronously. Every other kind answers at once, and
    // so does this, for them.
    const finish = (result) => {
      log.debug("Entering AdminActions.policiesAction() finish().");
      if (!result.ok) {
        log.debug("Leaving AdminActions.policiesAction() finish(). reset " +
                  "refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0550',
                            { ok: false, errors: result.errors });
      }
      if (result.removed) {
        auditLog.audit({
          action: kind.auditAction, actor: actor,
          target: before.dn, channel: 'http',
          summary: 'put the ' + noun + ' "' + before.name + '" back to ' +
                   kind.fallsBackTo,
          detail: { via: ctx.via || '', kind: kind.id,
                    before: valuesOf(before),
                    after: valuesOf(result.profile) }
        });
      }
      log.debug("Leaving AdminActions.policiesAction() finish(). reset.");
      return { ok: true, kind: kind.id, removed: result.removed,
               profile: result.profile,
               rules: module.describe(result.profile),
               message: result.removed
                 ? fill(MESSAGES.removed, {
                   fallsBackTo: kind.fallsBackTo,
                   rules: module.describe(result.profile).join(', ') })
                 : fill(MESSAGES.nothingStored,
                        { fallsBackTo: kind.fallsBackTo }) };
    };
    const answered = module.reset(profileName);
    log.debug("Leaving AdminActions.policiesAction(). reset.");
    return answered && typeof (answered as any).then === 'function'
      ? (answered as Promise<any>).then(finish) : finish(answered);
  }

  // A policy selection as the audit row records it: `kind/name` per policy,
  // comma-separated, or nothing for a whole export or import (an audit
  // detail is a flat value; a list of objects would read as
  // "[object Object]").
  private selectionText(list: any): string {
    this.deps.log.debug("Entering AdminActions.selectionText().");
    const out = Array.isArray(list) ? list.map(function (one) {
      return String(one.kind) + '/' + String(one.name);
    }).join(', ') : '';
    this.deps.log.debug("Leaving AdminActions.selectionText().");
    return out;
  }

  /**
   * Exports, inspects or imports a realm's policies (#1713): `export` signs
   * the stored profiles of every kind on Directory → Policies, `inspect`
   * verifies a document and says who signed it without writing anything,
   * and `import` writes it — another realm's signer only once `trustSigner`
   * names the Issuing CA `inspect` showed. Each act is audited.
   *
   * A selection (`policies`, `[{ kind, name }]`, rcbj 2026-11-14) narrows
   * an export or an import to the policies it names, and the audit row
   * records it.
   *
   * @param body - `{ action, document, trustSigner, issuerFingerprint,
   *   policies }`
   * @param context - who is acting (`actor`) and the door (`via`)
   * @returns a promise of the module's answer, or a refusal
   */
  async policyTransferAction(body: IyaApi.AdminActionBody<
    '/admin-api/policies/transfer'>, context?) {
    const { log, auditLog, policyTransfer } = this.deps;
    log.debug("Entering AdminActions.policyTransferAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    const ctx = context || {};
    const actor = String(ctx.actor || '');
    const ACTIONS = ['export', 'inspect', 'import'];
    if (ACTIONS.indexOf(action) === -1) {
      log.debug("Leaving AdminActions.policyTransferAction(). Unknown.");
      return this.refused('STS-ADMIN-0934',
                          { ok: false, errors: ['Unknown action "' + action +
                            '". The three are: ' + ACTIONS.join(', ') +
                            '.'] });
    }
    if (action === 'export') {
      const exported = await policyTransfer.exportPolicies({
        actor: actor, policies: body.policies });
      if (!exported.ok) {
        log.debug("Leaving AdminActions.policyTransferAction(). Export " +
                  "refused.");
        return this.refused(this.innerCode(exported) || 'STS-ADMIN-0925',
                            exported);
      }
      auditLog.audit({
        action: 'admin.policies.export', actor: actor, target: '',
        channel: 'http',
        summary: (exported.selection
          ? 'exported ' + exported.selection.length + ' of this realm\'s ' +
            'policies'
          : 'exported this realm\'s policies') + ', signed by ' +
                 exported.signer.subject,
        detail: { via: ctx.via || '', counts: exported.counts,
                  signer: exported.signer,
                  selection: this.selectionText(exported.selection) }
      });
      log.debug("Leaving AdminActions.policyTransferAction(). Exported.");
      return exported;
    }
    if (action === 'inspect') {
      const seen = await policyTransfer.inspect(body.document);
      log.debug("Leaving AdminActions.policyTransferAction(). Inspected.");
      return seen.ok ? policyTransfer.publicView(seen)
        : this.refused(this.innerCode(seen) || 'STS-ADMIN-0926',
                       policyTransfer.publicView(seen));
    }
    const done = await policyTransfer.importPolicies(body.document, {
      trustSigner: String(body.trustSigner) === 'true',
      issuerFingerprint: body.issuerFingerprint, actor: actor,
      policies: body.policies });
    if ((done.trustAdded || []).length) {
      auditLog.audit({
        action: 'admin.policies.trust-signer', actor: actor, target: '',
        channel: 'http',
        summary: 'trusted another realm\'s policy export signer: ' +
                 done.trustAdded.map(function (one) {
                   return one.subject;
                 }).join(', '),
        detail: { via: ctx.via || '', purpose: 'policy-signer',
                  added: done.trustAdded.map(function (one) {
                    return { subject: one.subject, kind: one.kind,
                             fingerprint256: one.fingerprint256 };
                  }) }
      });
    }
    if (done.imported) {
      auditLog.audit({
        action: 'admin.policies.import', actor: actor, target: '',
        channel: 'http',
        summary: 'imported policies exported by "' + done.realm + '" (' +
                 done.origin + ')',
        outcome: done.ok ? 'success' : 'failure',
        detail: { via: ctx.via || '', origin: done.origin,
                  signer: done.signer && done.signer.subject,
                  imported: done.imported, refused: done.refused,
                  selection: this.selectionText(done.selection) }
      });
    }
    log.debug("Leaving AdminActions.policyTransferAction(). Import " +
              (done.ok ? "done." : "refused."));
    return done.ok ? done : this.refused(this.innerCode(done) ||
                                         'STS-ADMIN-0932', done);
  }

  // ---------------------------------------------------------------------------
  // GET /admin/claims, POST /admin/claims
  // GET /admin/saml-attributes, POST /admin/saml-attributes
  // GET /admin/userinfo-claims, POST /admin/userinfo-claims
  // ---------------------------------------------------------------------------
  // THREE PAGES, ONE ACTION FUNCTION AND ONE STORE. The claim sets used to be
  // sections of /admin/claims; since 2026-08-24 the two JWT sets are there and
  // the two SAML ones are on /admin/saml-attributes, under the console's own
  // SAML group, and since 2026-08-26 the fifth, the UserInfo response, is on
  // /admin/userinfo-claims. What did NOT split is anything underneath:
  // `CLAIM_SETS` is one object in admin_stats.js, `setClaimSet()` is the one
  // door onto it, and this one function is what all three pages and their
  // /admin-api resources post to. A
  // second action function would have been a second set of rules about reserved
  // names and duplicates that agreed with the first until one of them changed.
  //
  // `names` is the second argument for the same reason vcAction() has one: a
  // list that may appear more than once in a form body is not something
  // helpers.parseBody() can answer, so the caller reads it with listField() and
  // hands it in. It is only read by the `attributes` action; the other six
  // ignore it.
  //
  // `allowed` is the third and it is what makes the SPLIT real rather than
  // cosmetic: it is the set ids the door being knocked on carries, so a POST to
  // /admin/claims naming `saml2` is refused by name instead of quietly changing
  // a set whose page it is not on and then redirecting to a page that cannot
  // show what it did. It defaults to every claim set, which is what a caller
  // that has not been given a family — nothing today — would get. The pages
  // and the four doors pass their own lists, so the GNAP set (#1250) is not
  // among them.
  /**
   * Changes one claim set — `/admin/claims`, `/admin/saml-attributes` and
   * `/admin/userinfo-claims` all post here.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param names - the attribute names the form repeated, read at the transport
   *   edge; only `attributes` reads them
   * @param allowed - the claim set ids the page being posted to carries
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  claimsAction(body: IyaApi.AdminActionBody<
    '/admin-api/claims' | '/admin-api/kerberos/claims' |
    '/admin-api/saml-attributes' | '/admin-api/userinfo-claims'>, names,
    allowed) {
    const { log, stats, claimAttributes } = this.deps;
    log.debug("Entering AdminActions.claimsAction(). action=" + (body.action ||
                                                                 '(none)'));
    const action = String(body.action || '');
    const setId = String(body.set || '');
    const sets = allowed && allowed.length ? allowed : stats.CLAIM_SET_IDS;
    if (sets.indexOf(setId) < 0) {
      log.debug("Leaving AdminActions.claimsAction(). No such set here.");
      return this.refused('STS-ADMIN-0551', { ok: false, errors: ['There is ' +
          'no claim set called "' + setId + '" ' +
                                        'here. The ones this door carries ' +
                                        'are: ' + sets.join(', ') + '.'] });
    }
    const label = stats.CLAIM_SETS[setId].label;

    // THE KERBEROS PAC SET HAS A CATALOGUE HALF SINCE #498: #493 refused the
    // three `attributes*` actions for it (STS-ADMIN-0848, retired), and they
    // now act on its selection exactly as on the other five — the KDC reads
    // it (admin_stats.js, kerberosPacClaims()).

    if (action === 'add') {
      const entry: Record<string, any> = { name: String(body.name || '').trim(),
                      value: String(body.value == null ? '' : body.value) };
      // A Kerberos PAC row's type (#493); ignored by the other sets.
      if (body.type) entry.type = String(body.type).trim();
      if (body.nameFormat) entry.nameFormat = String(body.nameFormat).trim();
      if (body.namespace) entry.namespace = String(body.namespace).trim();
      const result = stats.setClaimSet(setId,
                                       stats.claimSet(setId).concat([entry]));
      log.debug("Leaving AdminActions.claimsAction(). add -> ok=" + result.ok);
      return result.ok
        ? { ok: true, set: setId, claims: result.claims,
            message: 'Added "' + entry.name + '" to the ' + label + ' claim ' +
                     'set. Every one of those issued from now on carries it; ' +
                     'nothing already issued changes.' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    // AN ATTRIBUTE CLAIM (#94): the claim's value is a directory attribute of
    // the person the artifact is about. `multi` carries every value; `type`
    // is the JSON type of each in a JWT set. Removed by `remove`, by name,
    // like a typed claim — one set, one list of names.
    if (action === 'add-attribute-claim') {
      const entry: Record<string, any> = {
        name: String(body.name || '').trim(),
        attribute: String(body.attribute || '').trim(),
        // A boolean, the model's type (the console sends one); the strings
        // `'true'` and `'on'` were an older form's, removed (rcbj on #1579,
        // 2026-11-11).
        multi: body.multi === true,
        type: String(body.type || 'string').trim() || 'string' };
      if (!entry.attribute) {
        log.debug("Leaving AdminActions.claimsAction(). No attribute.");
        return this.refused('STS-ADMIN-0832', { ok: false, errors: ['Give ' +
          'the directory attribute the claim carries, as `attribute`.'] });
      }
      if (body.nameFormat) entry.nameFormat = String(body.nameFormat).trim();
      if (body.namespace) entry.namespace = String(body.namespace).trim();
      const result = stats.setClaimSet(setId,
                                       stats.claimSet(setId).concat([entry]));
      log.debug("Leaving AdminActions.claimsAction(). add-attribute-claim " +
                "-> ok=" + result.ok);
      return result.ok
        ? { ok: true, set: setId, claims: result.claims,
            message: 'Added "' + entry.name + '" to the ' + label + ' claim ' +
                     'set, carrying the directory attribute ' +
                     entry.attribute + (entry.multi ? ' (every value)' : '') +
                     '. Every one of those issued from now on carries it ' +
                     'for a person whose entry has it; nothing already ' +
                     'issued changes.' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    if (action === 'remove') {
      const name = String(body.name || '').trim();
      const remaining = stats.claimSet(setId)
                             .filter(function (c) { return c.name !== name; });
      if (remaining.length === stats.claimSet(setId).length) {
        log.debug("Leaving AdminActions.claimsAction(). Nothing named that.");
        return this.refused('STS-ADMIN-0553',
                            { ok: false, errors: ['The ' + label + ' ' +
            'claim set has no claim called "' + name + '".'] });
      }
      const result = stats.setClaimSet(setId, remaining);
      log.debug("Leaving AdminActions.claimsAction(). remove -> ok=" +
                result.ok);
      return result.ok
        ? { ok: true, set: setId, claims: result.claims,
            message: 'Removed "' + name + '" from the ' + label +
                     ' claim set.' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    if (action === 'clear') {
      stats.setClaimSet(setId, []);
      log.debug("Leaving AdminActions.claimsAction(). Cleared.");
      return { ok: true, set: setId, claims: [],
               message: 'The ' + label + ' claim set is empty again.' };
    }

    if (action === 'replace') {
      let entries = body.claims;
      if (typeof entries === 'string') {
        try {
          entries = JSON.parse(entries || '[]');
        } catch (e) {
          log.debug("Leaving AdminActions.claimsAction(). The JSON did not " +
                    "parse.");
          return this.refused('STS-ADMIN-0554', { ok: false, errors: ['That ' +
              'is not valid JSON: ' + e.message] });
        }
      }
      if (!Array.isArray(entries)) {
        log.debug("Leaving AdminActions.claimsAction(). Not an array.");
        return this.refused('STS-ADMIN-0555', { ok: false, errors: ['Give a ' +
                                     'JSON ARRAY of {"name": ..., "value": ' +
                                     '...} objects. An empty array clears ' +
                                          'the set.'] });
      }
      const result = stats.setClaimSet(setId, entries);
      log.debug("Leaving AdminActions.claimsAction(). replace -> ok=" +
                result.ok);
      return result.ok
        ? { ok: true, set: setId, claims: result.claims,
            message: 'The ' + label + ' claim set now has ' +
                result.claims.length + ' ' +
                'custom claim(s).' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    // ------------------------------------------------------------------------
    // The three that act on the DIRECTORY ATTRIBUTE half of a set rather than
    // on the typed claims above.
    //
    // They are three actions and not one with a mode, because each is a
    // different thing to authorise and a different row in the audit log:
    // `attributes` carries a list somebody chose, and the other two carry
    // nothing and mean the extremes. A single action taking a list would make
    // "select all" a caller's job to construct — the whole catalogue in a POST
    // body to say "all of them" — which is a list that has to be updated every
    // time the catalogue is.
    //
    // What the split does NOT do is make an empty `attributes` unambiguous, and
    // it is worth being plain about that rather than implying otherwise. An
    // empty list and an absent one both mean "the selection is nothing", so a
    // caller that misspells the field clears the set. Three things make that
    // recoverable rather than silent, and they are the reason it is not refused
    // instead: the reply names every attribute it `removed`, the audit log
    // keeps a row saying the same, and unticking every box and pressing Update
    // is a legitimate way to clear a set that a refusal would have to break.
    // `attributes-clear` exists so that a caller which MEANS it can say so, and
    // so that the console's button does not depend on submitting an empty form.
    //
    // The console's buttons are form posts for the same reason every other
    // control here is: app.js sets `script-src 'none'` for the whole service,
    // so a browser-side "tick every box" is not available and would not be
    // taken if it were — a server-side select-all leaves an audit row, and a
    // scripted one would leave the boxes ticked and the set unchanged until
    // somebody pressed Update.
    // ------------------------------------------------------------------------
    if (action === 'attributes') {
      const result = claimAttributes.setSelection(setId, names || [], 'select');
      log.debug("Leaving AdminActions.claimsAction(). attributes -> ok=" +
                result.ok);
      return result.ok
        ? { ok: true, set: setId, attributes: result.attributes,
            added: result.added, removed: result.removed,
            message: 'The ' + label + ' set now carries ' +
                     result.attributes.length +
                     ' directory attribute(s): ' + (result.attributes.join(
                         ', ') || '(none)') +
                     '. Every one of those issued from now on carries them, ' +
                     'with the value on that person\'s entry; nothing ' +
                     'already issued changes.' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    if (action === 'attributes-all') {
      const result = claimAttributes.selectAll(setId);
      log.debug("Leaving AdminActions.claimsAction(). attributes-all -> ok=" +
                result.ok);
      return result.ok
        ? { ok: true, set: setId, attributes: result.attributes,
            added: result.added, removed: result.removed,
            message: 'The ' + label + ' set now carries every attribute in ' +
                                      'the catalogue — ' +
                     result.attributes.length + ' of them. That is a ' +
                     'legitimate thing to test and it makes a large token; ' +
                     'it is not a mistake this page will correct.' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    if (action === 'attributes-clear') {
      const result = claimAttributes.clearSelection(setId);
      log.debug("Leaving AdminActions.claimsAction(). attributes-clear -> ok=" +
                result.ok);
      return result.ok
        ? { ok: true, set: setId, attributes: [], added: [],
            removed: result.removed,
            message: 'The ' + label + ' set carries no directory attribute ' +
                                      'again. Removed: ' +
                     (result.removed.join(', ') || 'nothing — it was already ' +
                                                   'empty') + '. ' +
                     'The typed claims on this set, if any, are untouched.' }
        : this.refusedBy('STS-ADMIN-0552', result);
    }

    log.debug("Leaving AdminActions.claimsAction(). Unknown action.");
    // Every claim-set door has the same eight since the Kerberos PAC set
    // gained its catalogue half (#498) — the walk of the management API holds
    // the sentence to the operations each door documents.
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                     'The eight are: add, ' +
                     'add-attribute-claim, remove, clear, ' +
                     'replace, attributes, attributes-all, ' +
                     'attributes-clear.'] });
  }

  // The sweep's outcome as a sentence, appended to whatever message the action
  // itself produced. It is stated on EVERY selection change, including the ones
  // that changed nothing in the directory, because "0 entries gained anything"
  // and "there is no directory here" are different facts and the page must not
  // read the same for both.
  /**
   * Describes the outcome of a directory sweep as a sentence, appended to an
   * action's message.
   *
   * @param sweep - the sweep's outcome
   * @returns the sentence
   */
  sweepText(sweep) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.sweepText().");
    if (!sweep.loaded) {
      log.debug("Leaving AdminActions.sweepText().");
      return ' The embedded directory is not loaded, so no entry was ' +
             'populated; credentials still carry these claims, generated per ' +
             'user.';
    }
    if (!sweep.ok) {
      log.debug("Leaving AdminActions.sweepText().");
      return ' The directory could not be populated: ' +
             (sweep.errors || []).join(' ');
    }
    if (sweep.skipped) {
      log.debug("Leaving AdminActions.sweepText(). The sweep did not run.");
      return ' No directory entry was populated: ' + sweep.skipped + '.';
    }
    log.debug("Leaving AdminActions.sweepText().");
    return ' Swept ' + sweep.examined + ' directory entry/entries; ' +
           sweep.changed +
           ' of them gained ' + sweep.values + ' value(s).';
  }

  /**
   * Changes which claims an issued credential carries, on `/admin/vc`, and
   * populates the directory.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param names - the claim names the form repeated, read at the transport
   *   edge
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  vcAction(body: IyaApi.AdminActionBody<
    '/admin-api/credential-claims'>, names) {
    const { log, vcClaims } = this.deps;
    log.debug("Entering AdminActions.vcAction(). action=" + (body.action ||
                                                             '(none)'));
    const action = String(body.action || '');
    const current = vcClaims.selectedNames();

    if (action === 'select' || action === 'replace') {
      // `replace` is the same operation under the name a test would look for,
      // and the same name /admin/claims uses for "here is the whole set at
      // once".
      const result = vcClaims.setSelection(names);
      if (!result.ok) {
        log.debug("Leaving AdminActions.vcAction(). The selection was " +
                  "refused.");
        return this.refusedBy('STS-ADMIN-0556', result);
      }
      const sweep = vcClaims.populateDirectory();
      log.debug("Leaving AdminActions.vcAction(). Selected " +
                result.selected.length + " " +
          "attribute(s).");
      return { ok: true, selected: result.selected, added: result.added,
               removed: result.removed,
               sweep: sweep,
               message: 'A credential issued from now on carries ' +
                        result.selected.length +
                        ' claim(s). Added: ' + (result.added.join(', ') ||
                                                'nothing') +
                        '. Removed: ' + (result.removed.join(', ') ||
                                         'nothing') + '.' +
                        this.sweepText(sweep) };
    }

    if (action === 'add' || action === 'remove') {
      const name = String(body.attribute || body.name || '').trim();
      if (!name) {
        log.debug("Leaving AdminActions.vcAction(). No attribute was named.");
        return this.refused('STS-ADMIN-0557', { ok: false, errors: ['Name ' +
            'the attribute to ' + action + '.'] });
      }
      const lower = name.toLowerCase();
      const already =
          current.some(function (n) { return n.toLowerCase() === lower; });
      if (action === 'add' && already) {
        log.debug("Leaving AdminActions.vcAction(). Already selected.");
        return this.refused('STS-ADMIN-0558', { ok: false, errors: ['"' + name +
                                                                    '" ' +
            'is already in the claim set.'] });
      }
      if (action === 'remove' && !already) {
        log.debug("Leaving AdminActions.vcAction(). Not selected.");
        return this.refused('STS-ADMIN-0559', { ok: false, errors: ['"' + name +
                                                                    '" ' +
            'is not in the claim set.'] });
      }
      const wanted = action === 'add' ? current.concat([name])
                                      : current.filter(
                                          function (
                                              n) {
                                            return n.toLowerCase() !== lower;
                                          });
      const result = vcClaims.setSelection(wanted);
      if (!result.ok) {
        log.debug("Leaving AdminActions.vcAction(). The attribute was " +
                  "refused.");
        return this.refusedBy('STS-ADMIN-0556', result);
      }
      const sweep = vcClaims.populateDirectory();
      log.debug("Leaving AdminActions.vcAction(). " + action + " -> " +
          result.selected.length + " " +
          "selected.");
      return { ok: true, selected: result.selected, sweep: sweep,
               message: (action === 'add' ? 'Added ' : 'Removed ') + name +
                        '. A credential issued from now on carries ' +
                        result.selected.length +
                        ' claim(s).' + this.sweepText(sweep) };
    }

    if (action === 'defaults') {
      const result = vcClaims.resetSelection();
      const sweep = vcClaims.populateDirectory();
      log.debug("Leaving AdminActions.vcAction(). Restored the defaults.");
      return { ok: true, selected: result.selected, sweep: sweep,
               message: 'The claim set is the default ' +
                        result.selected.length +
                        ' attribute(s) again — the six claims this issuer ' +
                        'carried before this page existed.' +
                        this.sweepText(sweep) };
    }

    if (action === 'populate') {
      const sweep = vcClaims.populateDirectory();
      log.debug("Leaving AdminActions.vcAction(). Populated only.");
      return this.refusedBy('STS-ADMIN-0560', {
        ok: sweep.ok, errors: sweep.errors, selected: current, sweep: sweep,
        message: 'Populated the directory for the current claim set.' +
                 this.sweepText(sweep) });
    }

    log.debug("Leaving AdminActions.vcAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                 'The five are: select, add, remove, ' +
                                      'defaults, populate.'] });
  }

  // ---------------------------------------------------------------------------
  // GET /admin/vc-verifier-config, POST /admin/vc-verifier-config
  //
  // WHAT THE BAR DOOR ASKS FOR — the other end of the page above. /admin/vc
  // decides what an issued credential CARRIES; this decides what the Verifier
  // ASKS FOR, and the two are deliberately separate
  // settings because the interesting states are the ones where they disagree. A
  // Verifier asking for a claim the issuer is not minting is the negative that
  // exercises a wallet's "I cannot satisfy this request" path, and there is no
  // way to reach it if one page sets both.
  //
  // The catalogue is vc_claims.js's, grouped into CLAIMS rather than listed as
  // attribute types, and vc_verifier_config.js says at length why: a credential
  // carries one Disclosure per top-level claim, so `address` is one unit of
  // disclosure however many attribute types feed it. Offering six address
  // checkboxes would offer a choice that does not exist on the wire.
  //
  // It is the third page here that changes what a protocol endpoint does, and
  // the only one whose effect is visible in a document this service SENDS
  // rather than in one it issues — the dcql_query in the next Authorization
  // Request.
  // ---------------------------------------------------------------------------
  /**
   * Changes what the Verifier asks for in its next `dcql_query`, on
   * `/admin/vc-verifier-config`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param names - the claim names the form repeated, read at the transport
   *   edge
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  vpConfigAction(body: IyaApi.AdminActionBody<
    '/admin-api/verifier-request'>, names) {
    const { log, vpConfig } = this.deps;
    log.debug("Entering AdminActions.vpConfigAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');

    if (action === 'select' || action === 'replace') {
      // An empty list is a legitimate save and not an empty form: DCQL with no
      // `claims` member asks for the WHOLE credential, so unticking everything
      // is how somebody tests that. It is stated in the message rather than
      // left to be discovered from a presentation that disclosed everything.
      const result = vpConfig.setRequested(names);
      if (!result.ok) {
        log.debug("Leaving AdminActions.vpConfigAction(). The selection was " +
                  "refused.");
        return this.refusedBy('STS-ADMIN-0561', result);
      }
      log.debug("Leaving AdminActions.vpConfigAction(). " +
                result.requested.length + " " +
          "claim(s) requested.");
      return { ok: true, requested: result.requested, added: result.added,
               removed: result.removed,
               message: result.requested.length
                 ? 'The next Authorization Request asks for ' +
                   result.requested.length +
                   ' claim(s): ' + result.requested.join(', ') + '. Added: ' +
                   (result.added.join(', ') || 'nothing') + '. Removed: ' +
                   (result.removed.join(', ') || 'nothing') + '.'
                 : 'The next Authorization Request names no claims at all, ' +
                   'which in DCQL asks for the WHOLE credential — the query ' +
                   'carries no claims member. Removed: ' +
                   (result.removed.join(', ') || 'nothing') + '.' };
    }

    if (action === 'add') {
      const name = String(body.claim || body.name || '').trim();
      const result = vpConfig.addRequested(name);
      if (!result.ok) {
        log.debug("Leaving AdminActions.vpConfigAction(). The claim was " +
                  "refused.");
        return this.refusedBy('STS-ADMIN-0561', result);
      }
      const known = vpConfig.rowFor(name);
      log.debug("Leaving AdminActions.vpConfigAction(). Added " + name + ".");
      return { ok: true, requested: result.requested,
               message: 'Now asking for ' + name + '.' + (known ? '' :
                 ' It is not in the catalogue, so no credential this service ' +
                 'issues carries it — which is what makes it a test of what ' +
                 'your wallet does with a request it cannot satisfy. This ' +
                 'Verifier will refuse the presentation on the "Requested ' +
                 'claims" check and name it.') };
    }

    if (action === 'remove') {
      const name = String(body.claim || body.name || '').trim();
      const result = vpConfig.removeRequested(name);
      if (!result.ok) {
        log.debug("Leaving AdminActions.vpConfigAction(). Nothing named that.");
        return this.refusedBy('STS-ADMIN-0561', result);
      }
      log.debug("Leaving AdminActions.vpConfigAction(). Removed " + name + ".");
      return { ok: true, requested: result.requested,
               message: 'No longer asking for ' + name + '.' };
    }

    if (action === 'defaults') {
      const result = vpConfig.resetRequested();
      log.debug("Leaving AdminActions.vpConfigAction(). Restored the startup " +
                "request.");
      return { ok: true, requested: result.requested,
               message: 'Back to what this process started with: ' +
                        (result.requested.join(', ') || '(no claims)') + '. ' +
                        'That is OID4VP_CLAIMS where it was set and ' +
                        'given_name, family_name where it was not.' };
    }

    if (action === 'format') {
      const result = vpConfig.setDefaultFormat(String(body.format || ''));
      if (!result.ok) {
        log.debug("Leaving AdminActions.vpConfigAction(). No such format.");
        return this.refusedBy('STS-ADMIN-0561', result);
      }
      log.debug("Leaving AdminActions.vpConfigAction(). Default format is " +
                result.format +
                ".");
      return { ok: true, format: result.format,
               message: 'A request that does not name a format now asks for ' +
                        'a ' +
                        result.format +
                        ' credential. The three format links on the bar door ' +
                        'name one explicitly and are unaffected.' };
    }

    log.debug("Leaving AdminActions.vpConfigAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
                                 'The five are: select, add, remove, ' +
                                      'defaults, format.'] });
  }

  // The four writes. One function, the way every other page here has one, so
  // that the console form and POST /admin-api/realms cannot come to disagree
  // about what "remove" means.
  /**
   * Creates, updates or removes a trust realm, or sets or unsets one of its
   * settings, on `/admin/realms`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  realmsAction(body: IyaApi.AdminActionBody<
    '/admin-api/realms'>) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.realmsAction().");
    log.debug("Leaving AdminActions.realmsAction().");
    return this.securitySettings(String((body && body.id) || '').trim(),
                                 () => this.realmsActed(body));
  }

  /**
   * Runs an act that may change a setting only a Security Administrator
   * changes, and records each one it did change, from what to what. The row
   * of the request itself names no setting.
   *
   * @param realmId - the realm whose settings the act writes
   * @param act - the act
   * @returns what the act answered
   */
  private securitySettings(realmId: string, act: () => any): any {
    const { log, realms, config, auditLog } = this.deps;
    log.debug("Entering AdminActions.securitySettings().");
    const read = function (): Record<string, string> {
      log.debug("Entering read().");
      const out: Record<string, string> = {};
      realms.run(realms.get(realmId) ? realmId : '', function (): void {
        SecurityOperations.AGENT_SETTINGS.forEach(function (key): void {
          out[key] = String(config.value(key));
        });
      });
      log.debug("Leaving read().");
      return out;
    };
    const before = read();
    const record = function (result: any): any {
      log.debug("Entering record().");
      const after = result && result.ok ? read() : before;
      Object.keys(after).filter((key) => after[key] !== before[key])
        .forEach(function (key): void {
          auditLog.audit({ action: 'admin.security.setting', target: key,
            protocol: 'Management API', channel: 'http', outcome: 'success',
            summary: key + ' was changed from ' + before[key] + ' to ' +
              after[key] + '.',
            detail: { realm: realmId || 'default', previous: before[key],
                      next: after[key] } });
        });
      log.debug("Leaving record().");
      return result;
    };
    const answer = act();
    log.debug("Leaving AdminActions.securitySettings().");
    return answer && typeof answer.then === 'function' ? answer.then(record)
      : record(answer);
  }

  private realmsActed(body: IyaApi.AdminActionBody<
    '/admin-api/realms'>) {
    const { log, credentials, realms, rbac, mode, errorCodes,
            serviceAccounts } = this.deps;
    log.debug("Entering AdminActions.realmsAction(). action=" + (body &&
                                                                 body.action));
    const action = String((body && body.action) || '').trim();
    const id = String((body && body.id) || '').trim();

    if (action === 'create') {
      // `overrides` IS PASSED THROUGH, and until 2026-08-25 it was not. The
      // management API documents the field, gives it an example
      // (`{"saml.organizationName": "Acme"}`) and says it wins over the
      // seeded names — and this function built its argument out of three
      // properties and dropped the fourth, so a create carrying overrides
      // answered 200 and made a realm configured differently from the one that
      // was asked for. Nothing could have shown it: `realms.create()` validates
      // and merges overrides properly, the console's own form has no such
      // field, and a silently ignored parameter has no failure to point at.
      //
      // It is `undefined` rather than `{}` when nobody sent one, because
      // `create()` distinguishes them: an empty object is still merged over the
      // seeded names — harmlessly, but the intent is "the caller sent nothing".
      // `domain` (2026-09-18): the realm's DNS domain, fixed from here on.
      // Empty is `<id>.<global.domain>`; realms.js decides and refuses.
      const result = realms.create({ id: id.toLowerCase(), name: body.name,
                                     description: body.description,
                                     domain: body.domain,
                                     overrides: body.overrides });
      if (!result.ok) {
        log.debug("Leaving AdminActions.realmsAction(). create refused.");
        return this.refusedBy('STS-ADMIN-0562', result);
      }
      // THE REALM'S OWN ADMINISTRATOR (2026-09-14, #32). A realm is born with a
      // bootstrap `admin` in both of ITS console roles, forced to change its
      // password at its first sign-in — the default realm's arrangement, one
      // realm down — and administering that realm alone. Seeded here, in the
      // one process that ran the create, rather than in every process that
      // hears the realm arrive: a replicated realm has its entry already.
      //
      // In product mode nobody's password is accepted unchecked, so the account
      // is given a generated one and it is handed back ONCE, in this result.
      // The console draws it on a page of its own rather than in a redirect,
      // for `/admin/users`' reset-password reason.
      // A SEED THAT THROWS is a seed that did not happen (#1590's smaller
      // option): it is answered below as one that refused, not as a 500
      // over a realm that exists.
      let seeded: any;
      try {
        seeded = rbac.seedBootstrapAdministrator(result.realm.id);
      } catch (e) {
        log.debug("Caught in realmsAction(): " + ((e && e.message) || e));
        seeded = { ran: false, threw: true,
                   why: String((e && e.message) || e) };
      }
      // And, in product, a realm left with nobody who may enter its console
      // is logged at once (#103, STS-ADMIN-0798).
      rbac.reportClosedConsole(result.realm.id);
      let seedFailure = '';
      // A REMOTE PEP'S IDENTITY IS A SERVICE ACCOUNT (#1760), owned by the
      // administrators just seeded: the realm's seed put its own
      // `remote-pep-1` in the group before they existed.
      realms.run(result.realm, function () {
        log.debug("Entering realmsAction()'s designateRemotePeps().");
        serviceAccounts.designateRemotePeps('a realm created');
        log.debug("Leaving realmsAction()'s designateRemotePeps().");
      });
      let password = '';
      // THE MODE IS THE NEW REALM'S, NOT THIS REQUEST'S (2026-11-14, #444's
      // D12): a realm created with `global.mode=product` from a development
      // realm is product, so its seeded administrator is given a generated
      // password here as in a product process.
      const productRealm = !!realms.run(result.realm, function () {
        return mode.isProduct();
      });
      // A PRODUCT REALM WHOSE BOOTSTRAP ADMINISTRATOR WAS NOT MADE has a
      // console nobody can enter, the same harm as one with no password
      // (below). `reason: 'no-directory'` is a process with no directory
      // at all, where a realm has no console to close, and
      // `'already-signed-in'` cannot be a realm this call made; anything
      // else, including a seed that names no reason, is undone.
      const seedExempt = seeded.reason === 'no-directory' ||
        seeded.reason === 'already-signed-in';
      if (productRealm && (seeded.threw ||
          (seeded.ran === false && !seedExempt))) {
        seedFailure = 'its bootstrap administrator could not be made (' +
          String(seeded.why || 'no reason given') + ')';
      }
      if (seeded.ran && seeded.created && productRealm) {
        realms.run(result.realm, function () {
          const generated = credentials.generatePassword(seeded.username);
          const set = credentials.setPassword(seeded.username, generated,
                                              { generated: true });
          if (set.ok) {
            credentials.setPasswordResetRequired(seeded.username, true);
            password = generated;
            // CAEP `credential-change` (#237): a realm this young has no
            // stream yet, so this is sent nowhere today — and it is sent
            // through the same funnel as the startup bootstrap, so a stream
            // made before the next one is told.
            credentials.noteBootstrapPassword(seeded.username,
              'when the "' + result.realm.id + '" realm was created');
          } else {
            log.error(errorCodes.tag('STS-ADMIN-0789') + 'admin: the "' +
                      result.realm.id + '" realm\'s bootstrap administrator ' +
                      'could not be given a password: ' +
                      (set.errors || []).join(' '));
            seedFailure = 'its bootstrap administrator could not be ' +
              'given a password (' + ((set.errors || []).join(' ') ||
              'no reason given') + ')';
          }
        });
      }
      // A PRODUCT REALM WHOSE ADMINISTRATOR HAS NO PASSWORD IS UNDONE (ASVS
      // 5.0.0 2.3.3, #1590's smaller option). Product accepts no password
      // unchecked, so such a realm has a console nobody can enter
      // (STS-ADMIN-0798) and an administrator who can never sign in, under
      // an id that a second create would then refuse as taken. It is removed
      // again, with everything its creation seeded, and the create refused.
      if (seedFailure) {
        // THE UNIT FIRST (#1590 P8): the realm's creation registered its
        // own removal (`realms.create()`), and the rollback runs it after
        // putting back everything the seeding wrote. By hand where there
        // is no unit to roll back.
        const undone = writeScope.undoOperation(
          'the realm\'s bootstrap administrator could not be made',
          [], [realms.createdTag(result.realm.id)])
          ? { ok: true }
          : realms.remove(result.realm.id);
        log.error(errorCodes.tag('STS-ADMIN-0998') + 'admin: the "' +
                  result.realm.id + '" realm was created and ' + seedFailure +
                  '; ' +
                  (undone && undone.ok ? 'the realm was removed again.'
                    : 'the realm could NOT be removed again.'));
        log.debug("Leaving AdminActions.realmsAction(). create undone.");
        return this.refused('STS-ADMIN-0998', { ok: false, errors: [
          undone && undone.ok
            ? 'Nothing was created: ' + seedFailure + ', so the realm "' +
              result.realm.id + '" was removed again.'
            : 'The realm "' + result.realm.id + '" was created, ' +
              seedFailure + ', and it could not be removed again: remove ' +
              'it before creating it once more.'] });
      }
      log.debug("Leaving AdminActions.realmsAction(). create ok, " +
                Object.keys(result.realm.overrides).length + " setting(s).");
      return { ok: true, realm: result.realm.id,
               // Where its endpoints answer, for a link to its console: the
               // static console cannot ask `realms.prefixOf()` (#446).
               prefix: realms.prefixOf(result.realm),
               bootstrap: seeded.ran
                 ? { username: seeded.username, created: !!seeded.created,
                     passwordResetRequired: !!seeded.created }
                 : null,
               password: password || undefined,
               username: password ? seeded.username : undefined,
               message: 'The realm "' + result.realm.id + '" is defined. ' +
                        'Every HTTP endpoint this service has now answers ' +
                        'under ' +
                        realms.prefixOf(result.realm) + '/ as well, with its ' +
                        'own signing key and nothing issued yet.' +
                        (seeded.ran
                          ? ' "' + seeded.username + '" administers it, and ' +
                            'only it, from ' + realms.prefixOf(result.realm) +
                            '/admin' + (seeded.created
                              ? ', and must choose a new password at its ' +
                                'first sign-in.'
                              : '.') +
                            // #103: product never opens a realm's console
                            // to whoever signs in first.
                            (!realms.run(result.realm, function () {
                              return mode.opensConsoleToAnyone();
                            })
                              ? ' Until it has signed in there with its ' +
                                'password nobody else may use that console, ' +
                                'and a sign-in as "' + seeded.username +
                                '" by any other method does not count.'
                              : '')
                          : '') };
    }

    if (action === 'update') {
      // `domain` is passed so that a caller asking to CHANGE it is told it is
      // fixed (STS-CORE-0101) rather than having the field silently ignored.
      const result = realms.update(id,
                                   { name: body.name,
                                     description: body.description,
                                     domain: body.domain });
      if (!result.ok) {
        log.debug("Leaving AdminActions.realmsAction(). update refused.");
        return this.refusedBy('STS-ADMIN-0562', result);
      }
      log.debug("Leaving AdminActions.realmsAction(). update ok.");
      return { ok: true, realm: id, message: 'Saved.' };
    }

    if (action === 'set') {
      const key = String(body.key || '').trim();
      const result = realms.setOverride(id, key, body.value);
      if (!result.ok) {
        log.debug("Leaving AdminActions.realmsAction(). set refused.");
        return this.refusedBy('STS-ADMIN-0562', result);
      }
      log.debug("Leaving AdminActions.realmsAction(). set ok.");
      return { ok: true, realm: id, key: key,
               message: key + ' is set on the "' + id + '" realm. It applies ' +
                        'to the next request that arrives under that ' +
                        'realm\'s prefix, and to nothing else.' };
    }

    if (action === 'unset') {
      const key = String(body.key || '').trim();
      const result = realms.clearOverride(id, key);
      if (!result.ok) {
        log.debug("Leaving AdminActions.realmsAction(). unset refused.");
        return this.refusedBy('STS-ADMIN-0562', result);
      }
      log.debug("Leaving AdminActions.realmsAction(). unset ok.");
      return { ok: true, realm: id, key: key,
               message: key + ' is no longer set on the "' + id + '" realm; ' +
                        'it comes from whatever this service as a whole is ' +
                        'configured with.' };
    }

    if (action === 'remove') {
      // ------------------------------------------------------------------
      // A REALM MAY NOT REMOVE ITSELF, and this is the one refusal here that is
      // about the request rather than about the realm.
      //
      // The response to this POST is a 303 back to /admin/realms — a path that
      // app.js is about to rewrite into the realm that is being deleted,
      // because that is the realm the request arrived in. The reader would be
      // redirected into a prefix that had stopped existing one instruction
      // earlier and would meet `Cannot GET`. Everything else about the removal
      // would have worked, which is what makes it worth refusing rather than
      // fixing: the fix is to do it from another realm, and that is a sentence
      // rather than a special case in the redirect.
      // ------------------------------------------------------------------
      if (id && id === realms.currentId()) {
        log.debug("Leaving AdminActions.realmsAction(). A realm may not " +
                  "remove itself.");
        return this.refused('STS-ADMIN-0563', { ok: false, errors: ['This ' +
            'request arrived inside the "' + id +
          '" realm, so removing it would leave the caller on a path that no ' +
          'longer exists — the console would be redirected into a prefix ' +
          'that had stopped existing one instruction earlier. Do it from ' +
          'another realm: the switcher at the top of the console sidebar, or ' +
          'the same call under a different prefix.'] });
      }
      // THE ADMINISTRATOR'S REMOVAL RETIRES THE REALM FIRST (#232):
      // `realms.retire()` ends its sessions through the ordinary path, reports
      // its people purged and tells its streams, waits (bounded by
      // realms.removalDeliveryTimeoutS) for that to be delivered, and only
      // then removes it. So this one action answers a PROMISE; both callers
      // resolve what they are handed.
      if (!realms.get(id)) {
        const refused = realms.remove(id);
        log.debug("Leaving AdminActions.realmsAction(). remove refused.");
        return this.refusedBy('STS-ADMIN-0562', refused);
      }
      const self = this;
      log.debug("Leaving AdminActions.realmsAction(). Retiring.");
      return realms.retire(id, { initiatingEntity: 'admin' })
        .then(function (result: any): any {
          if (!result.ok) {
            return self.refusedBy('STS-ADMIN-0562', result);
          }
          const r = result.retirement || {};
          const lost = (r.undelivered || []).map(function (one: any): string {
            return one.count + ' ' + one.what;
          });
          // It said "Nothing was removed from the shared directory" until
          // #232, which contradicted the directory's own purge: a realm's
          // directory is a store of its own and goes with it, whole.
          return { ok: true, realm: id, retirement: r,
                   message: 'The realm "' + id + '" is gone, with its ' +
                            'directory, its sessions, its tokens, its ' +
                            'Shared Signals streams, its statistics, its ' +
                            'audit log and its signing key. Before it went ' +
                            'its sessions were ended (CAEP session-revoked ' +
                            'and back-channel Logout Tokens), everybody in ' +
                            'its directory was reported purged (RISC ' +
                            'account-purged) and every stream was told ' +
                            'stream-updated disabled' +
                            (lost.length || (r.late || []).length
                              ? '; not everything was delivered within ' +
                                'realms.removalDeliveryTimeoutS (' +
                                r.boundSeconds + ' s): ' +
                                lost.concat((r.late || []).map(
                                  function (one: string): string {
                                    return one + ' still waiting';
                                  })).join(', ') + '.'
                              : '.') };
        });
    }

    log.debug("Leaving AdminActions.realmsAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
      'The five are: create, update, set, unset, remove.'] });
  }

  // Moved here from the console's `POST /admin/config` (#446): the static
  // console sends a settings form as it is drawn, to the operation, so the
  // fold is the action's — and a machine sending the same fields gets the
  // same answer.
  // THE FOLD, for a form that drew `orderedChoiceControl()`: the ticked
  // values sorted by their numbers (a number that does not read as one goes
  // last; a tie keeps the order the form posted), joined into the setting's
  // value, and the per-value fields removed so `set-many` sees only real
  // keys. Ticking nothing is refused (STS-ADMIN-0840) rather than saved as
  // an empty list, which the setting would silently replace with its
  // fallback — UNLESS EMPTY IS A VALUE THE ROW MAY HOLD (2026-12-09):
  // `SettingsForms.emptyAllowed()`, the rule the page draws its note and
  // holds its Save by, asked of the row as described in the realm the
  // save lands in. There nothing ticked folds to the empty string, which is
  // what the text box these pickers replaced saved: `keys.signingAlgorithms`
  // and `keys.encryptionKemAlgs` are empty on a default install, and while
  // this refused them no setting in Key material could be saved at all.
  // Anything else the setting does not take is `checkWrite()`'s to refuse,
  // as for every other row.
  /**
   * Folds an ordered choice's checkbox and order fields into the setting's
   * one comma-separated value.
   *
   * @param body - the parsed form body, changed in place
   * @returns a refusal, or null
   */
  foldOrderedChoices(body) {
    const { log, errorCodes, config } = this.deps;
    log.debug("Entering AdminActions.foldOrderedChoices().");
    const markers = Object.keys(body || {}).filter(function (name) {
      return /\.ordered$/.test(name);
    });
    // The row as the page described it, in the realm this save lands in. A
    // key this service does not know refuses an empty list, as before.
    const emptyAllowed = function (key: string): boolean {
      log.debug("Entering emptyAllowed(). " + key);
      const row = config && Array.isArray(config.SETTINGS)
        ? config.SETTINGS.filter(function (setting) {
          return setting.key === key;
        })[0] : undefined;
      const allowed = !!row &&
        SettingsForms.emptyAllowed(config.describe(row));
      log.debug("Leaving emptyAllowed(). " + allowed);
      return allowed;
    };
    let refusal = null;
    markers.forEach(function (marker) {
      const key = marker.slice(0, -'.ordered'.length);
      // A MARKER OF `:` IS AN OPENSSL COLON LIST (2026-12-08,
      // `tls.signatureAlgorithms`); every other ordered row is a csv.
      const separator = String(body[marker]) === ':' ? ':' : ',';
      const picks = [];
      Object.keys(body).forEach(function (name, n) {
        if (name.indexOf(key + '.pick.') === 0) {
          const value = name.slice((key + '.pick.').length);
          const rank = Number(body[key + '.rank.' + value]);
          picks.push({ value: value, n: n,
                       rank: Number.isFinite(rank) ? rank : Infinity });
        }
      });
      Object.keys(body).forEach(function (name) {
        if (name === marker || name.indexOf(key + '.pick.') === 0 ||
            name.indexOf(key + '.rank.') === 0) {
          delete body[name];
        }
      });
      if (!picks.length && emptyAllowed(key)) {
        body[key] = '';
        return;
      }
      if (!picks.length) {
        refusal = refusal || errorCodes.mark({ ok: false, errors: [key +
          ': choose at least one. A list with nothing in it is not saved; ' +
          'the setting would fall back to a default nobody chose.'] },
          'STS-ADMIN-0840');
        return;
      }
      picks.sort(function (a, b) {
        return a.rank - b.rank || a.n - b.n;
      });
      body[key] = picks.map(function (one) {
        return one.value;
      }).join(separator);
    });
    log.debug("Leaving AdminActions.foldOrderedChoices(). " +
              markers.length + " folded.");
    return refusal;
  }
  // A LIST DRAWN AS ROWS OR AS CHECK BOXES (#3256): its fields become the
  // setting's one text, before that text is checked as any other is.
  /**
   * Folds the fields of the settings drawn as entries or as check boxes into
   * their text.
   *
   * @param body - the parsed form body, changed in place
   * @returns a refusal (STS-ADMIN-1141), or null
   */
  foldListFields(body) {
    const { log, errorCodes, config } = this.deps;
    log.debug("Entering AdminActions.foldListFields().");
    const problem = SettingEntries.fold(body, function (key: string) {
      const row = (config.SETTINGS || []).filter(function (setting) {
        return setting.key === key;
      })[0];
      return row ? config.describe(row) : null;
    });
    if (problem) {
      log.debug("Leaving AdminActions.foldListFields(). Refused.");
      return errorCodes.mark({ ok: false, errors: [problem +
        ' Nothing was saved.'] }, 'STS-ADMIN-1141');
    }
    log.debug("Leaving AdminActions.foldListFields().");
    return null;
  }

  // WHETHER A SETTINGS OVERRIDE JUST WRITTEN OUTLIVES THIS PROCESS (rcbj,
  // 2026-10-07). Every reply below used to end "gone on restart", which was
  // true for the whole life of this service until 2026-08-27 and has been
  // wrong on every persistent store since: on 8081 (product, postgres)
  // `POST /admin-api/config/set` said the override was gone on restart while
  // the store was holding it. The settings block on every console page words
  // both cases from `persistsAppconfig` (`web_settings.ts`); this is the same
  // fact for a reply, asked of the same `persistence.status()`.
  //
  // WHICH OF THE TWO FACTS DEPENDS ON WHERE THE WRITE LANDED. `setOverride()`
  // puts a write made while a non-default realm is ambient on that realm's
  // own override object, which is written down with the realm row
  // (`persistsRealms`), and every other write in the process-wide map
  // (`persistsAppconfig`). The two `realms.*` rows always land process-wide,
  // so a write naming only those is asked about the process.
  /**
   * Words whether the overrides just written are kept across a restart.
   *
   * @param keys - the settings written; optional
   * @returns one sentence: written to the store and kept, or in memory and
   *   gone on restart with how to keep it
   */
  overrideDurability(keys?: string[]): string {
    const { log, persistence, realms } = this.deps;
    log.debug("Entering AdminActions.overrideDurability().");
    const status = persistence.status();
    const realmWide = (keys || ['']).some(function (key) {
      return String(key).indexOf('realms.') !== 0;
    });
    const inRealm = realmWide && !realms.isDefault();
    const kept = inRealm ? !!status.persistsRealms
      : !!status.persistsAppconfig;
    if (kept) {
      log.debug("Leaving AdminActions.overrideDurability(). Kept.");
      return 'It is written to the ' + status.mode + ' store' +
             (inRealm ? ' with the "' + realms.currentId() + '" realm' : '') +
             ' and kept across restarts.';
    }
    log.debug("Leaving AdminActions.overrideDurability(). Not kept.");
    return 'It is in memory and gone on restart; to keep it, put it in the ' +
           'appconfig file or its environment variable, or turn on a ' +
           'persistent store (' +
           (inRealm ? 'persistence.realms' : 'persistence.appconfig') +
           ').';
  }

  // The action switch. `set` and `reset` name one setting; `set-many` is what a
  // section's Save posts, and it is not a convenience — a section is how a
  // person changes configuration, and turning that into one call per field
  // would make a partly-applied section the ordinary outcome of a mistake in
  // any one of them. So set-many is ALL-OR-NOTHING: every field is checked
  // before any is written.
  /**
   * Sets or resets a setting on `/admin/config`; `set-many` is all or nothing,
   * every field checked before any is written.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param mayNotChange - optional: answers true for a setting this caller
   *   may not change, which a `reset-all` keeps
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  configAction(body: IyaApi.AdminActionBody<
    '/admin-api/config'>, mayNotChange?: (key: string) => boolean) {
    const { log, realms } = this.deps;
    log.debug("Entering AdminActions.configAction().");
    log.debug("Leaving AdminActions.configAction().");
    return this.securitySettings(String(realms.currentId() || ''),
                                 () => this.configActed(body, mayNotChange));
  }

  private configActed(body: IyaApi.AdminActionBody<
    '/admin-api/config'>, mayNotChange?: (key: string) => boolean) {
    const { log, config } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.configAction(). action=" + (body &&
                                                                 body.action));
    // A SECTION'S RESET BUTTON names its setting in `reset` (it was the
    // `?reset=` of the console's own URL, which the static console carries
    // into the fields it sends), whatever action the section's form posts.
    // And an ordered choice's checkboxes and numbers are folded into its one
    // value first: that is the shape the form is drawn in.
    const resetKey = body && body.reset !== undefined
      ? String(body.reset || '').trim() : '';
    // The answer is the one of the action that was posted, whose model it is
    // held to: `set-many` has no `key`.
    const ofSection = !!resetKey && String(body.action || '') === 'set-many';
    if (resetKey) {
      body = { action: 'reset', key: resetKey, from: body.from };
    } else if (body) {
      const refused = this.foldOrderedChoices(body) ||
        this.foldListFields(body);
      if (refused) {
        log.debug("Leaving AdminActions.configAction(). A list was " +
                  "refused.");
        return refused;
      }
    }
    const action = String((body && body.action) || '').trim();

    if (action === 'set') {
      const key = String(body.key || '').trim();
      // The mask posted back says "leave it" (#1478): writing it would make
      // it the password.
      if (this.configKnows(key) &&
          configDump.isEchoOfMask(config.describe(this.configSettingFor(key)),
                                  body.value)) {
        log.debug("Leaving AdminActions.configAction(). set kept a secret.");
        return { ok: true, key: key,
                 setting: this.maskedSettingFor(key),
                 message: key + ' is unchanged: the value posted was its ' +
                          'mask.' };
      }
      const result = config.setOverride(key, body.value);
      if (!result.ok) {
        log.debug("Leaving AdminActions.configAction(). set refused.");
        return this.refusedBy('STS-ADMIN-0564', result);
      }
      log.debug("Leaving AdminActions.configAction(). set ok.");
      const shown = this.maskedSettingFor(key);
      return { ok: true, key: key,
               setting: shown,
               message: key + ' is now "' + shown.text + '". It ' +
                        'applies to the next token, assertion, ticket or ' +
                        'search. ' + this.overrideDurability([key]) };
    }

    if (action === 'set-many') {
      // Only the keys this service knows and that were actually posted. A form
      // posts its disabled inputs not at all, so a section holding restart-only
      // rows submits the editable ones and nothing else — which is why an
      // absent key is silently skipped rather than treated as an attempt to
      // clear it.
      const posted = Object.keys(body).filter(function (name) {
        return name !== 'action' && self.configKnows(name);
      });
      // A section's Save posts every field, its masked ones included (#1478).
      const wanted = posted.filter(function (name) {
        return !configDump.isEchoOfMask(
          config.describe(self.configSettingFor(name)), body[name]);
      });
      if (!posted.length) {
        log.debug("Leaving AdminActions.configAction(). set-many named " +
                  "nothing.");
        return this.refused('STS-ADMIN-0565', { ok: false, errors: ['No ' +
          'settings were posted. Every name must be one of the keys GET ' +
          '/admin/config?format=json lists.'] });
      }
      // Checked first, every one of them, and only then written. A section that
      // applied its first three fields and refused the fourth would leave the
      // service in a state nobody asked for and the page showing it.
      // `checkWrite()` since #171, so a value the realm's mode does not allow
      // (a TLS-verification skip in product) is refused here, before any.
      const errors = [];
      // The fields posted back as they already stood are spared the rules
      // between settings (#2533; `config.withRulesSpared()` argues it), and
      // still written, so a section's Save keeps what it always kept.
      const unchanged = wanted.filter(function (key) {
        return String(body[key]) === String(config.text(key));
      });
      // The first refusal's own code (#263: STS-PKI-0215 for a pinned
      // signer), as `setOverride()` would have marked it.
      let firstRefusal = '';
      // THE OTHER POSTED VALUES (#1114): a rule between two settings
      // judges a pair posted together by both new values — here and in
      // `setOverride()`'s re-check below (`config.withWriteBatch()`).
      const batch = {};
      wanted.forEach(function (key) {
        batch[key] = body[key];
      });
      config.withRulesSpared(unchanged, function () {
        config.withWriteBatch(batch, function () {
          wanted.forEach(function (key) {
            const problem = config.checkWrite(key, body[key]);
            if (problem) {
              errors.push(problem);
              firstRefusal = firstRefusal ||
                             config.checkWriteCode(key, body[key]);
            }
          });
        });
      });
      if (errors.length) {
        log.debug("Leaving AdminActions.configAction(). set-many refused: " +
                  errors.length +
            " " +
            "problem(s).");
        return this.refused(firstRefusal || 'STS-ADMIN-0564',
                            { ok: false, errors: errors });
      }
      const changed = [];
      config.withRulesSpared(unchanged, function () {
        config.withWriteBatch(batch, function () {
          wanted.forEach(function (key) {
            const before = config.text(key);
            config.setOverride(key, body[key]);
            if (config.text(key) !== before) changed.push(key);
          });
        });
      });
      log.debug("Leaving AdminActions.configAction(). set-many ok, " +
                changed.length + " " +
          "changed.");
      return { ok: true, applied: wanted, changed: changed,
               settings: wanted.map(function (key) {
                 return self.maskedSettingFor(key);
               }),
               message: changed.length
                 ? changed.length + ' setting(s) changed: ' +
                 changed.join(', ') +
                   '. ' + self.overrideDurability(changed)
                 : 'Nothing changed — every value posted was the one already ' +
                   'in force.' };
    }

    if (action === 'reset') {
      const key = String(body.key || '').trim();
      const before = ofSection && this.configKnows(key) ? config.text(key)
        : '';
      const result = config.clearOverride(key);
      if (!result.ok) {
        log.debug("Leaving AdminActions.configAction(). reset refused.");
        return this.refusedBy('STS-ADMIN-0564', result);
      }
      log.debug("Leaving AdminActions.configAction(). reset ok.");
      const shown = this.maskedSettingFor(key);
      const message = key + ' is back to its ' + config.sourceOf(key) +
        ' value, "' + shown.text + '".';
      return ofSection
        ? { ok: true, applied: [key],
            changed: config.text(key) === before ? [] : [key],
            settings: [shown], message: message }
        : { ok: true, key: key, setting: shown, message: message };
    }

    if (action === 'reset-all') {
      const result = config.clearAllOverrides(mayNotChange);
      // Refused when the reset would turn pki.pinnedSigners off under a live
      // pinned signer (#263, STS-PKI-0215).
      if (!result.ok) {
        log.debug("Leaving AdminActions.configAction(). reset-all refused.");
        return this.refusedBy('STS-ADMIN-0564', result);
      }
      log.debug("Leaving AdminActions.configAction(). reset-all ok.");
      return { ok: true, cleared: result.cleared,
               message: (result.cleared.length
                 ? result.cleared.length + ' runtime override(s) cleared: ' +
                   result.cleared.join(', ') + '.'
                 : 'There were no runtime overrides to clear.') +
                 (result.kept.length
                   ? ' Kept, because only a service administrator may change ' +
                     'them: ' + result.kept.join(', ') + '.' : '') };
    }

    log.debug("Leaving AdminActions.configAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
      'The four are: set, set-many, reset, reset-all.'] });
  }

  /**
   * One setting as an operation's answer shows it, its secrets masked.
   *
   * @param key - the setting's name
   * @returns the described setting
   */
  maskedSettingFor(key) {
    const { log, config } = this.deps;
    log.debug("Entering AdminActions.maskedSettingFor().");
    log.debug("Leaving AdminActions.maskedSettingFor().");
    return configDump.maskRow(config.describe(this.configSettingFor(key)));
  }

  // Whether this service has a setting of that name. Asked before `describe()`,
  // which throws on an unknown key by design — the throw is right for a caller
  // that has a key it believes in, and wrong for a form body whose field names
  // arrived from outside.
  /**
   * Asks whether this service has a setting of that name.
   *
   * @param key - the setting's name
   * @returns whether it does
   */
  configKnows(key) {
    const { log, config } = this.deps;
    log.debug("Entering AdminActions.configKnows().");
    log.debug("Leaving AdminActions.configKnows().");
    return config.SETTINGS.some(function (setting) {
      return setting.key === key;
    });
  }

  /**
   * Returns the row `config.js` describes a setting with.
   *
   * @param key - the setting's name
   * @returns the row, or undefined
   */
  configSettingFor(key) {
    const { log, config } = this.deps;
    log.debug("Entering AdminActions.configSettingFor().");
    log.debug("Leaving AdminActions.configSettingFor().");
    return config.SETTINGS.filter(function (setting) {
      return setting.key === key;
    })[0];
  }

  // The action switch. Two actions, and both write through config.js.
  //
  // `set` is ALL-OR-NOTHING for the reason configAction()'s set-many is: this
  // form posts every one of its fields at once, and applying some of them
  // before refusing another would leave the service issuing tokens with a
  // lifetime combination nobody asked for and the page showing it as though it
  // had been chosen.
  //
  // `defaults` clears the runtime override on these keys ONLY. It is not
  // config.js's reset-all, which would also drop an unrelated override somebody
  // set on another page — that is the sort of button that is used once and
  // regretted, and "reset all" already exists on /admin/config for whoever
  // wants it.
  /**
   * Sets the token lifetimes all at once, or restores their defaults, on
   * `/admin/token-lifetimes`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  tokenLifetimesAction(body: IyaApi.AdminActionBody<
    '/admin-api/token-lifetimes'>) {
    const { log, config } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.tokenLifetimesAction(). action=" + (body &&
        body.action));
    const action = String((body && body.action) || '').trim();

    if (action === 'set') {
      // Only the keys this page owns, and only the ones actually posted. A JSON
      // caller that sends one of them is setting one of them; a form sends them
      // all. A field named here that is NOT one of them is refused by name
      // rather than ignored, because this action's whole surface is
      // TOKEN_LIFETIME_KEYS and a caller that misspelt one deserves to be told
      // rather than to watch nothing happen.
      const posted = Object.keys(body || {}).filter(function (name) {
        return !FORM_FURNITURE[name];
      });
      const unknown = posted.filter(function (name) {
        return TOKEN_LIFETIME_KEYS.indexOf(name) < 0;
      });
      if (unknown.length) {
        log.debug("Leaving AdminActions.tokenLifetimesAction(). Unknown " +
                  "field(s): " +
                  unknown.join(', '));
        return this.refused('STS-ADMIN-0566', { ok: false, errors: ['This ' +
            'action sets only ' + TOKEN_LIFETIME_KEYS.join(', ') +
          '. It was also given: ' + unknown.join(', ') + '. Every other ' +
          'setting is on /admin/config and POST /admin-api/config/set.'] });
      }
      const wanted = posted.filter(function (name) {
        return TOKEN_LIFETIME_KEYS.indexOf(name) >= 0;
      });
      if (!wanted.length) {
        log.debug("Leaving AdminActions.tokenLifetimesAction(). Nothing was " +
                  "posted.");
        return this.refused('STS-ADMIN-0565', { ok: false, errors: ['No ' +
            'lifetime was posted. Name at least one of ' +
          TOKEN_LIFETIME_KEYS.join(', ') + '.'] });
      }
      const errors = [];
      wanted.forEach(function (key) {
        const problem = config.checkWrite(key, body[key]);
        if (problem) errors.push(problem);
      });
      if (errors.length) {
        log.debug("Leaving AdminActions.tokenLifetimesAction(). Refused: " +
                  errors.length +
            " " +
            "problem(s).");
        return this.refused('STS-ADMIN-0564', { ok: false, errors: errors });
      }
      const changed = [];
      wanted.forEach(function (key) {
        const before = config.text(key);
        config.setOverride(key, body[key]);
        if (config.text(key) !== before) changed.push(key);
      });
      log.debug("Leaving AdminActions.tokenLifetimesAction(). " +
                changed.length +
                " changed.");
      return { ok: true, applied: wanted, changed: changed,
               settings: wanted.map(function (key) {
                 return config.describe(self.configSettingFor(key));
               }),
               message: (changed.length
                 ? changed.length + ' setting(s) changed: ' +
                   changed.map(function (key) {
                     return key + ' = ' + config.text(key) + 's';
                   }).join(', ') + '.'
                 : 'Nothing changed — every value posted was the one already ' +
                   'in force.') +
                 ' It applies to the NEXT token signed; nothing already ' +
                 'issued is affected, because a lifetime is stamped into a ' +
                 'token as its exp claim.' +
                 (changed.length
                   ? ' ' + self.overrideDurability(changed)
                   : '') };
    }

    if (action === 'defaults') {
      // clearOverride() refuses a key that was never overridden, which is the
      // right answer for a caller naming one key and the wrong one for a button
      // meaning "put these back". So the refusals are counted rather than
      // returned: a page where all but one were overridden must not fail
      // because the last was already where it belonged.
      const cleared = [];
      TOKEN_LIFETIME_KEYS.forEach(function (key) {
        if (config.clearOverride(key).ok) cleared.push(key);
      });
      log.debug("Leaving AdminActions.tokenLifetimesAction(). Cleared " +
                cleared.length +
                ".");
      return { ok: true, cleared: cleared,
               settings: TOKEN_LIFETIME_KEYS.map(function (key) {
                 return config.describe(self.configSettingFor(key));
               }),
               message: cleared.length
                 ? cleared.length + ' override(s) cleared: ' +
                   cleared.join(', ') + '. ' +
                   'Each is back to its environment or appconfig value.'
                 : 'None of the four was overridden here, so nothing changed ' +
                   '— they are already coming from the environment or from ' +
                   'one of the two appconfig files.' };
    }

    log.debug("Leaving AdminActions.tokenLifetimesAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The two are: set, defaults.'] });
  }

  /**
   * Returns one row of `SAML_ASSERTION_SETTINGS` by key.
   *
   * @param key - the setting's name
   * @returns the row, or null
   */
  samlAssertionRowFor(key) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.samlAssertionRowFor().");
    log.debug("Leaving AdminActions.samlAssertionRowFor().");
    return SAML_ASSERTION_SETTINGS.filter(function (row) {
      return row.key === key;
    })[0] || null;
  }

  // The action switch. Two actions, both writing through config.js, and both
  // behaving exactly as /admin/token-lifetimes' do — including `set` being
  // ALL-OR-NOTHING, for that page's reason: this form posts every one of its
  // fields at once, and applying some before refusing one would leave this
  // service issuing assertions with a combination nobody asked for and the page
  // showing it as though it had been chosen.
  /**
   * Sets the SAML assertion settings all at once, or restores their defaults.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  samlAssertionsAction(body: IyaApi.AdminActionBody<
    '/admin-api/saml-assertions'>) {
    const { log, config } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.samlAssertionsAction(). action=" + (body &&
        body.action));
    const action = String((body && body.action) || '').trim();

    if (action === 'set') {
      // Only the keys this page owns, and only the ones actually posted. A
      // field named here that is not one of them is refused BY NAME rather than
      // ignored: this action's whole surface is SAML_ASSERTION_KEYS, and a
      // caller that misspelt one deserves to be told rather than to watch
      // nothing happen.
      const posted = Object.keys(body || {}).filter(function (name) {
        return !FORM_FURNITURE[name];
      });
      const unknown = posted.filter(function (name) {
        return SAML_ASSERTION_KEYS.indexOf(name) < 0;
      });
      if (unknown.length) {
        log.debug("Leaving AdminActions.samlAssertionsAction(). Unknown " +
                  "field(s): " +
                  unknown.join(', '));
        return this.refused('STS-ADMIN-0566', { ok: false, errors: ['This ' +
            'action sets only ' + SAML_ASSERTION_KEYS.join(', ') +
          '. It was also given: ' + unknown.join(', ') + '. Every other ' +
          'setting is on /admin/config and POST /admin-api/config/set.'] });
      }
      const wanted = posted.filter(function (name) {
        return SAML_ASSERTION_KEYS.indexOf(name) >= 0;
      });
      if (!wanted.length) {
        log.debug("Leaving AdminActions.samlAssertionsAction(). Nothing was " +
                  "posted.");
        return this.refused('STS-ADMIN-0565', { ok: false, errors: ['No ' +
            'setting was posted. Name at least one of ' +
          SAML_ASSERTION_KEYS.join(', ') + '.'] });
      }
      const errors = [];
      wanted.forEach(function (key) {
        const problem = config.checkWrite(key, body[key]);
        if (problem) errors.push(problem);
      });
      if (errors.length) {
        log.debug("Leaving AdminActions.samlAssertionsAction(). Refused: " +
                  errors.length +
            " " +
            "problem(s).");
        return this.refused('STS-ADMIN-0564', { ok: false, errors: errors });
      }
      const changed = [];
      wanted.forEach(function (key) {
        const before = config.text(key);
        config.setOverride(key, body[key]);
        if (config.text(key) !== before) changed.push(key);
      });
      log.debug("Leaving AdminActions.samlAssertionsAction(). " +
                changed.length +
                " changed.");
      return { ok: true, applied: wanted, changed: changed,
               settings: wanted.map(function (key) {
                 return config.describe(self.configSettingFor(key));
               }),
               message: (changed.length
                 ? changed.length + ' setting(s) changed: ' +
                   changed.map(function (key) {
                     const row = self.samlAssertionRowFor(key);
                     return key + ' = ' + config.text(key) +
                            (row ? row.unit : '');
                   }).join(', ') + '.'
                 : 'Nothing changed — every value posted was the one already ' +
                   'in force.') +
                 ' It applies to the NEXT assertion signed; nothing already ' +
                 'issued is affected, because a validity window is stamped ' +
                 'into an assertion when it is signed.' +
                 (changed.length
                   ? ' ' + self.overrideDurability(changed)
                   : '') };
    }

    if (action === 'defaults') {
      // clearOverride() refuses a key that was never overridden, which is right
      // for a caller naming one key and wrong for a button meaning "put these
      // back". So the refusals are counted rather than returned.
      const cleared = [];
      SAML_ASSERTION_KEYS.forEach(function (key) {
        if (config.clearOverride(key).ok) cleared.push(key);
      });
      log.debug("Leaving AdminActions.samlAssertionsAction(). Cleared " +
                cleared.length +
                ".");
      return { ok: true, cleared: cleared,
               settings: SAML_ASSERTION_KEYS.map(function (key) {
                 return config.describe(self.configSettingFor(key));
               }),
               message: cleared.length
                 ? cleared.length + ' override(s) cleared: ' +
                   cleared.join(', ') + '. ' +
                   'Each is back to its environment or appconfig value.'
                 : 'None of the sixteen was overridden here, so nothing ' +
                   'changed — they are already coming from the environment ' +
                   'or from one of the two appconfig files.' };
    }

    log.debug("Leaving AdminActions.samlAssertionsAction(). Unknown action.");
    return this.refused('STS-ADMIN-0500',
                   { ok: false, errors: ['Unknown action "' + action + '". ' +
        'The two are: set, defaults.'] });
  }

  /**
   * Empties this console's Shared Signals inbox; the stream is untouched.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  signalsAction(body: IyaApi.AdminActionBody<
    '/admin-api/signals'>) {
    const { log, signals } = this.deps;
    log.debug("Entering AdminActions.signalsAction(). action=" + String((body ||
        {}).action));
    const asked = body || {};
    const action = String(asked.action || '');
    if (SIGNALS_CONSOLE_ACTIONS.indexOf(action) < 0) {
      // THE SENTENCE IS THE HOUSE SHAPE — `Unknown action "x". <prose>: a, b.`
      // — AND IT IS READ RATHER THAN BEING STYLE.
      // `tests/protocol/sts_admin_api_operations.js` matches exactly that out
      // of `errors` on every action resource this API declares, and
      // `tests/protocol/admin_api.js` reads the same sentence to check that
      // every console action has an operation over there. This handler phrased
      // it its own way — `"x" is not one of clear.` — which parses as neither,
      // so it turned the parity check off for this resource with nothing
      // failing until that walk went red on it.
      //
      // The count comes from the list rather than being written out, for
      // `pki_admin.js`'s reason: a second action added tomorrow cannot leave
      // the sentence short by one.
      log.debug("Leaving AdminActions.signalsAction(). Unknown action.");
      return this.refused('STS-ADMIN-0500',
                     { ok: false, errors: ['Unknown action "' + action + '". ' +
        (SIGNALS_CONSOLE_ACTIONS.length === 1
          ? 'There is one: '
          : 'There are ' + SIGNALS_CONSOLE_ACTIONS.length + ': ') +
        SIGNALS_CONSOLE_ACTIONS.join(', ') + '.'] });
    }
    const gone = signals.clearFor(signals.ADMIN);
    log.debug("Leaving AdminActions.signalsAction(). " + gone + " dropped.");
    return { ok: true, dropped: gone,
      message: gone + ' delivered event(s) were dropped from this console\'s ' +
        'inbox. The stream is untouched and goes on delivering; what was ' +
        'RECORDED about each delivery is still in the ' +
        'audit log, which cannot be cleared.' };
  }

  // The Shared Signals actions (`ssf/ssf.ts`'s CONSOLE_ACTIONS — six since the
  // dead-letter pair arrived on 2026-09-14), shared with
  // `POST /admin-api/ssf/:action`. It resolves
  // rather than returning, for the reason the slot's header gives.
  /**
   * Performs a Shared Signals console action through `ssf/ssf.ts`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  ssfAction(body: IyaApi.AdminActionBody<'/admin-api/ssf'>) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.ssfAction().");
    const asked = body || {};
    if (!signalsReporter) {
      log.debug("Leaving AdminActions.ssfAction(). Not installed.");
      return Promise.resolve(this.refused('STS-ADMIN-0501', { ok: false,
                                                              errors: [
        'ssf/ssf.ts is not loaded in this process, so there is nothing to ' +
        'act on.'] }));
    }
    const name = String(asked.action || '');
    log.debug("Leaving AdminActions.ssfAction(). " + name);
    return Promise.resolve(signalsReporter.action(name, asked, null))
                  .then(function (result) {
      return self.refusedBy('STS-ADMIN-0567', result);
    });
  }

  /**
   * Performs a CAEP console action through `ssf/ssf.ts`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  caepAction(body: IyaApi.AdminActionBody<'/admin-api/caep'>) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.caepAction().");
    const asked = body || {};
    if (!caepReporter) {
      log.debug("Leaving AdminActions.caepAction(). Not installed.");
      return Promise.resolve(this.refused('STS-ADMIN-0501', { ok: false,
                                                              errors: [
        'ssf/ssf.ts is not loaded in this process, so there is nothing to ' +
        'act on.'] }));
    }
    const name = String(asked.action || '');
    log.debug("Leaving AdminActions.caepAction(). " + name);
    return Promise.resolve(caepReporter.action(name, asked, null))
                  .then(function (result) {
      return self.refusedBy('STS-ADMIN-0567', result);
    });
  }

  /**
   * Performs a RISC console action through `ssf/ssf.ts`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  riscAction(body: IyaApi.AdminActionBody<'/admin-api/risc'>) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminActions.riscAction().");
    const asked = body || {};
    if (!riscReporter) {
      log.debug("Leaving AdminActions.riscAction(). Not installed.");
      return Promise.resolve(this.refused('STS-ADMIN-0501', { ok: false,
                                                              errors: [
        'ssf/ssf.ts is not loaded in this process, so there is nothing to ' +
        'act on.'] }));
    }
    const name = String(asked.action || '');
    log.debug("Leaving AdminActions.riscAction(). " + name);
    return Promise.resolve(riscReporter.action(name, asked, null))
                  .then(function (result) {
      return self.refusedBy('STS-ADMIN-0567', result);
    });
  }

  /**
   * Answers the controls on `/admin/pki/trust` (#1360). Resolves rather than
   * returning: admission verifies a self-signature with the engine, and a
   * recheck walks revocation.
   *
   * @param body - `{ action, certificates, kind, purposes, fingerprint,
   *   setting, value }`
   * @param context - `{ actor, via }`
   * @returns a promise of the answer
   */
  async pkiTrustAction(body: IyaApi.AdminActionBody<
    '/admin-api/pki/trust'>, context) {
    const { log, auditLog, config } = this.deps;
    log.debug("Entering AdminActions.pkiTrustAction().");
    const asked = body || {};
    const action = String(asked.action || '');
    const actor = String((context || {}).actor || '');
    const via = String((context || {}).via || 'console');
    if (PKI_TRUST_ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AdminActions.pkiTrustAction(). Unknown action.");
      return this.refused('STS-ADMIN-0910', { ok: false, errors: [
        'Unknown action "' + action + '". The four are: ' +
        PKI_TRUST_ACTIONS.join(', ') + '.'] });
    }
    const trust = require('../common/certificate_trust');
    const signers = require('../common/signer_truststore');
    const realmId = realms.currentId();
    const record = function (summary, detail) {
      log.debug("Entering record().");
      auditLog.audit({ action: 'admin.pki.trust.change', actor: actor,
                       protocol: 'PKI', channel: 'http', target: realmId,
                       summary: summary + ' through the ' + via,
                       detail: Object.assign({ via: via }, detail) });
      log.debug("Leaving record().");
    };
    if (action === 'add') {
      const purposes = [].concat(asked.purposes || []).map(String);
      const unknown = purposes.filter(function (one) {
        return !trust.PURPOSES.some(function (row) {
          return row.id === one;
        });
      });
      if (unknown.length) {
        log.debug("Leaving AdminActions.pkiTrustAction(). A bad use case.");
        return this.refused('STS-ADMIN-0914', { ok: false, errors: [
          'This service has no use case named ' + unknown.join(', ') + '.'] });
      }
      const raw = Array.isArray(asked.certificates)
        ? asked.certificates.join('\n') : String(asked.certificates || '');
      const result = await signers.add(realmId, raw, {
        kind: asked.kind ? String(asked.kind) : '', purposes: purposes,
        addedBy: actor });
      const refusals = result.refused.map(function (one) {
        return one.why;
      });
      if (!result.added.length && !result.duplicates) {
        log.debug("Leaving AdminActions.pkiTrustAction(). add refused.");
        return this.refused(errorCodes.codeOf(result) || 'STS-ADMIN-0911',
                            { ok: false, errors: refusals });
      }
      if (result.added.length) {
        record('The signer truststore was given ' + result.added.length +
               ' certificate(s)', {
          action: 'add',
          fingerprints: result.added.map(function (one) {
            return one.fingerprint256;
          })
        });
      }
      log.debug("Leaving AdminActions.pkiTrustAction(). added.");
      return { ok: true, added: result.added, duplicates: result.duplicates,
               refused: result.refused.map(function (one) {
                 return { subject: one.subject, why: one.why };
               }),
               message: 'Added ' + result.added.length + ', ' +
                 result.duplicates + ' already held' +
                 (refusals.length ? '; refused: ' + refusals.join('; ') : '') +
                 '.' };
    }
    if (action === 'remove') {
      const gone = signers.remove(realmId, String(asked.fingerprint || ''));
      if (!gone.removed) {
        log.debug("Leaving AdminActions.pkiTrustAction(). remove refused.");
        return this.refused('STS-ADMIN-0912',
                            { ok: false, errors: [gone.why] });
      }
      record('A signer truststore entry was removed',
             { action: 'remove', fingerprint: String(asked.fingerprint) });
      log.debug("Leaving AdminActions.pkiTrustAction(). removed.");
      return { ok: true, message: 'Removed.' };
    }
    if (action === 'recheck') {
      const found = await trust.auditRealm(realmId);
      log.debug("Leaving AdminActions.pkiTrustAction(). rechecked.");
      return { ok: true, pins: found.pins, truststore: found.truststore,
               changes: found.changes,
               message: 'Rechecked ' + found.pins + ' pinned certificate(s) ' +
                 'and ' + found.truststore + ' truststore entr' +
                 (found.truststore === 1 ? 'y' : 'ies') + '; ' + found.changes +
                 ' changed.' };
    }
    const setting = String(asked.setting || '');
    if (setting !== 'pki.paranoid' && !trust.PURPOSES.some(function (row) {
      return row.setting === setting;
    })) {
      log.debug("Leaving AdminActions.pkiTrustAction(). Not a paranoid row.");
      return this.refused('STS-ADMIN-0913', { ok: false, errors: [
        '"' + setting + '" is not a paranoid PKI setting.'] });
    }
    // THE ORDINARY WRITE: its checks, its persistence, and the write rule that
    // logs a check turned off in product.
    const written = config.setOverride(setting, asked.value);
    if (!written.ok) {
      log.debug("Leaving AdminActions.pkiTrustAction(). The write refused.");
      return this.refusedBy('STS-ADMIN-0914', written);
    }
    record('The setting ' + setting + ' was changed',
           { action: 'set-row', setting: setting,
             value: String(asked.value) });
    log.debug("Leaving AdminActions.pkiTrustAction(). set-row.");
    return { ok: true, setting: setting,
             message: setting + ' was changed.' +
               this.overrideDurability([setting]) };
  }

  /**
   * One certificate of a truststore as `/admin-api/truststores` answers it:
   * the members the model names and no others, its PEM only when asked for.
   *
   * @param one - a row `common/truststores.ts` described
   * @param withPem - whether the PEM goes in
   * @returns the row
   */
  static truststoreCertificate(one, withPem: boolean) {
    helpers.log.debug("Entering AdminActions.truststoreCertificate().");
    const row: any = {
      kind: String(one.kind || ''), subject: String(one.subject || ''),
      issuer: String(one.issuer || ''), notBefore: Number(one.notBefore) || 0,
      notAfter: Number(one.notAfter) || 0,
      fingerprint256: String(one.fingerprint256 || '')
    };
    if (withPem) {
      row.pem = String(one.pem || '');
    }
    if (one.unadmittable) {
      row.unadmittable = String(one.unadmittable);
    }
    helpers.log.debug("Leaving AdminActions.truststoreCertificate().");
    return row;
  }

  /**
   * One truststore's row as `/admin-api/truststores` answers it, from a row
   * `truststores.stores()` or `store()` gave: the members the model names,
   * with the use cases that trust it.
   *
   * @param one - the row
   * @param usedBy - the use cases that trust it in this realm
   * @returns the row
   */
  static truststoreRow(one, usedBy: string[]) {
    helpers.log.debug("Entering AdminActions.truststoreRow().");
    const row: any = {
      name: String(one.name || ''), kind: String(one.kind || ''),
      scope: String(one.scope || ''), readOnly: !!one.readOnly,
      description: String(one.description || ''),
      anchors: Number(one.anchors) || 0,
      intermediates: Number(one.intermediates) || 0,
      problem: String(one.problem || ''), usedBy: (usedBy || []).slice()
    };
    if (one.kind === 'named') {
      row.addedBy = String(one.addedBy || '');
    }
    // What it holds (#2149): certificates, a key set, or a SPIFFE bundle.
    if (one.storeKind) {
      row.storeKind = String(one.storeKind);
    }
    if (one.storeKind === 'jwks' && one.kind === 'named') {
      row.party = String(one.party || '');
      row.keys = Number(one.keys) || 0;
      row.jwksUri = String(one.jwksUri || '');
    }
    // SSH CA keys (#2151) and documents (#2152), counted; a setting's as
    // well as a store's.
    if (['ssh', 'cosign', 'sigstore-root', 'tuf-root']
          .indexOf(one.storeKind) >= 0) {
      row.keys = Number(one.keys) || 0;
    }
    if (one.kind === 'spiffe') {
      row.trustDomain = String(one.trustDomain || '');
      row.jwtKeys = Array.isArray(one.jwtKeys) ? one.jwtKeys.length :
        Number(one.jwtKeys) || 0;
    }
    helpers.log.debug("Leaving AdminActions.truststoreRow().");
    return row;
  }

  /**
   * One truststore with what it holds, as the `show` action and the System
   * truststore tab answer it. `withPem: false` leaves every certificate's PEM
   * out, which is what keeps node's own store (about 150 roots) a page and
   * not a bundle (rcbj, 2026-11-24); `common/truststores.ts`'s `store()` is
   * not changed for it.
   *
   * @param realmId - the realm
   * @param name - the truststore
   * @param options - `{ withPem }`, true where omitted
   * @returns the truststore, or null where the realm can name none so
   */
  truststoreShown(realmId: string, name: string, options?: any) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.truststoreShown(). " + name);
    // Lazily: a library this module is loaded long before.
    const truststores = require('../common/truststores');
    const withPem = !(options && options.withPem === false);
    const held = truststores.store(realmId, name);
    if (!held) {
      log.debug("Leaving AdminActions.truststoreShown(). None.");
      return null;
    }
    const out: any = AdminActions.truststoreRow(held,
      truststores.usedBy(realmId, name));
    out.certificates = (held.certificates || []).map(function (one) {
      return AdminActions.truststoreCertificate(one, withPem);
    });
    // A JWK's PUBLIC members only, the closed model's: a bundle's key may
    // carry members of its own, and none of them is a page's business.
    const JWK_MEMBERS = ['kty', 'use', 'kid', 'alg', 'crv', 'x', 'y', 'n',
                         'e', 'x5c', 'x5t', 'x5t#S256'];
    out.jwks = (Array.isArray(held.jwtKeys) ? held.jwtKeys : [])
      .map(function (key) {
        const jwk: any = { kty: String((key && key.kty) || '') };
        JWK_MEMBERS.forEach(function (name) {
          if (name !== 'kty' && key && key[name] !== undefined) {
            jwk[name] = name === 'x5c' ? [].concat(key[name]).map(String)
              : String(key[name]);
          }
        });
        return jwk;
      });
    log.debug("Leaving AdminActions.truststoreShown(). " +
              out.certificates.length + " certificate(s).");
    return out;
  }

  /**
   * Answers `/admin-api/truststores/:action` (#2118 phase 4): named
   * truststores and the use cases assigned them, on Protocols → PKI trust's
   * Truststores and Use cases tabs. Every refusal carries the engine's own
   * STS-PKI-03xx code (`common/truststores.ts`), recorded and never sent:
   * the answer is `{ ok: false, errors }`. Every write is an audit row
   * naming truststores, use cases and fingerprints, never certificate text.
   *
   * A SERVICE-WIDE USE CASE IS ASSIGNED FROM THE DEFAULT REALM ONLY. The
   * engine writes such an assignment in the default realm whichever realm is
   * ambient, because a handshake or an outbound dial has no realm in hand
   * (D2); a realm's own administrator is confined to the realm (#32), so
   * this layer refuses the write rather than let one realm change what every
   * other realm's dials trust.
   *
   * @param body - `{ action, name, description, certificates, fingerprint,
   *   useCase, truststores, withPem }`
   * @param context - `{ actor, via }`
   * @returns a promise of the answer
   */
  async namedTruststoresAction(body: IyaApi.AdminActionBody<
    '/admin-api/truststores'>, context) {
    const { log, auditLog } = this.deps;
    log.debug("Entering AdminActions.namedTruststoresAction().");
    const self = this;
    const asked: any = body || {};
    const action = String(asked.action || '');
    const actor = String((context || {}).actor || '');
    const via = String((context || {}).via || 'console');
    if (NAMED_TRUSTSTORE_ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AdminActions.namedTruststoresAction(). Unknown " +
                "action.");
      return this.refused('STS-ADMIN-0956', { ok: false, errors: [
        'Unknown action "' + action + '". The eight are: ' +
        NAMED_TRUSTSTORE_ACTIONS.join(', ') + '.'] });
    }
    // Lazily: libraries, loaded long after this module.
    const truststores = require('../common/truststores');
    const UseCases = require('../common/truststore_use_cases');
    const realmId = realms.currentId();
    const name = String(asked.name || '').trim();
    const record = function (summary: string, detail: any): void {
      log.debug("Entering record().");
      auditLog.audit({ action: 'admin.pki.truststore.change', actor: actor,
                       protocol: 'PKI', channel: 'http', target: realmId,
                       summary: summary + ' through the ' + via,
                       detail: Object.assign({ via: via }, detail) });
      log.debug("Leaving record().");
    };
    // The engine's refusal, `{ ok, code, why }`, as this API answers one:
    // the sentence sent, the code recorded.
    const refusal = function (result: any, fallback: string): any {
      log.debug("Entering refusal().");
      log.debug("Leaving refusal().");
      return self.refused(String((result && result.code) || '') ||
                          errorCodes.codeOf(result) || fallback,
                          { ok: false, errors: [String((result &&
                            result.why) || 'Nothing was changed.')] });
    };
    if (action === 'show') {
      const shown = this.truststoreShown(realmId, name, {
        withPem: !(asked.withPem === false ||
                   String(asked.withPem) === 'false') });
      if (!shown) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). show: " +
                  "none.");
        return this.refused('STS-PKI-0301', { ok: false, errors: [
          'This realm can name no truststore "' + name + '".'] });
      }
      log.debug("Leaving AdminActions.namedTruststoresAction(). show.");
      return { ok: true, truststore: shown };
    }
    // A key set may be sent as JSON text or as the object itself (#2149).
    const jwksText = function (value: any): string {
      log.debug("Entering jwksText().");
      log.debug("Leaving jwksText().");
      return value && typeof value === 'object' ? JSON.stringify(value) :
        String(value || '');
    };
    if (action === 'create') {
      const kind = String(asked.kind || 'x509');
      const made = truststores.create(realmId, {
        name: name, description: String(asked.description || ''),
        addedBy: actor, kind: kind, party: String(asked.party || ''),
        jwks: jwksText(asked.jwks), jwksUri: String(asked.jwksUri || ''),
        sshKeys: String(asked.sshKeys || ''),
        document: String(asked.document || '') });
      if (!made.ok) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). create " +
                  "refused.");
        return refusal(made, 'STS-ADMIN-0957');
      }
      record('The truststore ' + name + ' was created', Object.assign(
        { action: 'create', name: name, kind: kind },
        kind === 'jwks' ? { party: String(asked.party || ''),
                            jwksUri: String(asked.jwksUri || '') } : {}));
      log.debug("Leaving AdminActions.namedTruststoresAction(). created.");
      return { ok: true, name: name,
               message: 'The truststore "' + name + '" was created.' };
    }
    if (action === 'set-keys') {
      const set = truststores.setKeys(realmId, name, {
        jwks: jwksText(asked.jwks), jwksUri: String(asked.jwksUri || ''),
        sshKeys: String(asked.sshKeys || ''),
        document: String(asked.document || '') });
      if (!set.ok) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). set-keys " +
                  "refused.");
        return refusal(set, 'STS-ADMIN-0957');
      }
      // The kids and the jwks_uri, never the keys themselves.
      const kids = asked.jwksUri || asked.sshKeys || asked.document ? '' :
        truststores.keysOfText(
        jwksText(asked.jwks)).keys.map(function (one: any) {
        return String(one.kid || '');
      }).join(' ');
      record('The key set ' + name + ' was given new keys',
             { action: 'set-keys', name: name,
               jwksUri: String(asked.jwksUri || ''), kids: kids });
      log.debug("Leaving AdminActions.namedTruststoresAction(). keys set.");
      return { ok: true, name: name,
               message: 'The key set "' + name + '" was given new keys.' };
    }
    if (action === 'delete') {
      const gone = truststores.remove(realmId, name);
      if (!gone.ok) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). delete " +
                  "refused.");
        return refusal(gone, 'STS-ADMIN-0957');
      }
      record('The truststore ' + name + ' was deleted',
             { action: 'delete', name: name });
      log.debug("Leaving AdminActions.namedTruststoresAction(). deleted.");
      return { ok: true, name: name,
               message: 'The truststore "' + name + '" was deleted.' };
    }
    if (action === 'add') {
      const text = Array.isArray(asked.certificates)
        ? asked.certificates.map(String).join('\n')
        : String(asked.certificates || '');
      const result = await truststores.addCertificates(realmId, name, text,
                                                       { addedBy: actor });
      const refusals = (result.refused || []).map(function (one) {
        return String(one.why || '');
      });
      if (!result.added.length && !result.duplicates) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). add " +
                  "refused.");
        return this.refused(errorCodes.codeOf(result) ||
                            ((result.refused || [])[0] || {}).code ||
                            'STS-ADMIN-0957',
                            { ok: false, errors: refusals.length ? refusals :
                              ['Nothing was added.'] });
      }
      if (result.added.length) {
        // A detail value is a string of at most 200 characters
        // (`common/audit.js`), so three fingerprints fit whole and a longer
        // list is cut with its length named; `count` is always whole.
        record('The truststore ' + name + ' was given ' +
               result.added.length + ' certificate(s)', {
          action: 'add', name: name, count: result.added.length,
          fingerprints: result.added.map(function (one) {
            return String(one.fingerprint256 || '');
          }).join(' ')
        });
      }
      log.debug("Leaving AdminActions.namedTruststoresAction(). added.");
      return { ok: true, name: name,
               added: result.added.map(function (one) {
                 return AdminActions.truststoreCertificate(one, false);
               }),
               duplicates: result.duplicates,
               refused: (result.refused || []).map(function (one) {
                 return { subject: String(one.subject || ''),
                          why: String(one.why || '') };
               }),
               message: 'Added ' + result.added.length + ', ' +
                 result.duplicates + ' already held' +
                 (refusals.length ? '; refused: ' + refusals.join('; ') : '') +
                 '.' };
    }
    if (action === 'remove') {
      const fingerprint = String(asked.fingerprint || '')
        .replace(/[^0-9a-fA-F]/g, '').toUpperCase();
      const gone = truststores.removeCertificate(realmId, name, fingerprint);
      if (!gone.ok) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). remove " +
                  "refused.");
        return refusal(gone, 'STS-ADMIN-0957');
      }
      record('A certificate was removed from the truststore ' + name,
             { action: 'remove', name: name, fingerprint: fingerprint });
      log.debug("Leaving AdminActions.namedTruststoresAction(). removed.");
      return { ok: true, name: name, fingerprint: fingerprint,
               message: 'Removed from "' + name + '".' };
    }
    // assign and unassign.
    const useCase = String(asked.useCase || '').trim();
    const row = UseCases.get(useCase);
    if (!row || !UseCases.assignable(row)) {
      log.debug("Leaving AdminActions.namedTruststoresAction(). Not " +
                "assignable.");
      return refusal(truststores.assignmentProblem(useCase, ['system'],
                                                   realmId), 'STS-PKI-0303');
    }
    // #2148: an outbound use case may be overridden by a realm, for its own
    // dials; every other service-wide one is the default realm's.
    if (row.scope === 'service' && !UseCases.overridable(row) &&
        realmId !== realms.DEFAULT_ID) {
      log.debug("Leaving AdminActions.namedTruststoresAction(). A " +
                "service-wide use case from a realm.");
      return this.refused('STS-PKI-0302', { ok: false, errors: [
        '"' + useCase + '" is decided with no realm in hand and trusts the ' +
        'same truststores in every realm, so it is assigned from the ' +
        'default realm only.'] });
    }
    let list: string[] = [];
    if (action === 'assign') {
      list = (Array.isArray(asked.truststores) ? asked.truststores :
        String(asked.truststores || '').split(/[\s,]+/))
        .map(function (one) {
          return String(one || '').trim();
        }).filter(Boolean);
      if (!list.length) {
        log.debug("Leaving AdminActions.namedTruststoresAction(). An " +
                  "empty list.");
        return refusal(truststores.assignmentProblem(useCase, list, realmId),
                       'STS-PKI-0303');
      }
    }
    const done = truststores.assign(realmId, useCase, list);
    if (!done.ok) {
      log.debug("Leaving AdminActions.namedTruststoresAction(). " + action +
                " refused.");
      return refusal(done, 'STS-ADMIN-0957');
    }
    const now = truststores.namesFor(useCase, realmId).names;
    record(action === 'assign'
      ? 'The use case ' + useCase + ' was assigned ' + now.join(', ')
      : 'The use case ' + useCase + ' was returned to its default',
    { action: action, useCase: useCase, names: now.join(', ') });
    log.debug("Leaving AdminActions.namedTruststoresAction(). " + action +
              ".");
    return { ok: true, useCase: useCase, names: now,
             message: action === 'assign'
               ? '"' + useCase + '" now trusts ' + now.join(', ') + '.'
               : '"' + useCase + '" trusts its default again: ' +
                 now.join(', ') + '.' };
  }

  /**
   * Adds an anchor to the client-certificate truststore, or removes one; an add
   * is persisted where a store is installed, and the result says which.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`) and through which door (`via`)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  truststoreAction(body: IyaApi.AdminActionBody<
    '/admin-api/tls/trust'>, context) {
    const { log, numberWord, auditLog } = this.deps;
    log.debug("Entering AdminActions.truststoreAction(). action=" +
              String((body || {}).action));
    const asked = body || {};
    const action = String(asked.action || '');
    const actor = String((context || {}).actor || '');
    const via = String((context || {}).via || 'console');
    if (TRUSTSTORE_ACTIONS.indexOf(action) < 0) {
      // THE HOUSE SENTENCE, which `tests/protocol/sts_admin_api_operations.js`
      // and `tests/protocol/admin_api.js` both READ — see signalsAction() above
      // for what a different phrasing silently turns off.
      log.debug("Leaving AdminActions.truststoreAction(). Unknown action.");
      return this.refused('STS-ADMIN-0500',
                     { ok: false, errors: ['Unknown action "' + action + '". ' +
          'There are ' +
        numberWord(TRUSTSTORE_ACTIONS.length) + ': ' +
        TRUSTSTORE_ACTIONS.join(', ') + '.'] });
    }
    if (!truststore) {
      log.debug("Leaving AdminActions.truststoreAction(). Not installed.");
      return this.refused('STS-ADMIN-0501', { ok: false, errors: ['The ' +
        'client-certificate truststore is not installed in this process — ' +
        'tls/tls_server.js was not handed to the console — so there is ' +
        'nothing to change.'] });
    }

    if (action === 'add') {
      // A JSON caller may send the bundle as one string or as an array of PEM
      // blocks; a form sends one textarea. All three are one bundle.
      const raw = Array.isArray(asked.certificates)
        ? asked.certificates.join('\n') : String(asked.certificates || '');
      const before = truststore.list();
      // The actor rides along so the stored entry under ou=trustAnchors can say
      // who added it — the one fact about a durable anchor an operator reading
      // the directory months later cannot get from the certificate.
      const result = truststore.add(raw, { actor: actor });
      if (result.error && !result.added) {
        log.debug("Leaving AdminActions.truststoreAction(). add refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0568',
                            { ok: false, errors: [result.error],
                 anchors: result.total, duplicates: result.duplicates || 0 });
      }
      const after = truststore.list();
      const known: Record<string, any> = {};
      before.anchors.forEach(function (one) {
        known[one.fingerprint256] = true;
      });
      const added = after.anchors.filter(function (one) {
        return !known[one.fingerprint256];
      });
      auditLog.audit({ action: 'admin.truststore.change', actor: actor,
                       protocol: 'TLS', channel: 'http',
                       target: added.map(function (one) { return one.subject; })
                                    .join('; '),
                       summary: added.length + ' client-certificate trust ' +
                                'anchor(s) added through the ' + via,
                       detail: { action: 'add', via: via,
                                 fingerprints: added.map(function (one) {
                                   return one.fingerprint256;
                                 }),
                                 duplicates: result.duplicates || 0 } });
      log.debug("Leaving AdminActions.truststoreAction(). added=" +
                added.length);
      // PERSISTED ONLY IF EVERY ANCHOR THIS CALL ADDED WAS WRITTEN DOWN: a
      // store that took some and refused the rest (a full directory) must not
      // be reported as having kept them all.
      const addedPrints =
          added.map(function (one) { return one.fingerprint256; });
      const persisted = after.stored === true &&
                        after.anchors.filter(function (one) {
        return addedPrints.indexOf(one.fingerprint256) >= 0;
      }).every(function (one) { return one.persisted === true; });
      const note = [result.warning, result.error].filter(Boolean).join(' ');
      log.debug("Leaving AdminActions.truststoreAction().");
      return { ok: true, added: added.length,
               duplicates: result.duplicates || 0,
               anchors: after.anchors.length,
               addedAnchors: added.map(function (one) {
                 return { subject: one.subject,
                          fingerprint256: one.fingerprint256,
                          source: one.source };
               }),
               persisted: persisted,
               // A partial add — the truststore filled part-way — is still a
               // success for what went in, and the reason the rest did not is
               // carried rather than dropped. A same-subject collision is a
               // warning on the add, not an error (#1242).
               warning: note,
               message: added.length + ' anchor(s) added' +
                 (result.duplicates ? ', ' + result.duplicates +
                  ' already held' :
                  '') +
                 '. The next handshake on the main port and LDAPS 636 is ' +
                 'judged against ' + after.anchors.length + ' ' +
                 'anchor(s); connections already open keep the truststore ' +
                 'they were made under. ' + (persisted
                   ? 'Written to ou=trustAnchors in the directory, so it ' +
                     'survives a restart wherever the directory is persisted ' +
                     'and reaches every other process against the same store.'
                   : 'NOT PERSISTED — a runtime anchor is gone at the next ' +
                     'start; tls.trustAnchorsFile is the door for one that ' +
                     'must survive a restart.') +
                 (note ? ' ' + note : '') };
    }

    // remove
    const result = truststore.remove(String(asked.fingerprint || ''));
    if (result.error) {
      log.debug("Leaving AdminActions.truststoreAction(). remove refused.");
      return this.refused(this.innerCode(result) || 'STS-ADMIN-0569',
                          { ok: false, errors: [result.error],
                            anchors: result.total });
    }
    const gone = result.anchor || {};
    auditLog.audit({ action: 'admin.truststore.change', actor: actor,
                     protocol: 'TLS', channel: 'http', target: gone.subject,
                     summary: 'A client-certificate trust anchor was removed ' +
                              'through the ' + via,
                     detail: { action: 'remove', via: via,
                               fingerprint: gone.fingerprint256,
                               source: gone.source } });
    log.debug("Leaving AdminActions.truststoreAction(). removed.");
    return { ok: true, removed: 1, anchors: result.total,
             persisted: truststore.list().stored === true,
             removedAnchor: { subject: gone.subject,
                              fingerprint256: gone.fingerprint256,
                              source: gone.source },
             message: 'Removed ' + gone.subject + '. The next handshake no ' +
               'longer verifies a client certificate that chains only to it; ' +
               'connections already open keep the truststore they were made ' +
               'under. ' + (gone.source === 'file'
                 ? 'IT CAME FROM tls.trustAnchorsFile AND COMES BACK AT THE ' +
                   'NEXT START — take it out of that file to remove it for ' +
                   'good.'
                 : 'It was added at runtime, so nothing brings it back.') };
  }

  // ---------------------------------------------------------------------------
  // THE ACTIONS.
  //
  // Three handlers, one per page, and each is what BOTH the console form and
  // the management API call — with `action` taken from the URL there instead of
  // from a hidden input here. That is rule 7's arrangement, and it is what
  // makes an API operation most of the cost of a console control rather than a
  // second implementation of it.
  //
  // Each returns `{ ok, errors, message }` and DECIDES NOTHING ITSELF: the work
  // is in `spiffe_registry.js` and `spiffe_ca.js`, which the SPIRE Server API
  // also calls.
  // ---------------------------------------------------------------------------
  /**
   * Splits a comma-separated field into trimmed, non-empty values.
   *
   * @param value - the field
   * @returns the values
   */
  spiffeCommaList(value) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.spiffeCommaList().");
    log.debug("Leaving AdminActions.spiffeCommaList().");
    return String(value == null ? '' : value).split(',')
      .map(function (part) { return part.trim(); })
      .filter(Boolean);
  }

  /**
   * Builds the refusal for an unknown SPIFFE action.
   *
   * @param action - the action asked for
   * @param known - the actions there are
   * @returns `{ ok: false, errors }`
   */
  spiffeUnknownAction(action, known) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.spiffeUnknownAction().");
    log.debug("Leaving AdminActions.spiffeUnknownAction().");
    return this.refused('STS-ADMIN-0500',
                        { ok: false,
                          errors: ['Unknown action "' + String(action) + '". ' +
      'The actions here are: ' + known.join(', ') + '.'] });
  }

  /**
   * Creates, updates or deletes a registration entry, through
   * `spiffe_registry.ts`.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  spiffeEntriesAction(body: IyaApi.AdminActionBody<
    '/admin-api/spiffe/entries'>) {
    const { log, spiffeCa, spiffeRegistry, spiffeIdLib } = this.deps;
    log.debug("Entering AdminActions.spiffeEntriesAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    const trustDomain = spiffeCa.trustDomain();

    if (action === 'create') {
      const result = spiffeRegistry.createEntry({
        spiffeId: String(body.spiffeId || '').trim(),
        parentId: String(body.parentId || '').trim() ||
                  spiffeIdLib.serverId(trustDomain),
        selectors: this.spiffeCommaList(body.selectors)
          .map(spiffeRegistry.parseSelector).filter(Boolean),
        dnsNames: this.spiffeCommaList(body.dnsNames),
        federatesWith: this.spiffeCommaList(body.federatesWith),
        x509SvidTtl: parseInt(String(body.x509SvidTtl || '0'), 10) || 0,
        jwtSvidTtl: parseInt(String(body.jwtSvidTtl || '0'), 10) || 0,
        hint: String(body.hint || '').trim()
      }, 'console', trustDomain, '');
      log.debug("Leaving AdminActions.spiffeEntriesAction(). create " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeEntriesAction().");
        return this.refusedBy('STS-ADMIN-0570', result);
      }
      log.debug("Leaving AdminActions.spiffeEntriesAction().");
      return { ok: true, id: result.id, entry: result.entry,
               message: 'The entry is in the registry as ' + result.id +
                        '. The next FetchX509SVID will include an SVID ' +
                        'for ' + result.entry.spiffeId + ' — this service ' +
                        'hands every caller every identity, so the selectors ' +
                        'do not narrow that.' };
    }

    if (action === 'update') {
      const id = String(body.entry || '').trim();
      if (!id) {
        log.debug("Leaving AdminActions.spiffeEntriesAction(). No entry " +
                  "named.");
        return this.refused('STS-ADMIN-0571', { ok: false, errors: ['Which ' +
            'entry? Send `entry` with its id.'] });
      }
      const field = String(body.field || '').trim();
      if (spiffeRegistry.EDITABLE.indexOf(this.fieldToAttribute(field)) < 0) {
        log.debug("Leaving AdminActions.spiffeEntriesAction(). Not editable.");
        return this.refused('STS-ADMIN-0572',
                            { ok: false, errors: ['"' + field + '" ' +
          'is not a field this page may change. The editable ones are what ' +
          'the entry may DO: spiffeId, parentId, selectors, dnsNames, ' +
          'federatesWith, x509SvidTtl, jwtSvidTtl, hint, expiresAt, admin, ' +
          'downstream, storeSvid. The rest is what HAPPENED, and only ' +
          'ldapmodify reaches it.'] });
      }
      const raw = body.value === undefined ? '' : String(body.value);
      const changes: Record<string, any> = {};
      switch (field) {
        case 'selectors':
          changes.selectors = this.spiffeCommaList(raw)
            .map(spiffeRegistry.parseSelector).filter(Boolean);
          break;
        case 'dnsNames':
        case 'federatesWith':
          changes[field] = this.spiffeCommaList(raw);
          break;
        case 'x509SvidTtl':
        case 'jwtSvidTtl':
        case 'expiresAt':
          changes[field] = parseInt(raw, 10) || 0;
          break;
        case 'admin':
        case 'downstream':
        case 'storeSvid':
          changes[field] = /^(1|true|yes|on)$/i.test(raw.trim());
          break;
        default:
          changes[field] = raw.trim();
          break;
      }
      const result = spiffeRegistry.updateEntry(id, changes, trustDomain, '');
      log.debug("Leaving AdminActions.spiffeEntriesAction(). update " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeEntriesAction().");
        return this.refusedBy('STS-ADMIN-0570', result);
      }
      log.debug("Leaving AdminActions.spiffeEntriesAction().");
      return { ok: true, id: id, entry: result.entry,
               message: field + ' is set. The entry is now at revision ' +
                        result.entry.revisionNumber + ', and the change ' +
                        'applies to the NEXT SVID issued from it — nothing ' +
                        'caches this and nothing already issued changes.' };
    }

    if (action === 'delete') {
      const id = String(body.entry || '').trim();
      if (!id) {
        log.debug("Leaving AdminActions.spiffeEntriesAction(). No entry " +
                  "named.");
        return this.refused('STS-ADMIN-0571', { ok: false, errors: ['Which ' +
            'entry? Send `entry` with its id.'] });
      }
      const result = spiffeRegistry.deleteEntry(id, '');
      log.debug("Leaving AdminActions.spiffeEntriesAction(). delete " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeEntriesAction().");
        return this.refusedBy('STS-ADMIN-0570', result);
      }
      log.debug("Leaving AdminActions.spiffeEntriesAction().");
      return { ok: true, id: id,
               message: 'The entry is gone. Anything holding an SVID minted ' +
                        'from it keeps that SVID until it expires — SPIFFE ' +
                        'has no revocation.' };
    }

    log.debug("Leaving AdminActions.spiffeEntriesAction(). Unknown action.");
    return this.spiffeUnknownAction(action, SPIFFE_ENTRY_ACTIONS);
  }

  /**
   * Returns the directory attribute a registration entry form field names.
   *
   * @param field - the form field
   * @returns the attribute, or ''
   */
  fieldToAttribute(field) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.fieldToAttribute().");
    log.debug("Leaving AdminActions.fieldToAttribute().");
    return SPIFFE_FIELD_ATTRIBUTES[String(field)] || '';
  }

  /**
   * Bans, unbans or deletes an attested agent, or mints a join token.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - `{ via, actor }`: who asked, for the audit row (#695:
   *   all four acts were recorded with an empty actor, and a join token
   *   with the gRPC door's protocol and channel)
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  spiffeAgentsAction(body: IyaApi.AdminActionBody<
    '/admin-api/spiffe/agents'>, context?) {
    const { log, spiffeRegistry } = this.deps;
    log.debug("Entering AdminActions.spiffeAgentsAction(). action=" +
              (body.action || '(none)'));
    const ctx = context || {};
    const actor = String(ctx.actor || '');
    const action = String(body.action || '');
    const id = String(body.agent || '').trim();
    if (SPIFFE_AGENT_ID_ACTIONS.indexOf(action) >= 0 && !id) {
      log.debug("Leaving AdminActions.spiffeAgentsAction(). No agent named.");
      return this.refused('STS-ADMIN-0573', { ok: false,
                                              errors: ['Which agent? ' +
                                   'Send `agent` with its SPIFFE ID, which ' +
                                        'is under /spire/agent/.'] });
    }
    if (action === 'ban' || action === 'unban') {
      const result = spiffeRegistry.setAgentBanned(id, action === 'ban',
                                                  actor);
      log.debug("Leaving AdminActions.spiffeAgentsAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeAgentsAction().");
        return this.refusedBy('STS-ADMIN-0574', result);
      }
      log.debug("Leaving AdminActions.spiffeAgentsAction().");
      return { ok: true, id: id, agent: result.agent,
               message: action === 'ban'
                 ? 'That agent is banned: AttestAgent now refuses it with ' +
                   'PermissionDenied. Whatever SVID it already holds keeps ' +
                   'working until it expires.'
                 : 'That agent may attest again.' };
    }
    if (action === 'delete') {
      const result = spiffeRegistry.deleteAgent(id, actor);
      log.debug("Leaving AdminActions.spiffeAgentsAction(). delete " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeAgentsAction().");
        return this.refusedBy('STS-ADMIN-0574', result);
      }
      log.debug("Leaving AdminActions.spiffeAgentsAction().");
      return { ok: true, id: id,
               message: 'That agent is forgotten. It reappears the moment it ' +
                        'attests again, because attestation is not checked — ' +
                        'deleting is forgetting, not revoking. Ban it ' +
                        'instead if that is what you meant.' };
    }
    // A join token for a sidecar agent (#324). Written through the same
    // store CreateJoinToken writes, required here because there is no admin
    // SVID until a Workload API exists to fetch one from. The token is the
    // reply, once, and the alias is `agentId` — `agent` is the attested id
    // the three actions above name, and must not be read as the alias.
    if (action === 'join-token') {
      const rawTtl = body.ttl;
      const blank = rawTtl === undefined || rawTtl === null ||
                    String(rawTtl).trim() === '';
      const ttl = blank ? 0 : Number(rawTtl);
      // The upper bound keeps now + ttl inside the range a Date can hold
      // (ECMAScript dates run to 8.64e12 seconds past the epoch), so the ISO
      // expiry built below cannot throw RangeError on a fuzzed ttl such as
      // 1e308. It is the representable limit, not a policy ceiling, and it is
      // measured from now: 8.64e12 alone still overflowed once added to it.
      const latestTtl = 8640000000000 - Math.ceil(Date.now() / 1000);
      if (!blank && !(Number.isSafeInteger(ttl) && ttl > 0 &&
                      ttl <= latestTtl)) {
        log.debug("Leaving AdminActions.spiffeAgentsAction(). Bad ttl.");
        return this.refused('STS-ADMIN-0858', { ok: false,
          errors: ['ttl must be a whole positive number of seconds within ' +
                   'the representable range. Omit it to use ' +
                   'spiffe.joinTokenTtl.'] });
      }
      // Loaded here, at request time. This module is built at step 18 and
      // the SPIFFE family at step 23; a require at the top of the file
      // would build the join-token store before the family is registered.
      const spiffeApi = require('../spiffe/spiffe_api');
      const minted = spiffeApi.issueJoinToken({
        ttl: ttl,
        agentId: String(body.agentId || '').trim(),
        actor: actor,
        protocol: 'SPIFFE',
        channel: ctx.via === 'api' ? 'api' : 'console'
      });
      if (!minted.ok) {
        log.debug("Leaving AdminActions.spiffeAgentsAction(). Join token " +
                  "refused.");
        return this.refused(minted.errorCode, { ok: false,
                                                errors: [minted.message] });
      }
      const when = new Date(minted.expiresAt * 1000).toISOString();
      log.debug("Leaving AdminActions.spiffeAgentsAction(). Join token " +
                "minted.");
      return { ok: true, token: minted.token, expiresAt: minted.expiresAt,
               agentSpiffeId: minted.agentSpiffeId,
               message: 'Join token ' + minted.token + '. It is shown once ' +
                 'and is not recorded. It expires at ' + when + '. The ' +
                 'agent it attests will be ' + minted.agentSpiffeId +
                 '. Parent that agent\'s workload entries on it.' };
    }
    log.debug("Leaving AdminActions.spiffeAgentsAction(). Unknown action.");
    return this.spiffeUnknownAction(action, SPIFFE_AGENT_ACTIONS);
  }

  // ---------------------------------------------------------------------------
  // THE SPIFFE BROKER API'S BROKERS (#170): `/admin/spiffe/brokers` and
  // `POST /admin-api/spiffe/brokers/:action` (rule 7). `set` adds a broker
  // or replaces the reference types of one already listed; `remove` takes it
  // off. Both write `spiffe.brokers` in the current realm through
  // `config.setOverride()` — the one store, which the endpoint reads on every
  // call — and an entry that would not parse is refused before anything is
  // written (STS-SPIFFE-0141).
  // ---------------------------------------------------------------------------
  /**
   * Adds or replaces a SPIFFE Broker API broker in `spiffe.brokers`, or removes
   * one (#170).
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns `{ ok, errors, … }`; an unknown action is refused with the
   *   sentence naming every action
   */
  spiffeBrokersAction(body: IyaApi.AdminActionBody<
    '/admin-api/spiffe/brokers'>) {
    const { log, config, spiffeAuth } = this.deps;
    log.debug("Entering AdminActions.spiffeBrokersAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    if (SPIFFE_BROKER_ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AdminActions.spiffeBrokersAction(). Unknown.");
      return this.spiffeUnknownAction(action, SPIFFE_BROKER_ACTIONS);
    }
    const id = String(body.id || '').trim();
    const listed = spiffeAuth.brokers().filter(function (one) {
      return one.id !== id;
    });
    if (action === 'remove') {
      const before = spiffeAuth.brokers().length;
      const result = config.setOverride('spiffe.brokers',
                                        spiffeAuth.serializeBrokers(listed));
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeBrokersAction(). Not written.");
        return this.refusedBy('STS-SPIFFE-0141', result);
      }
      log.debug("Leaving AdminActions.spiffeBrokersAction(). remove.");
      return { ok: true, id: id,
               message: listed.length < before
                 ? id + ' is no longer a broker here: its next call to the ' +
                   'SPIFFE Broker API is refused PERMISSION_DENIED.'
                 : id + ' was not listed; nothing changed.' };
    }
    const types = (Array.isArray(body.referenceTypes)
      ? body.referenceTypes : this.spiffeCommaList(body.referenceTypes))
      .map(function (one) {
        return String(one).trim().toLowerCase();
      }).filter(Boolean);
    const parsed = spiffeAuth.parseBrokers(id + '=' + types.join(','))[0];
    if (!id || !parsed || parsed.problem) {
      log.debug("Leaving AdminActions.spiffeBrokersAction(). Invalid.");
      return this.refused('STS-SPIFFE-0141', { ok: false, errors: [
        (id || 'The broker') + ' cannot be a broker: ' +
        (parsed && parsed.problem ? parsed.problem
                                  : 'send `id`, a SPIFFE ID') + '.'] });
    }
    const result = config.setOverride('spiffe.brokers',
      spiffeAuth.serializeBrokers(listed.concat([parsed])));
    if (!result.ok) {
      log.debug("Leaving AdminActions.spiffeBrokersAction(). Not written.");
      return this.refusedBy('STS-SPIFFE-0141', result);
    }
    log.debug("Leaving AdminActions.spiffeBrokersAction(). set.");
    return { ok: true, id: parsed.id, referenceTypes: parsed.types,
             message: parsed.id + ' may call the SPIFFE Broker API with ' +
                      parsed.types.join(', ') + ' references, from its next ' +
                      'call.' };
  }

  // ---------------------------------------------------------------------------
  // THE ACTION FUNCTION. `/admin-api/federation/:action` calls exactly this,
  // with `action` off the URL instead of out of a hidden input — rule 7, and it
  // is what makes "every console control has an API operation" a property of
  // the code rather than a promise in a comment.
  //
  // It decides NOTHING itself. Every branch calls `federation.js`, which owns
  // the schema, the modes and the refusals — the same division
  // `applicationsAction()` keeps with `applications.js`. A validation written
  // here would be a second opinion about what a relationship may hold, and the
  // one an `ldapmodify` never saw.
  // ---------------------------------------------------------------------------
  //
  // **ASYNCHRONOUS SINCE #168**, for the three branches that issue a key: a
  // create (the relationship's encryption key is issued with it), `set` of
  // `fedEncryptionKeyType` (a key of the new type), and `rotate-key`.
  // Issuing is `pki.js`'s, and it awaits. Both callers take the promise.
  //
  // **A PARTNER'S SHARED SIGNALS ARE ACTS ON THE RELATIONSHIP SINCE #373**:
  // every `signals-*` action is handed to `ssf/ssf_transmitters.ts`, which
  // decides everything about it — the same division as above. A delete forgets
  // the relationship's stream there first, while the entry it reads still
  // exists.
  /**
   * Creates, changes, enables, disables or deletes a federation relationship,
   * rotates its encryption key, or acts on its partner's Shared Signals.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param ctx - `via`, `actor` and `base`, for a Shared Signals act's audit
   *   row and a push stream's address
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  async federationAction(body: IyaApi.AdminActionBody<
    '/admin-api/federation'>, ctx?) {
    const { log, federation, fedEncryption, loadSignals } = this.deps;
    log.debug("Entering AdminActions.federationAction(). action=" +
              (body.action || '(none)'));
    const action = String(body.action || '');
    const id = String(body.id || '').trim();
    const context = ctx || { via: 'console', actor: '', base: '' };

    // AN OPENID CONNECT PARTNER CHECKED (#930): its discovery document and
    // key set dialled and reported, nothing written. Required lazily, for
    // the reason the signals module is: it is loaded at 10c, long before
    // this, and requiring it here is a cache hit that moves no route.
    if (action === 'check-partner') {
      const record = federation.get(id);
      if (!record) {
        log.debug("Leaving AdminActions.federationAction(). No such " +
                  "relationship to check.");
        return this.refusedBy('STS-ADMIN-0575', {
          ok: false, errors: ['There is no relationship called "' + id +
                              '".'] });
      }
      const checked = await require('../federation/federation_sp')
        .checkPartner(record);
      log.debug("Leaving AdminActions.federationAction(). check-partner " +
                (checked.ok ? 'ok' : 'refused') + ".");
      if (!checked.ok) {
        return this.refusedBy(checked.errorCode || 'STS-FED-0209', {
          ok: false, errors: [String(checked.why || 'the check failed')] });
      }
      // `errorCode` is `checkPartner()`'s to this layer and never sent (#1355).
      const answer = Object.assign({ ok: true, errors: [] }, checked);
      delete answer.errorCode;
      return answer;
    }

    // THE PARTNER REGISTERED AGAIN (#930): an OpenID Connect relationship
    // with fedDiscovery and fedRegister on registers itself at the partner
    // now, whatever client it holds.
    if (action === 'register-partner') {
      const record = federation.get(id);
      if (!record) {
        log.debug("Leaving AdminActions.federationAction(). No such " +
                  "relationship to register.");
        return this.refusedBy('STS-ADMIN-0575', {
          ok: false, errors: ['There is no relationship called "' + id +
                              '".'] });
      }
      const done = await require('../federation/federation_sp')
        .registerPartner(String(context.base || ''), record);
      log.debug("Leaving AdminActions.federationAction(). register-partner " +
                (done.ok ? 'ok' : 'refused') + ".");
      if (!done.ok) {
        return this.refusedBy(done.errorCode || 'STS-FED-0212', {
          ok: false, errors: [String(done.why || 'the registration failed')] });
      }
      return { ok: true, errors: [], clientId: done.clientId,
               issuer: done.issuer };
    }

    if (action.indexOf('signals-') === 0) {
      const result = await loadSignals().act(body, context);
      log.debug("Leaving AdminActions.federationAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return result;
    }

    if (action === 'create') {
      const result = federation.create({
        fedId: id,
        fedRole: String(body.role || ''),
        fedProtocol: String(body.protocol || ''),
        fedName: String(body.name || ''),
        fedPeer: String(body.peer || ''),
        fedApplication: String(body.application || ''),
        // A consumer provider (#565): the profile the relationship is
        // made from.
        fedProvider: String(body.provider || '')
      });
      log.debug("Leaving AdminActions.federationAction(). create " +
                (result.ok ? 'ok' : 'refused') + ".");
      if (!result.ok) {
        log.debug("Leaving AdminActions.federationAction().");
        return this.refusedBy('STS-ADMIN-0575', result);
      }
      // A PROVIDER'S CLIENT CREDENTIALS IN THE SAME ACT (#565): the two
      // fields a provider issues and a profile cannot know, set through
      // update() like any other field — so the secret is sealed exactly as a
      // later `set` would seal it. A refusal of either leaves the
      // relationship registered and says which.
      const credentialNotes: string[] = [];
      if (String(body.provider || '')) {
        [['fedClientId', body.clientId], ['fedClientSecret', body.clientSecret]]
          .forEach(function (pair) {
            const value = String(pair[1] == null ? '' : pair[1]).trim();
            if (!value) {
              return;
            }
            const set = federation.update(id, { field: pair[0],
                                                value: value });
            if (!set.ok) {
              credentialNotes.push(pair[0] + ' was not set: ' +
                                   (set.errors || []).join(' '));
            }
          });
        result.relationship = federation.get(id) || result.relationship;
        result.readiness = federation.readinessOf(result.relationship);
        // The secret was given in this request and is not answered back.
        result.relationship = Object.assign({}, result.relationship);
        delete result.relationship.fedClientSecret;
      }
      // THE ENCRYPTION KEY A PARTNER ENCRYPTS TO (#168), for the three
      // protocols that have one. A key that could not be issued leaves the
      // relationship registered and says so; `rotate-key` issues one later.
      let keyNote = '';
      if (federation.encrypts(result.relationship)) {
        const keyed = await fedEncryption.rotate(id,
          'the encryption key was issued with the relationship');
        keyNote = keyed.ok
          ? ' Its encryption key, ' + keyed.kid + ', is issued: give the ' +
            'partner the certificate or JWKS on its page.'
          : ' ITS ENCRYPTION KEY WAS NOT ISSUED: ' +
            (keyed.errors || []).join(' ') + ' Use rotate-key once the ' +
            'cause is fixed.';
        result.relationship = federation.get(id) || result.relationship;
        result.readiness = federation.readinessOf(result.relationship);
      }
      log.debug("Leaving AdminActions.federationAction().");
      return Object.assign({}, result, {
        message: 'Registered, and DISABLED.' + keyNote +
          (credentialNotes.length ? ' ' + credentialNotes.join(' ') : '') +
          ' Set what it ' +
          'needs — ' +
          (result.readiness.missing.length
            ? result.readiness.missing.join(', ')
            : 'nothing is missing') +
          ' — and then enable it. A relationship does nothing at all until ' +
          'both are done.'
      });
    }

    if (!id) {
      log.debug("Leaving AdminActions.federationAction(). No relationship " +
                "named.");
      return this.refused('STS-ADMIN-0576', { ok: false, errors: ['Name the ' +
          'relationship by its id, in `id`.'] });
    }

    if (action === 'set' || action === 'add-value' || action ===
        'remove-value') {
      const result = federation.update(id, {
        field: String(body.field || ''),
        value: String(body.value == null ? '' : body.value),
        mode: action === 'remove-value' ? 'remove' : 'add',
        valueOfList: action !== 'set'
      });
      log.debug("Leaving AdminActions.federationAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      // A NEW KEY TYPE IS A NEW KEY (#168): the one held is of the old type,
      // so it is rotated out now and keeps its grace period like any other —
      // decrypting nothing under the new policy when it cannot do its key
      // management (RSA to EC), and still decrypting through the grace when
      // it can (an EC key on the other curve, #2660).
      if (result.ok && String(body.field || '') === 'fedEncryptionKeyType' &&
          federation.encrypts(result.relationship)) {
        const current = federation.currentEncryptionKeyOf(
          result.relationship);
        const policy = federation.encryptionPolicyOf(result.relationship);
        if (!current || current.keyType !== policy.keyType) {
          const keyed = await fedEncryption.rotate(id,
            'a key of the new type ' + policy.keyType + ' was issued');
          return this.refusedBy('STS-ADMIN-0575', keyed.ok
            ? Object.assign({}, result, {
                relationship: federation.get(id),
                readiness: federation.readinessOf(federation.get(id)),
                message: result.message + ' ' + keyed.message })
            : keyed);
        }
      }
      // A FAPI 1.0 ADVANCED RELATIONSHIP GETS ITS CLIENT CERTIFICATE NOW
      // (#931), so the administrator can register it at the partner before
      // the first sign-in. One that cannot be issued leaves the profile set
      // and says so; the renewal job and the first sign-in try again.
      if (result.ok && String(body.field || '') === 'fedFapi' &&
          fedClientCert.needed(result.relationship) &&
          !fedClientCert.currentOf(result.relationship)) {
        const made = await fedClientCert.issue(id,
          'a client certificate was issued when fedFapi became 1-advanced',
          'the federation action set fedFapi (console or /admin-api)');
        return this.refusedBy('STS-ADMIN-0575',
          Object.assign({}, result, {
            relationship: federation.get(id) || result.relationship,
            readiness: federation.readinessOf(federation.get(id) ||
                                              result.relationship),
            message: result.message + ' ' + (made.ok ? made.message
              : 'ITS TLS CLIENT CERTIFICATE WAS NOT ISSUED: ' +
                (made.errors || []).join(' ') + ' The scheduler job ' +
                'federation.client-certificate-renew and the first ' +
                'sign-in try again.') }));
      }
      return this.refusedBy('STS-ADMIN-0575', result);
    }

    // ROTATE THE ENCRYPTION KEY (#168) — the console's Rotate button and
    // `POST /admin-api/federation/rotate-key` (rule 7).
    if (action === 'rotate-key') {
      const result = await fedEncryption.rotate(id,
        'the encryption key was rotated by an administrator');
      log.debug("Leaving AdminActions.federationAction(). rotate-key " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0575', result.ok
        ? Object.assign({}, result, {
            relationship: federation.get(id),
            readiness: federation.readinessOf(federation.get(id)) })
        : result);
    }

    if (action === 'enable' || action === 'disable') {
      const result = federation.update(id, {
        field: 'fedEnabled', value: action === 'enable' ? 'TRUE' : 'FALSE'
      });
      log.debug("Leaving AdminActions.federationAction(). " + action + " " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0575', result);
    }

    if (action === 'delete') {
      // ITS SHARED SIGNALS FIRST (#373): the stream at the partner, and what
      // this realm minted for it, go while the entry still says where.
      const doomed = federation.get(id);
      if (doomed && doomed.fedRole === 'service-provider') {
        await loadSignals().forget(doomed, context);
      }
      const result = federation.remove(id);
      log.debug("Leaving AdminActions.federationAction(). delete " +
                (result.ok ? 'ok' : 'refused') + ".");
      return this.refusedBy('STS-ADMIN-0575', result);
    }

    log.debug("Leaving AdminActions.federationAction(). Unknown action.");
    // THE LIST IS BUILT, NOT WRITTEN: the Shared Signals acts are the
    // transmitter module's own table (#373), and the parity check reads this
    // sentence's count against what it names.
    // `check-partner` and `register-partner` (#930) are answered above
    // and were missing here, which hid them from the parity check.
    const known = ['create', 'set', 'add-value', 'remove-value', 'enable',
      'disable', 'rotate-key', 'check-partner', 'register-partner',
      'delete']
        .concat(loadSignals().ACTIONS || []);
    return this.refused('STS-ADMIN-0500', { ok: false,
             errors: ['Unknown action "' + action + '". The ' +
                           this.deps.numberWord(known.length) + ' are: ' +
                           known.join(', ') + '.'] });
  }

  /**
   * Rotates the realm's SPIFFE authorities, or sets or removes a federated
   * bundle.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  async spiffeAction(body: IyaApi.AdminActionBody<
    '/admin-api/spiffe'>) {
    const { log, auditLog, spiffeCa } = this.deps;
    log.debug("Entering AdminActions.spiffeAction(). action=" + (body.action ||
                                                                 '(none)'));
    const action = String(body.action || '');
    if (action === 'rotate') {
      const which = String(body.which || 'x509');
      const done = [];
      try {
        if (which === 'x509' || which === 'both') {
          const authority = await spiffeCa.rotateX509Authority();
          done.push('a new X.509 authority (' + authority.id + ')');
        }
        if (which === 'jwt' || which === 'both') {
          const authority = await spiffeCa.rotateJwtAuthority();
          done.push('a new JWT authority (kid ' + authority.id + ')');
        }
      } catch (e) {
        log.debug("Leaving AdminActions.spiffeAction(). Rotation failed.");
        return this.refused('STS-ADMIN-0577', { ok: false, errors: ['The ' +
            'authority could not be rotated: ' +
                                          e.message] });
      }
      if (!done.length) {
        log.debug("Leaving AdminActions.spiffeAction(). Nothing named.");
        return this.refused('STS-ADMIN-0578', { ok: false, errors: ['Rotate ' +
            'what? `which` is x509, jwt or both.'] });
      }
      auditLog.audit({ action: 'spiffe.bundle.change', actor: '',
                    protocol: 'SPIFFE',
                    channel: 'internal', target: spiffeCa.trustDomainId(),
                    summary: 'An authority was rotated from the console',
                    detail: { which: which, sequence: spiffeCa.sequence() } });
      log.debug("Leaving AdminActions.spiffeAction(). Rotated.");
      return { ok: true, message: 'Rotated: ' + done.join(' and ') + '. The ' +
        'previous authority is still published in the bundle, so SVIDs ' +
        'already issued go on verifying; the bundle sequence is now ' +
        spiffeCa.sequence() + '.' };
    }

    if (action === 'federation-set') {
      const name = String(body.trustDomain || '').trim().toLowerCase();
      if (!name) {
        log.debug("Leaving AdminActions.spiffeAction(). No trust domain.");
        return this.refused('STS-ADMIN-0579', { ok: false,
                                                errors: ['Which trust ' +
                                     'domain? Send `trustDomain` with its ' +
                                          'name — other.example, not ' +
                                          'spiffe://other.example.'] });
      }
      const result = spiffeCa.setFederatedBundle(name, body.document, {
        bundleEndpointUrl: String(body.bundleEndpointUrl || ''),
        bundleEndpointProfile: String(body.bundleEndpointProfile ||
                                      'https_web'),
        endpointSpiffeId: String(body.endpointSpiffeId || '')
      });
      if (!result.ok) {
        log.debug("Leaving AdminActions.spiffeAction(). Refused.");
        return this.refused(this.innerCode(result) || 'STS-ADMIN-0580',
                            { ok: false, errors: [result.reason] });
      }
      auditLog.audit({ action: 'spiffe.bundle.change', actor: '',
                    protocol: 'SPIFFE',
                    channel: 'internal', target: name,
                    summary: 'A federated bundle for ' + name + ' was set ' +
                             'from the console',
                    detail: { created: result.created } });
      log.debug("Leaving AdminActions.spiffeAction(). Federated bundle set.");
      return { ok: true, message: 'The bundle for ' + name + ' was ' +
        (result.created ? 'added' : 'replaced') + '. Any registration entry ' +
        'that federates with it will now hand it to its workloads. The ' +
        'endpoint URL is recorded and will not be fetched — see the note on ' +
        'this page.' };
    }

    if (action === 'federation-remove') {
      const name = String(body.trustDomain || '').trim().toLowerCase();
      const removed = spiffeCa.deleteFederatedBundle(name);
      if (!removed) {
        log.debug("Leaving AdminActions.spiffeAction(). Not held.");
        return this.refused('STS-ADMIN-0581', { ok: false, errors: ['This ' +
                                          'service holds no bundle for the ' +
                                          'trust domain ' + name + '.'] });
      }
      auditLog.audit({ action: 'spiffe.bundle.change', actor: '',
                    protocol: 'SPIFFE',
                    channel: 'internal', target: name,
                    summary: 'A federated bundle for ' + name + ' was ' +
                             'removed from the console', detail: {} });
      log.debug("Leaving AdminActions.spiffeAction(). Removed.");
      return { ok: true, message: 'The bundle for ' + name + ' is gone. Any ' +
        'entry that federates with it keeps the name and simply contributes ' +
        'no bundle, which is the same state as a relationship configured ' +
        'before its bundle arrives.' };
    }

    log.debug("Leaving AdminActions.spiffeAction(). Unknown action.");
    return this.spiffeUnknownAction(action, SPIFFE_ACTIONS);
  }

  // ---------------------------------------------------------------------------
  // RESET A PERSON'S PASSWORD AND HAND OVER THE KEYTAB DERIVED FROM IT (#59).
  //
  // THE ORDER IS THE ARGUMENT:
  //
  //   1. ASK THE REGISTER FIRST whether a keytab can be made for this person
  //      at all — a KDC in this realm, an entry, an account not disabled —
  //      so a refusal changes nothing. A password reset followed by "no
  //      keytab" would have taken somebody's password away for nothing.
  //   2. SET THE PASSWORD through `credentials.setPassword()`, the door every
  //      other one uses, so the realm's password policy applies to a typed
  //      one, the history is kept, and the observer derives the new keys at
  //      the next kvno. A generated one (`random`) is drawn against the same
  //      policy and NEVER SHOWN: the keytab is then the only credential that
  //      opens the account until somebody sets a password again. A passkey
  //      holder's recovery is noted here too, as `reset-password` notes it
  //      (#960), once that set has succeeded and before the keytab is asked
  //      for — so a keytab that then fails has still recorded the hold.
  //      Step 1's refusal is before any of this and notes nothing.
  //   3. What a reset does to the rest of the account, as `reset-password`
  //      does it: an outstanding reset link is spent (the administrator has
  //      just decided what the password is), they are signed out of
  //      everything, the act is audited and said over Shared Signals. **NOT
  //      a forced change**, because the person changing the password would
  //      kill the keytab this was for. **AND SINCE #2160 IT NO LONGER CLEARS
  //      ONE EITHER** (rcbj, 2026-11-24). It used to clear `pwdReset`
  //      because the KDC refuses a password flagged that way where passwords
  //      are verified (STS-KRB-0257, #1446), and a keytab is that password's
  //      keys, so the keytab would not have worked. But clearing it also
  //      turned a temporary password, typed or generated by an
  //      administrator, into a long-term one the administrator knows. So
  //      `pwdReset` is left as it stands. In product, a reset for somebody
  //      who still owes the change is REFUSED in step 1, before anything
  //      changes (STS-ADMIN-0969), because the keytab would not work: they
  //      change their password at the sign-in screen first. Development
  //      neither checks the flag at the KDC nor refuses here.
  //
  //      A typed password here is NOT made temporary, unlike `set-password`
  //      (#2160). The administrator holds the keytab anyway, and the keytab
  //      is the same password's keys. Forcing a change would only end the
  //      keytab.
  //   4. THE KEYTAB, from the password just set (`personKeytab()`), which
  //      waits for the derivation and checks it against what the KDC holds.
  //
  // A keytab refused AFTER step 2 is reported as exactly that — the password
  // WAS changed — rather than as a refusal that implies nothing happened.
  // ---------------------------------------------------------------------------
  private async resetPersonKeytab(asked, ctx) {
    const { log, credentials, auditLog, accountSignals, errorCodes,
            krb5PersonKeys } = this.deps;
    log.debug("Entering AdminActions.resetPersonKeytab().");
    const who = String(asked.username || asked.user || '').trim();
    const random = this.truthy(asked.random);
    const typed = typeof asked.password === 'string' ? asked.password : '';
    if (random === !!typed) {
      log.debug("Leaving AdminActions.resetPersonKeytab(). Neither or both.");
      return this.refused('STS-ADMIN-0802', { ok: false, errors: [
        'Either give the new password in `password`, or set `random` for a ' +
        'generated one that is never shown — one of the two, not both.'] });
    }
    const refused = krb5PersonKeys.personKeytabRefusal(who);
    if (refused) {
      log.debug("Leaving AdminActions.resetPersonKeytab(). The register " +
                "refused before anything changed.");
      return refused;
    }
    // A FORCED CHANGE STILL OWED (#2160): see step 3 above.
    if (mode.verifiesCredentials() &&
        credentials.passwordResetRequired(who)) {
      log.debug("Leaving AdminActions.resetPersonKeytab(). A password change " +
                "is owed first.");
      return this.refused('STS-ADMIN-0969', { ok: false, errors: [
        who + ' must change their password at their next sign-in, and the ' +
        'KDC refuses a password that must be changed, so a keytab made now ' +
        'would not work. A keytab reset no longer clears that. Ask them to ' +
        'sign in and choose their own password first, then make the keytab. ' +
        'Nothing was changed.'] });
    }
    const password = random ? credentials.generatePassword(who) : typed;
    // A typed password is screened against Pwned Passwords first (#62 P6).
    if (!random) {
      await require('../common/breached_passwords').screen(password);
    }
    const set = credentials.setPassword(who, password,
                                        random ? { generated: true } : {});
    if (!set.ok) {
      log.debug("Leaving AdminActions.resetPersonKeytab(). The password was " +
                "refused.");
      return this.refusedBy('STS-ADMIN-0802', set);
    }
    // Noted before the keytab is built (#960). A later failure still
    // reports `passwordSet`, and the hold is already on the entry. False
    // — no passkey, assurance `any`, or a write already logged — leaves
    // the reset as it was.
    credentials.noteRecovery(who, 'admin-password');
    credentials.consumePasswordReset(who);
    const signedOut = this.signOutEverywhere(who, ctx,
                                             'a password reset for a keytab');
    auditLog.record({ category: 'admin', action: 'admin.password.reset-keytab',
      actor: ctx.actor, target: who, outcome: 'success',
      summary: 'an administrator reset the password of ' + who + ' to make ' +
               'a Kerberos keytab',
      detail: { username: who, via: ctx.via, generated: random,
                sessionsEnded: signedOut.terminated } });
    accountSignals.credentialChanged({ username: who,
      credentialType: 'password', changeType: 'update', via: ctx.via,
      reasonAdmin: 'An administrator reset the password of ' + who +
                   ' to make a Kerberos keytab.',
      reasonUser: 'Your password was reset by an administrator.' });
    const made = await krb5PersonKeys.personKeytab(who, password, ctx);
    if (!made || !made.ok) {
      log.error(errorCodes.tag('STS-ADMIN-0803') + 'admin: the password of ' +
                who + ' was reset for a keytab and the keytab could not be ' +
                'made: ' + ((made && made.errors) || []).join(' '));
      log.debug("Leaving AdminActions.resetPersonKeytab(). No keytab.");
      return this.refused('STS-ADMIN-0803', { ok: false, passwordSet: true,
        errors: ['The password of ' + who + ' WAS reset' +
                 (random ? ' (to a generated one nobody was shown)' : '') +
                 ', and signed them out, but the keytab could not be made: ' +
                 (((made && made.errors) || []).join(' ') ||
                  'the register gave no reason') + ' Set a password again ' +
                 'to let them sign in with one.'] });
    }
    log.info('admin: the password of "' + who + '" was reset for a Kerberos ' +
             'keytab by ' + (ctx.actor || 'an unnamed caller') + ' (' +
             ctx.via + ').');
    log.debug("Leaving AdminActions.resetPersonKeytab(). kvno " + made.kvno +
              ".");
    return Object.assign({}, made, {
      passwordSet: true, generated: random, signedOut: signedOut,
      message: 'The password of ' + who + ' was reset' +
               (random ? ' to a GENERATED one that was not shown and ' +
                         'cannot be — the keytab is now the only thing that ' +
                         'signs them in, until a password is set again'
                       : ' to the one you typed') +
               ', they were signed out of everything, and they are not ' +
               'asked to change it (that would end the keytab). ' +
               made.message
    });
  }

  /**
   * Creates, rotates or deletes a service principal, clears or drops a person's
   * stored keys, or queues a krbtgt rotation.
   *
   * @param body - the parsed form or JSON body, whose `action` names the act
   * @param context - who is acting (`actor`) and through which door (`via`)
   * @returns a promise of `{ ok, errors, … }`; an unknown action is refused
   *   with the sentence naming every action
   */
  kerberosPrincipalsAction(body: IyaApi.AdminActionBody<
    '/admin-api/kerberos/principals'>, context) {
    const self = this;
    const { log, numberWord, realms, krb5PersonKeys } = this.deps;
    log.debug("Entering AdminActions.kerberosPrincipalsAction(). action=" +
              String((body || {}).action));
    const asked = body || {};
    const action = String(asked.action || '');
    const ctx = { actor: String((context || {}).actor || ''),
                  via: String((context || {}).via || 'console') };
    let result;
    switch (action) {
      case 'create-service':
        result = krb5PersonKeys.createServicePrincipal(asked.spn, ctx);
        break;
      case 'rotate-service':
        result = krb5PersonKeys.rotateServicePrincipal(asked.spn, ctx);
        break;
      case 'delete-service':
        result = krb5PersonKeys.deleteServicePrincipal(asked.spn, ctx);
        break;
      case 'clear-person-keys':
        result = krb5PersonKeys.clearPersonKeys(asked.username, ctx);
        break;
      case 'drop-previous-service-keys':
        result = krb5PersonKeys.dropPreviousServiceKeys(asked.spn, ctx);
        break;
      case 'drop-previous-person-keys':
        result = krb5PersonKeys.dropPreviousPersonKeys(asked.username, ctx);
        break;
      case 'rotate-krbtgt':
      case 'rotate-krbtgt-invalidate':
        result = this.deps.krbtgtRotation().requestRotation(realms.currentId(),
          { invalidate: action === 'rotate-krbtgt-invalidate',
            confirm: asked.confirm, requestedBy: ctx.actor, via: ctx.via,
            channel: ctx.via === 'api' ? 'api' : 'console' });
        break;
      case 'reset-person-keytab':
        // A PROMISE, and the one action here that answers one: both callers
        // resolve whatever this returns.
        log.debug("Leaving AdminActions.kerberosPrincipalsAction(). " +
                  "Asynchronous.");
        return this.resetPersonKeytab(asked, ctx).then(function (answer) {
          if (answer && answer.ok) {
            answer.trustRealm = realms.currentId();
          }
          return self.refusedBy('STS-ADMIN-0602', answer);
        });
      default:
        // THE HOUSE SENTENCE, which
        // `tests/protocol/sts_admin_api_operations.js`
        // and `tests/protocol/admin_api.js` both READ.
        log.debug("Leaving AdminActions.kerberosPrincipalsAction(). Unknown " +
                  "action.");
        return this.refused('STS-ADMIN-0602', { ok: false,
                                                errors: ['Unknown action "' +
          action + '". There are ' +
          numberWord(KERBEROS_PRINCIPAL_ACTIONS.length) +
          ': ' + KERBEROS_PRINCIPAL_ACTIONS.join(', ') + '.'] });
    }
    if (result && typeof result.then === 'function') {
      // A GUARDED DROP (#2503) answers once the store has decided its write,
      // so this answers a promise too; both callers resolve whatever this
      // returns, as for `reset-person-keytab`.
      log.debug("Leaving AdminActions.kerberosPrincipalsAction(). Decided " +
                "by the store.");
      return Promise.resolve(result).then(function (answer) {
        if (answer && answer.ok) {
          answer.trustRealm = realms.currentId();
        }
        return self.refusedBy('STS-ADMIN-0602', answer);
      });
    }
    if (result && result.ok) {
      result.trustRealm = realms.currentId();
    }
    log.debug("Leaving AdminActions.kerberosPrincipalsAction(). ok=" +
              !!(result && result.ok));
    return this.refusedBy('STS-ADMIN-0602', result);
  }

  // ---------------------------------------------------------------------------
  // THE KERBEROS TRUSTS, AS THE TRUSTS TAB POSTS THEM AND `POST
  // /admin-api/kerberos/trusts/{action}` CALLS THEM (#430 Phase 4).
  // ---------------------------------------------------------------------------
  // A form's fields into the library's input: `direction` and `keySource`
  // become the two key sides, the lists arrive as arrays or comma- and
  // line-separated text, and `forestTrustInfo` as JSON, an object, or the
  // two textareas' lines (`<sid> <dns name> <netbios name> [disabled]`, and
  // `<name> [disabled]`).
  private trustInput(asked, existing) {
    const { log } = this.deps;
    log.debug("Entering AdminActions.trustInput().");
    const list = function (value) {
      if (Array.isArray(value)) {
        return value.map(String);
      }
      return value === undefined || value === null ? undefined :
        String(value).split(/[,\n]/).map(function (one) {
          return one.trim();
        }).filter(Boolean);
    };
    const input: any = {};
    ['partnerRealm', 'netbiosName', 'partnerSid', 'type', 'partnerTrustRealm',
     'claimsTransformation'].forEach(function (name) {
      if (asked[name] !== undefined && asked[name] !== '') {
        input[name] = String(asked[name]).trim();
      }
    });
    ['attributes', 'suffixes', 'enctypes'].forEach(function (name) {
      const value = list(asked[name]);
      if (value !== undefined) {
        input[name] = value;
      }
    });
    // An attribute form ALWAYS posts its checkboxes, so none ticked is an
    // empty list; `attributesShown` says the form drew them.
    if (asked.attributesShown !== undefined && asked.attributes === undefined) {
      input.attributes = [];
    }
    if (asked.enabled !== undefined) {
      input.enabled = !(asked.enabled === false ||
                        String(asked.enabled) === 'false');
    }
    const ft = asked.forestTrustInfo !== undefined ? asked.forestTrustInfo :
      (asked.forestDomains !== undefined || asked.forestNames !== undefined
        ? { domains: String(asked.forestDomains || '').split('\n')
              .map(function (line) {
                return line.trim().split(/\s+/);
              }).filter(function (parts) {
                return parts[0];
              }).map(function (parts) {
                return { sid: parts[0], dnsName: parts[1] || '',
                         netbiosName: parts[2] || '',
                         sidEnabled: parts[3] !== 'disabled' };
              }),
            topLevelNames: String(asked.forestNames || '').split('\n')
              .map(function (line) {
                return line.trim().split(/\s+/);
              }).filter(function (parts) {
                return parts[0];
              }).map(function (parts) {
                return { name: parts[0], enabled: parts[1] !== 'disabled' };
              }) }
        : undefined);
    if (ft !== undefined) {
      const empty = ft && typeof ft === 'object' &&
        !(ft.domains || []).length && !(ft.topLevelNames || []).length;
      input.forestTrustInfo = ft === '' || empty ? null : ft;
    }
    // THE KEYS. A side the direction names and the record does not hold
    // takes the key source; a side it does not name is dropped; a side
    // already held is kept — its key changes through rotate-key.
    const direction = asked.direction === undefined ? undefined :
      String(asked.direction);
    const source = String(asked.keySource || (typeof asked.password ===
      'string' && asked.password ? 'password' : ''));
    // NO SOURCE IS A GENERATED KEY (#2618, rcbj's decision 2): it was
    // nothing, and a new trust with no key was refused STS-KRB-0221.
    const fresh = source === 'password'
      ? { password: String(asked.password || '') } : { generate: true };
    const wanted = direction === undefined
      ? (existing ? null : ['incoming', 'outgoing'])
      : (direction === 'inbound' ? ['incoming'] : direction === 'outbound' ?
         ['outgoing'] : ['incoming', 'outgoing']);
    if (wanted) {
      ['incoming', 'outgoing'].forEach(function (side) {
        const held = !!(existing && existing[side] && existing[side].held);
        if (wanted.indexOf(side) < 0) {
          if (held || !existing) {
            input[side] = null;
          }
        } else if (!held) {
          input[side] = fresh;
        }
      });
    }
    log.debug("Leaving AdminActions.trustInput().");
    return input;
  }

  /**
   * Adds, changes, enables, disables, rotates the keys of, removes or pairs
   * a Kerberos trust record of the realm the call is in.
   *
   * @param body - the parsed form or JSON body; `action` names the act,
   *   `partnerRealm` the record
   * @param context - who is acting (`actor`) and through which door (`via`)
   * @returns `{ ok, errors, trust, shown, … }`; never a key but a generated
   *   one, once, in `shown`
   */
  kerberosTrustsAction(body: IyaApi.AdminActionBody<
    '/admin-api/kerberos/trusts'>, context) {
    const { log, numberWord, realms, auditLog } = this.deps;
    const asked = body || {};
    const action = String(asked.action || '');
    log.debug("Entering AdminActions.kerberosTrustsAction(). action=" +
              action);
    const actor = String((context || {}).actor || '');
    const via = String((context || {}).via || 'console');
    if (KERBEROS_TRUST_ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AdminActions.kerberosTrustsAction(). Unknown " +
                "action.");
      return this.refused('STS-ADMIN-0859', { ok: false, errors: [
        'Unknown action "' + action + '". There are ' +
        numberWord(KERBEROS_TRUST_ACTIONS.length) + ': ' +
        KERBEROS_TRUST_ACTIONS.join(', ') + '.'] });
    }
    const trusts = this.deps.krb5Trusts();
    const partner = String(asked.partnerRealm || '').trim();
    const existing = partner ? trusts.get(partner) : null;
    if (action !== 'add' && !(action === 'pair' && asked.otherRealm) &&
        !existing) {
      log.debug("Leaving AdminActions.kerberosTrustsAction(). No record.");
      return this.refused('STS-ADMIN-0859', { ok: false, errors: [
        action + ' names a trust by partnerRealm, and this realm holds ' +
        (partner ? 'none with ' + partner : 'none unnamed') + '.'] });
    }
    let result;
    let detail = '';
    switch (action) {
      case 'add':
        result = trusts.add(this.trustInput(asked, null));
        detail = 'added a trust with ' + partner;
        break;
      case 'update': {
        const input = this.trustInput(asked, existing);
        delete input.partnerRealm;
        result = trusts.update(partner, input);
        detail = 'changed the trust with ' + partner;
        break;
      }
      case 'enable':
      case 'disable':
        result = trusts.setEnabled(partner, action === 'enable');
        detail = (action === 'enable' ? 'enabled' : 'disabled') +
                 ' the trust with ' + partner;
        break;
      case 'rotate-key': {
        const source = String(asked.keySource || (asked.password ? 'password' :
                                                  ''));
        result = trusts.rotateKey(partner, {
          side: asked.side, mirror: asked.mirror,
          password: source === 'password' ? String(asked.password || '') :
            undefined,
          generate: source === 'generate'
        });
        detail = 'rotated the ' +
          ((result && result.rotated) || []).join(' and ') +
          ' key(s) of the trust with ' + partner +
          (result && result.there ? ', on both realms' : '');
        break;
      }
      case 'remove':
        if (String(asked.confirm || '') !== partner) {
          log.debug("Leaving AdminActions.kerberosTrustsAction(). Not " +
                    "confirmed.");
          return this.refused('STS-ADMIN-0860', { ok: false, errors: [
            'Removing a trust takes its keys with it, so it is confirmed by ' +
            'typing the partner realm, ' + partner + ', into confirm.'] });
        }
        result = trusts.remove(partner);
        detail = 'removed the trust with ' + partner;
        break;
      default:
        // PAIR: the matching record on the other trust realm for a record
        // held here, or — with `otherRealm` — both records at once.
        if (asked.otherRealm) {
          const source = String(asked.keySource ||
            (asked.password ? 'password' : 'generate'));
          const input = this.trustInput(asked, null);
          result = trusts.pair(String(asked.otherRealm), {
            direction: asked.direction === 'inbound' ? 'incoming' :
              (asked.direction === 'outbound' ? 'outgoing' : 'both'),
            password: source === 'password' ? String(asked.password || '') :
              undefined,
            attributes: input.attributes, enctypes: input.enctypes,
            suffixes: input.suffixes,
            partnerSuffixes: this.trustInput({ suffixes:
              asked.partnerSuffixes }, null).suffixes
          });
          detail = 'paired this realm with trust realm ' + asked.otherRealm;
        } else {
          // Pair always gives both records new generated keys (#3440); a
          // source given here is passed on to be refused.
          result = trusts.mirror(partner, {
            keySource: asked.keySource, password: asked.password });
          detail = (result && result.created ? 'wrote' : 'gave new keys ' +
                    'to') + ' the record for this realm in trust realm ' +
                   (result && result.otherRealm || '') + ' and new keys to ' +
                   'this realm\'s, pairing the trust with ' + partner;
        }
        break;
    }
    if (!result || !result.ok) {
      const errors = ((result && result.errors) || []);
      const out = { ok: false, errors: errors.map(function (one) {
        return typeof one === 'string' ? one : String(one.message);
      }) };
      const code = errors.length && errors[0] && errors[0].code ?
        String(errors[0].code) : 'STS-ADMIN-0859';
      log.debug("Leaving AdminActions.kerberosTrustsAction(). Refused.");
      return this.refused(code, out);
    }
    // THE AUDIT ROW NAMES THE TRUST AND THE ACT, never a key or a password.
    auditLog.audit({ action: 'krb5.trust.' + action, actor: actor,
                     target: partner || String(asked.otherRealm || ''),
                     protocol: 'Kerberos', channel: 'http',
                     detail: detail + ' (via ' + via + ')' });
    log.debug("Leaving AdminActions.kerberosTrustsAction(). ok.");
    return Object.assign({ ok: true, trustRealm: realms.currentId(),
                           action: action }, result);
  }

  // ---------------------------------------------------------------------------
  // THE TWO KEY LISTS, AS FUNCTIONS. `/admin-api` asks which settings each of
  // these two pages owns, and the console answered with an inline lambda in its
  // own exports — `function () { return TOKEN_LIFETIME_KEYS.slice(); }` — which
  // is why they were invisible to an analysis that looks for named functions.
  // A COPY each time, because the caller gets the list and the table is this
  // file's.
  // ---------------------------------------------------------------------------
  /**
   * Returns a copy of `TOKEN_LIFETIME_KEYS`.
   *
   * @returns the keys
   */
  tokenLifetimeKeys() {
    const { log } = this.deps;
    log.debug("Entering AdminActions.tokenLifetimeKeys().");
    log.debug("Leaving AdminActions.tokenLifetimeKeys().");
    return TOKEN_LIFETIME_KEYS.slice();
  }

  /**
   * Returns a copy of `SAML_ASSERTION_KEYS`.
   *
   * @returns the keys
   */
  samlAssertionKeys() {
    const { log } = this.deps;
    log.debug("Entering AdminActions.samlAssertionKeys().");
    log.debug("Leaving AdminActions.samlAssertionKeys().");
    return SAML_ASSERTION_KEYS.slice();
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AdminActions>(
  'admin-core/admin_actions',
  () => new AdminActions(AdminActions.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * What the admin console and the management API both do: the action layer
 * behind every control on `/admin` and operation on `/admin-api` (rule 7).
 * @namespace
 */
export = {
  AdminActions: AdminActions,
  installInstance: (instance: AdminActions): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  tokenLifetimeKeys: slot.forward('tokenLifetimeKeys'),
  samlAssertionKeys: slot.forward('samlAssertionKeys'),
  // The seven the console forwards. See the header.
  setLogoutReader: slot.forward('setLogoutReader'),
  setDirectoryWriter: slot.forward('setDirectoryWriter'),
  setGroupWriter: slot.forward('setGroupWriter'),
  setSignalsReporter: slot.forward('setSignalsReporter'),
  setCaepReporter: slot.forward('setCaepReporter'),
  setRiscReporter: slot.forward('setRiscReporter'),
  setXacmlPages: slot.forward('setXacmlPages'),
  setTruststore: slot.forward('setTruststore'),
  TRUSTSTORE_ACTIONS: TRUSTSTORE_ACTIONS,
  truststoreAction: slot.forward('truststoreAction'),
  pkiTrustAction: slot.forward('pkiTrustAction'),
  PKI_TRUST_ACTIONS: PKI_TRUST_ACTIONS,
  NAMED_TRUSTSTORE_ACTIONS: NAMED_TRUSTSTORE_ACTIONS,
  namedTruststoresAction: slot.forward('namedTruststoresAction'),
  truststoreShown: slot.forward('truststoreShown'),
  KERBEROS_PRINCIPAL_ACTIONS: KERBEROS_PRINCIPAL_ACTIONS,
  kerberosPrincipalsAction: slot.forward('kerberosPrincipalsAction'),
  KERBEROS_TRUST_ACTIONS: KERBEROS_TRUST_ACTIONS,
  kerberosTrustsAction: slot.forward('kerberosTrustsAction'),
  // The thirty actions, the tables they dispatch on, and the pure helpers
  // they share with the pages that draw their buttons.
  FORM_FURNITURE: FORM_FURNITURE,
  jtiFrom: slot.forward('jtiFrom'),
  tokenAction: slot.forward('tokenAction'),
  sessionsAction: slot.forward('sessionsAction'),
  logoutAction: slot.forward('logoutAction'),
  PERMISSION_ACTIONS: PERMISSION_ACTIONS,
  permissionsAction: slot.forward('permissionsAction'),
  noXacml: slot.forward('noXacml'),
  xacmlAction: slot.forward('xacmlAction'),
  xacmlChangesStanding: slot.forward('xacmlChangesStanding'),
  USER_FIELD_PREFIX: USER_FIELD_PREFIX,
  userFieldsFrom: slot.forward('userFieldsFrom'),
  truthy: slot.forward('truthy'),
  USERS_ACTIONS: USERS_ACTIONS,
  usersAction: slot.forward('usersAction'),
  storedCertificatesOf: slot.forward('storedCertificatesOf'),
  applicationStoredCertificatesOf:
    slot.forward('applicationStoredCertificatesOf'),
  signingCertificatesOf: slot.forward('signingCertificatesOf'),
  tlsClientCertificatesOf: slot.forward('tlsClientCertificatesOf'),
  groupsAction: slot.forward('groupsAction'),
  FIELD_PREFIX: FIELD_PREFIX,
  applicationFieldsFrom: slot.forward('applicationFieldsFrom'),
  // The attributes an `update-fields` body writes, for the management API's
  // gate (#607): the owner rule is asked about every one of them.
  fieldsCoveredBy: slot.forward('fieldsCoveredBy'),
  APPLICATION_ACTIONS: APPLICATION_ACTIONS,
  applicationsAction: slot.forward('applicationsAction'),
  aloneForClientDocuments: slot.forward('aloneForClientDocuments'),
  asAction: slot.forward('asAction'),
  SAML2_SP_KIND: SAML2_SP_KIND,
  saml2Action: slot.forward('saml2Action'),
  wsfedAction: slot.forward('wsfedAction'),
  SAML11_RP_KIND: SAML11_RP_KIND,
  saml11Action: slot.forward('saml11Action'),
  MFA_ACTIONS: MFA_ACTIONS,
  mfaAction: slot.forward('mfaAction'),
  rbacAction: slot.forward('rbacAction'),
  CONSENT_ACTIONS: CONSENT_ACTIONS,
  consentAction: slot.forward('consentAction'),
  ROLE_ACTIONS: ROLE_ACTIONS,
  ROLE_MEMBER_KINDS: ROLE_MEMBER_KINDS,
  // #543: the roles namespace's routes and English, this module's part.
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  roleMemberKindOf: slot.forward('roleMemberKindOf'),
  rolesAction: slot.forward('rolesAction'),
  policiesAction: slot.forward('policiesAction'),
  policyTransferAction: slot.forward('policyTransferAction'),
  DEFAULT_CREDENTIAL: DEFAULT_CREDENTIAL,
  claimsAction: slot.forward('claimsAction'),
  sweepText: slot.forward('sweepText'),
  vcAction: slot.forward('vcAction'),
  vpConfigAction: slot.forward('vpConfigAction'),
  realmsAction: slot.forward('realmsAction'),
  configAction: slot.forward('configAction'),
  configKnows: slot.forward('configKnows'),
  configSettingFor: slot.forward('configSettingFor'),
  TOKEN_LIFETIME_KEYS: TOKEN_LIFETIME_KEYS,
  tokenLifetimesAction: slot.forward('tokenLifetimesAction'),
  SAML_ASSERTION_SETTINGS: SAML_ASSERTION_SETTINGS,
  SAML_ASSERTION_KEYS: SAML_ASSERTION_KEYS,
  samlAssertionRowFor: slot.forward('samlAssertionRowFor'),
  samlAssertionsAction: slot.forward('samlAssertionsAction'),
  SIGNALS_CONSOLE_ACTIONS: SIGNALS_CONSOLE_ACTIONS,
  signalsAction: slot.forward('signalsAction'),
  ssfAction: slot.forward('ssfAction'),
  caepAction: slot.forward('caepAction'),
  riscAction: slot.forward('riscAction'),
  spiffeCommaList: slot.forward('spiffeCommaList'),
  SPIFFE_ENTRY_ACTIONS: SPIFFE_ENTRY_ACTIONS,
  SPIFFE_AGENT_ACTIONS: SPIFFE_AGENT_ACTIONS,
  spiffeUnknownAction: slot.forward('spiffeUnknownAction'),
  spiffeBrokersAction: slot.forward('spiffeBrokersAction'),
  spiffeEntriesAction: slot.forward('spiffeEntriesAction'),
  SPIFFE_FIELD_ATTRIBUTES: SPIFFE_FIELD_ATTRIBUTES,
  fieldToAttribute: slot.forward('fieldToAttribute'),
  spiffeAgentsAction: slot.forward('spiffeAgentsAction'),
  spiffeAction: slot.forward('spiffeAction'),
  SPIFFE_ACTIONS: SPIFFE_ACTIONS,
  federationAction: slot.forward('federationAction')
};
