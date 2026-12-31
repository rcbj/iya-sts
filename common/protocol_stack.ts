// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: protocol_stack.ts
//
// ---------------------------------------------------------------------------
// THE REQUIRE ORDER AND THE ROUTE ORDER, IN ONE PLACE — THE COMPOSITION ROOT.
//
// Rule 1 in the root CLAUDE.md used to say that requiring a module registers
// its endpoints, so the require order in this file WAS the route order.
// **Since #50's R1 (2026-09-16) a converted module registers NOTHING when it is
// required**: it exports `registerRoutes(app)`, and this file calls each one,
// at the point in the sequence where requiring that module used to register
// its routes. The route order is therefore the order of the `register()` calls
// below, and the modules still written in JavaScript (`krb5_kdc`,
// `krb5_service`, `spnego`, `tls_server`, `ldap_server`) still register when
// they are required, at the require that loads them. The two sequences
// are interleaved exactly as they ran before, and the router's layer list was
// compared before and after the change and is identical.
//
// That sequence lived in `server.js` until 2026-09-07 and it moved here for one
// reason: it now has TWO readers.
//
// `server.js` is the front process — it loads this, then binds the sockets.
// `common/request_worker.ts` is a worker — it loads THIS SAME FILE and binds
// none of them. **A second copy of the order would be a second answer to
// "which handler wins",** and the two processes would disagree about it in
// exactly the cases that are hardest to see: a route registered before a
// middleware in one and after it in the other.
//
// So there is one copy, and it is this. Every constraint on the order is
// argued where the module lives; the table in common/CLAUDE.md (*The require
// order, row by row*) is the index.
//
// ---------------------------------------------------------------------------
// WHAT THIS FILE DOES NOT DO IS BIND ANYTHING.
//
// Five of these modules own listeners — the two Kerberos ones, the LDAP
// directory, SPIFFE (its per-realm gRPC sockets) and the embedded debugger —
// and so does `pki/pki_service` (the plain-HTTP revocation listener), which
// `server.js` requires for itself. Loading them registers their HTTP views
// (at the require for the JavaScript ones, by `register()` below for the
// converted ones, on its own app for the debugger) and NOTHING ELSE;
// `listen()` is called by `server.js` and by nothing here. That separation
// already existed and is what makes a worker possible at all: a worker loads
// every route and owns no port, so N of them can run beside one front
// process without a single conflict.
//
// Those five are returned rather than merely required, because `server.js`
// needs the handles to start and to report them — and so is `tls/tls_server`,
// which owned the 8443/9443 listeners until they were deleted on 2026-09-16
// and binds nothing now: `server.js` still reads the certificate and the
// client truststore it presents on the main port, and still calls its no-op
// `listen()`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// A CLASS, AS THE TYPESCRIPT CONVERSION ASKS (#50): `ProtocolStack.load(app)`
// is the sequence. The one instance is built and loaded when this module is
// required, which is what `server.js`, `common/request_worker.ts` and the
// tests that load the whole stack rely on; that is TRANSITIONAL until the
// composition root also constructs the modules (#50's R2).
// ---------------------------------------------------------------------------

import appModule = require('./app');
import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');

// A module whose routes this root registers.
interface RouteModule {
  registerRoutes(app: any): void;
}

// A module whose instance this root builds (#50, R2): it takes the instance
// through `installInstance()` and answers where its instance came from.
// (Not `install`: three modules already export an `install` of their own.)
interface InstalledModule {
  installInstance(instance: object): void;
  instanceOrigin(): string;
}

// What `load()` hands back: the six modules `server.js` needs to start and
// report their listeners.
interface StackSockets {
  krb5: any;
  tlsServer: any;
  ldapServer: any;
  spiffeServer: any;
  debuggerServer: any;
}

/**
 * The composition root: requires every module in the require order, builds
 * the instances of the modules on #50's R2 pattern, and registers each
 * converted module's routes in the route order.
 */
class ProtocolStack {
  private registered: string[] = [];
  private installed: Array<{ what: string; mod: InstalledModule }> = [];

  // One module's routes, now, on `app`. `what` is its path, for the log and
  // for `registeredModules()`.
  private register(app: any, mod: RouteModule, what: string): void {
    helpers.log.debug("Entering ProtocolStack.register(). " + what);
    mod.registerRoutes(app);
    this.registered.push(what);
    helpers.log.debug("Leaving ProtocolStack.register().");
  }

  // One module's instance, built here and handed to it (#50, R2). The module
  // refuses if it already has one, which is what catches a module used before
  // the root reached it.
  private install(what: string, mod: InstalledModule,
                  instance: object): void {
    helpers.log.debug("Entering ProtocolStack.install(). " + what);
    mod.installInstance(instance);
    this.installed.push({ what: what, mod: mod });
    helpers.log.debug("Leaving ProtocolStack.install().");
  }

  // Every module this root builds, and where its instance came from now.
  // After `load()` each must say `root`: a `default` means something in the
  // service built its own, which R2 exists to rule out.
  /**
   * Lists every module this root builds and where its instance came from now.
   *
   * After `load()` each should say `root`; `default` means something in the
   * service built its own.
   * @returns one row per built module: its path and its instance's origin
   */
  instanceOrigins(): Array<{ what: string; origin: string }> {
    helpers.log.debug("Entering ProtocolStack.instanceOrigins().");
    const out = this.installed.map(function (row) {
      return { what: row.what, origin: row.mod.instanceOrigin() };
    });
    helpers.log.debug("Leaving ProtocolStack.instanceOrigins().");
    return out;
  }

  // ---------------------------------------------------------------------
  // BUILD ONE MODULE'S INSTANCE (#50, R2). Called right after the require
  // step that loaded the module, in the order the modules FINISHED loading,
  // so everything a module depends on is installed before it is — the order
  // was recorded from the running service (`build()` lines below) and the
  // `wire` step each module moved its load-time work into runs in that
  // order. A module that does not export `installInstance()` is not on R2's
  // pattern
  // yet and is skipped (TRANSITIONAL, for the rollout).
  // ---------------------------------------------------------------------
  private build(what: string, mod: any, className: string): void {
    helpers.log.debug("Entering ProtocolStack.build(). " + what);
    if (!mod || typeof mod.installInstance !== 'function' ||
        typeof mod.instanceOrigin !== 'function') {
      helpers.log.debug("Leaving ProtocolStack.build(). Not on R2's " +
                        "pattern yet.");
      return;
    }
    const Cls = mod[className];
    this.install(what, mod, new Cls(Cls.defaultDeps()));
    helpers.log.debug("Leaving ProtocolStack.build().");
  }

  // Refuses a stack in which any module this root builds holds an instance it
  // did not build.
  private checkOrigins(): void {
    helpers.log.debug("Entering ProtocolStack.checkOrigins().");
    const wrong = this.instanceOrigins().filter(function (row) {
      return row.origin !== 'root';
    });
    if (wrong.length) {
      helpers.log.debug("Leaving ProtocolStack.checkOrigins(). " +
                        wrong.length + " wrong.");
      throw new Error('the composition root did not build every instance: ' +
                      wrong.map(function (row) {
                        return row.what + ' (' + row.origin + ')';
                      }).join(', '));
    }
    // A slot that fails open when nothing fills it: `isRevoked()` would
    // accept a revoked grant's tokens, and say nothing.
    if (!require('./admin_stats').hasEndedGrantCheck()) {
      helpers.log.debug("Leaving ProtocolStack.checkOrigins(). A slot.");
      throw new Error('nothing answers whether a token\'s OAuth grant was ' +
                      'revoked: oauth-oidc/grant_management.ts did not fill ' +
                      'admin_stats.js\'s setEndedGrantCheck()');
    }
    // The same for the tokens of the sessions "End every session" ended.
    if (!require('./admin_stats').hasEndedSessionCheck()) {
      helpers.log.debug("Leaving ProtocolStack.checkOrigins(). A slot.");
      throw new Error('nothing answers whether a token\'s session was ended ' +
                      'with every other: authn/authn.ts did not fill ' +
                      'admin_stats.js\'s setEndedSessionCheck()');
    }
    // And whether a token's client's tokens ended (#3426): unfilled, every
    // resource server refuses in product and none asks in development.
    if (!require('../oauth-oidc/dpop').hasEndedCheck()) {
      helpers.log.debug("Leaving ProtocolStack.checkOrigins(). A slot.");
      throw new Error('nothing answers whether a token\'s client\'s tokens ' +
                      'ended: oauth-oidc/oauth2.ts did not fill dpop.ts\'s ' +
                      'setEndedCheck()');
    }
    helpers.log.debug("Leaving ProtocolStack.checkOrigins().");
  }

  // The modules whose routes this root registered, in order.
  /**
   * Lists the modules whose routes this root registered, in order.
   *
   * @returns a copy of the list of module paths
   */
  registeredModules(): string[] {
    helpers.log.debug("Entering ProtocolStack.registeredModules().");
    helpers.log.debug("Leaving ProtocolStack.registeredModules().");
    return this.registered.slice();
  }

  /**
   * Requires, builds and registers the whole protocol stack against `app`.
   *
   * Starts no listener; the socket owners are returned for `server.js` to
   * start from `listen()`.
   * @param app - the shared express app from `common/app`
   * @returns the six socket-owning modules: the KDC, the Kerberos service, the
   *   TLS server, the LDAP server, the SPIFFE server and the debugger server
   * @throws an Error when a module this root builds holds an instance it did
   *   not build
   */
  load(app: any): StackSockets {
    helpers.log.debug("Entering ProtocolStack.load().");
    // Every module loaded from here on waits for `installInstance()` instead of
    // building its own instance at the end of its load (#50, R2).
    InstanceSlot.deferToRoot();
    // EVERY TLS CLIENT IN THE PROCESS (#201): RFC 9525's host check and the
    // path rules under every connection that takes node's default check —
    // `common/outbound_tls.ts` argues it. First, so nothing below dials out
    // before it. A library; it registers nothing.
    require('./outbound_tls').installProcessWide();
    // Which LDAP attributes the four claim sets carry. A LIBRARY — it registers
    // no route, so this line adds nothing to /admin/sts-metadata and its
    // position in the route order is not a position at all. It is required
    // HERE, ahead of the modules that issue, because requiring it is what fills
    // admin_stats.js's attribute-resolver slot, and an empty slot means tokens
    // issued without their configured attributes. admin.js requires it too,
    // which would be enough today by accident; this line is what makes it true
    // on purpose, and what keeps it true for a process that loads the protocol
    // modules without the console.
    require('./claim_attributes');
    this.build('oid4vc/vc_claims', require('../oid4vc/vc_claims'), 'VcClaims');
    this.build('common/claim_attributes', require('./claim_attributes'),
               'ClaimAttributes');

    // The groups claim: for anybody who is a member of a group in the embedded
    // directory, a claim naming those groups in every access token, ID Token
    // and both SAML assertions. A LIBRARY too, required HERE for exactly the
    // reason the line above is: requiring it is what fills admin_stats.js's
    // group-resolver slot, and an empty slot means tokens issued without the
    // claim with nothing looking wrong. It must come before the modules that
    // issue; the directory it reads arrives later, through its own slot, and
    // until then it simply reports that no directory is loaded.
    require('./group_claims');
    this.build('common/group_claims', require('./group_claims'), 'GroupClaims');

    // The front door: GET / and the one image on it. It is first among the
    // modules that register routes, and the position is a preference rather
    // than a dependency — it requires nothing but the app, registers two EXACT
    // paths that nothing else here could shadow, and being first is what puts
    // the page a person meets first at the top of the list on
    // /admin/sts-metadata. Before this module existed the root of this service
    // was an unrouted path, so the answer to the one URL somebody types first
    // was Express's `Cannot GET /`.
    require('../home/home');
    this.build('home/home', require('../home/home'), 'Home');
    this.register(app, require('../home/home'), 'home/home');

    // THE PUBLIC SURFACES' SHARED FILES (#570): the card and the locale
    // catalogs under `/web`, answered on every listener. No constraint: it
    // requires only libraries (`i18n`, `version`, `shell_document`) and its
    // paths collide with nothing; beside the front door, the first surface
    // that will draw with them (#579).
    require('./public_assets');
    this.build('common/public_assets', require('./public_assets'),
               'PublicAssets');
    this.register(app, require('./public_assets'), 'common/public_assets');
    // 6a-csp. THE CSP REPORT ENDPOINT (#2164): `POST /web/csp-report`, where
    // every page's policy reports a violation. Beside the other `/web` paths,
    // whose reason it shares: a library (its forward reaches
    // `federation_http` lazily) whose one path collides with nothing. Its
    // body is read by `app.js`'s intake, above the parsers, so where it is
    // registered decides nothing else.
    this.build('common/csp_reports', require('./csp_reports'), 'CspReports');
    this.register(app, require('./csp_reports'), 'common/csp_reports');
    // A REALM'S SIGN-IN APPEARANCE (#717): `/web/theme.css`,
    // `/web/branding/logo` and `/web/branding/preview`, beside the card
    // they style.
    // A library of `config`, `realms`, `crypto` and `shell_document`; its
    // paths collide with nothing, and requiring it adds the write rules that
    // hold its colours to WCAG 2.2 AA before any setting is restored.
    this.register(app, require('./branding'), 'common/branding');
    // `/web/photo/{id}` (#719), the logo's reason: a library whose one path is
    // under `/web`, reaching the directory lazily.
    this.register(app, require('./profile_photo'), 'common/profile_photo');

    // The authentication service: the sign-in screen every protocol here sends
    // a person to, and the session store it fills. FIRST of the modules that
    // use it, because this order is the route order on the /admin/sts-metadata
    // page and the thing that authenticates should be listed before the
    // protocols that lean on it.
    require('../authn/authn');
    this.build('common/totp', require('./totp'), 'Totp');
    // #1955 P4: counter-based codes (RFC 4226), `totp`'s sibling: a library
    // over `totp`'s base32 and the authentication policy's `hotp` row.
    this.build('common/hotp', require('./hotp'), 'Hotp');
    // #1955 P5: YubiKey OTP, a library over crypto.js. The inventory and
    // the YK-VAL route are registered later, once the hardware-token
    // register and the scheduler exist.
    this.build('common/yubiotp', require('./yubiotp'), 'YubiOtp');
    this.build('common/backup_codes', require('./backup_codes'), 'BackupCodes');
    // #101: app passwords, which `credentials.ts` keeps on the entry.
    this.build('common/app_passwords', require('./app_passwords'),
               'AppPasswords');
    this.build('common/password_policy', require('./password_policy'),
               'PasswordPolicy');
    // #64: the authentication policy — which mechanisms are first and second
    // factors. A library over the directory slot, like the password policy.
    this.build('common/authn_policy', require('./authn_policy'),
               'AuthnPolicy');
    // #221: the service-account policy (the third kind on Directory →
    // Policies) and the service accounts it governs — person entries with a
    // flag. Two libraries over the directory slot, like the policies above;
    // `credentials` below asks both.
    this.build('common/service_account_policy',
               require('./service_account_policy'), 'ServiceAccountPolicy');
    this.build('common/service_accounts', require('./service_accounts'),
               'ServiceAccounts');
    // #527: the passkey policy, the fourth kind — a library over the
    // directory slot like the three above, built before the WebAuthn policy
    // that asks it.
    this.build('common/passkey_policy', require('./passkey_policy'),
               'PasskeyPolicy');
    // #539: the catalogs, a leaf, and the locale policy, the fifth kind — a
    // library over the directory slot like the four above, which asks the
    // catalogs whether a tag is answered.
    this.build('common/i18n', require('./i18n'), 'I18n');
    this.build('common/locale_policy', require('./locale_policy'),
               'LocalePolicy');
    // #1096: the post-login activity policy, the seventh kind — a library
    // over the directory slot like the five above.
    this.build('common/post_login_policy', require('./post_login_policy'),
               'PostLoginPolicy');
    this.build('authn/webauthn_policy', require('../authn/webauthn_policy'),
               'WebauthnPolicy');
    // #105: a registration's attestation statement, verified. A library
    // (rule 3), asked by both ceremony doors — the sign-in screen and
    // `credentials.confirmKeyEnrolment()` — after `webauthn.js`'s own checks.
    this.build('authn/webauthn_attestation',
               require('../authn/webauthn_attestation'),
               'WebauthnAttestation');
    // #943: the audit rows every WebAuthn ceremony leaves. A library (rule
    // 3) over the audit log, asked by both ceremony doors and by
    // `credentials.confirmKeyEnrolment()`, so built before it.
    this.build('authn/webauthn_ceremonies',
               require('../authn/webauthn_ceremonies'),
               'WebauthnCeremonies');
    this.build('common/credentials', require('./credentials'), 'Credentials');
    // #1096: who is due a post-login activity — over the credential store,
    // the WebAuthn policy and the post-login policy, so after all three.
    this.build('common/post_login', require('./post_login'), 'PostLogin');
    this.build('common/account_state', require('./account_state'),
               'AccountState');
    // #130: the device register (ou=devices), a library over the directory
    // hooks `credentials.ts` carries; Native SSO mints its devices.
    this.build('common/devices', require('./devices'), 'Devices');
    // #3028: the agent register (ou=agents). A library over the directory
    // hooks credentials.ts carries. It registers nothing, changes no
    // token, and is not a person, a client, a service account or a device.
    this.build('common/agents', require('./agents'), 'Agents');
    // Their hosts, the holds and the workload-evidence links (#3028).
    // Required here and not where a request first asks: a store that
    // is not declared when persistence starts is not restored, so every
    // hold placed before a restart would be gone after it.
    require('./agent_hosts');
    require('./agent_holds');
    require('./agent_notices');
    // What waits for a person, as their portal was told (#3322).
    require('./attention');
    require('./agent_evidence_mail');
    // Why an agent was permitted or refused, for the same reason.
    require('../xacml/agent_explanations').registerJobs();
    // Their reviews and their pause rules.
    require('./agent_watch').registerJobs();
    // Their execution sessions, what each exchange is bound to and what
    // happened in each session, for the same reason.
    require('./agent_sessions');
    require('./agent_projection');
    require('./agent_correlation');
    // The transactions agents ask a person to approve, for the same reason.
    require('./agent_approvals');
    // And its standing approvals: a store declared at the first use is
    // not restored at the start, and hears no other node before that.
    require('./agent_standing');
    // And the signed accountability record, for the same reason: a process
    // that had not read it yet said that nobody had signed.
    require('./agent_accountability');
    // What is known of their risk, and which are marked as compromised.
    require('../risk/agent_facts');
    // #1955 P1: the hardware token register, the device register's sibling
    // (its header says why it is not one of its entries). A library (rule
    // 3) over a store of its own; `credentials.addKey()` reaches it at the
    // write, so it is built beside the credential store, and everything it
    // calls back (credentials, enrolment, SSF, logout) is reached at the
    // moment of use.
    // #2051: a person's hardware, OATH and YubiKey OTP tokens on their
    // entry, the master the register and the inventories index. A library
    // over the directory's slot (`ldap_server.js` fills it at 21), which
    // the three token modules reach at the moment of use.
    this.build('common/token_entries', require('./token_entries'),
               'TokenEntries');
    // #3147: the lost and stolen devices a realm refuses, a library the
    // token register writes and every credential door asks.
    this.build('common/device_blocks', require('./device_blocks'),
               'DeviceBlocks');
    this.build('common/hardware_tokens', require('./hardware_tokens'),
               'HardwareTokens');
    // #1955 P3: the per-realm SSH user CA's policy and hardware-token
    // retirer. Its periodic KRL job is installed with the other scheduler
    // jobs, after the scheduler itself is available below.
    // The register of the certificates it issued (the #1955 review), a
    // library over a store of its own, reached by `pki.js` at the moment of
    // use.
    this.build('common/ssh_issued', require('./ssh_issued'), 'SshIssued');
    this.build('common/ssh_user_ca', require('./ssh_user_ca'), 'SshUserCa');
    // #1955 P2: YubiKey PIV key attestation, the PIV slot profiles' rules
    // and the outside PIV card mapping. A library (rule 3) of libraries; the
    // register and enrolment it calls back are reached at the moment of use.
    this.build('common/piv_attestation', require('./piv_attestation'),
               'PivAttestation');
    this.build('common/piv_enrolment', require('./piv_enrolment'),
               'PivEnrolment');
    // #2012: certificate sign-in profiles and their bindings. A library
    // (rule 3) whose require adds the write rule `certSignIn.profiles` is
    // held to; the directory is reached through certificate enrollment's
    // slot at the moment of use.
    this.build('common/certificate_binding',
               require('./certificate_binding'), 'CertificateBinding');
    // #2012: RFC 9440's forwarded client certificate, believed from a named
    // TLS-terminating proxy only. A library; `app.js`'s middleware reaches
    // it at the first request, and the client truststore it verifies to at
    // the request.
    this.build('common/forwarded_client_certificate',
               require('./forwarded_client_certificate'),
               'ForwardedClientCertificate');
    // #1955 P4: a PSKC seed file's reader, and the OATH token inventory it
    // fills. Two libraries (rule 3); the inventory installs the register's
    // `hotp` and `totp` retirers when it is installed, so after it.
    this.build('common/pskc', require('./pskc'), 'Pskc');
    this.build('common/oath_tokens', require('./oath_tokens'), 'OathTokens');
    // #1955 P5: the YubiKey OTP inventory. After the hardware-token
    // register, whose retirer it installs, and after yubiotp above.
    this.build('common/yubiotp_store', require('./yubiotp_store'),
               'YubiOtpStore');

    // #1955 P6: a person's OpenPGP key, its Web Key Directory publication
    // and their mail encryption choice. Built beside the token register,
    // whose `openpgp` retirer it installs when it is installed (so after
    // it); `common/mail.ts` (8a-mail) reaches it lazily, and the directory
    // fills its slot at 21. Its routes register after the directory, below.
    this.build('common/openpgp_keys', require('./openpgp_keys'),
               'OpenPgpKeys');
    // #164 phase 2: what a device key's attestation proves
    // (`device_attestation`), which device a request came from
    // (`device_recognition`, asked by `authn` and `oauth2` below), and a
    // person registering their own device by proving a key
    // (`device_enrolment`, the portal's door). Three libraries (rule 3).
    this.build('common/device_attestation', require('./device_attestation'),
               'DeviceAttestation');
    this.build('common/device_recognition', require('./device_recognition'),
               'DeviceRecognition');
    this.build('common/device_enrolment', require('./device_enrolment'),
               'DeviceEnrolment');
    // #265: remembered browsers — a device known by a signed and encrypted
    // cookie. A library, asked by recognition (above), the sign-in screen
    // and the portal.
    this.build('common/browser_devices', require('./browser_devices'),
               'BrowserDevices');
    // #127: a person's identity verifications and the `verified_claims`
    // answer. A library, asked by the authorization server's claims request,
    // the console and API, and the wallet and certificate sign-ins.
    this.build('common/identity_assurance', require('./identity_assurance'),
               'IdentityAssurance');
    // #334: the Shared Signals scope names (the two settings, the historical
    // colon names and the CAEP profile names). A library, built before the
    // scope policy, which reads it while judging a request. It requires
    // nothing in ssf/.
    this.build('common/ssf_scopes', require('./ssf_scopes'), 'SsfScopes');
    // #110: which scopes a client may be issued. A library, asked at request
    // time by the authorization server, GNAP and the three resource servers
    // behind this service's own protected scopes.
    this.build('common/scope_policy', require('./scope_policy'),
               'ScopePolicy');
    // #108: who may act for whom at WS-Trust OnBehalfOf / ActAs and the RFC
    // 8693 token exchange. A library, asked by both doors at request time.
    this.build('common/delegation_policy', require('./delegation_policy'),
               'DelegationPolicy');
    this.build('cluster/cluster_secrets', require('../cluster/cluster_secrets'),
               'ClusterSecrets');
    this.build('common/websecurity', require('./websecurity'), 'WebSecurity');
    this.build('authn/authn', require('../authn/authn'), 'Authn');
    this.register(app, require('../authn/authn'), 'authn/authn');
    // #1955 P5: YK-VAL 2.0, beside the sign-in. The path collides with
    // nothing. The route answers OPERATION_NOT_ALLOWED until yubiotp.ykval
    // is on.
    this.register(app, require('../authn/ykval'), 'authn/ykval');
    // THE SIGN-IN SCREEN'S API (#571): `/authn-api`, at authn's place. The
    // screen is a static surface whose shells `authn` registers above; the
    // views and acts are that module's, reached through its exports, and
    // this one registers only `/authn-api/*`, which collides with nothing.
    require('../authn/authn_api');
    this.build('authn/authn_api', require('../authn/authn_api'), 'AuthnApi');
    this.register(app, require('../authn/authn_api'), 'authn/authn_api');
    // SELF-REGISTRATION (#1395). Anonymous routes under `/authn/register`
    // and `/authn-api/register`, after `authn_api` so its CSRF binding and
    // the response check on `/authn-api` are already installed. The
    // directory, federation and risk are required lazily. Nothing at load.
    require('../authn/registration');
    this.build('authn/registration', require('../authn/registration'),
               'Registration');
    this.register(app, require('../authn/registration'),
                  'authn/registration');
    // THE EMAILED CODE AND LINK (#64): its six routes under `/authn/*`, the
    // paths `authn` declares and draws the buttons for. Right after `authn`,
    // whose pending steps it reads through that module's exports, and — like
    // `vc_signin` and `spnego_authn` — required by nothing that `authn`
    // requires, so it moves nothing and closes nothing.
    this.build('common/mail_factor', require('./mail_factor'), 'MailFactor');
    require('../authn/email_factor');
    this.build('authn/email_factor', require('../authn/email_factor'),
               'EmailFactor');
    this.register(app, require('../authn/email_factor'), 'authn/email_factor');
    // DEVICE BOUND SESSION CREDENTIALS (#725): `POST /authn/dbsc/register`
    // and `POST /authn/dbsc/refresh`. `authn` requires it as a library (the
    // registration header, the bound-cookie check), so it is loaded by now
    // and this builds and registers it at `authn`'s place; it reaches `authn`
    // and `logout` lazily, and its two paths collide with nothing.
    this.build('authn/device_bound_sessions',
               require('../authn/device_bound_sessions'),
               'DeviceBoundSessions');
    this.register(app, require('../authn/device_bound_sessions'),
                  'authn/device_bound_sessions');
    // WS-Trust 1.0-1.4. **IT MOVED BELOW authn.js ON 2026-09-05 AND THE ORDER
    // IS NOW A DEPENDENCY** where it had been no constraint at all. Issuing a
    // token or an assertion here starts a tracked sign-on session — see
    // ws-trust/CLAUDE.md for why an issued credential implies one — and it does
    // that by calling `authn.startSession()` directly, without a screen,
    // exactly as federation/federation_sp.ts does and for the same reason: the
    // caller presented a credential of its own (a UsernameToken) rather than
    // being sent somewhere to type one. Requiring it from ABOVE authn.js would
    // have dragged every /authn route to the front of the router (rule 1, as
    // it was before #50's R1), which is why this line moved rather than a
    // require being added where it stood. Since R1 such a require would move
    // no route — the `register()` calls here place them — but it would still
    // run authn's load-time code (its stores and slots) out of order.
    require('../ws-trust/wstrust');
    this.build('saml/document_settings', require('../saml/document_settings'),
               'DocumentSettings');
    // #248: the back channel's TLS certificate as a metadata key. A library;
    // it reaches `tls/tls_server` lazily, when a document is built.
    this.build('saml/listener_keys', require('../saml/listener_keys'),
               'ListenerKeys');
    this.build('saml/saml2', require('../saml/saml2'), 'Saml2Assertions');
    this.build('ws-trust/wstrust', require('../ws-trust/wstrust'), 'WsTrust');
    this.register(app, require('../ws-trust/wstrust'), 'ws-trust/wstrust');
    // THE USER PORTAL. **After `authn`**, whose session store every
    // authenticated route on it reads — a dependency of the same kind
    // `saml2_sso.ts` and `consent_screen.js` have, and one-way in the same way:
    // `authn.js` knows nothing about the portal. It registers its own routes
    // under /portal, which nothing else here could shadow.
    //
    // **AND AFTER `oauth-oidc/oauth2.ts` IN EFFECT SINCE 2026-09-06**, though
    // not as an ordering constraint: this portal is an OpenID Connect RELYING
    // PARTY of this service's own authorization server (`common/oidc_rp.ts`),
    // so it needs `/oauth2/authorize` and `/oauth2/token` to be REGISTERED
    // rather than required — and they are, at 9, a few lines below, which is
    // before any request arrives. A process that loaded this module without
    // them would have a portal whose sign-in redirects to a 404.
    // `oidc_rp.js` itself is a LIBRARY (rule 3): it registers nothing, the two
    // callbacks are registered by the two surfaces, and it requires
    // `tls_server` LAZILY inside the one function that dials the back channel —
    // a require at its top would drag every /tls route here.
    require('../portal/portal');
    this.build('common/realm_chooser', require('./realm_chooser'),
               'RealmChooser');
    this.build('ssf/account_signals', require('../ssf/account_signals'),
               'AccountSignals');
    // #244, #245: what the service's own keys and certificate hierarchy say
    // over Shared Signals when they move. A library in account_signals's
    // shape — `ssf.ts` read from the cache, everything else lazily.
    this.build('ssf/service_signals', require('../ssf/service_signals'),
               'ServiceSignals');
    this.build('saml/authn_context', require('../saml/authn_context'),
               'AuthnContext');
    this.build('common/inetorgperson', require('./inetorgperson'),
               'InetOrgPerson');
    this.build('common/oidc_rp', require('./oidc_rp'), 'OidcRelyingParty');
    this.build('common/access_gate', require('./access_gate'), 'AccessGate');
    // #564: the fine-grained authorization gate at issuance — a leaf, its
    // slot filled by `xacml/fga_pep.ts` at 23c. Until then it REFUSES an
    // enforcing application's details (it is not `access_gate`'s "empty
    // means allow"; `fga_gate.ts` argues it).
    this.build('common/fga_gate', require('./fga_gate'), 'FgaGate');
    // #1168: the UMA 2.0 grant's slot — a leaf, filled by
    // `uma/uma_grant.ts` at 23d-ii; empty, the grant is not offered.
    this.build('common/uma_gate', require('./uma_gate'), 'UmaGate');
    this.build('ssf/ssf_streams', require('../ssf/ssf_streams'), 'SsfStreams');
    this.build('ssf/ssf_http', require('../ssf/ssf_http'), 'SsfHttp');
    this.build('ssf/owed_signals', require('../ssf/owed_signals'),
               'OwedSignals');
    this.build('ssf/ssf_receivers', require('../ssf/ssf_receivers'),
               'SsfReceivers');
    this.build('admin-ui/admin_rbac', require('../admin-ui/admin_rbac'),
               'AdminRbac');
    this.build('common/cert_enrollment', require('./cert_enrollment'),
               'CertEnrollment');
    this.build('common/enrollment_monitor', require('./enrollment_monitor'),
               'EnrollmentMonitor');
    this.build('portal/portal_certificates',
               require('../portal/portal_certificates'),
               'PortalCertificates');
    this.build('portal/portal_app_passwords',
               require('../portal/portal_app_passwords'),
               'PortalAppPasswords');
    this.build('portal/portal_kerberos',
               require('../portal/portal_kerberos'),
               'PortalKerberos');
    this.build('portal/portal_sign_ins',
               require('../portal/portal_sign_ins'),
               'PortalSignIns');
    this.build('portal/portal_consents',
               require('../portal/portal_consents'),
               'PortalConsents');
    // #432 phase 7: /portal/gnap, the person's own GNAP grants.
    this.build('portal/portal_gnap',
               require('../portal/portal_gnap'),
               'PortalGnap');
    // #604: /portal/owned/*, what the person owns.
    this.build('portal/portal_owned',
               require('../portal/portal_owned'),
               'PortalOwned');
    // #1192: /portal/shared and /portal/shared-with-me, UMA's Sharing
    // section. It reaches the UMA family (23d-ii) lazily.
    this.build('portal/portal_shared',
               require('../portal/portal_shared'),
               'PortalShared');
    this.build('portal/portal_delegate',
               require('../portal/portal_delegate'),
               'PortalDelegate');
    // #129: /portal/self-issued, the SIOPv2 keys a person enrols.
    this.build('portal/portal_self_issued',
               require('../portal/portal_self_issued'),
               'PortalSelfIssued');
    // #589: /portal/wallet, a pre-authorized Credential Offer for the
    // person's own wallet. It reaches the OpenID4VCI family (11-14) only
    // when asked, so building it here loads none of it.
    this.build('portal/portal_wallet', require('../portal/portal_wallet'),
               'PortalWallet');
    // #130: /portal/devices, the person's own ou=devices entries.
    this.build('portal/portal_devices', require('../portal/portal_devices'),
               'PortalDevices');
    // #131: /portal/ciba, where a person answers a backchannel sign-in.
    this.build('portal/portal_ciba', require('../portal/portal_ciba'),
               'PortalCiba');
    // #3028: approval tasks, notifications and agent hosts. Built
    // here, before the account API registers their operations.
    this.build('portal/portal_agent_approvals',
               require('../portal/portal_agent_approvals'),
               'PortalAgentApprovals');
    this.build('portal/portal_agent_notices',
               require('../portal/portal_agent_notices'),
               'PortalAgentNotices');
    this.build('portal/portal_agent_hosts',
               require('../portal/portal_agent_hosts'),
               'PortalAgentHosts');
    this.build('portal/portal_agent_delegations',
               require('../portal/portal_agent_delegations'),
               'PortalAgentDelegations');
    this.build('portal/portal_agent_sponsorships',
               require('../portal/portal_agent_sponsorships'),
               'PortalAgentSponsorships');
    this.build('portal/portal_agent_supervision',
               require('../portal/portal_agent_supervision'),
               'PortalAgentSupervision');
    this.build('portal/portal_agent_people',
               require('../portal/portal_agent_people'),
               'PortalAgentPeople');
    this.build('portal/portal_agent_accountability',
               require('../portal/portal_agent_accountability'),
               'PortalAgentAccountability');
    this.build('portal/portal_agent_evidence',
               require('../portal/portal_agent_evidence'),
               'PortalAgentEvidence');
    // #1180: /portal/access-requests, where an approver decides an AuthZEN
    // access request. It reaches the AuthZEN family (23c-ii) only when
    // asked, so building it here loads none of it.
    this.build('portal/portal_access_requests',
               require('../portal/portal_access_requests'),
               'PortalAccessRequests');
    // #1204: /portal/access-request, an AuthZEN denial's hosted form and a
    // request's ticket. The same lazy reach as the approvers' page.
    this.build('portal/portal_access_request',
               require('../portal/portal_access_request'),
               'PortalAccessRequest');
    // #150: /portal/device, where a person enters a device's user code.
    this.build('portal/portal_device', require('../portal/portal_device'),
               'PortalDevice');
    // #147: /portal/claim-sources, where a person links a Claims Provider.
    // Its require loads `oauth-oidc/claims_providers` early, which declares a
    // map and nothing else at load; the library is BUILT below with `oauth2`'s
    // other libraries, and the page reaches it only through its forwarders,
    // at request time.
    this.build('portal/portal_claim_sources',
               require('../portal/portal_claim_sources'),
               'PortalClaimSources');
    // #565: /portal/connected-accounts. It reaches the federation module
    // (built at 10c) and the directory (21) at request time only.
    this.build('portal/portal_connected_accounts',
               require('../portal/portal_connected_accounts'),
               'PortalConnectedAccounts');
    // THE MAIL CHANNEL (#63, 2026-09-22): two LIBRARIES (rule 3) that
    // register no route — the channel and its uses — built here, before the
    // portal whose `/portal/email`, `/portal/verify-email` and
    // `/portal/forgot-password` (`portal_mail.ts`, registered by the portal's
    // own `registerRoutes()`) call them. The directory fills the channel's
    // slot at 21; the delivery job is registered by the channel's wire step.
    this.build('common/mail', require('./mail'), 'Mail');
    this.build('common/mail_uses', require('./mail_uses'), 'MailUses');
    this.build('portal/portal_mail', require('../portal/portal_mail'),
               'PortalMail');
    // #644: /portal/pseudonyms and /portal/verify-pseudonym. A library
    // the account API gathers; the portal's own registerRoutes draws the
    // pages. Built before the portal, beside the mail pages.
    this.build('portal/portal_pseudonyms',
               require('../portal/portal_pseudonyms'), 'PortalPseudonyms');
    // #1328: /portal/claim-languages. A library the account API gathers.
    // Built before the portal, beside the sign-in-name pages. It reaches
    // the claim-locales slot, filled by the directory at 21.
    this.build('portal/portal_claim_locales',
               require('../portal/portal_claim_locales'),
               'PortalClaimLocales');
    this.build('portal/portal', require('../portal/portal'), 'Portal');
    this.register(app, require('../portal/portal'), 'portal/portal');
    // THE ACCOUNT API (#568), `/account-api`: the user portal's only door
    // since the portal became a static application. Its operations are the
    // portal's page modules' own (built above, and the seven `account_*`
    // modules built here), gathered when its routes are registered — right
    // after the portal's, which collide with none of them. It reaches the
    // authorization server's modules only when a request arrives.
    this.build('portal/account_overview', require('../portal/account_overview'),
               'AccountOverview');
    this.build('portal/account_password', require('../portal/account_password'),
               'AccountPassword');
    this.build('portal/account_keys', require('../portal/account_keys'),
               'AccountKeys');
    // #1955 P1: /portal/tokens' operations, over the token register (built
    // with the credential store above).
    this.build('portal/account_tokens', require('../portal/account_tokens'),
               'AccountTokens');
    // #1955 P3: SSH user certificates are managed through the Account API,
    // not through a portal page.
    this.build('account-api/ssh_user_ca',
               require('../account-api/ssh_user_ca'), 'AccountSshUserCa');
    // #1955 P6: /portal/openpgp's operations, over `common/openpgp_keys`
    // (built beside the token register above).
    this.build('portal/account_openpgp', require('../portal/account_openpgp'),
               'AccountOpenPgp');
    this.build('portal/account_mfa', require('../portal/account_mfa'),
               'AccountMfa');
    this.build('portal/account_signing_key', require('../portal/account_signing_key'),
               'AccountSigningKey');
    this.build('portal/account_activation', require('../portal/account_activation'),
               'AccountActivation');
    this.build('portal/account_reset', require('../portal/account_reset'),
               'AccountReset');
    this.build('account-api/account_api',
               require('../account-api/account_api'), 'AccountApi');
    this.register(app, require('../account-api/account_api'),
                  'account-api/account_api');
    // The consent screen. It must come AFTER authn.js and BEFORE oauth2.js, and
    // both halves are dependencies rather than preferences. AFTER, because it
    // reads that module's session to check that the person answering is the
    // person the question was asked of, and draws with that module's stylesheet
    // so the two screens a person meets seconds apart in one flow look like one
    // service. BEFORE, because the authorization endpoint calls beginConsent()
    // and takes the browser back afterwards — exactly the arrangement it
    // already has with beginAuthentication(), and the dependency is one-way in
    // the same way: this module knows nothing about OAuth beyond a `returnTo`
    // it is handed and a `consent_error` it hands back.
    require('../oauth-oidc/consent_screen');
    this.build('common/consent', require('./consent'), 'Consent');
    this.build('oauth-oidc/authorization_details',
               require('../oauth-oidc/authorization_details'),
               'AuthorizationDetails');
    this.build('oauth-oidc/consent_screen',
               require('../oauth-oidc/consent_screen'),
               'ConsentScreen');
    this.register(app, require('../oauth-oidc/consent_screen'),
                  'oauth-oidc/consent_screen');
    require('../oauth-oidc/oauth2');
    this.build('oauth-oidc/authorization_servers',
               require('../oauth-oidc/authorization_servers'),
               'AuthorizationServers');
    this.build('oauth-oidc/jwt_access_token',
               require('../oauth-oidc/jwt_access_token'),
               'JwtAccessTokens');
    // Opaque access tokens (#501). A library: no register() line. Built
    // here, before dpop and before oauth2's own build, because both call
    // it. oauth2's require above already loaded the module (and deferred
    // its instance); this is the install.
    this.build('oauth-oidc/opaque_access_token',
               require('../oauth-oidc/opaque_access_token'),
               'OpaqueAccessToken');
    this.build('oauth-oidc/oauth2_monitor',
               require('../oauth-oidc/oauth2_monitor'),
               'OAuth2Monitor');
    this.build('oauth-oidc/step_up', require('../oauth-oidc/step_up'),
               'StepUp');
    this.build('oauth-oidc/dpop', require('../oauth-oidc/dpop'), 'Dpop');
    // FAPI 2.0 HTTP Signatures at the resource servers (#178): a library
    // `dpop.ts` asks lazily and `oauth2.ts` registers the key prefetch of.
    this.build('oauth-oidc/http_signatures',
               require('../oauth-oidc/http_signatures'), 'HttpSignatures');
    this.build('oauth-oidc/software_statement',
               require('../oauth-oidc/software_statement'),
               'SoftwareStatement');
    this.build('oid4vc/vc_configs', require('../oid4vc/vc_configs'),
               'VcConfigs');
    this.build('oid4vc/vc_offers', require('../oid4vc/vc_offers'), 'VcOffers');
    this.build('oauth-oidc/frontchannel_logout',
               require('../oauth-oidc/frontchannel_logout'),
               'FrontchannelLogout');
    this.build('oauth-oidc/backchannel_logout',
               require('../oauth-oidc/backchannel_logout'),
               'BackchannelLogout');
    // #131: OpenID Connect CIBA's requests, approvals and notifications — a
    // library whose wire step registers the `oauth2.ciba-sweep` job.
    this.build('oauth-oidc/ciba', require('../oauth-oidc/ciba'), 'Ciba');
    // #150: RFC 8628's device codes — a library whose wire step registers
    // the `oauth2.device-code-sweep` job; `oauth2` answers the endpoint and
    // the grant, and `/portal/device` the person.
    this.build('oauth-oidc/device_authorization',
               require('../oauth-oidc/device_authorization'),
               'DeviceAuthorization');
    // Grant Management (#142): a library `oauth2` reads at every issuance,
    // whose wire step registers the `oauth2.grant-management-purge` and
    // `oauth2.grant-management-ended` jobs; its routes (/oauth2/grants/{id})
    // are registered just after `oauth2`'s.
    this.build('oauth-oidc/grant_management',
               require('../oauth-oidc/grant_management'), 'GrantManagement');
    // Claims Aggregation (#147): the Claims Provider register, a person's
    // links and the aggregated and distributed claims `oauth2` reads when it
    // builds an ID Token or UserInfo — a library whose wire step registers
    // the `oauth2.claim-sources-refresh` job. Its portal page and console
    // page register with the portal and the console.
    this.build('oauth-oidc/claims_providers',
               require('../oauth-oidc/claims_providers'), 'ClaimsProviders');
    this.build('oauth-oidc/refresh_token_crypto',
               require('../oauth-oidc/refresh_token_crypto'),
               'RefreshTokenCrypto');
    this.build('oauth-oidc/introspection_jwt',
               require('../oauth-oidc/introspection_jwt'),
               'IntrospectionJwt');
    this.build('oauth-oidc/id_token_encryption',
               require('../oauth-oidc/id_token_encryption'),
               'IdTokenEncryption');
    this.build('oauth-oidc/jarm', require('../oauth-oidc/jarm'), 'Jarm');
    this.build('oauth-oidc/pairwise_subjects',
               require('../oauth-oidc/pairwise_subjects'),
               'PairwiseSubjects');
    // #693: the `did` claim — a library `oauth2` applies last to an ID
    // Token and a UserInfo response; it reaches SIOPv2 only when it decides.
    this.build('oauth-oidc/did_claim', require('../oauth-oidc/did_claim'),
               'DidClaim');
    this.build('oauth-oidc/request_object',
               require('../oauth-oidc/request_object'),
               'RequestObject');
    // OAuth 2.0 Attestation-Based Client Authentication (#229): a library
    // `client_auth.js` asks at request time and `oauth2` owns the challenge
    // endpoint of; built before `oauth2`, which reads it.
    this.build('oauth-oidc/client_attestation',
               require('../oauth-oidc/client_attestation'),
               'ClientAttestation');
    this.build('oauth-oidc/par', require('../oauth-oidc/par'),
               'PushedRequests');
    this.build('debugger/debugger_access',
               require('../debugger/debugger_access'),
               'DebuggerAccess');
    // A gated permission goes with the subject's roles (#302, #303). A
    // library `oauth2`, the management API's gate and the XACML PIP read,
    // built before the first of them for the debugger permission's reason.
    // Who owns what (#607): a library `role_permissions` asks for the
    // computed owner roles, and the management API's gate and the XACML PIP
    // for the owner rule's facts — all at request time, so built just before
    // the first of them.
    this.build('common/ownership', require('./ownership'), 'Ownership');
    this.build('common/role_permissions',
               require('./role_permissions'), 'RolePermissions');
    this.build('oauth-oidc/oauth2', require('../oauth-oidc/oauth2'),
               'OAuth2Server');
    // The Credential Offer pages BEFORE the authorization server's own routes,
    // and that is not a slip: `oauth2.ts` requires `oid4vc/vc_offers.ts` (rule
    // 2), and until #50's R1 that require was what registered the offer pages,
    // so this is where their routes always landed. Registering them at 11-14
    // below, where the module is nominally required, would move them.
    this.register(app, require('../oid4vc/vc_offers'), 'oid4vc/vc_offers');
    // CLIENTS THAT DESCRIBE THEMSELVES AT THEIR client_id (#3516), built
    // before `oauth2`'s routes, whose first middleware asks it, and
    // registered after them: a published development document and a copied
    // logo collide with nothing. Its wire step registers the clean-up job.
    this.build('oauth-oidc/client_id_metadata',
               require('../oauth-oidc/client_id_metadata'),
               'ClientIdMetadata');
    this.register(app, require('../oauth-oidc/oauth2'), 'oauth-oidc/oauth2');
    this.register(app, require('../oauth-oidc/client_id_metadata'),
                  'oauth-oidc/client_id_metadata');
    this.register(app, require('../oauth-oidc/grant_management'),
                  'oauth-oidc/grant_management');
    // THE ACCESS-TOKEN STATUS LIST (#432): one per realm, for OAuth's RFC 9068
    // tokens and GNAP's two JWT formats. `oauth2` and `gnap/gnap_tokens.ts`
    // require it and allocate through it at mint time; built and registered
    // here, beside the authorization server, because its two routes
    // (/status-lists, /status-lists/access-tokens) collide with nothing and
    // its metadata member is `oauth2`'s. It requires the status-list codec,
    // built further down with the credential lists — a library whose facades
    // are called only at request time.
    this.build('oauth-oidc/access_token_status',
               require('../oauth-oidc/access_token_status'),
               'AccessTokenStatus');
    this.register(app, require('../oauth-oidc/access_token_status'),
                  'oauth-oidc/access_token_status');
    // WS-Federation's passive requestor profile. It must come AFTER authn.js
    // and the order is a dependency and not a preference: it signs users in to
    // the session that service owns (startSession/sessionOf), so that single
    // sign-on works across the two protocols. The dependency is one-way —
    // authn.js knows nothing about this module — which is what keeps it out of
    // the cycles the split exists to avoid.
    require('../ws-federation/wsfed');
    this.build('saml/saml11', require('../saml/saml11'), 'Saml11Assertions');
    this.build('saml/return_address', require('../saml/return_address'),
               'ReturnAddress');
    this.build('saml/person_attributes', require('../saml/person_attributes'),
               'PersonAttributes');
    this.build('ws-federation/wsfed', require('../ws-federation/wsfed'),
               'WsFederation');
    this.register(app, require('../ws-federation/wsfed'),
                  'ws-federation/wsfed');
    // SAML 2.0 Web Browser SSO — the profile this service spent years
    // documenting the absence of. It must come AFTER authn.js for the reason
    // wsfed.ts must, and it is a stronger dependency here rather than a weaker
    // one: this module has NO sign-in screen of its own at all and reaches that
    // service's through beginAuthentication(). It has no constraint against
    // wsfed.ts in either direction — the two share the session and know nothing
    // about each other — and it sits here so that the two browser SSO profiles
    // read together in the route order and on /admin/sts-metadata.
    require('../saml/saml2_sso');
    this.build('federation/federation_http',
               require('../federation/federation_http'),
               'FederationHttp');
    this.build('saml/sp_metadata', require('../saml/sp_metadata'),
               'SpMetadata');
    // A WS-Federation relying party's metadata (#2993): a library over the
    // instance above's verifier, so built after it.
    this.build('ws-federation/rp_metadata',
               require('../ws-federation/rp_metadata'), 'WsFedRpMetadata');
    // Whether a service provider's request is signed by it (#37). A library
    // `saml2_sso.ts` requires, built before that module's instance.
    this.build('saml/request_signature', require('../saml/request_signature'),
               'RequestSignature');
    this.build('saml/saml2_sso', require('../saml/saml2_sso'), 'Saml2Sso');
    this.register(app, require('../saml/saml2_sso'), 'saml/saml2_sso');
    // SAML 1.1's two browser profiles, and the SAML responder behind one of
    // them. TWO constraints, and the second is the interesting one. It must
    // come AFTER authn.js for the same reason saml2_sso.ts must — no sign-in
    // screen of its own, and beginAuthentication() is how it reaches one. And
    // it must come AFTER saml/saml2_sso.ts, because it takes that module's
    // slugOf(): the slug is a HANDLE FOR AN APPLICATION shared by both profiles
    // and by the console, and two spellings of it would make
    // /saml2/metadata/app-1a2b3c and /saml11/metadata/app-9f8e7d name one entry
    // in one directory. That require is in the ordinary direction and closes no
    // cycle. Nothing else passes between them; the two profiles share a
    // registry and a session and know nothing else about each other.
    require('../saml/saml11_sso');
    this.build('saml/saml11_sso', require('../saml/saml11_sso'), 'Saml11Sso');
    this.register(app, require('../saml/saml11_sso'), 'saml/saml11_sso');
    // FEDERATION, and it is the one module here that consumes rather than
    // issues. ONE constraint, and it is the strongest of the three sign-in
    // dependencies: it must come AFTER authn/authn.ts, because it has no
    // sign-in screen of its own AND it does not go through
    // beginAuthentication() either — a federated sign-in ends by calling
    // startSession() directly, since the person has already authenticated
    // somewhere else and there is no screen to show them.
    //
    // No constraint against the four protocol modules above it in either
    // direction. They know nothing about federation and federation knows
    // nothing about them: what joins the two halves is the SESSION, which is
    // authn.js's, so a federated identity satisfies an OAuth 2.0 authorization
    // request, a WS-Federation sign-in or a SAML AuthnRequest without any of
    // those modules being told this one exists. That is the whole design and it
    // is why this require can sit anywhere below `authn/authn`.
    //
    // It is placed HERE, after the four browser SSO profiles, so that the route
    // order and /admin/sts-metadata read in the order somebody thinks about
    // them: what this service ISSUES, and then what it CONSUMES.
    //
    // Only federation_sp.ts is required. `federation.js`, `federation_map.ts`
    // and `federation_http.ts` are libraries (rule 3) — they register nothing,
    // so their position is not a position — and each is required by whoever
    // needs it: admin_stats.js and authn.js reach the register directly, and
    // ldap_server.js fills its directory slot at its own require time.
    require('../federation/federation_sp');
    this.build('federation/federation_map',
               require('../federation/federation_map'),
               'FederationMap');
    this.build('federation/federation_sp',
               require('../federation/federation_sp'),
               'FederationSp');
    this.register(app, require('../federation/federation_sp'),
                  'federation/federation_sp');
    // 10c-ii. A PARTNER'S SIGN-OUT (#167): /federation/slo/{id} and the two
    // OpenID Connect logout paths. After federation_sp, whose request-context
    // store, partner-key verifier and page shell it uses, and after
    // authn/authn, whose session it reads and ends. It requires
    // `logout/logout.ts` LAZILY — that module is second to last and requires
    // ldap_server.js, whose routes a require here would drag forward — so
    // this is a require of libraries and one register() and moves no route.
    require('../federation/federation_slo');
    this.build('federation/federation_slo',
               require('../federation/federation_slo'),
               'FederationSlo');
    this.register(app, require('../federation/federation_slo'),
                  'federation/federation_slo');
    // A cache hit since `oauth2` above; kept so that the require order still
    // reads 11-14 in one place. Its routes were registered above.
    require('../oid4vc/vc_offers');
    require('../oid4vc/vc_did');
    this.build('oid4vc/vc_did', require('../oid4vc/vc_did'), 'VcDid');
    this.register(app, require('../oid4vc/vc_did'), 'oid4vc/vc_did');
    // THE STATUS LISTS AND THEIR TWO LIBRARIES (#38's follow-ups): the codec
    // (Token Status List, CBOR/COSE, Bitstring Status List), the holder's
    // Data Integrity proof, and the lists themselves, whose routes —
    // /oid4vci/status-lists/* — register here, ahead of the issuer that
    // references them. None requires the issuer or the verifier.
    this.build('oid4vc/vc_status_codec', require('../oid4vc/vc_status_codec'),
               'VcStatusCodec');
    // #935: the ISO mdoc the Verifier checks — a library over the codec
    // and `authn/webauthn.js`'s COSE_Key reader, which registers nothing.
    this.build('oid4vc/vc_mdoc', require('../oid4vc/vc_mdoc'), 'VcMdoc');
    // #194-#196: the closed JSON-LD loader and RDFC-1.0 the RDFC
    // cryptosuites canonicalize with, and the VC Data Model's MUSTs. Two
    // libraries, built before the Data Integrity suites that read them.
    this.build('oid4vc/vc_jsonld', require('../oid4vc/vc_jsonld'),
               'VcJsonLd');
    this.build('oid4vc/vc_data_model', require('../oid4vc/vc_data_model'),
               'VcDataModel');
    this.build('oid4vc/vc_ecdsa_sd', require('../oid4vc/vc_ecdsa_sd'),
               'VcEcdsaSd');
    // #1878: bbs-2023, the W3C BBS cryptosuite, over the selective-
    // disclosure steps of the library above. The issuer and the verifier
    // reach it; it registers nothing.
    this.build('oid4vc/vc_bbs', require('../oid4vc/vc_bbs'), 'VcBbs');
    this.build('oid4vc/vc_data_integrity',
               require('../oid4vc/vc_data_integrity'), 'VcDataIntegrity');
    // #198: VC-JOSE-COSE's envelopes (vc+jwt, vc+sd-jwt, vc+cose and the vp
    // forms). A library over the codec, the data model and the suites.
    this.build('oid4vc/vc_jose_cose', require('../oid4vc/vc_jose_cose'),
               'VcJoseCose');
    // #129: SIOPv2's relying-party half — the self-issued ID Token's check
    // and the enrolled subjects. A library the verifier, the sign-in, the
    // portal and the console ask; it registers nothing.
    this.build('oid4vc/siop', require('../oid4vc/siop'), 'Siop');
    // #1291: a did:web the realm publishes for a person — a library over
    // `siop.ts` that the sign-in, the issuer, the verifier, the resolver,
    // the portal and the console reach LAZILY, with one route of its own,
    // `/users/:rid/did.json`, which collides with nothing.
    this.build('oid4vc/person_did', require('../oid4vc/person_did'),
               'PersonDid');
    this.register(app, require('../oid4vc/person_did'), 'oid4vc/person_did');
    this.build('oid4vc/vc_status', require('../oid4vc/vc_status'), 'VcStatus');
    this.register(app, require('../oid4vc/vc_status'), 'oid4vc/vc_status');
    // The trusted list (2026-10-17): ETSI TS 119 602's List of Trusted
    // Entities naming this issuer and its Root. Reads the PKI and the keys;
    // requires neither the issuer nor the verifier.
    this.build('oid4vc/vc_trusted_list', require('../oid4vc/vc_trusted_list'),
               'VcTrustedList');
    this.register(app, require('../oid4vc/vc_trusted_list'),
                  'oid4vc/vc_trusted_list');
    // The register of credentials issued for a directory entry (#38): a
    // library both the issuer and the verifier read, built before either.
    this.build('oid4vc/vc_issued', require('../oid4vc/vc_issued'), 'VcIssued');
    // #1862: the mdoc issuing authority and the issuer. Libraries, no
    // routes. Built before the issuer, which reaches both lazily.
    this.build('oid4vc/mdoc_authority', require('../oid4vc/mdoc_authority'),
               'MdocAuthority');
    this.build('oid4vc/vc_mdoc_issue', require('../oid4vc/vc_mdoc_issue'),
               'VcMdocIssue');
    require('../oid4vc/vc_issuer');
    this.build('oid4vc/vc_issuer', require('../oid4vc/vc_issuer'), 'VcIssuer');
    this.register(app, require('../oid4vc/vc_issuer'), 'oid4vc/vc_issuer');
    require('../oid4vc/vc_verifier');
    this.build('oid4vc/vc_verifier_config',
               require('../oid4vc/vc_verifier_config'),
               'VcVerifierConfig');
    this.build('oid4vc/vc_verifier', require('../oid4vc/vc_verifier'),
               'VcVerifier');
    this.register(app, require('../oid4vc/vc_verifier'), 'oid4vc/vc_verifier');
    // #194-#199: the W3C VC-API test endpoints (/vc-api/*), a TEST CONTROL
    // over the libraries above — the Data Integrity suites, the status lists
    // and the data model. After the verifier, whose libraries it reads; it
    // requires no route module.
    this.build('oid4vc/vc_did_resolver',
               require('../oid4vc/vc_did_resolver'), 'VcDidResolver');
    require('../oid4vc/vc_api');
    this.build('oid4vc/vc_api', require('../oid4vc/vc_api'), 'VcApi');
    this.register(app, require('../oid4vc/vc_api'), 'oid4vc/vc_api');
    // -------------------------------------------------------------------------
    // 14a. AND A PRESENTATION AS A SIGN-IN (2026-09-17, #38): /authn/wallet,
    // which turns a verified presentation of a credential this realm issued
    // into the session every protocol family reads. After `vc_verifier`,
    // whose transactions it is, and after `authn/authn` (#8), whose
    // `startSession()` it calls — `kerberos/spnego_authn`'s arrangement, and
    // for its reason: `authn` declares the two paths and requires nothing
    // here, so no route moves and no cycle closes.
    // -------------------------------------------------------------------------
    require('../oid4vc/vc_signin');
    this.build('oid4vc/vc_signin', require('../oid4vc/vc_signin'), 'VcSignin');
    this.register(app, require('../oid4vc/vc_signin'), 'oid4vc/vc_signin');
    // -------------------------------------------------------------------------
    // 14b. OPENID FEDERATION 1.1 (#132, #133, 2026-09-23): this realm as a
    // federation entity — its Entity Configuration at
    // /.well-known/openid-federation (which the verifier served for #129) and
    // the /oidfed/* endpoints. After `oauth2` and `vc_verifier`, whose
    // metadata its Entity Configuration carries (read lazily, so the order
    // is for a reader). The key table is a library whose wire step
    // registers the `oidfed.key-rotate` and `oidfed.key-rotate-now` jobs.
    // Client registration through the federation (#134) is a library that
    // registers no route — `oidfed` serves /oidfed/register and `oauth2`'s
    // authorization and PAR endpoints call it, both lazily — and whose wire
    // step registers the `oidfed.registrations-expire` job; this realm as a
    // federated relying party (`oidfed_rp`) is a library `federation_sp`
    // and the Entity Configuration reach lazily. The Extended Subordinate
    // Listing (#135) and the Entity Collection (#136) register no route —
    // `oidfed` serves both and reaches them lazily — and the collection's
    // wire step registers the `oidfed.collection-crawl` job.
    // -------------------------------------------------------------------------
    this.build('oidfed/federation_keys', require('../oidfed/federation_keys'),
               'FederationKeys');
    this.build('oidfed/oidfed', require('../oidfed/oidfed'), 'Oidfed');
    this.build('oidfed/oidfed_registration',
               require('../oidfed/oidfed_registration'), 'OidfedRegistration');
    this.build('oidfed/oidfed_rp', require('../oidfed/oidfed_rp'), 'OidfedRp');
    this.build('oidfed/extended_listing',
               require('../oidfed/extended_listing'), 'ExtendedListing');
    this.build('oidfed/entity_collection',
               require('../oidfed/entity_collection'), 'EntityCollection');
    this.register(app, require('../oidfed/oidfed'), 'oidfed/oidfed');
    // -------------------------------------------------------------------------
    // 14c. WHICH CELL ANSWERS A KERBEROS REQUEST OVER MS-KKDCP (#98): a
    // `POST /KdcProxy` of its own, registered JUST BEFORE the KDC is
    // required so it runs first — it relays a request whose client is homed
    // in another cell and calls next() for everything else, after which the
    // KDC's own handler answers exactly as it did. It is not inside
    // krb5_kdc.js, which kept the KDC's require closure (then copied by the
    // parent's tests image, an obligation until #1280) from growing.
    // It requires only the Kerberos codec (a leaf set, this service's own
    // since #1280 and not re-synced) at load and the principal database
    // lazily, so nothing moves and no cycle closes.
    // -------------------------------------------------------------------------
    require('../kerberos/krb5_home');
    this.register(app, require('../kerberos/krb5_home'), 'kerberos/krb5_home');
    // The Kerberos KDC. Requiring it registers /KdcProxy (/krb5/principals
    // until #595 deleted it)
    // — it is one of the JavaScript modules that still register at require
    // (rule 1) — but NOT the raw TCP/UDP
    // listeners on port 88, which are started by krb5.listen() below.
    // Binding a privileged port can fail, and a require that throws takes the
    // whole service down; a route cannot.
    const krb5 = require('../kerberos/krb5_kdc');
    // #430: the Kerberos trust register, a library the KDC and the
    // principal database reach LAZILY (a cross-realm name is what loads
    // it). Until #1280 that also kept the parent's copy of the KDC from
    // loading the register at startup; a require added here owes that
    // image nothing now. Built HERE, before
    // the directory (21) fills its slot through a facade call — a facade
    // called first would build a default instance this root could not
    // replace. It requires `common/` leaves and the Kerberos codec only
    // (this service's own since #1280, not re-synced).
    this.build('kerberos/krb5_trusts', require('../kerberos/krb5_trusts'),
               'Krb5Trusts');
    // 14c's second half (#588): the KDC handed to `krb5_home`, which
    // registers the inter-cell `kdc-message` operation and — in a service
    // deployed as cells only — sets the router TCP and UDP 88 ask before
    // they answer, so a message whose client is homed in another cell is
    // answered there. Handed in rather than required from `krb5_home`, whose
    // require of the JavaScript KDC would register its routes ahead of
    // 14c's. The parent's COPY closure ended at #1280; a require added
    // here owes that image nothing.
    require('../kerberos/krb5_home').install(krb5);
    // The acceptor `/authn/spnego` uses, and its replay cache. Since #595 it
    // registers no route and binds no socket: its demonstration view
    // (`/krb5/service`) and the protected service's TCP socket
    // (`krb5.servicePort`) are the development companion's now
    // (`companion/demo_kerberos.js`). Still required here, in its old place,
    // so the require order — and its load-time capability — is unchanged.
    require('../kerberos/krb5_service');
    // The SPNEGO sign-in's page shell. It must come AFTER krb5_service.js,
    // in the order `spnego_exchange.js` needs them. Since #595 it registers
    // nothing either: `/spnego` and `/spnego/protected` left with the
    // demonstration for the companion, and with them their script
    // `/spnego/pages.js` (#583).
    require('../kerberos/spnego');
    // -------------------------------------------------------------------------
    // AND THE SAME HANDSHAKE AS A SIGN-IN: /authn/spnego, which turns a
    // Kerberos ticket into the browser session every protocol family here
    // reads.
    //
    // TWO constraints, and both are dependencies rather than preferences. It
    // must come AFTER `spnego.js`, whose page shell and check table it draws
    // with and whose `spnego_exchange.js` performs the negotiation; and it must
    // come AFTER `authn/authn.ts`, which is at #8, because it calls that
    // module's `startSession()` and reads its pending records. The second is
    // why the endpoint is HERE and not over there: `authn.js` is required
    // before `oauth2.js`, which reads the session it owns, so a require in the
    // other direction would drag the KDC's routes to the front of the router
    // and close a cycle besides. What `authn.js` needs to know about this door
    // is a path it declares itself and one setting they both read — no inverted
    // hook, and its own header says why one would have been the wrong answer.
    //
    // It starts nothing, exactly as `spnego.js` starts nothing.
    // -------------------------------------------------------------------------
    require('../kerberos/spnego_authn');
    this.build('kerberos/spnego_authn', require('../kerberos/spnego_authn'),
               'SpnegoAuthn');
    this.register(app, require('../kerberos/spnego_authn'),
                  'kerberos/spnego_authn');
    // -------------------------------------------------------------------------
    // 17b. THE REVOCATION ENDPOINTS. `/pki/crl/{scope}/{ca}.crl`,
    // `/pki/ocsp/{scope}/{ca}`, `/pki/ca/{scope}/{ca}.cer` and the index at
    // `/pki/revocation` — the HTTP half of the two schemes every certificate
    // this service issues names in its CRL distribution points and its
    // Authority Information Access (served on the main port and on the
    // plain-HTTP listener `server.js` binds from `pki/pki_service.ts`). The
    // LDAP half is the directory's, published into `ou=crl` by
    // `ldap/ldap_server.js`.
    //
    // **A PROTOCOL SURFACE AND NOT A CONSOLE ONE**, which is why it is here
    // among the protocol families rather than beside `/admin/pki` below.
    // Nothing in it is behind a gate and nothing in it takes a credential: a
    // relying party fetches a CRL before it has decided to trust anything,
    // often before it has authenticated to anybody, and a revocation list
    // nobody can read is a revocation nobody acts on.
    //
    // NO CONSTRAINT IN EITHER DIRECTION. It requires `common/app`,
    // `common/helpers`, `common/config`, `common/pki` and
    // `common/pki_revocation` — every one of them a LIBRARY (rule 3) that
    // registers nothing — so its require moves no other module's route
    // wherever it is put, and its own routes land where the `register()` call
    // below is. It is HERE, ahead of the console, only so that the endpoint
    // list on `/admin/sts-metadata` groups it with the protocols it belongs to.
    // -------------------------------------------------------------------------
    require('../pki/pki_service');
    this.build('common/proxy_protocol', require('./proxy_protocol'),
               'ProxyProtocol');
    // The JA4 reader (#62 P0): a library like the PROXY protocol above it,
    // installed on the main port by `server.js` and read by `authn/`.
    this.build('tls/client_hello', require('../tls/client_hello'),
               'ClientHello');
    // The shared session-ticket key of an active-active cluster: a library
    // that registers its scheduler job when built and no route. Before
    // `tls/tls_server` (20) and `ldap/ldap_server` (21), whose listeners —
    // with the main port's and the debugger's — call its `track()`.
    this.build('tls/session_tickets', require('../tls/session_tickets'),
               'SessionTickets');
    this.build('pki/pki_service', require('../pki/pki_service'), 'PkiService');
    this.register(app, require('../pki/pki_service'), 'pki/pki_service');
    // 17c. THE PUBLIC CRYPTO METADATA DOCUMENT (#42, 2026-09-22):
    // `/crypto/metadata{,.json,.xml,.jwt,.signed.xml,.xsd}`. Beside the
    // revocation endpoints and for their reason: it requires libraries only,
    // with `pki.js`, `oauth2.ts`'s signer and the revocation module each
    // LAZILY, so it is grouped with them on `/admin/sts-metadata`.
    this.build('pki/crypto_metadata_document',
               require('../pki/crypto_metadata_document'),
               'CryptoMetadataDocument');
    this.register(app, require('../pki/crypto_metadata_document'),
                  'pki/crypto_metadata_document');
    // The admin console. It must come AFTER oauth2.js and, like wsfed.ts, the
    // order is a dependency rather than a preference: its metrics page reports
    // the browser sign-on sessions oauth2.js owns, read through the `sessions`
    // map that module exports. The dependency is one way — oauth2.js knows
    // nothing about the console — so it is not a cycle. What holds the STATE it
    // renders is admin_stats.js, which registers no route and is required by
    // app.js, so the counting is already running by the time this line is
    // reached.
    require('../admin-ui/admin');
    this.build('oauth-oidc/protected_resource_metadata',
               require('../oauth-oidc/protected_resource_metadata'),
               'ProtectedResourceMetadata');
    this.build('spiffe/spiffe_id', require('../spiffe/spiffe_id'), 'SpiffeId');
    this.build('spiffe/spiffe_ca', require('../spiffe/spiffe_ca'), 'SpiffeCa');
    this.build('spiffe/spiffe_registry', require('../spiffe/spiffe_registry'),
               'SpiffeRegistry');
    this.build('common/app_permissions', require('./app_permissions'),
               'AppPermissions');
    this.build('kerberos/krb5_keytab', require('../kerberos/krb5_keytab'),
               'Krb5Keytab');
    this.build('kerberos/krb5_person_keys',
               require('../kerberos/krb5_person_keys'),
               'Krb5PersonKeys');
    // #228: loaded by the two admin-core layers below, which ask it.
    this.build('ldap/person_editor', require('../ldap/person_editor'),
               'PersonEditor');
    this.build('admin-core/admin_actions',
               require('../admin-core/admin_actions'),
               'AdminActions');
    this.build('scim/scim_map', require('../scim/scim_map'), 'ScimMap');
    this.build('spiffe/spiffe_auth', require('../spiffe/spiffe_auth'),
               'SpiffeAuth');
    this.build('admin-core/admin_views', require('../admin-core/admin_views'),
               'AdminViews');
    this.build('admin-core/protocol_endpoints',
               require('../admin-core/protocol_endpoints'),
               'ProtocolEndpoints');
    this.build('ldap/directory_create_claims',
               require('../ldap/directory_create_claims'),
               'DirectoryCreateClaims');
    this.build('admin-ui/admin_scope', require('../admin-ui/admin_scope'),
               'AdminScope');
    this.build('federation/federation_graph',
               require('../federation/federation_graph'),
               'FederationGraph');
    this.build('admin-ui/delegation_map', require('../admin-ui/delegation_map'),
               'DelegationMap');
    this.build('admin-ui/federation_diagram',
               require('../admin-ui/federation_diagram'),
               'FederationDiagram');
    this.build('common/user_graph', require('./user_graph'), 'UserGraph');
    this.build('common/credential_graph', require('./credential_graph'),
               'CredentialGraph');
    this.build('admin-ui/admin', require('../admin-ui/admin'), 'AdminConsole');
    this.register(app, require('../admin-ui/admin'), 'admin-ui/admin');
    // -------------------------------------------------------------------------
    // 18a. THE PKI PAGE. `/admin/pki` — the certificate authority this service
    // maintains per trust realm, and the signing key pairs it issues to
    // applications from it (RFC 7521 / RFC 7523).
    //
    // **HERE RATHER THAN AT 20a WITH THE CRYPTO REPORT, AND THAT IS THE WHOLE
    // OF WHY IT NEEDS NO SLOT.** It requires `admin-ui/admin` for the shell —
    // so a require the other way would close a cycle — and `common/pki.js`,
    // which is a LIBRARY (rule 3) and registers nothing. That is the entire
    // list, so `mgmt-api/admin_api.ts` at 19 can require it in the ORDINARY
    // DIRECTION and move no route: by then these lines have loaded it and
    // registered `/admin/pki`, and that require is a cache hit (which, since
    // #50's R1, could register nothing even if it were not).
    // `crypto_metadata.ts` could not do this because it reads an algorithm
    // table out of
    // `tls/tls_server.js` at 20, and requiring that from here would drag every
    // `/tls*` route in front of the management API's own. Rule 3e says a slot
    // is what you pay for a require that would close a cycle or move a route,
    // and not to add one by analogy.
    // -------------------------------------------------------------------------
    require('../admin-ui/pki_admin');
    this.build('common/pki_authoring', require('./pki_authoring'),
               'PkiAuthoring');
    this.build('common/certificate_details', require('./certificate_details'),
               'CertificateDetails');
    this.build('admin-core/certificate_views',
               require('../admin-core/certificate_views'),
               'CertificateViews');
    this.build('common/pqc_support', require('./pqc_support'), 'PqcSupport');
    this.build('admin-ui/pqc_badge', require('../admin-ui/pqc_badge'),
               'PqcBadge');
    this.build('admin-ui/certificate_dialog',
               require('../admin-ui/certificate_dialog'),
               'CertificateDialog');
    this.build('admin-ui/pki_admin', require('../admin-ui/pki_admin'),
               'PkiAdmin');
    this.register(app, require('../admin-ui/pki_admin'), 'admin-ui/pki_admin');
    // -------------------------------------------------------------------------
    // 18b. THE ENCRYPTION REPORT. `/admin/encryption` — what this service seals
    // at rest, with which key, under which algorithm, and how many encryptions
    // and decryptions have happened in this process.
    //
    // **SAME PLACEMENT ARGUMENT AS 18a, AND IT NEEDS NO SLOT FOR THE SAME
    // REASON.** It requires `admin-ui/admin` for the shell — a require the
    // other way would close a cycle — and `common/crypto`, `common/keystore`,
    // `common/secrets`, `common/mode` and `persistence/persistence`, every one
    // of which is a LIBRARY (rule 3) that registers nothing and every one of
    // which is already loaded by this line. So `mgmt-api/admin_api.ts` at 19
    // requires it in the ORDINARY DIRECTION and moves no route.
    //
    // It is a MONITORING page rather than a protocol one, which is a statement
    // `admin-ui/admin.ts`'s `SECTIONS` makes and this line does not: where a
    // page is FILED is decided by the question it answers, and its position in
    // the require order is decided by what it requires.
    // -------------------------------------------------------------------------
    require('../admin-ui/encryption_admin');
    this.build('admin-ui/encryption_admin',
               require('../admin-ui/encryption_admin'),
               'EncryptionAdmin');
    this.register(app, require('../admin-ui/encryption_admin'),
                  'admin-ui/encryption_admin');
    // -------------------------------------------------------------------------
    // 18c. THE DATABASE REPORT. `/admin/database` — everything PostgreSQL will
    // tell this service about itself, and the state of the schema this service
    // owns in it.
    //
    // **SAME PLACEMENT ARGUMENT AS 18a AND 18b, AND IT NEEDS NO SLOT EITHER.**
    // It requires `admin-ui/admin` for the shell and `persistence/persistence`,
    // which is a LIBRARY (rule 3) required at 4a and therefore a cache hit by
    // this line. It does NOT require `pg` and never sees a connection string:
    // every statement behind the page is a literal in
    // `persistence/persistence_postgres.js`, which owns the pool, and the
    // console asks `persistence.databaseMetrics()` for the answer.
    //
    // A MONITORING page rather than a settings one — `/admin/persistence` is
    // what this service is CONFIGURED to write down, and this is what the
    // database has DONE. That placement is `admin-ui/admin.ts`'s `SECTIONS` to
    // state and not this line's.
    // -------------------------------------------------------------------------
    require('../admin-ui/database_admin');
    this.build('admin-ui/database_admin', require('../admin-ui/database_admin'),
               'DatabaseAdmin');
    this.register(app, require('../admin-ui/database_admin'),
                  'admin-ui/database_admin');
    // -------------------------------------------------------------------------
    // 18d. THE SECRET-STORE REPORT. `/admin/secrets` — where the key-encryption
    // key and the database password come from, whether this process actually
    // read them, and what the store at the other end is doing.
    //
    // **SAME PLACEMENT ARGUMENT AS 18a, 18b AND 18c, AND IT NEEDS NO SLOT FOR
    // THE SAME REASON.** It requires `admin-ui/admin` for the shell and
    // `common/secrets`, `common/keystore` and `common/mode`, every one of which
    // is a LIBRARY (rule 3) that registers nothing and every one of which is
    // already loaded by this line — `secrets.js` is pulled in by `helpers.js`
    // at 3. So `mgmt-api/admin_api.ts` at 19 requires it in the ORDINARY
    // DIRECTION and moves no route.
    //
    // It holds no SDK and makes no request itself: every probe behind the page
    // is in `common/secrets.js`, which owns the providers, the client and the
    // login — so the login a probe makes is the same login a startup read
    // makes, and the page cannot be right about a store nobody is talking to.
    //
    // A MONITORING page rather than a settings one, and rather than a second
    // `/admin/encryption`: that page says what is SEALED and with what, and
    // this says what is at the other end of the one paragraph in it about the
    // key. `admin-ui/admin.ts`'s `SECTIONS` states the placement and this line
    // does not.
    // -------------------------------------------------------------------------
    require('../admin-ui/secrets_admin');
    this.build('admin-ui/secrets_admin', require('../admin-ui/secrets_admin'),
               'SecretsAdmin');
    this.register(app, require('../admin-ui/secrets_admin'),
                  'admin-ui/secrets_admin');
    // -------------------------------------------------------------------------
    // 18e. THE EMBEDDED PROTOCOL DEBUGGER'S REPORT (2026-09-13).
    // `/admin/debugger` — the same placement as 18a to 18d, for their reason:
    // it requires `admin-ui/admin` for the shell and nothing that registers a
    // route, and `mgmt-api/admin_api.ts` at 19 requires it in the ordinary
    // direction. It reads the listener's status LAZILY, because
    // `debugger/debugger_server.ts` requires `tls/tls_server.js` at 20. See 23h
    // for the listener itself.
    // -------------------------------------------------------------------------
    require('../debugger/debugger_admin');
    this.build('debugger/debugger_admin', require('../debugger/debugger_admin'),
               'DebuggerAdmin');
    this.register(app, require('../debugger/debugger_admin'),
                  'debugger/debugger_admin');
    // -------------------------------------------------------------------------
    // 18f. THE OAUTH 2.0 / OIDC MONITORING PAGE (2026-09-13).
    // `/admin/oauth2/monitor` — what the authorization server has done, one
    // section per mechanism, RFC 9126's pushed authorization requests first.
    //
    // The same placement as 18a to 18e, for their reason: it requires
    // `admin-ui/admin` for the shell and, through `oauth2_monitor_console.js`,
    // `admin-core/admin_views.ts`, `oauth-oidc/par.ts` and
    // `oauth-oidc/oauth2_monitor.ts` — libraries every one of which is loaded
    // by this line — so it moves no route. It cannot be required from
    // `oauth2.js` at 9, which would drag the whole console in front of the
    // authorization server. `mgmt-api/admin_api.ts` at 19 reaches the model
    // lazily through `oauth-oidc/oauth2_monitor_api.ts`.
    // -------------------------------------------------------------------------
    require('../oauth-oidc/oauth2_monitor_admin');
    this.build('oauth-oidc/oauth2_monitor_console',
               require('../oauth-oidc/oauth2_monitor_console'),
               'OAuth2MonitorConsole');
    this.build('oauth-oidc/oauth2_monitor_admin',
               require('../oauth-oidc/oauth2_monitor_admin'),
               'OAuth2MonitorAdmin');
    this.register(app, require('../oauth-oidc/oauth2_monitor_admin'),
                  'oauth-oidc/oauth2_monitor_admin');
    // -------------------------------------------------------------------------
    // 18g. THE CACHES PAGE (#74, 2026-09-17). `/admin/caches` — every cache
    // `common/cache_registry.js` knows, and one cache's entries. 18a's
    // placement and 18a's reason: the console's shell and libraries already
    // loaded, and `mgmt-api/admin_api.ts` at 19 requires it in the ordinary
    // direction. Every cache owner above has registered by this line, and one
    // that registers later still appears, because the page asks the registry
    // when it is drawn.
    // -------------------------------------------------------------------------
    require('../admin-ui/caches_admin');
    this.build('admin-ui/caches_admin', require('../admin-ui/caches_admin'),
               'CachesAdmin');
    this.register(app, require('../admin-ui/caches_admin'),
                  'admin-ui/caches_admin');
    // 18h. THE STATUS LISTS' PAGE (#38's follow-ups), 18a's placement and
    // reason: the console's shell and `oid4vc/vc_status` already loaded, and
    // `mgmt-api/admin_api` requires it.
    require('../admin-ui/vc_status_admin');
    this.build('admin-ui/vc_status_admin',
               require('../admin-ui/vc_status_admin'), 'VcStatusAdmin');
    this.register(app, require('../admin-ui/vc_status_admin'),
                  'admin-ui/vc_status_admin');
    // 18i. THE SCHEDULER'S PAGE (#49, 2026-09-22). `/admin/scheduler` —
    // every job `cluster/scheduler.ts` knows, its last run and its next.
    // 18a's placement and 18a's reason: the console's shell and the
    // scheduler (a library, loaded by the job owners above) already here,
    // and `mgmt-api/admin_api` requires it in the ordinary direction. A job
    // registered later still appears: the page asks the scheduler when it
    // is drawn.
    require('../admin-ui/scheduler_admin');
    this.build('admin-ui/scheduler_admin',
               require('../admin-ui/scheduler_admin'), 'SchedulerAdmin');
    this.register(app, require('../admin-ui/scheduler_admin'),
                  'admin-ui/scheduler_admin');
    // 18i-ii. TWO-PERSON APPROVAL (#2166): a library, no route, whose
    // expiry job is registered when it is built — so after the scheduler —
    // and which `mgmt-api/admin_api` (19) requires in the ordinary
    // direction. The administrator roster and the role permissions it reads
    // are reached lazily, at a request.
    this.build('admin-core/dual_control',
               require('../admin-core/dual_control'), 'DualControl');
    // AND THE TWO CLUSTER JOBS THAT WERE REGISTERED ONLY ON FIRST USE
    // (2026-09-28): the tracked-token purge (`common/admin_stats.js`) and the
    // tombstone sweep (`persistence/persistence_minted.js`). Both owners
    // load before the scheduler and register lazily; here, with the
    // scheduler in hand, every process — the front and each worker, which
    // both build this stack — registers them at start-up, so every node can
    // run them and every door lists them. `cluster/scheduler.ts` does the
    // same for its three sweeps at its own load; these two are called from
    // here because requiring them from there could close a load cycle.
    const jobScheduler = require('../cluster/scheduler');
    // #1955 P5: the YK-VAL nonce sweep. The store is built above and does
    // not require the scheduler; this is where the scheduler is in hand.
    require('./yubiotp_store').installScheduler(jobScheduler);
    // #3426: the record that an application's tokens ended, removed once
    // nothing issued before the end can be good. `applications.js` is
    // loaded long before; it does not require the scheduler at load.
    require('./applications').installTokenEndSweep(jobScheduler);
    require('./ssh_user_ca').installScheduler(jobScheduler);
    // #2050: the SSH user certificates on their holders' entries, kept in
    // step with the register (`ssh-user-ca.entries`), for the same reason.
    require('./ssh_issued').installScheduler(jobScheduler);
    // #2051: the tokens on their holders' entries (`hardware-tokens.entries`)
    // and the manual rebuild of their indexes from them, for the same
    // reason.
    require('./token_entries').installScheduler(jobScheduler);
    require('./admin_stats').ensureTokenPurgeJob(jobScheduler);
    require('../persistence/persistence_minted')
      .ensureTombstoneJob(jobScheduler);
    // And the expired-row purge (#333), for the same reason.
    require('../persistence/persistence_minted')
      .ensureExpiryPurgeJob(jobScheduler);
    // AND THE EXPIRED CONTINUATION CHAINS (#3513), for the same reason.
    require('../oauth-oidc/identity_continuation').scheduleJobs();
    // AND THE MEMORY REPORT (#341): `process.memory-report`, a per-process
    // job every process registers here for the same reason, whose owner is
    // a leaf `server.js` loads before the stack.
    require('./process_memory').ensureReportJob(jobScheduler);
    // AND KEY RESIDENCY (ASVS 11.7.2): `keys.memory-residency`, per process
    // for the same reason — each process drops its own idle data keys and
    // looks at its own secure heap.
    require('./memory_protection').ensureJob(jobScheduler);
    // AND THE SPIFFE TARGET RECONCILE (#323): `spiffe.target-reconcile`, a
    // cluster job every process registers here for the same reason. It is
    // off outside an ECS task. The front process also reconciles once it
    // is listening and deregisters itself as it stops (`server.js`); a
    // request worker only registers the job.
    require('../cluster/spiffe_targets').ensureJob(jobScheduler);
    // 18i-report. REPORTING (#956). The module registers its six scheduler
    // jobs at load, so it belongs after the scheduler is in hand. oauth2
    // and authn are already loaded, which the API's lazy dependencies need.
    // The two paths collide with nothing.
    this.register(app, require('../report/report_app'), 'report/report_app');
    this.register(app, require('../report/report_api'), 'report/report_api');
    // 18j. RISK SCORING (#62 P1, 2026-09-22): the store, the datasets and
    // the failure history are LIBRARIES (rule 3) that register no route, and
    // then Monitoring → Risk, for 18a's reason — the console's shell and the
    // scheduler (whose two risk jobs the datasets module registers when it
    // is wired) are loaded, and `mgmt-api/admin_api` requires the page.
    // Nothing loads the three libraries before this line: `persistence.js`
    // and `credentials.ts` reach them lazily, at run time.
    this.build('risk/risk_store', require('../risk/risk_store'), 'RiskStore');
    this.build('risk/risk_terms', require('../risk/risk_terms'), 'RiskTerms');
    this.build('risk/risk_datasets', require('../risk/risk_datasets'),
               'RiskDatasets');
    this.build('risk/risk_failures', require('../risk/risk_failures'),
               'RiskFailures');
    // The dataset upload (#215): a library that streams an uploaded file to
    // disk and hands it to the datasets above; its per-process clean-up job
    // is registered when it is wired. Before the page, whose upload route
    // and `mgmt-api/admin_api`'s both call it.
    this.build('risk/risk_upload', require('../risk/risk_upload'),
               'RiskUpload');
    // The Pwned Passwords screen (#62 P6): a library every password door
    // reaches lazily. Built here, with the risk modules it belongs beside.
    this.build('common/breached_passwords',
               require('./breached_passwords'), 'BreachedPasswords');
    // GOOGLE'S ANDROID ATTESTATION STATUS LIST, CONSULTED (#256): a library
    // the two Android verifiers reach lazily, whose list is the risk dataset
    // above; it registers its download and recheck jobs when built, and no
    // route. Here, beside the datasets it reads.
    this.build('common/attestation_revocation',
               require('./attestation_revocation'), 'AttestationRevocation');
    // 18j-iv. THE PASSKEY REPORT (#942): a library that registers its
    // recount job when built, and no route. Here, beside the other
    // libraries a scheduler job owns, and BEFORE `ldap/ldap_server` (21),
    // whose require fills its directory slot through the facades and whose
    // two key-writing doors note there — a facade asked before this line
    // would build a default instance the root could then not install.
    this.build('common/passkey_report', require('./passkey_report'),
               'PasskeyReport');
    // 18j-v. THE CLIENTS A PASSKEY REGISTRATION OFFERS NO ML-DSA (#1112):
    // a library that registers its sweep job when built, and no route —
    // here for the same reason as the report above. The ceremony module
    // (built near the top) and the credential store require it at load,
    // and reach its facades only at a ceremony, never while loading.
    this.build('common/passkey_clients', require('./passkey_clients'),
               'PasskeyClients');
    // 18j-v-b. THE AGENT STORES' RETENTION JOB (#3028): a library that
    // registers its job when built, and no route.
    this.build('common/agent_retention', require('./agent_retention'),
               'AgentRetention');
    // 18j-vi. STARTED POST-LOGIN ACTIVITIES (#1111): a library that registers
    // its scheduler job when built, and no route — so here, with the
    // scheduler in hand, beside the passkey report. It reaches the
    // directory, the mail uses and the post-login module LAZILY, at run
    // time; requiring `ldap/ldap_server` (21) from here would drag its
    // routes forward.
    this.build('common/post_login_activities',
               require('./post_login_activities'), 'PostLoginActivities');
    // 18j-vi-b. THE MAIL-ENCRYPTION ACTIVITY (#2009 P2): a library that
    // registers its scheduler job (the kept classical OpenPGP keys
    // removed) when built, and no route — here with the scheduler in hand,
    // for the reason above. It requires `openpgp_keys`, built long before;
    // `post_login.ts` reaches it lazily from the activities' table, so
    // building it here moves nothing.
    this.build('common/post_login_mail', require('./post_login_mail'),
               'PostLoginMail');
    // 18j-vi-c. THE PIV CERTIFICATE RE-ISSUE (#2009 P3): a library and no
    // route or job, whose `piv.supersedes` store has to be declared before
    // the minted rows are restored. Everything it reads is reached at the
    // moment of use; `post_login.ts` and `authn.ts` reach it lazily.
    this.build('common/post_login_piv', require('./post_login_piv'),
               'PostLoginPiv');
    // 18j-vi-d. CREDENTIAL EXPIRY REMINDERS (#2247): a library that
    // registers its scheduler job and its entry-observer watcher when
    // built, and no route — here with the scheduler in hand, for the
    // reason above, and before `ldap/ldap_server` (21), whose writes the
    // watcher is told of. It reaches the directory and the mail uses
    // LAZILY, at run time; its `credential_expiry.due` store is declared at
    // load, before the minted rows are restored.
    this.build('common/credential_expiry', require('./credential_expiry'),
               'CredentialExpiry');
    // 18j-vi-d-2. SELF-REGISTRATION JOBS (#1395): a library that registers
    // its two cluster jobs and its stsMailVerified watcher when built, and
    // no route. Beside credential expiry, with the scheduler in hand, and
    // before ldap/ldap_server (21), whose writes the watcher is told of.
    // The directory and the console's delete are required at run time.
    this.build('common/registration_jobs', require('./registration_jobs'),
               'RegistrationJobs');
    // 18j-vi-e. RETENTION (ASVS 5.0.0 14.2.7): identity-verification
    // evidence expires, and dormant and disabled accounts are flagged. Two
    // libraries that register their scheduler jobs and their entry-observer
    // watchers when built, and no route — 18j-vi-d's placement and reason.
    // Each reaches the directory (and the console's actions, the audit log)
    // LAZILY, at run time; their stores are declared at load, before the
    // minted rows are restored. `identity_assurance.ts` and
    // `admin_stats.js` find them in `require.cache`, so nothing requires
    // them earlier.
    this.build('common/ida_evidence_retention',
               require('./ida_evidence_retention'), 'IdaEvidenceRetention');
    this.build('common/account_review', require('./account_review'),
               'AccountReview');
    // 18j-vi-f. CLAIMS LOCALES (#1328): a library that registers its
    // entry-observer watcher when required, and no route. Before
    // ldap/ldap_server (21), whose require fills the directory slot.
    // oauth2 requires it lazily, at issuance. Requiring the directory
    // from here would drag its routes forward; this module does not.
    require('./claim_locales');
    // 18j-vii. AUDIT EXPORT (#641): a library that registers its per-process
    // job when built, and no route. Here, with the scheduler in hand, and
    // before the management API spreads its operations. Requiring
    // `ldap/ldap_server` from here would drag its routes forward; this
    // module does not.
    this.build('common/audit_export', require('./audit_export'),
               'AuditExport');
    // 18j-vii-b. THE TRANSACTION REGISTRY (#2447): a library that registers
    // its three jobs when built, and no route. Here, with the scheduler in
    // hand, and before the directory. The account, management, report,
    // authentication and GNAP APIs reach it lazily.
    // Requiring `ldap/ldap_server` from here would drag its routes forward;
    // this module does not.
    this.build('common/transactions', require('./transactions'),
               'Transactions');
    // 18j-viii. THE VALIDATION DOOR AND THE SIGNER TRUSTSTORE (#1360): libraries
    // with no route. Before `ldap/ldap_server` (21), whose require fills the
    // store's directory slot through its facades (a facade asked before this
    // line would build a default instance the root could then not install),
    // and after the scheduler, for the door's one job.
    this.build('common/signer_truststore', require('./signer_truststore'),
               'SignerTruststore');
    require('./certificate_trust').install();
    require('./certificate_pins').install();
    this.build('risk/risk_engine', require('../risk/risk_engine'),
               'RiskEngine');
    require('../admin-ui/risk_admin');
    this.build('admin-ui/risk_admin', require('../admin-ui/risk_admin'),
               'RiskAdmin');
    this.register(app, require('../admin-ui/risk_admin'),
                  'admin-ui/risk_admin');
    // 18j-ii. MONITORING → GEOLOCATION (#255, 2026-09-26). 18a's placement
    // and 18a's reason: the console's shell and the risk libraries above
    // are loaded, and `mgmt-api/admin_api` requires the page. The map is a
    // library (`geo_map.ts`, rule 3) built just before it.
    this.build('admin-ui/geo_map', require('../admin-ui/geo_map'), 'GeoMap');
    require('../admin-ui/geolocation_admin');
    this.build('admin-ui/geolocation_admin',
               require('../admin-ui/geolocation_admin'), 'GeolocationAdmin');
    this.register(app, require('../admin-ui/geolocation_admin'),
                  'admin-ui/geolocation_admin');
    // 18k. THE MODE'S PAGE (#181, 2026-09-23). `/admin/mode` — what
    // `global.mode` changes and what is in force in the realm, drawn from
    // `common/mode.js`'s `report()`. 18a's placement and 18a's reason: the
    // console's shell and `mode.js` (a leaf every module above loaded) are
    // here, and `mgmt-api/admin_api` requires it in the ordinary direction.
    require('../admin-ui/mode_admin');
    this.build('admin-ui/mode_admin', require('../admin-ui/mode_admin'),
               'ModeAdmin');
    this.register(app, require('../admin-ui/mode_admin'),
                  'admin-ui/mode_admin');
    // 18k-iii. LISTENERS (#423, 2026-10-02). `/admin/listeners` — every
    // socket, the TLS policy and client authentication each is held to, the
    // custom listeners (#472), and the Listeners, TLS and Custom listeners
    // settings. 18a's placement and 18a's reason: the console's shell and
    // libraries already loaded, `tls/tls_server` (20) and
    // `tls/listeners` reached lazily when the page is drawn, and
    // `mgmt-api/admin_api` requires it. Its paths are in NEVER_DISPATCHED.
    require('../admin-ui/listeners_admin');
    this.build('admin-ui/listeners_admin',
               require('../admin-ui/listeners_admin'), 'ListenersAdmin');
    this.register(app, require('../admin-ui/listeners_admin'),
                  'admin-ui/listeners_admin');
    // 18k-iv. MALWARE SCANNING (#1501): 18a's placement and reason.
    this.build('admin-ui/malware_scan_admin',
               require('../admin-ui/malware_scan_admin'), 'MalwareScanAdmin');
    this.register(app, require('../admin-ui/malware_scan_admin'),
                  'admin-ui/malware_scan_admin');
    // 18k-v. PORTAL PAGES (#2452): which column pages of the user portal
    // this realm shows, grouped as that portal's sidebar. 18a's placement
    // and reason: the console's shell is here, the page is that one
    // settings form, and `mgmt-api/admin_api` requires it when the page is
    // drawn. registerRoutes() is empty, for malware's reason: the
    // management API draws the page.
    this.build('admin-ui/portal_pages_admin',
               require('../admin-ui/portal_pages_admin'), 'PortalPagesAdmin');
    this.register(app, require('../admin-ui/portal_pages_admin'),
                  'admin-ui/portal_pages_admin');
    // 18k-ii. CELLS (#98, 2026-09-28). `/admin/cells` — the cell map, the
    // store's tiers, the channel, the Cells settings and another cell's
    // residents. 18a's placement and 18a's reason: the console's shell and
    // the cell libraries (loaded by `app.js` and persistence far above) are
    // here, and `mgmt-api/admin_api` requires it in the ordinary direction.
    // Its registerRoutes() also registers its two inter-cell operations.
    require('../admin-ui/cells_admin');
    this.build('admin-ui/cells_admin', require('../admin-ui/cells_admin'),
               'CellsAdmin');
    this.register(app, require('../admin-ui/cells_admin'),
                  'admin-ui/cells_admin');
    // 18l. MAIL (#63, 2026-09-22): Server configuration → Mail and
    // Monitoring → Mail outbox, one module for both. 18a's placement and 18a's
    // reason: the console's shell and the channel (built with the portal,
    // above) already here, and `mgmt-api/admin_api` requires it.
    require('../admin-ui/mail_admin');
    this.build('admin-ui/mail_admin', require('../admin-ui/mail_admin'),
               'MailAdmin');
    this.register(app, require('../admin-ui/mail_admin'),
                  'admin-ui/mail_admin');
    // 18m. GRANT MANAGEMENT (#142): Monitoring → Grants, beside Consent. 18a's
    // placement and 18a's reason: the console's shell and the grant register
    // (built at 9) already loaded, and `mgmt-api/admin_api` reads the API's
    // routes out of `grant_management_api`, built below.
    require('../oauth-oidc/grant_management_admin');
    this.build('oauth-oidc/grant_management_admin',
               require('../oauth-oidc/grant_management_admin'),
               'GrantManagementAdmin');
    this.register(app, require('../oauth-oidc/grant_management_admin'),
                  'oauth-oidc/grant_management_admin');
    // 18n. CLAIMS PROVIDERS (#147): /admin/claim-providers, beside
    // Federation. 18a's placement and 18a's reason: the console's shell and
    // the register (built with `oauth2`'s libraries) already loaded, and
    // `mgmt-api/admin_api` reads the API's routes out of
    // `claims_providers_api`, built below.
    require('../oauth-oidc/claims_providers_admin');
    this.build('oauth-oidc/claims_providers_admin',
               require('../oauth-oidc/claims_providers_admin'),
               'ClaimsProvidersAdmin');
    this.register(app, require('../oauth-oidc/claims_providers_admin'),
                  'oauth-oidc/claims_providers_admin');
    // 18o. PROVIDER COMMANDS AND OUTBOUND DELIVERIES (#151): /admin/commands
    // and /admin/deliveries, 18a's placement and 18a's reason. The library
    // they read (`provider_commands`) is BUILT at 23b-iv, after the
    // directory, and reached here only through its forwarders at request
    // time; `mgmt-api/admin_api` reads the API's routes out of
    // `provider_commands_api`, built below.
    this.build('oauth-oidc/provider_commands_admin',
               require('../oauth-oidc/provider_commands_admin'),
               'ProviderCommandsAdmin');
    this.register(app, require('../oauth-oidc/provider_commands_admin'),
                  'oauth-oidc/provider_commands_admin');
    // 18p. FOREIGN SSF TRANSMITTERS (#153): /admin/ssf/transmitters, 18a's
    // placement and 18a's reason; the library (built at 23b-v) is reached
    // through its forwarders at request time only.
    this.build('ssf/ssf_transmitters_admin',
               require('../ssf/ssf_transmitters_admin'),
               'SsfTransmittersAdmin');
    this.register(app, require('../ssf/ssf_transmitters_admin'),
                  'ssf/ssf_transmitters_admin');

    // 18q. DEVICES (#164, #218): Directory → Devices, Protocols → Device
    // registration and Monitoring → Devices, one module for the three. 18a's
    // placement and 18a's reason: the console's shell, the device register
    // (built with `credentials` above) and the authorization server (9),
    // whose `sessionIsLive()` it asks, already loaded, and
    // `mgmt-api/admin_api` requires it. `/admin/ldap/devices` is
    // `ldap/ldap_server.js`'s, at 21.
    require('../admin-ui/devices_admin');
    this.build('admin-ui/devices_admin', require('../admin-ui/devices_admin'),
               'DevicesAdmin');
    // NO register(): its one route, development's compliance test control,
    // was deleted by #597, and its three pages are the static console's.
    // 18r. ATTRIBUTE SOURCES (#94): Directory → Attribute sources. The
    // library first — a register whose wire step puts the
    // `attribute-sources.refresh` job on the scheduler (built at 18i), and
    // whose directory slot `ldap/ldap_server.js` fills at 21 into a holder of
    // its own, so that order cannot matter — then the page, 18a's placement
    // and 18a's reason. `mgmt-api/admin_api` spreads `attribute_sources_api`'s
    // routes, built below with the other API modules.
    this.build('attribute-sources/attribute_sources',
               require('../attribute-sources/attribute_sources'),
               'AttributeSources');
    require('../attribute-sources/attribute_sources_admin');
    this.build('attribute-sources/attribute_sources_admin',
               require('../attribute-sources/attribute_sources_admin'),
               'AttributeSourcesAdmin');
    this.register(app, require('../attribute-sources/attribute_sources_admin'),
                  'attribute-sources/attribute_sources_admin');
    // 18r-ii. THE SECRET PUSH DESTINATIONS (#221 P3): Directory → Secret
    // destinations. A library and no route — the realm's application entries
    // declared for `secret-destination` are the register, and the page is
    // the static console's (`admin-ui/web_secret_destinations.ts`) — built
    // here, beside the other Directory register, after `applications` and
    // `secrets` (libraries loaded long before), and before
    // `mgmt-api/admin_api`, which spreads `secret_destinations_api`'s routes.
    this.build('common/secret_destinations',
               require('./secret_destinations'), 'SecretDestinations');
    // THE NODE SNAPSHOTS (#332, 2026-09-28), a library the two pages below
    // hand their views to: built here, before them, so the instance they
    // reach is the root's. It registers its scheduler job when the first
    // page hands over its view, in 18s's register().
    this.build('cluster/node_snapshots', require('../cluster/node_snapshots'),
               'NodeSnapshots');
    // 18s. THE WORKER POOLS' PAGE (#327, 2026-09-28). `/admin/worker-pools` —
    // the request and hosted-surface pools of this node. Worker threads
    // since #364; no post-quantum pool since #363. 18a's placement and
    // 18a's reason: the console's shell is here, the pool module is a
    // library reached lazily when a page is drawn, and
    // `mgmt-api/admin_api` requires it in the ordinary direction.
    require('../admin-ui/worker_pools_admin');
    this.build('admin-ui/worker_pools_admin',
               require('../admin-ui/worker_pools_admin'), 'WorkerPoolsAdmin');
    this.register(app, require('../admin-ui/worker_pools_admin'),
                  'admin-ui/worker_pools_admin');
    // 18t. NODE HEALTH (#329, 2026-09-28). `/admin/node-health` — the
    // container's CPU and memory from its cgroup, and every process of this
    // node. 18s's placement and 18a's reason: the console's shell, the pools
    // and the debugger's api reached lazily when a page is drawn, and
    // `mgmt-api/admin_api` requires it in the ordinary direction.
    require('../admin-ui/node_health_admin');
    this.build('admin-ui/node_health_admin',
               require('../admin-ui/node_health_admin'), 'NodeHealthAdmin');
    this.register(app, require('../admin-ui/node_health_admin'),
                  'admin-ui/node_health_admin');
    // The management API: everything that console shows and everything it can
    // change, at /admin-api, over JSON. It must come AFTER admin.js and the
    // order is a dependency rather than a preference — it requires that module
    // for the four action functions and the per-page JSON views, and calls
    // nothing else, which is what makes it incapable of holding a second
    // opinion about what a revocation means. Its OpenAPI document is built from
    // its own route table (admin_api.js -> admin_api_spec.js), so an operation
    // cannot be undocumented.
    require('../mgmt-api/admin_api');
    this.build('mgmt-api/admin_api_spec', require('../mgmt-api/admin_api_spec'),
               'AdminApiSpec');
    this.build('mgmt-api/admin_api_docs', require('../mgmt-api/admin_api_docs'),
               'AdminApiDocs');
    this.build('acme/acme_api', require('../acme/acme_api'), 'AcmeApi');
    this.build('est/est_api', require('../est/est_api'), 'EstApi');
    this.build('scep/scep_api', require('../scep/scep_api'), 'ScepApi');
    this.build('oidfed/oidfed_api', require('../oidfed/oidfed_api'),
               'OidfedApi');
    this.build('oauth-oidc/oauth2_monitor_api',
               require('../oauth-oidc/oauth2_monitor_api'),
               'OAuth2MonitorApi');
    this.build('oauth-oidc/grant_management_api',
               require('../oauth-oidc/grant_management_api'),
               'GrantManagementApi');
    this.build('oauth-oidc/claims_providers_api',
               require('../oauth-oidc/claims_providers_api'),
               'ClaimsProvidersApi');
    this.build('attribute-sources/attribute_sources_api',
               require('../attribute-sources/attribute_sources_api'),
               'AttributeSourcesApi');
    this.build('mgmt-api/secret_destinations_api',
               require('../mgmt-api/secret_destinations_api'),
               'SecretDestinationsApi');
    // THE AUTHZEN TAB'S LIBRARY AND OPERATIONS (#563), spread by
    // `mgmt-api/admin_api` into its table. Libraries: they register no
    // route, and `ldap/ldap_server` (21) fills the library's directory slot.
    this.build('authzen/authzen_admin', require('../authzen/authzen_admin'),
               'AuthzenAdmin');
    this.build('mgmt-api/authzen_api', require('../mgmt-api/authzen_api'),
               'AuthzenApi');
    // PROTOCOLS -> UMA'S OPERATIONS (#1195), spread by `mgmt-api/admin_api`
    // as AuthZEN's are. It reaches `uma/uma_console` (23d-ii) lazily.
    this.build('mgmt-api/uma_api', require('../mgmt-api/uma_api'), 'UmaApi');
    // MONITORING -> PASSKEYS' OPERATIONS (#942), spread by
    // `mgmt-api/admin_api` into its table as the destinations' are.
    this.build('mgmt-api/passkey_report_api',
               require('../mgmt-api/passkey_report_api'),
               'PasskeyReportApi');
    // #1111: the started post-login activities' operations, spread by
    // `mgmt-api/admin_api` into its table as the passkey report's are.
    this.build('mgmt-api/post_login_activities_api',
               require('../mgmt-api/post_login_activities_api'),
               'PostLoginActivitiesApi');
    // #1955 P1: the hardware token operations, spread the same way; the
    // register (built beside the credential store) is reached lazily.
    this.build('mgmt-api/hardware_tokens_api',
               require('../mgmt-api/hardware_tokens_api'),
               'HardwareTokensApi');
    // #1955 P6: the OpenPGP operations, spread the same way; the module
    // (built beside the token register) is reached lazily.
    this.build('mgmt-api/openpgp_api', require('../mgmt-api/openpgp_api'),
               'OpenPgpApi');
    // #3028: the agent operations, spread the same way. The register is
    // built beside the device register and reached from the handlers.
    // Building the API here, before admin_api, is what makes ROUTES
    // exist when that spread runs.
    this.build('mgmt-api/agents_api', require('../mgmt-api/agents_api'),
               'AgentsApi');
    // #641: the audit export operations, spread by `mgmt-api/admin_api`.
    // The register is built at 18j-vii and reached from the handlers lazily.
    this.build('mgmt-api/audit_export_api',
               require('../mgmt-api/audit_export_api'), 'AuditExportApi');
    // #717: the sign-in appearance operations, spread by `mgmt-api/admin_api`.
    // `common/branding` is built with the shell's libraries and reached from
    // the handlers lazily.
    this.build('mgmt-api/branding_api',
               require('../mgmt-api/branding_api'), 'BrandingApi');
    // #1396: the conditional-access operations, spread by admin_api.
    // The service is built at 23c, after the PDP, and a handler reaches
    // it lazily. Building the API here, before admin_api, is what makes
    // ROUTES exist when that spread runs.
    this.build('mgmt-api/conditional_access_api',
               require('../mgmt-api/conditional_access_api'),
               'ConditionalAccessApi');
    // #552: the outbound SCIM clients' operations; the client itself is built
    // at 22, beside the SCIM server, and reached from here lazily.
    this.build('mgmt-api/scim_clients_api',
               require('../mgmt-api/scim_clients_api'), 'ScimClientsApi');
    this.build('oauth-oidc/provider_commands_api',
               require('../oauth-oidc/provider_commands_api'),
               'ProviderCommandsApi');
    this.build('ssf/ssf_transmitters_api',
               require('../ssf/ssf_transmitters_api'), 'SsfTransmittersApi');
    // #3028: delegation and session operations, spread by admin_api
    // the same way the agent register is. Building them here, before
    // admin_api, is what makes ROUTES exist when that spread runs,
    // and the instance stays the root's.
    this.build('mgmt-api/agent_delegations_api',
               require('../mgmt-api/agent_delegations_api'),
               'AgentDelegationsApi');
    this.build('mgmt-api/agent_platforms_api',
               require('../mgmt-api/agent_platforms_api'),
               'AgentPlatformsApi');
    this.build('mgmt-api/agent_hosts_api',
               require('../mgmt-api/agent_hosts_api'),
               'AgentHostsApi');
    this.build('mgmt-api/agent_holds_api',
               require('../mgmt-api/agent_holds_api'),
               'AgentHoldsApi');
    this.build('mgmt-api/agent_evidence_api',
               require('../mgmt-api/agent_evidence_api'),
               'AgentEvidenceApi');
    this.build('mgmt-api/agent_decisions_api',
               require('../mgmt-api/agent_decisions_api'),
               'AgentDecisionsApi');
    this.build('mgmt-api/agent_accountability_api',
               require('../mgmt-api/agent_accountability_api'),
               'AgentAccountabilityApi');
    this.build('mgmt-api/agent_sessions_api',
               require('../mgmt-api/agent_sessions_api'),
               'AgentSessionsApi');
    this.build('mgmt-api/agent_continuations_api',
               require('../mgmt-api/agent_continuations_api'),
               'AgentContinuationsApi');
    this.build('mgmt-api/admin_api', require('../mgmt-api/admin_api'),
               'AdminApi');
    this.register(app, require('../mgmt-api/admin_api'), 'mgmt-api/admin_api');
    // 19a. THE API EXPLORER, which is a page of the CONSOLE and not of that
    // API.
    //
    // It was `GET /admin-api/docs` until 2026-09-09, when that API began
    // requiring an access token — and a browser navigating to a URL carries
    // none, so the one page in this service written to be opened in a browser
    // had become the one page a browser could not open. It is
    // `/admin/api-explorer` now, behind the console's session and roles.
    //
    // AFTER BOTH of the modules above and for two different reasons: it
    // requires `admin.js` (18) for the shell and the gate, and `admin_api.js`
    // (19) for the route table its OpenAPI document is built from. Both are
    // plain requires in the ordinary direction — neither of those files knows
    // this one exists, so there is no cycle to close and no route to move. It
    // is a file of its own for `crypto_metadata.ts`'s reason: putting it in
    // `admin.ts` would mean that module requiring the management API, which
    // would have dragged every `/admin-api` route ahead of the console's own
    // before #50's R1 — and still closes a cycle, since the management API
    // requires the console.
    require('../admin-ui/api_explorer');
    this.build('admin-ui/api_explorer', require('../admin-ui/api_explorer'),
               'ApiExplorer');
    this.register(app, require('../admin-ui/api_explorer'),
                  'admin-ui/api_explorer');
    // TLS / mutual TLS. It registers its views (/tls/sign-in,
    // /tls/server-certificate and the rest) at require time, and
    // holds the certificate the main port, LDAPS 636 and the debugger listener
    // present and the client truststore the main port asks with. **It owns no
    // socket since 2026-09-16**, when its 8443 and 9443 listeners were deleted
    // and a client certificate began arriving on the main port; its `listen()`
    // is a no-op kept so `server.js`'s call site did not change
    // (`tls/CLAUDE.md`).
    //
    // Its position used to be free. It is not any more: ldap_server.js below
    // serves this module's server certificate on 636, so it requires this file
    // — and node would load it here whatever this line said. Saying it
    // explicitly is what keeps "the order in this file is the route order"
    // true.
    const tlsServer = require('../tls/tls_server');
    // -------------------------------------------------------------------------
    // 20-slot. THE CLIENT-CERTIFICATE TRUSTSTORE, HANDED TO THE CONSOLE
    // (2026-09-12).
    //
    // `admin.setTruststore()` is an inverted hook (rule 3e) and this is the one
    // slot in the service filled HERE rather than by the module that owns what
    // it carries. The ordinary shape — `tls/tls_server.js` requiring
    // `admin-ui/admin` at its own top level and filling it — does not work, and
    // the reason is the real load order rather than the one written above: that
    // module is first loaded from INSIDE `admin.js`'s require, through
    // `admin-core/admin_views.ts` → `spiffe/spiffe_auth.ts`. A require of
    // `admin.js` from there is a cycle and hands back its half-built exports,
    // on which `setTruststore` is not yet defined. Here both modules are whole,
    // and so is every process that runs the stack — `server.js`'s and every
    // request worker's.
    //
    // A process that never loads this file (an in-process test) has an unfilled
    // slot, and `/admin/tls/trust` then says the truststore is not installed
    // rather than drawing an empty one.
    // -------------------------------------------------------------------------
    require('../admin-ui/admin').setTruststore(tlsServer.truststore);
    // -------------------------------------------------------------------------
    // GET /admin/crypto-metadata — the console's report on what this service
    // does with cryptography, for every identity service it advertises.
    //
    // ITS POSITION IS A DEPENDENCY AND NOT A PREFERENCE, and it is an unusual
    // one: this module reads an algorithm table out of eleven other modules,
    // and requiring one of them that this file has not yet loaded would have
    // REGISTERED ITS ROUTES HERE (rule 1). Since #50's R1 that is still true of
    // the JavaScript ones (`tls_server`, `krb5_kdc`), and a converted one would
    // run its load-time code here instead. Here, everything it reaches for is
    // already loaded, so every one of its requires is a cache hit that
    // registers nothing and moves nothing:
    //
    //   after ./admin-ui/admin     for the console SHELL and its gate — express
    //                              applies middleware only to routes added
    //                              after it, so this page is behind the
    //                              sign-on and the two roles by construction
    //   after ./oauth-oidc/oauth2  the ID Token and UserInfo signing lists, and
    //                              dpop.js's DPoP filter over the shared table
    //   after ./authn/authn        webauthn.js's COSE tables
    //   after ./kerberos/krb5_kdc  the encryption type codec
    //   after ./tls/tls_server     the server certificate — THE ONE THAT
    //                              DECIDES THIS LINE'S PLACE. Every other
    //                              dependency is satisfied several requires
    //                              earlier; this is the last of them, which is
    //                              why the module sits immediately below that
    //                              one.
    //
    // It fills admin.js's setCryptoReporter() so that GET /admin-api/crypto can
    // mirror the page without the management API requiring this file — a
    // require in that direction would drag every one of tls_server's routes
    // (and, before #50's R1, this page's) ahead of the management API's own.
    // And ./sts_metadata.ts, last in this file, hands it the protocol family
    // list so that the two pages' idea of what this service advertises is
    // checked rather than agreed by hand.
    // -------------------------------------------------------------------------
    require('../admin-ui/crypto_metadata');
    // #2012: the certificate sign-in handoff, `GET /authn/certificate/
    // continue`. After `tls/tls_server` (20), whose screen door it asks, and
    // `authn/authn` (8), whose session it reads — both at the request, so the
    // order is for a reader; its one path collides with nothing.
    const certificateHandoff = require('../tls/certificate_handoff');
    this.build('tls/certificate_handoff', certificateHandoff,
               'CertificateHandoff');
    this.register(app, certificateHandoff, 'tls/certificate_handoff');
    this.build('ldap/ldap_cluster_connections',
               require('../ldap/ldap_cluster_connections'),
               'LdapClusterConnections');
    this.build('xacml/xacml_store', require('../xacml/xacml_store'),
               'XacmlStore');
    this.build('xacml/xacml_pep_registry',
               require('../xacml/xacml_pep_registry'),
               'PepRegistry');
    this.build('xacml/xacml_pip', require('../xacml/xacml_pip'), 'XacmlPip');
    this.build('scim/scim_auth', require('../scim/scim_auth'), 'ScimAuth');
    this.build('ssf/ssf_auth', require('../ssf/ssf_auth'), 'SsfAuth');
    this.build('admin-ui/crypto_metadata',
               require('../admin-ui/crypto_metadata'),
               'CryptoMetadata');
    this.register(app, require('../admin-ui/crypto_metadata'),
                  'admin-ui/crypto_metadata');
    // The embedded LDAPv3 directory (RFC 4511), built on the node-ldapjs
    // submodule. Like the two Kerberos modules it registers its HTTP views at
    // require time (the `/admin/ldap/*` console pages) and starts its TCP
    // listeners from `server.js`'s listen(), for the same reason: binding port
    // 389 is privileged and can fail, and a require that throws takes the whole
    // service down where a route cannot.
    //
    // It must come AFTER admin.js, and that is a dependency rather than a
    // preference: it installs itself as admin_stats.js's user observer, which
    // is how an entry appears under ou=users for anybody who authenticates
    // through ANY protocol here. Requiring it earlier would work too — nothing
    // authenticates during require — but keeping it beside the console is what
    // makes the pairing visible to the next reader.
    //
    // It must also come after ./tls_server above, and THAT one is not optional:
    // its LDAPS listener on 636 serves the certificate and key that module
    // generates, so requiring it first is what makes the route order in this
    // file the real one rather than a fiction node quietly corrects.
    const ldapServer = require('../ldap/ldap_server');
    // SCIM 2.0 (RFC 7642, 7643, 7644) — the fifteenth family, and the one whose
    // whole purpose is to WRITE. It provisions into the directory above, entry
    // for entry, with no store of its own: a POST /scim/v2/Users and an ldapadd
    // write the same entry, so a person provisioned over SCIM appears on
    // /admin/users, carries the credential-claim attributes /admin/vc selects,
    // and lands in whatever group a client puts them in.
    //
    // It must come AFTER ./ldap_server, and that is a dependency rather than a
    // preference: it requires that module for the twelve functions that make
    // ou=users and ou=groups a store, and requiring it any earlier would pull
    // every /ldap route into the express router at that point. It is NOT one of
    // that file's five inverted hooks — there is no cycle and no route moves,
    // which is rule 3e's test, and this proposal fails it both ways round, so
    // it is a plain require.
    //
    // Unlike the three socket owners above it, it starts nothing: it is HTTP
    // all the way down, so requiring it is the whole of its installation.
    require('../scim/scim');
    this.build('scim/scim', require('../scim/scim'), 'Scim');
    this.register(app, require('../scim/scim'), 'scim/scim');
    // #552: the outbound SCIM client, a library and no route — its clients are
    // application entries, its wire step listens to the directory (filled at
    // 21, above) and registers the `scim-client.deliver` and
    // `scim-client.reconcile` scheduler jobs. Beside the server for a reader;
    // `mgmt-api/admin_api` reaches it through `scim_clients_api` lazily.
    this.build('scim/scim_client', require('../scim/scim_client'),
               'ScimClients');
    // #1955 P6: the Web Key Directory (`/.well-known/openpgpkey/*`), after
    // the directory (21) whose slot it reads people through. Its paths
    // collide with nothing, so this place is for a reader: beside the other
    // surface that publishes what a person's entry holds.
    this.register(app, require('./openpgp_keys'), 'common/openpgp_keys');
    // SPIFFE — the sixteenth family, and the third family here (after Kerberos
    // and the directory) whose own listeners are started from `server.js`'s
    // listen() rather than at require time.
    //
    // Three server-side surfaces: the BUNDLE ENDPOINT (plain HTTPS, registered
    // by the `register()` call below), the WORKLOAD API and the SPIRE SERVER
    // API (both gRPC, on a Unix socket and a TCP port each). The gRPC
    // listeners are invisible to /admin/sts-metadata for the same reason the
    // KDC's and the directory's sockets are, so they are described by hand
    // there.
    //
    // It must come AFTER ./ldap_server, and it is a dependency rather than a
    // preference: the SPIFFE registry's store is the directory under ou=spiffe,
    // and that module fills spiffe_registry.js's setDirectory() slot at ITS
    // require time. Requiring this any earlier would leave the registry with no
    // store at the moment the seed entries are written.
    //
    // The 636/8081 certificate is NOT shared with this. The SPIFFE authority
    // signs identities in a trust domain and the TLS certificate identifies a
    // host, so since 2026-09-11 each is its own Issuing CA — `spiffe` under the
    // realm's Intermediate, `tls` under the process's — and the only thing they
    // share is the service Root an operator installs. See spiffe_ca.js and
    // common/CLAUDE.md (3w).
    const spiffeServer = require('../spiffe/spiffe_server');
    this.build('spiffe/spiffe_grpc', require('../spiffe/spiffe_grpc'),
               'SpiffeGrpc');
    this.build('spiffe/spiffe_workload', require('../spiffe/spiffe_workload'),
               'SpiffeWorkload');
    this.build('spiffe/spiffe_api', require('../spiffe/spiffe_api'),
               'SpiffeApi');
    this.build('spiffe/spiffe_server', require('../spiffe/spiffe_server'),
               'SpiffeServer');
    this.register(app, require('../spiffe/spiffe_server'),
                  'spiffe/spiffe_server');
    // -------------------------------------------------------------------------
    // SHARED SIGNALS — THE SEVENTEENTH FAMILY, AND THE FIRST ONE THAT TALKS
    // BACK.
    //
    // Every other module above answers a request. This one AGREES A STREAM and
    // then delivers a Security Event Token to somebody who asked in advance to
    // be told — which is why it was the first protocol module here to make an
    // outbound request, and the second module in the repository to do so
    // (`federation/federation_http.ts` was the first; others have followed,
    // each argued in its own file, and `ssf/ssf_http.ts` argues its own case
    // rather than citing that one, because RFC 8935 push IS the receiver
    // telling the transmitter where to post).
    //
    // **AFTER `admin-ui/admin.ts`, and that is the constraint that decides the
    // line.** It fills that module's eighth slot — the reader and the four
    // actions behind `/admin/ssf` and `/admin-api/ssf` — and it requires it for
    // the page shell and the gate, exactly as `sts_metadata.ts` and
    // `crypto_metadata.js` do. Rule 3e's test was applied both ways round: a
    // require from `admin.js` to here CLOSES A CYCLE, and a require from
    // `mgmt-api/admin_api.ts` to here would MOVE ROUTES — every /ssf endpoint
    // and the well-known document ahead of the management API's own and of
    // ldap, scim and spiffe. So a slot, not an indirection added by analogy.
    // (That was the route half before #50's R1; since then the routes are
    // placed by the `register()` below, and such a require would instead run
    // this module's slot fills at 19 — and load the JavaScript
    // `ldap/ldap_server`, whose routes WOULD still move.)
    //
    // It starts nothing: it is HTTP all the way down, so requiring it and
    // registering it are the whole of its installation. It registers no
    // listener and holds no socket.
    // Its streams and queues are `realms.map({ persist })` stores, so they are
    // kept exactly where persistence/CLAUDE.md keeps minted state and nowhere
    // else.
    require('../ssf/ssf');
    this.build('ssf/caep', require('../ssf/caep'), 'CaepRegister');
    this.build('ssf/risc', require('../ssf/risc'), 'RiscRegister');
    this.build('ssf/ssf_dead_letter_report',
               require('../ssf/ssf_dead_letter_report'),
               'DeadLetterReport');
    this.build('ssf/ssf_cluster', require('../ssf/ssf_cluster'), 'SsfCluster');
    // An application's stream is about the people signed in to it (#2234):
    // a library, no route, built before `ssf/ssf`, whose hooks register it
    // as a subject scope. Everything it reads is reached lazily.
    this.build('ssf/application_sessions',
               require('../ssf/application_sessions'),
               'ApplicationSessions');
    this.build('ssf/ssf', require('../ssf/ssf'), 'SharedSignals');
    this.register(app, require('../ssf/ssf'), 'ssf/ssf');
    // 23b-v. FOREIGN TRANSMITTERS (#153): this realm as the receiver of
    // another identity service's Shared Signals — a library whose wire step
    // registers the `ssf.foreign-poll` job, and whose one route is the push
    // endpoint. After the directory (21) and `ssf/ssf`, beside which it
    // belongs; everything it reaches is reached lazily.
    this.build('ssf/ssf_transmitters', require('../ssf/ssf_transmitters'),
               'SsfTransmitters');
    this.register(app, require('../ssf/ssf_transmitters'),
                  'ssf/ssf_transmitters');
    // 23b-vi. AN OAUTH GRANT REVOKED IS A CAEP `session-revoked` (#239): a
    // library that fills `common/admin_stats.js`'s `setRevocationObserver()`
    // slot when built and registers no route. Beside `ssf/ssf`, which it
    // delivers through — lazily, so the order is for a reader, and a
    // revocation before this line (none happens at load) is simply not
    // reported.
    this.build('oauth-oidc/oauth_grant_signals',
               require('../oauth-oidc/oauth_grant_signals'),
               'OAuthGrantSignals');
    // 23b-vi-b. AN AUTHORIZATION TAKEN AWAY REVOKES THE TOKENS CARRYING IT
    // (ASVS 5.0.0 8.3.2): a library with no route and nothing to fill; its
    // wire step registers ONE cluster job, `oauth2.authorization-revocation`
    // (the scheduler is in hand since 18i), which drains a large change's
    // pending subjects. The directory (21) and the application registry call
    // it lazily at a write, and none writes a role or a permission while the
    // stack loads, so this place is for a reader: beside the grant signals
    // its revocations feed.
    this.build('oauth-oidc/authorization_revocation',
               require('../oauth-oidc/authorization_revocation'),
               'AuthorizationRevocation');
    // 23b-vi-c. A POLICY OR AN ATTRIBUTE THAT NARROWS WHAT IS GRANTED
    // RE-DECIDES THE LIVE TOKENS IT GOVERNS (ASVS 5.0.0 8.3.2, #2321): a
    // library with no route, no slot and no job of its own — it hands its
    // work to the job above. The directory (21) and the doors call it
    // lazily, and nothing writes a policy that narrows while the stack
    // loads, so this place is for a reader: beside the revocation it feeds.
    this.build('oauth-oidc/token_redecision',
               require('../oauth-oidc/token_redecision'),
               'TokenRedecision');
    // 23b-vii. A SESSION HELD AWAY FROM ITS PERSON'S HOME (#98): a library,
    // loaded by `app.js` for its middleware long before this line, whose
    // install() registers its operations on the inter-cell channel and no
    // route. After `ssf/ssf` and the grant signals, beside which it belongs
    // for a reader — everything it reaches (the session store, the directory,
    // the sign-out) it reaches lazily, and in single-cell mode no operation it
    // registers is ever called.
    require('./cell_sessions').install();
    // And re-homing's receiving half (#98 §8.8): `adopt-person`, the same
    // arrangement — a library whose install() registers one operation.
    require('./cell_rehome').install();
    require('./cell_people').install();
    // What waits here for an approver homed elsewhere, and their answer
    // (#3259): three operations on the channel and no route.
    require('./cell_approvals').install();
    // And the queue of what one cell owes another: its store is declared
    // before persistence starts, so a start takes up what was queued, and
    // its sweep is registered. No route, no slot.
    require('./cell_deliveries').install();
    // 23b-ii. SIGNING KEY ROTATION (#42, 2026-09-22): a library that registers
    // its two scheduler jobs when built and no route. After `ssf/ssf`, whose
    // signingKeyRotated() it calls (lazily, so the order is for a reader).
    this.build('common/signing_rotation', require('./signing_rotation'),
               'SigningRotation');
    // 23b-ii-a. DATA ENCRYPTION KEY ROTATION (#391 P2): a library that
    // registers its three scheduler jobs when built and no route, beside the
    // signing rotation whose shape it follows. Everything it reaches — the
    // keystore, the scheduler, the audit log — it reaches lazily.
    this.build('common/data_key_rotation', require('./data_key_rotation'),
               'DataKeyRotation');
    // 23b-ii-c. THE RENEWALS NOTHING DID ON ITS OWN (#2220): a library that
    // registers three scheduler jobs when built and no route — the CA
    // certificates over the same key, the credential signers' next
    // generation, the request-decryption keys. Beside the two rotations
    // above, whose shape it follows; the PKI, the key set, the credential
    // signers and the audit log are reached lazily, so the order is for a
    // reader.
    this.build('common/key_renewal', require('./key_renewal'), 'KeyRenewal');
    // 23b-ii-b. SERVICE-ACCOUNT PASSWORD ROTATION (#221 P4): a library that
    // registers its three scheduler jobs when built and no route, beside the
    // two rotations above. After `ssf/ssf`, whose credential-change it sends,
    // and `ldap/ldap_server`, whose entries it rotates — both lazily, so the
    // order is for a reader; the push destinations it reaches lazily too.
    this.build('common/service_account_rotation',
               require('./service_account_rotation'), 'ServiceAccountRotation');
    // 23b-iii. THE KRBTGT KEY'S ROTATION (#169, 2026-09-23): a library that
    // registers its two scheduler jobs when built and no route. After
    // `ldap/ldap_server` (21), whose directory slot the register it drives
    // (`kerberos/krb5_person_keys.ts`) writes the krbtgt key through, and
    // beside the signing rotation above, whose shape it follows. Everything it
    // reaches is reached lazily, so the order is for a reader.
    this.build('kerberos/krb5_krbtgt_rotation',
               require('../kerberos/krb5_krbtgt_rotation'), 'KrbtgtRotation');
    // 23b-iii-b. THE `grantinggroup` KEY BACKFILL (#1311): a library that
    // registers one scheduler job and no route, in every process so every
    // process lists it. After `ldap/ldap_server` (21), whose entries it keys,
    // beside the krbtgt rotation for a reader; the store, the scheduler and
    // the keystore are reached lazily, so the order is for a reader too.
    require('../persistence/granting_index_backfill').install();
    // 23b-iii-b2. THE `usernamefold` KEY BACKFILL (#1395): the same walk
    // under a job, a handle and a mark of its own, for the keys
    // self-registration asks a windowed store; beside the granting walk's,
    // for the same reasons and as lazily.
    require('../persistence/fold_index_backfill').install();
    // 23b-iii-b3. WHAT A STOPPED PROCESS LEFT AT A PARTNER (#1590): a
    // library with one scheduler job and no route. The kinds it recovers
    // are declared by the modules that make the calls.
    require('../persistence/remote_intents').install();
    // 23b-iii-c. THE XML RSA FLOOR'S UPGRADE STEP (#2404): a library FIRST
    // LOADED at 18-core by `admin-core/admin_views.ts`, whose load fills
    // `common/crypto.js`'s grandfathered-key slot (rule 3e) and marks a
    // realm created on 1.2.0 empty; here its install registers the one-time
    // per-realm job, after `ldap/ldap_server` (21) and the federation
    // register, which its run reads lazily.
    require('./xml_rsa_grandfathered').install();
    // 23b-iii-d. THE KEYTAB EXPORTS BEFORE 1.2.0 (#2404, option B): a
    // library, one scheduler job, no route; the audit log, the directory and
    // the person-key register reached lazily.
    require('../kerberos/krb5_keytab_backfill').install();
    // 23b-iii-e. THE GRACE FOR OLD-COUNT KERBEROS KEYS (#2618): a library,
    // one scheduler job (the instant a realm's grace began, recorded once,
    // and a daily count), no route; the person-key register, the claims and
    // the change log reached lazily, so the order is for a reader.
    require('../kerberos/krb5_s2k_grace').install();
    // 23b-iv. OPENID PROVIDER COMMANDS (#151): the library — Command Tokens
    // on the shared outbound queue, tenant runs, the account-state register
    // — whose wire step registers the `oauth2.command-sweep` job and adds it
    // to the directory's account observers, so it is built after
    // `ldap/ldap_server` (21); its one route is the callback. The mock
    // relying party's command endpoint that followed it is the test peer's
    // since #596 (`tests/peer/peer_commands.js`).
    this.build('oauth-oidc/provider_commands',
               require('../oauth-oidc/provider_commands'),
               'ProviderCommands');
    this.register(app, require('../oauth-oidc/provider_commands'),
                  'oauth-oidc/provider_commands');
    // -------------------------------------------------------------------------
    // 23c. XACML 3.0 — the PDP, the policy repository, the PIP, the embedded
    // PEPs and the PAP console.
    //
    // AFTER `ldap/ldap_server` (21), which fills the directory slots this
    // family owns: the policy repository's (`xacml_store.js`), the remote PEP
    // register's (`xacml_pep_registry.js`) and the PIP's entry lookup
    // (`xacml_pip.js`). The store IS ou=policies, so this module has nothing to
    // load and nothing to hold.
    //
    // AND AFTER `admin-ui/admin` (18), whose `setXacmlPages()` slot
    // `xacml/xacml_admin.ts` fills — for the reason SSF's does at 23b: a
    // require from mgmt-api/admin_api.ts (19) to this module would have
    // dragged every /xacml route ahead of the management API's own (before
    // #50's R1), and would still arm the gate and fill the slots at 19.
    // `xacml.ts` requires `xacml_admin.ts`, `xacml_role_pep.ts` and
    // `xacml_access_pep.ts` itself, so the family is one REQUIRE here — and
    // **requiring `xacml_role_pep.ts` is what arms every issuance site**:
    // before this require `common/issuance_gate.js` answers "allowed". It is
    // two `register()` calls, `xacml_admin` FIRST: requiring `xacml.ts` used
    // to register the PAP's pages (its own require of `xacml_admin`) before
    // its own routes, and this keeps that order.
    //
    // It starts nothing and holds no socket.
    require('../xacml/xacml');
    this.build('xacml/xacml_pep_http', require('../xacml/xacml_pep_http'),
               'PepNotifier');
    this.build('xacml/xacml_monitor', require('../xacml/xacml_monitor'),
               'XacmlMonitor');
    this.build('xacml/xacml_editor', require('../xacml/xacml_editor'),
               'XacmlEditor');
    this.build('xacml/xacml_templates', require('../xacml/xacml_templates'),
               'XacmlTemplates');
    this.build('xacml/xacml_alfa', require('../xacml/xacml_alfa'),
               'AlfaLanguage');
    // A remote PEP's listeners (#1760): a library, the definitions'
    // grammar and the reading of the PEP's report. Before the TLS module,
    // which issues a defined HTTPS listener's certificate through it.
    this.build('xacml/xacml_pep_listeners',
               require('../xacml/xacml_pep_listeners'), 'PepListeners');
    this.build('xacml/xacml_pep_tls', require('../xacml/xacml_pep_tls'),
               'PepTls');
    this.build('xacml/xacml_pep_proxy', require('../xacml/xacml_pep_proxy'),
               'PepProxy');
    // A remote PEP's managed settings (#1760): a library, its table and the
    // pull's body.
    this.build('xacml/xacml_pep_settings',
               require('../xacml/xacml_pep_settings'), 'PepSettings');
    this.build('xacml/xacml_admin', require('../xacml/xacml_admin'),
               'XacmlAdmin');
    this.build('xacml/xacml_role_pep', require('../xacml/xacml_role_pep'),
               'XacmlRolePep');
    this.build('xacml/xacml_access_pep', require('../xacml/xacml_access_pep'),
               'XacmlAccessPep');
    // The risk-response PEP (#62 P4): a library the risk engine reaches
    // lazily when a person's risk changes. Built here, with its siblings.
    this.build('xacml/xacml_risk_pep', require('../xacml/xacml_risk_pep'),
               'XacmlRiskPep');
    // The signal-response PEP (#62): a library this service's own receivers
    // reach lazily when a verified event arrives. Built with its siblings.
    this.build('xacml/xacml_signal_pep',
               require('../xacml/xacml_signal_pep'), 'XacmlSignalPep');
    // Application-scoped fine-grained authorization (#564): a library over
    // the store and the templates built above, whose wire step fills
    // `common/applications.js`'s `setFgaLifecycle()` slot (rule 3e) — so an
    // application created from here on gets its policy, and one created
    // earlier (the seeds) gets it when FGA is first enabled on it.
    this.build('xacml/fga_policies', require('../xacml/fga_policies'),
               'FgaPolicies');
    // #564, P3: the embedded fine-grained authorization PEP, over the
    // lifecycle built on the line above, the mapping and the surface (read
    // lazily, inside a decision). Its wire step fills
    // `common/fga_gate.ts`'s decider slot (rule 3e): this line is what arms
    // fine-grained authorization at issuance.
    this.build('xacml/fga_pep', require('../xacml/fga_pep'), 'FgaPep');
    // #1072: dynamic selectable roles' eligibility, each role's own policy
    // decided alone — fga_pep.ts's arrangement, over the store and the
    // engine built above (the surface read lazily, inside a decision). It
    // fills no slot: the role step and the issuance re-check reach it.
    this.build('xacml/role_eligibility', require('../xacml/role_eligibility'),
               'RoleEligibility');
    // #1072: what a sign-in chose, read at every issuance. Its wire step
    // fills `roles.setSelectionReader()` (rule 3e): this line is what lets
    // a token carry a dynamic role at all. It reaches `authn` and the
    // eligibility module above lazily, inside a call.
    this.build('authn/role_selection', require('../authn/role_selection'),
               'RoleSelection');
    this.build('xacml/xacml', require('../xacml/xacml'), 'XacmlSurface');
    this.register(app, require('../xacml/xacml_admin'), 'xacml/xacml_admin');
    this.register(app, require('../xacml/xacml'), 'xacml/xacml');
    // #1396: conditional access, after the PDP it evaluates through.
    // Its wire step fills issuance_gate.setConditionalAccess() (rule
    // 3e). Before it the slot is empty and an issuance is the role
    // answer, unchanged. The management API above reaches this module
    // lazily, from a handler, so it can be built here and not there.
    this.build('conditional-access/ca_service',
               require('../conditional-access/ca_service'), 'CaService');

    // 23c-ii. AUTHZEN AUTHORIZATION API 1.0 (#563). After the XACML family,
    // whose surface's `decide()`, `enforce()` and `callerIdentity()` it calls
    // (lazily, inside a request, so the order is also a reader's); it
    // requires no route module. `/access/v1/*` collides with nothing.
    // The Access Request and Approval Profile (#1180): a library the surface
    // requires, built first so its instance — and its scheduler job,
    // registered when it is installed — is the root's.
    this.build('authzen/authzen_access_request',
               require('../authzen/authzen_access_request'),
               'AccessRequests');
    require('../authzen/authzen');
    this.build('authzen/authzen', require('../authzen/authzen'),
               'AuthzenSurface');
    this.register(app, require('../authzen/authzen'), 'authzen/authzen');
    // A2A AGENT CARDS (#3721): the cards of the realm's agents, their
    // registry and their keys. `/a2a/*` collides with nothing, and what the
    // cards are read with (the registers, the policies) is required inside
    // a request.
    this.build('a2a/agent_cards', require('../a2a/agent_cards'),
               'AgentCards');
    this.build('a2a/a2a_service', require('../a2a/a2a_service'),
               'A2aService');
    this.register(app, require('../a2a/a2a_service'), 'a2a/a2a_service');
    // EXTERNAL AUTHORIZATION (#3257), the form gateways speak, over the
    // surface just built: its one route, and `common/app.js` asks it for the
    // realm and the bytes of a check.
    this.build('authzen/ext_authz', require('../authzen/ext_authz'),
               'ExtAuthz');
    this.register(app, require('../authzen/ext_authz'), 'authzen/ext_authz');

    // GNAP (RFC 9635 + RFC 9767), 2026-09-12 — 23d. After `authn` (the resource
    // owner signs in through `beginAuthentication()`), after `oauth2` (the ID
    // Token builder and the authorization server profiles), after `saml/saml2`,
    // after `ssf/ssf` at 23b (its streams take GNAP's subject scope and its
    // CAEP delivery is called at event time) and after the console at 18 (whose
    // shell `gnap_admin.js` draws its two pages with). Before `logout`, which
    // reads every store a sign-out ends, and before `sts_metadata`, which reads
    // the router. `gnap.ts` requires `gnap_interact.ts` and `gnap_admin.ts`
    // itself, so this family has one require here, and three `register()`
    // calls in the order the family's routes were registered before #50's R1:
    // `gnap`, then the resource-owner pages, then the two console pages.
    require('../gnap/gnap');
    this.build('gnap/gnap_store', require('../gnap/gnap_store'), 'GnapStore');
    this.build('gnap/gnap_keys', require('../gnap/gnap_keys'), 'GnapKeys');
    // RFC 9421 and RFC 8941 were `gnap_httpsig` and `gnap_sf` here until #178:
    // they are `common/crypto.js` section 14 and `common/structured_fields.ts`
    // now, neither of which has an instance to build.
    this.build('gnap/gnap_proof', require('../gnap/gnap_proof'), 'GnapProof');
    this.build('gnap/gnap_schemas', require('../gnap/gnap_schemas'),
               'GnapSchemas');
    this.build('gnap/gnap_request', require('../gnap/gnap_request'),
               'GnapRequest');
    this.build('gnap/gnap_access', require('../gnap/gnap_access'),
               'GnapAccess');
    this.build('gnap/token_macaroon', require('../gnap/token_macaroon'),
               'TokenMacaroon');
    this.build('gnap/token_biscuit', require('../gnap/token_biscuit'),
               'TokenBiscuit');
    this.build('gnap/token_zcap', require('../gnap/token_zcap'), 'TokenZcap');
    this.build('gnap/gnap_tokens', require('../gnap/gnap_tokens'),
               'GnapTokens');
    this.build('gnap/gnap_subject', require('../gnap/gnap_subject'),
               'GnapSubject');
    this.build('gnap/gnap_http', require('../gnap/gnap_http'), 'GnapHttp');
    this.build('gnap/gnap_monitor', require('../gnap/gnap_monitor'),
               'GnapMonitor');
    this.build('gnap/gnap_signals', require('../gnap/gnap_signals'),
               'GnapSignals');
    this.build('gnap/gnap_revocation', require('../gnap/gnap_revocation'),
               'GnapRevocation');
    // #432 phase 5: who owns the resource a right's identifier names — a
    // library `gnap_rights` asks for the issue-gnap-right facts.
    this.build('gnap/gnap_ownership', require('../gnap/gnap_ownership'),
               'GnapOwnership');
    // #432 phases 3 and 4: each access right against the access-type
    // catalogue and the issuance policy — a library the delegation module
    // (its "derivable from") and the grant engine read.
    this.build('gnap/gnap_rights', require('../gnap/gnap_rights'),
               'GnapRights');
    // #432: who may act for whom in GNAP — a library the grant engine reads.
    this.build('gnap/gnap_delegation', require('../gnap/gnap_delegation'),
               'GnapDelegation');
    // #432 phase 6: who approves a grant and how strongly signed in — the
    // step-up and approval by an absent owner; a library the grant engine,
    // the approval page and the portal read.
    this.build('gnap/gnap_approval', require('../gnap/gnap_approval'),
               'GnapApproval');
    this.build('gnap/gnap_grants', require('../gnap/gnap_grants'),
               'GnapGrants');
    this.build('gnap/gnap_rs', require('../gnap/gnap_rs'), 'GnapRs');
    // #432 phase 5: a resource server's running totals of a right's
    // limits — a library (its route caller went with #593).
    this.build('gnap/gnap_spend', require('../gnap/gnap_spend'), 'GnapSpend');
    this.build('gnap/gnap_interact', require('../gnap/gnap_interact'),
               'GnapInteract');
    this.build('gnap/gnap_console', require('../gnap/gnap_console'),
               'GnapConsole');
    this.build('gnap/gnap_admin', require('../gnap/gnap_admin'), 'GnapAdmin');
    this.build('gnap/gnap', require('../gnap/gnap'), 'GnapRoutes');
    this.register(app, require('../gnap/gnap'), 'gnap/gnap');
    this.register(app, require('../gnap/gnap_interact'), 'gnap/gnap_interact');
    this.register(app, require('../gnap/gnap_admin'), 'gnap/gnap_admin');

    // USER-MANAGED ACCESS 2.0 (#1168) — 23d-ii. After the console (18),
    // `oauth2` (9), `authn` (8), `ldap_server` (21) and the armed XACML
    // family (23c), all of which it reads; after `gnap` (23d) for a reader,
    // since both are grants over the same engine. The store first (a
    // library: six `realms.map()` stores, a cluster claim), then the PAT
    // door (a library), then the surface, whose wire step registers the
    // `uma.sweep` scheduler job. One require, and — as the phases land —
    // the `register()` calls `uma`, `uma_claims`, `uma_admin`, GNAP's shape.
    // `/uma/*` and `/.well-known/uma2-configuration` collide with nothing.
    require('../uma/uma');
    this.build('uma/uma_store', require('../uma/uma_store'), 'UmaStore');
    this.build('uma/uma_pat', require('../uma/uma_pat'), 'UmaPat');
    // #1192: a resource owner's own document — a library over the store
    // and the templates, which the portal reaches lazily.
    this.build('uma/uma_owner_policy', require('../uma/uma_owner_policy'),
               'UmaOwnerPolicy');
    // #1193: the PEP (the realm's and the owner's layers, and the resource
    // server's FGA policy) and the grant, whose wire step fills
    // `common/uma_gate.ts`: this line is what offers the uma-ticket grant.
    this.build('uma/uma_pep', require('../uma/uma_pep'), 'UmaPep');
    this.build('uma/uma_grant', require('../uma/uma_grant'), 'UmaGrant');
    // #1194: claims interaction, claim tokens and the owner's approval;
    // its wire step hands the grant this instance.
    this.build('uma/uma_claims', require('../uma/uma_claims'), 'UmaClaims');
    this.build('uma/uma', require('../uma/uma'), 'UmaSurface');
    // #1195: Protocols -> UMA's view and acts, a library the management
    // API reaches lazily; the page itself is the static console's.
    this.build('uma/uma_console', require('../uma/uma_console'),
               'UmaConsole');
    this.register(app, require('../uma/uma'), 'uma/uma');
    this.register(app, require('../uma/uma_claims'), 'uma/uma_claims');

    // CERTIFICATE ENROLLMENT (2026-09-13) — 23e, 23f, 23g. ACME (RFC 8555), EST
    // (RFC 7030) and SCEP (RFC 8894). After the console at 18, whose shell each
    // family's `<family>_admin.ts` draws its two pages with, and after `ldap`
    // at 21, whose slot `common/cert_enrollment.ts` reads the entries through.
    // Each module requires its own `_admin.ts`, so each family is one require
    // here, and two `register()` calls — the protocol's routes, then its
    // console pages, the order they had before #50's R1. No constraint
    // between the three.
    require('../acme/acme');
    this.build('acme/acme_jws', require('../acme/acme_jws'), 'AcmeJws');
    this.build('acme/acme_store', require('../acme/acme_store'), 'AcmeStore');
    this.build('acme/acme_console', require('../acme/acme_console'),
               'AcmeConsole');
    this.build('acme/acme_admin', require('../acme/acme_admin'), 'AcmeAdmin');
    this.build('acme/acme', require('../acme/acme'), 'Acme');
    this.register(app, require('../acme/acme'), 'acme/acme');
    this.register(app, require('../acme/acme_admin'), 'acme/acme_admin');
    require('../est/est');
    this.build('est/est_codec', require('../est/est_codec'), 'EstCodec');
    this.build('est/est_console', require('../est/est_console'), 'EstConsole');
    this.build('est/est_admin', require('../est/est_admin'), 'EstAdmin');
    this.build('est/est', require('../est/est'), 'Est');
    this.register(app, require('../est/est'), 'est/est');
    this.register(app, require('../est/est_admin'), 'est/est_admin');
    require('../scep/scep');
    this.build('scep/scep_cms', require('../scep/scep_cms'), 'ScepCms');
    this.build('scep/scep_ra', require('../scep/scep_ra'), 'ScepRa');
    this.build('scep/scep_console', require('../scep/scep_console'),
               'ScepConsole');
    this.build('scep/scep_admin', require('../scep/scep_admin'), 'ScepAdmin');
    this.build('scep/scep', require('../scep/scep'), 'Scep');
    this.register(app, require('../scep/scep'), 'scep/scep');
    this.register(app, require('../scep/scep_admin'), 'scep/scep_admin');
    // 23g-ii. OPENID FEDERATION'S CONSOLE PAGE (#132): after the console at
    // 18, whose shell it draws with — the family itself is at 14b.
    this.build('oidfed/oidfed_admin', require('../oidfed/oidfed_admin'),
               'OidfedAdmin');
    this.register(app, require('../oidfed/oidfed_admin'),
                  'oidfed/oidfed_admin');

    // THE EMBEDDED PROTOCOL DEBUGGER (2026-09-13) — 23h. A socket owner:
    // requiring it builds the debugger listener's OWN express app and registers
    // nothing on this one, and `server.js`'s `listen()` binds it and forks the
    // api process. After `authn` (8, its sessions), `oauth2` (9, whose scope
    // rule it relies on), `tls/tls_server` (20, the certificate it presents)
    // and the console (18, whose roster decides who may use it). No route here
    // depends on its position.
    const debuggerServer = require('../debugger/debugger_server');
    this.build('debugger/debugger_api_process',
               require('../debugger/debugger_api_process'),
               'DebuggerApiProcess');
    this.build('debugger/debugger_server',
               require('../debugger/debugger_server'),
               'DebuggerServer');

    // THE IDENTITY-PROVIDER-INITIATED SIGN-IN DOOR (#426, #713) — 23a-launch.
    // `GET /launch/{app}` sends the browser to SAML 2.0's, SAML 1.1's or
    // WS-Federation's own endpoint, or to an OpenID Connect client's
    // initiate_login_uri. After every family it hands off to (10a, 10b, 10,
    // 9) and after `authn` (8), whose session it reads; its one path
    // collides with nothing, so the position is for a reader. Its link
    // builder, `common/launch_links.ts`, is a library the account API and
    // the management API require earlier, which moves no route.
    require('../launch/launch');
    this.build('launch/launch', require('../launch/launch'), 'Launch');
    this.register(app, require('../launch/launch'), 'launch/launch');

    // -------------------------------------------------------------------------
    // THE PROTOCOL-INDEPENDENT LOGOUT — SECOND TO LAST, AND THE POSITION IS THE
    // WHOLE OF ITS ARGUMENT.
    //
    // `GET|POST /logout` lists everything this service is still holding for one
    // identity — across the session store, the token registry, the
    // authorization codes, the pre-authorized codes, the directory's bound
    // connections and the Kerberos principal database — and ends what is asked
    // for. So it READS NINE MODULES, and it must come after every one of them.
    //
    // It is a plain require of each rather than nine inverted hooks, and rule
    // 3e's test is why: a slot is what you reach for when a require would close
    // a cycle or move a route, and neither applies here. Every module it
    // requires has already been loaded by the lines above, so each require is a
    // cache hit that registers nothing and moves nothing; and nothing in this
    // service requires that module back, so there is no cycle to close.
    //
    // It is NOT last. `sts_metadata.ts` is, for everybody, because it reads the
    // router to list what everything else registered — and a logout endpoint
    // missing from that list would be the exact drift that page exists to
    // catch.
    // -------------------------------------------------------------------------
    require('../logout/logout');
    this.build('logout/logout', require('../logout/logout'), 'Logout');
    this.register(app, require('../logout/logout'), 'logout/logout');
    // -------------------------------------------------------------------------
    // 24. GET /admin/sts-metadata — LAST, FOR EVERYBODY. It reads the router to
    // list what everything else registered, so its `register()` is the last
    // one here; its `wire` step hands its protocol family list to the crypto
    // page (20a), which is installed long before this build.
    // -------------------------------------------------------------------------
    require('../sts_metadata');
    this.build('sts_metadata', require('../sts_metadata'), 'StsMetadata');
    this.register(app, require('../sts_metadata'), 'sts_metadata');
    // After every route and before anything that answers an error: an
    // exception or a `next(err)` from any route marks its response, so the
    // barrier rolls back the request's unit of work whatever status the
    // answer then carries (ASVS 5.0.0 2.3.3, #1590 P1). It answers nothing.
    app.use(require('../cluster/cluster_barrier').failureMarker());
    // After every route, or a later route would not reach it (#1353).
    require('./response_models').answerExceptions(app);
    // TRACE, and a method the matched route does not implement (ASVS 5.0.0
    // 4.1.4). LAST, so a handler that already answered — PAR, EST, SCEP and
    // ACME each send their own 405 — is not replaced, and a path no route
    // matches still falls through to Express's 404. A JSON body here would
    // be a 405 no published model declares, rewritten as 500.
    require('./method_refusal').install(app);
    // NO `build()` OF THIS FILE (2026-09-17, #36 follow-up). There was one
    // here — R2's build list was recorded from the order modules FINISHED
    // loading, and this file finishes last — and it was the one line in the
    // service that required a module from inside its own load: `load()` runs
    // at this file's require, so `require('./protocol_stack')` answered the
    // half-built `module.exports` and node printed "Accessing non-existent
    // property 'installInstance' of module exports inside circular
    // dependency" on every start, every worker and every whole-stack test.
    // It built nothing — `ProtocolStack` exports no `installInstance()` and
    // `build()` skipped it — so the line is removed rather than made lazy:
    // the root is not a module the root installs, and a lazy require of
    // itself would still be a cycle, only a quieter one.
    // `tests/composition_root.js` fails if any circular-dependency warning is
    // printed while the stack loads.
    this.checkOrigins();
    helpers.log.debug("Leaving ProtocolStack.load(). " +
                      this.registered.length + " route module(s), " +
                      this.installed.length + " instance(s) built here.");
    return {
      krb5: krb5,
      tlsServer: tlsServer,
      ldapServer: ldapServer,
      spiffeServer: spiffeServer,
      debuggerServer: debuggerServer
    };
  }
}

// THE ONE INSTANCE, loaded at require time — TRANSITIONAL, see the header.
// Requiring THIS file is therefore still what registers every route; a
// process that wants the routes and requires only one module has to call
// that module's `registerRoutes(app)` itself.
const stack = new ProtocolStack();
/**
 * The socket owners the one stack's `load()` returned.
 */
const sockets = stack.load(appModule);

/**
 * The composition root: the one place the require order and the route order
 * are kept.
 *
 * Requiring this module loads the whole stack once against the shared app
 * (TRANSITIONAL until #50's R2 is complete); its exports are that instance's
 * reports and the modules that own sockets.
 * @namespace
 */
export = {
  ProtocolStack: ProtocolStack,
  registeredModules: stack.registeredModules.bind(stack) as
    ProtocolStack['registeredModules'],
  instanceOrigins: stack.instanceOrigins.bind(stack) as
    ProtocolStack['instanceOrigins'],
  krb5: sockets.krb5,
  tlsServer: sockets.tlsServer,
  ldapServer: sockets.ldapServer,
  spiffeServer: sockets.spiffeServer,
  debuggerServer: sockets.debuggerServer
};
