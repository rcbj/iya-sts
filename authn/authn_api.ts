// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authn_api.ts
//
// ---------------------------------------------------------------------------
// `/authn-api`: THE SIGN-IN SCREEN'S API (#571, 2026-10-12).
//
// The sign-in screen became a static surface (#569's umbrella, #570's
// foundation, `common/CLAUDE.md` 3cl): `/authn/login`, `/authn/select-idp`
// and `/authn/password-change` answer one shell, and the browser draws each
// page from this API and sends each act to it. Every protocol's browser
// sign-in passes through it, and the second-factor, email, wallet and SPNEGO
// tickets (#572-#575) extend it — since #572 and #573 with the steps after
// the screen, keyed by the step's id (`/authn-api/mfa/{id}`, below).
//
// WHAT IT IS, AND WHAT IT IS NOT:
//
//   * UNAUTHENTICATED, AND KEYED BY THE PENDING SIGN-IN'S ID — the id
//     `beginAuthentication()` mints and sends the browser to the screen with.
//     It is a BEARER CAPABILITY, as `authn_id` was in the form: whoever holds
//     it may act on that sign-in. So it is never written to a log line or an
//     audit row here, and `common/audit.js` redacts it from the path an HTTP
//     row records (`redactedPath()`).
//   * LANGUAGE-FREE (rcbj's decision 3 on #570): a view is facts, and the
//     browser draws them in its language from the `authn` catalogs #539
//     wrote for these pages. Refusals are English (#539's decision 6), and
//     NO ERROR CODE IS EVER IN AN ANSWER — codes are recorded, never sent.
//   * THE LOGIC IS `authn/authn.ts`'s, NOT THIS FILE'S. Every view is that
//     module's (`screenView()`, `selectIdpView()`, `passwordChangeView()`) and
//     every act is that module's (`screenAct()` — what `POST /authn/login`
//     did, moved whole — `passkeyOptions()`, `passwordChangeAct()`): rate
//     limits, risk scoring, lockout, the issuance policy, the restart at a
//     home cell and the audit rows are exactly what the form's handler did.
//     This file is the door: the operation table, the CSRF binding, the body
//     schemas, and the OpenAPI document.
//
// EVERY ACT IS BOUND THREE WAYS (rcbj's decision 2 on #571):
//
//   1. THE PENDING ID in the path — the capability.
//   2. A TOKEN BOUND TO THE ARRIVAL COOKIE, in `X-CSRF-Token`:
//      `websecurity.tokenFor()` of the `sts_session` cookie's session id —
//      the signed double submit every form here already uses, derived and
//      not stored. The cookie is minted at the FRONT DOORS
//      (`ARRIVAL_PATHS`, the three shells among them), so a browser at the
//      screen always holds one; a request with NO session is REFUSED here,
//      unlike `checkCsrf()`'s no-session pass, because an act on this API
//      always follows a page that minted one. The views answer the token
//      (`csrf`), which a same-origin page can read and nobody else can
//      (`common/cors.js` answers no other origin).
//   3. `Content-Type: application/json` AND AN `Origin` THIS SERVICE ANSWERS
//      ON (`cors.ownOrigins()`): a cross-site form cannot send JSON, and a
//      cross-site script's request carries its own origin.
//
// THE ANSWERS NAME THE NEXT STEP (`authn.ts`, *What the sign-in screen's acts
// answer*): `redirect`, `mfa`, `password-change`, `home-cell`, or a refusal.
// The session cookie is set on the answer to the act that completes the
// sign-in, as it was on the form's 303.
//
// A ROUTE MODULE ON THE COMPOSITION ROOT'S PATTERN (#50): it registers
// nothing when required; `common/protocol_stack.ts` builds it and calls
// `registerRoutes(app)` just after `authn`, whose functions it calls through
// that module's exports.
// ---------------------------------------------------------------------------

import responseChecks = require('../common/response_models');
import ModelTables = require('../common/model_tables');
// What a request may name and hold (#1483): a leaf that registers nothing.
import RequestHeaders = require('../common/request_headers');
import helpers = require('../common/helpers');
// A refusal's sentence as a catalog message (#2006).
import Sentence = require('../common/sentence');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import validation = require('../common/validation');
import websecurity = require('../common/websecurity');
import stsCrypto = require('../common/crypto');
import version = require('../common/version');
// THE ORIGINS THIS SERVICE ANSWERS ON (a LIBRARY, rule 3), for the Origin
// check: the same list the CORS answer is built from.
import cors = require('../common/cors');
// THE SIGN-IN SERVICE, whose views and acts these are, and the reason this
// file is below #8 in the require order.
import authn = require('./authn');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');

type Json = any;

const vz = validation.z;

// The header an act's CSRF token travels in.
const CSRF_HEADER = 'x-csrf-token';

const API = authn.AUTHN_API_PATH;

const PASSWORD_BODY = ModelZod.body('authn', 'signInWithPassword');

const EMPTY_BODY = ModelZod.body('authn', 'cancelSignIn');

const ANONYMOUS_BODY = ModelZod.body('authn', 'continueAnonymously');

const EMAIL_BODY = ModelZod.body('authn', 'signInByEmail');

const PASSKEY_BODY = ModelZod.body('authn', 'signInWithPasskey');

const PASSWORD_CHANGE_BODY = ModelZod.body('authn', 'changePassword');

// THE SECOND-FACTOR AND EMAILED-FACTOR STEPS' BODIES (#572, #573): the
// fields their forms posted, `mfa_id` gone into the path.
//
//   * `code` — a STRING, never a number: `007123` is not 7123, and
//     `common/totp.ts` refuses anything that is not exactly the enrolled
//     number of digits. A recovery code's bound is wider (letters, dashes
//     and the spaces somebody typed off paper), and its alphabet is
//     `common/backup_codes.ts`'s business.
//   * `credential` — a ceremony's result, bounded and parsed downstream.
//   * `key` — the passkey a person chose (#534), a credential id.
//   * `t` — a mailed link's token, as the link carried it.
//   * `code2` — the next code of an HOTP token (#1996), on `checkCode`
//     only: the two-code resynchronisation is a sign-in step's, so the
//     app enrolment and the emailed code each read their own model and
//     carry `code` alone.
const CODE_BODY = ModelZod.body('authn', 'checkCode');

const ENROLMENT_CODE_BODY = ModelZod.body('authn', 'confirmAppEnrolment');

const EMAILED_CODE_BODY = ModelZod.body('authn', 'checkEmailedCode');

const BACKUP_CODE_BODY = ModelZod.body('authn', 'spendRecoveryCode');

const FACTOR_PASSWORD_BODY = ModelZod.body('authn', 'checkFactorPassword');

const KEY_BODY = ModelZod.body('authn', 'passkeyStepOptions');

const CREDENTIAL_BODY = ModelZod.body('authn', 'finishPasskeyStep');

const SEND_BODY = ModelZod.body('authn', 'sendEmailedFactor');

const ROLES_BODY = ModelZod.body('authn', 'chooseRoles');

// The terms step's answer (#1395).
const TERMS_BODY = ModelZod.body('authn', 'answerTerms');

// The post-login mail-encryption activity's acts (#2009 P2).
const POST_LOGIN_MAIL_BODY = ModelZod.body('authn', 'answerPostLoginMail');

// The post-login PIV re-issue's acts (#2009 P3).
const POST_LOGIN_PIV_BODY = ModelZod.body('authn', 'answerPostLoginPiv');

const OPEN_BODY = ModelZod.body('authn', 'spendEmailedLink');

// The page a step's view is asked for (`?page=`), and the passkey chosen.
const MFA_QUERY = ModelZod.query('authn', 'getStep');

// THE `{id}` OF EVERY PATH HERE is the model's `SignInId` (#1579): one
// component every such operation's path parameter names, so the shape a
// caller reads and the check are one declaration.
const ID_PARAMS = vz.object({
  id: ModelZod.component('authn', 'SignInId')
});

// WHAT THE WALLET'S START VIEW IS ASKED WITH (#1483, the names this door has
// always read): `authn` or `mfa` (what the start is for), `siop`, an
// enrolment's `enrol`, `login_hint` and `did_act`. The act names the rest of
// what `oid4vc/vc_signin.ts`'s `QUERY` admits (`state`, `response_code`,
// `wallet`, `qr`), which belong to that door's shells and are not this API's.
const WALLET_VIEW_QUERY = ModelZod.query('authn', 'getWalletStart');

// THE CODE OF EACH WAY A REQUEST'S SHAPE IS REFUSED (#1483).
const SHAPE_CODES: Record<string, string> = {
  'unknown-parameter': 'STS-AUTHN-0553',
  'wrong-type': 'STS-AUTHN-0554',
  header: 'STS-AUTHN-0555'
};

// ---------------------------------------------------------------------------
// THE WALLET'S BODIES (#574). The ids an act names beside the transaction
// in its path — the pending sign-in, the second-factor step, an enrolment —
// are compared with the ones the transaction was started for, as the wait
// page's query was; `response_code` is the one the wallet sent the person
// back with (OpenID4VP section 8.2); `response` the DigitalCredential the
// browser's API answered, as `{ protocol, data }` or its JSON text.
// ---------------------------------------------------------------------------
const WALLET_START_BODY = ModelZod.body('authn', 'startWalletSignIn');

const WALLET_STATUS_BODY = ModelZod.body('authn', 'walletStatus');

const WALLET_DC_API_BODY = ModelZod.body('authn', 'answerWalletDcApi');

// ---------------------------------------------------------------------------
// THE SIGN-OUT'S BODY AND QUERY (#577). The act's fields are what the
// server-drawn page's two forms posted: `scope` (`global` or `selected`, the
// set `logout/logout.ts` holds the JSON door to), `select` (the rows ticked,
// this service's own ids, bounded and never typed) and `username` (the name
// the page was drawn for — honoured only where naming is open, or where it
// is the caller's own). The view's query is `username` alone.
// ---------------------------------------------------------------------------
// `account` (#561) is the account step's choice carried by every form after
// it: an account's KEY, read only with `authn.multipleAccounts` on, choosing
// only among this browser's own accounts. `login_hint` preselects one at the
// step and chooses nothing.
const LOGOUT_BODY = ModelZod.body('authn', 'signOut');

const LOGOUT_QUERY = ModelZod.query('authn', 'getSignOut');

// THE SIGN-OUT'S ACCOUNT STEP (#561): an account's key, or `all` — every
// account in this browser.
const LOGOUT_ACCOUNT_BODY = ModelZod.body('authn', 'chooseSignOutAccount');

// ---------------------------------------------------------------------------
// THE ACCOUNT PICKER'S BODY (#561): the account's KEY — its subject, or
// `name:<username>` for one with none (`authn/account_sets.ts`'s
// `keyOf()`) — and nothing else. Never a sid: the picker is drawn without
// one and the server finds the session by the key in this browser's set.
// ---------------------------------------------------------------------------
const ACCOUNT_BODY = ModelZod.body('authn', 'selectAccount');

/**
 * One operation of the API.
 */
interface Operation {
  method: 'GET' | 'POST';
  // The express path, `:id` a path parameter.
  path: string;
  // The model's (#1579): `models/api/authn.tsp` declares the operation.
  operationId: keyof IyaApi.Authn.Operations;
  // `pending` — keyed by a pending sign-in's id; `step` — a password change
  // step's id; `mfa` — a second-factor or emailed-factor step's id (#572,
  // #573); `wallet` — a wallet sign-in's transaction (#574), keyed by its
  // state where the path names one; `consent` — a pending consent's id
  // (#576); `session` — the person the browser's `sts_session` cookie
  // names, or `?username=` where naming is open (the sign-out, #577);
  // `public` — none.
  access: 'public' | 'pending' | 'step' | 'mfa' | 'wallet' | 'consent' |
    'session';
  // The page or form control this operation is the door of, for the
  // runtime and the reader (`/account-api`'s convention, rule 7's twin).
  mirrors?: string | null;
  // For an act at the screen: the form's `action` it is.
  action?: string;
  summary?: string;
  body?: Json;
  // The operation's query, as the zod object its handler checks or (the
  // wallet's start view) as the names it reads (#1483): the document and the
  // refusal of a name it does not take read this one declaration.
  query?: Json;
  handler: string;
  // For a wallet operation (#574): the `oid4vc/vc_signin.ts` method it is.
  walletAct?: string;
  // The code a body this operation does not take is recorded under, where
  // its form had one of its own (#572: the one-time code's, the
  // ceremony's, the recovery code's).
  refusedCode?: string;
}

// THE ANSWERS, DOCUMENTED ONCE for the OpenAPI document.

const SCREEN_OPERATIONS = [
  { method: 'GET', path: API, operationId: 'getIndex', access: 'public',
    handler: 'index' },
  { method: 'GET', path: API + '/openapi.json', operationId: 'getOpenApi',
    access: 'public', handler: 'openApi' },
  // BEFORE `/:id`: Express would treat "pending" as an id. No placement
  // row — the arrival session is this cell's (#1342).
  { method: 'GET', path: API + '/pending', operationId: 'getNoStep',
    access: 'public', handler: 'noStep' },
  { method: 'GET', path: API + '/pending/:id', operationId: 'getScreen',
    access: 'pending', handler: 'screen' },
  { method: 'GET', path: API + '/pending/:id/partners',
    operationId: 'getPartners', access: 'pending',
    handler: 'partners' },
  { method: 'POST', path: API + '/pending/:id/password',
    operationId: 'signInWithPassword', access: 'pending',
    action: 'login', handler: 'act',
    body: PASSWORD_BODY },
  { method: 'POST', path: API + '/pending/:id/cancel',
    operationId: 'cancelSignIn', access: 'pending',
    action: 'cancel', handler: 'act',
    body: EMPTY_BODY },
  { method: 'POST', path: API + '/pending/:id/anonymous',
    operationId: 'continueAnonymously', access: 'pending',
    action: 'anonymous', handler: 'act',
    body: ANONYMOUS_BODY },
  { method: 'POST', path: API + '/pending/:id/certificate',
    operationId: 'continueWithCertificate', access: 'pending',
    action: 'certificate', handler: 'act',
    body: ANONYMOUS_BODY },
  { method: 'POST', path: API + '/pending/:id/email',
    operationId: 'signInByEmail', access: 'pending',
    action: 'email', handler: 'act',
    body: EMAIL_BODY },
  { method: 'POST', path: API + '/pending/:id/passkey/options',
    operationId: 'passkeyOptions', access: 'pending',
    action: 'passkey-options',
    handler: 'passkeyOptions', body: EMPTY_BODY },
  { method: 'POST', path: API + '/pending/:id/passkey',
    operationId: 'signInWithPasskey', access: 'pending',
    action: 'passkey', handler: 'act',
    body: PASSKEY_BODY },
  { method: 'GET', path: API + '/password-change/:id',
    operationId: 'getPasswordChange', access: 'step',
    handler: 'passwordChange' },
  { method: 'POST', path: API + '/password-change/:id',
    operationId: 'changePassword', access: 'step',
    action: 'password-change',
    handler: 'changePassword', body: PASSWORD_CHANGE_BODY },
  { method: 'POST', path: API + '/password-change/:id/start-over',
    operationId: 'startOverFromPasswordChange', access: 'step',
    action: 'start-over',
    handler: 'passwordChangeStartOver', body: EMPTY_BODY },
  // --- the second-factor and emailed-factor steps (#572, #573) -----------
  { method: 'GET', path: API + '/mfa/:id', operationId: 'getStep',
    access: 'mfa', handler: 'mfaStep', query: MFA_QUERY },
  { method: 'POST', path: API + '/mfa/:id/totp', operationId: 'checkCode',
    access: 'mfa', action: 'totp',
    handler: 'mfaAct', body: CODE_BODY, refusedCode: 'STS-AUTHN-0039' },
  { method: 'POST', path: API + '/mfa/:id/backup-code',
    operationId: 'spendRecoveryCode', access: 'mfa',
    action: 'backup-code',
    handler: 'mfaAct', body: BACKUP_CODE_BODY, refusedCode: 'STS-AUTHN-0041' },
  { method: 'POST', path: API + '/mfa/:id/password',
    operationId: 'checkFactorPassword', access: 'mfa',
    action: 'password',
    handler: 'mfaAct', body: FACTOR_PASSWORD_BODY },
  { method: 'POST', path: API + '/mfa/:id/webauthn/options',
    operationId: 'passkeyStepOptions', access: 'mfa',
    action: 'webauthn-options',
    handler: 'mfaAct', body: KEY_BODY },
  { method: 'POST', path: API + '/mfa/:id/webauthn',
    operationId: 'finishPasskeyStep', access: 'mfa',
    action: 'webauthn',
    handler: 'mfaAct', body: CREDENTIAL_BODY, refusedCode: 'STS-AUTHN-0020' },
  { method: 'POST', path: API + '/mfa/:id/setup/totp',
    operationId: 'beginAppEnrolment', access: 'mfa',
    action: 'totp', handler: 'mfaAct',
    body: EMPTY_BODY },
  { method: 'POST', path: API + '/mfa/:id/setup/confirm',
    operationId: 'confirmAppEnrolment', access: 'mfa',
    action: 'confirm-totp',
    handler: 'mfaAct', body: ENROLMENT_CODE_BODY },
  { method: 'POST', path: API + '/mfa/:id/setup/webauthn',
    operationId: 'beginKeyEnrolment', access: 'mfa',
    action: 'webauthn',
    handler: 'mfaAct', body: EMPTY_BODY },
  { method: 'POST', path: API + '/mfa/:id/skip',
    operationId: 'ignoreOffer', access: 'mfa',
    action: 'ignore', handler: 'mfaAct',
    body: EMPTY_BODY },
  // --- the post-login activity (#1096) -------------------------------------
  { method: 'POST', path: API + '/mfa/:id/post-login/register',
    operationId: 'registerPostLoginPasskey', access: 'mfa',
    action: 'register',
    handler: 'mfaAct', body: EMPTY_BODY },
  { method: 'POST', path: API + '/mfa/:id/post-login/skip',
    operationId: 'skipPostLoginActivity', access: 'mfa',
    action: 'skip',
    handler: 'mfaAct', body: EMPTY_BODY, refusedCode: 'STS-AUTHN-0474' },
  // --- the mail-encryption activity (#2009 P2) -----------------------------
  { method: 'POST', path: API + '/mfa/:id/post-login/mail',
    operationId: 'answerPostLoginMail', access: 'mfa',
    action: 'mail',
    handler: 'mfaAct', body: POST_LOGIN_MAIL_BODY },
  // --- the PIV re-issue (#2009 P3) ----------------------------------------
  { method: 'POST', path: API + '/mfa/:id/post-login/piv',
    operationId: 'answerPostLoginPiv', access: 'mfa',
    action: 'piv',
    handler: 'mfaAct', body: POST_LOGIN_PIV_BODY },
  // --- the role step (#1072) -----------------------------------------------
  { method: 'POST', path: API + '/mfa/:id/roles',
    operationId: 'chooseRoles', access: 'mfa',
    action: 'choose',
    handler: 'mfaAct', body: ROLES_BODY },
  // --- the terms step (#1395) ----------------------------------------------
  { method: 'POST', path: API + '/mfa/:id/terms',
    operationId: 'answerTerms', access: 'mfa',
    action: 'answer',
    handler: 'mfaAct', body: TERMS_BODY },
  { method: 'POST', path: API + '/mfa/:id/email/send',
    operationId: 'sendEmailedFactor', access: 'mfa',
    action: 'send',
    handler: 'mfaAct', body: SEND_BODY },
  { method: 'POST', path: API + '/mfa/:id/email/code',
    operationId: 'checkEmailedCode', access: 'mfa',
    action: 'verify',
    handler: 'mfaAct', body: EMAILED_CODE_BODY },
  { method: 'POST', path: API + '/mfa/:id/email-link/open',
    operationId: 'spendEmailedLink', access: 'mfa',
    action: 'open',
    handler: 'mfaAct', body: OPEN_BODY },
  { method: 'POST', path: API + '/mfa/:id/start-over',
    operationId: 'startOver', access: 'mfa',
    action: 'start-over', handler: 'mfaAct', body: EMPTY_BODY }
] as const satisfies readonly Operation[];

// Every operation, the tables below appended to the screen's.
const OPERATIONS: Operation[] = SCREEN_OPERATIONS.slice();

// ---------------------------------------------------------------------------
// THE WALLET SIGN-IN'S OPERATIONS (#574): `/authn/wallet` and
// `/authn/wallet/wait` are routes of this surface, and these are their
// doors. The logic is `oid4vc/vc_signin.ts`'s (`walletAct`), as the screen's
// is `authn.ts`'s; this table is where they are bound, as every act here is.
// A table of their own beside the screen's, which the other sign-in steps'
// tickets extend in theirs.
// ---------------------------------------------------------------------------

const WALLET_OPERATIONS = [
  { method: 'GET', path: API + '/wallet', operationId: 'getWalletStart',
    access: 'wallet', handler: 'wallet',
    walletAct: 'startView', query: WALLET_VIEW_QUERY },
  { method: 'POST', path: API + '/wallet', operationId: 'startWalletSignIn',
    access: 'wallet', handler: 'wallet',
    walletAct: 'start', body: WALLET_START_BODY, refusedCode: 'STS-VC-0069' },
  { method: 'GET', path: API + '/wallet/:state', operationId: 'getWalletWait',
    access: 'wallet', handler: 'wallet',
    walletAct: 'waitView' },
  { method: 'POST', path: API + '/wallet/:state/status',
    operationId: 'walletStatus', access: 'wallet',
    handler: 'wallet',
    walletAct: 'status', body: WALLET_STATUS_BODY, refusedCode: 'STS-VC-0069' },
  { method: 'POST', path: API + '/wallet/:state/dc-api',
    operationId: 'answerWalletDcApi', access: 'wallet',
    handler: 'wallet',
    walletAct: 'dcApi', body: WALLET_DC_API_BODY, refusedCode: 'STS-VC-0069' }
] as const satisfies readonly Operation[];

OPERATIONS.push.apply(OPERATIONS, WALLET_OPERATIONS);

// ---------------------------------------------------------------------------
// THE SIGN-OUT (#577): the page `/logout` is drawn from the first and acts
// through the second. Under `/authn-api` because the sign-out is the other
// end of what this API does — the same session, the same cookie, the same
// binding — and `/logout` is the authentication service's application
// (`hosted_applications.js`). The logic is `logout/logout.ts`'s
// (`signOutView()`, `signOutAct()`), reached when an operation arrives.
// ---------------------------------------------------------------------------

const LOGOUT_OPERATIONS = [
  { method: 'GET', path: API + '/logout', operationId: 'getSignOut',
    access: 'session', handler: 'logoutView', query: LOGOUT_QUERY },
  { method: 'POST', path: API + '/logout', operationId: 'signOut',
    access: 'session', action: 'logout',
    handler: 'logoutAct', body: LOGOUT_BODY, refusedCode: 'STS-LOGOUT-0003' },
  // SEVERAL ACCOUNTS IN ONE BROWSER (#561): the step `/logout` draws first
  // where the browser holds more than one signed-in account.
  { method: 'GET', path: API + '/logout/accounts',
    operationId: 'getSignOutAccounts', access: 'session',
    handler: 'logoutAccountsView', query: LOGOUT_QUERY },
  { method: 'POST', path: API + '/logout/accounts',
    operationId: 'chooseSignOutAccount', access: 'session',
    action: 'account',
    handler: 'logoutAccountsAct', body: LOGOUT_ACCOUNT_BODY,
    refusedCode: 'STS-LOGOUT-0003' }
] as const satisfies readonly Operation[];

OPERATIONS.push.apply(OPERATIONS, LOGOUT_OPERATIONS);

// ---------------------------------------------------------------------------
// SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561): the account picker's
// view and acts, keyed by the pending sign-in as the chooser's are, and the
// browser's account list, keyed by the session cookie as the sign-out is.
// The logic is `authn.ts`'s (`accountsView()`, `accountsAct()`,
// `browserAccounts()`); every act is bound as every act here is.
// ---------------------------------------------------------------------------

const ACCOUNT_OPERATIONS = [
  { method: 'GET', path: API + '/pending/:id/accounts',
    operationId: 'getAccountChoice', access: 'pending',
    handler: 'accountsGet' },
  { method: 'POST', path: API + '/pending/:id/accounts/select',
    operationId: 'selectAccount', access: 'pending',
    action: 'select',
    handler: 'accountsPost', body: ACCOUNT_BODY, refusedCode: 'STS-AUTHN-0342' },
  { method: 'POST', path: API + '/pending/:id/accounts/another',
    operationId: 'useAnotherAccount', access: 'pending',
    action: 'another',
    handler: 'accountsPost', body: EMPTY_BODY, refusedCode: 'STS-AUTHN-0342' },
  { method: 'POST', path: API + '/pending/:id/accounts/forget',
    operationId: 'forgetAccount', access: 'pending',
    action: 'forget',
    handler: 'accountsPost', body: ACCOUNT_BODY, refusedCode: 'STS-AUTHN-0342' },
  { method: 'GET', path: API + '/accounts', operationId: 'getAccounts',
    access: 'session', handler: 'accountsList' }
] as const satisfies readonly Operation[];

OPERATIONS.push.apply(OPERATIONS, ACCOUNT_OPERATIONS);

// ---------------------------------------------------------------------------
// THE OAUTH CONSENT SCREEN'S OPERATIONS (#576; rcbj's decision on #576: the
// API is here, under `/authn-api`, which owns the session, rather than a
// JSON surface of `/oauth2`). `/oauth2/consent` is a page of the sign-in
// surface, and these are its doors; the logic is
// `oauth-oidc/consent_screen.ts`'s (`consentView()`, `consentAct()`), as
// the screen's is `authn.ts`'s. Keyed by the pending consent's id — a
// bearer capability as `?consent=` always was, and answered only to the
// browser whose session is the person it was asked of.
//
// THE BODY IS THE FORM'S: `action` (`allow` or `deny`) and, for an RFC 9396
// detail that carries limits, the limit controls the page drew under their
// own names (`lim_t0r<n>_<member>`, `common/web_limits_form.ts`), a
// receiver's boxes as an array. Nothing else is taken.
// ---------------------------------------------------------------------------

// The answer and its limit controls are one model (#1579): `action`, and the
// `lim_t0r<r>_<member>` controls `common/web_limits_form.ts` draws, which the
// operation names as `patternProperties` with what each may hold. Nothing
// else is taken.
const CONSENT_BODY = ModelZod.body('authn', 'answerConsent');
// The transaction doors (#2447). Create names the operation; status and
// revoke name the handle. The probes take no body.
const TXN_CREATE_BODY = ModelZod.body('authn', 'postAuthnTransactions');
const TXN_STATUS_BODY = ModelZod.body('authn',
  'postAuthnTransactionsStatus');
const TXN_REVOKE_BODY = ModelZod.body('authn',
  'postAuthnTransactionsRevoke');

const CONSENT_OPERATIONS = [
  { method: 'GET', path: API + '/consent/:id', operationId: 'getConsent',
    access: 'consent', handler: 'consent' },
  { method: 'POST', path: API + '/consent/:id', operationId: 'answerConsent',
    access: 'consent', handler: 'consent',
    body: CONSENT_BODY }
] as const satisfies readonly Operation[];

OPERATIONS.push.apply(OPERATIONS, CONSENT_OPERATIONS);

// TRANSACTION REPLAY PROTECTION (#2447). The doors exist. Nothing a
// sign-in screen calls is protected: a screen does not present an access
// token, so create with the empty caller is 403 STS-TXN-0004 and stores
// nothing. Redeeming happens inside `transactions()`, after `bound()` and
// after a body is accepted, because the existing acts call `bound()`
// themselves and none of them is decorated. A bad CSRF must not consume
// an identifier.
const TRANSACTION_OPERATIONS = [
  { method: 'POST', path: API + '/transactions',
    operationId: 'postAuthnTransactions', access: 'public',
    handler: 'transactions', body: TXN_CREATE_BODY },
  { method: 'POST', path: API + '/transactions/status',
    operationId: 'postAuthnTransactionsStatus', access: 'public',
    handler: 'transactions', body: TXN_STATUS_BODY },
  { method: 'POST', path: API + '/transactions/revoke',
    operationId: 'postAuthnTransactionsRevoke', access: 'public',
    handler: 'transactions', body: TXN_REVOKE_BODY },
  { method: 'POST', path: API + '/transactions/probe',
    operationId: 'postAuthnTransactionsProbe', access: 'public',
    handler: 'transactions' },
  { method: 'POST', path: API + '/transactions/probe-navigation',
    operationId: 'postAuthnTransactionsProbeNavigation', access: 'public',
    handler: 'transactions' }
] as const satisfies readonly Operation[];

OPERATIONS.push.apply(OPERATIONS, TRANSACTION_OPERATIONS);

// A HANDLER IS TYPED BY THE OPERATIONS WHOSE ROWS NAME IT (#1579): the
// tables above, read as the checker reads them, say which of the model's
// operations (`IyaApi.Authn.Operations`, `types/api.generated.d.ts`) each
// handler serves, and its request and response are typed by those —
// the body and query names it may read, and what `answerJson()` may answer
// at a literal 2xx status (`types/api-handlers.d.ts`).
type AuthnRow = (typeof SCREEN_OPERATIONS)[number] |
  (typeof WALLET_OPERATIONS)[number] | (typeof LOGOUT_OPERATIONS)[number] |
  (typeof ACCOUNT_OPERATIONS)[number] | (typeof CONSENT_OPERATIONS)[number] |
  (typeof TRANSACTION_OPERATIONS)[number];
type AuthnServed<H extends AuthnRow['handler']> =
  IyaApi.Authn.Operations[Extract<AuthnRow, { handler: H }>['operationId']];
type AuthnRequest<H extends AuthnRow['handler']> =
  IyaApi.RequestTo<AuthnServed<H>>;
type AuthnAnswering<H extends AuthnRow['handler']> =
  IyaApi.Answering<AuthnServed<H>>;

// THE NAMES OF EACH OPERATION ARE IN THE MODEL (#1390): `models/api/authn.tsp`.
// What is left above is the routing: the path, the handler, what it accepts.
{
  const described = ModelTables.file('openapi.authn.json').paths;
  OPERATIONS.forEach(function (op) {
    const path = String(op.path).replace(/:([A-Za-z]+)/g, '{$1}');
    const entry = described[path][op.method.toLowerCase()];
    op.summary = entry.summary;
    op.mirrors = entry['x-mirrors'] || null;
  });
}

interface AuthnApiDeps {
  log: typeof helpers.log;
  helpers: typeof helpers;
  errorCodes: typeof errorCodes;
  validation: typeof validation;
  websecurity: typeof websecurity;
  stsCrypto: typeof stsCrypto;
  cors: typeof cors;
  authn: typeof authn;
}

/**
 * `/authn-api`: the operation table, the CSRF binding, the body schemas and
 * the OpenAPI document of the sign-in screen's API.
 */
class AuthnApi {
  /**
   * The API's own version, for the document's `info.version` where the
   * build may not be shown (#2142).
   */
  static readonly API_VERSION = '1';

  /**
   * Builds the API over its dependencies.
   *
   * @param deps - the modules it uses
   */
  constructor(private readonly deps: AuthnApiDeps) {
    deps.log.debug("Entering AuthnApi.constructor().");
    deps.log.debug("Leaving AuthnApi.constructor().");
  }

  /**
   * The dependencies from the real modules, as the composition root passes
   * them.
   *
   * @returns the dependency object
   */
  static defaultDeps(): AuthnApiDeps {
    helpers.log.debug("Entering AuthnApi.defaultDeps().");
    helpers.log.debug("Leaving AuthnApi.defaultDeps().");
    return { log: helpers.log, helpers: helpers, errorCodes: errorCodes,
             validation: validation, websecurity: websecurity,
             stsCrypto: stsCrypto, cors: cors, authn: authn };
  }

  /**
   * The operation table.
   *
   * @returns the operations
   */
  static operations(): Operation[] {
    helpers.log.debug("Entering AuthnApi.operations().");
    helpers.log.debug("Leaving AuthnApi.operations().");
    return OPERATIONS.slice();
  }

  // --- answers ---------------------------------------------------------------

  // A refusal of the request itself — its shape, its binding, its id — in
  // the vocabulary every refusal at these doors used (`oauthError()`'s
  // members), with `ok: false` and `errors` beside them so the runtime reads
  // it as every API answer. The code was marked on the response by the
  // caller; it is never in the body.
  // error-code: none — the definition of this helper; every call site marks its own code first
  private refuse(res: Json, status: number, why: string | Sentence): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.refuse(). " + status);
    // `messages` beside `errors` where the sentence is a catalog message
    // (#2006), which the page draws in its own language; the
    // `error_description` stays English, as a protocol's does.
    const body: Json = { ok: false, errors: [String(why)],
                         error: 'invalid_request',
                         error_description: String(why) };
    const messages = Sentence.messagesOf([why]);
    if (messages) {
      body.messages = messages;
    }
    authn.answerJson(res, status, body);
    log.debug("Leaving AuthnApi.refuse().");
  }

  // The token for the session behind this request's cookie, or '' where
  // there is none.
  private csrfOf(req: Json): string {
    const { log, authn, websecurity } = this.deps;
    log.debug("Entering AuthnApi.csrfOf().");
    const found = authn.cookieSession(req, authn.SESSION_COOKIE);
    const token = found && found.id ? websecurity.tokenFor(found.id) : '';
    log.debug("Leaving AuthnApi.csrfOf(). " + (token ? 'A session.'
                                                     : 'No session.'));
    return token;
  }

  // ---------------------------------------------------------------------------
  // THE BINDING OF AN ACT: JSON, AN ORIGIN OF THIS SERVICE, AND THE TOKEN OF
  // THE COOKIE'S SESSION (the header). True where it may go on; otherwise
  // the refusal is sent. Asked BEFORE the pending id is looked up, so a
  // request that is not bound learns nothing about which ids are live.
  // ---------------------------------------------------------------------------
  /**
   * Checks an act's content type, origin and CSRF token, refusing it where
   * one fails.
   *
   * @param req - the request
   * @param res - the response
   * @returns whether the act may go on
   */
  bound(req: Json, res: Json): boolean {
    const { log, errorCodes, stsCrypto, cors } = this.deps;
    log.debug("Entering AuthnApi.bound().");
    const type = String((req.headers && req.headers['content-type']) || '');
    if (!/^application\/json\s*(;|$)/i.test(type)) {
      errorCodes.mark(res, 'STS-AUTHN-0325');
      this.refuse(res, HttpStatus.UNSUPPORTED_MEDIA_TYPE, Sentence
        .say('refusals.authn.apiJsonOnly'));
      log.debug("Leaving AuthnApi.bound(). Not JSON.");
      return false;
    }
    const origin = String((req.headers && req.headers.origin) || '');
    let own: string[] = [];
    try {
      own = cors.ownOrigins(req) || [];
    } catch (e) {
      log.debug("Caught in AuthnApi.bound(): " + ((e && e.message) || e));
      own = [];
    }
    if (!origin || own.indexOf(origin) < 0) {
      errorCodes.mark(res, 'STS-AUTHN-0326');
      this.refuse(res, HttpStatus.FORBIDDEN, Sentence
        .say('refusals.authn.apiOrigin',
        { origin: origin ? 'other' : 'none' }));
      log.debug("Leaving AuthnApi.bound(). Not this origin.");
      return false;
    }
    const expected = this.csrfOf(req);
    const presented = String((req.headers && req.headers[CSRF_HEADER]) || '');
    // NO SESSION BECAUSE THE REALM IS FULL (2026-11-14, found by #444's D12):
    // a browser arriving at `authn.maxSessions` was given no session, so
    // "Load the sign-in page again" was untrue — a reload is refused the
    // same way until a session ends. Said as it is, under the cap's code,
    // with the status every operation already declares for this refusal.
    if (!expected && authn.realmAtSessionCap()) {
      errorCodes.mark(res, 'STS-AUTHN-0337');
      this.refuse(res, HttpStatus.FORBIDDEN, Sentence
        .say('refusals.authn.apiSessionCap'));
      log.debug("Leaving AuthnApi.bound(). The realm is at its session cap.");
      return false;
    }
    if (!expected || !presented ||
        !stsCrypto.constantTimeEquals(presented, expected)) {
      errorCodes.mark(res, 'STS-AUTHN-0327');
      this.refuse(res, HttpStatus.FORBIDDEN, expected
        ? Sentence.say('refusals.authn.apiCsrf', { header: CSRF_HEADER })
        : Sentence.say('refusals.authn.apiNoSession'));
      log.debug("Leaving AuthnApi.bound(). The token.");
      return false;
    }
    log.debug("Leaving AuthnApi.bound(). Bound.");
    return true;
  }

  // The id in the path, checked for shape; null with the refusal sent.
  private idOf(req: Json, res: Json): string | null {
    const { log, validation, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.idOf().");
    const asked = validation.checkParsed(req.params || {}, 'params',
                                         ID_PARAMS);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-AUTHN-0001');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNotSignInId'));
      log.debug("Leaving AuthnApi.idOf(). Not an id.");
      return null;
    }
    log.debug("Leaving AuthnApi.idOf().");
    return String(asked.value.id);
  }

  // The pending sign-in; null with the refusal sent — the screen's own
  // sentence for an id that expired, was spent or never existed.
  private pendingOf(req: Json, res: Json): Json {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.pendingOf().");
    const id = this.idOf(req, res);
    if (id === null) {
      log.debug("Leaving AuthnApi.pendingOf(). No id.");
      return null;
    }
    const record = authn.pendingFor(id);
    if (!record) {
      errorCodes.mark(res, 'STS-AUTHN-0003');
      this.refuse(res, HttpStatus.BAD_REQUEST, Sentence
        .say('refusals.authn.apiNoSignIn'));
      log.debug("Leaving AuthnApi.pendingOf(). Nothing pending.");
      return null;
    }
    log.debug("Leaving AuthnApi.pendingOf().");
    return record;
  }

  // The body, checked against the operation's schema; null with the
  // refusal sent.
  private bodyOf(req: Json, res: Json, op: Operation): Json {
    const { log, validation, errorCodes, helpers } = this.deps;
    log.debug("Entering AuthnApi.bodyOf(). " + op.operationId);
    const posted = validation.checkParsed(helpers.parseBody(req) || {},
                                          'body', op.body || EMPTY_BODY);
    if (!posted.ok) {
      errorCodes.mark(res, op.refusedCode || (op.access === 'step'
        ? 'STS-AUTHN-0145'
        : (op.access === 'mfa' ? 'STS-AUTHN-0330' : 'STS-AUTHN-0002')));
      this.refuse(res, HttpStatus.BAD_REQUEST, posted.detail ||
        Sentence.say('refusals.authn.apiBodyRefused'));
      log.debug("Leaving AuthnApi.bodyOf(). Refused.");
      return null;
    }
    log.debug("Leaving AuthnApi.bodyOf().");
    return posted.value;
  }

  // A JSON flag as the form's '1': `true`, `1`, `on`, `yes`.
  private static flagOf(value: unknown): string {
    helpers.log.debug("Entering AuthnApi.flagOf().");
    helpers.log.debug("Leaving AuthnApi.flagOf().");
    return ['true', '1', 'on', 'yes'].indexOf(String(value || '')
      .toLowerCase()) >= 0 ? '1' : '';
  }

  // --- the handlers ----------------------------------------------------------

  /**
   * `GET /authn-api`: the index.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  index(req: AuthnRequest<'index'>, res: AuthnAnswering<'index'>): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.index().");
    void req;
    // Which operations redeem an identifier (#2447). A require that fails
    // leaves every mark null, and the helper then sends today's request.
    let tx: Json = null;
    try {
      tx = require('../common/transactions');
    } catch (e) {
      log.debug("Caught in AuthnApi.index(): " + ((e && e.message) || e));
    }
    // The five register POSTs live on Registration, which registers after
    // this module. Listing them here does not register a second route.
    const registered = [
      { method: 'POST', path: '/authn-api/register/start',
        operationId: 'postAuthnRegisterStart', access: 'public' },
      { method: 'POST', path: '/authn-api/register/native',
        operationId: 'postAuthnRegisterNative', access: 'public' },
      { method: 'POST', path: '/authn-api/register/social/start',
        operationId: 'postAuthnRegisterSocialStart', access: 'public' },
      { method: 'POST', path: '/authn/register/verify',
        operationId: 'postAuthnRegisterVerify', access: 'public' },
      { method: 'POST', path: '/authn-api/register/resend',
        operationId: 'postAuthnRegisterResend', access: 'public' }
    ];
    const listed = function (op: {
      method: string; path: string; operationId: string; access: string;
      mirrors?: string | null; action?: string | null;
      summary?: string | null;
    }): Json {
      let transaction: Json = null;
      if (tx) {
        const decl = tx.declaration('authn', String(op.operationId));
        const kind = decl && decl.type;
        if (kind === 'api' || kind === 'navigation') {
          transaction = { type: kind };
        }
      }
      return { method: op.method,
               path: String(op.path).replace(/:([A-Za-z]+)/g, '{$1}'),
               operationId: op.operationId, access: op.access,
               // Absent optionals stay absent. `null` fails the index
               // model where the schema's type is string and not null.
               mirrors: op.mirrors, action: op.action || null,
               summary: op.summary, transaction: transaction };
    };
    authn.answerJson(res, 200, { api: 'Iya-STS sign-in',
      openapi: API + '/openapi.json',
      operations: OPERATIONS.map(listed).concat(registered.map(listed)) });
    log.debug("Leaving AuthnApi.index().");
  }

  // ---------------------------------------------------------------------------
  // A MARKED SIGN-IN, SIGN-OUT OR CONSENT ACT REDEEMS ITS IDENTIFIER FIRST
  // (#2491), here rather than in each of a dozen handlers. When the call
  // carries an identifier, the CSRF binding and the body are checked BEFORE
  // the registry is asked, as the probes always were, so a page of another
  // origin or a malformed body cannot consume it; the handler then checks
  // both again, which costs a comparison and changes nothing. The caller
  // is the browser's sign-on session (`AuthnTransactions.cookieCaller()`).
  // The transaction doors themselves are never marked; they redeem inside
  // `transactions()`.
  // ---------------------------------------------------------------------------
  /**
   * Whether the model marks this operation, so its handler waits for the
   * identifier's redeem.
   *
   * @param op - the operation
   * @returns whether it is marked
   */
  marked(op: Operation): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthnApi.marked(). " + op.operationId);
    if (op.method === 'GET' || op.handler === 'transactions') {
      log.debug("Leaving AuthnApi.marked(). Not an act.");
      return false;
    }
    let decl: Json = null;
    try {
      decl = require('../common/transactions')
        .declaration('authn', String(op.operationId));
    } catch (e) {
      // The registry not loading is treated as marked, so the redeem step
      // answers 503 rather than an act running unasked.
      log.debug("Caught in AuthnApi.marked(): " + ((e && e.message) || e));
      decl = {};
    }
    log.debug("Leaving AuthnApi.marked(). " + !!decl);
    return !!decl;
  }

  /**
   * Redeems the identifier of a marked operation. True where the handler
   * may run; otherwise the refusal was sent.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns whether the handler may run
   */
  async redeemIfMarked(req: Json, res: Json, op: Operation): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AuthnApi.redeemIfMarked(). " + op.operationId);
    if (op.method === 'GET' || op.handler === 'transactions') {
      log.debug("Leaving AuthnApi.redeemIfMarked(). Not an act.");
      return true;
    }
    let tx: Json = null;
    let door: Json = null;
    try {
      tx = require('../common/transactions');
      door = require('./authn_transactions');
    } catch (e) {
      // Without the registry no marked act runs: fail closed, as the other
      // APIs do.
      log.debug("Caught in AuthnApi.redeemIfMarked(): " +
                ((e && e.message) || e));
      tx = null;
    }
    if (tx && !tx.declaration('authn', String(op.operationId))) {
      log.debug("Leaving AuthnApi.redeemIfMarked(). Not marked.");
      return true;
    }
    // Only a call that carries an identifier is checked here first: one
    // without has nothing to consume, and the registry either lets it run
    // (`warn`, `off`) or refuses it (`on`) before the handler's own checks.
    const carried = String((req.headers &&
      req.headers['iya-transaction-id']) || '') !== '';
    if (carried && !this.bound(req, res)) {
      log.debug("Leaving AuthnApi.redeemIfMarked(). Not bound.");
      return false;
    }
    if (carried && op.body && !this.bodyOf(req, res, op)) {
      log.debug("Leaving AuthnApi.redeemIfMarked(). The body.");
      return false;
    }
    if (!tx || !door) {
      this.deps.errorCodes.mark(res, 'STS-TXN-0014');
      this.deps.authn.answerJson(res, 503, {
        ok: false,
        errors: ['The transaction registry could not be reached.'],
        error: 'transaction_unavailable',
        error_description: 'The transaction registry could not be reached.'
      });
      log.debug("Leaving AuthnApi.redeemIfMarked(). No registry.");
      return false;
    }
    const api = this;
    const allowed = await tx.enforce({
      document: 'authn', operationId: String(op.operationId),
      method: req.method, req: req, res: res,
      caller: door.AuthnTransactions.callerOf(req),
      refuse: function (response: Json, status: number, code: string,
                        errors: Json, extra: Json): void {
        door.AuthnTransactions.refuse(api, response, status, code, errors,
          extra);
      }
    });
    log.debug("Leaving AuthnApi.redeemIfMarked(). " + allowed);
    return !!allowed;
  }

  /**
   * The transaction doors (#2447): create, status, revoke and the two
   * probes. The CSRF binding is checked first, then a body the operation
   * declares. Only the probes redeem, and only after both of those, so a
   * bad binding or a bad body does not consume an identifier. The registry's
   * own error token is kept; `refuse()` would replace it with
   * `invalid_request`.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  async transactions(req: AuthnRequest<'transactions'>,
                     res: AuthnAnswering<'transactions'>,
                     op: Operation): Promise<void> {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.transactions(). " + op.operationId);
    if (!this.bound(req, res)) {
      log.debug("Leaving AuthnApi.transactions(). Not bound.");
      return;
    }
    const id = String(op.operationId);
    const creating = id === 'postAuthnTransactions';
    const reading = id === 'postAuthnTransactionsStatus';
    const revoking = id === 'postAuthnTransactionsRevoke';
    let body: Json = null;
    if (op.body) {
      body = this.bodyOf(req, res, op);
      if (!body) {
        log.debug("Leaving AuthnApi.transactions(). The body.");
        return;
      }
    }
    let door: Json = null;
    let tx: Json = null;
    try {
      door = require('./authn_transactions');
      tx = require('../common/transactions');
    } catch (e) {
      log.debug("Caught in AuthnApi.transactions(): " +
                ((e && e.message) || e));
      errorCodes.mark(res, creating ? 'STS-TXN-0001' : 'STS-TXN-0014');
      authn.answerJson(res, 503, {
        ok: false,
        errors: ['The transaction registry could not be reached.'],
        error: 'transaction_unavailable',
        error_description: 'The transaction registry could not be reached.'
      });
      log.debug("Leaving AuthnApi.transactions(). No registry.");
      return;
    }
    if (creating) {
      await door.AuthnTransactions.create(this, req, res, body);
    } else if (reading) {
      await door.AuthnTransactions.status(this, req, res, body);
    } else if (revoking) {
      await door.AuthnTransactions.revoke(this, req, res, body);
    } else {
      const api = this;
      const allowed = await tx.enforce({
        document: 'authn', operationId: id, method: req.method,
        req: req, res: res,
        caller: door.AuthnTransactions.callerOf(req),
        refuse: function (response: Json, status: number, code: string,
                          errors: Json, extra: Json): void {
          door.AuthnTransactions.refuse(api, response, status, code,
            errors, extra);
        }
      });
      if (allowed) {
        authn.answerJson(res, 200, { ok: true });
      }
    }
    log.debug("Leaving AuthnApi.transactions().");
  }

  /**
   * `GET /authn-api/openapi.json`.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  openApi(req: AuthnRequest<'openApi'>, res: AuthnAnswering<'openApi'>): void {
    const { log, authn, helpers } = this.deps;
    log.debug("Entering AuthnApi.openApi().");
    // OpenAPI requires `info.version`; where the build may not be shown
    // (#2142) it is this API's own, as the reports API's document says.
    const shown = require('../common/mode').publishesBuildDetail();
    authn.answerJson(res, 200, AuthnApi.document({
      baseUrl: helpers.baseUrlOf(req),
      version: shown ? String(version.load().version || '') :
        AuthnApi.API_VERSION }));
    log.debug("Leaving AuthnApi.openApi().");
  }

  /**
   * `GET /authn-api/pending`: the sign-in shell with no pending id (#1342).
   * An empty mutual-TLS base is the missing-id refusal. A base with the
   * handoff off answers `{ ok, csrf, view }` and neither navigation field.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  noStep(req: AuthnRequest<'noStep'>, res: AuthnAnswering<'noStep'>): void {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.noStep().");
    const base = String(require('../common/config')
      .value('global.mtlsBaseUrl') || '').trim();
    if (!base) {
      errorCodes.mark(res, 'STS-AUTHN-0001');
      this.refuse(res, HttpStatus.BAD_REQUEST, Sentence
        .say('refusals.authn.apiNotSignInId'));
      log.debug("Leaving AuthnApi.noStep(). No base.");
      return;
    }
    const csrf = this.csrfOf(req);
    if (!csrf) {
      errorCodes.mark(res, 'STS-AUTHN-0327');
      this.refuse(res, HttpStatus.FORBIDDEN, Sentence
        .say('refusals.authn.apiNoSession'));
      log.debug("Leaving AuthnApi.noStep(). No session.");
      return;
    }
    const offered = authn.certificateNavigation(req);
    const body: Json = { ok: true, csrf: csrf, view: offered.view };
    if (offered.navigationToken) {
      body.navigationToken = offered.navigationToken;
      body.signInAction = offered.signInAction;
    }
    authn.answerJson(res, 200, body);
    log.debug("Leaving AuthnApi.noStep().");
  }

  /**
   * `GET /authn-api/pending/{id}`: the screen's view.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  screen(req: AuthnRequest<'screen'>, res: AuthnAnswering<'screen'>): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.screen().");
    const record = this.pendingOf(req, res);
    if (!record) {
      log.debug("Leaving AuthnApi.screen(). Refused.");
      return;
    }
    const own = authn.preferredLanguageOf(String(record.lockedUsername ||
                                                 ''));
    authn.answerJson(res, 200, Object.assign({ ok: true,
      view: authn.screenView(req, record, authn.screenProblem(record)),
      csrf: this.csrfOf(req),
      uiLocales: String(record.uiLocales || '') },
      own ? { preferredLanguage: own } : {}));
    log.debug("Leaving AuthnApi.screen().");
  }

  /**
   * `GET /authn-api/pending/{id}/partners`: the chooser's view.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  partners(req: AuthnRequest<'partners'>,
           res: AuthnAnswering<'partners'>): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.partners().");
    const record = this.pendingOf(req, res);
    if (!record) {
      log.debug("Leaving AuthnApi.partners(). Refused.");
      return;
    }
    // FEWER THAN TWO LEFT: the screen instead, as the chooser's GET sends a
    // browser there (`authn.ts`).
    if (authn.refreshPartners(record) < 2) {
      authn.answerJson(res, 200, { ok: true,
        go: authn.LOGIN_PATH + '?authn=' + encodeURIComponent(record.id) });
      log.debug("Leaving AuthnApi.partners(). The screen.");
      return;
    }
    authn.answerJson(res, 200, { ok: true,
      view: authn.selectIdpView(req, record), csrf: this.csrfOf(req),
      uiLocales: String(record.uiLocales || '') });
    log.debug("Leaving AuthnApi.partners().");
  }

  /**
   * `POST /authn-api/pending/{id}/…`: an act at the screen, handed to
   * `screenAct()` with the form's fields.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns a promise settled when the answer is sent
   */
  async act(req: AuthnRequest<'act'>,
            res: AuthnAnswering<'act'>,
            op: Operation): Promise<void> {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.act(). " + op.operationId);
    if (this.idOf(req, res) === null || !this.bound(req, res)) {
      log.debug("Leaving AuthnApi.act(). Refused at the door.");
      return;
    }
    const body = this.bodyOf(req, res, op);
    if (!body) {
      log.debug("Leaving AuthnApi.act(). The body.");
      return;
    }
    const record = this.pendingOf(req, res);
    if (!record) {
      log.debug("Leaving AuthnApi.act(). Nothing pending.");
      return;
    }
    const action = op.action === 'email'
      ? (body.kind === 'link' ? 'email-link' : 'email-code')
      : String(op.action);
    const fields = { action: action,
      username: body.username, password: body.password,
      use_webauthn: AuthnApi.flagOf(body.use_webauthn),
      webauthn_only: AuthnApi.flagOf(body.webauthn_only),
      remember_browser: AuthnApi.flagOf(body.remember_browser),
      // Whether the box was sent at all, and how (#3610).
      remember_choice: body.remember_browser === undefined ? ''
        : (AuthnApi.flagOf(body.remember_browser) ? 'on' : 'off'),
      // "Choose roles for this sign-in" (#1072), beside it.
      choose_roles: AuthnApi.flagOf(body.choose_roles),
      device_fp: body.device_fp,
      passkey_credential: body.credential };
    await authn.screenAct(req, res, record, fields);
    log.debug("Leaving AuthnApi.act().");
  }

  /**
   * `POST /authn-api/pending/{id}/passkey/options`.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  async passkeyOptions(req: AuthnRequest<'passkeyOptions'>,
                       res: AuthnAnswering<'passkeyOptions'>,
                       op: Operation): Promise<void> {
    const { log, authn, errorCodes, websecurity } = this.deps;
    log.debug("Entering AuthnApi.passkeyOptions().");
    if (this.idOf(req, res) === null || !this.bound(req, res) ||
        !this.bodyOf(req, res, op)) {
      log.debug("Leaving AuthnApi.passkeyOptions(). Refused.");
      return;
    }
    const record = this.pendingOf(req, res);
    if (!record) {
      log.debug("Leaving AuthnApi.passkeyOptions(). Nothing pending.");
      return;
    }
    // EVERY CHALLENGE MINTED IS COUNTED, PER ADDRESS (2026-10-12): a
    // usernameless ceremony names nobody, so there is no identity bucket,
    // and each mint writes a challenge into the pending record. A door of
    // its own (`passkey-options`), so arming ceremonies spends nothing of
    // the password's budget and the reverse; `security.rateLimitPerAddress`
    // in `security.rateLimitWindowS`, counted across the cluster.
    const allowed = await websecurity.attemptShared('passkey-options', req,
                                                    '');
    if (!allowed.ok) {
      errorCodes.mark(res, 'STS-AUTHN-0332');
      res.set('Retry-After', String(allowed.retryAfterS || 60));
      authn.answerJson(res, 429, { ok: false, next: 'refused',
                                   errors: [String(allowed.detail)],
                                   messages: Sentence.messagesOf(
                                     [allowed.said || allowed.detail]) });
      log.debug("Leaving AuthnApi.passkeyOptions(). Rate limited.");
      return;
    }
    const armed = authn.passkeyOptions(req, record);
    if (!armed.ok) {
      errorCodes.mark(res, errorCodes.codeOf(armed) || 'STS-AUTHN-0301');
      authn.answerJson(res, 400, { ok: false, next: 'refused',
                                   errors: [String(armed.why)],
                                   messages: Sentence.messagesOf(
                                     [armed.why]) });
      log.debug("Leaving AuthnApi.passkeyOptions(). Not offered.");
      return;
    }
    authn.answerJson(res, 200, { ok: true, challenge: armed.challenge,
                                 rpId: armed.rpId, options: armed.options });
    log.debug("Leaving AuthnApi.passkeyOptions().");
  }

  // The forced password change's step; null with the refusal sent.
  private stepOf(req: Json, res: Json): Json {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.stepOf().");
    const asked = this.deps.validation.checkParsed(req.params || {},
                                                   'params', ID_PARAMS);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-AUTHN-0145');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNotPasswordChangeId'));
      log.debug("Leaving AuthnApi.stepOf(). Not an id.");
      return null;
    }
    // `passwordChangeStep()` sends its own refusal (STS-AUTHN-0144).
    const step = authn.passwordChangeStep(res, String(asked.value.id));
    log.debug("Leaving AuthnApi.stepOf().");
    return step ? { id: String(asked.value.id), step: step } : null;
  }

  /**
   * `GET /authn-api/password-change/{id}`.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  passwordChange(req: AuthnRequest<'passwordChange'>,
                 res: AuthnAnswering<'passwordChange'>): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.passwordChange().");
    const found = this.stepOf(req, res);
    if (!found) {
      log.debug("Leaving AuthnApi.passwordChange(). No step.");
      return;
    }
    const own = authn.preferredLanguageOf(String(found.step.username || ''));
    authn.answerJson(res, 200, Object.assign({ ok: true,
      view: authn.passwordChangeView(found.id, found.step),
      csrf: this.csrfOf(req),
      uiLocales: String((found.step.authn && found.step.authn.uiLocales) ||
                        '') }, own ? { preferredLanguage: own } : {}));
    log.debug("Leaving AuthnApi.passwordChange().");
  }

  /**
   * `POST /authn-api/password-change/{id}`.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns a promise settled when the answer is sent
   */
  async changePassword(req: AuthnRequest<'changePassword'>,
                       res: AuthnAnswering<'changePassword'>,
                       op: Operation): Promise<void> {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.changePassword().");
    const asked = this.deps.validation.checkParsed(req.params || {},
                                                   'params', ID_PARAMS);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-AUTHN-0145');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNotPasswordChangeId'));
      log.debug("Leaving AuthnApi.changePassword(). Not an id.");
      return;
    }
    if (!this.bound(req, res)) {
      log.debug("Leaving AuthnApi.changePassword(). Refused at the door.");
      return;
    }
    const body = this.bodyOf(req, res, op);
    if (!body) {
      log.debug("Leaving AuthnApi.changePassword(). The body.");
      return;
    }
    const found = this.stepOf(req, res);
    if (!found) {
      log.debug("Leaving AuthnApi.changePassword(). No step.");
      return;
    }
    await authn.passwordChangeAct(req, res, found.id, found.step, body);
    log.debug("Leaving AuthnApi.changePassword().");
  }

  /**
   * `POST /authn-api/password-change/{id}/start-over`: the forced password
   * change left, nothing changed, and the sign-in started over.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  passwordChangeStartOver(req: AuthnRequest<'passwordChangeStartOver'>,
                          res: AuthnAnswering<'passwordChangeStartOver'>,
                          op: Operation): void {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.passwordChangeStartOver().");
    const asked = this.deps.validation.checkParsed(req.params || {},
                                                   'params', ID_PARAMS);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-AUTHN-0145');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNotPasswordChangeId'));
      log.debug("Leaving AuthnApi.passwordChangeStartOver(). Not an id.");
      return;
    }
    if (!this.bound(req, res) || !this.bodyOf(req, res, op)) {
      log.debug("Leaving AuthnApi.passwordChangeStartOver(). Refused.");
      return;
    }
    const found = this.stepOf(req, res);
    if (!found) {
      log.debug("Leaving AuthnApi.passwordChangeStartOver(). No step.");
      return;
    }
    authn.passwordChangeStartOver(req, res, found.id);
    log.debug("Leaving AuthnApi.passwordChangeStartOver().");
  }

  // ---------------------------------------------------------------------------
  // THE SECOND-FACTOR AND EMAILED-FACTOR STEPS (#572, #573). Keyed by the
  // step's id, which is a bearer capability as `?mfa=` always was: never
  // logged here, and redacted from an audit row's path. The view is
  // `authn.ts`'s (`mfaView()`) or the emailed factor's (`view()`); every
  // act is bound as the screen's are, and handed to the module whose form
  // POST it was. `res.locals.authnStep` says the answer belongs to a step,
  // so that a session refused at its end is drawn on the screen
  // (`authn.ts`, `screenRefused()`).
  // ---------------------------------------------------------------------------
  /**
   * `GET /authn-api/mfa/{id}`: a step's page's view.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  mfaStep(req: AuthnRequest<'mfaStep'>, res: AuthnAnswering<'mfaStep'>): void {
    const { log, authn, validation, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.mfaStep().");
    const id = this.idOf(req, res);
    if (id === null) {
      log.debug("Leaving AuthnApi.mfaStep(). No id.");
      return;
    }
    const asked = validation.checkParsed(req.query || {}, 'query',
                                         MFA_QUERY);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-AUTHN-0330');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNotAStepPage'));
      log.debug("Leaving AuthnApi.mfaStep(). Not a page.");
      return;
    }
    const page = String(asked.value.page || this.pageOf(id));
    const csrf = this.csrfOf(req);
    if (page.indexOf('email-') === 0) {
      const seen = AuthnApi.emailFactor().view(req, page, id);
      if (seen.code) {
        errorCodes.mark(res, seen.code);
      }
      authn.answerJson(res, seen.status, Object.assign({
        ok: seen.status === HttpStatus.OK, view: seen.view, csrf: csrf,
        uiLocales: seen.uiLocales },
        // The end view's sentence with its catalog message (#2006).
        seen.status === HttpStatus.OK ? {} : Object.assign(
          { errors: [String(seen.view.sentence)] },
          seen.view.refusal ? { messages: seen.view.refusal.messages } : {}),
        seen.preferredLanguage ? { preferredLanguage: seen.preferredLanguage }
                               : {}));
      log.debug("Leaving AuthnApi.mfaStep(). " + page);
      return;
    }
    const seen = authn.mfaView(req, page, id, String(asked.value.key || ''));
    if (seen.problem) {
      errorCodes.mark(res, seen.problem.code);
      // error-code: none — marked on the line above, stepProblem()'s code
      this.refuse(res, HttpStatus.BAD_REQUEST, seen.problem.why);
      log.debug("Leaving AuthnApi.mfaStep(). Refused.");
      return;
    }
    authn.answerJson(res, 200, Object.assign({ ok: true, view: seen.view,
      csrf: csrf, uiLocales: seen.uiLocales },
      seen.preferredLanguage ? { preferredLanguage: seen.preferredLanguage }
                             : {}));
    log.debug("Leaving AuthnApi.mfaStep(). " + page);
  }

  // The page a step is drawn on where the view was asked for none: the
  // factor it asks for.
  private pageOf(id: string): string {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.pageOf().");
    const step = authn.mfaStepFor(id, 'any');
    const factor = String((step && step.factor) || '');
    const out = factor === 'enrol' || factor === 'enrol-totp' ? 'setup'
      : factor === 'post-login' ? 'post-login'
      : factor === 'roles' ? 'roles'
      : factor === 'terms' ? 'terms'
      : (['totp', 'webauthn', 'password', 'email-code', 'email-link']
          .indexOf(factor) >= 0 ? factor : 'totp');
    log.debug("Leaving AuthnApi.pageOf(). " + out);
    return out;
  }

  // The emailed factor's door, loaded when first used: it is built beside
  // `authn`, after it, and requires it.
  private static emailFactor(): Json {
    helpers.log.debug("Entering AuthnApi.emailFactor().");
    helpers.log.debug("Leaving AuthnApi.emailFactor().");
    return require('./email_factor');
  }

  /**
   * `POST /authn-api/mfa/{id}/…`: an act at a step, handed to the module
   * whose form it was.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns a promise settled when the answer is sent
   */
  async mfaAct(req: AuthnRequest<'mfaAct'>,
               res: AuthnAnswering<'mfaAct'>,
               op: Operation): Promise<void> {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.mfaAct(). " + op.operationId);
    const id = this.idOf(req, res);
    if (id === null || !this.bound(req, res)) {
      log.debug("Leaving AuthnApi.mfaAct(). Refused at the door.");
      return;
    }
    const body = this.bodyOf(req, res, op);
    if (!body) {
      log.debug("Leaving AuthnApi.mfaAct(). The body.");
      return;
    }
    res.locals.authnStep = true;
    const ef = AuthnApi.emailFactor();
    // Each case answers its own operation, so the response is handed on
    // typed by that one (#1579): the switch is what narrows it.
    switch (op.operationId) {
      case 'checkCode':
        await authn.mfaTotpAct(req,
          res as IyaApi.AuthnAnswering<'checkCode'>, id, body);
        break;
      case 'spendRecoveryCode':
        await authn.mfaBackupCodeAct(req,
          res as IyaApi.AuthnAnswering<'spendRecoveryCode'>, id, body);
        break;
      case 'checkFactorPassword':
        await authn.mfaPasswordAct(req,
          res as IyaApi.AuthnAnswering<'checkFactorPassword'>, id, body);
        break;
      case 'passkeyStepOptions':
        authn.mfaWebauthnOptions(req,
          res as IyaApi.AuthnAnswering<'passkeyStepOptions'>,
          id, String(body.key || ''), String(body.lane || ''),
          String(body.algorithms || ''));
        break;
      case 'finishPasskeyStep':
        authn.mfaWebauthnAct(req,
          res as IyaApi.AuthnAnswering<'finishPasskeyStep'>, id, body);
        break;
      case 'beginAppEnrolment':
        await authn.mfaSetupAct(req,
          res as IyaApi.AuthnAnswering<'beginAppEnrolment'>,
        await   id, 'totp', body);
        break;
      case 'confirmAppEnrolment':
        await authn.mfaSetupAct(req,
          res as IyaApi.AuthnAnswering<'confirmAppEnrolment'>,
        await   id, 'confirm', body);
        break;
      case 'beginKeyEnrolment':
        await authn.mfaSetupAct(req,
          res as IyaApi.AuthnAnswering<'beginKeyEnrolment'>,
        await   id, 'webauthn', body);
        break;
      case 'ignoreOffer':
        await authn.mfaSetupAct(req,
          res as IyaApi.AuthnAnswering<'ignoreOffer'>, id, 'skip', body);
        break;
      case 'registerPostLoginPasskey':
        authn.postLoginAct(req,
          res as IyaApi.AuthnAnswering<'registerPostLoginPasskey'>,
          id, 'register');
        break;
      case 'skipPostLoginActivity':
        authn.postLoginAct(req,
          res as IyaApi.AuthnAnswering<'skipPostLoginActivity'>, id, 'skip');
        break;
      case 'answerPostLoginMail':
        // THE MAIL-ENCRYPTION ACTIVITY (#2009 P2): a challenge, a key or a
        // certificate, each the step's to judge.
        await authn.postLoginMailAct(req,
          res as IyaApi.AuthnAnswering<'answerPostLoginMail'>, id, body);
        break;
      case 'answerPostLoginPiv':
        // THE PIV RE-ISSUE (#2009 P3): a slot's enrolment, or going on.
        await authn.postLoginPivAct(req,
          res as IyaApi.AuthnAnswering<'answerPostLoginPiv'>, id, body);
        break;
      case 'chooseRoles':
        // THE ROLE STEP (#1072): the names ticked, held to the step's own
        // offer there.
        authn.rolesAct(req, res as IyaApi.AuthnAnswering<'chooseRoles'>, id,
                       Array.isArray(body.roles) ? body.roles.map(String)
                                                 : []);
        break;
      case 'answerTerms':
        // THE TERMS STEP (#1395): accepted or declined, recorded there
        // against the versions the step showed.
        await authn.termsAct(req,
          res as IyaApi.AuthnAnswering<'answerTerms'>, id,
          body.accept === true);
        break;
      case 'sendEmailedFactor':
        await ef.sendAct(req,
          res as IyaApi.AuthnAnswering<'sendEmailedFactor'>,
        await   id, body.kind);
        break;
      case 'startOver':
        authn.mfaStartOver(req,
          res as IyaApi.AuthnAnswering<'startOver'>, id);
        break;
      case 'checkEmailedCode':
        await ef.codeAct(req,
          res as IyaApi.AuthnAnswering<'checkEmailedCode'>,
        await   id, String(body.code || ''));
        break;
      default:
        await ef.openAct(req,
          res as IyaApi.AuthnAnswering<'spendEmailedLink'>,
        await   id, String(body.t || ''));
        break;
    }
    log.debug("Leaving AuthnApi.mfaAct().");
  }

  // ---------------------------------------------------------------------------
  // THE SIGN-OUT'S OPERATIONS (#577): the view, with this browser's `csrf`
  // and the person's own language; the act, bound as every act here is and
  // its body checked, then answered by `logout/logout.ts`.
  //
  // `logout` is required HERE, when an operation arrives, and not at load:
  // this module is built just after `authn` (8a) and that one second to
  // last (23a), after the nine modules it reads — `ldap_server.js` among
  // them, a JavaScript module whose require registers its routes (rule 1).
  // ---------------------------------------------------------------------------
  private static logout(): Json {
    helpers.log.debug("Entering AuthnApi.logout().");
    helpers.log.debug("Leaving AuthnApi.logout().");
    return require('../logout/logout');
  }

  // The pending sign-in the picker is for; null with the refusal sent. A
  // realm with several accounts off has no picker at all.
  private accountsPendingOf(req: Json, res: Json): Json {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.accountsPendingOf().");
    const id = this.idOf(req, res);
    if (id === null) {
      log.debug("Leaving AuthnApi.accountsPendingOf(). No id.");
      return null;
    }
    const enabled = authn.multipleAccounts();
    const record = enabled ? authn.pendingForAccounts(id) : null;
    if (!record) {
      errorCodes.mark(res, enabled ? 'STS-AUTHN-0003' : 'STS-AUTHN-0343');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNoAccountChoice'));
      log.debug("Leaving AuthnApi.accountsPendingOf(). Nothing waiting.");
      return null;
    }
    log.debug("Leaving AuthnApi.accountsPendingOf().");
    return record;
  }

  /**
   * `GET /authn-api/pending/{id}/accounts`: the account picker's view.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  accountsGet(req: AuthnRequest<'accountsGet'>,
              res: AuthnAnswering<'accountsGet'>): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.accountsGet().");
    const record = this.accountsPendingOf(req, res);
    if (!record) {
      log.debug("Leaving AuthnApi.accountsGet(). Refused.");
      return;
    }
    // A SET THAT COULD NOT BE READ is a 503 with Retry-After (rcbj's
    // decision 3 on #561), never a picker drawn from what could be read.
    if (authn.refuseAccountsUnread(req, res)) {
      log.debug("Leaving AuthnApi.accountsGet(). Unread.");
      return;
    }
    authn.answerJson(res, 200, { ok: true,
      view: authn.accountsView(req, record), csrf: this.csrfOf(req),
      uiLocales: String(record.uiLocales || '') });
    log.debug("Leaving AuthnApi.accountsGet().");
  }

  /**
   * `POST /authn-api/pending/{id}/accounts/…`: an act at the account
   * picker, handed to `accountsAct()`.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  accountsPost(req: AuthnRequest<'accountsPost'>,
               res: AuthnAnswering<'accountsPost'>,
               op: Operation): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.accountsPost(). " + op.operationId);
    if (this.idOf(req, res) === null || !this.bound(req, res)) {
      log.debug("Leaving AuthnApi.accountsPost(). Refused at the door.");
      return;
    }
    const body = this.bodyOf(req, res, op);
    if (!body) {
      log.debug("Leaving AuthnApi.accountsPost(). The body.");
      return;
    }
    const record = this.accountsPendingOf(req, res);
    if (!record) {
      log.debug("Leaving AuthnApi.accountsPost(). Nothing waiting.");
      return;
    }
    authn.accountsAct(req, res, record, { action: String(op.action),
                                          account: body.account });
    log.debug("Leaving AuthnApi.accountsPost().");
  }

  /**
   * `GET /authn-api/accounts`: the accounts this browser holds, never a
   * sid or a token.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  accountsList(req: AuthnRequest<'accountsList'>,
               res: AuthnAnswering<'accountsList'>): void {
    const { log, authn } = this.deps;
    log.debug("Entering AuthnApi.accountsList().");
    const listed = authn.browserAccounts(req);
    // WHERE SIGN IN WITH ANOTHER ACCOUNT GOES (#561, delivery step 6): the
    // user portal's own authorization request with `prompt=login`, asked by
    // the marker its runtime reads — at the portal's ADVERTISED address,
    // which a page on another listener (#472) cannot work out for itself.
    // Only with the setting on; off, the answer is the one it was.
    const extra: Json = listed.enabled
      ? { anotherAccount: helpers.urlOf(req, '/portal') +
                          '?accounts=another' }
      : {};
    authn.answerJson(res, 200, Object.assign({ ok: true }, listed, extra,
                                             { csrf: this.csrfOf(req) }));
    log.debug("Leaving AuthnApi.accountsList().");
  }

  /**
   * `GET /authn-api/logout`: the sign-out page's view.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  logoutView(req: AuthnRequest<'logoutView'>,
             res: AuthnAnswering<'logoutView'>): void {
    const { log, authn, validation, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.logoutView().");
    const asked = validation.checkParsed(req.query || {}, 'query',
                                         LOGOUT_QUERY);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-LOGOUT-0003');
      this.refuse(res, HttpStatus.BAD_REQUEST, asked.detail ||
        Sentence.say('refusals.authn.apiQueryRefused'));
      log.debug("Leaving AuthnApi.logoutView(). The query.");
      return;
    }
    const seen = AuthnApi.logout().signOutView(req);
    if (seen.code) {
      errorCodes.mark(res, seen.code);
    }
    const view = seen.json.view || {};
    const own = view.username
      ? authn.preferredLanguageOf(String(view.username)) : null;
    authn.answerJson(res, seen.status, Object.assign({}, seen.json,
      { csrf: this.csrfOf(req) }, own ? { preferredLanguage: own } : {}));
    log.debug("Leaving AuthnApi.logoutView(). " + seen.status);
  }

  /**
   * `GET /authn-api/logout/accounts` (#561): the sign-out's account step.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  logoutAccountsView(req: AuthnRequest<'logoutAccountsView'>,
                     res: AuthnAnswering<'logoutAccountsView'>): void {
    const { log, authn, validation, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.logoutAccountsView().");
    const asked = validation.checkParsed(req.query || {}, 'query',
                                         LOGOUT_QUERY);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-LOGOUT-0003');
      this.refuse(res, HttpStatus.BAD_REQUEST, asked.detail ||
        Sentence.say('refusals.authn.apiQueryRefused'));
      log.debug("Leaving AuthnApi.logoutAccountsView(). The query.");
      return;
    }
    const seen = AuthnApi.logout().signOutAccountsView(req);
    if (seen.code) {
      errorCodes.mark(res, seen.code);
    }
    authn.answerJson(res, seen.status, Object.assign({}, seen.json,
      { csrf: this.csrfOf(req) }));
    log.debug("Leaving AuthnApi.logoutAccountsView(). " + seen.status);
  }

  /**
   * `POST /authn-api/logout/accounts` (#561): the account step's choice.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  logoutAccountsAct(req: AuthnRequest<'logoutAccountsAct'>,
                    res: AuthnAnswering<'logoutAccountsAct'>,
                    op: Operation): void | Promise<void> {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.logoutAccountsAct().");
    if (!this.bound(req, res)) {
      log.debug("Leaving AuthnApi.logoutAccountsAct(). Refused at the door.");
      return;
    }
    const body = this.bodyOf(req, res, op);
    if (!body) {
      log.debug("Leaving AuthnApi.logoutAccountsAct(). The body.");
      return;
    }
    // AWAITED (#1955 P8 follow-up): what the sign-out offers the browser
    // is signed off the event loop first where the realm's keys are in the
    // HSM. The promise goes back to the express guard.
    log.debug("Leaving AuthnApi.logoutAccountsAct(). Signing out.");
    return AuthnApi.logout().signOutAccountsActAsync(req, res, body)
      .then((done) => {
        if (done.code) {
          errorCodes.mark(res, done.code);
        }
        authn.answerJson(res, done.status, done.json);
      });
  }

  /**
   * `POST /authn-api/logout`: the sign-out.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  logoutAct(req: AuthnRequest<'logoutAct'>,
            res: AuthnAnswering<'logoutAct'>,
            op: Operation): void | Promise<void> {
    const { log, authn, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.logoutAct().");
    if (!this.bound(req, res)) {
      log.debug("Leaving AuthnApi.logoutAct(). Refused at the door.");
      return;
    }
    const body = this.bodyOf(req, res, op);
    if (!body) {
      log.debug("Leaving AuthnApi.logoutAct(). The body.");
      return;
    }
    // AWAITED (#1955 P8 follow-up): what the sign-out offers the browser
    // is signed off the event loop first where the realm's keys are in the
    // HSM. The promise goes back to the express guard.
    log.debug("Leaving AuthnApi.logoutAct(). Signing out.");
    return AuthnApi.logout().signOutActAsync(req, res, body).then((done) => {
      if (done.code) {
        errorCodes.mark(res, done.code);
      }
      authn.answerJson(res, done.status, done.json);
    });
  }

  // ---------------------------------------------------------------------------
  // A WALLET OPERATION (#574): an act is bound as every act here is, and its
  // body checked; then `oid4vc/vc_signin.ts` answers it, handed the state in
  // the path, the body, the query and the CSRF token a view answers.
  //
  // `vc_signin` is required HERE, when an operation arrives, and not at
  // load: this module is built just after `authn` (8a), and requiring the
  // wallet door then would load the Verifier and its libraries ahead of
  // their place in the require order (11–14a) — the load-time effects rule
  // 3e warns of.
  // ---------------------------------------------------------------------------
  /**
   * `/authn-api/wallet…`: a wallet sign-in's operation, bound and handed to
   * `oid4vc/vc_signin.ts`.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns a promise settled when the answer is sent
   */
  async wallet(req: AuthnRequest<'wallet'>,
               res: AuthnAnswering<'wallet'>,
               op: Operation): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AuthnApi.wallet(). " + op.operationId);
    let body: Json = null;
    if (op.method === 'POST') {
      if (!this.bound(req, res)) {
        log.debug("Leaving AuthnApi.wallet(). Refused at the door.");
        return;
      }
      body = this.bodyOf(req, res, op);
      if (!body) {
        log.debug("Leaving AuthnApi.wallet(). The body.");
        return;
      }
    }
    const signIn = require('../oid4vc/vc_signin');
    try {
      await signIn[String(op.walletAct)](req, res, {
        state: req.params && req.params.state !== undefined
          ? String(req.params.state) : undefined,
        body: body, query: req.query || {}, csrf: this.csrfOf(req) });
    } catch (e) {
      log.debug("Caught in AuthnApi.wallet(): " + ((e && e.message) || e));
      // The wallet door's own answer to a throw, which keeps a code the
      // Verifier's refusal carries.
      signIn.failed(res, e);
    }
    log.debug("Leaving AuthnApi.wallet().");
  }

  // ---------------------------------------------------------------------------
  // THE OAUTH CONSENT SCREEN'S OPERATIONS (#576). The view and the act are
  // `oauth-oidc/consent_screen.ts`'s; this is the door: the id's shape, the
  // binding of an act (checked BEFORE the id is looked up, as at every act
  // here), and the body — `action` closed once the limit controls are taken
  // off, each control by its name and shape. The record's three checks —
  // it exists, it has not expired, this browser's session is the person it
  // was asked of — are the screen's (`askedOf()`), asked by the view and
  // the act alike, with the codes the form's refusals were recorded under.
  //
  // `consent_screen` is required HERE, when an operation arrives, and not at
  // load: it is built at 8b, after this module (8-api), and a require at
  // load would run its load-time code (its store, its default instance)
  // ahead of its place in the require order — rule 3e's warning.
  // ---------------------------------------------------------------------------
  /**
   * `GET` and `POST /authn-api/consent/{id}`: the consent screen's view, and
   * Allow or Deny.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns nothing
   */
  consent(req: AuthnRequest<'consent'>,
          res: AuthnAnswering<'consent'>,
          op: Operation): void {
    const { log, authn, validation, errorCodes, helpers } = this.deps;
    log.debug("Entering AuthnApi.consent(). " + op.operationId);
    const asked = validation.checkParsed(req.params || {}, 'params',
                                         ID_PARAMS);
    if (!asked.ok) {
      errorCodes.mark(res, 'STS-OAUTH-0148');
      this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiNotConsentId'));
      log.debug("Leaving AuthnApi.consent(). Not an id.");
      return;
    }
    const id = String(asked.value.id);
    const screen = require('../oauth-oidc/consent_screen');
    if (op.method === 'GET') {
      const found = screen.askedOf(req, id, false);
      if (!found.ok) {
        errorCodes.mark(res, found.code);
        // error-code: none — marked on the line above, askedOf()'s code
        this.refuse(res, HttpStatus.BAD_REQUEST, found.why);
        log.debug("Leaving AuthnApi.consent(). " + found.code);
        return;
      }
      const record = found.record;
      const own = authn.preferredLanguageOf(String(record.username || ''));
      authn.answerJson(res, 200, Object.assign({ ok: true,
        view: screen.consentView(req, record), csrf: this.csrfOf(req),
        uiLocales: String(record.uiLocales || '') },
        own ? { preferredLanguage: own } : {}));
      log.debug("Leaving AuthnApi.consent(). The view.");
      return;
    }
    if (!this.bound(req, res)) {
      log.debug("Leaving AuthnApi.consent(). Refused at the door.");
      return;
    }
    const raw = helpers.parseBody(req) || {};
    const answer: Json = {};
    const limits: Json = {};
    Object.keys(raw).forEach(function (name: string): void {
      if (/^lim_/.test(name)) {
        limits[name] = raw[name];
      } else {
        answer[name] = raw[name];
      }
    });
    // The limit controls are held to the model whole, because a receiver's
    // repeat is a list the request wrapper would refuse; the answer goes
    // through the wrapper, which also refuses what is not a scalar.
    const shaped = CONSENT_BODY.safeParse(raw);
    const limitIssue = (shaped.success ? [] : shaped.error.issues).filter(
      function (one: Json): boolean {
        return /^lim_/.test(String(one.path[0] || ''));
      })[0];
    let problem: string | Sentence = '';
    if (limitIssue && limitIssue.params && limitIssue.params.unrecognized) {
      problem = Sentence.say('refusals.authn.apiUnknownField',
                             { field: String(limitIssue.path[0]) });
    } else if (limitIssue) {
      problem = Sentence.say('refusals.authn.apiBadLimit',
                             { limit: String(limitIssue.path[0]) });
    }
    const posted = validation.checkParsed(answer, 'body', CONSENT_BODY);
    if (problem || !posted.ok) {
      errorCodes.mark(res, 'STS-OAUTH-0148');
      this.refuse(res, HttpStatus.BAD_REQUEST, problem || posted.detail ||
        Sentence.say('refusals.authn.apiBodyRefused'));
      log.debug("Leaving AuthnApi.consent(). The body.");
      return;
    }
    screen.consentAct(req, res, id, Object.assign({}, limits,
                                                  { action: posted.value.action }));
    log.debug("Leaving AuthnApi.consent(). Answered.");
  }

  // ---------------------------------------------------------------------------
  // THE OPENAPI DOCUMENT: a pure function over the operation table, on
  // `account-api/account_api_spec.ts`'s rule — the schemas are the
  // operations' own zod objects, converted, so a field documented and a
  // field refused are one declaration.
  // ---------------------------------------------------------------------------
  /**
   * The body every refusal of this API is held to.
   *
   * @returns the schema
   */
  static refusalSchema(): Json {
    helpers.log.debug("Entering AuthnApi.refusalSchema().");
    const index = ModelTables.file('openapi.authn.json').paths[API].get;
    const schema = index.responses['400'].content['application/json'].schema;
    helpers.log.debug("Leaving AuthnApi.refusalSchema().");
    return schema;
  }

  /**
   * The transaction header a protected sign-in operation declares, or
   * null. The text matches the model's decorator, which is what the
   * document comparison holds equal (#2447).
   *
   * @param operationId - the operation
   * @returns the OpenAPI parameter, or null
   */
  static transactionHeader(operationId: string): Json | null {
    helpers.log.debug("Entering AuthnApi.transactionHeader().");
    const map = ModelTables.file('transactions.json');
    const row = map && map.authn && map.authn[String(operationId)];
    if (!row || row.exception === true) {
      helpers.log.debug("Leaving AuthnApi.transactionHeader(). None.");
      return null;
    }
    helpers.log.debug("Leaving AuthnApi.transactionHeader().");
    return {
      name: 'Iya-Transaction-ID', in: 'header', required: false,
      schema: { type: 'string', minLength: 43, maxLength: 43,
                pattern: '^[A-Za-z0-9_-]{43}$' },
      description: 'The transaction identifier this operation redeems. ' +
        'Required when transactions.enforce is on, the default in ' +
        'product. Development defaults to warn, and a store upgraded ' +
        'from 1.1.x stays at warn until ' +
        'an administrator changes it: under warn a call without it ' +
        'runs and the audit log records transaction.missing. Under off ' +
        'it is not asked for. One use, ' +
        'for this operation, this caller and this sign-on session. A ' +
        'second presentation is refused.'
    };
  }

  /**
   * The parameters an operation declares: its path's, its query's and the
   * headers a caller of this API sends (#1483). The document states the same
   * list, and `tests/model_openapi.js` holds the two equal.
   *
   * @param op - the operation
   * @returns the parameters
   */
  static parametersOf(op: Operation): Json[] {
    helpers.log.debug("Entering AuthnApi.parametersOf().");
    const Spec = require('../account-api/account_api_spec');
    const out: Json[] = [];
    // The path's own parameter — a pending sign-in's, a step's or a
    // consent's `id` (the model's `SignInId`, #1579), or the wallet's
    // `state` — is the one the model states for this operation.
    const path = String(op.path).replace(/:([A-Za-z]+)/g, '{$1}');
    const entry = ModelTables.file('openapi.authn.json')
      .paths[path][op.method.toLowerCase()];
    (entry.parameters || []).filter(function (one: Json): boolean {
      return one.in === 'path';
    }).forEach(function (one: Json): void {
      const copy = Object.assign({}, one);
      delete copy.example;
      out.push(copy);
    });
    const query = op.query ? Spec.jsonSchemaOf(op.query) : null;
    const props = (query && query.properties) || {};
    Object.keys(props).forEach(function (name) {
      const prop = Object.assign({}, props[name]);
      const description = prop.description;
      delete prop.description;
      out.push(Object.assign({ name: name, in: 'query', required: false,
                               schema: prop },
                             description ? { description: description } : {}));
    });
    // WHAT A CALLER OF THIS API SENDS AND NO SPECIFICATION NAMES (#1483):
    // `X-CSRF-Token`, this API's own binding of an act, and
    // `X-Requested-With`, which an Android WebView adds to every request of
    // a page it hosts — a sign-in opened in one must not be refused for it
    // (`account-api/account_api_spec.ts`, `implicitHeaders()`).
    if (op.method === 'POST') {
      out.push({ name: 'X-CSRF-Token', in: 'header', required: false,
                 description: 'The `csrf` the page\'s view answered, bound ' +
                   'to the browser\'s `sts_session` cookie.',
                 schema: { type: 'string' } });
    }
    // BEFORE the implicit headers (#2447): the model adds
    // Iya-Transaction-ID to a protected operation's own parameters, and
    // the every-operation headers come after those.
    const txn = AuthnApi.transactionHeader(op.operationId);
    if (txn) {
      out.push(txn);
    }
    out.push.apply(out, ModelTables.file('openapi.every.json').authn);
    helpers.log.debug("Leaving AuthnApi.parametersOf(). " + out.length);
    return out;
  }

  // The declared parameters of each operation, once (#1483).
  private readonly declared: Map<Operation, Json[]> = new Map();

  /**
   * An operation's declared parameters, once.
   *
   * @param op - the operation
   * @returns the OpenAPI parameter list
   */
  parametersFor(op: Operation): Json[] {
    const { log } = this.deps;
    log.debug("Entering AuthnApi.parametersFor().");
    let list = this.declared.get(op);
    if (!list) {
      list = AuthnApi.parametersOf(op);
      this.declared.set(op, list);
    }
    log.debug("Leaving AuthnApi.parametersFor().");
    return list;
  }

  // ---------------------------------------------------------------------------
  // WHAT A REQUEST MAY NAME AND HOLD (#1483, `/admin-api`'s #1476 rule). A
  // query name the operation does not declare, a value its type does not hold
  // and a custom header nobody defined are refused here, before the handler
  // and so before an act's binding: the three say nothing about which ids are
  // live, and the sentence names the parameter or the header, never its value.
  // ---------------------------------------------------------------------------
  /**
   * Refuses a request whose query or headers its operation does not take.
   *
   * @param req - the request
   * @param res - the response
   * @param op - the operation
   * @returns true when the request was answered
   */
  shapeRefused(req: Json, res: Json, op: Operation): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthnApi.shapeRefused().");
    const shape = RequestHeaders.checkRequest(this.parametersFor(op),
      req.query || {}, req.headers || {});
    if (shape.ok) {
      log.debug("Leaving AuthnApi.shapeRefused(). Accepted.");
      return false;
    }
    errorCodes.mark(res, SHAPE_CODES[String(shape.problem)]);
    // error-code: none — marked on the line above, SHAPE_CODES's by the kind
    this.refuse(res, HttpStatus.BAD_REQUEST, shape.sentence);
    log.debug("Leaving AuthnApi.shapeRefused(). " + shape.problem);
    return true;
  }

  // The operations other modules route and this one only describes: the
  // registration GETs (#3024), one declaration each, built once.
  private readonly foreign: Map<string, Operation> = new Map();

  /**
   * The same refusal for an `/authn-api` operation another module routes
   * (`authn/registration.ts`'s discovery and status, #3024): the fuzzer
   * found both answering 200 to a query name and a header nobody
   * declares. The declaration is the model's, as it is for every
   * operation in the table above.
   *
   * @param req - the request
   * @param res - the response
   * @param method - the operation's method
   * @param path - its express path
   * @param operationId - its id in `models/api/authn.tsp`
   * @returns true when the request was answered
   */
  shapeRefusedFor(req: Json, res: Json, method: 'GET' | 'POST',
                  path: string, operationId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthnApi.shapeRefusedFor(). " + operationId);
    let op = this.foreign.get(operationId);
    if (!op) {
      // No handler of this module's: the route is the other module's.
      op = { method: method, path: path, access: 'public', handler: '',
             operationId: operationId as keyof IyaApi.Authn.Operations };
      this.foreign.set(operationId, op);
    }
    const refused = this.shapeRefused(req, res, op);
    log.debug("Leaving AuthnApi.shapeRefusedFor(). " + refused);
    return refused;
  }

  /**
   * The OpenAPI 3.1 document of this API, as the model states it.
   *
   * @param options - `baseUrl` (the realm's) and `version`
   * @returns the document
   */
  static document(options: Json): Json {
    helpers.log.debug("Entering AuthnApi.document().");
    const doc = ModelTables.file('openapi.authn.json');
    doc.info.version = String((options && options.version) || '0.0.0');
    doc.servers = [{ url: String((options && options.baseUrl) || '') }];
    helpers.log.debug("Leaving AuthnApi.document().");
    return doc;
  }

  // THE ROUTES, registered by the composition root just after `authn`.
  /**
   * Registers every operation.
   *
   * @param app - the express app
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AuthnApi.registerRoutes().");
    // A SIGN-IN STEP BELONGS TO ONE BROWSER (#1454), in product. An emailed
    // link is exempt: it opens in whichever browser the mail client picks, and
    // has a binding of its own (`authn/email_factor.ts`).
    // THE ID IN A HEADER (#1454): the sign-in pages send `-` in the path and
    // the id in `X-Step-Id`, so no address carries it.
    (app as any).use(API, (req: Json, res: Json, next: any) => {
      const id = String(req.headers['x-step-id'] || '');
      if (id && /^\/(?:mfa|pending|password-change|consent)\/-(?:[/?]|$)/
        .test(String(req.url))) {
        req.url = String(req.url).replace('/-', '/' + encodeURIComponent(id));
      }
      const asked = new URLSearchParams(String(req.headers['x-step-query'] ||
                                               ''));
      ['authn', 'mfa', 'enrol'].forEach(function (name) {
        if (asked.has(name)) {
          req.query[name] = asked.get(name);
        }
      });
      next();
    });
    ['mfa', 'pending', 'password-change', 'consent'].forEach((kind) => {
      (app as any).use(API + '/' + kind + '/:id',
                       (req: Json, res: Json, next: any) => {
        const { authn, errorCodes } = this.deps;
        const mode = require('../common/mode');
        const opened = /\/email-link\/open$/.test(String(req.path || '')) ||
          String((req.query || {}).page || '') === 'email-link-open';
        if (opened || !mode.bindsSignInSteps()) {
          next();
          return;
        }
        // A LINK CARRIES NO HEADER (#1487): the page's own view leaves the id
        // in a cookie for the Kerberos button and the federation links.
        if (kind === 'pending' && req.method === 'GET' &&
            mode.hidesStepIds() && req.params.id !== '-') {
          res.append('Set-Cookie', require('../common/step_address')
            .stepCookie(encodeURIComponent(req.params.id)));
        }
        const found = authn.cookieSession(req, authn.SESSION_COOKIE);
        const sid = String((found && found.id) || '');
        const held = kind === 'consent'
          ? require('../oauth-oidc/consent_screen')
            .claimForBrowser(req.params.id, sid, req)
          : authn.claimStepForBrowser(req.params.id, sid, kind);
        if (!held) {
          errorCodes.mark(res, 'STS-AUTHN-0552');
                this.refuse(res, HttpStatus.BAD_REQUEST,
        Sentence.say('refusals.authn.apiOtherBrowser'));
          return;
        }
        next();
      });
    });
    // EVERY ANSWER IS HELD TO ITS MODEL (#1353), before any route answers.
    responseChecks.install(app, API, function () {
      return AuthnApi.document({});
    }, AuthnApi.refusalSchema());
    OPERATIONS.forEach(function (op) {
      app[op.method.toLowerCase()](op.path, function (req: Json, res: Json) {
        log.debug('Entering ' + op.method + ' ' + op.path + '.');
        // THE ANSWERS ARE JSON: `authn.ts`'s acts read this off the
        // response (`answersJson()`).
        res.locals.authnApi = true;
        if (self.shapeRefused(req, res, op)) {
          log.debug('Leaving ' + op.method + ' ' + op.path + '. Its shape.');
          return;
        }
        // An operation the model does not mark runs at once, as it always
        // did; a marked one waits for its identifier (#2491).
        const ran = self.marked(op)
          ? self.redeemIfMarked(req, res, op).then(function (go: boolean) {
            if (!go) {
              return undefined;
            }
            return (self as Json)[op.handler](req, res, op);
          })
          : Promise.resolve((self as Json)[op.handler](req, res, op));
        ran.catch(function (e: Json) {
            log.debug("Caught in AuthnApi route: " +
                      ((e && e.message) || e));
            self.failed(res, e, op);
          });
        log.debug('Leaving ' + op.method + ' ' + op.path + '.');
      });
    });
    log.debug("Leaving AuthnApi.registerRoutes().");
  }

  // Every handler writes an answer; one that threw would leave a browser
  // waiting on a request nothing answers.
  // AN EMAILED FACTOR'S OPERATION (#573) keeps the code its door's own
  // failures were recorded under.
  private failed(res: Json, e: Json, op?: Operation): void {
    const { log, errorCodes, authn } = this.deps;
    log.debug("Entering AuthnApi.failed().");
    const email = !!op && /^\/authn-api\/mfa\/:id\/(email|email-link)\//
      .test(op.path);
    log.error(errorCodes.tag(email ? 'STS-AUTHN-0267' : 'STS-AUTHN-0328') +
              'authn: a sign-in API operation failed: ' +
              ((e && (e.stack || e.message)) || e));
    if (!res.headersSent) {
      errorCodes.mark(res, email ? 'STS-AUTHN-0267' : 'STS-AUTHN-0328');
      // In the page's language (#2006): the merger's review found the
      // last English sentence of the sign-in's own.
      const said = Sentence.say('refusals.authn.apiFailed');
      authn.answerJson(res, 500, { ok: false, errors: [String(said)],
                                   messages: Sentence.messagesOf([said]) });
    }
    log.debug("Leaving AuthnApi.failed().");
  }
}

const slot = new InstanceSlot<AuthnApi>(
  'authn/authn_api',
  () => new AuthnApi(AuthnApi.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * `/authn-api`, the sign-in screen's API (#571).
 *
 * Exports the class for the composition root, its facade, the operation
 * table and the OpenAPI document.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  AuthnApi: AuthnApi,
  installInstance: (instance: AuthnApi): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  operations: AuthnApi.operations,
  document: AuthnApi.document,
  CSRF_HEADER: CSRF_HEADER,
  bound: slot.forward('bound'),
  shapeRefusedFor: slot.forward('shapeRefusedFor')
};
