// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mail_templates.ts
//
// ===========================================================================
// THE MAIL CHANNEL'S MESSAGES (#63, 2026-09-22): what each one says, in each
// language a realm has written it in, and the rules a template must keep.
//
// A LIBRARY (rule 3), and one only `common/mail.ts` requires. It holds the
// BUILT-IN template of every message this service sends, in English, and
// renders a template — built-in or a realm's own — into a subject, a plain
// text part and an HTML part. It stores nothing: a realm's own templates are
// rows in `common/mail.ts`'s `mail.templates` store, handed in here.
//
// ---------------------------------------------------------------------------
// FOUR THINGS ARE WORTH KNOWING BEFORE READING FURTHER.
//
// **1. A VALUE IS ESCAPED, EVERYWHERE, BY THE RENDERER — NEVER BY A CALLER.**
// `{{name}}` in the HTML part is `Html.esc()` of the value; in the text part
// and the subject it is the value with every control character (CR and LF
// above all — a header injection) replaced by a space. A caller hands raw
// values and cannot opt out.
//
// **2. A LINK IS A PLACEHOLDER, AND ONLY EVER THIS SERVICE'S OWN.** A template
// declares which of its placeholders are LINKS (`links`), and the value of a
// link is built by `common/mail.ts` from a PATH on this service's pinned
// origin — never from a request, never from a caller's URL. A template that
// writes an absolute URL of its own (`http:` or `https:` anywhere, in any
// part) is REFUSED when it is saved, so a realm's own wording cannot point a
// reset link somewhere else either.
//
// **3. NO REMOTE CONTENT, NO SCRIPT, NO TRACKING.** The HTML part may not
// carry an image, a stylesheet, a frame, a form, a script, an event handler,
// a `src`, a `srcset`, a `background`, a CSS `url()` or a `data:` or
// `javascript:` URI, and an `href` must be exactly one link placeholder. A
// message that loads nothing when it is opened tells nobody when it was.
//
// **4. A TEMPLATE IS NAMED FOR WHAT IT IS ABOUT, AND ITS CATEGORY IS FIXED.**
// `security` messages cannot be opted out of, `account` messages are ones a
// person or an administrator asked for (a link), and `notification` is the
// one category a person may decline. A realm may reword a template; it may
// not move it to another category, because that is what decides whether a
// person can refuse it.
//
// **5. THE BUILT-IN WORDING SHIPS IN EVERY CATALOG LANGUAGE (#539).** rcbj:
// "ship default templates in the eight languages, picked by the existing
// languageOrder(). A realm can still override any of them." English stays
// here in `BUILT_IN`; every other language is DATA in `common/mail_locales/
// <catalog tag>.json` — the tags of `common/locales/catalogs.json` — each an
// object `{ templates: { <id>: { subject, text, html } }, layout: {...},
// categories: { <id>: { reason } } }`. Not under `common/locales/`, whose
// messages are ICU and would refuse `{{name}}`. A BASE file (`fr`) holds
// every message; a regional OVERLAY (`fr-CA`) only what is worded
// differently there ("courriel", "電郵"), the rest found in its base along
// `i18n.chainFor()`'s chain, so `zh-TW` reads Traditional and `zh-HK` never
// Simplified. Every translation keeps the four rules above:
// `tests/mail_template_catalogs.js` holds each to `problem()` and to its
// English placeholders. They were written by Claude and are unreviewed, as
// the page catalogs are. MAIL IS NOT AN ERROR PAGE: rcbj's "errors stay
// English" is about this service's refusals, and a security notice is
// translated like every other message a person reads.
// ===========================================================================

import fs = require('fs');
import path = require('path');
import Html = require('./html');
import helpers = require('./helpers');
// sanitize-html ships no declarations this build reads; `any` as for busboy.
const sanitizeHtml: any = require('sanitize-html');
import i18n = require('./i18n');
import errorCodes = require('./error_codes');

type Json = any;

// The categories, and whether a person may decline each.
const CATEGORIES = [
  { id: 'security', optional: false,
    label: 'Security notices',
    // #64: the layout's `{{reason}}`, finishing "because it is ...".
    reason: 'a security notice about your account, which cannot be turned ' +
            'off',
    // #1955 P6: the Subject an ENCRYPTED message of this category goes out
    // under (`encryptedSubjectFor()`), the real one being inside.
    encryptedSubject: 'A security notice from {{service}}',
    what: 'Something happened to your account: it was disabled, your ' +
          'sessions were ended, your password changed, a credential was ' +
          'marked compromised, recovery was started, your address changed.' },
  { id: 'account', optional: false,
    label: 'Links you or an administrator asked for',
    reason: 'something you or an administrator asked for',
    encryptedSubject: 'A message from {{service}}',
    what: 'A password reset link, an activation link, an address ' +
          'verification link, a test message.' },
  { id: 'notification', optional: true,
    label: 'Notifications',
    reason: 'a notification, which you can turn off on your portal',
    encryptedSubject: 'A notification from {{service}}',
    what: 'Everything else this service may tell you about: an ' +
          'application asking for access that waits for your approval on ' +
          'the portal (#432). (#64\'s sign-in codes and links are SECURITY ' +
          'messages: declining them would be declining to sign in.)' }
];

interface TemplateSpec {
  id: string;
  category: string;
  title: string;
  // Placeholders a caller supplies as plain values.
  values: string[];
  // Placeholders that are links: a PATH is supplied, the origin is added.
  links: string[];
  // The message says enough without its link, and is sent where no address
  // is configured to build one on.
  linkOptional?: boolean;
  // Somebody waits for this person's answer, so notices do not use up its
  // ceiling: `mail.ratePerCategory` counts it by itself (#3322).
  asks?: boolean;
  subject: string;
  text: string;
  html: string;
}

// ---------------------------------------------------------------------------
// THE BUILT-IN TEMPLATES, in English. `{{realm}}` (the realm's display name)
// and `{{service}}` (this service's name for the realm) are supplied to every
// template by `common/mail.ts` and need not be declared.
// ---------------------------------------------------------------------------
const COMMON = ['realm', 'service'];

const BUILT_IN: TemplateSpec[] = [
  { id: 'password-reset', category: 'account',
    title: 'A password reset link',
    values: ['username', 'expiresMinutes', 'requestedBy'],
    links: ['link'],
    subject: 'Reset your {{service}} password',
    text: 'Somebody — {{requestedBy}} — asked to reset the password of the ' +
          'account {{username}}.\n\nTo choose a new password, open this ' +
          'link within {{expiresMinutes}} minutes:\n\n{{link}}\n\nIt works ' +
          'once. If you did not ask for this, you can ignore this message: ' +
          'nothing changes until the link is used.\n',
    html: '<p>Somebody &mdash; {{requestedBy}} &mdash; asked to reset the ' +
          'password of the account <strong>{{username}}</strong>.</p>' +
          '<p><a href="{{link}}">Choose a new password</a> within ' +
          '{{expiresMinutes}} minutes. The link works once.</p>' +
          '<p>If you did not ask for this, you can ignore this message: ' +
          'nothing changes until the link is used.</p>' },
  { id: 'account-activation', category: 'account',
    title: 'An account activation link',
    values: ['username', 'expiresMinutes'],
    links: ['link'],
    subject: 'Activate your {{service}} account',
    text: 'An account, {{username}}, was created for you.\n\nTo choose ' +
          'its password, open this link within {{expiresMinutes}} ' +
          'minutes:\n\n{{link}}\n\nIt works once.\n',
    html: '<p>An account, <strong>{{username}}</strong>, was created for ' +
          'you.</p><p><a href="{{link}}">Choose its password</a> within ' +
          '{{expiresMinutes}} minutes. The link works once.</p>' },
  { id: 'address-verification', category: 'account',
    title: 'An address verification link',
    values: ['username', 'address', 'expiresMinutes'],
    links: ['link'],
    subject: 'Confirm your address for {{service}}',
    text: 'The account {{username}} names {{address}} as its email ' +
          'address.\n\nTo confirm that this is your address, open this ' +
          'link within {{expiresMinutes}} minutes:\n\n{{link}}\n\nIf this ' +
          'is not your account, ignore this message.\n',
    html: '<p>The account <strong>{{username}}</strong> names ' +
          '{{address}} as its email address.</p><p><a href="{{link}}">' +
          'Confirm that this is your address</a> within {{expiresMinutes}} ' +
          'minutes.</p><p>If this is not your account, ignore this ' +
          'message.</p>' },
  // #644: a name the person can sign in with. Not the recovery address,
  // and not spent by /portal/verify-email.
  { id: 'pseudonym-verification', category: 'account',
    title: 'A sign-in name verification link',
    values: ['username', 'address', 'expiresMinutes'],
    links: ['link'],
    subject: 'Confirm a name you can sign in with for {{service}}',
    text: 'The account {{username}} asked to sign in as {{address}}.\n\n' +
          'To confirm that you can sign in with this name, open this ' +
          'link within {{expiresMinutes}} minutes:\n\n{{link}}\n\nUntil ' +
          'you open it, that name does not sign you in. If this is not ' +
          'your account, ignore this message.\n',
    html: '<p>The account <strong>{{username}}</strong> asked to sign in ' +
          'as {{address}}.</p><p><a href="{{link}}">Confirm that you can ' +
          'sign in with this name</a> within {{expiresMinutes}} minutes. ' +
          'Until you open it, that name does not sign you in.</p><p>If ' +
          'this is not your account, ignore this message.</p>' },
  { id: 'password-changed', category: 'security',
    title: 'Your password was changed',
    values: ['username', 'when', 'how'],
    links: [],
    subject: 'Your {{service}} password was changed',
    text: 'The password of the account {{username}} was changed at ' +
          '{{when}} ({{how}}).\n\nIf this was not you, contact whoever ' +
          'manages your account now.\n',
    html: '<p>The password of the account <strong>{{username}}</strong> ' +
          'was changed at {{when}} ({{how}}).</p><p>If this was not you, ' +
          'contact whoever manages your account now.</p>' },
  // #2163 (ASVS 5.0.0 6.3.7): every other credential added or removed, one
  // line each in `{{what}}` — a list when one act changed several — and who
  // did it in `{{by}}`. What changed is named by its kind and label, never
  // by anything secret.
  { id: 'credential-changed', category: 'security',
    title: 'A credential of yours was added or removed',
    values: ['username', 'when', 'what', 'by'],
    links: [],
    subject: 'The credentials of your {{service}} account changed',
    text: 'The credentials of the account {{username}} were changed at ' +
          '{{when}}, {{by}}: {{what}}.\n\nIf this was not you and you ' +
          'did not ask for it, sign in now, review your security settings ' +
          'and sign out your other sessions, or contact whoever manages ' +
          'your account.\n',
    html: '<p>The credentials of the account <strong>{{username}}</strong> ' +
          'were changed at {{when}}, {{by}}: {{what}}.</p><p>If this was ' +
          'not you and you did not ask for it, sign in now, review your ' +
          'security settings and sign out your other sessions, or contact ' +
          'whoever manages your account.</p>' },
  { id: 'account-disabled', category: 'security',
    title: 'Your account was disabled',
    values: ['username', 'when', 'why'],
    links: [],
    subject: 'Your {{service}} account was disabled',
    text: 'The account {{username}} was disabled at {{when}}. {{why}}\n\n' +
          'Nobody can sign in to it until it is enabled again, and every ' +
          'session it held has been ended.\n',
    html: '<p>The account <strong>{{username}}</strong> was disabled at ' +
          '{{when}}. {{why}}</p><p>Nobody can sign in to it until it is ' +
          'enabled again, and every session it held has been ended.</p>' },
  { id: 'sessions-ended', category: 'security',
    title: 'Your sessions were ended',
    values: ['username', 'when', 'count', 'by'],
    links: [],
    subject: 'You were signed out of {{service}}',
    text: '{{count}} session(s) of the account {{username}} were ended at ' +
          '{{when}} by {{by}}.\n\nSign in again to continue. If you did ' +
          'not expect this, contact whoever manages your account.\n',
    html: '<p>{{count}} session(s) of the account ' +
          '<strong>{{username}}</strong> were ended at {{when}} by ' +
          '{{by}}.</p><p>Sign in again to continue. If you did not expect ' +
          'this, contact whoever manages your account.</p>' },
  { id: 'credential-compromised', category: 'security',
    title: 'A credential was marked compromised',
    values: ['username', 'when', 'what', 'why'],
    links: [],
    subject: 'A {{service}} credential of yours was marked compromised',
    text: 'The {{what}} of the account {{username}} was marked compromised ' +
          'at {{when}}. {{why}}\n\nIt no longer works. Choose a new one ' +
          'when you next sign in, or ask whoever manages your account.\n',
    html: '<p>The {{what}} of the account <strong>{{username}}</strong> ' +
          'was marked compromised at {{when}}. {{why}}</p><p>It no longer ' +
          'works. Choose a new one when you next sign in, or ask whoever ' +
          'manages your account.</p>' },
  { id: 'recovery-started', category: 'security',
    title: 'Account recovery was started',
    values: ['username', 'when', 'by'],
    links: [],
    subject: 'Recovery of your {{service}} account was started',
    text: 'Recovery of the account {{username}} was started at {{when}} by ' +
          '{{by}}.\n\nIf this was not you or somebody you asked, contact ' +
          'whoever manages your account now.\n',
    html: '<p>Recovery of the account <strong>{{username}}</strong> was ' +
          'started at {{when}} by {{by}}.</p><p>If this was not you or ' +
          'somebody you asked, contact whoever manages your account ' +
          'now.</p>' },
  // #2162 (ASVS 5.0.0 6.3.5): a sign-in that succeeded looking unusual, and
  // a run of refused passwords. The link is the person's recent sign-ins,
  // where saying a sign-in was not them signs every session out.
  { id: 'sign-in-alert', category: 'security',
    title: 'An unusual sign-in to your account',
    values: ['username', 'when', 'place', 'device', 'method', 'what'],
    links: ['link'],
    subject: 'An unusual sign-in to your {{service}} account',
    text: 'Somebody signed in to the account {{username}} at {{when}}, and ' +
          'it looked unusual: {{what}}.\n\nWhere, approximately: ' +
          '{{place}}\nWith: {{device}}\nHow: {{method}}\n\nIf this was ' +
          'you, there is nothing to do. If it was not, open your recent ' +
          'sign-ins and say so there, which signs every session of yours ' +
          'out, then change your password:\n\n{{link}}\n',
    html: '<p>Somebody signed in to the account <strong>{{username}}' +
          '</strong> at {{when}}, and it looked unusual: {{what}}.</p>' +
          '<p>Where, approximately: {{place}}</p><p>With: {{device}}</p>' +
          '<p>How: {{method}}</p><p>If this was you, there is nothing to ' +
          'do. If it was not, <a href="{{link}}">open your recent ' +
          'sign-ins</a> and say so there, which signs every session of ' +
          'yours out, then change your password.</p>' },
  { id: 'sign-in-refusals', category: 'security',
    title: 'Refused sign-in attempts on your account',
    values: ['username', 'when', 'count', 'minutes'],
    links: ['link'],
    subject: 'Refused sign-in attempts on your {{service}} account',
    text: '{{count}} attempts to sign in to the account {{username}} with ' +
          'a wrong password were refused in the {{minutes}} minute(s) ' +
          'before {{when}}.\n\nIf this was you, there is nothing to do. ' +
          'If it was not, somebody may be trying to guess your password: ' +
          'sign in, review your recent sign-ins, and change your password ' +
          'if it might be known.\n\n{{link}}\n',
    html: '<p>{{count}} attempts to sign in to the account <strong>' +
          '{{username}}</strong> with a wrong password were refused in the ' +
          '{{minutes}} minute(s) before {{when}}.</p><p>If this was you, ' +
          'there is nothing to do. If it was not, somebody may be trying to ' +
          'guess your password: sign in, <a href="{{link}}">review your ' +
          'recent sign-ins</a>, and change your password if it might be ' +
          'known.</p>' },
  // ASVS 5.0.0 6.3.5 (rcbj, 2026-11-30): a sign-in that got past its first
  // factor and was refused at the second. At most one in
  // `mail.secondFactorAlertWindowS` (`mail_uses.ts`'s
  // `secondFactorRefused()`).
  { id: 'second-factor-refused', category: 'security',
    title: 'A second sign-in step was refused on your account',
    values: ['username', 'when', 'method', 'advice'],
    links: ['link'],
    subject: 'A sign-in to your {{service}} account was stopped at its ' +
             'second step',
    text: 'At {{when}} the first sign-in step of the account {{username}} ' +
          'succeeded, then the second step ({{method}}) was refused.\n\n' +
          'If this was you, there is nothing to do. If it was not, ' +
          '{{advice}}, and review your sign-in methods and recent ' +
          'sign-ins:\n\n{{link}}\n',
    html: '<p>At {{when}} the first sign-in step of the account <strong>' +
          '{{username}}</strong> succeeded, then the second step ' +
          '({{method}}) was refused.</p><p>If this was you, there is ' +
          'nothing to do. If it was not, {{advice}}, and <a href=' +
          '"{{link}}">review your sign-in methods and recent sign-ins</a>.' +
          '</p>' },
  { id: 'address-changed', category: 'security',
    title: 'Your address was changed',
    values: ['username', 'when', 'address'],
    links: [],
    subject: 'The email address of your {{service}} account was changed',
    text: 'The email address of the account {{username}} was changed at ' +
          '{{when}}, to {{address}}. This message went to the address it ' +
          'had before.\n\nIf you did not expect this, contact whoever ' +
          'manages your account now.\n',
    html: '<p>The email address of the account <strong>{{username}}' +
          '</strong> was changed at {{when}}, to {{address}}. This message ' +
          'went to the address it had before.</p><p>If you did not expect ' +
          'this, contact whoever manages your account now.</p>' },
  // #565: a consumer or social provider connected to the account from the
  // portal (`federation_sp.ts`'s `finishConnect()`). From then on that
  // provider signs this person in, so it is a security notice: one nobody
  // can decline.
  { id: 'account-connected', category: 'security',
    title: 'An account was connected',
    values: ['username', 'when', 'provider'],
    links: [],
    subject: 'An account was connected to your {{service}} account',
    text: 'An account at {{provider}} was connected to the account ' +
          '{{username}} at {{when}}, and can now be used to sign in to it.' +
          '\n\nIf this was not you, disconnect it under Connected accounts ' +
          'and contact whoever manages your account now.\n',
    html: '<p>An account at {{provider}} was connected to the account ' +
          '<strong>{{username}}</strong> at {{when}}, and can now be used to ' +
          'sign in to it.</p><p>If this was not you, disconnect it under ' +
          'Connected accounts and contact whoever manages your account ' +
          'now.</p>' },
  // -------------------------------------------------------------------------
  // #1395's review: SOMEBODY TRIED TO REGISTER AN ADDRESS THIS PERSON HOLDS.
  // The registration door answers that attempt exactly as it answers a new
  // address, so the address's holder is the only one told. A security
  // notice, because it is the trace of somebody probing for the account.
  // It names no detail of the attempt: the attempt's own values are the
  // anonymous caller's, and the holder needs none of them to act.
  // -------------------------------------------------------------------------
  { id: 'registration-attempted', category: 'security',
    title: 'Somebody tried to register your address',
    values: ['username', 'when'],
    links: [],
    subject: 'Somebody tried to register with your {{service}} address',
    text: 'At {{when}} somebody tried to create a new account with the ' +
          'email address of the account {{username}}. No account was ' +
          'created and nothing about your account changed.\n\nIf this ' +
          'was you, sign in with your existing account instead. If it ' +
          'was not, there is nothing you need to do.\n',
    html: '<p>At {{when}} somebody tried to create a new account with the ' +
          'email address of the account <strong>{{username}}</strong>. No ' +
          'account was created and nothing about your account ' +
          'changed.</p><p>If this was you, sign in with your existing ' +
          'account instead. If it was not, there is nothing you need to ' +
          'do.</p>' },
  // -------------------------------------------------------------------------
  // #1395, EMAIL-FIRST NATIVE REGISTRATION: the link step 1 mails to an
  // address nobody holds. Sent to that address alone
  // (`Mail.sendToSignupAddress()`), never to an entry: there is none yet.
  // It names no username, because none has been chosen, and says what to
  // do when it was not asked for: nothing.
  // -------------------------------------------------------------------------
  { id: 'registration-signup', category: 'account',
    title: 'A link to finish registering',
    values: ['address', 'expiresMinutes'],
    links: ['link'],
    subject: 'Finish creating your {{service}} account',
    text: 'Somebody asked to create an account with {{address}}.\n\nTo ' +
          'choose a username and a password and create it, open this link ' +
          'within {{expiresMinutes}} minutes:\n\n{{link}}\n\nIt works ' +
          'once. If you did not ask for this, ignore this message: no ' +
          'account is created unless the link is used.\n',
    html: '<p>Somebody asked to create an account with {{address}}.</p>' +
          '<p><a href="{{link}}">Choose a username and a password</a> ' +
          'within {{expiresMinutes}} minutes. The link works once.</p>' +
          '<p>If you did not ask for this, ignore this message: no account ' +
          'is created unless the link is used.</p>' },
  // -------------------------------------------------------------------------
  // #432 PHASE 6: A GNAP GRANT WAITING FOR ITS RESOURCE OWNER (RFC 9635
  // section 1.4). A NOTIFICATION, the one category a person may decline: the
  // request waits on /portal/ciba whether or not this is sent, nothing is
  // approved by mail, and a person who declines notifications still finds
  // it there. The link is the portal page, never anything the client named;
  // the client is its REGISTERED identifier, never a name it declared.
  // -------------------------------------------------------------------------
  { id: 'access-request', category: 'notification', asks: true,
    title: 'An application asks for access to your resources',
    values: ['username', 'client', 'rights', 'expiresMinutes'],
    links: ['link'],
    subject: '{{service}}: an application asks for access',
    text: 'The application {{client}} asks for access on behalf of the ' +
          'account {{username}}: {{rights}}.\n\nNothing is allowed until ' +
          'you approve it. To approve or deny it, sign in and open this ' +
          'page within {{expiresMinutes}} minutes:\n\n{{link}}\n\nIf you ' +
          'do not recognise the request, deny it there or ignore this ' +
          'message: it runs out by itself.\n',
    html: '<p>The application <strong>{{client}}</strong> asks for access ' +
          'on behalf of the account <strong>{{username}}</strong>: ' +
          '{{rights}}.</p><p>Nothing is allowed until you approve it. ' +
          '<a href="{{link}}">Approve or deny it</a> within ' +
          '{{expiresMinutes}} minutes.</p><p>If you do not recognise the ' +
          'request, deny it there or ignore this message: it runs out by ' +
          'itself.</p>' },
  // -------------------------------------------------------------------------
  // #1180: AN AUTHZEN ACCESS REQUEST WAITING FOR ITS APPROVERS. A
  // NOTIFICATION, for `access-request`'s reason: the request waits on
  // /portal/access-requests whether or not this is sent, nothing is
  // approved by mail, and the link is the portal page, never anything the
  // requester named. The requester is the PEP's trusted name, the subject,
  // action and resource the denied tuple's — data, never wording.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // #1194: A UMA 2.0 REQUEST WAITING FOR ITS RESOURCE OWNER. A NOTIFICATION,
  // for `access-request`'s reason: the request waits on /portal/shared
  // whether or not this is sent, nothing is approved by mail, and the link
  // is the portal page. The requester is a username and the client its
  // registered identifier; the resource is the owner's own name for it.
  // -------------------------------------------------------------------------
  { id: 'uma-approval', category: 'notification',
    title: 'Somebody asks to reach a resource you share',
    values: ['username', 'requester', 'client', 'resource', 'scopes',
             'expiresMinutes'],
    links: ['link'],
    subject: '{{service}}: somebody asks to reach a resource you share',
    text: '{{requester}} asks, through {{client}}, to reach your resource ' +
          '{{resource}} ({{scopes}}). You asked to be asked each time.\n\n' +
          'Nothing is allowed until you approve it. To approve or refuse ' +
          'it, sign in and open this page within {{expiresMinutes}} ' +
          'minutes:\n\n{{link}}\n\nIf you do not recognise the request, ' +
          'refuse it there or ignore this message: it runs out by itself.\n',
    html: '<p><strong>{{requester}}</strong> asks, through ' +
          '<strong>{{client}}</strong>, to reach your resource ' +
          '<strong>{{resource}}</strong> ({{scopes}}). You asked to be asked ' +
          'each time.</p><p>Nothing is allowed until you approve it. ' +
          '<a href="{{link}}">Approve or refuse it</a> within ' +
          '{{expiresMinutes}} minutes.</p><p>If you do not recognise the ' +
          'request, refuse it there or ignore this message: it runs out by ' +
          'itself.</p>' },
  { id: 'authzen-access-request', category: 'notification',
    title: 'An access request waits for your approval',
    values: ['username', 'requester', 'subject', 'action', 'resource',
             'application', 'expiresMinutes'],
    links: ['link'],
    subject: '{{service}}: an access request waits for your approval',
    text: 'An access request names you, {{username}}, as one of its ' +
          'approvers: {{subject}} asks to {{action}} {{resource}} in the ' +
          'application {{application}}, through {{requester}}.\n\nNothing ' +
          'is allowed until an approver approves it. To approve or deny it, ' +
          'sign in and open this page within {{expiresMinutes}} ' +
          'minutes:\n\n{{link}}\n\nIf you do not recognise the request, ' +
          'deny it there or ignore this message: it runs out by itself.\n',
    html: '<p>An access request names you, <strong>{{username}}</strong>, ' +
          'as one of its approvers: <strong>{{subject}}</strong> asks to ' +
          '<strong>{{action}}</strong> <strong>{{resource}}</strong> in ' +
          'the application <strong>{{application}}</strong>, through ' +
          '{{requester}}.</p><p>Nothing is allowed until an approver ' +
          'approves it. <a href="{{link}}">Approve or deny it</a> within ' +
          '{{expiresMinutes}} minutes.</p><p>If you do not recognise the ' +
          'request, deny it there or ignore this message: it runs out by ' +
          'itself.</p>' },
  // AND AN EMERGENCY ACCESS ALREADY GRANTED (#1180), for the review after
  // use the profile asks for. SECURITY, so nobody can decline it: an
  // approver must hear that access was given in their name's place.
  { id: 'authzen-emergency-access', category: 'security',
    title: 'Emergency access was granted and needs your review',
    values: ['username', 'requester', 'subject', 'action', 'resource',
             'application', 'justification'],
    links: ['link'],
    subject: '{{service}}: emergency access was granted, for your review',
    text: 'Emergency access was granted at once, without an approver, to a ' +
          'request that names you, {{username}}, as one of its approvers: ' +
          '{{subject}} may {{action}} {{resource}} in the application ' +
          '{{application}}, through {{requester}}, for a short time.\n\n' +
          'The justification given: {{justification}}\n\nThe policy ' +
          'allows emergency access to this. Review it, and revoke it if it ' +
          'was not warranted:\n\n{{link}}\n',
    html: '<p>Emergency access was granted at once, without an approver, ' +
          'to a request that names you, <strong>{{username}}</strong>, as ' +
          'one of its approvers: <strong>{{subject}}</strong> may ' +
          '<strong>{{action}}</strong> <strong>{{resource}}</strong> in ' +
          'the application <strong>{{application}}</strong>, through ' +
          '{{requester}}, for a short time.</p><p>The justification given: ' +
          '{{justification}}</p><p>The policy allows emergency access to ' +
          'this. <a href="{{link}}">Review it</a>, and revoke it if it was ' +
          'not warranted.</p>' },
  // THE REQUESTER, WHEN AN APPROVAL THEY WERE GIVEN IS REVOKED (#1203).
  // No link: the portal page is the approver's, and a link without
  // global.publicBaseUrl is refused.
  { id: 'authzen-access-revoked', category: 'notification',
    title: 'An approval of an access request you submitted was revoked',
    values: ['username', 'approver', 'subject', 'action', 'resource',
             'application'],
    links: [],
    subject: '{{service}}: an approval of an access request you ' +
             'submitted was revoked',
    text: 'An approval of an access request you submitted, ' +
          '{{username}}, was revoked by {{approver}}.\n\n{{subject}} ' +
          'asked to {{action}} {{resource}} in the application ' +
          '{{application}}. That approval no longer stands. A later ' +
          'evaluation that carries it is not approved. Submit a new ' +
          'access request if the access is still needed.\n',
    html: '<p>An approval of an access request you submitted, ' +
          '<strong>{{username}}</strong>, was revoked by ' +
          '<strong>{{approver}}</strong>.</p>' +
          '<p><strong>{{subject}}</strong> asked to ' +
          '<strong>{{action}}</strong> <strong>{{resource}}</strong> ' +
          'in the application <strong>{{application}}</strong>. That ' +
          'approval no longer stands. A later evaluation that carries ' +
          'it is not approved. Submit a new access request if the ' +
          'access is still needed.</p>' },
  { id: 'pki-pin-status', category: 'security',
    title: 'A certificate this realm relies on changed state',
    values: ['changes'],
    links: [],
    subject: '{{service}}: a certificate this realm relies on changed state',
    text: 'The daily audit of the certificates this realm relies on found ' +
          'these changes:\n\n{{changes}}\n\nThe PKI trust page of the admin ' +
          'console shows every one. You receive this because you hold Admin ' +
          'Write in this realm.\n',
    html: '<p>The daily audit of the certificates this realm relies on found ' +
          'these changes:</p><p>{{changes}}</p><p>The PKI trust page of the ' +
          'admin console shows every one. You receive this because you hold ' +
          'Admin Write in this realm.</p>' },
  { id: 'administrator-alert', category: 'security',
    title: 'An act of the service, for administrators',
    values: ['username', 'when', 'act', 'why'],
    links: [],
    subject: '{{service}}: {{act}} for {{username}}',
    text: 'This service, not a person, took an act on the account ' +
          '{{username}} at {{when}}: {{act}}.\n\n{{why}}\n\nYou receive ' +
          'this because you hold Admin Write in this realm.\n',
    html: '<p>This service, not a person, took an act on the account ' +
          '<strong>{{username}}</strong> at {{when}}: {{act}}.</p>' +
          '<p>{{why}}</p><p>You receive this because you hold Admin Write ' +
          'in this realm.</p>' },
  // -------------------------------------------------------------------------
  // #64: THE THREE MESSAGES OF THE EMAIL MECHANISMS AND THE RECOVERY-CODE
  // RESET. `security`, so nobody can decline them: a sign-in code is asked
  // for by the person, and a refused reset is exactly what they must hear.
  // A sign-in code or link is never logged: `common/mail.ts` drops a sent
  // message's body, and the step keeps only a hash.
  // -------------------------------------------------------------------------
  { id: 'sign-in-code', category: 'security',
    title: 'A sign-in code',
    values: ['username', 'code', 'minutes'],
    links: [],
    subject: 'Your {{service}} sign-in code: {{code}}',
    text: 'Your code to sign in to {{service}} as {{username}} is:\n\n' +
          '    {{code}}\n\nIt works once, for {{minutes}} minutes. Nobody ' +
          'from {{service}} will ever ask you for it.\n\nIf you are not ' +
          'signing in, somebody who knows your account name is trying to: ' +
          'ignore this code, and consider changing your password.\n',
    html: '<p>Your code to sign in to {{service}} as ' +
          '<strong>{{username}}</strong> is:</p><p><strong>' +
          '{{code}}</strong></p><p>It works once, for {{minutes}} minutes. ' +
          'Nobody from {{service}} will ever ask you for it.</p><p>If you ' +
          'are not signing in, somebody who knows your account name is ' +
          'trying to: ignore this code, and consider changing your ' +
          'password.</p>' },
  { id: 'sign-in-link', category: 'security',
    title: 'A sign-in link',
    values: ['username', 'minutes'],
    links: ['signin'],
    subject: 'Your {{service}} sign-in link',
    text: 'To finish signing in to {{service}} as {{username}}, open this ' +
          'link IN THE BROWSER WHERE YOU STARTED SIGNING IN, within ' +
          '{{minutes}} minutes:\n\n{{signin}}\n\nIt works once, and ' +
          'only in that browser.\n\nIf you are not signing in, ignore ' +
          'this message: the link cannot sign anybody else in.\n',
    html: '<p>To finish signing in to {{service}} as ' +
          '<strong>{{username}}</strong>, <a href="{{signin}}">open this ' +
          'link</a> in the browser where you started signing in, within ' +
          '{{minutes}} minutes.</p><p>It works once, and only in that ' +
          'browser.</p><p>If you are not signing in, ignore this message: ' +
          'the link cannot sign anybody else in.</p>' },
  // #956: a finished report, when the definition asked to be told. A
  // notification, so a person may decline it. The link is this service's
  // own reports page, never an address the query named. Failure to send
  // does not fail the job (STS-REPORT-0027).
  { id: 'report-ready', category: 'notification',
    title: 'A report is ready',
    values: ['username', 'definition', 'status'],
    links: ['report'],
    subject: 'Your {{service}} report is {{status}}',
    text: 'The report {{definition}} for {{username}} is {{status}}.\n\n' +
          'Open it:\n\n{{report}}\n',
    html: '<p>The report <strong>{{definition}}</strong> for ' +
          '{{username}} is {{status}}.</p><p><a href="{{report}}">Open ' +
          'it</a>.</p>' },
  // #1111: a started post-login activity's reminder. A NOTIFICATION, so a
  // person may decline it: it asks them to sign in, and the activity itself
  // is asked at the sign-in whatever they chose here. The one link is the
  // portal's path on this service's own origin; it signs nobody in and
  // carries nothing about the person.
  { id: 'post-login-reminder', category: 'notification',
    title: 'A reminder to register a post-quantum passkey',
    values: ['username'],
    links: ['signin'],
    subject: 'Register a post-quantum passkey for {{service}}',
    text: '{{service}} asks {{username}} to register a new passkey that ' +
          'uses post-quantum cryptography (ML-DSA).\n\nSign in here, and ' +
          'you will be asked to register it right after you sign in:\n\n' +
          '{{signin}}\n\nThe link only opens the sign-in page. It does not ' +
          'sign you in and carries nothing about your account. If you did ' +
          'not expect this message, ignore it, or ask whoever manages your ' +
          'account.\n',
    html: '<p>{{service}} asks <strong>{{username}}</strong> to register a ' +
          'new passkey that uses post-quantum cryptography (ML-DSA).</p>' +
          '<p><a href="{{signin}}">Sign in</a>, and you will be asked to ' +
          'register it right after you sign in.</p><p>The link only opens ' +
          'the sign-in page. It does not sign you in and carries nothing ' +
          'about your account. If you did not expect this message, ignore ' +
          'it, or ask whoever manages your account.</p>' },
  // #2009 P4: the same reminder for the two other post-login activities,
  // one message each, so what the mail says is what the sign-in will ask.
  // `common/post_login_kinds.ts`'s table names which activity is sent which.
  { id: 'post-login-reminder-mail-encryption', category: 'notification',
    title: 'A reminder to register a post-quantum mail-encryption key',
    values: ['username'],
    links: ['signin'],
    subject: 'Register a post-quantum mail-encryption key for {{service}}',
    text: '{{service}} asks {{username}} to register a new key for ' +
          'encrypting mail that uses post-quantum cryptography (ML-KEM): ' +
          'an OpenPGP key or an S/MIME certificate. Mail encrypted to a ' +
          'classical key today can be read once that key is broken.\n\n' +
          'Sign in here, and you will be asked to register it right after ' +
          'you sign in:\n\n{{signin}}\n\nThe link only opens the sign-in ' +
          'page. It does not sign you in and carries nothing about your ' +
          'account. If you did not expect this message, ignore it, or ask ' +
          'whoever manages your account.\n',
    html: '<p>{{service}} asks <strong>{{username}}</strong> to register a ' +
          'new key for encrypting mail that uses post-quantum cryptography ' +
          '(ML-KEM): an OpenPGP key or an S/MIME certificate. Mail ' +
          'encrypted to a classical key today can be read once that key is ' +
          'broken.</p><p><a href="{{signin}}">Sign in</a>, and you will be ' +
          'asked to register it right after you sign in.</p><p>The link ' +
          'only opens the sign-in page. It does not sign you in and carries ' +
          'nothing about your account. If you did not expect this message, ' +
          'ignore it, or ask whoever manages your account.</p>' },
  { id: 'post-login-reminder-piv-reissue', category: 'notification',
    title: 'A reminder to renew a PIV certificate',
    values: ['username'],
    links: ['signin'],
    subject: 'Renew your PIV certificate for {{service}}',
    text: '{{service}} asks {{username}} to enrol a new certificate for ' +
          'the PIV smart card or security key they sign in with: the one ' +
          'it holds was signed with a classical algorithm, or expires soon. ' +
          'Have the card with you, and a tool that makes a certificate ' +
          'request from it, such as ykman.\n\nSign in here, and you will ' +
          'be asked to enrol it right after you sign in:\n\n{{signin}}\n\n' +
          'The link only opens the sign-in page. It does not sign you in ' +
          'and carries nothing about your account. If you did not expect ' +
          'this message, ignore it, or ask whoever manages your account.\n',
    html: '<p>{{service}} asks <strong>{{username}}</strong> to enrol a ' +
          'new certificate for the PIV smart card or security key they sign ' +
          'in with: the one it holds was signed with a classical algorithm, ' +
          'or expires soon. Have the card with you, and a tool that makes a ' +
          'certificate request from it, such as ykman.</p><p><a ' +
          'href="{{signin}}">Sign in</a>, and you will be asked to enrol it ' +
          'right after you sign in.</p><p>The link only opens the sign-in ' +
          'page. It does not sign you in and carries nothing about your ' +
          'account. If you did not expect this message, ignore it, or ask ' +
          'whoever manages your account.</p>' },
  { id: 'reset-refused-attempt', category: 'security',
    title: 'A password reset was refused',
    values: ['username', 'when'],
    links: [],
    subject: 'Somebody tried to reset your {{service}} password',
    text: 'At {{when}} somebody asked to reset the password of the ' +
          'account {{username}}, named this address, and gave a recovery ' +
          'code that is not one of yours. Nothing was changed and no reset ' +
          'link was sent.\n\nIf this was you, try again with an unused ' +
          'recovery code. If it was not, somebody knows your account name ' +
          'and address; contact whoever manages your account.\n',
    html: '<p>At {{when}} somebody asked to reset the password of the ' +
          'account <strong>{{username}}</strong>, named this address, and ' +
          'gave a recovery code that is not one of yours. Nothing was ' +
          'changed and no reset link was sent.</p><p>If this was you, try ' +
          'again with an unused recovery code. If it was not, somebody ' +
          'knows your account name and address; contact whoever manages ' +
          'your account.</p>' },
  // #2247 (ASVS 5.0.0 6.4.5): the certificates a person holds that expire
  // soon, every one due in one message, each line saying what, when and how
  // to renew it (`common/credential_expiry.ts`).
  { id: 'credential-expiring', category: 'security',
    title: 'A credential of yours expires soon',
    values: ['username', 'what'],
    links: ['link'],
    subject: 'A credential of your {{service}} account expires soon',
    text: 'These credentials of the account {{username}} expire soon: ' +
          '{{what}}.\n\nRenew each one before it expires, or it will stop ' +
          'working. Where a line names a page of your portal, sign in to ' +
          'it here:\n\n{{link}}\n\nWhere it says to ask your ' +
          'administrator, contact whoever manages your account. If you no ' +
          'longer use one of them, you can ignore its line.\n',
    html: '<p>These credentials of the account <strong>{{username}}' +
          '</strong> expire soon: {{what}}.</p><p>Renew each one before it ' +
          'expires, or it will stop working. Where a line names a page of ' +
          'your portal, <a href="{{link}}">sign in to your portal</a>.</p>' +
          '<p>Where it says to ask your administrator, contact whoever ' +
          'manages your account. If you no longer use one of them, you can ' +
          'ignore its line.</p>' },
  // #3028, section 18. The person the link was addressed to submits
  // their own evidence text. The token rides in the path mail builds
  // and is not in the subject. A security message, so it cannot be
  // declined, and it is not a sign-in link.
  { id: 'agent-evidence-link', category: 'security',
    title: 'A link to submit workload evidence',
    values: ['username', 'agent', 'role', 'expiresMinutes'],
    links: ['link'],
    subject: 'Submit your workload evidence for {{service}}',
    text: '{{username}}, as {{role}} of the agent {{agent}}, submit ' +
          'your own evidence text. Open this link within ' +
          '{{expiresMinutes}} minutes:\n\n{{link}}\n\nIt works once. ' +
          'It does not sign you in. If you did not expect this ' +
          'message, ignore it.\n',
    html: '<p><strong>{{username}}</strong>, as {{role}} of the agent ' +
          '<strong>{{agent}}</strong>, submit your own evidence text. ' +
          '<a href="{{link}}">Open this link</a> within ' +
          '{{expiresMinutes}} minutes. It works once. It does not ' +
          'sign you in.</p><p>If you did not expect this message, ' +
          'ignore it.</p>' },
  // #3028, section 14. Two messages, because the verb is part of
  // the sentence and each catalog translates it. Placed is the hold
  // going on. Restored is the hold being lifted: the row is cleared.
  // Not administrator-alert: that one is an act of the service, and
  // these name the caller who acted. Standing approvals stay.
  { id: 'agent-hold-placed', category: 'security',
    title: 'A restriction hold was placed',
    values: ['user', 'actor', 'host'],
    links: [],
    subject: 'A restriction hold was placed on {{service}}',
    text: '{{actor}} placed a restriction hold for {{user}} on ' +
          'the agent host {{host}}.\n\nStanding approvals were kept. ' +
          'If you did not expect this, contact whoever manages your ' +
          'account.\n',
    html: '<p><strong>{{actor}}</strong> placed a restriction hold ' +
          'for <strong>{{user}}</strong> on the agent host ' +
          '<strong>{{host}}</strong>.</p><p>Standing approvals were ' +
          'kept. If you did not expect this, contact whoever manages ' +
          'your account.</p>' },
  // Something an agent wants to do waits for this person (#3028). It says
  // which agents ask and, as the agent's own words, for which operation on
  // what. The details are shown to somebody who signed in. The link is the
  // page and signs nobody in.
  { id: 'agent-approval-waiting', category: 'security', asks: true,
    title: 'An agent\'s request waits for approval',
    values: ['user', 'agents', 'asks'],
    links: ['link'], linkOptional: true,
    subject: 'An agent\'s request waits for your approval on {{service}}',
    text: 'Hello {{user}},\n\nAn agent wants to do something that needs ' +
          'approval, and you are one of the people who can answer. Sign ' +
          'in to the user portal and open Agent approvals to see the ' +
          'operation, the resource and the details, and approve or deny ' +
          'it.\n\nWhat it wants to do, in its own words: {{asks}}\n\n' +
          'It came through these agents, in this order: {{agents}}\n\n' +
          'Nothing happens unless somebody approves it.\n\n{{link}}\n',
    html: '<p>Hello <strong>{{user}}</strong>,</p><p>An agent wants to do ' +
          'something that needs approval, and you are one of the people ' +
          'who can answer. Sign in to the user portal and open Agent ' +
          'approvals to see the operation, the resource and the details, ' +
          'and approve or deny it.</p><p>What it wants to do, in its own ' +
          'words: <strong>{{asks}}</strong></p>' +
          '<p>It came through these agents, in ' +
          'this order: <strong>{{agents}}</strong></p>' +
          '<p>Nothing happens unless somebody ' +
          'approves it.</p>' +
          '<p><a href="{{link}}">{{link}}</a></p>' },
  // #3028, section 23: what became of an agent, a request to sponsor one, an
  // agent nobody sponsors, and a review that is due. None carries a link.
  { id: 'agent-state', category: 'security',
    title: 'An agent changed state',
    values: ['agent', 'state', 'reason'],
    links: [],
    subject: 'An agent changed state on {{service}}',
    text: 'The agent {{agent}} is now {{state}}. Reason: {{reason}}.\n',
    html: '<p>The agent <strong>{{agent}}</strong> is now ' +
          '<strong>{{state}}</strong>. Reason: {{reason}}.</p>' },
  { id: 'agent-sponsor-asked', category: 'security',
    title: 'A person is asked to sponsor an agent',
    values: ['agent'],
    links: ['link'], linkOptional: true,
    subject: 'You are asked to sponsor an agent on {{service}}',
    text: 'The sponsor of the agent {{agent}} has left, and you are asked ' +
          'to take over. Sign in to the user portal and open Agent ' +
          'sponsorships to accept or decline. Nothing changes unless you ' +
          'accept.\n\n{{link}}\n',
    html: '<p>The sponsor of the agent <strong>{{agent}}</strong> has ' +
          'left, and you are asked to take over. Sign in to the user ' +
          'portal and open Agent sponsorships to accept or decline. ' +
          'Nothing changes unless you accept.</p>' +
          '<p><a href="{{link}}">{{link}}</a></p>' },
  { id: 'agent-sponsor-missing', category: 'security',
    title: 'An agent has no sponsor',
    values: ['agent'],
    links: [],
    subject: 'An agent has no sponsor on {{service}}',
    text: 'The sponsor of the agent {{agent}} has left, and nobody is ' +
          'asked to take over. Name another person on the agent\'s page.\n',
    html: '<p>The sponsor of the agent <strong>{{agent}}</strong> has ' +
          'left, and nobody is asked to take over. Name another person on ' +
          'the agent\'s page.</p>' },
  { id: 'agent-review-due', category: 'security',
    title: 'An agent is due for review',
    values: ['agent', 'due'],
    links: [],
    subject: 'An agent is due for review on {{service}}',
    text: 'The agent {{agent}} and its delegations are due for review. ' +
          'Due date of the review: {{due}}.\n',
    html: '<p>The agent <strong>{{agent}}</strong> and its delegations ' +
          'are due for review. Due date of the review: {{due}}.</p>' },
  { id: 'agent-hold-restored', category: 'security',
    title: 'A restriction hold was lifted',
    values: ['user', 'actor', 'host'],
    links: [],
    subject: 'A restriction hold was lifted on {{service}}',
    text: '{{actor}} lifted the restriction hold for {{user}} on ' +
          'the agent host {{host}}.\n\nStanding approvals were kept. ' +
          'If you did not expect this, contact whoever manages your ' +
          'account.\n',
    html: '<p><strong>{{actor}}</strong> lifted the restriction ' +
          'hold for <strong>{{user}}</strong> on the agent host ' +
          '<strong>{{host}}</strong>.</p><p>Standing approvals were ' +
          'kept. If you did not expect this, contact whoever manages ' +
          'your account.</p>' },
  // -------------------------------------------------------------------------
  // #64: THE STANDARD LAYOUT, wrapped round EVERY message's body. Not a
  // message itself — `send()` refuses it by name — and reworded per realm
  // like any other, which is the "standard email template ... per-realm
  // customization" the ticket asked for. `{{content}}` is the message's own
  // rendered body (HTML already escaped, text already plain) and must appear
  // exactly once in each part; `{{subject}}` is the message's own subject;
  // `{{reason}}` is why the person received it (its category).
  // -------------------------------------------------------------------------
  { id: 'layout', category: 'account',
    title: 'The layout every message is wrapped in',
    values: ['subject', 'content', 'reason'],
    links: [],
    subject: '{{subject}}',
    text: '{{content}}\n-- \n{{service}} ({{realm}})\nYou received this ' +
          'because it is {{reason}}.\n',
    html: '<div>{{content}}</div><hr><p><small>{{service}} ({{realm}}). ' +
          'You received this because it is {{reason}}.</small></p>' },
  { id: 'test-message', category: 'account',
    title: 'A test message',
    values: ['username', 'when', 'transport'],
    links: [],
    subject: '{{service}} test message',
    text: 'This is a test message, sent at {{when}} through the ' +
          '{{transport}} transport at the request of {{username}}.\n',
    html: '<p>This is a test message, sent at {{when}} through the ' +
          '{{transport}} transport at the request of ' +
          '<strong>{{username}}</strong>.</p>' }
];

// WHAT A TEMPLATE'S HTML MAY CONTAIN (header point 3; #1477, ASVS 5.0.0 1.3.1):
// an allow-list held by a well-known sanitizer, in place of a list of things to
// refuse, which can only ever refuse what somebody thought of. A template it
// would change is refused rather than quietly altered: the administrator should
// see what will be sent. `problem()` compares against a run that keeps
// everything, so that only the sanitizer's removals count and not its
// re-serialisation of the markup.
const MAIL_HTML_ALLOWED = {
  allowedTags: ['a', 'b', 'blockquote', 'br', 'code', 'div', 'em', 'h1', 'h2',
                'h3', 'h4', 'hr', 'i', 'li', 'ol', 'p', 'pre', 'small', 'span',
                'strong', 'table', 'tbody', 'td', 'th', 'thead', 'tr', 'u',
                'ul'],
  allowedAttributes: { a: ['href', 'title'], '*': ['dir', 'lang'] },
  allowedSchemes: [],
  allowProtocolRelative: false
};
const MAIL_HTML_KEEP_ALL = {
  allowedTags: false,
  allowedAttributes: false,
  allowVulnerableTags: true,
  allowedSchemesAppliedToAttributes: []
};

// #64: the id of the layout every message is wrapped in.
const LAYOUT_ID = 'layout';

// #539: the built-in translations, one file per catalog tag, read ONCE and
// lazily — the first message that asks — and held for the process. A file
// that cannot be read or parsed is logged and left out, never thrown: its
// messages go out in the next language of the chain, English at the last,
// which is better than a person getting no reset link at all.
const LOCALES_DIR = path.join(__dirname, 'mail_locales');
let localeFiles: { [tag: string]: Json } | null = null;

/**
 * The mail channel's messages: the built-in template of every message this
 * service sends, the rules a realm's own template must keep, and the renderer.
 *
 * Values are escaped by the renderer, a link is always a placeholder for this
 * service's own address, and the HTML part may load and run nothing. A library
 * that stores nothing.
 */
class MailTemplates {
  /**
   * The id of the layout every message is wrapped in: `layout`.
   */
  static readonly LAYOUT_ID = LAYOUT_ID;
  /**
   * The message categories (`security`, `account`, `notification`), with
   * whether a person may decline each.
   */
  static readonly CATEGORIES = CATEGORIES;
  /**
   * The built-in template of every message, in English: its id, category,
   * title, placeholders, links and three parts.
   */
  static readonly BUILT_IN = BUILT_IN;
  /**
   * The placeholders every message offers: `realm` and `service`.
   */
  static readonly COMMON = COMMON;

  // The built-in template with this id, or null.
  /**
   * Finds the built-in template with an id.
   *
   * @param id - the message's id
   * @returns the template, or null
   */
  static builtIn(id: string): TemplateSpec | null {
    helpers.log.debug("Entering MailTemplates.builtIn(). " + id);
    const found = BUILT_IN.filter(function (one) {
      return one.id === id;
    })[0] || null;
    helpers.log.debug("Leaving MailTemplates.builtIn().");
    return found;
  }

  /**
   * Finds a category by id.
   *
   * @param id - the category's id
   * @returns the category, or null
   */
  static category(id: string): Json {
    helpers.log.debug("Entering MailTemplates.category(). " + id);
    helpers.log.debug("Leaving MailTemplates.category().");
    return CATEGORIES.filter(function (one) {
      return one.id === id;
    })[0] || null;
  }

  // -------------------------------------------------------------------------
  // THE BUILT-IN TRANSLATIONS (#539, header point 5).
  // -------------------------------------------------------------------------
  /**
   * Reads `common/mail_locales/*.json` once, keyed by catalog tag. An
   * unreadable file is logged (`STS-I18N-0001`) and left out.
   *
   * @returns every translation file, by catalog tag
   */
  static localeFiles(): { [tag: string]: Json } {
    helpers.log.debug("Entering MailTemplates.localeFiles().");
    if (localeFiles) {
      helpers.log.debug("Leaving MailTemplates.localeFiles(). Cached.");
      return localeFiles;
    }
    const out: { [tag: string]: Json } = {};
    let names: string[] = [];
    try {
      names = fs.readdirSync(LOCALES_DIR).filter(function (name) {
        return /\.json$/.test(name);
      });
    } catch (e) {
      helpers.log.debug("Caught in MailTemplates.localeFiles(): " +
                        ((e && e.message) || e));
      helpers.log.error(errorCodes.tag('STS-I18N-0001') + 'mail: ' +
                        LOCALES_DIR + ' could not be listed (' +
                        ((e && e.message) || e) + '); every message goes ' +
                        'out in English.');
    }
    names.forEach(function (name) {
      const tag = name.replace(/\.json$/, '');
      try {
        const body = JSON.parse(fs.readFileSync(path.join(LOCALES_DIR, name),
                                                'utf8'));
        if (!body || typeof body !== 'object') {
          throw new Error('not an object');
        }
        out[tag] = body;
      } catch (e) {
        helpers.log.debug("Caught in MailTemplates.localeFiles(): " +
                          ((e && e.message) || e));
        helpers.log.error(errorCodes.tag('STS-I18N-0001') + 'mail: ' +
                          'mail_locales/' + name + ' could not be read (' +
                          ((e && e.message) || e) + '); its messages go ' +
                          'out in the next language of the chain.');
      }
    });
    localeFiles = out;
    helpers.log.debug("Leaving MailTemplates.localeFiles(). " +
                      Object.keys(out).join(','));
    return out;
  }

  // The catalog tags to read for a language tag, most specific first, and
  // never English (which is `BUILT_IN`): `zh-tw` is `zh-Hant`, `zh-hk` is
  // `zh-Hant-HK` then `zh-Hant`, `ja` is nothing.
  /**
   * Lists the translation files to read for a language tag, overlay first,
   * English left out; empty when no catalog answers the tag.
   *
   * @param language - a language tag, in any case
   * @returns catalog tags, most specific first
   */
  static chainFor(language: string): string[] {
    helpers.log.debug("Entering MailTemplates.chainFor(). " + language);
    const tag = i18n.canonical(language);
    if (!tag) {
      helpers.log.debug("Leaving MailTemplates.chainFor(). Not a tag.");
      return [];
    }
    const found = i18n.chainFor(tag);
    const out = found.matched ? found.chain.filter(function (one: string) {
      return one !== i18n.SOURCE;
    }) : [];
    helpers.log.debug("Leaving MailTemplates.chainFor(). " + out.join(','));
    return out;
  }

  /**
   * Finds the built-in translation of a message (or of the layout) for a
   * language: the first file along the language's chain that has it.
   *
   * @param id - the message's id, or `layout`
   * @param language - a language tag, in any case
   * @returns `{ parts, lang }` with `lang` the catalog tag that answered, or
   * null for English, a language no catalog answers, or an unknown id
   */
  static builtInFor(id: string, language: string): Json {
    helpers.log.debug("Entering MailTemplates.builtInFor(). " + id + " " +
                      language);
    if (!MailTemplates.builtIn(id)) {
      helpers.log.debug("Leaving MailTemplates.builtInFor(). Unknown.");
      return null;
    }
    const files = MailTemplates.localeFiles();
    const chain = MailTemplates.chainFor(language);
    for (let i = 0; i < chain.length; i++) {
      const file = files[chain[i]];
      const parts = file && (id === LAYOUT_ID ? file.layout
        : file.templates && file.templates[id]);
      if (parts && typeof parts === 'object') {
        helpers.log.debug("Leaving MailTemplates.builtInFor(). " + chain[i]);
        return { parts: { subject: String(parts.subject || ''),
                          text: String(parts.text || ''),
                          html: String(parts.html || '') },
                 lang: chain[i] };
      }
    }
    helpers.log.debug("Leaving MailTemplates.builtInFor(). None.");
    return null;
  }

  /**
   * Lists the catalog tags a message has a built-in translation in (an
   * overlay counts when its base has the message).
   *
   * @param id - the message's id, or `layout`
   * @returns catalog tags, sorted
   */
  static builtInLanguages(id: string): string[] {
    helpers.log.debug("Entering MailTemplates.builtInLanguages(). " + id);
    const out = Object.keys(MailTemplates.localeFiles()).filter(
      function (tag) {
        const found = MailTemplates.builtInFor(id, tag);
        return !!found;
      }).sort();
    helpers.log.debug("Leaving MailTemplates.builtInLanguages().");
    return out;
  }

  // The layout's `{{reason}}` for a category in a language: the
  // translation along the chain, else the English of `CATEGORIES`.
  /**
   * Says why a person received a message of a category, in a language: the
   * words the layout finishes "because it is ..." with.
   *
   * @param id - the category's id
   * @param language - the language the layout went out in
   * @returns the reason
   */
  static reasonFor(id: string, language: string): string {
    helpers.log.debug("Entering MailTemplates.reasonFor(). " + id + " " +
                      language);
    const cat = MailTemplates.category(id);
    if (!cat) {
      helpers.log.debug("Leaving MailTemplates.reasonFor(). Unknown.");
      return 'a message from this service';
    }
    const files = MailTemplates.localeFiles();
    const chain = MailTemplates.chainFor(language);
    for (let i = 0; i < chain.length; i++) {
      const file = files[chain[i]];
      const one = file && file.categories && file.categories[id];
      if (one && typeof one.reason === 'string' && one.reason) {
        helpers.log.debug("Leaving MailTemplates.reasonFor(). " + chain[i]);
        return one.reason;
      }
    }
    helpers.log.debug("Leaving MailTemplates.reasonFor(). English.");
    return cat.reason;
  }

  // THE SUBJECT OF AN ENCRYPTED MESSAGE (#1955 P6): the category's neutral
  // subject in a language — the translation along the chain, else the
  // English of `CATEGORIES` — with `{{service}}` filled in. The Subject of
  // an encrypted message is not encrypted, so it says no more than which
  // kind of message it is and whose.
  /**
   * The neutral Subject an encrypted message of a category goes out under.
   *
   * @param id - the category's id
   * @param language - the language the message went out in
   * @param values - the message's values (`service` is read)
   * @returns the subject
   */
  static encryptedSubjectFor(id: string, language: string,
                             values: Json): string {
    helpers.log.debug("Entering MailTemplates.encryptedSubjectFor(). " + id);
    const cat = MailTemplates.category(id) || MailTemplates.category('account');
    const files = MailTemplates.localeFiles();
    const chain = MailTemplates.chainFor(language);
    let text = String(cat.encryptedSubject || '');
    for (let i = 0; i < chain.length; i++) {
      const file = files[chain[i]];
      const one = file && file.categories && file.categories[cat.id];
      if (one && typeof one.encryptedSubject === 'string' &&
          one.encryptedSubject) {
        text = one.encryptedSubject;
        break;
      }
    }
    const service = String((values && values.service) || 'this service')
      .replace(/[\r\n]+/g, ' ');
    helpers.log.debug("Leaving MailTemplates.encryptedSubjectFor().");
    return text.replace(/\{\{\s*service\s*\}\}/g, service);
  }

  // Every `{{name}}` in a piece of text.
  /**
   * Lists every `{{name}}` placeholder in a piece of text, once each.
   *
   * @param text - the text
   * @returns the placeholder names
   */
  static placeholders(text: string): string[] {
    helpers.log.debug("Entering MailTemplates.placeholders().");
    const out: string[] = [];
    String(text || '').replace(/\{\{\s*([A-Za-z][A-Za-z0-9]*)\s*\}\}/g,
      function (whole: string, name: string): string {
        if (out.indexOf(name) < 0) {
          out.push(name);
        }
        return whole;
      });
    helpers.log.debug("Leaving MailTemplates.placeholders().");
    return out;
  }

  // -------------------------------------------------------------------------
  // WHAT IS WRONG WITH A REALM'S TEMPLATE, as one sentence, or '' — asked
  // when it is SAVED, so a template that breaks the rules never exists to be
  // rendered. `spec` is the built-in it rewords.
  // -------------------------------------------------------------------------
  /**
   * Checks a realm's template against the rules, when it is saved: all three
   * parts, sizes, placeholders the message offers, no address of its own, every
   * link in the text part, and no HTML that loads or runs anything.
   *
   * @param spec - the built-in template it rewords
   * @param parts - `{ subject, text, html }`
   * @returns one sentence saying what is wrong, or '' when nothing is
   */
  static problem(spec: TemplateSpec, parts: Json): string {
    helpers.log.debug("Entering MailTemplates.problem(). " +
                      (spec && spec.id));
    if (!spec) {
      helpers.log.debug("Leaving MailTemplates.problem(). Unknown.");
      return 'there is no such message';
    }
    const subject = String((parts && parts.subject) || '');
    const text = String((parts && parts.text) || '');
    const html = String((parts && parts.html) || '');
    if (!subject.trim() || !text.trim() || !html.trim()) {
      helpers.log.debug("Leaving MailTemplates.problem(). Empty part.");
      return 'a template needs a subject, a text part and an HTML part';
    }
    if (subject.length > 250 || text.length > 20000 || html.length > 40000) {
      helpers.log.debug("Leaving MailTemplates.problem(). Too long.");
      return 'a subject is at most 250 characters, a text part 20000 and ' +
             'an HTML part 40000';
    }
    if (/[\r\n]/.test(subject)) {
      helpers.log.debug("Leaving MailTemplates.problem(). Subject lines.");
      return 'a subject is one line';
    }
    const known = COMMON.concat(spec.values, spec.links);
    const all = [subject, text, html];
    for (let i = 0; i < all.length; i++) {
      if (/https?:\/\//i.test(all[i]) || /\bmailto:/i.test(all[i])) {
        helpers.log.debug("Leaving MailTemplates.problem(). A URL.");
        return 'a template may not write an address of its own — a link is ' +
               'a placeholder (' + (spec.links.length
                 ? spec.links.map(function (l) { return '{{' + l + '}}'; })
                   .join(', ') : 'this message has none') +
               ') whose value is this service\'s own';
      }
      const unknown = MailTemplates.placeholders(all[i]).filter(
        function (name) {
          return known.indexOf(name) < 0;
        });
      if (unknown.length) {
        helpers.log.debug("Leaving MailTemplates.problem(). Unknown name.");
        return 'unknown placeholder(s) ' + unknown.map(function (n) {
          return '{{' + n + '}}';
        }).join(', ') + '; this message offers ' + known.map(function (n) {
          return '{{' + n + '}}';
        }).join(', ');
      }
    }
    if (spec.id === LAYOUT_ID) {
      // THE LAYOUT CARRIES THE MESSAGE EXACTLY ONCE in each part: a layout
      // without it would send every message empty, and one with it twice
      // would send every code twice.
      const once = function (part: string): boolean {
        helpers.log.debug("Entering once().");
        helpers.log.debug("Leaving once().");
        return (part.match(/\{\{\s*content\s*\}\}/g) || []).length === 1;
      };
      if (!once(text) || !once(html)) {
        helpers.log.debug("Leaving MailTemplates.problem(). No content.");
        return 'the layout must carry {{content}} exactly once in the text ' +
               'part and once in the HTML part — it is where every ' +
               'message\'s own body goes';
      }
      if (!/\{\{\s*subject\s*\}\}/.test(subject)) {
        helpers.log.debug("Leaving MailTemplates.problem(). No subject.");
        return 'the layout\'s subject must carry {{subject}}, the ' +
               'message\'s own subject';
      }
    }
    if (spec.links.length && spec.links.some(function (name) {
      return text.indexOf('{{' + name + '}}') < 0;
    })) {
      helpers.log.debug("Leaving MailTemplates.problem(). Link missing.");
      return 'the text part must carry every link (' +
             spec.links.map(function (l) { return '{{' + l + '}}'; })
               .join(', ') + '), because a reader may see no HTML at all';
    }
    if (/<!/.test(html) || sanitizeHtml(html, MAIL_HTML_ALLOWED) !==
        sanitizeHtml(html, MAIL_HTML_KEEP_ALL)) {
      helpers.log.debug("Leaving MailTemplates.problem(). Not allowed.");
      return 'the HTML part may carry only text formatting, tables and links: ' +
             'a message this service sends loads nothing and runs nothing ' +
             'when it is opened';
    }
    const hrefs = html.match(/\shref\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi) || [];
    const badHref = hrefs.filter(function (one) {
      const value = one.replace(/^\s*href\s*=\s*/i, '')
        .replace(/^["']|["']$/g, '').trim();
      const m = /^\{\{\s*([A-Za-z][A-Za-z0-9]*)\s*\}\}$/.exec(value);
      return !m || spec.links.indexOf(m[1]) < 0;
    });
    if (badHref.length) {
      helpers.log.debug("Leaving MailTemplates.problem(). Bad href.");
      return 'an href must be exactly one link placeholder (' +
             (spec.links.map(function (l) { return '{{' + l + '}}'; })
               .join(', ') || 'this message has none') + ')';
    }
    helpers.log.debug("Leaving MailTemplates.problem(). Fine.");
    return '';
  }

  // A value as it goes into a subject or a text part: no control character,
  // CR and LF above all.
  /**
   * Prepares a value for a subject or a text part: every control character, CR
   * and LF above all, becomes a space.
   *
   * @param value - the value
   * @returns the text
   */
  static plain(value: unknown): string {
    helpers.log.debug("Entering MailTemplates.plain().");
    helpers.log.debug("Leaving MailTemplates.plain().");
    // eslint-disable-next-line no-control-regex
    return String(value == null ? '' : value).replace(/[\u0000-\u001f\u007f]/g,
                                                      ' ');
  }

  // -------------------------------------------------------------------------
  // RENDER. `parts` is the template (a realm's, or the built-in), `values`
  // every placeholder's raw value — links already absolute, built by
  // `common/mail.ts`. A placeholder with no value renders empty. The text
  // part keeps its line breaks; a VALUE in it loses any of its own.
  // -------------------------------------------------------------------------
  /**
   * Renders a template: each placeholder filled with its value, escaped for
   * HTML in the HTML part and stripped of control characters elsewhere. A
   * placeholder with no value renders empty.
   *
   * @param parts - the template's `{ subject, text, html }`
   * @param values - every placeholder's raw value, links already absolute
   * @returns `{ subject, text, html }`
   */
  static render(parts: Json, values: Json): Json {
    helpers.log.debug("Entering MailTemplates.render().");
    const v = values || {};
    const fill = function (text: string, escape: (x: unknown) => string):
      string {
      helpers.log.debug("Entering fill().");
      helpers.log.debug("Leaving fill().");
      return String(text || '').replace(
        /\{\{\s*([A-Za-z][A-Za-z0-9]*)\s*\}\}/g,
        function (whole: string, name: string): string {
          return Object.prototype.hasOwnProperty.call(v, name)
            ? escape(v[name]) : '';
        });
    };
    const out = {
      subject: fill(parts.subject, MailTemplates.plain).trim(),
      text: fill(parts.text, MailTemplates.plain),
      html: fill(parts.html, function (x: unknown): string {
        return Html.esc(x);
      })
    };
    helpers.log.debug("Leaving MailTemplates.render().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE LAYOUT, WRAPPED ROUND A RENDERED MESSAGE (#64). `rendered` is
  // `render()`'s answer for the message; its body goes in as `{{content}}`
  // UNESCAPED — it was escaped when it was rendered, and escaping it again
  // would print its markup — and its subject as `{{subject}}`. Every other
  // placeholder is filled as `render()` fills one. The layout was checked by
  // `problem()` when it was saved, so it cannot add a link or load anything.
  // -------------------------------------------------------------------------
  /**
   * Wraps a rendered message in the layout: its body as `{{content}}`,
   * unescaped since it was escaped when rendered, and its subject as
   * `{{subject}}`.
   *
   * @param layoutParts - the layout's `{ subject, text, html }`
   * @param rendered - `render()`'s answer for the message
   * @param values - the other placeholders' values
   * @returns `{ subject, text, html }`
   */
  static wrap(layoutParts: Json, rendered: Json, values: Json): Json {
    helpers.log.debug("Entering MailTemplates.wrap().");
    const v = Object.assign({}, values || {});
    delete v.content;
    delete v.subject;
    const fill = function (text: string, escape: (x: unknown) => string,
                           content: string): string {
      helpers.log.debug("Entering fill().");
      helpers.log.debug("Leaving fill().");
      return String(text || '').replace(
        /\{\{\s*([A-Za-z][A-Za-z0-9]*)\s*\}\}/g,
        function (whole: string, name: string): string {
          if (name === 'content') {
            return content;
          }
          if (name === 'subject') {
            return escape(rendered.subject);
          }
          return Object.prototype.hasOwnProperty.call(v, name)
            ? escape(v[name]) : '';
        });
    };
    const out = {
      subject: fill(layoutParts.subject, MailTemplates.plain, '').trim() ||
               rendered.subject,
      text: fill(layoutParts.text, MailTemplates.plain, rendered.text),
      html: fill(layoutParts.html, function (x: unknown): string {
        return Html.esc(x);
      }, rendered.html)
    };
    helpers.log.debug("Leaving MailTemplates.wrap().");
    return out;
  }

  // The HTML part wrapped in the one document every message is — no head
  // that loads anything, and a language tag.
  /**
   * Wraps an HTML part in the one document every message is: a language tag and
   * a head that loads nothing.
   *
   * @param body - the HTML part
   * @param lang - the language tag; `en` when absent
   * @returns the document
   */
  static htmlDocument(body: string, lang: string): string {
    helpers.log.debug("Entering MailTemplates.htmlDocument().");
    helpers.log.debug("Leaving MailTemplates.htmlDocument().");
    return '<!DOCTYPE html><html lang="' + Html.esc(lang || 'en') + '">' +
           '<head><meta charset="utf-8"></head><body>' + body +
           '</body></html>';
  }

  // -------------------------------------------------------------------------
  // WHICH LANGUAGES TO TRY, best first, for an entry's `preferredLanguage`
  // (RFC 2798: an Accept-Language value, "de-CH, de;q=0.8, en;q=0.5"): each
  // tag and then its primary subtag, by q, then the realm's default, then
  // `en`, which every built-in template has.
  // -------------------------------------------------------------------------
  /**
   * Orders the languages to try for a message, best first: each tag of an
   * Accept-Language value and its primary subtag by q, then the realm's
   * default, then `en`.
   *
   * @param preferred - the entry's `preferredLanguage`
   * @param fallback - the realm's default language
   * @returns the language tags
   */
  static languageOrder(preferred: string, fallback: string): string[] {
    helpers.log.debug("Entering MailTemplates.languageOrder().");
    const ranked = String(preferred || '').split(',').map(function (part,
                                                                    i) {
      const bits = part.trim().split(';');
      const tag = String(bits[0] || '').trim().toLowerCase();
      const q = bits.slice(1).map(function (b) {
        const m = /^\s*q\s*=\s*([0-9.]+)\s*$/.exec(b);
        return m ? Number(m[1]) : NaN;
      }).filter(function (n) { return !isNaN(n); })[0];
      return { tag: tag, q: q === undefined ? 1 : q, i: i };
    }).filter(function (one) {
      return /^[a-z]{1,8}(-[a-z0-9]{1,8})*$/.test(one.tag) && one.q > 0;
    }).sort(function (a, b) {
      return (b.q - a.q) || (a.i - b.i);
    });
    const out: string[] = [];
    const add = function (tag: string): void {
      helpers.log.debug("Entering add().");
      if (tag && out.indexOf(tag) < 0) {
        out.push(tag);
      }
      helpers.log.debug("Leaving add().");
    };
    ranked.forEach(function (one) {
      add(one.tag);
      add(one.tag.split('-')[0]);
    });
    add(String(fallback || '').trim().toLowerCase());
    add('en');
    helpers.log.debug("Leaving MailTemplates.languageOrder(). " +
                      out.join(','));
    return out;
  }
}

export = MailTemplates;
