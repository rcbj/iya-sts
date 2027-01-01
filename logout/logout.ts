// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Logout` takes node's `crypto`, the helpers it reads, `validation`,
// `config`, `mode`, `admin_stats.js`, `audit`, the error-code registry, and
// the modules whose stores it reads and ends — `authn`, `oauth2`, the
// front-channel fan-out, `wsfed`, `saml2_sso`, `vc_offers`, `krb5_principals`
// and `ldap_server` — through its constructor.
//
//   * `FAMILIES` and `SESSION_EXPIRY_RULES` were module-level tables whose
//     functions call this module's own; they are built by the constructor now
//     (`families`, `familyById`, `sessionExpiryRules`), each exactly as it was
//     written, and the module exports them from the instance under their old
//     names (as getters, since R2). They hold no state, which is this
//     directory's first rule.
//   * `registerRoutes(app)` holds `GET` and `POST /logout`. Nothing is
//     registered at load (#50, R1): `common/protocol_stack.ts` calls
//     `registerRoutes(app)` at the point in the route order where requiring
//     this module used to register the routes (rule 1).
//   * THE INSTANCE IS THE COMPOSITION ROOT'S (#50, R2): the root builds it
//     and installs it, and the module's `wire` step fills `admin.js`'s
//     `setLogoutReader()` slot with it exactly as loading this module did —
//     the console is still required by a plain `require` at load, at the
//     point where the module read it. A process without the root builds a
//     default, and wires it, at load.
//   * The module's old names are FACADES that forward to that instance, for
//     `admin-ui/admin.ts`, `mgmt-api/admin_api.ts` and the tests.
// ---------------------------------------------------------------------------

//
// File: logout.ts
//
// ---------------------------------------------------------------------------
// GET|POST /logout — THE PROTOCOL-INDEPENDENT SIGN-OUT.
//
// Every protocol family here that can sign somebody IN has its own way of
// signing them out, and each one signs them out of itself:
//
//   /oauth2/logout          OpenID Connect RP-Initiated Logout
//   /wsfed?wa=wsignout1.0   WS-Federation 1.2 section 13.2.4
//   /saml2/slo              SAML 2.0 Single Logout
//
// None of them is the question a person actually arrives with, which is *what
// am I still signed into, and how do I stop being signed into it*. That
// question is protocol-independent, and so is the answer this endpoint gives:
// ONE LIST of everything this service is still holding for one identity, across
// every family, with a checkbox against each, and — by default, and by design —
// a single button that ends the sessions, tokens, codes and connections.
// Verifiable credentials, and the DIDs they are bound to, stay valid.
//
// It is the same shape `common/delegation.js` takes and for the same reason:
// eight delegation mechanisms in three families collapse to one model because
// the question is protocol-independent. So does this one.
//
// ---------------------------------------------------------------------------
// SEVEN THINGS ARE WORTH KNOWING BEFORE READING FURTHER.
//
// **IT HOLDS NO STATE OF ITS OWN AND MUST NOT GROW ANY.** Every row on the page
// is read live from the module that OWNS that thing — the session store in
// `authn.js`, the token registry and its one revocation set in
// `admin_stats.js`, the authorization codes in `oauth2.js`, the pre-authorized
// codes in `vc_offers.js`, the connection list in `ldap_server.js`, the
// principal database in `krb5_principals.js` — and every termination is a call
// into that same module. A cache here would be a second answer to "is this
// still live", and the wrong half of it would be the half on the page a person
// is about to act on. This is the one-store rule that keeps the revocation set
// in one place, applied to nine stores at once.
//
// **IT IS A PLAIN REQUIRE OF EVERYTHING AND NEEDS NO SLOT.** Rule 3e says a
// slot is what you reach for when a require would close a cycle or move a
// route, and neither applies here: `common/protocol_stack.ts` requires this
// module SECOND TO LAST — after every module it reads, before `sts_metadata.js`
// — so each require below is a cache hit that registers nothing, and nothing in
// this service requires this file back. Do not add an inverted hook for a
// family added later; add a row to `FAMILIES`.
//
// **A FAMILY IS ONE ROW IN `FAMILIES` AND THAT IS THE EXTENSION POINT.** Each
// carries `collect()` (what is live for this person) and `terminate()` (end one
// of them), plus the prose the page prints. A new protocol that grows a session
// is one entry. What must NOT happen is a second place that decides what a live
// credential is.
//
// **WHAT CANNOT BE ENDED IS LISTED ANYWAY, WITH THE REASON.** A SAML assertion
// already in a service provider's hands, a Kerberos service ticket already in a
// cache, an X509-SVID already minted: none of them can be recalled, by this
// service or by a real one, because nothing consults the issuer when they are
// presented. Filtering those off the page would make a global logout look
// complete when it is not, which is the single most misleading thing this
// endpoint could do. They are rows with no checkbox and a sentence saying why —
// the same decision `/admin/sts-metadata` makes about coverage notes.
//
// **THE DEFAULT IS GLOBAL.** A POST that selects nothing ends every session,
// token, code and connection, and the button says so. It leaves verifiable
// credentials, and the DIDs they are bound to, valid; ticking those rows is
// what ends them, and they are reported as not ended, with the reason, so the
// act does not look complete. An administrator's global sign-out still
// disowns them. The per-row checkboxes exist because "sign me out of that
// one relying party" is a real thing to want and no protocol here offers it
// across families — but a logout endpoint whose default was partial would be a
// logout endpoint that quietly left something behind.
//
// **IN DEVELOPMENT MODE NO PASSWORD IS CHECKED AND `?username=` IS HONOURED.**
// With no parameter this endpoint acts on whoever the session cookie names, and
// a browser with no session is sent to the sign-in screen and returned here.
// `username=` names somebody else, and in development it grants nothing that
// was not already true: no sign-in screen there checks a password, so anybody
// who can reach this port can already BECOME that person in one request. What
// it buys is a headless test. `logout.anyUser` turns it off for a deployment
// that wants the tighter story, and the page says which of the two it is
// running under.
//
// **THAT ARGUMENT IS FALSE IN PRODUCT MODE, AND UNTIL 2026-09-12 THE ENDPOINT
// BEHAVED AS IF IT WERE NOT.** Product mode verifies a password at every door,
// so "anybody can already become that person" stops being true — and what was
// left was an ANONYMOUS request, holding no cookie and no credential, that
// ended any named person's sessions, revoked their refresh tokens and dropped
// their directory connections. It is `mode.opensTestControls()` now, AND the
// setting: in product a name is honoured only when it names the person the
// session cookie already names, and anything else is refused with the
// operator's door in the sentence. **The operator's door is the answer to
// "sign somebody else out", not a weaker version of this one**: `/admin/logout`
// and `/admin-api/logout` require the console's roles or an access token
// carrying `admin:write`, which is the credential an act on somebody else's
// account needs.
//
// **THE OPERATOR'S DOOR IS `/admin/logout`, AND IT IS A DIFFERENT SURFACE.**
// This page is a person signing themselves out. The console's is an operator
// looking at somebody, is behind the console's roles, and is where an
// UNDO lives (a Kerberos sign-out instant can be cleared; a revoked token can
// be restored). Both call the functions in this file — rule 7, and the reason
// `admin_api.js` gets an operation for each control. They differ in one act:
// this page's global sign-out leaves verifiable credentials and the DIDs they
// are bound to, and the operator's global sign-out disowns them.
// ---------------------------------------------------------------------------

// The one place this service hashes (#453).
import crypto = require('../common/crypto');
import app = require('../common/app');
import helpers = require('../common/helpers');

// The input validator. A LEAF (rule 3): it registers no route and closes no
// cycle.
import validation = require('../common/validation');
import config = require('../common/config');
// Whether the TEST CONTROLS are open — `?username=` naming somebody else is one
// of them. A LEAF (rule 3): it requires only `config`.
import mode = require('../common/mode');
// The token registry, its ONE revocation set, and personKeyOf() — which is
// what makes `alice`, `alice@STS.MOCK` and `urn:uuid:<entryUUID>` one person
// here rather than three, exactly as it does on /admin/users.
import stats = require('../common/admin_stats');
import audit = require('../common/audit');
// The error-code registry, a LEAF. A refused request is marked on its
// response; a family that could not be read or ended is an audit row.
import errorCodes = require('../common/error_codes');
// The session store. Everything about ending one — the RFC 9700 refresh
// revocation and the single `session.end` audit row — is behind
// endSessionById(), which is why this module never touches the map itself.
import authn = require('../authn/authn');
// An issued token's register row as the model says it means (#1579).
import DomainClasses = require('../common/domain_classes');
// The authorization codes, and the issuer identifier a front-channel
// notification's `iss` carries.
import oauth2 = require('../oauth-oidc/oauth2');
// The front-channel fan-out, shared with /oauth2/logout so that both sign-outs
// notify the same relying parties in the same way.
import frontchannel = require('../oauth-oidc/frontchannel_logout');
// The back-channel deliveries (2026-09-17, #36): a session this module ends
// sends its Logout Tokens from `authn.dropSession()`, and this module lists
// them on the result — and sends one itself when a single relying party is
// forgotten on a session that stays.
import backchannel = require('../oauth-oidc/backchannel_logout');
// The two federated lists that live ON the session, each built by the module
// that wrote it. See their own headers for why the builder is not here.
import wsfed = require('../ws-federation/wsfed');
import saml2Sso = require('../saml/saml2_sso');
// A FEDERATION PARTNER (#167): the foreign identity provider a session was
// signed in THROUGH, told of this sign-out, and the one door by which the
// partner's own sign-out ends a session here (endPartnerSession()). A cache
// hit — `federation_slo.ts` is at 10c-ii — and it requires this module back
// only lazily, when a session is ended.
import federationSlo = require('../federation/federation_slo');
// The pre-authorized codes a Credential Offer minted. Exported as Maps by that
// module, which is what rule 2 made it for.
import vcOffers = require('../oid4vc/vc_offers');
// The wallet sign-ins a wallet has answered and no browser has collected yet
// (#38). A cache hit, like every require here — `vc_verifier` is at 11-14.
import vcVerifier = require('../oid4vc/vc_verifier');
// The wallet sign-in register (#38's follow-ups), for the credentials an
// administrator's global sign-out, or a ticked row, DISOWNS. The person's
// own Global logout at /logout leaves them. A library; a cache hit here.
import vcIssued = require('../oid4vc/vc_issued');
// The principal database, for the sign-out instant that stops an older
// ticket-granting ticket at the KDC.
import krb5Principals = require('../kerberos/krb5_principals');
// The embedded directory, for the bound connections that ARE the LDAP session.
import ldapServer = require('../ldap/ldap_server');
// GNAP GRANTS (#432): what ends one from outside the protocol, and who holds
// one. A library and a cache hit — the family is at 23d, this module second
// to last — that requires nothing of this one.
import gnapRevocation = require('../gnap/gnap_revocation');
// THE OAUTH GRANT REGISTER (Grant Management, #142), for the grants a
// sign-out of everything — and a received signal (#432) — revokes. A cache
// hit: it is built with `oauth2` at 9.
import grantManagement = require('../oauth-oidc/grant_management');
import InstanceSlot = require('../common/instance_slot');
// THE CONSOLE'S FOLDS, for this page's prose (2026-10-08). `web_kit` is a
// leaf that requires nothing, so this is a cache hit with no load-time effect
// and no route — the same require `scim/web_scim.ts` and the other family
// renderers make. One fold rule for the console and this page, rather than a
// second copy of when a paragraph is long enough to collapse.
import kit = require('../admin-ui/web_kit');
// THE LANGUAGE A PAGE IS DRAWN IN (#539), and the realm prefix the language
// chooser posts under. Both libraries: `page_locale` requires only leaves and
// `helpers`/`config`, and `realms` is loaded at 2a, so each is a cache hit
// that registers no route and closes no cycle.
import PageLocale = require('../common/page_locale');
import realms = require('../common/realms');
// THE SIGN-OUT AS A STATIC SURFACE (#577): the shell every browser GET of
// `/logout` answers, and the bundle it loads — `ShellDocument`, a library
// (#570). The signed-out document's result travels MACed under a secret
// every node shares (`cluster_secrets.ts`, a library `websecurity.ts`
// already loaded) and deflated (`zlib`), so a node that did not end the
// sessions can draw it and nothing else can make it say anything.
import zlib = require('zlib');
import ShellDocument = require('../common/shell_document');
import ScriptIntegrity = require('../common/script_integrity');
// The account control's rules (#561), which every card surface's stylesheet
// carries and this page's own did not (`SIGNOUT_CSS`).
import WebCardCss = require('../common/web_card_css');
// The default dark palette (#1324). This page does not link `/web/card.css`,
// so the block travels with its own stylesheet. A `web_` module, required
// here as a library.
import WebDarkPalette = require('../common/web_dark_palette');
import clusterSecrets = require('../cluster/cluster_secrets');
// The origins this service answers on (a LIBRARY, rule 3), for the
// signed-out document's Origin check: the list the CORS answer is built from.
import cors = require('../common/cors');
// A refusal as a catalog sentence (#2006): a leaf library.
import Sentence = require('../common/sentence');
import HttpStatus = require('../common/http_status');

/**
 * The path of the protocol-independent sign-out.
 */
const LOGOUT_PATH = '/logout';
const LOGOUT_FORM = validation.z.looseObject({
  scope: validation.types.opt(validation.types.oneOf(['global', 'selected'])),
  select: validation.types.repeatable(
    validation.z.string().max(validation.CAP.TOKEN)).optional(),
  csrf_token: validation.types.opt(validation.types.token)
});

// ---------------------------------------------------------------------------
// THE SIGN-OUT IS A STATIC SURFACE (#577, 2026-10-12).
//
// A browser's `GET /logout` answers the SHELL; `/logout/signout.js` (built
// from `web_signout.ts`, on disk `signout-spa.js`) draws the inventory from
// `GET /authn-api/logout` and sends the act to `POST /authn-api/logout`,
// bound as every act on that API is (JSON, an Origin of this service, the
// `X-CSRF-Token` of the `sts_session` cookie). The page's stylesheet is
// `/logout/signout.css`, the rules the server-drawn page carried inline.
//
// THE RESULT IS TWO KINDS OF PAGE, and rcbj's plan on #577 is why. Where the
// act left the BROWSER something to do — a Front-Channel Logout iframe, a
// WS-Federation cleanup image, a SAML LogoutRequest link, a back-channel
// delivery's state, a federation partner's sign-out (`fanOutOf()`,
// `partnerLogouts`) — the result is the SERVER-DRAWN document it always was
// (`resultPage()`, unchanged), because those are the specifications'
// fan-out and its frame and image origins are in that document's own
// policy. The act answers it as a form the runtime POSTs to
// `/logout/signed-out`, carrying the result MACed (`sealResult()`). Where
// there is nothing to fan out, the act answers the result's VIEW and the
// runtime draws it in place.
// ---------------------------------------------------------------------------
const SIGNOUT_SCRIPT_PATH = '/logout/signout.js';
const SIGNOUT_STYLE_PATH = '/logout/signout.css';
// The bundle's file beside this module: never `signout.js`, the name a
// compiled server module would have.
const SIGNOUT_BUNDLE_FILE = 'signout-spa.js';
/**
 * The path the signed-out document is drawn at, from a sealed result.
 */
const SIGNED_OUT_PATH = '/logout/signed-out';
// The cluster secret a sealed result is MACed under, and the label every MAC
// begins with, so a value MACed for anything else never verifies here.
const RESULT_SECRET = 'logout-result';
const RESULT_LABEL = 'sts-logout-result-v1';
// How long a sealed result may be drawn: the runtime posts it at once, and a
// copy drawn later only fans out again to sessions that have already ended.
import LogoutProperties = require('./properties');
const RESULT_TTL_MS = LogoutProperties.RESULT_TTL_MS;
const SIGNED_OUT_FORM = validation.z.looseObject({
  result: validation.z.string().max(4 * 1024 * 1024)
});

// The page's own rules, inline in the server-drawn document (`page()`) and
// served as `/logout/signout.css` for the static one, so the two cannot
// drift. The CSS is exactly what `page()` drew before #577.
const LOGOUT_CSS = 'body{font-family:system-ui,-apple-system,"Segoe UI",' +
  'Roboto,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;' +
  'line-height:1.5;color:var(--sts-text,#111)}h1{font-size:1.5rem;' +
  'margin-bottom:.2rem}' +
  'h2{font-size:1.05rem;margin:1.6rem 0 .3rem}.sub{color:var(--sts-dim,#555);' +
  'font-size:.9rem}.ok{background:#e8f5e9;border-left:4px solid #2e7d32;' +
  'padding:.6rem .8rem;margin:1rem 0;color:#111}.warn{background:#fff8e1;' +
  'border-left:4px solid #f9a825;padding:.6rem .8rem;margin:1rem 0;' +
  'color:#111}' +
  '.err{background:#ffebee;border-left:4px solid #b00020;padding:.6rem ' +
  '.8rem;margin:1rem 0;color:#111}table{border-collapse:collapse;width:100%;' +
  'margin:.3rem 0 1rem}th,td{text-align:left;padding:.4rem .5rem;' +
  'border-bottom:1px solid var(--sts-border,#ddd);vertical-align:top;' +
  'font-size:.92rem}' +
  'th{font-size:.8rem;text-transform:uppercase;letter-spacing:.03em;' +
  'color:var(--sts-dim,#555)}code{background:var(--sts-rule,#f4f4f4);' +
  'padding:.05rem .25rem;' +
  'border-radius:3px;word-break:break-all}.cannot{color:#8a6d00}' +
  '.spec{color:var(--sts-dim,#555);font-size:.82rem}' +
  'button{font:inherit;padding:.45rem ' +
  '.9rem;border-radius:4px;border:1px solid #999;background:#f6f6f6;' +
  'cursor:pointer}button.global{background:#b00020;border-color:#8a0018;' +
  'color:#fff;font-weight:600}a.btn{display:inline-block;padding:' +
  '.45rem .9rem;border-radius:4px;border:1px solid #999;background:' +
  '#f6f6f6;color:#111;text-decoration:none}' +
  '.actions{margin:1.2rem 0;display:flex;' +
  'gap:.8rem;flex-wrap:wrap;align-items:center}' +
  // The console's fold, restyled for this page's palette: a `<details>`
  // whose summary is the prose's opening sentence (`WebKit.note()`), so
  // the explanation is one line until somebody asks for the rest.
  '.note{color:var(--sts-dim,#444);font-size:.88rem;margin:.2rem 0 .6rem}' +
  'details.fold{margin:.3rem 0 .8rem}details.fold>summary{cursor:' +
  'pointer;list-style:none;display:flex;gap:.45em;align-items:' +
  'baseline}details.fold>summary::-webkit-details-marker{display:' +
  'none}details.fold>summary::before{content:"\\25b8";flex:none;' +
  'font-size:.9em}details.fold[open]>summary::before{content:' +
  '"\\25be"}details.fold>summary:focus-visible{outline:2px solid ' +
  'var(--sts-dim,#555);outline-offset:2px}.foldbody{margin:.3rem 0 0 ' +
  '1.05em}details.note.fold>summary:hover{color:var(--sts-text,#111)}' +
  // The language chooser (#539), small and to one side, as on the
  // sign-in screen: the page's first business is the sign-out.
  'details.language-row{float:right;font-size:.8rem;margin:0 0 .5rem ' +
  '1rem}form.language-chooser button{padding:.15rem .5rem}' +
  'form.language-chooser label{margin-right:.3rem}' + PageLocale.ROW_CSS +
  // THE TWO TABS (2026-10-12): `WebKit.tabbedPanels()`, the console's, with
  // its rules in this page's palette — the fragment decides, through
  // `:target` and `:has()`, with no script; a browser without `:has()`
  // shows both panels, which is the page as it was.
  '.tabbar{display:flex;gap:4px;margin:1.2rem 0 .8rem;border-bottom:1px ' +
  'solid var(--sts-border,#ddd)}' +
  '.tabbar a{padding:.35rem .8rem;border:1px solid #ddd;' +
  'border-bottom:0;border-radius:4px 4px 0 0;background:#f6f6f6;' +
  'color:#111;text-decoration:none;font-size:.92rem}' +
  '.tabpanel{scroll-margin-top:1rem}' +
  '@supports selector(:has(*)){.tabs>.tabpanel{display:none}' +
  '.tabs>.tabpanel:target,.tabs>.tabpanel:has(:target){display:block}' +
  '.tabs:not(:has(>.tabpanel:target,>.tabpanel :target))>.tabpanel.first' +
  '{display:block}' +
  '.tabs:not(:has(>.tabpanel:target,>.tabpanel :target))>.tabbar a.first,' +
  '.tabs:has(#logout-signout:target)>.tabbar a[href="#logout-signout"],' +
  '.tabs:has(#logout-details:target)>.tabbar a[href="#logout-details"]' +
  '{background:#fff;font-weight:700;border-color:#555}}' +
  'table.sessions td:first-child{width:3rem}' +
  // A REALM'S SIGN-IN APPEARANCE (#717, `common/branding.ts`). The rules
  // above read the realm's colours through custom properties, each falling
  // back to the literal it replaced; the ones below apply only under
  // `html[data-sts-layout]`, which the shell carries only for a realm whose
  // appearance differs from the service's, so for every other realm — and
  // in the server-drawn result document, which inlines this text and links
  // no theme — the page is what it was. This page has no card, so for a
  // realm it gets one: the page colour behind, the card colour under the
  // text (the colour the contrast rule holds the text and links to), and
  // the brand header the runtime draws at its top — in the card for
  // centered, a band in the accent colour across the card's top for banner
  // and split (a panel beside a page of tables would leave them no room).
  // The links take the accent at the lowest specificity (`:where()`), so
  // the button-like links and the tabs keep their own.
  'html[data-sts-layout]{background:var(--sts-page,#f4f4f7)}' +
  'html[data-sts-layout] body{background:var(--sts-card,#fff);' +
  'border:1px solid var(--sts-border,#d5d5dd);border-radius:10px;' +
  'padding:1.5rem 2rem;box-shadow:0 6px 24px rgba(0,0,0,.08)}' +
  ':where(html[data-sts-layout]) a{color:var(--sts-accent,#12107c)}' +
  '.sts-brand{display:flex;align-items:center;justify-content:center;' +
  'gap:12px;margin:0 0 1rem}img.sts-brand-logo{display:block;' +
  'max-width:240px;max-height:64px}a.sts-brand-link{display:block;' +
  'line-height:0}.sts-brand-name{font-weight:600;font-size:1.15em;' +
  'overflow-wrap:anywhere}' +
  'html[data-sts-layout=banner] .sts-brand,' +
  'html[data-sts-layout=split] .sts-brand{margin:-1.5rem -2rem 1.2rem;' +
  'padding:12px 24px;border-radius:10px 10px 0 0;' +
  'background:var(--sts-accent,#12107c);' +
  'color:var(--sts-on-accent,#fff)}' +
  '@media (max-width:40rem){html[data-sts-layout] body{margin:0;' +
  'border-radius:0;border-width:0;padding:1rem}' +
  'html[data-sts-layout=banner] .sts-brand,' +
  'html[data-sts-layout=split] .sts-brand{margin:-1rem -1rem 1rem;' +
  'border-radius:0}}';

// THE STATIC PAGE'S STYLESHEET, `/logout/signout.css`: the page's rules and,
// after them, the account control's (#561) — `WebSurface` draws the browser's
// accounts beside the chooser with `authn.multipleAccounts` on, and every
// other card surface styles it from `WebCardCss.CARD_CSS`, which this page
// does not carry. The rules are scoped to the control's own classes, so with
// the setting off, when no control is drawn, they style nothing. The
// server-drawn document (`page()`) inlines the same text, so the two still
// cannot drift (`tests/logout_api.js` 6d holds them to the byte).
// The control's rules go through the card's `themed()` (#717), so they
// take a realm's colours as the card's own copy does.
const SIGNOUT_CSS = LOGOUT_CSS + WebCardCss.themed(WebCardCss.ACCOUNTS_CSS) +
  // After themed(), so the dark hexes stay the dark defaults (#1324).
  WebDarkPalette.BLOCK;

// A FAMILIES row, a live-session row, an inventory: open records, as the
// JavaScript built them.
interface Loose {
  [member: string]: any;
}

interface LogoutDeps {
  crypto: typeof crypto;
  app: typeof app;
  log: typeof helpers.log;
  xmlEscape: typeof helpers.xmlEscape;
  kit: typeof kit;
  baseUrlOf: typeof helpers.baseUrlOf;
  parseBody: typeof helpers.parseBody;
  nowSec: typeof helpers.nowSec;
  validation: typeof validation;
  config: typeof config;
  mode: typeof mode;
  stats: typeof stats;
  audit: typeof audit;
  errorCodes: typeof errorCodes;
  authn: typeof authn;
  oauth2: typeof oauth2;
  frontchannel: typeof frontchannel;
  backchannel: typeof backchannel;
  wsfed: typeof wsfed;
  saml2Sso: typeof saml2Sso;
  federationSlo: typeof federationSlo;
  vcOffers: typeof vcOffers;
  vcVerifier: typeof vcVerifier;
  krb5Principals: typeof krb5Principals;
  ldapServer: typeof ldapServer;
  gnapRevocation: typeof gnapRevocation;
  grantManagement: typeof grantManagement;
  // The job a sign-out leaves the tokens to that it could not read (#2614).
  leftovers: () => { revocationLeft(notice: any): void };
}

/**
 * The protocol-independent sign-out at `GET|POST /logout`: one list of
 * everything this service still holds for an identity, across every protocol
 * family, and the act that ends all or part of it. It holds no state of its
 * own; it reads and ends the stores of the modules it is given.
 */
class Logout {
  // The families, in the order a person should read them — see
  // buildFamilies(), which is the table as it was written.
  /**
   * The families, in the order a person should read them.
   */
  readonly families: Loose[];
  // family id -> family.
  /**
   * The families by id.
   */
  readonly familyById: Record<string, Loose>;
  // The four expiry rules — see buildExpiryRules().
  /**
   * The expiry rule of each kind of live session, in words.
   */
  readonly sessionExpiryRules: Loose;
  // The static sign-out's bundle, read once (#577).
  private bundleFile: ReturnType<typeof ShellDocument.readFile> | null =
    null;
  // THE SAML 2.0 LogoutRequests SIGNED AHEAD (#1955 P8 follow-up): session
  // id -> `saml2Sso.logoutTargetsForAsync()`'s rows, set by a door that can
  // wait for the one synchronous terminate() it runs, and cleared after it.
  // A module field because that call is ONE synchronous call: nothing else
  // runs on this thread between the set and the clear.
  private saml2Ahead: Map<string, Loose[]> | null = null;
  // The federation partners' sign-outs signed ahead, the same way: session
  // id -> `federationSlo.partnerLogoutForAsync()`'s answer.
  private partnerAhead: Map<string, Loose> | null = null;

  /**
   * Builds the families and the expiry rules from the modules given.
   *
   * @param deps - the helpers, settings, registers and the protocol modules
   *   whose stores are read and ended
   */
  constructor(private readonly deps: LogoutDeps) {
    deps.log.debug("Entering Logout.constructor().");
    this.families = this.buildFamilies();
    this.familyById = {};
    this.families.forEach((family) => {
      this.familyById[family.id] = family;
    });
    this.sessionExpiryRules = this.buildExpiryRules();
    deps.log.debug("Leaving Logout.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies the composition root builds the instance from.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): LogoutDeps {
    helpers.log.debug("Entering Logout.defaultDeps().");
    helpers.log.debug("Leaving Logout.defaultDeps().");
    return {
      crypto: crypto,
      app: app,
      log: helpers.log,
      xmlEscape: helpers.xmlEscape,
      kit: kit,
      baseUrlOf: helpers.baseUrlOf,
      parseBody: helpers.parseBody,
      nowSec: helpers.nowSec,
      validation: validation,
      config: config,
      mode: mode,
      stats: stats,
      audit: audit,
      errorCodes: errorCodes,
      authn: authn,
      oauth2: oauth2,
      frontchannel: frontchannel,
      backchannel: backchannel,
      wsfed: wsfed,
      saml2Sso: saml2Sso,
      federationSlo: federationSlo,
      vcOffers: vcOffers,
      vcVerifier: vcVerifier,
      krb5Principals: krb5Principals,
      ldapServer: ldapServer,
      gnapRevocation: gnapRevocation,
      grantManagement: grantManagement,
      leftovers: function leftovers(): any {
        helpers.log.debug("Entering leftovers().");
        helpers.log.debug("Leaving leftovers().");
        return require('../oauth-oidc/authorization_revocation');
      }
    };
  }

  // THE LOAD-TIME WORK, run once for the installed instance (#50, R2): the
  // console's slot below, filled exactly as loading this module filled it.
  /**
   * Fills the console's `setLogoutReader()` slot with an instance, once, for
   * the installed instance.
   *
   * @param instance - the installed instance
   */
  static wire(instance: Logout): void {
    helpers.log.debug("Entering Logout.wire().");
    if (typeof adminConsole.setLogoutReader === 'function') {
      adminConsole.setLogoutReader({
        FAMILIES: instance.describedFamilies(),
        inventoryFor: instance.inventoryFor.bind(instance),
        terminate: instance.terminate.bind(instance),
        // The sessions a removed credential signed in (#722), for the
        // console's and the API's clear-key, clear-totp, clear-backup-codes
        // and clear-email-factor.
        endFactorSessions: instance.endFactorSessions.bind(instance),
        // /admin/sessions and GET /admin-api/sessions (2026-09-04). The whole
        // list rather than one identity's, and the rules that go with it —
        // see liveSessions() for why enumerating them is this module's job
        // and not the console's.
        liveSessions: instance.liveSessions.bind(instance),
        // One page of them from the session index (#820).
        liveSessionsPageAsync: instance.liveSessionsPageAsync.bind(instance),
        SESSION_EXPIRY_RULES: instance.sessionExpiryRules
      });
    }
    helpers.log.debug("Leaving Logout.wire().");
  }

  // An opaque, stable handle for a row whose natural key is a CREDENTIAL. An
  // authorization code and a pre-authorized code are both redeemable for
  // tokens, so neither may appear in a form field, a URL or an audit row — the
  // same rule audit.js applies to every credential. The hash is stable for as
  // long as the code is, which is all a checkbox needs, and `resolve` below
  // looks the code back up by hashing the candidates rather than by keeping a
  // map.
  private handleFor(secret?) {
    const { log, crypto } = this.deps;
    log.debug("Entering Logout.handleFor().");
    log.debug("Leaving Logout.handleFor().");
    return crypto.digest('sha256', String(secret), 'hex').slice(0, 16);
  }

  // How many rows one inventory will draw. See `logout.maxRows`: the cap is on
  // what is LISTED, never on what a termination reaches.
  private maxRows() {
    const { log, config } = this.deps;
    log.debug("Entering Logout.maxRows().");
    log.debug("Leaving Logout.maxRows().");
    return config.value('logout.maxRows');
  }

  // May a request name somebody OTHER than the person its session cookie names?
  // Only where the test controls are open AND the setting allows it — see the
  // header for why product mode is not an "and the setting" but a "no".
  private anyUserAllowed() {
    const { log, config, mode } = this.deps;
    log.debug("Entering Logout.anyUserAllowed().");
    log.debug("Leaving Logout.anyUserAllowed().");
    return mode.opensTestControls() && !!config.value('logout.anyUser');
  }

  // ---------------------------------------------------------------------------
  // THE MODEL.
  //
  // One row is one live thing that can be presented again. Every family
  // produces this shape and nothing downstream can tell them apart, which is
  // the whole point — the page groups by family and the termination does not
  // care.
  //
  //   id           `family:handle`, what a checkbox carries
  //   family       the FAMILIES row it came from
  //   kind         what it is, in that family's vocabulary
  //   label        the thing itself, for a person
  //   detail       the second line: who issued it, to whom, what rides on it
  //   startedAt    epoch ms, or 0 when the family cannot say
  //   expiresAt    epoch ms, or 0 for "no expiry was stated" — which is the
  //                honest answer for several of these rather than an expiry of
  //                now
  //   terminable   whether ending it is something this service can do
  //   why          when it is not, the reason, in a sentence
  //   sessionId    the browser session it hangs off, where there is one
  // ---------------------------------------------------------------------------
  private row(family?, kind?, handle?, detail?) {
    const { log } = this.deps;
    log.debug("Entering Logout.row().");
    log.debug("Leaving Logout.row().");
    return Object.assign({
      id: family + ':' + handle,
      family: family,
      kind: kind,
      handle: handle,
      label: '',
      detail: '',
      startedAt: 0,
      expiresAt: 0,
      terminable: true,
      why: '',
      sessionId: ''
    }, detail || {});
  }

  // WHAT A BROWSER'S SIGN-OUT OFFERS, SIGNED AHEAD (#1955 P8 follow-up):
  // the SAML 2.0 LogoutRequests and the federation partners' sign-outs
  // every session of `keys` would be offered, signed off the event loop —
  // only where the realm's keys are in the HSM, so a software realm's
  // sign-out builds them in terminate() exactly as it always did. Null
  // where nothing was signed ahead. `withSignedAhead()` hands them to the
  // one synchronous terminate() a browser's door runs.
  private async signedAhead(keys: string[], base: string): Promise<Loose> {
    const { log, saml2Sso, federationSlo, errorCodes } = this.deps;
    log.debug("Entering Logout.signedAhead().");
    if (!helpers.keysInHsm()) {
      log.debug("Leaving Logout.signedAhead(). Software keys.");
      return null;
    }
    const saml2 = new Map();
    const partner = new Map();
    for (let k = 0; k < keys.length; k++) {
      const sessions = this.withHolder(keys[k], (holder) => {
        return this.sessionsForKey(holder.key);
      });
      for (let i = 0; i < sessions.length; i++) {
        const session = sessions[i];
        if (!session) {
          continue;
        }
        // A SIGNATURE THAT FAILS leaves its session out of the map, and
        // terminate() then offers no LogoutRequest (or tells no partner)
        // for it: an HSM that cannot sign never stops a person signing out.
        if (session.saml2ServiceProviders &&
            Object.keys(session.saml2ServiceProviders).length) {
          try {
            saml2.set(String(session.id),
                      await saml2Sso.logoutTargetsForAsync(session));
          } catch (e) {
            log.debug("Caught in Logout.signedAhead(): " +
                      ((e && e.message) || e));
            log.warn(errorCodes.tag('STS-LOGOUT-0016') + 'logout: the ' +
                     'SAML 2.0 LogoutRequests of a session could not be ' +
                     'signed, so none is offered for it: ' +
                     ((e && e.message) || e));
          }
        }
        const held = session.fedPartnerSession;
        if (base && held && held.relationship &&
            federationSlo.canTellPartner(held).ok) {
          try {
            partner.set(String(session.id),
              await federationSlo.partnerLogoutForAsync(session, base));
          } catch (e) {
            log.debug("Caught in Logout.signedAhead(): " +
                      ((e && e.message) || e));
            log.warn(errorCodes.tag('STS-LOGOUT-0016') + 'logout: a ' +
                     'federation partner\'s sign-out could not be signed, ' +
                     'so the partner is not told: ' +
                     ((e && e.message) || e));
          }
        }
      }
    }
    log.debug("Leaving Logout.signedAhead(). " + saml2.size + " / " +
              partner.size + " session(s).");
    return { saml2: saml2, partner: partner };
  }

  // Runs `fn` — one synchronous call, so nothing else runs on this thread
  // between the set and the clear — with what `signedAhead()` made.
  private withSignedAhead(ahead: Loose, fn: () => any): any {
    const { log } = this.deps;
    log.debug("Entering Logout.withSignedAhead().");
    this.saml2Ahead = ahead ? ahead.saml2 : null;
    this.partnerAhead = ahead ? ahead.partner : null;
    try {
      const out = fn();
      log.debug("Leaving Logout.withSignedAhead().");
      return out;
    } finally {
      this.saml2Ahead = null;
      this.partnerAhead = null;
    }
  }

  /**
   * `signOutAct()`, with what the sign-out offers the browser signed off the
   * event loop first where the realm's keys are in the HSM (#1955 P8
   * follow-up); `signOutAct()` itself otherwise.
   *
   * @param req - the request
   * @param res - the response
   * @param body - the act's body
   * @returns a promise of `signOutAct()`'s answer
   */
  async signOutActAsync(req?, res?, body?): Promise<Loose> {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering Logout.signOutActAsync().");
    const subject = this.subjectOf(req, body || {});
    // A refused subject, or one with no key, has nothing the signatures
    // would name. A sign-out is never held for a fresh sign-in (#2457,
    // rcbj 2026-12-07): whatever the selection, and however old the
    // sign-in, the act proceeds.
    const ahead = subject.refused || !subject.key ? null
      : await this.signedAhead([subject.key], req ? baseUrlOf(req) : '');
    log.debug("Leaving Logout.signOutActAsync().");
    return this.withSignedAhead(ahead, () => {
      return this.signOutAct(req, res, body);
    });
  }

  /**
   * `signOutAccountsAct()`, with what the sign-out offers signed off the
   * event loop first where the realm's keys are in the HSM (#1955 P8
   * follow-up).
   *
   * @param req - the request
   * @param res - the response
   * @param body - the act's body
   * @returns a promise of `signOutAccountsAct()`'s answer
   */
  async signOutAccountsActAsync(req?, res?, body?): Promise<Loose> {
    const { log, authn, stats, baseUrlOf } = this.deps;
    log.debug("Entering Logout.signOutAccountsActAsync().");
    const all = String((body && body.account) || '') === 'all' &&
                authn.multipleAccounts();
    const ahead = all ? await this.signedAhead(
      authn.signedInAccounts(req).map(function (one) {
        return stats.personKeyOf(one.username);
      }), req ? baseUrlOf(req) : '') : null;
    log.debug("Leaving Logout.signOutAccountsActAsync().");
    return this.withSignedAhead(ahead, () => {
      return this.signOutAccountsAct(req, res, body);
    });
  }

  // WHOSE A SIGN-OUT IS, before anything of theirs is read: the person's
  // entry and every name it answers to (`ldap_server.js`'s `holderNamed()`),
  // so that a sign-out by any one of them ends what is filed under another,
  // and a connection or a subject that is somebody else's is left alone. A
  // name nobody has is itself, and `holder` is passed for somebody deleted.
  //
  // A DIRECTORY THAT CANNOT BE READ leaves the name as it was given, and
  // `unread` says so: what is filed under it is still ended.
  private holderOf(who?: any): Loose {
    const { log, ldapServer, errorCodes } = this.deps;
    log.debug("Entering Logout.holderOf().");
    if (who && typeof who === 'object') {
      log.debug("Leaving Logout.holderOf(). Given.");
      return who;
    }
    const key = String(who || '');
    let holder: Loose | null = null;
    let unread = '';
    try {
      holder = key && typeof ldapServer.holderNamed === 'function'
        ? ldapServer.holderNamed(key) : null;
    } catch (e) {
      log.debug("Caught in Logout.holderOf(): " + ((e && e.message) || e));
      unread = String((e && e.message) || e);
      log.warn(errorCodes.tag('STS-LOGOUT-0017') + 'logout: whose ' + key +
               ' is could not be read from the directory, so only what is ' +
               'filed under that name is reached: ' + unread);
    }
    log.debug("Leaving Logout.holderOf().");
    return holder && holder.key ? holder
      : { key: key, uuids: [], names: key ? [key] : [], unread: unread };
  }

  // Runs `fn` with the holder in hand, for everything it reads by key.
  private withHolder<T>(who: any, fn: (holder: Loose) => T): T {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.withHolder().");
    const holder = this.holderOf(who);
    log.debug("Leaving Logout.withHolder().");
    return stats.withHolders([holder], () => {
      return fn(holder);
    });
  }

  // The names and subjects a person's records may be under, from the holder
  // in hand; of a key no sign-out is about, the key and its subject.
  private filedAs(key: string): { names: string[]; subjects: string[] } {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.filedAs().");
    const holder = stats.holderInHand(key);
    if (holder && holder.uuids.length) {
      log.debug("Leaving Logout.filedAs(). In hand.");
      return { names: holder.names, subjects: holder.uuids.map((uuid) => {
        return 'urn:uuid:' + uuid;
      }) };
    }
    // The directory could not be read. Only the name that was given, which
    // is a subject itself when it already is one. Asking whose name it is
    // would reach somebody else's sessions.
    if (holder && holder.unread) {
      const own = /^urn:uuid:/i.test(key) ? key : '';
      log.debug("Leaving Logout.filedAs(). Unread.");
      return { names: [key], subjects: own ? [own] : [] };
    }
    // A key that is an unresolved `urn:uuid:` (`personKeyOf()`'s answer for
    // a session with no username) is its own subject (#820).
    const subject = /^urn:uuid:/i.test(key) ? key
      : String(helpers.subjectForName(key) || '');
    log.debug("Leaving Logout.filedAs().");
    return { names: [key], subjects: subject ? [subject] : [] };
  }

  // The sessions this identity holds, worked out once per inventory because
  // four families hang off them. `holderKeyOf()` is applied to the session's
  // username and subject so that a session started as `alice@REALM` is found by
  // a logout for `alice` — the normalisation every other door here uses — and
  // one started before a rename is still found by the entry's `urn:uuid:`
  // subject (2026-09-14).
  private sessionsForKey(key?) {
    const { log } = this.deps;
    log.debug("Entering Logout.sessionsForKey(). key=" + key);
    const wanted = String(key || '');
    const indexed = this.indexed(wanted);
    const out = (indexed
      ? indexed.sessions.get(wanted)
      : this.sessionsByKey([wanted]).get(wanted)) || [];
    log.debug("Leaving Logout.sessionsForKey(). " + out.length +
              " session(s).");
    return out.slice(0);
  }

  // The sessions of every key asked, by the rule above.
  //
  // WHILE THE SESSION WINDOW IS ON (2026-10-22, #820) each person's are read
  // from the index — `sessionsOfOne()`, two indexed columns per key — and the
  // store is never walked: on 8081 the walk was every sealed body, about
  // 470,000 synchronous reads on a request worker, for the inventory of ONE
  // person, and through read-your-write every other worker waited behind it.
  // A key the index cannot read throws (unread, never "nobody"), as the walk
  // does. THE GAP, accepted (rcbj): a session filed under NEITHER the
  // person's username NOR their entry's subject — a realm-qualified name
  // with no subject that still resolves, which only a build before every
  // session carried the entry's `urn:uuid:` sub could have made — is not
  // seen, so not listed and not ended. Such sessions are legacy and no
  // installation holds any (rcbj, 2026-10-22).
  //
  // With the window off every session is in this process's memory, so the
  // walk is a walk of a Map, ONE for a whole batch: grouped by
  // `holderKeyOf()` where the old walk compared it with one key, so a batch
  // of a thousand people walks the store once.
  private sessionsByKey(keys: string[]): Map<string, Loose[]> {
    const { log, authn, stats } = this.deps;
    log.debug("Entering Logout.sessionsByKey(). " + keys.length + " key(s).");
    const out = new Map();
    keys.forEach((key) => { out.set(String(key || ''), []); });
    if (typeof authn.sessionWindowOn === 'function' &&
        authn.sessionWindowOn() &&
        typeof authn.sessionsHeldUnder === 'function') {
      out.forEach((list, key) => {
        if (!key) {
          return;
        }
        const one = this.sessionsOfOne(key);
        out.set(key, (one && one.get(key)) || []);
      });
      log.debug("Leaving Logout.sessionsByKey(). From the index.");
      return out;
    }
    // holderKeyOf moves when a urn:uuid subject resolves, so it is not a
    // column. The page is every sealed body; a cached subset is not.
    // Null is an unread page. An empty map would let a global sign-out
    // end nobody and audit that it ended nothing.
    const matched = authn.sessionsMatching(function () {
      return true;
    });
    if (matched == null) {
      log.debug("Leaving Logout.sessionsByKey(). Unread.");
      throw new Error('the sessions could not be read');
    }
    matched.forEach((session) => {
      const username = (session.user && session.user.username) || '';
      const sub = (session.user && session.user.sub) || '';
      const list = out.get(stats.holderKeyOf(username, sub));
      if (list) {
        list.push(session);
      }
    });
    out.forEach((list) => {
      list.sort((a, b) => { return (b.authTime || 0) - (a.authTime || 0); });
    });
    log.debug("Leaving Logout.sessionsByKey().");
    return out;
  }

  // ONE PERSON'S SESSIONS, READ AS ONE PERSON'S (#774): `authn`'s two indexed
  // columns, the username and the subject the person's entry gives, and then
  // `holderKeyOf()` — the walk's own rule — asked of each of those only, so
  // the answer is the walk's for every session filed under either. What it
  // does not see is a session filed under NEITHER: a name only
  // `holderKeyOf()`'s normalisation maps to the key (a realm-qualified one)
  // with no subject that still resolves, which `authn` no longer makes — every
  // session it starts carries the entry's `urn:uuid:` sub. Used for ONE key
  // (`heldIdsFor()`, the risk engine's `heldBy()`) and, while the session
  // window is on, for every key a sign-out or a set of people names
  // (`sessionsByKey()`, #820). Null where `authn` offers no such read.
  private sessionsOfOne(key: string): Map<string, Loose[]> | null {
    const { log, authn, stats } = this.deps;
    log.debug("Entering Logout.sessionsOfOne().");
    if (typeof authn.sessionsHeldUnder !== 'function') {
      log.debug("Leaving Logout.sessionsOfOne(). No such read.");
      return null;
    }
    // Each name and each subject of theirs: one of each, for nearly everybody.
    const filed = this.filedAs(key);
    const found = new Map();
    for (let i = 0; i < Math.max(filed.names.length, filed.subjects.length);
      i += 1) {
      const some = authn.sessionsHeldUnder(filed.names[i] || '',
                                           filed.subjects[i] || '');
      if (some == null) {
        log.debug("Leaving Logout.sessionsOfOne(). Unread.");
        throw new Error('the sessions could not be read');
      }
      some.forEach((session) => { found.set(session.id, session); });
    }
    const mine = Array.from(found.values()).filter((session) => {
      const username = (session.user && session.user.username) || '';
      const sub = (session.user && session.user.sub) || '';
      return stats.holderKeyOf(username, sub) === key;
    });
    mine.sort((a, b) => { return (b.authTime || 0) - (a.authTime || 0); });
    log.debug("Leaving Logout.sessionsOfOne(). " + mine.length + ".");
    return new Map([[key, mine]]);
  }

  // ---------------------------------------------------------------------------
  // ONE READ OF THE BIG STORES FOR A WHOLE SET OF PEOPLE (#351, 2026-09-29).
  //
  // Every family is written for ONE identity — `collect(ctx)` — and three of
  // them read a store that grows with the whole service rather than with the
  // person: the sign-on sessions, the token and artifact register, and the
  // wallet credentials. Asked person by person, a directory delete of a
  // hundred people walked each of those two hundred times (once to read what
  // they held, once to end it), and a SCIM Bulk spent a minute doing it.
  //
  // So `heldIdsFor()` and `terminateEach()` build this index ONCE for every key
  // they are given, and the three readers below consult it: the same rule
  // (`holderKeyOf()`, `personKeyOf()`), grouped by key instead of compared
  // with one. It lives only for the synchronous call that built it — nothing
  // can be issued or signed in while it stands — and a key it was not built
  // for falls through to the unindexed read, so it can never answer "nothing"
  // for somebody it never looked at. One path: a single person's read is an
  // index of one.
  // ---------------------------------------------------------------------------
  private index: Loose | null = null;

  // The index entry for a key, or null when there is none for it.
  private indexed(key: string): Loose | null {
    const { log } = this.deps;
    log.debug("Entering Logout.indexed().");
    const index = this.index;
    log.debug("Leaving Logout.indexed().");
    return index && index.keys.has(key) ? index : null;
  }

  // Runs `fn` with the index built for `keys`, and takes it down after —
  // nested calls reuse the outer one when it covers them.
  private withIndex<T>(keys: string[], fn: () => T, oneByIndex?: boolean): T {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.withIndex(). " + keys.length + " key(s).");
    const wanted = keys.map((key) => { return String(key || ''); });
    if (this.index && wanted.every((key) => { return this.index.keys.has(key);
    })) {
      log.debug("Leaving Logout.withIndex(). The outer index covers it.");
      return fn();
    }
    const outer = this.index;
    this.index = {
      keys: new Set(wanted),
      // One person asking what they hold reads their sessions by index
      // (#774); a set, or a sign-out, walks.
      sessions: (oneByIndex && wanted.length === 1 &&
                 this.sessionsOfOne(wanted[0])) || this.sessionsByKey(wanted),
      holdings: stats.holdingsOf(wanted),
      wallet: this.walletRowsByKey(wanted),
      // #432: the GNAP grants and the OAuth grants, one walk each.
      gnap: this.deps.gnapRevocation.grantsByKey(wanted),
      oauthGrants: this.oauthGrantsByKey(wanted)
    };
    try {
      log.debug("Leaving Logout.withIndex(). Built.");
      return fn();
    } finally {
      this.index = outer;
    }
  }

  // What the `token` and `issued` families read: the person's token and
  // artifact records, from the index, or read once per context and kept on
  // it — both families ask, and each used to fold the whole register.
  private holdingsFor(ctx: Loose): Loose {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.holdingsFor().");
    const key = String((ctx && ctx.key) || '');
    const indexed = this.indexed(key);
    if (indexed) {
      log.debug("Leaving Logout.holdingsFor(). Indexed.");
      return indexed.holdings.get(key);
    }
    if (!ctx.holdings) {
      ctx.holdings = stats.holdingsOf([key]).get(key);
    }
    log.debug("Leaving Logout.holdingsFor().");
    return ctx.holdings;
  }

  // A person's subject, or '' where the directory does not say.
  private holderSubject(key: string): string {
    const { log } = this.deps;
    log.debug("Entering Logout.holderSubject().");
    let subject = '';
    try {
      subject = this.filedAs(key).subjects[0] || '';
    } catch (e) {
      log.debug("Caught in Logout.holderSubject(): " + ((e && e.message) || e));
    }
    log.debug("Leaving Logout.holderSubject().");
    return subject === key ? '' : subject;
  }

  // THE LIVE GNAP GRANTS A PERSON HOLDS (#432), from the index or read once
  // per context — the `gnap` family reads them twice, to list and to end.
  private gnapGrantsFor(ctx: Loose): Loose[] {
    const { log, gnapRevocation } = this.deps;
    log.debug("Entering Logout.gnapGrantsFor().");
    const key = String((ctx && ctx.key) || '');
    const indexed = this.indexed(key);
    if (indexed) {
      log.debug("Leaving Logout.gnapGrantsFor(). Indexed.");
      return (indexed.gnap.get(key) || []).filter((grant) => {
        return gnapRevocation.isLive(grant);
      });
    }
    log.debug("Leaving Logout.gnapGrantsFor().");
    return gnapRevocation.grantsHeldBy(key);
  }

  // THE OAUTH GRANTS (Grant Management) of every key asked, from one read of
  // the register, filed by the subject each grant was made for under the
  // rule every other row here uses (`holderKeyOf()`).
  private oauthGrantsByKey(keys: string[]): Map<string, Loose[]> {
    const { log, stats, grantManagement } = this.deps;
    log.debug("Entering Logout.oauthGrantsByKey().");
    const out = new Map();
    keys.forEach((key) => { out.set(String(key || ''), []); });
    grantManagement.list().forEach(function (row) {
      const sub = String(row.subject || '');
      const list = out.get(stats.holderKeyOf(
        helpers.nameForSubject(sub) || '', sub));
      if (list) list.push(row);
    });
    log.debug("Leaving Logout.oauthGrantsByKey().");
    return out;
  }

  // One person's OAuth grants, from the index or read once per context.
  private oauthGrantsFor(ctx: Loose): Loose[] {
    const { log } = this.deps;
    log.debug("Entering Logout.oauthGrantsFor().");
    const key = String((ctx && ctx.key) || '');
    const indexed = this.indexed(key);
    if (indexed) {
      log.debug("Leaving Logout.oauthGrantsFor(). Indexed.");
      return indexed.oauthGrants.get(key) || [];
    }
    if (!ctx.oauthGrants) {
      ctx.oauthGrants = this.oauthGrantsByKey([key]).get(key) || [];
    }
    log.debug("Leaving Logout.oauthGrantsFor().");
    return ctx.oauthGrants;
  }

  // ---------------------------------------------------------------------------
  // THE FAMILIES.
  //
  // One entry per kind of live thing this service holds, in the order a person
  // should read them: the session first, because everything else on the page
  // either hangs off it or was issued by it.
  //
  // `collect(ctx)` returns rows; `terminate(row, ctx)` ends one and returns `{
  // ok, message }`. `ctx` carries what both need and is built once per request:
  // the identity key, the sessions, and the base URL a notification is
  // addressed from.
  //
  // A family whose things CANNOT be ended has no `terminate` and returns rows
  // with `terminable: false`. That is not a stub to be filled in later — see
  // the header: those rows are the honest half of this page.
  // ---------------------------------------------------------------------------
  private buildFamilies() {
    const { log, authn, config, frontchannel, backchannel, krb5Principals,
      ldapServer, oauth2, saml2Sso, stats, vcOffers, vcVerifier,
      wsfed, federationSlo } = this.deps;
    log.debug("Entering Logout.buildFamilies().");
    log.debug("Leaving Logout.buildFamilies().");
    return [

      // -----------------------------------------------------------------------
      { id: 'session', endOrder: 90,
        label: 'Browser sign-on session',
        protocol: 'Authentication service',
        spec: 'Not a protocol. The session this service holds and the three ' +
              'browser protocols share.',
        what: 'The cookie from /authn/login. OAuth 2.0 / OIDC, ' +
              'WS-Federation, SAML 2.0 and the admin console all read THIS ' +
              'session, which is why signing out of one signs out of all of ' +
              'them — and why a row here takes the three lists below with it.',
        collect: (ctx) => {
          log.debug("Entering collect().");
          log.debug("Leaving collect().");
          return ctx.sessions.map((session) => {
            // Read through the `Session` concept (#1579); what rides on the
            // session is not part of it, and is asked of its owners.
            const view = authn.sessionView(session);
            const rides = [];
            const oidc = frontchannel.clientsOf(session).length;
            const realms = Object.keys(session.wsfedRealms || {}).length;
            const sps = Object.keys(session.saml2ServiceProviders || {}).length;
            if (oidc) rides.push(oidc + ' OIDC relying part' +
                                 (oidc === 1 ? 'y' : 'ies'));
            if (realms) rides.push(realms + ' WS-Federation realm' +
                                   (realms === 1 ? '' : 's'));
            if (sps) rides.push(sps + ' SAML 2.0 service provider' +
                                (sps === 1 ? '' : 's'));
            return this.row('session', 'sign-on session', view.id, {
              label: view.id,
              detail: 'signed in as ' + (view.username || '?') +
                      ' (' + ((view.methods || []).join(', ') ||
                              'no amr recorded') +
                      ', acr ' + (view.assuranceLevel || 'none') + ')' +
                      (rides.length ? '; carries ' + rides.join(', ') : '; ' +
                          'nothing signed into on it'),
              // The FIRST authentication, not the latest: see
              // authn.sessionStartedAt().
              startedAt: authn.sessionStartedAt(session),
              expiresAt: view.expires || 0,
              sessionId: view.id
            });
          });
        },
        terminate: (r, ctx) => {
          log.debug("Entering terminate().");
          // Through endSessionById(), never by deleting from the map: that
          // function is where the RFC 9700 section 2.2.2 refresh revocation and
          // the one `session.end` audit row live, and a delete here would be a
          // sign-out that revoked nothing and logged nothing while looking
          // identical.
          //
          // **THE `via` IS THE CALLER'S OWN WORDS, AND WHO ENDED IT IS
          // STATED BESIDE THEM.** `ctx.by` was a constant until 2026-09-04,
          // so every door produced one sentence and — while `dropSession()`
          // read CAEP's `initiating_entity` out of that sentence — every
          // revocation claimed the person had signed themselves out. Reading
          // the entity out of the words then got the console's own Sign out
          // button wrong the other way, so since #242 (2026-09-26) the caller
          // STATES it (`ctx.initiatingEntity`) and the words only reach
          // `reason_admin` and the audit row.
          const ended = authn.endSessionById(r.handle,
            ctx.by || 'the protocol-independent logout',
            ctx.initiatingEntity);
          log.debug("Leaving terminate().");
          return ended
            ? { ok: true,
                message: 'the sign-on session ' + r.handle + ' was ended' }
            : { ok: false, message:
                Sentence.say('refusals.logout.row.noSession',
                             { handle: String(r.handle) }) };
        } },

      // -----------------------------------------------------------------------
      { id: 'oidc-rp', endOrder: 10,
        label: 'OpenID Connect relying parties',
        protocol: 'OAuth 2.0 / OIDC',
        spec: 'OpenID Connect Front-Channel Logout 1.0 and Back-Channel ' +
              'Logout 1.0',
        what: 'The clients this session was issued an authorization ' +
              'response for. Ending one sends that relying party a ' +
              'front-channel notification at its registered ' +
              'frontchannel_logout_uri, POSTs a signed Logout Token to its ' +
              'registered backchannel_logout_uri, and forgets it here; the ' +
              'tokens it already holds are a separate row, because a ' +
              'notified relying party that kept a live refresh token is not ' +
              'signed out.',
        collect: (ctx) => {
          log.debug("Entering oidc-rp.collect().");
          const rows = [];
          ctx.sessions.forEach((session) => {
            frontchannel.notificationsFor(session, ctx.issuer)
                        .forEach((note) => {
              rows.push(this.row('oidc-rp', 'relying party',
                            session.id + '|' + note.clientId, {
                label: note.clientId,
                detail: note.url
                  ? 'will be notified at ' + note.uri +
                    (note.sessionRequired ? ' with iss and sid' : ' without ' +
                        'iss or sid, as registered')
                  : note.why,
                sessionId: session.id,
                // Still terminable with no URI: forgetting it here is real, and
                // the row's detail says the notification is the half that
                // cannot happen.
                terminable: true
              }));
            });
          });
          log.debug("Leaving oidc-rp.collect().");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering oidc-rp.terminate().");
          const parts = String(r.handle).split('|');
          const session = authn.sessionById(parts[0]);
          const clientId = parts.slice(1).join('|');
          if (!session) {
            log.debug("Leaving oidc-rp.terminate().");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.rpSessionEnded') };
          }
          // The notification is built BEFORE the client is forgotten, because
          // the list it is built from is the thing about to be removed.
          const note = frontchannel.notificationsFor(session, ctx.issuer)
                                   .filter((one) => {
            return one.clientId === clientId;
          })[0];
          if (note) ctx.notifications.push(note);
          // THE BACK-CHANNEL HALF (2026-09-17, #36 follow-up), and it depends
          // on whether the SESSION is ending in this act too.
          //
          //   * It is (a global logout, or the session's own row ticked): the
          //     client is LEFT on the session and nothing is sent from here.
          //     `dropSession()` sends for every client still on the session
          //     it ends, through the session-end claim, so the session's end
          //     is told once for the cluster — and a client forgotten here
          //     first would have been told outside that claim.
          //   * It is not (the session stays): planned before the client is
          //     forgotten, because the list it is planned from is the thing
          //     about to be removed, and sent from here. The row's id is
          //     derived from the session and the client, and each attempt is
          //     claimed, so a second request forgetting the same client — on
          //     this node or another — queues and sends nothing more.
          if (ctx.endingSessions[session.id]) {
            log.debug("Leaving oidc-rp.terminate(). The session ends in " +
                      "this act and tells the client itself.");
            return { ok: true,
                     message: clientId + ' on session ' + session.id +
                              (note && note.url
                                ? ' is notified at ' + note.uri
                                : ' has nowhere to be notified in a browser') +
                              ', and is sent a back-channel Logout Token by ' +
                              'the end of the session itself' };
          }
          const told = backchannel.plan(session, {
            via: ctx.by || 'the protocol-independent logout',
            clients: [clientId], issuer: ctx.issuer, trigger: 'forget' });
          backchannel.dispatch(told);
          if (session.oidcClients) {
            delete session.oidcClients[clientId];
            authn.noteSessionChanged(session);
          }
          log.debug("Leaving oidc-rp.terminate().");
          return { ok: true,
                   message: clientId + ' was forgotten on session ' +
                            session.id + (note && note.url ?
                                          ' and notified at ' + note.uri
                                              : ' (there was nowhere to ' +
                                                'notify it)') +
                            (told.length ? '; a back-channel Logout Token ' +
                                           'was queued for ' + told[0].uri
                                         : '') };
        } },

      // -----------------------------------------------------------------------
      { id: 'wsfed-rp', endOrder: 11,
        label: 'WS-Federation relying parties',
        protocol: 'WS-Federation',
        spec: 'WS-Federation 1.2 section 13.2.4',
        what: 'The realms this session signed into. Ending one sends that ' +
              'realm a wsignoutcleanup1.0 request — the same one ' +
              'wsignout1.0 sends, built by the same function in wsfed.js — ' +
              'as a one-pixel image, with the URL printed beside it so a ' +
              'failed ping can be seen rather than guessed at.',
        collect: (ctx) => {
          log.debug("Entering wsfed-rp.collect().");
          const rows = [];
          ctx.sessions.forEach((session) => {
            // A realm can declare several addresses (#747), each a row.
            wsfed.cleanupTargetsFor(session).forEach((target, at) => {
              rows.push(this.row('wsfed-rp', 'realm', session.id + '|' +
                                 target.realm + (at ? '|' + at : ''), {
                label: target.realm,
                detail: target.url ? 'cleanup goes to ' + target.url
                                   : 'this realm supplied no wreply, so ' +
                                     'there is nowhere to send a cleanup ' +
                                     'request',
                sessionId: session.id
              }));
            });
          });
          log.debug("Leaving wsfed-rp.collect().");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering wsfed-rp.terminate().");
          const parts = String(r.handle).split('|');
          const session = authn.sessionById(parts[0]);
          if (!session) {
            log.debug("Leaving wsfed-rp.terminate().");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.realmSessionEnded') };
          }
          // WHICH REALM THE HANDLE NAMES (2026-11-15). `collect()` gives a
          // realm's first address `<sid>|<realm>` and each later one
          // `<sid>|<realm>|<n>` (#747), so everything after the session id
          // is the realm only on the first row. Until this, a later row read
          // its realm as `<realm>|1`: it matched nothing, sent no cleanup,
          // deleted a key that was never there and still said the realm was
          // forgotten. The realm is whatever follows the id when the session
          // holds that name (a realm may itself carry a `|`), and otherwise
          // that less a trailing row index.
          const held = session.wsfedRealms || {};
          const named = parts.slice(1).join('|');
          const realm = (Object.prototype.hasOwnProperty.call(held, named) ||
                         parts.length < 3 ||
                         !/^\d+$/.test(parts[parts.length - 1])) ?
                        named : parts.slice(1, -1).join('|');
          if (!Object.prototype.hasOwnProperty.call(held, realm)) {
            // A sibling row of the same realm ended it first, and sent the
            // cleanup to every one of its addresses as it did so (below).
            log.debug("Leaving wsfed-rp.terminate().");
            return { ok: true,
                     message: realm + ' was already forgotten on session ' +
                              session.id + ', with a cleanup request to ' +
                              'each of its addresses' };
          }
          // EVERY ADDRESS THE REALM DECLARED IS TOLD (2026-11-15). The rows
          // of one realm are one sign-in: the session holds the realm once,
          // and its addresses are where the one relying party wants its
          // cleanup (`wsfedSignOutUri`, every value). So whichever row of the
          // realm is ended first sends a cleanup to all of them and forgets
          // the realm. Until this, only the first address was ever sent one,
          // because the lookup took the first match and the realm was gone by
          // the time a later row looked. The list is read before the delete,
          // which empties it.
          const targets = wsfed.cleanupTargetsFor(session).filter((one) => {
            return one.realm === realm;
          });
          const target = targets[0];
          targets.forEach((one) => { ctx.cleanups.push(one); });
          // AND THE STORE IS TOLD (2026-11-15, found by #444's D12): the
          // delete edits an object the session store holds and does not
          // journal, so without this the realm stayed on the session in the
          // store — on another node, and after a restart — as the
          // `oidc-rp` row's delete above has always told it.
          // `authn.noteSessionChanged()` carries the argument.
          if (session.wsfedRealms) {
            delete session.wsfedRealms[realm];
            authn.noteSessionChanged(session);
          }
          log.debug("Leaving wsfed-rp.terminate().");
          return { ok: true,
                   message: realm + ' was forgotten on session ' + session.id +
                            (target && target.url ?
                             (targets.length > 1 ?
                              ' and a cleanup request was sent to each of ' +
                              'its ' + targets.length + ' addresses' :
                              ' and a cleanup request was sent')
                                                  : ' (there was nowhere to ' +
                                                    'send a cleanup request' +
                                                    ')') };
        } },

      // -----------------------------------------------------------------------
      { id: 'saml2-sp', endOrder: 12,
        label: 'SAML 2.0 service providers',
        protocol: 'SAML 2.0',
        spec: 'saml-profiles-2.0-os section 4.4, Single Logout',
        what: 'The service providers this session signed into, each with a ' +
              'signed LogoutRequest built for it. They are LINKS and not an ' +
              'automatic fan-out, which is /saml2/slo\'s own decision ' +
              'reused rather than reconsidered: a WS-Federation cleanup is ' +
              'an idempotent GET that works as an image, and a ' +
              'LogoutRequest is a signed message a service provider ' +
              'ANSWERS. Firing those into hidden frames would claim a ' +
              'federation-wide logout this service cannot observe.',
        collect: (ctx) => {
          log.debug("Entering saml2-sp.collect().");
          const rows = [];
          ctx.sessions.forEach((session) => {
            // THE ADDRESSES ONLY (#1955 P8 follow-up): a row says whether a
            // LogoutRequest has somewhere to go, which needs nothing signed,
            // so listing a session signs nothing with a realm key.
            saml2Sso.logoutAddressesFor(session).forEach((target) => {
              rows.push(this.row('saml2-sp', 'service provider',
                            session.id + '|' + target.entityId, {
                label: target.entityId,
                detail: target.destination ? 'a LogoutRequest is ready for ' +
                    target.from
                                   : 'no SingleLogoutService is known for ' +
                                     'it, so there is nowhere to send a ' +
                                     'LogoutRequest',
                sessionId: session.id
              }));
            });
          });
          log.debug("Leaving saml2-sp.collect().");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering saml2-sp.terminate().");
          const parts = String(r.handle).split('|');
          const session = authn.sessionById(parts[0]);
          const entityId = parts.slice(1).join('|');
          if (!session) {
            log.debug("Leaving saml2-sp.terminate().");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.spSessionEnded') };
          }
          // SIGNED AHEAD, off the event loop, where the door could wait and
          // the realm's keys are in the HSM (#1955 P8 follow-up,
          // `signedAhead()`); built here otherwise, as before.
          // With the realm's keys in the HSM and nothing signed ahead — a
          // sign-out no browser follows (an administrator's, a policy's, a
          // partner's back channel), or a signature that failed — no
          // LogoutRequest is offered: it would be a signature on the event
          // loop, refused (STS-KEYS-0209) or blocking it.
          const ahead = this.saml2Ahead &&
                        this.saml2Ahead.get(String(session.id));
          const unsigned = !ahead && helpers.keysInHsm();
          const target = unsigned ? null
            : (ahead || saml2Sso.logoutTargetsFor(session))
              .filter((one) => {
                return one.entityId === entityId;
              })[0];
          if (target) {
            ctx.logoutRequests.push(target);
          }
          // And the store is told, as for `wsfed-rp` above (2026-11-15).
          if (session.saml2ServiceProviders) {
            delete session.saml2ServiceProviders[entityId];
            authn.noteSessionChanged(session);
          }
          log.debug("Leaving saml2-sp.terminate().");
          return { ok: true,
                   message: entityId + ' was forgotten on session ' +
                            session.id + (target && target.url
                              ? '; the LogoutRequest for it is on the page ' +
                                'and has to be sent by following the link'
                              : ' (there is nowhere to send a ' +
                                  'LogoutRequest)') };
        } },

      // -----------------------------------------------------------------------
      // THE FEDERATION PARTNER A SESSION WAS SIGNED IN THROUGH (#167). The
      // other lists above are parties this service signed somebody in TO;
      // this is the one party that signed them in HERE, and ending the
      // session here leaves theirs live unless it is told. `endOrder` 13:
      // with the federated lists and before the session, whose
      // `fedPartnerSession` it reads. Terminable only where there is a
      // BROWSER — the person's own /logout — because telling the partner is
      // a redirect or a form that browser follows; /admin/logout and the
      // API list it and say so. And it is never selected when the PARTNER
      // ended the session (endPartnerSession()), which would bounce its own
      // sign-out back at it.
      { id: 'federation-partner', endOrder: 13,
        label: 'Federation partners',
        protocol: 'Federation',
        spec: 'saml-profiles-2.0-os section 4.4.3; OpenID Connect ' +
              'RP-Initiated Logout 1.0; WS-Federation 1.2 section 13.2.4',
        what: 'The foreign identity provider this session was signed in ' +
              'THROUGH. Ending it offers the partner\'s own sign-out — a ' +
              'signed LogoutRequest, an RP-Initiated Logout redirect with ' +
              'the partner\'s ID Token as id_token_hint, or wsignout1.0 — ' +
              'as a link or a form on the page, because it is the ' +
              'person\'s browser that goes there. SAML 1.1 and OAuth 2.0 ' +
              'define no sign-out, so a partner of either is never told.',
        collect: (ctx) => {
          log.debug("Entering federation-partner.collect().");
          const rows = [];
          ctx.sessions.forEach((session) => {
            const held = session.fedPartnerSession;
            if (!held || !held.relationship) {
              return;
            }
            const can = federationSlo.canTellPartner(held);
            const why = !can.ok ? 'the partner cannot be told: ' + can.why
              : (ctx.browser ? '' : 'the partner is told only from the ' +
                 'person\'s own sign-out (/logout), because it is their ' +
                 'browser that goes there');
            rows.push(this.row('federation-partner', 'federation partner',
                               session.id + '|' + held.relationship, {
              label: held.relationship,
              detail: 'signed in through ' + held.relationship + ' (' +
                      (held.protocol || '?') + ')' +
                      (why ? '; ' + why : '; the partner will be offered ' +
                                          'its own sign-out'),
              sessionId: session.id,
              terminable: !why,
              why: why
            }));
          });
          log.debug("Leaving federation-partner.collect().");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering federation-partner.terminate().");
          const parts = String(r.handle).split('|');
          const session = authn.sessionById(parts[0]);
          if (!session) {
            log.debug("Leaving federation-partner.terminate().");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.partnerSessionEnded') };
          }
          // Signed ahead, off the event loop, where the realm's keys are in
          // the HSM (#1955 P8 follow-up, `signedAhead()`).
          const aheadP = this.partnerAhead &&
                         this.partnerAhead.get(String(session.id));
          // Nothing signed ahead with the realm's keys in the HSM: the
          // partner is not told, rather than signed for on the event loop
          // (as for `saml2-sp` above).
          if (!aheadP && helpers.keysInHsm()) {
            log.debug("Leaving federation-partner.terminate(). Not signed " +
                      "ahead.");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.partnerHsm') };
          }
          const built = aheadP ||
                        federationSlo.partnerLogoutFor(session, ctx.base);
          if (!built.ok) {
            log.debug("Leaving federation-partner.terminate(). " + built.why);
            return { ok: false, message:
                Sentence.say('refusals.logout.row.partnerCannotBeTold',
                             { why: String(built.why) }) };
          }
          ctx.partnerLogouts.push(built.target);
          log.debug("Leaving federation-partner.terminate().");
          return { ok: true,
                   message: 'the sign-out at ' + built.target.label + ' is ' +
                            'on the page: ' + built.target.what };
        } },

      // -----------------------------------------------------------------------
      // THE OAUTH GRANTS A CLIENT WAS HANDED A grant_id FOR (#432). Grant
      // Management's register (#142) outlives the tokens in it: a grant whose
      // tokens a sign-out revoked was still CURRENT, and a client could name
      // it in its next authorization request to merge onto. Ending one is
      // the client's own DELETE performed for the person — the grant leaves
      // the register and every token recorded under it is revoked. `endOrder`
      // 19, just ahead of the tokens, so the token family finds them already
      // revoked rather than revoking them a second way.
      { id: 'oauth-grant', endOrder: 19,
        label: 'OAuth grants (Grant Management)',
        protocol: 'OAuth 2.0 / OIDC',
        spec: 'Grant Management for OAuth 2.0 (the revocation a client\'s ' +
              'DELETE performs)',
        what: 'The grants a client was handed a grant_id for. A grant ' +
              'outlives the tokens issued under it — a client can name it ' +
              'in its next authorization request — so a sign-out that ' +
              'revoked the tokens and left the grant would have left the ' +
              'thing a client renews from. Ending one removes it from the ' +
              'register and revokes every token recorded under it.',
        collect: (ctx) => {
          log.debug("Entering oauth-grant.collect().");
          const rows = this.oauthGrantsFor(ctx).map((row) => {
            const scopes = (row.scopes || []).map(function (one) {
              return String((one && one.scope) || '');
            }).filter(Boolean).join(' ');
            return this.row('oauth-grant', 'grant', String(row.grantId), {
              label: String(row.clientId || ''),
              detail: 'grant ' + String(row.grantId).slice(0, 8) + '…' +
                      (scopes ? ', scope ' + scopes : '') + ', ' +
                      (row.tokens || 0) + ' token(s) recorded under it',
              startedAt: (Number(row.created_at) || 0) * 1000,
              expiresAt: (Number(row.expires_at) || 0) * 1000
            });
          });
          log.debug("Leaving oauth-grant.collect(). " + rows.length);
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering oauth-grant.terminate().");
          // Re-resolved, never trusted from the form: the grant must still be
          // this person's.
          const held = this.oauthGrantsFor(ctx).filter((row) => {
            return String(row.grantId) === r.handle;
          })[0];
          if (!held) {
            log.debug("Leaving oauth-grant.terminate(). Gone.");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.grantGone') };
          }
          const done = grantManagement.revoke(r.handle, ctx.key,
            ctx.by || 'a sign-out', ctx.initiatingEntity || 'admin');
          if (ctx.oauthGrants) {
            ctx.oauthGrants = ctx.oauthGrants.filter((row) => {
              return String(row.grantId) !== r.handle;
            });
          }
          log.debug("Leaving oauth-grant.terminate().");
          return done && done.ok
            ? { ok: true, message: 'the grant of ' + done.clientId + ' was ' +
                'revoked, and ' + done.revoked + ' token(s) with it' }
            : { ok: false, message:
                Sentence.say('refusals.logout.row.grantRevoked') };
        } },

      // -----------------------------------------------------------------------
      { id: 'token', endOrder: 20,
        label: 'Tokens',
        protocol: 'OAuth 2.0 / OIDC',
        spec: 'RFC 7009 for the revocation; RFC 9700 section 2.2.2 for why a ' +
              'sign-out is one of the moments to perform it',
        what: 'Every access token, refresh token and ID Token this service ' +
              'still holds a record of for this identity and has not ' +
              'already revoked. Ending one adds its jti to the ONE ' +
              'revocation set — the same set /oauth2/revoke and the console ' +
              'write to — so /oauth2/introspect reports it inactive on the ' +
              'next call. A token this registry has forgotten to its cap ' +
              'cannot be listed and is the reason a global logout is not a ' +
              'promise about tokens issued long ago.',
        collect: (ctx) => {
          log.debug("Entering token.collect().");
          const detail = this.holdingsFor(ctx);
          if (!detail) {
            log.debug("Leaving token.collect().");
            return [];
          }
          log.debug("Leaving token.collect().");
          // Each register row read through the `IssuedToken` concept (#1579).
          return detail.tokens.map((record) => {
            return DomainClasses.IssuedToken.fromRecord(record);
          }).filter((token) => {
            // Only what can still be presented AND can still be acted on. A
            // revoked one is already ended, an expired one ended itself, and
            // one with no jti cannot be revoked at all — which the registry
            // already records as `revocable: false` rather than leaving to be
            // inferred.
            return token.revocable && token.state !== 'revoked' &&
                   token.state !== 'expired';
          }).map((token) => {
            return this.row('token', token.kind, token.id, {
              label: token.kind + ' ' + token.id,
              detail: 'for ' + (token.clientId || 'no client') +
                      (token.scope ? ', scope ' + token.scope : '') +
                      (token.dpopThumbprint ? ', DPoP-bound' : '') +
                      (token.sessionId ? ', issued on session ' +
                       token.sessionId
                                       : ', issued with no browser session'),
              startedAt: token.issuedAt || 0,
              expiresAt: (token.expires || 0) * 1000,
              sessionId: token.sessionId || ''
            });
          });
        },
        terminate: (r, ctx) => {
          log.debug("Entering terminate().");
          const first = stats.revoke(r.handle, 'a protocol-independent ' +
                                               'logout at /logout',
            ctx && ctx.initiatingEntity
              ? { initiatingEntity: ctx.initiatingEntity } : undefined);
          log.debug("Leaving terminate().");
          return { ok: true,
                   message: first ? 'the token with jti ' + r.handle +
                       ' is revoked'
                                  : 'the token with jti ' + r.handle + ' was ' +
                                      'already revoked' };
        } },

      // -----------------------------------------------------------------------
      { id: 'code', endOrder: 21,
        label: 'Authorization codes',
        protocol: 'OAuth 2.0 / OIDC',
        spec: 'RFC 6749 section 4.1.2',
        what: 'Codes issued to a client and not yet redeemed. For their ' +
              'five minutes each one is a live credential that mints a ' +
              'whole token set, so a sign-out that revoked the tokens and ' +
              'left these behind would have left the thing that makes more ' +
              'of them. They are shown by a HANDLE and never by their ' +
              'value: a code on a web page is a code in a browser history.',
        collect: (ctx) => {
          log.debug("Entering collect().");
          log.debug("Leaving collect().");
          return oauth2.outstandingCodesFor(ctx.key).map((code) => {
            return this.row('code', 'authorization code',
                            this.handleFor(code.code), {
              label: 'a code for ' + (code.clientId || 'no client'),
              detail: 'redirect_uri ' + (code.redirectUri || '(none)') +
                      (code.scope ? ', scope ' + code.scope : ''),
              startedAt: code.issuedAt || 0,
              expiresAt: code.expiresAt || 0,
              sessionId: code.sessionId || '',
              // Kept so terminate() can find it again without a map of handles,
              // and deliberately NOT part of `id`, which is what reaches a
              // form.
              secret: code.code
            });
          });
        },
        terminate: (r, ctx) => {
          log.debug("Entering code.terminate().");
          // The handle is re-resolved against the CURRENT codes rather than
          // trusted from the form: five minutes may have passed, and a handle
          // that no longer names anything must end nothing rather than
          // something else.
          const match = oauth2.outstandingCodesFor(ctx.key).filter((code) => {
            return this.handleFor(code.code) === r.handle;
          })[0];
          if (!match) {
            log.debug("Leaving code.terminate().");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.codeRedeemed') };
          }
          oauth2.dropCode(match.code);
          log.debug("Leaving code.terminate().");
          return { ok: true,
                   message: 'an authorization code for ' +
                                      (match.clientId || 'no ' +
              'client') +
                                      ' was discarded and can no longer be ' +
                                      'redeemed' };
        } },

      // -----------------------------------------------------------------------
      { id: 'vci-code', endOrder: 22,
        label: 'Credential Offer pre-authorized codes',
        protocol: 'OpenID4VCI',
        spec: 'OpenID for Verifiable Credential Issuance 1.0 section 4.1.1',
        what: 'Pre-authorized codes from a Credential Offer made for this ' +
              'person. Each is redeemable once at the token endpoint for an ' +
              'access token that issues a credential, so it is a live ' +
              'credential in the same sense an authorization code is, and ' +
              'it is shown by a handle for the same reason.',
        collect: (ctx) => {
          log.debug("Entering vci-code.collect().");
          const rows = [];
          const at = Date.now();
          // The store is keyed by the code's DIGEST since #614, and holds no
          // code: the handle is drawn from the digest, and the row's
          // `secret` — which never leaves this module — is the digest that
          // terminate() deletes by.
          vcOffers.preAuthorizedCodes.forEachDigest((record, code) => {
            const username = (record.user && record.user.username) || '';
            if (stats.holderKeyOf(username, record.user && record.user.sub) !==
                ctx.key) return;
            if (record.expires && record.expires < at) return;
            rows.push(this.row('vci-code', 'pre-authorized code',
                               this.handleFor(code), {
              label: 'a pre-authorized code for ' +
                     (record.configurationIds || []).join(', ') ||
                         'a credential',
              detail: (record.txCodeDigest ?
                       'a transaction code is required with it' :
                       'no ' +
                  'transaction code') +
                      (record.deferred ? '; the credential is issued deferred' :
                       ''),
              expiresAt: record.expires || 0,
              secret: code
            }));
          });
          log.debug("Leaving vci-code.collect().");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering vci-code.terminate().");
          let found = '';
          vcOffers.preAuthorizedCodes.forEachDigest((record, code) => {
            const username = (record.user && record.user.username) || '';
            if (stats.holderKeyOf(username, record.user && record.user.sub) !==
                ctx.key) return;
            if (this.handleFor(code) === r.handle) found = code;
          });
          if (!found) {
            log.debug("Leaving vci-code.terminate().");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.preAuthorizedRedeemed') };
          }
          vcOffers.preAuthorizedCodes.deleteDigest(found);
          log.debug("Leaving vci-code.terminate().");
          return { ok: true, message: 'a pre-authorized code was discarded; ' +
                                      'the Credential Offer it came from ' +
                                      'can no longer be redeemed' };
        } },

      // -----------------------------------------------------------------------
      // A WALLET SIGN-IN NOBODY HAS COLLECTED YET (2026-09-17, #38). This
      // file said OpenID4VP transactions carry no user, and for the bar door
      // they still do not. A sign-in's transaction does, from the moment the
      // wallet's presentation is accepted until the browser that started it
      // comes back for the session — a window of one poll, and a session
      // that would begin after a sign-out that could not see it.
      { id: 'wallet-signin', endOrder: 25,
        label: 'Wallet sign-ins not yet collected',
        protocol: 'OpenID4VP',
        spec: 'OpenID for Verifiable Presentations 1.0 section 8.2',
        what: 'A wallet has presented a credential for this person to sign ' +
              'a browser in, and that browser has not yet come back for ' +
              'the session. Ending it means the browser is told a sign-out ' +
              'withdrew it and nobody is signed in.',
        collect: (ctx) => {
          log.debug("Entering wallet-signin.collect().");
          const rows = vcVerifier.signInsAwaitingCollection()
            .filter((one) => {
              return stats.holderKeyOf(one.username, one.subject) === ctx.key;
            }).map((one) => {
              return this.row('wallet-signin', 'wallet sign-in',
                              this.handleFor(one.state), {
                label: 'a wallet sign-in waiting for its browser',
                detail: 'presentation accepted ' + (one.decidedAt || ''),
                expiresAt: one.expires || 0,
                secret: one.state
              });
            });
          log.debug("Leaving wallet-signin.collect().");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering wallet-signin.terminate().");
          const match = vcVerifier.signInsAwaitingCollection()
            .filter((one) => {
              return stats.holderKeyOf(one.username, one.subject) ===
                ctx.key && this.handleFor(one.state) === r.handle;
            })[0];
          if (!match || !vcVerifier.withdrawSignIn(match.state,
                                                   'a sign-out')) {
            log.debug("Leaving wallet-signin.terminate(). Nothing left.");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.walletSignInCollected') };
          }
          log.debug("Leaving wallet-signin.terminate().");
          return { ok: true, message: 'a wallet sign-in was withdrawn before ' +
                                      'its browser collected it' };
        } },

      // -----------------------------------------------------------------------
      // THE WALLET CREDENTIALS THAT CAN SIGN THIS PERSON IN (#38's follow-ups).
      //
      // A credential in a wallet is not a session, and nothing here can take
      // it back — the `issued` family below lists it as issued and beyond
      // recall. But THIS SERVICE is the only party a wallet signs in to with
      // it, so here the mark is not only a statement: ending a row stops
      // every credential on it signing anybody in at `/authn/wallet`
      // (`vc_issued.ts`'s `disown()`), and sets each one's status-list bit so
      // a verifier elsewhere learns it too.
      //
      // **AN ADMINISTRATOR'S GLOBAL SIGN-OUT ENDS THEM, AND SO DOES TICKING
      // THE ROW. THE PERSON'S OWN GLOBAL LOGOUT AT /logout DOES NOT, AND
      // NEITHER DOES AN ORDINARY ONE.** This family is reached from
      // `/logout`, `/admin/logout` and `/admin-api/logout`. The person's own
      // global act — the Global logout button, and a POST with nothing
      // selected, which the page says is the same act — passes
      // `spareCredentials` and leaves these rows alone, and the `Credential (`
      // rows of `issued` with them: the credential stays valid, and so does
      // the DID it is bound to. Ticking the row still ends it. An
      // administrator's global sign-out, an account disable, a risk lockout
      // and a cell's revoke-subject call `terminate()` with an empty
      // selection and without that flag, and still disown. The per-session
      // sign-outs — `/oauth2/logout`, SAML Single Logout, `wsignout1.0`, the
      // console's and the portal's Sign out — go through `authn.dropSession()`
      // and never here, so a person who signs out of one application signs
      // back in with the wallet they hold.
      //
      // `endOrder` 26: a credential, with the other credentials, and before
      // the session, on which nothing here depends.
      { id: 'wallet-credential', endOrder: 26,
        label: 'Wallet credentials that can sign this person in',
        protocol: 'OpenID4VP',
        spec: 'draft-ietf-oauth-status-list (the bit a disown sets); ' +
              'W3C Bitstring Status List',
        what: 'Verifiable credentials this realm issued for this person, ' +
              'which their wallet can present at /authn/wallet to sign in. ' +
              'Ending one DISOWNS it: every credential issued to that ' +
              'wallet key for this person up to now stops signing anybody ' +
              'in here, and its status list entry is set INVALID so other ' +
              'verifiers can learn it. The credential itself stays in the ' +
              'wallet and still verifies; a credential issued after the ' +
              'sign-out, on a fresh sign-in, signs in again.',
        collect: (ctx) => {
          log.debug("Entering wallet-credential.collect().");
          const rows = [];
          const seen = {};
          this.walletRowsFor(ctx.key).forEach((row) => {
            const handle = this.handleFor('wallet-credential|' + row.key);
            if (seen[handle]) {
              return;
            }
            seen[handle] = true;
            rows.push(this.row('wallet-credential', 'wallet credential',
                               handle, {
              label: row.format + ' credential' +
                     (row.credentials.length > 1 ?
                       's (' + row.credentials.length + ')' : ''),
              detail: 'bound to key ' + String(row.jkt).slice(0, 12) +
                      '…, issued ' + new Date(row.issuedAt).toISOString(),
              startedAt: row.issuedAt || 0,
              expiresAt: row.expiresAt || 0,
              secret: row.key,
              why: 'ending this stops it signing anybody in at ' +
                   '/authn/wallet and sets its status INVALID. The ' +
                   'credential stays in the wallet.'
            }));
          });
          log.debug("Leaving wallet-credential.collect(). " + rows.length +
                    ".");
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering wallet-credential.terminate().");
          const match = this.walletRowsFor(ctx.key).filter((row) => {
              return this.handleFor('wallet-credential|' + row.key) ===
                r.handle;
            })[0];
          if (!match || !vcIssued.disown(match.key, ctx.by ||
                                         'a global sign-out')) {
            log.debug("Leaving wallet-credential.terminate(). Gone.");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.walletCredentialDisowned') };
          }
          log.debug("Leaving wallet-credential.terminate().");
          return { ok: true, message: 'a wallet credential was disowned: it ' +
                                      'no longer signs anybody in here, and ' +
                                      'its status is INVALID' };
        } },

      // -----------------------------------------------------------------------
      // GNAP GRANTS (#432) — `logout/` never named GNAP, so a global sign-out
      // and an account disable left every grant and token a person approved
      // live (#432's gap 3). A grant is a DELEGATED SESSION between a client
      // instance and the person who approved it (`gnap/gnap_signals.ts`), so
      // ending one is the client's own section 5.4 revocation performed for
      // the person (`gnap_revocation.ts`'s `endGrant()`): its tokens revoked,
      // the grant finalized, CAEP `session-revoked` about the grant.
      //
      // **A GRANT TIED TO A SESSION THIS ACT ENDS ENDS WITH IT**
      // (`endsWithSession`): a selective sign-out of one session — a Revoke on
      // `/admin/sessions`, a federation partner's sign-out (#167) — takes the
      // grants approved on that session too, ticked or not. An ordinary
      // sign-out (`/oauth2/logout`, SAML Single Logout, `wsignout1.0`) goes
      // through `authn.dropSession()` and never here, so a person signing out
      // of one application keeps the grants they gave others — the
      // wallet-credential family's rule, for its reason: the grant was given
      // to outlive the browser, and only a sign-out of EVERYTHING is a
      // statement about it. A session merely expiring ends nothing here.
      //
      // `endOrder` 27, with the credentials and before the session.
      { id: 'gnap', endOrder: 27, endsWithSession: true,
        label: 'GNAP grants',
        protocol: 'GNAP',
        spec: 'RFC 9635 section 5.4 (the revocation, performed for the ' +
              'person); RFC 9767 for what a resource server sees after',
        what: 'Grants this person approved to a GNAP client instance, and ' +
              'the access tokens issued under them. Ending one revokes ' +
              'every token the grant issued and finalizes the grant, as the ' +
              'client\'s own revocation does: introspection answers ' +
              'inactive from then, a continuation is refused, and CAEP ' +
              'session-revoked names the grant to any receiver that ' +
              'subscribed. A grant approved on a session this sign-out ends ' +
              'ends with it.',
        collect: (ctx) => {
          log.debug("Entering gnap.collect().");
          const rows = this.gnapGrantsFor(ctx).map((grant) => {
            const live = this.deps.gnapRevocation.liveTokensOf(grant);
            const session = grant.ro && grant.ro.sessionId
              ? String(grant.ro.sessionId) : '';
            return this.row('gnap', 'grant', String(grant.id), {
              label: String((grant.client && grant.client.identifier) || ''),
              detail: grant.state + ', ' + live.length + ' live access ' +
                      'token(s)' + (session ? ', approved on session ' +
                        session : (grant.derivedFrom ? ', derived by a ' +
                          'resource server' : ', approved with no browser ' +
                            'session')),
              startedAt: (Number(grant.createdAt) || 0) * 1000,
              expiresAt: 0,
              sessionId: session
            });
          });
          log.debug("Leaving gnap.collect(). " + rows.length);
          return rows;
        },
        terminate: (r, ctx) => {
          log.debug("Entering gnap.terminate().");
          const grant = this.gnapGrantsFor(ctx).filter((one) => {
            return String(one.id) === r.handle;
          })[0];
          if (!grant) {
            log.debug("Leaving gnap.terminate(). Gone.");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.gnapGrantGone') };
          }
          const tokens = (grant.tokens || []).length;
          const ended = this.deps.gnapRevocation.endGrant(grant, {
            why: 'ended by ' + (ctx.by || 'a protocol-independent sign-out'),
            actor: ctx.key, via: ctx.by || 'the /logout endpoint',
            initiatingEntity: ctx.initiatingEntity || '' });
          log.debug("Leaving gnap.terminate().");
          return ended
            ? { ok: true, message: 'the GNAP grant ' + grant.id + ' of ' +
                grant.client.identifier + ' is finalized and its ' + tokens +
                ' token(s) are revoked' }
            : { ok: false, message:
                Sentence.say('refusals.logout.row.gnapGrantFinalized') };
        } },

      // -----------------------------------------------------------------------
      // UMA 2.0'S PERSISTED CLAIMS TOKENS (#1168, #1193): what a client keeps
      // so a person need not be asked for the same claims again. A sign-out
      // of EVERYTHING ends them (the design's decision 7), for the GNAP
      // grants' reason; an ordinary sign-out of one application does not.
      // The RPTs themselves are access tokens, and end with the access-token
      // families. Required LAZILY: the UMA family is 23d-ii.
      // `endOrder` 27, with the credentials and before the session.
      { id: 'uma', endOrder: 27, endsWithSession: true,
        label: 'UMA persisted claims tokens',
        protocol: 'UMA 2.0',
        spec: 'UMA 2.0 Grant for OAuth 2.0 Authorization, section 3.3.3 ' +
              '(the PCT)',
        what: 'Handles a client holds so that the claims gathered about ' +
              'this person need not be gathered again. Ending one makes the ' +
              'client ask for them afresh; the RPTs already issued are ' +
              'access tokens and end with those.',
        collect: (ctx) => {
          log.debug("Entering uma.collect().");
          const subject = this.filedAs(String(ctx.key || '')).subjects[0];
          const store = subject ? require('../uma/uma_store') : null;
          const rows = store ? store.pctsOf(subject).map((pct) => {
            return this.row('uma', 'pct', String(pct.key), {
              label: String(pct.client || ''),
              detail: 'claims gathered for the client ' +
                      String(pct.client || ''),
              startedAt: (Number(pct.issuedAt) || 0) * 1000,
              expiresAt: (Number(pct.expiresAt) || 0) * 1000
            });
          }) : [];
          log.debug("Leaving uma.collect(). " + rows.length);
          return rows;
        },
        terminate: (r) => {
          log.debug("Entering uma.terminate().");
          const gone = require('../uma/uma_store').deletePct(r.handle, true);
          log.debug("Leaving uma.terminate().");
          return gone
            ? { ok: true, message: 'the persisted claims token held by ' +
                r.label + ' is ended' }
            : { ok: false, message:
                Sentence.say('refusals.logout.row.claimsTokenEnded') };
        } },

      // -----------------------------------------------------------------------
      { id: 'ldap', endOrder: 23,
        label: 'Directory connections',
        protocol: 'LDAP',
        spec: 'RFC 4511 section 4.2',
        what: 'Connections to the embedded directory — 389 and LDAPS 636 ' +
              'alike — bound as this person. A Bind sets the authorization ' +
              'state of a CONNECTION and it lasts until the next Bind or an ' +
              'Unbind, so in LDAP the connection IS the session and closing ' +
              'it is the only sign-out the protocol has. What the client ' +
              'sees is its socket closing mid-conversation. An UNSOLICITED ' +
              'NOTICE OF DISCONNECTION (section 4.4.1) would be the polite ' +
              'form and node-ldapjs has no way to send one — it is a ' +
              'submodule this repository uses unmodified.',
        collect: (ctx) => {
          log.debug("Entering ldap.collect().");
          if (!config.value('logout.ldapDisconnect')) {
            // Still listed, and said to be untouched. A family that vanished
            // when its setting was off would make a global logout look
            // complete.
            log.debug("Leaving ldap.collect().");
            return ldapServer.boundConnectionsOf(ctx.holder).map((c) => {
              return this.row('ldap', 'connection', c.id, {
                label: c.dn, terminable: false,
                detail: 'bound on ' + (c.secure ? 'LDAPS ' : 'plain ') + c.port,
                why: 'logout.ldapDisconnect is off, so this logout leaves ' +
                     'directory connections alone. Turn it on to have them ' +
                     'closed.'
              });
            });
          }
          log.debug("Leaving ldap.collect().");
          return ldapServer.boundConnectionsOf(ctx.holder).map((c) => {
            return this.row('ldap', 'connection', c.id, {
              label: c.dn,
              detail: 'bound on ' + (c.secure ? 'LDAPS ' : 'plain ') + c.port +
                  ', ' +
                  'connection ' + c.id +
                  // ANOTHER NODE'S (2026-09-14, #46): listed from the cluster
                  // table, and ending it is an instruction that node carries
                  // out.
                  (c.remote ? ', on node ' + (c.nodeName || c.node) : '')
            });
          });
        },
        terminate: (r, ctx) => {
          log.debug("Entering terminate().");
          const dropped = ldapServer.dropConnectionsFor(ctx.holder)
                                    .filter((one) => {
            return one.id === r.handle;
          });
          log.debug("Leaving terminate().");
          // dropConnectionsFor() closes every connection for this person, which
          // is what a logout means — so a second row for the same person finds
          // nothing left and says so rather than reporting a failure. A ROW ON
          // ANOTHER NODE IS INSTRUCTED AND NOT CLOSED (2026-09-14, #46), and
          // the sentence says so: the instruction committed with this sign-out,
          // and that node closes the socket when it applies the change log —
          // after this answer, which does not wait for it. See
          // ldap/ldap_cluster_connections.ts.
          if (dropped.length && dropped[0].remote) {
            return { ok: true, pending: true,
              message: 'the directory connection ' + r.handle + ' bound as ' +
                dropped[0].dn + ' is on node ' +
                (dropped[0].nodeName || dropped[0].node) + ', which was ' +
                'instructed to close it; the instruction is committed with ' +
                'this sign-out and that node closes the socket when it ' +
                'applies it, normally within a second — this answer does ' +
                'not wait for it' };
          }
          return dropped.length
            ? { ok: true, message: 'the directory connection ' + r.handle +
                ' ' + 'bound as ' +
                                   dropped[0].dn + ' was closed' }
            : { ok: true, message: 'the directory connection ' + r.handle +
                ' ' + 'was already closed' };
        } },

      // -----------------------------------------------------------------------
      { id: 'krb5', endOrder: 24,
        label: 'Kerberos tickets',
        protocol: 'Kerberos v5',
        spec: 'None — Kerberos defines no logout, no session and no ' +
              'revocation. KDC_ERR_TGT_REVOKED (20) is a registered code ' +
              '(RFC 4120 section 7.5.9) whose text says what is meant, but ' +
              'the specification defines no mechanism that emits it; this ' +
              'is an invention using it.',
        what: 'A ticket-granting ticket is an encrypted blob in somebody\'s ' +
              'cache and there is no list of them here — there could not be ' +
              'one on a real KDC either, which is deliberate: a KDC keeps ' +
              'no state about the tickets it has issued, and that is what ' +
              'lets one be replicated read-only. A ticket is valid because ' +
              'it decrypts and its endtime has not passed, and a service ' +
              'never contacts the KDC to accept one, so SHORT LIFETIMES are ' +
              'the whole revocation model Kerberos has. What a KDC does see ' +
              'is the next TGS-REQ, so a sign-out records an INSTANT on the ' +
              'principal and a request presenting a ticket authenticated ' +
              'before it is refused KDC_ERR_TGT_REVOKED. This service\'s own ' +
              'sign-in refuses such a service ticket too. AT ANY OTHER ' +
              'SERVICE IT DOES NOT REACH A SERVICE TICKET ALREADY IN A ' +
              'CACHE: accepting one never contacts this KDC, which is a ' +
              'fact about Kerberos rather than a gap here. A fresh AS-REQ ' +
              'succeeds, because signing out is not being locked out — and ' +
              'its ticket is accepted while every ticket from before the ' +
              'sign-out, renewed or not, stays refused until the latest ' +
              'one could still be valid.',
        collect: (ctx) => {
          log.debug("Entering krb5.collect().");
          if (!ctx.key) {
            log.debug("Leaving krb5.collect().");
            return [];
          }
          const realm = krb5Principals.REALM;
          // NO KDC IN THIS TRUST REALM (2026-09-15). Kerberos is per realm now,
          // and a realm with `krb5.enabled` off holds no principal at all —
          // which is a different sentence from "nothing has authenticated as
          // that name", and the one somebody reading this page in such a realm
          // needs.
          if (!krb5Principals.kerberosRealmOf().enabled) {
            log.debug("Leaving krb5.collect(). No KDC in this realm.");
            return [this.row('krb5', 'ticket-granting tickets', ctx.key, {
              label: ctx.key,
              terminable: false,
              detail: 'this trust realm has no KDC',
              why: 'Kerberos is off in this trust realm (krb5.enabled), so ' +
                   'it has issued no ticket and there is no principal to ' +
                   'stamp a sign-out instant on.'
            })];
          }
          // EACH NAME OF THEIRS THAT HAS AUTHENTICATED is a principal of its
          // own, with an instant of its own.
          const names = ctx.holder.names.filter((name) => {
            return !!krb5Principals.find([name], realm);
          });
          if (!names.length) {
            // No principal means this person has never authenticated to the KDC
            // and there is nothing to stamp. Reported rather than omitted,
            // because the absence is the answer: a global logout did not skip
            // Kerberos, there was no Kerberos to reach. Stamping one into
            // existence would put an account in the database because somebody
            // typed a name at a logout screen.
            log.debug("Leaving krb5.collect().");
            return [this.row('krb5', 'ticket-granting tickets', ctx.key + '@' +
                             realm, {
              label: ctx.key + '@' + realm,
              terminable: false,
              detail: 'no such principal in this KDC',
              why: 'nothing has authenticated to this KDC as that name, so ' +
                   'there is no principal to stamp a sign-out instant on. ' +
                   'One appears the first time an AS-REQ names it.'
            })];
          }
          if (!config.value('logout.kerberosSignOut')) {
            log.debug("Leaving krb5.collect().");
            return names.map((name) => {
              const already = krb5Principals.signedOutAt([name], realm);
              return this.row('krb5', 'ticket-granting tickets', name + '@' +
                              realm, {
                label: name + '@' + realm,
                terminable: false,
                detail: already ? 'signed out at ' +
                    already.toISOString() : 'no ' + 'sign-out instant is set',
                why: 'logout.kerberosSignOut is off, so this logout leaves ' +
                     'the KDC alone and a ticket-granting ticket already ' +
                     'issued goes on working. Turn it on to have older ' +
                     'tickets refused.'
              });
            });
          }
          log.debug("Leaving krb5.collect().");
          return names.map((name) => {
            const already = krb5Principals.signedOutAt([name], realm);
            return this.row('krb5', 'ticket-granting tickets', name + '@' +
                            realm, {
              label: name + '@' + realm,
              startedAt: already ? already.getTime() : 0,
              detail: already
                ? 'already signed out at ' + already.toISOString() +
                  '; ending it again moves the instant to now, which ' +
                  'catches any ticket issued since'
                : 'every ticket-granting ticket authenticated before now ' +
                  'will be refused at the KDC'
            });
          });
        },
        terminate: (r, ctx) => {
          log.debug("Entering krb5.terminate().");
          // NO KDC IN THIS TRUST REALM — `collect()` above says so on the row
          // and marks it not terminable, and this is the same answer for a
          // caller that posts the family anyway (`POST /admin-api/logout` takes
          // a list). Without it the refusal named `alice@`, the empty realm of
          // a realm with no Kerberos realm at all.
          if (!krb5Principals.kerberosRealmOf().enabled) {
            log.debug("Leaving krb5.terminate(). No KDC in this realm.");
            return { ok: false,
                     message: 'Kerberos is off in this trust realm, so it ' +
                              'has issued no ticket and there is nothing to ' +
                              'sign out.' };
          }
          const realm = krb5Principals.REALM;
          // The name on the row, which is one of theirs.
          const name = String(r.handle || '')
            .slice(0, -(String(realm).length + 1)) || ctx.key;
          const principal = krb5Principals.signOut([name], realm);
          if (!principal) {
            log.debug("Leaving krb5.terminate().");
            return { ok: false,
                     message: 'this KDC has no principal named ' + name +
                                         '@' + realm +
                                         ', so there was nothing to sign out' };
          }
          log.debug("Leaving krb5.terminate().");
          return { ok: true,
                   message: principal.name.join('/') + '@' + principal.realm +
                       ' ' + 'signed out at ' +
                            principal.signedOutAt.toISOString() + '; a ' +
                            'TGS-REQ presenting an older ticket is now ' +
                            'refused KDC_ERR_TGT_REVOKED, and so is an ' +
                            'older service ticket at this service\'s own ' +
                            'sign-in. One already in a cache still works ' +
                            'against any other service that accepts it.' };
        } },

      // -----------------------------------------------------------------------
      // THE FAMILY WITH NO `terminate`, AND IT IS THE MOST IMPORTANT ONE ON THE
      // PAGE. See the header: what cannot be ended is listed with the reason,
      // because a global logout that quietly omitted these would look complete.
      { id: 'issued', endOrder: 99,
        label: 'Issued, disowned, and beyond recall',
        protocol: 'SAML 2.0, SAML 1.1, WS-Trust, WS-Federation, OpenID4VCI, ' +
            'SPIFFE',
        spec: 'Nothing to cite for the recall: no specification here ' +
              'defines a way to take one back. CAEP and SAML Single Logout ' +
              'are what carry the news where a channel exists.',
        // -------------------------------------------------------------------
        // THIS FAMILY WAS `terminable: false` UNTIL 2026-09-05 AND ITS LABEL
        // WAS "Issued and beyond recall". Both halves of that were arguing one
        // true thing and one false one at once.
        //
        // THE TRUE HALF, UNCHANGED: nothing contacts this service when one of
        // these is presented. A relying party validates a SAML assertion's
        // signature and its Conditions and asks nobody; a Kerberos service
        // decrypts a ticket with a key it already holds; an X509-SVID chains to
        // a bundle. **A revocation here reaches none of them and never will.**
        //
        // THE FALSE HALF: that this made the credential nothing a sign-out
        // could ACT on. **What this service knows and what a relying party will
        // honour are two different claims.** An identity provider that has
        // signed somebody out has a position on every credential it issued
        // them, and being unable to enforce it is not a reason to be unable to
        // state it — which is what a global logout is FOR. Three things rest on
        // the mark:
        //
        //   * the sign-out can report what it disowned rather than only what it
        //     reached, which is what makes "everything for this person is dead"
        //     checkable rather than hopeful;
        //   * CAEP transmits it to any receiver that subscribed — the channel
        //     SAML and Kerberos do not have, and the one an application can
        //     actually act on;
        //   * SAML Single Logout carries it for an assertion that came from a
        //     browser profile, which is the `saml2-sp` family two rows up.
        //
        // A WS-TRUST ASSERTION HAS NEITHER CHANNEL and the mark is the whole of
        // what exists for it. That is not a reason to skip it; it is the case
        // that makes the mark worth having, because otherwise this service's
        // answer to "did you sign them out" would depend on which endpoint
        // issued the credential.
        //
        // THE PERSON'S OWN GLOBAL SIGN-OUT AT /logout IS THE EXCEPTION FOR ONE
        // KIND OF ROW: a `Credential (` artifact, the verifiable credential,
        // whose holder DID is the `did:jwk` an `ldp_vc` names. `terminate()`
        // skips it when `spareCredentials` is set, which only `endFor()` sets,
        // because revoking the artifact is what `statusOf()` and
        // `disownedReason()` read as INVALID. Every other kind in this family
        // is still marked. An administrator's global sign-out passes no flag.
        //
        // IT IS LAST (`endOrder: 99`) AND STAYS LAST. Nothing depends on these
        // rows, and marking them before the `saml2-sp` family had sent its
        // Single Logout would be disowning an assertion before telling the
        // service provider — the same ordering mistake, one family along, that
        // put `session` at 90.
        // -------------------------------------------------------------------
        what: 'Assertions, service tickets, verifiable credentials and ' +
              'X509-SVIDs already issued for this person. Ending one marks ' +
              'it revoked IN THIS SERVICE\'S OWN RECORD and reaches nobody: ' +
              'a relying party validates a SAML assertion\'s signature and ' +
              'its conditions and asks nobody, a Kerberos service decrypts ' +
              'a ticket with its own key, an X509-SVID verifies against a ' +
              'bundle — so the credential goes on working out there until ' +
              'it expires. What the mark buys is that this sign-out can SAY ' +
              'what it disowned, that CAEP carries it to any receiver that ' +
              'subscribed, and that Single Logout carries it for the ' +
              'assertions that came from a browser profile. They are here ' +
              'so that a global logout says both what it reached and what ' +
              'it did not.',
        collect: (ctx) => {
          log.debug("Entering issued.collect().");
          const detail = this.holdingsFor(ctx);
          if (!detail) {
            log.debug("Leaving issued.collect().");
            return [];
          }
          log.debug("Leaving issued.collect().");
          return detail.artifacts.filter((record) => {
            // An expired credential is past disowning, and a revoked one has
            // already been disowned — listing either as terminable would offer
            // an act that changes nothing.
            return record.state !== 'expired' && record.state !== 'revoked';
          }).map((record) => {
            // ADDRESSED BY THE REGISTER'S OWN HANDLE since 2026-09-05, where it
            // used to be a hash of kind|id|issuedAt. That was sound while the
            // row could not be acted on — it only had to be stable enough to
            // name in a list — and it is not sound now: a Kerberos ticket has
            // no `id`, so two tickets minted for one principal in the same
            // millisecond hashed to ONE handle, and a termination would have
            // marked whichever came back first. `record.key` is unique per
            // artifact by construction.
            return this.row('issued', record.kind, record.key || this.handleFor(
                         record.kind + '|' + (record.id || '') + '|' +
                         (record.issuedAt || 0)), {
              label: record.kind + (record.id ? ' ' + record.id : ''),
              detail: (record.audience ? 'for ' + record.audience : 'no ' +
                  'audience recorded') +
                      (record.state ? ', ' + record.state : ''),
              startedAt: record.issuedAt || 0,
              expiresAt: record.expiresAt || 0,
              terminable: true,
              why: 'ending this marks it revoked in this service\'s own ' +
                   'record. THE HOLDER IS NOT TOLD and cannot be: nothing ' +
                   'consults this service when it is presented, so it goes ' +
                   'on working until it expires. CAEP is the one channel ' +
                   'that can carry the news to a receiver that subscribed.'
            });
          });
        },
        terminate: (r, ctx) => {
          log.debug("Entering issued.terminate().");
          const record = stats.artifactByKey(r.handle);
          if (!record) {
            log.debug("Leaving issued.terminate(). No such credential.");
            return { ok: false, message:
                Sentence.say('refusals.logout.row.credentialForgotten') };
          }
          const first = stats.revokeArtifact(record, ctx.by ||
                                             'a global sign-out');
          log.debug("Leaving issued.terminate().");
          return { ok: true,
                   message: (first ? 'marked ' :
                             'was already marked ') + record.kind +
                            (record.id ? ' ' + record.id : '') + ' revoked ' +
                            'in this service\'s record. The holder has NOT ' +
                            'been told and cannot be by this act' };
        } }
    ];
  }

  // ---------------------------------------------------------------------------
  // THE CONTEXT every collector and every termination is handed. Built ONCE per
  // request, because four families read the same session list and re-deriving
  // it per family would let two of them disagree about what is live — the same
  // argument `gateStateFor()` in admin.js makes about the console's banner and
  // its guard, which were written separately and disagreed within the hour.
  // ---------------------------------------------------------------------------
  // The wallet credential rows one identity holds (#38's follow-ups): every
  // live, undisowned row whose subject files under this key, by the
  // normalisation `sessionsForKey()` uses.
  private walletRowsFor(key: string): any[] {
    const { log } = this.deps;
    log.debug("Entering Logout.walletRowsFor().");
    const indexed = this.indexed(key);
    const rows = (indexed ? indexed.wallet.get(key)
      : this.walletRowsByKey([key]).get(key)) || [];
    log.debug("Leaving Logout.walletRowsFor(). " + rows.length + ".");
    return rows.slice(0);
  }

  // The wallet credential rows of every key asked, each person's read through
  // the register's subject index (2026-10-22, #820). It walked every row of
  // the register with a `nameForSubject()` each — a directory read per row,
  // for one person's sign-out. A row's subject is the person's
  // `urn:uuid:<entryUUID>`, so the key's subject finds them: the key itself
  // where it is an unresolved `urn:uuid:`, else the subject its entry gives.
  // The walk's own rule (`holderKeyOf()`) then keeps only the rows that file
  // under the key, so the answer is the walk's. A key with no subject holds
  // none.
  private walletRowsByKey(keys: string[]): Map<string, any[]> {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.walletRowsByKey().");
    const out = new Map();
    keys.forEach((key) => { out.set(String(key || ''), []); });
    const filedAs = (key: string) => { return this.filedAs(key); };
    out.forEach(function (list, key) {
      filedAs(key).subjects.forEach(function (subject) {
        vcIssued.rowsForSubject(subject).forEach(function (row) {
          if (stats.holderKeyOf(helpers.nameForSubject(row.subject) || '',
                                row.subject) === key) {
            list.push(row);
          }
        });
      });
    });
    log.debug("Leaving Logout.walletRowsByKey().");
    return out;
  }

  // Built inside `withHolder()`, whose holder it is given.
  private contextFor(holder: Loose, issuer?, by?, initiatingEntity?) {
    const { log } = this.deps;
    log.debug("Entering Logout.contextFor().");
    const key = String(holder.key || '');
    log.debug("Leaving Logout.contextFor().");
    return {
      key: key,
      holder: holder,
      sessions: this.sessionsForKey(key),
      issuer: issuer || '',
      // WHICH DOOR ASKED, in the caller's own words. It is on the context
      // because the SESSION family spends it as the `via` it hands
      // `endSessionById()` — see that family's terminate() — and `via` is what
      // decides CAEP's `initiating_entity`. Empty on the read paths, which do
      // not end anything.
      by: String(by || ''),
      // AND WHO, in CAEP section 2's words (#242): the caller says, because
      // `by` is a sentence and reading an entity out of it got the console's
      // own Sign out button wrong. Empty on the read paths.
      initiatingEntity: String(initiatingEntity || ''),
      // What a termination accumulates for the page to render afterwards: the
      // front-channel notifications to load in iframes, the WS-Federation
      // cleanup pings, and the SAML LogoutRequests to offer as links. They are
      // collected rather than sent from inside terminate() because sending them
      // IS the page — a notification is something a browser does, not something
      // this process does.
      notifications: [],
      cleanups: [],
      logoutRequests: [],
      // THE FEDERATION PARTNERS TO TELL (#167), as links and forms, and what
      // building them needs: the base URL this service answered the sign-out
      // at (the name it has with the partner), and whether there is a
      // browser to follow them. Filled by terminate() from its options.
      partnerLogouts: [],
      base: '',
      browser: false,
      // THE SESSIONS THIS ACT WILL END (2026-09-17, #36 follow-up), filled by
      // terminate() before any family runs. The `oidc-rp` family reads it: a
      // relying party on a session that is ending is told by the session's
      // end — `authn.dropSession()`, through the session-end claim — and not
      // by this request, which is what made a global logout's Logout Tokens
      // the one send outside that claim.
      endingSessions: {}
    };
  }

  // ---------------------------------------------------------------------------
  // EVERY LIVE SESSION IN THIS SERVICE, ACROSS PROTOCOLS AND ACROSS PEOPLE.
  //
  // `inventoryFor()` below answers *what is alice still signed into*. This
  // answers the other half of the same question — *who is signed in at all* —
  // and it is what `/admin/sessions` and `GET /admin-api/sessions` draw.
  //
  // **IT IS HERE AND NOT IN `admin.js` BECAUSE THIS MODULE IS THE ONE MODEL OF
  // WHAT A LIVE SESSION IS.** That is this directory's whole reason to exist
  // (see its CLAUDE.md), and a console page that walked `authn.sessions`,
  // `boundConnections()` and the ticket register itself would be a SECOND
  // answer to "is this still live" — the exact thing rule 3m forbids, and the
  // half that would be wrong is the half somebody is about to press a button
  // on.
  //
  // **THREE OF THE TWELVE FAMILIES HAVE A SESSION AND THE OTHER NINE DO NOT**,
  // and the distinction is not a simplification. A session is a state THIS
  // SERVICE holds that makes somebody currently authenticated; a token, an
  // assertion, an authorization code and an X509-SVID are things it has HANDED
  // OUT, which outlive any session and are `/admin/tokens`. The three are:
  //
  //   * the BROWSER SIGN-ON SESSION from `authn.js`, which every browser family
  //     here shares — so one row of this kind may be carrying OIDC relying
  //     parties, WS-Federation realms and SAML 2.0 service providers at once,
  //     and `via` says which protocol the sign-in came THROUGH rather than
  //     which protocols are riding on it;
  //   * the KERBEROS TICKET-GRANTING TICKET, which `recordTicket()` already
  //     calls the Kerberos session in as many words: a TGT is the session and a
  //     service ticket is one use of it;
  //   * the LDAP CONNECTION, because RFC 4511 section 4.2 makes the Bind an
  //     authorization state of the CONNECTION — in LDAP the connection IS the
  //     session, which is why the only sign-out that protocol has is closing
  //     it.
  //
  // **THE EXPIRY IS WORKED OUT DIFFERENTLY IN EACH AND THAT IS THE INTERESTING
  // COLUMN.** `expiryRule` carries the sentence, per row, because a single
  // number with no explanation is the thing that gets misread:
  //
  //   * a browser session expires at an ABSOLUTE instant fixed when it was
  //     created — `authn.sessionLifetimeS` after the sign-in, an hour by
  //     default — and USING IT DOES NOT EXTEND IT. An idle timeout is
  //     `authn.sessionIdleTimeoutS` and is OFF by default, in which case a
  //     session in constant use dies at the same moment as one nobody touched;
  //     the sentence each row carries is BUILT from the two settings, because
  //     it said "an hour" and "no idle timeout" as literals until 2026-09-12
  //     and would have gone on saying them after an operator changed both;
  //   * a TGT expires at the `endtime` the KDC sealed INTO the ticket. Nothing
  //     here can move it: the ticket is in somebody's cache and is valid
  //     because it decrypts and its endtime has not passed. That is the whole
  //     of Kerberos's revocation model, which is why the button on that row
  //     does something different from what it looks like;
  //   * an LDAP connection HAS NO EXPIRY. It lasts until the next Bind, an
  //     Unbind, or the socket closing, and reporting an expiry of never as an
  //     expiry of `0` is exactly the confusion the sentence exists to stop.
  //
  // **A ROW CARRIES THE TWO THINGS `terminate()` NEEDS AND NOTHING ELSE NEW**:
  // the identity `key` and the row `id` that function already understands.
  // Ending one from `/admin/sessions` therefore goes through the SAME path a
  // global logout does — the same family `terminate()`, the same audit row, the
  // same refusals — rather than through a second implementation that could come
  // to disagree with it about what ending something means.
  //
  // A KERBEROS ROW'S `id` IS THE PRINCIPAL'S AND NOT THE TICKET'S, and several
  // rows can therefore share one. That is Kerberos rather than an
  // approximation: this KDC can stamp a sign-out instant on a principal and
  // nothing finer exists, so ending "this TGT" refuses every TGT that principal
  // authenticated before now and reaches no service ticket already in a cache
  // but at this service's own door.
  // `why` says so on every one of those rows, because a button that quietly did
  // more than it said would be worse than no button.
  // ---------------------------------------------------------------------------
  // A duration in the words a reader uses, for the two rules below.
  private durationWords(ms?) {
    const { log } = this.deps;
    log.debug("Entering Logout.durationWords().");
    const seconds = Math.round(ms / 1000);
    if (seconds % 3600 === 0) {
      const hours = seconds / 3600;
      log.debug("Leaving Logout.durationWords().");
      return hours === 1 ? 'an hour' : hours + ' hours';
    }
    if (seconds % 60 === 0) {
      const minutes = seconds / 60;
      log.debug("Leaving Logout.durationWords().");
      return minutes === 1 ? 'a minute' : minutes + ' minutes';
    }
    log.debug("Leaving Logout.durationWords().");
    return seconds + ' seconds';
  }

  // The idle clause both session rules share, built from the setting.
  private idleClause() {
    const { log, authn } = this.deps;
    log.debug("Entering Logout.idleClause().");
    const idle = authn.sessionIdleTimeoutMs();
    log.debug("Leaving Logout.idleClause().");
    return idle
      ? ' It also ends after ' + this.durationWords(idle) + ' unused ' +
        '(authn.sessionIdleTimeoutS), whichever comes first.'
      : '';
  }

  // ---------------------------------------------------------------------------
  // **THE TWO SESSION RULES ARE GETTERS SINCE 2026-09-12**, because both are
  // sentences about two settings and were written as literals — "this service
  // has no idle timeout", "an hour after the last call". A getter keeps the
  // object's shape for every reader (`admin.js`, the management API, JSON
  // serialisation all see ordinary properties) while the words follow the
  // configuration. The Kerberos and LDAP rules are facts about those protocols
  // and stay strings.
  // ---------------------------------------------------------------------------
  private buildExpiryRules() {
    const { log, authn } = this.deps;
    log.debug("Entering Logout.buildExpiryRules().");
    // The getters below are read with the rules object as `this`, so the
    // methods they call are reached through `self`.
    const self = this;
    log.debug("Leaving Logout.buildExpiryRules().");
    return {
      get session() {
        log.debug("Entering session().");
        log.debug("Leaving session().");
        return authn.sessionIdleTimeoutMs()
          ? 'Absolute, fixed when the session was created — ' +
            self.durationWords(authn.sessionLifetimeMs()) + ' after the ' +
            'sign-in (authn.sessionLifetimeS) — and NOT extended by use.' +
                self.idleClause()
          : 'Absolute, fixed when the session was created — ' +
            self.durationWords(authn.sessionLifetimeMs()) + ' after the ' +
            'sign-in (authn.sessionLifetimeS) — and NOT extended by use: ' +
            'this service has no idle timeout configured, so a session ' +
            'somebody is using ends at the same instant as one nobody has ' +
            'touched.';
      },
      // THE CONSOLE'S AND THE PORTAL'S OWN SESSIONS (2026-09-12). They had the
      // browser rule above and it was not true of them: one holding a refresh
      // token renews its tokens inside the same session and outlives the
      // sign-on session's lifetime, while still ending when that session is
      // SIGNED OUT. `oidc_rp.js`'s section 4 is the argument.
      get relyingParty() {
        log.debug("Entering relyingParty().");
        log.debug("Leaving relyingParty().");
        return 'Renewed, not extended. When its ID Token and access token ' +
               'run out the console or portal renews them with the refresh ' +
               'token grant on the next request, inside this same session, ' +
               'for at most the refresh token\'s lifetime from the sign-in ' +
               '(oauth2.refreshTokenTtlS). Ending the sign-on session it ' +
               'was derived from ends it; that session merely running out ' +
               'does not.' +
               self.idleClause();
      },
      krb5: 'The endtime the KDC sealed into the ticket. Nothing here can ' +
            'move it or take it back — a TGT is valid because it decrypts ' +
            'and its endtime has not passed, and short lifetimes ARE ' +
            'Kerberos\'s revocation model.',
      ldap: 'None. A Bind sets the authorization state of a CONNECTION (RFC ' +
            '4511 section 4.2), so it lasts until the next Bind, an Unbind, ' +
            'or the socket closing. There is no expiry to count down to.',
      // A GNAP GRANT (#432). RFC 9635 gives an approved grant no lifetime of
      // its own: its access tokens expire, and the client renews them
      // through the grant (sections 5 and 6) until something ends it.
      gnap: 'None of its own. An approved grant lasts until its client ' +
            'instance revokes it (RFC 9635 section 5.4), an administrator ' +
            'does, or a sign-out of everything — or of the session it was ' +
            'approved on — ends it; its access tokens expire on their own ' +
            'and are renewed through it. Ending it revokes every token it ' +
            'issued.',
      // THE FOURTH RULE (2026-09-06), and it is the only one here that IS
      // extended by use — which is why it needed a rule of its own rather than
      // borrowing the browser's. The surfaces it covers present a credential on
      // EVERY request, so the session exists only while a client is actually
      // calling and an idle one genuinely is finished; a browser holds a cookie
      // that outlives its own use, which is why that one is absolute.
      get api() {
        log.debug("Entering api().");
        const life = self.durationWords(authn.sessionLifetimeMs());
        log.debug("Leaving api().");
        return 'Extended by use. These surfaces authenticate on every ' +
               'request, so the session is touched each time and ' +
               'expires ' + life + ' after ' +
               'the last call rather than ' + life + ' after the first ' +
               '(authn.sessionLifetimeS).' + self.idleClause() + ' Ending it ' +
               'revokes NOTHING: the token, password or certificate behind ' +
               'it is accepted without consulting any register, so the next ' +
               'call authenticates again and the row comes back.';
      }
    };
  }

  /**
   * Lists every live session in the service, newest first, for
   * `/admin/sessions` and `GET /admin-api/sessions`. Expired sessions and
   * arrival sessions nobody has signed in to are left out.
   *
   * @param given - the sign-on sessions to list, where the caller read a
   *   page of them from the index (`liveSessionsPageAsync()`); every one
   *   when absent
   * @returns the live sessions
   * @throws when the session index could not be read. The cache is not
   *   the list.
   */
  liveSessions(given?) {
    const { log, authn, config, krb5Principals, ldapServer, stats } = this.deps;
    log.debug("Entering Logout.liveSessions().");
    const nowMs = Date.now();
    const out = [];

    // THE BROWSER SIGN-ON SESSIONS. While the window is on the map is a
    // cache, so this is the index: a chosen session that is not cached is
    // still live, and an arrival is still skipped. An expired one is
    // skipped rather than listed as expired: `authn.js`
    // drops a session when it is next looked up, so one still in the map with a
    // past `expires` is a session that has ended and has not been swept — and
    // this page is what is LIVE.
    // A PAGE THE CALLER READ FROM THE INDEX, where it gave one (#820):
    // every session, opened one at a time, held a request worker for two
    // minutes at 470,000 of them.
    const matched = Array.isArray(given) ? given
      : authn.sessionsMatching(function () {
        return true;
      });
    // Null is an unread page, already recorded as STS-AUTHN-0338. The
    // rows still cached are not who is signed in.
    if (matched == null) {
      log.debug("Leaving Logout.liveSessions(). Unread.");
      throw new Error('the sessions could not be read');
    }
    matched.forEach((session) => {
      // ---------------------------------------------------------------------
      // AN ARRIVAL SESSION IS NOT SOMEBODY BEING SIGNED IN, so it is not on
      // this list. `authn.startArrivalSession()` gives every browser one the
      // moment it reaches a protocol's front door: it holds the `anonymous`
      // principal, nobody has chosen it, and `authn.sessionOf()` already
      // declines to hand it to any protocol reader for the same reason.
      //
      // This list answers "who is signed in" — it is what `/admin/sessions`,
      // `GET /admin-api/sessions` and a global sign-out all read — so a row
      // nobody is in would be a Revoke button that ends nothing. Measured on
      // the first full suite run, it was worse than untidy: every cookie-less
      // probe of a front door added one, and the list came back holding its own
      // two-hundred-row page cap, so a job asserting "the count went up by
      // exactly two" was reading a saturated list.
      //
      // The row appears the moment it becomes a sign-in: startSession()
      // upgrades it in place and `chosen` becomes true.
      //
      // The Unauthenticated tab says this exclusion (#888). It does not
      // list these rows and it does not count them: a count is a scan of
      // the session index, and there is no index on an arrival.
      // ---------------------------------------------------------------------
      if (session.chosen === false) {
        return;
      }
      // `authn.sessionEnded()` rather than a comparison of `expires` here, so
      // an idle-timed-out session is off this list exactly when `authn.js`
      // would refuse it — two answers to *has this ended* is the thing this
      // module exists to prevent. The sweep's `<=` at the boundary is kept.
      if ((session.expires && session.expires <= nowMs) ||
          authn.sessionEnded(session, nowMs)) {
        return;
      }
      // THE ROW IS THE `Session` CONCEPT (#1579): every member drawn here
      // that the session record holds is read through it. What rides on the
      // session (`oidcClients` and the two below) is each family's own, and
      // whether a relying party holds a refresh token is asked of the record
      // because the concept never carries a token.
      const view = authn.sessionView(session);
      const username = view.username || '';
      const rides = [];
      const oidc = Object.keys(session.oidcClients || {}).length;
      const realms = Object.keys(session.wsfedRealms || {}).length;
      const sps = Object.keys(session.saml2ServiceProviders || {}).length;
      if (oidc) rides.push(oidc + ' OIDC relying part' +
                           (oidc === 1 ? 'y' : 'ies'));
      if (realms) rides.push(realms + ' WS-Federation realm' +
                             (realms === 1 ? '' : 's'));
      if (sps) rides.push(sps + ' SAML 2.0 service provider' +
                          (sps === 1 ? '' : 's'));
      out.push({
        id: 'session:' + view.id,
        family: 'session',
        // ONE STORE, TWO KINDS OF ROW (2026-09-06). The management API, SCIM
        // and the SPIRE Server API sign in through `authn.startSession()` like
        // everything else — a second register for them would be a second answer
        // to "is somebody signed in", which is what rule 3m forbids — and
        // `credentialKey` is the field that tells them apart. It is set only by
        // a caller that presents a credential per request, so a row without one
        // is a browser and this is the ONE predicate that decides.
        //
        // The KIND has to differ even though the store does not: a SCIM client
        // drawn as a "Browser sign-on session" would be this page saying
        // something untrue about the one thing it exists to report. **AND A
        // THIRD KIND SINCE 2026-09-06: A RELYING PARTY SESSION.** The admin
        // console and the User Portal authenticate through this service's own
        // authorization server now, so each holds a session of ITS OWN,
        // established from an ID Token and derived from the sign-on session the
        // authorization endpoint answered out of. `rpSurface` is what tells it
        // apart, exactly as `credentialKey` tells an API session apart — one
        // store, three kinds of row, one predicate each.
        //
        // Drawing it as a "Browser sign-on session" would be wrong in the way
        // that matters most on this page: an operator ending what they think is
        // somebody's whole sign-in would be ending one application's session
        // and leaving the sign-on session — and every other application on it —
        // alive. The two rows are visibly different, and `derivedFrom` says
        // which sign-on session this one hangs off.
        kind: view.relyingPartySurface
          ? (view.relyingPartyLabel || view.relyingPartySurface) + ' session'
          : session.credentialKey
            ? (view.startedThrough || 'API') + ' session'
            : 'Browser sign-on session',
        // The sign-on session this one was derived from, where there is one.
        // Empty on every other row. It is what makes the cascade visible:
        // ending the parent ends this, and a reader looking at two rows for one
        // person can see which is which rather than inferring it from the
        // times.
        derivedFrom: view.derivedFrom || '',
        rpClientId: view.relyingPartyClientId || '',
        key: stats.holderKeyOf(username, view.sub),
        username: username,
        sub: view.sub || '',
        // The protocol the sign-in came THROUGH. See startSession(): every
        // browser family reads this one session, so this is not the list of
        // protocols using it — `carries` is.
        protocol: view.startedThrough || 'OAuth 2.0 / OIDC',
        handle: view.id,
        // The session id, which is what a token issued on it records — so this
        // is the join to /admin/tokens and the only row kind that has one.
        sessionId: view.id,
        startedAt: authn.sessionStartedAt(session),
        expiresAt: view.expires || 0,
        expiryRule: session.credentialKey ? this.sessionExpiryRules.api
          : (view.relyingPartySurface && session.rpTokens &&
             session.rpTokens.refreshToken)
            ? this.sessionExpiryRules.relyingParty
            : this.sessionExpiryRules.session,
        amr: (view.methods || []).slice(),
        acr: view.assuranceLevel || '',
        // Whether the session is bound to a key its browser holds (#725):
        // `{ bound, alg, boundAt, refreshes, refreshedAt }`.
        deviceBound: authn.deviceBindingOf(session),
        carries: rides,
        // An API session carries no relying parties — nothing signs into it, it
        // is a record that a credential keeps being accepted — so it reports
        // the thing that IS true of it and that a reader wants: how much it is
        // being used and when it last was.
        detail: view.relyingPartySurface
          // A relying party session carries no relying parties of its own: it
          // IS one. What a reader wants is which client holds it and which
          // sign-on session it rests on, because ending THAT ends this.
          ? 'held by ' + (view.relyingPartyClientId ||
                          view.relyingPartySurface) +
            (view.derivedFrom
              ? ', derived from sign-on session ' + view.derivedFrom
              : ', with no sign-on session behind it') +
            // How often it has renewed its tokens, and when — the one thing on
            // this row a renewal changes. Never the tokens.
            (view.relyingPartyRenewals
              ? '; tokens renewed ' + view.relyingPartyRenewals +
                ' time(s), last at ' + new Date(view.relyingPartyRenewedAt ||
                                                0).toISOString()
              : '')
          : session.credentialKey
            ? (view.apiCalls || 1) + ' call(s), last at ' +
              new Date(view.lastSeenAt || view.expires || 0).toISOString()
            : (rides.length ? 'carries ' + rides.join(', ')
                            : 'nothing is signed into on it yet'),
        // WHETHER ANYBODY AUTHENTICATED FOR IT (2026-09-05).
        //
        // Only a browser session can answer anything but `true`. A Kerberos TGT
        // and an LDAP bound connection are BOTH the product of a credential
        // having been accepted — a TGT that decrypts and a Bind that returned
        // success — so there is no unauthenticated version of either, and the
        // rows below state `true` rather than leaving the field off, because a
        // missing field on two of three kinds would read as "unknown" on a page
        // that is about exactly this distinction.
        //
        // `!== false` for the usual reason: a session made before the field
        // existed is one somebody signed into.
        authenticated: view.authenticated !== false,
        // THE BROWSER'S ACCOUNT SET (#561, #731), where the session is in
        // one: several signed-in accounts in one browser
        // (`authn/CLAUDE.md`). Rows that share it are sessions of ONE
        // browser, which is what an operator reading this list could not
        // tell until it was drawn. The set's id is not a secret — the
        // cookie's HANDLE is, and it is never on a row — and '' where the
        // session is in no set, so a row is otherwise what it was with
        // `authn.multipleAccounts` off.
        accountSet: String(view.accountSetId || ''),
        terminable: true,
        why: ''
      });
    });

    // THE KERBEROS TICKET-GRANTING TICKETS, from the issued register — the only
    // record of one that exists here, and deliberately not a store of the
    // KDC's: a real KDC keeps no state about the tickets it has issued, which
    // is what lets one be replicated read-only.
    //
    // **ONE KIND ASKED FOR, NOT EVERYTHING ISSUED FILTERED (#352).** This
    // built `stats.issuedList()` — every token and artifact copied, given a
    // state and sorted — on every `/admin/sessions` request, to keep the
    // tickets. `issuedArtifactsOfKind()` answers the same rows in the same
    // order from one walk of the artifacts; a `stats` without it (an older
    // one, or a test's stub) is asked the old way.
    const realm = krb5Principals.REALM;
    const signOutOn = config.value('logout.kerberosSignOut');
    const tickets = typeof stats.issuedArtifactsOfKind === 'function'
      ? stats.issuedArtifactsOfKind('Kerberos TGT') : stats.issuedList();
    tickets.forEach((record) => {
      if (record.kind !== 'Kerberos TGT') {
        return;
      }
      // **`valid` IS issuedList()'s WORD AND `live` WAS NEVER ONE OF ITS
      // STATES** (fixed 2026-09-05). `artifactStateOf()` answers `valid`,
      // `expired`, `no expiry stated` or — since this same day — `revoked`, and
      // this compared against a fifth string that nothing has ever returned. So
      // the test was ALWAYS true, this loop always returned on its first line,
      // and **no Kerberos ticket-granting ticket has ever appeared on
      // `/admin/sessions`** since that page was written on 2026-09-04.
      //
      // It hid rather than broke, which is why it lasted: the page drew the
      // browser sessions and the LDAP connections correctly, so it looked
      // complete, and the honest reading of an empty Kerberos section is
      // "nobody has a TGT" — which on a service where nothing had driven the
      // KDC that day was also true. `inventoryFor()`'s own `krb5` family reads
      // the register separately and was never affected, which is why a global
      // sign-out DID stamp the sign-out instant while the page showed nothing
      // to sign out.
      //
      // A REVOKED TGT IS LEFT OFF TOO, and that is the new half: this page is
      // what is LIVE, and a ticket this service has disowned is not.
      if (record.state !== 'valid') {
        return;
      }
      const client = String(record.subject || '');
      const key = helpers.principalNameOf(client);
      const already = krb5Principals.signedOutAt([key], realm);
      out.push({
        id: 'krb5:' + key + '@' + realm,
        family: 'krb5',
        kind: 'Kerberos ticket-granting ticket',
        key: key,
        username: client,
        sub: '',
        protocol: 'Kerberos v5',
        handle: key + '@' + realm,
        // A Kerberos sign-in starts no browser session — it is the other kind
        // of authentication entirely — so there is nothing to join to a token
        // on.
        sessionId: '',
        startedAt: record.issuedAt || 0,
        expiresAt: record.expiresAtMs || 0,
        expiryRule: this.sessionExpiryRules.krb5,
        amr: [],
        acr: '',
        carries: [],
        // "Already refused" only for a ticket issued BEFORE the sign-out
        // (#111): the next AS exchange no longer clears the instant, so a
        // ticket issued after it is live beside a stamp that still stands.
        // `issuedAt` is this service's own clock and the stamp the KDC's, so
        // under a `krb5.clockOffset` the sentence can be wrong by the offset;
        // the KDC's own comparison is on `authtime` and is not.
        detail: 'issued by this KDC for ' + (record.realm || realm) +
                (record.etype ? ', ' + record.etype : '') +
                (already && record.issuedAt &&
                 record.issuedAt < already.getTime()
                  ? '; the principal was signed out at ' +
                    already.toISOString() + ', so this ticket is already ' +
                    'refused at the KDC' : ''),
        // A TGT IS A CREDENTIAL HAVING BEEN ACCEPTED — it exists because an
        // AS-REQ decrypted under a real long-term key. There is no
        // unauthenticated Kerberos session; see the note on the browser rows.
        authenticated: true,
        accountSet: '',
        terminable: !!signOutOn,
        why: signOutOn
          ? 'Ending this stamps a sign-out instant on ' + key + '@' + realm +
            ' — every ticket-granting ticket authenticated before now is ' +
            'then refused KDC_ERR_TGT_REVOKED, not just this one, because ' +
            'Kerberos has no per-ticket revocation. This service\'s own ' +
            'sign-in refuses an older service ticket too. At any other ' +
            'service one already in a cache goes on working: accepting it ' +
            'never contacts this KDC.'
          : 'logout.kerberosSignOut is off, so this service leaves the KDC ' +
            'alone and a ticket already issued goes on working. Turn it on ' +
            'to have older tickets refused.'
      });
    });

    // GNAP GRANTS (#432). A grant is a DELEGATED SESSION between a client
    // instance and the person who approved it (`gnap/gnap_signals.ts` argues
    // it), and CAEP already reports its end as `session-revoked` — so it is
    // a fourth kind of row here, and its Revoke is `terminate()` with a
    // selection of one, the same function a global sign-out uses.
    this.deps.gnapRevocation.liveHeldGrants().forEach((grant) => {
      const username = String(grant.ro.username || '');
      const live = this.deps.gnapRevocation.liveTokensOf(grant);
      out.push({
        id: 'gnap:' + grant.id,
        family: 'gnap',
        kind: 'GNAP grant',
        key: this.deps.gnapRevocation.holderKeyOf(grant),
        username: username,
        sub: '',
        protocol: 'GNAP',
        handle: String(grant.id),
        // The sign-on session it was approved on, where there was one: the
        // join to the browser row, and the session whose end takes it.
        sessionId: String(grant.ro.sessionId || ''),
        startedAt: (Number(grant.createdAt) || 0) * 1000,
        expiresAt: 0,
        expiryRule: this.sessionExpiryRules.gnap,
        amr: (grant.ro.amr || []).slice(),
        acr: grant.ro.acr || '',
        carries: [live.length + ' live access token(s)'],
        detail: 'approved to ' + String((grant.client &&
          grant.client.identifier) || '?') + ' (' + grant.state + ')' +
          (grant.derivedFrom ? ', derived by a resource server' : ''),
        // A resource owner approved it: there is no unauthenticated grant.
        authenticated: true,
        accountSet: '',
        terminable: true,
        why: 'Ending this revokes every access token the grant issued and ' +
             'finalizes it, as the client\'s own revocation does (RFC 9635 ' +
             'section 5.4); CAEP session-revoked names the grant.'
      });
    });

    // THE DIRECTORY CONNECTIONS. An anonymous bind has no key and is not
    // somebody's session, so it is left off rather than listed under an empty
    // name — `/admin/ldap/service` is where every connection is counted.
    const ldapOn = config.value('logout.ldapDisconnect');
    ldapServer.boundConnections().forEach((c) => {
      if (!c.key) {
        return;
      }
      out.push({
        id: 'ldap:' + c.id,
        family: 'ldap',
        kind: 'Directory connection',
        key: c.key,
        username: c.dn || c.key,
        sub: '',
        protocol: c.secure ? 'LDAPS' : 'LDAP',
        handle: String(c.id),
        sessionId: '',
        startedAt: c.boundAt || 0,
        // Zero here means NO EXPIRY WAS STATED, which is row()'s own convention
        // and is why `expiryRule` is beside it rather than instead of it.
        expiresAt: 0,
        expiryRule: this.sessionExpiryRules.ldap,
        amr: [],
        acr: '',
        carries: [],
        detail: 'bound as ' + (c.dn || '(no DN)') + ' on ' +
                (c.secure ? 'LDAPS ' : 'plain ') + c.port +
                // A CONNECTION ANOTHER NODE HOLDS (2026-09-14, #46), from the
                // cluster table: listed as of that node's last publish, and
                // ending it is an instruction that node carries out.
                (c.remote ? ' on node ' + (c.nodeName || c.node) + ' (as it ' +
                  'last published; ending it instructs that node)' : ''),
        // A BOUND CONNECTION IS A BIND THAT SUCCEEDED. In development mode this
        // service refuses no bind, so that is a low bar — but it is still a
        // credential having been presented and accepted, which is the
        // distinction this column draws.
        // An ANONYMOUS bind never reaches here: it has no key and is left off
        // the list entirely, a few lines above.
        authenticated: true,
        accountSet: '',
        terminable: !!ldapOn,
        why: ldapOn
          ? 'Ending this closes the socket, which is the only sign-out LDAP ' +
            'has. What the client sees is its connection dropping ' +
            'mid-conversation: an unsolicited notice of disconnection (RFC ' +
            '4511 section 4.4.1) would be the polite form and node-ldapjs ' +
            'has no way to send one.'
          : 'logout.ldapDisconnect is off, so this service leaves directory ' +
            'connections alone. Turn it on to have them closed.'
      });
    });

    // Newest first, across the three kinds together — the point of one table is
    // that everything this service currently considers somebody signed in is in
    // one place, in the order it happened.
    out.sort((a, b) => { return (b.startedAt || 0) - (a.startedAt || 0); });
    log.debug("Leaving Logout.liveSessions(). " + out.length +
              " live session(s).");
    return out;
  }

  /**
   * One page of the live sign-on sessions from the session index, as rows,
   * with the other families' rows (Kerberos tickets, GNAP grants, directory
   * connections), which are bounded by what the service holds (#820).
   *
   * @param options - as `authn.liveSessionPageAsync()`'s
   * @returns a promise of `{ rows, sessionTotal, authenticated,
   *   unauthenticated }`, or of null while the session window is off (the
   *   caller lists `liveSessions()` whole)
   * @throws when the session index could not be read
   */
  async liveSessionsPageAsync(options?) {
    const { log, authn } = this.deps;
    log.debug("Entering Logout.liveSessionsPageAsync().");
    const page = typeof authn.liveSessionPageAsync === 'function'
      ? await authn.liveSessionPageAsync(options) : null;
    if (!page) {
      log.debug("Leaving Logout.liveSessionsPageAsync(). Window off.");
      return null;
    }
    if (page.unread) {
      log.debug("Leaving Logout.liveSessionsPageAsync(). Unread.");
      throw new Error('the sessions could not be read');
    }
    const rows = this.liveSessions(page.sessions);
    log.debug("Leaving Logout.liveSessionsPageAsync(). " + rows.length +
              " row(s).");
    return { rows: rows, sessionTotal: page.total,
             authenticated: page.authenticated,
             unauthenticated: page.unauthenticated };
  }

  // ---------------------------------------------------------------------------
  // THE INVENTORY: everything live for one identity, across every family.
  //
  // `key` is the console's identity key — `stats.personKeyOf()` applied to
  // whatever was presented — so that a person who signed in as `alice`, holds a
  // Kerberos principal `alice@STS.MOCK` and has a token with `sub`
  // `urn:uuid:<entryUUID>` is ONE row set rather than three.
  //
  // A COLLECTOR THAT THROWS DOES NOT TAKE THE PAGE DOWN. Nine modules are read
  // here and one of them being mid-change is exactly when somebody needs this
  // page; a family that cannot answer is reported as such, in its own row,
  // which is more useful than a stack trace and far more useful than a family
  // silently missing from a list whose whole value is completeness.
  // ---------------------------------------------------------------------------
  /**
   * Lists everything live for one identity, across every family. A family that
   * cannot be read is reported in its own entry rather than thrown.
   *
   * @param key - the identity key, `stats.personKeyOf()` of what was
   *   presented
   * @param issuer - the issuer a front-channel notification names
   * @returns the key, the families with their rows, and the counts listed and
   *   not listed under the row cap
   */
  inventoryFor(key?, issuer?) {
    const { log } = this.deps;
    log.debug("Entering Logout.inventoryFor(). key=" + key);
    const result = this.withHolder(key, (holder) => {
      return this.inventoryOf(holder, issuer);
    });
    log.debug("Leaving Logout.inventoryFor().");
    return result;
  }

  // inventoryFor(), of the person it found.
  private inventoryOf(holder: Loose, issuer?) {
    const { log, audit, errorCodes } = this.deps;
    log.debug("Entering Logout.inventoryOf().");
    const ctx = this.contextFor(holder, issuer);
    const families = [];
    let total = 0;
    let listed = 0;
    const cap = this.maxRows();
    this.families.forEach((family) => {
      let rows = [];
      let failure = '';
      try {
        rows = family.collect(ctx) || [];
      } catch (e) {
        // Reported and not thrown. See the block above.
        failure = e.message;
        log.warn(errorCodes.tag('STS-LOGOUT-0004') +
                 'logout: the ' + family.id + ' family could not be read: ' +
                 e.message);
        audit.failure('STS-LOGOUT-0004', {
          protocol: 'Logout', channel: 'internal', target: ctx.key,
          outcome: 'error',
          summary: 'The ' + family.id + ' family could not be read for a ' +
                                        'sign-out inventory',
          detail: { family: family.id, why: e.message } });
      }
      total += rows.length;
      // The cap is on what is DRAWN. A global logout still reaches everything —
      // terminate() re-collects and does not consult this list — which is the
      // one property that makes truncating safe here.
      const shown = rows.slice(0, Math.max(0, cap - listed));
      listed += shown.length;
      families.push({
        id: family.id, label: family.label, protocol: family.protocol,
        spec: family.spec, what: family.what,
        terminable: typeof family.terminate === 'function',
        rows: shown.map((r) => {
          // `secret` never leaves this module. It is on the row so that a
          // collector and its terminate() can share a lookup, and a page or a
          // JSON reply carrying it would be this endpoint handing out the
          // credentials it exists to take away.
          const copy = Object.assign({}, r);
          delete copy.secret;
          return copy;
        }),
        held: rows.length,
        notListed: rows.length - shown.length,
        failure: failure
      });
    });
    const result = {
      key: ctx.key,
      sessions: ctx.sessions.length,
      families: families,
      total: total,
      listed: listed,
      notListed: total - listed,
      maxRows: cap,
      at: Date.now()
    };
    log.debug("Leaving Logout.inventoryOf(). " + total + " row(s), " + listed +
        " " + "listed.");
    return result;
  }

  // ---------------------------------------------------------------------------
  // THE IDS OF EVERYTHING A PERSON HOLDS NOW (#226, 2026-09-26): what a
  // later `terminate(key, ids)` ends and nothing issued after. Risk scoring
  // takes it at the moment a sign-in is assessed, before that sign-in's own
  // session exists, so ending everything on a crossing into HIGH does not
  // end the session the issuance policy has just decided on the same risk.
  // Ids only — never the rows, whose `secret` stays in this module.
  //
  // **ONLY WHAT CAN BE ENDED (#351, 2026-09-29).** It listed every row, and
  // the `krb5` family always has one: "no such principal in this KDC", or
  // "this trust realm has no KDC", `terminable: false`, because the page must
  // say Kerberos was looked at. So EVERY person held one thing, every deleted
  // person was scheduled a selective sign-out, and every one of those ended
  // "0 of 1 live item(s)" and was audited refused (`STS-LOGOUT-0007`) — a
  // hundred of them, a quarter of a second each, after one SCIM Bulk on
  // testidp. A row nothing can end is not something a later sign-out could
  // end either, so it is not a thing held: a person holding nothing now
  // answers an empty list, and their caller does nothing.
  // ---------------------------------------------------------------------------
  /**
   * Returns the ids of everything an identity holds now that a sign-out can
   * end, so a later terminate() can end those and nothing issued after.
   *
   * With `before`, only what began earlier: a row that does not say when it
   * began is counted as earlier. A session's beginning is kept to the
   * second, so one begun within the second of `before` is earlier too.
   *
   * @param key - the identity key
   * @param before - the instant, in milliseconds, or absent for everything
   * @returns the row ids of the terminable rows
   */
  heldIds(key?, before?: number) {
    const { log } = this.deps;
    log.debug("Entering Logout.heldIds(). key=" + key);
    const ids = this.heldIdsFor([String(key || '')], before)
      .get(String(key || ''));
    log.debug("Leaving Logout.heldIds(). " + ids.length + ".");
    return ids;
  }

  /**
   * heldIds() for several identities at once, reading each large store once
   * for the whole set (#351).
   *
   * @param keys - the identity keys; for somebody deleted, their holder
   * @param before - heldIds()' instant, or absent for everything
   * @returns a Map from each key (a holder's own) to the ids of the
   *   terminable rows it holds
   */
  heldIdsFor(keys?: any[], before?: number): Map<string, string[]> {
    const { log, stats } = this.deps;
    const asked = (keys || []).map((one) => {
      return { key: String((one && typeof one === 'object' ? one.key : one) ||
                           ''), holder: this.holderOf(one) };
    });
    log.debug("Entering Logout.heldIdsFor(). " + asked.length + " key(s).");
    const out = new Map();
    const holders = asked.map((one) => { return one.holder; });
    stats.withHolders(holders, () => { this.withIndex(holders.map((one) => {
      return one.key;
    }), () => {
      asked.forEach(({ key, holder }) => {
        out.set(key, this.allRows(this.contextFor(holder)).filter((r) => {
          return r.terminable &&
                 typeof this.familyById[r.family].terminate === 'function' &&
                 (before === undefined ||
                  (Number(r.startedAt) || 0) < before);
        }).map((r) => {
          return String(r.id);
        }));
      });
    }, true); });
    log.debug("Leaving Logout.heldIdsFor().");
    return out;
  }

  /**
   * terminate() for several identities, one after another, with each large
   * store read once for the whole set (#351). Each is exactly the terminate()
   * a single sign-out is — its own audit row, its own back-channel
   * deliveries, its own CAEP — and `opts.quiet` moves each one's info line
   * to debug, for a caller that logs one line for the set.
   *
   * @param list - `{ key, selection }` per identity; an empty selection is
   *   a global sign-out, as terminate()'s is, and `key` is terminate()'s
   * @param opts - terminate()'s options, and `quiet`
   * @returns terminate()'s result per identity, in the order given
   */
  terminateEach(list?: Loose[], opts?: Loose): Loose[] {
    const { log } = this.deps;
    const { stats } = this.deps;
    const items = (list || []).map((one) => {
      return { holder: this.holderOf(one && one.key),
               selection: (one && one.selection) || [] };
    });
    log.debug("Entering Logout.terminateEach(). " + items.length + ".");
    const results = stats.withHolders(items.map((one) => {
      return one.holder;
    }), () => {
      return this.withIndex(items.map((one) => { return one.holder.key; }),
        () => {
          return items.map((one) => {
            return this.terminate(one.holder, one.selection, opts);
          });
        });
    });
    log.debug("Leaving Logout.terminateEach().");
    return results;
  }

  // ---------------------------------------------------------------------------
  // A PERSON'S GRANTS AND TOKENS, AND NOTHING ELSE (#432, rcbj's decision 1).
  //
  // What a federation partner's verified signal ends when the
  // `signal-response` policy permits `signal-revoke-grants`: every GNAP grant
  // the person approved and every OAuth grant and token held for them — the
  // Grant Management register, the refresh and access tokens, the codes not
  // yet redeemed — and NOT their sessions, their directory connections or
  // their Kerberos tickets, which other reactions decide. It is a SELECTIVE
  // `terminate()` of those four families, so it is the same act with the same
  // audit row, CAEP and refusals as ticking them on `/admin/logout`.
  //
  // `sessionIds` narrows it to what was issued on those sessions (a partner's
  // `session-revoked` about the session it started): the codes, the tokens
  // and the GNAP grants recorded on them. An OAuth grant records no session,
  // so a narrowed revocation reaches it through its tokens only.
  //
  // **NOTHING SELECTED IS NOTHING ENDED.** An empty selection is a GLOBAL
  // sign-out to `terminate()`, so this answers without calling it when the
  // person holds none of these.
  // ---------------------------------------------------------------------------
  /**
   * Revokes a person's GNAP grants and OAuth grants, tokens and codes —
   * nothing else they hold — as a selective sign-out of those families.
   *
   * @param key - the identity key
   * @param opts - terminate()'s options, `sessionIds` to narrow it to what
   *   was issued on those sessions, and `before`, heldIds()' instant
   * @returns terminate()'s result, or an empty one when nothing was held
   */
  revokeGrantsOf(key?: string, opts?: Loose): Loose {
    const { log } = this.deps;
    const options = opts || {};
    const wanted = String(key || '');
    log.debug("Entering Logout.revokeGrantsOf(). key=" + wanted);
    const narrowed = Array.isArray(options.sessionIds);
    const sessions = {};
    (options.sessionIds || []).forEach((id) => {
      sessions[String(id)] = true;
    });
    const families = narrowed ? ['token', 'code', 'gnap']
                              : ['oauth-grant', 'token', 'code', 'gnap'];
    const rows = !wanted ? [] : this.withHolder(wanted, (holder) => {
      return this.allRows(this.contextFor(holder));
    });
    const ids = rows.filter((r) => {
      return families.indexOf(r.family) >= 0 && r.terminable &&
        (options.before === undefined ||
         (Number(r.startedAt) || 0) < options.before) &&
        (!narrowed || (!!r.sessionId && !!sessions[r.sessionId]));
    }).map((r) => {
      return String(r.id);
    });
    if (!ids.length) {
      log.debug("Leaving Logout.revokeGrantsOf(). Nothing held.");
      return { ok: true, key: wanted, scope: 'selected', terminated: [],
               skipped: [], unknown: [],
               message: 'Nothing to revoke for ' + wanted + '.' };
    }
    const result = this.terminate(wanted, ids, Object.assign({}, options,
      { providerCommand: false }));
    log.debug("Leaving Logout.revokeGrantsOf(). " +
              ((result && result.terminated) || []).length + " ended.");
    return result;
  }

  // ---------------------------------------------------------------------------
  // THE SESSIONS A REMOVED CREDENTIAL SIGNED IN (#722, 2026-10-19).
  //
  // Removing a passkey ended nothing: the person's relying parties were told
  // over CAEP and every session the key had signed in went on working until
  // it expired — so somebody who found an unfamiliar passkey on their account
  // and removed it left whoever enrolled it signed in. A password reset
  // already signed the person out everywhere; this is the narrower act a
  // credential's removal calls for.
  //
  // **WHICH SESSIONS: THE ONES THE CREDENTIAL AUTHENTICATED, AND NO OTHER.**
  // `authn.sessionNamesFactor()` reads every authentication event on each of
  // the person's sessions — as the first factor or as a step, at the sign-in
  // or a re-authentication — and a session it names is ended. One it does not
  // name survives, the session the person is removing the key FROM included:
  // somebody removing a lost key from another device stays signed in, and
  // somebody removing the key they are signed in with is signed out by it.
  //
  // **HOW: A SELECTIVE `terminate()`, the act `/logout` and `/admin/logout`
  // perform**, so the session ends through `endSessionById()` — its derived
  // sessions, the RFC 9700 refresh revocation, the front- and back-channel
  // Logout Tokens and CAEP `session-revoked` all follow from there, once for
  // the cluster under the `authn.session-end` claim — with the one audit row
  // for the act. The selection ALSO names the tokens and the authorization
  // codes issued on those sessions (the `token` and `code` rows whose
  // `sessionId` is one of them), and GNAP grants follow by `endsWithSession`:
  // a session ending revokes only its online refresh tokens, and the access
  // tokens and `offline_access` refresh tokens of a session a stranger held
  // are exactly what a removal is meant to take back.
  //
  // **ACROSS THE CLUSTER**: the sessions are read from `authn.sessions`, the
  // persisted and replicated store every process and node shares, so a
  // session signed in on another node is found and ended here.
  //
  // **A SESSION THAT IS STILL THERE AFTERWARDS IS A FAILURE OF ITS OWN**
  // (STS-AUTHN-0370), logged and audited; a throw is STS-AUTHN-0371. Neither
  // undoes the removal, which has already been written and signalled — a
  // credential put back because a sign-out failed would be the worse half.
  // ---------------------------------------------------------------------------
  /**
   * Ends every session of a person that the factor named authenticated, with
   * the tokens and codes issued on those sessions; every other session stays.
   *
   * @param username - the person whose credential was removed
   * @param factor - `{ kind: 'webauthn', credentialId }`, or `{ kind }` for
   *   `totp`, `backup-code` or `email` (`authn.sessionNamesFactor()`)
   * @param opts - terminate()'s `by`, `actor`, `initiatingEntity`, `channel`
   * @returns `{ ok, sessionsEnded, itemsEnded, failed, sessionIds, message }`
   */
  endFactorSessions(username?: string, factor?: Loose, opts?: Loose): Loose {
    const { log, audit, authn, errorCodes, stats } = this.deps;
    const options = opts || {};
    const who = String(username || '');
    const kind = String((factor && factor.kind) || '');
    log.debug("Entering Logout.endFactorSessions(). " + who + ", " + kind);
    const key = who ? stats.personKeyOf(who) : '';
    const none = { ok: true, sessionsEnded: 0, itemsEnded: 0, failed: 0,
                   sessionIds: [], message: '' };
    if (!key || !kind) {
      log.debug("Leaving Logout.endFactorSessions(). Nobody or nothing named.");
      return none;
    }
    const ended = {};
    let result: Loose = null;
    try {
      const ctx = this.withHolder(key, (holder) => {
        return this.contextFor(holder);
      });
      ctx.sessions.forEach((session) => {
        if (authn.sessionNamesFactor(session, factor)) {
          ended[session.id] = true;
        }
      });
      const ids = Object.keys(ended);
      if (!ids.length) {
        log.debug("Leaving Logout.endFactorSessions(). It authenticated no " +
                  "live session.");
        return none;
      }
      // `session` rows are ended by id; the tokens and codes issued on those
      // sessions ride along. NOTHING SELECTED IS NEVER SENT: an empty
      // selection is a global sign-out to `terminate()`, and there is always
      // at least one `session:` id here.
      const selection = ids.map((id) => { return 'session:' + id; });
      this.withHolder(ctx.holder, () => {
        return this.allRows(ctx);
      }).forEach((r) => {
        if ((r.family === 'token' || r.family === 'code') && r.terminable &&
            r.sessionId && ended[r.sessionId]) {
          selection.push(String(r.id));
        }
      });
      result = this.terminate(key, selection, Object.assign({}, options, {
        providerCommand: false }));
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0371') + 'logout: ending the ' +
                'sessions a removed ' + kind + ' credential of ' + who +
                ' signed in threw: ' + ((e && e.stack) || e));
      audit.failure('STS-AUTHN-0371', {
        protocol: 'Logout', channel: options.channel || 'http', target: key,
        outcome: 'error',
        summary: 'The sessions a removed credential signed in could not ' +
                 'be ended',
        detail: { factor: kind, why: String((e && e.message) || e) } });
      log.debug("Leaving Logout.endFactorSessions(). Threw.");
      return { ok: false, sessionsEnded: 0, itemsEnded: 0,
               failed: Object.keys(ended).length,
               sessionIds: [], message: 'The sessions it signed in could ' +
               'not be ended.' };
    }
    // WHAT IS STILL THERE is the failure, whatever `terminate()` said: a row
    // it reported as already ended is gone, and that is the outcome asked for.
    const still = Object.keys(ended).filter((id) => {
      return !!authn.sessionById(id);
    });
    if (still.length) {
      log.warn(errorCodes.tag('STS-AUTHN-0370') + 'logout: ' + still.length +
               ' session(s) a removed ' + kind + ' credential of ' + who +
               ' signed in are still live after the sign-out; the removal ' +
               'stands.');
      audit.failure('STS-AUTHN-0370', {
        protocol: 'Logout', channel: options.channel || 'http', target: key,
        outcome: 'error',
        summary: still.length + ' session(s) a removed credential signed ' +
                 'in could not be ended',
        detail: { factor: kind, sessions: still.join(', ') } });
    }
    const gone = Object.keys(ended).filter((id) => {
      return still.indexOf(id) < 0;
    });
    const out = { ok: !still.length, sessionsEnded: gone.length,
      itemsEnded: ((result && result.terminated) || []).length,
      failed: still.length, sessionIds: gone,
      message: gone.length + ' session(s) it signed in ended' +
               (still.length ? ', ' + still.length + ' could not be' : '') +
               '.' };
    log.info('logout: removing a ' + kind + ' credential of ' + who +
             ' ended ' + gone.length + ' session(s) it signed in' +
             (still.length ? '; ' + still.length + ' could not be ended' : '') +
             '.');
    log.debug("Leaving Logout.endFactorSessions(). " + gone.length +
              " ended.");
    return out;
  }

  // Every row, flattened, WITH its secret — the internal form, for terminate().
  // Not exported: `inventoryFor()` is what anything outside this module reads.
  private allRows(ctx?) {
    const { log, audit, errorCodes } = this.deps;
    log.debug("Entering Logout.allRows().");
    const rows = [];
    this.families.forEach((family) => {
      try {
        (family.collect(ctx) || []).forEach((r) => { rows.push(r); });
      } catch (e) {
        // Same rule as inventoryFor(): a family that cannot be read must not
        // stop the rest being ended. Logged, and the caller's report says how
        // many rows it acted on, so a short answer is visible rather than
        // silent.
        log.warn(errorCodes.tag('STS-LOGOUT-0005') +
                 'logout: the ' + family.id + ' family could not be read ' +
                                              'while terminating: ' +
                 e.message);
        audit.failure('STS-LOGOUT-0005', {
          protocol: 'Logout', channel: 'internal', target: ctx.key,
          outcome: 'error',
          summary: 'The ' + family.id + ' family could not be read while ' +
                                        'signing out',
          detail: { family: family.id, why: e.message } });
      }
    });
    log.debug("Leaving Logout.allRows().");
    return rows;
  }

  // A verifiable credential, and the DID it is bound to. There is no DID
  // family: the holder's `did:jwk` lives on the credential, and both of the
  // acts that invalidate it have to be spared together. `disown()` on
  // `wallet-credential` sets the status-list bit INVALID and refuses
  // `/authn/wallet`. `revokeArtifact()` on an `issued` row whose kind is
  // `Credential (` — `recordCredential()`'s prefix, the format after it —
  // is what `statusOf()` and `disownedReason()` also read as INVALID.
  // Either act alone is enough to invalidate the credential.
  private leavesCredential(family?, row?): boolean {
    const { log } = this.deps;
    log.debug("Entering Logout.leavesCredential().");
    const id = family && family.id;
    const kind = String((row && row.kind) || '');
    const leaves = id === 'wallet-credential' ||
      (id === 'issued' && kind.indexOf('Credential (') === 0);
    log.debug("Leaving Logout.leavesCredential(). " + leaves);
    return leaves;
  }

  // ---------------------------------------------------------------------------
  // THE TERMINATION.
  //
  // `selection` is a list of row ids, or empty for GLOBAL — which is the
  // default and the whole point of the endpoint. Rows are re-collected here and
  // NOT taken from whatever the page drew: a form can be posted an hour after
  // it was rendered, and acting on a stale list would end something that has
  // since been reissued under the same id.
  //
  // THE READING ORDER AND THE ENDING ORDER ARE NOT THE SAME ORDER, and that
  // cost a silent bug the first time this ran. `FAMILIES` is in the order a
  // person should READ it — the session first, because everything else on the
  // page either hangs off it or was issued by it. Ending in that order destroys
  // the session BEFORE the relying parties, service providers and clients whose
  // lists live on it, so a global logout ended the session and then found
  // nothing to notify: every federated partner went on believing the person was
  // signed in, and the page said so in a way that looked like there had been
  // nobody to tell.
  //
  // So each family carries `endOrder`, and terminations run in that order while
  // the page keeps the table's. The three federated lists go first (they are
  // read off the session), the credentials next, and the SESSION LAST. A family
  // added later needs a number: without one it sorts to the end, beside the
  // sessions, which is the safe default for anything that does not depend on
  // them and the wrong one for anything that does — so state it.
  // ---------------------------------------------------------------------------
  /**
   * Ends what an identity holds: every row for a global sign-out, or the rows
   * selected. Rows are collected again rather than taken from a drawn page,
   * and ended in each family's `endOrder`, the session last.
   *
   * @param key - the identity key; any name the person's entry answers to, or
   *   the holder of somebody whose entry is gone
   * @param selection - row ids to end; empty or absent for global
   * @param opts - `issuer`, `by`, `actor`, `initiatingEntity`, `channel`,
   *   `base` and `browser`, `providerCommand: false` to send no OpenID
   *   Provider Command, and `spareCredentials` so a global act leaves
   *   verifiable credentials and the DIDs they are bound to alone; and
   *   `failures`, an array of the caller's that is given the id of each row
   *   that can be ended and was not, and of each family that was not read
   * @returns what was ended, skipped and unknown, and the notifications,
   *   cleanups, LogoutRequests, partner sign-outs and back-channel deliveries
   *   that follow
   */
  terminate(key?, selection?, opts?) {
    const { log } = this.deps;
    log.debug("Entering Logout.terminate().");
    const result = this.withHolder(key, (holder) => {
      return this.terminateHeld(holder, selection, opts);
    });
    log.debug("Leaving Logout.terminate().");
    return result;
  }

  // terminate(), of the person it found.
  private terminateHeld(holder: Loose, selection?, opts?) {
    const { log, audit, config, errorCodes, ldapServer,
            backchannel } = this.deps;
    const key = holder.key;
    log.debug("Entering Logout.terminateHeld(). key=" + key + ", selected=" +
              ((selection && selection.length) || 'all'));
    const options = opts || {};
    const began = Date.now();
    // Where the back-channel register stood before this act, so the result
    // lists what THIS act queued (2026-09-17, #36).
    const backchannelMark = backchannel.mark();
    const ctx = this.contextFor(holder, options.issuer, options.by,
                                options.initiatingEntity);
    ctx.base = String(options.base || '');
    ctx.browser = options.browser === true && !!ctx.base;
    // WHO ENDED IT, IN CAEP's WORDS (#239, #242): `contextFor()` carries the
    // door's `initiatingEntity`. The session family hands it to
    // `endSessionById()`, and the token family to `stats.revoke()`, whose
    // observer reports the grant a revoked token ends.
    const wanted = (selection || []).map(String).filter(Boolean);
    const global = !wanted.length;
    // A SIGN-OUT EVERYWHERE REACHES EVERY CELL (#98 D6): a person homed here
    // whose session was exported to another cell has things held there too,
    // and home is what says they end. A no-op in single-cell mode, and for an
    // identity not homed here (a projection is never a subject of this).
    if (global) {
      require('../common/cell_sessions').subjectTerminated(
        require('../common/realms').currentId(), String(key || ''));
    }
    const wantedSet = {};
    wanted.forEach((id) => { wantedSet[id] = true; });

    const done = [];
    const skipped = [];
    if (holder.unread) {
      // Ended by the name alone, and said: there may be more.
      skipped.push({ id: 'person:*', family: 'person',
                     message: 'whose name this is could not be read: ' +
                       holder.unread });
      if (options.failures) {
        options.failures.push('person:*');
      }
    }
    const unknown = {};
    wanted.forEach((id) => { unknown[id] = true; });

    // WHICH SESSIONS THIS ACT ENDS, before any family runs — see
    // `endingSessions` in contextFor(). Every live session in a global logout;
    // in a selective one, the sessions whose own row was ticked.
    ctx.sessions.forEach((session) => {
      if (global || wantedSet['session:' + session.id]) {
        ctx.endingSessions[session.id] = true;
      }
    });
    // AND THE PARTIES EACH OF THEM CARRIES ARE KEPT NOW (#2234), before the
    // `wsfed-rp` and `saml2-sp` rows below take their realm and service
    // provider off the session, so the session-revoked `dropSession()` sends
    // at the end still reaches every application the session was signed in
    // to (`ssf/application_sessions.ts`). Lazily: a library that requires
    // nothing of this module's, reached only when something ends.
    ctx.sessions.forEach((session) => {
      if (!ctx.endingSessions[session.id]) {
        return;
      }
      try {
        require('../ssf/application_sessions').noteEnded(session);
      } catch (e) {
        log.debug("Caught in Logout.terminate(): " + ((e && e.message) || e));
        // No Shared Signals here: nothing to keep the parties for.
      }
    });

    // See the block above: the ending order is not the reading order, and a
    // copy is sorted rather than FAMILIES itself — the table's own order is
    // what the page draws, and sorting it in place would silently rearrange the
    // page.
    const inEndingOrder = this.families.slice(0).sort((a, b) => {
      return (a.endOrder === undefined ? 99 : a.endOrder) -
             (b.endOrder === undefined ? 99 : b.endOrder);
    });
    inEndingOrder.forEach((family) => {
      let rows = [];
      try {
        rows = family.collect(ctx) || [];
      } catch (e) {
        log.warn(errorCodes.tag('STS-LOGOUT-0005') +
                 'logout: the ' + family.id + ' family could not be read ' +
                                              'while terminating: ' +
                 e.message);
        audit.failure('STS-LOGOUT-0005', {
          protocol: 'Logout', channel: options.channel || 'http',
              target: ctx.key,
          outcome: 'error',
          summary: 'The ' + family.id + ' family could not be read while ' +
                                        'signing out',
          detail: { family: family.id, why: e.message } });
        skipped.push({ id: family.id + ':*', family: family.id,
                       message: 'this family could not be read: ' +
                           e.message });
        if (options.failures) {
          options.failures.push(family.id + ':*');
        }
        return;
      }
      rows.forEach((r) => {
        // A row of an `endsWithSession` family (#432, GNAP) whose session this
        // act ends is ended with it, ticked or not — see that family.
        const withSession = !!family.endsWithSession && !!r.sessionId &&
          !!ctx.endingSessions[r.sessionId];
        if (!global && !wantedSet[r.id] && !withSession) return;
        delete unknown[r.id];
        // THE PERSON'S OWN GLOBAL SIGN-OUT AT /logout LEAVES A VERIFIABLE
        // CREDENTIAL, AND THE DID IT IS BOUND TO, ALONE. `endFor()` is the
        // only caller that sets `spareCredentials`, and only for an empty
        // selection: the Global logout button, and the empty POST the page
        // says is the same act. Reported here rather than omitted, because
        // a global logout that quietly skipped these would look complete.
        // An administrator's global sign-out, an account disable, a risk
        // lockout and a cell's revoke-subject pass no flag and still
        // disown. A ticked row is a selection, so it is ended.
        if (global && options.spareCredentials &&
            this.leavesCredential(family, r)) {
          skipped.push({ id: r.id, family: family.id, kind: r.kind,
                         label: r.label,
                         message: 'a sign-out at /logout leaves ' +
                             'verifiable credentials and the DIDs they ' +
                             'are bound to alone. Tick this row to end ' +
                             'it.' });
          return;
        }
        if (!r.terminable || typeof family.terminate !== 'function') {
          // In a GLOBAL logout these are the honest short-fall and are reported
          // as such rather than counted. In a SELECTIVE one somebody has ticked
          // something that says it cannot be ended, which is worth answering
          // plainly rather than ignoring.
          skipped.push({ id: r.id, family: family.id, kind: r.kind,
                         label: r.label,
                         message: r.why ||
                           Sentence.say('refusals.logout.row.cannotBeEnded') });
          return;
        }
        let outcome;
        try {
          outcome = family.terminate(r, ctx) ||
                    { ok: false,
                      message: Sentence.say('refusals.logout.row.noAnswer') };
        } catch (e) {
          log.warn(errorCodes.tag('STS-LOGOUT-0006') +
                   'logout: ending ' + r.id + ' failed: ' + e.message);
          audit.failure('STS-LOGOUT-0006', {
            protocol: 'Logout', channel: options.channel || 'http',
            target: ctx.key,
            outcome: 'error',
            summary: 'Ending one ' + family.id +
                ' item during a sign-out failed',
            detail: { family: family.id, kind: String(r.kind || ''),
                      why: e.message } });
          outcome = { ok: false, message:
              Sentence.say('refusals.logout.row.endingFailed',
                           { error: String(e.message) }) };
        }
        const entry: Loose = {
          id: r.id, family: family.id, kind: r.kind, label: r.label,
          message: outcome.message
        };
        // ASKED OF ANOTHER NODE, NOT YET DONE (2026-09-14, #46). Only present
        // when true, so a single node's answer is exactly what it was.
        if (outcome.pending) {
          entry.pending = true;
        }
        (outcome.ok ? done : skipped).push(entry);
        if (!outcome.ok && options.failures) {
          options.failures.push(r.id);
        }
      });
    });

    // -------------------------------------------------------------------------
    // A GLOBAL SIGN-OUT REACHES EVERY NODE EVEN WHERE THIS ONE LISTED NOTHING
    // (2026-09-14, #46 section 4). The ldap family above instructs only when it
    // has a row to end, and a connection another node accepted a moment ago has
    // not reached its table yet — so a global logout with directory disconnects
    // on sends the instruction regardless. It is by identity, and repeating it
    // for a key the rows above already instructed is one journal key, one row.
    // Nothing in a single node or an active-passive cluster: the call answers
    // null there and nothing is added to the result.
    // -------------------------------------------------------------------------
    const acrossCluster = [];
    if (global && config.value('logout.ldapDisconnect') && ctx.key) {
      const instructed = ldapServer.signOutAcrossCluster(ctx.holder);
      if (instructed) {
        acrossCluster.push({ family: 'ldap', at: instructed.at,
          message: 'every other node was instructed to close the directory ' +
                   'connections bound as ' + ctx.key + '; each does when it ' +
                   'applies the change log, after this answer' });
      }
    }

    // EVERY TOKEN, AND NOT ONLY THE ONES LISTED (#2614): a person may hold
    // more than one question of the register answers, or some could not be
    // read. The job revokes the rest: what was issued before this act began.
    const more = global && !!ctx.key &&
      !!(this.holdingsFor(ctx) || {}).unread;
    if (more) {
      this.deps.leftovers().revocationLeft({
        change: 'signed-out-everywhere', target: ctx.key, at: began,
        actor: String(options.actor || ctx.key),
        why: 'a protocol-independent logout at /logout',
        // By name and by subject: the entry that says whose a subject is may
        // be gone when the job runs (a disabled or removed person).
        units: ctx.holder.names.concat(this.holderSubject(ctx.key))
          .filter(Boolean)
          .map((one) => {
            return { person: one, everything: true, carried: {},
                     entity: options.initiatingEntity || undefined };
          }) });
    }

    const unknownIds = Object.keys(unknown);

    // THE BACK-CHANNEL DELIVERIES THIS ACT QUEUED, with the state each has
    // now — `pending` for nearly all of them, because they are sent after
    // this answer (see `oauth-oidc/backchannel_logout.ts`). Read for every
    // session the act started from, which covers both triggers: a session
    // ended, and a relying party forgotten on one that stays.
    const backchannelRows = backchannel.deliveriesFor(
      ctx.sessions.map((session) => { return session.id; }), backchannelMark);
    const backchannelSummary = backchannel.summarize(backchannelRows);

    // ONE audit row for the ACT, and not one per thing ended. Every termination
    // that has an audit row of its own already wrote it — `session.end` from
    // dropSession(), the revocation's own log line — and a second row per item
    // here would be the double-count rule 3c warns about. What this row adds is
    // the thing none of those can say: that these were one act, asked for by
    // one person, at one moment.
    audit.audit({
      action: global ? 'logout.global' : 'logout.selective',
      outcome: done.length ? 'success' : 'refused',
      // A sign-out that ended nothing at all names that condition; one that
      // ended anything is the success it always was.
      errorCode: done.length ? '' : 'STS-LOGOUT-0007',
      actor: options.actor || ctx.key,
      protocol: 'Logout',
      channel: options.channel || 'http',
      target: ctx.key,
      summary: (global ? 'a global logout' :
                'a selective logout') + ' for ' + ctx.key +
               ' ended ' + done.length + ' of ' + (done.length +
                                                   skipped.length) + ' ' +
                   'live item(s)',
      detail: {
        scope: global ? 'global' : 'selected',
        requested: global ? 'everything' : String(wanted.length),
        ended: String(done.length),
        // The count of things that could not be ended, and the count of ids
        // that named nothing. Two different failures and collapsing them would
        // hide the one that means a stale form was posted.
        couldNotEnd: String(skipped.length),
        namedNothing: String(unknownIds.length),
        families: done.map((one) => { return one.family; })
                      .filter((f, i, list) => {
                        return list.indexOf(f) === i;
                      })
                      .join(', '),
        by: options.by || 'the /logout endpoint'
      }
    });

    const result: Loose = {
      ok: true,
      key: ctx.key,
      scope: global ? 'global' : 'selected',
      terminated: done,
      skipped: skipped,
      unknown: unknownIds,
      // What the page still has to make the BROWSER do. None of it is something
      // this process can perform: a front-channel notification is an iframe, a
      // cleanup is an image, a LogoutRequest is a link somebody follows.
      notifications: ctx.notifications,
      cleanups: ctx.cleanups,
      logoutRequests: ctx.logoutRequests,
      // And the federation partners to tell (#167) — a browser's to follow.
      partnerLogouts: ctx.partnerLogouts,
      // What this process sends by itself, with no browser: the back-channel
      // Logout Tokens, each with its state at the moment of this answer.
      backchannel: backchannelRows,
      message: (global ? 'Global logout for ' : 'Logout for ') + ctx.key +
               ': ' + done.length + ' item(s) ended' +
               (skipped.length ? ', ' + skipped.length + ' that could not be' :
                '') +
               (unknownIds.length ? ', ' + unknownIds.length + ' that named ' +
                   'nothing' : '') + '.' +
               (acrossCluster.length
                 ? ' Other nodes were instructed to close this identity\'s ' +
                   'directory connections and do so as they apply the change ' +
                   'log.'
                 : '') +
               (more ? ' Tokens beyond those listed are revoked by a ' +
                       'background job.' : '') +
               (backchannelSummary ? ' ' + backchannelSummary : '')
    };
    if (acrossCluster.length) {
      result.acrossCluster = acrossCluster;
    }
    if (options.quiet) {
      log.debug('logout: ' + result.message);
    } else {
      log.info('logout: ' + result.message);
    }
    // OPENID PROVIDER COMMANDS (#151): a GLOBAL sign-out of a person is
    // `invalidate` at every relying party that supports it. A disable passes
    // `providerCommand: false` — it sends `suspend`, which invalidates too.
    // Lazily and never thrown into the sign-out.
    if (global && options.providerCommand !== false && ctx.key) {
      try {
        const found = require.cache[require.resolve(
          '../oauth-oidc/provider_commands')];
        if (found) {
          found.exports.personSignedOut(String(ctx.key));
        }
      } catch (e) {
        log.debug("Caught in Logout.terminate(): " + ((e && e.message) || e));
      }
    }
    log.debug("Leaving Logout.terminateHeld(). " + done.length + " ended.");
    return result;
  }

  // ---------------------------------------------------------------------------
  // THE PAGE.
  //
  // It is drawn HERE and not through `admin.js`'s shell, and that is
  // deliberate: this is not a console page. It is reached by a person who may
  // hold no console role at all and it must not carry the console's nav, its
  // gate banner or its breadcrumb — all three would tell somebody signing
  // themselves out that they are somewhere they are not. `/admin/logout` is the
  // console's view of the same functions and wears the console's chrome, which
  // is what rule 7's parity asks for.
  //
  // SINCE #577 IT DRAWS ONE DOCUMENT: the signed-out page a sign-out that
  // left the browser something to fan out answers (`resultPage()`), exactly
  // as it was. It has NO SCRIPT: the iframes and images load by themselves
  // and the LogoutRequests and partner sign-outs are links and forms. The
  // inventory, and a result with nothing to fan out, are the static
  // surface's (`web_signout_pages.ts`), drawn in the browser over the same
  // rules (`LOGOUT_CSS`).
  //
  // IN THE READER'S LANGUAGE (#539): `t` is the page's translator, which sets
  // `lang` and `dir` on <html>; `title` arrives already translated. The
  // language chooser is the first thing in the body, a form of its own and
  // never inside another, returning to `returnTo` — the GET that redraws the
  // page. Every refusal on these pages stays English (rcbj's decision).
  // ---------------------------------------------------------------------------
  private page(t?, returnTo?, title?, inner?, policy?) {
    const { log, app, xmlEscape } = this.deps;
    log.debug("Entering Logout.page().");
    log.debug("Leaving Logout.page().");
    return { policy: policy || app.contentSecurityPolicy({}),
      html: '<!doctype html><html' + PageLocale.htmlAttributes(t) +
      '><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<title>' + xmlEscape(title) +
      '</title><style>' + SIGNOUT_CSS + '</style></head>' +
      '<body>' + PageLocale.chooser(t, realms.currentPrefix(), returnTo) +
      inner + '</body></html>' };
  }

  // The page a termination answers with: what was ended, what was not and why,
  // and the three things only the BROWSER can do — the front-channel iframes,
  // the WS-Federation cleanup images, and the SAML LogoutRequests as links.
  private resultPage(base?, result?, inventory?) {
    const { log, app, federationSlo, xmlEscape, kit } = this.deps;
    log.debug("Entering Logout.resultPage().");
    // THE LANGUAGE (#539), for the person signed out. `result.message` and
    // each row's message are the model's words — the JSON answer carries the
    // same — and stay as they are; so does the fan-out below, which
    // `federation/federation_slo.ts` draws too and whose tables are the
    // front- and back-channel modules' own.
    const t = PageLocale.forPage({ username: result.key });
    const listOf = (rows, cls) => {
      log.debug("Entering listOf().");
      log.debug("Leaving listOf().");
      return '<table><tbody>' + rows.map((one) => {
        return '<tr><td><code>' + xmlEscape(one.label || one.id) +
          '</code></td><td ' +
          'class="' + cls + '">' + xmlEscape(one.message) + '</td></tr>';
      }).join('') + '</tbody></table>';
    };
    const fan = this.fanOutOf([result]);
    // TWO TABS (rcbj, 2026-10-12): Sign out says only that the person is
    // signed out and offers the way on to the portal; everything else is
    // on Details. The fan-out's iframes and cleanup images are on Details
    // too, and still load: a browser fetches an iframe or an image inside
    // a hidden element. The partner sign-outs (#167) stay on the first tab,
    // because each is a link or form the PERSON has to follow, and a step
    // left behind a tab is a step not taken.
    const signOut =
      (result.terminated.length
        ? '<div class="ok">' + t.html('logout.result.brief') + '</div>'
        : '<div class="warn">' + t.html('logout.result.nothingEnded') +
          '</div>') +
      federationSlo.renderPartnerLogouts(result.partnerLogouts || []) +
      // Close the tab (rcbj, 2026-10-20), after the partner sign-outs, which
      // are steps to take in this tab first. web_signout_pages.ts draws the
      // same sentence on the static page.
      '<p><strong>' + t.html('logout.result.closeTab') + '</strong></p>' +
      '<p class="sub">' + t.html('logout.result.seeDetails') + '</p>' +
      // The way on (rcbj, 2026-10-12): root-relative, so app.js puts it
      // under the realm on the way out.
      '<p><a class="btn" href="/portal">' +
      t.html('logout.result.toPortal') + '</a></p>';
    const details =
      '<p class="sub">' + xmlEscape(result.message) + '</p>' +
      (result.terminated.length
        ? '<h2>' + t.html('logout.result.ended') + '</h2>' +
          listOf(result.terminated, 'sub')
        : '<div class="warn">' + t.html('logout.result.nothingEnded') +
          '</div>') +
      (result.skipped.length
        ? '<h2>' + t.html('logout.result.notEnded') + '</h2>' +
          listOf(result.skipped, 'cannot') +
          kit.note(t.html('logout.result.notEndedNote'))
        : '') +
      fan.html +
      '<h2>' + t.html('logout.result.stillLive') + '</h2>' +
      (inventory.total
        // The link is markup, so it is not in the message: the sentence and
        // the link's words are two messages, joined here.
        ? '<p class="sub">' + t.html('logout.result.remain',
                                     { total: inventory.total }) +
          ' <a href="' +
          xmlEscape(LOGOUT_PATH + '?username=' +
          encodeURIComponent(this.carriedName(result.key,
                                              result.key))) +
          '">' + t.html('logout.result.lookAgain') + '</a>' +
          t.html('logout.result.lookAgainEnd') + '</p>'
        : '<div class="ok">' + t.html('logout.result.nothingLeft',
                                      { key: result.key }) + '</div>');
    const inner =
      '<h1>' + (result.scope === 'global'
        ? t.html('logout.result.headingGlobal')
        : t.html('logout.result.headingSelected')) +
      '</h1>' +
      kit.tabbedPanels('logout-tabs', [
        { id: 'logout-signout', label: t.text('logout.tab.signOut'),
          html: signOut },
        { id: 'logout-details', label: t.text('logout.tab.details'),
          html: details }
      ]);
    log.debug("Leaving Logout.resultPage().");
    // Drawn by the POST; the GET that draws the sign-out again is /logout.
    return this.page(t, realms.currentPrefix() + LOGOUT_PATH,
                     t.text('logout.result.title'), inner,
                     app.contentSecurityPolicy(fan.policy));
  }

  // ---------------------------------------------------------------------------
  // WHAT A BROWSER STILL HAS TO DO AFTER ONE OR MORE TERMINATIONS: the
  // front-channel iframes, the back-channel deliveries' state, the
  // WS-Federation cleanup images and the SAML LogoutRequests as links — and
  // the two relaxations of the page's policy that make them load. One
  // function, because two pages draw it: this module's own result page, and
  // the page a federation partner's sign-out answers with (#167,
  // `federation/federation_slo.ts`), which must fan out to this service's own
  // relying parties exactly as a sign-out here does.
  //
  // The relaxations are `frame-src` for the front-channel iframes, enumerated
  // from the URLs actually being loaded, and `img-src` for the cleanup pings,
  // which are third-party by definition. Both go to the caller as OVERRIDES,
  // and every caller hands them to `app.contentSecurityPolicy()` or
  // `app.framedContentSecurityPolicy()`, which re-add `frame-ancestors` and
  // `base-uri` whatever is asked for.
  // ---------------------------------------------------------------------------
  /**
   * Draws what a browser still has to do after one or more terminations, and
   * the relaxations of the page's policy that let it load.
   *
   * @param results - one terminate() result or several
   * @returns `html`, and `policy`, the Content-Security-Policy overrides for
   *   `app.contentSecurityPolicy()`
   */
  fanOutOf(results?) {
    const { log, frontchannel, backchannel, xmlEscape, kit } = this.deps;
    log.debug("Entering Logout.fanOutOf().");
    const all = (Array.isArray(results) ? results : [results])
      .filter(Boolean);
    const notifications = [];
    const cleanups = [];
    const logoutRequests = [];
    const deliveries = [];
    all.forEach((result) => {
      (result.notifications || []).forEach((one) => {
        notifications.push(one);
      });
      (result.cleanups || []).forEach((one) => { cleanups.push(one); });
      (result.logoutRequests || []).forEach((one) => {
        logoutRequests.push(one);
      });
      (result.backchannel || []).forEach((one) => { deliveries.push(one); });
    });
    const cleanupRows = cleanups.map((target) => {
      return '<tr><td><code>' + xmlEscape(target.realm) + '</code></td><td>' +
        (target.url
          ? '<a href="' + xmlEscape(target.url) + '" target="_blank" ' +
                                                  'rel="noopener noreferrer">' +
            xmlEscape(target.url) + '</a>'
          : '<span class="cannot">no wreply was supplied, so there is ' +
            'nowhere to send one</span>') +
        '</td></tr>';
    }).join('');
    const logoutRows = logoutRequests.map((target) => {
      return '<tr><td><code>' + xmlEscape(target.entityId) +
        '</code></td><td>' + (target.url
          ? '<a href="' + xmlEscape(target.url) + '">send the ' +
            'LogoutRequest</a><br><span ' +
            'class="sub">' + xmlEscape(target.from) + '</span>'
          : '<span class="cannot">no SingleLogoutService is known for ' +
        'it</span>') +
        '</td></tr>';
    }).join('');
    const images = cleanups.filter((t) => { return !!t.url; })
                           .map((t) => {
      return '<img src="' + xmlEscape(t.url) + '" alt="" width="1" height="1">';
    }).join('');
    const html =
      (notifications.length ? frontchannel.render(notifications) : '') +
      backchannel.render(deliveries) +
      (cleanups.length
        ? '<h2>WS-Federation cleanup ' +
          'requests</h2><table><thead><tr><th>Realm</th><th>Cleanup ' +
          'URL</th></tr></thead><tbody>' +
          cleanupRows + '</tbody></table>' +
          kit.note('Each was fetched as ' +
          'a one-pixel image as this page loaded — front-channel logout — ' +
          'and the links are the same URLs so a failed ping can be seen ' +
          'rather than guessed at.') + images
        : '') +
      (logoutRequests.length
        ? '<h2>SAML 2.0 LogoutRequests</h2><table><thead><tr><th>Service ' +
          'provider</th><th>LogoutRequest</th></tr></thead><tbody>' +
          logoutRows + '</tbody></table>' +
          kit.note('Links rather than an ' +
          'automatic fan-out, which is /saml2/slo\'s own decision reused: a ' +
          'LogoutRequest is a signed message a service provider ANSWERS, and ' +
          'firing those into hidden frames would claim a federation-wide ' +
          'logout this service cannot observe.')
        : '');
    const origins = frontchannel.frameOriginsOf(notifications);
    const policy = {};
    if (origins.length) policy['frame-src'] = origins.join(' ');
    if (images) policy['img-src'] = "'self' data: *";
    log.debug("Leaving Logout.fanOutOf().");
    return { html: html, policy: policy };
  }

  // ---------------------------------------------------------------------------
  // A FEDERATION PARTNER ENDED THIS SESSION (#167).
  //
  // Through `terminate()`, like every other sign-out, with a selection of
  // exactly this session and the relying parties riding on it — the `session`
  // row and its `oidc-rp`, `wsfed-rp` and `saml2-sp` rows — so the cascade is
  // the one every sign-out has: the session's end (Back-Channel Logout Tokens
  // to this service's relying parties, CAEP session-revoked, the RFC 9700
  // refresh revocation, the `session.end` audit row), and the front-channel
  // notifications for a browser to load. NOT the `federation-partner` row:
  // that would send the partner its own sign-out back. NOT the person's other
  // sessions: a partner's sign-out ends only the session it names (rcbj's
  // decision 4 on #167).
  // ---------------------------------------------------------------------------
  /**
   * Ends the one session a federation partner's sign-out named, with the
   * relying parties riding on it, through terminate(); not the partner's own
   * row and not the person's other sessions.
   *
   * @param session - the session the partner named
   * @param opts - `issuer`, `by`, `initiatingEntity` and `channel`
   * @returns the terminate() result
   */
  endPartnerSession(session?, opts?) {
    const { log } = this.deps;
    log.debug("Entering Logout.endPartnerSession(). " +
              ((session && session.id) || '(none)'));
    const options = opts || {};
    const result = this.endOneSession(session, {
      issuer: options.issuer, by: options.by,
      // The person signed out at the partner (#242).
      initiatingEntity: options.initiatingEntity || 'user',
      channel: options.channel || 'http' });
    log.debug("Leaving Logout.endPartnerSession(). " +
              result.terminated.length + " ended.");
    return result;
  }

  // ---------------------------------------------------------------------------
  // A DEVICE-BOUND SESSION WHOSE KEY WAS NOT PROVED (#725).
  //
  // A refresh signed by another key, or replaying a spent challenge, shows
  // the session's cookie is somewhere it should not be
  // (`authn/device_bound_sessions.ts`). It ends that one session and the
  // relying parties riding on it, exactly as a partner's sign-out does —
  // CAEP session-revoked, Back-Channel Logout Tokens, the refresh revocation
  // and the audit row — and not the person's other sessions, which the
  // evidence says nothing about. The initiating entity is `policy`.
  // ---------------------------------------------------------------------------
  /**
   * Ends one device-bound session whose refresh failed its proof, with the
   * relying parties riding on it, through terminate().
   *
   * @param session - the session
   * @param opts - `by`, `initiatingEntity` and `channel`
   * @returns the terminate() result
   */
  endBoundSession(session?, opts?) {
    const { log } = this.deps;
    log.debug("Entering Logout.endBoundSession(). " +
              ((session && session.id) || '(none)'));
    const options = opts || {};
    const result = this.endOneSession(session, {
      by: options.by || 'a device-bound session refresh',
      initiatingEntity: options.initiatingEntity || 'policy',
      channel: options.channel || 'http' });
    log.debug("Leaving Logout.endBoundSession(). " +
              result.terminated.length + " ended.");
    return result;
  }

  // The one session and its riding rows, through terminate(): the two doors
  // above differ only in who they say ended it.
  private endOneSession(session, options) {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.endOneSession().");
    const username = (session && session.user && session.user.username) || '';
    const sub = (session && session.user && session.user.sub) || '';
    const key = stats.holderKeyOf(username, sub);
    const riding = ['oidc-rp', 'wsfed-rp', 'saml2-sp'];
    const rows = this.withHolder(key, (holder) => {
      return this.allRows(this.contextFor(holder, options.issuer));
    });
    const selection = ['session:' + session.id].concat(
      rows.filter((r) => {
        return r.sessionId === session.id && riding.indexOf(r.family) >= 0;
      }).map((r) => { return r.id; }));
    const result = this.terminate(key, selection, {
      issuer: options.issuer, by: options.by, actor: options.by,
      initiatingEntity: options.initiatingEntity,
      channel: options.channel });
    log.debug("Leaving Logout.endOneSession().");
    return result;
  }

  private send(res?, built?, status?) {
    const { log } = this.deps;
    log.debug("Entering Logout.send().");
    res.status(status || HttpStatus.OK).type('text/html')
       .set('Cache-Control', 'no-store')
       .set('Content-Security-Policy', built.policy)
       .send(built.html);
    log.debug("Leaving Logout.send().");
  }

  // ---------------------------------------------------------------------------
  // WHO THIS REQUEST IS ABOUT.
  //
  // Three answers and the order matters:
  //
  //   1. an explicit `username`, when `logout.anyUser` allows one AND the test
  //      controls are open (development mode). It is checked FIRST so that a
  //      person holding a session can still look at somebody else's list —
  //      which is what a test driving this endpoint does. Where naming another
  //      person is closed, a name that IS the caller's own is still honoured,
  //      because the page's own forms post it.
  //   2. the session cookie.
  //   3. nobody, which is not an error: it means "sign in first", and the
  //      caller is sent to the authentication service and returned here.
  //
  // The identity KEY is what everything downstream uses
  // (`stats.personKeyOf`), and the username as typed is what the page prints.
  // Keeping both is what makes `ALICE` and `alice` one inventory while
  // the page still says which spelling was asked about.
  // ---------------------------------------------------------------------------
  /**
   * Decides who a /logout request is about: a named username where naming
   * somebody else is open (or it is the caller's own), else the session.
   *
   * @param req - the request
   * @param body - the parsed form, or null
   * @returns `{ username, key, session }`, `{ refused: true, asked }` for a
   *   name that may not be used, or an empty object when nobody is signed
   *   in
   */
  subjectOf(req?, body?) {
    const { log, authn, mode, stats } = this.deps;
    log.debug("Entering Logout.subjectOf().");
    const asked = String((body &&
                          body.username) || req.query.username || '').trim();
    // WHICH ACCOUNT, IN A BROWSER HOLDING SEVERAL (#561). The account step
    // and every form after it name the account by its KEY (`account`), which
    // chooses that account's session only where it is live in THIS browser's
    // set — the set's cookie proves it is the browser's to name. A name the
    // page posts (`username`) is a SOFT hint: the caller's own account among
    // several, and no hint where it names none of them. Off, neither is read.
    if (authn.multipleAccounts()) {
      const account = String((body && body.account) ||
                             (req.query || {}).account || '');
      if (account) {
        authn.hintAccountKey(req, account);
      } else if (asked) {
        authn.hintAccount(req, { loginHint: asked, soft: true });
      }
    }
    if (asked) {
      if (!this.anyUserAllowed()) {
        // A NAME THAT IS THE CALLER'S OWN IS NOT SOMEBODY ELSE, and refusing it
        // would break the page's own forms: every one of them posts the name it
        // was drawn for as a hidden field. So where naming another person is
        // closed, the name is compared with the session's identity — by the
        // same `personKeyOf()` normalisation everything downstream uses — and
        // honoured when it is the same person.
        // A sign-out (#2865): found even while the directory cannot say
        // whether the account is disabled, so that it can be ended.
        const own = authn.sessionOf(req, false, true);
        const ownName = own && own.user ? own.user.username : '';
        const ownKey = ownName ? stats.personKeyOf(ownName) : '';
        // By either reading (#3215): the page posts the name whole, and it
        // may be spelt like a principal of this Kerberos realm.
        if (ownKey && (ownKey === stats.personKeyOf(asked) ||
            ownKey === stats.personKeyOf(asked, { principal: true }))) {
          log.debug("Leaving Logout.subjectOf(). A name was given and it is " +
                    "the caller's own.");
          return { username: ownName, key: ownKey, session: own };
        }
        log.debug("Leaving Logout.subjectOf(). A name was given and naming " +
                  "somebody else is closed (" + (mode.opensTestControls()
                    ? 'logout.anyUser is off' : 'product mode') + ").");
        return { refused: true, asked: asked };
      }
      log.debug("Leaving Logout.subjectOf(). Named: " + asked);
      return { username: asked, named: true,
               key: stats.personKeyOf(asked, { principal: true }) };
    }
    const session = authn.sessionOf(req, false, true);
    if (session) {
      const username = (session.user && session.user.username) || '';
      log.debug("Leaving Logout.subjectOf(). From the session cookie: " +
                username);
      return { username: username, key: stats.personKeyOf(username),
               session: session };
    }
    log.debug("Leaving Logout.subjectOf(). Nobody.");
    return {};
  }

  // THE NAME THE PAGE CARRIES BACK for the person it is about (#3215). Where
  // naming somebody is open, a posted name spelt like a principal of this
  // Kerberos realm is that principal's person, so an account whose own name
  // is spelt that way is carried as its subject. Every other name comes back
  // as the person it was drawn for, and is left as it is.
  private carriedName(username: string, key: string): string {
    const { log, stats } = this.deps;
    log.debug("Entering Logout.carriedName().");
    if (!this.anyUserAllowed() || String(username).indexOf('@') <= 0 ||
        stats.personKeyOf(username, { principal: true }) === key) {
      log.debug("Leaving Logout.carriedName(). As it is.");
      return username;
    }
    log.debug("Leaving Logout.carriedName(). The subject.");
    return helpers.subjectForName(key) || username;
  }

  // Does this caller want JSON? The same three tests `admin.js`'s `wantsJson()`
  // makes, and for the same reason — a program driving this endpoint cannot
  // read an HTML page, and a browser's `Accept` mentions JSON on its wildcard.
  // It is spelt out here rather than imported because requiring `admin.js` from
  // this module would be a require into the console for six lines.
  private wantsJson(req?) {
    const { log } = this.deps;
    log.debug("Entering Logout.wantsJson().");
    if (String((req.query || {}).format || '') === 'json') {
      log.debug("Leaving Logout.wantsJson().");
      return true;
    }
    if (/json/i.test(String(req.headers['content-type'] || ''))) {
      log.debug("Leaving Logout.wantsJson().");
      return true;
    }
    const accept = String(req.headers.accept || '');
    log.debug("Leaving Logout.wantsJson().");
    return /json/i.test(accept) && !/text\/html/i.test(accept);
  }

  // WHY A NAME IS REFUSED, a catalog sentence since #2006 (English until
  // then, rcbj's decision on #539): the page draws it in its language, and
  // the JSON door's `error_description` is its English. THE REASON NAMES
  // WHICH OF THE TWO CLOSED IT, because the fixes differ: a setting somebody
  // can turn back on, or a mode in which it is not offered.
  private refusedNameMessage(asked?): Sentence {
    const { log, mode } = this.deps;
    log.debug("Entering Logout.refusedNameMessage().");
    log.debug("Leaving Logout.refusedNameMessage().");
    return mode.opensTestControls()
      ? Sentence.say('refusals.logout.nameRefusedAnyUserOff',
                     { asked: String(asked) })
      : Sentence.say('refusals.logout.nameRefusedProduct',
                     { asked: String(asked) });
  }

  // The JSON door's answer to a browser holding several accounts that named
  // none (#561): 409, the accounts by key, and how to name one.
  private accountChoiceRequired(req?, res?) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Logout.accountChoiceRequired().");
    const step = this.accountStep(req, true) || { accounts: [] };
    errorCodes.mark(res, 'STS-LOGOUT-0011');
    res.status(HttpStatus.CONFLICT).type('application/json')
      .set('Cache-Control', 'no-store')
       .send(JSON.stringify({ error: 'account_choice_required',
         error_description: 'This browser is signed in to ' +
           step.accounts.length + ' accounts and the request names none ' +
           'of them. Name one with account (its key), or sign every ' +
           'account out at POST /authn-api/logout/accounts.',
         accounts: step.accounts }, null, 2));
    log.debug("Leaving Logout.accountChoiceRequired().");
  }

  // The JSON door's refusal of a name (`GET|POST /logout` asked for JSON).
  // The page draws the same refusal from `GET /authn-api/logout` (#577).
  private refusedNamedUser(req?, res?, asked?) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Logout.refusedNamedUser().");
    void req;
    errorCodes.mark(res, 'STS-LOGOUT-0001');
    res.status(HttpStatus.FORBIDDEN).type('application/json')
      .set('Cache-Control', 'no-store')
       .send(JSON.stringify({ error: 'forbidden',
         error_description: this.refusedNameMessage(asked) }, null, 2));
    log.debug("Leaving Logout.refusedNamedUser().");
  }

  // WHY NOBODY CAN BE ACTED ON, in English: the GET's sentence and the
  // act's, as each always read.
  // A catalog sentence since #2006; which of the two closed naming is a
  // `select` in the message (`anyUser` or `product`), never an English
  // fragment passed in.
  private nobodyMessage(act?: boolean): Sentence {
    const { log, mode } = this.deps;
    log.debug("Entering Logout.nobodyMessage().");
    const closed = mode.opensTestControls() ? 'anyUser' : 'product';
    log.debug("Leaving Logout.nobodyMessage().");
    if (act) {
      return this.anyUserAllowed()
        ? Sentence.say('refusals.logout.nobodyToSignOutOpen')
        : Sentence.say('refusals.logout.nobodyToSignOutClosed',
                       { closed: closed });
    }
    return this.anyUserAllowed()
      ? Sentence.say('refusals.logout.noSessionOpen')
      : Sentence.say('refusals.logout.noSessionClosed', { closed: closed });
  }

  // The issuer identifier a front-channel notification's `iss` carries. This
  // process runs several named authorization servers and an RP is expecting the
  // one that issued ITS tokens; /logout is not under any of them, so it uses
  // the default, which is what a client that never chose a profile got.
  private issuerFor(req?) {
    const { log, baseUrlOf, oauth2 } = this.deps;
    log.debug("Entering Logout.issuerFor().");
    log.debug("Leaving Logout.issuerFor().");
    return oauth2.issuerOf(baseUrlOf(req));
  }

  // ---------------------------------------------------------------------------
  // THE ACT, ONCE, for both doors that perform it: the JSON door at `POST
  // /logout` and the page's at `POST /authn-api/logout` (#577).
  //
  // `scope=global` is explicit and an empty selection means the same thing.
  // Both are spelt out because the button says "global" and a caller with no
  // form should get the same behaviour from an empty body. Both leave
  // verifiable credentials, and the DIDs they are bound to, valid
  // (`spareCredentials`). A ticked row still ends them.
  //
  // The cookie is cleared whenever the CALLER'S OWN session was among the
  // things ended, and only then: this endpoint can end somebody else's
  // sessions, and clearing the cookie of a browser signed in as a third party
  // would sign the wrong person out. It is checked against what was actually
  // ENDED rather than against the scope, so a selective logout that happened
  // to include this browser's session clears it too — a cookie naming a
  // session this service no longer holds is a browser that looks signed in
  // and is not.
  // ---------------------------------------------------------------------------
  // A sign-out never asks the person to sign in again (#2457, rcbj,
  // 2026-12-07). Ending every other session, ending one other session, an
  // empty selection and a sign-in older than account.recentAuthMinutes all
  // proceed on the session already held, in every mode. Nothing may stand
  // between a person and leaving. STS-LOGOUT-0015 recorded the refusal this
  // decision removed, and is retired. The account step is a different
  // question — which account to sign out — and stays.
  private endFor(req?, res?, subject?, body?) {
    const { log, authn, baseUrlOf } = this.deps;
    log.debug("Entering Logout.endFor().");
    const explicitGlobal = String(body.scope || '') === 'global';
    const raw = body.select === undefined ? [] : body.select;
    const selection = explicitGlobal ? [] :
                      (Array.isArray(raw) ? raw : [raw]).filter(Boolean);
    const ownSessionId = subject.session ? subject.session.id : '';
    const result = this.terminate(subject.key, selection, {
      issuer: this.issuerFor(req),
      // THE BROWSER THAT WILL FOLLOW A PARTNER'S SIGN-OUT (#167), and the
      // name this service has with the partner — its base URL here.
      base: baseUrlOf(req), browser: true,
      actor: subject.username,
      // The person's own sign-out, or — only while `logout.anyUser`, a
      // development test control, is open — somebody else naming them,
      // which is an operator's act rather than theirs (#242).
      initiatingEntity: subject.named ? 'admin' : 'user',
      // A noun phrase (#294): it finishes CAEP's "ended by …".
      by: subject.named ? 'a /logout request naming ' +
          subject.username : 'the person\'s own sign-out at /logout',
      // An empty selection is this door's global act. A ticked row is a
      // selection and still ends the credential. Callers of terminate()
      // that are not this door pass no flag.
      spareCredentials: selection.length === 0
    });
    const endedOwn = !!ownSessionId && result.terminated.some((one) => {
      return one.id === 'session:' + ownSessionId;
    });
    // SEVERAL ACCOUNTS IN ONE BROWSER (#561, the plan's section 5): the
    // cookie is the browser's DEFAULT session's, which need not be the
    // session of the person signed out — so it is cleared only where the
    // default itself ended, and the next live account then becomes the
    // default (`authn.afterAccountSignOut()`). Off, as it always was.
    if (authn.multipleAccounts()) {
      authn.afterAccountSignOut(req, res);
    } else if (endedOwn) {
      authn.clearSessionCookie(res);
    }
    if (res && (endedOwn || result.terminated.length)) {
      authn.clearSiteDataAfterSignOut(req, res);
    }
    log.debug("Leaving Logout.endFor(). " + result.terminated.length +
              " ended.");
    return { result: result, endedOwn: endedOwn };
  }

  // ---------------------------------------------------------------------------
  // THE ACCOUNT STEP (#561, the plan's section 5). A browser holding more
  // than one signed-in account is asked FIRST which to sign out — one of
  // them, or every account in this browser — and then shown that person's
  // inventory, today's page. `login_hint` (the console and the portal pass
  // the tab's own account) preselects one; it chooses nothing by itself,
  // because a sign-out is the person's act. Null with `authn.multipleAccounts`
  // off or fewer than two accounts, where the page is what it always was.
  // ---------------------------------------------------------------------------
  private accountStep(req?, always?: boolean): Loose {
    const { log, authn } = this.deps;
    log.debug("Entering Logout.accountStep().");
    if (!authn.multipleAccounts()) {
      log.debug("Leaving Logout.accountStep(). Off.");
      return null;
    }
    const accounts = authn.signedInAccounts(req);
    if (accounts.length < 2 && !always) {
      log.debug("Leaving Logout.accountStep(). " + accounts.length +
                " account(s): no step.");
      return null;
    }
    const hint = String((req.query || {}).login_hint || '').trim()
      .toLowerCase();
    const named = hint ? accounts.filter(function (one) {
      return [one.username, one.sub, one.key].some(function (value) {
        return String(value || '').toLowerCase() === hint;
      });
    })[0] : null;
    log.debug("Leaving Logout.accountStep(). " + accounts.length +
              " accounts.");
    return { state: 'accounts',
      accounts: accounts.map(function (one) {
        return { key: one.key, username: one.username,
                 displayName: one.displayName, current: one.current };
      }),
      preselected: named ? named.key : '',
      naming: this.namingOf() };
  }

  // The account a subject's session is, by key, for the forms after the
  // step to carry; '' with the setting off or for a named subject.
  private accountKeyOf(req?, subject?): string {
    const { log, authn } = this.deps;
    log.debug("Entering Logout.accountKeyOf().");
    const sid = subject && subject.session ? String(subject.session.id) : '';
    const found = sid && authn.multipleAccounts()
      ? authn.signedInAccounts(req).filter(function (one) {
        return one.sid === sid;
      })[0] : null;
    log.debug("Leaving Logout.accountKeyOf().");
    return found ? String(found.key) : '';
  }

  /**
   * `GET /authn-api/logout/accounts` (#561): the sign-out's account step —
   * the browser's signed-in accounts (key, names, which is the default; no
   * sid), the one `login_hint` names, and who may be named here.
   *
   * @param req - the request
   * @returns `{ status, code, json }` for the API to send
   */
  signOutAccountsView(req?): Loose {
    const { log, authn } = this.deps;
    log.debug("Entering Logout.signOutAccountsView().");
    if (!authn.multipleAccounts()) {
      log.debug("Leaving Logout.signOutAccountsView(). Off.");
      return this.accountsOff();
    }
    log.debug("Leaving Logout.signOutAccountsView().");
    return { status: HttpStatus.OK, json: { ok: true,
                                  view: this.accountStep(req, true) } };
  }

  /**
   * `POST /authn-api/logout/accounts` (#561): the account step's choice.
   * An account's key answers `next: inventory` and the address of that
   * person's inventory; `all` signs every account in this browser out, each
   * as that person's own global sign-out does, and answers as the act does.
   *
   * @param req - the request
   * @param res - the response, for the cookies
   * @param body - `{ account }`, already validated
   * @returns `{ status, code, json }` for the API to send
   */
  signOutAccountsAct(req?, res?, body?): Loose {
    const { log, authn, stats } = this.deps;
    log.debug("Entering Logout.signOutAccountsAct().");
    if (!authn.multipleAccounts()) {
      log.debug("Leaving Logout.signOutAccountsAct(). Off.");
      return this.accountsOff();
    }
    const asked = String((body && body.account) || '');
    const accounts = authn.signedInAccounts(req);
    if (asked !== 'all') {
      const one = accounts.filter(function (a) {
        return a.key === asked;
      })[0];
      if (!one) {
        const chooseAgain =
          Sentence.say('refusals.logout.accountNotSignedIn');
        log.debug("Leaving Logout.signOutAccountsAct(). Not here.");
        return { status: HttpStatus.CONFLICT, code: 'STS-LOGOUT-0012', json:
          { ok: false,
          next: 'refused',
          errors: [String(chooseAgain)],
          messages: Sentence.messagesOf([chooseAgain]),
          view: this.accountStep(req, true) } };
      }
      log.debug("Leaving Logout.signOutAccountsAct(). One account.");
      return { status: HttpStatus.OK, json: { ok: true, next: 'inventory',
        account: one.key,
        location: LOGOUT_PATH + '?account=' + encodeURIComponent(one.key) } };
    }
    // EVERY ACCOUNT IN THIS BROWSER: each person's own global sign-out, the
    // act the inventory's first button performs for them — their sessions,
    // tokens and codes wherever they are, their credentials spared — one
    // after another, and one result drawn from all of them.
    const results = accounts.map((one) => {
      return this.terminate(stats.personKeyOf(one.username), [], {
        issuer: this.issuerFor(req), base: this.deps.baseUrlOf(req),
        browser: true, actor: one.username, initiatingEntity: 'user',
        by: 'the person\'s own sign-out at /logout, of every account in ' +
            'the browser', spareCredentials: true });
    });
    authn.afterAccountSignOut(req, res);
    authn.clearSiteDataAfterSignOut(req, res);
    const result = Logout.mergedResult(results);
    const answer: Loose = { ok: true, next: 'signed-out',
      username: accounts.map(function (one) {
        return one.username;
      }).join(', '), ownSessionEnded: true, scope: 'global' };
    if (this.fansOut(result)) {
      answer.form = { method: 'POST',
        action: realms.currentPrefix() + SIGNED_OUT_PATH,
        fields: { result: this.sealResult(result) } };
      log.debug("Leaving Logout.signOutAccountsAct(). Every account; the " +
                "signed-out document.");
      return { status: HttpStatus.OK, json: answer };
    }
    answer.view = this.resultView(result,
                                  this.inventoryFor(result.key,
                                                    this.issuerFor(req)));
    log.debug("Leaving Logout.signOutAccountsAct(). Every account.");
    return { status: HttpStatus.OK, json: answer };
  }

  // The account step's refusal with `authn.multipleAccounts` off.
  private accountsOff(): Loose {
    const { log } = this.deps;
    log.debug("Entering Logout.accountsOff().");
    const off = Sentence.say('refusals.logout.accountsOff');
    log.debug("Leaving Logout.accountsOff().");
    return { status: HttpStatus.BAD_REQUEST, code: 'STS-LOGOUT-0013', json:
      { ok: false,
      errors: [String(off)], messages: Sentence.messagesOf([off]) } };
  }

  // Several people's results as the one result a page draws: every list
  // joined, the first person's key (what the signed-out document reads the
  // remaining inventory of), every message.
  private static mergedResult(results: Loose[]): Loose {
    helpers.log.debug("Entering Logout.mergedResult().");
    const join = function (name: string): Loose[] {
      return [].concat.apply([], results.map(function (one) {
        return one[name] || [];
      }));
    };
    helpers.log.debug("Leaving Logout.mergedResult().");
    return { ok: true, key: results.length ? results[0].key : '',
      scope: 'global', terminated: join('terminated'),
      skipped: join('skipped'), unknown: join('unknown'),
      notifications: join('notifications'), cleanups: join('cleanups'),
      logoutRequests: join('logoutRequests'),
      partnerLogouts: join('partnerLogouts'),
      backchannel: join('backchannel'),
      message: results.map(function (one) {
        return one.message;
      }).join(' ') };
  }

  // ---------------------------------------------------------------------------
  // THE PAGE'S API (#577): what `GET` and `POST /authn-api/logout` answer.
  // `authn/authn_api.ts` is the door — the CSRF binding, the body, the
  // operation table — and this module the logic, as `authn.ts` is for the
  // sign-in screen's operations. Each answers `{ status, code, json }`, and
  // the door sends it. Facts, no words: the page draws them in the
  // `logout` catalogs' words; a refusal is English in `errors` with its
  // `refusals.logout.*` message beside it in `messages` (#2006).
  // ---------------------------------------------------------------------------
  // Who may be named here, for the page's closing note.
  private namingOf() {
    const { log, mode } = this.deps;
    log.debug("Entering Logout.namingOf().");
    log.debug("Leaving Logout.namingOf().");
    return this.anyUserAllowed() ? 'open'
      : (mode.opensTestControls() ? 'off' : 'product');
  }

  // A refusal of the subject, for either operation.
  private subjectRefusal(subject?, act?) {
    const { log, mode } = this.deps;
    log.debug("Entering Logout.subjectRefusal().");
    if (subject.refused) {
      const named = this.refusedNameMessage(subject.asked);
      log.debug("Leaving Logout.subjectRefusal(). A name.");
      return { status: HttpStatus.FORBIDDEN, code: 'STS-LOGOUT-0001', json:
        { ok: false,
        errors: [String(named)], messages: Sentence.messagesOf([named]),
        view: { state: 'refused',
                verifiesCredentials: !!mode.verifiesCredentials() } } };
    }
    const nobody = this.nobodyMessage(act);
    log.debug("Leaving Logout.subjectRefusal(). Nobody.");
    return { status: HttpStatus.UNAUTHORIZED, code: 'STS-LOGOUT-0002', json:
      { ok: false,
      errors: [String(nobody)], messages: Sentence.messagesOf([nobody]),
      view: { state: 'nobody' } } };
  }

  /**
   * `GET /authn-api/logout`: the sign-out page's view — everything the
   * person this request is about still holds, as `inventoryFor()` lists it,
   * whom the page names and who may be named.
   *
   * @param req - the request; `?username=` where naming is open
   * @returns `{ status, code, json }` for the API to send
   */
  signOutView(req?): Loose {
    const { log } = this.deps;
    log.debug("Entering Logout.signOutView().");
    // SEVERAL ACCOUNTS (#561): the account step first, unless the request
    // already names whom (`account`, or a `username` where naming is open).
    const query = req.query || {};
    const step = query.account || query.username ? null
      : this.accountStep(req);
    if (step) {
      log.debug("Leaving Logout.signOutView(). The account step.");
      return { status: HttpStatus.OK, json: { ok: true, view: step } };
    }
    const subject = this.subjectOf(req, null);
    if (subject.refused || !subject.key) {
      log.debug("Leaving Logout.signOutView(). Refused.");
      return this.subjectRefusal(subject, false);
    }
    const inventory = this.inventoryFor(subject.key, this.issuerFor(req));
    log.debug("Leaving Logout.signOutView(). " + inventory.total +
              " live item(s).");
    const account = this.accountKeyOf(req, subject);
    return { status: HttpStatus.OK, json: { ok: true, view: Object.assign({
      state: 'inventory',
      username: this.carriedName(subject.username, subject.key),
      named: !!subject.named, naming: this.namingOf() },
      // The account the forms carry back (#561), only with the setting on.
      account ? { account: account } : {}, inventory) } };
  }

  /**
   * `POST /authn-api/logout`: ends what the body selected (everything where
   * it selected nothing). Where the browser has something to fan out the
   * answer is the signed-out document's form; otherwise the result's view.
   *
   * @param req - the request
   * @param res - the response, for the cookie a sign-out of this browser's
   *   own session clears
   * @param body - `{ scope, select, username }`, already validated
   * @returns `{ status, code, json }` for the API to send
   */
  signOutAct(req?, res?, body?): Loose {
    const { log } = this.deps;
    log.debug("Entering Logout.signOutAct().");
    const subject = this.subjectOf(req, body || {});
    if (subject.refused || !subject.key) {
      log.debug("Leaving Logout.signOutAct(). Refused.");
      return this.subjectRefusal(subject, true);
    }
    const ended = this.endFor(req, res, subject, body || {});
    const result = ended.result;
    const answer: Loose = { ok: true, next: 'signed-out',
      username: subject.username, ownSessionEnded: ended.endedOwn,
      scope: result.scope };
    if (this.fansOut(result)) {
      answer.form = { method: 'POST',
        action: realms.currentPrefix() + SIGNED_OUT_PATH,
        fields: { result: this.sealResult(result) } };
      log.debug("Leaving Logout.signOutAct(). The signed-out document.");
      return { status: HttpStatus.OK, json: answer };
    }
    const remaining = this.inventoryFor(subject.key, this.issuerFor(req));
    answer.view = this.resultView(result, remaining);
    log.debug("Leaving Logout.signOutAct(). The result's view.");
    return { status: HttpStatus.OK, json: answer };
  }

  // Whether a result leaves the browser something to do — `fanOutOf()`'s
  // iframes, images, links and back-channel table, or a partner's sign-out.
  private fansOut(result?) {
    const { log } = this.deps;
    log.debug("Entering Logout.fansOut().");
    const out = !!this.fanOutOf([result]).html ||
      !!(result.partnerLogouts || []).length;
    log.debug("Leaving Logout.fansOut(). " + out);
    return out;
  }

  // The result as the page draws it where there is nothing to fan out:
  // `resultPage()`'s facts. The messages are the model's words, as on the
  // server-drawn page; a row's failure that is a catalog sentence (#2006)
  // carries its key as `said`, which the page draws in its language.
  private resultView(result?, remaining?) {
    const { log } = this.deps;
    log.debug("Entering Logout.resultView().");
    const rows = function (list) {
      return (list || []).map(function (one) {
        const row: Loose = { id: one.id, label: one.label || '',
                             message: String(one.message == null
                               ? '' : one.message) };
        const said = Sentence.stored(one.message);
        if (said) {
          row.said = said;
        }
        return row;
      });
    };
    log.debug("Leaving Logout.resultView().");
    // While something is left, the key is what the page's link names; when
    // nothing is, it is only printed.
    return { state: 'result', scope: result.scope,
      key: remaining.total ? this.carriedName(result.key, result.key)
                           : result.key,
      message: result.message, terminated: rows(result.terminated),
      skipped: rows(result.skipped), remaining: remaining.total };
  }

  // ---------------------------------------------------------------------------
  // THE SEALED RESULT (#577). The act is answered by one request and the
  // signed-out document drawn by the next, possibly on another node or in
  // another request worker, so what the document draws travels WITH the
  // browser rather than in a store this module would have to grow (rule
  // 3m: it holds no state). It is MACed, not encrypted: everything in it is
  // what the document shows the person, and the MAC is what keeps anybody
  // else from making this origin frame, load or link what they choose. It
  // names the realm and expires; drawn again within its life it only fans
  // out again to sessions that have already ended.
  // ---------------------------------------------------------------------------
  private sealResult(result?) {
    const { log, crypto } = this.deps;
    log.debug("Entering Logout.sealResult().");
    const payload = {
      realm: String(realms.currentId() || ''),
      exp: Date.now() + RESULT_TTL_MS,
      result: {
        key: result.key, scope: result.scope, message: result.message,
        terminated: result.terminated, skipped: result.skipped,
        unknown: result.unknown, notifications: result.notifications,
        cleanups: result.cleanups, logoutRequests: result.logoutRequests,
        partnerLogouts: result.partnerLogouts,
        backchannel: result.backchannel
      }
    };
    const packed = zlib.deflateRawSync(Buffer.from(JSON.stringify(payload),
                                                   'utf8'))
      .toString('base64url');
    const mac = crypto.hmac('sha256', clusterSecrets.get(RESULT_SECRET),
                            RESULT_LABEL + '.' + packed, 'base64url');
    log.debug("Leaving Logout.sealResult(). " + packed.length + " bytes.");
    return packed + '.' + mac;
  }

  // The result a sealed value carries, or `{ why }` saying why not.
  private openResult(sealed?): Loose {
    const { log, crypto } = this.deps;
    log.debug("Entering Logout.openResult().");
    const text = String(sealed || '');
    const dot = text.lastIndexOf('.');
    if (dot <= 0) {
      log.debug("Leaving Logout.openResult(). Not a sealed result.");
      return { why: Sentence.say('refusals.logout.resultNotOne') };
    }
    const packed = text.slice(0, dot);
    // UNDER ANY KEY A VERIFIER ACCEPTS (#2220): a sign-out answered just
    // before a rotation draws its result after it.
    const presented = text.slice(dot + 1);
    const ours = clusterSecrets.keys(RESULT_SECRET).some(function (key) {
      return crypto.constantTimeEquals(presented,
        crypto.hmac('sha256', key, RESULT_LABEL + '.' + packed, 'base64url'));
    });
    if (!ours) {
      log.debug("Leaving Logout.openResult(). The MAC.");
      return { why: Sentence.say('refusals.logout.resultNotOurs') };
    }
    let payload: Loose = null;
    try {
      payload = JSON.parse(zlib.inflateRawSync(
        Buffer.from(packed, 'base64url'),
        { maxOutputLength: 16 * 1024 * 1024 }).toString('utf8'));
    } catch (e) {
      log.debug("Caught in Logout.openResult(): " + ((e && e.message) || e));
      payload = null;
    }
    if (!payload || !payload.result) {
      log.debug("Leaving Logout.openResult(). Unreadable.");
      return { why: Sentence.say('refusals.logout.resultUnreadable') };
    }
    if (String(payload.realm) !== String(realms.currentId() || '')) {
      log.debug("Leaving Logout.openResult(). Another realm.");
      return { why: Sentence.say('refusals.logout.resultOtherRealm') };
    }
    if (!(Number(payload.exp) > Date.now())) {
      log.debug("Leaving Logout.openResult(). Expired.");
      return { why: Sentence.say('refusals.logout.resultExpired') };
    }
    log.debug("Leaving Logout.openResult().");
    return { result: payload.result };
  }

  // A refusal of the signed-out document: a page of its own, English, with
  // the way back.
  private refusedDocument(res?, status?, code?, why?) {
    const { log, errorCodes, xmlEscape } = this.deps;
    log.debug("Entering Logout.refusedDocument(). " + code);
    errorCodes.mark(res, code);
    const t = PageLocale.forPage({});
    this.send(res,
         this.page(t, realms.currentPrefix() + LOGOUT_PATH,
              t.text('logout.title'),
              '<h1>' + t.html('logout.heading') + '</h1><div ' +
                   'class="err">' +
                   // In the page's language (#2006): the document is drawn
                   // here, so the server says the sentence in `t`.
                   xmlEscape(Sentence.is(why) ? why.textIn(t) : String(why)) +
                   '</div><p class="sub"><a href="' +
                   xmlEscape(LOGOUT_PATH) +
                   '">' + t.html('logout.startAgain') + '</a>' +
                   t.html('logout.startAgainEnd') + '</p>'), status);
    log.debug("Leaving Logout.refusedDocument().");
  }

  // ---------------------------------------------------------------------------
  // THE SHELL (#577): the one document a browser's `GET /logout` answers,
  // drawn by `ShellDocument`. SCRIPT IS REQUIRED (rcbj on #569): the
  // `<noscript>` says so and nothing else is drawn.
  // ---------------------------------------------------------------------------
  // `person` is who is signing out, where the endpoint already knows
  // (#1238): their groups may name the locale profile the page falls back
  // to. A shell drawn before that is known is the application-less default.
  private shell(req?, res?, person?) {
    const { log, app } = this.deps;
    log.debug("Entering Logout.shell().");
    // THE NOTICE IN THE REQUEST'S LANGUAGE (#2220), from `browser`.
    const said = ShellDocument.translator({ username: String(person || '') });
    const shellScripts = ShellDocument.scripts();
    const html = ShellDocument.document({
      scripts: shellScripts,
      title: 'Sign out',
      attributes: ([['data-sts-prefix', realms.currentPrefix()]] as
                   Array<[string, string]>)
        .concat(PageLocale.shellAttributes(req, '', String(person || ''))),
      stylesheets: [SIGNOUT_STYLE_PATH],
      // THE REALM'S SIGN-IN APPEARANCE (#717): this page's stylesheet is
      // its own rather than the card's, so it says so — the realm's
      // `/web/theme.css` after it and the brand facts on `<html>`, which
      // `WebSurface.put()` draws the header from; nothing at all for a
      // realm that set nothing.
      branded: true,
      script: SIGNOUT_SCRIPT_PATH,
      open: '',
      close: '',
      noscript: '<h1>' + ShellDocument.said(said,
        'browser.noscript.signout.title', 'Sign out') +
        '</h1><div class="err">' + ShellDocument.said(said,
        'browser.noscript.signout', 'This sign-out page is ' +
        'a script that runs in your browser, and with scripts blocked ' +
        'there is nothing it can show. Allow scripts for this page to see ' +
        'what you are still signed into and to sign out.') + '</div>',
      translator: said,
      loading: '<p class="sub">Loading&hellip;</p>'
    });
    ShellDocument.serve(app, req, res, html, shellScripts,
                        { csp: { 'style-src': "'self'" } });
    log.debug("Leaving Logout.shell().");
  }

  // The bundle and its precompressed forms, read once. A tree that was never
  // built has none, and the shell then loads a script that says so.
  private bundle(): ReturnType<typeof ShellDocument.readFile> {
    const { log } = this.deps;
    log.debug("Entering Logout.bundle().");
    if (!this.bundleFile) {
      this.bundleFile = ShellDocument.readFile(__dirname, SIGNOUT_BUNDLE_FILE,
        'document.body.textContent = "This service has no sign-out script ' +
        '(logout/' + SIGNOUT_BUNDLE_FILE + '): it was not built by ' +
        'build-typescript.sh.";');
    }
    log.debug("Leaving Logout.bundle().");
    return this.bundleFile;
  }

  /**
   * The paths of the static sign-out, for the tests and `sts_metadata.ts`.
   *
   * @returns the shell's, the script's, the stylesheet's and the signed-out
   *   document's
   */
  surfacePaths(): string[] {
    const { log } = this.deps;
    log.debug("Entering Logout.surfacePaths().");
    log.debug("Leaving Logout.surfacePaths().");
    return [LOGOUT_PATH, SIGNOUT_SCRIPT_PATH, SIGNOUT_STYLE_PATH,
            SIGNED_OUT_PATH];
  }

  // ---------------------------------------------------------------------------
  // THE ROUTES, in the order they always were (rule 1), and the static
  // surface's after them. Called by `common/protocol_stack.ts` through the
  // module's `registerRoutes(app)`.
  // ---------------------------------------------------------------------------
  /**
   * Registers `GET /logout` (the shell, or the inventory as JSON), `POST
   * /logout` (the JSON door's sign-out), the static sign-out's script and
   * stylesheet, and `POST /logout/signed-out`. Called by
   * `common/protocol_stack.ts`.
   *
   * @param app - the express app
   */
  registerRoutes(app?) {
    const { log, authn, baseUrlOf, errorCodes, parseBody, validation } =
      this.deps;
    log.debug("Entering Logout.registerRoutes().");

    // -------------------------------------------------------------------------
    // GET /logout — the shell, or the inventory as JSON.
    //
    // With no session and no `username`, the browser goes to the authentication
    // service and comes back here. That is the same contract every protocol
    // module follows (`beginAuthentication()` with a `returnTo` on this
    // service), and it is worth noticing what it means: signing out may require
    // signing in first, because this service has no other way to know who is
    // asking. The session that creates is listed like any other and a global
    // logout ends it too — which is why the cookie is cleared on the way out of
    // the act.
    //
    // A NAME THAT MAY NOT BE USED is the shell too (#577): the page asks
    // `/authn-api/logout`, which refuses it, and draws the refusal.
    // -------------------------------------------------------------------------

    app.get(LOGOUT_PATH, (req, res) => {
      log.debug("Entering the logout endpoint.");
      const subject = this.subjectOf(req, null);
      const json = this.wantsJson(req);
      if (subject.refused) {
        if (json) {
          this.refusedNamedUser(req, res, subject.asked);
        } else {
          this.shell(req, res);
        }
        log.debug("Leaving the logout endpoint. A name was given and " +
                  "naming somebody else is closed.");
        return;
      }
      if (!subject.key && this.accountStep(req)) {
        // SEVERAL ACCOUNTS AND NONE NAMED (#561): the page asks which,
        // rather than sending the browser to sign in; a program is told
        // which accounts there are and to name one (`account`).
        if (json) {
          this.accountChoiceRequired(req, res);
        } else {
          this.shell(req, res);
        }
        log.debug("Leaving the logout endpoint. Several accounts.");
        return;
      }
      if (!subject.key) {
        if (json) {
          // A program is told to name somebody rather than redirected to a
          // screen it cannot read — the distinction admin.js's gate makes, for
          // the same reason: a 302 to HTML arrives as a 200 full of markup.
          errorCodes.mark(res, 'STS-LOGOUT-0002');
          res.status(HttpStatus.UNAUTHORIZED).type('application/json')
            .set('Cache-Control',
                                                       'no-store')
             .send(JSON.stringify({ error: 'no_subject',
               error_description: this.nobodyMessage(false) }, null, 2));
          log.debug("Leaving the logout endpoint. No subject, answered 401.");
          return;
        }
        res.redirect(HttpStatus.FOUND, authn.beginAuthentication({
          returnTo: LOGOUT_PATH,
          protocol: 'Logout',
          details: [{ label: 'what happens next',
                      value: 'you will be shown everything this service is ' +
                             'still holding for you',
                      note: 'signing out may mean signing in first: this ' +
                            'service has no other way to know who is ' +
                            'asking. The session this creates is listed too.' }]
        }));
        log.debug("Leaving the logout endpoint. Sent to the authentication " +
                  "service first.");
        return;
      }
      if (json) {
        const inventory = this.inventoryFor(subject.key, this.issuerFor(req));
        res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                     'no-store')
           .send(JSON.stringify(Object.assign({ username:
             this.carriedName(subject.username, subject.key) },
                                              inventory), null, 2));
        log.debug("Leaving the logout endpoint. Answered JSON.");
        return;
      }
      this.shell(req, res, subject.username);
      log.debug("Leaving the logout endpoint. The shell.");
    });

    // -------------------------------------------------------------------------
    // POST /logout — the JSON door's sign-out.
    //
    // `select` repeated names rows; anything else — including a body with
    // nothing in it at all — is a GLOBAL logout, which is the documented
    // default and the reason `curl -X POST -H 'Accept: application/json'
    // .../logout` with a cookie does the obvious thing.
    //
    // THE FORM POST IS GONE (#577), as the sign-in screen's was (#571): the
    // page's act is `POST /authn-api/logout`, bound to the browser's session.
    // A form that still posts here — a page drawn before the cutover, a
    // bookmark of a result — is sent to the page with a 303, which ends
    // nothing and shows what there is to end.
    // -------------------------------------------------------------------------
    // Async since #1955 P8 follow-up: the SAML 2.0 LogoutRequests are signed
    // off the event loop before the sign-out runs, where the realm's keys
    // are in the HSM; the promise is returned to the express guard.
    app.post(LOGOUT_PATH, async (req, res) => {
      log.debug("Entering the logout action endpoint.");
      if (!this.wantsJson(req)) {
        errorCodes.mark(res, 'STS-LOGOUT-0010');
        res.redirect(HttpStatus.SEE_OTHER, realms.currentPrefix() +
          LOGOUT_PATH);
        log.debug("Leaving the logout action endpoint. A form: the page.");
        return;
      }
      // THE JSON DOOR READS THE COOKIE, so a page of another site may not
      // reach it (#1442, ASVS 5.0.0 3.5.1). A program sends no Origin.
      if (cors.crossSiteBrowserRequest(req)) {
        errorCodes.mark(res, 'STS-LOGOUT-0014');
        res.status(HttpStatus.FORBIDDEN).type('application/json')
          .set('Cache-Control',
                                                     'no-store')
           .send(JSON.stringify({ error: 'cross_site_request',
             error_description: 'This request came from a page of another ' +
                                'site.' }, null, 2));
        log.debug("Leaving the logout action endpoint. Another site.");
        return;
      }
      const body = parseBody(req);
      const subject = this.subjectOf(req, body);
      if (subject.refused) {
        this.refusedNamedUser(req, res, subject.asked);
        log.debug("Leaving the logout action endpoint. A name was given and " +
                  "naming somebody else is closed.");
        return;
      }
      if (!subject.key && this.accountStep(req)) {
        this.accountChoiceRequired(req, res);
        log.debug("Leaving the logout action endpoint. Several accounts.");
        return;
      }
      if (!subject.key) {
        errorCodes.mark(res, 'STS-LOGOUT-0002');
        res.status(HttpStatus.UNAUTHORIZED).type('application/json')
          .set('Cache-Control',
                                                     'no-store')
           .send(JSON.stringify({ error: 'no_subject',
                                  error_description: this.nobodyMessage(true) },
                                null, 2));
        log.debug("Leaving the logout action endpoint. No subject.");
        return;
      }
      // ---------------------------------------------------------------------
      // WHAT THIS BODY MAY SAY.
      //
      // **`scope` IS A CLOSED SET OF TWO**, and it is the parameter that
      // decides whether this ends ONE session or EVERY session this identity
      // has. The comparison is `=== 'global'`, so anything else has always
      // meant "selected" — a typo, a stale link and a hand-made post all
      // silently chose the narrower of the two. Naming the set makes an
      // unrecognised value an error rather than a quiet reinterpretation of
      // what somebody asked for.
      //
      // **`select` IS REPEATABLE AND MUST BE**: one value per row to end, so
      // a form-encoded body repeats the parameter. That is the one shape
      // `common/validation.js` refuses by default, and declaring it here is
      // what keeps a multi-item sign-out working. The values are this
      // service's own session and credential identifiers, so they are
      // bounded rather than typed.
      //
      // Case-sensitive, matching the comparison exactly: nothing here
      // lower-cases, so a validator that accepted `Global` would accept a value
      // the handler then reads as "selected".
      // ---------------------------------------------------------------------
      const asked = validation.checkParsed(body, 'body', LOGOUT_FORM);
      if (!asked.ok) {
        errorCodes.mark(res, 'STS-LOGOUT-0003');
        res.status(HttpStatus.BAD_REQUEST).type('application/json')
          .set('Cache-Control',
                                                     'no-store')
           .send(JSON.stringify({ error: 'invalid_request',
                                  error_description: String(asked.detail) },
                                null, 2));
        log.debug("Leaving the logout action endpoint. " + asked.detail);
        return;
      }
      const ahead = await this.signedAhead([subject.key], baseUrlOf(req));
      const ended = this.withSignedAhead(ahead, () => {
        return this.endFor(req, res, subject, body);
      });
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                   'no-store')
         .send(JSON.stringify(Object.assign({ username: subject.username,
                                              ownSessionEnded: ended.endedOwn },
                                            ended.result), null, 2));
      log.debug("Leaving the logout action endpoint. Answered JSON, " +
                ended.result.terminated.length + " ended.");
    });

    // -------------------------------------------------------------------------
    // THE STATIC SIGN-OUT'S SCRIPT AND STYLESHEET (#577).
    // -------------------------------------------------------------------------
    // ITS BYTES, FOR THE INTEGRITY VALUE THE SHELL'S TAG CARRIES (ASVS 5.0.0
    // 3.4.3, #2402): the same file this route serves.
    ScriptIntegrity.register(SIGNOUT_SCRIPT_PATH, () => {
      return this.bundle().raw;
    });
    app.get(SIGNOUT_SCRIPT_PATH, (req, res) => {
      log.debug("Entering the sign-out's script.");
      ShellDocument.sendFile(req, res, this.bundle(), 'application/javascript');
      log.debug("Leaving the sign-out's script.");
    });
    app.get(SIGNOUT_STYLE_PATH, (req, res) => {
      log.debug("Entering the sign-out's stylesheet.");
      res.set('Cache-Control', 'no-cache').type('text/css').send(SIGNOUT_CSS);
      log.debug("Leaving the sign-out's stylesheet.");
    });

    // -------------------------------------------------------------------------
    // POST /logout/signed-out — THE SIGNED-OUT DOCUMENT (#577), drawn from the
    // sealed result the act answered, by the runtime's native form post: a
    // NAVIGATION, so the document is the browser's page and its policy the
    // fan-out's own (`fanOutOf()`). It ends nothing. Posted by a page of this
    // service only (its `Origin`), and only with a result this service MACed
    // in this realm within `RESULT_TTL_MS`. What is still live is read again
    // now, as it always was after the act.
    // -------------------------------------------------------------------------
    app.post(SIGNED_OUT_PATH, (req, res) => {
      log.debug("Entering the signed-out document.");
      const origin = String((req.headers && req.headers.origin) || '');
      let own: string[] = [];
      try {
        own = cors.ownOrigins(req) || [];
      } catch (e) {
        log.debug("Caught in the signed-out document: " +
                  ((e && e.message) || e));
        own = [];
      }
      // A NAVIGATION'S ORIGIN IS `null` HERE, and that is this service's
      // own doing: every page is sent `Referrer-Policy: no-referrer`
      // (`app.js`), under which a browser sends `Origin: null` on a form
      // POST that navigates. So `null` — or none — is taken where the
      // browser itself says the post came from this origin
      // (`Sec-Fetch-Site: same-origin`, Fetch Metadata), and refused
      // otherwise; any other origin is refused whatever it says. The MAC
      // is what keeps a result from being made up; this keeps a page
      // elsewhere from posting one it was handed.
      const site = String((req.headers &&
                           req.headers['sec-fetch-site']) || '');
      const sameSite = (!origin || origin === 'null') &&
        site === 'same-origin';
      if (!sameSite && (!origin || own.indexOf(origin) < 0)) {
        this.refusedDocument(res, HttpStatus.FORBIDDEN, 'STS-LOGOUT-0009',
          Sentence.say(origin && origin !== 'null'
            ? 'refusals.logout.postedOtherOrigin'
            : 'refusals.logout.postedNoOrigin'));
        log.debug("Leaving the signed-out document. Not this origin.");
        return;
      }
      const posted = validation.checkParsed(parseBody(req) || {}, 'body',
                                            SIGNED_OUT_FORM);
      const opened = posted.ok ? this.openResult(posted.value.result)
                               : { why: Sentence.say(
                                   'refusals.logout.resultNone') };
      if (!opened.result) {
        this.refusedDocument(res, HttpStatus.BAD_REQUEST, 'STS-LOGOUT-0008',
                             opened.why);
        log.debug("Leaving the signed-out document. " + opened.why);
        return;
      }
      const remaining = this.inventoryFor(opened.result.key,
                                          this.issuerFor(req));
      this.send(res, this.resultPage(baseUrlOf(req), opened.result,
                                     remaining));
      log.debug("Leaving the signed-out document.");
    });
    log.debug("Leaving Logout.registerRoutes().");
  }

  // The list of families as the console and the API describe them: the
  // prose, and whether a row can be ended — `collect` and `terminate` stay in
  // here. What the module exported as `FAMILIES`, and what it hands
  // `setLogoutReader()`.
  /**
   * Describes the families for the console and the API: the prose, and whether
   * a row can be ended.
   *
   * @returns the families' descriptions
   */
  describedFamilies(): Loose[] {
    const { log } = this.deps;
    log.debug("Entering Logout.describedFamilies().");
    log.debug("Leaving Logout.describedFamilies().");
    return this.families.map(function (family) {
      return { id: family.id, label: family.label, protocol: family.protocol,
               spec: family.spec, what: family.what,
               terminable: typeof family.terminate === 'function' };
    });
  }
}

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// ---------------------------------------------------------------------------
// THE CONSOLE'S SLOT, FILLED HERE — AND IT IS RULE 3e's TEST ANSWERING YES.
//
// `/admin/logout` is this feature's operator door and `admin.js` draws it. That
// module cannot require this one: this one requires `ldap_server.js` (for the
// bound connections that ARE the LDAP session) and `ldap_server.js` requires
// `admin.js` to fill its five slots — so the require would close a cycle AND
// drag every `/admin/ldap/*` route into the router ahead of the console's own.
// Both halves of the test, so the direction is inverted, exactly as it is for
// the directory reader, the SPIFFE reader, the SCIM reader, the group reader
// and the directory writer.
//
// It is ONE object and `setLogoutReader()` validates it whole, because a
// partial one would leave that page listing what is live and unable to end any
// of it. The guard is the same shape `ldap_server.js` uses when it fills
// `admin_rbac.js`: a console that will not start is worse than one page that
// says why it cannot answer.
//
// Since R2 the console is still required HERE, at load, and the fill itself
// is `Logout.wire()`, run for whichever instance is installed.
const adminConsole = require('../admin-ui/admin');

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Logout>(
  'logout/logout',
  () => new Logout(Logout.defaultDeps()),
  Logout.wire,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The protocol-independent sign-out, `GET|POST /logout`, and the one model of
 * what is live per identity that `/admin/logout` and `/admin/sessions` read.
 *
 * The exports other than `Logout` forward to the instance the composition
 * root installs.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  Logout: Logout,
  /**
   * Installs the instance the composition root built.
   */
  installInstance: (instance: Logout): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  LOGOUT_PATH: LOGOUT_PATH,
  // THE STATIC SIGN-OUT (#577): the path of the signed-out document, the
  // two operations `authn/authn_api.ts` is the door of, and the surface's
  // paths.
  SIGNED_OUT_PATH: SIGNED_OUT_PATH,
  signOutView: slot.forward('signOutView'),
  signOutAct: slot.forward('signOutAct'),
  signOutActAsync: slot.forward('signOutActAsync'),
  // The sign-out's account step (#561), for `GET` and `POST
  // /authn-api/logout/accounts`.
  signOutAccountsView: slot.forward('signOutAccountsView'),
  signOutAccountsAct: slot.forward('signOutAccountsAct'),
  signOutAccountsActAsync: slot.forward('signOutAccountsActAsync'),
  surfacePaths: slot.forward('surfacePaths'),
  // The list of families, for /admin/logout and the management API's OpenAPI
  // document — both describe what this endpoint reaches, and a second list
  // over there would be a second answer that goes stale on the day a family
  // is added. Only the prose: `collect` and `terminate` stay in here.
  get FAMILIES(): Loose[] {
    return slot.get().describedFamilies();
  },
  // The two functions everything else calls. `admin.js` renders them at
  // /admin/logout and `admin_api.js` serves them at /admin-api/logout, which
  // is what makes the console, the API and this page one behaviour rather
  // than three — rule 7.
  inventoryFor: slot.forward('inventoryFor'),
  terminate: slot.forward('terminate'),
  heldIds: slot.forward('heldIds'),
  heldIdsFor: slot.forward('heldIdsFor'),
  terminateEach: slot.forward('terminateEach'),
  // A person's grants and tokens and nothing else (#432): what a received
  // signal's `signal-revoke-grants` ends.
  revokeGrantsOf: slot.forward('revokeGrantsOf'),
  // The sessions a removed credential signed in (#722): the portal's and
  // the console's removals of a passkey, an authenticator app, recovery
  // codes and the emailed second factor.
  endFactorSessions: slot.forward('endFactorSessions'),
  // A federation partner's sign-out (#167): the one session it named, ended
  // through terminate(), and what a browser then has to draw.
  endPartnerSession: slot.forward('endPartnerSession'),
  // A device-bound session whose refresh failed its proof (#725).
  endBoundSession: slot.forward('endBoundSession'),
  fanOutOf: slot.forward('fanOutOf'),
  // EVERY live session in the service, for /admin/sessions and
  // GET /admin-api/sessions. It is on this slot rather than on one of its own
  // for the reason the slot exists at all — see setLogoutReader() in
  // admin-ui/admin.ts — and it is validated with the other three, because a
  // reader that installed the inventory and not this would leave that page
  // saying no reader is loaded on a service that plainly has one.
  liveSessions: slot.forward('liveSessions'),
  get SESSION_EXPIRY_RULES(): Loose {
    return slot.get().sessionExpiryRules;
  },
  // WHO A /logout REQUEST IS ABOUT, exported for `tests/session_clocks.js`
  // (2026-09-12) and for no caller. Whether an anonymous `?username=` may
  // name somebody else is a decision about a setting and a mode, and it is
  // the one piece of this endpoint a test can ask without a listener.
  subjectOf: slot.forward('subjectOf')
};
