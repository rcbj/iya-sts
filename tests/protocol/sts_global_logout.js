// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// ===========================================================================
// ONE PERSON, EVERY PROTOCOL THAT SIGNS ONE IN, AND ONE GLOBAL SIGN-OUT.
//
// **THE QUESTION THIS FILE ASKS IS THE ONLY ONE A SIGN-OUT REALLY HAS:** after
// it, is there anything left? Every other job in this suite drives one family
// and proves that family works. This one drives nine at once, on purpose, and
// then tries to find something that survived.
//
// It is the test that could not be written until 2026-09-05, and three things
// had to be built before it could be:
//
//   1. **WS-TRUST HAD TO START A SESSION.** It issued assertions and called
//      `startSession()` zero times, so an assertion minted five minutes ago
//      belonged to nobody who was signed in.
//   2. **A CLIENT CERTIFICATE HAD TO BE A LOGIN.** `tls/CLAUDE.md` argued at
//      length that it was not. What that cost was a live way in that nothing
//      on `/admin/sessions` could see and no sign-out could end.
//   3. **AN ASSERTION AND A TICKET HAD TO BE REVOCABLE.** Not honoured
//      anywhere — that is impossible and is asserted below as impossible —
//      but marked, so that this service has a POSITION on what it issued.
//
// ---------------------------------------------------------------------------
// TWO SCENARIOS, AND THE SECOND IS NOT THE FIRST AGAIN.
//
//   A. ONE APPLICATION that every protocol authenticates against. This is the
//      single-sign-on shape: one relying party a person reaches nine ways.
//   B. ONE APPLICATION PER PROTOCOL. This is the portfolio shape: nine relying
//      parties, one person, one sign-out.
//
// They can fail differently and that is why both are here. A sign-out keyed
// accidentally on the APPLICATION rather than on the IDENTITY passes A
// completely and fails B on eight of nine rows; one that swept by identity but
// collected rows per application would do the reverse. Neither would be found
// by running either scenario alone.
//
// ---------------------------------------------------------------------------
// WHY THERE IS NO BROWSER HERE, WHICH IS THE FIRST THING TO CHECK.
//
// Every sign-in below is a form POST and a redirect, and **not one of these
// pages needs a line of JavaScript** — `app.js` sets `script-src 'none'` for
// the whole service, and every page that relaxes it (the root CLAUDE.md lists
// seven; the ones reached here are the autopost forms) carries a real submit
// button. So a cookie jar and `fetch` drive them exactly as a browser would,
// deterministically, in about a second, with no driver to install and no
// headless flake.
//
// Selenium is still right where the DOM is the thing under test — that is
// `sts_admin_console.js` and `sts_xacml_editor.js`, and both stay — and the
// debugger's own suite uses it for its client UI. It would buy nothing here:
// what is under test is which SESSIONS exist and whether a sign-out ends them,
// and neither of those is visible in a rendered page.
//
// ---------------------------------------------------------------------------
// IT RUNS IN THE DEFAULT REALM, WHICH EVERY OTHER JOB LIKE IT AVOIDS.
//
// That is forced and it is worth knowing why rather than reading it as
// carelessness. **A client certificate is SHARED ACROSS TRUST REALMS at the
// handshake** (the root CLAUDE.md, *Trust realms*), and `GET /tls/sign-in`
// starts the session in the realm of the authority that signed the leaf —
// which, for a leaf under an anchor posted to `/tls/trust` as this job's is,
// is the DEFAULT realm, whatever prefix the request carried (`tls/CLAUDE.md`).
// So in a throwaway realm one of the nine protocols would drop out of a test
// whose whole point is that none of them does, unless that realm's own CA
// issued the leaf, which this job does not do. (This paragraph named the 8443
// and 9443 listeners until 2026-09-16, when both were deleted.)
//
// **KERBEROS LEFT THAT LIST ON 2026-09-15**, and this file has not moved with
// it: a trust realm whose `krb5.enabled` is on now has a Kerberos realm and a
// principal database of its own, so a throwaway realm COULD have a TGT of its
// own — it would have to be given a `krb5.realm` nothing else answers to, and
// the certificate half would still hold this job here. Doing it would be a way
// to exercise a realm's KDC end to end, which nothing does yet.
//
// What makes that safe is that **a global sign-out is keyed on an IDENTITY**.
// The username here is unique per run, so the sweep cannot reach any other
// job's session however many are open beside it — which is the same property
// a throwaway realm would have bought, obtained a different way.
//
// ---------------------------------------------------------------------------
// WHAT MUST DIE, AND WHAT CANNOT — THE TWO LISTS THIS FILE KEEPS APART.
//
// MUST DIE, and any survivor fails the test: every browser sign-on session,
// every access token, ID Token and refresh token, the bound LDAP connection,
// and the Kerberos TGT's ability to obtain anything further.
//
// CANNOT DIE, and a test that demanded it would be permanently red: an
// already-issued SAML assertion still verifies, and an already-issued Kerberos
// service ticket still decrypts with the key its service holds. Nothing
// consults this service when either is presented and nothing can be made to.
// **So this file asserts that they are DISOWNED and that they still WORK**,
// which is the honest pair — and it asserts the second as loudly as the first,
// because a future change that quietly pretended to recall one would be a mock
// teaching a client something false about every identity provider it will meet.
// ===========================================================================

"use strict";

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const assert = require("assert");
const zlib = require("zlib");
const serviceTrust = require("../tools/service_trust.js");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const krb5 = require("./krb5_drive.js");
const facts = require("./service_facts.js");
const ownPassword = require("./own_password");
const anchors = require("../tools/pep-credential.js");
const HttpStatus = require('../../common/http_status');
// The two scenario CAs this job posts. Removed when it finishes, pass or
// fail (#335). The truststore is service-wide and holds 32. tests/CLAUDE.md.
const addedAnchors = [];
// Certificates this job stored on default-realm entries (#1061), taken off
// when it finishes.
const storedHere = [];

// The verbs `pep-credential.js`'s `storeOnEntry()` and `forgetStored()` ask
// for: this job's own `postJson()`, and a GET of the same shape.
const storeVerbs = {
  get: async function (url) {
    const r = await fetch(url);
    const text = await r.text();
    let body = null;
    try {
      body = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in storeVerbs.get(): " + ((e && e.message) || e));
      body = null;
    }
    return { status: r.status, body: body, text: text };
  },
  post: function (url, payload) {
    return postJson(url, payload);
  }
};
const fixtures = require("./oauth_fixtures.js");

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason tests/protocol/wait_for.js gives.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_global_logout",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}
log.info("Log initialized. logLevel=" + log.level());

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

// The DEFAULT trust realm's Kerberos realm, which is where this job signs in.
// The socket on 88 is shared; since 2026-09-15 a trust realm with Kerberos
// on has a Kerberos realm of its own, told apart by this name
// (kerberos/CLAUDE.md).
//
// ASKED OF THE SERVICE WHEN THE LAUNCHER DOES NOT SAY (2026-09-18): a deployed
// service names its own realm (testidp's is IYASEC.IO), and a KDC asked about
// EXAMPLE.COM answers KDC_ERR_WRONG_REALM. See `kerberosFacts()`.
let KRB_REALM = process.env.KRB5_REALM || "";
// Every user account shares this one password in DEVELOPMENT mode — see
// kerberos/CLAUDE.md on why the KDC's permissiveness lives in its account
// policy. In PRODUCT mode a person's keys are derived from THEIR OWN password,
// so the AS-REQ presents PERSON_PASSWORD there (`kerberosFacts()`).
let KRB_PASSWORD = "password!";

// ---------------------------------------------------------------------------
// WHAT A REAL DEPLOYMENT WOULD HAVE PROVISIONED, SUPPLIED UP FRONT
// (2026-09-12).
//
// In PRODUCT mode this service invents no persona for a name, creates nobody
// because a sign-in named them, verifies every presented password, answers
// only a client that authenticates with a registered secret, and delivers a
// SAML response, a WS-Federation reply and an authorization code only to an
// address REGISTERED on the application's entry. The suite runs in
// development, where each of those is permissive — which is exactly why this
// job should not be relying on any of them. So the person is created with the
// attributes a real account carries and a password of at least twelve
// characters, that password is what every door below presents (the sign-in
// screen, the WS-Trust UsernameToken and the LDAP bind), and each application
// is registered with its identifier in every family it declares, the redirect
// URI, ACS URL and reply URL the requests below will be answered at, and a
// client secret the token requests present.
//
// **KERBEROS IS THE ONE DOOR THAT STILL LEANS ON THE MOCK**: the KDC's
// development-mode account policy is one shared password for any name, so the
// AS-REQ below presents that password and not the person's. A person's own
// keys are derived from their own password only in product mode
// (kerberos/CLAUDE.md). That is recorded here rather than papered over.
// ---------------------------------------------------------------------------
const PERSON_PASSWORD = "global-logout-Passw0rd!-" +
                        String(Date.now()).slice(-6);
const CLIENT_SECRET = "global-logout-client-secret-" +
                      String(Date.now()).slice(-6);
const MAIL_DOMAIN = "global-logout.test";

// HTTPS RETURN ADDRESSES (2026-09-18): a product-mode service refuses an
// http redirect URI other than a native application's loopback one (RFC 9700
// section 2.6), so every address this job registers is https, which is what a
// real relying party registers. Nothing listens there; each is read, not
// followed.
function redirectUriFor(application) {
  log.debug("Entering redirectUriFor().");
  log.debug("Leaving redirectUriFor().");
  return "https://" + application + ".example.com/cb";
}

function acsUrlFor(application) {
  log.debug("Entering acsUrlFor().");
  log.debug("Leaving acsUrlFor().");
  return "https://" + application + ".example.com/acs";
}

function replyUrlFor(application) {
  log.debug("Entering replyUrlFor().");
  log.debug("Leaving replyUrlFor().");
  return "https://" + application + ".example.com/wsfed";
}

var checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.debug("check passed: " + what);
  log.debug("Leaving check().");
}

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return base + "/admin-api" + path;
}

// ---------------------------------------------------------------------------
// A COOKIE JAR PER SIGN-IN, which is the whole reason this file can say
// anything about a GLOBAL sign-out.
//
// Five of these protocols share one browser session by design — that IS single
// sign-on — so driving them from one jar would produce ONE session and prove
// only that a sign-out can end one session. A jar each produces one session
// each, so the sweep has to be per-identity to pass.
// ---------------------------------------------------------------------------
function jar() {
  log.debug("Entering jar().");
  const store = {};
  log.debug("Leaving jar().");
  return {
    header: function () {
      log.debug("Entering header().");
      log.debug("Leaving header().");
      return Object.keys(store).map(function (k) {
        return k + "=" + store[k];
      }).join("; ");
    },
    take: function (res) {
      log.debug("Entering take().");
      (res.headers.getSetCookie ? res.headers.getSetCookie() : []).forEach(
        function (line) {
          const pair = line.split(";")[0];
          const i = pair.indexOf("=");
          store[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
        });
      log.debug("Leaving take().");
    },
    has: function () {
      log.debug("Entering has().");
      log.debug("Leaving has().");
      return Object.keys(store).length > 0;
    },
    value: function () {
      log.debug("Entering value().");
      log.debug("Leaving value().");
      return (store.sts_session || store["__Host-sts_session"]) || "";
    }
  };
}

// One request, one body read. The double-read is the trap a hand-rolled driver
// falls into every time, so it is closed here rather than at each call site.
async function hop(cookies, url, options) {
  log.debug("Entering hop().");
  const o = Object.assign({ redirect: "manual", headers: {} }, options || {});
  if (cookies && cookies.has()) o.headers.cookie = cookies.header();
  const r = await fetch(url, o);
  if (cookies) cookies.take(r);
  const body = r.status >= HttpStatus.MULTIPLE_CHOICES && r
    .status < HttpStatus.BAD_REQUEST ? "" : await r.text();
  log.debug("Leaving hop().");
  return { status: r.status, headers: r.headers, body: body, url: url };
}

// Follow redirects until the browser would LEAVE this service, which is where
// every one of these flows ends: at the relying party's own address, carrying
// whatever the protocol hands over.
async function follow(cookies, url, options) {
  log.debug("Entering follow().");
  let r = await hop(cookies, url, options);
  for (let n = 0; r.status >= HttpStatus.MULTIPLE_CHOICES && r
    .status < HttpStatus.BAD_REQUEST && n < 12; n += 1) {
    const loc = r.headers.get("location");
    if (!loc) break;
    const next = new URL(loc, r.url).toString();
    if (!urls.isUnder(next, base)) {
      log.debug("Leaving follow().");
      return { r: r, landed: next };
    }
    r = await hop(cookies, next);
  }
  log.debug("Leaving follow().");
  return { r: r, landed: r.url };
}

function hiddenFields(html) {
  log.debug("Entering hiddenFields().");
  const body = new URLSearchParams();
  [...html.matchAll(/<input[^>]*type="hidden"[^>]*>/g)].forEach(function (m) {
    const n = m[0].match(/name="([^"]+)"/);
    const v = m[0].match(/value="([^"]*)"/);
    if (n) body.set(n[1], v ? v[1] : "");
  });
  log.debug("Leaving hiddenFields().");
  return body;
}

// THE SIGN-IN SCREEN AND THE CONSENT SCREEN, answered wherever they appear.
// Both are pages of the sign-in surface since #571 and #576; the loop is bounded because a flow that kept
// redrawing one would otherwise hang rather than fail.
async function throughTheScreens(cookies, started, username) {
  log.debug("Entering throughTheScreens().");
  let r = started.r;
  let landed = started.landed;
  for (let step = 0; step < 4 && r.status === HttpStatus.OK; step += 1) {
    // THE SIGN-IN SCREEN IS ITS SHELL SINCE #571, a static page over
    // `/authn-api`: answered through the one helper, and the flow followed
    // from where its answer says, as from the form's 303.
    if (/\/authn\/signin\.js/.test(r.body)) {
      const answer = await authnSignin.submit(base, r.url,
        { action: "login", username: username, password: PERSON_PASSWORD },
        { cookie: cookies && cookies.has() ? cookies.header() : "" });
      if (cookies) {
        cookies.take({ headers: answer.headers });
      }
      if (answer.next !== "redirect") {
        r = { status: answer.status, headers: answer.headers,
              body: JSON.stringify(answer.json), url: r.url };
        break;
      }
      ({ r, landed } = await follow(cookies, answer.location));
    } else if (authnSignin.isConsent(r.url)) {
      // THE CONSENT SCREEN IS ITS SHELL SINCE #576, a page of the same
      // surface over `/authn-api/consent`: answered through the one helper,
      // and the flow followed from where its answer says.
      const answer = await authnSignin.consentFor(r.url,
        cookies && cookies.has() ? cookies.header() : "");
      if (cookies) {
        cookies.take({ headers: answer.headers });
      }
      if (answer.next !== "redirect") {
        r = { status: answer.status, headers: answer.headers,
              body: answer.text || JSON.stringify(answer.json), url: r.url };
        break;
      }
      ({ r, landed } = await follow(cookies, answer.location));
    } else {
      break;
    }
  }
  log.debug("Leaving throughTheScreens().");
  return { r: r, landed: landed };
}

// ---------------------------------------------------------------------------
// THE NINE SIGN-INS. Each returns what the assertions afterwards need to name
// what it made — a session cookie, a token, an artifact — and each takes the
// application to authenticate against, which is the ONLY difference between
// the two scenarios.
// ---------------------------------------------------------------------------

async function oidcAuthorizationCode(username, application) {
  log.debug("Entering oidcAuthorizationCode().");
  const cookies = jar();
  // PKCE ON EVERY AUTHORIZATION REQUEST (2026-09-18): a product-mode service
  // asks every request for a transaction-specific challenge.
  const pair = fixtures.pkce();
  const started = await follow(cookies, base + "/oauth2/authorize" +
    "?response_type=code&scope=" + encodeURIComponent("openid profile") +
    "&client_id=" + encodeURIComponent(application) +
    "&redirect_uri=" + encodeURIComponent(redirectUriFor(application)) +
    "&code_challenge=" + pair.challenge + "&code_challenge_method=S256" +
    "&nonce=n-" + Date.now() + "&state=st");
  const done = await throughTheScreens(cookies, started, username);
  const code = new URL(done.landed).searchParams.get("code");
  assert.ok(code, "the OIDC authorization code flow should end at the " +
    "client's redirect URI carrying a code; it landed " +
    "on " + done.landed.slice(0, 160) + " (HTTP " + done.r.status + ": " +
    String(done.r.body || "").replace(/\s+/g, " ").slice(0, 300) + ")");
  const tok = await fetch(base + "/oauth2/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: code, client_id: application,
      client_secret: CLIENT_SECRET, code_verifier: pair.verifier,
      redirect_uri: redirectUriFor(application) }).toString() });
  const body = await tok.json();
  assert.strictEqual(tok.status, HttpStatus.OK,
    "the code should redeem; the token endpoint answered " + tok.status + " " +
    JSON.stringify(body).slice(0, 200));
  log.debug("Leaving oidcAuthorizationCode().");
  return { protocol: "OIDC authorization code", cookies: cookies,
           accessToken: body.access_token, refreshToken: body.refresh_token,
           idToken: body.id_token };
}

async function oauth2AuthorizationCode(username, application) {
  log.debug("Entering oauth2AuthorizationCode().");
  // NO `openid` SCOPE, which is what makes this a different protocol from the
  // one above rather than the same flow twice: plain OAuth 2.0 issues no ID
  // Token, so the set it produces is a different shape.
  const cookies = jar();
  const pair = fixtures.pkce();
  const started = await follow(cookies, base + "/oauth2/authorize" +
    "?response_type=code&scope=" + encodeURIComponent("api") +
    "&client_id=" + encodeURIComponent(application) +
    "&redirect_uri=" + encodeURIComponent(redirectUriFor(application)) +
    "&code_challenge=" + pair.challenge + "&code_challenge_method=S256" +
    "&state=st");
  const done = await throughTheScreens(cookies, started, username);
  const code = new URL(done.landed).searchParams.get("code");
  assert.ok(code, "the OAuth 2.0 authorization code flow should end carrying " +
    "a code; it landed on " + done.landed.slice(0, 160) + " (HTTP " +
    done.r.status + ": " +
    String(done.r.body || "").replace(/\s+/g, " ").slice(0, 300) + ")");
  const tok = await fetch(base + "/oauth2/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: code, client_id: application,
      client_secret: CLIENT_SECRET, code_verifier: pair.verifier,
      redirect_uri: redirectUriFor(application) }).toString() });
  const body = await tok.json();
  assert.strictEqual(tok.status, HttpStatus.OK,
                     "the code should redeem; got " + tok.status);
  log.debug("Leaving oauth2AuthorizationCode().");
  return { protocol: "OAuth 2.0 authorization code", cookies: cookies,
           accessToken: body.access_token, refreshToken: body.refresh_token };
}

// A SAML 2.0 AuthnRequest on the HTTP Redirect binding: DEFLATE with no
// zlib header (raw), then base64, then URL-encode. Getting the deflate wrong
// is the classic SAML mistake and it fails as "the request does not parse",
// which names neither the compression nor the binding.
//
// A SIGNED message carries its Destination — the endpoint it is sent to, here
// /saml2/sso — because saml-bindings-2.0-os section 3.4.5.2 requires it, and
// the service refuses one without it (STS-SAML-0085, a 400 page). Without it
// this job's SAML 2.0 sign-in was refused from about 2026-10-10 and, being
// only a warning then, nobody noticed; sts_idp_initiated_saml.js was fixed
// the same way (#715).
function authnRequest(application) {
  log.debug("Entering authnRequest().");
  const xml = '<samlp:AuthnRequest ' +
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
    'ID="_gl' + Date.now() + '" Version="2.0" ' +
    'IssueInstant="' + new Date().toISOString() + '" ' +
    'Destination="' + base + '/saml2/sso" ' +
    'AssertionConsumerServiceURL="' + acsUrlFor(application) + '" ' +
    'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">' +
    '<saml:Issuer>' + application + '</saml:Issuer>' +
    '</samlp:AuthnRequest>';
  log.debug("Leaving authnRequest().");
  return zlib.deflateRawSync(Buffer.from(xml, "utf8")).toString("base64");
}

// THE SERVICE PROVIDER SIGNS ITS AUTHNREQUEST (2026-09-18). A product-mode
// service refuses an unsigned one (saml2.requireSignedAuthnRequests), so each
// SAML application this job registers carries this run's signing certificate
// (`samlSigningCertificate`, createApplication() below) and the request is
// signed on the HTTP Redirect binding — SAML bindings section 3.4.4.1, the
// signature over `SAMLRequest`, `RelayState` and `SigAlg` as they appear in
// the query. Signed in both modes: a development service verifies a present
// signature too.
let spCredential = null;

// An RSA-3072 key pair as node-forge objects. 3072 because product holds a
// key that signs XML, and a new peer certificate, to 3072
// (saml.xmlSignatureMinRsaBits, keys.peerRsaMinBits; #2479); made by node
// rather than by forge, whose pure-JavaScript generation takes seconds at
// that size.
function forgeRsaPair(forge) {
  log.debug("Entering forgeRsaPair().");
  const pair = require("crypto").generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs1", format: "pem" } });
  log.debug("Leaving forgeRsaPair().");
  return { privateKey: forge.pki.privateKeyFromPem(pair.privateKey),
           publicKey: forge.pki.publicKeyFromPem(pair.publicKey) };
}

function samlSpCredential() {
  log.debug("Entering samlSpCredential().");
  if (!spCredential) {
    const forge = require("node-forge");
    const keys = forgeRsaPair(forge);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = "01" + nodeCryptoHex(8);
    cert.validity.notBefore = new Date(Date.now() - 60000);
    cert.validity.notAfter = new Date(Date.now() + 3600 * 1000);
    const name = [{ name: "commonName", value: "global-logout SP" }];
    cert.setSubject(name);
    cert.setIssuer(name);
    cert.sign(keys.privateKey, forge.md.sha256.create());
    spCredential = {
      certificatePem: forge.pki.certificateToPem(cert),
      privateKeyPem: forge.pki.privateKeyToPem(keys.privateKey) };
  }
  log.debug("Leaving samlSpCredential().");
  return spCredential;
}

function nodeCryptoHex(bytes) {
  log.debug("Entering nodeCryptoHex().");
  log.debug("Leaving nodeCryptoHex().");
  return require("crypto").randomBytes(bytes).toString("hex");
}

function signedRedirectQuery(samlRequest, relayState) {
  log.debug("Entering signedRedirectQuery().");
  const sigAlg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
  const signed = "SAMLRequest=" + encodeURIComponent(samlRequest) +
    "&RelayState=" + encodeURIComponent(relayState) +
    "&SigAlg=" + encodeURIComponent(sigAlg);
  const signature = require("crypto").sign("sha256", Buffer.from(signed),
    samlSpCredential().privateKeyPem).toString("base64");
  log.debug("Leaving signedRedirectQuery().");
  return signed + "&Signature=" + encodeURIComponent(signature);
}

async function saml2Sso(username, application) {
  log.debug("Entering saml2Sso().");
  const cookies = jar();
  const started = await follow(cookies, base + "/saml2/sso?" +
    signedRedirectQuery(authnRequest(application), "gl"));
  const done = await throughTheScreens(cookies, started, username);
  assert.ok(/SAMLResponse/.test(done.r.body || ""),
    "SAML 2.0 Web Browser SSO should end on the self-submitting POST form " +
    "carrying a SAMLResponse; it answered " + done.r.status + " with " +
    String(done.r.body || "").replace(/\s+/g, " ").slice(0, 200));
  log.debug("Leaving saml2Sso().");
  return { protocol: "SAML 2.0", cookies: cookies };
}

async function saml11Sso(username, application) {
  log.debug("Entering saml11Sso().");
  // SAML 1.1 HAS NO REQUEST MESSAGE — the inter-site transfer service is
  // entered with a TARGET and the relying party is named by `providerId`.
  // That is the single biggest difference from the profile above and is why
  // this service implements the two separately.
  //
  // THE RELYING PARTY STARTS IT (the Shibboleth 1.3 AuthnRequest profile:
  // `providerId`, `shire`, `target`, `time`). `shire` is what makes it a
  // relying-party-initiated sign-in, answered by default
  // (saml11.spInitiatedSso); without one it is identity-provider-initiated,
  // off by default (#426, #711, #714). It also names the address: the
  // unscoped /saml11/sso reads no registered assertion consumer without one,
  // so a development service answered "There is nowhere to send it"
  // (STS-SAML-0028). The shire is the address the entry registers
  // (createApplication()), which is what a product service compares it with.
  const cookies = jar();
  const started = await follow(cookies, base + "/saml11/sso" +
    "?TARGET=" +
    encodeURIComponent("http://" + application + ".example.com/target") +
    "&shire=" + encodeURIComponent(acsUrlFor(application)) +
    "&providerId=" + encodeURIComponent(application) +
    "&time=" + Math.floor(Date.now() / 1000));
  const done = await throughTheScreens(cookies, started, username);
  assert.ok(/SAMLResponse/.test(done.r.body || ""),
    "the SAML 1.1 Browser/POST profile should end on the self-submitting " +
    "form carrying a SAMLResponse; it answered " + done.r.status + " with " +
    String(done.r.body || "").replace(/\s+/g, " ").slice(0, 200));
  log.debug("Leaving saml11Sso().");
  return { protocol: "SAML 1.1", cookies: cookies };
}

async function wsFederation(username, application) {
  log.debug("Entering wsFederation().");
  const cookies = jar();
  const started = await follow(cookies, base + "/wsfed?wa=wsignin1.0&wtrealm=" +
    encodeURIComponent(application));
  const done = await throughTheScreens(cookies, started, username);
  assert.ok(/wresult|RequestSecurityTokenResponse/.test(done.r.body || ""),
    "the WS-Federation passive requestor profile should end on the form " +
    "carrying wresult; it answered " + done.r.status + " with " +
    String(done.r.body || "").replace(/\s+/g, " ").slice(0, 200));
  log.debug("Leaving wsFederation().");
  return { protocol: "WS-Federation", cookies: cookies };
}

async function wsTrust(username, application) {
  log.debug("Entering wsTrust().");
  // THE SESSION HERE IS NEW (2026-09-05). Before it, this exchange issued an
  // assertion and signed nobody in, so the credential belonged to nobody a
  // sign-out could find.
  const cookies = jar();
  const rst = '<?xml version="1.0" encoding="UTF-8"?>' +
    '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">' +
    '<soap:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/' +
    '2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">' +
    '<wsse:UsernameToken><wsse:Username>' + username + '</wsse:Username>' +
    '<wsse:Password>' + PERSON_PASSWORD +
    '</wsse:Password></wsse:UsernameToken></wsse:Security></soap:Header>' +
    '<soap:Body><wst:RequestSecurityToken ' +
    'xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512">' +
    '<wst:RequestType>' +
    'http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>' +
    '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy">' +
    '<wsa:EndpointReference ' +
    'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' +
    application +
    '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>' +
    '</wst:RequestSecurityToken></soap:Body></soap:Envelope>';
  const r = await hop(cookies, base + "/sts", {
    method: "POST", headers: { "content-type": "application/soap+xml" },
    body: rst });
  assert.strictEqual(r.status, HttpStatus.OK,
    "the WS-Trust endpoint should issue; it answered " + r.status + " " +
    String(r.body).slice(0, 200));
  assert.ok(/Assertion/.test(r.body),
            "and the RSTR should carry an assertion.");
  log.debug("Leaving wsTrust().");
  return { protocol: "WS-Trust", cookies: cookies };
}

// THE REALM AND THE PASSWORD THE KDC WILL ACCEPT, from the service itself.
let kerberosAsked = false;

async function kerberosFacts() {
  log.debug("Entering kerberosFacts().");
  if (!kerberosAsked) {
    kerberosAsked = true;
    const apiBase = base + "/admin-api";
    if (!KRB_REALM) {
      KRB_REALM = String(await facts.setting(apiBase, "krb5.realm") ||
                         "EXAMPLE.COM");
    }
    if (await facts.isProduct(apiBase)) {
      KRB_PASSWORD = PERSON_PASSWORD;
    }
  }
  log.debug("Leaving kerberosFacts(). " + KRB_REALM);
}

async function kerberos(username) {
  log.debug("Entering kerberos().");
  await kerberosFacts();
  const got = await krb5.getTgt(base, KRB_REALM, username, KRB_PASSWORD);
  assert.ok(got.ok, "the KDC should issue a TGT for " + username);
  log.debug("Leaving kerberos().");
  return { protocol: "Kerberos", tgt: true };
}

// ---------------------------------------------------------------------------
// X.509 CLIENT CERTIFICATE. A CA and a leaf are made here rather than
// committed, for the reason every key in this repository is generated on
// start: a certificate in a repository is a private key in a repository.
//
// THE COMMON NAME IS THE USERNAME and that is the whole point of the section:
// `tls/tls_server.js` signs in the CN of a leaf under an installed anchor, so a
// certificate naming this person signs in the SAME person the other eight
// protocols did — one identity, nine doors —
// which is what makes a single global sign-out the right question to ask.
// ---------------------------------------------------------------------------
// A serial that differs per person and per certificate. Hex, because that is
// what a serial is, and short enough to read in a log line.
function serialFor(username, suffix) {
  log.debug("Entering serialFor().");
  let hash = 0;
  String(username).split("").forEach(function (ch) {
    hash = ((hash * 31) + ch.charCodeAt(0)) & 0xffffff;
  });
  log.debug("Leaving serialFor().");
  return hash.toString(16).padStart(6, "0") + suffix;
}

async function makeCertificate(username) {
  log.debug("Entering makeCertificate().");
  const forge = require("node-forge");
  const list = await require("./test_crl_host.js").reserve("ca");
  const caKeys = forgeRsaPair(forge);
  const ca = forge.pki.createCertificate();
  ca.publicKey = caKeys.publicKey;
  ca.serialNumber = serialFor(username, "01");
  ca.validity.notBefore = new Date(Date.now() - 60000);
  ca.validity.notAfter = new Date(Date.now() + 3600 * 1000);
  // ---------------------------------------------------------------------
  // THE CA'S NAME CARRIES THE USERNAME, AND THAT IS NOT DECORATION.
  //
  // This function is called once per SCENARIO and mints a fresh CA KEY every
  // time. With one fixed name, the two scenarios posted two different keys
  // under the SAME subject DN to `/tls/trust` — and a truststore holding two
  // anchors with one subject is a truststore that verifies against whichever
  // it finds first. The second scenario's handshake was then refused with
  // `RSA_padding_check_PKCS1_type_1:invalid padding`, which is openssl saying
  // "I checked this signature with the wrong public key".
  //
  // **AND THE JOB PASSED**, because a refused sign-in here is NOTED and the
  // scenario carries on with nine protocols instead of ten — so half the
  // certificate-session coverage in this suite was quietly absent, in every
  // stack, for as long as there have been two scenarios. It surfaced on
  // 2026-09-09 only because the throwaway path started reaching this listener
  // at all.
  //
  // The serial goes with it for the same reason: an issuer DN and a serial are
  // what a certificate is IDENTIFIED by, and two different certificates
  // claiming both is the shape that confuses a cache as well as a store.
  // ---------------------------------------------------------------------
  const caName = [{ name: "commonName",
                    value: "global-logout test CA for " + username }];
  ca.setSubject(caName);
  ca.setIssuer(caName);
  ca.setExtensions([{ name: "basicConstraints", cA: true }]);
  ca.sign(caKeys.privateKey, forge.md.sha256.create());

  const leafKeys = forgeRsaPair(forge);
  const leaf = forge.pki.createCertificate();
  leaf.publicKey = leafKeys.publicKey;
  leaf.serialNumber = serialFor(username, "02");
  leaf.validity.notBefore = new Date(Date.now() - 60000);
  leaf.validity.notAfter = new Date(Date.now() + 3600 * 1000);
  leaf.setSubject([{ name: "commonName", value: username },
                   { name: "organizationName", value: "iya-sts global " +
                                                      "logout test" }]);
  leaf.setIssuer(caName);
  // THE CA'S OWN LIST (#174). A product-mode service refuses, under
  // hard-fail, a certificate from an authority it does not hold that names no
  // CRL and no OCSP responder — nobody could ever revoke it — so the leaf names
  // one, served from this process (`test_crl_host.js`) for as long as the
  // certificate is presented.
  leaf.setExtensions([{ name: "basicConstraints", cA: false },
                      { name: "extKeyUsage", clientAuth: true },
                      { name: "cRLDistributionPoints",
                        altNames: [{ type: 6, value: list.url }] }]);
  leaf.sign(caKeys.privateKey, forge.md.sha256.create());
  const caPem = forge.pki.certificateToPem(ca);
  await list.publish({ pem: caPem,
                       privateKeyPem: forge.pki.privateKeyToPem(
                           caKeys.privateKey) });

  log.debug("Leaving makeCertificate().");
  return { caPem: caPem,
           certPem: forge.pki.certificateToPem(leaf),
           keyPem: forge.pki.privateKeyToPem(leafKeys.privateKey) };
}

async function x509(username) {
  log.debug("Entering x509().");
  const https = require("https");
  const pki = await makeCertificate(username);

  // The anchor goes in through `tests/tools/pep-credential.js`'s
  // `trustAnchor()` (2026-09-18; `trustRecorded()` since #1307): the GATED
  // door, POST /admin-api/tls/trust/add, first — the only one a
  // product-mode service opens, persisted so every node of a cluster
  // applies it, and since #597 the only one.
  // Recorded before it is posted (#1307): an add applied but answered late
  // is still removed when the job finishes.
  const installed = await anchors.trustRecorded(base, pki.caPem,
                                                addedAnchors);
  assert.ok(installed.ok,
    "the test CA should be accepted as a trust anchor; it answered " +
    (installed.status || "") + " " + String(installed.why ||
                                            installed.body || "")
      .slice(0, 200));
  // STORED ON THE PERSON'S ENTRY (#1061, rcbj 2026-10-27): an outside
  // authority's certificate signs in only as the one entry storing it in
  // `userCertificate`, never by its CN — which this leaf carries as
  // `username`, and which is no longer what makes it this person.
  storedHere.push(await anchors.storeOnEntry(storeVerbs, base, "", username,
                                             pki.certPem));

  // **THE MAIN PORT, SINCE 2026-09-16.** This dialled `STS_MTLS_PORT` (9443),
  // the listener that required a client certificate at the handshake; it and
  // 8443 were deleted, and the sign-in they performed as a side effect of
  // being reached is now `GET /tls/sign-in` on the port everything else
  // answers on. That port asks every connection for a certificate and requires
  // none, so this request is the same one with a path on it.
  const url = new URL(base);
  const port = Number(url.port || 443);
  const host = url.hostname;
  // **THE TRUSTSTORE IS APPLIED WITH `setSecureContext()` AND THE NEXT
  // HANDSHAKE IS JUDGED AGAINST IT** — which is not quite the same as "the
  // anchor is usable the instant the POST returns". A connection opened in the
  // same tick as the install is refused during the handshake, and node reports
  // that as a bare `socket hang up` with nothing in it about certificates. So
  // the connection is retried rather than the anchor being assumed live, and
  // the assertion below is then about the SIGN-IN rather than about a race.
  //
  // **THE RETRY IS STILL NEEDED ON THIS PORT.** `trustClientCertificatesOn()`
  // re-keys the main port's context the same way, and the race is the install
  // against the handshake rather than anything about which socket it was.
  const connect = function () {
    log.debug("Entering connect().");
    log.debug("Leaving connect().");
    return new Promise(function (resolve, reject) {
      const req = https.request({
        host: host, port: port, path: "/tls/sign-in", method: "GET",
        cert: pki.certPem, key: pki.keyPem,
        // What is under test is the CLIENT certificate, and the SERVER's is
        // verified as well, chain and name, against the service's chain
        // (tools/service_trust.js): it is certified under the service Root,
        // `tls/CLAUDE.md`, and nothing here needs it unverified.
        ca: serviceTrust.trustedCa(),
        // A full handshake every time: a session resumed from a try made
        // before the anchor arrived keeps that handshake's "not verified"
        // (`sts_console_bootstrap_product.js`, 2026-10-07).
        agent: false
      }, function (res) {
        let body = "";
        res.on("data", function (d) { body += d; });
        res.on("end", function () {
          resolve({ status: res.statusCode, body: body.slice(0, 600),
                    cookie: (res.headers["set-cookie"] || []).join("; ") });
        });
      });
      req.on("error", reject);
      req.end();
    });
  };
  // **THE LOOP RETRIES ON A SIGN-IN THAT DID NOT HAPPEN, NOT ONLY ON A THROWN
  // CONNECTION**, and that is the one thing this move had to change. 9443
  // refused the handshake outright while the anchor was still landing, so a
  // race showed up as an exception. This port requires no certificate, so the
  // same race completes the handshake with `authorized` false and gets a tidy
  // 200 saying `signedIn: false` — which the old loop would have accepted as
  // the answer and failed on, blaming the sign-in.
  let reply = null;
  let lastError = null;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    try {
      reply = await connect();
      if (/sts_session=/.test(reply.cookie || "")) {
        break;
      }
      lastError = new Error("answered " + reply.status + " with no session " +
                            "cookie: " + reply.body);
    } catch (e) {
      // Kept for the assertion below, which quotes it if every attempt fails.
      lastError = e;
    }
    await new Promise(function (r) { setTimeout(r, 250); });
  }
  assert.ok(reply, "GET /tls/sign-in refused every attempt: " +
    (lastError && lastError.message) + ". It signs in the holder of a client " +
    "certificate that verifies against an anchor at /tls/trust, and this " +
    "test installed one — so a refusal here is the anchor not taking rather " +
    "than the certificate being wrong.");
  assert.strictEqual(reply.status, HttpStatus.OK,
    "GET /tls/sign-in should answer a connection carrying a verified " +
    "certificate; it answered " + reply.status);
  const match = /sts_session=([A-Za-z0-9_-]+)/.exec(reply.cookie || "");
  assert.ok(match,
    "A VERIFIED CLIENT CERTIFICATE MUST START A SESSION (2026-09-05). The " +
    "route answered 200 and set no session cookie, so either the sign-in " +
    "did not happen or the cookie was written on a response object that " +
    "could not carry it — which is exactly the half-state setCookieHeader() " +
    "was added to close. Set-Cookie was: " + (reply.cookie || "(none)") +
    "; the body was: " + reply.body);
  log.debug("Leaving x509().");
  return { protocol: "X.509 client certificate", sessionId: match[1] };
}

// ---------------------------------------------------------------------------
// AN LDAP BIND. The session here is the CONNECTION — RFC 4511 section 4.2: a
// Bind sets the authorization state of a connection, and it lasts until the
// next Bind, an Unbind, or the socket closing. So "ending it" means the server
// closing the socket, which is what the assertion after the sign-out watches
// for.
// ---------------------------------------------------------------------------
// THE DIRECTORY'S OWN BASE DN, AND LDAPS WHERE THE SERVICE ASKS FOR IT
// (2026-09-18). The DN was `dc=example,dc=com` unless a launcher said
// otherwise, and a deployed directory has its own (testidp's is
// dc=iyasec,dc=io); a PRODUCT-mode directory also refuses a simple bind in the
// clear ("Confidentiality Required"), so the bind goes over LDAPS on 636 there.
async function ldapBind(username) {
  log.debug("Entering ldapBind().");
  const apiBase = base + "/admin-api";
  // The default realm's tree is the RFC 2247 mapping of `global.domain`
  // since that setting replaced `ldap.baseDn` (2026-09-18).
  const domain = String(await facts.setting(apiBase, "global.domain") ||
                        "example.com");
  const baseDn = process.env.STS_LDAP_BASE_DN ||
                 "dc=" + domain.split(".").join(",dc=");
  const secure = await facts.isProduct(apiBase);
  log.debug("Leaving ldapBind().");
  return ldapBindTo(username, baseDn, secure);
}

function ldapBindTo(username, baseDn, secure) {
  log.debug("Entering ldapBindTo().");
  log.debug("Leaving ldapBindTo().");
  return new Promise(function (resolve, reject) {
    let ldap;
    try {
      ldap = require("ldapjs");
    } catch (e) {
      reject(new Error("ldapjs is not resolvable from this job: " + e.message));
      return;
    }
    const port = secure ? Number(process.env.STS_LDAPS_PORT || 636)
                        : Number(process.env.STS_LDAP_PORT || 389);
    const host = new URL(base).hostname;
    const client = ldap.createClient({
      url: (secure ? "ldaps://" : "ldap://") + host + ":" + port,
      reconnect: false });
    let closed = false;
    // An error handler is not optional: without one, a socket the server
    // closes throws out of the client and takes the job down instead of
    // failing an assertion.
    client.on("error", function () {});
    client.on("close", function () { closed = true; });
    const dn = "uid=" + username + ",ou=users," + baseDn;
    client.bind(dn, PERSON_PASSWORD, function (err) {
      if (err) {
        reject(new Error("the bind was refused, and this directory refuses " +
                         "none: " + err.message));
        return;
      }
      resolve({ protocol: "LDAP", client: client, dn: dn,
                wasClosed: function () {
                  log.debug("Entering wasClosed().");
                  log.debug("Leaving wasClosed().");
                  return closed;
                } });
    });
  });
}

// ---------------------------------------------------------------------------
// READING THE WORLD BACK. Three questions, each asked at the door that would
// answer it for a real client rather than at the console's own list — which is
// the rule `sts_admin_api_operations.js` states for revocation and which
// matters more here, because the console is the thing performing the act.
// ---------------------------------------------------------------------------

// Is this token alive? Asked at RFC 7662 introspection, which is where a
// resource server would ask.
async function introspectActive(token) {
  log.debug("Entering introspectActive().");
  if (!token) {
    log.debug("Leaving introspectActive().");
    return false;
  }
  const r = await fetch(base + "/oauth2/introspect", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "token=" + encodeURIComponent(token) });
  const body = await r.json();
  log.debug("Leaving introspectActive().");
  return body.active === true;
}

// Is this browser session alive? Asked by USING it: a request to the
// authorization endpoint that comes back with a code rather than a login
// screen is a session that still works. That is a stronger question than
// reading /admin-api/sessions, which is the console's own opinion.
let lastProbe = "";

async function sessionStillSignsIn(cookies, application) {
  log.debug("Entering sessionStillSignsIn().");
  const started = await follow(cookies, base + "/oauth2/authorize" +
    "?response_type=code&scope=" + encodeURIComponent("openid") +
    "&client_id=" + encodeURIComponent(application) +
    "&redirect_uri=" + encodeURIComponent(redirectUriFor(application)) +
    "&code_challenge=" + fixtures.pkce().challenge +
    "&code_challenge_method=S256" +
    "&prompt=none&state=probe");
  // `prompt=none` is what makes this a QUESTION rather than a second sign-in:
  // OIDC Core section 3.1.2.1 says the server must not display any
  // authentication UI, so a live session answers with a code and a dead one
  // answers `login_required` instead of drawing the screen.
  const landed = String(started.landed || "");
  // What the last probe saw, for the assertion's message.
  lastProbe = "HTTP " + started.r.status + " at " + landed.slice(0, 300) +
    " " + String(started.r.body || "").replace(/\s+/g, " ").slice(0, 200);
  if (landed.indexOf("code=") >= 0) {
    log.debug("Leaving sessionStillSignsIn().");
    return true;
  }
  if (/login_required|interaction_required/.test(landed)) {
    log.debug("Leaving sessionStillSignsIn().");
    return false;
  }
  log.debug("Leaving sessionStillSignsIn().");
  // A login screen drawn in the body is the same answer as login_required and
  // arrives when the flow did not redirect at all.
  return !/\/authn\/signin\.js/.test(started.r.body || "");
}

async function issuedFor(username) {
  log.debug("Entering issuedFor().");
  const r = await fetch(api("/tokens?per=500"));
  const body = await r.json();
  const key = String(username).toLowerCase();
  log.debug("Leaving issuedFor().");
  return (body.issued || []).filter(function (row) {
    return String(row.username || "").toLowerCase() === key ||
           String(row.sub || "").toLowerCase().indexOf(key) >= 0 ||
           String(row.subject || "").toLowerCase().indexOf(key) >= 0;
  });
}

async function liveSessionsFor(username) {
  log.debug("Entering liveSessionsFor().");
  // `q` narrows on the server: other lanes hold sessions at the same time,
  // so page one of everything need not hold this person's.
  const r = await fetch(api("/sessions?per=500&q=" +
                            encodeURIComponent(username)));
  const body = await r.json();
  const rows = body.sessions || body.rows || [];
  const key = String(username).toLowerCase();
  log.debug("Leaving liveSessionsFor().");
  return rows.filter(function (row) {
    return String(row.username || row.key || "").toLowerCase()
                                                .indexOf(key) >= 0;
  });
}

// THE SESSIONS LEFT AFTER A GLOBAL SIGN-OUT, WAITED FOR ONLY WHERE THE LISTING
// IS KNOWN TO LAG (2026-09-15, #51). With several nodes, a bind held on
// another node is closed by an instruction that node acts on when the row
// reaches it, and its per-node connection table is republished 250ms after
// the close (ldap/CLAUDE.md, *And across NODES*) — so the list read the
// instant the sign-out answers can still name a connection that is being
// closed. Measured on two local nodes the close lands 4–22ms after the
// answer; against three Fargate nodes on RDS the first run read one LDAP row
// that had not yet left the table. So with STS_TEST_CLUSTER_NODES above one,
// and ONLY while every survivor is an LDAP connection, the list is read again
// for up to fifteen seconds. A browser session, a token or anything else that
// survives is reported at once, exactly as before, and an LDAP row still there
// after the wait is the failure it always was.
async function sessionsAfterTheSweep(username) {
  log.debug("Entering sessionsAfterTheSweep().");
  const nodes = Number(process.env.STS_TEST_CLUSTER_NODES || 1);
  let rows = await liveSessionsFor(username);
  const onlyConnections = function (list) {
    return list.length > 0 && list.every(function (r) {
      return /^ldap/i.test(String(r.protocol || ""));
    });
  };
  if (nodes > 1 && onlyConnections(rows)) {
    const started = Date.now();
    while (Date.now() - started < 15000 && onlyConnections(rows)) {
      await new Promise(function (resolve) { setTimeout(resolve, 500); });
      rows = await liveSessionsFor(username);
    }
    log.info("  waited " + (Date.now() - started) + "ms for another node's " +
             "LDAP connection table to catch up with the sign-out; " +
             rows.length + " row(s) left.");
  }
  log.debug("Leaving sessionsAfterTheSweep().");
  return rows;
}

// ---------------------------------------------------------------------------
// SETTING THE WORLD UP. Everything is configured BEFORE anybody authenticates,
// which is the shape this test was asked for and is also the only shape that
// can fail honestly: an application created on first sight would mean a
// sign-in that failed for a missing entry looked the same as one that failed
// for a missing session.
// ---------------------------------------------------------------------------
async function postJson(url, payload) {
  log.debug("Entering postJson().");
  const r = await fetch(url, { method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload || {}) });
  const text = await r.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in postJson(): " + ((e && e.message) || e));
    // Not JSON; `text` carries the answer into every message that quotes it.
    body = null;
  }
  log.debug("Leaving postJson().");
  return { status: r.status, body: body, text: text };
}

async function createUser(username) {
  log.debug("Entering createUser().");
  const r = await postJson(api("/users/create"), {
    username: username, invent: false,
    attributes: { cn: "Global Logout " + username, givenName: "Global",
                  sn: username, displayName: "Global Logout " + username,
                  mail: username + "@" + MAIL_DOMAIN },
    credential: "password",
    password: ownPassword.temporaryFor(PERSON_PASSWORD) });
  assert.ok(r.status === HttpStatus.OK || /already/i.test(r.text),
    "the person should be created before anybody signs in; POST " +
    "/users/create answered " + r.status + " " + r.text.slice(0, 200));
  // Temporary, then the person's own (#2160, `own_password.js`): every
  // protocol below presents PERSON_PASSWORD, and in product a typed one is
  // temporary.
  await ownPassword.ownPassword(base, username, PERSON_PASSWORD,
    function (who, value) {
      return postJson(api("/users/set-password"),
                      { user: who, password: value });
    });
  log.debug("Leaving createUser().");
}

// THE DEFAULT ROLE, which is EVERYBODY — and it is applied by setting NOTHING.
// An application that names no required role requires EVERYBODY, everybody
// holds it and nothing is refused, which is exactly how this service behaved
// before roles existed. Writing the name onto the entry would be a different
// test: it would be asserting that a CONFIGURED requirement admits people,
// where this one needs the unconfigured default so that a refusal below can
// only be the sign-out.
async function createApplication(identifier, protocols) {
  log.debug("Entering createApplication().");
  // THE FIELDS A DECLARED FAMILY NEEDS, and only those: the identifier each
  // protocol names this application by, and the address each will deliver to.
  // `oauthRedirectUri`, SINGULAR — the registry's own attribute name, and a
  // plural one is refused as an attribute this registry does not know rather
  // than being recorded and ignored. The redirect URI is registered on EVERY
  // entry, as it always was here, because the prompt=none probe after the sweep
  // asks the authorization endpoint through whichever application the scenario
  // names for `oidc`.
  const declares = function (one) {
    log.debug("Entering declares().");
    log.debug("Leaving declares().");
    return protocols.indexOf(one) >= 0;
  };
  const fields = { oauthRedirectUri: [redirectUriFor(identifier)] };
  if (declares("oauth2") || declares("oidc")) {
    fields.oauthClientId = [identifier];
    fields.oauthClientSecret = CLIENT_SECRET;
    fields.oauthTokenEndpointAuthMethod = "client_secret_post";
    // What each client may be issued (#110): in product a scope must be on
    // the client's declared list, and the plain OAuth 2.0 flow above asks
    // for `api`, which is nobody's default.
    fields.oauthAllowedScope = ["openid", "profile", "api"];
  }
  if (declares("saml2") || declares("saml11")) {
    fields.samlEntityId = [identifier];
    fields.samlAssertionConsumerService = [acsUrlFor(identifier)];
    fields.samlSigningCertificate = [samlSpCredential().certificatePem];
  }
  // No saml11IdpInitiatedSso: saml11Sso() below sends a `shire`, so the
  // sign-in is the relying party's own and the realm's defaults answer it.
  if (declares("wsfed")) {
    fields.wsfedRealm = [identifier];
    fields.wsfedReplyUrl = [replyUrlFor(identifier)];
  }
  if (declares("wstrust")) {
    fields.wstrustAppliesTo = [identifier];
  }
  const r = await postJson(api("/applications/create"),
    { identifier: identifier, name: identifier, protocols: protocols,
      fields: fields });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok,
    "the application should be created, with what its families need, before " +
    "anybody authenticates against it; POST /applications/create answered " +
    r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving createApplication().");
}

// EVERY PROTOCOL FAMILY THIS SERVICE WILL AUTHENTICATE A PERSON WITH, as the
// application registry names them. Declared on the entry so that
// /admin/applications shows one application answering to nine protocols, which
// is the thing scenario A is about.
// `mtls` and not `tls` — the registry's own name for the family, and the one
// the create refuses anything else with. It is a list the registry publishes
// rather than one written here, so a name that drifts is caught at setup.
const ALL_PROTOCOLS = ["oauth2", "oidc", "saml2", "saml11", "wsfed",
                       "wstrust", "krb5", "ldap", "mtls"];

// ---------------------------------------------------------------------------
// ONE SCENARIO. `applicationFor` is the only thing that differs between the
// two: a function of the protocol name that answers either the one shared
// application or that protocol's own.
// ---------------------------------------------------------------------------
async function runScenario(label, username, applicationFor) {
  log.debug("Entering runScenario().");
  log.info("=== " + label + " ===");
  await createUser(username);

  const signIns = [];
  const failures = [];
  const failedBy = {};

  // Each sign-in is attempted independently and a failure is COLLECTED rather
  // than thrown, so one protocol being unavailable in this stack does not hide
  // what the other eight would have said. The floor below is what makes that
  // safe: a run where most of them quietly failed cannot pass.
  async function attempt(what, fn) {
    log.debug("Entering attempt().");
    try {
      const out = await fn();
      signIns.push(out);
      log.info("  [" + label + "] signed in through " + out.protocol);
    } catch (e) {
      failures.push(what + ": " + (e.message || e));
      failedBy[what] = String((e && e.message) || e);
      log.warn("  [" + label + "] " + what + " did not sign in: " + e.message);
    }
    log.debug("Leaving attempt().");
  }

  await attempt("OIDC authorization code",
    function () {
      return oidcAuthorizationCode(username, applicationFor("oidc"));
    });
  await attempt("OAuth 2.0 authorization code",
    function () {
      return oauth2AuthorizationCode(username, applicationFor("oauth2"));
    });
  await attempt("SAML 2.0 Web Browser SSO",
    function () { return saml2Sso(username, applicationFor("saml2")); });
  await attempt("SAML 1.1 Browser/POST",
    function () { return saml11Sso(username, applicationFor("saml11")); });
  await attempt("WS-Federation",
    function () { return wsFederation(username, applicationFor("wsfed")); });
  await attempt("WS-Trust",
    function () { return wsTrust(username, applicationFor("wstrust")); });
  await attempt("Kerberos", function () { return kerberos(username); });
  await attempt("X.509 client certificate",
                function () { return x509(username); });
  await attempt("LDAP bind", function () { return ldapBind(username); });

  // THE FLOOR. A test whose sign-ins nearly all failed would sweep an empty
  // world and report a clean global logout, which is this suite's classic way
  // of passing while asserting nothing.
  check(label + ": most protocols really signed this person in", function () {
    assert.ok(signIns.length >= 7,
      "only " + signIns.length + " of 9 sign-ins succeeded, so a global " +
      "sign-out here would be sweeping a world that was never built and the " +
      "result would mean nothing. What failed: " + failures.join(" | "));
  });

  // THE TWO SAML PROFILES ARE NOT PART OF THE FLOOR'S SLACK. From about
  // 2026-10-10 both were refused (a signed AuthnRequest without a
  // Destination; a SAML 1.1 start with nowhere to send the answer) and the
  // run still passed on seven of nine, so a global sign-out was "tested"
  // without either SAML session in it. Each is required by name.
  for (const what of ["SAML 2.0 Web Browser SSO", "SAML 1.1 Browser/POST"]) {
    check(label + ": " + what + " really signed this person in", function () {
      assert.ok(!(what in failedBy),
        what + " did not sign this person in, so the sweep below would not " +
        "be ending a session of that protocol at all: " + failedBy[what]);
    });
  }

  // WHAT EXISTS NOW, read before the sweep so the after-picture has something
  // to be compared against.
  const before = { sessions: await liveSessionsFor(username),
                   issued: await issuedFor(username) };
  check(label + ": several distinct sessions are live for one person",
        function () {
    assert.ok(before.sessions.length >= 4,
      "this person signed in through " + signIns.length + " protocols in " +
      signIns.length + " separate cookie jars, so several DISTINCT sessions " +
      "should be live — that is what makes the sweep below a test of a " +
      "GLOBAL sign-out rather than of one session ending. " +
      "/admin-api/sessions holds " +
      before.sessions.length + " for them.");
  });
  check(label + ": credentials were issued", function () {
    assert.ok(before.issued.length >= 4,
      "only " + before.issued.length + " credential(s) are held for this " +
      "person; the assertions after the sweep would have almost nothing to " +
      "look at.");
  });
  log.info("  [" + label + "] before the sweep: " + before.sessions.length +
           " session(s), " + before.issued.length + " credential(s)");

  // THE ACT.
  const swept = await postJson(api("/logout/global"), { user: username });
  check(label + ": the global sign-out was accepted", function () {
    assert.strictEqual(swept.status, HttpStatus.OK,
      "POST /admin-api/logout/global answered " + swept.status + " " +
      swept.text.slice(0, 300));
    assert.ok(swept.body && swept.body.ok !== false,
      "and reported success; it said " +
      JSON.stringify(swept.body).slice(0, 300));
  });

  // -----------------------------------------------------------------------
  // WHAT MUST BE DEAD. Every one of these is asked at a door a real client
  // would use, not at the console's own list.
  // -----------------------------------------------------------------------
  const after = { sessions: await sessionsAfterTheSweep(username),
                  issued: await issuedFor(username) };

  check(label + ": NO SESSION SURVIVES", function () {
    assert.deepStrictEqual(after.sessions.map(function (r) {
      return (r.protocol || "?") + " " + (r.id || "");
    }), [],
      "A GLOBAL SIGN-OUT THAT LEAVES A SESSION BEHIND HAS NOT HAPPENED. " +
      before.sessions.length + " were live and " + after.sessions.length +
      " still are. The survivor is a live way in that the operator has been " +
      "told is closed, which is worse than never having offered the button.");
  });

  for (const one of signIns) {
    if (!one.cookies || !one.cookies.value()) continue;
    const stillIn = await sessionStillSignsIn(one.cookies,
                                              applicationFor("oidc"));
    check(label + ": the " + one.protocol +
          " cookie no longer signs anybody in",
      function () {
        assert.strictEqual(stillIn, false,
          "the browser session established through " + one.protocol + " " +
          "still authorises a request at /oauth2/authorize with prompt=none, " +
          "so it is alive. This is the assertion that cannot be satisfied by " +
          "the console forgetting a row: it asks the AUTHORIZATION ENDPOINT, " +
          "which is where a real client would find out. The probe: " +
          lastProbe);
      });
  }

  for (const one of signIns) {
    if (one.accessToken) {
      const alive = await introspectActive(one.accessToken);
      check(label + ": the " + one.protocol + " access token is inactive",
        function () {
          assert.strictEqual(alive, false,
            "the access token issued through " + one.protocol + " still " +
            "introspects as ACTIVE after a global sign-out. There is one " +
            "revocation set in this service serving both /oauth2/revoke and " +
            "this sweep; a token alive here is a resource server still " +
            "letting somebody in.");
        });
    }
    if (one.refreshToken) {
      const refreshed = await fetch(base + "/oauth2/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "grant_type=refresh_token&refresh_token=" +
              encodeURIComponent(one.refreshToken) + "&client_id=" +
              encodeURIComponent(applicationFor("oidc")) +
              "&client_secret=" + encodeURIComponent(CLIENT_SECRET) });
      check(label + ": the " + one.protocol + " refresh token will not refresh",
        function () {
          assert.notStrictEqual(refreshed.status, HttpStatus.OK,
            "THE REFRESH TOKEN IS THE ONE THAT MATTERS MOST and it still " +
            "works. It is the credential nobody thinks about, it outlives " +
            "every other member of its set, and it mints a new access token " +
            "on request — so a sign-out that killed the short-lived " +
            "credentials and left this alive ended nothing at all. The " +
            "refresh grant answered " + refreshed.status + ".");
        });
    }
  }

  const ldapRow =
      signIns.filter(function (o) { return o.protocol === "LDAP"; })[0];
  if (ldapRow) {
    // The server closes the socket; give the event a moment to arrive, which is
    // the one place this test waits on anything.
    await new Promise(function (r) { setTimeout(r, 500); });
    check(label + ": the LDAP connection was closed by the server",
          function () {
      assert.ok(ldapRow.wasClosed(),
        "the bound LDAP connection is still open. A Bind sets the " +
        "authorization state of a CONNECTION, so the only way to end one is " +
        "to close the socket — and a connection left open is a session this " +
        "sign-out reported ending and did not.");
    });
    try {
      ldapRow.client.destroy();
    } catch (e) {
      log.debug("Caught in runScenario(): " + ((e && e.message) || e));
      // Already gone: the server closed it, which is what was just asserted.
    }
  }

  const krbRow =
      signIns.filter(function (o) { return o.protocol === "Kerberos"; })[0];
  if (krbRow) {
    let refused = false;
    let why = "";
    try {
      await krb5.getTgt(base, KRB_REALM, username, KRB_PASSWORD);
    } catch (e) {
      // Recorded rather than thrown: the check below is the verdict.
      refused = true;
      why = e.message;
    }
    // A FRESH AS-REQ IS STILL ANSWERED and that is CORRECT: the sign-out
    // instant refuses tickets authenticated BEFORE it, and this one is after.
    // What the instant kills is the ticket already in a cache, which cannot be
    // asked about from here without replaying it. So the assertion is about the
    // RECORD, below, and this line exists to say the KDC was not broken.
    check(label + ": the KDC still answers a NEW request", function () {
      assert.strictEqual(refused, false,
        "a global sign-out must not stop this person authenticating again — " +
        "it signs them out, it does not lock them out. The KDC refused a " +
        "fresh AS-REQ: " + why);
    });
  }

  // -----------------------------------------------------------------------
  // WHAT IS DISOWNED BUT NOT DEAD. The pair that keeps this test honest.
  // -----------------------------------------------------------------------
  const disownable = before.issued.filter(function (row) {
    return row.revocationReach === "record-only";
  });
  if (disownable.length) {
    const stillListed = after.issued.filter(function (row) {
      return row.revocationReach === "record-only";
    });
    check(label + ": every assertion, ticket and SVID is DISOWNED",
          function () {
      const alive = stillListed.filter(function (row) {
        return row.state === "valid";
      }).map(function (row) {
        return row.kind + " " + (row.identifier || "");
      });
      assert.deepStrictEqual(alive, [],
        "these credentials are still marked valid in this service's own " +
        "register after a global sign-out: " + alive.join(", ") + ". The " +
        "mark is the ONLY thing a sign-out can do about them, so failing to " +
        "make it is failing at the one available act.");
    });
    check(label + ": and the register says the holder was NOT told",
          function () {
      stillListed.forEach(function (row) {
        assert.strictEqual(row.revocationReach, "record-only",
          "a " + row.kind + " reports `revocationReach: " +
          row.revocationReach + "`. THIS MUST STAY `record-only`. Nothing " +
          "consults this service when one is presented — an assertion " +
          "verifies by its signature, a ticket decrypts with a key its " +
          "service already holds, an SVID chains to a bundle — so a row " +
          "claiming the revocation reached a protocol would be this mock " +
          "teaching a client something false about every identity provider " +
          "it will ever meet.");
      });
    });
  }

  log.info("  [" + label + "] after the sweep: " + after.sessions.length +
           " session(s) live, " + disownable.length + " credential(s) " +
           "disowned and still verifiable by their holders.");
  log.debug("Leaving runScenario().");
  return { signIns: signIns.length, before: before, after: after };
}

async function test() {
  log.debug("Entering test().");
  log.info("Running the global sign-out checks against " + base);

  // ONE USERNAME PER SCENARIO, and both unique per run. The sweep is keyed on
  // an identity, so a name of its own is what keeps this job from ending
  // another job's sessions in the shared default realm — see the header.
  const sharedUser = names.usernameFor("gl-shared");
  const perAppUser = names.usernameFor("gl-perapp");

  // SCENARIO A: ONE APPLICATION, EVERY PROTOCOL.
  const shared = ("gl-all-" + names.runStamp()).toLowerCase()
      .replace(/[^a-z0-9-]/g, "").slice(0, 40);
  await createApplication(shared, ALL_PROTOCOLS);
  const a = await runScenario("one application, every protocol", sharedUser,
                              function () { return shared; });

  // SCENARIO B: ONE APPLICATION PER PROTOCOL.
  const perProtocol = {};
  for (const protocol of ALL_PROTOCOLS) {
    const id = ("gl-" + protocol + "-" + names.runStamp()).toLowerCase()
        .replace(/[^a-z0-9-]/g, "").slice(0, 40);
    perProtocol[protocol] = id;
    await createApplication(id, [protocol]);
  }
  const b = await runScenario("one application per protocol", perAppUser,
    function (protocol) {
      return perProtocol[protocol] || perProtocol.oauth2;
    });
  // Three of the entries above are declared and never named by a sign-in:
  // `kerberos()`, `x509()` and `ldapBind()` take no application, so the
  // `krb5`, `mtls` and `ldap` entries are only what /admin/applications shows.

  // THE TWO SCENARIOS MUST HAVE BEEN THE SAME TEST. If B established markedly
  // fewer sessions than A, the per-application fixture is what failed rather
  // than the sign-out, and every green assertion in B is about a smaller world.
  check("both scenarios built comparable worlds", function () {
    assert.ok(Math.abs(a.signIns - b.signIns) <= 1,
      "scenario A signed in through " + a.signIns + " protocols and B " +
      "through " + b.signIns + ". They are meant to differ only in how many " +
      "applications the person authenticated AGAINST, so a gap here means " +
      "the per-application fixture failed and B asserted against a world " +
      "that was never built.");
  });

  // A FLOOR ON THE COUNT, for the reason sts_admin_console.js gives: a section
  // that stops being called takes its assertions with it and the run still
  // says "passed".
  assert.ok(checks >= 24,
    "only " + checks + " checks ran. This file makes about thirty against a " +
    "healthy service, so a count this low means a SECTION STOPPED BEING " +
    "CALLED rather than that the feature got simpler.");
  log.info(checks + " checks passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_global_logout")
  .description("Sign one person in through every protocol IYA STS " +
      "authenticates people with — OIDC and OAuth 2.0 authorization code, " +
      "SAML 2.0, SAML 1.1, WS-Federation, WS-Trust, Kerberos, an X.509 " +
      "client certificate and an LDAP bind, each in a cookie jar of its own " +
      "— then perform ONE global sign-out and look for anything that " +
      "survived. Run twice: against one application that speaks every " +
      "protocol, and against one application per protocol.")
  .addOption(new Option("-u, --url <url>", "base url of the STS under test")
      .default(base))
  .parse(process.argv);
base = String(program.opts().url || base).replace(/\/+$/, "");

test().then(function () {
  return anchors.forgetStored(storeVerbs, base, storedHere)
    .then(function () {
      return anchors.settleAnchors(base, addedAnchors, null);
    });
}, function (e) {
  // Cleanup still runs, and the original failure is passed through
  // settleAnchors(), which rethrows it.
  log.debug("Caught in test(): " + ((e && e.message) || e));
  return anchors.forgetStored(storeVerbs, base, storedHere)
    .then(function () {
      return anchors.settleAnchors(base, addedAnchors, e);
    });
}).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
