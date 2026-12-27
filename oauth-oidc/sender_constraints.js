// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sender_constraints.js
//
// ===========================================================================
// ASKING FOR MORE THAN EITHER SPECIFICATION REQUIRES (#34, 2026-09-15).
//
// Issue #34 asked a plain question — does OAuth 2.1 or RFC 9700 require DPoP?
// — and the answer is no, twice:
//
//   * OAuth 2.1 (draft-ietf-oauth-v2-1-16) section 4.3.1 gives a PUBLIC
//     client's refresh token a CHOICE of two treatments: sender-constrained
//     (DPoP or RFC 8705), or rotated with replay detection. Either satisfies
//     it. This service already takes the second in RFC 9700 mode.
//   * RFC 9700 section 2.2.1 makes a sender-constrained ACCESS token a SHOULD,
//     and nothing anywhere makes it a MUST.
//
// So the five settings this file decides are all ways to go FURTHER than the
// documents, which is why none of them is implied by a compliance mode and
// every one defaults to off. They exist because a client under test should be
// able to meet a strict authorization server here before it meets one in
// production.
//
// ---------------------------------------------------------------------------
// FOUR OF THE FIVE REFUSE, AND REFUSING IS THE DESIGN.
//
// Everywhere else this service prefers to answer with something weaker rather
// than not answer at all — `mode.sendsWeakerThanAsked()` is a predicate about
// exactly that. These four do the opposite: a request that cannot meet them is
// refused, and in particular a token request that would hand back an access
// token AND a refresh token the client could never redeem is refused whole.
// Half a token set is worse than an error, because the client discovers it an
// hour later at a refresh it cannot make.
//
// The one that does not refuse is `oauth2.refreshTokenRotation`, which changes
// what is ISSUED rather than what is accepted.
//
// ---------------------------------------------------------------------------
// IT IS A LEAF (rule 3, and `oauth-oidc/CLAUDE.md` rule 3ao).
//
// It registers no route, and it requires `helpers.js`, `config.js` and
// `oauth21.js` — all three of which are leaves themselves. **It may never
// require `dpop.js`, `mtls.js`, `oauth2_bcp.js`, `applications.js` or
// `oauth2.js`, because all five require IT.** That is the whole reason this is
// a file of its own rather than five predicates in `oauth2_bcp.js`: the
// resource-side checks live in `dpop.js`, which is below `oauth2_bcp.js` and
// cannot reach it.
//
// THE SPLIT IS `oauth21.js`'s: every fact is PASSED IN — what the request
// proved, what the token carries, what the connection presented — and every
// answer is a refusal record or null. It never touches `res`, so the caller
// chooses what a refusal looks like on the wire.
// ===========================================================================

const { log } = require('../common/helpers');
const config = require('../common/config');
const oauth21 = require('./oauth21');
// The third source of the rotation requirement since 2026-09-17; see
// `rotationRequired()`. A leaf beneath `config`, as it is in oauth2_bcp.js.
const mode = require('../common/mode');
// The FAPI profiles (#140): FAPI 1.0 implies RFC 9700 mode and so its
// rotation; FAPI 2.0 forbids rotation. A leaf that requires nothing here.
const fapi = require('./fapi');

// The two grants that carry a refresh token to a client which authenticated
// with its certificate rather than a secret. RFC 8705 section 7.1 lets such a
// client rotate its certificate, so its refresh token is bound to the CLIENT
// and not to the key — `mtls.refreshBindingApplies()` is what decides it, and
// this file is only told the answer.
const CERTIFICATE_CLIENT_METHODS = ['tls_client_auth',
                                    'self_signed_tls_client_auth'];

// THE ONE EXEMPTION, AND WHAT IT IS NOT.
//
// These two are this service's OWN relying parties — the console and portal
// rows of `common/oidc_rp.ts`'s `SURFACES` — and they redeem their codes and
// refresh tokens over a loopback call from this process to itself. There is no
// client certificate to present on that call and nobody on the other end of it
// who is not already this process, so `oauth2.refreshTokenRequireMtls` would
// lock an operator out of /admin and /portal in exchange for nothing. They are
// exempt from THAT SETTING ONLY.
//
// They are NOT exempt from the DPoP setting: `oidc_rp.js` carries a key and
// proves possession on every back-channel call since 2026-09-15, which is why
// that half was built rather than exempted.
//
// `sts-debugger-ui` IS NOT HERE, on purpose (#34 decision 6): the embedded
// debugger is an ordinary client of this authorization server and is
// configured to meet whatever the realm it points at requires.
// `tests/sender_constraints.js` checks this list against `oidc_rp.js`'s own,
// so a surface added there cannot quietly acquire an exemption.
/**
 * The hosted relying parties the mutual-TLS refresh setting steps aside for:
 * the console, the portal and the reports application.
 */
const MTLS_EXEMPT_CLIENTS = ['sts-admin-console', 'sts-user-portal',
                             'sts-report'];

// ---------------------------------------------------------------------------
// THE ADMIN CONSOLE AS A PUBLIC CLIENT IS DPoP-BOUND, ALWAYS (#446,
// 2026-10-05).
//
// The console is becoming a static application in the browser: a PUBLIC
// client (`token_endpoint_auth_method: none`) that holds its own tokens,
// where it was a confidential relying party run by this process
// (`common/oidc_rp.ts`). rcbj's decision on #446 is that this is acceptable
// only with the tokens bound to a key the browser cannot export, so for this
// one client DPoP is not a setting:
//
//   * the token endpoint refuses a request from it that carries no DPoP
//     proof (STS-OAUTH-0943), so it is never issued an unbound access token —
//     and RFC 9449 section 5 already binds a public client's refresh token
//     to the proof's key;
//   * a resource refuses an access token issued to it that carries no
//     `cnf.jkt` (STS-OAUTH-0944). A bound one presented without its proof is
//     already refused by every resource, whatever any setting says.
//
// IT IS THE CLIENT'S ID AND ITS DECLARED METHOD, BOTH. While the seeded
// entry is still confidential (`private_key_jwt`, which it is until the
// console's cutover) nothing here applies to it, and no other public client
// is touched: `oauth2.accessTokenRequireDpop` and
// `oauth2.refreshTokenRequireDpop` remain the realm's own question.
//
// **THE USER PORTAL JOINED IT ON #568 (2026-10-12)**: it was left out while
// it kept its backend-for-frontend (#444, D9), and rcbj's decision on #568
// made it the console's pattern — a static application, a public client,
// every token DPoP-bound. Same condition, same two checks.
//
// **THE REPORTS APPLICATION JOINED THEM ON #956**, on those same terms: a
// static application, a public client, every token DPoP-bound.
//
// **AND THE REMOTE PEP'S CLIENT, `sts-remote-pep`, JOINED THEM WITH THE
// PEP'S TOKEN CREDENTIAL (#1827's follow-up, rcbj-approved, 2026-11-16)**:
// a public client every PEP in the realm presents its RFC 7523
// self-assertion through, holding no secret, so its token is bound to the
// one key the PEP proves possession of — the key its assertion is signed
// with. It is NOT a hosted surface, which is the one way it differs from
// the three above. Its entry declared certificate-bound tokens through phase
// 3 of that plan, and a DPoP binding stood for that declaration
// (`dpopStandsForCertificate()`, at the token endpoint, `oauth2.ts`'s
// `/admin-api` binding rule, `/admin-api`'s STS-API-0137 and, at a
// resource, a certificate-bound token beside DPoP). PHASE 4 (rcbj,
// 2026-11-16) RETIRED THE PEP'S CLIENT CERTIFICATE: the seed no longer
// declares the flag, an entry an earlier build seeded has it cleared at
// start (`applications.js`'s `fillRetiredClientFlags()`), and the exception
// went with it. What stays is the client's own refusal code for a token
// request with no proof (STS-OAUTH-1012, `REMOTE_PEP_CLIENT`).
// ---------------------------------------------------------------------------
/**
 * The clients that are DPoP-bound whenever they are public clients: the
 * admin console, the user portal, the reports application and the remote
 * PEP's client.
 */
const DPOP_BOUND_PUBLIC_CLIENTS = ['sts-admin-console', 'sts-user-portal',
                                   'sts-report', 'sts-remote-pep'];

/**
 * The remote PEP's client, refused under its own code (STS-OAUTH-1012) when
 * a token request carries no DPoP proof.
 */
const REMOTE_PEP_CLIENT = 'sts-remote-pep';

/**
 * Tells whether a client is one that must be DPoP-bound because it is the
 * admin console running as a public client.
 *
 * @param clientId - the client
 * @param method - the `token_endpoint_auth_method` its entry declares
 * @returns true when every token issued to it must be DPoP-bound
 */
function dpopBoundPublicClient(clientId, method) {
  log.debug("Entering dpopBoundPublicClient().");
  const answer = String(method || '') === 'none' &&
    DPOP_BOUND_PUBLIC_CLIENTS.indexOf(String(clientId || '')) >= 0;
  log.debug("Leaving dpopBoundPublicClient(). " + answer);
  return answer;
}

/**
 * Refuses, at the token endpoint, a request from the admin console as a
 * public client that carries no DPoP proof.
 *
 * @param opts - `clientId`, `method` (what the client's entry declares),
 *   `dpopJkt` (the thumbprint of the proof's key, '' with no proof) and
 *   `grant`
 * @returns null, or `{ ok: false, errorCode, error, setting, description }`
 */
function publicClientIssuanceRefusal(opts) {
  log.debug("Entering publicClientIssuanceRefusal().");
  const o = opts || {};
  if (!dpopBoundPublicClient(o.clientId, o.method) || o.dpopJkt) {
    log.debug("Leaving publicClientIssuanceRefusal(). Nothing refused.");
    return null;
  }
  // The remote PEP's client says so in its own words and under its own
  // code: an operator reading 0943's "admin console" would look in the
  // wrong place.
  if (String(o.clientId || '') === REMOTE_PEP_CLIENT) {
    log.debug("Leaving publicClientIssuanceRefusal(). A remote PEP sent " +
              "no proof.");
    return refusal('STS-OAUTH-1012', 'invalid_dpop_proof',
      'the remote PEP\'s client is a public client',
      'sts-remote-pep is the public client every remote PEP presents its ' +
      'RFC 7523 self-assertion through, and every token issued to it is ' +
      'bound to the key the PEP proves possession of (RFC 9449). The ' +
      (String(o.grant || '') || 'token') + ' request carried no DPoP ' +
      'proof. Send a DPoP header signed with the PEP\'s assertion key.');
  }
  log.debug("Leaving publicClientIssuanceRefusal(). No proof.");
  return refusal('STS-OAUTH-0943', 'invalid_dpop_proof',
    'the admin console is a public client',
    'the admin console is a public client, and every token issued to it is ' +
    'bound to a key it proves possession of (RFC 9449). The ' +
    (String(o.grant || '') || 'token') + ' request carried no DPoP proof. ' +
    'Send a DPoP header signed with the key the tokens are to be bound to.');
}

// ---------------------------------------------------------------------------
// THE PREDICATES. Each is read PER REQUEST rather than cached, because all
// five settings are `runtime: true` and therefore per trust realm: one realm
// may demand DPoP while the next does not, and the realm is ambient.
// ---------------------------------------------------------------------------

// Rotation is the one question with FOUR answers rather than two, because two
// compliance modes and product mode already answer it. `oauth2_bcp.js`'s
// `enabled()` is deliberately NOT called here — it requires this file — so the
// same three sources are read the same way it reads them. If that ever drifts,
// tests/refresh_rotation_policy.js catches it for the two settings and
// tests/public_clients_product.js (sections 0a and 0d, both in product mode)
// for the third.
//
// **PRODUCT MODE IS THE FOURTH (2026-09-17)**, and it is not decoration:
// RFC 9700 section 4.14.2 and OAuth 2.1 section 4.3.1 say a PUBLIC client's
// refresh token must be sender-constrained or one-time use, and product mode
// allows public clients now. Rotation is the limb that asks nothing of the
// client, which is the right one to require of an application that cannot keep
// a secret either.
/**
 * Tells whether refresh tokens must rotate: in RFC 9700, OAuth 2.1, FAPI or
 * product mode, or by `oauth2.refreshTokenRotation`; under FAPI 2.0 only by
 * that setting.
 *
 * @returns true when rotation is required
 */
function rotationRequired() {
  log.debug("Entering rotationRequired().");
  // FAPI 2.0 section 5.3.2.1 item 9 (#140): no rotation "except in
  // extraordinary circumstances" — which an operator declares by setting
  // oauth2.refreshTokenRotation. Asked before every mode that implies it.
  if (fapi.forbidsRotation()) {
    const forced = !!config.value('oauth2.refreshTokenRotation');
    log.debug("Leaving rotationRequired(). FAPI 2.0: " + forced);
    return forced;
  }
  const answer = !!config.value('oauth2.rfc9700') || oauth21.enabled() ||
                 fapi.enabled() || mode.enforcesOauthSecurityBcp() ||
                 !!config.value('oauth2.refreshTokenRotation');
  log.debug("Leaving rotationRequired(). " + answer);
  return answer;
}

// Which of the three turned it on, for the console page and the two compliance
// reports. A mode is named ahead of the setting, because a mode cannot be
// turned off by the setting and a reader who saw the setting named would try.
/**
 * Names what turned rotation on, a mode ahead of the setting.
 *
 * @returns the source, or null when rotation is off
 */
function rotationSource() {
  log.debug("Entering rotationSource().");
  if (fapi.forbidsRotation()) {
    log.debug("Leaving rotationSource(). FAPI 2.0.");
    return config.value('oauth2.refreshTokenRotation')
      ? 'oauth2.refreshTokenRotation (FAPI 2.0 forbids rotation otherwise)'
      : null;
  }
  if (config.value('oauth2.rfc9700')) {
    log.debug("Leaving rotationSource(). RFC 9700 mode.");
    return 'RFC 9700 mode';
  }
  if (oauth21.enabled()) {
    log.debug("Leaving rotationSource(). OAuth 2.1 mode.");
    return 'OAuth 2.1 mode';
  }
  if (fapi.enabled()) {
    log.debug("Leaving rotationSource(). A FAPI 1.0 profile.");
    return 'oauth2.fapi=' + fapi.profile() + ' (it implies RFC 9700 mode)';
  }
  // Ahead of the setting for the reason a mode is: product mode cannot be
  // turned off by `oauth2.refreshTokenRotation`, and a reader who saw the
  // setting named would try.
  if (mode.enforcesOauthSecurityBcp()) {
    log.debug("Leaving rotationSource(). Product mode.");
    return 'product mode (it enforces RFC 9700)';
  }
  if (config.value('oauth2.refreshTokenRotation')) {
    log.debug("Leaving rotationSource(). The setting.");
    return 'oauth2.refreshTokenRotation';
  }
  log.debug("Leaving rotationSource(). Nothing.");
  return null;
}

/**
 * Tells whether a refresh token must be bound to a DPoP key
 * (`oauth2.refreshTokenRequireDpop`).
 *
 * @returns true when it must
 */
function refreshDpopRequired() {
  log.debug("Entering refreshDpopRequired().");
  const answer = !!config.value('oauth2.refreshTokenRequireDpop');
  log.debug("Leaving refreshDpopRequired(). " + answer);
  return answer;
}

/**
 * Tells whether a refresh token must be bound to a client certificate
 * (`oauth2.refreshTokenRequireMtls`).
 *
 * @returns true when it must
 */
function refreshMtlsRequired() {
  log.debug("Entering refreshMtlsRequired().");
  const answer = !!config.value('oauth2.refreshTokenRequireMtls');
  log.debug("Leaving refreshMtlsRequired(). " + answer);
  return answer;
}

/**
 * Tells whether an access token must be DPoP-bound at a resource
 * (`oauth2.accessTokenRequireDpop`).
 *
 * @returns true when it must
 */
function accessTokenDpopRequired() {
  log.debug("Entering accessTokenDpopRequired().");
  const answer = !!config.value('oauth2.accessTokenRequireDpop');
  log.debug("Leaving accessTokenDpopRequired(). " + answer);
  return answer;
}

/**
 * Tells whether an access token must be certificate-bound at a resource
 * (`oauth2.accessTokenRequireMtls`).
 *
 * @returns true when it must
 */
function accessTokenMtlsRequired() {
  log.debug("Entering accessTokenMtlsRequired().");
  const answer = !!config.value('oauth2.accessTokenRequireMtls');
  log.debug("Leaving accessTokenMtlsRequired(). " + answer);
  return answer;
}

/**
 * Tells whether every access token must be issued sender-constrained, by DPoP
 * or a client certificate (`oauth2.accessTokenRequireSenderConstraint`,
 * #2183).
 *
 * @returns true when it must
 */
function issuanceConstraintRequired() {
  log.debug("Entering issuanceConstraintRequired().");
  const answer = !!config.value('oauth2.accessTokenRequireSenderConstraint');
  log.debug("Leaving issuanceConstraintRequired(). " + answer);
  return answer;
}

// Is any of the four refusals on? The console page and the two reports ask
// this to decide whether to draw the warning block at all.
/**
 * Tells whether any of the four sender-constraint refusals is on.
 *
 * @returns true when one is
 */
function anythingRequired() {
  log.debug("Entering anythingRequired().");
  const answer = refreshDpopRequired() || refreshMtlsRequired() ||
                 accessTokenDpopRequired() || accessTokenMtlsRequired() ||
                 issuanceConstraintRequired();
  log.debug("Leaving anythingRequired(). " + answer);
  return answer;
}

// The refusal record. `oauth21.js`'s shape, with the setting that caused it
// named in `setting` — an operator reading an audit row should not have to
// guess which of the four they turned on.
function refusal(errorCode, error, setting, description) {
  log.debug("Entering refusal().");
  const record = {
    ok: false,
    errorCode: errorCode,
    error: error,
    setting: setting,
    description: description
  };
  log.debug("Leaving refusal(). " + errorCode);
  return record;
}

// ---------------------------------------------------------------------------
// ISSUANCE. Asked once per token request, by the one place that knows a
// refresh token is about to be minted.
//
// `exempt` is the seeded console and portal clients under the mTLS setting,
// and nothing else. They redeem over a loopback call from this process to
// itself, where there is no certificate to present and no counterparty to
// present it to; the exemption is named on /admin/oauth2 and in the setting's
// own description so that it is never a surprise. They are NOT exempt from the
// DPoP setting — `common/oidc_rp.ts` carries proofs of its own since
// 2026-09-15, which is the whole reason that half was built.
// ---------------------------------------------------------------------------
/**
 * Refuses to mint a refresh token the settings require to be bound, when the
 * request cannot bind it. Asked once per token request.
 *
 * @param opts - `grant`, `dpopJkt`, `certificate`, `certificateVerified`,
 *   `mtlsAvailable` and `exempt`
 * @returns null, or `{ ok: false, errorCode, error, setting, description }`
 */
function refreshIssuanceRefusal(opts) {
  log.debug("Entering refreshIssuanceRefusal().");
  const o = opts || {};
  const grant = String(o.grant || '');
  if (refreshDpopRequired() && !o.dpopJkt) {
    log.debug("Leaving refreshIssuanceRefusal(). No proof.");
    return refusal('STS-OAUTH-0521', 'invalid_dpop_proof',
      'oauth2.refreshTokenRequireDpop',
      'this authorization server is configured to issue refresh tokens only ' +
      'to a request that proves possession of a key (RFC 9449 section 5), ' +
      'and the ' + (grant || 'token') + ' request carried no DPoP proof. ' +
      'Send a DPoP header, or ask for a grant that mints no refresh token.');
  }
  if (refreshMtlsRequired() && !o.exempt) {
    if (!o.mtlsAvailable) {
      log.debug("Leaving refreshIssuanceRefusal(). No mTLS on this port.");
      return refusal('STS-OAUTH-0527', 'invalid_request',
        'oauth2.refreshTokenRequireMtls',
        'this authorization server is configured to issue refresh tokens ' +
        'only over mutual TLS (RFC 8705), but its main port is not bound as ' +
        'HTTPS and cannot ask for a client certificate. Set global.https, or ' +
        'turn oauth2.refreshTokenRequireMtls off.');
    }
    if (!o.certificateVerified) {
      log.debug("Leaving refreshIssuanceRefusal(). No certificate.");
      return refusal('STS-OAUTH-0522', 'invalid_client',
        'oauth2.refreshTokenRequireMtls',
        'this authorization server is configured to issue refresh tokens ' +
        'only over mutual TLS (RFC 8705), and this connection presented ' +
        (o.certificate ? 'a client certificate that did not verify'
                       : 'no client certificate') + '. Present one issued ' +
        'for this client, or ask for a grant that mints no refresh token.');
    }
  }
  log.debug("Leaving refreshIssuanceRefusal(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// AN ACCESS TOKEN NOBODY CAN BIND IS NOT MINTED (#2183, ASVS 5.0.0 10.3.5,
// 10.4.14), where `oauth2.accessTokenRequireSenderConstraint` says so: either
// binding is enough, because the resources hold a token to whichever it
// carries. Asked by the token endpoint for every grant, and by the
// authorization endpoint for a token it would mint in the browser.
// ---------------------------------------------------------------------------
/**
 * Refuses to mint an access token that would not be sender-constrained.
 *
 * @param opts - `grant`, `dpopJkt` (the proof's key, '' with none) and
 *   `certificateBound` (the connection carries a client certificate the
 *   token would be bound to)
 * @returns null, or `{ ok: false, errorCode, error, setting, description }`
 */
function accessTokenIssuanceRefusal(opts) {
  log.debug("Entering accessTokenIssuanceRefusal().");
  const o = opts || {};
  if (!issuanceConstraintRequired() || o.dpopJkt || o.certificateBound) {
    log.debug("Leaving accessTokenIssuanceRefusal(). Nothing refused.");
    return null;
  }
  log.debug("Leaving accessTokenIssuanceRefusal(). Unbound.");
  return refusal('STS-OAUTH-1013', 'invalid_dpop_proof',
    'oauth2.accessTokenRequireSenderConstraint',
    'this authorization server issues only sender-constrained access ' +
    'tokens, and the ' + (String(o.grant || '') || 'token') + ' request ' +
    'could bind its token to nothing: send a DPoP header (RFC 9449), or ' +
    'make the request over mutual TLS with the client\'s certificate ' +
    '(RFC 8705).');
}

/**
 * Refuses an access token the authorization endpoint would mint in the
 * browser (implicit or hybrid `token`), which could never be bound.
 *
 * @returns null, or `{ ok: false, errorCode, error, setting, description }`
 */
function browserAccessTokenRefusal() {
  log.debug("Entering browserAccessTokenRefusal().");
  if (!issuanceConstraintRequired()) {
    log.debug("Leaving browserAccessTokenRefusal(). Nothing refused.");
    return null;
  }
  log.debug("Leaving browserAccessTokenRefusal(). Refused.");
  return refusal('STS-OAUTH-1014', 'unsupported_response_type',
    'oauth2.accessTokenRequireSenderConstraint',
    'this authorization server issues only sender-constrained access ' +
    'tokens, and a token returned from the authorization endpoint cannot ' +
    'be bound; use response_type=code and redeem the code with a DPoP ' +
    'proof or over mutual TLS.');
}

// ---------------------------------------------------------------------------
// REDEMPTION. Asked in the refresh_token branch, AFTER the ordinary binding
// checks that run in every mode — those refuse a bound token presented without
// its key, and this refuses an UNBOUND token, which is the case they cannot
// see.
//
// An unbound refresh token is refused rather than bound on first use. Binding
// it would be the friendlier answer and the wrong one: the token was handed
// out with no constraint, anybody holding it could bind it to a key of their
// own, and the operator who turned this setting on would have been told the
// tokens were constrained when the first use of a stolen one constrained it.
// ---------------------------------------------------------------------------
/**
 * Refuses an unbound refresh token the settings require to be bound, after the
 * ordinary binding checks.
 *
 * @param opts - `tokenJkt`, `tokenThumbprint`, `provedJkt`, `certificate`,
 *   `certificateVerified`, `mtlsAvailable`, `exempt` and `section`
 * @returns null, or `{ ok: false, errorCode, error, setting, description }`
 */
function refreshRedemptionRefusal(opts) {
  log.debug("Entering refreshRedemptionRefusal().");
  const o = opts || {};
  if (refreshDpopRequired()) {
    if (!o.provedJkt) {
      log.debug("Leaving refreshRedemptionRefusal(). No proof.");
      return refusal('STS-OAUTH-0524', 'invalid_dpop_proof',
        'oauth2.refreshTokenRequireDpop',
        'this authorization server is configured to accept a refresh token ' +
        'only from the holder of the key it is bound to (RFC 9449 section ' +
        '5), and this request carried no DPoP proof.');
    }
    if (!o.tokenJkt) {
      log.debug("Leaving refreshRedemptionRefusal(). Token unbound.");
      return refusal('STS-OAUTH-0523', 'invalid_grant',
        'oauth2.refreshTokenRequireDpop',
        'this refresh token is not bound to a key. It was issued before ' +
        'oauth2.refreshTokenRequireDpop was turned on, or by a realm that ' +
        'does not have it on, and it is refused rather than bound to the key ' +
        'presenting it now — binding it here would let whoever holds it ' +
        'choose the key. Sign in again to be issued a bound one.');
    }
  }
  if (refreshMtlsRequired() && !o.exempt) {
    if (!o.mtlsAvailable) {
      log.debug("Leaving refreshRedemptionRefusal(). No mTLS on this port.");
      return refusal('STS-OAUTH-0527', 'invalid_request',
        'oauth2.refreshTokenRequireMtls',
        'this authorization server is configured to accept a refresh token ' +
        'only over mutual TLS (RFC 8705), but its main port is not bound as ' +
        'HTTPS and cannot ask for a client certificate.');
    }
    // RFC 8705 section 7.1: a client that authenticated with its certificate
    // on THIS request, and owns this token, has met the requirement whether or
    // not the token carries a thumbprint — its refresh token is bound to the
    // client, and the specification lets it rotate the certificate.
    if (!o.section71) {
      if (!o.certificateVerified) {
        log.debug("Leaving refreshRedemptionRefusal(). No certificate.");
        return refusal('STS-OAUTH-0526', 'invalid_client',
          'oauth2.refreshTokenRequireMtls',
          'this authorization server is configured to accept a refresh token ' +
          'only over mutual TLS (RFC 8705), and this connection presented ' +
          (o.certificate ? 'a client certificate that did not verify'
                         : 'no client certificate') + '.');
      }
      if (!o.tokenThumbprint) {
        log.debug("Leaving refreshRedemptionRefusal(). Token unbound.");
        return refusal('STS-OAUTH-0525', 'invalid_grant',
          'oauth2.refreshTokenRequireMtls',
          'this refresh token is not bound to a certificate. It was issued ' +
          'before oauth2.refreshTokenRequireMtls was turned on, or by a ' +
          'realm that does not have it on, and it is refused rather than ' +
          'bound to the certificate presenting it now. Sign in again, or ' +
          'authenticate this client with tls_client_auth, which section 7.1 ' +
          'binds to the client rather than to the certificate.');
      }
    }
  }
  log.debug("Leaving refreshRedemptionRefusal(). Nothing refused.");
  return null;
}

// ---------------------------------------------------------------------------
// THE RESOURCE SIDE. Asked wherever a presented access token is accepted, and
// deliberately held to the same rule for a token this service did not issue:
// the CONFIRMATION a token carries can be read without trusting the token, and
// a token carrying none cannot satisfy a requirement that it be constrained.
//
// `oauth2.accessTokenRequireDpop` and `oauth2.accessTokenRequireMtls` each
// demand one named binding. `oauth2.accessTokenRequireSenderConstraint` is
// the either-one (#3477, ASVS 5.0.0 10.3.5): a proved DPoP binding or a
// matching client certificate, and a token bound to neither is refused. The
// token endpoint refuses to mint that token under the same setting
// (STS-OAUTH-1013). `senderConstraintRequired` is the setting as the caller
// read it in the realm that ISSUED the token; the ambient realm's when
// absent, the same split as `dpopRequired` (#28), so a realm switch does not
// refuse the service-wide API client's bearer when the default realm has the
// setting off.
// ---------------------------------------------------------------------------
/**
 * Refuses, at a resource, an access token the settings require to be
 * sender-constrained and that is not, whoever issued it.
 *
 * @param opts - `where`, `boundJkt`, `proofOk`, `boundThumbprint`,
 *   `certificate`, `certificateMatches`, `mtlsAvailable`, and `clientBound`
 *   (true when the token was issued to a client `dpopBoundPublicClient()`
 *   names), `dpopRequired`
 *   (`oauth2.accessTokenRequireDpop` as the
 *   caller read it in the realm that issued the token; the ambient realm's
 *   when absent) and `senderConstraintRequired` (the same, for
 *   `oauth2.accessTokenRequireSenderConstraint`)
 * @returns null, or `{ ok: false, errorCode, error, setting, description }`
 */
function accessTokenRefusal(opts) {
  log.debug("Entering accessTokenRefusal().");
  const o = opts || {};
  const where = String(o.where || 'this resource');
  // #446: the admin console as a public client holds only DPoP-bound tokens,
  // whatever the two settings below say. An unbound one was not issued by
  // the token endpoint as it stands, and is refused rather than believed.
  if (o.clientBound && !o.boundJkt) {
    log.debug("Leaving accessTokenRefusal(). The console's token is unbound.");
    return refusal('STS-OAUTH-0944', 'invalid_token',
      'the admin console is a public client',
      where + ' accepts an access token issued to the admin console only ' +
      'when it is DPoP-bound (RFC 9449), because the console is a public ' +
      'client, and this token carries no cnf.jkt.');
  }
  // `dpopRequired` (#28): the management API asks the setting in the realm
  // that ISSUED the token, so a realm's switch does not refuse the
  // service-wide API client's bearer; every other caller leaves it to the
  // ambient realm, as before.
  const dpopRequired = o.dpopRequired === undefined
    ? accessTokenDpopRequired() : !!o.dpopRequired;
  if (dpopRequired) {
    if (!o.boundJkt) {
      log.debug("Leaving accessTokenRefusal(). Token unbound.");
      return refusal('STS-OAUTH-0528', 'invalid_token',
        'oauth2.accessTokenRequireDpop',
        where + ' is configured to accept only a DPoP-bound access token ' +
        '(RFC 9449), and this token carries no cnf.jkt. Ask the ' +
        'authorization server for one with a DPoP proof on the token ' +
        'request.');
    }
    if (!o.proofOk) {
      log.debug("Leaving accessTokenRefusal(). No proof.");
      return refusal('STS-OAUTH-0529', 'invalid_token',
        'oauth2.accessTokenRequireDpop',
        where + ' is configured to accept only a DPoP-bound access token, ' +
        'and this request presented one without proving possession of its ' +
        'key. Send the token as Authorization: DPoP with a DPoP header.');
    }
  }
  if (accessTokenMtlsRequired()) {
    if (!o.mtlsAvailable) {
      log.debug("Leaving accessTokenRefusal(). No mTLS on this port.");
      return refusal('STS-OAUTH-0527', 'invalid_request',
        'oauth2.accessTokenRequireMtls',
        where + ' is configured to accept only a certificate-bound access ' +
        'token (RFC 8705), but the port it answers on cannot ask for a ' +
        'client certificate.');
    }
    if (!o.boundThumbprint) {
      log.debug("Leaving accessTokenRefusal(). Token unbound.");
      return refusal('STS-OAUTH-0530', 'invalid_token',
        'oauth2.accessTokenRequireMtls',
        where + ' is configured to accept only a certificate-bound access ' +
        'token (RFC 8705), and this token carries no cnf["x5t#S256"]. Ask ' +
        'the authorization server for one over a connection presenting a ' +
        'client certificate.');
    }
    if (!o.certificateMatches) {
      log.debug("Leaving accessTokenRefusal(). No matching certificate.");
      return refusal('STS-OAUTH-0531', 'invalid_token',
        'oauth2.accessTokenRequireMtls',
        where + ' is configured to accept only a certificate-bound access ' +
        'token, and this connection presented ' +
        (o.certificate ? 'a different certificate'
                       : 'no client certificate') + '.');
    }
  }
  // Either binding is enough. A stray DPoP header on a token that carries no
  // cnf.jkt does not count, and a connection certificate does not bind a
  // token that carries no thumbprint: the token itself has to say which key.
  const senderRequired = o.senderConstraintRequired === undefined
    ? issuanceConstraintRequired() : !!o.senderConstraintRequired;
  if (senderRequired) {
    const dpopBound = !!(o.boundJkt && o.proofOk);
    const certBound = !!(o.boundThumbprint && o.certificateMatches);
    if (!dpopBound && !certBound) {
      log.debug("Leaving accessTokenRefusal(). Not sender-constrained.");
      return refusal('STS-OAUTH-1056', 'invalid_token',
        'oauth2.accessTokenRequireSenderConstraint',
        where + ' accepts an access token only when the token itself is ' +
        'sender-constrained (ASVS 5.0.0 10.3.5): a DPoP-bound token ' +
        'presented with its proof (RFC 9449), or a certificate-bound ' +
        'token on the connection that holds that certificate (RFC 8705). ' +
        'This token is bound to neither.');
    }
  }
  log.debug("Leaving accessTokenRefusal(). Nothing refused.");
  return null;
}

// Whether this client is one of the two hosted relying parties the mutual TLS
// refresh setting steps aside for. Asked by the token endpoint, and published
// on /admin/oauth2 so the exemption is never something a reader has to find.
/**
 * Tells whether a client is one the mutual-TLS refresh setting steps aside for.
 *
 * @param clientId - the client
 * @returns true when it is exempt
 */
function mtlsExemptClient(clientId) {
  log.debug("Entering mtlsExemptClient().");
  const answer = MTLS_EXEMPT_CLIENTS.indexOf(String(clientId || '')) >= 0;
  log.debug("Leaving mtlsExemptClient(). " + answer);
  return answer;
}

// Whether a client authentication method is one of RFC 8705's, which is what
// section 7.1 turns on. The caller has the method; this keeps the list in one
// place.
/**
 * Tells whether a client authentication method is one of RFC 8705's.
 *
 * @param method - the method
 * @returns true when it is
 */
function certificateClientMethod(method) {
  log.debug("Entering certificateClientMethod().");
  const answer = CERTIFICATE_CLIENT_METHODS.indexOf(String(method || '')) >= 0;
  log.debug("Leaving certificateClientMethod(). " + answer);
  return answer;
}

// What `GET /oauth2/rfc9700`, `GET /oauth2/oauth21` and /admin/oauth2 publish
// about these five. One reader, so the console and the two reports cannot
// disagree about what is on.
/**
 * Describes the five sender-constraint settings as `GET /oauth2/rfc9700`, `GET
 * /oauth2/oauth21` and `/admin/oauth2` publish them.
 *
 * @returns the description
 */
function state() {
  log.debug("Entering state().");
  const answer = {
    rotation: {
      required: rotationRequired(),
      source: rotationSource(),
      setting: 'oauth2.refreshTokenRotation'
    },
    refreshTokenRequireDpop: refreshDpopRequired(),
    refreshTokenRequireMtls: refreshMtlsRequired(),
    accessTokenRequireDpop: accessTokenDpopRequired(),
    accessTokenRequireMtls: accessTokenMtlsRequired(),
    // Said here as well as in the settings' descriptions, because this is what
    // a compliance report is read for: neither document demands any of it.
    note: 'Neither OAuth 2.1 (draft-ietf-oauth-v2-1-16 section 4.3.1) nor ' +
          'RFC 9700 requires DPoP or mutual TLS. Section 4.3.1 asks a public ' +
          'client\'s refresh token to be sender-constrained OR rotated with ' +
          'replay detection, and RFC 9700 section 2.2.1 makes a ' +
          'sender-constrained access token a SHOULD. These five settings are ' +
          'how an operator asks for more than that.'
  };
  log.debug("Leaving state().");
  return answer;
}

/**
 * Sender constraints beyond what OAuth 2.1 or RFC 9700 require (#34): refresh
 * token rotation and the four DPoP and mutual-TLS requirements.
 *
 * @namespace
 */
module.exports = {
  MTLS_EXEMPT_CLIENTS,
  DPOP_BOUND_PUBLIC_CLIENTS,
  REMOTE_PEP_CLIENT,
  dpopBoundPublicClient,
  publicClientIssuanceRefusal,
  mtlsExemptClient,
  rotationRequired,
  rotationSource,
  refreshDpopRequired,
  refreshMtlsRequired,
  accessTokenDpopRequired,
  accessTokenMtlsRequired,
  issuanceConstraintRequired,
  accessTokenIssuanceRefusal,
  browserAccessTokenRefusal,
  anythingRequired,
  refreshIssuanceRefusal,
  refreshRedemptionRefusal,
  accessTokenRefusal,
  certificateClientMethod,
  state
};
