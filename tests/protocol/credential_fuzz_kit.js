// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: credential_fuzz_kit.js
//
// ===========================================================================
// CREDENTIAL-LEVEL FUZZ CASES FOR THE ISOLATED PRODUCT STACK (#2248).
//
// Schemathesis mutates HTTP request shapes. This module describes the other
// axis: a deliberately mutated credential, the consumer that is supposed to
// validate it, and the invariants every adapter must assert. Mutations are
// reproducible and keep their credential kind and target together, so a case
// cannot silently drift to an endpoint that does not consume that credential.
// The wire adapters use repository-owned signers/codecs to make each source
// credential before applying a mutation; `mutate()` also accepts a `resign`
// callback for cases where a changed claim must remain correctly signed.
// ===========================================================================

const CODE = /STS-[A-Z0-9]+-\d{4}/;
const HttpStatus = require("../../common/http_status");

// Target routes are the actual validation doors. The Kerberos KDC path is a
// non-HTTP protocol adapter and is kept distinct from the SPNEGO HTTP door.
const TARGETS = Object.freeze({
  oauthAccessJwt: Object.freeze([
    { method: "GET", path: "/account-api/me", auth: "DPoP" },
    // wrong-scope is an account-api token issued without account:manage.
    // The console and report tokens are issued with the scope that door
    // requires; a second scope is not a different credential there.
    // replayed-jti stays: each door is given a token that is valid for it,
    // used once, then presented again with the same DPoP proof.
    { method: "GET", path: "/admin-api/mode", auth: "DPoP",
      skipMutations: ["wrong-scope"] },
    { method: "GET", path: "/report-api/me", auth: "DPoP",
      skipMutations: ["wrong-scope"] }
  ]),
  oauthAccessOpaque: Object.freeze([
    { method: "GET", path: "/account-api/me", auth: "DPoP" }
  ]),
  oidcIdToken: Object.freeze([
    { method: "GET", path: "/oauth2/authorize", field: "id_token_hint" },
    { method: "GET", path: "/oauth2/logout", field: "id_token_hint" }
  ]),
  oauthRefresh: Object.freeze([
    { method: "POST", path: "/oauth2/token", field: "refresh_token" }
  ]),
  gnapAccess: Object.freeze([
    { method: "POST", path: "/gnap/introspect", field: "access_token" }
  ]),
  // SAML 1.1 has no RFC 7522 profile. The token door is the RFC 8693
  // exchange with the saml1 token type (saml_assertion_grant.js). The
  // ACS is this service as the partner's relying party.
  saml11: Object.freeze([
    { method: "POST", path: "/oauth2/token", field: "subject_token",
      grant: "urn:ietf:params:oauth:grant-type:token-exchange",
      tokenType: "urn:ietf:params:oauth:token-type:saml1" },
    { method: "POST", path: "/federation/acs/{id}", field: "SAMLResponse",
      protocol: "saml11" }
  ]),
  // /saml2/unsolicited issues a Response. It does not consume one.
  // The consumers are the RFC 7522 grant and the federation ACS.
  saml2: Object.freeze([
    { method: "POST", path: "/oauth2/token", field: "assertion",
      grant: "urn:ietf:params:oauth:grant-type:saml2-bearer" },
    { method: "POST", path: "/federation/acs/{id}", field: "SAMLResponse",
      protocol: "saml2" }
  ]),
  // The door is GET. POST is not registered; a 404 would score every
  // mutation as a refusal. Replay is scored on that door. The KDC has
  // no authenticator replay cache (kerberos/CLAUDE.md: a replayed
  // request buys a reply sealed to a key the replayer does not hold),
  // so a second identical TGS-REQ is accepted and is not a vector.
  kerberosApReq: Object.freeze([
    { method: "GET", path: "/authn/spnego", field: "Authorization" },
    { method: "KDC", path: "AS-REQ/TGS-REQ", field: "ticket",
      skipMutations: ["replayed-jti"] }
  ])
});

// Mutation cases are format-aware. A SAML assertion has NotBefore and
// NotOnOrAfter rather than JWT nbf/exp; a Kerberos ticket has starttime and
// endtime; an opaque handle has no claims to edit. The shared vocabulary
// records the issue's requested classes while this table decides which
// meaningful cases each consumer receives. `resign`/re-sign callbacks let
// claim tests get past signature verification when the source is trusted.
const MUTATIONS = Object.freeze([
  "expired-exp", "zero-exp", "future-nbf", "zero-nbf", "future-iat",
  "zero-iat", "wrong-iss", "wrong-aud", "wrong-azp", "missing-signature",
  "wrong-signature", "alg-none", "swapped-key", "forged-cnf-jkt",
  "replayed-jti", "wrong-subject", "truncated", "garbage",
  "foreign-realm", "wrong-scope"
]);

const MUTATIONS_BY_KIND = Object.freeze({
  "oauth-access-jwt": MUTATIONS,
  "oauth-access-opaque": Object.freeze([
    "truncated", "garbage", "wrong-signature", "foreign-realm",
    "wrong-scope"
  ]),
  "oidc-id-token": Object.freeze([
    "expired-exp", "zero-exp", "future-nbf", "zero-nbf", "future-iat",
    "zero-iat", "wrong-iss", "wrong-aud", "wrong-azp", "missing-signature",
    "wrong-signature", "alg-none", "swapped-key", "wrong-subject",
    "truncated", "garbage", "foreign-realm"
  ]),
  "oauth-refresh-token": Object.freeze([
    "truncated", "garbage", "wrong-signature", "swapped-key",
    "foreign-realm", "replayed-jti"
  ]),
  "gnap-access-token": Object.freeze([
    "expired-exp", "wrong-iss", "wrong-aud", "wrong-subject",
    "wrong-signature", "swapped-key", "truncated", "garbage",
    "foreign-realm", "wrong-scope"
  ]),
  "saml-1.1-assertion": Object.freeze([
    "expired-exp", "future-nbf", "wrong-iss", "wrong-aud", "wrong-subject",
    "missing-signature", "wrong-signature", "swapped-key", "replayed-jti",
    "truncated", "garbage", "foreign-realm"
  ]),
  "saml-2.0-assertion": Object.freeze([
    "expired-exp", "future-nbf", "wrong-iss", "wrong-aud", "wrong-subject",
    "missing-signature", "wrong-signature", "swapped-key", "replayed-jti",
    "truncated", "garbage", "foreign-realm"
  ]),
  "kerberos-ap-req": Object.freeze([
    "expired-exp", "future-iat", "wrong-iss", "wrong-aud", "wrong-subject",
    "wrong-signature", "swapped-key", "replayed-jti", "truncated", "garbage",
    "foreign-realm"
  ])
});

// Each credential kind is routed only to consumers that parse that kind.
// ID tokens are tested as RP-Initiated Logout hints and authorization hints;
// they are not presented as API access tokens. Kerberos also names the KDC
// adapter because AP-REQ validation is not an HTTP operation.
const CREDENTIALS = Object.freeze([
  { kind: "oauth-access-jwt", targetKey: "oauthAccessJwt", format: "jwt" },
  { kind: "oauth-access-opaque", targetKey: "oauthAccessOpaque",
    format: "opaque" },
  { kind: "oidc-id-token", targetKey: "oidcIdToken", format: "jwt" },
  { kind: "oauth-refresh-token", targetKey: "oauthRefresh", format: "opaque" },
  { kind: "gnap-access-token", targetKey: "gnapAccess", format: "gnap" },
  { kind: "saml-1.1-assertion", targetKey: "saml11", format: "xml" },
  { kind: "saml-2.0-assertion", targetKey: "saml2", format: "xml" },
  { kind: "kerberos-ap-req", targetKey: "kerberosApReq", format: "der" }
]);

function decodePart(value) {
  return JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
}

function encodePart(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function mutateJwt(token, name, resign, options) {
  const parts = String(token).split(".");
  if (parts.length !== 3) {
    throw new Error("JWT mutation needs a compact three-part source token");
  }
  if (name === "truncated") return String(token).slice(0, -7);
  if (name === "garbage") return "not.a.jwt";
  if (name === "missing-signature") return parts[0] + "." + parts[1] + ".";
  if (name === "wrong-signature") {
    const bad = Buffer.from(parts[2], "base64url");
    if (!bad.length) return parts[0] + "." + parts[1] + ".AA";
    bad[0] ^= 0x80;
    return parts[0] + "." + parts[1] + "." + bad.toString("base64url");
  }
  const header = decodePart(parts[0]);
  const claims = decodePart(parts[1]);
  if (name === "swapped-key") {
    header.kid = (options && options.swappedKid) ||
      "credential-fuzz-swapped-key";
    return encodePart(header) + "." + parts[1] + "." + parts[2];
  }
  const now = Math.floor(Date.now() / 1000);
  switch (name) {
  case "expired-exp": claims.exp = now - 3600; break;
  case "zero-exp": claims.exp = 0; break;
  case "future-nbf": claims.nbf = now + 3600; break;
  case "zero-nbf": claims.nbf = 0; break;
  case "future-iat": claims.iat = now + 3600; break;
  case "zero-iat": claims.iat = 0; break;
  case "wrong-iss": claims.iss = "https://issuer.invalid/foreign"; break;
  case "wrong-aud": claims.aud = "credential-fuzz-foreign-audience"; break;
  case "wrong-azp": claims.azp = "credential-fuzz-foreign-client"; break;
  case "alg-none": header.alg = "none"; return encodePart(header) + "." +
      encodePart(claims) + ".";
  case "forged-cnf-jkt":
    claims.cnf = Object.assign({}, claims.cnf, { jkt: "forged-jkt" }); break;
  case "replayed-jti": claims.jti = claims.jti || "credential-fuzz-replay";
    break;
  case "wrong-subject": claims.sub = "credential-fuzz-foreign-subject";
    break;
  case "foreign-realm": claims.iss = "https://foreign.invalid/realm"; break;
  case "wrong-scope": claims.scope = "credential-fuzz:ungranted"; break;
  default: throw new Error("unknown JWT mutation: " + name);
  }
  const changed = { header: header, claims: claims, source: token };
  return typeof resign === "function" ? resign(changed) :
    parts[0] + "." + encodePart(claims) + "." + parts[2];
}

function mutateBytes(value, name) {
  const bytes = Buffer.isBuffer(value) ? Buffer.from(value) :
    Buffer.from(String(value), "utf8");
  if (name === "garbage") return Buffer.from([0, 255, 0, 1, 128]);
  if (name === "truncated") return bytes.subarray(0,
    Math.max(0, Math.floor(bytes.length / 2)));
  if (name === "wrong-signature" || name === "swapped-key") {
    if (bytes.length) bytes[bytes.length - 1] ^= 1;
    return bytes;
  }
  if (name === "replayed-jti") return Buffer.concat([bytes, bytes]);
  // For opaque, XML and Kerberos structures, a claim-level mutation belongs
  // in the format adapter where the structure is parsed and re-encoded.
  throw new Error("mutation " + name + " requires a format-specific adapter");
}

function mutateSaml(assertion, name, resign) {
  let xml = String(assertion);
  if (name === "truncated") return xml.slice(0, Math.floor(xml.length / 2));
  if (name === "garbage") return "<saml:Assertion>not well-formed";
  if (name === "missing-signature") {
    return xml.replace(/<ds:Signature\b[\s\S]*?<\/ds:Signature>/i, "");
  }
  if (name === "wrong-signature" || name === "swapped-key") {
    return xml.replace(/(<ds:SignatureValue>)([^<]+)(<\/ds:SignatureValue>)/i,
      function (_all, before, value, after) {
        const bytes = Buffer.from(value, "base64");
        if (bytes.length) bytes[0] ^= 0x80;
        return before + bytes.toString("base64") + after;
      });
  }
  const now = Date.now();
  const instant = name === "expired-exp"
    ? new Date(now - 3600000).toISOString()
    : new Date(now + 3600000).toISOString();
  switch (name) {
  case "expired-exp":
    xml = xml.replace(/NotOnOrAfter="[^"]*"/g,
      'NotOnOrAfter="' + instant + '"'); break;
  case "future-nbf":
    xml = xml.replace(/NotBefore="[^"]*"/g,
      'NotBefore="' + instant + '"'); break;
  case "wrong-iss": case "foreign-realm":
    xml = xml.replace(/(<(?:[A-Za-z0-9_]+:)?Issuer(?:\s[^>]*)?>)[\s\S]*?(<\/(?:[A-Za-z0-9_]+:)?Issuer>)/,
      "$1https://issuer.invalid/foreign$2"); break;
  case "wrong-aud":
    xml = xml.replace(/(<(?:[A-Za-z0-9_]+:)?Audience(?:\s[^>]*)?>)[\s\S]*?(<\/(?:[A-Za-z0-9_]+:)?Audience>)/,
      "$1credential-fuzz-foreign-audience$2"); break;
  case "wrong-subject":
    xml = xml.replace(/(<(?:[A-Za-z0-9_]+:)?(?:NameID|NameIdentifier)(?:\s[^>]*)?>)[\s\S]*?(<\/(?:[A-Za-z0-9_]+:)?(?:NameID|NameIdentifier)>)/,
      "$1credential-fuzz-foreign-subject$2"); break;
  case "replayed-jti":
    // Replay is temporal: a replay case returns the unchanged assertion and
    // the adapter presents it twice against the same realm.
    break;
  default:
    throw new Error("unknown SAML mutation: " + name);
  }
  return typeof resign === "function" ? resign(xml, name) : xml;
}

function mutate(kind, source, name, options) {
  const credential = CREDENTIALS.find(function (one) {
    return one.kind === kind;
  });
  if (!credential) throw new Error("unknown credential kind: " + kind);
  const opts = options || {};
  if (credential.format === "jwt") {
    return mutateJwt(source, name, opts.resign, opts);
  }
  if (credential.format === "opaque" || credential.format === "der") {
    return mutateBytes(source, name);
  }
  if (credential.format === "gnap") {
    // GNAP credentials may be JWT or opaque. Preserve that shape and apply
    // the corresponding deterministic mutation.
    return String(source).split(".").length === 3
      ? mutateJwt(source, name, opts.resign, opts)
      : mutateBytes(source, name);
  }
  if (credential.format === "xml") return mutateSaml(source, name, opts.resign);
  throw new Error("no mutator for credential format " + credential.format);
}

// A browser door answers a refusal and an acceptance with the same 302.
// The authorization endpoint redirects back to the client with `error`
// when the hint is refused, and redirects onward to sign-in when the hint
// was accepted. Logout answers a bad hint with 400 and a usable hint with
// the confirmation page. Adapters pass the raw response through here so
// the refusal gate sees an acceptance as 2xx.
function classifyPresentation(response) {
  const status = Number(response && response.status);
  const body = String((response &&
    (response.body || response.text)) || "");
  const location = String((response && response.location) || "");
  if (status === HttpStatus.FOUND || status === HttpStatus.SEE_OTHER) {
    if (/[?&#]error=/.test(location) || /id_token_hint/.test(body)) {
      return { status: HttpStatus.BAD_REQUEST, body: body || location,
        location: location };
    }
    return { status: HttpStatus.OK, body: body, location: location };
  }
  return { status: status, body: body, location: location };
}

function assertRefusal(response, label) {
  const status = Number(response && response.status);
  const body = String(response && (response.body || response.text || ""));
  const where = label || "mutated credential";
  if (!Number.isFinite(status)) throw new Error(where + ": no HTTP status");
  if (status >= HttpStatus.INTERNAL_SERVER_ERROR) {
    throw new Error(where + ": returned server error " + status);
  }
  if (status >= HttpStatus.OK &&
      status < HttpStatus.MULTIPLE_CHOICES) {
    throw new Error(where + ": accepted the credential with HTTP " + status);
  }
  const leaked = body.match(CODE);
  if (leaked) throw new Error(where + ": leaked operator code " + leaked[0]);
  return { status: status, body: body };
}

// The transport details differ by kind (a DPoP proof, URL form, XML body,
// SPNEGO header or KDC packet). They are supplied by the local adapter, while
// this function owns the matrix and the common gate. `source` returns a valid
// fixture plus an optional audit cursor; `send` must put the mutation only on
// `target`; `audit` must observe the operator code without exposing it to the
// client. Requiring these callbacks prevents a new credential family from
// being counted as covered when it has no working transport.
async function run(options) {
  const opts = options || {};
  ["source", "send", "audit"].forEach(function (name) {
    if (typeof opts[name] !== "function") {
      throw new Error("credential fuzz adapter needs a " + name + " function");
    }
  });
  const only = Array.isArray(opts.kinds) ? new Set(opts.kinds) : null;
  const results = [];
  for (const credential of CREDENTIALS) {
    if (only && !only.has(credential.kind)) continue;
    const targets = TARGETS[credential.targetKey];
    const mutations = MUTATIONS_BY_KIND[credential.kind] || [];
    if (!mutations.length) {
      throw new Error(credential.kind + " has no format-aware mutations");
    }
    for (const target of targets) {
      const skip = new Set(target.skipMutations || []);
      for (const name of mutations.filter(function (one) {
        return !skip.has(one);
      })) {
        const fixture = await opts.source(credential, target, name);
        if (!fixture || fixture.value === undefined) {
          throw new Error(credential.kind + " at " + target.path + " has no " +
            "source credential for " + name);
        }
        if (typeof fixture.mutate !== "function") {
          throw new Error(credential.kind + " at " + target.path +
            " has no format-aware mutation builder for " + name);
        }
        const value = fixture.mutate(name);
        let response;
        if (name === "replayed-jti") {
          // Replay vectors have a required first use. The first presentation
          // must be accepted, and the same credential/proof must be refused
          // on its second presentation; otherwise the fuzzer is proving only
          // that an invalid token is refused.
          const primed = await opts.send(credential, target, name, value,
            fixture, { prime: true });
          const primeStatus = Number(primed && primed.status);
          if (primeStatus < 200 || primeStatus >= 300) {
            throw new Error(credential.kind + " at " + target.path +
              ": replay case's first use was not accepted (HTTP " +
              primeStatus + ")");
          }
          response = await opts.send(credential, target, name, value, fixture,
            { replay: true });
        } else {
          response = await opts.send(credential, target, name, value, fixture,
            { mutation: true });
        }
        const refusal = assertRefusal(response,
          credential.kind + " / " + name + " at " + target.path);
        const audited = await opts.audit(credential, target, name, fixture,
          response);
        if (!audited || !audited.recorded || !audited.code ||
            !CODE.test(String(audited.code))) {
          throw new Error(credential.kind + " / " + name + " at " +
            target.path + ": refusal was not recorded with an operator code");
        }
        results.push({ kind: credential.kind, mutation: name,
          target: target.path, status: refusal.status, code: audited.code });
      }
    }
  }
  return results;
}

module.exports = { CODE: CODE, TARGETS: TARGETS, MUTATIONS: MUTATIONS,
  MUTATIONS_BY_KIND: MUTATIONS_BY_KIND, CREDENTIALS: CREDENTIALS,
  mutateJwt: mutateJwt, mutateBytes: mutateBytes, mutateSaml: mutateSaml,
  mutate: mutate, classifyPresentation: classifyPresentation,
  assertRefusal: assertRefusal, run: run };
