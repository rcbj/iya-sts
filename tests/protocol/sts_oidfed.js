// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oidfed.js
//
// ---------------------------------------------------------------------------
// OPENID FEDERATION 1.1 (#132, #133, 2026-09-23), over HTTP: the default realm
// a Trust Anchor, a throwaway realm its Subordinate (rcbj's answer 1).
//
//   1. THE ENTITY CONFIGURATIONS: served as application/entity-statement+jwt
//      with no parameter and no-store, typed, signed by the realm's own
//      Federation Entity Key; the default realm names no superior and
//      publishes fetch and list, the throwaway realm names the default one.
//   2. FETCH: the statement about the realm, signed by the anchor and pinning
//      the realm's keys; no sub, and a stranger, refused in section 8.9's
//      JSON.
//   3. LIST and RESOLVE: the realm listed; a resolve response carrying its
//      three-statement Trust Chain and its metadata; the refusals — no
//      trust_anchor, an anchor not configured, an entity nobody resolved.
//   4. TRUST MARKS: a type registered and a mark issued to the realm through
//      /admin-api; carried in the realm's Entity Configuration and verified
//      in the resolve response; handed out at the Trust Mark endpoint,
//      listed, active at the status endpoint; revoked, and then revoked
//      there, unlisted and gone from the resolution.
//   5. A REGISTERED SUBORDINATE: the realm vouches for an entity with a
//      metadata policy, becomes an Intermediate (fetch and list published),
//      and its statement carries the policy; the listing filters by type.
//   6. THE KEYS: a rotation by hand, then the retired key in the Historical
//      Keys jwk-set+jwt; a revocation with its reason there; an emergency
//      rotation without its confirmation refused.
//   7. CLIENT REGISTRATION THROUGH THE FEDERATION (#134): the realm, an OP
//      beneath the anchor, advertises both registration types; a relying
//      party the anchor vouches for registers AUTOMATICALLY with a signed
//      request object carrying its Trust Chain (the authorization endpoint
//      carries on to sign-in), and another with a request object and a
//      private_key_jwt at the PAR endpoint; an unregistered Entity
//      Identifier with no proof is refused with a 400 and not redirected;
//      a third registers EXPLICITLY at /oidfed/register and is answered
//      with a signed explicit-registration-response+jwt.
//      A registration's metadata is held to what any registration's is,
//      nothing is registered where it is refused, and a registration ends
//      with the chain that made it.
//   7a. THREE LEVELS: a second throwaway realm whose only superior is the
//      first resolves to the default realm through it, and no longer once
//      the one between them is suspended.
//   8. THIS SERVICE AS A FEDERATED RELYING PARTY (#134): an `oidc`
//      relationship in the throwaway realm names only the default realm's
//      OP and a Trust Anchor; the realm's Entity Configuration then
//      publishes openid_relying_party metadata; its sign-in sends a request
//      object signed by the key published there, under its own Entity
//      Identifier; the OP registers it automatically and returns a code to
//      its ACS; and the code is redeemed with a private_key_jwt (or, where
//      the stack cannot reach its own token endpoint, the refusal says so).
//
// OWNED HERE (local: true): this repository's federation endpoints and its
// management API.
// ---------------------------------------------------------------------------

// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const ownPassword = require("./own_password");
const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_oidfed",
                                level: appconfig.LOG_LEVEL ||
                                       process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var root = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("fed-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                            .slice(0, 31);
const base = root + "/realm/" + REALM;
const TYPE = "https://federation.example.test/marks/job-" + STAMP;
const RP = "https://rp-" + STAMP.toLowerCase().replace(/[^a-z0-9]/g, "") +
           ".example.test";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function partsOf(jwt) {
  log.debug("Entering partsOf().");
  const p = String(jwt).split(".");
  log.debug("Leaving partsOf().");
  return { header: JSON.parse(Buffer.from(p[0], "base64url").toString()),
           claims: JSON.parse(Buffer.from(p[1], "base64url").toString()) };
}

// A signature check of this job's own, with node's crypto, for the curve
// algorithms a Federation Entity Key is made for by default — so the job
// does not take the service's word for its own signatures.
function verified(jwt, jwks) {
  log.debug("Entering verified().");
  const p = String(jwt).split(".");
  const header = partsOf(jwt).header;
  const jwk = (jwks.keys || []).filter(function (k) {
    return k.kid === header.kid;
  })[0];
  if (!jwk) {
    log.debug("Leaving verified(). No key.");
    return false;
  }
  const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const hashes = { ES256: "sha256", ES384: "sha384", ES512: "sha512",
                   EdDSA: null };
  if (!(header.alg in hashes)) {
    // A post-quantum key (oidfed.signingAlg): node here may not verify it,
    // and the in-process tests hold those.
    log.debug("Leaving verified(). Not a curve algorithm.");
    return true;
  }
  const ok = crypto.verify(hashes[header.alg],
    Buffer.from(p[0] + "." + p[1]),
    header.alg === "EdDSA" ? key : { key: key, dsaEncoding: "ieee-p1363" },
    Buffer.from(p[2], "base64url"));
  log.debug("Leaving verified(). " + ok);
  return ok;
}

async function hop(method, url, opts) {
  log.debug("Entering hop(). " + method + " " + url);
  const o = opts || {};
  const headers = {};
  let body;
  if (o.form) {
    body = new URLSearchParams(o.form).toString();
    headers["content-type"] = "application/x-www-form-urlencoded";
  } else if (o.json !== undefined) {
    body = JSON.stringify(o.json);
    headers["content-type"] = "application/json";
  } else if (o.raw !== undefined) {
    body = o.raw;
    headers["content-type"] = o.type;
  }
  const r = await fetch(url, { method: method, headers: headers, body: body,
                               redirect: "manual" });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in hop(): " + ((e && e.message) || e));
    json = null;
  }
  log.debug("Leaving hop(). " + r.status);
  return { status: r.status, text: text, json: json,
           location: r.headers.get("location") || "",
           type: r.headers.get("content-type") || "",
           cache: r.headers.get("cache-control") || "" };
}

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await hop("POST", url, { json: payload || {} });
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

async function configurationOf(at) {
  log.debug("Entering configurationOf(). " + at);
  const r = await hop("GET", at + "/.well-known/openid-federation");
  log.debug("Leaving configurationOf(). " + r.status);
  return { r: r, jwt: r.text, parts: r.status === HttpStatus.OK ? partsOf(r
    .text)
                                                      : null };
}

function waitMs(ms) {
  log.debug("Entering waitMs().");
  log.debug("Leaving waitMs().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// A compact ES256 JWS with whatever header members a case needs.
function jws(header, payload, privateKey) {
  log.debug("Entering jws().");
  const b64 = function (o) {
    return Buffer.from(JSON.stringify(o)).toString("base64url");
  };
  const input = b64(Object.assign({ alg: "ES256" }, header)) + "." +
                b64(payload);
  const sig = crypto.sign("sha256", Buffer.from(input),
    { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
  log.debug("Leaving jws().");
  return input + "." + sig;
}

function ecKey(kid) {
  log.debug("Entering ecKey().");
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = pair.publicKey.export({ format: "jwk" });
  jwk.kid = kid;
  jwk.alg = "ES256";
  jwk.use = "sig";
  log.debug("Leaving ecKey().");
  return { privateKey: pair.privateKey, jwk: jwk };
}

// A relying party the default realm vouches for: a Federation Entity Key,
// a protocol key, the anchor's statement about it, and makers of its Entity
// Configuration, its Trust Chain and its request objects.
async function federatedRp(tag, anchor, fetchAt) {
  log.debug("Entering federatedRp(). " + tag);
  const id = "https://" + tag + "-" + STAMP.toLowerCase()
    .replace(/[^a-z0-9]/g, "") + ".example.test";
  const fed = ecKey("fed-" + tag);
  const proto = ecKey("rp-" + tag);
  await ok(root + "/admin-api/oidfed/add-subordinate",
           { entityId: id, jwks: { keys: [fed.jwk] },
             entityTypes: "openid_relying_party" },
           "registered " + id + " under the anchor");
  const ss = await hop("GET", fetchAt + "?sub=" + encodeURIComponent(id));
  assert.strictEqual(ss.status, HttpStatus.OK, ss.text.slice(0, 300));
  const now = Math.floor(Date.now() / 1000);
  const rp = { id: id, fed: fed, proto: proto };
  rp.configuration = function (extra, claims) {
    return jws({ typ: "entity-statement+jwt", kid: fed.jwk.kid },
      Object.assign({ iss: id, sub: id, iat: now, exp: now + 3600,
        jwks: { keys: [fed.jwk] }, authority_hints: [anchor.parts.claims.iss],
        metadata: { openid_relying_party: Object.assign({
          redirect_uris: [id + "/cb"], response_types: ["code"],
          grant_types: ["authorization_code"], client_name: "RP " + tag,
          jwks: { keys: [proto.jwk] } }, extra || {}) } }, claims || {}),
      fed.privateKey);
  };
  rp.chain = function (ec) {
    return [ec || rp.configuration(), ss.text, anchor.jwt];
  };
  rp.request = function (opId, claims) {
    return jws({ typ: "oauth-authz-req+jwt", kid: proto.jwk.kid,
                 trust_chain: rp.chain() },
      Object.assign({ iss: id, client_id: id, aud: opId,
        jti: crypto.randomUUID(), iat: now, exp: now + 300,
        response_type: "code", redirect_uri: id + "/cb", scope: "openid",
        state: "s-" + tag, nonce: "n-" + tag,
        code_challenge: crypto.createHash("sha256").update("v".repeat(43))
          .digest("base64url"),
        code_challenge_method: "S256" }, claims || {}), proto.privateKey);
  };
  rp.assertion = function (opId) {
    return jws({ typ: "JWT", kid: proto.jwk.kid },
      { iss: id, sub: id, aud: opId, jti: crypto.randomUUID(), iat: now,
        exp: now + 300 }, proto.privateKey);
  };
  log.debug("Leaving federatedRp().");
  return rp;
}

// A COOKIE JAR and a browser up to the ACS door, for section 8: redirects
// followed, the sign-in and consent screens answered, stopped at the first
// request addressed to /federation/acs/.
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
    }
  };
}

async function browse(cookies, url, form) {
  log.debug("Entering browse(). " + url);
  const o = { redirect: "manual", headers: { cookie: cookies.header() } };
  if (form) {
    o.method = "POST";
    o.body = new URLSearchParams(form).toString();
    o.headers["content-type"] = "application/x-www-form-urlencoded";
  }
  const r = await fetch(url, o);
  cookies.take(r);
  const body = r.status >= HttpStatus.MULTIPLE_CHOICES && r
    .status < HttpStatus.BAD_REQUEST ? "" : await r.text();
  log.debug("Leaving browse(). " + r.status);
  return { status: r.status, body: body, url: url,
           location: r.headers.get("location") || "" };
}

function hiddenForms(html) {
  log.debug("Entering hiddenForms().");
  const decode = function (t) {
    log.debug("Entering decode().");
    log.debug("Leaving decode().");
    return String(t).replace(/&quot;/g, "\"").replace(/&#39;/g, "'")
      .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  };
  const out = [];
  const re = /<form([^>]*)>([\s\S]*?)<\/form>/gi;
  let m = re.exec(String(html || ""));
  while (m) {
    const fields = {};
    [...m[2].matchAll(/<input[^>]*type="hidden"[^>]*>/gi)].forEach(
      function (one) {
        const n = /name="([^"]+)"/.exec(one[0]);
        const v = /value="([^"]*)"/.exec(one[0]);
        if (n) {
          fields[decode(n[1])] = v ? decode(v[1]) : "";
        }
      });
    out.push({ action: decode((/action="([^"]*)"/i.exec(m[1]) || [])[1] ||
                              ""), fields: fields });
    m = re.exec(String(html || ""));
  }
  log.debug("Leaving hiddenForms(). " + out.length);
  return out;
}

async function toTheAcs(cookies, startUrl, username, password) {
  log.debug("Entering toTheAcs(). " + startUrl);
  const first = await browse(cookies, startUrl);
  let r = first;
  const hops = [];
  for (let step = 0; step < 24; step += 1) {
    hops.push(r.status + " " + r.url);
    if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
      .status < HttpStatus.BAD_REQUEST && r.location) {
      const next = new URL(r.location, r.url).toString();
      if (/\/federation\/acs\//.test(next)) {
        log.debug("Leaving toTheAcs(). At the ACS.");
        return { first: first, url: next, hops: hops };
      }
      // THE SIGN-IN SCREEN, A STATIC PAGE OVER `/authn-api` SINCE #571:
      // answered through the one helper, its answer read as the form's 303.
      if (/\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(next)) {
        const at = new URL(next);
        const answer = await authnSignin.submit(at.origin +
          at.pathname.replace(/\/authn\/login$/, ""), next,
          { action: "login", username: username, password: password },
          { cookie: cookies.header() });
        cookies.take({ headers: answer.headers });
        r = { status: answer.next === "redirect" ? HttpStatus.SEE_OTHER : answer
          .status,
              body: answer.next === "redirect" ? ""
                : JSON.stringify(answer.json),
              url: next, location: answer.location };
        continue;
      }
      // THE CONSENT SCREEN, A PAGE OF THE SIGN-IN SURFACE SINCE #576:
      // answered over `/authn-api/consent` through the one helper.
      if (authnSignin.isConsent(next)) {
        const answer = await authnSignin.consentFor(next, cookies.header());
        cookies.take({ headers: answer.headers });
        r = { status: authnSignin.responseLike(answer).status,
              body: answer.text || JSON.stringify(answer.json),
              url: next, location: answer.location };
        continue;
      }
      r = await browse(cookies, next);
      continue;
    }
    if (r.status !== HttpStatus.OK) {
      break;
    }
    const forms = hiddenForms(r.body);
    const consent = forms.find(function (f) {
      return /consent/.test(f.action) || "consent_id" in f.fields;
    });
    if (!consent) {
      break;
    }
    r = await browse(cookies,
      new URL(consent.action || r.url, r.url).toString(),
      Object.assign({}, consent.fields,
                    { action: "allow", decision: "allow" }));
  }
  log.debug("Leaving toTheAcs(). Never reached it.");
  throw new Error("never reached the ACS: HTTP " + r.status + " at " + r.url +
                  " — " + String(r.body).replace(/<[^>]+>/g, " ")
                    .replace(/\s+/g, " ").slice(0, 400) + " (" +
                  hops.join(" → ") + ")");
}

async function test() {
  log.debug("Entering test().");
  log.info("=== 0. a throwaway realm " + REALM + " ===");
  await ok(root + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "OpenID Federation " + STAMP },
    "created the realm");

  log.info("=== 1. the Entity Configurations ===");
  const anchor = await configurationOf(root);
  const leaf = await configurationOf(base);
  const anchorId = anchor.parts.claims.iss;
  const leafId = leaf.parts.claims.iss;
  check("served as application/entity-statement+jwt, with no parameter, " +
        "no-store", function () {
    assert.strictEqual(anchor.r.status, HttpStatus.OK, anchor.r.text.slice(0,
      300));
    assert.strictEqual(anchor.r.type, "application/entity-statement+jwt");
    assert.ok(/no-store/.test(anchor.r.cache));
    assert.strictEqual(anchor.parts.header.typ, "entity-statement+jwt");
  });
  check("each self-signed with its own Federation Entity Key", function () {
    assert.ok(verified(anchor.jwt, anchor.parts.claims.jwks));
    assert.ok(verified(leaf.jwt, leaf.parts.claims.jwks));
    assert.strictEqual(anchor.parts.claims.sub, anchorId);
  });
  check("the default realm names no superior and publishes fetch and list; " +
        "the realm names the default one", function () {
    const fe = anchor.parts.claims.metadata.federation_entity;
    assert.ok(!anchor.parts.claims.authority_hints);
    assert.ok(fe.federation_fetch_endpoint && fe.federation_list_endpoint);
    assert.deepStrictEqual(leaf.parts.claims.authority_hints, [anchorId]);
    assert.ok(!leaf.parts.claims.metadata.federation_entity
      .federation_fetch_endpoint);
    assert.strictEqual(leaf.parts.claims.metadata.openid_provider.issuer,
                       leafId);
  });
  const fetchAt = anchor.parts.claims.metadata.federation_entity
    .federation_fetch_endpoint;

  log.info("=== 2. fetch ===");
  // THE REALM'S KEYS AS THEY ARE NOW (2026-10-23). A `next` key is minted
  // ahead and published at once (oidfed/federation_keys.ts), so the
  // realm's Entity Configuration read at the start may predate a key the
  // statement now pins (the full run, cluster). The statement is compared
  // with the configuration read beside it — AND BOTH ARE READ AGAIN FOR A
  // MOMENT when they disagree (2026-10-27): through the balancer the two
  // reads land on two nodes, and the node answering one may be a pull
  // behind the node that minted the key. A bounded wait.
  let r = await hop("GET", fetchAt + "?sub=" + encodeURIComponent(leafId));
  let leafNow = await configurationOf(base);
  for (let attempt = 0; attempt < 40; attempt++) {
    let agree = false;
    try {
      agree = r.status === HttpStatus.OK && JSON.stringify(partsOf(r.text)
        .claims.jwks)
        === JSON.stringify(leafNow.parts.claims.jwks);
    } catch (e) {
      log.debug("Caught comparing the keys: " + ((e && e.message) || e));
      agree = false;
    }
    if (agree) {
      break;
    }
    await new Promise(function (resolve) { setTimeout(resolve, 500); });
    r = await hop("GET", fetchAt + "?sub=" + encodeURIComponent(leafId));
    leafNow = await configurationOf(base);
  }
  check("the statement about the realm, signed by the anchor, pinning the " +
        "realm's keys", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    const ss = partsOf(r.text);
    assert.strictEqual(ss.claims.iss, anchorId);
    assert.strictEqual(ss.claims.sub, leafId);
    assert.deepStrictEqual(ss.claims.jwks, leafNow.parts.claims.jwks);
    assert.ok(verified(r.text, anchor.parts.claims.jwks));
  });
  const noSub = await hop("GET", fetchAt);
  const stranger = await hop("GET", fetchAt + "?sub=" +
                             encodeURIComponent("https://nobody.example"));
  check("no sub is invalid_request and a stranger not_found (8.9)",
        function () {
    assert.strictEqual(noSub.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(noSub.json.error, "invalid_request");
    assert.strictEqual(stranger.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(stranger.json.error, "not_found");
  });

  log.info("=== 3. list and resolve ===");
  r = await hop("GET", root + "/oidfed/list");
  check("the realm is listed", function () {
    assert.ok(Array.isArray(r.json) && r.json.indexOf(leafId) >= 0);
  });
  const resolveAt = anchor.parts.claims.metadata.federation_entity
    .federation_resolve_endpoint;
  r = await hop("GET", resolveAt + "?sub=" + encodeURIComponent(leafId) +
                "&trust_anchor=" + encodeURIComponent(anchorId));
  check("a resolve response with the three-statement chain and the " +
        "realm's metadata", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    assert.strictEqual(r.type, "application/resolve-response+jwt");
    const rr = partsOf(r.text);
    assert.strictEqual(rr.header.typ, "resolve-response+jwt");
    assert.strictEqual(rr.claims.trust_chain.length, 3);
    assert.strictEqual(rr.claims.metadata.openid_provider.issuer, leafId);
    assert.ok(verified(r.text, anchor.parts.claims.jwks));
  });
  const noAnchor = await hop("GET", resolveAt + "?sub=" +
                             encodeURIComponent(leafId));
  const badAnchor = await hop("GET", resolveAt + "?sub=" +
    encodeURIComponent(leafId) + "&trust_anchor=" +
    encodeURIComponent("https://other-anchor.example"));
  const unresolved = await hop("GET", resolveAt + "?sub=" +
    encodeURIComponent("https://nobody.example") + "&trust_anchor=" +
    encodeURIComponent(anchorId));
  check("no trust_anchor, an anchor not configured, and an entity nobody " +
        "resolved are refused", function () {
    assert.strictEqual(noAnchor.json.error, "invalid_request");
    assert.strictEqual(badAnchor.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(badAnchor.json.error, "invalid_trust_anchor");
    assert.strictEqual(unresolved.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(unresolved.json.error, "not_found");
  });

  log.info("=== 4. Trust Marks ===");
  await ok(root + "/admin-api/oidfed/add-mark-type",
           { type: TYPE, lifetimeS: 3600 }, "registered the mark type");
  const issued = await ok(root + "/admin-api/oidfed/issue-trust-mark",
                          { type: TYPE, sub: leafId }, "issued the mark");
  const carried = await configurationOf(base);
  check("the realm's Entity Configuration carries the mark", function () {
    const marks = carried.parts.claims.trust_marks || [];
    assert.ok(marks.some(function (m) {
      return m.trust_mark_type === TYPE && m.trust_mark === issued.trustMark;
    }), JSON.stringify(marks).slice(0, 300));
  });
  r = await hop("GET", resolveAt + "?sub=" + encodeURIComponent(leafId) +
                "&trust_anchor=" + encodeURIComponent(anchorId));
  check("and the resolve response carries it, verified", function () {
    const marks = partsOf(r.text).claims.trust_marks || [];
    assert.ok(marks.some(function (m) {
      return m.trust_mark_type === TYPE;
    }), JSON.stringify(marks).slice(0, 300));
  });
  const markAt = root + "/oidfed/trust-mark?trust_mark_type=" +
                 encodeURIComponent(TYPE) + "&sub=" +
                 encodeURIComponent(leafId);
  const listAt = root + "/oidfed/trust-mark-list?trust_mark_type=" +
                 encodeURIComponent(TYPE);
  const statusAt = root + "/oidfed/trust-mark-status";
  const handed = await hop("GET", markAt);
  const listed = await hop("GET", listAt);
  let status = await hop("POST", statusAt,
                         { form: { trust_mark: issued.trustMark } });
  check("handed out, listed, and active at the status endpoint", function () {
    assert.strictEqual(handed.status, HttpStatus.OK);
    assert.strictEqual(handed.type, "application/trust-mark+jwt");
    assert.strictEqual(handed.text, issued.trustMark);
    assert.deepStrictEqual(listed.json, [leafId]);
    assert.strictEqual(status.type,
                       "application/trust-mark-status-response+jwt");
    assert.strictEqual(partsOf(status.text).claims.status, "active");
  });
  await ok(root + "/admin-api/oidfed/revoke-trust-mark",
           { id: issued.id, reason: "job" }, "revoked the mark");
  status = await hop("POST", statusAt, { form: { trust_mark: issued.trustMark
                                                 } });
  const unlisted = await hop("GET", listAt);
  const gone = await hop("GET", markAt);
  r = await hop("GET", resolveAt + "?sub=" + encodeURIComponent(leafId) +
                "&trust_anchor=" + encodeURIComponent(anchorId));
  const foreign = await hop("POST", statusAt,
                            { form: { trust_mark: leaf.jwt } });
  check("revoked: so said at the status endpoint, unlisted, not handed out, " +
        "gone from the resolution; a mark it never issued is 404",
        function () {
    assert.strictEqual(partsOf(status.text).claims.status, "revoked");
    assert.deepStrictEqual(unlisted.json, []);
    assert.strictEqual(gone.status, HttpStatus.NOT_FOUND);
    assert.ok(!(partsOf(r.text).claims.trust_marks || []).some(function (m) {
      return m.trust_mark_type === TYPE;
    }));
    assert.strictEqual(foreign.status, HttpStatus.NOT_FOUND);
  });
  await ok(root + "/admin-api/oidfed/remove-mark-type", { type: TYPE },
           "removed the mark type");

  log.info("=== 5. a registered subordinate ===");
  const rpKey = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const rpJwk = rpKey.publicKey.export({ format: "jwk" });
  rpJwk.kid = "rp-" + STAMP;
  const policy = { openid_relying_party: {
    token_endpoint_auth_method: { one_of: ["private_key_jwt"],
                                  essential: true } } };
  await ok(base + "/admin-api/oidfed/add-subordinate",
           { entityId: RP, jwks: { keys: [rpJwk] }, metadataPolicy: policy,
             entityTypes: "openid_relying_party" },
           "registered a subordinate");
  const intermediate = await configurationOf(base);
  const realmFetch = intermediate.parts.claims.metadata.federation_entity
    .federation_fetch_endpoint;
  r = await hop("GET", realmFetch + "?sub=" + encodeURIComponent(RP));
  const byType = await hop("GET", base + "/oidfed/list?entity_type=" +
                           "openid_relying_party");
  const byOther = await hop("GET", base + "/oidfed/list?entity_type=" +
                            "openid_provider");
  check("the realm becomes an Intermediate, its statement carries the " +
        "policy, and the listing filters by type", function () {
    assert.ok(realmFetch, "no fetch endpoint");
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    assert.deepStrictEqual(partsOf(r.text).claims.metadata_policy, policy);
    assert.deepStrictEqual(byType.json, [RP]);
    assert.deepStrictEqual(byOther.json, []);
  });

  log.info("=== 6. the keys ===");
  const before = partsOf(leaf.jwt).header.kid;
  await ok(base + "/admin-api/oidfed/rotate-key", {}, "queued a rotation");
  let view = null;
  for (let n = 0; n < 60; n += 1) {
    const got = await hop("GET", base + "/admin-api/oidfed");
    view = got.json;
    if (view && (view.keys || []).some(function (k) {
      return k.kid === before && k.state === "retired";
    })) {
      break;
    }
    await waitMs(500);
  }
  r = await hop("GET", base + "/oidfed/historical-keys");
  check("rotated: the retired key is in the Historical Keys jwk-set+jwt",
        function () {
    assert.ok((view.keys || []).some(function (k) {
      return k.kid === before && k.state === "retired";
    }), JSON.stringify(view && view.keys).slice(0, 400));
    assert.strictEqual(r.type, "application/jwk-set+jwt");
    const hk = partsOf(r.text);
    assert.strictEqual(hk.header.typ, "jwk-set+jwt");
    assert.ok(hk.claims.keys.some(function (k) {
      return k.kid === before && Number.isFinite(k.exp) && !k.revoked;
    }));
  });
  await ok(base + "/admin-api/oidfed/revoke-key",
           { kid: before, reason: "compromised" }, "revoked the old key");
  r = await hop("GET", base + "/oidfed/historical-keys");
  const emergency = await hop("POST", base + "/admin-api/oidfed/rotate-key",
                              { json: { emergency: true } });
  check("revoked with its reason; an emergency rotation needs its " +
        "confirmation", function () {
    const row = partsOf(r.text).claims.keys.filter(function (k) {
      return k.kid === before;
    })[0];
    assert.strictEqual(row.revoked.reason, "compromised");
    assert.strictEqual(emergency.status, HttpStatus.BAD_REQUEST);
  });

  log.info("=== 7. client registration through the federation (#134) ===");
  const op = await configurationOf(base);
  const opId = op.parts.claims.iss;
  const opMd = op.parts.claims.metadata.openid_provider;
  check("the OP advertises automatic and explicit registration and its " +
        "registration endpoint", function () {
    assert.deepStrictEqual(opMd.client_registration_types_supported,
                           ["automatic", "explicit"]);
    assert.strictEqual(opMd.federation_registration_endpoint,
                       base + "/oidfed/register");
  });
  const autoRp = await federatedRp("auto", anchor, fetchAt);
  // POSTed (OIDC Core 3.1.2.1): a request object carrying a three-statement
  // Trust Chain in its header is longer than node takes in a request line.
  r = await hop("POST", base + "/oauth2/authorize", { form: {
    client_id: autoRp.id, response_type: "code", scope: "openid",
    request: autoRp.request(opId) } });
  const unproven = await hop("GET", base + "/oauth2/authorize?" +
    new URLSearchParams({ client_id: autoRp.id.replace("auto-", "none-"),
      response_type: "code", scope: "openid",
      redirect_uri: "https://none.example.test/cb" }).toString());
  check("automatic: a signed request object with its Trust Chain registers " +
        "the RP and the request goes on to sign-in; no proof is a 400, " +
        "never a redirect (12.1.3)", function () {
    assert.strictEqual(r.status, HttpStatus.FOUND, r.status + " " + r.text
      .slice(0, 400));
    assert.ok(!/\/cb/.test(r.location), r.location);
    assert.strictEqual(unproven.status, HttpStatus.BAD_REQUEST, unproven.text
      .slice(0, 300));
    assert.ok(!unproven.location);
  });
  const parRp = await federatedRp("par", anchor, fetchAt);
  r = await hop("POST", base + "/oauth2/par", { form: {
    client_id: parRp.id, request: parRp.request(opId),
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: parRp.assertion(opId) } });
  check("automatic at the PAR endpoint: registered, and a request_uri " +
        "issued", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.status + " " + r.text
      .slice(0, 400));
    assert.ok(/^urn:ietf:params:oauth:request_uri:/.test(r.json.request_uri));
  });
  const explicitRp = await federatedRp("explicit", anchor, fetchAt);
  r = await hop("POST", base + "/oidfed/register", {
    type: "application/trust-chain+json",
    raw: JSON.stringify(explicitRp.chain(explicitRp.configuration(
      { token_endpoint_auth_method: "private_key_jwt" }, { aud: opId }))) });
  const wrongType = await hop("POST", base + "/oidfed/register", {
    json: explicitRp.chain() });
  check("explicit: a signed explicit-registration-response+jwt naming the " +
        "anchor and the registered metadata; a wrong media type refused",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.status + " " + r.text.slice(0,
      400));
    assert.strictEqual(r.type, "application/explicit-registration-" +
                               "response+jwt");
    const answer = partsOf(r.text);
    assert.strictEqual(answer.header.typ,
                       "explicit-registration-response+jwt");
    assert.ok(verified(r.text, op.parts.claims.jwks));
    assert.strictEqual(answer.claims.iss, opId);
    assert.strictEqual(answer.claims.aud, explicitRp.id);
    assert.strictEqual(answer.claims.trust_anchor, anchorId);
    assert.strictEqual(answer.claims.metadata.openid_relying_party.client_id,
                       explicitRp.id);
    assert.strictEqual(wrongType.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(wrongType.json.error, "invalid_request");
  });

  // Its metadata is held to what any registration's is.
  const register = function (rp, metadata, claims) {
    log.debug("Entering register().");
    log.debug("Leaving register().");
    return hop("POST", base + "/oidfed/register", {
      type: "application/trust-chain+json",
      raw: JSON.stringify(rp.chain(rp.configuration(metadata,
        Object.assign({ aud: opId }, claims || {})))) });
  };
  const known = async function (rp) {
    log.debug("Entering known().");
    const got = await hop("GET", base + "/admin-api/applications");
    assert.strictEqual(got.status, HttpStatus.OK, got.text.slice(0, 300));
    log.debug("Leaving known().");
    return got.text.indexOf(rp.id) >= 0;
  };
  const strictRp = await federatedRp("strict", anchor, fetchAt);
  for (const c of [
    ["no redirect_uris", { redirect_uris: undefined },
     "invalid_redirect_uri"],
    ["a javascript: redirect_uri", { redirect_uris: ["javascript:x"] },
     "invalid_redirect_uri"],
    ["contacts that are no list", { contacts: "somebody" },
     "invalid_client_metadata"],
    ["a protected scope", { scope: "openid admin:write" },
     "invalid_client_metadata"],
    ["an ID Token encrypted with \"none\"",
     { id_token_encrypted_response_alg: "none" },
     "invalid_client_metadata"]
  ]) {
    const refused = await register(strictRp, c[1]);
    const there = await known(strictRp);
    check("explicit, refused: " + c[0] + " (400 " + c[2] + "), and nothing " +
          "is registered", function () {
      assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST, refused.text
        .slice(0, 300));
      assert.strictEqual(refused.json.error, c[2], refused.text);
      assert.ok(!/STS-[A-Z]+-[0-9]{4}/.test(refused.text), refused.text);
      assert.strictEqual(there, false);
    });
  }

  // A registration ends with its chain (12.3).
  const shortRp = await federatedRp("short", anchor, fetchAt);
  const ends = Math.floor(Date.now() / 1000) + 8;
  r = await register(shortRp, {}, { exp: ends });
  const plain = base + "/oauth2/authorize?" + new URLSearchParams({
    client_id: shortRp.id, response_type: "code", scope: "openid",
    redirect_uri: shortRp.id + "/cb", state: "s", nonce: "n",
    code_challenge: crypto.createHash("sha256").update("v".repeat(43))
      .digest("base64url"), code_challenge_method: "S256" }).toString();
  const before_ = await hop("GET", plain);
  await waitMs(Math.max(0, ends * 1000 - Date.now()) + 1500);
  const after = await hop("GET", plain);
  check("a registration ends with its Trust Chain: its request goes on to " +
        "sign-in before, and is a 400 that is not redirected after (12.3)",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.status + " " + r.text
      .slice(0, 400));
    assert.ok(partsOf(r.text).claims.exp <= ends);
    assert.strictEqual(before_.status, HttpStatus.FOUND, before_.text
      .slice(0, 300));
    assert.strictEqual(after.status, HttpStatus.BAD_REQUEST, after.status +
      " " + after.text.slice(0, 300));
    assert.ok(!after.location, after.location);
  });

  log.info("=== 7a. a realm beneath the realm ===");
  const BELOW = REALM.slice(0, 28) + "-b";
  const below = root + "/realm/" + BELOW;
  await ok(root + "/admin-api/realms/create", { id: BELOW,
    domain: BELOW + ".example.net", name: "OpenID Federation below " + STAMP },
    "created the realm");
  await ok(below + "/admin-api/config/set",
           { key: "oidfed.realmsAreSubordinates", value: false },
           "taken the default realm away as its superior");
  await ok(below + "/admin-api/config/set",
           { key: "oidfed.authorityHints", value: leafId },
           "named the first realm its superior");
  const third = await configurationOf(below);
  const thirdId = third.parts.claims.iss;
  await ok(base + "/admin-api/oidfed/add-subordinate",
           { entityId: thirdId, jwks: third.parts.claims.jwks,
             entityTypes: "openid_provider" },
           "registered the realm beneath the first");
  const resolveThird = function () {
    log.debug("Entering resolveThird().");
    log.debug("Leaving resolveThird().");
    return hop("GET", root + "/oidfed/resolve?" + new URLSearchParams({
      sub: thirdId, trust_anchor: anchorId }).toString());
  };
  r = await resolveThird();
  check("it names the first realm its only superior, and resolves to the " +
        "default one through it", function () {
    assert.deepStrictEqual(third.parts.claims.authority_hints, [leafId]);
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
    const claims = partsOf(r.text).claims;
    assert.strictEqual(claims.metadata.openid_provider.issuer, thirdId);
    assert.deepStrictEqual(claims.trust_chain.map(function (one) {
      return partsOf(one).claims.iss;
    }), [thirdId, leafId, anchorId, anchorId]);
  });
  await ok(root + "/admin-api/oidfed/suspend-subordinate",
           { entityId: leafId, reason: "a test" }, "suspended the first");
  r = await resolveThird();
  await ok(root + "/admin-api/oidfed/reinstate-subordinate",
           { entityId: leafId, reason: "a test" }, "reinstated the first");
  const again = await resolveThird();
  check("with the realm between them suspended it is trusted no more, and " +
        "again once that one is reinstated", function () {
    assert.ok(r.status >= HttpStatus.BAD_REQUEST, r.status + " " + r.text
      .slice(0, 300));
    assert.strictEqual(again.status, HttpStatus.OK, again.text.slice(0, 300));
  });

  log.info("=== 8. this service as a federated relying party (#134) ===");
  const REL = "oidfed-rp";
  const PERSON = "oidfedrp-" + STAMP.toLowerCase();
  const PASSWORD = "Oidfed-Passw0rd!-" + String(Date.now()).slice(-6);
  await ok(root + "/admin-api/users/create", {
    username: PERSON, invent: false, credential: "password",
    password: ownPassword.temporaryFor(PASSWORD),
    attributes: { cn: "Oidfed " + PERSON, givenName: "Oidfed", sn: PERSON,
                  displayName: "Oidfed " + PERSON,
                  mail: PERSON + "@oidfed.example.net" } },
    "created a person at the OP");
  // THE PASSWORD IS THE PERSON'S OWN (#2160): a typed one is temporary in
  // product, so they choose PASSWORD at the OP's sign-in screen
  // (`own_password.js`; in development it is simply set).
  await ownPassword.ownPassword(root, PERSON, PASSWORD,
    function (who, value) {
      return hop("POST", root + "/admin-api/users/set-password",
                 { json: { user: who, password: value } });
    });
  await ok(base + "/admin-api/federation/create", { id: REL,
    role: "service-provider", protocol: "oidc", peer: anchorId },
    "created the relationship");
  await ok(base + "/admin-api/federation/set", { id: REL,
    field: "fedTrustAnchor", value: anchorId }, "named the Trust Anchor");
  await ok(base + "/admin-api/federation/enable", { id: REL },
           "enabled the relationship");
  const asRp = await configurationOf(base);
  const rpMd = asRp.parts.claims.metadata.openid_relying_party;
  check("the realm's Entity Configuration now publishes openid_relying_party " +
        "metadata: its ACS, private_key_jwt and its key by value",
        function () {
    assert.ok(rpMd, JSON.stringify(Object.keys(asRp.parts.claims.metadata)));
    assert.ok(rpMd.redirect_uris.some(function (u) {
      return /\/federation\/acs\/oidfed-rp$/.test(u);
    }), JSON.stringify(rpMd.redirect_uris));
    assert.strictEqual(rpMd.token_endpoint_auth_method, "private_key_jwt");
    assert.deepStrictEqual(rpMd.client_registration_types, ["automatic"]);
    assert.strictEqual(rpMd.jwks.keys.length, 1);
  });
  const cookies = jar();
  const door = await toTheAcs(cookies, base + "/federation/login/" + REL,
                              PERSON, PASSWORD);
  const asked = new URL(door.first.location);
  const ro = asked.searchParams.get("request");
  check("its sign-in sends a request object signed by that key, under its " +
        "own Entity Identifier, audienced to the OP alone, with no sub",
        function () {
    assert.strictEqual(door.first.status, HttpStatus.FOUND);
    assert.strictEqual(asked.origin + asked.pathname,
                       anchor.parts.claims.metadata.openid_provider
                         .authorization_endpoint);
    assert.strictEqual(asked.searchParams.get("client_id"), opId);
    const p = partsOf(ro);
    assert.strictEqual(p.header.typ, "oauth-authz-req+jwt");
    assert.ok(verified(ro, rpMd.jwks), "the request object does not verify");
    assert.strictEqual(p.claims.iss, opId);
    assert.strictEqual(p.claims.client_id, opId);
    assert.strictEqual(p.claims.aud, anchorId);
    assert.ok(!("sub" in p.claims));
    assert.ok(p.claims.jti && p.claims.exp && p.claims.code_challenge);
  });
  const answer = new URL(door.url);
  check("the OP registered it automatically and returned a code to its ACS",
        function () {
    assert.ok(answer.searchParams.get("code"), door.url);
    assert.strictEqual(answer.searchParams.get("iss"), anchorId);
  });
  const finished = await browse(cookies, door.url);
  if (finished.status === HttpStatus.OK) {
    check("the code is redeemed with a private_key_jwt and the person is " +
          "signed in", function () {
      assert.ok(/Signed in through/.test(finished.body),
                finished.body.replace(/<[^>]+>/g, " ").slice(0, 400));
    });
  } else {
    // A local stack does not trust its own certificate, so it cannot reach
    // its own token endpoint (sts_federation_realms.js says the same). What
    // must hold is that the failure is the back channel's, not the trust's.
    log.warn("  the back channel did not complete (HTTP " + finished.status +
             "); asserting the refusal is the token request's.");
    check("the code could not be redeemed from here, and says so",
          function () {
      assert.strictEqual(finished.status, HttpStatus.BAD_GATEWAY);
      assert.ok(/could not be redeemed/i.test(finished.body),
                finished.body.replace(/<[^>]+>/g, " ").slice(0, 400));
    });
  }

  // An OP nobody can resolve to the Trust Anchor is no OP.
  const STRANGER = "oidfed-stranger";
  await ok(base + "/admin-api/federation/create", { id: STRANGER,
    role: "service-provider", protocol: "oidc",
    peer: "https://op.nowhere.invalid" }, "created the relationship");
  await ok(base + "/admin-api/federation/set", { id: STRANGER,
    field: "fedTrustAnchor", value: anchorId }, "named the Trust Anchor");
  await ok(base + "/admin-api/federation/enable", { id: STRANGER },
           "enabled the relationship");
  const refused = await hop("GET", base + "/federation/login/" + STRANGER);
  check("a sign-in through an OP with no Trust Chain to the anchor is a " +
        "502, and the browser is sent nowhere", function () {
    assert.strictEqual(refused.status, HttpStatus.BAD_GATEWAY, refused.text
      .slice(0, 300));
    assert.ok(!refused.location, refused.location);
    assert.ok(!/STS-[A-Z]+-[0-9]{4}/.test(refused.text));
  });

  assert.ok(checks >= 32, "only " + checks + " checks ran");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("OpenID Federation 1.1 (#132, #134): Entity Configurations, " +
    "fetch, list, resolve, Trust Marks, a registered subordinate, the keys " +
    "and client registration through the federation.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
