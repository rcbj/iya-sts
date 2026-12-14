// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: kerberos_chain_kit.js
//
// ---------------------------------------------------------------------------
// WHAT THE TWO KERBEROS CHAIN JOBS SHARE (#486): the four tiers of the
// token-exchange chain jobs (#467) and the WS-Trust ones (#473) — a web
// application, an API gateway, an enterprise service bus and a service
// provider — carried by Kerberos service tickets and [MS-SFU]'s two
// extensions instead of access tokens or assertions. rcbj: "I also want to
// implement the logical equivalent of these two tests with Kerberos."
//
// WHAT IS REUSED, AND WHY ONLY THAT. `token_exchange_chain_kit.js` holds
// the parts that do not depend on the protocol, and they are taken from it
// rather than copied: where the service is, which mode it is in, the
// register's baseline read by TIME rather than by `seq`, and the picture's
// one-box rule (#468). `krb5_wire.js` is the Kerberos client — the AS and
// TGS exchanges, PA-FOR-USER, an AP-REQ — and is used as it is. Everything
// else here is Kerberos's own.
//
// ---------------------------------------------------------------------------
// THE MAPPING, AND WHY.
//
// **IMPERSONATION IS PROTOCOL TRANSITION** ([MS-SFU] section 1.3.1). In the
// OAuth job bob signs in to webapp1 by a means that is not a token exchange
// and apigw1 makes the first impersonating exchange; nothing in the token
// apigw1 is handed names it. Kerberos's version of "a service is told who
// the user is and holds nothing of theirs" is exactly S4U2Self: bob signed
// in to webapp1 some other way (a form, a federation — rcbj: no SPNEGO, and
// no Kerberos ticket of bob's anywhere), webapp1 hands his NAME to apigw1,
// and apigw1 asks the KDC for a ticket for bob to itself. That ticket is
// FORWARDABLE only because apigw1's entry allows impersonation (Active
// Directory's TRUSTED_TO_AUTH_FOR_DELEGATION, here `appDelegationSemantics`
// holding `impersonation`; `common/CLAUDE.md` 3az), and classic S4U2Proxy
// needs forwardable evidence. Then apigw1 S4U2Proxy to esb1, and esb1
// S4U2Proxy to sp1, each presenting the ticket it was handed. So webapp1
// sits where it sits in the OAuth job: the place bob signed in, which makes
// no Kerberos request at all — apigw1, not webapp1, does the S4U2Self,
// because in the OAuth impersonation job apigw1 is the first tier to ACT,
// and webapp1's own token is not a credential the next tier presents.
//
// **DELEGATION IS CONSTRAINED DELEGATION WITH REAL EVIDENCE** ([MS-SFU]
// section 1.3.2). bob authenticates to the KDC himself — an AS exchange with
// his password (the development KDC's key for him in development —
// `personKeys()`), then a TGS exchange for a forwardable ticket to webapp1's
// SPN, handed to webapp1 in an AP-REQ (RFC 4120 section 3.2; no HTTP and no
// SPNEGO framing, rcbj's decision). webapp1 presents that ticket as the
// evidence in S4U2Proxy to apigw1, apigw1 the one it receives to esb1, and
// esb1 to sp1. Three hops where the OAuth jobs have two, as in the WS-Trust
// jobs and for their reason: the ticket bob holds is webapp1's, so webapp1
// is the first tier to act on it.
//
// **WHERE THE CHAIN IS RECORDED: THE PAC's S4U_DELEGATION_INFO** ([MS-PAC]
// section 2.9). A delegated ticket names bob and nobody else — the service
// that asked is nowhere in its cname — and the PAC buffer is the analogue of
// `act`: S4U2proxyTarget, the service the ticket is for, and
// S4UTransitedServices, "all services that have been delegated through by
// this client and subsequent services", which a KDC appends to on each
// S4U2Proxy hop. So:
//
//   delegation, at sp1:     transited [webapp1, apigw1, esb1] — webapp1
//                           FIRST, because the evidence of the first hop
//                           was bob's own ticket to it. This is the Kerberos
//                           spelling of #443's "original client": the party
//                           the user authenticated to is on the record.
//   impersonation, at sp1:  transited [apigw1, esb1] — an S4U2Self ticket
//                           has no delegation information of its own
//                           (nothing was delegated THROUGH anybody yet), so
//                           the list starts with the first S4U2Proxy
//                           requester. webapp1 is not on it and should not
//                           be: it held no Kerberos credential of bob's.
//
// Each intermediate ticket is held to the prefix of that list, and its
// S4U2proxyTarget to the tier it was issued for. [MS-PAC] 2.9 fixes no
// syntax for either; since #489 this KDC writes them as Samba and MIT do,
// and as Samba's s4u_tests expect of Windows: each transited service WITH
// its realm (`HTTP/apigw1-krbdel.example.com@EXAMPLE.COM`), the target as
// its bare SPN — and the job holds both forms exactly.
//
// **THE REGISTER'S MODE IS THE MECHANISM'S (#491).** [MS-SFU] 1.3 names
// S4U2Self protocol transition and S4U2Proxy constrained delegation, and the
// register records each so, whatever chain it is part of. So the Kerberos
// impersonation chain has ONE impersonation act (apigw1's S4U2Self) and
// delegation acts after it, where the OAuth impersonation chain is
// impersonation at every hop — and rightly: an S4U2Proxy ticket carries the
// chain in S4U_DELEGATION_INFO, as an `act` claim would, while a token
// exchanged with no actor_token carries none. The console says it under the
// mode of every Kerberos row.
//
// **EVERY S4U2PROXY TICKET HERE IS FORWARDABLE, THE LAST ONE TOO (#492)**:
// each request asks for it and each front end's TGT is forwardable, which
// RFC 4120 section 3.3.3 makes the rule ([MS-SFU] 3.2.5.2.4 says nothing of
// the reply's flags). A forwardable ticket at sp1 lets nothing happen by
// itself: sp1 delegates nowhere because its entry names nobody.
//
// **CLASSIC, NOT RESOURCE-BASED.** Each tier's own entry names the next
// tier on `appAllowedToDelegateTo` (msDS-AllowedToDelegateTo) — the
// direction the OAuth and WS-Trust jobs configure, "S delegates to R" on S
// — rather than each target accepting its caller on
// `appAllowedToActOnBehalfOf`. Classic is also the form that needs every
// piece of evidence FORWARDABLE, so the chain proves the flag survives each
// hop, where RBCD would not need it (`sts_kerberos_delegation.js` covers
// RBCD on its own).
//
// **EVERY HOP NAMES ITS TARGET BY THE TARGET'S REGISTERED SPN** (rcbj's
// rule for the other pairs). Each tier is a service principal made with
// `create-service`, which stores its keys on the application entry
// `HTTP/<tier>-<tag>.example.com@<REALM>` and registers the SPN on its
// `krb5ServicePrincipalName`; every TGS-REQ's sname is read off that
// attribute, and the register files every act against that application.
//
// **EACH TIER HOLDS ITS OWN KEY**, from the keytab `create-service` (or, on
// a rerun, `rotate-service`) answers once. With it the job is each tier: it
// gets the tier's TGT (an AS exchange with the key, as `kinit -k` does),
// makes the tier's request, and as the next tier OPENS what it was handed —
// the AP-REQ's ticket with its own long-term key, the Authenticator with the
// ticket's session key, and the PAC's server signature with its own key.
// The KDC and ticket signatures are the krbtgt key's and no service can
// check them; the KDC's own check of them on each piece of evidence (#186)
// is what a later hop's success shows.
//
// Each job passes a TAG (`krbimp`, `krbdel`) and gets entries of its own,
// and a person of its own (`bob_end_user-<tag>`, as #482 does for the
// other chain jobs), so the two never race on one password. The entries are
// LEFT BEHIND, for the picture, and a rerun reconciles them.
//
// OWNED HERE (a LOCAL helper, tests/protocol/MANIFEST.js).
// ---------------------------------------------------------------------------

const assert = require("assert");
const crypto = require("crypto");
const path = require("path");
const registry = require("./sts_applications.js");
const facts = require("./service_facts.js");
const chain = require("./token_exchange_chain_kit.js");
const wire = require("./krb5_wire.js");
const capture = require("./chain_capture.js");

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "kerberos_chain_kit",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      // A hand run without CONFIG_FILE still loads; the level falls back.
      return "info";
    }
  })()
});
const HttpStatus = require('../../common/http_status');

// The service's own PAC codec, from the tree this file sits in — the reason
// `krb5_wire.js` gives for loading the codec that way.
const kpac = require(path.join(__dirname, "..", "..", "kerberos",
                               "krb5_pac.js"));
const msgs = wire.msgs;
const kcrypto = wire.kcrypto;

// How long product mode may take to start honouring a write — a stored key
// or an edited entry reaching the process that answers the KDC request.
const SETTLE_MS = 20000;

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// A password the realm's policy accepts, generated per process and never
// derivable: the entry outlives the run on a kept deployment.
function freshPassword() {
  log.debug("Entering freshPassword().");
  log.debug("Leaving freshPassword().");
  return "Krb-" + crypto.randomBytes(15).toString("base64url") + "-7b!";
}

// ---------------------------------------------------------------------------
// WHERE AND WHAT THE KDC IS. The realm is the KDC's own (`krb5.realm`, or
// KRB5_REALM). It is reached over MS-KKDCP (`POST /KdcProxy`) on the
// service's own HTTPS origin by default, because that is the one address
// every place this suite runs can reach — the 8081 stack publishes nothing
// else, and an AWS target only its HTTPS port. STS_KDC_HOST (and
// STS_KDC_PORT) selects raw TCP instead, the other jobs' convention.
// ---------------------------------------------------------------------------
async function kdcContext() {
  log.debug("Entering kdcContext().");
  const base = chain.serviceBase();
  const api = base + "/admin-api";
  const product = await chain.isProduct(base);
  const realm = String(process.env.KRB5_REALM ||
                       await facts.setting(api, "krb5.realm") || "");
  assert.ok(realm, "the service names no Kerberos realm (krb5.realm)");
  let transport;
  if (process.env.STS_KDC_HOST) {
    transport = wire.tcpTransport(process.env.STS_KDC_HOST,
      Number(process.env.STS_KDC_PORT ||
             await facts.setting(api, "krb5.kdcPort") || 88));
  } else {
    transport = wire.proxyTransport(base);
  }
  log.info("[kdc] " + (product ? "product" : "development") + " mode, " +
           "realm " + realm + ", over " + transport.label);
  log.debug("Leaving kdcContext().");
  return { base: base, api: api, product: product, realm: realm,
           transport: transport };
}

// ---------------------------------------------------------------------------
// THE CAST, for one job's tag. `next` is the tier each one forwards to, and
// the one table the entries' `appAllowedToDelegateTo` and the hops are both
// read from, so the two cannot describe different chains.
//
// `options.applications` (#2668): each tier is an ORDINARY APPLICATION,
// identified as `<stem>-<tag>`, that lists its SPN on
// `krb5ServicePrincipalName` — one entry for the whole application across
// protocols. `create-service` then keeps the keys on that entry, and every
// act, rule and box names the application rather than `SPN@REALM`.
// ---------------------------------------------------------------------------
function castFor(K, tag, options) {
  log.debug("Entering castFor(). tag=" + tag);
  const asApplications = !!(options && options.applications);
  const named = function (stem, what) {
    log.debug("Entering named(). " + stem);
    const host = stem + "-" + tag + ".example.com";
    const spn = "HTTP/" + host;
    log.debug("Leaving named().");
    return { stem: stem, what: what, spn: spn,
             identifier: asApplications ? stem + "-" + tag
                                        : spn + "@" + K.realm,
             realm: K.realm, application: asApplications,
             // Filled in when provisioned: the keys, the TGT, the SPN as
             // the registry holds it.
             keys: null, tgt: null, registeredSpn: "" };
  };
  const webapp = named("webapp1", "web application");
  const gateway = named("apigw1", "API gateway");
  const esb = named("esb1", "enterprise service bus");
  const provider = named("sp1", "service provider");
  webapp.next = gateway;
  gateway.next = esb;
  esb.next = provider;
  provider.next = null;
  const cast = {
    tag: tag,
    user: "bob_end_user-" + tag,
    password: freshPassword(),
    webapp: webapp, gateway: gateway, esb: esb, provider: provider,
    tiers: [webapp, gateway, esb, provider]
  };
  cast.principal = cast.user + "@" + K.realm;
  capture.set({ protocol: "Kerberos v5 ([MS-SFU] S4U2Self / S4U2Proxy)",
                useCase: /(imp|app)$/.test(tag) ? "impersonation"
                                                : "delegation" });
  cast.applications = asApplications;
  log.debug("Leaving castFor().");
  return cast;
}

// ---------------------------------------------------------------------------
// /admin-api.
// ---------------------------------------------------------------------------
async function adminCall(K, method, where, body) {
  log.debug("Entering adminCall(). " + method + " " + where);
  const r = await fetch(K.api + where, { method: method,
    headers: { "Content-Type": "application/json",
               Accept: "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in adminCall(): " + ((e && e.message) || e));
    // Not JSON; `text` carries it into whatever message names it.
    json = null;
  }
  log.debug("Leaving adminCall(). " + r.status);
  return { status: r.status, json: json, text: text };
}

async function adminOk(K, where, body, what) {
  log.debug("Entering adminOk(). " + where);
  const r = await adminCall(K, "POST", where, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            what + ": " + r.status + " " + r.text.slice(0, 400));
  log.debug("Leaving adminOk().");
  return r.json;
}

// A keytab's keys by enctype, the NEWEST version of each: a rotated
// principal's keytab carries the versions it replaced as well, as MIT's
// `ktadd` leaves one, and the KDC issues under the newest.
function keysOf(keytabB64) {
  log.debug("Entering keysOf().");
  const keys = {};
  const kvnos = {};
  wire.readKeytab(Buffer.from(String(keytabB64), "base64"))
    .forEach(function (one) {
      if (kvnos[one.etype] === undefined || one.kvno > kvnos[one.etype]) {
        kvnos[one.etype] = one.kvno;
        keys[one.etype] = one.key;
      }
    });
  log.debug("Leaving keysOf(). " + Object.keys(keys).join(","));
  return keys;
}

// A tier's principal and its keys: created, or — on a rerun, when the SPN
// already holds a stored key and `create-service` refuses — rotated, which
// answers a keytab with the new key in it. Either way the job holds the key
// the KDC will issue under from now on.
async function servicePrincipal(K, tier) {
  log.debug("Entering servicePrincipal(). " + tier.spn);
  let r = await adminCall(K, "POST", "/kerberos/principals/create-service",
                          { spn: tier.spn });
  let how = "created";
  if (!(r.status === HttpStatus.OK && r.json && r.json.keytab)) {
    log.info("[registry] " + tier.spn + " was not created (" + r.status +
             ": " + r.text.slice(0, 160) + "); rotating its key instead.");
    r = await adminCall(K, "POST", "/kerberos/principals/rotate-service",
                        { spn: tier.spn });
    how = "rotated";
  }
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.keytab, "neither " +
            "create-service nor rotate-service answered a keytab for " +
            tier.spn + ": " + r.status + " " + r.text.slice(0, 300));
  // #2668: the answer names the entry that holds the key — the tier's own
  // application where it lists the SPN. Asked only of an application tier,
  // so the `SPN@REALM` jobs still run against a build that predates it.
  if (tier.application) {
    assert.strictEqual(r.json.application, tier.identifier, "the key of " +
                       tier.spn + " is on " + r.json.application + " " +
                       "rather than on " + tier.identifier);
  }
  tier.keys = keysOf(r.json.keytab);
  log.info("[registry] " + tier.spn + " " + how + "; the job holds its " +
           "key(s) for enctype(s) " + Object.keys(tier.keys).join(", ") +
           " at kvno " + r.json.kvno + ".");
  log.debug("Leaving servicePrincipal().");
}

// One multi-valued attribute brought to exactly `wanted`: what the entry
// holds and this job does not want comes off, what is missing goes on.
async function settleList(K, identifier, attribute, wanted) {
  log.debug("Entering settleList(). " + identifier + " " + attribute);
  const entry = await registry.entryOf(K.base, identifier);
  const held = registry.valuesOf(entry && entry.fields &&
                                 entry.fields[attribute]);
  for (const value of held) {
    if (wanted.indexOf(value) < 0) {
      await adminOk(K, "/applications/remove", { application: identifier,
                    attribute: attribute, value: value },
                    "removing " + value + " from " + identifier + "'s " +
                    attribute);
    }
  }
  for (const value of wanted) {
    if (held.indexOf(value) < 0) {
      await adminOk(K, "/applications/add", { application: identifier,
                    attribute: attribute, value: value },
                    "adding " + value + " to " + identifier + "'s " +
                    attribute);
    }
  }
  log.debug("Leaving settleList().");
}

async function settleOne(K, identifier, attribute, value) {
  log.debug("Entering settleOne(). " + identifier + " " + attribute);
  const entry = await registry.entryOf(K.base, identifier);
  const held = registry.valuesOf(entry && entry.fields &&
                                 entry.fields[attribute]);
  if (!value) {
    if (held.length) {
      await settleList(K, identifier, attribute, []);
    }
  } else if (held.length !== 1 || held[0] !== value) {
    await adminOk(K, "/applications/set", { application: identifier,
                  attribute: attribute, value: value },
                  "setting " + identifier + "'s " + attribute);
  }
  log.debug("Leaving settleOne().");
}

// ---------------------------------------------------------------------------
// WHAT EACH ENTRY HOLDS. `plan[stem]` is `{ semantics: [...], default,
// delegates: true|false }` for a tier that acts; a tier absent from the plan
// acts for nobody, and its delegation attributes are cleared.
//
//   appAllowedToDelegateTo       the next tier's application, on every tier
//                                that delegates (classic constrained
//                                delegation; the policy's "S must delegate
//                                to R" with S the requester);
//   appDelegationSemantics       `impersonation` where the tier makes an
//                                S4U2Self whose ticket must be forwardable,
//                                and `delegation` where it makes S4U2Proxy
//                                — an entry that names its semantics allows
//                                only those;
//   appDefaultDelegationSemantics  what the tier uses when a request names
//                                none — a Kerberos request always names its
//                                own, so it is set for the entry's reader.
// ---------------------------------------------------------------------------
async function provisionCast(K, cast, plan) {
  log.debug("Entering provisionCast(). " + cast.tag);
  log.info("=== Provisioning " + cast.user + " and the four service " +
           "principals ===");
  await registry.ensurePerson(K.base, cast.user, cast.password);
  for (const tier of cast.tiers) {
    if (tier.application) {
      // THE APPLICATION FIRST, listing its SPN (#2668): create-service then
      // keys that entry and makes no `SPN@REALM` entry beside it.
      await registry.provision(K.base, {
        identifier: tier.identifier, name: tier.stem + " (" + tier.what +
          ")",
        protocols: ["krb5"],
        fields: { krb5ServicePrincipalName: [tier.spn + "@" + K.realm] },
        why: "an ordinary application that IS the Kerberos service " +
          tier.spn
      });
    }
    await servicePrincipal(K, tier);
    const wants = plan[tier.stem] || null;
    await settleList(K, tier.identifier, "appAllowedToDelegateTo",
      wants && wants.delegates ? [tier.next.identifier] : []);
    await settleList(K, tier.identifier, "appDelegationSemantics",
                     wants ? wants.semantics : []);
    await settleOne(K, tier.identifier, "appDefaultDelegationSemantics",
                    wants ? wants.default : "");
    // Unconstrained delegation would put ok-as-delegate on every ticket for
    // the tier, a different mechanism from the one this chain is about.
    await settleOne(K, tier.identifier, "krb5TrustedForDelegation", "");
  }
  // Read back: the reply to a write is the service describing what it wrote,
  // and the question is what the registry holds.
  for (const tier of cast.tiers) {
    const entry = await registry.entryOf(K.base, tier.identifier);
    assert.ok(entry, "the registry has no " + tier.identifier);
    const field = function (name) {
      log.debug("Entering field(). " + name);
      log.debug("Leaving field().");
      return registry.valuesOf(entry.fields && entry.fields[name]);
    };
    const spns = field("krb5ServicePrincipalName");
    assert.ok(spns.length >= 1, tier.identifier + " registers no SPN on " +
              "krb5ServicePrincipalName: " + JSON.stringify(entry.fields));
    tier.registeredSpn = spns.filter(function (one) {
      return one.split("@")[0] === tier.spn;
    })[0] || "";
    assert.ok(tier.registeredSpn, tier.identifier + " should register " +
              tier.spn + " on krb5ServicePrincipalName and registers " +
              JSON.stringify(spns));
    const wants = plan[tier.stem] || null;
    assert.deepStrictEqual(field("appAllowedToDelegateTo"),
      wants && wants.delegates ? [tier.next.identifier] : [],
      tier.identifier + "'s appAllowedToDelegateTo");
    assert.deepStrictEqual(field("appDelegationSemantics").slice().sort(),
      (wants ? wants.semantics : []).slice().sort(),
      tier.identifier + "'s appDelegationSemantics");
    log.info("[registry] " + tier.identifier + ": SPN " +
             tier.registeredSpn + "; delegates to " +
             (field("appAllowedToDelegateTo").join(", ") || "nobody") +
             "; semantics " +
             (field("appDelegationSemantics").join(", ") || "none") + ".");
  }
  log.debug("Leaving provisionCast().");
}

// The PERSON's Kerberos key, derived from a password the reset sets — the
// delegation job's bob authenticates to the KDC himself. A SECOND password,
// because the realm's policy refuses one the account has just had.
//
// WHAT BOB PROVES DIFFERS BY MODE, and only in where the key comes from. A
// product KDC keys a person from their own password, so bob's AS exchange
// derives the key from the password he typed. A development KDC keys EVERY
// person from `krb5.userPassword` and checks no person's own password
// (`kerberos/krb5_person_keys.ts`, *DEVELOPMENT MODE*), so the keytab the
// reset answers — derived from the password THAT KDC uses — is the key he
// proves there. Either way the AS exchange is PA-ENC-TIMESTAMP under the
// key the KDC holds for him, which is the thing the step is about.
async function personKeys(K, cast) {
  log.debug("Entering personKeys(). " + cast.user);
  cast.password = freshPassword();
  const r = await adminCall(K, "POST",
    "/kerberos/principals/reset-person-keytab",
    { username: cast.user, password: cast.password });
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.keytab,
            "a Kerberos key " +
            "for " + cast.user + ": " + r.status + " " + r.text.slice(0, 300));
  cast.userKeys = K.product ? null : keysOf(r.json.keytab);
  log.info("[registry] " + cast.user + "'s password reset; bob proves " +
           (K.product ? "the key derived from it"
                      : "the development KDC's key for him (the keytab)") +
           " at the AS exchange.");
  log.debug("Leaving personKeys().");
}

// ---------------------------------------------------------------------------
// TICKETS.
// ---------------------------------------------------------------------------
// The sname a request names a tier by: its REGISTERED SPN, read off the
// entry, without the realm (the request's own realm field carries that).
function snameOf(tier) {
  log.debug("Entering snameOf(). " + tier.registeredSpn);
  const name = tier.registeredSpn.split("@")[0].split("/");
  log.debug("Leaving snameOf().");
  return { type: msgs.NAME_TYPE.SRV_HST, name: name };
}

// A TGT, retried through product mode's window: the KDC reads a stored key
// once the change has reached the process that answers.
async function tgtWith(K, name, opts) {
  log.debug("Entering tgtWith(). " + name);
  const started = Date.now();
  let got = await wire.asExchange(K.transport, K.realm, name, opts);
  while (!got.tgt && Date.now() - started < SETTLE_MS) {
    await pause(500);
    got = await wire.asExchange(K.transport, K.realm, name, opts);
  }
  assert.ok(got.tgt, "a TGT for " + name + " over " + K.transport.label +
            ": " + String((got.second || got.first || {}).error || ""));
  log.debug("Leaving tgtWith().");
  return got.tgt;
}

async function tierTgt(K, tier) {
  log.debug("Entering tierTgt(). " + tier.spn);
  if (!tier.tgt) {
    tier.tgt = await tgtWith(K, tier.spn, { keys: tier.keys });
    log.info("[wire] " + tier.spn + " holds a TGT (its own key, as " +
             "`kinit -k`); flags " + tier.tgt.flagNames.join(","));
    captureTgt(K, tier.tgt, {
      hop: capture.hop(tier.stem, "KDC"), requester: tier.identifier,
      notes: tier.stem + "'s own TGT, from its long-term key (as " +
        "`kinit -k`); the credential it makes its TGS requests with" });
  }
  log.debug("Leaving tierTgt().");
  return tier.tgt;
}

// A TGS exchange retried through product mode's window: an entry edited a
// moment ago may not have reached the process answering yet, and the KDC
// then refuses (12, 13) or — for S4U2Self — issues without `forwardable`.
// The answer after the window is the one asserted on.
async function settled(what, exchange, good) {
  log.debug("Entering settled(). " + what);
  const started = Date.now();
  let r = await exchange();
  while (!good(r) && Date.now() - started < SETTLE_MS &&
         (r.ok || r.error.code === 12 || r.error.code === 13)) {
    log.info("[wire] " + what + " answered " + (r.ok ? "a ticket flagged " +
             r.flagNames.join(",") : String(r.error)) + "; asking again " +
             "while the entries settle.");
    await pause(1000);
    r = await exchange();
  }
  log.debug("Leaving settled().");
  return r;
}

function forwardable(r) {
  log.debug("Entering forwardable().");
  log.debug("Leaving forwardable().");
  return !!r.ok && r.flagNames.indexOf("forwardable") >= 0;
}

// S4U2SELF: `tier` asks for a ticket for the user TO ITSELF, naming the user
// in PA-FOR-USER — no credential of the user's is involved.
async function s4u2self(K, cast, tier) {
  log.debug("Entering s4u2self(). " + tier.spn);
  capture.layer({
    hop: capture.hop("bob", "webapp1"), requester: cast.user,
    target: cast.webapp.identifier, mechanism: "sign-in outside Kerberos",
    kind: "none", format: null, value: null,
    notes: "protocol transition: " + cast.user + " signs in to webapp1 " +
      "without Kerberos and webapp1 hands his NAME to " + tier.stem +
      "; no ticket of his exists" });
  const tgt = await tierTgt(K, tier);
  const r = await settled(tier.stem + "'s S4U2Self", function () {
    return wire.tgsExchange(K.transport, tgt, snameOf(tier), K.realm, {
      padata: async function () {
        return [await wire.paForUser(tgt, cast.user, K.realm)];
      }
    });
  }, forwardable);
  assert.ok(r.ok, tier.spn + "'s S4U2Self for " + cast.user + " was " +
            "refused: " + String(r.error));
  pendingCapture(r, {
    hop: capture.hop("webapp1", tier.stem), requester: tier.identifier,
    target: tier.identifier, mechanism: "S4U2Self",
    notes: tier.stem + " named " + cast.user + " in PA-FOR-USER and was " +
      "issued a ticket for him to itself" });
  log.debug("Leaving s4u2self().");
  return r;
}

// S4U2PROXY: `tier` presents `evidence` — a ticket for the user TO ITSELF —
// with cname-in-addl-tkt, asking for a ticket for the same user to the next
// tier, named by that tier's registered SPN.
async function s4u2proxy(K, cast, tier, evidence) {
  log.debug("Entering s4u2proxy(). " + tier.spn + " -> " + tier.next.spn);
  const tgt = await tierTgt(K, tier);
  const r = await settled(tier.stem + "'s S4U2Proxy to " + tier.next.stem,
    function () {
      return wire.tgsExchange(K.transport, tgt, snameOf(tier.next), K.realm,
        { kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
          additionalTickets: [evidence] });
    }, function (one) {
      return one.ok;
    });
  assert.ok(r.ok, tier.spn + "'s S4U2Proxy to " + tier.next.registeredSpn +
            " for " + cast.user + " was refused: " + String(r.error));
  pendingCapture(r, {
    hop: capture.hop(tier.stem, tier.next.stem), requester: tier.identifier,
    target: tier.next.identifier, mechanism: "S4U2Proxy",
    notes: tier.stem + " presented the ticket it holds for " + cast.user +
      " (cname-in-addl-tkt) and asked for " + tier.next.registeredSpn });
  log.debug("Leaving s4u2proxy().");
  return r;
}

// BOB'S OWN TICKET TO webapp1: his TGT from his own key (an AS exchange
// with PA-ENC-TIMESTAMP — personKeys() says which key that is by mode),
// then a TGS exchange for webapp1's registered SPN. Both forwardable.
async function userTicketTo(K, cast, tier) {
  log.debug("Entering userTicketTo(). " + tier.spn);
  const tgt = await tgtWith(K, cast.user, cast.userKeys
    ? { keys: cast.userKeys } : { password: cast.password });
  assert.strictEqual(tgt.client.name.join("/"), cast.user,
                     "bob's TGT names " + tgt.client.name.join("/"));
  assert.ok(tgt.flagNames.indexOf("forwardable") >= 0, "bob's TGT is not " +
            "forwardable: " + tgt.flagNames.join(","));
  log.info("[wire] " + cast.principal + " authenticated to the KDC (" +
           (cast.userKeys ? "the development key" : "his password") +
           "); TGT flags " + tgt.flagNames.join(","));
  captureTgt(K, tgt, {
    hop: capture.hop("bob", "KDC"), requester: cast.principal,
    notes: cast.user + " authenticated with PA-ENC-TIMESTAMP under " +
      (cast.userKeys ? "the development KDC's key for him"
                     : "the key derived from his password") });
  const r = await wire.tgsExchange(K.transport, tgt, snameOf(tier), K.realm);
  assert.ok(r.ok, "bob's ticket to " + tier.registeredSpn + ": " +
            String(r.error));
  pendingCapture(r, {
    hop: capture.hop("bob", tier.stem), requester: cast.principal,
    target: tier.identifier, mechanism: "TGS-REQ",
    notes: cast.user + "'s own ticket to " + tier.registeredSpn +
      ", handed to " + tier.stem + " in an AP-REQ" });
  log.debug("Leaving userTicketTo().");
  return r;
}

// ---------------------------------------------------------------------------
// THE CAPTURE (`chain_capture.js`, STS_CHAIN_CAPTURE): every ticket of the
// chain, written down. A service ticket is recorded when the tier it is for
// OPENS it in accept(), because only then is its enc-part readable — so the
// request that produced it leaves a note on the reply object for accept()
// to find. A TGT is opened by nobody here (only the KDC holds krbtgt's key),
// so it is recorded with what the AS-REP told its holder. `value` is the
// Ticket's DER as it went on the wire; NO SESSION KEY and no long-term key
// is ever written — the claims are picked field by field, and the enc-part's
// `key` is not among them.
// ---------------------------------------------------------------------------
const pendingCaptures = new WeakMap();

function pendingCapture(reply, fields) {
  log.debug("Entering pendingCapture(). " + fields.hop);
  if (capture.enabled()) {
    pendingCaptures.set(reply, fields);
  }
  log.debug("Leaving pendingCapture().");
}

function ticketValue(ticket) {
  log.debug("Entering ticketValue().");
  let out = null;
  try {
    out = Buffer.from(msgs.encTicket(ticket)).toString("base64");
  } catch (e) {
    log.debug("Caught in ticketValue(): " + ((e && e.message) || e));
    // A ticket that will not re-encode is recorded without its bytes.
  }
  log.debug("Leaving ticketValue().");
  return out;
}

// The Ticket's cleartext half: what anybody holding it can read.
function ticketHeader(ticket) {
  log.debug("Entering ticketHeader().");
  const enc = ticket.encPart || {};
  log.debug("Leaving ticketHeader().");
  return { tktVno: ticket.tktVno, realm: ticket.realm,
           sname: (ticket.sname && ticket.sname.name || []).join("/"),
           encPartEtype: enc.etype,
           encPartEtypeName: etypeName(enc.etype),
           encPartKvno: enc.kvno === undefined ? null : enc.kvno };
}

function etypeName(etype) {
  log.debug("Entering etypeName().");
  let out = null;
  try {
    const profile = kcrypto.etypeById(etype);
    out = (profile && profile.name) || null;
  } catch (e) {
    log.debug("Caught in etypeName(): " + ((e && e.message) || e));
    // An enctype the codec does not know is recorded by number only.
  }
  log.debug("Leaving etypeName().");
  return out;
}

function principal(name, realm) {
  log.debug("Entering principal().");
  log.debug("Leaving principal().");
  return ((name && name.name) || []).join("/") + (realm ? "@" + realm : "");
}

function captureTgt(K, tgt, f) {
  log.debug("Entering captureTgt(). " + f.hop);
  if (!capture.enabled()) {
    log.debug("Leaving captureTgt(). Not capturing.");
    return;
  }
  capture.layer({
    hop: f.hop, requester: f.requester,
    target: principal(tgt.sname, tgt.srealm), mechanism: "AS-REQ",
    kind: "TGT", format: "Kerberos Ticket (DER, base64)",
    value: ticketValue(tgt.ticket), header: ticketHeader(tgt.ticket),
    claims: { client: principal(tgt.client, tgt.realm),
              server: principal(tgt.sname, tgt.srealm),
              flags: tgt.flagNames, authtime: tgt.authtime,
              endtime: tgt.endtime, renewTill: tgt.renewTill,
              readFrom: "the AS-REP's enc-part, as its holder reads it; " +
                "the ticket's own enc-part is krbtgt's" },
    actChain: [], notes: f.notes });
  log.debug("Leaving captureTgt().");
}

// A service ticket, opened: `reply` is the TGS-REP answer the request left
// its note on, `ticket` and `part` what accept() decoded.
function captureAccepted(reply, ticket, part, pac, delegation) {
  log.debug("Entering captureAccepted().");
  const f = capture.enabled() ? pendingCaptures.get(reply) : null;
  if (!f) {
    log.debug("Leaving captureAccepted(). Nothing to capture.");
    return;
  }
  const buffer = function (type) {
    log.debug("Entering buffer(). " + type);
    const found = kpac.bufferOfType(pac, type);
    log.debug("Leaving buffer().");
    return found && found.parsed ? found.parsed : null;
  };
  const logon = buffer(kpac.TYPE.LOGON_INFO) || {};
  const claimsInfo = buffer(kpac.TYPE.CLIENT_CLAIMS);
  const transited = delegation ? delegation.transitedServices || [] : [];
  capture.layer({
    hop: f.hop, requester: f.requester, target: f.target,
    mechanism: f.mechanism, kind: "Kerberos service ticket",
    format: "Kerberos Ticket (DER, base64)",
    value: ticketValue(ticket), header: ticketHeader(ticket),
    claims: {
      client: principal(part.cname, part.crealm),
      server: principal(ticket.sname, ticket.realm),
      flags: msgs.ticketFlagNames(part.flags),
      authtime: part.authtime, starttime: part.starttime,
      endtime: part.endtime, renewTill: part.renewTill,
      transitedEncoding: part.transited
        ? { type: part.transited.type, contents: part.transited.contents }
        : null,
      pac: {
        logonInfo: {
          effectiveName: logon.effectiveName,
          fullName: logon.fullName,
          logonDomainName: logon.logonDomainName,
          userSid: logon.userSid,
          primaryGroupSid: logon.primaryGroupSid,
          groups: logon.groups || [],
          extraSids: logon.extraSids || [],
          resourceGroupDomainSid: logon.resourceGroupDomainSid || null,
          resourceGroups: logon.resourceGroups || []
        },
        delegationInfo: delegation
          ? { s4u2proxyTarget: delegation.s4u2proxyTarget,
              transitedServices: transited }
          : null,
        clientClaims: claimsInfo
          ? (claimsInfo.claims && claimsInfo.claims.length
            ? claimsInfo.claims : claimsInfo)
          : null
      }
    },
    actChain: transited,
    notes: f.notes + (delegation ? "" : "; no S4U_DELEGATION_INFO") });
  log.debug("Leaving captureAccepted().");
}

// ---------------------------------------------------------------------------
// THE TARGET'S OWN VALIDATION. `holder` hands `ticket` (a TGS-REP answer) to
// `tier` the Kerberos way, in an AP-REQ (RFC 4120 section 3.2); `tier`
// opens it with what only it holds — its long-term key — then the
// Authenticator with the ticket's session key, then the PAC. Answers what
// the tier learned, the ticket included, which it may present as evidence.
// ---------------------------------------------------------------------------
async function accept(K, cast, tier, ticket) {
  log.debug("Entering accept(). " + tier.spn);
  const built = await wire.apRequest(ticket);
  const apReq = msgs.readApReq(built.apReq);
  const encPart = apReq.ticket.encPart;
  const key = tier.keys[encPart.etype];
  assert.ok(key, tier.spn + " holds no key of the ticket's enctype " +
            encPart.etype);
  const profile = kcrypto.etypeById(encPart.etype);
  const part = msgs.readEncTicketPart(await profile.decrypt(key,
    kcrypto.KEY_USAGE.KDC_REP_TICKET, encPart.cipher));
  const auth = apReq.authenticator;
  const authenticator = msgs.readAuthenticator(await kcrypto.etypeById(
    auth.etype).decrypt(part.key.key, kcrypto.KEY_USAGE.AP_REQ_AUTH,
                        auth.cipher));
  const who = part.cname.name.join("/");
  assert.strictEqual(who, cast.user, tier.spn + " opened a ticket for " +
    who + "@" + part.crealm + " rather than " + cast.principal + ". A " +
    "delegated ticket names the USER; the service that asked is nowhere " +
    "in it.");
  assert.strictEqual(part.crealm, K.realm, "the ticket's crealm");
  assert.strictEqual(authenticator.cname.name.join("/"), who,
                     "the Authenticator names somebody else");
  assert.deepStrictEqual(apReq.ticket.sname.name, snameOf(tier).name,
    "the ticket is for " + apReq.ticket.sname.name.join("/") + " rather " +
    "than " + tier.registeredSpn);
  const flagNames = msgs.ticketFlagNames(part.flags);
  // The PAC: present, the server signature verified with this tier's key,
  // and the user it describes.
  const pacs = kpac.findPacs(part.authorizationData || []);
  assert.strictEqual(pacs.length, 1, tier.spn + "'s ticket should carry " +
                     "one PAC and carries " + pacs.length);
  const pac = kpac.parsePac(pacs[0].bytes);
  const signatures = await kpac.verifySignatures(pac,
    { serverKey: { etype: encPart.etype, key: key } });
  const server = signatures.filter(function (one) {
    return one.type === kpac.TYPE.SERVER_CHECKSUM;
  })[0];
  assert.ok(server && server.verified === true, tier.spn + " cannot " +
            "verify the PAC's server signature with its own key: " +
            JSON.stringify(signatures));
  const logon = kpac.bufferOfType(pac, kpac.TYPE.LOGON_INFO);
  assert.ok(logon && logon.parsed &&
            logon.parsed.effectiveName === cast.user, "the PAC's logon " +
            "information names " + JSON.stringify(logon && logon.parsed &&
                                                  logon.parsed.effectiveName) +
            " rather than " + cast.user);
  const info = kpac.bufferOfType(pac, kpac.TYPE.DELEGATION_INFO);
  const delegation = info ? info.parsed : null;
  log.info("[accepted] " + tier.spn + " opened the AP-REQ: ticket for " +
           who + "@" + part.crealm + ", flags " + flagNames.join(",") +
           ", PAC server signature verified, S4U_DELEGATION_INFO " +
           (delegation ? JSON.stringify({
             target: delegation.s4u2proxyTarget,
             transited: delegation.transitedServices }) : "absent"));
  try {
    captureAccepted(ticket, apReq.ticket, part, pac, delegation);
  } catch (e) {
    log.debug("Caught in accept(): " + ((e && e.message) || e));
    // The capture is a by-product of the run and never fails it.
    log.warn("[capture] the ticket for " + tier.spn + " was not recorded: " +
             ((e && e.message) || e));
  }
  log.debug("Leaving accept().");
  return { ticket: apReq.ticket, flagNames: flagNames, part: part,
           delegation: delegation };
}

// [MS-PAC] 2.9's two fields, held to what this hop should have written.
// `transited` is the list of tiers delegated through, oldest first; `null`
// means the ticket should carry no S4U_DELEGATION_INFO at all (one no
// S4U2Proxy made).
// The two forms #489 fixed: a transited service is `SPN@REALM`, the
// S4U2proxyTarget the bare SPN.
function transitedName(tier) {
  log.debug("Entering transitedName().");
  log.debug("Leaving transitedName().");
  return tier.spn + "@" + tierRealm(tier);
}

function tierRealm(tier) {
  log.debug("Entering tierRealm().");
  log.debug("Leaving tierRealm().");
  return tier.realm ||
    tier.identifier.slice(tier.identifier.indexOf("@") + 1);
}

function assertDelegationInfo(accepted, tier, transited) {
  log.debug("Entering assertDelegationInfo(). " + tier.spn);
  const info = accepted.delegation;
  if (transited === null) {
    assert.strictEqual(info, null, tier.spn + "'s ticket came from no " +
      "S4U2Proxy and carries S4U_DELEGATION_INFO " + JSON.stringify(info));
    log.debug("Leaving assertDelegationInfo(). None, correctly.");
    return;
  }
  assert.ok(info, tier.spn + "'s ticket came out of S4U2Proxy and its PAC " +
            "carries no S4U_DELEGATION_INFO ([MS-PAC] section 2.9)");
  assert.strictEqual(info.s4u2proxyTarget, tier.spn, "S4U2proxyTarget " +
    "should be " + tier.spn + ", the bare name of the service the ticket " +
    "was issued for (#489; Samba and MIT write it without the realm)");
  const written = info.transitedServices || [];
  assert.deepStrictEqual(written, transited.map(transitedName),
    "S4UTransitedServices should be every service delegated through, " +
    "oldest first, each WITH its realm (#489; Samba and MIT write them so)");
  log.info("[pac] " + tier.stem + "'s ticket: S4U2proxyTarget " +
           info.s4u2proxyTarget + ", S4UTransitedServices " +
           JSON.stringify(written) + ".");
  log.debug("Leaving assertDelegationInfo().");
}

// What the KDC's reply said about a ticket, before anybody opens it.
function assertReply(K, cast, r, tier, wantForwardable, what) {
  log.debug("Entering assertReply(). " + what);
  assert.strictEqual(r.client.name.join("/"), cast.user, what + " names " +
                     r.client.name.join("/") + " rather than " + cast.user);
  assert.strictEqual(r.realm, K.realm, what + "'s crealm");
  assert.deepStrictEqual(r.sname.name, snameOf(tier).name, what + " is for " +
    r.sname.name.join("/") + " rather than " + tier.registeredSpn);
  assert.ok(r.nonceEchoed, what + ": the reply does not echo the nonce");
  if (wantForwardable) {
    assert.ok(r.flagNames.indexOf("forwardable") >= 0, what + " is not " +
      "FORWARDABLE (" + r.flagNames.join(",") + "), and classic " +
      "constrained delegation needs forwardable evidence for the next hop");
  }
  log.info("[wire] " + what + ": for " + r.client.name.join("/") + "@" +
           r.realm + " to " + r.sname.name.join("/") + ", flags " +
           r.flagNames.join(","));
  log.debug("Leaving assertReply().");
}

// ---------------------------------------------------------------------------
// THE REGISTER. A Kerberos ticket has no identifier to quote — no jti, no
// AssertionID — so the act a hop produced is found by what its `produced`
// note says the ticket was FOR ("for <user>@<REALM> to <SPN>"), which names
// this job's own person and this job's own tier, among the acts after the
// run's baseline TIME (never `seq`). Exactly one must match.
// ---------------------------------------------------------------------------
async function registerSince(K, cast, baselineAt) {
  log.debug("Entering registerSince().");
  const after = await adminCall(K, "GET", "/delegation?q=" +
                                encodeURIComponent(cast.user) + "&per=200");
  assert.strictEqual(after.status, HttpStatus.OK,
                     "GET /admin-api/delegation: " +
                     after.text.slice(0, 300));
  const mine = (after.json.acts || []).filter(function (row) {
    return Number(row.at || 0) > baselineAt;
  });
  log.debug("Leaving registerSince(). " + mine.length + " act(s).");
  return { acts: mine, graph: after.json.graph || {} };
}

function actFor(cast, acts, type, target) {
  log.debug("Entering actFor(). " + type + " " + target.spn);
  const note = "for " + cast.principal + " to " + target.spn + ",";
  const found = acts.filter(function (row) {
    return row.type === type && row.outcome === "issued" &&
      (row.produced || []).some(function (one) {
        return String(one.note || "").indexOf(note) === 0;
      });
  });
  assert.strictEqual(found.length, 1, "the delegation register should " +
    "hold exactly ONE issued " + type + " act that produced a ticket " +
    note.replace(/,$/, "") + ", and holds " + found.length + ". What it " +
    "holds since this run started: " + JSON.stringify(acts.map(
      function (row) {
        return row.type + " " + row.outcome + " " + row.initial.presented +
          " -> " + row.intermediary.application + " -> " +
          row.target.application;
      })));
  log.debug("Leaving actFor().");
  return found[0];
}

// One act. `expect`: { type, mode, requester, target, semantics, classic }.
function assertAct(K, cast, act, expect) {
  log.debug("Entering assertAct(). " + expect.type);
  assert.strictEqual(act.protocol, "Kerberos v5", "protocol " + act.protocol);
  assert.strictEqual(act.mode, expect.mode, "the " + expect.type + " act's " +
                     "mode is \"" + act.mode + "\" and should be \"" +
                     expect.mode + "\"");
  assert.strictEqual(act.initial.presented, cast.principal, "the act is " +
    "for \"" + act.initial.presented + "\" rather than " + cast.principal);
  assert.strictEqual(act.intermediary.application,
                     expect.requester.identifier, "the act's middle is \"" +
                     act.intermediary.application + "\" rather than " +
                     expect.requester.identifier);
  assert.strictEqual(act.target.application, expect.target.identifier,
    "the act reached \"" + act.target.application + "\" rather than " +
    expect.target.identifier + ", whose registered SPN the request named");
  assert.strictEqual(act.policed, true, "the KDC decides every S4U request " +
                     "by the issuance policy, and this act is not policed");
  // WHAT ALLOWED IT, by name: the semantics, the requester, the person (by
  // username — the policy names a person of its own realm so) and the
  // application reached. Every part of it is provisioned, so the policy
  // ALLOWS it in both modes, and Kerberos enforces in both.
  const allowed = "the issuance policy allowed " + expect.semantics +
      " by \"" + expect.requester.identifier + "\" for \"" + cast.user +
      "\" to \"" + expect.target.identifier + "\"";
  const said = String(act.authorizedBy || "");
  assert.ok(said.indexOf(allowed) >= 0, "the act should say \"" + allowed +
            " …\" and says \"" + said + "\"");
  if (expect.classic) {
    assert.ok(said.indexOf("appAllowedToDelegateTo on " +
                           expect.requester.identifier) === 0,
      "the act should be attributed to classic constrained delegation — " +
      "appAllowedToDelegateTo on " + expect.requester.identifier +
      " — and says \"" + said + "\"");
  }
  // IN KERBEROS'S WORDS (#490): the mechanism, the evidence ticket, the SPN,
  // and never RFC 8693's "subject token".
  const words = expect.type === "krb5-s4u2self"
    ? allowed + ", the service the ticket is for (S4U2Self, protocol " +
      "transition: the service named the user in PA-FOR-USER and holds no " +
      "credential of theirs)"
    : allowed + ", the service the requested SPN names (S4U2Proxy, " +
      (expect.classic ? "classic" : "resource-based") + " constrained " +
      "delegation; the evidence ticket was issued to \"" +
      expect.requester.identifier + "\")";
  assert.ok(said.indexOf(words) >= 0, "the act should say \"" + words +
            "\" and says \"" + said + "\"");
  assert.ok(said.indexOf("subject token") < 0, "a Kerberos act speaks of " +
            "no subject token: \"" + said + "\"");
  if (expect.type === "krb5-s4u2self") {
    assert.ok(/The ticket is FORWARDABLE\./.test(said), "the S4U2Self act " +
              "should say its ticket is forwardable: \"" + said + "\"");
  }
  log.info("[register] " + act.type + " (" + act.mode + "): " +
           act.initial.presented + " -> " + act.intermediary.application +
           " -> " + act.target.application + "; " + said);
  log.debug("Leaving assertAct().");
}

// THE PICTURE: the one-box rule, as `token_exchange_chain_kit.js` holds it
// (#468), asked of two consecutive S4U2Proxy hops — the tier the first
// reaches and the tier that makes the second are ONE box. The graph keys a
// Kerberos party by its principal's NAME (`HTTP/esb1-….example.com`, the
// realm off, as it keys the person by username), and carries the
// application entry beside it, so each tier's box is found by its
// APPLICATION and handed to the shared check by its key.
function boxOf(graph, tier) {
  log.debug("Entering boxOf(). " + tier.identifier);
  const boxes = (graph.nodes || []).filter(function (n) {
    return n.application === tier.identifier;
  });
  assert.strictEqual(boxes.length, 1, "the picture should hold exactly one " +
    "box standing for the application " + tier.identifier + ", and holds " +
    JSON.stringify(boxes.map(function (n) {
      return n.id;
    })) + " (#468)");
  log.debug("Leaving boxOf(). " + boxes[0].id);
  return boxes[0].id;
}

function assertGraphIsAChain(cast, graph, first, second) {
  log.debug("Entering assertGraphIsAChain(). " + second.stem);
  chain.assertGraphIsAChain({ user: cast.user }, graph,
    [{ clientId: boxOf(graph, first) }, { clientId: boxOf(graph, second) }],
    "delegation");
  log.debug("Leaving assertGraphIsAChain().");
}

module.exports = {
  kdcContext: kdcContext,
  castFor: castFor,
  provisionCast: provisionCast,
  personKeys: personKeys,
  userTicketTo: userTicketTo,
  s4u2self: s4u2self,
  s4u2proxy: s4u2proxy,
  accept: accept,
  assertReply: assertReply,
  assertDelegationInfo: assertDelegationInfo,
  registerBaseline: chain.registerBaseline,
  registerSince: registerSince,
  actFor: actFor,
  assertAct: assertAct,
  assertGraphIsAChain: assertGraphIsAChain
};
