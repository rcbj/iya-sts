// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_discovery_addresses.js
//
// ---------------------------------------------------------------------------
// EVERY ADDRESS A DISCOVERY DOCUMENT NAMES IS ANSWERED BY A ROUTE.
//
// `sts_metadata_anonymous.js` asks whether each document may be read, and
// follows the few links a client reads next. This one takes every address of
// this service out of every document and asks whether anything is there. A
// document that names an endpoint nobody serves is worse than one that names
// none: a client configured from it calls that endpoint.
//
// "Answered" means that the router has the path, under any of GET, POST or
// DELETE. An endpoint that refuses a caller with nothing is an endpoint, so a
// 400, a 401 and a 404 of its own all count. What does not count is the
// router's own answer for a path it does not have, `Cannot GET /path`.
//
// What a document names that is an IDENTIFIER rather than an address (an
// issuer, an entity id) is not asked for: the lists below say which members
// those are.
//
// Each document is asked for at the service's root and in a trust realm of
// this run's own, whose addresses carry the realm's prefix. The realm is
// removed when the job passes.
// ---------------------------------------------------------------------------

const assert = require("assert");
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
var log = bunyan.createLogger({ name: "sts_discovery_addresses",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const REALM = ("discovery-" + names.runStamp()).toLowerCase()
  .replace(/[^a-z0-9-]/g, "").slice(0, 31);

const DOCUMENTS = [
  "/.well-known/oauth-authorization-server",
  "/.well-known/openid-configuration",
  "/.well-known/openid-credential-issuer",
  "/.well-known/jwt-vc-issuer",
  "/.well-known/did.json",
  "/.well-known/openid-federation",
  "/.well-known/ssf-configuration",
  "/.well-known/gnap-as-rs",
  "/.well-known/authzen-configuration",
  "/.well-known/uma2-configuration",
  "/saml2/metadata",
  "/saml11/metadata",
  "/FederationMetadata/2007-06/FederationMetadata.xml",
  "/sts/metadata",
  "/sts/metadata/capabilities",
  "/scim/v2/ServiceProviderConfig",
  "/enroll/acme/directory",
  "/crypto/metadata.json",
  "/crypto/metadata.xml"
];

// The documents a client is sent to without a choice: they are always there.
const ALWAYS = [
  "/.well-known/oauth-authorization-server",
  "/.well-known/openid-configuration",
  "/saml2/metadata",
  "/FederationMetadata/2007-06/FederationMetadata.xml"
];

// Members whose value is a name in the form of a URL.
const IDENTIFIERS = ["issuer", "iss", "sub", "aud", "id", "controller",
  "credential_issuer", "authorization_servers", "policy_decision_point",
  "authority_hints", "resource", "type", "@context", "spec_version",
  // A picture a wallet draws, which nothing here serves: no address of a
  // protocol.
  "logo"];

const BY_ID = ["grant_management_endpoint", "renewalInfo"];

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function send(url, options) {
  log.debug("Entering send(). url=" + url);
  const r = await fetch(url, Object.assign({ redirect: "manual" },
                                           options || {}));
  const raw = await r.text();
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, raw: raw };
}

// The router's own answer for a path it does not have. Express names the path
// without the realm's prefix, so only the method is read.
function isUnrouted(method, answer) {
  log.debug("Entering isUnrouted().");
  const out = answer.status === HttpStatus.NOT_FOUND &&
    answer.raw.indexOf("Cannot " + method + " /") >= 0;
  log.debug("Leaving isUnrouted().");
  return out;
}

// [member, address] for every address of ours in a JSON value.
function inJson(value, member, out) {
  log.debug("Entering inJson().");
  if (IDENTIFIERS.indexOf(member) >= 0) {
    log.debug("Leaving inJson(). An identifier.");
    return out;
  }
  if (typeof value === "string") {
    if (value === base || value.indexOf(base + "/") === 0) {
      out.push([member, value]);
    }
  } else if (Array.isArray(value)) {
    value.forEach(function (one) {
      inJson(one, member, out);
    });
  } else if (value && typeof value === "object") {
    Object.keys(value).forEach(function (name) {
      inJson(value[name], name, out);
    });
  }
  log.debug("Leaving inJson().");
  return out;
}

// The same of an XML document: the attributes and elements that hold an
// address in SAML metadata, WS-Federation's and WSDL.
function inXml(text) {
  log.debug("Entering inXml().");
  const out = [];
  const forms = [
    /\b(Location|ResponseLocation|location)="([^"]+)"/g,
    /<(?:\w+:)?(Address|CryptoMetadataLocation)\b[^>]*>\s*([^<\s]+)\s*</g
  ];
  forms.forEach(function (form) {
    for (const found of text.matchAll(form)) {
      const url = found[2].replace(/&amp;/g, "&");
      if (url === base || url.indexOf(base + "/") === 0) {
        out.push([found[1], url]);
      }
    }
  });
  log.debug("Leaving inXml().");
  return out;
}

function addressesIn(raw) {
  log.debug("Entering addressesIn().");
  const text = raw.trim();
  if (text.charAt(0) === "<") {
    log.debug("Leaving addressesIn(). XML.");
    return inXml(text);
  }
  // A signed document is read without its signature: what it says is asked
  // about here, and who says it is another job's.
  const json = text.charAt(0) === "{" ? text :
    Buffer.from(text.split(".")[1] || "", "base64url").toString("utf8");
  const out = inJson(JSON.parse(json), "", []);
  log.debug("Leaving addressesIn().");
  return out;
}

const asked = new Map();
async function isServed(url) {
  log.debug("Entering isServed(). url=" + url);
  if (!asked.has(url)) {
    let served = false;
    for (const method of ["GET", "POST", "DELETE"]) {
      if (!served) {
        served = !isUnrouted(method, await send(url, { method: method }));
      }
    }
    asked.set(url, served);
  }
  log.debug("Leaving isServed().");
  return asked.get(url);
}

async function theDocumentsOf(root) {
  log.debug("Entering theDocumentsOf(). root=" + root);
  for (const path of DOCUMENTS) {
    const document = await send(root + path);
    if (document.status !== HttpStatus.OK) {
      assert.ok(ALWAYS.indexOf(path) < 0,
        root + path + " answered " + document.status);
      log.info("  [--] " + path + " is not served here (" + document.status +
               ").");
      continue;
    }
    // Two members name a place that is asked for something by its id: a
    // grant (Grant Management for OAuth 2.0 section 6) and a certificate's
    // renewal (RFC 9773 section 4.1). The place itself is no address.
    const named = addressesIn(document.raw).map(function (one) {
      return BY_ID.indexOf(one[0]) >= 0 ? [one[0], one[1] + "/none"] : one;
    });
    const missing = [];
    for (const [member, url] of named) {
      if (!await isServed(url)) {
        missing.push(member + ": " + url);
      }
    }
    check(root + path + ": its " + named.length + " address(es) are served",
          function () {
      assert.ok(named.length > 0 || ALWAYS.indexOf(path) < 0,
        root + path + " names no address of this service at all, so this " +
        "job is reading it wrongly");
      assert.deepStrictEqual(missing, [],
        root + path + " names an address that nothing answers");
    });
  }
  log.debug("Leaving theDocumentsOf().");
}

async function realms(path, payload) {
  log.debug("Entering realms(). " + path);
  const r = await send(base + "/admin-api/realms" + path, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload) });
  assert.strictEqual(r.status, HttpStatus.OK,
    "POST /admin-api/realms" + path + " answered " + r.status + " " + r.raw);
  log.debug("Leaving realms().");
}

async function test() {
  log.debug("Entering test().");
  // A path nobody has, or the whole job proves nothing.
  const nowhere = await isServed(base + "/no-such-address-" + REALM);
  check("a path nobody serves is told from one that refuses", function () {
    assert.strictEqual(nowhere, false);
  });
  await theDocumentsOf(base);
  await realms("/create", { id: REALM, name: REALM,
                             domain: REALM + ".test" });
  await theDocumentsOf(base + "/realm/" + REALM);
  await realms("/remove", { id: REALM });
  assert.ok(checks >= 9, checks + " checks ran; a section has stopped " +
                         "being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_discovery_addresses")
  .description("Every address in every discovery document is answered by a " +
               "route, at the root and in a trust realm.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
