// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: credential_fuzz_saml.js
//
// ---------------------------------------------------------------------------
// THE SAML ADAPTER FOR #2248'S CREDENTIAL MUTATION RUNNER.
//
// Two realms each hold an application that declares one SAML issuer and a
// self-signed RSA-3072 certificate (product's XML signature floor,
// saml.xmlSignatureMinRsaBits). The same key signs the assertions. Claim
// edits are rebuilt and signed again, so the door is asked about the claim.
// A signature edit is not rebuilt. foreign-realm is an assertion the other
// realm's key signed. replayed-jti is one assertion presented twice.
//
// The doors are the ones that consume an assertion. SAML 2.0 uses the RFC
// 7522 bearer grant. SAML 1.1 has no RFC 7522 profile, so its token door is
// the RFC 8693 exchange with the saml1 token type. Both versions also post
// a Response to a federation relationship this realm consumes as the
// relying party. /saml2/unsolicited is not one of them: it issues a
// Response.
//
// A valid assertion is posted to each door before the matrix runs. A door
// that refuses that control throws, rather than scoring every mutation as
// a refusal the request shape caused. The ACS person is not a console
// administrator: a partner may not sign one in (STS-FED-0093).
//
// A LOCAL HELPER (MANIFEST.js's LOCAL_HELPERS). sts_credential_fuzz.js
// calls run() after the OAuth adapter.
// ---------------------------------------------------------------------------

const crypto = require("crypto");
const zlib = require("zlib");
const bunyan = require("bunyan");
const kit = require("./schemathesis_kit.js");
const mutations = require("./credential_fuzz_kit.js");
const saml = require("./saml_xmldsig.js");
const consoleSignin = require("./console_signin.js");
const HttpStatus = require("../../common/http_status");

const log = bunyan.createLogger({ name: "credential_fuzz_saml",
  level: process.env.LOG_LEVEL || "info" });

const AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const SAML2_GRANT = "urn:ietf:params:oauth:grant-type:saml2-bearer";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion";

function escText(value) {
  log.debug("Entering escText().");
  log.debug("Leaving escText().");
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function escAttr(value) {
  log.debug("Entering escAttr().");
  log.debug("Leaving escAttr().");
  return escText(value).replace(/"/g, "&quot;");
}

function certBody(pem) {
  log.debug("Entering certBody().");
  log.debug("Leaving certBody().");
  return String(pem).replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
}

async function issuerKey(commonName) {
  log.debug("Entering issuerKey().");
  const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
  const privateKeyPem = pair.privateKey.export({ type: "pkcs8",
    format: "pem" });
  const publicPem = pair.publicKey.export({ type: "spki", format: "pem" });
  const x509 = require("../../common/crypto_impl/x509.js");
  const certPem = await x509.selfSignedCertPem({
    subject: "CN=" + commonName, publicPem: publicPem,
    privatePem: privateKeyPem, signatureAlg: "sha256-rsa",
    profile: "digital-signature",
    serial: crypto.randomBytes(8).toString("hex") });
  log.debug("Leaving issuerKey().");
  return { privateKeyPem: privateKeyPem, certPem: certPem };
}

async function adminOk(session, path, body, what) {
  log.debug("Entering adminOk(). " + what);
  const answer = await session.admin.api("POST", path, body);
  const status = answer && answer.status;
  if (status !== HttpStatus.OK && status !== HttpStatus.CREATED ||
      (answer.json && answer.json.ok === false)) {
    log.debug("Leaving adminOk(). Refused.");
    throw new Error(what + ": " + status + " " +
      String(answer && answer.text || "").slice(0, 400));
  }
  log.debug("Leaving adminOk().");
  return answer.json || {};
}

async function adminGet(session, path, what) {
  log.debug("Entering adminGet(). " + what);
  const answer = await session.admin.api("GET", path);
  if (!answer || answer.status !== HttpStatus.OK) {
    log.debug("Leaving adminGet(). Refused.");
    throw new Error(what + ": " + (answer && answer.status) + " " +
      String(answer && answer.text || "").slice(0, 400));
  }
  log.debug("Leaving adminGet().");
  return answer.json || {};
}

async function tokenEndpointOf(session) {
  log.debug("Entering tokenEndpointOf().");
  const response = await fetch(session.base +
    "/.well-known/oauth-authorization-server",
    { headers: { "user-agent": AGENT } });
  const text = await response.text();
  let parsed = {};
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in tokenEndpointOf(): " + ((e && e.message) || e));
    parsed = {};
  }
  const endpoint = String(parsed.token_endpoint ||
    (session.base + "/oauth2/token"));
  log.debug("Leaving tokenEndpointOf().");
  return endpoint;
}

async function relationship(session, protocol, issuer) {
  log.debug("Entering relationship(). " + protocol);
  const id = protocol === "saml11" ? "cf-saml11" : "cf-saml2";
  await adminOk(session, "/admin-api/federation/create", {
    id: id, role: "service-provider", protocol: protocol, peer: issuer
  }, "created the " + protocol + " relationship");
  const fields = {
    fedSsoUrl: "https://credential-fuzz.invalid/sso",
    fedSubjectPolicy: "pre-linked",
    fedSigningCertificate: certBody(session.keys.certPem)
  };
  if (protocol !== "saml11") {
    fields.fedAllowUnencrypted = "TRUE";
  }
  const names = Object.keys(fields);
  for (let i = 0; i < names.length; i += 1) {
    await adminOk(session, "/admin-api/federation/set", {
      id: id, field: names[i], value: fields[names[i]]
    }, "set " + names[i] + " on " + id);
  }
  await adminOk(session, "/admin-api/federation/enable", { id: id },
    "enabled " + id);
  await adminOk(session, "/admin-api/users/federation-link", {
    user: session.person, relationship: id, subject: session.linkedSubject
  }, "linked " + session.person + " at " + id);
  const view = await adminGet(session, "/admin-api/federation?relationship=" +
    encodeURIComponent(id), "read " + id);
  const acs = view.endpoints && view.endpoints.assertionConsumerService;
  if (!acs) {
    log.debug("Leaving relationship(). No ACS.");
    throw new Error(id + " published no assertion consumer service");
  }
  log.debug("Leaving relationship().");
  return { id: id, acs: String(acs), protocol: protocol };
}

async function makeRealm(baseUrl, realmName, say) {
  log.debug("Entering makeRealm(). " + realmName);
  const profile = { key: "credential-saml", realm: realmName,
    label: "credential fuzz saml " + realmName,
    settings: Object.assign({}, kit.PROFILES[0].settings) };
  const provisioned = await kit.provision(baseUrl, profile, say);
  const base = baseUrl + provisioned.realmPrefix;
  const admin = await consoleSignin.signInToTheConsole(base,
    provisioned.user, log, { password: provisioned.password });
  const keys = await issuerKey("credential fuzz " + realmName);
  const issuer = "urn:test:credential-fuzz:" + realmName;
  const clientId = "fuzz-saml-client";
  const clientSecret = crypto.randomBytes(24).toString("base64url");
  const session = { base: base, admin: admin, keys: keys, issuer: issuer,
    user: provisioned.user, clientId: clientId, clientSecret: clientSecret,
    person: "fed-" + crypto.randomBytes(4).toString("hex"),
    linkedSubject: "credential-fuzz-person" };
  await adminOk(session, "/admin-api/applications/create", {
    identifier: clientId, name: clientId,
    protocols: ["oauth2", "oidc"],
    fields: {
      oauthClientId: [clientId],
      oauthClientSecret: clientSecret,
      oauthTokenEndpointAuthMethod: "client_secret_post",
      oauthGrantType: [SAML2_GRANT, EXCHANGE],
      oauthAllowedScope: ["openid"],
      oauthSamlAssertionIssuer: [issuer],
      oauthSamlAssertionSigningCertificate: [keys.certPem]
    }
  }, "created the SAML issuer in " + realmName);
  await adminOk(session, "/admin-api/users/create", {
    username: session.person, invent: false, credential: "none",
    attributes: { cn: "Federated " + session.person, givenName: "Federated",
      sn: session.person, mail: session.person + "@credential-fuzz.example" }
  }, "created the federated person in " + realmName);
  session.tokenEndpoint = await tokenEndpointOf(session);
  session.saml2 = await relationship(session, "saml2", issuer);
  session.saml11 = await relationship(session, "saml11", issuer);
  log.debug("Leaving makeRealm().");
  return session;
}

function cookieHeader(jar) {
  log.debug("Entering cookieHeader().");
  log.debug("Leaving cookieHeader().");
  return Object.keys(jar || {}).map(function (name) {
    return name + "=" + jar[name];
  }).join("; ");
}

function remember(jar, response) {
  log.debug("Entering remember().");
  const lines = response.headers.getSetCookie
    ? response.headers.getSetCookie() : [];
  lines.forEach(function (line) {
    const pair = String(line).split(";")[0];
    const at = pair.indexOf("=");
    if (at <= 0) {
      return;
    }
    const value = pair.slice(at + 1);
    if (value === "" || /Expires=Thu, 01 Jan 1970/i.test(String(line))) {
      delete jar[pair.slice(0, at)];
    } else {
      jar[pair.slice(0, at)] = value;
    }
  });
  log.debug("Leaving remember().");
}

async function beginFlow(session, id) {
  log.debug("Entering beginFlow(). " + id);
  const jar = {};
  const url = session.base + "/federation/login/" + id;
  const response = await fetch(url, { method: "GET", redirect: "manual",
    headers: { "user-agent": AGENT } });
  remember(jar, response);
  const location = response.headers.get("location") || "";
  await response.text();
  if (response.status !== HttpStatus.FOUND &&
      response.status !== HttpStatus.SEE_OTHER) {
    log.debug("Leaving beginFlow(). Not a redirect.");
    throw new Error("federation login for " + id + " answered " +
      response.status);
  }
  let sent;
  try {
    sent = new URL(location, session.base).searchParams;
  } catch (e) {
    log.debug("Caught in beginFlow(): " + ((e && e.message) || e));
    log.debug("Leaving beginFlow(). The redirect is not a URL.");
    throw new Error("federation login for " + id +
      " redirected to a location that is not a URL");
  }
  const request = sent.get("SAMLRequest");
  let requestId = "";
  if (request) {
    try {
      const xml = zlib.inflateRawSync(Buffer.from(request, "base64"))
        .toString("utf8");
      requestId = (/ ID="([^"]+)"/.exec(xml) || [])[1] || "";
    } catch (e) {
      log.debug("Caught in beginFlow(): " + ((e && e.message) || e));
      log.debug("Leaving beginFlow(). The AuthnRequest would not inflate.");
      throw new Error("the SAMLRequest on " + id +
        "'s login redirect would not inflate");
    }
  }
  log.debug("Leaving beginFlow().");
  return { jar: jar, requestId: requestId,
    relay: sent.get("RelayState") || "",
    target: sent.get("TARGET") || "" };
}

function tokenOptions(session, version) {
  log.debug("Entering tokenOptions().");
  const options = { issuer: session.issuer, subject: session.user,
    audience: session.tokenEndpoint };
  if (version !== "1.1") {
    options.recipient = session.tokenEndpoint;
    options.authnStatement = true;
  }
  log.debug("Leaving tokenOptions().");
  return options;
}

function acsOptions(session, version) {
  log.debug("Entering acsOptions().");
  const door = version === "1.1" ? session.saml11 : session.saml2;
  const options = { issuer: session.issuer, subject: session.linkedSubject,
    audience: door.acs };
  if (version !== "1.1") {
    options.recipient = door.acs;
    options.authnStatement = true;
  }
  log.debug("Leaving acsOptions().");
  return options;
}

function optionsFor(base, name) {
  log.debug("Entering optionsFor().");
  const options = Object.assign({}, base);
  if (name === "expired-exp") {
    options.notBefore = saml.iso(-7200000);
    options.notOnOrAfter = saml.iso(-3600000);
    options.confirmationNotOnOrAfter = saml.iso(-3600000);
  } else if (name === "future-nbf") {
    options.notBefore = saml.iso(3600000);
  } else if (name === "wrong-iss") {
    options.issuer = "https://issuer.invalid/foreign";
  } else if (name === "wrong-aud") {
    options.audience = "credential-fuzz-foreign-audience";
  } else if (name === "wrong-subject") {
    options.subject = "credential-fuzz-foreign-subject";
  }
  log.debug("Leaving optionsFor().");
  return options;
}

function preparedAssertion(version, options, flow) {
  log.debug("Entering preparedAssertion().");
  const built = version === "1.1" ? saml.buildAssertion11(options)
    : saml.buildAssertion(options);
  if (version !== "1.1" && flow && flow.requestId) {
    built.xml = built.xml.replace("<saml:SubjectConfirmationData ",
      "<saml:SubjectConfirmationData InResponseTo=\"" +
      flow.requestId + "\" ");
  }
  log.debug("Leaving preparedAssertion().");
  return built;
}

function assertionXml(version, options, keys, flow, name) {
  log.debug("Entering assertionXml().");
  const built = preparedAssertion(version, options, flow);
  if (name === "missing-signature") {
    log.debug("Leaving assertionXml(). Unsigned.");
    return built.xml;
  }
  const signed = saml.sign(built, keys.privateKeyPem, keys.certPem,
    version === "1.1" ? { at: "end" } : {});
  if (name === "wrong-signature") {
    log.debug("Leaving assertionXml(). Signature flipped.");
    return mutations.mutateSaml(signed, "wrong-signature");
  }
  log.debug("Leaving assertionXml().");
  return signed;
}

function responseXml(version, assertionXmlText, acsUrl, flow, issuer) {
  log.debug("Entering responseXml().");
  let xml;
  if (version === "1.1") {
    xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:1.0:" +
      "protocol\" ResponseID=\"" + saml.id() + "\" MajorVersion=\"1\" " +
      "MinorVersion=\"1\" IssueInstant=\"" + saml.iso(0) + "\"><samlp:" +
      "Status><samlp:StatusCode Value=\"samlp:Success\"/></samlp:Status>" +
      assertionXmlText + "</samlp:Response>";
  } else {
    xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:" +
      "protocol\" ID=\"" + saml.id() + "\" Version=\"2.0\" IssueInstant=\"" +
      saml.iso(0) + "\" Destination=\"" + escAttr(acsUrl) +
      "\" InResponseTo=\"" + escAttr(flow && flow.requestId || "") +
      "\"><saml:Issuer xmlns:saml=\"" + SAML_NS + "\">" + escText(issuer) +
      "</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:" +
      "names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
      assertionXmlText + "</samlp:Response>";
  }
  log.debug("Leaving responseXml().");
  return xml;
}

function wireOf(version, xml, target, flow, name, acsUrl, issuer) {
  log.debug("Entering wireOf().");
  if (name === "garbage") {
    log.debug("Leaving wireOf(). Garbage.");
    return "<saml:Assertion>not well-formed";
  }
  let encoded;
  if (target.field === "SAMLResponse") {
    encoded = Buffer.from(responseXml(version, xml, acsUrl, flow, issuer),
      "utf8").toString("base64");
  } else {
    encoded = saml.b64u(xml);
  }
  if (name === "truncated") {
    encoded = encoded.slice(0, Math.max(1, Math.floor(encoded.length / 2)));
  }
  log.debug("Leaving wireOf().");
  return encoded;
}

async function prepare(session, other, credential, target, name) {
  log.debug("Entering prepare(). " + credential.kind + " " + name);
  const version = credential.kind === "saml-1.1-assertion" ? "1.1" : "2.0";
  const acs = target.field === "SAMLResponse";
  const described = name === "foreign-realm" ? other : session;
  const keys = (name === "swapped-key" || name === "foreign-realm")
    ? other.keys : session.keys;
  const door = version === "1.1" ? session.saml11 : session.saml2;
  let flow = null;
  if (acs) {
    flow = await beginFlow(session, door.id);
    if (version !== "1.1" && !flow.requestId && name !== "garbage" &&
        name !== "truncated") {
      log.debug("Leaving prepare(). No AuthnRequest id.");
      throw new Error("the SAML 2.0 login for " + door.id +
        " returned no AuthnRequest id");
    }
  }
  const options = optionsFor(acs ? acsOptions(described, version)
    : tokenOptions(described, version), name);
  const xml = assertionXml(version, options, keys, flow, name);
  const wire = wireOf(version, xml, target, flow, name,
    acs ? session[version === "1.1" ? "saml11" : "saml2"].acs : "",
    options.issuer);
  const fixture = { value: wire, wire: wire, session: session, flow: flow,
    version: version, auditPath: acs ? "/federation/acs/" + door.id
      : "/oauth2/token" };
  fixture.mutate = function () {
    return wire;
  };
  log.debug("Leaving prepare().");
  return fixture;
}

function finish(response) {
  log.debug("Entering finish().");
  const seen = mutations.classifyPresentation(response);
  log.debug("Leaving finish().");
  return seen;
}

async function postForm(url, fields, jar) {
  log.debug("Entering postForm().");
  const headers = { "user-agent": AGENT,
    "content-type": "application/x-www-form-urlencoded" };
  const cookie = cookieHeader(jar);
  if (cookie) {
    headers.cookie = cookie;
  }
  const response = await fetch(url, { method: "POST", redirect: "manual",
    headers: headers, body: new URLSearchParams(fields).toString() });
  if (jar) {
    remember(jar, response);
  }
  const body = await response.text();
  log.debug("Leaving postForm(). " + response.status);
  return finish({ status: response.status, body: body,
    location: response.headers.get("location") || "" });
}

async function send(session, credential, target, value, fixture) {
  log.debug("Entering send().");
  let seen;
  if (target.field === "SAMLResponse") {
    const fields = { SAMLResponse: String(value) };
    const flow = fixture.flow || {};
    if (fixture.version === "1.1") {
      if (flow.target) {
        fields.TARGET = flow.target;
      }
    } else if (flow.relay) {
      fields.RelayState = flow.relay;
    }
    seen = await postForm(session.base + fixture.auditPath, fields,
      flow.jar || {});
  } else if (target.tokenType) {
    seen = await postForm(session.tokenEndpoint, {
      grant_type: target.grant, subject_token: String(value),
      subject_token_type: target.tokenType, client_id: session.clientId,
      client_secret: session.clientSecret }, null);
  } else {
    seen = await postForm(session.tokenEndpoint, {
      grant_type: target.grant, assertion: String(value), scope: "openid"
    }, null);
  }
  log.debug("Leaving send().");
  return seen;
}

function tokenIssued(seen) {
  log.debug("Entering tokenIssued().");
  if (!seen || seen.status !== HttpStatus.OK) {
    log.debug("Leaving tokenIssued(). Not 200.");
    return false;
  }
  try {
    const parsed = JSON.parse(seen.body);
    log.debug("Leaving tokenIssued().");
    return !!(parsed && parsed.access_token);
  } catch (e) {
    log.debug("Caught in tokenIssued(): " + ((e && e.message) || e));
    log.debug("Leaving tokenIssued(). Not JSON.");
    return false;
  }
}

async function requireAccepted(session) {
  log.debug("Entering requireAccepted().");
  const doors = [
    { kind: "saml-2.0-assertion", target: mutations.TARGETS.saml2[0] },
    { kind: "saml-2.0-assertion", target: mutations.TARGETS.saml2[1] },
    { kind: "saml-1.1-assertion", target: mutations.TARGETS.saml11[0] },
    { kind: "saml-1.1-assertion", target: mutations.TARGETS.saml11[1] }
  ];
  for (let i = 0; i < doors.length; i += 1) {
    const door = doors[i];
    const credential = { kind: door.kind };
    const fixture = await prepare(session, session, credential, door.target,
      "control");
    const seen = await send(session, credential, door.target, fixture.wire,
      fixture);
    const tokenDoor = door.target.field !== "SAMLResponse";
    const accepted = tokenDoor ? tokenIssued(seen)
      : seen.status < HttpStatus.BAD_REQUEST;
    if (!accepted) {
      log.debug("Leaving requireAccepted(). Refused.");
      throw new Error("a valid " + door.kind + " was refused at " +
        fixture.auditPath + " (HTTP " + seen.status + "): " +
        String(seen.body).slice(0, 240));
    }
  }
  log.debug("Leaving requireAccepted().");
}

function rowsOf(answer) {
  log.debug("Entering rowsOf().");
  const json = answer && answer.json || {};
  log.debug("Leaving rowsOf().");
  return json.events || json.rows || [];
}

async function auditSnapshot(session) {
  log.debug("Entering auditSnapshot().");
  const answer = await session.admin.api("GET", "/admin-api/audit?per=1");
  if (!answer || answer.status !== HttpStatus.OK || !answer.json) {
    log.debug("Leaving auditSnapshot(). Unreadable.");
    throw new Error("could not read the SAML credential fuzz audit " +
      "cursor: " + (answer && answer.status));
  }
  log.debug("Leaving auditSnapshot().");
  return Number(answer.json.newestSeq || 0);
}

async function auditAfter(session, cursor, path) {
  log.debug("Entering auditAfter().");
  let found = null;
  for (let attempt = 0; attempt < 10 && !found; attempt += 1) {
    const answer = await session.admin.api("GET", "/admin-api/audit?per=50");
    if (!answer || answer.status !== HttpStatus.OK) {
      log.debug("Leaving auditAfter(). Audit read failed.");
      throw new Error("the audit read answered " + (answer && answer.status));
    }
    const rows = rowsOf(answer).filter(function (row) {
      return Number(row.seq || 0) > cursor &&
        mutations.CODE.test(String(row.errorCode || row.code || ""));
    });
    const onPath = rows.filter(function (row) {
      const where = String(row.target || row.summary || "");
      return where.indexOf(path) >= 0;
    });
    found = (onPath.length ? onPath : rows)[0] || null;
    if (!found) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 100);
      });
    }
  }
  const code = found ? String(found.errorCode || found.code || "") : "";
  log.debug("Leaving auditAfter(). " + code);
  return { recorded: !!found, code: code };
}

async function run(baseUrl, say) {
  log.debug("Entering run().");
  const note = say || function (message) {
    log.info(message);
  };
  const home = await makeRealm(baseUrl, "fuzz-credential-saml", note);
  const foreign = await makeRealm(baseUrl, "fuzz-credential-saml-foreign",
    note);
  await requireAccepted(home);
  const kinds = ["saml-1.1-assertion", "saml-2.0-assertion"];
  const cache = new Map();
  const results = await mutations.run({ kinds: kinds,
    source: async function (credential, target, name) {
      const fixture = await prepare(home, foreign, credential, target, name);
      fixture.cursor = await auditSnapshot(home);
      cache.set(credential.kind + "|" + target.path + "|" + name, fixture);
      return fixture;
    },
    send: async function (credential, target, name, value, fixture) {
      return send(home, credential, target, value, fixture);
    },
    audit: async function (credential, target, name) {
      const fixture = cache.get(credential.kind + "|" + target.path + "|" +
        name);
      return auditAfter(home, fixture.cursor, fixture.auditPath);
    }
  });
  note("[credential-fuzz] " + results.length +
    " SAML credential mutations refused and audited.");
  log.debug("Leaving run().");
  return results;
}

module.exports = { run: run };
