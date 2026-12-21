// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_admin_closed_sets.js
//
// ===========================================================================
// EVERY CLOSED SET AN ADMINISTRATOR CAN TYPE INTO, HELD AT EVERY DOOR (#86,
// 2026-09-26).
//
// Numerous `/admin-api` and console fields accept only a fixed set of
// strings, and until #86 nothing refused any other value: the API's
// validator compiled its schemas with `enum` stripped, query parameters were
// never checked against the enums they declare, and a console form never
// reached that validator at all. The set is declared ONCE, as an `enum` in
// the OpenAPI document, and `common/closed_sets.ts` enforces it at three
// doors. This job holds the running service to all three, and to the
// settings table's own `enum` rows, which are the fourth:
//
//   1. THE REQUEST BODY. Every enum the document declares in a request
//      schema — nested members, array items and `$ref`'d components
//      included — is posted a value outside its set, and must be refused
//      400 with a sentence naming the field and every value it accepts. The
//      POSITIVE half posts a value FROM the set together with a member no
//      schema defines, so the validator refuses on that member and must say
//      nothing about the enum — which proves an accepted value is accepted
//      without the operation running. An operation whose top level accepts
//      any member is left out of the positive half, and counted.
//   2. THE QUERY STRING. Every query parameter with an enum is sent a value
//      outside it (400, the same sentence); on a GET, a value from it must
//      not be refused on that parameter.
//   3. THE CONSOLE. Every operation whose description says it mirrors a
//      `POST /admin…` control has its FLAT enums sent from each such page as
//      the console sends the form — since the #446 cutover the static
//      console's token (PKCE, DPoP) to the operation the form at that page
//      with that `action` is (`console_signin.js`'s `act()`) — with a value
//      outside the set; it must be refused 400, naming the field and every
//      value, before any handler runs. The console's own form parser and its
//      `invalid_value` answer went with the server-rendered console.
//   4. THE SETTINGS. Every editable setting of type `enum` in `GET
//      /admin-api/config`, and every `csv` one carrying `csvValues` (a list
//      with one entry outside it), is set to a value outside its set through
//      `POST /admin-api/config/set-many` (refused, all-or-nothing) and through
//      the console's Save on `/admin/config` (the same operation, as the
//      console's token, since #446); afterwards no setting holds the value.
//
// Nothing here lists an endpoint or a set: both come off the document the
// service publishes, so an enum added tomorrow is probed tomorrow. The floors
// below are for the failure a discovering job has, which is not zero rows but
// SOME — an extractor that broke on one shape quietly probing a fraction.
//
// Every refusal is made before a handler runs, so nothing is written; the
// positive probes are refused on the extra member for the same reason. The
// console session is left behind (`console_signin.js`), and so is one client
// per scope an operation takes instead of the admin pair (#164's
// `device:compliance`), registered to probe that operation with its own
// token.
// ===========================================================================

const assert = require("assert");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason wait_for.js (beside this file) gives.
  appconfigProblem = e;
  appconfig = {};
}

const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_admin_closed_sets",
                                  level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}
const signin = require("./console_signin");

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const API = base + "/admin-api";

// A value no set here holds: not empty (empty is absent at two doors), not a
// word any enum could plausibly add.
const OUTSIDE = "__not-a-value-86__";
// The member no request schema defines, for the positive half.
const EXTRA = "__probe86__";
// The words `common/closed_sets.ts`'s sentence always carries.
const SENTENCE = /which is not one of the \d+ values? it accepts:/;

// The floors, set below what was measured once #86's audit had declared its
// enums (116 body enums and 154 console controls in process) so an
// enum removed on purpose does not fail the job, while an extractor that
// stopped seeing a whole shape does.
const MINIMUM_BODY_ENUMS = 100;
const MINIMUM_QUERY_ENUMS = 20;
const MINIMUM_CONSOLE_PROBES = 100;
const MINIMUM_ENUM_SETTINGS = 50;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.debug("  ✓ " + what);
  log.debug("Leaving check().");
}

async function call(method, url, options) {
  log.debug("Entering call(). " + method + " " + url);
  const opts = Object.assign({ method: method, redirect: "manual" },
                             options || {});
  const r = await fetch(url, opts);
  const text = await r.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON — a page or an empty body. The text is kept.
    body = null;
  }
  log.debug("Leaving call(). status=" + r.status);
  return { status: r.status, body: body, text: text };
}

// `token`, when given, is sent instead of the launcher's admin token (the
// preload never replaces a header a job set).
async function postJson(url, body, token) {
  log.debug("Entering postJson(). " + url);
  const headers = { "Content-Type": "application/json" };
  if (token) {
    headers.Authorization = "Bearer " + token;
  }
  const r = await call("POST", url, {
    headers: headers,
    body: JSON.stringify(body)
  });
  log.debug("Leaving postJson().");
  return r;
}

// AN OPERATION UNDER A SCOPE OF ITS OWN (#164): `POST
// /admin-api/device-compliance` takes `device:compliance` and REFUSES the
// admin token (403, before its body is read), so its enums are probed with a
// token of that scope, from a client this job registers declaring it (#110:
// a protected scope is issued only to a client that declares it) and puts in
// the native role that authorizes it (#309: DEVICE_COMPLIANCE is seeded with
// no member, and declaring the scope is not enough). The admin pair is the
// launcher's token and needs nothing.
function ownScopeOf(op) {
  log.debug("Entering ownScopeOf().");
  let own = "";
  (op.security || []).forEach(function (requirement) {
    Object.keys(requirement || {}).forEach(function (name) {
      (requirement[name] || []).forEach(function (scope) {
        if (!own && String(scope).indexOf("admin:") !== 0) {
          own = String(scope);
        }
      });
    });
  });
  log.debug("Leaving ownScopeOf(). " + (own || "the admin pair"));
  return own;
}

// The native role that authorizes a scope of its own (#309), where one does.
const NATIVE_ROLE_OF = { "device:compliance": "DEVICE_COMPLIANCE" };

// A REMOTE PEP'S PUSH (#1827): `POST /admin-api/pep-audit` takes
// `xacml:pep-audit` on a token whose SUBJECT holds REMOTE_PEPS, and the
// scope is held by a delegated permission grant (#1141), never by
// `oauthAllowedScope` — so the device-compliance recipe above is refused
// `invalid_scope` (the first local memory run on 2026-11-16 found it). It
// is minted the way the PEP mints its own: an entry put in `remote-peps`,
// a key pair `/admin-api/pki/issue` gives that person, and a public
// jwt-bearer client holding the grant, asked for the scope with the
// person's own RFC 7523 self-assertion (tests/remote_pep_audit.js's shape).
async function pepAuditToken() {
  log.debug("Entering pepAuditToken().");
  const stamp = Date.now().toString(36);
  const who = "closed-sets-pep-" + stamp;
  const id = "closed-sets-pep-client-" + stamp;
  const made = await postJson(API + "/users/create", {
    username: who, invent: false,
    attributes: { cn: who, givenName: "Closed", sn: "Sets",
                  mail: who + "@closed-sets.test", displayName: who } });
  assert.ok(made.status === HttpStatus.OK, "creating " + who + ": " + made
    .status +
            " " + made.text.slice(0, 300));
  const joined = await postJson(API + "/groups/add-member",
                                { group: "remote-peps", member: who });
  assert.ok(joined.status === HttpStatus.OK, "adding " + who +
            " to remote-peps: " +
            joined.status + " " + joined.text.slice(0, 300));
  const issued = await postJson(API + "/pki/issue",
                                { target: "person", identifier: who });
  const key = issued.body && issued.body.privateKeyPem;
  assert.ok(issued.status === HttpStatus.OK && key, "issuing " + who +
            " a key " +
            "pair: " + issued.status + " " + issued.text.slice(0, 200));
  const client = await postJson(API + "/applications/create", {
    identifier: id, kind: "oauth2-client", name: id, protocols: ["oauth2"],
    fields: { oauthClientId: [id], oauthTokenEndpointAuthMethod: "none",
              oauthGrantType: [
                "urn:ietf:params:oauth:grant-type:jwt-bearer"],
              oauthDelegatedPermission: [
                "urn:sts:admin-api:xacml:pep-audit"],
              oauthGlobalConsent: ["xacml:pep-audit"] } });
  assert.ok(client.status === HttpStatus.OK || client
    .status === HttpStatus.CREATED,
            "registering " + id + ": " + client.status + " " +
            client.text.slice(0, 300));
  const crypto = require("crypto");
  const b64 = function (o) {
    log.debug("Entering b64().");
    log.debug("Leaving b64().");
    return Buffer.from(JSON.stringify(o)).toString("base64url");
  };
  const now = Math.floor(Date.now() / 1000);
  // THE KEY'S OWN ALGORITHM: an issued key pair follows the Issuing CA,
  // EC P-384 on a new install since #2529, RSA on an upgraded one.
  const keyObject = crypto.createPrivateKey(key);
  const curve = (keyObject.asymmetricKeyDetails || {}).namedCurve;
  const signer = keyObject.asymmetricKeyType !== "ec"
    ? { alg: "RS256", hash: "sha256" }
    : (curve === "secp384r1" ? { alg: "ES384", hash: "sha384" }
                             : { alg: "ES256", hash: "sha256" });
  const head = b64({ alg: signer.alg, typ: "JWT" });
  const claims = b64({ iss: who, sub: who, aud: base + "/oauth2/token",
                       iat: now, exp: now + 120,
                       jti: crypto.randomBytes(16).toString("hex") });
  const signature = crypto.sign(signer.hash,
    Buffer.from(head + "." + claims),
    { key: keyObject, dsaEncoding: "ieee-p1363" }).toString("base64url");
  const r = await call("POST", base + "/oauth2/token", {
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: head + "." + claims + "." + signature, client_id: id,
      scope: "xacml:pep-audit", resource: API }).toString()
  });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.access_token,
            "a xacml:pep-audit token for " + who + ": " + r.status + " " +
            r.text.slice(0, 300));
  log.debug("Leaving pepAuditToken().");
  return r.body.access_token;
}

const scopeTokens = {};
async function tokenForScope(scope) {
  log.debug("Entering tokenForScope(). " + scope);
  if (scopeTokens[scope]) {
    log.debug("Leaving tokenForScope(). Cached.");
    return scopeTokens[scope];
  }
  if (scope === "xacml:pep-audit") {
    scopeTokens[scope] = await pepAuditToken();
    log.debug("Leaving tokenForScope(). A remote PEP's.");
    return scopeTokens[scope];
  }
  const id = "closed-sets-" + scope.replace(/[^a-z0-9]+/gi, "-")
    .toLowerCase() + "-" + Date.now().toString(36);
  const secret = "closed-sets-" +
                 require("crypto").randomBytes(24).toString("base64url");
  const made = await postJson(API + "/applications/create", {
    identifier: id, kind: "oauth2-client", name: id, protocols: ["oauth2"],
    fields: { oauthClientId: [id], oauthAllowedScope: [scope],
              oauthClientSecret: secret,
              oauthTokenEndpointAuthMethod: "client_secret_post" } });
  assert.ok(made.status === HttpStatus.OK || made.status === HttpStatus.CREATED,
            "registering a client that declares " + scope + ": " +
            made.status + " " + made.text.slice(0, 300));
  if (NATIVE_ROLE_OF[scope]) {
    const member = await postJson(API + "/roles/add-member", {
      role: NATIVE_ROLE_OF[scope], kind: "application", member: id });
    assert.ok(member.status === HttpStatus.OK,
              "adding the client to " + NATIVE_ROLE_OF[scope] + ": " +
              member.status + " " + member.text.slice(0, 300));
  }
  const r = await call("POST", base + "/oauth2/token", {
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "client_credentials",
                                client_id: id, client_secret: secret,
                                scope: scope, resource: API }).toString()
  });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.access_token,
            "a " + scope + " token: " + r.status + " " +
            r.text.slice(0, 300));
  scopeTokens[scope] = r.body.access_token;
  log.debug("Leaving tokenForScope().");
  return scopeTokens[scope];
}

function errorsOf(r) {
  log.debug("Entering errorsOf().");
  const errors = (r.body && Array.isArray(r.body.errors)) ? r.body.errors : [];
  log.debug("Leaving errorsOf().");
  return errors.join(" ");
}

// Every enum a schema declares OUTSIDE an alternative — the rule
// `common/closed_sets.ts` collects by — as { path, values }, `*` for an
// array's items. An enum inside `anyOf`/`oneOf` is enforced by ajv in the
// terms of the alternative and is not probed here.
function enumsOf(schema, components, path, out, depth) {
  log.debug("Entering enumsOf().");
  if (!schema || typeof schema !== "object" || depth > 12) {
    log.debug("Leaving enumsOf().");
    return out;
  }
  if (typeof schema.$ref === "string") {
    const m = /^#\/components\/schemas\/(.+)$/.exec(schema.$ref);
    enumsOf(m && components[m[1]], components, path, out, depth + 1);
    log.debug("Leaving enumsOf().");
    return out;
  }
  // `x-refused-by-handler` marks an enum the document publishes and the
  // handler, not the validator, refuses (`mgmt-api/admin_api.ts`).
  if (Array.isArray(schema.enum) && path.length &&
      schema["x-refused-by-handler"] !== true) {
    out.push({ path: path.slice(), values: schema.enum.slice(),
               type: schema.type });
  }
  (schema.allOf || []).forEach(function (part) {
    enumsOf(part, components, path, out, depth + 1);
  });
  if (schema.items) {
    enumsOf(schema.items, components, path.concat("*"), out, depth + 1);
  }
  Object.keys(schema.properties || {}).forEach(function (name) {
    enumsOf(schema.properties[name], components, path.concat(name), out,
            depth + 1);
  });
  log.debug("Leaving enumsOf().");
  return out;
}

// A body holding `value` at `path`, `*` being a one-member array.
function bodyAt(path, value) {
  log.debug("Entering bodyAt().");
  let inner = value;
  for (let i = path.length - 1; i >= 0; i--) {
    if (path[i] === "*") {
      inner = [inner];
    } else {
      const o = {};
      o[path[i]] = inner;
      inner = o;
    }
  }
  log.debug("Leaving bodyAt().");
  return inner;
}

// How the refusal names a path: ajv's instance path with dots.
function spelt(path) {
  log.debug("Entering spelt().");
  log.debug("Leaving spelt().");
  return path.map(function (p) {
    return p === "*" ? "0" : p;
  }).join(".");
}

// A refusal naming the field and every value, in either of the two wordings
// a closed set is refused in: `common/closed_sets.ts`'s, which every door
// that validates against the document uses, and `config.js`'s TYPES check,
// which the two narrow doors whose body is a set of SETTINGS
// (`/saml-assertions`, `/token-lifetimes`) give — they own their body, so a
// setting's own rule is what refuses it there.
const SETTING_SENTENCE = /must be one of .+, got "/;

function refusalNames(said, field, values) {
  log.debug("Entering refusalNames().");
  const ours = SENTENCE.test(said) && said.indexOf('"' + field + '"') >= 0 &&
               namesEvery(said, values);
  const setting = SETTING_SENTENCE.test(said) && said.indexOf(field) >= 0 &&
                  values.every(function (v) {
                    return said.indexOf(String(v)) >= 0;
                  });
  log.debug("Leaving refusalNames().");
  return ours || setting;
}

function namesEvery(text, values) {
  log.debug("Entering namesEvery().");
  log.debug("Leaving namesEvery().");
  return values.every(function (v) {
    return text.indexOf(JSON.stringify(v)) >= 0;
  });
}

// A concrete path for a documented one: a path parameter is filled with a
// name nothing holds, which reaches the operation's checks without naming
// anything real.
function concrete(path) {
  log.debug("Entering concrete().");
  log.debug("Leaving concrete().");
  return path.replace(/\{[^}]+\}|:[A-Za-z_]+/g, "probe86");
}

// The `POST /admin…` pages an operation's description says it mirrors
// (`admin_api_spec.ts` writes "**Mirrors** `…` on the admin console.").
function mirroredPages(op) {
  log.debug("Entering mirroredPages().");
  const said = /\*\*Mirrors\*\* `([^`]*)`/.exec(String(op.description || ""));
  const pages = [];
  const re = /POST (\/admin(?:\/[^\s,]*)?)/g;
  let m;
  while (said && (m = re.exec(said[1])) !== null) {
    pages.push(m[1]);
  }
  log.debug("Leaving mirroredPages().");
  return pages;
}

async function theDocument() {
  log.debug("Entering theDocument().");
  const r = await call("GET", API + "/openapi.json");
  assert.strictEqual(r.status, HttpStatus.OK, "GET /admin-api/openapi.json: " +
                                    r.text.slice(0, 300));
  const ops = [];
  Object.keys(r.body.paths || {}).forEach(function (path) {
    Object.keys(r.body.paths[path]).forEach(function (method) {
      const op = r.body.paths[path][method];
      if (!op || typeof op !== "object" || !op.responses) {
        return;
      }
      ops.push({ path: path, method: method.toUpperCase(), op: op });
    });
  });
  log.debug("Leaving theDocument(). " + ops.length + " operation(s).");
  return { ops: ops,
           components: (r.body.components && r.body.components.schemas) ||
                       {} };
}

function requestSchemaOf(op) {
  log.debug("Entering requestSchemaOf().");
  const content = op.requestBody && op.requestBody.content;
  const json = content && (content["application/json"] ||
                           content[Object.keys(content)[0]]);
  log.debug("Leaving requestSchemaOf().");
  return (json && json.schema) || null;
}

// 1. The request body, both halves.
async function theBodies(doc) {
  log.debug("Entering theBodies().");
  log.info("=== 1. every enum in a request body ===");
  let probed = 0;
  let positives = 0;
  const openTop = [];
  for (const row of doc.ops) {
    if (row.method === "GET") {
      continue;
    }
    const schema = requestSchemaOf(row.op);
    const fields = enumsOf(schema, doc.components, [], [], 0);
    const own = fields.length ? ownScopeOf(row.op) : "";
    const token = own ? await tokenForScope(own) : "";
    for (const f of fields) {
      const url = base + concrete(row.path);
      const where = row.method + " " + row.path + " " + f.path.join(".");
      const bad = await postJson(url, bodyAt(f.path, OUTSIDE), token);
      const said = errorsOf(bad);
      check(where + " refuses a value outside its set", function () {
        assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, where + ": " +
                           bad.text.slice(0, 400));
        assert.ok(refusalNames(said, spelt(f.path), f.values),
                  where + ": the refusal should name the field and all " +
                  f.values.length + " values; it said " + said);
      });
      probed += 1;
      if (!schema || schema.additionalProperties !== false) {
        openTop.push(where);
        continue;
      }
      const body = bodyAt(f.path, f.values[0]);
      body[EXTRA] = true;
      const good = await postJson(url, body, token);
      const goodSaid = errorsOf(good);
      check(where + " accepts " + JSON.stringify(f.values[0]), function () {
        assert.strictEqual(good.status, HttpStatus.BAD_REQUEST, where +
                           ": the extra member " +
                           "should have been refused: " +
                           good.text.slice(0, 400));
        // Named in either wording: the validator quotes it, and the narrow
        // doors that own their body name it in a list of their own.
        assert.ok(goodSaid.indexOf(EXTRA) >= 0, where + ": " + goodSaid);
        assert.ok(!SENTENCE.test(goodSaid) &&
                  !SETTING_SENTENCE.test(goodSaid), where + ": a value from " +
                  "the set was refused as outside it: " + goodSaid);
      });
      positives += 1;
    }
  }
  check(probed + " body enums probed (floor " + MINIMUM_BODY_ENUMS + ")",
        function () {
          assert.ok(probed >= MINIMUM_BODY_ENUMS, "only " + probed +
                    " request-body enums were found in the document");
        });
  log.info("  " + probed + " body enums refused outside their set; " +
           positives + " accepted from it; " + openTop.length +
           " left out of the positive half (the top level takes any " +
           "member): " + openTop.join("; "));
  log.debug("Leaving theBodies().");
}

// 2. The query string.
async function theQueries(doc) {
  log.debug("Entering theQueries().");
  log.info("=== 2. every enum on a query parameter ===");
  let probed = 0;
  for (const row of doc.ops) {
    const params = (row.op.parameters || []).filter(function (p) {
      return p && p.in === "query" && p.schema &&
             p.schema["x-refused-by-handler"] !== true &&
             (Array.isArray(p.schema.enum) ||
              (p.schema.items && Array.isArray(p.schema.items.enum)));
    });
    for (const p of params) {
      const values = p.schema.enum || p.schema.items.enum;
      const url = base + concrete(row.path) + "?" + encodeURIComponent(p.name) +
                  "=" + encodeURIComponent(OUTSIDE);
      const where = row.method + " " + row.path + " ?" + p.name;
      const bad = row.method === "GET" ? await call("GET", url)
                                       : await postJson(url, {});
      const said = errorsOf(bad);
      check(where + " refuses a value outside its set", function () {
        assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, where + ": " +
                           bad.text.slice(0, 400));
        assert.ok(SENTENCE.test(said) &&
                  said.indexOf('"' + p.name + '"') >= 0 &&
                  namesEvery(said, values), where + ": " + said);
      });
      probed += 1;
      if (row.method !== "GET") {
        continue;
      }
      for (const v of values) {
        const good = await call("GET", base + concrete(row.path) + "?" +
                                encodeURIComponent(p.name) + "=" +
                                encodeURIComponent(String(v)));
        check(where + "=" + v + " is not refused as outside the set",
              function () {
                assert.ok(!(good.status === HttpStatus.BAD_REQUEST &&
                            SENTENCE.test(errorsOf(good))),
                          where + "=" + v + ": " + good.text.slice(0, 400));
              });
      }
    }
  }
  check(probed + " query enums probed (floor " + MINIMUM_QUERY_ENUMS + ")",
        function () {
          assert.ok(probed >= MINIMUM_QUERY_ENUMS, "only " + probed +
                    " query-parameter enums were found in the document");
        });
  log.info("  " + probed + " query enums refused outside their set.");
  log.debug("Leaving theQueries().");
}

// 3. The console.
async function theConsole(doc, consoleClient) {
  log.debug("Entering theConsole().");
  log.info("=== 3. every console control a closed set is declared for ===");
  let probed = 0;
  for (const row of doc.ops) {
    if (row.method === "GET") {
      continue;
    }
    // AN OPERATION THAT TAKES A SCOPE OF ITS OWN (#164's
    // `device:compliance`) is not one the console's token reaches; part 1
    // probes it with a client of that scope.
    if (ownScopeOf(row.op)) {
      continue;
    }
    const pages = mirroredPages(row.op);
    if (!pages.length) {
      continue;
    }
    const flat = enumsOf(requestSchemaOf(row.op), doc.components, [], [], 0)
      .filter(function (f) {
        return f.path.length === 1 ||
               (f.path.length === 2 && f.path[1] === "*");
      });
    const action = row.path.split("/").pop();
    for (const f of flat) {
      for (const page of pages) {
        // In the shape the console's runtime sends a list in (a field
        // shaped to the schema, `shapeFields()`): a list of one.
        const fields = { action: action };
        fields[f.path[0]] = f.path.length === 2 ? [OUTSIDE] : OUTSIDE;
        const r = await consoleClient.act(page, fields);
        const said = errorsOf({ body: r.json });
        const where = "POST " + page + " action=" + action + " " + f.path[0];
        check(where + " refuses a value outside its set", function () {
          assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, where + ": " +
                             r.text.slice(0, 400));
          assert.ok(refusalNames(said, spelt(f.path), f.values),
                    where + ": the refusal should name the field and all " +
                    f.values.length + " values; it said " + said);
        });
        probed += 1;
      }
    }
  }
  check(probed + " console controls probed (floor " + MINIMUM_CONSOLE_PROBES +
        ")", function () {
          assert.ok(probed >= MINIMUM_CONSOLE_PROBES, "only " + probed +
                    " console controls with a closed set were found");
        });
  log.info("  " + probed + " console form fields refused outside their set.");
  log.debug("Leaving theConsole().");
}

// Every setting row in a `GET /admin-api/config` reply, which groups them:
// `{ groups: [{ group, settings: [...] }] }` (config.js's snapshot()).
function settingsOf(body) {
  log.debug("Entering settingsOf().");
  const out = [];
  ((body && body.groups) || []).forEach(function (g) {
    (g.settings || []).forEach(function (row) {
      out.push(row);
    });
  });
  log.debug("Leaving settingsOf(). " + out.length + " row(s).");
  return out;
}

// 4. The settings.
async function theSettings(consoleClient) {
  log.debug("Entering theSettings().");
  log.info("=== 4. every runtime setting of type enum ===");
  const listed = await call("GET", API + "/config");
  assert.strictEqual(listed.status, HttpStatus.OK, listed.text.slice(0, 300));
  const all = settingsOf(listed.body);
  // An `enum` row, and a `csv` row whose entries are held to `csvValues`;
  // for the second the probe is a list with one entry outside the set,
  // beside one from it, so the refusal is about the entry and not the list.
  const rows = all.filter(function (s) {
    // `editable` is what the published row calls a setting a running service
    // takes a write of (config.js's describe(); there is no `runtime` there).
    return s && s.editable &&
           ((s.type === "enum" && Array.isArray(s.enumValues)) ||
            (s.type === "csv" && Array.isArray(s.csvValues) &&
             s.csvValues.length));
  });
  for (const s of rows) {
    const body = {};
    body[s.key] = s.type === "csv" ? s.csvValues[0] + "," + OUTSIDE : OUTSIDE;
    const r = await postJson(API + "/config/set-many", body);
    check("set-many refuses " + s.key + "=" + OUTSIDE, function () {
      assert.ok(r.status >= HttpStatus.BAD_REQUEST && r
        .status < HttpStatus.INTERNAL_SERVER_ERROR, s.key + ": " +
                r.text.slice(0, 300));
      assert.ok(r.text.indexOf(s.key) >= 0, s.key + ": the refusal should " +
                "name the setting: " + r.text.slice(0, 300));
    });
    const fields = { action: "set-many" };
    fields[s.key] = body[s.key];
    await consoleClient.act("/admin/config", fields);
  }
  const after = await call("GET", API + "/config");
  const again = settingsOf(after.body);
  check("no setting holds a value outside its set after both doors were " +
        "tried", function () {
          const held = again.filter(function (s) {
            return s && String(s.value).indexOf(OUTSIDE) >= 0;
          }).map(function (s) {
            return s.key;
          });
          assert.deepStrictEqual(held, [], "stored: " + held.join(", "));
        });
  check(rows.length + " closed-set settings probed (floor " +
        MINIMUM_ENUM_SETTINGS +
        ")", function () {
          assert.ok(rows.length >= MINIMUM_ENUM_SETTINGS, "only " +
                    rows.length + " runtime enum settings were listed");
        });
  log.info("  " + rows.length + " enum settings refused a value outside " +
           "their set.");
  log.debug("Leaving theSettings().");
}

async function main() {
  log.debug("Entering main().");
  const doc = await theDocument();
  await theBodies(doc);
  await theQueries(doc);
  const consoleClient = await signin.signInToTheConsole(base,
    "closed-sets-" + Date.now().toString(36), log,
    // The Security Administrator as well (#645): the policies page's saves
    // are its alone, and a refusal for the role is not the closed-set
    // refusal this job is about.
    { grant: ["write", "security"] });
  await theConsole(doc, consoleClient);
  await theSettings(consoleClient);
  log.info("sts_admin_closed_sets: " + checks + " check(s) passed.");
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error("sts_admin_closed_sets FAILED: " + ((e && e.stack) || e));
  process.exit(1);
});
