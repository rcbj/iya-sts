// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: scim_wire_kit.js
//
// ===========================================================================
// THE PLUMBING OF THE D12 SCIM JOBS (#444, phase 12) — A HELPER, NOT A JOB.
//
// A caller of one realm's /scim/v2 (Basic, another credential, or a TLS
// client certificate), what several jobs ask of an answer, and a SCIM 2.0
// service provider on the runner for the outbound client: HTTPS with a
// certificate made at run time, a token endpoint, every request recorded,
// and refusals a case scripts.
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const assert = require("assert");
const https = require("https");
const nodeCrypto = require("crypto");
const outboundCa = require("./outbound_test_ca.js");
const HttpStatus = require("../../common/http_status");
const log = require("bunyan").createLogger({ name: "scim_wire_kit",
  level: process.env.LOG_LEVEL || "info" });

const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
const ENTERPRISE =
  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const CUSTOM =
  "urn:ietf:params:scim:schemas:extension:iya-sts:2.0:CustomAttributes";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const BULK = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const SEARCH = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";
const LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
const TYPE = "application/scim+json";
const BASIC_USER = "pusher";
const OAUTH_CLIENT = "pusher-app";

function basic(username, password) {
  log.debug("Entering basic().");
  log.debug("Leaving basic().");
  return "Basic " + Buffer.from(username + ":" + password)
    .toString("base64");
}

// A caller of realm `id`'s /scim/v2: `call(method, path, json, headers)`.
function caller(K, id, authorization) {
  log.debug("Entering caller(). " + id);
  log.debug("Leaving caller().");
  return function (method, path, json, headers) {
    log.debug("Entering call(). " + method + " " + path);
    log.debug("Leaving call().");
    return K.send(K.rb(id) + "/scim/v2" + path, { method: method, json: json,
      headers: Object.assign({ "Content-Type": TYPE, Accept: TYPE },
        authorization ? { Authorization: authorization } : {},
        headers || {}) });
  };
}

// The same over a TLS client certificate `{ cert, key }`, which `fetch`
// cannot present.
function certificateCaller(K, id, tls) {
  log.debug("Entering certificateCaller(). " + id);
  log.debug("Leaving certificateCaller().");
  return function (method, path, json) {
    log.debug("Entering call(). " + method + " " + path);
    const body = json === undefined ? "" : JSON.stringify(json);
    const url = new URL(K.rb(id) + "/scim/v2" + path);
    const out = new Promise(function (resolve, reject) {
      const headers = { Accept: TYPE };
      if (body) {
        headers["Content-Type"] = TYPE;
        headers["Content-Length"] = Buffer.byteLength(body);
      }
      const req = https.request({ host: url.hostname, port: url.port || 443,
        path: url.pathname + url.search, method: method, headers: headers,
        cert: tls.cert, key: tls.key, agent: false }, function (res) {
        let text = "";
        res.on("data", function (c) {
          text += c;
        });
        res.on("end", function () {
          resolve({ status: res.statusCode, text: text, json: parsed(text) });
        });
      });
      req.on("error", reject);
      req.end(body);
    });
    log.debug("Leaving call().");
    return out;
  };
}

function parsed(text) {
  log.debug("Entering parsed().");
  let out = null;
  try {
    out = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in parsed(): " + ((e && e.message) || e));
    // Not JSON; the caller reads `text`.
    out = null;
  }
  log.debug("Leaving parsed().");
  return out;
}

// A person made for a job, and what they may do on the console, if anything.
async function admin(K, id, username, role) {
  log.debug("Entering admin(). " + username);
  await K.ok(K.rb(id) + "/admin-api/users/create",
             { username: username, invent: false }, "created " + username);
  if (role) {
    await K.ok(K.rb(id) + "/admin-api/rbac/grant",
               { username: username, role: role },
               "made " + username + " hold " + role);
  }
  log.debug("Leaving admin().");
}

function made(r, what) {
  log.debug("Entering made().");
  assert.strictEqual(r.status, HttpStatus.CREATED, (what || "created") +
                     ": " + r.status + " " + String(r.text).slice(0, 400));
  log.debug("Leaving made().");
  return r.json;
}

function refused(r, status, scimType) {
  log.debug("Entering refused().");
  const shown = r.status + " " + String(r.text).slice(0, 400);
  assert.strictEqual(r.status, status, shown);
  assert.ok(r.json && r.json.schemas && r.json.schemas.indexOf(ERROR) >= 0,
            "not an RFC 7644 section 3.12 Error: " + shown);
  if (scimType) {
    assert.strictEqual(r.json.scimType, scimType, shown);
  }
  log.debug("Leaving refused().");
}

function named(list, name) {
  log.debug("Entering named(). " + name);
  log.debug("Leaving named().");
  return (list || []).filter(function (one) {
    return one.name === name;
  })[0];
}

// ---------------------------------------------------------------------------
// THE SERVICE PROVIDER.
// ---------------------------------------------------------------------------
function freshState() {
  log.debug("Entering freshState().");
  log.debug("Leaving freshState().");
  return {
    users: {}, groups: {}, requests: [], seq: 0, patch: true,
    auth: "basic",
    // Refusals to answer next, each once: { method, path, query, status,
    // headers, scimType }.
    fail: [],
    tokens: {}, tokenRequests: [], spoilTokens: false, peer: null,
    // An unfiltered list asked for more than this a page is 400 tooMany.
    tooManyAbove: 0, omitTotal: false,
    // The User type's required schemaExtensions.
    required: [],
    // The CustomAttributes members /Schemas defines; null: not offered.
    customMembers: null,
    // /Schemas/{id} is 404, and only the list answers.
    schemaByIdMissing: false
  };
}

function matches(resource, filter) {
  log.debug("Entering matches().");
  const present = /^(\w+) pr$/.exec(filter);
  const equal = /^(\w+) eq (".*")$/.exec(filter);
  let out = false;
  if (present) {
    out = !!resource.body[present[1]];
  } else if (equal) {
    out = String(resource.body[equal[1]] || "") === JSON.parse(equal[2]);
  }
  log.debug("Leaving matches().");
  return out;
}

function applyPatch(resource, operations) {
  log.debug("Entering applyPatch().");
  operations.forEach(function (op) {
    const body = resource.body;
    if (op.path === "active" || op.path === "displayName") {
      body[op.path] = op.value;
    } else if (op.path === "members" && op.op === "add") {
      body.members = (body.members || []).concat(op.value);
    } else if (/^members\[value eq /.test(op.path) && op.op === "remove") {
      const gone = JSON.parse(/eq (".*")\]$/.exec(op.path)[1]);
      body.members = (body.members || []).filter(function (one) {
        return one.value !== gone;
      });
    }
  });
  log.debug("Leaving applyPatch().");
}

// `K` names the host the service dials the runner at.
async function provider(K, o) {
  log.debug("Entering provider().");
  const opts = o || {};
  const password = nodeCrypto.randomBytes(12).toString("hex");
  const secret = nodeCrypto.randomBytes(12).toString("hex");
  const sp = { state: freshState() };

  function send(res, status, body, headers) {
    log.debug("Entering send(). " + status);
    res.writeHead(status, Object.assign({ "Content-Type": TYPE },
                                        headers || {}));
    res.end(body === undefined ? "" : JSON.stringify(body));
    log.debug("Leaving send().");
  }

  function fail(res, status, scimType, detail, headers) {
    log.debug("Entering fail(). " + status);
    send(res, status, { schemas: [ERROR], status: String(status),
                        scimType: scimType, detail: detail || "scripted" },
         headers);
    log.debug("Leaving fail().");
  }

  function version(one) {
    log.debug("Entering version().");
    log.debug("Leaving version().");
    return 'W/"' + one.v + '"';
  }

  function whole(one, type) {
    log.debug("Entering whole().");
    log.debug("Leaving whole().");
    return Object.assign({}, one.body, { id: one.id,
      meta: { resourceType: type, version: version(one) } });
  }

  function authorized(req) {
    log.debug("Entering authorized().");
    const s = sp.state;
    const sent = String(req.headers.authorization || "");
    let out = false;
    s.peer = req.socket.getPeerCertificate();
    if (s.auth === "certificate") {
      out = req.client.authorized === true;
    } else if (s.auth === "bearer") {
      out = s.tokens[sent.replace(/^Bearer /, "")] === true &&
        !s.spoilTokens;
      s.spoilTokens = false;
    } else {
      out = sent === basic(BASIC_USER, password);
    }
    log.debug("Leaving authorized(). " + out);
    return out;
  }

  function discovery(res, parts) {
    log.debug("Entering discovery(). " + parts[0]);
    const s = sp.state;
    const definition = { id: CUSTOM, name: "CustomAttributes",
      attributes: (s.customMembers || []).map(function (one) {
        return Object.assign({ multiValued: false,
                               mutability: "readWrite" }, one);
      }) };
    if (parts[0] === "ServiceProviderConfig") {
      send(res, HttpStatus.OK, { schemas: [
        "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        patch: { supported: s.patch }, bulk: { supported: false },
        filter: { supported: true, maxResults: 50 },
        changePassword: { supported: false }, sort: { supported: false },
        etag: { supported: true },
        authenticationSchemes: [{ type: "httpbasic", name: "Basic" }] });
    } else if (parts[0] === "ResourceTypes") {
      const extensions = s.required.map(function (schema) {
        return { schema: schema, required: true };
      }).concat(s.customMembers ? [{ schema: CUSTOM, required: false }] : []);
      send(res, HttpStatus.OK, { schemas: [LIST], totalResults: 2,
        Resources: [
          { id: "User", name: "User", endpoint: "/Users", schema: USER,
            schemaExtensions: extensions },
          { id: "Group", name: "Group", endpoint: "/Groups", schema: GROUP,
            schemaExtensions: [] }] });
    } else if (!parts[1]) {
      const list = s.customMembers ? [definition] : [];
      send(res, HttpStatus.OK, { schemas: [LIST], totalResults: list.length,
                                 Resources: list });
    } else if (decodeURIComponent(parts[1]) === CUSTOM && s.customMembers &&
               !s.schemaByIdMissing) {
      send(res, HttpStatus.OK, definition);
    } else {
      fail(res, HttpStatus.NOT_FOUND, undefined, "no such schema");
    }
    log.debug("Leaving discovery().");
  }

  function list(res, url, store, type) {
    log.debug("Entering list().");
    const s = sp.state;
    const filter = url.searchParams.get("filter");
    const start = Number(url.searchParams.get("startIndex") || 1);
    const count = Number(url.searchParams.get("count") || 100);
    if (s.tooManyAbove && !filter && count > s.tooManyAbove) {
      fail(res, HttpStatus.BAD_REQUEST, "tooMany", "ask for fewer");
      log.debug("Leaving list(). Too many.");
      return;
    }
    const all = Object.keys(store).map(function (k) {
      return store[k];
    }).filter(function (one) {
      return !filter || matches(one, filter);
    });
    const page = all.slice(start - 1, start - 1 + count);
    const answer = { schemas: [LIST], startIndex: start,
      itemsPerPage: page.length, Resources: page.map(function (one) {
        return whole(one, type);
      }) };
    if (!s.omitTotal) {
      answer.totalResults = all.length;
    }
    send(res, HttpStatus.OK, answer);
    log.debug("Leaving list().");
  }

  function create(res, body, store, type) {
    log.debug("Entering create().");
    const s = sp.state;
    const key = type === "User" ? "userName" : "displayName";
    const clash = Object.keys(store).some(function (k) {
      return store[k].body[key] === body[key];
    });
    if (clash) {
      fail(res, HttpStatus.CONFLICT, "uniqueness", "exists");
    } else {
      s.seq += 1;
      const one = { id: "sp-" + s.seq, v: 1, body: body };
      store[one.id] = one;
      send(res, HttpStatus.CREATED, whole(one, type),
           { ETag: version(one) });
    }
    log.debug("Leaving create().");
  }

  function change(req, res, body, store, type, id) {
    log.debug("Entering change(). " + req.method);
    const one = store[id];
    const match = req.headers["if-match"];
    if (!one) {
      fail(res, HttpStatus.NOT_FOUND, undefined, "no such resource");
    } else if (match && match !== version(one)) {
      fail(res, HttpStatus.PRECONDITION_FAILED, undefined, "stale");
    } else if (req.method === "DELETE") {
      delete store[id];
      send(res, HttpStatus.NO_CONTENT);
    } else if (req.method === "PATCH" && !sp.state.patch) {
      fail(res, HttpStatus.NOT_IMPLEMENTED, undefined, "no PATCH");
    } else {
      if (req.method === "PUT") {
        one.body = body;
        one.v += 1;
      } else if (req.method === "PATCH") {
        applyPatch(one, body.Operations || []);
        one.v += 1;
      }
      send(res, HttpStatus.OK, whole(one, type), { ETag: version(one) });
    }
    log.debug("Leaving change().");
  }

  function scim(req, res, raw) {
    log.debug("Entering scim(). " + req.method + " " + req.url);
    const s = sp.state;
    const url = new URL(req.url, "https://localhost");
    const parts = url.pathname.replace(/^\/scim\/v2/, "").split("/")
      .filter(Boolean);
    const body = raw ? JSON.parse(raw) : null;
    s.requests.push({ method: req.method, path: url.pathname + url.search,
                      body: body, headers: req.headers, at: Date.now() });
    const at = s.fail.findIndex(function (one) {
      return one.method === req.method && url.pathname.includes(one.path) &&
        (!one.query || url.search.includes(one.query));
    });
    const type = { Users: "User", Groups: "Group" }[parts[0]];
    const store = type === "User" ? s.users : s.groups;
    if (!authorized(req)) {
      fail(res, HttpStatus.UNAUTHORIZED, undefined, "not authenticated");
    } else if (at >= 0) {
      const scripted = s.fail.splice(at, 1)[0];
      fail(res, scripted.status, scripted.scimType, "scripted",
           scripted.headers);
    } else if (["ServiceProviderConfig", "ResourceTypes", "Schemas"]
      .indexOf(parts[0]) >= 0) {
      discovery(res, parts);
    } else if (!type) {
      fail(res, HttpStatus.NOT_FOUND, undefined, "no such endpoint");
    } else if (!parts[1] && req.method === "GET") {
      list(res, url, store, type);
    } else if (!parts[1] && req.method === "POST") {
      create(res, body, store, type);
    } else {
      change(req, res, body, store, type, parts[1]);
    }
    log.debug("Leaving scim().");
  }

  function token(req, res, raw) {
    log.debug("Entering token().");
    const s = sp.state;
    const form = new URLSearchParams(raw);
    const sent = String(req.headers.authorization || "");
    const pair = /^Basic /.test(sent)
      ? Buffer.from(sent.slice(6), "base64").toString("utf8").split(":")
        .map(decodeURIComponent)
      : [form.get("client_id"), form.get("client_secret")];
    s.tokenRequests.push({ how: /^Basic /.test(sent) ? "client_secret_basic"
      : "client_secret_post", grant: form.get("grant_type"),
      scope: form.get("scope") });
    const ok = pair[0] === OAUTH_CLIENT && pair[1] === secret &&
      form.get("grant_type") === "client_credentials";
    const minted = "tok-" + nodeCrypto.randomBytes(8).toString("hex");
    if (ok) {
      s.tokens[minted] = true;
    }
    send(res, ok ? HttpStatus.OK : HttpStatus.UNAUTHORIZED,
         ok ? { access_token: minted, token_type: "Bearer",
                expires_in: 3600 } : { error: "invalid_client" },
         { "Content-Type": "application/json" });
    log.debug("Leaving token().");
  }

  const ca = await outboundCa.makeCa();
  const leaf = await outboundCa.listenerCertificate(ca, K.HOST);
  const options = { key: leaf.key, cert: leaf.cert };
  if (opts.clientCa) {
    options.ca = [opts.clientCa === "own" ? ca.certPem : opts.clientCa];
    options.requestCert = true;
    options.rejectUnauthorized = false;
  }
  const server = https.createServer(options, function (req, res) {
    let raw = "";
    req.on("data", function (c) {
      raw += c;
    });
    req.on("end", function () {
      try {
        if (req.url === "/token") {
          token(req, res, raw);
        } else {
          scim(req, res, raw);
        }
      } catch (e) {
        log.debug("Caught in provider(): " + ((e && e.message) || e));
        // What this file cannot answer fails the case that waits for it.
        log.error("the service provider failed: " + (e.stack || e));
        res.writeHead(HttpStatus.INTERNAL_SERVER_ERROR);
        res.end();
      }
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  const origin = "https://" + K.HOST + ":" + server.address().port;
  log.debug("Leaving provider(). " + origin);
  return Object.assign(sp, {
    origin: origin, base: origin + "/scim/v2", ca: ca.certPem,
    password: password, secret: secret,
    // A client certificate of this provider's own CA.
    clientCertificate: function (name) {
      log.debug("Entering clientCertificate(). " + name);
      log.debug("Leaving clientCertificate().");
      return outboundCa.listenerCertificate(ca, name);
    },
    fresh: function () {
      log.debug("Entering fresh().");
      sp.state = freshState();
      log.debug("Leaving fresh().");
      return sp.state;
    },
    user: function (userName) {
      log.debug("Entering user(). " + userName);
      log.debug("Leaving user().");
      return find(sp.state.users, "userName", userName);
    },
    group: function (displayName) {
      log.debug("Entering group(). " + displayName);
      log.debug("Leaving group().");
      return find(sp.state.groups, "displayName", displayName);
    },
    sent: function (method, part) {
      log.debug("Entering sent(). " + method + " " + part);
      log.debug("Leaving sent().");
      return sp.state.requests.filter(function (one) {
        return one.method === method && one.path.includes(part);
      });
    },
    // close() alone waits for the socket the client keeps open.
    close: function () {
      log.debug("Entering close().");
      server.close();
      server.closeAllConnections();
      log.debug("Leaving close().");
    }
  });
}

function find(store, member, value) {
  log.debug("Entering find(). " + member);
  log.debug("Leaving find().");
  return Object.keys(store).map(function (k) {
    return store[k];
  }).filter(function (one) {
    return one.body[member] === value;
  })[0] || null;
}

module.exports = { USER: USER, GROUP: GROUP, ENTERPRISE: ENTERPRISE,
                   CUSTOM: CUSTOM, PATCH: PATCH, BULK: BULK, SEARCH: SEARCH,
                   BASIC_USER: BASIC_USER, OAUTH_CLIENT: OAUTH_CLIENT,
                   basic: basic, caller: caller,
                   certificateCaller: certificateCaller, admin: admin,
                   made: made, refused: refused, named: named,
                   provider: provider };
