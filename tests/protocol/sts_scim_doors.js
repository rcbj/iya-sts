// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_scim_doors.js
//
// ===========================================================================
// WHO /scim/v2 ANSWERS, AND WHAT EACH MAY DO (#444, D12, phase 12).
//
// The checks of `tests/scim_auth_discovery.js`,
// `tests/scim_application_certificate.js`,
// `tests/scim_protect_administrators.js`, the SCIM part of
// `tests/ssf_spiffe_scim_hardening.js` and the counters of
// `tests/scim_monitor.js`, over the wire:
//
//   A. scim.authDiscovery off and on, in development and in product: who
//      reads the discovery endpoints, and one challenge per scheme;
//   D. Digest: offered in development only, MD5 only under scim.digestMd5;
//   H. a HOBA key, registered, signed with, and held to its owner;
//   T. an application's TLS client certificate, held to the scopes the
//      application declares; another realm's, and a revoked one;
//   P. an administrator and a role's group are not written over SCIM, and
//      the last Security Administrator stays;
//   M. the realm's SCIM counters.
//
// NOT CARRIED: the recorder's own edges (a detail that throws, the size of
// its ring), which nothing outside can cause.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const kit = require("./oauth_wire_kit.js");
const scimKit = require("./scim_wire_kit.js");
const HttpStatus = require("../../common/http_status");

const K = kit.kit("sts_scim_doors");
const log = K.log;
const USER = scimKit.USER;
const GROUP = scimKit.GROUP;
const PATCH = scimKit.PATCH;
const DISCOVERY = ["/ServiceProviderConfig", "/ResourceTypes", "/Schemas"];
const PASSWORD = "Sd-Pass-2026-!" + K.rand(4);
const FLOOR = 34;

// The auth-schemes of an answer's challenges, sorted: a Digest challenge
// carries a fresh nonce, so two answers differ in everything but these.
function challenged(r) {
  log.debug("Entering challenged().");
  const found = String(r.headers.get("www-authenticate") || "")
    .match(/(^|, )(Bearer|Basic|Digest|HOBA|DPoP)(?= )/g) || [];
  log.debug("Leaving challenged().");
  return found.map(function (one) {
    return one.replace(/^, /, "").toLowerCase();
  }).filter(function (one, i, all) {
    return all.indexOf(one) === i;
  }).sort();
}

function schemeNames(r) {
  log.debug("Entering schemeNames().");
  log.debug("Leaving schemeNames().");
  return ((r.json && r.json.authenticationSchemes) || []).map(
    function (one) {
      return one.name;
    }).sort();
}

async function accepted(id) {
  log.debug("Entering accepted().");
  const r = await K.send(K.rb(id) + "/admin-api/scim");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  const auth = r.json.authentication || r.json.auth;
  log.debug("Leaving accepted().");
  return { rows: auth.schemes, policy: auth.policy || [],
           names: auth.schemes.filter(function (one) {
             return one.enabled;
           }).map(function (one) {
             return one.name;
           }).sort() };
}

async function discovery(id, mode, credential) {
  log.debug("Entering discovery(). " + mode);
  const nobody = scimKit.caller(K, id, "");
  const known = scimKit.caller(K, id, credential);
  const control = await nobody("GET", "/Users");
  const open = [];
  for (const path of DISCOVERY) {
    open.push(await nobody("GET", path));
  }
  const offered = await accepted(id);
  K.check("A1. " + mode + ", off: discovery answers a request with no " +
          "credential, and /Users refuses it with challenges", function () {
    assert.strictEqual(control.status, HttpStatus.UNAUTHORIZED);
    assert.ok(challenged(control).length > 0);
    open.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      assert.strictEqual(r.headers.get("www-authenticate"), null);
    });
  });
  K.check("A2. " + mode + ": authenticationSchemes names exactly the " +
          "schemes the realm accepts", function () {
    assert.ok(offered.names.length > 0);
    assert.deepStrictEqual(schemeNames(open[0]), offered.names);
  });
  await K.set(id, "scim.authDiscovery", true);
  const closed = [];
  for (const path of DISCOVERY) {
    closed.push(await K.coded(id, "STS-SCIM-0058", function () {
      return nobody("GET", path);
    }));
  }
  const read = await known("GET", "/ServiceProviderConfig");
  await K.unset(id, "scim.authDiscovery");
  K.check("A3. " + mode + ", on: each refuses a request with no " +
          "credential, with the challenges /Users sends", function () {
    closed.forEach(function (one) {
      scimKit.refused(one.answer, HttpStatus.UNAUTHORIZED);
      assert.strictEqual(one.rose, 1);
      assert.deepStrictEqual(challenged(one.answer), challenged(control));
    });
  });
  K.check("A4. " + mode + ", on: with a credential the document is the " +
          "same", function () {
    assert.strictEqual(read.status, HttpStatus.OK, K.shown(read));
    assert.deepStrictEqual(schemeNames(read), schemeNames(open[0]));
  });
  log.debug("Leaving discovery().");
}

async function digest(dev, product) {
  log.debug("Entering digest().");
  const plain = await scimKit.caller(K, dev, "")("GET", "/Users");
  await K.set(dev, "scim.digestMd5", true);
  const md5 = await scimKit.caller(K, dev, "")("GET", "/Users");
  await K.unset(dev, "scim.digestMd5");
  K.check("D1. development offers Digest, and MD5 only under " +
          "scim.digestMd5", function () {
    const first = String(plain.headers.get("www-authenticate"));
    assert.match(first, /Digest /);
    assert.doesNotMatch(first, /algorithm="?MD5\b/i);
    assert.match(String(md5.headers.get("www-authenticate")),
                 /algorithm="?MD5\b/i);
  });
  const none = await scimKit.caller(K, product, "")("GET", "/Users");
  const attempt = await scimKit.caller(K, product, 'Digest username="a", ' +
    'nonce="n", response="r", uri="/scim/v2/Users"')("GET", "/Users");
  const row = (await accepted(product)).rows.filter(function (one) {
    return one.id === "digest";
  })[0];
  K.check("D2. product offers no Digest, and refuses a Digest credential",
  function () {
    assert.strictEqual(challenged(none).indexOf("digest"), -1);
    assert.ok(!row || row.enabled === false, JSON.stringify(row));
    scimKit.refused(attempt, HttpStatus.UNAUTHORIZED);
  });
  log.debug("Leaving digest().");
}

function register(id, form, browser) {
  log.debug("Entering register().");
  const url = K.rb(id) + "/.well-known/hoba/register";
  log.debug("Leaving register().");
  return browser ? browser.go(url, { form: form })
    : K.send(url, { form: form });
}

// RFC 7486 section 5: each field behind its length and a colon.
function signedHoba(key, kid, challenge, realm) {
  log.debug("Entering signedHoba().");
  const nonce = nodeCrypto.randomBytes(12).toString("base64url");
  const url = new URL(K.base);
  const origin = url.protocol + "//" + url.hostname + ":" +
    (url.port || "443");
  const tbs = [nonce, "0", origin, realm, kid, challenge].map(
    function (one) {
      return Buffer.byteLength(one) + ":" + one;
    }).join("");
  const sig = nodeCrypto.sign("sha256", Buffer.from(tbs), key)
    .toString("base64url");
  log.debug("Leaving signedHoba().");
  return 'HOBA result="' + [kid, challenge, nonce, sig].join(".") + '"';
}

async function hoba(dev, product) {
  log.debug("Entering hoba().");
  const pair = nodeCrypto.generateKeyPairSync("rsa",
                                              { modulusLength: 2048 });
  const pub = pair.publicKey.export({ type: "spki", format: "pem" });
  const ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" })
    .publicKey.export({ type: "spki", format: "pem" });
  const kid = "sd-kid-" + K.rand(4);
  const made = await register(dev, { pub: pub, username: "sd-hoba",
                                     kid: kid });
  const clash = await K.coded(dev, "STS-SCIM-0071", function () {
    return register(dev, { pub: pub, username: "sd-hoba-other", kid: kid });
  });
  K.check("H1. development registers a key openly, and one id is one " +
          "account's", function () {
    assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
    assert.strictEqual(clash.answer.status, HttpStatus.CONFLICT);
    assert.strictEqual(clash.rose, 1);
  });
  const bad = [["STS-SCIM-0064", { username: "sd-hoba" }],
    ["STS-SCIM-0065", { username: "sd-hoba", pub: "not a key" }],
    ["STS-SCIM-0066", { username: "sd-hoba", pub: ec }],
    ["STS-SCIM-0067", { username: "sd-hoba", pub: pub, kid: "a.b" }],
    ["STS-SCIM-0068", { pub: pub }]];
  const answers = [];
  for (const one of bad) {
    answers.push(await K.coded(dev, one[0], function () {
      return register(dev, one[1]);
    }));
  }
  K.check("H2. no key, no readable key, no RSA key, a kid with a full " +
          "stop and no name are each refused", function () {
    answers.forEach(function (one, i) {
      assert.strictEqual(one.answer.status, HttpStatus.BAD_REQUEST,
                         bad[i][0] + " " + K.shown(one.answer));
      assert.strictEqual(one.rose, 1, bad[i][0]);
    });
  });
  const asked = await scimKit.caller(K, dev, "")("GET", "/Users");
  const header = String(asked.headers.get("www-authenticate"));
  const part = header.slice(header.indexOf("HOBA "));
  const challenge = /challenge="([^"]*)"/.exec(part)[1];
  const realm = (/realm="([^"]*)"/.exec(part) || ["", ""])[1];
  const credential = signedHoba(pair.privateKey, kid, challenge, realm);
  const other = nodeCrypto.generateKeyPairSync("rsa",
    { modulusLength: 2048 }).privateKey;
  const good = await scimKit.caller(K, dev, credential)("GET", "/Users");
  const again = await scimKit.caller(K, dev, credential)("GET", "/Users");
  const wrong = await scimKit.caller(K, dev, signedHoba(other, kid,
    challenge, realm))("GET", "/Users");
  K.check("H3. a signature with the key is a credential, once, and one " +
          "with another key is not", function () {
    assert.strictEqual(good.status, HttpStatus.OK, K.shown(good));
    assert.strictEqual(again.status, HttpStatus.UNAUTHORIZED,
                       K.shown(again));
    assert.strictEqual(wrong.status, HttpStatus.UNAUTHORIZED,
                       K.shown(wrong));
  });
  const owner = "sd-owner";
  await K.person(product, owner, PASSWORD);
  const taken = await K.coded(product, "STS-SCIM-0069", function () {
    return register(product, { pub: pub, username: owner });
  });
  const nobody = await K.coded(product, "STS-SCIM-0070", function () {
    return register(product, { pub: pub, username: "sd-not-made" });
  });
  await K.app(product, "sd-web", { oauthClientId: ["sd-web"],
    oauthClientSecret: "sd-secret-" + K.rand(16) + "-0123456789abcdef",
    oauthRedirectUri: ["https://rp.sd.example/cb"],
    oauthGrantType: ["authorization_code"], oauthAllowedScope: ["openid"] });
  const b = K.browser();
  const pkce = K.pkce();
  await K.signIn(product, b, await b.go(K.rb(product) +
    "/oauth2/authorize?" + new URLSearchParams({ client_id: "sd-web",
      response_type: "code", redirect_uri: "https://rp.sd.example/cb",
      scope: "openid", state: "s-" + K.rand(4), nonce: "n-" + K.rand(4),
      code_challenge: pkce.challenge, code_challenge_method: "S256" })),
                 owner, PASSWORD);
  const own = await register(product, { pub: pub, username: owner,
                                        kid: "sd-own-" + K.rand(4) }, b);
  K.check("H4. in product a key is added only by the account's owner, " +
          "signed in, and never makes an account", function () {
    assert.strictEqual(taken.answer.status, HttpStatus.FORBIDDEN);
    assert.strictEqual(taken.rose, 1);
    assert.strictEqual(nobody.answer.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(nobody.rose, 1);
    assert.strictEqual(own.status, HttpStatus.CREATED, K.shown(own));
  });
  log.debug("Leaving hoba().");
}

// `holder` is `{ application }` or `{ user }`.
async function certificate(id, holder) {
  log.debug("Entering certificate(). " + JSON.stringify(holder));
  const password = nodeCrypto.randomBytes(18).toString("base64url");
  const r = await K.ok(K.rb(id) + "/admin-api/" +
    (holder.user ? "users" : "applications") +
    "/issue-tls-client-certificate",
    Object.assign({ password: password, keyAlg: "ec-p256", label: "scim" },
                  holder), "issued a TLS client certificate");
  const key = nodeCrypto.createPrivateKey({ key: r.files.key.text,
    format: "pem", passphrase: password })
    .export({ format: "pem", type: "pkcs8" });
  const pem = r.certificate.certificatePem;
  log.debug("Leaving certificate().");
  return { key: String(key),
           cert: [pem].concat(r.certificate.chainPem || []).join("\n"),
           serial: r.certificate.serialHex ||
             new nodeCrypto.X509Certificate(pem).serialNumber.toLowerCase()
         };
}

async function applications(dev, product) {
  log.debug("Entering applications().");
  const both = ["scim:read", "scim:write"];
  const declared = { sdrw: both, sdro: ["scim:read"], sdnone: [],
                     sdrev: both };
  const tls = {};
  for (const app of Object.keys(declared)) {
    const fields = { oauthClientId: [app] };
    if (declared[app].length) {
      fields.oauthAllowedScope = declared[app];
    }
    await K.app(dev, app, fields);
    tls[app] = await certificate(dev, { application: app });
  }
  let serial = 0;
  const read = function (held) {
    log.debug("Entering read().");
    log.debug("Leaving read().");
    return scimKit.certificateCaller(K, dev, held)("GET",
      "/Users?count=1&attributes=id");
  };
  const write = function (held) {
    log.debug("Entering write().");
    serial += 1;
    log.debug("Leaving write().");
    return scimKit.certificateCaller(K, dev, held)("POST", "/Users",
      { schemas: [USER], userName: "sdmade" + serial });
  };
  const denied = function (one) {
    log.debug("Entering denied().");
    scimKit.refused(one.answer, HttpStatus.FORBIDDEN);
    assert.strictEqual(one.rose, 1);
    log.debug("Leaving denied().");
  };
  const read1 = await read(tls.sdrw);
  const write1 = await write(tls.sdrw);
  K.check("T1. an application that declares both scopes reads and writes",
  function () {
    assert.strictEqual(read1.status, HttpStatus.OK, read1.text);
    assert.strictEqual(write1.status, HttpStatus.CREATED, write1.text);
  });
  const read2 = await read(tls.sdro);
  const write2 = await K.coded(dev, "STS-SCIM-0083", function () {
    return write(tls.sdro);
  });
  const read3 = await K.coded(dev, "STS-SCIM-0083", function () {
    return read(tls.sdnone);
  });
  K.check("T2. one that declares scim:read reads and does not write, and " +
          "one that declares neither does neither", function () {
    assert.strictEqual(read2.status, HttpStatus.OK, read2.text);
    denied(write2);
    assert.match(write2.answer.json.detail, /scim:write/);
    denied(read3);
  });
  await K.ok(K.rb(dev) + "/admin-api/applications/remove",
             { application: "sdrw", attribute: "oauthAllowedScope",
               value: "scim:write" }, "withdrew scim:write from sdrw");
  const write4 = await K.coded(dev, "STS-SCIM-0083", function () {
    return write(tls.sdrw);
  });
  const read4 = await read(tls.sdrw);
  K.check("T3. a scope withdrawn is withdrawn at once", function () {
    denied(write4);
    assert.strictEqual(read4.status, HttpStatus.OK, read4.text);
  });
  await K.app(product, "sdrw", { oauthClientId: ["sdrw"],
                                 oauthAllowedScope: both });
  const foreign = await read(await certificate(product,
                                               { application: "sdrw" }));
  const before = await read(tls.sdrev);
  await K.ok(K.rb(dev) +
    "/admin-api/applications/revoke-tls-client-certificate",
    { application: "sdrev", serialHex: tls.sdrev.serial,
      reason: "keyCompromise" }, "revoked sdrev's certificate");
  const after = await read(tls.sdrev);
  const without = await read({});
  K.check("T4. another realm's certificate, a revoked one and none are no " +
          "credential", function () {
    assert.strictEqual(foreign.status, HttpStatus.UNAUTHORIZED,
                       foreign.text);
    assert.strictEqual(before.status, HttpStatus.OK, before.text);
    assert.strictEqual(after.status, HttpStatus.UNAUTHORIZED, after.text);
    assert.strictEqual(without.status, HttpStatus.UNAUTHORIZED);
  });
  await scimKit.admin(K, dev, "sdperson");
  const person = await certificate(dev, { user: "sdperson" });
  const read5 = await read(person);
  const write5 = await write(person);
  K.check("T5. a person's certificate reads and writes, with nothing " +
          "declared anywhere", function () {
    assert.strictEqual(read5.status, HttpStatus.OK, read5.text);
    assert.strictEqual(write5.status, HttpStatus.CREATED, write5.text);
  });
  const offered = await accepted(dev);
  const config = await scimKit.caller(K, dev, "")("GET",
    "/ServiceProviderConfig");
  K.check("T6. the scheme's description says an application is held to " +
          "what it declares, and names no code", function () {
    const row = offered.rows.filter(function (one) {
      return one.id === "clientcert";
    })[0];
    const published = config.json.authenticationSchemes.filter(
      function (one) {
        return one.type === "tlsclientauth";
      })[0];
    assert.strictEqual(row.applicationScoped, true);
    assert.strictEqual(row.scoped, false);
    [row, published].forEach(function (one) {
      assert.match(one.description, /oauthAllowedScope/);
      assert.doesNotMatch(one.description, /STS-[A-Z]+-\d{4}/);
    });
    assert.ok(offered.policy.some(function (one) {
      return /CERTIFICATE IS HELD TO ITS DECLARED SCOPES/.test(one);
    }));
  });
  log.debug("Leaving applications().");
}

function member(op, id) {
  log.debug("Entering member().");
  log.debug("Leaving member().");
  return { schemas: [PATCH], Operations: [op === "add"
    ? { op: "add", path: "members", value: [{ value: id }] }
    : { op: "remove", path: 'members[value eq "' + id + '"]' }] };
}

async function administrators(R) {
  log.debug("Entering administrators().");
  await scimKit.admin(K, R, "spa-client", "write");
  await scimKit.admin(K, R, "spa-admin", "write");
  await scimKit.admin(K, R, "spa-plain");
  await scimKit.admin(K, R, "spa-security", "security");
  const scim = scimKit.caller(K, R, scimKit.basic("spa-client", "any"));
  const settings = [];
  (function walk(x) {
    if (x && typeof x === "object") {
      if (typeof x.key === "string" && "value" in x) {
        settings.push(x);
      }
      Object.keys(x).forEach(function (k) {
        walk(x[k]);
      });
    }
  })((await K.send(K.rb(R) + "/admin-api/config")).json);
  const valueOf = function (key) {
    log.debug("Entering valueOf(). " + key);
    log.debug("Leaving valueOf().");
    return String(settings.filter(function (one) {
      return one.key === key;
    })[0].value);
  };
  const cn = { write: valueOf("admin.writeGroup"),
               pep: valueOf("roles.remotePepGroup"),
               security: valueOf("admin.securityGroup") };
  const idOf = async function (type, attribute, value) {
    log.debug("Entering idOf(). " + value);
    const r = await scim("GET", "/" + type + "?filter=" +
      encodeURIComponent(attribute + ' eq "' + value + '"'));
    assert.strictEqual(r.json.totalResults, 1, value + " " + K.shown(r));
    log.debug("Leaving idOf().");
    return r.json.Resources[0].id;
  };
  const ordinary = scimKit.made(await scim("POST", "/Groups", {
    schemas: [GROUP], displayName: "spa-ordinary" })).id;
  const write = await idOf("Groups", "displayName", cn.write);
  const security = await idOf("Groups", "displayName", cn.security);
  const admin = await idOf("Users", "userName", "spa-admin");
  const plain = await idOf("Users", "userName", "spa-plain");
  const holders = async function (id) {
    log.debug("Entering holders().");
    const r = await scim("GET", "/Groups/" + id);
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving holders().");
    return (r.json.members || []).length;
  };
  const before = await holders(write);
  const guarded = [
    ["a member added to the Admin Write group", "PATCH", "/Groups/" + write,
      member("add", plain)],
    ["a PUT of it", "PUT", "/Groups/" + write, { schemas: [GROUP],
      displayName: cn.write, members: [{ value: plain }] }],
    ["a DELETE of it", "DELETE", "/Groups/" + write],
    ["a group made under a role's name", "POST", "/Groups",
      { schemas: [GROUP], displayName: cn.pep }],
    ["a group renamed onto a role's name", "PUT", "/Groups/" + ordinary,
      { schemas: [GROUP], displayName: cn.write }],
    ["a holder's User patched", "PATCH", "/Users/" + admin,
      { schemas: [PATCH], Operations: [{ op: "replace", path: "active",
                                         value: false }] }],
    ["a holder's User deleted", "DELETE", "/Users/" + admin]];
  for (const one of guarded) {
    const r = await K.coded(R, "STS-SCIM-0091", function () {
      return scim(one[1], one[2], one[3]);
    });
    K.check("P1. refused: " + one[0], function () {
      scimKit.refused(r.answer, HttpStatus.FORBIDDEN);
      assert.match(r.answer.json.detail, /scim\.protectAdministrators/);
      assert.strictEqual(r.rose, 1);
    });
  }
  const read = await scim("GET", "/Users/" + admin);
  const kept = await holders(write);
  const bulk = await scim("POST", "/Bulk", { schemas: [scimKit.BULK],
    Operations: [{ method: "PATCH", path: "/Groups/" + write,
                   data: member("add", plain) },
                 { method: "PATCH", path: "/Groups/" + ordinary,
                   data: member("add", plain) }] });
  const free = await scim("PATCH", "/Users/" + plain, { schemas: [PATCH],
    Operations: [{ op: "replace", path: "displayName", value: "Plain" }] });
  K.check("P2. both are read, nobody joined, a Bulk refuses the one alone, " +
          "and an ordinary person is written", function () {
    assert.strictEqual(read.status, HttpStatus.OK);
    assert.strictEqual(read.json.active, true);
    assert.strictEqual(kept, before);
    const statuses = bulk.json.Operations.map(function (one) {
      return String(one.status);
    });
    assert.strictEqual(statuses[0], "403", K.shown(bulk));
    assert.match(statuses[1], /^2/);
    assert.strictEqual(free.status, HttpStatus.OK, K.shown(free));
  });
  await K.set(R, "scim.protectAdministrators", false);
  const ada = await scim("PATCH", "/Users/" + admin, { schemas: [PATCH],
    Operations: [{ op: "replace", path: "displayName", value: "Ada" }] });
  const joined = await scim("PATCH", "/Groups/" + write,
                            member("add", plain));
  const now = await holders(write);
  const roster = await K.coded(R, "STS-SCIM-0086", function () {
    return scim("PATCH", "/Groups/" + security, member("add", plain));
  });
  K.check("P3. scim.protectAdministrators off: both are written, and the " +
          "Security Administrators' group still is not", function () {
    assert.strictEqual(ada.status, HttpStatus.OK, K.shown(ada));
    assert.strictEqual(joined.status, HttpStatus.OK, K.shown(joined));
    assert.strictEqual(now, before + 1);
    scimKit.refused(roster.answer, HttpStatus.FORBIDDEN);
    assert.strictEqual(roster.rose, 1);
    assert.doesNotMatch(roster.answer.json.detail,
                        /scim\.protectAdministrators/);
  });
  for (const username of ["spa-client", "spa-plain"]) {
    await K.ok(K.rb(R) + "/admin-api/rbac/grant",
               { username: username, role: "security" }, "granted");
  }
  const first = await holders(security);
  const one = await scim("PATCH", "/Groups/" + security,
                         member("remove", plain));
  const second = await holders(security);
  const put = await K.coded(R, "STS-ADMIN-1135", function () {
    return scim("PUT", "/Groups/" + security, { schemas: [GROUP],
      displayName: cn.security, members: [{ value: ordinary }] });
  });
  const gone = await K.coded(R, "STS-ADMIN-1135", function () {
    return scim("DELETE", "/Groups/" + security);
  });
  const third = await holders(security);
  K.check("P4. one Security Administrator is taken off, and the last is " +
          "not", function () {
    assert.strictEqual(one.status, HttpStatus.OK, K.shown(one));
    assert.strictEqual(second, first - 1);
    scimKit.refused(put.answer, HttpStatus.BAD_REQUEST, "mutability");
    scimKit.refused(gone.answer, HttpStatus.BAD_REQUEST, "mutability");
    assert.strictEqual(put.rose, 1);
    assert.strictEqual(gone.rose, 1);
    assert.strictEqual(third, second);
  });
  log.debug("Leaving administrators().");
}

async function monitor() {
  log.debug("Entering monitor().");
  const R = await K.realm("sdm", "development");
  const snapshot = async function () {
    log.debug("Entering snapshot().");
    const r = await K.send(K.rb(R) + "/admin-api/scim/monitor");
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving snapshot().");
    return r.json.counters;
  };
  const empty = await snapshot();
  K.check("M1. a realm nobody called has no rate and no duration",
  function () {
    assert.strictEqual(empty.calls, 0);
    assert.strictEqual(empty.successRate, null);
    assert.strictEqual(empty.latency.averageMs, null);
    assert.ok(empty.operations.some(function (one) {
      return one.operation === "modify";
    }));
    assert.ok(empty.operations.every(function (one) {
      return one.count === 0 && one.averageMs === null &&
        one.maxMs === null;
    }));
  });
  await scimKit.admin(K, R, "anya");
  const alice = scimKit.caller(K, R, scimKit.basic("anya", "any"));
  await alice("POST", "/Users", { schemas: [USER], userName: "sdm-made" });
  await alice("GET", "/Users/nobody");
  await scimKit.caller(K, R, "Bearer sdm-not-a-token")("GET", "/Users");
  await scimKit.caller(K, R, "")("GET", "/Schemas");
  const four = await snapshot();
  K.check("M2. four calls are counted by outcome, operation and status",
  function () {
    assert.strictEqual(four.calls, 4, JSON.stringify(four).slice(0, 600));
    assert.strictEqual(four.ok, 2);
    assert.strictEqual(four.failed, 2);
    assert.strictEqual(four.successRate, 50);
    assert.strictEqual(four.byStatusClass["2xx"], 2);
    assert.strictEqual(four.byStatusClass["4xx"], 2);
    assert.strictEqual(four.byStatus["404"], 1);
    const of = {};
    four.operations.forEach(function (one) {
      of[one.operation] = one;
    });
    assert.strictEqual(of.create.count, 1);
    assert.strictEqual(of.read.failed, 1);
    assert.ok(four.latency.maxMs !== null && four.bytesOut > 0);
  });
  K.check("M3. one client: a refused caller and an unnamed one are none",
  function () {
    assert.strictEqual(four.authentication.distinct, 1);
    assert.strictEqual(four.authentication.identities, 1);
    assert.strictEqual(four.authentication.refused, 1);
    assert.strictEqual(four.authentication.anonymous, 1);
    assert.strictEqual(four.clients.length, 1);
    const row = four.clients[0];
    assert.strictEqual(row.principal, "anya");
    assert.strictEqual(row.kind, "identity");
    assert.strictEqual(row.calls, 2);
    assert.strictEqual(row.failed, 1);
    assert.strictEqual(row.lastOperation, "read");
  });
  K.check("M4. the last calls are listed newest first, and name no caller " +
          "that was refused", function () {
    assert.strictEqual(four.recent.length, 4);
    assert.strictEqual(four.recent[0].operation, "discovery");
    assert.strictEqual(four.recent[0].principal, "");
    assert.strictEqual(four.recent[1].principal, "");
    assert.strictEqual(four.recent[1].scheme, "refused");
  });
  log.debug("Leaving monitor().");
}

async function test() {
  log.debug("Entering test().");
  const dev = await K.realm("sdd", "development");
  const product = await K.realm("sdp", "product", {
    "authn.allowOptionalSecondFactor": true,
    "security.allowUnscopedPeople": true });
  await scimKit.admin(K, dev, "sd-reader");
  await K.person(product, "sd-reader", PASSWORD);
  await K.ok(K.rb(product) + "/admin-api/rbac/grant",
             { username: "sd-reader", role: "write" }, "granted");
  const credential = scimKit.basic("sd-reader", PASSWORD);
  await discovery(dev, "development", credential);
  await discovery(product, "product", credential);
  await digest(dev, product);
  await hoba(dev, product);
  await applications(dev, product);
  await administrators(await K.realm("sda", "development"));
  await monitor();
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
