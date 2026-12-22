// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ldaps.js
//
// ---------------------------------------------------------------------------
// THE DIRECTORY OVER LDAPS, AT THE ADDRESS THE SERVICE IS REACHED AT
// (2026-09-18).
//
// The embedded directory answers LDAP on 389 and LDAPS on 636. The bulk loads
// drive 389 in earnest; nothing drove 636 at all except a CRL fetch, so a
// deployment whose TLS listener for the directory was broken — a certificate
// that did not verify, a handshake that never completed behind a load
// balancer, a bind policy that disagreed between the two sockets — said
// nothing to this suite. This job connects over LDAPS the way a directory
// client does and asserts what each mode promises about it:
//
//   1. THE HANDSHAKE VERIFIES, with the trust this runner has for the rest of
//      the service, and 636 presents the SAME certificate as the HTTPS port —
//      `ldap/ldap_server.js` builds its secure listener from the record every
//      socket in the process shares, so two certificates would mean two
//      listeners disagreeing about who this service is.
//   2. A PERSON BINDS with their password over it, and searches their own
//      entry.
//   3. THE BIND POLICY. Product mode refuses an anonymous bind (48), a wrong
//      password (49) and a simple bind on the PLAIN listener (13,
//      confidentialityRequired — which is what makes 636 the door and not an
//      alternative), refuses a search on an unbound connection (50) with the
//      root DSE as the one exception, and never returns a credential
//      attribute. Development refuses none of it, and that is asserted too:
//      a job that only ever met a strict directory would not notice the mode
//      had stopped deciding anything.
//   4. THE PLAIN LISTENER refuses a simple bind in product (13).
//   5. LDAPS ASKS FOR NO CLIENT CERTIFICATE (#418): OpenSSL's client sees no
//      CertificateRequest from 636, where the main port — the control —
//      sends one.
//
// D12 (#444): section 3's audit row and 5 carry over
// tests/ldap_anonymous_bind.js (the refusal is the service's handler,
// STS-LDAP-0070, read off the audit log) and
// tests/ldaps_no_certificate_request.js (B, over the wire).
//
// The person is created first through `/admin-api` with a real password, as
// product mode requires of everybody it signs in. The /admin-api token is
// attached by the runner (tests/tools/attach-admin-token.js).
//
// A LOCAL JOB (tests/protocol/MANIFEST.js): this repository's own directory
// and its own sockets.
// ---------------------------------------------------------------------------
const assert = require("assert");
const crypto = require("crypto");
const tls = require("tls");
const childProcess = require("child_process");
const { Command, Option } = require("commander");
const ldapjs = require("ldapjs");
const names = require("./random_username.js");
const facts = require("./service_facts.js");
const ownPassword = require("./own_password");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // No appconfig file: the log level falls back to info, and the reason is
  // reported once the logger exists.
  appconfigProblem = e.message;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_ldaps",
  level: appconfig.logLevel || appconfig.LOG_LEVEL ||
         process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("No appconfig file was read: " + appconfigProblem);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

const PERSON = ("ldaps-" + names.runStamp()).toLowerCase();
const PASSWORD = "Ldaps-" + crypto.randomBytes(9).toString("base64url") +
                 "-Aa1!";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check(). " + what);
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function hostOf(url) {
  log.debug("Entering hostOf().");
  log.debug("Leaving hostOf().");
  return new URL(url).hostname;
}

// Where each socket is: the launcher's variable when it set one (a stack
// whose published address differs from the service URL's host), otherwise
// the service's own host on the standard port.
function ldapsUrl() {
  log.debug("Entering ldapsUrl().");
  log.debug("Leaving ldapsUrl().");
  return process.env.STS_LDAPS_URL ||
    ("ldaps://" + hostOf(base) + ":" + (process.env.STS_LDAPS_PORT || 636));
}

function ldapUrl() {
  log.debug("Entering ldapUrl().");
  log.debug("Leaving ldapUrl().");
  return process.env.STS_LDAP_URL ||
    ("ldap://" + hostOf(base) + ":" + (process.env.STS_LDAP_PORT || 389));
}

// One client per question, because in LDAP the connection IS the session
// (RFC 4511 section 4.2): a bind that failed or a bind that succeeded changes
// what the next operation on that connection is, so every check that is
// about the state of a connection starts from a new one.
function connect(url) {
  log.debug("Entering connect(). url=" + url);
  const client = ldapjs.createClient({
    url: url, reconnect: false, timeout: 20000, connectTimeout: 15000,
    // VERIFIED: the handshake is asserted against the trust this runner has
    // for the service (NODE_EXTRA_CA_CERTS for a stack's own Root; the
    // system store for a public certificate). An unverified connection would
    // make assertion 1 say nothing.
    tlsOptions: { rejectUnauthorized: true, servername: hostOf(url) }
  });
  client.on("error", function (e) {
    // ldapjs emits on the client as well as calling back, and an unhandled
    // 'error' is a process-level throw. The operation in flight reports it.
    log.debug("The LDAP client emitted an error: " + e.message);
  });
  log.debug("Leaving connect().");
  return client;
}

// A bind that settles either way: { ok, code, message }.
function bind(client, dn, password) {
  log.debug("Entering bind(). dn=" + dn);
  log.debug("Leaving bind().");
  return new Promise(function (resolve) {
    client.bind(dn, password, function (e) {
      resolve(e ? { ok: false, code: e.code, message: e.message }
                : { ok: true, code: 0, message: "" });
    });
  });
}

// A search that settles either way. ldapjs emits `error` and NEVER `end`
// for a search refused with a non-success code (tests/CLAUDE.md records the
// hang that taught this), so both settle it, and a deadline of its own
// stops a silent server from hanging the job.
function search(client, dn, options) {
  log.debug("Entering search(). dn=" + dn);
  log.debug("Leaving search().");
  return new Promise(function (resolve) {
    const entries = [];
    let settled = false;
    const done = function (outcome) {
      if (!settled) {
        settled = true;
        clearTimeout(deadline);
        resolve(outcome);
      }
    };
    const deadline = setTimeout(function () {
      done({ ok: false, code: -1, message: "no answer in 20s", entries: [] });
    }, 20000);
    client.search(dn, options, function (e, res) {
      if (e) {
        done({ ok: false, code: e.code, message: e.message, entries: [] });
        return;
      }
      res.on("searchEntry", function (entry) {
        entries.push(entry.pojo || entry.object || entry);
      });
      res.on("error", function (err) {
        done({ ok: false, code: err.code, message: err.message,
               entries: entries });
      });
      res.on("end", function (result) {
        const status = result ? result.status : 0;
        done({ ok: status === 0, code: status, message: "",
               entries: entries });
      });
    });
  });
}

function unbind(client) {
  log.debug("Entering unbind().");
  log.debug("Leaving unbind().");
  return new Promise(function (resolve) {
    try {
      client.unbind(function () {
        resolve(true);
      });
    } catch (e) {
      log.debug("Caught in unbind(): " + ((e && e.message) || e));
      // A connection the server already closed cannot be unbound, and that
      // is not what any check here is about.
      resolve(false);
    }
  });
}

// The attribute names an entry came back with, lower-cased. ldapjs 3 hands
// back `{ objectName, attributes: [{ type, values }] }`.
function attributeNames(entry) {
  log.debug("Entering attributeNames().");
  log.debug("Leaving attributeNames().");
  return ((entry && entry.attributes) || []).map(function (a) {
    return String(a.type || "").toLowerCase();
  });
}

function valuesOf(entry, name) {
  log.debug("Entering valuesOf(). " + name);
  const found = ((entry && entry.attributes) || []).filter(function (a) {
    return String(a.type || "").toLowerCase() === name.toLowerCase();
  })[0];
  log.debug("Leaving valuesOf().");
  return found ? [].concat(found.values || []) : [];
}

// The SHA-256 fingerprint of the certificate a TLS listener presents, read
// by a plain TLS handshake on its own.
function presentedFingerprint(host, port) {
  log.debug("Entering presentedFingerprint(). " + host + ":" + port);
  log.debug("Leaving presentedFingerprint().");
  return new Promise(function (resolve, reject) {
    const socket = tls.connect({ host: host, port: port, servername: host,
                                 rejectUnauthorized: true }, function () {
      const certificate = socket.getPeerCertificate();
      socket.end();
      resolve(certificate && certificate.fingerprint256);
    });
    socket.setTimeout(15000, function () {
      socket.destroy();
      reject(new Error("no TLS handshake from " + host + ":" + port));
    });
    socket.on("error", reject);
  });
}

// EVERY NODE'S LEAF ON ONE PORT (2026-09-21). In the `cluster` mode the
// balancer picks a node per connection and each node presents a listener
// certificate of its own (tests/CLAUDE.md, *Each node presents a leaf of its
// own*), so one handshake on 8081 and one on 636 could land on two nodes and
// compare two correct certificates. Handshakes are made until as many
// distinct leaves as the mode has nodes (STS_TEST_CLUSTER_NODES) have been
// seen, or a bound is reached — trust.js's readTrust() does the same for the
// runner's own anchor. With one node this is one handshake, as it was.
async function presentedFingerprints(host, port, nodes) {
  log.debug("Entering presentedFingerprints(). " + host + ":" + port);
  const seen = new Set();
  for (let i = 0; i < nodes * 20 && seen.size < nodes; i++) {
    seen.add(await presentedFingerprint(host, port));
  }
  log.debug("Leaving presentedFingerprints(). " + seen.size);
  return Array.from(seen).sort();
}

// How many rows of `code` the default realm's audit log holds. A code is
// never sent, so the log is the one place it is read back.
async function codeCount(code) {
  log.debug("Entering codeCount(). " + code);
  const r = await fetch(base + "/admin-api/audit?per=500&code=" +
                        encodeURIComponent(code));
  const body = await r.json();
  assert.strictEqual(r.status, HttpStatus.OK, "GET /admin-api/audit answered " +
                     r.status);
  log.debug("Leaving codeCount().");
  return ((body && body.events) || []).length;
}

async function codeAdded(code, before) {
  log.debug("Entering codeAdded(). " + code);
  let now = before;
  for (let i = 0; i < 25 && now <= before; i += 1) {
    now = await codeCount(code);
    if (now <= before) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 150);
      });
    }
  }
  log.debug("Leaving codeAdded(). " + before + " -> " + now);
  return now > before;
}

// THE HANDSHAKE MESSAGES OpenSSL's client saw from host:port in one TLS
// version (`s_client -msg` prints every one), read off the wire rather than
// off the service's options (tests/ldaps_no_certificate_request.js). No
// input: s_client sends nothing after the handshake and, its stdin closed,
// ends the connection.
function handshakeOf(host, port, version) {
  log.debug("Entering handshakeOf(). " + host + ":" + port + " " + version);
  log.debug("Leaving handshakeOf().");
  return new Promise(function (resolve) {
    const flag = version === "TLSv1.2" ? "-tls1_2" : "-tls1_3";
    const proc = childProcess.spawn("openssl",
      ["s_client", "-connect", host + ":" + port, "-servername", host,
       "-msg", flag], { stdio: ["pipe", "pipe", "pipe"] });
    let text = "";
    const timer = setTimeout(function () {
      proc.kill("SIGKILL");
    }, 20000);
    proc.stdout.on("data", function (chunk) {
      text += chunk;
    });
    proc.stderr.on("data", function (chunk) {
      text += chunk;
    });
    proc.on("error", function (e) {
      clearTimeout(timer);
      resolve({ ran: false, text: String(e.message), finished: false,
                certificateRequest: false });
    });
    proc.on("close", function () {
      clearTimeout(timer);
      resolve({
        ran: true, text: text,
        finished: /Handshake \[length [0-9a-f]+\], Finished/.test(text),
        certificateRequest: /, CertificateRequest/.test(text)
      });
    });
    proc.stdin.end();
  });
}

// THE PASSWORD IS THE PERSON'S OWN (#2160): a typed one is temporary in
// product and an LDAP bind refuses it, so the person is made with a
// temporary one and chooses PASSWORD at the sign-in screen
// (`own_password.js`; in development it is simply set).
async function setPassword(who, value) {
  log.debug("Entering setPassword(). " + who);
  const r = await fetch(base + "/admin-api/users/set-password", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user: who, password: value }) });
  const json = await r.json().catch(function (e) {
    log.debug("Caught in setPassword(): " + ((e && e.message) || e));
    return null;
  });
  log.debug("Leaving setPassword(). " + r.status);
  return { status: r.status, json: json };
}

async function createThePerson() {
  log.debug("Entering createThePerson().");
  const r = await fetch(base + "/admin-api/users/create", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: PERSON, invent: false,
      credential: "password", password: ownPassword.temporaryFor(PASSWORD),
      attributes: { cn: "LDAPS " + PERSON, givenName: "LDAPS", sn: PERSON,
                    displayName: "LDAPS " + PERSON,
                    mail: PERSON + "@ldaps.test" } }) });
  const body = await r.json();
  assert.ok(r.status === HttpStatus.OK && body && body.ok && body.dn,
    "POST /admin-api/users/create should create " + PERSON + " with a " +
    "password and name its DN; it answered " + r.status + " " +
    JSON.stringify(body).slice(0, 300));
  await ownPassword.ownPassword(base, PERSON, PASSWORD, setPassword);
  log.debug("Leaving createThePerson(). " + body.dn);
  return String(body.dn);
}

async function test() {
  log.debug("Entering test().");
  const product = await facts.isProduct(base + "/admin-api");
  log.info("LDAPS at " + ldapsUrl() + ", LDAP at " + ldapUrl() + ", the " +
           "service in " + (product ? "PRODUCT" : "development") + " mode.");
  const dn = await createThePerson();

  // --- 1. the handshake, and the certificate it presents -----------------
  const httpsPort = Number(new URL(base).port || 443);
  const ldapsHost = hostOf(ldapsUrl());
  const ldapsPort = Number(new URL(ldapsUrl()).port || 636);
  const nodes = Math.max(1, Number(process.env.STS_TEST_CLUSTER_NODES) || 1);
  const onHttps = await presentedFingerprints(hostOf(base), httpsPort, nodes);
  const onLdaps = await presentedFingerprints(ldapsHost, ldapsPort, nodes);
  check("the LDAPS handshake VERIFIES with this runner's trust", function () {
    assert.ok(onLdaps.length && onLdaps.every(function (one) {
      return !!one;
    }), "no certificate was presented on " + ldapsUrl());
  });
  check("and 636 presents the same certificate as the HTTPS port" +
        (nodes > 1 ? ", on every one of the " + nodes + " nodes" : ""),
        function () {
    assert.deepStrictEqual(onLdaps, onHttps,
      "the directory's TLS listener and the HTTPS port present different " +
      "certificates (" + onLdaps.join(", ") + " against " +
      onHttps.join(", ") + "); on one node they are built from one record, " +
      "so a difference means two listeners disagreeing about who this " +
      "service is.");
  });
  // ONE SUPPLIED CERTIFICATE ON EVERY NODE (#311): a deployment with a public
  // name serves the same leaf everywhere (testidp's ACM certificate), so the
  // leaf cannot tell the nodes apart and this proxy for "every node answered"
  // does not apply; sts_cluster_alternation asks that question directly. The
  // launcher says so with STS_TEST_SHARED_LEAF.
  if (nodes > 1 && process.env.STS_TEST_SHARED_LEAF === "1") {
    log.info("  [skip] every node presents the one supplied certificate " +
             "(STS_TEST_SHARED_LEAF), so the leaf cannot show that each " +
             "node answered; sts_cluster_alternation checks that");
  } else if (nodes > 1) {
    check("and each of the " + nodes + " nodes answered both ports",
          function () {
      assert.strictEqual(onHttps.length, nodes,
        "only " + onHttps.length + " distinct HTTPS leaf/leaves seen in " +
        (nodes * 20) + " handshakes; the balancer did not reach every node");
    });
  }

  // --- 2. a person binds and reads their own entry -----------------------
  let client = connect(ldapsUrl());
  const bound = await bind(client, dn, PASSWORD);
  check("a person binds over LDAPS with their password", function () {
    assert.ok(bound.ok, "binding as " + dn + " answered " + bound.code +
              " " + bound.message);
  });
  const own = await search(client, dn, { scope: "base",
                                         filter: "(objectClass=*)",
                                         attributes: ["*"] });
  check("and searches their own entry", function () {
    assert.ok(own.ok && own.entries.length === 1,
      "a base search of " + dn + " answered " + own.code + " " + own.message +
      " with " + own.entries.length + " entr(ies).");
    assert.deepStrictEqual(valuesOf(own.entries[0], "uid"), [PERSON],
      "the entry should be the person's own; it carried uid " +
      JSON.stringify(valuesOf(own.entries[0], "uid")));
    assert.deepStrictEqual(valuesOf(own.entries[0], "mail"),
                           [PERSON + "@ldaps.test"],
      "and the attributes the management API wrote.");
  });
  if (product) {
    check("PRODUCT: no credential attribute comes back, even to its owner",
          function () {
      const held = attributeNames(own.entries[0]);
      assert.ok(held.indexOf("userpassword") < 0 &&
                held.indexOf("pwdhistory") < 0,
        "a search returned a credential attribute: " + held.join(", "));
    });
  }
  await unbind(client);

  // --- 3. the bind policy ------------------------------------------------
  client = connect(ldapsUrl());
  const wrong = await bind(client, dn, PASSWORD + "-not");
  await unbind(client);
  check(product ? "PRODUCT: a wrong password is refused 49 " +
                  "(invalidCredentials)"
                : "development: a wrong password is still accepted",
        function () {
    if (product) {
      assert.ok(!wrong.ok && wrong.code === 49,
        "a wrong password answered " + wrong.code + " " + wrong.message);
    } else {
      assert.ok(wrong.ok, "development mode refuses no bind; this one " +
                "answered " + wrong.code + " " + wrong.message);
    }
  });

  client = connect(ldapsUrl());
  const anonymous = await bind(client, "", "");
  // Asked on the SAME connection: whatever the bind answered, an anonymous
  // connection must not be able to read the directory in product mode.
  const afterAnonymous = await search(client, dn,
    { scope: "base", filter: "(objectClass=*)" });
  await unbind(client);
  if (product) {
    check("PRODUCT: after an anonymous bind, a search on that connection is " +
          "refused 50", function () {
      assert.ok(!afterAnonymous.ok && afterAnonymous.code === 50,
        "a search after an anonymous bind answered " + afterAnonymous.code +
        " " + afterAnonymous.message);
    });
  }
  check(product ? "PRODUCT: an anonymous bind is refused 48 " +
                  "(inappropriateAuthentication)"
                : "development: an anonymous bind is accepted", function () {
    if (product) {
      assert.ok(!anonymous.ok && anonymous.code === 48,
        "an anonymous bind answered " + anonymous.code + " " +
        anonymous.message);
    } else {
      assert.ok(anonymous.ok, "it answered " + anonymous.code + " " +
                anonymous.message);
    }
  });
  // D12 (#444), tests/ldap_anonymous_bind.js: the refusal is the SERVICE'S
  // bind handler answering, not the library's — node-ldapjs answered an
  // empty bind itself until the fork's `routeAnonymousBinds` — and the
  // handler records STS-LDAP-0070. A second anonymous bind, counted.
  if (product) {
    const before = await codeCount("STS-LDAP-0070");
    client = connect(ldapsUrl());
    await bind(client, "", "");
    await unbind(client);
    const seen = await codeAdded("STS-LDAP-0070", before);
    check("PRODUCT: and the service's bind handler recorded STS-LDAP-0070",
          function () {
      assert.ok(seen, "no new STS-LDAP-0070 row in the audit log");
    });
  }

  client = connect(ldapsUrl());
  const unbound = await search(client, dn, { scope: "base",
                                             filter: "(objectClass=*)" });
  const rootDse = await search(client, "", { scope: "base",
                                             filter: "(objectClass=*)" });
  await unbind(client);
  check(product ? "PRODUCT: a search on an unbound connection is refused " +
                  "50 (insufficientAccessRights)"
                : "development: an unbound connection may search",
        function () {
    if (product) {
      assert.ok(!unbound.ok && unbound.code === 50,
        "an unbound search answered " + unbound.code + " " + unbound.message);
    } else {
      assert.ok(unbound.ok && unbound.entries.length === 1,
        "it answered " + unbound.code + " " + unbound.message);
    }
  });
  check("and the root DSE answers an unbound connection in every mode",
        function () {
    assert.ok(rootDse.ok && rootDse.entries.length === 1,
      "the root DSE answered " + rootDse.code + " " + rootDse.message);
  });

  // --- 4. the same bind on the PLAIN listener ----------------------------
  client = connect(ldapUrl());
  const plain = await bind(client, dn, PASSWORD);
  await unbind(client);
  check(product ? "PRODUCT: the same bind on the plain listener is refused " +
                  "13 (confidentialityRequired) — LDAPS is the door"
                : "development: the same bind on the plain listener is " +
                  "accepted", function () {
    if (product) {
      assert.ok(!plain.ok && plain.code === 13,
        "a simple bind on " + ldapUrl() + " answered " + plain.code + " " +
        plain.message);
    } else {
      assert.ok(plain.ok, "it answered " + plain.code + " " + plain.message);
    }
  });

  // --- 5. LDAPS asks for no client certificate (#418) -------------------
  // D12 (#444), tests/ldaps_no_certificate_request.js. The main port asks
  // every handshake for a client certificate and requires none (RFC 8705,
  // certificate sign-in), which makes it this section's CONTROL: OpenSSL's
  // client is seen to report a CertificateRequest there, so the detector can
  // see one; on 636 it must see none. Each TLS version the listeners accept
  // is asked — TLS 1.2 is off by default since #429, so its handshake may
  // not finish, and then there is nothing to read in it.
  for (const version of ["TLSv1.3", "TLSv1.2"]) {
    const main = await handshakeOf(hostOf(base), httpsPort, version);
    const directory = await handshakeOf(ldapsHost, ldapsPort, version);
    if (version === "TLSv1.3") {
      check("openssl ran, and both handshakes finished in TLS 1.3",
            function () {
        assert.ok(main.ran && directory.ran, main.text.slice(0, 300));
        assert.ok(main.finished && directory.finished,
                  main.text.slice(-400) + " / " + directory.text.slice(-400));
      });
    }
    if (!main.finished || !directory.finished) {
      log.info("  (" + version + " is not accepted here; nothing to read)");
      continue;
    }
    check("the CONTROL: the main port sends a CertificateRequest in " +
          version, function () {
      assert.ok(main.certificateRequest, main.text.slice(-600));
    });
    check("LDAPS 636 sends NO CertificateRequest in " + version +
          (product ? " (product)" : " (development)"), function () {
      assert.ok(!directory.certificateRequest, directory.text.slice(-600));
    });
  }

  // A FLOOR on the count: a section that stops running must fail the job.
  assert.ok(checks >= (product ? 15 : 12),
    "only " + checks + " checks ran; a section stopped running.");
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

const program = new Command();
program.addOption(new Option("-u, --url <url>",
                  "ignored; kept for a uniform CLI across the suite"));
program.parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
