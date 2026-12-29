// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_spiffe_realms.js
//
// ---------------------------------------------------------------------------
// A TRUST DOMAIN, AN AUTHORITY AND SOCKETS PER REALM (#444, D12, phase 9)
//
// The protocol half of `tests/spiffe_realm_domains.js`,
// `tests/spiffe_pki.js`, `tests/spiffe_authority.js`,
// `tests/spiffe_workload_tcp_product.js`, `tests/spiffe_auto_create_entries.js`
// and the SPIFFE part of `tests/ssf_spiffe_scim_hardening.js`:
//
//   1. a realm is its own trust domain and is born with SPIFFE off; a call
//      on its socket is answered in it, over the Workload API and the SPIRE
//      Server API alike; a JWT-SVID of one realm is no other realm's; a
//      second realm asking for an address already served is refused it;
//   2. an X509-SVID carries its chain to the service's Root: three
//      certificates, each issued by the next, `pathLen` 1 under 2, and the
//      same anchor in every realm under an authority of its own; a
//      downstream authority fits beneath them with `pathLen` 0;
//   3. rotation: the anchor stays, SVIDs already issued still verify, and
//      a JWT key retired stays published under a sequence that moved;
//   4. a realm may not federate with a trust domain served here;
//   5. SPIFFE switched off closes the realm's sockets;
//   6. the Workload API over TCP in product: not served undeclared, nor on a
//      wildcard address, and served declared on a named one, to a caller its
//      entry selects by address; the declaration withdrawn, every call is
//      UNAVAILABLE; `GET /spiffe` says each and sends no code;
//   7. `spiffe.autoCreateEntries` invents an entry in development and
//      nothing in product.
//
// Realms of the job's own; SPIFFE is off in each when the job ends.
//
// OWNED HERE (local: true): no counterpart exists in the parent project.
// ---------------------------------------------------------------------------

const assert = require("assert");
const dns = require("dns");
const net = require("net");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const { declineToRun } = require("./expectation.js");
const HttpStatus = require("../../common/http_status");
const K = require("./spiffe_wire_kit.js").spiffeKit("sts_spiffe_realms");

const { log, check, status } = K;
const PORTS = { aServer: 3, aWorkload: 4, bServer: 5, productWorkload: 6,
                productServer: 7 };
const AUDIENCE = "urn:probe:spiffe-realms";
const WAIT_MS = 30000;

function certificate(der) {
  log.debug("Entering certificate().");
  log.debug("Leaving certificate().");
  return new nodeCrypto.X509Certificate(der);
}

// `pathLenConstraint` read from the bytes: `{ ca, pathLen }`. The extension
// is its OID (2.5.29.19), an optional critical flag, and an OCTET STRING of
// SEQUENCE { cA BOOLEAN, pathLenConstraint INTEGER }.
function basicConstraints(der) {
  log.debug("Entering basicConstraints().");
  const oid = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x13]);
  let at = der.indexOf(oid);
  assert.ok(at >= 0, "the certificate carries basicConstraints");
  at += oid.length;
  if (der[at] === 0x01) {
    at += 3;
  }
  assert.strictEqual(der[at], 0x04);
  const body = der.subarray(at + 4, at + 4 + der[at + 3]);
  const ca = body.length >= 3 && body[0] === 0x01 && body[2] !== 0;
  const rest = body.subarray(ca ? 3 : 0);
  log.debug("Leaving basicConstraints().");
  return { ca: ca, pathLen: rest.length >= 3 && rest[0] === 0x02 ? rest[2]
                                                                 : null };
}

// Why `chain` does not reach `anchor`, or "". Each certificate is issued by
// the next and verifies under its key, asked of OpenSSL.
function chainProblem(chain, anchor) {
  log.debug("Entering chainProblem().");
  const all = chain.map(certificate).concat([certificate(anchor)]);
  for (let i = 0; i < all.length - 1; i++) {
    if (!all[i].checkIssued(all[i + 1]) ||
        !all[i].verify(all[i + 1].publicKey)) {
      log.debug("Leaving chainProblem(). At " + i);
      return all[i].subject + " is not issued by " + all[i + 1].subject;
    }
  }
  const root = all[all.length - 1];
  log.debug("Leaving chainProblem().");
  return root.verify(root.publicKey) ? "" : root.subject + " is no root";
}

// ---- the Workload API ------------------------------------------------------

function workloadAt(target) {
  log.debug("Entering workloadAt().");
  log.debug("Leaving workloadAt().");
  return new K.svc.Workload(target, K.grpc.credentials.createInsecure(),
                            { "grpc.use_local_subchannel_pool": 1 });
}

function security() {
  log.debug("Entering security().");
  const metadata = new K.grpc.Metadata();
  metadata.set("workload.spiffe.io", "true");
  log.debug("Leaving security().");
  return metadata;
}

// The first message of a Workload API stream: `{ error, value }`.
function first(target, method) {
  log.debug("Entering first(). " + method);
  const client = workloadAt(target);
  log.debug("Leaving first().");
  return new Promise(function (resolve) {
    const stream = client[method]({}, security(),
                                  { deadline: Date.now() + 20000 });
    let settled = false;
    const done = function (answer) {
      if (settled) {
        return;
      }
      settled = true;
      stream.cancel();
      client.close();
      resolve(answer);
    };
    stream.on("data", function (value) {
      done({ error: null, value: value });
    });
    stream.on("error", function (error) {
      done({ error: error, value: null });
    });
    stream.on("end", function () {
      done({ error: { code: -1, details: "no message" }, value: null });
    });
  });
}

function jwtSvid(target, id) {
  log.debug("Entering jwtSvid().");
  log.debug("Leaving jwtSvid().");
  return K.unary(workloadAt(target), "FetchJWTSVID",
                 Object.assign({ audience: [AUDIENCE] },
                               id ? { spiffe_id: id } : {}), security());
}

function validate(target, svid) {
  log.debug("Entering validate().");
  log.debug("Leaving validate().");
  return K.unary(workloadAt(target), "ValidateJWTSVID",
                 { audience: AUDIENCE, svid: svid }, security());
}

// Asks until `settled` holds, for a listener or a switch that follows a
// setting a moment later.
async function until(ask, settled) {
  log.debug("Entering until().");
  const end = Date.now() + WAIT_MS;
  let answer = await ask();
  while (!settled(answer) && Date.now() < end) {
    await K.sleep(250);
    answer = await ask();
  }
  log.debug("Leaving until().");
  return answer;
}

async function entry(realm, at, selectors) {
  log.debug("Entering entry(). " + at);
  const made = await K.ok(realm.api + "/spiffe/entries/create",
    { spiffeId: realm.tdId + at, selectors: selectors },
    "created the entry " + at);
  log.debug("Leaving entry().");
  return made.id;
}

// 1.
async function domains(a, b, workload) {
  log.debug("Entering domains().");
  const root = await K.state("");
  check("1. each realm is its own trust domain, and none is the service's",
        function () {
    assert.strictEqual(a.td, a.id + ".example.net");
    assert.strictEqual(b.td, b.id + ".example.net");
    assert.notStrictEqual(root.trustDomain, a.td);
  });
  const quiet = await K.realm("sprealmq", "development");
  const off = await K.state(quiet);
  check("1. a realm is born with SPIFFE off and no socket", function () {
    assert.strictEqual(off.enabled, false);
    ["workloadApi", "serverApi", "brokerApi"].forEach(function (kind) {
      assert.ok(!(off.listeners[kind] || []).some(function (one) {
        return one.realm === quiet;
      }), JSON.stringify(off.listeners[kind]));
    });
  });
  const bundles = [];
  for (const realm of [a, b]) {
    bundles.push(await K.unary(K.server(realm, K.svc.Bundle, null),
                               "GetBundle", {}));
  }
  check("1. each SPIRE Server API socket answers in its own realm",
        function () {
    [a, b].forEach(function (realm, i) {
      assert.ok(!bundles[i].error, K.show(bundles[i]));
      assert.strictEqual(bundles[i].value.trust_domain, realm.td);
    });
  });
  const served = await first(workload, "FetchX509Bundles");
  check("1. and so does the Workload API's: its bundle is this realm's and " +
        "not the service's", function () {
    assert.ok(!served.error, K.show(served));
    const names = Object.keys(served.value.bundles);
    assert.ok(names.indexOf(a.tdId) >= 0, names.join(", "));
    assert.strictEqual(names.indexOf(root.trustDomainId), -1);
  });

  // ONE ADDRESS, ONE REALM.
  const rival = await K.realm("sprealmr", "development", {
    "spiffe.serverPort": a.serverPort, "spiffe.workloadPort": 0,
    "spiffe.workloadSocketEnabled": false,
    "spiffe.serverSocketEnabled": false });
  await K.set(rival, "spiffe.enabled", true);
  const rows = await until(async function () {
    return ((await K.state(rival)).listeners.serverApi || [])
      .filter(function (one) {
        return one.realm === rival;
      });
  }, function (found) {
    return found.length > 0;
  });
  await K.set(rival, "spiffe.enabled", false);
  const still = await K.unary(K.server(a, K.svc.Bundle, null), "GetBundle",
                              {});
  check("1. a second realm asking for an address already served is told " +
        "which realm answers there, and the first goes on answering",
        function () {
    assert.ok(rows.length && !rows[0].listening, JSON.stringify(rows));
    assert.ok(/already answers on/.test(rows[0].error), rows[0].error);
    assert.ok(!still.error, K.show(still));
    assert.strictEqual(still.value.trust_domain, a.td);
  });
  log.debug("Leaving domains().");
}

// 2. Answers what 3 goes on with.
async function chains(a, b) {
  log.debug("Entering chains().");
  const anchorOf = async function (realm) {
    log.debug("Entering anchorOf().");
    const r = await K.unary(K.server(realm, K.svc.Bundle, null), "GetBundle",
                            {});
    assert.ok(!r.error, K.show(r));
    assert.strictEqual(r.value.x509_authorities.length, 1, K.show(r.value));
    log.debug("Leaving anchorOf().");
    return Buffer.from(r.value.x509_authorities[0].asn1);
  };
  const anchor = await anchorOf(a);
  const other = await anchorOf(b);
  const node = await K.agent(a);
  const nodeB = await K.agent(b);
  check("2. an X509-SVID is delivered with its chain, three certificates, " +
        "and OpenSSL walks it to the one anchor", function () {
    assert.strictEqual(node.chain.length, 3);
    assert.strictEqual(chainProblem(node.chain, anchor), "");
    assert.strictEqual(certificate(node.chain[0]).subjectAltName,
                       "URI:" + node.id);
  });
  check("2. the anchor is the same in another realm, whose authority is its " +
        "own", function () {
    assert.ok(anchor.equals(other));
    assert.strictEqual(chainProblem(nodeB.chain, anchor), "");
    assert.ok(!Buffer.from(node.chain[1]).equals(
      Buffer.from(nodeB.chain[1])));
  });
  check("2. the issuing authority allows one more beneath it and its " +
        "intermediate two; the leaf is none", function () {
    assert.deepStrictEqual(basicConstraints(Buffer.from(node.chain[1])),
                           { ca: true, pathLen: 1 });
    assert.deepStrictEqual(basicConstraints(Buffer.from(node.chain[2])),
                           { ca: true, pathLen: 2 });
    assert.strictEqual(certificate(node.chain[0]).ca, false);
  });

  // A DOWNSTREAM AUTHORITY, asked for by the identity of an entry that says
  // it is one.
  const admin = await K.administrator(a);
  const made = await K.unary(K.server(a, K.svc.Entry, admin),
    "BatchCreateEntry", { entries: [
      { spiffe_id: K.idOf(a.tdId + "/probe/downstream"),
        parent_id: K.idOf(node.id), downstream: true,
        selectors: [{ type: "unix", value: "uid:7" }] }] });
  assert.ok(!made.error && made.value.results[0].entry, K.show(made));
  const key = await K.certificationRequest();
  const svid = await K.unary(K.server(a, K.svc.Svid, node.identity),
    "BatchNewX509SVID", { params: [
      { entry_id: made.value.results[0].entry.id, csr: key.csr }] });
  assert.ok(!svid.error && svid.value.results[0].svid, K.show(svid));
  const downstream = { privateKeyPem: key.privateKeyPem,
    certPem: K.pemOf(svid.value.results[0].svid.cert_chain) };
  const csr = (await K.certificationRequest()).csr;
  const ask = function (who) {
    log.debug("Entering ask().");
    log.debug("Leaving ask().");
    return K.unary(K.server(a, K.svc.Svid, who), "NewDownstreamX509CA",
                   { csr: csr });
  };
  const authority = await ask(downstream);
  const plain = await ask(node.identity);
  check("2. a downstream entry's identity is given an authority that signs " +
        "leaves only and reaches the same anchor", function () {
    assert.ok(!authority.error, K.show(authority));
    const chain = authority.value.ca_cert_chain;
    assert.deepStrictEqual(basicConstraints(Buffer.from(chain[0])),
                           { ca: true, pathLen: 0 });
    assert.strictEqual(chainProblem(chain, anchor), "");
  });
  check("2. and an identity that is not one is PERMISSION_DENIED",
        function () {
    assert.strictEqual(plain.error && plain.error.code,
                       status.PERMISSION_DENIED, K.show(plain));
  });
  log.debug("Leaving chains().");
  return { anchor: anchor, node: node };
}

// 3.
async function rotation(a, workload, held) {
  log.debug("Entering rotation().");
  const id = a.tdId + "/probe/any";
  await entry(a, "/probe/any", "transport:tcp");
  const early = await jwtSvid(workload, id);
  assert.ok(!early.error, K.show(early));
  const token = early.value.svids[0].svid;
  const before = await K.state(a.id);
  await K.ok(a.api + "/spiffe/rotate", { which: "both" }, "rotated both");
  const after = await K.state(a.id);
  const node = await K.agent(a);
  check("3. rotating the X.509 authority issues under a new one and leaves " +
        "the anchor, so what was issued before still verifies", function () {
    assert.ok(!Buffer.from(node.chain[1]).equals(
      Buffer.from(held.node.chain[1])), "the authority is a new one");
    assert.strictEqual(chainProblem(node.chain, held.anchor), "");
    assert.deepStrictEqual(after.authorities.trustAnchors.map(function (one) {
      return one.id;
    }), before.authorities.trustAnchors.map(function (one) {
      return one.id;
    }));
  });
  check("3. rotating the JWT authority signs with a new key first, keeps " +
        "the old one published and moves the sequence", function () {
    const ids = after.authorities.jwt.map(function (one) {
      return one.id;
    });
    const old = before.authorities.jwt[0].id;
    assert.notStrictEqual(ids[0], old);
    assert.ok(ids.indexOf(old) > 0, ids.join(", "));
    assert.ok(after.bundle.sequence > before.bundle.sequence);
  });
  const checked = await validate(workload, token);
  const fresh = await jwtSvid(workload, id);
  check("3. a JWT-SVID signed before the rotation still validates, and a " +
        "new one is signed with the new key", function () {
    assert.ok(!checked.error, K.show(checked));
    assert.strictEqual(checked.value.spiffe_id, id);
    assert.ok(!fresh.error, K.show(fresh));
    assert.notStrictEqual(
      K.decode(fresh.value.svids[0].svid).header.kid,
      K.decode(token).header.kid);
  });
  log.debug("Leaving rotation().");
  return token;
}

// 4.
async function federation(a, b) {
  log.debug("Entering federation().");
  const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const document = { keys: [Object.assign(
    pair.publicKey.export({ format: "jwk" }), { use: "jwt-svid",
                                                kid: "probe" })],
    spiffe_sequence: 1, spiffe_refresh_hint: 300 };
  const add = function (domain) {
    log.debug("Entering add(). " + domain);
    log.debug("Leaving add().");
    return K.send(a.api + "/spiffe/federation-set",
                  { json: { trustDomain: domain, document: document } });
  };
  const root = await K.state("");
  const wrongs = [[root.trustDomain, "the service's own trust domain"],
                  [b.td, "another realm's"], [a.td, "the realm's own"]];
  for (const [domain, what] of wrongs) {
    const r = await add(domain);
    check("4. a federated bundle named after " + what + " is refused",
          function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST,
                         r.text.slice(0, 300));
    });
  }
  const foreign = "foreign-" + K.STAMP + ".example";
  const good = await add(foreign);
  const here = await K.state(a.id);
  const there = await K.state(b.id);
  check("4. a foreign one is held, by the realm that added it and no other",
        function () {
    assert.strictEqual(good.status, HttpStatus.OK, good.text.slice(0, 300));
    assert.ok(JSON.stringify(here.federated).indexOf(foreign) >= 0);
    assert.strictEqual(JSON.stringify(there.federated).indexOf(foreign), -1);
  });
  log.debug("Leaving federation().");
}

// 5.
async function closing(realm) {
  log.debug("Entering closing().");
  const at = realm.target.lastIndexOf(":");
  const host = realm.target.slice(0, at);
  await K.set(realm.id, "spiffe.enabled", false);
  const open = await until(function () {
    return K.reachable(host, realm.serverPort);
  }, function (answer) {
    return !answer;
  });
  check("5. SPIFFE switched off closes the realm's sockets", function () {
    assert.strictEqual(open, false);
  });
  log.debug("Leaving closing().");
}

// ---- 6 and 7 ---------------------------------------------------------------

// An address the service can bind that is not a wildcard: its own setting,
// or the one its host name resolves to.
async function namedAddress() {
  log.debug("Entering namedAddress().");
  const listeners = (await K.state("")).listeners;
  const bound = (listeners.serverApi || []).concat(listeners.workloadApi || [])
    .filter(function (one) {
      return Number(one.port) > 0;
    }).map(function (one) {
      return String(one.address).replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
    }).filter(function (host) {
      return net.isIP(host) && host !== "0.0.0.0" && host !== "::";
    })[0];
  const found = bound || (await dns.promises.lookup(
    new URL(K.base).hostname, { family: 4 })).address;
  log.debug("Leaving namedAddress(). " + found);
  return found;
}

async function tcpOf(id) {
  log.debug("Entering tcpOf().");
  const r = await K.send(K.rb(id) + "/spiffe?format=json");
  assert.ok(r.json && r.json.workloadAttestation, r.text.slice(0, 300));
  log.debug("Leaving tcpOf().");
  return { tcp: r.json.workloadAttestation.tcp, text: r.text };
}

function stateIs(text) {
  log.debug("Entering stateIs().");
  log.debug("Leaving stateIs().");
  return function (answer) {
    return answer.tcp.state === text;
  };
}

async function rebind(id) {
  log.debug("Entering rebind().");
  await K.set(id, "spiffe.enabled", false);
  await K.set(id, "spiffe.enabled", true);
  log.debug("Leaving rebind().");
}

async function posture() {
  log.debug("Entering posture().");
  const address = await namedAddress();
  const realm = await K.spiffeRealm("sprealmp", "product", {
    server: PORTS.productServer,
    workload: PORTS.productWorkload, overrides: {
      "spiffe.grpcHost": address,
      "spiffe.workloadTcpSourceAuthenticated": false } });
  const target = address + ":" + realm.workloadPort;
  const undeclared = await tcpOf(realm.id);
  const open = await K.reachable(address, realm.workloadPort);
  check("6. product, undeclared: the Workload API is not served over TCP, " +
        "its port is closed, and GET /spiffe says so with no code",
        function () {
    assert.strictEqual(undeclared.tcp.state,
      "not served (product, source not declared authenticated)");
    assert.strictEqual(undeclared.tcp.listening, false);
    assert.strictEqual(open, false);
    assert.strictEqual(undeclared.text.indexOf("STS-SPIFFE-"), -1);
  });
  await K.set(realm.id, "spiffe.workloadTcpSourceAuthenticated", true);
  await K.set(realm.id, "spiffe.grpcHost", "0.0.0.0");
  await rebind(realm.id);
  const wildcard = await tcpOf(realm.id);
  check("6. product, declared, on every address: not served either",
        function () {
    assert.strictEqual(wildcard.tcp.served, false);
    assert.ok(/wildcard/.test(wildcard.tcp.state), wildcard.tcp.state);
    assert.strictEqual(wildcard.tcp.listening, false);
  });

  // Written while the realm is in development: an entry every caller of the
  // port matches, which product answers nobody with.
  await K.set(realm.id, "spiffe.grpcHost", address);
  await K.set(realm.id, "global.mode", "development");
  await entry(realm, "/probe/any-tcp", "transport:tcp");
  await K.set(realm.id, "global.mode", "product");
  await rebind(realm.id);
  const served = await until(function () {
    return tcpOf(realm.id);
  }, function (answer) {
    return answer.tcp.listening;
  });
  check("6. product, declared, on a named address: served", function () {
    assert.ok(stateIs("served (product, source declared authenticated)")(
      served), JSON.stringify(served.tcp));
    assert.strictEqual(served.tcp.listening, true);
  });
  if (!await K.reachable(address, realm.workloadPort)) {
    log.warn("6. SKIPPED (the calls): this runner cannot reach " + target);
    log.debug("Leaving posture(). Not reachable.");
    return;
  }
  const seen = await peerOf(address, realm.workloadPort);
  await entry(realm, "/probe/from-here", "transport:tcp, peer:" + seen);
  await entry(realm, "/probe/from-elsewhere",
              "transport:tcp, peer:" + seen + "0");
  const mine = await jwtSvid(target, realm.tdId + "/probe/from-here");
  const wide = await jwtSvid(target, realm.tdId + "/probe/any-tcp");
  const near = await jwtSvid(target, realm.tdId + "/probe/from-elsewhere");
  check("6. a caller is issued the identity its address selects", function () {
    assert.ok(!mine.error, K.show(mine));
    assert.deepStrictEqual(mine.value.svids.map(function (one) {
      return one.spiffe_id;
    }), [realm.tdId + "/probe/from-here"]);
  });
  check("6. and PERMISSION_DENIED for a transport-only entry, and for an " +
        "address that only begins as its own does", function () {
    [wide, near].forEach(function (one) {
      assert.strictEqual(one.error && one.error.code,
                         status.PERMISSION_DENIED, K.show(one));
    });
  });

  // 7, product: nothing is invented whatever the setting holds.
  await K.set(realm.id, "spiffe.autoCreateEntries", true);
  await clearEntries(realm);
  const invented = await jwtSvid(target);
  const count = (await K.state(realm.id)).counts.entries;
  check("7. product invents no entry for a caller that matches none, with " +
        "spiffe.autoCreateEntries on", function () {
    assert.strictEqual(invented.error && invented.error.code,
                       status.PERMISSION_DENIED, K.show(invented));
    assert.strictEqual(count, 0);
  });

  await K.set(realm.id, "spiffe.workloadTcpSourceAuthenticated", false);
  const withdrawn = await until(function () {
    return jwtSvid(target);
  }, function (answer) {
    return answer.error && answer.error.code === status.UNAVAILABLE;
  });
  check("6. the declaration withdrawn, every call is UNAVAILABLE",
        function () {
    assert.strictEqual(withdrawn.error && withdrawn.error.code,
                       status.UNAVAILABLE, K.show(withdrawn));
  });
  log.debug("Leaving posture().");
}

// The address this process's connections to `host` come from.
function peerOf(host, port) {
  log.debug("Entering peerOf().");
  log.debug("Leaving peerOf().");
  return new Promise(function (resolve, reject) {
    const socket = net.connect(port, host);
    socket.on("connect", function () {
      const address = String(socket.localAddress).replace(/^::ffff:/, "");
      socket.destroy();
      resolve(address);
    });
    socket.on("error", reject);
  });
}

async function clearEntries(realm) {
  log.debug("Entering clearEntries().");
  const r = await K.send(realm.api + "/spiffe/entries?per=500");
  assert.ok(r.json && Array.isArray(r.json.entries), r.text.slice(0, 300));
  for (const one of r.json.entries) {
    await K.ok(realm.api + "/spiffe/entries/delete", { entry: one.id },
               "deleted " + one.id);
  }
  log.debug("Leaving clearEntries().");
}

// 7, development.
async function autoCreate(a, workload) {
  log.debug("Entering autoCreate().");
  await clearEntries(a);
  await K.set(a.id, "spiffe.autoCreateEntries", true);
  const one = await jwtSvid(workload);
  const count = (await K.state(a.id)).counts.entries;
  await K.set(a.id, "spiffe.autoCreateEntries", false);
  await clearEntries(a);
  const again = await jwtSvid(workload);
  check("7. development invents one entry, /workload, for a caller that " +
        "matches none while spiffe.autoCreateEntries is on", function () {
    assert.ok(!one.error, K.show(one));
    assert.deepStrictEqual(one.value.svids.map(function (svid) {
      return svid.spiffe_id;
    }), [a.tdId + "/workload"]);
    assert.strictEqual(count, 1);
  });
  check("7. and none while it is off", function () {
    assert.strictEqual(again.error && again.error.code,
                       status.PERMISSION_DENIED, K.show(again));
  });
  log.debug("Leaving autoCreate().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving SPIFFE per realm at " + K.base);
  const a = await K.spiffeRealm("sprealma", "development",
    { server: PORTS.aServer, workload: PORTS.aWorkload });
  if (!a.target) {
    declineToRun(log, "this runner cannot reach the realm's own SPIRE " +
                      "Server API port, " + a.serverPort + ".");
    log.debug("Leaving test(). Skipped.");
    return;
  }
  const b = await K.spiffeRealm("sprealmb", "development",
                                { server: PORTS.bServer });
  const up = await K.listening(a.id, "workloadApi", a.workloadPort);
  const workload = await K.addressOf(up.listener);
  await domains(a, b, workload);
  const held = await chains(a, b);
  const token = await rotation(a, workload, held);
  const elsewhere = await K.unary(K.server(b, K.svc.Bundle, null),
                                  "GetBundle", {});
  check("1. a JWT-SVID of one realm is signed by no key of the other's",
        function () {
    const kid = K.decode(token).header.kid;
    assert.ok(kid);
    assert.ok(!elsewhere.value.jwt_authorities.some(function (one) {
      return one.key_id === kid;
    }));
  });
  await federation(a, b);
  await autoCreate(a, workload);
  await closing(b);
  await posture();
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_spiffe_realms")
  .description("SPIFFE per realm: trust domains, sockets, the chain to the " +
    "Root, rotation, federation, and the Workload API over TCP by mode.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.mainWithSpiffe(test, 25);
