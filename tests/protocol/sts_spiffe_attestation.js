// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_spiffe_attestation.js
//
// ---------------------------------------------------------------------------
// SPIFFE NODE ATTESTATION OVER THE WIRE (#444, D12, phase 9)
//
// The protocol half of `tests/spiffe_node_attestation.js`,
// `tests/spiffe_attestors.js`, `tests/spiffe_join_token.js` and the parts of
// `tests/spiffe_attestors_cloud.js` that need no cloud: a node proves what it
// is over `Agent.AttestAgent` on a realm's own SPIRE Server API, as
// spire-agent does, and the registry says what was recorded.
//
//   1. a type the realm does not accept, a type nothing verifies and no type
//      at all are refused, and none of them records an agent;
//   2. the challenge is a conversation on the stream: an answer that is not
//      a challenge_response, one that was never asked for and a client that
//      ends the stream are each refused with their own status;
//   3. a join token attests once, the stream half-closed at once or not; no
//      view and no audit row holds the token; one minted for a named agent
//      gives it an alias entry;
//   4. x509pop: an ECDSA, an RSA and an ML-DSA leaf, SPIRE's path and
//      selectors, and every refusal; the path template; the address check;
//      a revoked leaf under paranoid PKI mode;
//   5. sshpop: a host certificate and its refusals, and the authority taken
//      from an SSH truststore;
//   6. tpm_devid: a software TPM, and every binding it may lack;
//   7. http_challenge against a listener of this job's;
//   8. k8s_psat against an API server of this job's.
//
// What stays in process: the attestors that call a cloud's SDK, and the
// timeout of a challenge nobody answers.
//
// `sts_spiffe_grpc.js` drives the default realm's sockets; this job makes a
// realm with a SPIRE Server API of its own, and SPIFFE is off in it when the
// job ends. The nodes are software, in `spiffe_evidence.js`.
//
// OWNED HERE (local: true): no counterpart exists in the parent project.
// ---------------------------------------------------------------------------

const assert = require("assert");
const fs = require("fs");
const https = require("https");
const nodeCrypto = require("crypto");
const path = require("path");
const { Command, Option } = require("commander");
const evidence = require("./spiffe_evidence.js");
const testCa = require("./outbound_test_ca.js");
const trustKit = require("../tools/trust_kit");
const { declineToRun } = require("./expectation.js");
const HttpStatus = require("../../common/http_status");
const K = require("./spiffe_wire_kit.js").spiffeKit("sts_spiffe_attestation");

const { log, check, status } = K;
const PORT = 0;

function refused(result, code) {
  log.debug("Entering refused().");
  assert.ok(!result.ok && result.code === code,
            "expected status " + code + ": " + K.show(result));
  log.debug("Leaving refused().");
}

function attested(result, at) {
  log.debug("Entering attested().");
  assert.ok(result.ok, K.show(result));
  if (at) {
    assert.strictEqual(result.path, at);
  }
  log.debug("Leaving attested().");
}

async function selectorsAt(realm, result) {
  log.debug("Entering selectorsAt().");
  const row = result.ok ? await K.agentRow(realm, result.id) : null;
  assert.ok(row, "the agent is in the registry: " + K.show(result));
  log.debug("Leaving selectorsAt().");
  return K.selectorsOf(row);
}

function holds(selectors, wanted) {
  log.debug("Entering holds().");
  wanted.forEach(function (one) {
    assert.ok(selectors.indexOf(one) >= 0, one + " in " +
              JSON.stringify(selectors));
  });
  log.debug("Leaving holds().");
}

async function agentCount(realm) {
  log.debug("Entering agentCount().");
  log.debug("Leaving agentCount().");
  return (await K.state(realm.id)).counts.agents;
}

// 1 and 2.
async function conversation(realm, pop) {
  log.debug("Entering conversation().");
  const before = await agentCount(realm);
  const some = Buffer.from("anything");
  const off = await K.attest(realm, "k8s_psat", some);
  const unknown = await K.attest(realm, "bogus", some);
  const none = await K.attest(realm, "", some);
  const after = await agentCount(realm);
  check("1. a type the realm does not accept, and one it names and nothing " +
        "verifies, are FAILED_PRECONDITION", function () {
    refused(off, status.FAILED_PRECONDITION);
    refused(unknown, status.FAILED_PRECONDITION);
  });
  check("1. an empty type is INVALID_ARGUMENT, and none of the three " +
        "recorded an agent", function () {
    refused(none, status.INVALID_ARGUMENT);
    assert.strictEqual(after, before);
  });

  const key = await K.certificationRequest();
  const params = K.paramsOf("x509pop", evidence.x509Payload(pop.cert.der),
                            key.csr);
  const confused = await K.converse(realm, [params], function () {
    return { message: params };
  });
  const gone = await K.converse(realm, [params], function () {
    return null;
  });
  const unasked = await K.converse(realm,
    [{ challenge_response: Buffer.from("x") }]);
  check("2. a challenge answered with something else is INVALID_ARGUMENT",
        function () {
    assert.strictEqual(confused.challenges, 1, K.show(confused));
    assert.strictEqual(confused.error && confused.error.code,
                       status.INVALID_ARGUMENT, K.show(confused));
  });
  check("2. a client that ends the stream with a challenge outstanding is " +
        "CANCELLED", function () {
    assert.strictEqual(gone.challenges, 1, K.show(gone));
    assert.strictEqual(gone.error && gone.error.code, status.CANCELLED,
                       K.show(gone));
  });
  check("2. a challenge_response nobody asked for is INVALID_ARGUMENT",
        function () {
    assert.strictEqual(unasked.error && unasked.error.code,
                       status.INVALID_ARGUMENT, K.show(unasked));
  });
  log.debug("Leaving conversation().");
}

// 3.
async function joinTokens(realm) {
  log.debug("Entering joinTokens().");
  const token = await K.joinToken(realm);
  const key = await K.certificationRequest();
  const closed = await K.converse(realm,
    [K.paramsOf("join_token", Buffer.from(token), key.csr)], null, true);
  check("3. a join token sent and the stream half-closed at once still gets " +
        "its SVID, and is not re-attestable", function () {
    assert.ok(closed.result, K.show(closed));
    assert.ok(/^\/spire\/agent\/join_token\//
      .test(closed.result.svid.id.path), K.show(closed));
    assert.strictEqual(closed.result.reattestable, false);
  });
  const again = await K.attest(realm, "join_token", Buffer.from(token));
  check("3. the same token a second time is refused", function () {
    refused(again, status.PERMISSION_DENIED);
  });
  const row = await K.agentRow(realm, realm.tdId +
                                      closed.result.svid.id.path);
  const digest = evidence.sha("sha256", token).toString("hex").slice(0, 16);
  const audit = await K.send(realm.api + "/audit?per=500");
  check("3. the token is nowhere on the agent's entry and nowhere in the " +
        "audit log; a selector carries a digest of it", function () {
    assert.ok(row, "the agent is in the registry");
    assert.strictEqual(JSON.stringify(row).indexOf(token), -1);
    assert.strictEqual(audit.text.indexOf(token), -1);
    assert.ok(K.selectorsOf(row).some(function (one) {
      return one.indexOf("token-sha256:" + digest) >= 0;
    }), JSON.stringify(row));
  });

  // MINTED FOR A NAMED AGENT, as an administrator's SVID asks for one.
  const admin = await K.administrator(realm);
  const alias = realm.tdId + "/node/alias-" + K.STAMP;
  const named = await K.unary(K.server(realm, K.svc.Agent, admin),
    "CreateJoinToken", { ttl: 600, agent_id: K.idOf(alias) });
  const foreign = await K.unary(K.server(realm, K.svc.Agent, admin),
    "CreateJoinToken", { ttl: 600, agent_id: {
      trust_domain: "elsewhere.example", path: "/node/x" } });
  const node = await K.attest(realm, "join_token",
    Buffer.from(String(named.value && named.value.value)));
  const authorized = await K.unary(K.server(realm, K.svc.Entry,
    node.identity), "GetAuthorizedEntries", {});
  check("3. a token minted for an agent of this trust domain attests, and " +
        "the agent is authorized for the alias", function () {
    assert.ok(!named.error, K.show(named));
    attested(node);
    assert.ok(!authorized.error, K.show(authorized));
    assert.ok(authorized.value.entries.some(function (one) {
      return "spiffe://" + one.spiffe_id.trust_domain +
             one.spiffe_id.path === alias;
    }), K.show(authorized.value));
  });
  check("3. one for an agent of another trust domain is INVALID_ARGUMENT",
        function () {
    assert.strictEqual(foreign.error && foreign.error.code,
                       status.INVALID_ARGUMENT, K.show(foreign));
  });
  log.debug("Leaving joinTokens().");
}

// 4.
async function x509pop(realm, root, ec) {
  log.debug("Entering x509pop().");
  const by = function (leaf, tamper, seen) {
    log.debug("Entering by().");
    log.debug("Leaving by().");
    return K.attest(realm, "x509pop", evidence.x509Payload(leaf.cert.der),
                    evidence.x509Answer(leaf.key, tamper, seen));
  };
  const at = "/spire/agent/x509pop/" +
             evidence.sha("sha1", ec.cert.der).toString("hex");
  const good = await by(ec);
  check("4. an ECDSA leaf under the realm's anchors is /spire/agent/x509pop/" +
        "<SHA-1 of the leaf>, re-attestable", function () {
    attested(good, at);
    assert.strictEqual(good.reattestable, true);
  });
  const selectors = await selectorsAt(realm, good);
  check("4. its selectors are SPIRE's, and none says unverified", function () {
    holds(selectors, ["x509pop:subject:cn:Node-One",
      "x509pop:ca:fingerprint:" +
        evidence.sha("sha1", root.cert.der).toString("hex"),
      "x509pop:serialnumber:" + ec.cert.serialHex.toLowerCase(),
      "x509pop:san:datacenter:us-east"]);
    assert.ok(!/unverified/.test(selectors.join(" ")));
  });
  const second = await by(ec);
  check("4. and the same node attests again under the same id", function () {
    attested(second, at);
  });
  const rsa = await evidence.leaf("CN=node-rsa", root, "rsa");
  const pq = await evidence.leaf("CN=node-pq", root, "pqc");
  const seen = {};
  const byRsa = await by(rsa);
  const byPq = await by(pq, false, seen);
  check("4. an RSA leaf proves possession with RSA-PSS", function () {
    attested(byRsa);
  });
  check("4. an ML-DSA-44 leaf is challenged with the post-quantum member " +
        "and proves possession with it", function () {
    attested(byPq);
    assert.strictEqual(seen.algorithm, "ML-DSA-44");
  });

  const enc = await evidence.leaf("CN=node-enc", root, "ecdsa", null,
                                  "key-encipherment");
  const tampered = await by(ec, true);
  const stranger = await by(await evidence.root("CN=stranger"));
  const noSign = await by(enc);
  const garbage = await K.attest(realm, "x509pop", Buffer.from("not json"));
  check("4. a response that does not sign the nonces, and a certificate " +
        "that does not chain to the anchors, are PERMISSION_DENIED",
        function () {
    refused(tampered, status.PERMISSION_DENIED);
    refused(stranger, status.PERMISSION_DENIED);
  });
  check("4. a certificate not for digitalSignature is INTERNAL, as SPIRE " +
        "answers it", function () {
    refused(noSign, status.INTERNAL);
  });
  check("4. a payload that is not the attestor's JSON is INVALID_ARGUMENT",
        function () {
    refused(garbage, status.INVALID_ARGUMENT);
  });

  await K.set(realm.id, "spiffe.x509popAgentPathTemplate",
              "/{{ .PluginName }}/{{ .Subject.CommonName | lower }}");
  const rendered = await by(ec);
  await K.set(realm.id, "spiffe.x509popAgentPathTemplate",
              "/{{ if .Fingerprint }}x{{ end }}");
  const unread = await by(ec);
  await K.unset(realm.id, "spiffe.x509popAgentPathTemplate");
  check("4. the path template renders a field through a function, and one " +
        "this server cannot evaluate is refused", function () {
    attested(rendered, "/spire/agent/x509pop/node-one");
    refused(unread, status.FAILED_PRECONDITION);
  });

  await K.set(realm.id, "spiffe.x509popVerifyClientIp", true);
  const elsewhere = await by(ec);
  const unsaid = await by(rsa);
  await K.unset(realm.id, "spiffe.x509popVerifyClientIp");
  check("4. with the address check on, a leaf naming another address and " +
        "one naming none are refused", function () {
    refused(elsewhere, status.PERMISSION_DENIED);
    refused(unsaid, status.PERMISSION_DENIED);
  });

  await K.set(realm.id, "spiffe.x509popCaBundle", "");
  const unanchored = await by(ec);
  check("4. with no anchors every x509pop agent is refused", function () {
    refused(unanchored, status.FAILED_PRECONDITION);
  });

  // PARANOID PKI MODE (#1360): a chain that names a list is asked it.
  const lists = await K.listener({});
  const popRoot = await trustKit.mint({ cn: "pop root", ca: true });
  const pair = await trustKit.keyPair();
  const key = { kind: "rsa",
                privateKey: nodeCrypto.createPrivateKey(pair.privatePem) };
  const minted = async function (cn, list) {
    log.debug("Entering minted(). " + cn);
    const one = await trustKit.mint({ cn: cn, issuer: popRoot,
      crls: list ? [lists.origin + list] : undefined });
    log.debug("Leaving minted().");
    return { key: key, serialHex: one.serialHex, cert: {
      der: Buffer.from(one.pem.replace(/-----[^-]+-----|\s+/g, ""),
                       "base64") } };
  };
  const fine = await minted("pop fine", "/fine.crl");
  const revoked = await minted("pop revoked", "/revoked.crl");
  const silent = await minted("pop silent", "");
  const served = async function (name, serials) {
    log.debug("Entering served().");
    const list = await trustKit.crlOf(popRoot, serials);
    lists.routes[name] = function (req, res) {
      res.writeHead(HttpStatus.OK, { "content-type": "application/pkix-crl" });
      res.end(list);
    };
    log.debug("Leaving served().");
  };
  await served("/fine.crl", []);
  await served("/revoked.crl", [revoked.serialHex]);
  await K.set(realm.id, "spiffe.x509popCaBundle", popRoot.pem);
  await K.set(realm.id, "pki.paranoid", "off");
  const unasked = await by(revoked);
  await K.set(realm.id, "pki.paranoid", "on");
  const listed = await by(revoked);
  const cleared = await by(fine);
  const nothing = await by(silent);
  await K.unset(realm.id, "pki.paranoid");
  await K.set(realm.id, "spiffe.x509popCaBundle", root.cert.pem);
  lists.close();
  check("4. in paranoid PKI mode an agent its CRL lists is refused; out of " +
        "it the list is not asked", function () {
    attested(unasked);
    refused(listed, status.PERMISSION_DENIED);
  });
  check("4. one the list clears attests, and so does one whose chain names " +
        "no list", function () {
    attested(cleared);
    attested(nothing);
  });
  log.debug("Leaving x509pop().");
}

// 5.
async function sshpop(realm) {
  log.debug("Entering sshpop().");
  const authority = evidence.sshAuthority();
  const host = evidence.sshHost();
  const by = function (certificate, tamper) {
    log.debug("Entering by().");
    log.debug("Leaving by().");
    return K.attest(realm, "sshpop", evidence.sshPayload(certificate),
                    evidence.sshAnswer(host, tamper));
  };
  const make = function (o) {
    log.debug("Entering make().");
    log.debug("Leaving make().");
    return evidence.sshCertificate(host, authority, o);
  };
  const certificate = make();
  await K.set(realm.id, "spiffe.sshpopCertAuthorities", authority.line);
  const good = await by(certificate);
  check("5. a host certificate of a configured authority is /spire/agent/" +
        "sshpop/<fingerprint>, re-attestable", function () {
    attested(good, "/spire/agent/sshpop/" +
             evidence.sha("sha256", certificate).toString("base64url"));
    assert.strictEqual(good.reattestable, true);
  });
  const selectors = await selectorsAt(realm, good);
  check("5. with no selectors, as SPIRE's sshpop reports none", function () {
    assert.deepStrictEqual(selectors, []);
  });
  const wrongs = [
    ["a bad signature over the nonces", await by(certificate, true)],
    ["a user certificate", await by(make({ kind: 1 }))],
    ["an expired certificate", await by(make({ after: -7200,
                                               before: -3600 }))],
    ["a certificate signed by another authority",
     await by(make({ signer: evidence.sshAuthority().privateKey }))]];
  wrongs.forEach(function (one) {
    check("5. " + one[0] + " is refused", function () {
      refused(one[1], status.INTERNAL);
    });
  });

  // THE AUTHORITY FROM AN SSH TRUSTSTORE (#2151).
  const store = "sshpop-cas-" + K.STAMP;
  await K.set(realm.id, "spiffe.sshpopCertAuthorities", "");
  const without = await by(certificate);
  await K.ok(realm.api + "/truststores/create", { name: store, kind: "ssh",
    sshKeys: "# the test CA\n" + authority.line }, "made the SSH truststore");
  const bad = await K.coded(realm.id, "STS-PKI-0308", function () {
    return K.send(realm.api + "/truststores/create", { json: {
      name: store + "-x", kind: "ssh", sshKeys: "not a key" } });
  });
  await K.ok(realm.api + "/truststores/assign", { useCase: "spiffe-sshpop",
    truststores: [store] }, "assigned it to spiffe-sshpop");
  const fromStore = await by(certificate);
  check("5. with the setting empty the agent is refused, and with the key " +
        "in a truststore assigned to spiffe-sshpop it attests", function () {
    assert.ok(!without.ok, K.show(without));
    attested(fromStore, good.path);
  });
  check("5. a truststore of something that is no SSH key is refused",
        function () {
    assert.strictEqual(bad.answer.status, HttpStatus.BAD_REQUEST,
                       bad.answer.text.slice(0, 300));
  });
  await K.ok(realm.api + "/truststores/unassign", {
    useCase: "spiffe-sshpop" }, "unassigned it");
  await K.set(realm.id, "spiffe.sshpopCertAuthorities", authority.line);

  await K.set(realm.id, "spiffe.sshpopCanonicalDomain", "example.org");
  await K.set(realm.id, "spiffe.sshpopAgentPathTemplate",
              "/{{ .PluginName }}/{{ .Hostname }}");
  const named = await by(certificate);
  await K.set(realm.id, "spiffe.sshpopCanonicalDomain", "example.net");
  const outside = await by(certificate);
  check("5. the canonical domain is stripped for the Hostname, and a " +
        "principal outside it is refused", function () {
    attested(named, "/spire/agent/sshpop/node1");
    refused(outside, status.INTERNAL);
  });
  log.debug("Leaving sshpop().");
}

// 6.
async function tpmDevid(realm, stranger) {
  log.debug("Entering tpmDevid().");
  const maker = await evidence.root("CN=TPM Manufacturer");
  const devidCa = await evidence.root("CN=DevID CA");
  const tpm = await evidence.tpm(maker, devidCa);
  const by = function (payload, answer, seen) {
    log.debug("Entering by().");
    log.debug("Leaving by().");
    return K.attest(realm, "tpm_devid", tpm.payload(payload),
                    tpm.answer(answer || payload, seen));
  };
  await K.set(realm.id, "spiffe.tpmDevidCaBundle", devidCa.cert.pem);
  await K.set(realm.id, "spiffe.tpmEndorsementCaBundle", maker.cert.pem);
  const at = "/spire/agent/tpm_devid/" +
             evidence.sha("sha1", tpm.devid.cert.der).toString("hex");
  const seen = {};
  const good = await by({}, {}, seen);
  check("6. the TPM activates the credential the server made, and its DevID " +
        "is /spire/agent/tpm_devid/<SHA-1 of the certificate>", function () {
    assert.strictEqual(seen.activated, true);
    attested(good, at);
    assert.strictEqual(good.reattestable, true);
  });
  const selectors = await selectorsAt(realm, good);
  check("6. with subject, issuer and CA fingerprint selectors", function () {
    holds(selectors, ["tpm_devid:subject:cn:device-42",
      "tpm_devid:issuer:cn:DevID CA", "tpm_devid:ca:fingerprint:" +
        evidence.sha("sha1", devidCa.cert.der).toString("hex")]);
  });
  const other = await evidence.keyFor("ecdsa");
  const otherArea = evidence.eccArea(other.publicKey);
  const wrongs = [
    ["a wrong activation secret", await by({}, { wrong: true })],
    ["a certification naming another key",
     await by({ certified: tpm.certify(otherArea) })],
    ["an EK public area that is not the EK certificate's key",
     await by({ ekPublic: (await evidence.keyFor("rsa")).publicKey })]];
  wrongs.forEach(function (one) {
    check("6. " + one[0] + " is INVALID_ARGUMENT", function () {
      refused(one[1], status.INVALID_ARGUMENT);
    });
  });
  await K.set(realm.id, "spiffe.tpmEndorsementCaBundle", stranger.cert.pem);
  const untrusted = await by({});
  await K.set(realm.id, "spiffe.tpmEndorsementCaBundle", maker.cert.pem);
  check("6. an EK certificate of a manufacturer not configured is " +
        "INVALID_ARGUMENT", function () {
    refused(untrusted, status.INVALID_ARGUMENT);
  });
  const sized = await by({ sized: true });
  const rsa = await by({ devid: tpm.rsaDevid, area: tpm.rsaDevidArea });
  check("6. a DevID public area with its size prefix is read, and an RSA " +
        "DevID attests", function () {
    attested(sized, at);
    attested(rsa);
  });

  // THE CERTIFIED KEY IS THE CERTIFICATE'S.
  const unbound = await by({ area: otherArea });
  const crossed = await by({ devid: tpm.rsaDevid });
  check("6. a certified key that is not the DevID certificate's is refused, " +
        "of its kind or of another", function () {
    [unbound, crossed].forEach(function (one) {
      refused(one, status.INVALID_ARGUMENT);
      assert.ok(/DevID certificate differs/.test(one.message), K.show(one));
    });
  });
  const flags = [["restricted", evidence.TPM_RESTRICTED],
                 ["fixedTPM", evidence.TPM_FIXED_TPM],
                 ["fixedParent", evidence.TPM_FIXED_PARENT]];
  for (const [name, bit] of flags) {
    const weak = await by({ ak: tpm.akWith(evidence.TPM_AK & ~bit) });
    check("6. an attestation key that is not " + name + " is refused",
          function () {
      refused(weak, status.INVALID_ARGUMENT);
      assert.ok(new RegExp("is not " + name + "$").test(weak.message),
                K.show(weak));
    });
  }
  const pss = tpm.akWith(evidence.TPM_AK, true);
  const byPss = await by({ ak: pss });
  const certified = tpm.certify(evidence.eccArea(tpm.devid.key.publicKey),
                                pss);
  certified.signature[certified.signature.length - 1] ^= 1;
  const spoiled = await by({ ak: pss, certified: certified });
  check("6. a certification signed RSA-PSS verifies as that, and a changed " +
        "one is refused", function () {
    attested(byPss, at);
    refused(spoiled, status.INVALID_ARGUMENT);
  });
  log.debug("Leaving tpmDevid().");
}

// 7.
async function httpChallenge(realm) {
  log.debug("Entering httpChallenge().");
  let served = "";
  const web = await K.listener({
    "/.well-known/spiffe/nodeattestor/http_challenge/agent1/challenge":
      function (req, res) {
        res.end(served);
      } });
  const port = Number(new URL(web.origin).port);
  const by = function (host, name, tamper) {
    log.debug("Entering by(). " + host);
    log.debug("Leaving by().");
    return K.attest(realm, "http_challenge", Buffer.from(JSON.stringify({
      hostname: host, agentname: name || "agent1", port: port })),
      function (challengeBytes) {
        served = JSON.parse(challengeBytes.toString("utf8")).nonce +
                 (tamper ? "x" : "");
        return Buffer.from("{}");
      });
  };
  await K.set(realm.id, "spiffe.httpChallengeAllowedDnsPatterns", "");
  const unset = await by(K.HOST);
  check("7. with no host name allowed every agent is refused", function () {
    assert.ok(!unset.ok, K.show(unset));
  });
  await K.set(realm.id, "spiffe.httpChallengeAllowedDnsPatterns",
              "^" + K.HOST.replace(/[.]/g, "\\.") + "$");
  const wrong = await by(K.HOST, "agent1", true);
  const good = await by(K.HOST);
  const selectors = await selectorsAt(realm, good);
  check("7. a host serving something other than the nonce is refused, and " +
        "one serving it is /spire/agent/http_challenge/<host>", function () {
    assert.ok(!wrong.ok, K.show(wrong));
    attested(good, "/spire/agent/http_challenge/" + K.HOST);
    holds(selectors, ["http_challenge:hostname:" + K.HOST]);
  });
  const again = await by(K.HOST);
  check("7. the same host a second time is refused: trust on first use",
        function () {
    assert.ok(!again.ok, K.show(again));
  });
  const before = web.hits.length;
  const elsewhere = await by("10.9.9.9");
  const badName = await by(K.HOST, "9bad.name");
  await K.set(realm.id, "spiffe.httpChallengeAllowNonRootPorts", false);
  const nonRoot = await by(K.HOST);
  check("7. a host no pattern allows, a malformed agent name and a port " +
        "that is not a privileged one are refused, and nothing is fetched",
        function () {
    [elsewhere, badName, nonRoot].forEach(function (one) {
      assert.ok(!one.ok, K.show(one));
    });
    assert.strictEqual(web.hits.length, before);
  });
  web.close();
  log.debug("Leaving httpChallenge().");
}

// The cluster's API server: TokenReview, one pod and its node.
async function apiServer(ca, seen) {
  log.debug("Entering apiServer().");
  const credential = await testCa.listenerCertificate(ca, K.HOST);
  const review = function (user, pod, uid) {
    log.debug("Entering review().");
    log.debug("Leaving review().");
    return { authenticated: true, audiences: ["spire-server"], user: {
      username: "system:serviceaccount:" + user, extra: pod ? {
        "authentication.kubernetes.io/pod-name": [pod],
        "authentication.kubernetes.io/pod-uid": [uid] } : {} } };
  };
  const reviews = new Map([
    ["good", review("spire:spire-agent", "agent-x", "uid-1")],
    ["stale", review("spire:spire-agent", "agent-x", "uid-old")],
    ["other", review("default:nobody")]]);
  const server = https.createServer({ key: credential.key,
                                      cert: credential.cert },
                                    function (req, res) {
    seen.bearer = String(req.headers.authorization || "");
    let body = "";
    req.on("data", function (chunk) {
      body += chunk;
    });
    req.on("end", function () {
      res.setHeader("Content-Type", "application/json");
      if (req.method === "POST" && /tokenreviews$/.test(req.url)) {
        res.end(JSON.stringify({ status: reviews.get(
          JSON.parse(body).spec.token) || { authenticated: false } }));
      } else if (/\/pods\/agent-x$/.test(req.url)) {
        res.end(JSON.stringify({ metadata: { uid: "uid-1",
          labels: { app: "spire", team: "x" } },
          spec: { nodeName: "node-a" }, status: { hostIP: "10.0.0.7" } }));
      } else if (/\/nodes\/node-a$/.test(req.url)) {
        res.end(JSON.stringify({ metadata: { uid: "node-uid-a",
          labels: { zone: "z1", other: "o" } } }));
      } else {
        res.statusCode = HttpStatus.NOT_FOUND;
        res.end("{}");
      }
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  log.debug("Leaving apiServer().");
  return server;
}

// 8.
async function kubernetes(realm) {
  log.debug("Entering kubernetes().");
  const shared = testCa.caLocation();
  if (!shared) {
    log.warn("8. SKIPPED (k8s_psat): this run shares no directory with the " +
             "service, so its API server's CA and token cannot be named: " +
             testCa.skipReason());
    log.debug("Leaving kubernetes(). Skipped.");
    return;
  }
  const seen = {};
  const ca = await testCa.makeCa();
  const server = await apiServer(ca, seen);
  const file = function (name, text) {
    log.debug("Entering file().");
    const leaf = "spiffe-psat-" + K.STAMP + "-" + name;
    fs.mkdirSync(shared.dir, { recursive: true });
    fs.writeFileSync(path.join(shared.dir, leaf), text, { mode: 0o644 });
    log.debug("Leaving file().");
    return path.posix.join(path.posix.dirname(shared.serviceFile), leaf);
  };
  await K.set(realm.id, "spiffe.k8sPsatClusters", JSON.stringify({ prod: {
    serviceAccountAllowList: ["spire:spire-agent"],
    apiServer: "https://" + K.HOST + ":" + server.address().port,
    caFile: file("ca.crt", ca.certPem),
    tokenFile: file("token", "reviewer-token\n"),
    allowedNodeLabelKeys: ["zone"], allowedPodLabelKeys: ["app"] } }));
  const by = function (token, cluster) {
    log.debug("Entering by(). " + token);
    log.debug("Leaving by().");
    return K.attest(realm, "k8s_psat", Buffer.from(JSON.stringify({
      cluster: cluster || "prod", token: token })));
  };
  const good = await by("good");
  const bearer = seen.bearer;
  const selectors = await selectorsAt(realm, good);
  check("8. a pod's projected token is reviewed with the reviewer's own, and " +
        "the agent is /spire/agent/k8s_psat/<cluster>/<node uid>",
        function () {
    attested(good, "/spire/agent/k8s_psat/prod/node-uid-a");
    assert.strictEqual(bearer, "Bearer reviewer-token");
  });
  check("8. with the cluster, account, pod and node selectors, and only the " +
        "labels allowed", function () {
    holds(selectors, ["k8s_psat:cluster:prod", "k8s_psat:agent_ns:spire",
      "k8s_psat:agent_sa:spire-agent", "k8s_psat:agent_pod_name:agent-x",
      "k8s_psat:agent_pod_uid:uid-1", "k8s_psat:agent_node_name:node-a",
      "k8s_psat:agent_node_uid:node-uid-a",
      "k8s_psat:agent_node_label:zone:z1",
      "k8s_psat:agent_pod_label:app:spire"]);
    assert.ok(!/other:o|team:x/.test(selectors.join(" ")),
              JSON.stringify(selectors));
  });
  const wrongs = [["a token bound to a pod that is gone", await by("stale")],
    ["a service account outside the allow list", await by("other")],
    ["a token the cluster does not authenticate", await by("bad")]];
  const cluster = await by("good", "staging");
  server.close();
  wrongs.forEach(function (one) {
    check("8. " + one[0] + " is refused", function () {
      assert.ok(!one[1].ok, K.show(one[1]));
    });
  });
  check("8. a cluster the realm does not know is INVALID_ARGUMENT",
        function () {
    refused(cluster, status.INVALID_ARGUMENT);
  });
  log.debug("Leaving kubernetes().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving SPIFFE node attestation at " + K.base);
  const root = await evidence.root("CN=x509pop root");
  const realm = await K.spiffeRealm("spattest", "development", {
    server: PORT, overrides: {
      "spiffe.nodeAttestors": "join_token,x509pop,sshpop,tpm_devid,bogus",
      "spiffe.x509popCaBundle": root.cert.pem } });
  if (!realm.target) {
    declineToRun(log, "this runner cannot reach the realm's own SPIRE " +
                      "Server API port, " + realm.serverPort + ".");
    log.debug("Leaving test(). Skipped.");
    return;
  }
  const ec = await evidence.leaf("CN=Node-One", root, "ecdsa", {
    subjectAltName: { present: true, critical: false, names: [
      { kind: "uri", value: "x509pop://" + realm.td +
                            "/datacenter/us-east" },
      { kind: "ip", value: "192.0.2.77" }] } });
  await conversation(realm, ec);
  await joinTokens(realm);
  await x509pop(realm, root, ec);
  await sshpop(realm);
  await tpmDevid(realm, root);
  await K.set(realm.id, "spiffe.nodeAttestors",
              "join_token,http_challenge,k8s_psat");
  await httpChallenge(realm);
  await kubernetes(realm);
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_spiffe_attestation")
  .description("SPIFFE node attestation over the SPIRE Server API: join " +
    "tokens, x509pop, sshpop, tpm_devid, http_challenge and k8s_psat, with " +
    "their refusals.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.mainWithSpiffe(test, 48);
