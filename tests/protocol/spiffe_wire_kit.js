// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: spiffe_wire_kit.js
//
// ===========================================================================
// THE PLUMBING OF THE D12 SPIFFE JOBS (#444, phase 9) — A HELPER, NOT A JOB.
//
// `sts_spiffe_attestation.js`, `sts_spiffe_registry.js`,
// `sts_spiffe_realms.js` and `sts_spiffe_model_wire.js` carry the in-process
// SPIFFE files over the wire, each in throwaway realms with SPIFFE sockets
// of their own. What they share is here: a realm whose listeners are up, a
// gRPC client per call over the protos in `spiffe/protos`, a certification
// request, the node attestation conversation and an agent's registry row.
// It stands on `oauth_wire_kit.js`, whose `kit()` it extends.
//
// THE SERVER IS VERIFIED AGAINST THE REALM'S TRUST ANCHORS AND ITS SPIFFE ID,
// never the web PKI, as a SPIFFE client does.
//
// THE PORTS are STS_SPIFFE_TEST_PORT_BASE (8195) and the ones after it; each
// job names its own offsets, so two jobs never want one port. A runner that
// cannot reach a realm's own socket is SKIPPED with the reason, and only
// when the service itself says the listener is bound.
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const assert = require("assert");
const net = require("net");
const nodeCrypto = require("crypto");
const path = require("path");
const grpc = require("@grpc/grpc-js");
const protoLoader = require("@grpc/proto-loader");
const wire = require("./oauth_wire_kit.js");

const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));

const PROTO_DIR = path.join(__dirname, "..", "..", "spiffe", "protos");
const LOAD_OPTIONS = { keepCase: true, longs: String, enums: String,
                       defaults: true, oneofs: true,
                       includeDirs: [PROTO_DIR] };
const SERVER_PROTOS = ["entry", "agent", "bundle", "svid", "trustdomain",
                       "debug"]
  .map(function (name) {
    return "spire/api/server/" + name + "/v1/" + name + ".proto";
  });
const CHANNEL_OPTIONS = { "grpc.use_local_subchannel_pool": 1 };
const DEADLINE_MS = 20000;
const LISTEN_MS = 60000;
const PORT_BASE = Number(process.env.STS_SPIFFE_TEST_PORT_BASE || 8195);

function spiffeKit(name) {
  const k = wire.kit(name);
  const log = k.log;
  log.debug("Entering spiffeKit(). " + name);
  const made = [];

  function loadServices() {
    log.debug("Entering loadServices().");
    const workload = grpc.loadPackageDefinition(
      protoLoader.loadSync("workloadapi.proto", LOAD_OPTIONS));
    const server = grpc.loadPackageDefinition(
      protoLoader.loadSync(SERVER_PROTOS, LOAD_OPTIONS)).spire.api.server;
    const broker = grpc.loadPackageDefinition(
      protoLoader.loadSync("brokerapi.proto", LOAD_OPTIONS));
    log.debug("Leaving loadServices().");
    return { Workload: workload.SpiffeWorkloadAPI,
             Broker: broker.spiffe.broker.API, Debug: server.debug.v1.Debug,
             Entry: server.entry.v1.Entry, Agent: server.agent.v1.Agent,
             Bundle: server.bundle.v1.Bundle, Svid: server.svid.v1.SVID,
             TrustDomain: server.trustdomain.v1.TrustDomain };
  }
  const svc = loadServices();

  function reachable(host, port) {
    log.debug("Entering reachable().");
    log.debug("Leaving reachable().");
    return new Promise(function (resolve) {
      const socket = net.connect(port, host);
      const done = function (answer) {
        socket.destroy();
        resolve(answer);
      };
      socket.setTimeout(5000, function () {
        done(false);
      });
      socket.on("connect", function () {
        done(true);
      });
      socket.on("error", function () {
        done(false);
      });
    });
  }

  async function state(id) {
    log.debug("Entering state().");
    const r = await k.send(k.rb(id) + "/admin-api/spiffe");
    assert.ok(r.json && r.json.trustDomain, r.status + " " +
              r.text.slice(0, 300));
    log.debug("Leaving state().");
    return r.json;
  }

  function listenerOf(json, kind, port) {
    log.debug("Entering listenerOf().");
    log.debug("Leaving listenerOf().");
    return ((json.listeners || {})[kind] || []).filter(function (one) {
      return one.listening && Number(one.port) === Number(port);
    })[0] || null;
  }

  // Where a client reaches a listener: the address it reports, then the
  // service's own host (`sts_spiffe_broker.js` says why both). "" when
  // neither answers.
  async function addressOf(listener) {
    log.debug("Entering addressOf().");
    const port = Number(listener.port);
    const bound = String(listener.address).replace(/:\d+$/, "")
      .replace(/^\[|\]$/g, "");
    const hosts = [new URL(k.base).hostname];
    if (bound && bound !== "0.0.0.0" && bound !== "::") {
      hosts.unshift(bound);
    }
    for (let i = 0; i < hosts.length; i++) {
      if (await reachable(hosts[i], port)) {
        log.debug("Leaving addressOf(). " + hosts[i]);
        return hosts[i] + ":" + port;
      }
    }
    log.debug("Leaving addressOf(). Not reachable.");
    return "";
  }

  // The realm asked again until `kind` listens on `port`: a realm's sockets
  // are bound once its certificate authority branch exists.
  async function listening(id, kind, port) {
    log.debug("Entering listening(). " + kind);
    const until = Date.now() + LISTEN_MS;
    let json = await state(id);
    while (!listenerOf(json, kind, port) && Date.now() < until) {
      await k.sleep(250);
      json = await state(id);
    }
    const found = listenerOf(json, kind, port);
    assert.ok(found, id + ": " + kind + " never listened on " + port + ": " +
              JSON.stringify(json.listeners).slice(0, 800));
    log.debug("Leaving listening().");
    return { json: json, listener: found };
  }

  // A THROWAWAY REALM WITH SPIFFE ON. `o.server` and `o.workload` are port
  // offsets; an absent one leaves that TCP listener off, and no realm of a
  // job binds a Unix socket. `target` is "" where this runner cannot reach
  // the realm's SPIRE Server API.
  async function spiffeRealm(prefix, mode, o) {
    log.debug("Entering spiffeRealm(). " + prefix);
    const want = o || {};
    const serverPort = want.server === undefined ? 0
      : PORT_BASE + want.server;
    const workloadPort = want.workload === undefined ? 0
      : PORT_BASE + want.workload;
    const id = await k.realm(prefix, mode, Object.assign({
      "spiffe.serverPort": serverPort, "spiffe.workloadPort": workloadPort,
      "spiffe.workloadSocketEnabled": false,
      "spiffe.serverSocketEnabled": false }, want.overrides || {}));
    made.push(id);
    await k.set(id, "spiffe.enabled", true);
    const realm = { id: id, api: k.rb(id) + "/admin-api", target: "",
                    serverPort: serverPort, workloadPort: workloadPort };
    if (serverPort) {
      const up = await listening(id, "serverApi", serverPort);
      realm.target = await addressOf(up.listener);
    }
    const json = await state(id);
    realm.td = json.trustDomain;
    realm.tdId = "spiffe://" + json.trustDomain;
    realm.anchors = json.authorities.trustAnchors.map(function (one) {
      return one.certificatePem;
    }).join("\n");
    log.debug("Leaving spiffeRealm(). " + realm.target);
    return realm;
  }

  // Every realm this kit made, with SPIFFE off, so its ports are free.
  async function spiffeOff() {
    log.debug("Entering spiffeOff().");
    for (const id of made) {
      try {
        await k.set(id, "spiffe.enabled", false);
      } catch (e) {
        log.debug("Caught in spiffeOff(): " + ((e && e.message) || e));
        log.warn("SPIFFE could not be turned off in " + id + ": " +
                 e.message);
      }
    }
    log.debug("Leaving spiffeOff().");
  }

  // A client of one SPIRE Server API service in `realm`; `who` is
  // `{ certPem, privateKeyPem }`, or null for a caller with no certificate.
  function server(realm, Service, who) {
    log.debug("Entering server().");
    const want = "URI:" + realm.tdId + "/spire/server";
    const credentials = grpc.credentials.createSsl(
      Buffer.from(realm.anchors, "utf8"),
      who ? Buffer.from(who.privateKeyPem, "utf8") : null,
      who ? Buffer.from(who.certPem, "utf8") : null,
      { checkServerIdentity: function (hostname, cert) {
        const names = String((cert && cert.subjectaltname) || "")
          .split(/,\s*/);
        return names.indexOf(want) >= 0 ? undefined
          : new Error("the SPIRE Server API presented " + names.join(", ") +
                      ", not " + want);
      } });
    log.debug("Leaving server().");
    return new Service(realm.target, credentials, CHANNEL_OPTIONS);
  }

  // One unary call on a connection of its own: `{ error, value }`.
  function unary(client, method, request, metadata) {
    log.debug("Entering unary(). " + method);
    log.debug("Leaving unary(). " + method);
    return new Promise(function (resolve) {
      client[method](request, metadata || new grpc.Metadata(),
                     { deadline: Date.now() + DEADLINE_MS },
                     function (error, value) {
        client.close();
        resolve({ error: error || null, value: value || null });
      });
    });
  }

  function keyPair() {
    log.debug("Entering keyPair().");
    const pair = nodeCrypto.generateKeyPairSync("ec",
                                                { namedCurve: "P-256" });
    log.debug("Leaving keyPair().");
    return {
      publicPem: pair.publicKey.export({ type: "spki", format: "pem" }),
      privatePem: pair.privateKey.export({ type: "pkcs8", format: "pem" })
    };
  }

  // A certification request for a fresh key: `{ csr, privateKeyPem }`.
  async function certificationRequest(subject) {
    log.debug("Entering certificationRequest().");
    const pair = keyPair();
    const request = await x509.certificationRequest({
      subject: subject || "CN=agent", publicKeyPem: pair.publicPem,
      privateKeyPem: pair.privatePem });
    log.debug("Leaving certificationRequest().");
    return { csr: Buffer.from(request.der), privateKeyPem: pair.privatePem };
  }

  function pemOf(ders) {
    log.debug("Entering pemOf().");
    log.debug("Leaving pemOf().");
    return ders.map(function (der) {
      return "-----BEGIN CERTIFICATE-----\n" + Buffer.from(der)
        .toString("base64").replace(/(.{64})/g, "$1\n").trim() +
        "\n-----END CERTIFICATE-----\n";
    }).join("");
  }

  // A CONVERSATION WITH AttestAgent. `messages` are written at once, in
  // order; `answer(challenge)` is what a challenge is answered with: bytes
  // for a challenge_response, `{ message }` for a message written as it is,
  // or null to end the stream there. `endAtOnce` half-closes after the first
  // messages. Resolves with every event, and the result or the error.
  function converse(realm, messages, answer, endAtOnce) {
    log.debug("Entering converse().");
    const client = server(realm, svc.Agent, null);
    log.debug("Leaving converse().");
    return new Promise(function (resolve) {
      const stream = client.AttestAgent(
        { deadline: Date.now() + DEADLINE_MS });
      const out = { challenges: 0, result: null, error: null };
      let settled = false;
      const done = function () {
        if (settled) {
          return;
        }
        settled = true;
        client.close();
        resolve(out);
      };
      stream.on("data", function (message) {
        if (message.challenge && message.challenge.length) {
          out.challenges += 1;
          Promise.resolve(answer ? answer(Buffer.from(message.challenge))
                                 : null).then(function (reply) {
            if (reply === null) {
              stream.end();
            } else if (Buffer.isBuffer(reply)) {
              stream.write({ challenge_response: reply });
            } else {
              stream.write(reply.message);
            }
          }).catch(function (e) {
            log.debug("Caught in converse(): " + ((e && e.message) || e));
            out.error = { code: -1, details: "this job could not answer the " +
                          "challenge: " + ((e && e.stack) || e) };
            stream.cancel();
            done();
          });
          return;
        }
        out.result = message.result;
        if (!endAtOnce) {
          stream.end();
        }
      });
      stream.on("error", function (error) {
        if (!out.error) {
          out.error = error;
        }
        done();
      });
      stream.on("end", done);
      messages.forEach(function (one) {
        stream.write(one);
      });
      if (endAtOnce) {
        stream.end();
      }
    });
  }

  function paramsOf(type, payload, csr) {
    log.debug("Entering paramsOf().");
    log.debug("Leaving paramsOf().");
    return { params: { data: { type: type, payload: payload },
                       params: { csr: csr } } };
  }

  // ONE ATTESTATION: `{ ok, path, id, reattestable, identity }`, or
  // `{ ok: false, code, message }`.
  async function attest(realm, type, payload, answer) {
    log.debug("Entering attest(). " + type);
    const key = await certificationRequest();
    const a = await converse(realm, [paramsOf(type, payload, key.csr)],
                             answer);
    if (a.error || !a.result) {
      const error = a.error || { code: -1, details: "no answer" };
      log.debug("Leaving attest(). " + error.code + " " + error.details);
      return { ok: false, code: error.code, message: error.details,
               challenges: a.challenges };
    }
    const at = a.result.svid.id.path;
    log.debug("Leaving attest(). " + at);
    return { ok: true, path: at, id: realm.tdId + at,
             reattestable: a.result.reattestable, challenges: a.challenges,
             chain: a.result.svid.cert_chain,
             identity: { certPem: pemOf(a.result.svid.cert_chain),
                         privateKeyPem: key.privateKeyPem } };
  }

  // A join token minted through `/admin-api`.
  async function joinToken(realm, body) {
    log.debug("Entering joinToken().");
    const r = await k.ok(realm.api + "/spiffe/agents/join-token",
                         body || { ttl: 600 }, "minted a join token");
    const token = String(r.token || r.value || "");
    assert.ok(token, "the answer carries a token");
    log.debug("Leaving joinToken().");
    return token;
  }

  // A node that attested with a join token of its own.
  async function agent(realm) {
    log.debug("Entering agent().");
    const node = await attest(realm, "join_token",
                              Buffer.from(await joinToken(realm)));
    assert.ok(node.ok, "attested an agent: " + show(node));
    log.debug("Leaving agent().");
    return node;
  }

  // AN ADMINISTRATOR OF THE SPIRE SERVER API: a node named in the realm's
  // `spiffe.adminIds`, whose SVID then authorizes the admin rows.
  async function administrator(realm) {
    log.debug("Entering administrator().");
    const node = await agent(realm);
    await k.set(realm.id, "spiffe.adminIds", node.id);
    log.debug("Leaving administrator().");
    return node.identity;
  }

  // The agent's registry row, or null.
  async function agentRow(realm, id) {
    log.debug("Entering agentRow().");
    const r = await k.send(realm.api + "/spiffe/agents?q=" +
                           encodeURIComponent(id));
    const rows = (r.json && r.json.agents) || [];
    log.debug("Leaving agentRow().");
    return rows.filter(function (one) {
      return (one.agentId || one.spiffeId || one.id) === id;
    })[0] || null;
  }

  function selectorsOf(row) {
    log.debug("Entering selectorsOf().");
    log.debug("Leaving selectorsOf().");
    return ((row && row.selectors) || []).map(function (one) {
      return typeof one === "string" ? one : one.type + ":" + one.value;
    });
  }

  // A SPIFFE ID as the protos write it.
  function idOf(id) {
    log.debug("Entering idOf().");
    const at = /^spiffe:\/\/([^/]+)(\/.*)?$/.exec(id);
    log.debug("Leaving idOf().");
    return { trust_domain: at[1], path: at[2] || "" };
  }

  // `main()` for a job of realms with SPIFFE on: they are turned off at the
  // end, and a job that declined to run ends with the runner's code for it.
  function mainWithSpiffe(test, floor) {
    log.debug("Entering mainWithSpiffe().");
    k.main(async function () {
      try {
        await test();
      } finally {
        await spiffeOff();
      }
      if (process.exitCode) {
        process.exit(process.exitCode);
      }
    }, floor);
    log.debug("Leaving mainWithSpiffe().");
  }

  // The port at an offset from this run's base.
  function portOf(offset) {
    log.debug("Entering portOf().");
    log.debug("Leaving portOf().");
    return PORT_BASE + offset;
  }

  function show(value) {
    log.debug("Entering show().");
    const text = JSON.stringify(value, function (key, one) {
      return key === "identity" || key === "chain" ? undefined : one;
    });
    log.debug("Leaving show().");
    return String(text).slice(0, 1200);
  }

  log.debug("Leaving spiffeKit().");
  return Object.assign({}, k, {
    svc: svc, status: grpc.status, x509: x509, state: state,
    listenerOf: listenerOf, addressOf: addressOf, listening: listening,
    reachable: reachable, spiffeRealm: spiffeRealm, spiffeOff: spiffeOff,
    server: server, unary: unary, keyPair: keyPair, pemOf: pemOf,
    certificationRequest: certificationRequest, converse: converse,
    paramsOf: paramsOf, attest: attest, joinToken: joinToken, agent: agent,
    administrator: administrator, agentRow: agentRow,
    selectorsOf: selectorsOf, idOf: idOf, show: show, grpc: grpc,
    mainWithSpiffe: mainWithSpiffe, portOf: portOf
  });
}

module.exports = { spiffeKit: spiffeKit };
