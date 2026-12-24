// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_spiffe_model_wire.js
//
// ===========================================================================
// WHAT THE SPIFFE ENDPOINTS ANSWER, HELD TO THE RECORDED WIRE, OVER THE WIRE
// (#1579 item 6; #444 D12, phase 9).
//
// `tests/spiffe_model_wire.js` holds every answer of a scripted conversation
// — the bundle endpoint, the Workload API, the SPIRE Server API and the
// Broker API over gRPC, in development and then in product mode — to
// `tests/spiffe_model_wire.snapshot.json`, from a child process, on a
// realm's own Unix sockets. This job has the same conversation, step for
// step and in the same order, with a RUNNING service over TCP, and holds
// every answer to the same record after putting back what only the place of
// the conversation changes (`atThisDoor()`, `leaves()`):
//
//   * the realm and its trust domain: this run's names are the recorded
//     ones;
//   * the authority: a running service issues under its Root where the
//     child's realm signs for itself, so a certificate is compared by its
//     leaf, less its issuer. `sts_spiffe_realms.js` walks the chain;
//   * the caller of the SPIRE Server API: an X509-SVID named in the realm's
//     `spiffe.adminIds`, and no agent, where the record's is the realm's
//     private Unix socket. A refusal names the caller, and GetInfo is the
//     socket's alone;
//   * the workload: selected by its address (`transport:tcp, peer:…`), and
//     the Broker API's process is pid 1 where the service runs, selected by
//     the uid STS_SPIFFE_BROKER_PID_UID says (10001);
//   * the number of entries, which the child's realm began with some of;
//   * what a gRPC library may write either way (`transport()`).
//
// The in-process file's decoding, its placeholders and its comparison are
// its own, copied over. The Broker API's steps are left out, with a
// line in the log, where this runner cannot reach that port.
//
// OWNED HERE (local: true). Its realm is left standing with SPIFFE off.
// ===========================================================================

const assert = require("assert");
const fs = require("fs");
const net = require("net");
const path = require("path");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const { declineToRun } = require("./expectation.js");
const K = require("./spiffe_wire_kit.js").spiffeKit("sts_spiffe_model_wire");
const wireRandom = require("./wire_random.js");

const { log, check, grpc } = K;
const x509 = K.x509;
const SNAPSHOT = path.join(__dirname, "..", "spiffe_model_wire.snapshot.json");
const PORTS = { server: 8, workload: 9, broker: 10 };
const PID_UID = String(process.env.STS_SPIFFE_BROKER_PID_UID || "10001");
const RECORDED_REALM = "spiffe-model-wire";
const RECORDED_DOMAIN = "model-wire.example.test";
const AUTHORITY = "<authority>";
const ADMIN = "/wire/admin";
// The workload's entry, the one created, and in development the one the
// service invented for the caller nothing selected.
const COUNT = { development: 3, product: 2 };
const BROKER = K.svc.Broker;

// ---- what a `bytes` field is, as the in-process file reads one -----------
// Splits concatenated DER into its top-level elements, or null when the
// bytes are not DER all the way through.
const derElements = function (buf) {
  const out = [];
  let at = 0;
  while (at < buf.length) {
    if (buf[at] !== 0x30 || at + 2 > buf.length) {
      return null;
    }
    let len = buf[at + 1];
    let head = 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4 || at + 2 + n > buf.length) {
        return null;
      }
      len = 0;
      for (let i = 0; i < n; i++) {
        len = (len * 256) + buf[at + 2 + i];
      }
      head = 2 + n;
    }
    if (at + head + len > buf.length) {
      return null;
    }
    out.push(buf.slice(at, at + head + len));
    at += head + len;
  }
  return out.length ? out : null;
};

// The key usage bits of a certificate, read off its DER: node does not
// expose them, and they are one of the X509-SVID facts the model states.
const KU_NAMES = ['digitalSignature', 'nonRepudiation', 'keyEncipherment',
                  'dataEncipherment', 'keyAgreement', 'keyCertSign',
                  'cRLSign', 'encipherOnly', 'decipherOnly'];
const keyUsageOf = function (der) {
  const oid = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x0f]);
  const at = der.indexOf(oid);
  if (at < 0) {
    return null;
  }
  let p = at + oid.length;
  let critical = false;
  if (der[p] === 0x01) {
    critical = der[p + 2] !== 0;
    p += 3;
  }
  if (der[p] !== 0x04) {
    return null;
  }
  const bits = der.slice(p + 2, p + 2 + der[p + 1]);
  if (bits[0] !== 0x03) {
    return null;
  }
  const value = bits.slice(3, 3 + bits[1] - 1);
  const names = [];
  KU_NAMES.forEach(function (name, i) {
    const byte = value[Math.floor(i / 8)] || 0;
    if (byte & (0x80 >> (i % 8))) {
      names.push(name);
    }
  });
  return { critical: critical, usages: names };
};

const describeCertificate = function (der) {
  const cert = new nodeCrypto.X509Certificate(der);
  return {
    certificate: true,
    subject: cert.subject,
    issuer: cert.issuer,
    san: cert.subjectAltName || null,
    ca: cert.ca,
    keyUsage: keyUsageOf(der),
    extKeyUsage: cert.keyUsage || null,
    keyType: cert.publicKey.asymmetricKeyType,
    lifetime: Math.round((Date.parse(cert.validTo) -
                          Date.parse(cert.validFrom)) / 1000)
  };
};

const describeBytes = function (buf) {
  if (!buf.length) {
    return '<empty>';
  }
  const text = buf.toString('utf8');
  if (text.charAt(0) === '{') {
    try {
      return { json: JSON.parse(text) };
    } catch {
      // not JSON; described below
    }
  }
  const elements = derElements(buf);
  if (elements) {
    try {
      return elements.map(describeCertificate);
    } catch {
      // Not certificates: tried as a private key next.
      try {
        const key = nodeCrypto.createPrivateKey({ key: buf, format: 'der',
                                                  type: 'pkcs8' });
        return { privateKey: key.asymmetricKeyType };
      } catch {
        // Not a private key: tried as a public key next.
        try {
          const key = nodeCrypto.createPublicKey({ key: buf, format: 'der',
                                                   type: 'spki' });
          return { publicKey: key.asymmetricKeyType };
        } catch {
          // None of the three: described by its length alone.
          return '<der:' + elements.length + '>';
        }
      }
    }
  }
  return '<bytes>';
};

const describeJwt = function (token) {
  const parts = String(token).split('.');
  const decode = function (part) {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  };
  return { jwt: { header: decode(parts[0]), claims: decode(parts[1]) } };
};

const plain = function (value, key) {
  // A JWK's certificate chain is base64 DER (RFC 7517 section 4.7).
  if (key === 'x5c' && Array.isArray(value)) {
    return value.map(function (one) {
      return describeCertificate(Buffer.from(String(one), 'base64'));
    });
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return describeBytes(Buffer.from(value));
  }
  if (Array.isArray(value)) {
    return value.map(function (one) {
      return plain(one);
    });
  }
  if (value && typeof value === 'object') {
    const out = {};
    Object.keys(value).sort().forEach(function (name) {
      out[name] = plain(value[name], name);
    });
    return out;
  }
  if (typeof value === 'string' &&
      /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+$/.test(value)) {
    try {
      return describeJwt(value);
    } catch {
      // Not a decodable JWT: recorded as it is.
      return value;
    }
  }
  return value;
};

const trailers = function (metadata) {
  if (!metadata || typeof metadata.getMap !== 'function') {
    return {};
  }
  const map = metadata.getMap();
  const out = {};
  Object.keys(map).sort().forEach(function (key) {
    if (key === 'date') {
      return;
    }
    const value = map[key];
    // A binary value as its printable characters, each other byte a dot:
    // a google.rpc.Status reads as its type URL and its reason.
    out[key] = Buffer.isBuffer(value)
      ? value.toString('latin1').replace(/[^\x20-\x7e]/g, '.') : value;
  });
  return out;
};


// ---- the calls -------------------------------------------------------------

function client(Service, address, credentials) {
  log.debug("Entering client().");
  log.debug("Leaving client().");
  return new Service(address,
                     credentials || grpc.credentials.createInsecure(),
                     { "grpc.use_local_subchannel_pool": 1 });
}

function header(name) {
  log.debug("Entering header().");
  const metadata = new grpc.Metadata();
  metadata.set(name, "true");
  log.debug("Leaving header().");
  return metadata;
}

function workloadHeader() {
  log.debug("Entering workloadHeader().");
  log.debug("Leaving workloadHeader().");
  return header("workload.spiffe.io");
}

function brokerHeader() {
  log.debug("Entering brokerHeader().");
  log.debug("Leaving brokerHeader().");
  return header("broker.spiffe.io");
}

const unary = function (c, method, request, metadata) {
  return new Promise(function (resolve) {
    let reply = null;
    let error = null;
    const call = c[method](request, metadata || new grpc.Metadata(),
                           { deadline: Date.now() + 30000 },
                           function (err, answer) {
      error = err;
      reply = answer;
    });
    call.on('status', function (s) {
      setImmediate(function () {
        resolve({ code: s.code, details: s.details,
                  trailers: trailers(s.metadata),
                  messages: error ? [] : [plain(reply)] });
      });
    });
  });
};
// A server stream's FIRST message, then a cancel: the stream stays open
// and re-sends on rotation, which is not this record's subject.
const first = function (c, method, request, metadata) {
  return new Promise(function (resolve) {
    const stream = c[method](request, metadata || new grpc.Metadata());
    let done = false;
    stream.on('data', function (message) {
      if (!done) {
        done = true;
        resolve({ code: 0, details: '(first message)', trailers: {},
                  messages: [plain(message)] });
        stream.cancel();
      }
    });
    stream.on('error', function (err) {
      if (!done) {
        done = true;
        resolve({ code: err.code, details: err.details,
                  trailers: trailers(err.metadata), messages: [] });
      }
    });
    stream.on('status', function () {
      // ends after the error or the cancel
    });
  });
};
// A bidirectional stream with one message and a half-close.
const bidi = function (c, method, request) {
  return new Promise(function (resolve) {
    const stream = c[method](new grpc.Metadata());
    const messages = [];
    let error = null;
    stream.on('data', function (message) {
      messages.push(plain(message));
    });
    stream.on('error', function (err) {
      error = err;
    });
    stream.on('status', function (s) {
      setImmediate(function () {
        resolve({ code: s.code, details: s.details,
                  trailers: trailers(s.metadata),
                  messages: error ? [] : messages });
      });
    });
    stream.write(request);
    stream.end();
  });
};

const PID_URL = 'type.googleapis.com/spiffe.broker.WorkloadPIDReference';
const varint = function (n) {
  const out = [];
  let v = n;
  while (v > 0x7f) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return Buffer.from(out);
};
const pidRef = function (pid) {
  return { reference: { type_url: PID_URL,
                        value: Buffer.concat([varint(1 << 3),
                                              varint(pid)]) } };
};


// ---- the realm ------------------------------------------------------------

async function bundleEndpoint(realm) {
  log.debug("Entering bundleEndpoint().");
  const r = await K.send(K.rb(realm.id) + "/spiffe/bundle");
  const headers = {};
  ["cache-control", "content-type"].forEach(function (name) {
    headers[name] = r.headers.get ? r.headers.get(name) : r.headers[name];
  });
  log.debug("Leaving bundleEndpoint().");
  return { status: r.status, headers: headers,
           body: r.json || r.text.slice(0, 200) };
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

function workloadEntry(realm, tag, at) {
  log.debug("Entering workloadEntry().");
  log.debug("Leaving workloadEntry().");
  return K.ok(realm.api + "/spiffe/entries/create", {
    spiffeId: realm.tdId + tag + "/workload",
    selectors: "transport:tcp, peer:" + at.peer, hint: "wire"
  }, "made the workload's entry");
}

async function requestFor(pair, subjectAltName) {
  log.debug("Entering requestFor().");
  const csr = await x509.certificationRequest({ subject: "CN=wire-probe",
    publicKeyPem: pair.publicPem, privateKeyPem: pair.privatePem,
    subjectAltName: subjectAltName });
  log.debug("Leaving requestFor().");
  return Buffer.from(csr.der);
}

function csrFor(subjectAltName) {
  log.debug("Entering csrFor().");
  log.debug("Leaving csrFor().");
  return requestFor(K.keyPair(), subjectAltName);
}

// An X509-SVID for `id`, minted by the realm's administrator.
async function minted(realm, admin, id) {
  log.debug("Entering minted(). " + id);
  const pair = K.keyPair();
  const csr = await requestFor(pair, [{ kind: "uri", value: id }]);
  const r = await K.unary(K.server(realm, K.svc.Svid, admin), "MintX509SVID",
                          { csr: csr, ttl: 3600 });
  assert.ok(!r.error, K.show(r));
  log.debug("Leaving minted().");
  return { certPem: K.pemOf(r.value.svid.cert_chain),
           privateKeyPem: pair.privatePem };
}

// An administrator of the SPIRE Server API that is no agent: its identity is
// minted by one that is, which is then removed, so that the realm holds the
// agents the conversation makes and no other.
async function administrator(realm) {
  log.debug("Entering administrator().");
  const first = await K.administrator(realm);
  const id = realm.tdId + ADMIN;
  const own = await minted(realm, first, id);
  await K.set(realm.id, "spiffe.adminIds", id);
  const agents = await K.unary(K.server(realm, K.svc.Agent, own),
                               "ListAgents", {});
  assert.ok(!agents.error, K.show(agents));
  for (const one of agents.value.agents) {
    const gone = await K.unary(K.server(realm, K.svc.Agent, own),
                               "DeleteAgent", { id: one.id });
    assert.ok(!gone.error, K.show(gone));
  }
  log.debug("Leaving administrator().");
  return own;
}

// Every certificate as its leaf, less its issuer, and an authority as the
// word: what a chain holds above the leaf is the place's. A bundle's key
// follows its authority, so its curve is. An object's members have no order.
function leaves(value) {
  log.debug("Entering leaves().");
  let out = value;
  if (Array.isArray(value)) {
    const items = value.map(leaves);
    const authority = function (one) {
      return one === AUTHORITY ||
             (Array.isArray(one) && one.length === 1 && one[0] === AUTHORITY);
    };
    const others = items.filter(function (one) {
      return !authority(one);
    });
    out = others.length ? others : items;
  } else if (value && typeof value === "object") {
    out = {};
    Object.keys(value).sort().forEach(function (name) {
      out[name] = leaves(value[name]);
    });
    if (value.certificate) {
      delete out.issuer;
      out = value.ca ? AUTHORITY : out;
    } else if (value.use === "x509-svid") {
      delete out.crv;
    }
  }
  log.debug("Leaving leaves().");
  return out;
}

// What a gRPC library may write either way (gRPC over HTTP/2): a call that
// succeeded with no message or with `OK`, and a refusal in the response's
// headers, with its content type, or in trailers after them, without. And
// the sentence on a signature of the wrong size, which a JOSE library says.
function transport(one) {
  log.debug("Entering transport().");
  const out = Object.assign({}, one);
  if (out.code === K.status.OK && out.details === "") {
    out.details = "OK";
  }
  if (out.trailers) {
    out.trailers = Object.assign({}, out.trailers);
    delete out.trailers["content-type"];
  }
  if (out.step === "a bad signature" && out.details) {
    out.details = "<why the signature is refused>";
  }
  log.debug("Leaving transport().");
  return out;
}

// A recorded step as this job's callers are answered.
function atThisDoor(one) {
  log.debug("Entering atThisDoor().");
  const refused = function (method, allowed) {
    return { code: K.status.PERMISSION_DENIED, messages: [],
             details: method + " is allowed to: " + allowed + ". This call " +
               "came from spiffe://" + RECORDED_DOMAIN + ADMIN +
               " over TCP (admin). The rule is SPIRE's own — see GET " +
               "/spiffe for the whole table.",
             trailers: { "content-type": "application/grpc+proto" } };
  };
  let out = leaves(one);
  if (one.method === "PublishWITAuthority") {
    Object.assign(out, refused("Bundle.PublishWITAuthority", "downstream"));
  } else if (one.method === "RenewAgent") {
    Object.assign(out, refused("Agent.RenewAgent", "agent"));
  } else if (one.method === "GetInfo") {
    Object.assign(out, refused("Debug.GetInfo", "local"));
  } else if (one.method === "CountEntries") {
    out = Object.assign({}, out, { messages: [{ count: COUNT[one.mode] }] });
  }
  log.debug("Leaving atThisDoor().");
  return out;
}

// This run's names as the recorded ones.
function asRecorded(realm, wire) {
  log.debug("Entering asRecorded().");
  const text = JSON.stringify(wire)
    .split(realm.td).join(RECORDED_DOMAIN)
    .split(realm.id).join(RECORDED_REALM);
  log.debug("Leaving asRecorded().");
  return JSON.parse(text);
}

// One mode's conversation, as the in-process file has it.
async function conversation(mode, realm, at) {
  log.debug("Entering conversation(). " + mode);
  const wire = [];
  const td = realm.td;
  const tag = mode === "product" ? "/p" : "/d";
  const id = function (p) {
    return realm.tdId + p;
  };
  const anchorDer = new nodeCrypto.X509Certificate(realm.anchors).raw;
  const note = function (inMode, step, service, method, answer) {
    wire.push(Object.assign({ mode: inMode, step: step, service: service,
                              method: method }, answer));
  };
  await K.set(realm.id, "global.mode", mode);
  await clearEntries(realm);
  await workloadEntry(realm, tag, at);

  // ---- the bundle endpoint, over HTTP ----------------------------------
  note(mode, 'the bundle endpoint', 'http', 'GET /spiffe/bundle',
       plain(await bundleEndpoint(realm)));

  // ---- the Workload API ------------------------------------------------
  const w = client(K.svc.Workload, at.workload);
  note(mode, 'an X509-SVID', 'workload', 'FetchX509SVID',
       await first(w, 'FetchX509SVID', {}, workloadHeader()));
  note(mode, 'the X.509 bundles', 'workload', 'FetchX509Bundles',
       await first(w, 'FetchX509Bundles', {}, workloadHeader()));
  const jwt = await unary(w, 'FetchJWTSVID',
                          { audience: ['urn:wire:one', 'urn:wire:two'] },
                          workloadHeader());
  note(mode, 'a JWT-SVID', 'workload', 'FetchJWTSVID', jwt);
  note(mode, 'a JWT-SVID for a named id', 'workload', 'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID',
                   { audience: ['urn:wire:one'],
                     spiffe_id: id(tag + '/workload') },
                   workloadHeader()));
  note(mode, 'no audience', 'workload', 'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID', { audience: [] },
                   workloadHeader()));
  note(mode, 'a blank audience', 'workload', 'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID', { audience: ['  '] },
                   workloadHeader()));
  const badIds = ['not-an-id', 'spiffe://UPPER.example/x',
                  'spiffe://a.test/x/', 'spiffe://a.test/./x',
                  'spiffe://a.test:80/x', 'spiffe://u@a.test/x',
                  'spiffe://a.test/x?q=1', 'spiffe://a.test/%41',
                  'spiffe://a.test/x$y', 'spiffe:///x',
                  'spiffe://a!b.test/x',
                  'spiffe://' + 'a'.repeat(256) + '/x',
                  'spiffe://a.test/' + 'b'.repeat(2048)];
  for (let i = 0; i < badIds.length; i++) {
    note(mode, 'a malformed spiffe_id (' + i + ')', 'workload',
         'FetchJWTSVID',
         await unary(w, 'FetchJWTSVID',
                     { audience: ['urn:wire:one'],
                       spiffe_id: badIds[i] }, workloadHeader()));
  }
  note(mode, 'an id the caller is not entitled to', 'workload',
       'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID',
                   { audience: ['urn:wire:one'],
                     spiffe_id: id('/nobody') }, workloadHeader()));
  note(mode, 'no security header', 'workload', 'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID', { audience: ['urn:wire:one'] }));
  note(mode, 'the JWT bundles', 'workload', 'FetchJWTBundles',
       await first(w, 'FetchJWTBundles', {}, workloadHeader()));
  // The token itself, unnormalised, for ValidateJWTSVID.
  const raw = await new Promise(function (resolve) {
    w.FetchJWTSVID({ audience: ['urn:wire:one'] }, workloadHeader(),
                   function (err, reply) {
      resolve(err ? '' : ((reply.svids || [])[0] || {}).svid || '');
    });
  });
  note(mode, 'a JWT-SVID validated', 'workload', 'ValidateJWTSVID',
       await unary(w, 'ValidateJWTSVID',
                   { audience: 'urn:wire:one', svid: raw },
                   workloadHeader()));
  note(mode, 'the wrong audience', 'workload', 'ValidateJWTSVID',
       await unary(w, 'ValidateJWTSVID',
                   { audience: 'urn:wire:other', svid: raw },
                   workloadHeader()));
  note(mode, 'no audience to validate', 'workload', 'ValidateJWTSVID',
       await unary(w, 'ValidateJWTSVID', { audience: '', svid: raw },
                   workloadHeader()));
  note(mode, 'no token to validate', 'workload', 'ValidateJWTSVID',
       await unary(w, 'ValidateJWTSVID',
                   { audience: 'urn:wire:one', svid: '' },
                   workloadHeader()));
  note(mode, 'a token that is not a JWT', 'workload', 'ValidateJWTSVID',
       await unary(w, 'ValidateJWTSVID',
                   { audience: 'urn:wire:one', svid: 'not.a.jwt' },
                   workloadHeader()));
  const parts = raw.split('.');
  const forged = parts.length === 3
    ? parts[0] + '.' + parts[1] + '.' +
      Buffer.from('forged').toString('base64url')
    : 'x';
  note(mode, 'a bad signature', 'workload', 'ValidateJWTSVID',
       await unary(w, 'ValidateJWTSVID',
                   { audience: 'urn:wire:one', svid: forged },
                   workloadHeader()));
  note(mode, 'a WIT-SVID', 'workload', 'FetchWITSVID',
       await first(w, 'FetchWITSVID', {}, workloadHeader()));
  // Development's loosening switches: no header required, an entry
  // invented for a caller nothing selects. Product answers the default
  // whatever is stored (#104, #181).
  if (mode === 'development') {
    await K.set(realm.id, 'spiffe.requireSecurityHeader', false);
    note(mode, 'no security header, the requirement off', 'workload',
         'FetchJWTSVID',
         await unary(w, 'FetchJWTSVID', { audience: ['urn:wire:one'] }));
    await K.set(realm.id, 'spiffe.requireSecurityHeader', true);
  }
  await clearEntries(realm);
  await K.set(realm.id, 'spiffe.autoCreateEntries', false);
  note(mode, 'a caller nothing selects, invention off', 'workload',
       'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID', { audience: ['urn:wire:one'] },
                   workloadHeader()));
  note(mode, 'an X509-SVID for a caller nothing selects', 'workload',
       'FetchX509SVID',
       await first(w, 'FetchX509SVID', {}, workloadHeader()));
  await K.set(realm.id, 'spiffe.autoCreateEntries', true);
  note(mode, 'a caller nothing selects, invention on', 'workload',
       'FetchJWTSVID',
       await unary(w, 'FetchJWTSVID', { audience: ['urn:wire:one'] },
                   workloadHeader()));
  await clearEntries(realm);
  await workloadEntry(realm, tag, at);

  // ---- the SPIRE Server API, as the realm's administrator -------------
  const entry1 = K.server(realm, K.svc.Entry, at.admin);
  const agent1 = K.server(realm, K.svc.Agent, at.admin);
  const bundle1 = K.server(realm, K.svc.Bundle, at.admin);
  const svid1 = K.server(realm, K.svc.Svid, at.admin);
  const tdc = K.server(realm, K.svc.TrustDomain, at.admin);
  const debug1 = K.server(realm, K.svc.Debug, at.admin);

  note(mode, 'the bundle', 'bundle', 'GetBundle',
       await unary(bundle1, 'GetBundle', {}));
  note(mode, 'the bundle count', 'bundle', 'CountBundles',
       await unary(bundle1, 'CountBundles', {}));
  const fed = 'federated' + tag.slice(1) + '.example.test';
  note(mode, 'a federated bundle created', 'bundle',
       'BatchCreateFederatedBundle',
       await unary(bundle1, 'BatchCreateFederatedBundle', {
         bundle: [{ trust_domain: fed,
                    x509_authorities: [{ asn1: anchorDer }],
                    refresh_hint: 300, sequence_number: 1 },
                  { trust_domain: td,
                    x509_authorities: [{ asn1: anchorDer }] },
                  { trust_domain: 'Not A Domain',
                    x509_authorities: [{ asn1: anchorDer }] }] }));
  note(mode, 'the federated bundles', 'bundle', 'ListFederatedBundles',
       await unary(bundle1, 'ListFederatedBundles', {}));
  note(mode, 'one federated bundle', 'bundle', 'GetFederatedBundle',
       await unary(bundle1, 'GetFederatedBundle', { trust_domain: fed }));
  note(mode, 'a federated bundle nobody created', 'bundle',
       'GetFederatedBundle',
       await unary(bundle1, 'GetFederatedBundle',
                   { trust_domain: 'nobody.example.test' }));
  note(mode, 'federated bundles deleted', 'bundle',
       'BatchDeleteFederatedBundle',
       await unary(bundle1, 'BatchDeleteFederatedBundle',
                   { trust_domains: [fed, 'nobody.example.test'] }));
  note(mode, 'a WIT authority', 'bundle', 'PublishWITAuthority',
       await unary(bundle1, 'PublishWITAuthority', {}));

  const created = await unary(entry1, 'BatchCreateEntry', {
    entries: [{ spiffe_id: K.idOf(id(tag + '/created')),
                parent_id: K.idOf(realm.tdId + '/spire/server'),
                selectors: [{ type: 'unix', value: 'uid:4242' }],
                x509_svid_ttl: 600, hint: 'made' },
              { spiffe_id: { trust_domain: td, path: '/spire/reserved' },
                parent_id: K.idOf(id('/spire/server')),
                selectors: [{ type: 'unix', value: 'uid:1' }] },
              { spiffe_id: { trust_domain: 'other.example.test',
                             path: '/x' },
                parent_id: K.idOf(id('/spire/server')),
                selectors: [{ type: 'unix', value: 'uid:1' }] },
              { spiffe_id: K.idOf(id(tag + '/no-selectors')),
                parent_id: K.idOf(id('/spire/server')), selectors: [] }] });
  note(mode, 'entries created', 'entry', 'BatchCreateEntry', created);
  const createdId = await new Promise(function (resolve) {
    entry1.ListEntries({ filter: { by_spiffe_id:
                                     K.idOf(id(tag + '/created')) } },
                       function (err, reply) {
      resolve(err ? '' : (((reply.entries || [])[0]) || {}).id || '');
    });
  });
  note(mode, 'the entry count', 'entry', 'CountEntries',
       await unary(entry1, 'CountEntries', {}));
  note(mode, 'the entries, by SPIFFE ID', 'entry', 'ListEntries',
       await unary(entry1, 'ListEntries',
                   { filter: { by_spiffe_id:
                                 K.idOf(id(tag + '/created')) } }));
  note(mode, 'the entries, by selector', 'entry', 'ListEntries',
       await unary(entry1, 'ListEntries',
                   { filter: { by_selectors: {
                     selectors: [{ type: 'unix', value: 'uid:4242' }],
                     match: 'MATCH_EXACT' } } }));
  note(mode, 'one entry', 'entry', 'GetEntry',
       await unary(entry1, 'GetEntry', { id: createdId }));
  note(mode, 'an entry nobody created', 'entry', 'GetEntry',
       await unary(entry1, 'GetEntry', { id: 'no-such-entry' }));
  note(mode, 'an entry updated', 'entry', 'BatchUpdateEntry',
       await unary(entry1, 'BatchUpdateEntry', {
         entries: [{ id: createdId, hint: 'changed',
                     x509_svid_ttl: 900 },
                   { id: 'no-such-entry', hint: 'x' }],
         input_mask: { hint: true, x509_svid_ttl: true } }));
  note(mode, 'entries deleted', 'entry', 'BatchDeleteEntry',
       await unary(entry1, 'BatchDeleteEntry',
                   { ids: [createdId, 'no-such-entry'] }));

  const joined = await unary(agent1, 'CreateJoinToken', { ttl: 600 });
  note(mode, 'a join token', 'agent', 'CreateJoinToken', joined);
  note(mode, 'a join token with no lifetime', 'agent', 'CreateJoinToken',
       await unary(agent1, 'CreateJoinToken', { ttl: 0 }));
  const joinToken = await new Promise(function (resolve) {
    agent1.CreateJoinToken({ ttl: 600 }, function (err, reply) {
      resolve(err ? '' : reply.value);
    });
  });
  note(mode, 'an agent attested', 'agent', 'AttestAgent',
       await bidi(agent1, 'AttestAgent', { params: {
         data: { type: 'join_token',
                 payload: Buffer.from(joinToken, 'utf8') },
         params: { csr: await csrFor() } } }));
  note(mode, 'a spent join token', 'agent', 'AttestAgent',
       await bidi(agent1, 'AttestAgent', { params: {
         data: { type: 'join_token',
                 payload: Buffer.from(joinToken, 'utf8') },
         params: { csr: await csrFor() } } }));
  note(mode, 'an attestation with no type', 'agent', 'AttestAgent',
       await bidi(agent1, 'AttestAgent', { params: {
         data: { type: '', payload: Buffer.from('x') },
         params: { csr: await csrFor() } } }));
  note(mode, 'an attestor nobody configured', 'agent', 'AttestAgent',
       await bidi(agent1, 'AttestAgent', { params: {
         data: { type: 'aws_iid', payload: Buffer.from('x') },
         params: { csr: await csrFor() } } }));
  note(mode, 'an attestation with no CSR', 'agent', 'AttestAgent',
       await bidi(agent1, 'AttestAgent', { params: {
         data: { type: 'join_token', payload: Buffer.from('x') },
         params: {} } }));
  note(mode, 'a challenge response nobody asked for', 'agent',
       'AttestAgent',
       await bidi(agent1, 'AttestAgent',
                  { challenge_response: Buffer.from('x') }));
  note(mode, 'the agent count', 'agent', 'CountAgents',
       await unary(agent1, 'CountAgents', {}));
  note(mode, 'the agents', 'agent', 'ListAgents',
       await unary(agent1, 'ListAgents', {}));
  note(mode, 'an agent nobody attested', 'agent', 'GetAgent',
       await unary(agent1, 'GetAgent',
                   { id: K.idOf(id('/spire/agent/none/x')) }));
  note(mode, 'a renewal on the local socket', 'agent', 'RenewAgent',
       await unary(agent1, 'RenewAgent',
                   { params: { csr: await csrFor() } }));
  note(mode, 'a renewal with no CSR', 'agent', 'RenewAgent',
       await unary(agent1, 'RenewAgent', { params: {} }));

  note(mode, 'an X509-SVID minted', 'svid', 'MintX509SVID',
       await unary(svid1, 'MintX509SVID', {
         csr: await csrFor([{ kind: 'uri', value: id(tag + '/minted') }]),
         ttl: 300 }));
  note(mode, 'an X509-SVID with no CSR', 'svid', 'MintX509SVID',
       await unary(svid1, 'MintX509SVID', {}));
  note(mode, 'an X509-SVID with no SPIFFE ID', 'svid', 'MintX509SVID',
       await unary(svid1, 'MintX509SVID', { csr: await csrFor() }));
  note(mode, 'a JWT-SVID minted', 'svid', 'MintJWTSVID',
       await unary(svid1, 'MintJWTSVID', { id: K.idOf(id(tag + '/jwt')),
                                           audience: ['urn:wire:mint'],
                                           ttl: 300 }));
  note(mode, 'a JWT-SVID with no id', 'svid', 'MintJWTSVID',
       await unary(svid1, 'MintJWTSVID', { audience: ['urn:wire:mint'] }));
  note(mode, 'a JWT-SVID with no audience', 'svid', 'MintJWTSVID',
       await unary(svid1, 'MintJWTSVID', { id: K.idOf(id(tag + '/jwt')) }));
  note(mode, 'a WIT-SVID minted', 'svid', 'MintWITSVID',
       await unary(svid1, 'MintWITSVID', {}));

  note(mode, 'the federation relationships', 'trustdomain',
       'ListFederationRelationships',
       await unary(tdc, 'ListFederationRelationships', {}));
  note(mode, 'a bundle refreshed', 'trustdomain', 'RefreshBundle',
       await unary(tdc, 'RefreshBundle',
                   { trust_domain: 'federated.example.test' }));
  note(mode, 'the server\'s information', 'debug', 'GetInfo',
       await unary(debug1, 'GetInfo', {}));

  [w, entry1, agent1, bundle1, svid1, tdc, debug1].forEach(function (c) {
    c.close();
  });

  // ---- the Broker API, on the realm's mutual-TLS port ----------------
  if (!at.broker) {
    log.debug("Leaving conversation(). No Broker API reached.");
    return wire;
  }
  const brokerSvid = await minted(realm, at.admin, id(tag + '/broker'));
  const strangerSvid = await minted(realm, at.admin, id(tag + '/stranger'));
  await K.ok(realm.api + "/spiffe/brokers/set",
             { id: id(tag + "/broker"), referenceTypes: ["pid"] },
             "authorized the broker");
  await K.ok(realm.api + "/spiffe/entries/create",
             { spiffeId: id(tag + "/workload"),
               selectors: "unix:uid:" + PID_UID, hint: "wire" }, "made the pid's entry");
  const verify = { checkServerIdentity: function (host, cert) {
    return String(cert.subjectaltname || '').indexOf('URI:' +
                                                      realm.tdId + '/spire/server') >= 0
      ? undefined : new Error('not ' + realm.tdId + '/spire/server');
  } };
  const connect = function (svid) {
    return client(BROKER, at.broker, grpc.credentials.createSsl(
      Buffer.from(realm.anchors),
      svid ? Buffer.from(svid.privateKeyPem) : null,
      svid ? Buffer.from(svid.certPem) : null, verify));
  };
  const b = connect(brokerSvid);
  note(mode, 'no broker header', 'broker', 'FetchJWTSVID',
       await unary(b, 'FetchJWTSVID',
                   { reference: pidRef(1),
                     audience: ['urn:wire:broker'] }));
  const anonymous = connect(null);
  note(mode, 'no client certificate', 'broker', 'FetchJWTSVID',
       await unary(anonymous, 'FetchJWTSVID',
                   { reference: pidRef(1),
                     audience: ['urn:wire:broker'] }, brokerHeader()));
  anonymous.close();
  const stranger = connect(strangerSvid);
  note(mode, 'a caller that is no broker', 'broker', 'FetchJWTSVID',
       await unary(stranger, 'FetchJWTSVID',
                   { reference: pidRef(1),
                     audience: ['urn:wire:broker'] }, brokerHeader()));
  stranger.close();
  note(mode, 'a JWT-SVID for a pid', 'broker', 'FetchJWTSVID',
       await unary(b, 'FetchJWTSVID',
                   { reference: pidRef(1),
                     audience: ['urn:wire:broker'] }, brokerHeader()));
  note(mode, 'no audience for a pid', 'broker', 'FetchJWTSVID',
       await unary(b, 'FetchJWTSVID',
                   { reference: pidRef(1), audience: [] },
                   brokerHeader()));
  note(mode, 'a malformed spiffe_id for a pid', 'broker', 'FetchJWTSVID',
       await unary(b, 'FetchJWTSVID',
                   { reference: pidRef(1),
                     audience: ['urn:wire:broker'],
                     spiffe_id: 'not-an-id' }, brokerHeader()));
  note(mode, 'no reference', 'broker', 'FetchJWTSVID',
       await unary(b, 'FetchJWTSVID',
                   { audience: ['urn:wire:broker'] }, brokerHeader()));
  note(mode, 'a reference of an unknown type', 'broker', 'FetchJWTSVID',
       await unary(b, 'FetchJWTSVID',
                   { reference: { reference: {
                     type_url: 'type.example/x',
                     value: Buffer.from('x') } },
                     audience: ['urn:wire:broker'] }, brokerHeader()));
  note(mode, 'an X509-SVID for a pid', 'broker', 'SubscribeToX509SVID',
       await first(b, 'SubscribeToX509SVID',
                   { reference: pidRef(1) }, brokerHeader()));
  note(mode, 'the X.509 bundles for a pid', 'broker',
       'SubscribeToX509Bundles',
       await first(b, 'SubscribeToX509Bundles',
                   { reference: pidRef(1) }, brokerHeader()));
  note(mode, 'the JWT bundles for a pid', 'broker',
       'SubscribeToJWTBundles',
       await first(b, 'SubscribeToJWTBundles',
                   { reference: pidRef(1) }, brokerHeader()));
  b.close();
  await K.ok(realm.api + "/spiffe/brokers/remove",
             { id: id(tag + "/broker") }, "removed the broker");
  await clearEntries(realm);
  log.debug("Leaving conversation().");
  return wire;
}

// Replaces what differs from run to run with a placeholder.
function normalise(record) {
  log.debug("Entering normalise().");
  const VOLATILE = ['exp', 'iat', 'nbf', 'jti', 'expires_at', 'created_at',
                    'expiresAt', 'x', 'y', 'n', 'kid', 'lifetime',
                    'revision_number', 'value', 'agentSpiffeId', 'key_id',
                    'uptime'];
  const scrub = function (value, key) {
    if (Array.isArray(value)) {
      const items = value.map(function (one) {
        return scrub(one, key);
      });
      // A listing's order is the store's, by an id that is random.
      if (['entries', 'agents', 'bundles'].indexOf(key) >= 0) {
        items.sort(function (a, b) {
          return JSON.stringify(a) < JSON.stringify(b) ? -1 : 1;
        });
      }
      return items;
    }
    // A claim of a google.protobuf.Struct is an object: `jti` is
    // `{ stringValue }`.
    if (value && typeof value === 'object' &&
        ['jti', 'exp', 'iat', 'nbf'].indexOf(key) >= 0) {
      return '<' + key + '>';
    }
    if (value && typeof value === 'object') {
      const out = {};
      Object.keys(value).forEach(function (k) {
        out[k] = scrub(value[k], k);
      });
      return out;
    }
    // An uptime is seconds since start, which may be zero.
    if (key === 'uptime') {
      return '<uptime>';
    }
    if (typeof value === 'number' && /^1[789]\d{8}$/.test(String(value))) {
      return '<epoch>';
    }
    if (VOLATILE.indexOf(key) >= 0 && value !== '' && value !== 0 &&
        value !== null && value !== undefined && typeof value !== 'boolean') {
      // A join token's value and a selector's value share the name; a
      // selector's value is kept unless it is a digest.
      if (key === 'value' && !/^[0-9a-f-]{32,}$/.test(String(value))) {
        return value;
      }
      return '<' + key + '>';
    }
    return value;
  };
  const PATTERNS = [
    ['uuid', /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi],
    ['time', /\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g],
    ['port', /127\.0\.0\.1(:|%3A)\d+/g],
    ['epoch', /\b1[789]\d{8}\b/g],
    ['socket', /\/tmp\/sts-spiffe-wire-[A-Za-z0-9]+/g],
    ['uid', /uid:\d+(?!\d)/g],
    ['pid', /\bpid:? ?\d+\b/g],
    ['version', /\b\d+\.\d+\.\d+\.\d{14}\b/g],
    ['digest', /\b[0-9a-f]{16,}\b/g],
    // The hex digest, or the `<digest>` an earlier pattern left of it:
    // digits, lower-case letters and the angle brackets (a-f is in a-z).
    ['token-sha256', /token-sha256:[0-9a-z<>]+/g],
    ['random', /(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{24,}/g]
  ];
  const text = JSON.stringify(scrub(record, ''), null, 1);
  let out = text;
  PATTERNS.forEach(function (pair) {
    out = out.replace(pair[1], '<' + pair[0] + '>');
  });
  log.debug("Leaving normalise().");
  return JSON.parse(out);
}

// The first place two values differ, as a dotted path, or null.
function firstDifference(a, b, where) {
  log.debug("Entering firstDifference().");
  if (JSON.stringify(a) === JSON.stringify(b)) {
    log.debug("Leaving firstDifference(). Equal.");
    return null;
  }
  // A RECORDED `<random>` ACCEPTS ANY RANDOM VALUE IN ITS PLACE (#2654):
  // a value the `random` pattern missed this run is not a difference.
  if (wireRandom.matches(a, b)) {
    log.info("A recorded <random> at " + where + " held a value the " +
             "`random` pattern did not mask; it wants a name in normalise().");
    log.debug("Leaving firstDifference(). A recorded random value.");
    return null;
  }
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const keys = Array.from(new Set(Object.keys(a).concat(Object.keys(b))));
    for (let i = 0; i < keys.length; i++) {
      const inner = firstDifference(a[keys[i]], b[keys[i]],
                                    where + '.' + keys[i]);
      if (inner) {
        log.debug("Leaving firstDifference().");
        return inner;
      }
    }
    // Every member matched, some through a recorded `<random>`: equal,
    // unless the members are in another order, which is still reported.
    if (JSON.stringify(Object.keys(a)) === JSON.stringify(Object.keys(b))) {
      log.debug("Leaving firstDifference(). Equal member by member.");
      return null;
    }
  }
  log.debug("Leaving firstDifference().");
  return where + ': ' + String(JSON.stringify(b)).slice(0, 300) +
    ' where ' + String(JSON.stringify(a)).slice(0, 300) + ' was recorded';
}


// The address this process's connections to `target` come from.
function peerOf(target) {
  log.debug("Entering peerOf().");
  const at = target.lastIndexOf(":");
  log.debug("Leaving peerOf().");
  return new Promise(function (resolve, reject) {
    const socket = net.connect(Number(target.slice(at + 1)),
                               target.slice(0, at));
    socket.on("connect", function () {
      const address = String(socket.localAddress).replace(/^::ffff:/, "");
      socket.destroy();
      resolve(address);
    });
    socket.on("error", reject);
  });
}

async function test() {
  log.debug("Entering test().");
  log.info("The SPIFFE wire at " + K.base + ", held to the record");
  const realm = await K.spiffeRealm("spmw", "development", {
    server: PORTS.server, workload: PORTS.workload, overrides: {
      "spiffe.brokerPort": K.portOf(PORTS.broker) } });
  if (!realm.target) {
    declineToRun(log, "this runner cannot reach the realm's own SPIRE " +
                      "Server API port, " + realm.serverPort + ".");
    log.debug("Leaving test(). Skipped.");
    return;
  }
  const workload = await K.addressOf(
    (await K.listening(realm.id, "workloadApi", realm.workloadPort)).listener);
  const broker = await K.addressOf(
    (await K.listening(realm.id, "brokerApi",
                       K.portOf(PORTS.broker))).listener);
  const at = { workload: workload, broker: broker,
               peer: await peerOf(workload),
               admin: await administrator(realm) };

  // Product serves the Workload API over TCP on a named address whose
  // source the operator declares authenticated.
  await K.set(realm.id, "spiffe.grpcHost",
              workload.slice(0, workload.lastIndexOf(":")));
  await K.set(realm.id, "spiffe.workloadTcpSourceAuthenticated", true);
  if (!broker) {
    log.warn("SKIPPED (the Broker API's steps): this runner cannot reach " +
             "port " + K.portOf(PORTS.broker) + ".");
  }

  const now = [];
  for (const mode of ["development", "product"]) {
    now.push(...await conversation(mode, realm, at));
  }
  const wire = leaves(normalise({ wire: asRecorded(realm, now) }).wire)
    .map(transport);
  const recorded = JSON.parse(fs.readFileSync(SNAPSHOT, "utf8")).wire
    .filter(function (one) {
      return broker || one.service !== "broker";
    }).map(atThisDoor).map(transport);
  check("the conversation has as many steps as recorded", function () {
    assert.strictEqual(wire.length, recorded.length);
  });
  let different = 0;
  recorded.forEach(function (one, i) {
    const difference = firstDifference(one, wire[i], "wire");
    if (difference) {
      different += 1;
      log.error("DIFFERENT: " + one.mode + ", " + one.step + ": " +
                difference);
    }
  });
  check("every answer is the recorded one", function () {
    assert.strictEqual(different, 0, different + " answer(s) differ");
  });
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_spiffe_model_wire")
  .description("What the SPIFFE endpoints answer over TCP, held to the " +
    "recorded wire, in development and product mode.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.mainWithSpiffe(test, 2);
