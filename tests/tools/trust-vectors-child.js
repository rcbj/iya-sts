// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: trust-vectors-child.js
//
// ---------------------------------------------------------------------------
// The child `trust-vectors.js` runs: it mints the certificates, serves the
// lists and responders on a loopback port, asks Node, and writes the script
// down. Arguments: the compiled tree, the answer file, a scratch directory.
//
// `Date` is offset before anything is required, so a step can happen an hour
// later than the one before it (`later()`); the moment each step ran at is
// written with it.
// ---------------------------------------------------------------------------

const ROOT = process.argv[2];
const ANSWER = process.argv[3];
const SCRATCH = process.argv[4];

const RealDate = Date;
let offset = 0;
global.Date = class extends RealDate {
  constructor(...given) {
    if (given.length) {
      super(...given);
    } else {
      super(RealDate.now() + offset);
    }
  }
  static now() {
    return RealDate.now() + offset;
  }
};

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const nodeCrypto = require('crypto');
const path = require('path');

const need = function (name) {
  return require(path.join(ROOT, name));
};
const log = require('bunyan').createLogger({ name: 'trust_vectors',
  level: process.env.LOG_LEVEL || 'info' });
const config = need('common/config');
const realms = need('common/realms');
const errorCodes = need('common/error_codes');
const keystore = need('common/keystore');
const pki = need('common/pki');
const register = need('common/pki_revocation');
const revocation = need('common/revocation_status');
const signers = need('common/signer_truststore');
const truststores = need('common/truststores');
const trust = need('common/certificate_trust');
const keys = need('common/crypto_impl/key_material');
const outbound = need('federation/federation_http');
const spiffe = need('spiffe/spiffe_ca');
const kit = require(path.join(__dirname, 'trust_kit'));

const DAY = kit.DAY;
const ACME = 'acme';
const HttpStatus = { OK: 200, FOUND: 302, NOT_FOUND: 404 };

const certs = {};
const steps = [];
let exchanges = [];
let settings = {};
const faults = new Set();

function derOf(pem) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, ''), 'base64');
}

// A certificate as an answer names it: the SHA-256 of its DER.
function printOf(one) {
  log.debug("Entering printOf().");
  const der = Buffer.isBuffer(one) ? one : derOf(one);
  log.debug("Leaving printOf().");
  return nodeCrypto.createHash('sha256').update(der).digest('hex');
}

// An answer as JSON: PEM text and DER become fingerprints, a long list its
// length and digest, and the error code an answer carries out of sight is
// written as `_code`.
function plain(value) {
  log.debug("Entering plain().");
  let out = value;
  if (value === undefined) {
    out = null;
  } else if (Buffer.isBuffer(value)) {
    out = printOf(value);
  } else if (typeof value === 'string') {
    out = /^\s*-----BEGIN CERTIFICATE-----/.test(value) ? printOf(value)
                                                       : value;
  } else if (Array.isArray(value)) {
    out = value.map(plain);
    if (out.length > 40 && typeof out[0] === 'string') {
      out = { count: out.length, digest: nodeCrypto.createHash('sha256')
        .update(out.join(',')).digest('hex') };
    }
  } else if (value instanceof Set) {
    out = Array.from(value).sort();
  } else if (value && typeof value === 'object') {
    out = {};
    Object.keys(value).forEach(function (key) {
      if (key === 'builtChain') {
        out[key] = (value[key] || []).map(function (link) {
          return printOf(link.der || link.x509.raw);
        });
      } else if (value[key] !== undefined &&
                 typeof value[key] !== 'function') {
        out[key] = plain(value[key]);
      }
    });
    const code = errorCodes.codeOf(value);
    if (code) {
      out._code = code;
    }
  }
  log.debug("Leaving plain().");
  return out;
}

// ---------------------------------------------------------------------------
// The lists and responders.
// ---------------------------------------------------------------------------
const routes = {};
let base = '';

function serve() {
  log.debug("Entering serve().");
  const server = http.createServer(function (req, res) {
    const chunks = [];
    req.on('data', function (chunk) {
      chunks.push(chunk);
    });
    req.on('end', function () {
      const asked = Buffer.concat(chunks);
      const route = routes[req.url] || { status: HttpStatus.NOT_FOUND,
                                         body: Buffer.alloc(0) };
      const body = route.answer ? route.answer(asked) :
        (route.body || Buffer.alloc(0));
      const status = route.redirect ? HttpStatus.FOUND :
        (route.status || HttpStatus.OK);
      exchanges.push({ url: base + req.url, method: req.method,
                       asked: asked.toString('base64'),
                       contentType: req.headers['content-type'] || '',
                       accept: req.headers.accept || '',
                       silent: !!route.silent, status: status,
                       location: route.redirect || '',
                       size: body.length,
                       body: route.silent || body.length > 1048576 ? '' :
                         body.toString('base64') });
      if (route.silent) {
        // Never answered: the client's own deadline ends it.
        return;
      }
      res.writeHead(status, route.redirect ? { Location: route.redirect } :
        {});
      res.end(body);
    });
  });
  log.debug("Leaving serve().");
  return new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      base = 'http://127.0.0.1:' + server.address().port;
      resolve(server);
    });
  });
}

function openssl(args) {
  log.debug("Entering openssl().");
  log.debug("Leaving openssl().");
  return childProcess.execFileSync('openssl', args,
                                   { cwd: SCRATCH, stdio: 'pipe' });
}

// A responder: `openssl ocsp` over the request this service sent.
function responder(spec) {
  log.debug("Entering responder().");
  const at = path.join(SCRATCH, 'ocsp-' + steps.length + '-' +
                       nodeCrypto.randomBytes(4).toString('hex'));
  fs.writeFileSync(at + '.ca', spec.ca.pem);
  fs.writeFileSync(at + '.signer', spec.signer.pem);
  fs.writeFileSync(at + '.key', spec.signer.key);
  fs.writeFileSync(at + '.index', spec.serials.map(function (one) {
    return (one.reason ? 'R' : 'V') + '\t300101000000Z\t' +
      (one.reason ? '260101000000Z,' + one.reason : '') + '\t' +
      String(one.serial).toUpperCase() + '\tunknown\t/CN=s' + one.serial +
      '\n';
  }).join(''));
  log.debug("Leaving responder().");
  return function (asked) {
    fs.writeFileSync(at + '.req', asked);
    openssl(['ocsp', '-index', at + '.index', '-CA', at + '.ca', '-rsigner',
             at + '.signer', '-rkey', at + '.key', '-reqin', at + '.req',
             '-respout', at + '.resp', '-ndays', '1']);
    const out = fs.readFileSync(at + '.resp');
    if (spec.tamper) {
      // The responder's certificate comes last, so this octet is of the
      // signature its issuer put on it.
      out[out.length - 1] ^= 0x01;
    }
    return out;
  };
}

// ---------------------------------------------------------------------------
// The two directories, as Maps, each able to fail.
// ---------------------------------------------------------------------------
function failing(name, held) {
  log.debug("Entering failing().");
  const out = {};
  Object.keys(held).forEach(function (method) {
    out[method] = function (...args) {
      if (faults.has(name)) {
        throw new Error('the directory did not answer');
      }
      return held[method](...args);
    };
  });
  log.debug("Leaving failing().");
  return out;
}

function registry() {
  log.debug("Entering registry().");
  const seen = new Map();
  const of = function (realm) {
    log.debug("Entering of().");
    if (!seen.has(realm)) {
      seen.set(realm, { stores: new Map(), assignments: {} });
    }
    log.debug("Leaving of().");
    return seen.get(realm);
  };
  log.debug("Leaving registry().");
  return {
    listStores: function (realm) {
      return Array.from(of(realm).stores.values()).map(function (one) {
        return one.row;
      });
    },
    putStore: function (realm, row) {
      const was = of(realm).stores.get(row.name);
      of(realm).stores.set(row.name, { row: row,
        certs: was ? was.certs : new Map() });
      return true;
    },
    removeStore: function (realm, name) {
      return of(realm).stores.delete(name);
    },
    listCerts: function (realm, name) {
      const held = of(realm).stores.get(name);
      return held ? Array.from(held.certs.values()) : [];
    },
    putCert: function (realm, name, row) {
      const held = of(realm).stores.get(name);
      if (held) {
        held.certs.set(row.fingerprint, row);
      }
      return !!held;
    },
    removeCert: function (realm, name, fingerprint) {
      const held = of(realm).stores.get(name);
      return held ? held.certs.delete(fingerprint) : false;
    },
    readAssignments: function (realm) {
      return Object.assign({}, of(realm).assignments);
    },
    writeAssignments: function (realm, map) {
      of(realm).assignments = Object.assign({}, map);
      return true;
    }
  };
}

// ---------------------------------------------------------------------------
// The steps.
// ---------------------------------------------------------------------------
const pemOf = function (name) {
  log.debug("Entering pemOf().");
  if (name && typeof name === 'object') {
    log.debug("Leaving pemOf().");
    return name;
  }
  log.debug("Leaving pemOf().");
  return certs[name] === undefined ? name : certs[name];
};
const pemsOf = function (names) {
  log.debug("Entering pemsOf().");
  log.debug("Leaving pemsOf().");
  return (names || []).map(pemOf);
};

// What `common/certificate_trust.ts` takes as options, from the step's words.
function options(ask, entries) {
  log.debug("Entering options().");
  const out = Object.assign({}, ask || {});
  const list = function (names) {
    log.debug("Entering list().");
    log.debug("Leaving list().");
    return pemsOf(names).map(function (pem) {
      return entries === 'pem' ? pem :
        Object.assign({ raw: derOf(pem) }, pki.certificateFromDer(derOf(pem)));
    });
  };
  if (out.anchors) {
    out.anchors = list(out.anchors);
  }
  if (out.heldAnchors) {
    out.heldAnchors = pemsOf(out.heldAnchors);
  }
  if (out.staple) {
    out.staple = Buffer.from(out.staple, 'base64');
  }
  if (out.at !== undefined) {
    out.now = out.at;
    delete out.at;
  }
  log.debug("Leaving options().");
  return out;
}

function peerOf(names) {
  log.debug("Entering peerOf().");
  let above;
  pemsOf(names).slice().reverse().forEach(function (pem) {
    above = { raw: derOf(pem), issuerCertificate: above };
  });
  log.debug("Leaving peerOf().");
  return above;
}

function materialOf(s) {
  log.debug("Entering materialOf().");
  const out = {};
  if (s.leaf !== undefined) {
    out.leaf = pemOf(s.leaf);
    out.chain = pemsOf(s.chain);
  }
  if (s.peer) {
    out.peer = peerOf(s.peer);
    out.verified = s.verified === true;
  }
  if (s.pinned) {
    out.pinned = true;
  }
  if (s.registered) {
    out.registered = { chain: pemsOf(s.registered) };
  }
  if (s.source) {
    out.source = s.source;
  }
  log.debug("Leaving materialOf().");
  return out;
}

const pathShape = function (one) {
  log.debug("Entering pathShape().");
  log.debug("Leaving pathShape().");
  return { ok: !!one.ok, check: one.check || '', reason: one.reason || '',
           code: one.code || errorCodes.codeOf(one) || '',
           anchor: one.anchor && typeof one.anchor === 'string' ? one.anchor :
             '',
           chain: (one.chain || []).map(function (link) {
             return printOf(link.x509 ? link.x509.raw :
               derOf(link.pem || ''));
           }) };
};
const chainShape = function (one) {
  log.debug("Entering chainShape().");
  log.debug("Leaving chainShape().");
  return { ok: !!one.ok, code: errorCodes.codeOf(one) || '',
           why: one.why || '',
           anchor: typeof one.anchor === 'string' ? one.anchor : null,
           links: plain(one.links || []), path: plain(one.path || []),
           revocation: one.revocation ? plain(one.revocation) : null };
};

const DO = {
  assess: function (s) {
    return trust.assess(s.id, materialOf(s), options(s.ask, 'pem'));
  },
  assessNow: function (s) {
    return trust.assessSync(s.id, materialOf(s), options(s.ask));
  },
  path: async function (s) {
    return pathShape(await trust.path(s.id, derOf(pemOf(s.leaf)),
      pemsOf(s.chain).map(derOf), options({ a: s.anchors, anchors: s.anchors })
        .anchors || [], options(s.ask)));
  },
  direct: function (s) {
    return pathShape(trust.direct(s.id, derOf(pemOf(s.leaf)),
      pemsOf(s.anchors).map(function (pem) {
        return { raw: derOf(pem) };
      }), options(s.ask)));
  },
  pinned: function (s) {
    return trust.pinnedSync(s.id, pemOf(s.leaf), options(s.ask));
  },
  fields: function (s) {
    return trust.fields(s.id, pemOf(s.leaf), options(s.ask));
  },
  registration: function (s) {
    return trust.registrationProblem(s.id, pemOf(s.leaf), options(s.ask));
  },
  bareKey: function (s) {
    return trust.bareKey(s.x5c ? { kty: 'EC', x5c: pemsOf(s.x5c)
      .map(function (pem) {
        return derOf(pem).toString('base64');
      }) } : { kty: 'EC' }, options(s.ask));
  },
  signerChain: async function (s) {
    return chainShape(await trust.signerChain(s.id,
      { certificate: pemOf(s.leaf), chain: pemsOf(s.chain),
        source: s.source }, options(s.ask)));
  },
  assessPeer: function (s) {
    return trust.assessPeer(s.id, peerOf(s.peer), options(s.ask));
  },
  holdPeer: function (s) {
    return trust.holdPeer(s.id, peerOf(s.peer), options(s.ask));
  },
  realmLeaf: async function (s) {
    return chainShape(await trust.realmLeaf(s.id, s.realm, pemOf(s.leaf),
      pemsOf(s.chain), options(s.ask)));
  },
  verifyLeaf: async function (s) {
    return chainShape(await pki.verifyLeaf(s.realm, pemOf(s.leaf),
                                           pemsOf(s.chain)));
  },
  verifySigner: async function (s) {
    return chainShape(await pki.verifySignerChain(s.realm,
      { certificate: pemOf(s.leaf), chain: pemsOf(s.chain),
        source: s.source }));
  },
  anchorsAvailable: function (s) {
    return trust.anchorsAvailable(s.id, options({ anchors: s.anchors })
      .anchors || [], options(s.ask));
  },
  verdict: function (s) {
    return revocation.verdictFor({ leaf: pemOf(s.leaf), chain: pemsOf(s.chain),
                                   verified: s.verified !== false },
      Object.assign({}, s.registersOnly ? { external: 'not-consulted' } : {},
        s.admitChainHosts ? { admitChainHosts: true } : {},
        s.staple ? { stapled: Buffer.from(s.staple, 'base64') } : {}));
  },
  local: function (s) {
    return revocation.localVerdictFor({ leaf: pemOf(s.leaf),
      chain: pemsOf(s.chain), verified: s.verified !== false });
  },
  registeredVerdict: function (s) {
    return revocation.registeredVerdictFor({ certificate: pemOf(s.leaf),
      chain: pemsOf(s.chain), source: s.source });
  },
  // The pinned certificates, rowed as /admin/pki/trust draws them, and the
  // audit's counts.
  pins: async function (s) {
    trust.registerPinSource('vectors', function () {
      return s.pins.map(function (one) {
        return Object.assign({ source: 'vectors', where: 'a pin', href: '',
          purpose: one.purpose }, one.thumbprint ?
          { thumbprint: one.thumbprint } :
          { pem: pemOf(one.leaf), chain: pemsOf(one.chain) });
      });
    });
    try {
      return { rows: await trust.pinnedCertificates(s.realm),
               audit: await trust.auditRealm(s.realm),
               again: await trust.auditRealm(s.realm) };
    } finally {
      trust.forgetPinSource('vectors');
    }
  },
  policy: function () {
    return revocation.describePolicy();
  },
  cacheReport: function () {
    const report = revocation.cacheReport();
    return { lists: (report.lists || []).length,
             ocsp: (report.ocspResponses || []).length };
  },
  reset: function () {
    revocation.resetCache();
    return true;
  },
  fault: function (s) {
    if (s.on) {
      faults.add(s.on);
    } else {
      faults.clear();
    }
    return true;
  },
  revoke: function (s) {
    const done = register.revoke(s.realm, s.ca, { serialHex: s.serial,
                                                  reason: s.reason });
    // The entry as `isRevoked()` reads it, which is what the port answers.
    return { ok: done.ok, entry: register.isRevoked(s.realm, s.ca,
                                                    s.serial) };
  },
  signersAdd: function (s) {
    return signers.add(s.realm, pemsOf(s.certs).join('\n'),
                       { kind: s.kind, purposes: s.purposes,
                         addedBy: s.addedBy });
  },
  signersRemove: function (s) {
    return signers.remove(s.realm, printOf(pemOf(s.cert)));
  },
  signersList: function (s) {
    return signers.list(s.realm);
  },
  signersFor: function (s) {
    return signers.anchorsFor(s.realm, s.purpose);
  },
  accepted: function (s) {
    return signers.accepted(s.realm, pemOf(s.cert));
  },
  create: function (s) {
    return truststores.create(s.realm, s.spec);
  },
  removeStore: function (s) {
    return truststores.remove(s.realm, s.name);
  },
  addCertificates: function (s) {
    return truststores.addCertificates(s.realm, s.name,
      pemsOf(s.certs).join('\n'), { addedBy: 'alice' });
  },
  removeCertificate: function (s) {
    return truststores.removeCertificate(s.realm, s.name,
                                         printOf(pemOf(s.cert)));
  },
  setKeys: function (s) {
    return truststores.setKeys(s.realm, s.name, s.spec);
  },
  assign: function (s) {
    return truststores.assign(s.realm, s.useCase, s.names);
  },
  assignmentProblem: function (s) {
    return truststores.assignmentProblem(s.useCase, s.names, s.realm);
  },
  namesFor: function (s) {
    return truststores.namesFor(s.useCase, s.realm);
  },
  resolve: function (s) {
    return truststores.resolve(s.useCase, { realmId: s.realm,
      expandSystem: !!s.expandSystem,
      context: { purpose: s.purpose, fidoMdsRoots: pemsOf(s.fidoMdsRoots),
                 ownIaca: pemsOf(s.ownIaca) } });
  },
  caFor: function (s) {
    return truststores.caFor(s.useCase, { realmId: s.realm });
  },
  configuredPems: function (s) {
    return truststores.configuredPems(s.useCase, s.realm);
  },
  stores: function (s) {
    return truststores.stores(s.realm);
  },
  store: function (s) {
    return truststores.store(s.realm, s.name);
  },
  usedBy: function (s) {
    return truststores.usedBy(s.realm, s.name);
  },
  useCases: function (s) {
    return truststores.useCases(s.realm);
  },
  keySources: function (s) {
    return truststores.keySources(s.useCase, { kind: s.partyKind,
                                               id: s.partyId }, s.realm);
  },
  boundKeySets: function (s) {
    return truststores.boundKeySets(s.useCase, s.partyKind, s.realm);
  },
  sshAuthorities: function (s) {
    return truststores.sshAuthorities(s.useCase, s.realm);
  },
  documentsFor: function (s) {
    return truststores.documentsFor(s.useCase, s.realm);
  }
};

async function ask(what, s) {
  log.debug("Entering ask(). " + what);
  const step = Object.assign({ what: what }, s, {
    settings: Object.assign({}, settings), now: Date.now() });
  // What the outbound policy says of the one host anything here is served
  // from: the port's answer, which is not this set's to reproduce.
  step.permit = await realms.run(s.realm || 'default', async function () {
    const permit = outbound.outboundListPermits('127.0.0.1');
    const vetted = await outbound.vetHost('127.0.0.1');
    return { ok: permit.ok, kind: permit.kind, why: permit.why,
             vetted: vetted.ok ? '' : vetted.why };
  });
  exchanges = [];
  try {
    const answered = await realms.run(s.realm || 'default', function () {
      return DO[s.do](s);
    });
    step.want = plain(answered);
  } catch (e) {
    log.debug("Caught in ask(): " + ((e && e.message) || e));
    step.threw = String((e && e.message) || e);
  }
  step.web = exchanges;
  steps.push(step);
  log.debug("Leaving ask().");
  return step;
}

function set(pairs) {
  log.debug("Entering set().");
  Object.keys(settings).forEach(function (key) {
    config.clearOverride(key);
  });
  settings = pairs;
  Object.keys(pairs).forEach(function (key) {
    const refused = config.setOverride(key, String(pairs[key]));
    if (refused && refused.ok === false) {
      throw new Error('could not set ' + key + ': ' + JSON.stringify(refused));
    }
  });
  log.debug("Leaving set().");
}

function later(ms) {
  log.debug("Entering later().");
  offset += ms;
  log.debug("Leaving later().");
}

const minted = {};

async function mint(name, spec) {
  log.debug("Entering mint(). " + name);
  const given = Object.assign({ cn: name }, spec);
  if (given.issuer) {
    given.issuer = minted[given.issuer];
  }
  if (given.ca && !given.pair) {
    given.pair = await keys.generateKeyPair(given.bits || 'rsa-3072');
  }
  minted[name] = await kit.mint(given);
  certs[name] = minted[name].pem;
  log.debug("Leaving mint().");
  return minted[name];
}

const LOOPBACK = { 'pki.revocationInternalHosts': '127.0.0.1,localhost' };
const DEV = LOOPBACK;
const PARANOID = Object.assign({ 'pki.paranoid': 'on' }, LOOPBACK);
const PRODUCT = Object.assign({ 'global.mode': 'product' }, LOOPBACK);
const PRODUCT_LAX = Object.assign({ 'pki.paranoid': 'off' }, PRODUCT);
const with_ = function (one, more) {
  log.debug("Entering with_().");
  log.debug("Leaving with_().");
  return Object.assign({}, one, more);
};

// ---------------------------------------------------------------------------
// 1. Every purpose, in each mode, against the same certificates.
// ---------------------------------------------------------------------------
async function everyPurpose() {
  log.debug("Entering everyPurpose().");
  const now = Date.now();
  await mint('root', { ca: true });
  await mint('issuing', { ca: true, pathLen: 0, issuer: 'root' });
  await mint('stranger root', { ca: true });
  await mint('good leaf', { issuer: 'issuing' });
  await mint('stranger leaf', { issuer: 'stranger root' });
  await mint('expired', { issuer: 'root', notBefore: now - 3 * DAY,
                          notAfter: now - DAY });
  await mint('not yet', { issuer: 'root', notBefore: now + DAY });
  await mint('self-signed', {});
  await mint('client', { issuer: 'root', eku: ['clientAuth'] });
  await mint('server', { issuer: 'root', eku: ['serverAuth'],
    usages: ['digitalSignature', 'keyEncipherment'],
    san: ['DNS:host.example', 'email:a@good.example'] });
  await mint('enciphers', { issuer: 'root', usages: ['keyEncipherment'] });
  await mint('critical', { issuer: 'root',
                           critical: '1.3.6.1.4.1.55555.7.2' });
  await mint('code signer', { issuer: 'root', eku: ['codeSigning'] });
  await mint('ocsp signer', { issuer: 'root', eku: ['ocspSigning'] });
  await mint('a ca as leaf', { ca: true, issuer: 'root', bits: 'rsa-2048' });
  await mint('sha1', { issuer: 'root', signatureAlg: 'sha1-rsa' });
  const leaves = ['good leaf', 'stranger leaf', 'expired', 'not yet',
                  'self-signed', 'client', 'server', 'enciphers', 'critical',
                  'code signer', 'ocsp signer', 'a ca as leaf', 'sha1'];
  const ids = trust.PURPOSES.map(function (one) {
    return { id: one.id, variants: Object.keys(one.variants || {}) };
  });
  for (const mode of [['development', DEV], ['paranoid', PARANOID],
                      ['product', PRODUCT], ['product, not paranoid',
                                             PRODUCT_LAX]]) {
    set(mode[1]);
    for (const purpose of ids) {
      for (const leaf of leaves) {
        await ask(mode[0] + ': ' + purpose.id + ', ' + leaf,
          { do: 'assess', id: purpose.id, leaf: leaf, chain: ['issuing'],
            ask: { anchors: ['root'], anchorSources: ['caller'] } });
      }
      if (mode[0] !== 'paranoid') {
        continue;
      }
      for (const leaf of leaves) {
        await ask('fields: ' + purpose.id + ', ' + leaf,
                  { do: 'fields', id: purpose.id, leaf: leaf, ask: {} });
        await ask('pinned: ' + purpose.id + ', ' + leaf,
                  { do: 'pinned', id: purpose.id, leaf: leaf, ask: {} });
        await ask('registration: ' + purpose.id + ', ' + leaf,
                  { do: 'registration', id: purpose.id, leaf: leaf, ask: {} });
        await ask('now: ' + purpose.id + ', ' + leaf,
                  { do: 'assessNow', id: purpose.id, leaf: leaf, chain: [],
                    ask: { anchors: ['root'] } });
        for (const variant of purpose.variants) {
          await ask(purpose.id + ' (' + variant + '), ' + leaf,
            { do: 'assess', id: purpose.id, leaf: leaf, chain: ['issuing'],
              ask: { anchors: ['root'], anchorSources: ['caller'],
                     variant: variant } });
        }
      }
    }
  }
  log.debug("Leaving everyPurpose().");
}

// ---------------------------------------------------------------------------
// 2. The doors a site calls, and the options they take.
// ---------------------------------------------------------------------------
async function theDoors() {
  log.debug("Entering theDoors().");
  const now = Date.now();
  await mint('constrained root', { ca: true, permittedDns: ['good.example'] });
  await mint('outside', { issuer: 'constrained root',
                          san: ['DNS:bad.example'] });
  await mint('inside', { issuer: 'constrained root',
                         san: ['DNS:www.good.example'] });
  await mint('broken constraint', { ca: true, excludedDns: ['.bad.example'] });
  await mint('under broken', { issuer: 'broken constraint',
                               san: ['DNS:good.example'] });
  await mint('fulcio', { ca: true, notBefore: now - 10 * DAY });
  await mint('lapsed', { issuer: 'fulcio', eku: ['codeSigning'],
    notBefore: now - 3 * DAY, notAfter: now - DAY });
  await mint('deep', { ca: true, issuer: 'issuing' });
  await mint('too deep', { issuer: 'deep' });
  const forgedPair = await keys.generateKeyPair('rsa-2048');
  minted['another root'] = await kit.mint({ cn: 'root', ca: true,
                                            pair: forgedPair });
  certs['another root'] = minted['another root'].pem;
  await mint('forged', { issuer: 'another root' });
  set(PARANOID);
  const plainAsk = function (anchor) {
    log.debug("Entering plainAsk().");
    log.debug("Leaving plainAsk().");
    return { anchors: [anchor], anchorSources: ['caller'] };
  };
  for (const [leaf, chain, anchor] of [['outside', [], 'constrained root'],
      ['inside', [], 'constrained root'],
      ['under broken', [], 'broken constraint'],
      ['too deep', ['deep', 'issuing'], 'root'], ['forged', [], 'root'],
      ['good leaf', [], 'root'], ['self-signed', [], 'self-signed'],
      ['root', [], 'root']]) {
    await ask('client-attestation, ' + leaf,
      { do: 'assess', id: 'client-attestation', leaf: leaf, chain: chain,
        ask: plainAsk(anchor) });
    for (const id of ['pkinit', 'device-attestation', 'webauthn-attestation',
                      'client-attestation', 'vc-issuer']) {
      await ask('path: ' + id + ', ' + leaf,
        { do: 'path', id: id, leaf: leaf, chain: chain, anchors: [anchor],
          ask: {} });
    }
    await ask('direct: ' + leaf,
      { do: 'direct', id: 'spiffe-svid', leaf: leaf, anchors: [anchor],
        ask: {} });
  }
  for (const [what, name] of [['the name', { dns: 'host.example' }],
      ['another name', { dns: 'other.example' }],
      ['the address', { email: 'a@good.example' }],
      ['the DN', { dn: 'cn=SERVER' }], ['another DN', { dn: 'cn=other' }]]) {
    await ask('expected: ' + what, { do: 'assess', id: 'client-attestation',
      leaf: 'server', chain: [],
      ask: with_(plainAsk('root'), { expectName: name }) });
  }
  await ask('sigstore, inside its window', { do: 'path',
    id: 'spiffe-attestation', leaf: 'lapsed', chain: [], anchors: ['fulcio'],
    ask: { variant: 'sigstore', at: now - 2 * DAY } });
  await ask('sigstore, asked without the variant', { do: 'path',
    id: 'spiffe-attestation', leaf: 'lapsed', chain: [], anchors: ['fulcio'],
    ask: {} });
  await ask('the skew is allowed', { do: 'path', id: 'pkinit', leaf: 'expired',
    chain: [], anchors: ['root'], ask: { skewMs: 2 * DAY } });
  await ask('not a certificate', { do: 'assess', id: 'saml-signer',
    leaf: 'nonsense', chain: [], ask: {} });
  await ask('not a certificate, pinned', { do: 'pinned', id: 'saml-signer',
    leaf: 'nonsense', ask: {} });
  await ask('a purpose nobody wrote', { do: 'assess', id: 'no-such-purpose',
    leaf: 'good leaf', chain: [], ask: {} });
  for (const [what, id, leaf, more] of [
    ['named', 'saml-signer', 'stranger leaf', { named: true }],
    ['named, expired', 'saml-signer', 'expired', { named: true }],
    ['named, self-signed', 'wss-x509-token', 'self-signed', { named: true }],
    ['keyUsage waived', 'encryption-recipient', 'good leaf',
     { ignoreKeyUsage: true, named: true }],
    ['keyUsage waived, unnamed', 'encryption-recipient', 'good leaf',
     { ignoreKeyUsage: true }],
    ['waived for a purpose that has no waiver', 'saml-signer', 'enciphers',
     { ignoreKeyUsage: true, named: true }]]) {
    await ask('pinned: ' + what, { do: 'pinned', id: id, leaf: leaf,
                                   ask: more });
  }
  await ask('a window alone', { do: 'fields', id: 'spiffe-attestation',
    leaf: 'enciphers', ask: { variant: 'aws', only: ['validity'] } });
  await ask('a window alone, closed', { do: 'fields',
    id: 'spiffe-attestation', leaf: 'expired',
    ask: { variant: 'aws', only: ['validity'] } });
  await ask('an authority', { do: 'fields', id: 'spiffe-svid', leaf: 'root',
    ask: { variant: 'federated-authority', fieldRole: 'anchor' } });
  await ask('not an authority', { do: 'fields', id: 'spiffe-svid',
    leaf: 'good leaf',
    ask: { variant: 'federated-authority', fieldRole: 'anchor' } });
  await ask('may be a CA', { do: 'fields', id: 'saml-signer',
    leaf: 'a ca as leaf', ask: { mayBeCa: true } });
  await ask('a bare key', { do: 'bareKey', ask: {} });
  await ask('a key with an x5c', { do: 'bareKey', x5c: ['good leaf'],
                                   ask: {} });
  await ask('a key with an expired x5c', { do: 'bareKey', x5c: ['expired'],
                                           ask: {} });
  for (const mode of [PARANOID, DEV]) {
    set(mode);
    for (const one of [['self-signed', []], ['good leaf', ['issuing']],
                       ['good leaf', ['issuing', 'root']], ['good leaf', []],
                       ['expired', ['root']], ['nonsense', []],
                       ['self-signed', ['root']]]) {
      await ask('signerChain: ' + one[0] + ' + ' + one[1],
        { do: 'signerChain', id: 'jose-signer', leaf: one[0], chain: one[1],
          source: 'a registered key', ask: {} });
      await ask('verifySignerChain: ' + one[0] + ' + ' + one[1],
        { do: 'verifySigner', realm: 'default', leaf: one[0], chain: one[1],
          source: 'a registered key' });
    }
    for (const peer of [['server', 'root'], ['server'], ['self-signed'],
                        ['expired', 'root'], ['good leaf', 'issuing', 'root'],
                        ['stranger leaf', 'root'], ['client', 'root']]) {
      await ask('holdPeer: ' + peer, { do: 'holdPeer', id: 'tls-client',
                                       peer: peer, ask: {} });
      await ask('assessPeer: ' + peer, { do: 'assessPeer',
        id: 'tls-server-outbound', peer: peer, ask: {} });
      await ask('tls-client: ' + peer, { do: 'assess', id: 'tls-client',
        peer: peer, verified: true, ask: {} });
    }
  }
  log.debug("Leaving theDoors().");
}

// ---------------------------------------------------------------------------
// 3. The truststores.
// ---------------------------------------------------------------------------
async function theStores() {
  log.debug("Entering theStores().");
  set(PARANOID);
  const add = function (what, names, more) {
    log.debug("Entering add().");
    log.debug("Leaving add().");
    return ask('signers: add ' + what, Object.assign({ do: 'signersAdd',
      realm: ACME, certs: names, addedBy: 'alice' }, more));
  };
  const viaStore = async function (when) {
    log.debug("Entering viaStore().");
    for (const id of ['saml-signer', 'jose-signer', 'pkinit',
                      'webauthn-attestation', 'tls-server-outbound']) {
      await ask(when + ': ' + id, { do: 'assess', realm: ACME, id: id,
        leaf: 'good leaf', chain: [], ask: {} });
      await ask(when + ', pinned: ' + id, { do: 'pinned', realm: ACME, id: id,
        leaf: 'good leaf', ask: {} });
      await ask(when + ', available: ' + id, { do: 'anchorsAvailable',
        realm: ACME, id: id, anchors: [], ask: {} });
    }
    log.debug("Leaving viaStore().");
  };
  await viaStore('nothing held');
  await add('a leaf', ['good leaf']);
  await add('an intermediate before its root', ['issuing']);
  await add('a root and its intermediate', ['root', 'issuing']);
  await add('the root again', ['root']);
  await add('nothing readable', ['nonsense']);
  await add('an unknown purpose', ['stranger root'], { purposes: ['nope'] });
  await viaStore('held');
  await ask('signers: list', { do: 'signersList', realm: ACME });
  await ask('signers: another realm\'s', { do: 'signersList',
                                           realm: 'default' });
  await ask('signers: remove the root', { do: 'signersRemove', realm: ACME,
                                          cert: 'root' });
  await ask('signers: remove what is not held', { do: 'signersRemove',
    realm: ACME, cert: 'root' });
  await add('the root for one purpose', ['root'],
            { purposes: ['saml-signer'] });
  await viaStore('held for saml-signer');
  await ask('signers: for saml-signer', { do: 'signersFor', realm: ACME,
                                          purpose: 'saml-signer' });
  await ask('signers: for jose-signer', { do: 'signersFor', realm: ACME,
                                          purpose: 'jose-signer' });
  await add('a server by name', ['self-signed'], { kind: 'accepted' });
  await ask('signers: accepted by name', { do: 'accepted', realm: ACME,
                                           cert: 'self-signed' });
  await ask('assessPeer: accepted by name', { do: 'assessPeer', realm: ACME,
    id: 'tls-server-outbound', peer: ['self-signed'], ask: {} });

  // Named truststores.
  const store = function (what, step) {
    log.debug("Entering store().");
    log.debug("Leaving store().");
    return ask('store: ' + what, Object.assign({ realm: ACME }, step));
  };
  for (const name of ['Bad', '', '-x', 'system', 'signers', 'a'.repeat(64)]) {
    await store('the name "' + name + '"', { do: 'create',
                                             spec: { name: name } });
  }
  await store('create', { do: 'create', spec: { name: 'partners',
    description: 'our partners', addedBy: 'alice' } });
  await store('create again', { do: 'create', spec: { name: 'partners' } });
  await store('create in the default realm', { do: 'create', realm: 'default',
    spec: { name: 'shared' } });
  await store('an unknown kind', { do: 'create', spec: { name: 'odd',
                                                         kind: 'odd' } });
  await store('add a chain', { do: 'addCertificates', name: 'partners',
    certs: ['good leaf', 'stranger root', 'root', 'issuing'] });
  await store('add it again', { do: 'addCertificates', name: 'partners',
                                certs: ['root'] });
  await store('add to nothing', { do: 'addCertificates', name: 'nowhere',
                                  certs: ['root'] });
  await store('add to a built-in', { do: 'addCertificates', name: 'system',
                                     certs: ['root'] });
  await store('its detail', { do: 'store', name: 'partners' });
  await store('the detail of nothing', { do: 'store', name: 'nowhere' });
  for (const [useCase, names, realm] of [
    ['jose-signer', ['partners']], ['tls-client', ['partners']],
    ['outbound-smtp', ['shared']], ['jose-signer', ['partners', 'shared']],
    ['spiffe-svid', ['partners']], ['saml-signer', ['spiffe:example.org']],
    ['cell-peer', ['shared']], ['nope', ['shared']],
    ['saml-signer', ['ghost']], ['saml-signer', ['system', 'signers']],
    ['outbound-smtp', ['system', 'shared'], 'default'],
    ['outbound-smtp', ['shared'], 'default'],
    ['pkinit', ['partners']], ['saml-signer', []]]) {
    const at = { useCase: useCase, names: names, realm: realm || ACME };
    await store('may ' + useCase + ' trust ' + names,
                Object.assign({ do: 'assignmentProblem' }, at));
    await store('assign ' + useCase + ' ' + names,
                Object.assign({ do: 'assign' }, at));
    await store('names of ' + useCase, { do: 'namesFor', useCase: useCase,
                                         realm: realm || ACME });
  }
  await viaStore('assigned');
  await store('delete one in use', { do: 'removeStore', name: 'partners' });
  await store('used by', { do: 'usedBy', name: 'partners' });
  const file = path.join(SCRATCH, 'ca.pem');
  fs.writeFileSync(file, certs.root);
  set(with_(PARANOID, { 'webauthn.attestationTrustAnchors': certs.root,
                        'federation.outboundCaFile': file,
                        'mail.smtpCaFile': '/nonexistent/ca.pem' }));
  const rows = need('common/truststore_use_cases').ROWS;
  for (const useCase of rows) {
    if (/spiffe/.test(JSON.stringify(useCase.defaults || []))) {
      continue;
    }
    await store('resolve ' + useCase.id, { do: 'resolve',
      useCase: useCase.id, fidoMdsRoots: ['issuing'], ownIaca: ['root'] });
    await store('configured for ' + useCase.id, { do: 'configuredPems',
                                                  useCase: useCase.id });
  }
  for (const useCase of ['outbound-smtp', 'outbound-federation',
                         'outbound-cloud-sdk']) {
    await store('the ca of ' + useCase, { do: 'caFor', useCase: useCase });
    await store('expanded ' + useCase, { do: 'resolve', useCase: useCase,
                                         expandSystem: true });
  }
  await store('every use case', { do: 'useCases' });
  await store('every store', { do: 'stores' });
  // Key sets, SSH authorities and documents.
  const pair = nodeCrypto.createPublicKey(minted.root.key)
    .export({ format: 'jwk' });
  const set1 = JSON.stringify({ keys: [Object.assign({ kid: 'one' }, pair)] });
  await store('a key set', { do: 'create', spec: { name: 'acme-keys',
    kind: 'jwks', party: 'client:acme', jwks: set1 } });
  await store('a key set at an address', { do: 'create', spec: {
    name: 'other-keys', kind: 'jwks', party: 'client:other',
    jwksUri: 'https://keys.example.net/jwks' } });
  await store('a key set with neither', { do: 'create', spec: {
    name: 'no-keys', kind: 'jwks', party: 'client:none' } });
  await store('a key set that is no JSON', { do: 'setKeys',
    name: 'acme-keys', spec: { jwks: '{' } });
  await store('a key set holding a private key', { do: 'setKeys',
    name: 'acme-keys', spec: { jwks: JSON.stringify({ keys: [Object.assign(
      { d: 'AQAB' }, pair)] }) } });
  await store('SSH keys that are none', { do: 'create', spec: {
    name: 'ssh-bad', kind: 'ssh', sshKeys: 'nonsense' } });
  for (const useCase of rows.filter(function (one) {
    return one.kind !== 'x509';
  })) {
    const op = useCase.kind === 'jwks' ? 'keySources' :
      (useCase.kind === 'ssh' ? 'sshAuthorities' : 'documentsFor');
    for (const partyId of op === 'keySources' ? ['acme', 'other', 'nobody'] :
      ['']) {
      await store(op + ' ' + useCase.id + ' ' + partyId, { do: op,
        useCase: useCase.id, partyKind: 'client', partyId: partyId });
    }
    if (op === 'keySources') {
      await store('bound ' + useCase.id, { do: 'boundKeySets',
        useCase: useCase.id, partyKind: 'client' });
    }
  }
  // A directory that does not answer.
  set(PARANOID);
  for (const which of ['truststores', 'signers']) {
    await store('the directory fails: ' + which, { do: 'fault', on: which });
    await viaStore('without ' + which);
    await ask('signerChain without ' + which, { do: 'signerChain',
      realm: ACME, id: 'jose-signer', leaf: 'good leaf', chain: [],
      source: 'a key', ask: {} });
    await ask('assessPeer without ' + which, { do: 'assessPeer', realm: ACME,
      id: 'tls-server-outbound', peer: ['server', 'root'], ask: {} });
    await store('stores without ' + which, { do: 'stores' });
    await store('assign without ' + which, { do: 'assign',
      useCase: 'jose-signer', names: ['partners'] });
    set(DEV);
    await viaStore('in development without ' + which);
    set(PARANOID);
    await store('it answers again', { do: 'fault', on: '' });
  }
  await store('unassign', { do: 'assign', useCase: 'jose-signer',
                            names: [] });
  await store('unassign PKINIT', { do: 'assign', useCase: 'pkinit',
                                   names: [] });
  await store('remove a certificate', { do: 'removeCertificate',
    name: 'partners', cert: 'root' });
  await store('remove it again', { do: 'removeCertificate',
    name: 'partners', cert: 'root' });
  await store('delete', { do: 'removeStore', name: 'partners' });
  await store('delete it again', { do: 'removeStore', name: 'partners' });
  await store('delete a built-in', { do: 'removeStore', name: 'system' });
  log.debug("Leaving theStores().");
}

// ---------------------------------------------------------------------------
// 4. Revocation at somebody else's authority.
// ---------------------------------------------------------------------------
async function foreignRevocation() {
  log.debug("Entering foreignRevocation().");
  const now = Date.now();
  await mint('crl root', { ca: true });
  await mint('other ca', { ca: true });
  const listed = async function (name, urls) {
    log.debug("Entering listed().");
    log.debug("Leaving listed().");
    return mint(name, { issuer: 'crl root', crls: urls.map(function (one) {
      return /^[a-z]+:/.test(one) ? one : base + one;
    }), usages: ['digitalSignature', 'keyEncipherment'],
      eku: ['clientAuth', 'serverAuth'] });
  };
  await listed('clean', ['/one.crl']);
  await listed('withdrawn', ['/one.crl']);
  routes['/one.crl'] = { body: await kit.crlOf(minted['crl root'],
                                               [minted.withdrawn.serialHex]) };
  await listed('no list there', ['/none.crl']);
  await listed('a broken list', ['/broken.crl']);
  routes['/broken.crl'] = { body: Buffer.from('not a list') };
  await listed('another signer', ['/other.crl']);
  routes['/other.crl'] = { body: await kit.crlOf(minted['other ca'], []) };
  await listed('moved', ['/moved.crl']);
  routes['/moved.crl'] = { redirect: base + '/one.crl' };
  await listed('moved for ever', ['/loop.crl']);
  routes['/loop.crl'] = { redirect: base + '/loop.crl' };
  await listed('silent', ['/silent.crl']);
  routes['/silent.crl'] = { silent: true };
  await listed('too large', ['/large.crl']);
  routes['/large.crl'] = { body: Buffer.alloc(2 * 1024 * 1024, 1) };
  await listed('refused', ['http://127.0.0.1:1/refused.crl']);
  await listed('second address', ['/none2.crl', '/one.crl']);
  await listed('an odd scheme', ['ftp://files.example/one.crl']);
  await listed('an ldap address', ['ldap://127.0.0.1/cn=x']);
  await listed('server error', ['/500.crl']);
  routes['/500.crl'] = { status: 500, body: Buffer.from('x') };
  await listed('empty', ['/empty.crl']);
  routes['/empty.crl'] = { body: Buffer.alloc(0) };
  const pem = await kit.crlOf(minted['crl root'], []);
  await listed('a PEM list', ['/pem.crl']);
  routes['/pem.crl'] = { body: Buffer.from('-----BEGIN X509 CRL-----\n' +
    pem.toString('base64').replace(/(.{64})/g, '$1\n') +
    '\n-----END X509 CRL-----\n') };
  await mint('middle', { ca: true, issuer: 'crl root', pathLen: 0,
                         crls: [base + '/middle.crl'] });
  await mint('under middle', { issuer: 'middle', crls: [base + '/leaf.crl'],
    usages: ['digitalSignature'], eku: ['clientAuth'] });
  routes['/leaf.crl'] = { body: await kit.crlOf(minted.middle, []) };
  routes['/middle.crl'] = { body: await kit.crlOf(minted['crl root'],
                                                  [minted.middle.serialHex]) };
  await mint('names nothing', { issuer: 'crl root' });
  const leaves = ['clean', 'withdrawn', 'no list there', 'a broken list',
    'another signer', 'moved', 'moved for ever', 'silent', 'too large',
    'refused', 'second address', 'an odd scheme', 'an ldap address',
    'server error', 'empty', 'a PEM list', 'names nothing'];
  const FAST = { 'pki.revocationFetchTimeoutMs': '500' };
  for (const [name, mode] of [['development', DEV],
      ['hard-fail', with_(PARANOID, { 'pki.revocationCheck': 'hard-fail' })],
      ['soft-fail', with_(PARANOID, { 'pki.revocationCheck': 'soft-fail' })],
      ['off', with_(PARANOID, { 'pki.revocationCheck': 'off' })],
      ['a point is required', with_(PARANOID,
        { 'pki.revocationCheck': 'hard-fail',
          'pki.revocationRequireDistributionPoint': 'on' })],
      ['product', PRODUCT], ['product, not paranoid', PRODUCT_LAX],
      ['product, host not listed', { 'global.mode': 'product' }],
      ['product, the list judges', { 'global.mode': 'product',
        'security.outboundAllowedHosts': 'files.example' }]]) {
    set(with_(mode, FAST));
    await ask(name + ': the policy', { do: 'policy' });
    await ask(name + ': reset', { do: 'reset' });
    for (const leaf of leaves) {
      await ask(name + ': ' + leaf, { do: 'verdict', leaf: leaf,
                                      chain: ['crl root'] });
      if (name === 'hard-fail' || name === 'product') {
        await ask(name + ', again: ' + leaf, { do: 'verdict', leaf: leaf,
                                               chain: ['crl root'] });
      }
      await ask(name + ', at the door: ' + leaf, { do: 'assess',
        id: 'client-attestation', leaf: leaf, chain: [],
        ask: { anchors: ['crl root'], anchorSources: ['caller'] } });
      await ask(name + ', as a peer: ' + leaf, { do: 'assessPeer',
        id: 'tls-server-outbound', peer: [leaf, 'crl root'], ask: {} });
    }
    await ask(name + ': under a revoked CA', { do: 'verdict',
      leaf: 'under middle', chain: ['middle', 'crl root'] });
    await ask(name + ': the issuer was not sent', { do: 'verdict',
      leaf: 'clean', chain: [] });
    await ask(name + ': not verified', { do: 'verdict', leaf: 'withdrawn',
      chain: ['crl root'], verified: false });
    await ask(name + ': the registers only', { do: 'verdict',
      leaf: 'withdrawn', chain: ['crl root'], registersOnly: true });
    await ask(name + ': the door that cannot wait', { do: 'local',
      leaf: 'withdrawn', chain: ['crl root'] });
    await ask(name + ': the chain\'s own hosts', { do: 'verdict',
      leaf: 'clean', chain: ['crl root'], admitChainHosts: true });
    await ask(name + ': registered', { do: 'registeredVerdict',
      leaf: 'withdrawn', chain: ['crl root'], source: 'a partner\'s key' });
    await ask(name + ': registered, no issuer', { do: 'registeredVerdict',
      leaf: 'clean', chain: [], source: 'a partner\'s key' });
    await ask(name + ': registered, no certificate', {
      do: 'registeredVerdict', leaf: '', chain: [], source: 'a bare key' });
    await ask(name + ': what is held', { do: 'cacheReport' });
  }
  // A failure is remembered, then asked again; a list lasts to its end.
  set(with_(PARANOID, with_(FAST, { 'pki.revocationCheck': 'hard-fail' })));
  await ask('reset', { do: 'reset' });
  for (const when of ['first', 'at once', 'two minutes later',
                      'two hours later']) {
    if (when === 'two minutes later') {
      later(120000);
    } else if (when === 'two hours later') {
      later(7200000);
    }
    for (const leaf of ['clean', 'withdrawn', 'no list there']) {
      await ask('in time, ' + when + ': ' + leaf, { do: 'verdict', leaf: leaf,
                                                    chain: ['crl root'] });
    }
  }
  later(-7320000);
  const pins = leaves.concat(['expired', 'not yet', 'self-signed',
    'good leaf', 'nonsense']).filter(function (leaf) {
    return leaf !== 'silent';
  }).map(function (leaf) {
    return { purpose: 'saml-signer', leaf: leaf, chain: [] };
  }).concat([{ purpose: 'client-attestation', thumbprint: 'ab12' },
             { purpose: 'federation-partner', leaf: 'under middle',
               chain: ['middle', 'crl root'] }]);
  for (const mode of [PARANOID, DEV]) {
    set(with_(mode, FAST));
    await ask('reset', { do: 'reset' });
    await ask('the pinned certificates', { do: 'pins', realm: ACME,
                                           pins: pins });
  }
  // A CRL's signer is held to the certificate rules.
  await mint('aged ca', { ca: true, notBefore: now - 3 * DAY,
                          notAfter: now - DAY });
  await mint('under aged', { issuer: 'aged ca', notBefore: now - 2 * DAY,
    notAfter: now + DAY, crls: [base + '/aged.crl'] });
  routes['/aged.crl'] = { body: await kit.crlOf(minted['aged ca'], []) };
  for (const mode of [PARANOID, DEV]) {
    set(mode);
    await ask('reset', { do: 'reset' });
    await ask('a list by an expired authority', { do: 'verdict',
      leaf: 'under aged', chain: ['aged ca'] });
  }
  log.debug("Leaving foreignRevocation().");
}

// ---------------------------------------------------------------------------
// Certificates and lists by OpenSSL, for what `trust_kit.js` does not write.
// ---------------------------------------------------------------------------
let serial = 0x4000;

function write(name, text) {
  log.debug("Entering write().");
  fs.writeFileSync(path.join(SCRATCH, name), text);
  log.debug("Leaving write().");
}

function read(name) {
  log.debug("Entering read().");
  log.debug("Leaving read().");
  return fs.readFileSync(path.join(SCRATCH, name), 'utf8');
}

// One certificate over a P-256 key; `issuer` null is self-signed. `cn` is
// the name's where it is not given.
function issue(name, issuer, lines, cn) {
  log.debug("Entering issue(). " + name);
  serial += 1;
  openssl(['genpkey', '-algorithm', 'EC', '-pkeyopt',
           'ec_paramgen_curve:P-256', '-out', 'o.key']);
  write('o.cnf', ['[req]', 'distinguished_name=dn', 'prompt=no', '[dn]',
    'CN=' + (cn || name), '[x]'].concat(lines).join('\n') + '\n');
  if (issuer) {
    write('o-ca.pem', minted[issuer].pem);
    write('o-ca.key', minted[issuer].key);
    openssl(['req', '-new', '-config', 'o.cnf', '-key', 'o.key', '-out',
             'o.csr']);
    openssl(['x509', '-req', '-in', 'o.csr', '-CA', 'o-ca.pem', '-CAkey',
             'o-ca.key', '-set_serial', '0x' + serial.toString(16), '-days',
             '2', '-extfile', 'o.cnf', '-extensions', 'x', '-out', 'o.pem']);
  } else {
    openssl(['req', '-x509', '-new', '-config', 'o.cnf', '-extensions', 'x',
             '-key', 'o.key', '-days', '2', '-out', 'o.pem']);
  }
  minted[name] = { pem: read('o.pem'), key: read('o.key'),
                   serial: serial.toString(16) };
  certs[name] = minted[name].pem;
  log.debug("Leaving issue().");
  return minted[name];
}

// A list by `openssl ca -gencrl`: its number in hex, `[serial, reason]`
// entries, and extension lines with the sections they name.
function listOf(signer, number, entries, lines) {
  log.debug("Entering listOf().");
  const dir = fs.mkdtempSync(path.join(SCRATCH, 'crl-'));
  const at = function (name) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return path.join(dir, name);
  };
  fs.writeFileSync(at('ca.pem'), minted[signer].pem);
  fs.writeFileSync(at('ca.key'), minted[signer].key);
  fs.writeFileSync(at('index.txt'), entries.map(function (one) {
    return 'R\t300101000000Z\t260101000000Z,' + one[1] + '\t' +
      one[0].toUpperCase() + '\tunknown\t/CN=s' + one[0] + '\n';
  }).join(''));
  if (number) {
    fs.writeFileSync(at('crlnumber'), number + '\n');
  }
  fs.writeFileSync(at('ca.cnf'), ['[ca]', 'default_ca=d', '[d]',
    'database=' + at('index.txt'), 'default_md=sha256',
    'default_crl_days=1', 'unique_subject=no'].concat(
    number ? ['crlnumber=' + at('crlnumber')] : [], ['[x]'], lines || [])
    .join('\n') + '\n');
  openssl(['ca', '-config', at('ca.cnf'), '-gencrl', '-keyfile',
           at('ca.key'), '-cert', at('ca.pem'), '-out', at('crl.pem')]
    .concat(lines && lines.length ? ['-crlexts', 'x'] : []));
  log.debug("Leaving listOf().");
  return fs.readFileSync(at('crl.pem'));
}

// An indirect list, which OpenSSL cannot write (pkijs's own signature).
// Each entry is `{ serial, of }`, `of` the certificate issuer it names.
async function indirectOf(signer, url, entries, declared) {
  log.debug("Entering indirectOf().");
  const pkijs = require(require.resolve('pkijs', { paths: [ROOT] }));
  const asn1js = require(require.resolve('asn1js', { paths: [ROOT] }));
  const plainBytes = function (bytes) {
    log.debug("Entering plainBytes().");
    log.debug("Leaving plainBytes().");
    return bytes.buffer.slice(bytes.byteOffset,
                              bytes.byteOffset + bytes.byteLength);
  };
  const tagged = function (tag, value) {
    log.debug("Entering tagged().");
    log.debug("Leaving tagged().");
    return Array.isArray(value) ?
      new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: tag },
                               value: value }) :
      new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: tag },
                             valueHex: plainBytes(value) });
  };
  const nameOf = function (name) {
    log.debug("Entering nameOf().");
    log.debug("Leaving nameOf().");
    return pkijs.Certificate.fromBER(plainBytes(derOf(certs[name]))).subject;
  };
  const now = Date.now();
  const crl = new pkijs.CertificateRevocationList();
  crl.version = 1;
  crl.issuer = nameOf(signer);
  crl.thisUpdate = new pkijs.Time({ type: 0, value: new Date(now - 60000) });
  crl.nextUpdate = new pkijs.Time({ type: 0, value: new Date(now + 3600000) });
  crl.crlExtensions = new pkijs.Extensions({ extensions: [
    new pkijs.Extension({ extnID: '2.5.29.20', critical: false,
      extnValue: new asn1js.Integer({ value: 1 }).toBER(false) }),
    new pkijs.Extension({ extnID: '2.5.29.28', critical: true,
      extnValue: new asn1js.Sequence({ value: [
        tagged(0, [tagged(0, [tagged(6, Buffer.from(url))])])].concat(
        declared === false ? [] : [tagged(4, Buffer.from([0xff]))]) })
        .toBER(false) })] });
  crl.revokedCertificates = entries.map(function (one) {
    const entry = new pkijs.RevokedCertificate();
    entry.userCertificate = new asn1js.Integer({
      valueHex: plainBytes(Buffer.from(one.serial, 'hex')) });
    entry.revocationDate = new pkijs.Time({ type: 0,
                                            value: new Date(now - 30000) });
    const extensions = [new pkijs.Extension({ extnID: '2.5.29.21',
      critical: false,
      extnValue: new asn1js.Enumerated({ value: 1 }).toBER(false) })];
    if (one.of) {
      extensions.push(new pkijs.Extension({ extnID: '2.5.29.29',
        critical: true, extnValue: new pkijs.GeneralNames({ names: [
          new pkijs.GeneralName({ type: 4, value: nameOf(one.of) })] })
          .toSchema().toBER(false) }));
    }
    entry.crlEntryExtensions = new pkijs.Extensions({ extensions: extensions });
    return entry;
  });
  const pkcs8 = nodeCrypto.createPrivateKey(minted[signer].key)
    .export({ type: 'pkcs8', format: 'der' });
  const key = await crypto.subtle.importKey('pkcs8', plainBytes(pkcs8),
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  await crl.sign(key, 'SHA-256');
  log.debug("Leaving indirectOf().");
  return Buffer.from(crl.toSchema(true).toBER(false));
}

// ---------------------------------------------------------------------------
// 5. Lists of every shape: deltas, scopes, indirect ones, a directory's.
// ---------------------------------------------------------------------------
async function theLists() {
  log.debug("Entering theLists().");
  const CA = ['basicConstraints=critical,CA:TRUE',
              'keyUsage=critical,keyCertSign,cRLSign',
              'subjectKeyIdentifier=hash'];
  const LEAF = ['basicConstraints=CA:FALSE',
                'keyUsage=critical,digitalSignature',
                'extendedKeyUsage=clientAuth'];
  const SIGNER = ['basicConstraints=CA:FALSE',
                  'keyUsage=critical,cRLSign,digitalSignature',
                  'subjectKeyIdentifier=hash'];
  issue('l-root', null, CA);
  issue('l-ca', 'l-root', CA);
  issue('l-issuer', 'l-root', SIGNER);
  issue('l-impostor', null, SIGNER, 'l-issuer');
  issue('l-nosign', 'l-root', ['basicConstraints=CA:FALSE',
                               'keyUsage=critical,digitalSignature']);
  issue('l-ca-nosign', 'l-root', ['basicConstraints=critical,CA:TRUE',
                                  'keyUsage=critical,keyCertSign']);
  const at = function (route) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return 'URI:' + base + route;
  };
  const point = function (name, route) {
    log.debug("Entering point().");
    log.debug("Leaving point().");
    return issue(name, 'l-ca', LEAF.concat('crlDistributionPoints=' +
                                           at(route)));
  };
  const named = function (name, route, issuer) {
    log.debug("Entering named().");
    log.debug("Leaving named().");
    return issue(name, 'l-ca', LEAF.concat('crlDistributionPoints=p',
      '[p]', 'fullname=' + at(route), 'CRLissuer=dirName:n', '[n]',
      'CN=' + (issuer || 'l-issuer')));
  };
  const on = function (route, body) {
    log.debug("Entering on().");
    routes[route] = { body: body };
    log.debug("Leaving on().");
  };
  const fresh = function (route) {
    log.debug("Entering fresh().");
    log.debug("Leaving fresh().");
    return 'freshestCRL=' + at(route);
  };
  const delta = function (number) {
    log.debug("Entering delta().");
    log.debug("Leaving delta().");
    return '2.5.29.27=critical,ASN1:INTEGER:' + number;
  };
  const scope = function (lines) {
    log.debug("Entering scope().");
    log.debug("Leaving scope().");
    return ['issuingDistributionPoint=critical,@i', '[i]'].concat(lines);
  };
  const lists = [];
  const chained = ['l-ca', 'l-root'];
  const add = function (name, more) {
    log.debug("Entering add().");
    lists.push(Object.assign({ leaf: name, chain: chained }, more));
    log.debug("Leaving add().");
  };

  // Deltas.
  const a = point('delta revokes', '/d.crl').serial;
  const b = point('delta removes', '/d.crl').serial;
  on('/d.crl', listOf('l-ca', '0A', [[b, 'certificateHold']],
                      [fresh('/d-delta.crl')]));
  on('/d-delta.crl', listOf('l-ca', '0B', [[a, 'keyCompromise'],
    [b, 'removeFromCRL']], [delta(10)]));
  point('delta at the point', '/d-delta.crl');
  const c = point('held, no delta', '/d4.crl').serial;
  const d = point('revoked, no delta', '/d4.crl').serial;
  on('/d4.crl', listOf('l-ca', '1E', [[c, 'certificateHold'],
    [d, 'keyCompromise']], [fresh('/d4-missing.crl')]));
  const e = issue('delta of another base', 'l-ca', LEAF.concat(
    'crlDistributionPoints=' + at('/d3.crl'), fresh('/d3-delta.crl')));
  on('/d3.crl', listOf('l-ca', '14', []));
  on('/d3-delta.crl', listOf('l-ca', '15', [[e.serial, 'keyCompromise']],
                             [delta(99)]));
  const f = point('delta not newer', '/d5.crl').serial;
  on('/d5.crl', listOf('l-ca', '28', [], [fresh('/d5-delta.crl')]));
  on('/d5-delta.crl', listOf('l-ca', '27', [[f, 'keyCompromise']],
                             [delta(40)]));
  point('delta that is complete', '/d6.crl');
  on('/d6.crl', listOf('l-ca', '32', [], [fresh('/d3.crl')]));
  const g = point('delta of another scope', '/d7.crl').serial;
  on('/d7.crl', listOf('l-ca', '3C', [], [fresh('/d7-delta.crl')].concat(
    scope(['fullname=' + at('/d7.crl')]))));
  on('/d7-delta.crl', listOf('l-ca', '3D', [[g, 'keyCompromise']],
                             [delta(60)]));
  point('no number', '/no-number.crl');
  on('/no-number.crl', listOf('l-ca', '', []));
  ['delta revokes', 'delta removes', 'delta at the point', 'held, no delta',
   'revoked, no delta', 'delta of another base', 'delta not newer',
   'delta that is complete', 'delta of another scope', 'no number']
    .forEach(function (name) {
      add(name);
    });

  // Scopes.
  const OTHERS = 'CACompromise,affiliationChanged,superseded,' +
    'cessationOfOperation,certificateHold,privilegeWithdrawn,AACompromise';
  point('only CAs', '/s-ca.crl');
  on('/s-ca.crl', listOf('l-ca', '01', [], scope(
    ['fullname=' + at('/s-ca.crl'), 'onlyCA=TRUE'])));
  issue('a CA, only users', 'l-ca', CA.concat('crlDistributionPoints=' +
                                              at('/s-user.crl')));
  on('/s-user.crl', listOf('l-ca', '01', [], scope(
    ['fullname=' + at('/s-user.crl'), 'onlyuser=TRUE'])));
  point('another list', '/s-other.crl');
  on('/s-other.crl', listOf('l-ca', '01', [], scope(
    ['fullname=' + at('/elsewhere.crl')])));
  point('some reasons', '/s-key.crl');
  on('/s-key.crl', listOf('l-ca', '01', [], scope(
    ['fullname=' + at('/s-key.crl'), 'onlysomereasons=keyCompromise'])));
  on('/s-rest.crl', listOf('l-ca', '01', [], scope(
    ['fullname=' + at('/s-rest.crl'), 'onlysomereasons=' + OTHERS])));
  issue('every reason, twice', 'l-ca', LEAF.concat(
    'crlDistributionPoints=p,q', '[p]', 'fullname=' + at('/s-key.crl'),
    '[q]', 'fullname=' + at('/s-rest.crl')));
  issue('a point for one reason', 'l-ca', LEAF.concat(
    'crlDistributionPoints=p', '[p]', 'fullname=' + at('/d3.crl'),
    'reasons=keyCompromise'));
  issue('noRevAvail', 'l-ca', LEAF.concat('2.5.29.56=DER:0500'));
  ['only CAs', 'a CA, only users', 'another list', 'some reasons',
   'every reason, twice', 'a point for one reason', 'noRevAvail']
    .forEach(function (name) {
      add(name);
    });

  // Indirect lists. The first entry names no issuer, so it is the CRL
  // issuer's own; the third carries the second's forward (RFC 5280 5.3.3).
  const h = named('indirect', '/i.crl').serial;
  const i = named('indirect, another\'s serial', '/i.crl').serial;
  const j = named('indirect, carried', '/i.crl').serial;
  on('/i.crl', await indirectOf('l-issuer', base + '/i.crl', [
    { serial: i }, { serial: h, of: 'l-ca' }, { serial: j }]));
  const k = named('indirect, forged', '/i-forged.crl').serial;
  on('/i-forged.crl', await indirectOf('l-impostor', base + '/i-forged.crl',
                                       [{ serial: k, of: 'l-ca' }]));
  const l = point('indirect, not named', '/i-unnamed.crl').serial;
  on('/i-unnamed.crl', await indirectOf('l-issuer', base + '/i-unnamed.crl',
                                        [{ serial: l, of: 'l-ca' }]));
  named('indirect, not declared', '/i-flat.crl');
  on('/i-flat.crl', await indirectOf('l-issuer', base + '/i-flat.crl', [],
                                     false));
  const m = point('direct, names an issuer', '/i-direct.crl').serial;
  on('/i-direct.crl', await indirectOf('l-ca', base + '/i-direct.crl',
                                       [{ serial: m, of: 'l-ca' }], false));
  const n = named('indirect, may not sign', '/i-nosign.crl',
                  'l-nosign').serial;
  on('/i-nosign.crl', await indirectOf('l-nosign', base + '/i-nosign.crl',
                                       [{ serial: n, of: 'l-ca' }]));
  issue('its CA may not sign', 'l-ca-nosign', LEAF.concat(
    'crlDistributionPoints=' + at('/n.crl')));
  on('/n.crl', listOf('l-ca-nosign', '01', []));
  ['indirect', 'indirect, another\'s serial', 'indirect, carried',
   'indirect, forged', 'indirect, not named', 'indirect, not declared',
   'direct, names an issuer', 'indirect, may not sign']
    .forEach(function (name) {
      add(name);
      add(name, { chain: chained.concat('l-issuer', 'l-nosign'),
                  what: name + ', the signer sent' });
    });
  add('its CA may not sign', { chain: ['l-ca-nosign', 'l-root'] });

  // An issuer named by address, and a directory's list.
  const from = function (name, route) {
    log.debug("Entering from().");
    log.debug("Leaving from().");
    return issue(name, 'l-ca', LEAF.concat('authorityInfoAccess=caIssuers;' +
      at(route), 'crlDistributionPoints=' + at('/d3.crl')));
  };
  from('issuer by address', '/l-ca.cer');
  from('issuer nowhere', '/none.cer');
  from('issuer is another', '/l-root.cer');
  from('issuer unreadable', '/broken.cer');
  on('/l-ca.cer', derOf(certs['l-ca']));
  on('/l-root.cer', derOf(certs['l-root']));
  on('/broken.cer', Buffer.from('nothing'));
  const registered = ['issuer by address', 'issuer nowhere',
                      'issuer is another', 'issuer unreadable'];
  registered.forEach(function (name) {
    add(name, { chain: [] });
  });
  const directory = await ldapServer();
  const dns = { 'ldap one': 'cn=one', 'ldap absent': 'cn=absent',
                'ldap two': 'cn=two', 'ldap referral': 'cn=referral',
                'ldap bare': 'cn=bare' };
  Object.keys(dns).forEach(function (name) {
    issue(name, 'l-ca', LEAF.concat('crlDistributionPoints=p', '[p]',
      'fullname=URI:ldap://127.0.0.1:' + directory.port + '/' + dns[name] +
      '%2Co=revc?certificateRevocationList;binary'));
    add(name);
  });
  const whole = listOf('l-ca', '01', []).toString()
    .replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  directory.entries.one = [{ 'certificateRevocationList;binary':
    Buffer.from(whole, 'base64') }];
  directory.entries.two = directory.entries.one
    .concat(directory.entries.one);
  directory.entries.bare = [{ cn: 'bare' }];

  const file = path.join(SCRATCH, 'issuers.pem');
  fs.writeFileSync(file, certs['l-issuer'] + certs['l-impostor']);
  const HARD = with_(PARANOID, { 'pki.revocationCheck': 'hard-fail',
                                 'pki.revocationLdap': 'ldaps-and-ldap' });
  for (const [name, mode] of [
    ['hard-fail', HARD],
    ['soft-fail', with_(DEV, { 'pki.revocationLdap': 'ldaps-and-ldap' })],
    ['an issuers file', with_(HARD,
                              { 'pki.revocationCrlIssuersFile': file })],
    ['no ldap', with_(HARD, { 'pki.revocationLdap': 'ldaps' })],
    ['product', with_(PRODUCT, { 'pki.revocationLdap': 'ldaps-and-ldap' })]]) {
    set(mode);
    await ask('lists, ' + name + ': reset', { do: 'reset' });
    for (const one of lists) {
      await ask('lists, ' + name + ': ' + (one.what || one.leaf),
        { do: 'verdict', leaf: one.leaf, chain: one.chain });
    }
    for (const leaf of registered) {
      await ask('lists, ' + name + ', registered: ' + leaf,
        { do: 'registeredVerdict', leaf: leaf, chain: [],
          source: 'a partner\'s key' });
    }
  }
  directory.server.close();
  log.debug("Leaving theLists().");
}

// A directory of lists: `entries` by the first component's value.
function ldapServer() {
  log.debug("Entering ldapServer().");
  const ldap = require(require.resolve('ldapjs', { paths: [ROOT] }));
  const entries = {};
  const server = ldap.createServer();
  server.search('o=revc', function (req, res, next) {
    const dn = req.dn.toString();
    const name = dn.split(',')[0].split('=')[1].trim();
    const held = entries[name] || [];
    exchanges.push({ ldap: true, dn: dn, filter: req.filter.toString(),
      attributes: req.attributes.slice(),
      outcome: name === 'referral' ? 'referral' :
        (entries[name] ? 'done' : 'absent'),
      entries: held.map(function (one) {
        return Object.keys(one).map(function (key) {
          return [key, [Buffer.from(one[key]).toString('base64')]];
        });
      }) });
    if (name === 'referral') {
      res.send(res.createSearchReference(['ldaps://elsewhere.example/x']));
      res.end();
      return next();
    }
    if (!entries[name]) {
      return next(new ldap.NoSuchObjectError(dn));
    }
    // ldapjs's own filtering drops a requested `;binary` type it holds.
    res.attributes = [];
    held.forEach(function (attributes) {
      res.send({ dn: dn, attributes: attributes });
    });
    res.end();
    return next();
  });
  log.debug("Leaving ldapServer().");
  return new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve({ server: server, port: server.address().port,
                entries: entries });
    });
  });
}

// ---------------------------------------------------------------------------
// 6. OCSP, against `openssl ocsp`.
// ---------------------------------------------------------------------------
async function theResponders() {
  log.debug("Entering theResponders().");
  const usage = 'keyUsage=critical,digitalSignature';
  issue('responder', 'crl root', [usage, 'extendedKeyUsage=OCSPSigning']);
  issue('responder without eku', 'crl root', [usage]);
  const leaf = function (name, urls) {
    log.debug("Entering leaf().");
    log.debug("Leaving leaf().");
    return issue(name, 'crl root', [usage, 'extendedKeyUsage=clientAuth',
      'authorityInfoAccess=' + urls.map(function (one) {
        return 'OCSP;URI:' + base + one;
      }).join(',')].concat(name === 'ocsp and a list' ?
        ['crlDistributionPoints=URI:' + base + '/empty-list.crl'] : []));
  };
  leaf('ocsp good', ['/ocsp']);
  leaf('ocsp revoked', ['/ocsp']);
  leaf('ocsp unknown', ['/ocsp']);
  leaf('ocsp no eku', ['/ocsp-noeku']);
  leaf('ocsp by the issuer', ['/ocsp-ca']);
  leaf('ocsp by nobody', ['/ocsp-other']);
  leaf('ocsp down', ['/ocsp-down']);
  leaf('ocsp nonsense', ['/ocsp-nonsense']);
  leaf('ocsp tampered', ['/ocsp-tampered']);
  leaf('ocsp try later', ['/ocsp-later']);
  leaf('ocsp second', ['/ocsp-down', '/ocsp']);
  leaf('ocsp and a list', ['/ocsp-down']);
  leaf('ocsp replayed', ['/ocsp-replay']);
  const serials = ['ocsp good', 'ocsp no eku', 'ocsp by the issuer',
    'ocsp by nobody', 'ocsp tampered', 'ocsp second', 'ocsp and a list',
    'ocsp replayed'].map(function (name) {
    return { serial: minted[name].serial };
  }).concat([{ serial: minted['ocsp revoked'].serial,
               reason: 'keyCompromise' }]);
  const by = function (signer, more) {
    log.debug("Entering by().");
    log.debug("Leaving by().");
    return { answer: responder(Object.assign({ ca: minted['crl root'],
      signer: minted[signer], serials: serials }, more)) };
  };
  routes['/ocsp'] = by('responder');
  routes['/ocsp-noeku'] = by('responder without eku');
  routes['/ocsp-ca'] = by('crl root');
  routes['/ocsp-other'] = by('other ca');
  routes['/ocsp-tampered'] = by('responder', { tamper: true });
  routes['/ocsp-nonsense'] = { body: Buffer.from('nonsense') };
  // RFC 6960 section 4.2.1: tryLater(3), and no bytes.
  routes['/ocsp-later'] = { body: Buffer.from('30030a0103', 'hex') };
  routes['/empty-list.crl'] = { body: await kit.crlOf(minted['crl root'],
                                                      []) };
  // One answer, whatever nonce is sent.
  let first = null;
  const fresh = by('responder').answer;
  routes['/ocsp-replay'] = { answer: function (asked) {
    first = first || fresh(asked);
    return first;
  } };
  const names = Object.keys(minted).filter(function (name) {
    return /^ocsp /.test(name) && name !== 'ocsp signer';
  });
  for (const [name, mode] of [['development', DEV],
      ['paranoid', with_(PARANOID, { 'pki.revocationCheck': 'hard-fail' })],
      ['lists first', with_(PARANOID, { 'pki.revocationOcsp': 'after-crl' })],
      ['no OCSP', with_(PARANOID, { 'pki.revocationOcsp': 'off' })],
      ['a nonce is required', with_(PARANOID,
        { 'pki.revocationOcspRequireNonce': 'true' })]]) {
    set(mode);
    first = null;
    await ask('ocsp, ' + name + ': reset', { do: 'reset' });
    for (const one of names) {
      await ask('ocsp, ' + name + ': ' + one, { do: 'verdict', leaf: one,
                                                chain: ['crl root'] });
      if (one === 'ocsp good' || one === 'ocsp replayed') {
        await ask('ocsp, ' + name + ', again: ' + one, { do: 'verdict',
          leaf: one, chain: ['crl root'] });
      }
    }
    // Forgotten, so the same responder is asked again and replays.
    await ask('ocsp, ' + name + ': reset', { do: 'reset' });
    await ask('ocsp, ' + name + ': a replay', { do: 'verdict',
      leaf: 'ocsp replayed', chain: ['crl root'] });
  }
  log.debug("Leaving theResponders().");
}

// ---------------------------------------------------------------------------
// 7. This service's own hierarchy.
// ---------------------------------------------------------------------------
async function ownHierarchy() {
  log.debug("Entering ownHierarchy().");
  for (const name of ['alice', 'bob', 'carol']) {
    const pair = await keys.generateKeyPair('rsa-3072');
    const one = await pki.issueEnrolled(ACME, 'acme', {
      subject: [{ name: 'CN', value: name }], publicKeyPem: pair.publicPem,
      profile: 'digital-signature', days: 30,
      subjectAltName: [{ kind: 'uri', value: 'urn:sts:person:' + name }],
      identifier: name, subjectKind: 'person', holderSubject: '' });
    if (!one.ok) {
      throw new Error(JSON.stringify(one));
    }
    certs[name] = one.certificatePem;
    minted[name] = { serialHex: one.serialHex };
    certs[name + ' issuing'] = one.chainPem[0];
    certs[name + ' intermediate'] = one.chainPem[1];
  }
  certs['service root'] = pki.serviceRoot().certificatePem;
  const chain = ['alice issuing', 'alice intermediate'];
  const every = async function (when) {
    log.debug("Entering every().");
    for (const leaf of ['alice', 'bob', 'carol', 'good leaf', 'expired',
                        'self-signed', 'nonsense']) {
      for (const realm of [ACME, 'default']) {
        await ask(when + ': verifyLeaf ' + leaf + ' at ' + realm,
          { do: 'verifyLeaf', realm: realm, leaf: leaf, chain: chain });
      }
      await ask(when + ': no chain sent, ' + leaf, { do: 'verifyLeaf',
        realm: ACME, leaf: leaf, chain: [] });
      await ask(when + ': realmLeaf ' + leaf, { do: 'realmLeaf', realm: ACME,
        id: 'enrollment-credential', leaf: leaf, chain: chain, ask: {} });
      await ask(when + ': as a signer, ' + leaf, { do: 'verifySigner',
        realm: ACME, leaf: leaf, chain: chain, source: 'a key' });
      await ask(when + ': local, ' + leaf, { do: 'local', realm: ACME,
        leaf: leaf, chain: [] });
      await ask(when + ': assess, ' + leaf, { do: 'assess', realm: ACME,
        id: 'enrollment-credential', leaf: leaf, chain: chain, ask: {} });
      await ask(when + ': a sign-in, ' + leaf, { do: 'assess', realm: ACME,
        id: 'tls-client', peer: leaf === 'nonsense' ? ['root'] :
          [leaf].concat(chain, ['service root']), verified: true, ask: {} });
    }
    log.debug("Leaving every().");
  };
  for (const mode of [['paranoid', PARANOID], ['development', DEV],
                      ['product', PRODUCT]]) {
    set(mode[1]);
    await every(mode[0]);
  }
  await ask('revoke bob', { do: 'revoke', realm: ACME, ca: 'acme',
    serial: minted.bob.serialHex, reason: 'keyCompromise' });
  await ask('hold carol', { do: 'revoke', realm: ACME, ca: 'acme',
    serial: minted.carol.serialHex, reason: 'certificateHold' });
  for (const mode of [['paranoid, revoked', PARANOID],
                      ['development, revoked', DEV],
                      ['off, revoked', with_(PARANOID,
                        { 'pki.revocationCheck': 'off' })]]) {
    set(mode[1]);
    await every(mode[0]);
  }
  set(PARANOID);
  await ask('revoke the issuing CA', { do: 'revoke', realm: ACME,
    ca: 'intermediate', serial: new nodeCrypto.X509Certificate(
      certs['alice issuing']).serialNumber, reason: 'cACompromise' });
  await every('the issuing CA revoked');
  log.debug("Leaving ownHierarchy().");
}

// The rows of the hierarchy, without a private key in them.
function publicRows() {
  log.debug("Entering publicRows().");
  const strip = function (value) {
    log.debug("Entering strip().");
    if (Array.isArray(value)) {
      log.debug("Leaving strip().");
      return value.map(strip);
    }
    if (!value || typeof value !== 'object') {
      log.debug("Leaving strip().");
      return value;
    }
    const out = {};
    Object.keys(value).forEach(function (key) {
      if (!/private/i.test(key)) {
        out[key] = strip(value[key]);
      }
    });
    log.debug("Leaving strip().");
    return out;
  };
  log.debug("Leaving publicRows().");
  return keystore.pkiAll().map(function (one) {
    return [one.realm, strip(one.chain)];
  });
}

async function main() {
  log.debug("Entering main().");
  const server = await serve();
  const made = realms.create({ id: ACME, name: ACME,
                               domain: 'acme.example.net' });
  if (made && made.ok === false) {
    throw new Error(JSON.stringify(made));
  }
  const built = await pki.ensureRoot({ organisation: 'Trust vectors' });
  if (!built.ok) {
    throw new Error(JSON.stringify(built));
  }
  await pki.ensureScope(pki.PROCESS_SCOPE);
  await pki.ensureScope('default');
  await pki.ensureScope(ACME);
  truststores.setDirectory(failing('truststores', registry()));
  const double = kit.signerStoreDouble();
  signers.setDirectory(failing('signers', { list: double.list,
    put: double.put, remove: double.remove }));
  certs.nonsense = 'nonsense';
  await everyPurpose();
  await theDoors();
  await theStores();
  await foreignRevocation();
  await theLists();
  await theResponders();
  await ownHierarchy();
  const anchors = {};
  ['default', ACME, pki.PROCESS_SCOPE].forEach(function (scope) {
    anchors[scope] = pki.trustAnchorsFor(scope);
  });
  const bundles = {};
  ['default', ACME].forEach(function (realm) {
    bundles[realm] = realms.run(realm, function () {
      const state = spiffe.state() || {};
      return { trustDomain: spiffe.trustDomain(),
               pems: (state.x509Authorities || []).map(function (one) {
                 return one.certificatePem;
               }), jwtKeys: state.jwtAuthorities || [] };
    });
  });
  fs.writeFileSync(ANSWER, JSON.stringify({ certs: certs, base: base,
    rows: publicRows(), anchors: anchors, caFile: certs.root,
    realms: [{ id: ACME, domain: 'acme.example.net' }],
    system: truststores.Truststores.systemPems(),
    bundled: require('tls').rootCertificates, spiffe: bundles, steps: steps }));
  server.close();
  log.debug("Leaving main().");
}

main().then(function () {
  process.exit(0);
}, function (e) {
  process.stderr.write(String((e && e.stack) || e) + '\n');
  process.exit(1);
});
