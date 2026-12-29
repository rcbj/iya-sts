// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_wstrust_protection_matrix.js
//
// ===========================================================================
// THE WS-TRUST MESSAGE PROTECTION MAPS, WITH REAL MESSAGES, OVER THE WIRE
// (#2046; #444 D12, phase 7).
//
// `tests/wstrust_protection_matrix.js`, whose header argues every section,
// calls the endpoint in process. This job asks the same of
// `/realm/<id>/sts` in a product realm of its own, with the application's
// maps written through `/admin-api`, every request built by Apache WSS4J and
// every answer opened and verified by it (tests/tools/wss4j-driver, in the
// tests image) against what the realm publishes: `/saml2/metadata`'s
// encryption certificate and `/sts/cert`. A refusal's code is read off the
// realm's audit log.
//
//   A. every combination of the eight Whole SOAP Body / Whole SOAP Header
//      boxes, under SOAP 1.2 and SOAP 1.1;
//   B. each request box refusing a client that does not meet it;
//   C, D. custom expressions, alone and together, and how an encrypted
//      answer's recipient is chosen;
//   E. an altered answer refused by WSS4J;
//   F. a request signed and then encrypted, its answer in either order or
//      with its signature encrypted too.
//
// NOT HERE: an unsigned request with nothing naming a recipient, which is a
// development case and `sts_wstrust_rules.js`'s (STS-WSTRUST-0076);
// section F's requests encrypted first and signed after; and section G, a
// composite signer and KEM, which WSS4J knows neither of.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe
// (STS_TEST_REMOVE_REALMS=1).
// ===========================================================================

const assert = require("assert");
const childProcess = require("child_process");
const nodeCrypto = require("crypto");
const path = require("path");
const xmldom = require("@xmldom/xmldom");
const HttpStatus = require("../../common/http_status");
// xmldsig.js reaches for the bare DOM globals a node process lacks
// (sts_wstrust_signed_requests.js's note).
if (typeof global.DOMParser === "undefined") {
  global.DOMParser = xmldom.DOMParser;
}
if (typeof global.XMLSerializer === "undefined") {
  global.XMLSerializer = xmldom.XMLSerializer;
}
const K = require("./oauth_wire_kit.js").kit("sts_wstrust_protection_matrix");

const log = K.log;
const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const xmldsig = require(path.join(REPO, "common", "crypto_impl",
                                  "xmldsig.js"));

const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const WSA = 'http://www.w3.org/2005/08/addressing';
const WSP = 'http://schemas.xmlsoap.org/ws/2004/09/policy';
const SOAP = {
  '1.2': { ns: 'http://www.w3.org/2003/05/soap-envelope', prefix: 'soap12',
           type: 'application/soap+xml' },
  '1.1': { ns: 'http://schemas.xmlsoap.org/soap/envelope/',
           prefix: 'soap11', type: 'text/xml' }
};
const SAML2_TOKEN = 'http://docs.oasis-open.org/wss/' +
  'oasis-wss-saml-token-profile-1.1#SAMLV2.0';
const BACK = 'https://wpm-back.example';
const BASE = 'https://sts.example';
// How many exchanges one WSS4J process builds, and one opens.
const PART = 32;
const PASSWORD = "Wpm-" + nodeCrypto.randomBytes(9).toString("hex") + "!Aa1";
const FILE_PASSWORD = "file-" + nodeCrypto.randomBytes(8).toString("hex");
const WSSE = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-wssecurity-secext-1.0.xsd';
const NOT_SECURITY = "[not(local-name()='Security' and namespace-uri()='" +
  WSSE + "')]";
// The console's two presets for a map (web_ws_protection.ts).
const HEADER_BLOCKS = '/soap11:Envelope/soap11:Header/*' + NOT_SECURITY +
  ' | /soap12:Envelope/soap12:Header/*' + NOT_SECURITY;
const BODY_CONTENT = '/soap11:Envelope/soap11:Body/* | ' +
  '/soap12:Envelope/soap12:Body/*';
const BODY = '/soap11:Envelope/soap11:Body | /soap12:Envelope/soap12:Body';
const APP = 'wpmback';
const USER = 'wpmalice';

// The eight boxes, in the order a combination's bits are read.
const BOXES = [
  { map: 'wstrustEncryptRequestElements', part: 'body' },
  { map: 'wstrustEncryptRequestElements', part: 'header' },
  { map: 'wstrustEncryptResponseElements', part: 'body' },
  { map: 'wstrustEncryptResponseElements', part: 'header' },
  { map: 'wstrustSignRequestElements', part: 'body' },
  { map: 'wstrustSignRequestElements', part: 'header' },
  { map: 'wstrustSignResponseElements', part: 'body' },
  { map: 'wstrustSignResponseElements', part: 'header' }
];
// Each map's switch.
const SWITCHES = {
  wstrustEncryptRequestElements: 'wstrustEncryptRequest',
  wstrustEncryptResponseElements: 'wstrustEncryptResponse',
  wstrustSignRequestElements: 'wstrustSignRequest',
  wstrustSignResponseElements: 'wstrustSignResponse'
};
// The header blocks every request carries, which the Header preset names.
const HEADERS = ['Action', 'MessageID', 'To'];

// An RST as a client writes it before WSS4J protects it: three WS-Addressing
// header blocks, and an Issue for a SAML 2.0 token for the application. No
// security header: WSS4J writes its own. `extraHeader` is put after the
// addressing blocks.
function envelope(soap, extraHeader) {
  log.debug("Entering envelope().");
  const ns = SOAP[soap].ns;
  log.debug("Leaving envelope().");
  return '<s:Envelope xmlns:s="' + ns + '"><s:Header>' +
    '<wsa:Action xmlns:wsa="' + WSA + '">' + WST + '/RST/Issue' +
    '</wsa:Action>' +
    '<wsa:MessageID xmlns:wsa="' + WSA + '">urn:uuid:' +
    nodeCrypto.randomUUID() + '</wsa:MessageID>' +
    '<wsa:To xmlns:wsa="' + WSA + '">' + BASE + '/sts</wsa:To>' +
    (extraHeader || '') + '</s:Header><s:Body>' +
    '<wst:RequestSecurityToken xmlns:wst="' + WST + '">' +
    '<wst:TokenType>' + SAML2_TOKEN + '</wst:TokenType>' +
    '<wst:RequestType>' + WST + '/Issue</wst:RequestType>' +
    '<wsp:AppliesTo xmlns:wsp="' + WSP + '"><wsa:EndpointReference ' +
    'xmlns:wsa="' + WSA + '"><wsa:Address>' + BACK + '</wsa:Address>' +
    '</wsa:EndpointReference></wsp:AppliesTo>' +
    '</wst:RequestSecurityToken></s:Body></s:Envelope>';
}

// The parts a request map's boxes name, as WSS4J parts: the Body (its
// content when encrypting), and each header block (as an EncryptedHeader
// when encrypting).
function presetParts(body, header, encrypting) {
  log.debug("Entering presetParts().");
  const parts = [];
  if (body) {
    parts.push(encrypting ? { local: 'Body', mode: 'Content' }
                          : { local: 'Body' });
  }
  if (header) {
    HEADERS.forEach(function (local) {
      parts.push(encrypting ? { local: local, ns: WSA, mode: 'Header' }
                            : { local: local, ns: WSA });
    });
  }
  log.debug("Leaving presetParts().");
  return parts;
}

// WSS4J's names for what it decrypted or what a signature covered, as
// local names, in its order.
function namesOf(got, action) {
  log.debug("Entering namesOf(). " + action);
  const out = [];
  (got.actions || []).filter(function (one) {
    return one.action === action;
  }).forEach(function (one) {
    one.refs.forEach(function (ref) {
      out.push(String(ref.name).replace(/^\{[^}]*\}/, ''));
    });
  });
  log.debug("Leaving namesOf().");
  return out;
}

function openIssued(reply) {
  log.debug("Entering openIssued().");
  const cert = reply && reply.certificate;
  const key = reply && reply.files && reply.files.key;
  assert.ok(cert && cert.certificatePem && key && key.text,
            "the issue handed back no certificate or key");
  const privateKey = nodeCrypto.createPrivateKey({
    key: key.text, format: "pem", passphrase: FILE_PASSWORD });
  log.debug("Leaving openIssued().");
  return { certPem: cert.certificatePem,
           keyPem: privateKey.export({ type: "pkcs8", format: "pem" }) };
}

// A self-signed certificate over a new RSA key; `usage` its keyUsage.
function selfSigned(name, usage) {
  log.debug("Entering selfSigned(). " + name);
  const keys = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
  const forge = xmldsig.forge;
  const cert = forge.pki.createCertificate();
  cert.publicKey = forge.pki.publicKeyFromPem(keys.publicKey.export(
    { type: "spki", format: "pem" }));
  // '01' first: a random first byte under 0x10 is a serial DER forbids.
  cert.serialNumber = "01" + nodeCrypto.randomBytes(8).toString("hex");
  cert.validity.notBefore = new Date(Date.now() - 60000);
  cert.validity.notAfter = new Date(Date.now() + 86400000);
  cert.setSubject([{ name: "commonName", value: name }]);
  cert.setIssuer([{ name: "commonName", value: name }]);
  if (usage) {
    cert.setExtensions([Object.assign({ name: "keyUsage" }, usage)]);
  }
  const keyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" });
  cert.sign(forge.pki.privateKeyFromPem(keyPem), forge.md.sha256.create());
  log.debug("Leaving selfSigned().");
  return { certPem: forge.pki.certificateToPem(cert), keyPem: keyPem };
}

async function api(id, door, body) {
  log.debug("Entering api(). " + door);
  log.debug("Leaving api().");
  return K.ok(K.rb(id) + "/admin-api" + door, body, door);
}

async function test() {
  log.debug("Entering test().");
  const t = { check: function (ok, what, detail) {
    log.debug("Entering check().");
    K.check(what, function () {
      assert.ok(ok, String(detail === undefined ? "" : detail)
        .slice(0, 2500));
    });
    log.debug("Leaving check().");
  } };
  const P = await K.realm("wpm", "product");
  await K.person(P, USER, PASSWORD);
  await api(P, "/applications/create", { identifier: APP, name: APP,
    protocols: ["wstrust"], fields: { oauthClientId: [APP],
                                      wstrustAppliesTo: [BACK] } });
  const signer = openIssued(await api(P, "/users/issue-signing-certificate",
    { user: USER, keyAlg: "rsa-3072", password: FILE_PASSWORD }));
  // The answer's recipient: its certificate on the application, its private
  // key handed to WSS4J alone; a second, named by a header the requester
  // signs; and the requester's own certificate that also permits
  // keyEncipherment, stored on their entry (C).
  const recipient = selfSigned("wpm-recipient");
  const other = selfSigned("wpm-other");
  const dual = selfSigned(USER, { digitalSignature: true,
                                  keyEncipherment: true });
  await api(P, "/users/add-certificate", { user: USER,
                                           certificate: dual.certPem });
  const metadata = await K.send(K.rb(P) + "/saml2/metadata", {});
  const described = (/<md:KeyDescriptor use="encryption">[\s\S]*?<\/md:KeyDescriptor>/
    .exec(metadata.text) || [""])[0];
  const der = (/<ds:X509Certificate>([^<]+)</.exec(described) || ["", ""])[1]
    .replace(/\s+/g, "");
  assert.ok(der, "the metadata names no encryption certificate");
  const realmEncryptionPem = "-----BEGIN CERTIFICATE-----\n" +
    der.match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n";
  const realmSignerPem = ((await K.send(K.rb(P) + "/sts/cert", {})).text
    .match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/) ||
    [""])[0];

  // The recipient's certificate as an operator may have pasted it (#2666):
  // a PEM whose line breaks a one-line field removed, or bare base64 DER.
  const recipientAs = function (shape) {
    log.debug("Entering recipientAs().");
    const body = recipient.certPem.replace(/-----[A-Z ]+-----/g, '')
      .replace(/\s+/g, '');
    let value = recipient.certPem;
    if (shape === 'one-line') {
      value = recipient.certPem.replace(/\r?\n/g, '');
    } else if (shape === 'base64') {
      value = body;
    }
    log.debug("Leaving recipientAs().");
    return value;
  };

  const wss4j = function (command, request) {
    log.debug("Entering wss4j(). " + command);
    const got = childProcess.spawnSync('wss4j-driver', [command], {
      input: JSON.stringify(request), encoding: 'utf8', timeout: 600000,
      maxBuffer: 512 * 1024 * 1024 });
    let out = null;
    try {
      out = JSON.parse(String(got.stdout || '').trim().split('\n').pop());
    } catch (e) {
      log.debug("Caught in wss4j(): " + ((e && e.message) || e));
      // No answer: the error the child gave is the reason.
      out = { ok: false, message: String((got.error && got.error.message) ||
        got.stderr || 'no answer').slice(0, 600) };
    }
    log.debug("Leaving wss4j().");
    return out;
  };
  // Many items, one JVM; a failed batch is a failed answer for every item.
  const batch = function (items) {
    log.debug("Entering batch(). " + items.length);
    const got = wss4j('batch', { items: items });
    const results = got && got.ok && Array.isArray(got.results)
      ? got.results : items.map(function () {
        return { ok: false, message: 'the batch failed: ' +
          String((got && got.message) || '') };
      });
    log.debug("Leaving batch().");
    return results;
  };
  // What WSS4J needs to open and check an answer.
  const verifyItem = function (xml, key) {
    log.debug("Entering verifyItem().");
    const to = key === 'signer' ? signer
      : (key === 'dual' ? dual : (key || recipient));
    log.debug("Leaving verifyItem().");
    return { command: 'verify', xml: String(xml), trustPems: [realmSignerPem],
             recipientKeyPem: to.keyPem, recipientCertPem: to.certPem };
  };
  // A request protected by WSS4J: `sign` and `encrypt` are part lists, null
  // for none.
  const protectItem = function (xml, sign, encrypt, opts) {
    log.debug("Entering protectItem().");
    const o = opts || {};
    const item = { command: 'protect', xml: xml,
                   order: o.order || 'sign-then-encrypt' };
    if (sign) {
      const by = o.signer === 'dual' ? dual : signer;
      item.sign = { certPem: by.certPem, keyPem: by.keyPem, parts: sign };
    }
    if (encrypt) {
      item.encrypt = { certPem: realmEncryptionPem, parts: encrypt,
                       keyIdentifier: o.keyIdentifier || 'IssuerSerial',
                       keyTransport: o.keyTransport || 'rsa-oaep' };
    }
    log.debug("Leaving protectItem().");
    return item;
  };

  // The application's protection settings, written only where they change.
  const held = {};
  const set = async function (attribute, value) {
    log.debug("Entering set(). " + attribute);
    const wanted = Array.isArray(value) ? value.slice() : String(value || "");
    const old = held[attribute] || (Array.isArray(wanted) ? [] : "");
    held[attribute] = wanted;
    if (Array.isArray(wanted)) {
      for (const one of old) {
        if (wanted.indexOf(one) < 0) {
          await api(P, "/applications/remove", { application: APP,
            attribute: attribute, value: one });
        }
      }
      for (const one of wanted) {
        if (old.indexOf(one) < 0) {
          await api(P, "/applications/add", { application: APP,
            attribute: attribute, value: one });
        }
      }
    } else if (old !== wanted) {
      await api(P, "/applications/set", { application: APP,
        attribute: attribute, value: wanted });
    }
    log.debug("Leaving set().");
  };
  // Four maps at once, each switch on exactly when its map is not empty.
  const configure = async function (maps) {
    log.debug("Entering configure().");
    for (const map of Object.keys(SWITCHES)) {
      const values = maps[map] || [];
      await set(map, values);
      await set(SWITCHES[map], values.length ? "TRUE" : "");
    }
    log.debug("Leaving configure().");
  };
  // One request, and with `code` whether the realm's audit log gained a row
  // of it.
  const ask = async function (soap, xml, code) {
    log.debug("Entering ask().");
    const post = function () {
      return K.send(K.rb(P) + "/sts", { method: "POST", raw: xml,
        headers: { "Content-Type": SOAP[soap].type } });
    };
    let r = null;
    let rose = 0;
    if (code) {
      const got = await K.coded(P, code, post);
      r = got.answer;
      rose = got.rose;
    } else {
      r = await post();
    }
    log.debug("Leaving ask().");
    return { status: r.status, body: r.text, errorCode: rose ? code : "" };
  };

  const brief = function (r) {
    log.debug("Entering brief().");
    log.debug("Leaving brief().");
    return JSON.stringify({ status: r.status, errorCode: r.errorCode,
                            body: String(r.body || '').slice(0, 700) });
  };
  const presets = function (map, body, header) {
    log.debug("Entering presets().");
    const first = /^wstrustEncrypt/.test(map) ? BODY_CONTENT : BODY;
    log.debug("Leaving presets().");
    return (body ? [first] : []).concat(header ? [HEADER_BLOCKS] : []);
  };
  // Elements a reader can see before anything is opened.
  const clearNames = function (xml) {
    log.debug("Entering clearNames().");
    const doc = new xmldom.DOMParser().parseFromString(String(xml),
                                                       'text/xml');
    const names = [];
    const all = doc.getElementsByTagName('*');
    for (let i = 0; i < all.length; i++) {
      names.push(all[i].localName);
    }
    log.debug("Leaving clearNames().");
    return names;
  };
  const same = function (a, b) {
    log.debug("Entering same().");
    log.debug("Leaving same().");
    return JSON.stringify(a.slice(0).sort()) ===
      JSON.stringify(b.slice(0).sort());
  };
  const counts = function (list) {
    log.debug("Entering counts().");
    const out = {};
    list.forEach(function (one) {
      out[one] = (out[one] || 0) + 1;
    });
    log.debug("Leaving counts().");
    return out;
  };

  const probe = wss4j('verify', { xml: '<a/>', trustPems: [] });
  t.check(probe && (probe.ok === true || /Exception|Error/.test(
            String(probe.message || ''))) &&
          !/ENOENT|no answer/.test(String(probe.message || '')),
          'precondition: the WSS4J driver answers (tests/tools/wss4j-driver)',
          JSON.stringify(probe));
  await set('wstrustEncryptionCertificate', recipient.certPem);

  // -------------------------------------------------------------------------
  // A. EVERY COMBINATION OF THE EIGHT BOXES, BOTH SOAP VERSIONS
  // -------------------------------------------------------------------------
  for (const soap of ['1.2', '1.1']) {
    const started = Date.now();
    const combos = [];
    for (let mask = 0; mask < 256; mask++) {
      const on = BOXES.map(function (box, i) {
        return !!(mask & (1 << i));
      });
      const ticked = function (map, part) {
        return on[BOXES.findIndex(function (box) {
          return box.map === map && box.part === part;
        })];
      };
      const maps = {};
      Object.keys(SWITCHES).forEach(function (map) {
        maps[map] = presets(map, ticked(map, 'body'), ticked(map, 'header'));
      });
      const signBody = ticked('wstrustSignRequestElements', 'body');
      const signHeader = ticked('wstrustSignRequestElements', 'header');
      // The client signs what the signing map names, and always its Body:
      // the service holds every request signature to cover the Body, where
      // the RST is (#521, STS-WSTRUST-0040), so a real client does too.
      const sign = presetParts(true, signHeader, false);
      void signBody;
      const encrypt = presetParts(
        ticked('wstrustEncryptRequestElements', 'body'),
        ticked('wstrustEncryptRequestElements', 'header'), true);
      combos.push({ mask: mask, maps: maps, ticked: ticked,
        label: BOXES.filter(function (box, i) {
          return on[i];
        }).map(function (box) {
          return box.map.replace(/^wstrust|Elements$/g, '') + ':' + box.part;
        }).join(' ') || 'nothing ticked',
        item: protectItem(envelope(soap), sign,
                          encrypt.length ? encrypt : null) });
    }
    // In parts, so that no Timestamp WSS4J wrote or is asked to accept is
    // older than its few minutes on a slow run.
    const requests = [];
    const answers = [];
    const opened = [];
    for (let from = 0; from < combos.length; from += PART) {
      const part = combos.slice(from, from + PART);
      const built = batch(part.map(function (c) {
        return c.item;
      }));
      const got = [];
      for (let i = 0; i < part.length; i++) {
        if (!built[i] || !built[i].ok) {
          got.push({ status: 0, body: "", built: built[i] });
          continue;
        }
        await configure(part[i].maps);
        got.push(await ask(soap, String(built[i].xml)));
      }
      requests.push(...built);
      answers.push(...got);
      opened.push(...batch(got.map(function (r) {
        return verifyItem(r.status === HttpStatus.OK ? r.body : "<x/>");
      })));
    }
    let passed = 0;
    combos.forEach(function (c, i) {
      const r = answers[i];
      const got = opened[i] || {};
      const encRespBody = c.ticked('wstrustEncryptResponseElements', 'body');
      const encRespHeader = c.ticked('wstrustEncryptResponseElements',
                                     'header');
      const sigRespBody = c.ticked('wstrustSignResponseElements', 'body');
      const sigRespHeader = c.ticked('wstrustSignResponseElements',
                                     'header');
      const encReqBody = c.ticked('wstrustEncryptRequestElements', 'body');
      const encReqHeader = c.ticked('wstrustEncryptRequestElements',
                                    'header');
      const sent = String((requests[i] && requests[i].xml) || '');
      const sentNames = clearNames(sent);
      const wantEnc = (encRespBody
        ? ['RequestSecurityTokenResponseCollection'] : [])
        .concat(encRespHeader ? ['Action'] : []);
      const wantSig = (sigRespBody || sigRespHeader ? ['Timestamp'] : [])
        .concat(sigRespBody ? ['Body'] : [])
        .concat(sigRespHeader ? ['Action'] : []);
      const clear = clearNames(r.body);
      const problems = [];
      if (encReqBody && sentNames.indexOf('RequestSecurityToken') >= 0) {
        problems.push('the client left the RST readable');
      }
      if (encReqHeader && (sentNames.indexOf('MessageID') >= 0 ||
                           counts(sentNames).EncryptedHeader !== 3)) {
        problems.push('the client left a header block readable');
      }
      if (r.status !== HttpStatus.OK) {
        problems.push('not answered: ' + brief(r));
      } else if (!got.ok) {
        problems.push('WSS4J refused the answer: ' + got.message);
      } else {
        if (!same(namesOf(got, 'encryption'), wantEnc)) {
          problems.push('WSS4J decrypted ' +
            JSON.stringify(namesOf(got, 'encryption')) + ', wanted ' +
            JSON.stringify(wantEnc));
        }
        if (!same(namesOf(got, 'signature'), wantSig)) {
          problems.push('WSS4J found signed ' +
            JSON.stringify(namesOf(got, 'signature')) + ', wanted ' +
            JSON.stringify(wantSig));
        }
        if (encRespBody && (clear.indexOf('RequestedSecurityToken') >= 0 ||
                            clear.indexOf('Assertion') >= 0)) {
          problems.push('the token was readable before it was opened');
        }
        if (encRespHeader && clear.indexOf('Action') >= 0) {
          problems.push('wsa:Action was readable before it was opened');
        }
        if (!encRespBody && !encRespHeader &&
            clear.indexOf('EncryptedData') >= 0) {
          problems.push('an answer no map encrypts carries ciphertext');
        }
        if (clearNames(got.xml).indexOf('RequestedSecurityToken') < 0 ||
            String(got.xml).indexOf(USER) < 0) {
          problems.push('the opened answer carries no token for ' + USER);
        }
      }
      if (!problems.length) {
        passed += 1;
      }
      t.check(!problems.length,
              'A. SOAP ' + soap + ', ' + c.label + ': answered, and WSS4J ' +
              'opens and verifies exactly what the maps name',
              problems.join('; ') + (problems.length
                ? ' — request: ' + sent.slice(0, 1500) : ''));
    });
    log.info('A. SOAP ' + soap + ': ' + passed + ' of ' + combos.length +
             ' combinations in ' + (Date.now() - started) + ' ms.');
  }
  await configure({});

  // -------------------------------------------------------------------------
  // B. EACH REQUEST BOX REFUSES A CLIENT THAT DOES NOT MEET IT
  // -------------------------------------------------------------------------
  const refusals = [
    { what: 'Encrypt request Body ticked, the Body sent in the clear',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', true, false) },
      sign: presetParts(true, false, false), encrypt: null,
      code: 'STS-WSTRUST-0075' },
    { what: 'Encrypt request Header ticked, the header blocks in the clear',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', false, true) },
      sign: presetParts(true, false, false), encrypt: null,
      code: 'STS-WSTRUST-0075' },
    { what: 'Encrypt request Header ticked, the Body encrypted instead ' +
            '(ciphertext no map names)',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', false, true) },
      sign: presetParts(true, false, false),
      encrypt: presetParts(true, false, true), code: 'STS-WSTRUST-0080' },
    { what: 'Encrypt request Header ticked, one header block in the clear',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', false, true) },
      sign: presetParts(true, false, false),
      encrypt: [{ local: 'Action', ns: WSA, mode: 'Header' },
                { local: 'MessageID', ns: WSA, mode: 'Header' }],
      code: 'STS-WSTRUST-0075' },
    { what: 'Encrypt request Body ticked alone, the headers encrypted too ' +
            '(ciphertext no map names)',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', true, false) },
      sign: presetParts(true, false, false),
      encrypt: presetParts(true, true, true), code: 'STS-WSTRUST-0080' },
    { what: 'Sign request Body ticked, the Body not signed (a request ' +
            'signature must cover the Body in any case)',
      maps: { wstrustSignRequestElements: presets(
        'wstrustSignRequestElements', true, false) },
      sign: presetParts(false, true, false), encrypt: null,
      code: 'STS-WSTRUST-0040' },
    { what: 'Encrypt request Header ticked, the key wrapped with OAEP ' +
            'over SHA-1 (refused unless crypto.allowLegacyHashes)',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', false, true) },
      sign: presetParts(true, false, false),
      encrypt: presetParts(false, true, true), keyTransport: 'rsa-oaep-mgf1p',
      code: 'STS-WSTRUST-0075', says: /OAEP over SHA-1/ },
    // A BODY THAT WILL NOT OPEN IS REFUSED FOR THAT (rcbj, 2026-11-24): the
    // signature over its plaintext cannot be checked, and was refused as a
    // part altered after it was signed (STS-WSTRUST-0045).
    { what: 'Encrypt request Body ticked, the Body signed and then ' +
            'encrypted with its key wrapped with OAEP over SHA-1: the ' +
            'reason is the key, not an altered part',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', true, false) },
      sign: presetParts(true, false, false),
      encrypt: presetParts(true, false, true), keyTransport: 'rsa-oaep-mgf1p',
      code: 'STS-WSTRUST-0075', says: /would not open[\s\S]*OAEP over SHA-1/,
      saysNot: /altered/ },
    { what: 'Encrypt request Body and Header ticked, both wrapped with OAEP ' +
            'over SHA-1: the same reason',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', true, true) },
      sign: presetParts(true, false, false),
      encrypt: presetParts(true, true, true), keyTransport: 'rsa-oaep-mgf1p',
      code: 'STS-WSTRUST-0075', says: /would not open[\s\S]*OAEP over SHA-1/,
      saysNot: /altered/ },
    // AND A PART REALLY ALTERED IS STILL SAID TO BE: the Body opens, the
    // signed wsa:To was changed on the way.
    { what: 'Encrypt request Body ticked, the Body opens, and a signed ' +
            'header altered after it was signed is still STS-WSTRUST-0045',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', true, false) },
      sign: [{ local: 'Body' }, { local: 'To', ns: WSA }],
      encrypt: presetParts(true, false, true),
      tamper: function (xml) {
        return xml.replace(BASE + '/sts</wsa:To>', BASE + '/x</wsa:To>');
      },
      code: 'STS-WSTRUST-0045', says: /altered/ },
    { what: 'Sign request Header ticked, the header blocks not signed',
      maps: { wstrustSignRequestElements: presets(
        'wstrustSignRequestElements', false, true) },
      sign: presetParts(true, false, false), encrypt: null,
      code: 'STS-WSTRUST-0085' },
    { what: 'Sign request Header ticked, wsa:To not signed',
      maps: { wstrustSignRequestElements: presets(
        'wstrustSignRequestElements', false, true) },
      sign: [{ local: 'Body' }, { local: 'Action', ns: WSA },
             { local: 'MessageID', ns: WSA }], encrypt: null,
      code: 'STS-WSTRUST-0085' },
    { what: 'Sign request Body and Header ticked, nothing signed',
      maps: { wstrustSignRequestElements: presets(
        'wstrustSignRequestElements', true, true) },
      sign: null, encrypt: null, code: 'STS-WSTRUST-0084' }
  ];
  for (const soap of ['1.2', '1.1']) {
    const built = batch(refusals.map(function (one) {
      return protectItem(envelope(soap), one.sign, one.encrypt,
                         { keyTransport: one.keyTransport });
    }));
    for (let i = 0; i < refusals.length; i++) {
      const one = refusals[i];
      await configure(one.maps);
      const sent = built[i] && built[i].ok
        ? (one.tamper ? one.tamper(String(built[i].xml))
                      : String(built[i].xml)) : '';
      const r = sent ? await ask(soap, sent, one.code)
        : { status: 0, body: JSON.stringify(built[i]) };
      if (one.tamper && sent === String(built[i].xml)) {
        r.status = 0;
        r.body = 'the tamper changed nothing';
      }
      // The SOAP fault each code is documented to carry.
      const product = one.code === 'STS-WSTRUST-0084'
        ? /FailedCheck|FailedAuthentication/
        : (one.code === 'STS-WSTRUST-0040' ? /AuthenticationBadElements/
                                           : /FailedCheck|InvalidRequest/);
      t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && (r
        .errorCode === one.code ||
                (one.code === 'STS-WSTRUST-0084' &&
                 /FailedAuthentication/.test(String(r.body)))) &&
              (one.code === 'STS-WSTRUST-0045'
                ? /FailedAuthentication/.test(String(r.body))
                : product.test(String(r.body))) &&
              (!one.says || one.says.test(String(r.body))) &&
              (!one.saysNot || !one.saysNot.test(String(r.body))),
              'B. SOAP ' + soap + ': ' + one.what + ' is ' + one.code,
              brief(r));
    }
  }
  await configure({});

  // -------------------------------------------------------------------------
  // C AND D. CUSTOM EXPRESSIONS
  //
  // Each case names the maps (custom expressions, presets beside them where
  // the case says so), how the client protects its request, and what WSS4J
  // must find in the answer: `enc` and `sig` are the local names it must
  // report decrypted and signed (the signature's Timestamp included), and
  // `refused` a fault the request must get instead. `soap` is 1.2 unless
  // given; `$` in an expression is the version's SOAP prefix.
  // -------------------------------------------------------------------------
  const xp = function (soap, expr) {
    log.debug("Entering xp().");
    log.debug("Leaving xp().");
    return expr.replace(/\$/g, SOAP[soap].prefix);
  };
  const H = '/$:Envelope/$:Header/';
  const R = '/$:Envelope/$:Body/wst:RequestSecurityToken/';
  const RSTR = '/$:Envelope/$:Body/wst:RequestSecurityTokenResponseCollection' +
    '/wst:RequestSecurityTokenResponse/';
  const B64 = function (pem) {
    log.debug("Entering B64().");
    log.debug("Leaving B64().");
    return String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  };
  // A header the requester can put its own encryption certificate in, for
  // the recipient expression.
  const EXTRA = '<x:EncryptTo xmlns:x="urn:example:wpm"><ds:X509Certificate ' +
    'xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' + B64(other.certPem) +
    '</ds:X509Certificate></x:EncryptTo>';
  const ENCRYPT_TO = H + "*[local-name()='EncryptTo' and " +
    "namespace-uri()='urn:example:wpm']/ds:X509Certificate";
  const SIGN_BODY = [{ local: 'Body' }];
  const cases = [
    // --- C. Request encryption, custom ----------------------------------
    { what: 'C. request encryption: wsa:To alone, as an EncryptedHeader',
      maps: { wstrustEncryptRequestElements: [H + 'wsa:To'] },
      sign: SIGN_BODY, encrypt: [{ local: 'To', ns: WSA, mode: 'Header' }] },
    { what: 'C. request encryption: wsp:AppliesTo inside the RST, as an ' +
            'Element (the service reads the AppliesTo once it is open)',
      maps: { wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' }] },
    { what: 'C. request encryption: wst:TokenType, by //',
      maps: { wstrustEncryptRequestElements: ['//wst:TokenType'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'TokenType', ns: WST, mode: 'Element' }] },
    { what: 'C. request encryption: wsp:AppliesTo named, sent in the clear',
      maps: { wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0075' },
    { what: 'C. request encryption: wsa:To named, wsa:Action encrypted ' +
            'instead',
      maps: { wstrustEncryptRequestElements: [H + 'wsa:To'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'Action', ns: WSA, mode: 'Header' }],
      refused: 'STS-WSTRUST-0080' },
    // --- C. Request signing, custom -------------------------------------
    { what: 'C. request signing: wsa:MessageID alone',
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID'] },
      sign: [{ local: 'Body' }, { local: 'MessageID', ns: WSA }],
      encrypt: null },
    { what: 'C. request signing: wst:TokenType inside the RST, by its own ' +
            'reference',
      maps: { wstrustSignRequestElements: [R + 'wst:TokenType'] },
      sign: [{ local: 'Body' }, { local: 'TokenType', ns: WST }],
      encrypt: null },
    { what: 'C. request signing: wst:TokenType inside the RST, covered by ' +
            'the signed Body',
      maps: { wstrustSignRequestElements: [R + 'wst:TokenType'] },
      sign: SIGN_BODY, encrypt: null },
    { what: 'C. request signing: wsa:MessageID named, only the Body signed',
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID'] },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0085' },
    { what: 'C. request signing: an expression that matches nothing',
      maps: { wstrustSignRequestElements: [H + 'wsa:ReplyTo'] },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0085' },
    // --- C. Response encryption, custom ---------------------------------
    { what: 'C. response encryption: wst:RequestedSecurityToken alone',
      maps: { wstrustEncryptResponseElements:
                [RSTR + 'wst:RequestedSecurityToken'] },
      sign: SIGN_BODY, encrypt: null, enc: ['RequestedSecurityToken'] },
    { what: 'C. response encryption: wst:Lifetime, by //',
      maps: { wstrustEncryptResponseElements: ['//wst:Lifetime'] },
      sign: SIGN_BODY, encrypt: null, enc: ['Lifetime'] },
    { what: 'C. response encryption: an expression that matches nothing',
      maps: { wstrustEncryptResponseElements: ['//wst:RequestedProofToken' +
                                               '/wst:Nothing'] },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0077' },
    // A PEM pasted into the console's one-line field (#2666): its line
    // breaks are gone, and it was refused as "not a certificate".
    { what: 'C. response encryption: wstrustEncryptionCertificate is a PEM ' +
            'whose line breaks were lost (#2666)',
      recipientShape: 'one-line',
      maps: { wstrustEncryptResponseElements:
                [RSTR + 'wst:RequestedSecurityToken'] },
      sign: SIGN_BODY, encrypt: null, enc: ['RequestedSecurityToken'] },
    { what: 'C. response encryption: wstrustEncryptionCertificate is bare ' +
            'base64 DER',
      recipientShape: 'base64',
      maps: { wstrustEncryptResponseElements:
                [RSTR + 'wst:RequestedSecurityToken'] },
      sign: SIGN_BODY, encrypt: null, enc: ['RequestedSecurityToken'] },
    // --- C. Response signing, custom ------------------------------------
    { what: 'C. response signing: wst:RequestedSecurityToken alone',
      maps: { wstrustSignResponseElements:
                [RSTR + 'wst:RequestedSecurityToken'] },
      sign: SIGN_BODY, encrypt: null,
      sig: ['Timestamp', 'RequestedSecurityToken'] },
    { what: 'C. response signing: wst:Lifetime and wsa:Action',
      maps: { wstrustSignResponseElements: ['//wst:Lifetime',
                                            H + 'wsa:Action'] },
      sign: SIGN_BODY, encrypt: null,
      sig: ['Timestamp', 'Lifetime', 'Action'] },
    { what: 'C. response signing: the security header itself is refused',
      maps: { wstrustSignResponseElements: ['//wsse:Security'] },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0086' },
    // --- C. The recipient expression ------------------------------------
    { what: 'C. recipient expression: a header the requester signed names ' +
            'the certificate the answer is encrypted to',
      recipientXPath: ENCRYPT_TO, extra: EXTRA,
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: [{ local: 'Body' },
             { local: 'EncryptTo', ns: 'urn:example:wpm' }],
      encrypt: null, to: other,
      enc: ['RequestSecurityTokenResponseCollection'] },
    // THE REQUEST'S OWN SIGNING CERTIFICATE (rcbj, 2026-11-23): with no
    // certificate on the application and no expression, the answer is
    // encrypted to the certificate the request's signature names — the
    // BinarySecurityToken WSS4J wrote — and only that key opens it.
    { what: 'C. no certificate on the application and no expression: a ' +
            'request signed with the realm\'s message-signing ' +
            'certificate (digitalSignature only) gets no answer encrypted ' +
            'to it',
      recipientNone: true,
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0077' },
    // THE KEYUSAGE WAIVER (rcbj, 2026-11-24): the application may have its
    // answers encrypted to a certificate whose keyUsage does not permit it.
    { what: 'C. wstrustRecipientIgnoresKeyUsage TRUE: the answer is ' +
            'encrypted to the realm\'s digitalSignature-only signing ' +
            'certificate',
      recipientNone: true, ignoresKeyUsage: 'TRUE',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, to: 'signer',
      enc: ['RequestSecurityTokenResponseCollection'] },
    { what: 'C. wstrust.recipientIgnoresKeyUsage on for the realm, the ' +
            'application silent: the same',
      recipientNone: true, realmIgnoresKeyUsage: true,
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, true),
              wstrustSignResponseElements: presets(
        'wstrustSignResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, to: 'signer',
      enc: ['RequestSecurityTokenResponseCollection', 'Action'],
      sig: ['Timestamp', 'Body'] },
    { what: 'C. the realm waives keyUsage and the application says FALSE: ' +
            'refused',
      recipientNone: true, realmIgnoresKeyUsage: true,
      ignoresKeyUsage: 'FALSE',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0077' },
    { what: 'C. wstrustRecipientIgnoresKeyUsage TRUE with a recipient ' +
            'expression naming the signer\'s BinarySecurityToken',
      recipientXPath: H + 'wsse:Security/wsse:BinarySecurityToken',
      ignoresKeyUsage: 'TRUE',
      maps: { wstrustEncryptResponseElements:
                ['//wst:RequestedSecurityToken'] },
      sign: SIGN_BODY, encrypt: null, to: 'signer',
      enc: ['RequestedSecurityToken'] },
    { what: 'C. no certificate on the application and no expression: the ' +
            'answer is encrypted to the request\'s signing certificate ' +
            '(the requester\'s own, stored on their entry, permitting ' +
            'keyEncipherment)',
      recipientNone: true, signer: 'dual',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, to: 'dual',
      enc: ['RequestSecurityTokenResponseCollection'] },
    { what: 'C. the request\'s signing certificate, Body and Header ' +
            'encrypted and the answer signed',
      recipientNone: true, signer: 'dual',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, true),
              wstrustSignResponseElements: presets(
        'wstrustSignResponseElements', true, true) },
      sign: SIGN_BODY, encrypt: null, to: 'dual',
      enc: ['RequestSecurityTokenResponseCollection', 'Action'],
      sig: ['Timestamp', 'Body', 'Action'] },
    { what: 'C. the request\'s signing certificate, with a custom ' +
            'expression and the request encrypted too',
      recipientNone: true, signer: 'dual',
      maps: { wstrustEncryptResponseElements:
                ['//wst:RequestedSecurityToken'],
              wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' }],
      to: 'dual', enc: ['RequestedSecurityToken'] },
    // A RECIPIENT CHOSEN BY wstrustResponseRecipientXPath (rcbj,
    // 2026-11-23): the expression names the certificate element, and the
    // answer opens only with that certificate's key.
    { what: 'C. recipient expression naming the signer\'s own ' +
            'BinarySecurityToken',
      recipientXPath: H + 'wsse:Security/wsse:BinarySecurityToken',
      signer: 'dual',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, to: 'dual',
      enc: ['RequestSecurityTokenResponseCollection'] },
    { what: 'C. recipient expression naming a signed header\'s ' +
            'certificate, with a certificate on the application as well ' +
            '(the application\'s certificate wins)',
      recipientXPath: ENCRYPT_TO, extra: EXTRA, keepCertificate: true,
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: [{ local: 'Body' },
             { local: 'EncryptTo', ns: 'urn:example:wpm' }],
      encrypt: null, enc: ['RequestSecurityTokenResponseCollection'] },
    { what: 'C. recipient expression naming a signed header\'s ' +
            'certificate, Body and Header encrypted and the answer signed',
      recipientXPath: ENCRYPT_TO, extra: EXTRA,
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, true),
              wstrustSignResponseElements: presets(
        'wstrustSignResponseElements', true, false) },
      sign: [{ local: 'Body' },
             { local: 'EncryptTo', ns: 'urn:example:wpm' }],
      encrypt: null, to: other,
      enc: ['RequestSecurityTokenResponseCollection', 'Action'],
      sig: ['Timestamp', 'Body'] },
    { what: 'C. recipient expression that matches nothing',
      recipientXPath: H + "*[local-name()='Nothing']",
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0076' },
    { what: 'C. recipient expression: the same header unsigned is refused',
      recipientXPath: ENCRYPT_TO, extra: EXTRA,
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0081' },
    { what: 'C. recipient expression: an element that is not a ' +
            'certificate is refused',
      recipientXPath: H + 'wsa:To',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', true, false) },
      sign: SIGN_BODY, encrypt: null, refused: 'STS-WSTRUST-0076' },
    // --- D. Combinations ------------------------------------------------
    { what: 'D. request encryption: wsa:To and wsp:AppliesTo, two ' +
            'expressions in one map',
      maps: { wstrustEncryptRequestElements: [H + 'wsa:To',
                                              R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'To', ns: WSA, mode: 'Header' },
                { local: 'AppliesTo', ns: WSP, mode: 'Element' }] },
    { what: 'D. request encryption: the Body preset beside a custom header',
      maps: { wstrustEncryptRequestElements: presets(
        'wstrustEncryptRequestElements', true, false).concat(
        [H + 'wsa:MessageID']) },
      sign: SIGN_BODY,
      encrypt: [{ local: 'Body', mode: 'Content' },
                { local: 'MessageID', ns: WSA, mode: 'Header' }] },
    { what: 'D. request signing: the Header preset beside wst:TokenType',
      maps: { wstrustSignRequestElements: presets(
        'wstrustSignRequestElements', false, true).concat(
        [R + 'wst:TokenType']) },
      sign: presetParts(true, true, false).concat(
        [{ local: 'TokenType', ns: WST }]), encrypt: null },
    { what: 'D. request: wsa:MessageID signed and wsa:To encrypted, the ' +
            'RST\'s TokenType signed and its AppliesTo encrypted',
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID',
                                           R + 'wst:TokenType'],
              wstrustEncryptRequestElements: [H + 'wsa:To',
                                              R + 'wsp:AppliesTo'] },
      sign: [{ local: 'Body' }, { local: 'MessageID', ns: WSA },
             { local: 'TokenType', ns: WST }],
      encrypt: [{ local: 'To', ns: WSA, mode: 'Header' },
                { local: 'AppliesTo', ns: WSP, mode: 'Element' }] },
    { what: 'D. request: the same header block signed and then encrypted',
      maps: { wstrustSignRequestElements: [H + 'wsa:To'],
              wstrustEncryptRequestElements: [H + 'wsa:To'] },
      sign: [{ local: 'Body' }, { local: 'To', ns: WSA }],
      encrypt: [{ local: 'To', ns: WSA, mode: 'Header' }] },
    { what: 'D. request: a header block encrypted and then the RST\'s ' +
            'TokenType signed (encrypt-then-sign)',
      order: 'encrypt-then-sign',
      maps: { wstrustSignRequestElements: [R + 'wst:TokenType'],
              wstrustEncryptRequestElements: [H + 'wsa:To'] },
      sign: [{ local: 'Body' }, { local: 'TokenType', ns: WST }],
      encrypt: [{ local: 'To', ns: WSA, mode: 'Header' }] },
    { what: 'D. response: wst:RequestedSecurityToken encrypted and ' +
            'wst:Lifetime signed',
      maps: { wstrustEncryptResponseElements: ['//wst:RequestedSecurityToken'],
              wstrustSignResponseElements: ['//wst:Lifetime'] },
      sign: SIGN_BODY, encrypt: null, enc: ['RequestedSecurityToken'],
      sig: ['Timestamp', 'Lifetime'] },
    { what: 'D. response: the same element signed and then encrypted',
      maps: { wstrustEncryptResponseElements: ['//wst:RequestedSecurityToken'],
              wstrustSignResponseElements: ['//wst:RequestedSecurityToken'] },
      sign: SIGN_BODY, encrypt: null, enc: ['RequestedSecurityToken'],
      sig: ['Timestamp', 'RequestedSecurityToken'] },
    { what: 'D. response: one element encrypted and then another signed ' +
            '(encrypt-then-sign)',
      responseOrder: 'encrypt-then-sign',
      maps: { wstrustEncryptResponseElements: ['//wst:RequestedSecurityToken'],
              wstrustSignResponseElements: ['//wst:Lifetime'] },
      sign: SIGN_BODY, encrypt: null, enc: ['RequestedSecurityToken'],
      sig: ['Timestamp', 'Lifetime'] },
    { what: 'D. response: custom signing and encryption with the signature ' +
            'encrypted too',
      encryptSignature: true,
      maps: { wstrustEncryptResponseElements: ['//wst:RequestedSecurityToken'],
              wstrustSignResponseElements: ['//wst:Lifetime',
                                            H + 'wsa:Action'] },
      sign: SIGN_BODY, encrypt: null,
      enc: ['RequestedSecurityToken', 'Signature'],
      sig: ['Timestamp', 'Lifetime', 'Action'] },
    { what: 'D. response: the Header preset beside a custom ' +
            'wst:RequestedSecurityToken, both maps',
      maps: { wstrustEncryptResponseElements: presets(
        'wstrustEncryptResponseElements', false, true).concat(
        ['//wst:RequestedSecurityToken']),
              wstrustSignResponseElements: presets(
        'wstrustSignResponseElements', false, true).concat(
        ['//wst:Lifetime']) },
      sign: SIGN_BODY, encrypt: null,
      enc: ['Action', 'RequestedSecurityToken'],
      sig: ['Timestamp', 'Action', 'Lifetime'] },
    { what: 'D. all four maps custom at once',
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID'],
              wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'],
              wstrustSignResponseElements: ['//wst:Lifetime'],
              wstrustEncryptResponseElements:
                ['//wst:RequestedSecurityToken'] },
      sign: [{ local: 'Body' }, { local: 'MessageID', ns: WSA }],
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' }],
      enc: ['RequestedSecurityToken'], sig: ['Timestamp', 'Lifetime'] },
    { what: 'D. all four maps custom, with the recipient by expression',
      recipientXPath: ENCRYPT_TO, extra: EXTRA,
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID'],
              wstrustEncryptRequestElements: [H + 'wsa:To'],
              wstrustSignResponseElements: ['//wst:Lifetime'],
              wstrustEncryptResponseElements:
                ['//wst:RequestedSecurityToken'] },
      sign: [{ local: 'Body' }, { local: 'MessageID', ns: WSA },
             { local: 'EncryptTo', ns: 'urn:example:wpm' }],
      encrypt: [{ local: 'To', ns: WSA, mode: 'Header' }], to: other,
      enc: ['RequestedSecurityToken'], sig: ['Timestamp', 'Lifetime'] },
    { what: 'D. SOAP 1.1: all four maps custom at once', soap: '1.1',
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID'],
              wstrustEncryptRequestElements: [R + 'wsp:AppliesTo',
                                              H + 'wsa:To'],
              wstrustSignResponseElements: ['//wst:Lifetime',
                                            H + 'wsa:Action'],
              wstrustEncryptResponseElements:
                ['//wst:RequestedSecurityToken'] },
      sign: [{ local: 'Body' }, { local: 'MessageID', ns: WSA }],
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' },
                { local: 'To', ns: WSA, mode: 'Header' }],
      enc: ['RequestedSecurityToken'],
      sig: ['Timestamp', 'Lifetime', 'Action'] },
    { what: 'D. the recipient by each key reference WSS4J writes: ' +
            'DirectReference', keyIdentifier: 'DirectReference',
      maps: { wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' }] },
    { what: 'D. the recipient by each key reference WSS4J writes: SKI',
      keyIdentifier: 'SKI',
      maps: { wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' }] },
    { what: 'D. the recipient by each key reference WSS4J writes: ' +
            'Thumbprint', keyIdentifier: 'Thumbprint',
      maps: { wstrustEncryptRequestElements: [R + 'wsp:AppliesTo'] },
      sign: SIGN_BODY,
      encrypt: [{ local: 'AppliesTo', ns: WSP, mode: 'Element' }] }
  ];
  // -------------------------------------------------------------------------
  // F. SIGNING AND ENCRYPTION MIXED, BOTH WAYS (rcbj, 2026-11-23): the
  // request signed and encrypted in either order, the answer signed and
  // encrypted in either order or with its signature encrypted too, each
  // with every map on — the Body and Header presets, and custom
  // expressions. Encrypt-then-sign on a request signs what is there once
  // encrypted: the Body (its content ciphertext) and each EncryptedHeader,
  // which the service holds to be the signed header once it is open.
  // -------------------------------------------------------------------------
  const WSSE11 = 'http://docs.oasis-open.org/wss/' +
    'oasis-wss-wssecurity-secext-1.1.xsd';
  const STYLES = {
    presets: {
      maps: { wstrustSignRequestElements: presets(
                'wstrustSignRequestElements', true, true),
              wstrustEncryptRequestElements: presets(
                'wstrustEncryptRequestElements', true, true),
              wstrustSignResponseElements: presets(
                'wstrustSignResponseElements', true, true),
              wstrustEncryptResponseElements: presets(
                'wstrustEncryptResponseElements', true, true) },
      sign: { 'sign-then-encrypt': presetParts(true, true, false),
              'encrypt-then-sign': [{ local: 'Body' },
                                    { local: 'EncryptedHeader',
                                      ns: WSSE11 }] },
      encrypt: presetParts(true, true, true),
      enc: ['RequestSecurityTokenResponseCollection', 'Action'],
      sig: ['Timestamp', 'Body', 'Action']
    },
    custom: {
      maps: { wstrustSignRequestElements: [H + 'wsa:MessageID'],
              wstrustEncryptRequestElements: [H + 'wsa:To',
                                              R + 'wsp:AppliesTo'],
              wstrustSignResponseElements: ['//wst:Lifetime',
                                            H + 'wsa:Action'],
              wstrustEncryptResponseElements:
                ['//wst:RequestedSecurityToken'] },
      sign: { 'sign-then-encrypt': [{ local: 'Body' },
                                    { local: 'MessageID', ns: WSA }],
              'encrypt-then-sign': [{ local: 'Body' },
                                    { local: 'MessageID', ns: WSA }] },
      encrypt: [{ local: 'To', ns: WSA, mode: 'Header' },
                { local: 'AppliesTo', ns: WSP, mode: 'Element' }],
      enc: ['RequestedSecurityToken'],
      sig: ['Timestamp', 'Lifetime', 'Action']
    }
  };
  ['presets', 'custom'].forEach(function (style) {
    ['sign-then-encrypt'].forEach(function (inOrder) {
      [{ order: '', encSig: false, label: 'signed then encrypted' },
       { order: 'encrypt-then-sign', encSig: false,
         label: 'encrypted then signed' },
       { order: '', encSig: true,
         label: 'signed then encrypted, the signature encrypted too' }]
        .forEach(function (out) {
          const st = STYLES[style];
          // An answer encrypted first is signed over what is then there:
          // the Header preset names the wsse11:EncryptedHeader that now
          // holds wsa:Action.
          const sig = out.order === 'encrypt-then-sign' && style === 'presets'
            ? ['Timestamp', 'Body', 'EncryptedHeader'] : st.sig;
          cases.push({
            what: 'F. ' + style + ': the request ' + inOrder.replace(
              /-/g, ' ') + ', the answer ' + out.label,
            order: inOrder, responseOrder: out.order,
            encryptSignature: out.encSig, maps: st.maps,
            sign: st.sign[inOrder], encrypt: st.encrypt,
            enc: st.enc.concat(out.encSig ? ['Signature'] : []), sig: sig });
        });
    });
  });
  const builtCases = batch(cases.map(function (c) {
    const soap = c.soap || '1.2';
    return protectItem(envelope(soap, c.extra), c.sign, c.encrypt,
                       { order: c.order === 'encrypt-then-sign'
                           ? 'encrypt-then-sign' : 'sign-then-encrypt',
                         keyIdentifier: c.keyIdentifier,
                         signer: c.signer });
  }));
  const caseAnswers = [];
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const soap = c.soap || '1.2';
    const maps = {};
    Object.keys(c.maps).forEach(function (map) {
      maps[map] = c.maps[map].map(function (expr) {
        return xp(soap, expr);
      });
    });
    await configure(maps);
    await set('wstrustEncryptionCertificate',
        (c.recipientXPath && !c.keepCertificate) || c.recipientNone
          ? '' : recipientAs(c.recipientShape));
    await set('wstrustResponseRecipientXPath', c.recipientXPath
      ? xp(soap, c.recipientXPath) : '');
    await set('wstrustResponseProtectionOrder', c.responseOrder || '');
    await set('wstrustEncryptSignature', c.encryptSignature ? 'TRUE' : '');
    await set('wstrustRecipientIgnoresKeyUsage', c.ignoresKeyUsage || '');
    if (c.realmIgnoresKeyUsage) {
      await K.set(P, 'wstrust.recipientIgnoresKeyUsage', true);
    }
    // The requester's own certificate names no revocation source
    // (wstrust_message_signature E7's arrangement).
    if (c.signer === 'dual') {
      await K.set(P, 'pki.revocationRequireDistributionPoint', 'off');
    }
    try {
      caseAnswers.push(builtCases[i] && builtCases[i].ok
        ? await ask(soap, String(builtCases[i].xml), c.refused)
        : { status: 0, body: JSON.stringify(builtCases[i]) });
    } finally {
      if (c.realmIgnoresKeyUsage) {
        await K.unset(P, 'wstrust.recipientIgnoresKeyUsage');
      }
      if (c.signer === 'dual') {
        await K.unset(P, 'pki.revocationRequireDistributionPoint');
      }
    }
  }
  await configure({});
  await set('wstrustEncryptionCertificate', recipient.certPem);
  await set('wstrustResponseRecipientXPath', '');
  await set('wstrustResponseProtectionOrder', '');
  await set('wstrustEncryptSignature', '');
  await set('wstrustRecipientIgnoresKeyUsage', '');
  const caseOpened = batch(cases.map(function (c, i) {
    return verifyItem(caseAnswers[i].status === HttpStatus.OK ?
                      caseAnswers[i].body
                                                    : '<x/>', c.to);
  }));
  cases.forEach(function (c, i) {
    const r = caseAnswers[i];
    const got = caseOpened[i] || {};
    const problems = [];
    if (c.refused) {
      if (!(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r.errorCode === c
        .refused)) {
        problems.push('wanted ' + c.refused + ': ' + brief(r));
      }
    } else if (r.status !== HttpStatus.OK) {
      problems.push('not answered: ' + brief(r));
    } else if (!got.ok) {
      problems.push('WSS4J refused the answer: ' + got.message);
    } else {
      const enc = namesOf(got, 'encryption');
      const sig = namesOf(got, 'signature');
      if (!same(enc, c.enc || [])) {
        problems.push('WSS4J decrypted ' + JSON.stringify(enc) +
                      ', wanted ' + JSON.stringify(c.enc || []));
      }
      if (!same(sig, c.sig || [])) {
        problems.push('WSS4J found signed ' + JSON.stringify(sig) +
                      ', wanted ' + JSON.stringify(c.sig || []));
      }
      const clear = clearNames(r.body);
      (c.enc || []).forEach(function (name) {
        if (name !== 'Signature' && clear.indexOf(name) >= 0) {
          problems.push(name + ' was readable before it was opened');
        }
      });
      if (String(got.xml).indexOf(USER) < 0) {
        problems.push('the opened answer carries no token for ' + USER);
      }
      if (c.to) {
        const wrong = wss4j('verify', verifyItem(r.body, recipient));
        if (wrong.ok) {
          problems.push('the answer opened with the application\'s ' +
                        'recipient key too');
        }
      }
    }
    t.check(!problems.length, c.what + (c.refused ? ' (refused ' +
              c.refused + ')' : ''),
            problems.join('; ') + (problems.length ? ' — request: ' +
              String((builtCases[i] && builtCases[i].xml) || '')
                .slice(0, 1500) : ''));
  });

  // -------------------------------------------------------------------------
  // E. A TAMPERED ANSWER
  // -------------------------------------------------------------------------
  await configure({ wstrustSignResponseElements: presets(
    'wstrustSignResponseElements', true, true) });
  const tamperBuilt = batch([protectItem(envelope('1.2'), SIGN_BODY, null)]);
  const answered = await ask('1.2', String(tamperBuilt[0].xml));
  const altered = String(answered.body).replace(/(<saml:Issuer[^>]*>)/,
                                                '$1x');
  const tamper = batch([verifyItem(answered.body), verifyItem(altered)]);
  t.check(answered.status === HttpStatus.OK && tamper[0].ok && altered !==
            String(answered.body) && tamper[1].ok === false,
          'E. WSS4J verifies the signed answer and refuses it once the Body ' +
          'is altered', JSON.stringify(tamper.map(function (one) {
            return one.ok ? 'ok' : one.message;
          })));
  await configure({});

  log.debug("Leaving test().");
}

K.main(test, 590);
