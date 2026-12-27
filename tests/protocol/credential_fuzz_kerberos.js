// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: credential_fuzz_kerberos.js
//
// ---------------------------------------------------------------------------
// THE KERBEROS ADAPTER FOR #2248'S CREDENTIAL MUTATION RUNNER.
//
// Two throwaway product realms each get Kerberos on, an explicit service
// salt, and a service password that is not the published default (product
// refuses that default and keys the SPN at random). The fuzz person takes
// a TGT and a ticket for the SPN the SPNEGO challenge advertises. The
// service key is derived here with the same string-to-key the KDC used, so
// a claim edit can be sealed again. The krbtgt key is random and is not
// available; the KDC judges expiry, not-yet-valid and the client before it
// notices the presented ticket is not a TGT, so those edits ride on the
// service ticket.
//
// `mutate` is synchronous. Decrypting and sealing a ticket is not, so
// `source` prebuilds the bytes and `mutate` returns those same bytes.
// Replay sends that value twice. The KDC keeps no authenticator replay
// cache, so that vector is skipped on the KDC target and scored only at
// GET /authn/spnego.
//
// A valid ticket that either door refuses is a setup failure. So is a
// service ticket this password cannot open, and so is a TGS-REQ this
// adapter assembled from the real TGT when the KDC refuses it: a wrong
// checksum would otherwise turn every claim edit into the same failure.
//
// It is a LOCAL HELPER. sts_credential_fuzz.js calls run() after GNAP.
// ---------------------------------------------------------------------------

const bunyan = require("bunyan");
const kit = require("./schemathesis_kit.js");
const mutations = require("./credential_fuzz_kit.js");
const consoleSignin = require("./console_signin.js");
const wire = require("./krb5_wire.js");
const HttpStatus = require("../../common/http_status");

const log = bunyan.createLogger({ name: "credential_fuzz_kerberos",
  level: process.env.LOG_LEVEL || "info" });

const HOME_ID = "fuzz-credential-krb";
const FOREIGN_ID = "fuzz-credential-krb-foreign";
const HOME_PASSWORD = "Credential-Fuzz-Svc-Passw0rd!2026";
const FOREIGN_PASSWORD = "Credential-Fuzz-Svc-Foreign-Passw0rd!2026";
const HOME_SALT = "credential-fuzz-krb-salt";
const FOREIGN_SALT = "credential-fuzz-krb-foreign-salt";
const UNSERVED_REALM = "CREDENTIAL-FUZZ.INVALID";
const OTHER_CLIENT = "credential-fuzz-other";
const OTHER_SPN = "HTTP/not-this-acceptor.invalid";
const HOUR_MS = 60 * 60 * 1000;
const KEYS_WAIT_MS = 20000;
const KEYS_PAUSE_MS = 500;
// The KDC answers on a request worker. The refusal is recorded back on
// the front, so the audit row can lag the TCP reply.
const AUDIT_TRIES = 18;

// Filled by run() before any mutation is built. Both doors present at
// the home realm; the foreign realm only supplies a real ticket.
let home = null;
let foreign = null;

function randomNonce() {
  log.debug("Entering randomNonce().");
  const b = wire.kcrypto.randomBytes(4);
  log.debug("Leaving randomNonce().");
  return (((b[0] & 0x7f) << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
}

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function shifted(deltaMs) {
  log.debug("Entering shifted().");
  const at = new Date(Math.floor((Date.now() + deltaMs) / 1000) * 1000);
  log.debug("Leaving shifted().");
  return at;
}

function tell(say, message) {
  log.debug("Entering tell().");
  log.info(message);
  if (typeof say === "function") {
    say(message);
  }
  log.debug("Leaving tell().");
}

async function settingOf(admin, key) {
  log.debug("Entering settingOf(). " + key);
  const answer = await admin.api("GET", "/admin-api/config");
  if (!answer || answer.status !== HttpStatus.OK || !answer.json) {
    log.debug("Leaving settingOf(). Unreadable.");
    throw new Error("could not read " + key + ": HTTP " +
      (answer && answer.status));
  }
  let found = false;
  let value = null;
  (answer.json.groups || []).forEach(function (group) {
    (group.settings || []).forEach(function (row) {
      if (row.key === key) {
        found = true;
        value = row.value;
      }
    });
  });
  if (!found) {
    log.debug("Leaving settingOf(). Missing.");
    throw new Error("the realm config has no " + key);
  }
  log.debug("Leaving settingOf().");
  return value;
}

function kdcEndpoint(baseUrl, portSetting) {
  log.debug("Entering kdcEndpoint().");
  const host = process.env.STS_KDC_HOST || new URL(baseUrl).hostname;
  const port = Number(process.env.STS_KDC_PORT || portSetting || 88);
  log.debug("Leaving kdcEndpoint().");
  return { host: host, port: port };
}

// The first GET is the challenge, not a scored mutation. The SPN is
// whatever that header names. Guessing HTTP/<url host> is wrong when the
// realm's domain is not the URL host.
async function advertisedSpn(base) {
  log.debug("Entering advertisedSpn().");
  const answer = await fetch(base + "/authn/spnego", {
    method: "GET", redirect: "manual" });
  const body = await answer.text();
  const spn = answer.headers.get("x-krb5-service-principal") || "";
  if (answer.status !== HttpStatus.UNAUTHORIZED ||
      spn.indexOf("/") < 0 ||
      spn.indexOf("@") < 0) {
    log.debug("Leaving advertisedSpn(). No principal.");
    throw new Error("GET /authn/spnego did not challenge with a service " +
      "principal (HTTP " + answer.status + ", " + JSON.stringify(spn) +
      "): " + body.slice(0, 200));
  }
  log.debug("Leaving advertisedSpn().");
  return spn;
}

function waitingForKeys(result, started) {
  log.debug("Entering waitingForKeys().");
  const err = (result.second && result.second.error) ||
    (result.first && result.first.error);
  const again = !result.tgt && !!err &&
    /no Kerberos keys yet|sign in once|nobody by that name/i.test(
      err.eText || "") && Date.now() - started < KEYS_WAIT_MS;
  log.debug("Leaving waitingForKeys(). " + again);
  return again;
}

async function waitForTgt(session) {
  log.debug("Entering waitForTgt(). " + session.user);
  const started = Date.now();
  let result = await wire.asExchange(session.transport, session.realm,
    session.user, { password: session.userPassword });
  while (waitingForKeys(result, started)) {
    await pause(KEYS_PAUSE_MS);
    result = await wire.asExchange(session.transport, session.realm,
      session.user, { password: session.userPassword });
  }
  if (!result.tgt) {
    const err = (result.second && result.second.error) ||
      (result.first && result.first.error);
    const why = err ? err.toString() : "no TGT";
    log.debug("Leaving waitForTgt(). No ticket.");
    if (result.first && result.first.error &&
        result.first.error.code === 25 && !result.info) {
      throw new Error("the KDC and this client have no etype in common " +
        "for " + session.user + " (" + why + ")");
    }
    throw new Error("AS exchange did not issue a TGT for " +
      session.user + ": " + why);
  }
  log.debug("Leaving waitForTgt().");
  return result.tgt;
}

async function issueTickets(session) {
  log.debug("Entering issueTickets(). " + session.spn);
  const tgt = await waitForTgt(session);
  const ticket = await wire.tgsExchange(session.transport, tgt,
    session.sname, session.realm);
  if (!ticket.ok) {
    const why = ticket.error ? ticket.error.toString() : "no ticket";
    log.debug("Leaving issueTickets(). No service ticket.");
    throw new Error("the KDC did not issue a ticket for " + session.spn +
      ": " + why);
  }
  session.tgt = tgt;
  session.service = ticket;
  log.debug("Leaving issueTickets().");
}

// The claim edits are re-sealed under this key. A ticket that does not
// open would make every one of them a bad integrity.
async function openTicket(session) {
  log.debug("Entering openTicket().");
  const enc = session.service.ticket.encPart;
  const key = await wire.stringToKey(session.password, session.salt,
    enc.etype);
  const profile = wire.kcrypto.etypeById(enc.etype);
  let clear = null;
  try {
    clear = wire.msgs.readEncTicketPart(await profile.decrypt(key,
      wire.kcrypto.KEY_USAGE.KDC_REP_TICKET, enc.cipher));
  } catch (e) {
    log.debug("Caught in openTicket(): " + ((e && e.message) || e));
    log.debug("Leaving openTicket(). The service key did not open it.");
    throw new Error("the service password and salt did not open the " +
      "issued ticket for " + session.spn + " (etype " + enc.etype + ")");
  }
  log.debug("Leaving openTicket().");
  return {
    key: key, etype: enc.etype, kvno: enc.kvno, cipher: enc.cipher,
    clear: clear
  };
}

function clonePart(part) {
  log.debug("Entering clonePart().");
  log.debug("Leaving clonePart().");
  return {
    flags: (part.flags || []).slice(),
    key: { etype: part.key.etype, key: part.key.key },
    crealm: part.crealm,
    cname: { type: part.cname.type, name: part.cname.name.slice() },
    transited: {
      type: part.transited ? part.transited.type : 0,
      contents: part.transited ? part.transited.contents
        : new Uint8Array(0)
    },
    authtime: part.authtime,
    starttime: part.starttime,
    endtime: part.endtime,
    renewTill: part.renewTill,
    caddr: part.caddr,
    authorizationData: part.authorizationData
  };
}

async function reseal(session, edit) {
  log.debug("Entering reseal().");
  const part = clonePart(session.opened.clear);
  Object.keys(edit || {}).forEach(function (key) {
    part[key] = edit[key];
  });
  const profile = wire.kcrypto.etypeById(session.opened.etype);
  const cipher = await profile.encrypt(session.opened.key,
    wire.kcrypto.KEY_USAGE.KDC_REP_TICKET,
    wire.msgs.encEncTicketPart(part));
  log.debug("Leaving reseal().");
  return cipher;
}

// No `raw`: encTicket would otherwise relay the issued bytes and ignore
// the cleartext realm, sname and ciphertext this call just built.
function ticketBytes(realm, sname, etype, kvno, cipher) {
  log.debug("Entering ticketBytes().");
  const bytes = wire.msgs.encTicket({
    realm: realm,
    sname: sname,
    encPart: { etype: etype, kvno: kvno, cipher: cipher }
  });
  log.debug("Leaving ticketBytes().");
  return bytes;
}

function flipped(cipher) {
  log.debug("Entering flipped().");
  const bad = Buffer.from(cipher);
  bad[Math.floor(bad.length / 2)] ^= 0x01;
  log.debug("Leaving flipped().");
  return bad;
}

function nextKvno(kvno) {
  log.debug("Entering nextKvno().");
  const current = kvno === null || kvno === undefined ? 0 : Number(kvno);
  log.debug("Leaving nextKvno().");
  return current + 1;
}

function sliced(bytes) {
  log.debug("Entering sliced().");
  const buf = Buffer.from(bytes);
  log.debug("Leaving sliced().");
  return buf.subarray(0, Math.max(1, buf.length - 8));
}

// The authenticator stays on the real client. wrong-subject changes only
// the name sealed inside the ticket, which is what the mismatch check
// compares. A rebuilt ticket is `{ raw }` so encTicket does not look for
// fields a Uint8Array does not have.
async function mutatedPresentation(session, name) {
  log.debug("Entering mutatedPresentation(). " + name);
  const opened = session.opened;
  const sname = session.service.sname;
  const realm = session.realm;
  let bytes = null;
  if (name === "expired-exp") {
    bytes = ticketBytes(realm, sname, opened.etype, opened.kvno,
      await reseal(session, { endtime: shifted(-HOUR_MS) }));
  } else if (name === "future-iat") {
    // starttime, not authtime, and not the INVALID flag: not-yet-valid
    // is starttime (or authtime when starttime is absent) or INVALID.
    bytes = ticketBytes(realm, sname, opened.etype, opened.kvno,
      await reseal(session, { starttime: shifted(HOUR_MS) }));
  } else if (name === "wrong-subject") {
    bytes = ticketBytes(realm, sname, opened.etype, opened.kvno,
      await reseal(session, { cname: {
        type: wire.msgs.NAME_TYPE.PRINCIPAL,
        name: [OTHER_CLIENT]
      } }));
  } else if (name === "wrong-iss") {
    bytes = ticketBytes(UNSERVED_REALM, sname, opened.etype, opened.kvno,
      opened.cipher);
  } else if (name === "wrong-aud") {
    bytes = ticketBytes(realm, {
      type: wire.msgs.NAME_TYPE.SRV_HST,
      name: OTHER_SPN.split("/")
    }, opened.etype, opened.kvno, opened.cipher);
  } else if (name === "wrong-signature") {
    bytes = ticketBytes(realm, sname, opened.etype, opened.kvno,
      flipped(opened.cipher));
  } else if (name === "swapped-key") {
    bytes = ticketBytes(realm, sname, opened.etype, nextKvno(opened.kvno),
      opened.cipher);
  } else {
    log.debug("Leaving mutatedPresentation(). Unknown.");
    throw new Error("no Kerberos ticket mutation for " + name);
  }
  log.debug("Leaving mutatedPresentation().");
  return {
    ticket: { raw: bytes },
    sessionKey: session.service.sessionKey,
    etype: session.service.etype,
    client: session.service.client,
    realm: session.service.realm
  };
}

// The same assembly as krb5_wire.js's tgsExchange: the body is encoded
// once, checksummed at key usage 6 and sent as reqBody.raw, and the
// authenticator is key usage 7. Both keys are the presented ticket's
// session key. Copied here so a mistake in that assembly fails the
// builder control instead of being hidden inside the wire client.
async function buildTgsRequest(presented, bodyRealm, sname) {
  log.debug("Entering buildTgsRequest().");
  const profile = wire.kcrypto.etypeById(presented.etype);
  const body = wire.msgs.encKdcReqBody({
    kdcOptions: [wire.msgs.KDC_OPTION.FORWARDABLE,
      wire.msgs.KDC_OPTION.RENEWABLE],
    realm: bodyRealm,
    sname: sname,
    till: new Date(Date.now() + 8 * HOUR_MS),
    nonce: randomNonce(),
    etypes: wire.ETYPES
  });
  const checksum = await profile.checksum(presented.sessionKey,
    wire.kcrypto.KEY_USAGE.TGS_REQ_AUTH_CKSUM, body);
  const now = new Date();
  const authenticator = wire.msgs.encAuthenticator({
    crealm: presented.realm,
    cname: presented.client,
    cksum: { type: profile.checksumType, checksum: checksum },
    cusec: (now.getMilliseconds() * 1000) % 1000000,
    ctime: new Date(Math.floor(now.getTime() / 1000) * 1000),
    seqNumber: randomNonce()
  });
  const apReq = wire.msgs.encApReq({
    apOptions: [],
    ticket: presented.ticket,
    authenticator: {
      etype: presented.etype,
      cipher: await profile.encrypt(presented.sessionKey,
        wire.kcrypto.KEY_USAGE.TGS_REQ_AUTH, authenticator)
    }
  });
  const request = wire.msgs.encKdcReq({
    msgType: wire.msgs.MSG_TYPE.TGS_REQ,
    padata: [{ type: wire.msgs.PA_TYPE.TGS_REQ, value: apReq }],
    reqBody: { raw: body }
  });
  log.debug("Leaving buildTgsRequest().");
  return request;
}

async function spnegoToken(presented) {
  log.debug("Entering spnegoToken().");
  const built = await wire.apRequest(presented);
  const token = await wire.negTokenInit(built, { mic: true });
  log.debug("Leaving spnegoToken().");
  return token;
}

async function prebuildSpnego(name) {
  log.debug("Entering prebuildSpnego(). " + name);
  let token = null;
  if (name === "garbage") {
    token = Buffer.from("not-a-kerberos-token");
  } else if (name === "truncated") {
    token = sliced(await spnegoToken(home.service));
  } else if (name === "foreign-realm") {
    token = await spnegoToken(foreign.service);
  } else if (name === "replayed-jti") {
    token = await spnegoToken(home.service);
  } else {
    token = await spnegoToken(await mutatedPresentation(home, name));
  }
  log.debug("Leaving prebuildSpnego().");
  return token;
}

async function prebuildKdc(name) {
  log.debug("Entering prebuildKdc(). " + name);
  let bytes = null;
  if (name === "garbage") {
    bytes = Buffer.from("not-a-kerberos-token");
  } else if (name === "truncated") {
    bytes = sliced(await buildTgsRequest(home.tgt, home.realm,
      home.sname));
  } else if (name === "wrong-aud" || name === "foreign-realm") {
    // An unmodified service ticket. Rewriting the cleartext sname would
    // fail as an unknown service. This one decrypts and then fails
    // because it is not a TGT. The foreign ticket is the other realm's
    // service ticket, with the body still naming the home realm, so the
    // socket routes home and the request is not a cross-realm TGT.
    const presented = name === "foreign-realm" ? foreign.service
      : home.service;
    bytes = await buildTgsRequest(presented, home.realm, home.sname);
  } else {
    bytes = await buildTgsRequest(await mutatedPresentation(home, name),
      home.realm, home.sname);
  }
  log.debug("Leaving prebuildKdc().");
  return bytes;
}

// Always GET. The kit names that method; a POST is not this door.
async function spnegoPresent(token) {
  log.debug("Entering spnegoPresent().");
  const answer = await fetch(home.base + "/authn/spnego", {
    method: "GET",
    redirect: "manual",
    headers: {
      Authorization: "Negotiate " + Buffer.from(token).toString("base64")
    }
  });
  const body = await answer.text();
  const classified = mutations.classifyPresentation({
    status: answer.status,
    body: body,
    location: answer.headers.get("location") || ""
  });
  log.debug("Leaving spnegoPresent(). HTTP " + classified.status);
  return classified;
}

// A KRB-ERROR is a refusal. The body is the error's own text, which
// carries no operator code. A reply that does not decode, or a socket
// that never answers, is a job failure: the KDC's refusal is itself a
// Kerberos message.
async function kdcPresent(bytes) {
  log.debug("Entering kdcPresent().");
  let raw = null;
  try {
    raw = await home.transport.send(bytes);
  } catch (e) {
    log.debug("Caught in kdcPresent(): " + ((e && e.message) || e));
    log.debug("Leaving kdcPresent(). The transport failed.");
    throw new Error("the KDC transport failed: " +
      ((e && e.message) || e));
  }
  let reply = null;
  try {
    reply = wire.msgs.readKdcResponse(raw);
  } catch (e) {
    log.debug("Caught in kdcPresent(): " + ((e && e.message) || e));
    log.debug("Leaving kdcPresent(). The reply did not decode.");
    throw new Error("the KDC reply did not decode: " +
      ((e && e.message) || e));
  }
  if (reply.kind === "KRB-ERROR") {
    const text = wire.errorSummary(reply.error).toString();
    log.debug("Leaving kdcPresent(). Refused.");
    return { status: HttpStatus.UNAUTHORIZED, body: text };
  }
  log.debug("Leaving kdcPresent(). Accepted.");
  return { status: HttpStatus.OK, body: "" };
}

async function requireControls() {
  log.debug("Entering requireControls().");
  const accepted = await spnegoPresent(await spnegoToken(home.service));
  if (accepted.status < HttpStatus.OK ||
      accepted.status >= HttpStatus.MULTIPLE_CHOICES) {
    log.debug("Leaving requireControls(). SPNEGO refused.");
    throw new Error("a valid service ticket was refused at " +
      "/authn/spnego (HTTP " + accepted.status + "): " +
      String(accepted.body || "").slice(0, 240));
  }
  const built = await kdcPresent(await buildTgsRequest(home.tgt,
    home.realm, home.sname));
  if (built.status !== HttpStatus.OK) {
    log.debug("Leaving requireControls(). The built TGS-REQ was refused.");
    throw new Error("a TGS-REQ built from the real TGT was refused: " +
      built.body);
  }
  log.debug("Leaving requireControls().");
}

function rowsOf(answer) {
  log.debug("Entering rowsOf().");
  const json = answer && answer.json || {};
  log.debug("Leaving rowsOf().");
  return json.events || json.rows || [];
}

async function auditSnapshot(session) {
  log.debug("Entering auditSnapshot().");
  const answer = await session.admin.api("GET",
    "/admin-api/audit?per=1");
  if (!answer || answer.status !== HttpStatus.OK || !answer.json) {
    log.debug("Leaving auditSnapshot(). Unreadable.");
    throw new Error("could not read the credential fuzz audit cursor: " +
      (answer && answer.status));
  }
  log.debug("Leaving auditSnapshot().");
  return Number(answer.json.newestSeq || 0);
}

function earliest(rows) {
  log.debug("Entering earliest().");
  let best = null;
  rows.forEach(function (row) {
    if (!best || Number(row.seq || 0) < Number(best.seq || 0)) {
      best = row;
    }
  });
  log.debug("Leaving earliest().");
  return best;
}

function matchesDoor(row, cursor, door) {
  log.debug("Entering matchesDoor().");
  const seq = Number(row.seq || 0);
  const code = String(row.errorCode || row.code || "");
  if (!(seq > cursor) || !mutations.CODE.test(code)) {
    log.debug("Leaving matchesDoor(). No.");
    return false;
  }
  if (door === "kdc") {
    const hit = row.action === "protocol.failure" &&
      (row.channel === "kerberos" || row.protocol === "Kerberos");
    log.debug("Leaving matchesDoor(). " + hit);
    return hit;
  }
  const where = String(row.target || "") + " " + String(row.summary || "");
  const hit = row.action === "protocol.call" &&
    where.indexOf("authn/spnego") >= 0;
  log.debug("Leaving matchesDoor(). " + hit);
  return hit;
}

async function auditAfter(session, cursor, door) {
  log.debug("Entering auditAfter().");
  let found = null;
  for (let attempt = 0; attempt < AUDIT_TRIES && !found; attempt += 1) {
    const answer = await session.admin.api("GET",
      "/admin-api/audit?per=50");
    if (!answer || answer.status !== HttpStatus.OK) {
      log.debug("Leaving auditAfter(). Audit read failed.");
      throw new Error("the audit read answered " +
        (answer && answer.status));
    }
    found = earliest(rowsOf(answer).filter(function (row) {
      return matchesDoor(row, cursor, door);
    }));
    if (!found) {
      await pause(100);
    }
  }
  const code = found ? String(found.errorCode || found.code || "") : "";
  log.debug("Leaving auditAfter(). " + code);
  return { recorded: !!found, code: code };
}

async function makeRealm(baseUrl, realmName, password, salt, say) {
  log.debug("Entering makeRealm(). " + realmName);
  const profile = {
    key: "credential-krb",
    realm: realmName,
    label: "credential fuzz kerberos " + realmName,
    settings: Object.assign({}, kit.PROFILES[0].settings, {
      "krb5.enabled": true,
      "krb5.spnegoAuthentication": true,
      "krb5.servicePassword": password,
      "krb5.serviceSalt": salt
    })
  };
  const provisioned = await kit.provision(baseUrl, profile,
    function (message) {
      tell(say, message);
    });
  const base = baseUrl + provisioned.realmPrefix;
  const admin = await consoleSignin.signInToTheConsole(base,
    provisioned.user, log, { password: provisioned.password });
  const realm = String(await settingOf(admin, "krb5.realm") || "");
  const header = await advertisedSpn(base);
  const at = header.lastIndexOf("@");
  const spn = header.slice(0, at);
  const headerRealm = header.slice(at + 1);
  if (!realm || headerRealm !== realm) {
    log.debug("Leaving makeRealm(). Realm mismatch.");
    throw new Error("the SPNEGO principal is in " + headerRealm +
      " and krb5.realm is " + JSON.stringify(realm));
  }
  const where = kdcEndpoint(baseUrl, await settingOf(admin, "krb5.kdcPort"));
  const session = {
    base: base,
    admin: admin,
    realm: realm,
    spn: spn,
    sname: {
      type: wire.msgs.NAME_TYPE.SRV_HST,
      name: spn.split("/")
    },
    transport: wire.tcpTransport(where.host, where.port),
    user: provisioned.user,
    userPassword: provisioned.password,
    password: password,
    salt: salt,
    tgt: null,
    service: null,
    opened: null
  };
  await issueTickets(session);
  session.opened = await openTicket(session);
  log.debug("Leaving makeRealm().");
  return session;
}

async function run(baseUrl, say) {
  log.debug("Entering run().");
  home = await makeRealm(baseUrl, HOME_ID, HOME_PASSWORD, HOME_SALT, say);
  foreign = await makeRealm(baseUrl, FOREIGN_ID, FOREIGN_PASSWORD,
    FOREIGN_SALT, say);
  await requireControls();
  const results = await mutations.run({
    kinds: ["kerberos-ap-req"],
    source: async function (_credential, target, name) {
      const door = target.method === "KDC" ? "kdc" : "spnego";
      const bytes = door === "kdc" ? await prebuildKdc(name)
        : await prebuildSpnego(name);
      return {
        value: bytes,
        door: door,
        cursor: 0,
        mutate: function (_mutation) {
          return bytes;
        }
      };
    },
    send: async function (_credential, _target, _name, value, fixture) {
      fixture.cursor = await auditSnapshot(home);
      if (fixture.door === "kdc") {
        return kdcPresent(value);
      }
      return spnegoPresent(value);
    },
    audit: async function (_credential, _target, _name, fixture) {
      return auditAfter(home, fixture.cursor, fixture.door);
    }
  });
  tell(say, "[credential-fuzz] " + results.length +
    " Kerberos credential mutations refused and audited.");
  log.debug("Leaving run().");
  return results;
}

module.exports = { run: run };
