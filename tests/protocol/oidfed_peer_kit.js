// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: oidfed_peer_kit.js
//
// ---------------------------------------------------------------------------
// OPENID FEDERATION ENTITIES THAT ARE A JOB'S OWN (#444 D12): one https
// listener with every entity at a path of its own, so every statement about
// them is one the service has to FETCH, and the listener counts what it was
// asked for. Taken out of `sts_oidfed_peers.js`, which first had it, for
// `sts_oidfed_metadata_policy.js`.
//
// A HELPER, not a job: MANIFEST.js's LOCAL_HELPERS names it. `peerKit(K)` is
// given the calling job's kit (`oauth_wire_kit.js`).
// ---------------------------------------------------------------------------

const https = require("https");
const testCa = require("./outbound_test_ca.js");
const HttpStatus = require('../../common/http_status');

const STATEMENT = "application/entity-statement+jwt";

function peerKit(K) {
  const log = K.log;
  log.debug("Entering peerKit().");

  // ----------------------------------------------------------- THE ENTITIES
  // `entity(name, o)` puts one entity at `<origin>/<name>`; `o` names its
  // superiors (`under`, or `hints` as they stand), its metadata, what its
  // superior says about it (`about`), and how its configuration is served
  // (`type`, `delayMs`).
  async function federation() {
    log.debug("Entering federation().");
    const own = await testCa.selfSignedCertificate(K.HOST);
    const entities = {};
    const hits = [];
    const answer = function (req, res) {
      log.debug("Entering answer(). " + req.url);
      const url = new URL(req.url, "https://peer.invalid");
      const parts = url.pathname.split("/");
      const name = parts[1];
      const rest = "/" + parts.slice(2).join("/");
      const e = Object.prototype.hasOwnProperty.call(entities, name)
        ? entities[name] : null;
      hits.push(name + rest);
      if (e && rest === "/token") {
        let text = "";
        req.on("data", function (chunk) {
          text += chunk;
        });
        req.on("end", function () {
          e.asked = new URLSearchParams(text);
          res.writeHead(HttpStatus.BAD_REQUEST,
                        { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_grant" }));
        });
        log.debug("Leaving answer(). A token request.");
        return;
      }
      let body = "";
      let type = STATEMENT;
      if (e && rest === "/.well-known/openid-federation") {
        body = e.configuration();
        type = e.type || STATEMENT;
      } else if (e && rest === "/fetch") {
        body = e.statement(url.searchParams.get("sub"));
      } else if (e && rest === "/list") {
        body = JSON.stringify(e.children().map(function (one) {
          return one.id;
        }));
        type = "application/json";
      }
      setTimeout(function () {
        res.writeHead(body ? HttpStatus.OK : HttpStatus.NOT_FOUND,
                      { "Content-Type": type });
        res.end(body);
      }, (e && e.delayMs) || 0);
      log.debug("Leaving answer().");
    };
    const server = https.createServer({ key: own.key, cert: own.cert }, answer);
    await new Promise(function (resolve) {
      server.listen(0, "0.0.0.0", resolve);
    });
    const origin = "https://" + K.HOST + ":" + server.address().port;
    const signed = function (key, claims) {
      log.debug("Entering signed().");
      const now = Math.floor(Date.now() / 1000);
      log.debug("Leaving signed().");
      return K.jws("ES256", { typ: "entity-statement+jwt", kid: key.kid },
                   Object.assign({ iat: now - 5, exp: now + 3600 }, claims),
                   key);
    };
    const entity = function (name, o) {
      log.debug("Entering entity(). " + name);
      const key = K.keyPair("ES256", name + "-" + K.STAMP);
      const id = origin + "/" + name;
      const e = Object.assign({ id: id, key: key,
                                jwks: { keys: [key.jwk] } }, o);
      e.children = function () {
        log.debug("Entering children().");
        log.debug("Leaving children().");
        return Object.keys(entities).map(function (n) {
          return entities[n];
        }).filter(function (one) {
          return (one.under || []).indexOf(name) >= 0;
        });
      };
      e.configuration = function () {
        log.debug("Entering configuration().");
        const hints = o.hints || (o.under || []).map(function (n) {
          return origin + "/" + n;
        });
        log.debug("Leaving configuration().");
        return signed(key, Object.assign({ iss: id, sub: id, jwks: e.jwks,
          metadata: o.metadata || { federation_entity: {
            federation_fetch_endpoint: id + "/fetch",
            federation_list_endpoint: id + "/list",
            organization_name: name } } },
          hints.length ? { authority_hints: hints } : {}));
      };
      e.statement = function (sub) {
        log.debug("Entering statement().");
        const child = e.children().filter(function (one) {
          return one.id === sub;
        })[0];
        log.debug("Leaving statement().");
        return child ? signed(key, Object.assign({ iss: id, sub: sub,
          jwks: child.jwks }, child.about || {})) : "";
      };
      entities[name] = e;
      log.debug("Leaving entity().");
      return e;
    };
    log.debug("Leaving federation(). " + origin);
    return { origin: origin, entity: entity, hits: hits,
             close: function () {
               server.close();
             } };
  }

  log.debug("Leaving peerKit().");
  return { STATEMENT: STATEMENT, federation: federation };
}

module.exports = { peerKit: peerKit };
