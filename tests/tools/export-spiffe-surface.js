#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-spiffe-surface.js
//
// ---------------------------------------------------------------------------
// WHAT SPIFFE SAYS OF ITSELF, FOR `sts-spiffe` (#444): the sentences and the
// tables `spiffe/spiffe_server.ts`'s `description()` and
// `spiffe/spiffe_auth.ts`'s `state()` are made of, and what each listener
// says a caller has to present. They are data, so the Rust port reads Node's
// own from `rust/crates/sts-spiffe/src/generated/surface.json` and no
// sentence is written twice.
//
// A sentence that depends on the service's state is asked for in each state:
// the description is built over a configuration, an authority and an
// authentication that say so.
//
// It loads the whole stack, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-spiffe-surface.js [file]    write it, there or here
//   node tests/tools/export-spiffe-surface.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-spiffe-surface',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-spiffe', 'src',
                       'generated', 'surface.json');

/**
 * The document, as the Rust crate reads it.
 *
 * @returns {any} the export
 */
function surface() {
  log.debug("Entering surface().");
  const mod = function (name) {
    return require(path.join(ROOT, name));
  };
  mod('common/protocol_stack');
  const server = mod('spiffe/spiffe_server');
  const auth = mod('spiffe/spiffe_auth');
  const ca = mod('spiffe/spiffe_ca');
  const registry = mod('spiffe/spiffe_registry');
  const endpoints = mod('admin-core/protocol_endpoints');
  const deps = server.SpiffeServer.defaultDeps();
  const base = 'https://marker.invalid';
  const req = { headers: { host: 'marker.invalid' }, protocol: 'https',
                secure: true, socket: {}, connection: {}, query: {},
                get: function (name) {
                  return String(name).toLowerCase() === 'host'
                    ? 'marker.invalid' : undefined;
                } };
  // description(), in one state of the service.
  const said = function (https, source, enforced) {
    log.debug("Entering said().");
    const config = Object.assign({}, deps.config, {
      value: function (key) {
        return key === 'global.https' ? https : deps.config.value(key);
      }
    });
    const authority = Object.assign({}, deps.ca, {
      state: function () {
        return Object.assign({}, ca.state(), { authoritySource: source });
      }
    });
    const asks = Object.assign({}, deps.auth, {
      authRequired: function () {
        return enforced;
      }
    });
    const made = new server.SpiffeServer(Object.assign({}, deps, {
      config: config, ca: authority, auth: asks }));
    log.debug("Leaving said().");
    return made.description(req);
  };
  const on = said(true, 'pki', true);
  const off = said(false, 'self-signed', false);
  const start = 'spiffe.server.sentences.';
  const prose = server.prose();
  const listeners = {};
  Object.keys(prose).forEach(function (key) {
    if (key.indexOf(start) === 0) {
      listeners[key.slice(start.length)] = prose[key];
    }
  });
  const links = {};
  Object.keys(on.links).forEach(function (key) {
    if (key !== 'bundle') {
      links[key] = on.links[key].replace(base, '');
    }
  });
  // The endpoints the page lists: HTTP's as they are, and where the realm's
  // own listeners of a surface are listed, that surface.
  const bindings = server.bindings;
  server.bindings = function () {
    const at = function (surface) {
      return [{ realm: '', address: surface }];
    };
    return { workload: at('workload'), api: at('server'),
             broker: at('broker') };
  };
  const listed = endpoints.forPage(req, '/admin/cert-issuance') || [];
  server.bindings = bindings;
  const state = auth.state();
  const workload = Object.assign({}, on.workloadApi);
  delete workload.listeners;
  delete workload.securityHeaderRequired;
  const broker = Object.assign({}, on.brokerApi);
  delete broker.listeners;
  delete broker.brokers;
  const out = {
    what: on.what,
    profiles: on.bundle.profiles,
    schemeNote: { https: on.bundle.schemeNote, http: off.bundle.schemeNote },
    authorities: { 'pki': on.authorities.note,
                   'self-signed': off.authorities.note },
    workloadApi: workload,
    services: on.serverApi.services,
    brokerApi: broker,
    registry: on.registry.note,
    notChecked: on.notChecked,
    // Said after those, while the SPIRE Server API authenticates nobody.
    notCheckedOpen: off.notChecked.slice(on.notChecked.length),
    refused: on.refused,
    links: links,
    authentication: {
      what: state.what, bootstrapping: state.bootstrapping,
      identityNote: state.identityNote,
      credentialStatusNote: state.credentialStatusNote,
      assertedSelectorHeader: state.assertedSelectorHeader,
      entities: state.entities, policy: state.policy
    },
    listeners: listeners,
    notPrivate: prose['spiffe.server.param.notPrivate'],
    editable: registry.EDITABLE,
    protocolEndpoints: listed.map(function (row) {
      return row.transport ? { name: row.name, surface: row.url }
        : Object.assign({}, row, { url: row.url.replace(base, '') });
    })
  };
  log.debug("Leaving surface().");
  return out;
}

const text = JSON.stringify(surface(), null, 1) + '\n';
if (process.argv.indexOf('--check') >= 0) {
  const held = fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '';
  if (held !== text) {
    log.error('surface.json is stale: run ' + path.basename(__filename));
    process.exit(1);
  }
  process.exit(0);
}
fs.writeFileSync(process.argv[2] || FILE, text);
process.exit(0);
