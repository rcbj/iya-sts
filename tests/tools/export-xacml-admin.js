#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-xacml-admin.js
//
// ---------------------------------------------------------------------------
// WHAT THE POLICY EDITOR OFFERS, FOR `sts-pap` (#444): the editor's menus
// and additions (`xacml/xacml_editor.ts`) and the template catalogue without
// its builders (`xacml/xacml_templates.ts`). They are data, so the Rust port
// reads Node's own from `rust/crates/sts-pap/src/generated/editor.json` and
// no sentence is written twice.
//
// **AND THE RULES NO ANSWER CHANGES, IN `rules.json`.** Most of the issuance
// policy's rules are there or not by ONE yes-or-no answer and are otherwise
// the same whatever is asked, and the User-Managed Access policy takes no
// answer at all. Those are written out with `@base@` for the policy's id.
// That a group depends on nothing else is CHECKED here, by building it again
// with every other answer turned round; one that does stops the export.
//
// It requires TypeScript modules, so it runs where they are compiled: the
// tests image.
//
//   node tests/tools/export-xacml-admin.js [dir]     write them, there or here
//   node tests/tools/export-xacml-admin.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-xacml-admin',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');

// The whole stack, before any module of it: an endpoint's name and methods
// are read off its router.
require(path.join(ROOT, 'common', 'protocol_stack'));

/**
 * The document, as the Rust crate reads it.
 *
 * @returns {any} the export
 */
function surface() {
  log.debug("Entering surface().");
  const editor = require(path.join(ROOT, 'xacml', 'xacml_editor'));
  const templates = require(path.join(ROOT, 'xacml', 'xacml_templates'));
  const monitor = require(path.join(ROOT, 'xacml', 'xacml_monitor'));
  const out = {
    endpoints: endpoints(),
    // The two policies of this service's own, as the list describes them.
    serviceOwn: serviceOwn(),
    // Who asks the engine, as the monitor's page describes each.
    askers: monitor.PEPS.map(function (one) {
      return Object.assign({}, one, { bias: one.bias() });
    }),
    categories: editor.CATEGORY_MENU,
    ruleAlgorithms: editor.RULE_ALG_MENU,
    policyAlgorithms: editor.POLICY_ALG_MENU,
    additions: editor.ADDITIONS,
    templates: templates.TEMPLATES.map(function (one) {
      return { id: one.id, label: one.label, blurb: one.blurb,
               what: one.what, parameters: one.parameters };
    })
  };
  log.debug("Leaving surface().");
  return out;
}

/**
 * The `protocolEndpoints` each view answers, by operation: a GET that
 * mirrors exactly one Protocols page carries that page's. Each `url` is what
 * follows the realm's base.
 *
 * @returns {any} the rows by operationId
 */
function endpoints() {
  log.debug("Entering endpoints().");
  const page = require(path.join(ROOT, 'admin-core', 'protocol_endpoints'));
  const api = require(path.join(ROOT, 'mgmt-api', 'admin_api'));
  const base = 'https://marker.invalid';
  const req = { headers: { host: 'marker.invalid' }, protocol: 'https',
                secure: true, socket: {}, connection: {},
                get: function (name) {
                  return this.headers[String(name).toLowerCase()];
                } };
  const out = {};
  api.ROUTES.filter(function (one) {
    return one.tag === 'XACML' && one.method === 'GET';
  }).forEach(function (one) {
    const mirrored = /^GET (\/admin\S*)$/.exec(String(one.mirrors || ''));
    if (mirrored && page.pages().indexOf(mirrored[1]) >= 0) {
      out[one.operationId] = page.forPage(req, mirrored[1]).map(function (row) {
        return Object.assign({}, row,
                             { url: String(row.url).replace(base, '') });
      });
    }
  });
  log.debug("Leaving endpoints().");
  return out;
}

const BASE = '@base@';

// The issuance policy's switches whose rules are the same whatever else is
// answered.
const SWITCHES = ['decideProtocols', 'decideAuthnMechanisms',
                  'decideMfaMechanisms', 'decideScopes', 'decideGnapRights',
                  'decideTransfers', 'decidePasskeys', 'decideExchanges'];
const OTHER_SWITCHES = ['allowTokenRoles', 'permitWhenNothingRequired',
                        'decideRisk', 'refuseEmailFactor', 'decideDevices'];
const LISTS = ['requirePhishingResistant', 'requireHardwareProtected',
               'deviceExempt', 'keySignals', 'stepUpSignals',
               'refuseSignals', 'neverLockOut'];

/**
 * What the policy list says of this service's own two policies, without what
 * each is at the moment.
 *
 * @returns {any} the rows by key
 */
function serviceOwn() {
  log.debug("Entering serviceOwn().");
  const admin = require(path.join(ROOT, 'xacml', 'xacml_admin'));
  const none = function () {
    return {};
  };
  const one = new admin.XacmlAdmin(Object.assign(
    {}, admin.XacmlAdmin.defaultDeps(), {
      loadRolePep: function () {
        return { issuancePolicyState: none };
      },
      loadAccessPep: function () {
        return { accessPolicyState: none };
      }
    }));
  const out = {};
  one.serviceOwnPolicies().forEach(function (row) {
    out[row.key] = row;
  });
  log.debug("Leaving serviceOwn().");
  return out;
}

/**
 * The rules no answer changes.
 *
 * @returns {any} the export
 */
function rules() {
  log.debug("Entering rules().");
  const templates = require(path.join(ROOT, 'xacml', 'xacml_templates'));
  // Every switch at `rest` and every list at `list`, but what `more` says.
  const built = function (rest, list, more) {
    const answers = {};
    SWITCHES.concat(OTHER_SWITCHES).forEach(function (name) {
      answers[name] = rest;
    });
    LISTS.forEach(function (name) {
      answers[name] = list;
    });
    const made = templates.build('role-issuance',
                                 Object.assign(answers, more),
                                 { idBase: BASE });
    return made.policy;
  };
  const without = function (policy, others) {
    const there = others.rules.map(function (one) {
      return one.id;
    });
    return policy.rules.filter(function (one) {
      return there.indexOf(one.id) < 0;
    });
  };
  const same = function (a, b, what) {
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      throw new Error(what + ' depends on another answer');
    }
  };
  const none = built('no', 'none', {});
  const groups = SWITCHES.map(function (name) {
    const on = {};
    on[name] = 'yes';
    const off = {};
    off[name] = 'no';
    const alone = built('no', 'none', on);
    const found = without(alone, none);
    same(found, without(built('yes', 'one, two', {}),
                        built('yes', 'one, two', off)), name);
    if (alone.description.indexOf(none.description) !== 0) {
      throw new Error(name + ' does not add to the description');
    }
    return { name: name, rules: found,
             clause: alone.description.slice(none.description.length) };
  });
  const devices = built('no', 'none', { decideDevices: 'yes' });
  const out = {
    issuance: groups,
    // With nothing exempt: an exemption is one more conjunct of
    // `device-required`, which the port adds.
    devices: without(devices, none),
    deviceBound: none.rules.filter(function (one) {
      return /:device-bound-session$/.test(one.id);
    }),
    uma: templates.build('uma-authorization', {}, { idBase: BASE }).policy
  };
  log.debug("Leaving rules().");
  return out;
}

/**
 * What a remote enforcement point may be given: its settings, its
 * environment's variables and its listeners, as each module describes its
 * own (`xacml/xacml_pep_settings.ts`, `xacml/xacml_pep_listeners.ts`).
 *
 * @returns {any} the tables
 */
function peps() {
  log.debug("Entering peps().");
  const settings = require(path.join(ROOT, 'xacml', 'xacml_pep_settings'));
  const listeners = require(path.join(ROOT, 'xacml', 'xacml_pep_listeners'));
  const tuning = require(path.join(ROOT, 'xacml',
                                   'xacml_pep_listener_tuning'));
  const catalogue = listeners.catalogue();
  // The mode's answer, not a table's.
  delete catalogue.plainHttpProxyAllowed;
  const out = { settings: settings.SETTINGS, bootstrap: settings.BOOTSTRAP,
                precedence: settings.SOURCES, listeners: catalogue,
                states: listeners.STATES, reasons: listeners.REASONS,
                tuningKeys: tuning.KEYS };
  log.debug("Leaving peps().");
  return out;
}

const DIRECTORY = path.join(ROOT, 'rust', 'crates', 'sts-pap', 'src',
                            'generated');
const FILES = { 'editor.json': surface(), 'rules.json': rules(),
                'peps.json': peps() };
const check = process.argv.indexOf('--check') >= 0;
const into = check ? DIRECTORY : (process.argv[2] || DIRECTORY);
let stale = false;
Object.keys(FILES).forEach(function (name) {
  const file = path.join(into, name);
  // The rules are too many to be read a line a member.
  const text = JSON.stringify(FILES[name], null,
                              name === 'rules.json' ? 0 : 1) + '\n';
  if (!check) {
    fs.writeFileSync(file, text);
    return;
  }
  const held = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  if (held !== text) {
    log.error(name + ' is stale: run ' + path.basename(__filename));
    stale = true;
  }
});
process.exit(stale ? 1 : 0);
