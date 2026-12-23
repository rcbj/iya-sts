// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'xacml_pep_withheld',
  level: process.env.LOG_LEVEL || 'info' });

//
// File: xacml_pep_withheld.js
//
// ===========================================================================
// THIS SERVICE'S OWN POLICIES ARE NEVER SENT TO A REMOTE PEP (#2662).
//
// `GET /xacml/pep/policies` withholds the documents this service decides its
// own questions with, by the SETTING that names each (`xacml/CLAUDE.md`,
// *This service's own policies are never pushed*). There are four:
// `xacml.accessPolicy`, `xacml.issuancePolicy`, and since #62
// `xacml.riskResponsePolicy` and `xacml.signalResponsePolicy`. Until #2662
// the filter named only the first two, so a realm's override of the
// risk-response or signal-response policy was sent to every remote PEP.
//
//   1. an override of each of the four, written from its template, is
//      withheld from the pull and named in `withheld`, while an ordinary
//      policy beside them is sent;
//   2. the filter reads the SETTINGS: a policy named by a changed
//      `xacml.riskResponsePolicy` / `xacml.signalResponsePolicy` is
//      withheld, and the default name is then an ordinary policy, sent;
//   3. a reverse-proxy route may not choose one of the six
//      (`withheldNames()`, the same list), and AuthZEN's repository leaves
//      them out (`XacmlStore.repository(withhold)` with that list).
//
// In process, in a THROWAWAY REALM, so the realm's `ou=policies` starts
// empty and every list is exact. The pull is held through the surface's
// `pepPull()`, the route's body; the route's mutual-TLS gate is
// `tests/protocol/`'s.
// ===========================================================================

delete process.env.CONFIG_FILE;

const OWN = [
  { setting: 'xacml.accessPolicy', name: 'access-control' },
  { setting: 'xacml.issuancePolicy', name: 'role-issuance' },
  { setting: 'xacml.riskResponsePolicy', name: 'risk-response' },
  { setting: 'xacml.signalResponsePolicy', name: 'signal-response' },
  // By its fixed name (#3028): no setting chooses another.
  { setting: 'no setting', name: 'agent-authorization' },
  { setting: 'no setting', name: 'transaction-token-issuance' }
];

// Writes a repository entry built from a template, under a name.
function writeFromTemplate(k, template, name) {
  log.debug("Entering writeFromTemplate(). " + template + ' as ' + name);
  const built = k.templates.build(template, {}, { name: name });
  if (!built || !built.ok) {
    log.debug("Leaving writeFromTemplate(). Nothing built.");
    return { ok: false, why: 'the ' + template + ' template built nothing: ' +
             (built && built.why) };
  }
  log.debug("Leaving writeFromTemplate().");
  return k.store.write(name, k.xml.writePolicy(built.policy),
                       { enabled: true });
}

function names(pulled) {
  log.debug("Entering names().");
  log.debug("Leaving names().");
  return pulled.policies.map(function (one) { return one.name; });
}

function section1(t, k) {
  log.debug("Entering section1().");
  t.log.info('=== 1. the six policies are withheld ===');
  const ordinary = k.store.write('ordinary', k.store.SEED_DOCUMENT,
                                 { enabled: true, isRoot: true });
  t.check(ordinary.ok, 'one ordinary policy, the root', ordinary.why);
  OWN.forEach(function (own) {
    const written = writeFromTemplate(k, own.name, own.name);
    t.check(written.ok, 'an override of ' + own.name + ' is written ' +
            'from its template', written.why);
  });
  const pulled = k.surface.pepPull();
  const sent = names(pulled);
  OWN.forEach(function (own) {
    t.check(sent.indexOf(own.name) < 0 &&
            pulled.withheld.indexOf(own.name) >= 0,
            '1. ' + own.name + ' (' + own.setting + ') is withheld and ' +
            'named in withheld',
            JSON.stringify({ sent: sent, withheld: pulled.withheld }));
  });
  t.check(sent.indexOf('ordinary') >= 0 && pulled.root === 'ordinary',
          '1. and the ordinary policy is sent, as the root', sent.join(','));
  log.debug("Leaving section1().");
}

function section2(t, k) {
  log.debug("Entering section2().");
  t.log.info('=== 2. the filter reads the settings ===');
  const risk = writeFromTemplate(k, 'risk-response', 'my-risk');
  const signal = writeFromTemplate(k, 'signal-response', 'my-signal');
  t.check(risk.ok && signal.ok, 'two overrides under names of the realm\'s ' +
          'own choosing', (risk.why || '') + ' ' + (signal.why || ''));
  k.config.setOverride('xacml.riskResponsePolicy', 'my-risk');
  k.config.setOverride('xacml.signalResponsePolicy', 'my-signal');
  try {
    const pulled = k.surface.pepPull();
    const sent = names(pulled);
    t.check(sent.indexOf('my-risk') < 0 && sent.indexOf('my-signal') < 0 &&
            pulled.withheld.indexOf('my-risk') >= 0 &&
            pulled.withheld.indexOf('my-signal') >= 0,
            '2a. the policies the settings name are withheld',
            JSON.stringify(pulled.withheld));
    t.check(sent.indexOf('risk-response') >= 0 &&
            sent.indexOf('signal-response') >= 0,
            '2b. and the default names, no longer named by a setting, are ' +
            'ordinary policies, sent', sent.join(','));
  } finally {
    k.config.clearOverride('xacml.riskResponsePolicy');
    k.config.clearOverride('xacml.signalResponsePolicy');
  }
  const after = names(k.surface.pepPull());
  t.check(after.indexOf('my-risk') >= 0 &&
          after.indexOf('risk-response') < 0,
          '2c. the settings cleared, the default names are withheld again',
          after.join(','));
  log.debug("Leaving section2().");
}

function section3(t, k) {
  log.debug("Entering section3().");
  t.log.info('=== 3. a route may not choose one; AuthZEN leaves them out ===');
  const withheld = k.routePolicies.withheldNames();
  OWN.forEach(function (own) {
    t.check(withheld.indexOf(own.name) >= 0,
            '3a. a reverse-proxy route may not choose ' + own.name,
            withheld.join(','));
  });
  const repository = k.store.repository(withheld);
  const ids = OWN.map(function (own) {
    return (k.store.read(own.name) || {}).id;
  }).filter(function (id) {
    return !!id && Object.prototype.hasOwnProperty.call(repository, id);
  });
  t.check(ids.length === 0, '3b. the reference map withholding that list ' +
          'holds none of the six', ids.join(','));
  log.debug("Leaving section3().");
}

function run(t) {
  log.debug("Entering run().");
  require('../common/app');
  require('../ldap/ldap_server');
  const config = require('../common/config');
  const realms = require('../common/realms');
  const store = require('../xacml/xacml_store');
  const templates = require('../xacml/xacml_templates');
  const xml = require('../xacml/xacml_xml');
  const surface = require('../xacml/xacml');
  const routePolicies = require('../xacml/xacml_pep_route_policies');
  const id = 'pepw-' + Date.now().toString(36);
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  t.check(made.ok, 'a trust realm to work in', (made.errors || []).join(' '));
  if (!made.ok) {
    log.debug("Leaving run(). No realm.");
    return;
  }
  const k = { config, store, templates, xml, surface, routePolicies };
  try {
    realms.run(made.realm, function () {
      log.debug("Entering realmBody().");
      section1(t, k);
      section2(t, k);
      section3(t, k);
      log.debug("Leaving realmBody().");
    });
  } finally {
    realms.remove(id);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xacml_pep_withheld',
  describe: 'this service\'s own six policies (access, issuance, risk ' +
            'response, signal response, agent authorization) are never sent ' +
            'to a remote PEP (#2662)',
  run: run
};
