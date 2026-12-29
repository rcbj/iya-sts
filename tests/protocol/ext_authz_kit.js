// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ext_authz_kit.js
//
// ---------------------------------------------------------------------------
// AN MCP SERVER THAT A GATEWAY ASKS THIS SERVICE ABOUT, BY EXTERNAL
// AUTHORIZATION (#3257).
//
// Shared by the job that asks as a gateway does (`sts_authzen_ext_authz.js`)
// and the one with the real gateways (`sts_ext_authz_gateways.js`). Not a
// job. The realm is set up as the documentation says, with nothing beside it:
// the ready gateway rules, the policy template, one application for the
// gateway and the certificate the realm issues it.
//
// `agent_exchange_kit.js` has the person, the web application and the agents.
// Its tool is the MCP server here.
// ---------------------------------------------------------------------------

const assert = require('assert');
const nodeCrypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const portalSignin = require('./portal_signin.js');

const log = require('bunyan').createLogger({ name: 'ext_authz_kit',
  level: process.env.LOG_LEVEL || 'info' });

const CONNECT = 'mcp.connect';
const LIST = 'mcp.list';
const CALL = 'mcp.call';
const TOOLS = Object.freeze(['look', 'pay']);

// A tool with an operation of its own, which a person approves each time.
const TRANSFER = 'transfer';

// The policy for that one and the server's others.
const HOLDS = [
  'namespace holds {',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    policy open {',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule all { permit }',
  '    }',
  '}'].join('\n');

/**
 * Makes the realm.
 *
 * @param {string} root - the service's base URL
 * @param {string} tag - a short name for the job
 * @param {string} path - the MCP server's path, as the gateway receives it
 * @returns {Promise<object>} the realm, its parties and the ways to use it
 */
async function realm(root, tag, path) {
  log.debug('Entering realm(). ' + tag);
  const id = (tag + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);
  const base = root + '/realm/' + id;
  await kit.admin(root, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'external authorization (#3257)',
    overrides: { 'authzen.extAuthz': true, 'mail.transport': 'off',
                 // One gateway drops a JWK Set with a key it does not know.
                 'keys.signingAlgorithms': 'RS256,ES256' } });
  const w = await exchangeKit.world(base);
  await kit.classify(base, [exchangeKit.SCOPE, CONNECT, LIST,
    CALL].map(function (one) {
    return one + '=read';
  }).join(','));

  // THE GATEWAY: an application, its certificate, and what it may ask about.
  const gateway = 'gw-' + w.stamp;
  await kit.admin(base, '/applications/create', { identifier: gateway,
    kind: 'oauth2-client', name: gateway, protocols: ['oauth2'],
    fields: { oauthClientId: [gateway], appAuthzenApplication: [w.tool] } });
  const entry = await kit.call('GET', base +
    '/admin-api/applications?application=' + encodeURIComponent(gateway));
  await kit.admin(base, '/groups/add-member', { group: 'authzen-peps',
    member: entry.json.dn || (entry.json.application || {}).dn });
  const password = nodeCrypto.randomBytes(18).toString('base64url');
  const made = await kit.admin(base,
    '/applications/issue-tls-client-certificate', { application: gateway,
      password: password, keyAlg: 'ec-p256', label: 'gateway' });
  const key = nodeCrypto.createPrivateKey({ key: made.files.key.text,
    format: 'pem', passphrase: password }).export({ format: 'pem',
                                                    type: 'pkcs8' });
  const certificate = [made.certificate.certificatePem]
    .concat(made.certificate.chainPem || []).join('\n');

  // THE MCP SERVER: the ready rules, and the policy that goes with them.
  await kit.admin(base, '/applications/add-mcp-gateway-rules',
                  { application: w.tool, path: path });
  await kit.admin(base, '/xacml/create-from-template', {
    template: 'mcp-server', name: 'mcp-policy', p_application: w.tool,
    p_tools: TOOLS.join(',') });
  await kit.admin(base, '/xacml/set-root', { name: 'mcp-policy' });

  // An agent that may use the server, and what `terms` says of it.
  async function agent(name, terms) {
    log.debug('Entering agent(). ' + name);
    const one = await w.agent(name, true);
    one.delegation = (await kit.delegate(base, w.dn, one.urn, w.dn,
      Object.assign({ scopes: [w.scope], heldScopes: [w.scope],
        audiences: [w.audience],
        resources: [w.audience, w.tool].concat(TOOLS),
        operations: [CONNECT, LIST, CALL], approval: 'none' },
      terms || {}))).id;
    log.debug('Leaving agent().');
    return one;
  }

  async function token(one, details) {
    log.debug('Entering token().');
    const r = await w.exchange(one.client, await w.signIn(), details
      ? { authorization_details: JSON.stringify([details]) } : {});
    log.debug('Leaving token(). ' + r.status);
    return r;
  }

  // The token of an agent whose exchange waits for nobody.
  async function free(one) {
    log.debug('Entering free().');
    const r = await token(one);
    assert.ok(exchangeKit.issued(r), r.status + ' ' + r.text.slice(0, 300));
    log.debug('Leaving free().');
    return r.json.access_token;
  }

  // The person in their portal: what waits for them, and their answer.
  async function person() {
    log.debug('Entering person().');
    const portal = await portalSignin.signInToThePortal(base, w.username,
      null, { password: w.password });
    log.debug('Leaving person().');
    return { waiting: async function () {
      const page = await portal.page('/portal/agent-approvals');
      assert.ok(Array.isArray(page.json.rows), page.text.slice(0, 300));
      return page.json.rows;
    }, answer: async function (row, how) {
      const said = await portal.api('POST', '/account-api/agent-approvals',
                                    { action: how, id: row.id });
      assert.strictEqual(said.status, HttpStatus.OK,
                         said.text.slice(0, 300));
    } };
  }

  // From here on calls can wait for a person, and one tool's always do.
  // Answers that tool and an agent that may call it.
  async function holding() {
    log.debug('Entering holding().');
    await kit.classify(base, [exchangeKit.SCOPE, CONNECT, LIST,
      CALL].map(function (one) {
      return one + '=read';
    }).concat(TRANSFER + '=consequential').join(','));
    await kit.admin(base, '/applications/add', { application: w.tool,
      attribute: 'appExtAuthzRule', value: JSON.stringify({ path: path,
        method: 'POST', rpc: 'tools/call', tool: TRANSFER, action: TRANSFER,
        type: 'tool', id: '{tool}' }) });
    await kit.admin(base, '/xacml/import-alfa', { name: 'holds-open',
                                                  alfa: HOLDS });
    await kit.admin(base, '/xacml/set-root', { name: 'holds-open' });
    await setting('authzen.extAuthzHoldCalls', true);
    const one = await agent('holds', {
      resources: [w.audience, w.tool, TRANSFER].concat(TOOLS),
      operations: [CONNECT, LIST, CALL, TRANSFER] });
    log.debug('Leaving holding().');
    return { tool: TRANSFER, agent: one };
  }

  // The token for one call, once the person has approved it in the portal.
  async function approved(one, name, args) {
    log.debug('Entering approved(). ' + name);
    // The members of a payment stand beside `details`, not in it.
    const details = { type: 'agent_transaction',
      transaction_id: 'call-' + kit.stamp(), actions: [CALL],
      identifier: name, payee: args.payee, amount: args.amount,
      currency: args.currency, details: { invoice: args.invoice } };
    const subject = await w.signIn();
    const go = function () {
      return w.exchange(one.client, subject, {
        authorization_details: JSON.stringify([details]) });
    };
    const asked = await go();
    assert.strictEqual(asked.json.error, 'authorization_pending',
                       asked.text.slice(0, 300));
    const portal = await person();
    const row = (await portal.waiting()).filter(function (each) {
      return each.transactionId === details.transaction_id;
    })[0];
    assert.ok(row, 'nothing waits in the portal');
    await portal.answer(row, 'approve');
    const got = await go();
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
    log.debug('Leaving approved().');
    return got.json.access_token;
  }

  function setting(name, value) {
    log.debug('Entering setting(). ' + name);
    log.debug('Leaving setting().');
    return kit.admin(base, '/config/set', { key: name,
                                            value: String(value) });
  }

  log.debug('Leaving realm(). ' + id);
  return { id: id, base: base, world: w, application: w.tool,
    audience: w.audience, gateway: { name: gateway, cert: certificate,
                                     key: String(key) },
    agent: agent, token: token, free: free, approved: approved,
    person: person, holding: holding,
    setting: setting, remove: function () {
      return kit.admin(root, '/realms/remove', { id: id });
    } };
}

module.exports = { realm: realm, CONNECT: CONNECT, LIST: LIST, CALL: CALL };
