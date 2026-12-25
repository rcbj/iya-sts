// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_ext_authz_envoy.js
//
// ===========================================================================
// ENVOY IN FRONT OF AN MCP SERVER, ASKING THIS SERVICE BY EXTERNAL
// AUTHORIZATION (#3257). `ext_authz_gateway_kit.js` says what is held;
// tests/agent-gateways/envoy.yaml is the gateway's whole configuration.
//
// `local: true`. It is skipped where the run brought no gateway up.
// ===========================================================================

const gateways = require('./agent_gateway_kit.js');
const extAuthz = require('./ext_authz_gateway_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_ext_authz_envoy', level: process.env.LOG_LEVEL || 'info' });

extAuthz.play({ name: 'envoy', template: 'envoy.yaml',
  file: 'envoy.yaml',
  begin: function () {
    gateways.start('envoy', {});
  } }, log);
