// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_ext_authz_agentgateway.js
//
// ===========================================================================
// AGENTGATEWAY IN FRONT OF AN MCP SERVER, ASKING THIS SERVICE BY EXTERNAL
// AUTHORIZATION (#3257). `ext_authz_gateway_kit.js` says what is held;
// tests/agent-gateways/agentgateway-grpc.yaml is the gateway's whole
// configuration.
//
// `local: true`. It is skipped where the run brought no gateway up.
// ===========================================================================

const extAuthz = require('./ext_authz_gateway_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_ext_authz_agentgateway', level: process.env.LOG_LEVEL || 'info' });

extAuthz.play({ name: 'agentgatewaygrpc', template: 'agentgateway-grpc.yaml',
  file: 'config.yaml',
  // It watches its file.
  begin: function () {
    log.debug('Nothing to start.');
  } }, log);
