// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_gateways_compose.js
//
// ===========================================================================
// THE MCP GATEWAYS ARE STARTED AS THEIR PROJECTS SHIP THEM (#3028, section
// 19; #3257).
//
// docker-compose-agent-gateways.yml brings agentgateway, ContextForge,
// ToolHive and LiteLLM up beside the test stack, and tests/agent-gateways/
// holds what configures them. Envoy and a second agentgateway, which ask by
// external authorization (#3257), are there too. LiteLLM's database is
// postgres on the private bridge, not a gateway. This holds those files to
// what the jobs that drive the gateways cannot see from a passing run:
//
//   * a digest names each image, and no variable stands anywhere in it;
//   * a gateway is only ever started by asking: every service is behind the
//     profile, the shipped docker-compose.yml knows none of it, and
//     run-tests.sh layers the file on in the modes one variable names, which
//     is empty unless somebody sets it;
//   * a gateway publishes no port, mounts nothing of the machine's (its
//     container runtime least of all), gets no privilege, and can only read
//     the one directory that is its own;
//   * no secret and no switch that turns certificate verification off is in
//     any of the files, or in what a job hands a gateway;
//   * every gateway has a job of its own in the MANIFEST that names it, and
//     the runner is told where it is.
//
// The files are read, not run: what a gateway does is the jobs' to hold.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'agent_gateways_compose',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const FILE = 'docker-compose-agent-gateways.yml';
const PROFILE = 'agent-gateways';
const PREPARE = 'agent-gateways-prepare';
// Puts a shell in the directory of a gateway whose image has none.
const SHELL = 'toolhive-shell';
// Postgres for LiteLLM. Not a gateway: its image is the mirror's, unpinned.
const SIDECARS = ['litellm-db'];
// The gateways, and the registry each project publishes to.
const GATEWAYS = {
  agentgateway: 'cr.agentgateway.dev/agentgateway',
  contextforge: 'ghcr.io/ibm/mcp-context-forge',
  toolhive: 'ghcr.io/stacklok/toolhive/vmcp',
  envoy: 'docker.io/envoyproxy/envoy',
  agentgatewaygrpc: 'cr.agentgateway.dev/agentgateway',
  litellm: 'ghcr.io/berriai/litellm'
};
// The job of each. The last two ask by external authorization (#3257).
const JOBS = {
  agentgateway: 'sts_agent_gateway_agentgateway.js',
  contextforge: 'sts_agent_gateway_contextforge.js',
  toolhive: 'sts_agent_gateway_toolhive.js',
  envoy: 'sts_ext_authz_envoy.js',
  agentgatewaygrpc: 'sts_ext_authz_agentgateway.js',
  litellm: 'sts_agent_gateway_litellm.js'
};
// Jobs beside those, of a gateway that has one: agentgateway as a protected
// Model Context Protocol server (#3716).
const MORE = { 'sts_mcp_agentgateway.js': 'agentgateway' };
// How each of these products, or the languages they are written in, spells
// "do not verify the certificate".
const UNVERIFIED = new RegExp(['insecure', 'skip[_-]?(ssl|tls|cert|verif)',
  'verify[_-]?(ssl|tls)?["\']?\\s*[:=]\\s*["\']?(false|0|none)',
  'TLS_REJECT_UNAUTHORIZED', 'rejectUnauthorized', 'GODEBUG'].join('|'),
'i');

function read(name) {
  log.debug('Entering read(). ' + name);
  log.debug('Leaving read().');
  return fs.readFileSync(path.join(ROOT, name), 'utf8');
}

// Each `  name:` block under `services:`, as text.
function services(text) {
  log.debug('Entering services().');
  const found = {};
  let name = '';
  const body = text.split(/^services:\n/m)[1].split(/^\S/m)[0];
  body.split('\n').forEach(function (line) {
    const starts = /^ {2}([a-z0-9-]+):$/.exec(line);
    if (starts) {
      name = starts[1];
      found[name] = '';
    } else if (name) {
      found[name] += line + '\n';
    }
  });
  log.debug('Leaving services().');
  return found;
}

function checkTheFile(t) {
  log.debug('Entering checkTheFile().');
  const all = services(read(FILE));
  t.equal(Object.keys(all).sort().join(','), Object.keys(GATEWAYS)
    .concat([PREPARE, SHELL, 'companion', 'tests']).concat(SIDECARS)
    .sort().join(','),
  'the file has the gateways, what prepares them, the runner, and ' +
    'the companion whose agents call them');
  Object.keys(all).forEach(function (name) {
    if (name !== 'tests' && name !== 'companion') {
      t.check(all[name].indexOf('profiles: ["' + PROFILE + '"]') > 0,
              name + ' starts only with the profile', all[name]);
    }
  });
  Object.keys(GATEWAYS).forEach(function (name) {
    const block = all[name] || '';
    const image = (/^ {4}image: (.+)$/m.exec(block) || [])[1] || '';
    t.check(new RegExp('^' + GATEWAYS[name].replace(/[.]/g, '\\.') +
      ':v[0-9]+\\.[0-9]+\\.[0-9]+@sha256:[0-9a-f]{64}$').test(image),
    name + ' is its project\'s own image, by release and digest, with no ' +
      'variable in it', image);
    ['ports', 'privileged', 'cap_add', 'network_mode', 'pid',
     'devices', 'security_opt', 'build', 'env_file'].forEach(
      function (key) {
        t.check(!new RegExp('^ {4}' + key + ':', 'm').test(block),
                name + ' has no ' + key, block);
      });
    const mounts = (/^ {4}volumes:\n((?: {6}- .+\n?)*)/m.exec(block) ||
      ['', ''])[1].trim();
    t.equal(mounts, '- sts-gateway-' + name + ':/gateway:ro',
            name + ' mounts its own directory, to read, and nothing else');
    t.check(new RegExp('- AGENT_GATEWAY_' + name.toUpperCase() +
      '_URL=http://' + name + ':[0-9]+\n').test(all.tests || ''),
    'the runner is told where ' + name + ' is', all.tests);
  });
  log.debug('Leaving checkTheFile().');
}

function checkOptIn(t) {
  log.debug('Entering checkOptIn().');
  const shipped = read('docker-compose.yml');
  t.check(shipped.indexOf(PROFILE) < 0, 'the shipped docker-compose.yml ' +
    'does not know the profile', '');
  Object.keys(GATEWAYS).forEach(function (name) {
    t.check(shipped.indexOf(GATEWAYS[name]) < 0,
            'nor the image of ' + name, '');
  });
  const launcher = read('run-tests.sh');
  t.check(launcher.indexOf('\nSTS_TEST_AGENT_GATEWAYS_MODES=' +
    '"${STS_TEST_AGENT_GATEWAYS_MODES:-}"\n') > 0,
  'run-tests.sh starts them in no mode unless one is named', '');
  const layered = launcher.split('COMPOSE_FILE_ARGS+=(-f ' +
    '"${AGENT_GATEWAYS_COMPOSE_FILE}")');
  t.equal(layered.length, 2, 'and layers their file on in one place');
  t.check(/if printf ',%s,' "\$\{STS_TEST_AGENT_GATEWAYS_MODES\}" \| grep -q ",\$\{MODE\},";\n\s+then\n\s+$/
    .test(layered[0]), 'which that variable alone opens',
  layered[0].slice(-200));
  // The launcher chooses the stack's subnet, so an address it does not move
  // with it is outside the network, and the gateway does not start.
  const all = services(read(FILE));
  Object.keys(all).filter(function (name) {
    return name !== 'tests' && name !== 'companion';
  }).forEach(function (name) {
    const at = /ipv4_address: \$\{([A-Z_]+):-172\.30\.0\.(\d+)\}/
      .exec(all[name]) || [];
    t.check(at[1] && launcher.indexOf('"' + at[1] +
      '=${STS_NETWORK_PREFIX}.' + at[2] + '"') > 0,
    name + ' has an address that moves with the stack\'s subnet',
    at[0] || 'no address');
  });
  log.debug('Leaving checkOptIn().');
}

function checkConfiguration(t) {
  log.debug('Entering checkConfiguration().');
  const jobs = Object.keys(GATEWAYS).map(function (name) {
    return 'tests/protocol/' + JOBS[name];
  }).concat(Object.keys(MORE).map(function (file) {
    return 'tests/protocol/' + file;
  }));
  const given = fs.readdirSync(path.join(ROOT, 'tests/agent-gateways'))
    .map(function (name) {
      return 'tests/agent-gateways/' + name;
    });
  t.check(given.length > 0, 'there is a configuration to read', '');
  [FILE, 'tests/protocol/agent_gateway_kit.js',
   'tests/protocol/ext_authz_kit.js',
   'tests/protocol/ext_authz_gateway_kit.js'].concat(given, jobs)
    .forEach(function (name) {
      const found = UNVERIFIED.exec(read(name));
      t.check(!found, name + ' turns no certificate check off',
              found ? found[0] : '');
    });
  // A secret in a file that ships is a value after a name that says so. A
  // reference (`@NAME@`, `env.NAME`) and a file's path are not values.
  [FILE].concat(given).forEach(function (name) {
    const found = read(name).split('\n').filter(function (line) {
      const said = new RegExp('(secret|password|token|_key|private)"?\\s*' +
        '[:=]\\s*"?([^"\\s{,]+)', 'i').exec(line);
      return said && !/^(@|[&*]|env\.|\/gateway\/|https?:|\$)/.test(said[2]) &&
        !/^\s*#/.test(line);
    });
    t.check(found.length === 0, name + ' holds no secret',
            found.join('\n'));
  });
  jobs.forEach(function (name) {
    t.check(!/oauthGrantType[^\]]*refresh_token/.test(read(name)),
            name + ' lets its gateway hold no refresh token', '');
  });
  log.debug('Leaving checkConfiguration().');
}

function checkJobs(t) {
  log.debug('Entering checkJobs().');
  const rows = require('./protocol/MANIFEST.js').JOBS.filter(
    function (row) {
      return row.agentGateway;
    });
  t.equal(rows.map(function (row) {
    return row.agentGateway + '=' + row.file;
  }).sort().join(','), Object.keys(GATEWAYS).map(function (name) {
    return name + '=' + JOBS[name];
  }).concat(Object.keys(MORE).map(function (file) {
    return MORE[file] + '=' + file;
  })).sort().join(','), 'each gateway has its jobs, which name it');
  log.debug('Leaving checkJobs().');
}

function run(t) {
  log.debug('Entering run().');
  checkTheFile(t);
  checkOptIn(t);
  checkConfiguration(t);
  checkJobs(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gateways_compose',
  describe: 'the MCP gateways are pinned, opt-in, unprivileged and ' +
    'configured with verification on (#3028)',
  run: run
};
