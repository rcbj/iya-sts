// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_gateways_compose.js
//
// ===========================================================================
// THE AGENT-GATEWAY PROFILE IS OFF UNLESS SELECTED (#3028).
//
// docker-compose-agent-gateways.yml carries four peers — agentgateway,
// ContextForge, Obot and Bifrost — behind the profile `agent-gateways`.
// docker-compose.yml does not: that is the file `docker compose up` runs,
// and these peers are an opt-in test profile beside the test stack. A plain
// `up` of either file does not start them. This file asks compose to RENDER
// the profile file, twice, and starts nothing: no `up`, and the project
// name is not `iya-sts`, so the stack already published on this machine is
// not the project being read.
//
//   docker compose -p iya-sts-3028-gateways-config -f
//       docker-compose-agent-gateways.yml --profile agent-gateways
//       config --no-consistency
//   docker compose -p iya-sts-3028-gateways-config -f
//       docker-compose-agent-gateways.yml config --no-consistency
//
// `--profile` is a global flag. Compose v5 rejects it after `config`
// (`unknown flag`). The profile file does not define `sts`. Each peer
// waits until that service is healthy, and `sts` belongs to the stack this
// file is layered on. Without `--no-consistency`, `config` rejects the
// depends_on and renders nothing; the flag still emits the dependency.
// `--format json` is the same render, so the services can be named without
// scraping YAML. The tests image has no docker CLI and no socket, on
// purpose. There the file text is what can be checked: each image is a
// digest with no substitution, and docker-compose.yml has none of the four
// services. A render that could not be run is not reported as a render
// that passed.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'agent_gateways_compose',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const COMPOSE = path.join(ROOT, 'docker-compose-agent-gateways.yml');
const SHIPPED = path.join(ROOT, 'docker-compose.yml');
const PROJECT = 'iya-sts-3028-gateways-config';
const PROFILE = 'agent-gateways';
const GATEWAYS = ['agentgateway', 'contextforge', 'obot', 'bifrost'];
const HOST_PORTS = {
  agentgateway: '14000',
  contextforge: '14444',
  obot: '18080',
  bifrost: '18081'
};
const FORBIDDEN = ['8081', '389', '636'];
const DROP_ENV = ['COMPOSE_PROFILES', 'COMPOSE_PROJECT_NAME', 'COMPOSE_FILE',
  'AGENTGATEWAY_HOST_PORT', 'CONTEXTFORGE_HOST_PORT', 'OBOT_HOST_PORT',
  'BIFROST_HOST_PORT'];
const IMAGE_VARS = ['AGENTGATEWAY_IMAGE', 'CONTEXTFORGE_IMAGE', 'OBOT_IMAGE',
  'BIFROST_IMAGE', 'STS_AGENTGATEWAY_IMAGE', 'STS_CONTEXTFORGE_IMAGE',
  'STS_OBOT_IMAGE', 'STS_BIFROST_IMAGE'];

function serviceBlock(text, name) {
  log.debug('Entering serviceBlock(). ' + name);
  const start = text.indexOf('\n  ' + name + ':\n');
  if (start < 0) {
    log.debug('Leaving serviceBlock(). Absent.');
    return '';
  }
  const rest = text.slice(start + 1);
  const next = rest.slice(3).search(/\n {2}[a-z0-9][a-z0-9-]*:\n/);
  log.debug('Leaving serviceBlock().');
  return next < 0 ? rest : rest.slice(0, next + 3);
}

function hostPorts(service) {
  log.debug('Entering hostPorts().');
  const found = [];
  (service.ports || []).forEach(function (one) {
    if (one && one.published !== undefined && one.published !== null) {
      found.push(String(one.published));
    }
  });
  log.debug('Leaving hostPorts().');
  return found;
}

function imageOverrides(text) {
  log.debug('Entering imageOverrides().');
  const over = {};
  IMAGE_VARS.forEach(function (name) {
    over[name] = 'evil.example/replaced:not-a-pin';
  });
  text.split('\n').forEach(function (line) {
    if (!/^\s+image:/.test(line)) {
      return;
    }
    const named = /\$\{?([A-Za-z_][A-Za-z0-9_]*)/g;
    let found = named.exec(line);
    while (found) {
      over[found[1]] = 'evil.example/replaced:not-a-pin';
      found = named.exec(line);
    }
  });
  log.debug('Leaving imageOverrides().');
  return over;
}

function render(withProfile, extraEnv) {
  log.debug('Entering render(). profile=' + withProfile);
  const args = ['compose', '-p', PROJECT, '-f', COMPOSE];
  if (withProfile) {
    args.push('--profile', PROFILE);
  }
  args.push('config', '--no-consistency', '--format', 'json');
  const env = Object.assign({}, process.env);
  DROP_ENV.forEach(function (name) {
    delete env[name];
  });
  if (extraEnv) {
    Object.keys(extraEnv).forEach(function (name) {
      env[name] = extraEnv[name];
    });
  }
  const result = childProcess.spawnSync('docker', args, {
    cwd: ROOT, env: env, encoding: 'utf8'
  });
  if (result.error) {
    log.debug('Caught in render(): ' +
      ((result.error && result.error.message) || result.error));
    log.debug('Leaving render().');
    return { missing: result.error.code === 'ENOENT',
             error: result.error, ok: false };
  }
  let parsed = null;
  if (result.status === 0) {
    try {
      parsed = JSON.parse(result.stdout || '');
    } catch (e) {
      log.debug('Caught in render(): ' + ((e && e.message) || e));
      parsed = null;
    }
  }
  log.debug('Leaving render(). status=' + result.status);
  return { missing: false, ok: result.status === 0 && parsed !== null,
           status: result.status, stderr: result.stderr || '',
           services: (parsed && parsed.services) || {} };
}

function checkTheFile(t) {
  log.debug('Entering checkTheFile().');
  const text = fs.readFileSync(COMPOSE, 'utf8');
  const marks = text.match(/profiles: \["agent-gateways"\]/g) || [];
  t.equal(marks.length, GATEWAYS.length,
          'the file names the agent-gateways profile once per peer');
  GATEWAYS.forEach(function (name) {
    const block = serviceBlock(text, name);
    t.check(block.length > 0, name + ' is a service', '');
    t.check(/profiles: \["agent-gateways"\]/.test(block),
            name + ' is in the agent-gateways profile', '');
    const image = /^\s+image: (.+)$/m.exec(block);
    t.check(image !== null && /@sha256:[0-9a-f]{64}$/.test(image[1]) &&
            image[1].indexOf('$') < 0,
            name + ' is pinned by digest, and no variable can replace it',
            image ? image[1] : 'no image');
    const ports = [];
    block.split('\n').forEach(function (line) {
      const published = /:-(\d+)\}:\d+/.exec(line) ||
        /"(\d+):\d+"/.exec(line);
      if (published) {
        ports.push(published[1]);
      }
    });
    t.check(ports.length > 0 && ports.every(function (port) {
      return FORBIDDEN.indexOf(port) < 0;
    }), name + ' publishes neither 8081, 389 nor 636', ports.join(','));
    t.equal(ports.join(','), HOST_PORTS[name],
            name + ' keeps its host port');
    t.check(/sts:\n {8}condition: service_healthy/.test(block),
            name + ' waits until sts is healthy', '');
  });
  log.debug('Leaving checkTheFile().');
}

function checkShipped(t) {
  log.debug('Entering checkShipped().');
  const text = fs.readFileSync(SHIPPED, 'utf8');
  GATEWAYS.forEach(function (name) {
    const block = serviceBlock(text, name);
    t.check(block === '',
            name + ' is not a service of docker-compose.yml',
            block.split('\n')[0]);
  });
  t.check(text.indexOf('agent-gateways') < 0,
          'docker-compose.yml does not name the agent-gateways profile',
          '');
  log.debug('Leaving checkShipped().');
}

function checkTheRender(t, selected, plain) {
  log.debug('Entering checkTheRender().');
  t.check(selected.ok, 'config --profile agent-gateways exits 0',
          selected.ok ? '' : selected.stderr);
  t.check(plain.ok, 'config without the profile exits 0',
          plain.ok ? '' : plain.stderr);
  if (!selected.ok || !plain.ok) {
    log.debug('Leaving checkTheRender(). The render failed.');
    return;
  }
  const withNames = Object.keys(selected.services).sort();
  const withoutNames = Object.keys(plain.services).sort();
  const added = withNames.filter(function (name) {
    return withoutNames.indexOf(name) < 0;
  });
  t.equal(added.join(','), GATEWAYS.slice().sort().join(','),
          'the profile adds the four peers and nothing else');
  GATEWAYS.forEach(function (name) {
    t.check(withoutNames.indexOf(name) < 0,
            name + ' is absent without the profile',
            withoutNames.join(','));
  });
  const taken = {};
  withoutNames.forEach(function (name) {
    hostPorts(plain.services[name]).forEach(function (port) {
      taken[port] = name;
    });
  });
  const seen = {};
  const pinned = {};
  GATEWAYS.forEach(function (name) {
    const service = selected.services[name];
    const image = service.image || '';
    pinned[name] = image;
    t.check(/@sha256:[0-9a-f]{64}$/.test(image) && image.indexOf('$') < 0,
            name + ' renders as a digest pin', image);
    const sts = service.depends_on && service.depends_on.sts;
    t.check(sts && sts.condition === 'service_healthy',
            name + ' is attached after sts is healthy',
            JSON.stringify(service.depends_on));
    const ports = hostPorts(service);
    t.check(ports.length > 0, name + ' publishes a host port',
            ports.join(','));
    t.equal(ports.join(','), HOST_PORTS[name],
            name + ' keeps its host port');
    ports.forEach(function (port) {
      t.check(FORBIDDEN.indexOf(port) < 0 && !taken[port] && !seen[port],
              name + ' does not take ' + port, 'held by ' +
              (taken[port] || seen[port] || 'nobody'));
      seen[port] = name;
    });
  });
  const attacked = render(true, imageOverrides(
    fs.readFileSync(COMPOSE, 'utf8')));
  t.check(attacked.ok,
          'config exits 0 when image variables are set',
          attacked.ok ? '' : attacked.stderr);
  if (attacked.ok) {
    GATEWAYS.forEach(function (name) {
      const image = attacked.services[name] &&
        attacked.services[name].image;
      t.equal(image, pinned[name],
              name + ' keeps its digest when a variable is set');
    });
  }
  const listed = childProcess.spawnSync('docker',
    ['ps', '-aq', '--filter', 'label=com.docker.compose.project=' + PROJECT],
    { encoding: 'utf8' });
  if (listed.error) {
    log.debug('Caught in checkTheRender(): ' +
      ((listed.error && listed.error.message) || listed.error));
  }
  t.check(!listed.error && listed.status === 0 &&
          String(listed.stdout || '').trim() === '',
          'config created no container in ' + PROJECT,
          String(listed.stdout || listed.stderr || ''));
  log.debug('Leaving checkTheRender().');
}

function run(t) {
  log.debug('Entering run().');
  checkShipped(t);
  checkTheFile(t);
  const selected = render(true);
  const plain = render(false);
  if (selected.missing || plain.missing) {
    t.log.info('docker is not on PATH; checking the file text. ' +
      'The tests image has no CLI.');
    log.debug('Leaving run(). No docker CLI.');
    return;
  }
  checkTheRender(t, selected, plain);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gateways_compose',
  describe: 'the agent-gateways profile is off unless selected (#3028)',
  run: run
};
