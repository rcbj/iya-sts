// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: maven_deps_image.js
//
// ===========================================================================
// THE MAVEN DRIVERS' DEPS IMAGE: ITS TAG, AND EVERY FILE THAT HAS TO AGREE
// ABOUT IT (#2264 on develop, 2026-11-30; on 1.1.x since 2026-12-17).
//
// tests/Dockerfile's two Java driver stages build with `mvn -o` from
// ghcr.io/rcbj/iya-sts/mirror/maven-deps:<hash>, whose tag
// tests/tools/maven-deps.sh computes. ON 1.1.x THE IMAGE IS DEVELOP'S:
// develop's .github/workflows/maven-deps.yml published it, over develop's
// three drivers, and 1.1.x's script holds develop's two WSS4J input lines as
// values so that its hash is that image's (the script's header argues it).
// EVERY WAY THIS GOES WRONG FAILS OPEN: a tag computed over
// the wrong inputs names an image that is never there (or, worse, an OLD
// image that lacks a new dependency, and `mvn -o` fails on a build nobody
// changed); a build.sh calling mvn itself again goes to Central with no
// backoff; a stage without the mount builds online forever; a workflow
// whose paths miss an input never publishes the new image (on develop). Each
// of those is
// green until Central rate-limits the next run, which is the failure #2264
// was opened for. So this asserts:
//
//  1. the hash the script prints is the sha256 of its `inputs`, and those
//     inputs are recomputed here from the files: the layout line, the Maven
//     image of tests/Dockerfile's two stages, the dependency plugin's
//     version in maven-resolve.sh, and each driver's pom.xml and
//     jars.sha256, followed by develop's two WSS4J lines as the script holds
//     them; and while nothing of those has changed here, the hash IS
//     develop's published image's (DEVELOP_TAG). A change to a driver
//     fails that one check on purpose: the build then goes online, and
//     whoever made it should know (the script's header says what next);
//  2. the two Maven stages name one Maven image;
//  3. every pom pins maven-dependency-plugin at maven-resolve.sh's version;
//  4. each build.sh resolves through maven-resolve.sh and calls mvn nowhere;
//     no build.sh downloads anything itself;
//     each Maven stage copies maven-resolve.sh beside it and mounts the
//     selected stage at /maven-deps, read-write; the arg defaults to an
//     EMPTY stage; and the selected stage is the arg;
//  5. the name the script selects is the compose context's, and the tests
//     build passes the arg with the empty stage as its default;
//  6. nothing on 1.1.x builds or publishes an image: no `build` or
//     `publish` in the script and no deps Dockerfile, because an image
//     built here would be filed under a hash claiming WSS4J inputs it never
//     resolved;
//  7. in a copy of the tree, a changed pom changes the hash, and two Maven
//     stages naming different images make the script refuse.
//
// WHY IN PROCESS, which tests/CLAUDE.md asks first: every claim is about
// FILES in this repository (image_mirror_coverage.js's shape) and one shell
// script run over them; no service is involved.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'maven_deps_image',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const DRIVERS = ['jscep-driver', 'keycloak-uma-driver'];
const STAGES = ['enroll-java', 'uma-java'];
const SCRIPT = 'tests/tools/maven-deps.sh';
const RESOLVE = 'tests/tools/maven-resolve.sh';
// develop's tests/tools/maven-deps/Dockerfile; never on 1.1.x (check 6).
const DEPS_DOCKERFILE = 'tests/tools/maven-deps/Dockerfile';
// The tag of the image develop published from 306ed0d6a's three drivers,
// which 1.1.x reads (check 1).
const DEVELOP_TAG =
  'e18a0d91e8f25ae9014e5009a4f1ed9bbcc5af742f5022976dc6d535a760ee26';

function read(rel, root) {
  log.debug("Entering read(). " + rel);
  const file = path.join(root || ROOT, rel);
  if (!fs.existsSync(file)) {
    log.debug("Leaving read(). Missing.");
    throw new Error(rel + ' is not here. This check must fail rather than ' +
                    'pass vacuously; if the file moved, move it here too ' +
                    '(and in .dockerignore, for the tests image).');
  }
  log.debug("Leaving read().");
  return fs.readFileSync(file, 'utf8');
}

function sha256(text) {
  log.debug("Entering sha256().");
  log.debug("Leaving sha256().");
  return crypto.createHash('sha256').update(text).digest('hex');
}

function script(args, root) {
  log.debug("Entering script(). " + args.join(' '));
  const out = childProcess.execFileSync('bash',
    [path.join(root || ROOT, SCRIPT)].concat(args),
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      env: Object.assign({}, process.env,
        { IMAGE_MIRROR: 'ghcr.io/rcbj/iya-sts/mirror' }) });
  log.debug("Leaving script().");
  return out;
}

// The FROM of each named stage of tests/Dockerfile.
function stageImages(dockerfile) {
  log.debug("Entering stageImages().");
  const out = {};
  dockerfile.split('\n').forEach(function (line) {
    const m = /^FROM\s+(?:--\S+\s+)*(\S+)\s+AS\s+(\S+)\s*$/i.exec(line);
    if (m) {
      out[m[2]] = m[1];
    }
  });
  log.debug("Leaving stageImages().");
  return out;
}

// The lines of a stage, from its FROM to the next.
function stageBody(dockerfile, stage) {
  log.debug("Entering stageBody(). " + stage);
  const lines = dockerfile.split('\n');
  const start = lines.findIndex(function (line) {
    return new RegExp('^FROM\\s.*\\sAS\\s+' + stage + '\\s*$', 'i').test(line);
  });
  if (start < 0) {
    log.debug("Leaving stageBody(). None.");
    return '';
  }
  let end = start + 1;
  while (end < lines.length && !/^FROM\s/i.test(lines[end])) {
    end++;
  }
  log.debug("Leaving stageBody().");
  return lines.slice(start, end).join('\n');
}

function pluginVersion(resolve) {
  log.debug("Entering pluginVersion().");
  const m = /^DEPENDENCY_PLUGIN_VERSION=(\S+)$/m.exec(resolve);
  log.debug("Leaving pluginVersion().");
  return m ? m[1] : null;
}

// Copies what the script reads into a scratch tree, for check 7.
function scratchTree() {
  log.debug("Entering scratchTree().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'maven-deps-'));
  const files = [SCRIPT, RESOLVE, 'tests/Dockerfile'];
  DRIVERS.forEach(function (d) {
    files.push('tests/tools/' + d + '/pom.xml');
    files.push('tests/tools/' + d + '/jars.sha256');
  });
  files.forEach(function (rel) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.copyFileSync(path.join(ROOT, rel), path.join(dir, rel));
  });
  log.debug("Leaving scratchTree().");
  return dir;
}

function run(t) {
  log.debug("Entering run().");
  const dockerfile = read('tests/Dockerfile');
  const resolve = read(RESOLVE);
  const scriptText = read(SCRIPT);
  const version = pluginVersion(resolve);

  // 2. one Maven image.
  const images = stageImages(dockerfile);
  const mavens = STAGES.map(function (s) {
    return images[s];
  });
  const maven = mavens[0];
  t.check(!!maven && /^maven:/.test(maven) && mavens.every(function (m) {
    return m === maven;
  }), 'tests/Dockerfile\'s two Maven stages name one Maven image',
  mavens.join(', '));

  // 1. the hash and its inputs.
  const layout = (/^LAYOUT=(\d+)$/m.exec(scriptText) || [])[1];
  const expected = ['iya-sts maven-deps layout ' + layout,
    'maven-image ' + maven, 'dependency-plugin ' + version];
  DRIVERS.forEach(function (d) {
    ['pom.xml', 'jars.sha256'].forEach(function (f) {
      const rel = 'tests/tools/' + d + '/' + f;
      expected.push(sha256(read(rel)) + '  ' + rel);
    });
  });
  // develop's third driver, as the values the script holds.
  const wss4j = (/^WSS4J_INPUTS="([^"]+)"$/m.exec(scriptText) || [])[1] || '';
  const wss4jLines = wss4j.split('\n');
  t.check(wss4jLines.length === 2 &&
          /^[0-9a-f]{64}  tests\/tools\/wss4j-driver\/pom\.xml$/
            .test(wss4jLines[0]) &&
          /^[0-9a-f]{64}  tests\/tools\/wss4j-driver\/jars\.sha256$/
            .test(wss4jLines[1]),
          'the script holds develop\'s two WSS4J input lines as values',
          wss4j);
  wss4jLines.forEach(function (line) {
    expected.push(line);
  });
  const inputs = script(['inputs']).replace(/\n$/, '');
  t.check(!!layout && !!version && inputs === expected.join('\n'),
          'maven-deps.sh hashes the poms, the pins, the plugin version and ' +
          'the Maven image', inputs);
  const tag = script(['hash']).trim();
  t.check(/^[0-9a-f]{64}$/.test(tag) &&
          tag === sha256(expected.join('\n') + '\n'),
          'the tag is the sha256 of those inputs, recomputed here', tag);
  t.check(script(['ref']).trim() ===
          'ghcr.io/rcbj/iya-sts/mirror/maven-deps:' + tag,
          'the image is maven-deps:<hash> under the mirror prefix', tag);
  t.check(tag === DEVELOP_TAG,
          'the tag is the image develop published, so the Maven stages ' +
          'build offline (a changed driver, plugin or Maven image here ' +
          'names no image: see tests/tools/maven-deps.sh)', tag);

  // 3. every pom pins the plugin at that version.
  const poms = DRIVERS.filter(function (d) {
    const pom = read('tests/tools/' + d + '/pom.xml');
    return !new RegExp('<artifactId>maven-dependency-plugin</artifactId>' +
                       '\\s*<version>' + String(version).replace(/\./g, '\\.') +
                       '</version>').test(pom);
  });
  t.check(!!version && poms.length === 0,
          'every driver pom pins maven-dependency-plugin at ' + version,
          'off: ' + poms.join(', '));

  // 4. the builds and the stages.
  const direct = DRIVERS.filter(function (d) {
    const sh = read('tests/tools/' + d + '/build.sh').split('\n')
      .filter(function (line) {
        return !/^\s*#/.test(line);
      }).join('\n');
    return /\bmvn\b/.test(sh) ||
           sh.indexOf('"$(dirname "$0")/../maven-resolve.sh" ' +
                      '"${SRC}/pom.xml" "${OUT}/lib"') < 0;
  });
  t.check(direct.length === 0,
          'each build.sh resolves through maven-resolve.sh and calls mvn ' +
          'nowhere', 'off: ' + direct.join(', '));
  const fetching = DRIVERS.filter(function (d) {
    return /^[^#\n]*\b(curl|wget)\b/m
      .test(read('tests/tools/' + d + '/build.sh'));
  });
  t.check(fetching.length === 0,
          'no build.sh downloads anything itself: a licence text its jars ' +
          'lack is in its licenses/', 'off: ' + fetching.join(', '));
  const unmounted = STAGES.filter(function (s) {
    const body = stageBody(dockerfile, s);
    return body.indexOf('COPY tests/tools/maven-resolve.sh ' +
                        '/usr/src/maven-resolve.sh') < 0 ||
           !/RUN --mount=type=bind,from=maven-m2,target=\/maven-deps,rw /
             .test(body);
  });
  t.check(unmounted.length === 0,
          'each Maven stage carries maven-resolve.sh and mounts the ' +
          'selected stage at /maven-deps', 'off: ' + unmounted.join(', '));
  t.check(/^ARG STS_MAVEN_DEPS=maven-deps-none$/m.test(dockerfile) &&
          /^FROM scratch AS maven-deps-none$/m.test(dockerfile) &&
          stageBody(dockerfile, 'maven-deps-none').split('\n').length === 1 &&
          /^FROM \$\{STS_MAVEN_DEPS\} AS maven-m2$/m.test(dockerfile),
          'the arg defaults to an EMPTY stage and selects the mounted one',
          'ARG/FROM lines in tests/Dockerfile');
  t.check(resolve.indexOf('"${DEPS}/m2"') >= 0 &&
          /resolveOnce "\$\{DEPS\}\/m2" -o/.test(resolve) &&
          /DEPS="\$\{MAVEN_DEPS_DIR:-\/maven-deps\}"/.test(resolve),
          'maven-resolve.sh goes offline (-o) when /maven-deps/m2 is there',
          RESOLVE);

  // 5. the name, the compose context and the compose arg.
  const name = (/^CONTEXT_NAME="([^"]+)"$/m.exec(scriptText) || [])[1];
  const compose = read('docker-compose-run-tests.yml');
  t.check(name === 'maven-deps' &&
          new RegExp('^  ' + name + ': docker-image://\\$\\{IMAGE_MIRROR:-' +
                     'ghcr\\.io/rcbj/iya-sts/mirror\\}/maven-deps:' +
                     '\\$\\{STS_MAVEN_DEPS_TAG:-absent\\}$', 'm').test(compose),
          'the compose context is named what the script selects, at the ' +
          'tag it computes', String(name));
  t.check(/^\s+STS_MAVEN_DEPS: \$\{STS_MAVEN_DEPS:-maven-deps-none\}$/m
            .test(compose),
          'the tests build passes STS_MAVEN_DEPS, the empty stage by default',
          'docker-compose-run-tests.yml');
  t.check(/^\s+mavenDepsEnv$/m.test(read('run-tests.sh')) &&
          /^\s+mavenDepsEnv$/m.test(read('run-coverage.sh')) &&
          /maven-deps\.sh build-flags/.test(read('docker-npm-test.sh')) &&
          /^\s+tests\/tools\/maven-deps\.sh build-flags; fi\) \\$/m
            .test(read('tests/tools/oasdiff-gate.sh')),
          'every launcher that builds the tests image asks the script',
          'run-tests.sh, run-coverage.sh, docker-npm-test.sh, ' +
          'tests/tools/oasdiff-gate.sh');

  // 6. nothing here builds or publishes an image.
  t.check(!fs.existsSync(path.join(ROOT, DEPS_DOCKERFILE)) &&
          !/^\s+(build|publish)\)$/m.test(scriptText) &&
          !/^(build|publish)\(\)$/m.test(scriptText),
          'nothing on 1.1.x builds or publishes a deps image',
          DEPS_DOCKERFILE + ', ' + SCRIPT);

  // 7. in a copy: a changed pom moves the tag; two Maven images refuse.
  const dir = scratchTree();
  try {
    t.check(script(['hash'], dir).trim() === tag,
            'a copy of the inputs hashes to the same tag', dir);
    const pom = path.join(dir, 'tests/tools/jscep-driver/pom.xml');
    fs.appendFileSync(pom, '<!-- changed -->\n');
    t.check(script(['hash'], dir).trim() !== tag,
            'a changed pom changes the tag', dir);
    const df = path.join(dir, 'tests/Dockerfile');
    fs.writeFileSync(df, fs.readFileSync(df, 'utf8').replace(
      /^FROM maven:\S+ AS uma-java$/m, 'FROM maven:0-other AS uma-java'));
    let refused = false;
    try {
      script(['hash'], dir);
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      refused = true;
    }
    t.check(refused, 'two Maven images in tests/Dockerfile make the script ' +
            'refuse', dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'maven_deps_image',
  describe: 'the Maven drivers\' deps image: the tag maven-deps.sh computes, ' +
            'develop\'s published image, and tests/Dockerfile, the ' +
            'launchers and compose agreeing with it (#2264, on 1.1.x)',
  run: run
};
