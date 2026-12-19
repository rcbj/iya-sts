// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: npm_images.js
//
// ===========================================================================
// THE npm STAGES' IMAGES: THEIR TAGS, AND EVERY FILE THAT HAS TO AGREE ABOUT
// THEM (#2854, 2026-12-17).
//
// Every `npm ci` and `npm install` a Dockerfile the test stack builds runs
// against the registry is in a `-npm` stage that .github/npm-images.txt
// lists, and what needs its result takes it from the stage an
// `STS_NPM_<NAME>` ARG selects: that stage in-line by default, or
// ghcr.io/rcbj/iya-sts/mirror/npm/<name>:<hash> when a launcher has seen
// it. tests/tools/dependency-images.sh (`npm`) computes the tag and
// .github/workflows/dependency-images.yml publishes under it. apt_images.js
// argues why every way this goes wrong fails OPEN; the npm stages add two
// ways of their own — a tag that does not move when a lockfile does (an
// OLD tree under a new lockfile), and one that moves at every edit (an
// image that is never there). So this asserts:
//
//  1. every listed stage is in its Dockerfile once, is called `<x>-npm`, is
//     the default of its `STS_NPM_<NAME>` ARG (declared before the first
//     FROM), is selected by some `FROM ${STS_NPM_<NAME>}`, and is FROM a
//     mirrored base or from a stage its row names;
//  2. each install in it is retried — four attempts a minute apart — and
//     it copies from the build context exactly what its row names, by
//     name rather than by a glob;
//  3. no `npm ci` or `npm install` in a Dockerfile the stack builds is
//     outside a listed stage;
//  4. the compose file carries each `npm-<name>` context under the mirror
//     prefix at its tag variable, and passes each arg with its stage as the
//     default to the build of its Dockerfile; and `sts-sdk`'s SDK list is
//     the one compose builds the service with, which the Dockerfile checks;
//  5. `inputs` is the layout, the name, the Dockerfile, the platform, each
//     stage's base digest and text, the named files' and directories'
//     sha256, and the build argument, recomputed here; `hash` is its
//     sha256; `ref` is under <mirror>/npm/;
//  6. in a copy of the tree, a changed lockfile moves the tag, a changed
//     comment or a changed source file does not, and a stage that copies a
//     file its row does not name makes the script refuse;
//  7. every lockfile's packages with an install script, in a stage that
//     runs them, are the ones the Dockerfiles argue build nothing — a stage
//     on another base than the one that loads its result must compile
//     nothing;
//  8. the launchers ask the script for every kind, and the workflow
//     publishes the npm images after the apt ones on a push touching any
//     input, and by hand, never on a pull request.
//
// WHY IN PROCESS, which tests/CLAUDE.md asks first: every claim is about
// FILES in this repository and one shell script run over them, with the
// one registry lookup replaced by a fixed value — apt_images.js's shape,
// on its helpers.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const bunyan = require('bunyan');
const apt = require('./apt_images.js').helpers;

const log = bunyan.createLogger({ name: 'npm_images',
  level: process.env.STS_LOG_LEVEL || 'info' });

const MANIFEST = '.github/npm-images.txt';
// The Dockerfiles the stack builds that compose does not: the
// schema-validation mode's, built by tests/schema-validation/run.sh.
const OTHER_DOCKERFILES = ['tests/schema-validation/Dockerfile'];
// The install scripts each lockfile's shipped packages carry, in the stages
// that run them (every other install passes --ignore-scripts), and where
// the argument that each builds nothing on a base it is not loaded on — or
// is built on the base that loads it — is written.
const INSTALL_SCRIPTS = {
  // tests/Dockerfile's `runner-npm`: `npm ci --omit=dev`, scripts on; and
  // on this line the service Dockerfile's shipped tree in `modules-npm`
  // too, on the slim node image `dependencies` installed it on before.
  'package-lock.json': ['dtrace-provider', 'protobufjs'],
  // `npm ci --prefix ./tests`, in both Dockerfiles.
  'tests/package-lock.json': ['@scarf/scarf', 'esbuild'],
  // `--omit=optional` keeps dtrace-provider out of both.
  'tests/peer/package-lock.json': ['dtrace-provider'],
  // `kerberos` is compiled in `build-npm`, on `build-apt`, as it always was.
  'companion/package-lock.json': ['dtrace-provider', 'kerberos']
};
const INSTALL = /\bnpm (ci|install|i)\b(?![^&;]*--package-lock-only)/;

function argName(name) {
  log.debug("Entering argName().");
  log.debug("Leaving argName().");
  return 'STS_NPM_' + name.toUpperCase().replace(/-/g, '_');
}

function script(args, root) {
  log.debug("Entering script(). " + args.join(' '));
  const out = apt.scriptOf('npm', args, root);
  log.debug("Leaving script().");
  return out;
}

// A directory's files as the script hashes them: `.git`, `.github` and
// `node_modules` pruned (a submodule's `.git` is a FILE, pruned all the
// same), `.gitignore` skipped, sorted by path byte order.
function dirFiles(rel, root) {
  log.debug("Entering dirFiles(). " + rel);
  const out = [];
  const walk = function (dir) {
    fs.readdirSync(path.join(root || apt.ROOT, dir), { withFileTypes: true })
      .forEach(function (entry) {
        const child = dir + '/' + entry.name;
        if (['.git', '.github', 'node_modules'].indexOf(entry.name) >= 0) {
          return;
        }
        if (entry.isDirectory()) {
          walk(child);
        } else if (entry.isFile() && entry.name !== '.gitignore') {
          out.push(child);
        }
      });
  };
  walk(rel);
  out.sort(function (a, b) {
    return Buffer.compare(Buffer.from(a), Buffer.from(b));
  });
  log.debug("Leaving dirFiles(). " + out.length);
  return out;
}

// What a stage copies from the build context, relative to the root.
function contextSources(stage, context) {
  log.debug("Entering contextSources().");
  const out = [];
  apt.instructions(stage).forEach(function (i) {
    if (!/^(COPY|ADD)\s/i.test(i) || /--from=/.test(i)) {
      return;
    }
    const words = i.split(/\s+/).slice(1).filter(function (w) {
      return !/^--/.test(w);
    });
    words.slice(0, -1).forEach(function (src) {
      const p = src.replace(/^\.\//, '').replace(/\/$/, '');
      out.push(context === '.' ? p : context + '/' + p);
    });
  });
  log.debug("Leaving contextSources(). " + out.length);
  return out;
}

// Copies what the script reads into a scratch tree, for check 6.
function scratchTree(entries) {
  log.debug("Entering scratchTree().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-images-'));
  const files = [apt.SCRIPT, MANIFEST, apt.MIRROR_LIST];
  entries.forEach(function (e) {
    files.push(e.dockerfile);
    e.deps.forEach(function (d) {
      if (d.kind === 'file') {
        files.push(d.value);
      } else if (d.kind === 'dir') {
        Array.prototype.push.apply(files, dirFiles(d.value));
      }
    });
  });
  Array.from(new Set(files)).forEach(function (rel) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.copyFileSync(path.join(apt.ROOT, rel), path.join(dir, rel));
  });
  log.debug("Leaving scratchTree().");
  return dir;
}

function checkStages(t, entries, list) {
  log.debug("Entering checkStages().");
  const parsed = {};
  const bad = [];
  const unretried = [];
  const copying = [];
  entries.forEach(function (e) {
    if (!parsed[e.dockerfile]) {
      parsed[e.dockerfile] = apt.stages(apt.read(e.dockerfile));
    }
    const df = parsed[e.dockerfile];
    const arg = argName(e.name);
    const named = df.list.filter(function (s) {
      return s.name === e.stage;
    });
    const declared = df.head.some(function (line) {
      return line.trim() === 'ARG ' + arg + '=' + e.stage;
    });
    const used = df.list.some(function (s) {
      return s.from === '${' + arg + '}';
    });
    const depStages = e.deps.filter(function (d) {
      return d.kind === 'stage';
    }).map(function (d) {
      return d.value;
    });
    // FROM a mirrored base, or FROM the ARG selecting a stage the row
    // names (companion-build is built on its apt stage).
    const from = named.length ? named[0].from : '';
    const fromArg = /^\$\{(STS_[A-Z_]+)\}$/.exec(from);
    const fromStage = fromArg ? (df.head.map(function (line) {
      const m = /^ARG\s+(\S+)=(\S+)\s*$/.exec(line.trim());
      return m && m[1] === fromArg[1] ? m[2] : null;
    }).filter(Boolean)[0] || '') : '';
    const based = list.has(from) || depStages.indexOf(fromStage) >= 0;
    if (e.fields !== 5 || named.length !== 1 || !/-npm$/.test(e.stage) ||
        !declared || !used || !based) {
      bad.push(e.name);
      return;
    }
    // 2. retried, and copies exactly what the row names.
    const stage = named[0];
    const runs = apt.instructions(stage).filter(function (i) {
      return /^RUN\s/.test(i) && (INSTALL.test(i) || /fetch-/.test(i));
    });
    if (!runs.length || runs.some(function (i) {
      return !/for i in 1 2 3 4; do/.test(i) || !/&& break;/.test(i) ||
        !/if \[ "\$i" = 4 \]; then exit 1; fi; sleep 60; done/.test(i);
    })) {
      unretried.push(e.name);
    }
    const listed = e.deps.filter(function (d) {
      return d.kind === 'file' || d.kind === 'dir';
    }).map(function (d) {
      return d.value;
    }).sort();
    const sources = contextSources(stage, e.context);
    if (sources.some(function (src) {
      return /[*?[]/.test(src);
    }) || JSON.stringify(Array.from(new Set(sources)).sort()) !==
        JSON.stringify(listed)) {
      copying.push(e.name + ': copies ' + sources.join(' ') +
                   ', names ' + listed.join(' '));
    }
  });
  t.check(entries.length >= 7 && bad.length === 0,
          'every listed stage is in its Dockerfile once, is <x>-npm FROM a ' +
          'mirrored base or a stage its row names, is its ARG\'s default, ' +
          'and is selected by a FROM',
          entries.length + ' image(s); off: ' + bad.join(', '));
  t.check(unretried.length === 0,
          'every install in an -npm stage is tried four times a minute apart',
          'off: ' + unretried.join(', '));
  t.check(copying.length === 0,
          'an -npm stage copies from the context exactly the files and ' +
          'directories its row names, each by name',
          copying.join('; '));
  log.debug("Leaving checkStages().");
}

function checkCoverage(t, entries, compose) {
  log.debug("Entering checkCoverage().");
  const built = apt.composeDockerfiles(compose);
  const listed = {};
  entries.forEach(function (e) {
    (listed[e.dockerfile] = listed[e.dockerfile] || []).push(e.stage);
  });
  const outside = [];
  built.concat(OTHER_DOCKERFILES).forEach(function (rel) {
    apt.stages(apt.read(rel)).list.forEach(function (s) {
      const installs = apt.instructions(s).filter(function (i) {
        return /^RUN\s/.test(i) && INSTALL.test(i);
      });
      if (installs.length && (listed[rel] || []).indexOf(s.name) < 0) {
        outside.push(rel + ' ' + s.name);
      }
    });
  });
  t.check(built.length > 8 && outside.length === 0,
          'no npm install in a Dockerfile the stack builds is outside a ' +
          'listed stage', (built.length + OTHER_DOCKERFILES.length) +
          ' Dockerfile(s); outside: ' + outside.join(', '));

  // 4. the contexts and the args.
  const missing = [];
  entries.forEach(function (e) {
    const arg = argName(e.name);
    const ctx = '  npm-' + e.name + ': docker-image://${IMAGE_MIRROR:-' +
      'ghcr.io/rcbj/iya-sts/mirror}/npm/' + e.name + ':${' + arg +
      '_TAG:-absent}\n';
    if (compose.indexOf(ctx) < 0) {
      missing.push('context npm-' + e.name);
    }
    if (built.indexOf(e.dockerfile) < 0) {
      return;
    }
    const re = new RegExp('^\\s+' + arg + ': \\$\\{' + arg + ':-' +
                          e.stage + '\\}$', 'm');
    if (!re.test(compose)) {
      missing.push('arg ' + arg);
    }
  });
  t.check(missing.length === 0,
          'the compose file carries every npm-<name> context at its tag ' +
          'variable, and passes every arg with its stage as the default',
          'missing: ' + missing.join(', '));

  const sdk = entries.filter(function (e) {
    return e.name === 'sts-sdk';
  })[0];
  const sdkArg = sdk ? sdk.deps.filter(function (d) {
    return d.kind === 'arg';
  }).map(function (d) {
    return d.value;
  }) : [];
  const composeSdks = (/^\s+STS_CLOUD_SDKS: "([^"]*)"$/m.exec(compose) ||
                       [])[1];
  const dockerfile = apt.read('Dockerfile');
  t.check(sdkArg.length === 1 &&
          sdkArg[0] === 'STS_CLOUD_SDKS=' + composeSdks &&
          /echo \$\{STS_CLOUD_SDKS\} > \/sdk-selection\.txt/
            .test(dockerfile) &&
          /if \[ "\$\(cat \/tmp\/sdk-selection\.txt\)" != "\$\(echo \$\{STS_CLOUD_SDKS\}\)" \]/
            .test(dockerfile),
          'sts-sdk is built for the SDK list compose builds the service ' +
          'with, and the Dockerfile stops a build that takes it for another',
          sdkArg.join(' ') + ' / compose ' + composeSdks);
  log.debug("Leaving checkCoverage().");
}

function checkHashes(t, entries) {
  log.debug("Entering checkHashes().");
  const layout = (/^LAYOUT=(\d+)$/m.exec(apt.read(apt.SCRIPT)) || [])[1];
  const list = apt.mirrored();
  const off = [];
  entries.forEach(function (e) {
    const df = apt.stages(apt.read(e.dockerfile)).list;
    const expected = ['iya-sts npm-image layout ' + layout,
      'name ' + e.name, 'dockerfile ' + e.dockerfile,
      'platform linux/amd64'];
    [{ kind: 'stage', value: e.stage }].concat(e.deps).forEach(function (d) {
      if (d.kind === 'file') {
        expected.push(apt.sha256(apt.read(d.value)) + '  ' + d.value);
        return;
      }
      if (d.kind === 'dir') {
        expected.push('--- dir ' + d.value);
        dirFiles(d.value).forEach(function (f) {
          expected.push(apt.sha256(fs.readFileSync(path.join(apt.ROOT, f))) +
                        '  ' + f);
        });
        return;
      }
      if (d.kind === 'arg') {
        expected.push('arg ' + d.value);
        return;
      }
      const s = df.filter(function (x) {
        return x.name === d.value;
      })[0];
      if (!s) {
        expected.push('missing stage ' + d.value);
        return;
      }
      if (list.has(s.from)) {
        expected.push('base ' + d.value + ' ' + s.from + ' ' + apt.DIGEST);
      }
      expected.push('--- stage ' + d.value);
      expected.push(apt.stageText(s));
    });
    const inputs = script(['inputs', e.name]).replace(/\n$/, '');
    const tag = script(['hash', e.name]).trim();
    const ref = script(['ref', e.name]).trim();
    if (inputs !== expected.join('\n') ||
        tag !== apt.sha256(expected.join('\n') + '\n') ||
        ref !== 'ghcr.io/rcbj/iya-sts/mirror/npm/' + e.name + ':' + tag) {
      off.push(e.name);
    }
  });
  t.check(!!layout && off.length === 0,
          'dependency-images.sh hashes each npm stage\'s text, its base ' +
          'digest, the files and directories it copies and its build ' +
          'argument, and the tag and ref follow', 'off: ' + off.join(', '));
  log.debug("Leaving checkHashes().");
}

function checkScratch(t, entries) {
  log.debug("Entering checkScratch().");
  const dir = scratchTree(entries);
  const hash = function () {
    return script(['hash', 'tests-peer'], dir).trim();
  };
  try {
    const tag = hash();
    t.check(tag === script(['hash', 'tests-peer']).trim(),
            'a copy of the inputs hashes to the same tag', dir);
    const df = path.join(dir, 'tests/peer/Dockerfile');
    const original = fs.readFileSync(df, 'utf8');
    fs.writeFileSync(df, original.replace(
      /^FROM node:24\.22\.1-bookworm-slim AS peer-npm$/m,
      '# a new comment\nFROM node:24.22.1-bookworm-slim AS peer-npm'));
    t.check(hash() === tag, 'a changed comment leaves the tag alone', dir);
    fs.writeFileSync(df, original.replace(/^COPY \*\.js \.\/$/m,
      'COPY *.js *.json ./'));
    t.check(hash() === tag, 'a change outside the -npm stage (the source ' +
            'the image copies after it) leaves the tag alone', dir);
    fs.writeFileSync(df, original);
    const lock = path.join(dir, 'tests/peer/package-lock.json');
    const lockText = fs.readFileSync(lock, 'utf8');
    fs.writeFileSync(lock, lockText.replace(/\n$/, ' \n'));
    t.check(hash() !== tag, 'a changed lockfile moves the tag', dir);
    fs.writeFileSync(lock, lockText);
    fs.writeFileSync(df, original.replace(
      /^COPY package\.json package-lock\.json \.\/$/m,
      'COPY package.json package-lock.json peer.js ./'));
    let refused = false;
    try {
      hash();
    } catch (e) {
      log.debug("Caught in checkScratch(): " + ((e && e.message) || e));
      refused = true;
    }
    t.check(refused, 'an -npm stage that copies a file its row does not ' +
            'name makes the script refuse', dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving checkScratch().");
}

function checkInstallScripts(t) {
  log.debug("Entering checkInstallScripts().");
  const off = [];
  Object.keys(INSTALL_SCRIPTS).forEach(function (rel) {
    const lock = JSON.parse(apt.read(rel));
    const found = Object.keys(lock.packages || {}).filter(function (key) {
      const one = lock.packages[key];
      return key && one.hasInstallScript && !one.dev;
    }).map(function (key) {
      return key.replace(/^.*node_modules\//, '');
    }).sort();
    if (found.join(', ') !== INSTALL_SCRIPTS[rel].join(', ')) {
      off.push(rel + ': ' + found.join(', '));
    }
  });
  t.check(off.length === 0,
          'every lockfile\'s install scripts are the ones the Dockerfiles ' +
          'argue (a new one decides where it must be built)',
          'off: ' + off.join('; '));
  log.debug("Leaving checkInstallScripts().");
}

function checkWiring(t, entries) {
  log.debug("Entering checkWiring().");
  const run = apt.read('tests/schema-validation/run.sh');
  t.check(/dependency-images\.sh all build-flags tests\/Dockerfile/
            .test(run) &&
          /dependency-images\.sh all build-flags \\\n\s+tests\/schema-validation\/Dockerfile/
            .test(run),
          'the schema-validation launcher asks the script for both of its ' +
          'images (the other launchers are apt_images.js\'s check)',
          'tests/schema-validation/run.sh');
  const wf = apt.read(apt.WORKFLOW);
  const inputsFiles = [MANIFEST, apt.MIRROR_LIST, apt.SCRIPT, apt.WORKFLOW];
  entries.forEach(function (e) {
    inputsFiles.push(e.dockerfile);
    e.deps.forEach(function (d) {
      if (d.kind === 'file') {
        inputsFiles.push(d.value);
      } else if (d.kind === 'dir') {
        // A submodule changes as one path; a directory as its files.
        inputsFiles.push(d.value === 'node-ldapjs' ? d.value :
                         d.value + '/**');
      }
    });
  });
  const unwatched = Array.from(new Set(inputsFiles)).filter(function (f) {
    return wf.indexOf('      - ' + f + '\n') < 0;
  });
  t.check(unwatched.length === 0 &&
          /for kind in apt npm fetch; do/.test(wf) &&
          /submodules: recursive/.test(wf),
          'the workflow watches every npm input, checks out the submodule ' +
          'two stages copy, and publishes npm after apt',
          'unwatched: ' + unwatched.join(', '));
  log.debug("Leaving checkWiring().");
}

function run(t) {
  log.debug("Entering run().");
  const entries = apt.manifest(MANIFEST);
  const compose = apt.read(apt.COMPOSE);
  checkStages(t, entries, apt.mirrored());
  checkCoverage(t, entries, compose);
  checkHashes(t, entries);
  checkScratch(t, entries);
  checkInstallScripts(t);
  checkWiring(t, entries);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'npm_images',
  describe: 'the npm stages\' images: every install in a listed stage, the ' +
            'tag dependency-images.sh computes over the lockfiles, and the ' +
            'Dockerfiles, compose, the launchers and the workflow agreeing ' +
            'with it',
  run: run,
  // For fetch_images.js, whose client-lab row names a directory too.
  helpers: { dirFiles: dirFiles }
};
