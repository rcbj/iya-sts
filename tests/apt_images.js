// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: apt_images.js
//
// ===========================================================================
// THE apt STAGES' IMAGES: THEIR TAGS, AND EVERY FILE THAT HAS TO AGREE ABOUT
// THEM (2026-12-09).
//
// Every `apt-get install` of a Dockerfile the test stack builds is in a
// `-apt` stage that .github/apt-images.txt lists, and the stage that needs
// the packages is `FROM ${STS_APT_<NAME>}`: that stage in-line by default,
// or ghcr.io/rcbj/iya-sts/mirror/apt/<name>:<hash> when a launcher has seen
// it, so a CI build asks no Ubuntu or Debian mirror anything.
// tests/tools/dependency-images.sh (`apt`, apt-images.sh until #2854)
// computes the tag and .github/workflows/dependency-images.yml publishes
// under it. EVERY WAY THIS GOES
// WRONG FAILS OPEN: an install outside a listed stage goes back to the apt
// mirror on every build; a tag computed over the wrong inputs names an image
// that is never there, or an OLD image with the wrong packages; an arg the
// compose file does not pass, or a context it does not carry, leaves the
// stage in-line forever; a workflow whose paths miss an input never
// publishes. Each is green until the next mirror sync. So this asserts:
//
//  1. every listed stage is in its Dockerfile once, is called `<x>-apt`, is
//     the default of its `STS_APT_<NAME>` ARG (declared before the first
//     FROM), and some stage is `FROM ${STS_APT_<NAME>}`;
//  2. each `-apt` stage retries (Acquire::Retries=5 and the four-attempt
//     loop), copies nothing from the build context, and copies only from a
//     stage the manifest names, or from the selector of another kind's row
//     it names (`fetch:<name>`, #2854); every context file a depended-on
//     stage copies is named too;
//  3. no `apt-get install` (or `apt install`) in ANY Dockerfile of the
//     tree is outside a listed stage (#2854, phase 4: it was the ones
//     compose builds, which left the ICAP adapter, the schema-validation
//     image and the corpora's fetch tools going to the mirror), but the
//     service's opt-in pkcs11js compiler and the schema-validation image's
//     install from its own `-apt` stage's downloads, each retried in-line,
//     and the cloud deployment images EXEMPT names, each with its reason;
//  4. the compose file carries each `apt-<name>` context under the mirror
//     prefix at its tag variable, and passes each arg with its stage as the
//     default where compose builds that Dockerfile;
//  5. `inputs` is the layout, the name, the Dockerfile, the platform, each
//     stage's base digest and comment-free text, the depended-on files'
//     sha256 and the tag of each row of another kind it names, recomputed
//     here; `hash` is its sha256; `ref` is under <mirror>/apt/;
//  6. in a copy of the tree, a changed package moves the tag, a changed
//     comment does not, and a `-apt` stage that copies from the context
//     makes the script refuse;
//  7. the launchers ask the script (the corpora's and the schema-validation
//     mode's too), and the script builds no label and no attestation into
//     an image another is built FROM;
//  8. the workflow publishes on a push to develop, main or an M.N.x branch
//     touching any input, and by hand, never on a pull request.
//
// WHY IN PROCESS, which tests/CLAUDE.md asks first: every claim is about
// FILES in this repository and one shell script run over them, with the
// one registry lookup (a base image's digest) replaced by a fixed value.
// maven_deps_image.js is the same shape, and npm_images.js (#2854) the same
// checks for the npm stages, on the helpers this file exports.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'apt_images',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const MANIFEST = '.github/apt-images.txt';
const MIRROR_LIST = '.github/image-mirror.txt';
const SCRIPT = 'tests/tools/dependency-images.sh';
const WORKFLOW = '.github/workflows/dependency-images.yml';
const COMPOSE = 'docker-compose-run-tests.yml';
const DIGEST = 'sha256:' + '0'.repeat(64);
// The one install left in-line, in the service's `sdk-npm` stage (the
// `dependencies` stage's until #2854): a compiler only a build that asks for
// pkcs11js in STS_CLOUD_SDKS installs, which no test-stack build does.
// And the schema-validation image's final stage (#2854, phase 4), which is
// FROM the tests image built from this tree and so cannot be an image of
// its own: it installs with `--no-download` from the .debs and the index
// its `stores-apt` stage fetched, and goes to the mirror, retried, only
// when that refuses (tests/schema-validation/Dockerfile argues it).
const INLINE_ALLOWED = { 'Dockerfile': ['sdk-npm'],
  'tests/schema-validation/Dockerfile': ['schema-validation'] };
// The Dockerfiles whose installs stay where they are, and why. Each is a
// cloud DEPLOYMENT image (the Terraform runners and the init containers),
// not a test-stack one: built by the AWS workflows or by an operator's
// terraform-local.sh, FROM a registry's base that is not on the mirror
// (Docker Hub, mcr.io, gcr.io, mirror.gcr.io), so an apt image could not be
// tagged over a digest the mirror holds, and a build of them takes nothing
// from ghcr.io today. #2854 is the test stack's builds.
const EXEMPT = {
  'deploy/aws/Dockerfile': 'the AWS Terraform image (aws-cluster.yml, ' +
    'testidp-deploy.yml), FROM Docker Hub\'s ubuntu',
  'deploy/gcp/Dockerfile': 'the GCP Terraform image, built by hand',
  'deploy/gcp/node-init/Dockerfile': 'a GCP init container, built by hand',
  'deploy/azure/node-init/Dockerfile': 'an Azure init container, built ' +
    'by hand',
  'deploy/azure/schema-init/Dockerfile': 'an Azure init container, ' +
    'built by hand',
  'deploy/multicloud/Dockerfile': 'the multicloud Terraform image, ' +
    'built by hand'
};
// An install, by apt-get or by apt.
const APT_INSTALL = /\bapt(?:-get)?\s[^;&|]*\binstall\b/;

function read(rel, root) {
  log.debug("Entering read(). " + rel);
  const file = path.join(root || ROOT, rel);
  if (!fs.existsSync(file)) {
    log.debug("Leaving read(). Missing.");
    throw new Error(rel + ' is not here. This check must fail rather than ' +
                    'pass vacuously; if the file moved, move it here too.');
  }
  log.debug("Leaving read().");
  return fs.readFileSync(file, 'utf8');
}

function sha256(text) {
  log.debug("Entering sha256().");
  log.debug("Leaving sha256().");
  return crypto.createHash('sha256').update(text).digest('hex');
}

// The script for one KIND (`apt` here, `npm` from npm_images.js).
function scriptOf(kind, args, root) {
  log.debug("Entering scriptOf(). " + kind + ' ' + args.join(' '));
  const out = childProcess.execFileSync('bash',
    [path.join(root || ROOT, SCRIPT), kind].concat(args),
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      env: Object.assign({}, process.env,
        { IMAGE_MIRROR: 'ghcr.io/rcbj/iya-sts/mirror',
          DEPENDENCY_IMAGES_BASE_DIGEST: DIGEST }) });
  log.debug("Leaving scriptOf().");
  return out;
}

function script(args, root) {
  log.debug("Entering script(). " + args.join(' '));
  const out = scriptOf('apt', args, root);
  log.debug("Leaving script().");
  return out;
}

function argName(name) {
  log.debug("Entering argName().");
  log.debug("Leaving argName().");
  return 'STS_APT_' + name.toUpperCase().replace(/-/g, '_');
}

// The kinds a row may name another row of (`<kind>:<name>`), and the ARG
// that selects that row's stage (#2854).
const KINDS = ['apt', 'npm', 'fetch'];

function kindArg(kind, name) {
  log.debug("Entering kindArg().");
  log.debug("Leaving kindArg().");
  return 'STS_' + kind.toUpperCase() + '_' +
    name.toUpperCase().replace(/-/g, '_');
}

// The stage `FROM ${<that ARG>} AS <stage>` of a parsed Dockerfile: what a
// stage copies from when it takes another row's result.
function selectorOf(df, kind, name) {
  log.debug("Entering selectorOf().");
  const arg = '${' + kindArg(kind, name) + '}';
  const s = df.list.filter(function (x) {
    return x.from === arg;
  })[0];
  log.debug("Leaving selectorOf().");
  return s ? s.name : null;
}

// The line `inputs` prints for a `<kind>:<name>` dependency.
function imageLine(kind, name, root) {
  log.debug("Entering imageLine(). " + kind + ':' + name);
  const line = 'image ' + kind + ' ' + name + ' ' +
    scriptOf(kind, ['hash', name], root).trim();
  log.debug("Leaving imageLine().");
  return line;
}

// The manifest: [{ name, dockerfile, context, stage, deps: [{kind,value}] }].
function manifest(file) {
  log.debug("Entering manifest().");
  const out = read(file || MANIFEST).split('\n').filter(function (line) {
    return line.trim() && !/^\s*#/.test(line);
  }).map(function (line) {
    const f = line.trim().split(/\s+/);
    const deps = f[4] === '-' ? [] : f[4].split(',').map(function (d) {
      const i = d.indexOf(':');
      return { kind: d.slice(0, i), value: d.slice(i + 1) };
    });
    return { name: f[0], dockerfile: f[1], context: f[2], stage: f[3],
             deps: deps, fields: f.length };
  });
  log.debug("Leaving manifest(). " + out.length);
  return out;
}

// A Dockerfile's stages: [{ name, from, lines }], lines raw, from the FROM
// to the line before the next; plus the lines before the first FROM.
function stages(text) {
  log.debug("Entering stages().");
  const out = [];
  const head = [];
  text.split('\n').forEach(function (line) {
    const m = /^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$/i.exec(line);
    if (m) {
      out.push({ name: m[2] || String(out.length), from: m[1],
                 lines: [line] });
      return;
    }
    if (out.length) {
      out[out.length - 1].lines.push(line);
    } else {
      head.push(line);
    }
  });
  log.debug("Leaving stages(). " + out.length);
  return { head: head, list: out };
}

// What the script hashes for a stage: comment and blank lines dropped,
// trailing blanks trimmed.
function stageText(stage) {
  log.debug("Entering stageText().");
  const text = stage.lines.filter(function (line) {
    return !/^[ \t]*#/.test(line) && !/^[ \t]*$/.test(line);
  }).map(function (line) {
    return line.replace(/[ \t]+$/, '');
  }).join('\n');
  log.debug("Leaving stageText().");
  return text;
}

// A stage's instructions, continuations joined, comment lines dropped.
function instructions(stage) {
  log.debug("Entering instructions().");
  const out = [];
  let pending = '';
  stage.lines.forEach(function (raw) {
    if (/^\s*#/.test(raw)) {
      return;
    }
    const continued = /\\\s*$/.test(raw);
    pending += (pending ? ' ' : '') + raw.replace(/\\\s*$/, '').trim();
    if (continued) {
      return;
    }
    if (pending.trim()) {
      out.push(pending.trim());
    }
    pending = '';
  });
  log.debug("Leaving instructions(). " + out.length);
  return out;
}

function mirrored() {
  log.debug("Entering mirrored().");
  const set = new Set();
  read(MIRROR_LIST).split('\n').forEach(function (line) {
    const f = line.trim().split(/\s+/);
    if (f[0] && f[0][0] !== '#' && f.length === 2) {
      set.add(f[0]);
    }
  });
  log.debug("Leaving mirrored(). " + set.size);
  return set;
}

// The Dockerfiles docker-compose-run-tests.yml builds: each `build:`'s
// context joined with its dockerfile (Dockerfile by default).
function composeDockerfiles(compose) {
  log.debug("Entering composeDockerfiles().");
  const out = new Set();
  const lines = compose.split('\n');
  lines.forEach(function (line, i) {
    if (!/^\s+build:\s*$/.test(line)) {
      return;
    }
    const indent = line.search(/\S/);
    let context = null;
    let dockerfile = 'Dockerfile';
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      if (l.trim() && !/^\s*#/.test(l) && l.search(/\S/) <= indent) {
        break;
      }
      let m = /^\s+context:\s*(\S+)\s*$/.exec(l);
      if (m) {
        context = m[1];
      }
      m = /^\s+dockerfile:\s*(\S+)\s*$/.exec(l);
      if (m) {
        dockerfile = m[1];
      }
    }
    if (context) {
      out.add(path.normalize(context === '.' ? dockerfile :
        (/\//.test(dockerfile) ? dockerfile :
          path.join(context, dockerfile))));
    }
  });
  log.debug("Leaving composeDockerfiles(). " + out.size);
  return Array.from(out);
}

// Every Dockerfile in the tree, relative to the root: every file called
// `Dockerfile` or `<x>.Dockerfile`, outside what is not the tree's own (a
// submodule, an install, a worktree, build output).
function allDockerfiles() {
  log.debug("Entering allDockerfiles().");
  const out = [];
  const skip = new Set(['.git', 'node_modules', 'node-ldapjs', 'target',
                        'coverage', 'report', 'apidocs']);
  const walk = function (rel) {
    fs.readdirSync(path.join(ROOT, rel), { withFileTypes: true })
      .forEach(function (d) {
        const child = rel ? rel + '/' + d.name : d.name;
        if (d.isDirectory()) {
          if (!skip.has(d.name) && !/^wt-/.test(d.name)) {
            walk(child);
          }
          return;
        }
        if (d.isFile() && /^(?:Dockerfile|.+\.Dockerfile)$/.test(d.name)) {
          out.push(child);
        }
      });
  };
  walk('');
  log.debug("Leaving allDockerfiles(). " + out.length);
  return out.sort();
}

// Copies what the script reads into a scratch tree, for check 6.
function scratchTree(entries) {
  log.debug("Entering scratchTree().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'apt-images-'));
  const files = [SCRIPT, MANIFEST, MIRROR_LIST];
  entries.forEach(function (e) {
    files.push(e.dockerfile);
    e.deps.forEach(function (d) {
      if (d.kind === 'file') {
        files.push(d.value);
      }
    });
  });
  Array.from(new Set(files)).forEach(function (rel) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.copyFileSync(path.join(ROOT, rel), path.join(dir, rel));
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
      parsed[e.dockerfile] = stages(read(e.dockerfile));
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
    if (e.fields !== 5 || named.length !== 1 || !/-apt$/.test(e.stage) ||
        !declared || !used || !list.has(named.length ? named[0].from : '')) {
      bad.push(e.name);
      return;
    }
    // 2. retried, and copies only what the manifest names.
    const stage = named[0];
    const runs = instructions(stage).filter(function (i) {
      return /\bapt-get\b.*\binstall\b/.test(i);
    });
    if (!runs.length || runs.some(function (i) {
      return !/for i in 1 2 3 4; do apt-get -o Acquire::Retries=5 update/
        .test(i) || !/apt-get -o Acquire::Retries=5 (-y )?install/.test(i) ||
        !/&& break;/.test(i);
    })) {
      unretried.push(e.name);
    }
    const depStages = e.deps.filter(function (d) {
      return d.kind === 'stage';
    }).map(function (d) {
      return d.value;
    });
    const depFiles = e.deps.filter(function (d) {
      return d.kind === 'file';
    }).map(function (d) {
      return d.value;
    });
    const selectors = e.deps.filter(function (d) {
      return KINDS.indexOf(d.kind) >= 0;
    }).map(function (d) {
      return selectorOf(df, d.kind, d.value);
    });
    instructions(stage).forEach(function (i) {
      if (!/^(COPY|ADD)\s/i.test(i)) {
        return;
      }
      const m = /--from=(\S+)/.exec(i);
      if (!m || (depStages.indexOf(m[1]) < 0 &&
                 selectors.indexOf(m[1]) < 0)) {
        copying.push(e.name + ': ' + i);
      }
    });
    depStages.forEach(function (name) {
      const dep = df.list.filter(function (s) {
        return s.name === name;
      })[0];
      if (!dep) {
        copying.push(e.name + ': no stage ' + name);
        return;
      }
      instructions(dep).forEach(function (i) {
        if (!/^(COPY|ADD)\s/i.test(i) || /--from=/.test(i)) {
          return;
        }
        i.split(/\s+/).slice(1, -1).forEach(function (src) {
          if (depFiles.indexOf(src) < 0) {
            copying.push(e.name + ': ' + name + ' copies ' + src +
                         ', which is not a file: in the manifest');
          }
        });
      });
    });
  });
  t.check(entries.length > 10 && bad.length === 0,
          'every listed stage is in its Dockerfile once, is <x>-apt FROM a ' +
          'mirrored base, is its ARG\'s default, and is selected by a FROM',
          entries.length + ' image(s); off: ' + bad.join(', '));
  t.check(unretried.length === 0,
          'every -apt stage retries inside apt and around the whole install',
          'off: ' + unretried.join(', '));
  t.check(copying.length === 0,
          'an -apt stage copies nothing from the context, and only from the ' +
          'stages the manifest names (or the selector of a row of another ' +
          'kind it names), whose context files it names too',
          copying.join('; '));
  log.debug("Leaving checkStages().");
}

function checkCoverage(t, entries, compose) {
  log.debug("Entering checkCoverage().");
  const built = composeDockerfiles(compose);
  const every = allDockerfiles();
  const listed = {};
  entries.forEach(function (e) {
    (listed[e.dockerfile] = listed[e.dockerfile] || []).push(e.stage);
  });
  const outside = [];
  const exemptUnused = Object.keys(EXEMPT);
  every.forEach(function (rel) {
    stages(read(rel)).list.forEach(function (s) {
      const installs = instructions(s).filter(function (i) {
        return APT_INSTALL.test(i);
      });
      if (!installs.length || (listed[rel] || []).indexOf(s.name) >= 0) {
        return;
      }
      if (EXEMPT[rel]) {
        exemptUnused.splice(exemptUnused.indexOf(rel), 1);
        return;
      }
      const allowed = (INLINE_ALLOWED[rel] || []).indexOf(s.name) >= 0;
      if (!allowed || installs.some(function (i) {
        return !/Acquire::Retries=5/.test(i);
      })) {
        outside.push(rel + ' ' + s.name);
      }
    });
  });
  // The walk found what compose builds, so it cannot pass by finding
  // nothing (a tree it could not read, a renamed file).
  const unwalked = built.filter(function (rel) {
    return every.indexOf(rel) < 0;
  });
  t.check(built.length > 8 && unwalked.length === 0 &&
          outside.length === 0,
          'no apt install in any Dockerfile of the tree is outside a ' +
          'listed stage (the opt-in pkcs11js compiler and the ' +
          'schema-validation image\'s offline install aside, retried; the ' +
          'cloud deployment images exempt)',
          every.length + ' Dockerfile(s); outside: ' + outside.join(', ') +
          '; not found by the walk: ' + unwalked.join(', '));
  t.check(exemptUnused.length === 0,
          'every exempt Dockerfile is there and still installs with apt ' +
          '(an exemption with nothing to exempt is removed)',
          'unused: ' + exemptUnused.join(', '));

  // 4. the contexts and the args.
  const missing = [];
  entries.forEach(function (e) {
    const arg = argName(e.name);
    const ctx = '  apt-' + e.name + ': docker-image://${IMAGE_MIRROR:-' +
      'ghcr.io/rcbj/iya-sts/mirror}/apt/' + e.name + ':${' + arg +
      '_TAG:-absent}\n';
    if (compose.indexOf(ctx) < 0) {
      missing.push('context apt-' + e.name);
    }
    // A Dockerfile compose does not build (the ICAP adapter, the corpora,
    // the schema-validation image) has no build args there to pass.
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
          'the compose file carries every apt-<name> context at its tag ' +
          'variable, and passes every arg with its stage as the default',
          'missing: ' + missing.join(', '));
  log.debug("Leaving checkCoverage().");
}

function checkHashes(t, entries) {
  log.debug("Entering checkHashes().");
  const scriptText = read(SCRIPT);
  const layout = (/^LAYOUT=(\d+)$/m.exec(scriptText) || [])[1];
  const list = mirrored();
  const off = [];
  entries.forEach(function (e) {
    const df = stages(read(e.dockerfile)).list;
    const expected = ['iya-sts apt-image layout ' + layout,
      'name ' + e.name, 'dockerfile ' + e.dockerfile,
      'platform linux/amd64'];
    [{ kind: 'stage', value: e.stage }].concat(e.deps).forEach(function (d) {
      if (d.kind === 'file') {
        expected.push(sha256(read(d.value)) + '  ' + d.value);
        return;
      }
      if (KINDS.indexOf(d.kind) >= 0) {
        expected.push(imageLine(d.kind, d.value));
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
        expected.push('base ' + d.value + ' ' + s.from + ' ' + DIGEST);
      }
      expected.push('--- stage ' + d.value);
      expected.push(stageText(s));
    });
    const inputs = script(['inputs', e.name]).replace(/\n$/, '');
    const tag = script(['hash', e.name]).trim();
    const ref = script(['ref', e.name]).trim();
    if (inputs !== expected.join('\n') ||
        tag !== sha256(expected.join('\n') + '\n') ||
        ref !== 'ghcr.io/rcbj/iya-sts/mirror/apt/' + e.name + ':' + tag) {
      off.push(e.name);
    }
  });
  t.check(!!layout && off.length === 0,
          'dependency-images.sh hashes each apt stage\'s text, its ' +
          'dependencies, its ' +
          'base digest and the platform, and the tag and ref follow',
          'off: ' + off.join(', '));
  log.debug("Leaving checkHashes().");
}

function checkScratch(t, entries) {
  log.debug("Entering checkScratch().");
  const dir = scratchTree(entries);
  try {
    const tag = script(['hash', 'xacml-pep-runtime'], dir).trim();
    t.check(tag === script(['hash', 'xacml-pep-runtime']).trim(),
            'a copy of the inputs hashes to the same tag', dir);
    const df = path.join(dir, 'xacml-pep/Dockerfile');
    const original = fs.readFileSync(df, 'utf8');
    fs.writeFileSync(df, original.replace(
      /^FROM debian:bookworm-slim AS runtime-apt$/m,
      '# a new comment\nFROM debian:bookworm-slim AS runtime-apt\n' +
      '# and another'));
    t.check(script(['hash', 'xacml-pep-runtime'], dir).trim() === tag,
            'a changed comment leaves the tag alone', dir);
    fs.writeFileSync(df, original.replace(/^(\s+)ca-certificates \\$/m,
      '$1ca-certificates curl \\'));
    t.check(script(['hash', 'xacml-pep-runtime'], dir).trim() !== tag,
            'a changed package list moves the tag', dir);
    fs.writeFileSync(df, original.replace(
      /^FROM debian:bookworm-slim AS runtime-apt$/m,
      'FROM debian:bookworm-slim AS runtime-apt\nCOPY VERSION /VERSION'));
    let refused = false;
    try {
      script(['hash', 'xacml-pep-runtime'], dir);
    } catch (e) {
      log.debug("Caught in checkScratch(): " + ((e && e.message) || e));
      refused = true;
    }
    t.check(refused, 'an -apt stage that copies from the build context ' +
            'makes the script refuse', dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving checkScratch().");
}

function checkWiring(t, entries) {
  log.debug("Entering checkWiring().");
  t.check(/^\s+dependencyImagesEnv$/m.test(read('run-tests.sh')) &&
          /^\s+dependencyImagesEnv$/m.test(read('run-coverage.sh')) &&
          /^dependencyImagesEnv\(\)$/m.test(read('tests/tools/compose.sh')) &&
          /"\$\{script\}" all compose-env/
            .test(read('tests/tools/compose.sh')) &&
          /dependency-images\.sh all build-flags tests\/Dockerfile/
            .test(read('docker-npm-test.sh')) &&
          /dependency-images\.sh all build-flags tests\/Dockerfile/
            .test(read('tests/tools/oasdiff-gate.sh')) &&
          /dependency-images\.sh all build-flags \\\n\s+tests\/schema-validation\/Dockerfile/
            .test(read('tests/schema-validation/run.sh')) &&
          /dependency-images\.sh all build-flags \\\n\s+tests\/corpora\/Dockerfile/
            .test(read('tests/tools/build-corpora-image.sh')),
          'every launcher that builds the stack, the tests image, the API ' +
          'gate\'s images, the schema-validation image or the corpora ' +
          'asks the script',
          'run-tests.sh, run-coverage.sh, docker-npm-test.sh, ' +
          'oasdiff-gate.sh, schema-validation/run.sh, ' +
          'build-corpora-image.sh');
  const scriptText = read(SCRIPT).split('\n').filter(function (line) {
    return !/^\s*#/.test(line);
  }).join('\n');
  t.check(!/--label\b/.test(scriptText) &&
          /--provenance=false/.test(scriptText) &&
          /--sbom=false/.test(scriptText),
          'an apt image carries no label and no attestation, which would ' +
          'reach every image built FROM it', SCRIPT);

  // 8. the workflow.
  const wf = read(WORKFLOW);
  const inputsFiles = [MANIFEST, MIRROR_LIST, SCRIPT, WORKFLOW];
  entries.forEach(function (e) {
    inputsFiles.push(e.dockerfile);
    e.deps.forEach(function (d) {
      if (d.kind === 'file') {
        inputsFiles.push(d.value);
      }
    });
  });
  const unwatched = Array.from(new Set(inputsFiles)).filter(function (f) {
    return wf.indexOf('      - ' + f + '\n') < 0;
  });
  // The `on:` block, line by line: a regular expression over it backtracks
  // exponentially once the block is this long.
  const wfLines = wf.split('\n');
  const onStart = wfLines.indexOf('on:');
  let onEnd = onStart + 1;
  while (onStart >= 0 && onEnd < wfLines.length &&
         !/^\S/.test(wfLines[onEnd])) {
    onEnd++;
  }
  const on = onStart < 0 ? '' : wfLines.slice(onStart + 1, onEnd).join('\n');
  // On a push to an M.N.x maintenance branch too, so that a line cut from
  // develop publishes its own tags from its own copy (#2854).
  t.check(unwatched.length === 0 &&
          /branches: \[develop, main, '\[0-9\]\+\.\[0-9\]\+\.x'\]/
            .test(on) &&
          /workflow_dispatch:/.test(on) && !/pull_request/.test(on) &&
          /for kind in apt npm fetch; do/.test(wf) &&
          /tests\/tools\/dependency-images\.sh "\$\{kind\}" publish/
            .test(wf),
          'the workflow publishes on a push to develop, main or M.N.x ' +
          'touching any input, and by hand, never on a pull request',
          'unwatched: ' +
          unwatched.join(', '));
  log.debug("Leaving checkWiring().");
}

function run(t) {
  log.debug("Entering run().");
  const entries = manifest();
  const compose = read(COMPOSE);
  checkStages(t, entries, mirrored());
  checkCoverage(t, entries, compose);
  checkHashes(t, entries);
  checkScratch(t, entries);
  checkWiring(t, entries);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'apt_images',
  describe: 'the apt stages\' images: every install in a listed stage, the ' +
            'tag dependency-images.sh computes, and the Dockerfiles, ' +
            'compose, the launchers and the workflow agreeing with it',
  run: run,
  // For npm_images.js and fetch_images.js, which make the same checks of
  // the npm and fetch stages.
  helpers: { ROOT: ROOT, MIRROR_LIST: MIRROR_LIST, SCRIPT: SCRIPT,
             WORKFLOW: WORKFLOW, COMPOSE: COMPOSE, DIGEST: DIGEST,
             read: read, sha256: sha256, scriptOf: scriptOf,
             manifest: manifest, stages: stages, stageText: stageText,
             instructions: instructions, mirrored: mirrored,
             composeDockerfiles: composeDockerfiles, KINDS: KINDS,
             kindArg: kindArg, selectorOf: selectorOf,
             imageLine: imageLine, allDockerfiles: allDockerfiles }
};
