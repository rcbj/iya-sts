// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: fetch_images.js
//
// ===========================================================================
// THE fetch STAGES' IMAGES: THEIR TAGS, EVERY FILE THAT HAS TO AGREE ABOUT
// THEM, AND NO DOWNLOAD OUTSIDE A DEPENDENCY STAGE (#2854, 2026-12-17).
//
// Every download a guarded Dockerfile makes that is neither an apt install
// nor an npm one — a source tarball and its build, a Go or cargo build, node,
// Chrome for Testing, a pip venv — is in a `-fetch` stage that
// .github/fetch-images.txt lists, and what needs its result takes it from
// the stage an `STS_FETCH_<NAME>` ARG selects: that stage in-line by
// default, or ghcr.io/rcbj/iya-sts/mirror/fetch/<name>:<hash> when a
// launcher has seen it. tests/tools/dependency-images.sh (`fetch`) computes
// the tag and .github/workflows/dependency-images.yml publishes under it.
// apt_images.js argues why every way this goes wrong fails OPEN, and the
// worst of them here is a NEW download added to a stage nobody publishes:
// it is green, and it is one more outside service every CI build depends
// on again. So this asserts:
//
//  1. every listed stage is in its Dockerfile once, is called `<x>-fetch`,
//     is the default of its `STS_FETCH_<NAME>` ARG (declared before the
//     first FROM), is selected by some `FROM ${STS_FETCH_<NAME>}`, and is
//     FROM a mirrored base or FROM the selector ARG of a row it names
//     (`apt:<name>`), so its base is in its tag;
//  2. every fetch in it is retried (a loop of four, or the Go stage's
//     five, that breaks on success, exits on the last and sleeps between),
//     and it copies from the build context exactly what its row names;
//  3. what it downloads is pinned: a curl or wget is checked by
//     `sha256sum -c` in the same RUN or script, pip runs with
//     --require-hashes, cargo with --locked, and nothing turns the Go
//     checksum database off;
//  4. NO FETCH IN ANY DOCKERFILE OF THE TREE IS OUTSIDE A `-fetch`, `-apt`
//     OR `-npm` STAGE (#2854, phase 3: it was tests/Dockerfile and the
//     ones the manifest names) — a fetch being a command that downloads in
//     a RUN, or a script the stage copies from the context and a RUN runs
//     that does; the exemptions are named below with their reasons (the
//     prebuilt images themselves, the cloud deployment images, the Maven
//     driver stages, #2264, and the schema-validation image's offline
//     install), and one with nothing left to exempt fails;
//  5. the compose file carries each `fetch-<name>` context under the
//     mirror prefix at its tag variable, and passes each arg with its
//     stage as the default;
//  6. `inputs` is the layout, the name, the Dockerfile, the platform, the
//     stage's base digest and text, the named files' sha256 and the tag of
//     the apt image it is built on, recomputed here;
//  7. in a copy of the tree, a changed checksum moves the tag, a changed
//     comment does not, a changed package in the apt stage a fetch stage
//     is built on moves the fetch stage's tag (and the runner's apt tag,
//     which is built from the Samba fetch stage), a changed requirements
//     file moves the venvs' tag, and a stage that copies a file its row
//     does not name makes the script refuse;
//  8. the script has the kind, and the workflow watches every input and
//     publishes it, never on a pull request (apt_images.js holds the
//     launchers, which ask for `all`).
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
const npm = require('./npm_images.js').helpers;

const log = bunyan.createLogger({ name: 'fetch_images',
  level: process.env.STS_LOG_LEVEL || 'info' });

const MANIFEST = '.github/fetch-images.txt';
// EVERY DOCKERFILE OF THE TREE IS GUARDED (#2854, phase 3; it was
// tests/Dockerfile and the ones the manifest names), but the ones below,
// each with its reason — apt_images.js's arrangement, and its walk of the
// tree. An exemption with nothing left to exempt fails, so this list cannot
// stay wider than what still fetches.
const EXEMPT_FILES = {
  // The prebuilt images themselves: each fetches by design, is published
  // to ghcr.io by a workflow of its own, and is what a build takes instead.
  'tests/tools/maven-deps/Dockerfile': 'the maven-deps image (#2264, ' +
    'maven-deps.yml), which is the Maven drivers\' prebuilt dependencies',
  'tests/corpora/Dockerfile': 'the test corpora image (#253), published ' +
    'by digest, which tests/Dockerfile copies the corpora out of',
  // The cloud DEPLOYMENT images (apt_images.js's EXEMPT says why): built
  // by the AWS workflows or by an operator's terraform-local.sh, FROM
  // registries the mirror does not hold, and not test-stack builds.
  'deploy/aws/Dockerfile': 'the AWS Terraform image (aws-cluster.yml, ' +
    'testidp-deploy.yml)',
  'deploy/aws/runner/Dockerfile': 'the AWS suite runner (deploy/aws/' +
    'run-suite.sh)',
  'deploy/aws/cert-init/Dockerfile': 'an AWS init container',
  'deploy/azure/Dockerfile': 'the Azure Terraform image, built by hand',
  'deploy/azure/node-init/Dockerfile': 'an Azure init container, built ' +
    'by hand',
  'deploy/azure/schema-init/Dockerfile': 'an Azure init container, ' +
    'built by hand',
  'deploy/gcp/Dockerfile': 'the GCP Terraform image, built by hand',
  'deploy/gcp/node-init/Dockerfile': 'a GCP init container, built by hand',
  'deploy/multicloud/Dockerfile': 'the multicloud Terraform image, ' +
    'built by hand'
};
// The build context of a Dockerfile no manifest row names, where it is not
// the Dockerfile's own directory.
const CONTEXTS = {
  'tests/tools/maven-deps/Dockerfile': '.'
};
// Stages that fetch and are none of the three kinds, each with its reason.
const EXEMPT = {
  // Maven, resolved offline from the maven-deps image when it is there and
  // online with backoff when not (#2264, tests/maven_deps_image.js).
  'tests/Dockerfile': ['enroll-java', 'uma-java', 'wss4j-java'],
  // FROM the tests image built from this tree, so it cannot be an image of
  // its own: it installs with `--no-download` from what its `stores-apt`
  // stage fetched, and goes to the mirror, retried, only when that refuses
  // (apt_images.js's INLINE_ALLOWED, the Dockerfile's own argument).
  'tests/schema-validation/Dockerfile': ['schema-validation']
};
// A command that downloads. A curl or wget in command position with an
// argument other than --version (the runner checks Heimdal's curl that
// way), a clone or a fetch by git, the Go commands that fetch modules,
// cargo's (a build only when it may reach the network: `--offline` and
// `--frozen` cannot), pip, nvm, npm, yarn and pnpm, apt, dnf and its
// kin, apk, composer, gem, Maven, and an ADD of a URL.
const FETCH = new RegExp([
  '(^|[\\s;&|(])(curl|wget)\\s+(?!--version\\b)',
  '\\bgit\\s+clone\\b',
  '\\bgit\\b[^;&|\\n]*\\s(fetch|pull)\\b',
  '\\bgo\\s+(install|get|build|test|run|mod\\s+download)\\b',
  '\\bcargo\\s+(install|fetch|vendor|update)\\b',
  '\\bcargo\\s+build\\b(?![^;&|\\n]*--(offline|frozen)\\b)',
  '\\bpip3?\\s+(install|download)\\b',
  '\\bnvm\\s+install\\b',
  '\\bnpm\\s+(ci|install|i)\\b',
  '\\b(yarn|pnpm)\\s+(install|add)\\b',
  '\\bapt-get\\b[^;&|]*\\binstall\\b',
  '\\b(dnf|yum|microdnf)\\b[^;&|]*\\binstall\\b',
  '\\bapk\\s+add\\b',
  '\\bcomposer\\s+(install|require|update|create-project)\\b',
  '\\bgem\\s+install\\b',
  '\\bmvn\\b',
  '^ADD\\s+(--\\S+\\s+)*https?://'
].join('|'));
const DOWNLOAD = /(^|[\s;&|(])(curl|wget)\s+(?!--version\b)/;
const SUFFIX = /-(fetch|apt|npm)$/;

function argName(name) {
  log.debug("Entering argName().");
  log.debug("Leaving argName().");
  return apt.kindArg('fetch', name);
}

function script(args, root) {
  log.debug("Entering script(). " + args.join(' '));
  const out = apt.scriptOf('fetch', args, root);
  log.debug("Leaving script().");
  return out;
}

// What a stage copies from the build context, relative to the root (a
// directory as itself; `.` — the whole tree — dropped).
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
      if (p === '.' || p === '') {
        return;
      }
      out.push(context === '.' ? p : context + '/' + p);
    });
  });
  log.debug("Leaving contextSources(). " + out.length);
  return out;
}

// The scripts a stage copies from the context and runs: each `.sh` file it
// copies, or holds in a directory it copies, whose name a RUN mentions, or
// a script already found mentions (the Maven drivers' build.sh runs the
// maven-resolve.sh copied beside it).
function scriptsRun(stage, context) {
  log.debug("Entering scriptsRun().");
  let said = apt.instructions(stage).filter(function (i) {
    return /^RUN\s/.test(i);
  }).join('\n');
  const copied = [];
  contextSources(stage, context).forEach(function (rel) {
    const file = path.join(apt.ROOT, rel);
    if (!fs.existsSync(file)) {
      return;
    }
    (fs.statSync(file).isDirectory() ?
      fs.readdirSync(file).map(function (f) {
        return rel + '/' + f;
      }) : [rel]).forEach(function (f) {
      if (/\.sh$/.test(f)) {
        copied.push(f);
      }
    });
  });
  const out = [];
  let found = true;
  while (found) {
    found = false;
    copied.forEach(function (f) {
      if (out.indexOf(f) < 0 && said.indexOf(path.basename(f)) >= 0) {
        out.push(f);
        said += '\n' + scriptText(f);
        found = true;
      }
    });
  }
  log.debug("Leaving scriptsRun(). " + out.length);
  return out;
}

// A script's commands: its comment lines dropped, so a comment that names
// curl is not a fetch.
function scriptText(rel) {
  log.debug("Entering scriptText(). " + rel);
  const text = apt.read(rel).split('\n').filter(function (line) {
    return !/^\s*#/.test(line);
  }).join('\n');
  log.debug("Leaving scriptText().");
  return text;
}

// Does this stage download anything, in a RUN or a script a RUN runs?
function fetches(stage, context) {
  log.debug("Entering fetches().");
  const inRun = apt.instructions(stage).some(function (i) {
    return /^(RUN|ADD)\s/.test(i) && FETCH.test(i.replace(/^RUN\s+/, ''));
  });
  const inScript = scriptsRun(stage, context).some(function (rel) {
    return FETCH.test(scriptText(rel));
  });
  log.debug("Leaving fetches().");
  return inRun || inScript;
}

function retried(i) {
  log.debug("Entering retried().");
  const ok = /for (\w+) in 1 2 3 4( 5)?; do/.test(i) && /&& break;/.test(i) &&
    /exit 1;/.test(i) && /\bsleep\s/.test(i);
  log.debug("Leaving retried().");
  return ok;
}

// Copies what the script reads for every kind into a scratch tree.
function scratchTree() {
  log.debug("Entering scratchTree().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fetch-images-'));
  const files = [apt.SCRIPT, apt.MIRROR_LIST];
  apt.KINDS.forEach(function (kind) {
    const manifest = '.github/' + kind + '-images.txt';
    files.push(manifest);
    apt.manifest(manifest).forEach(function (e) {
      files.push(e.dockerfile);
      e.deps.forEach(function (d) {
        if (d.kind === 'file') {
          files.push(d.value);
        } else if (d.kind === 'dir') {
          Array.prototype.push.apply(files, npm.dirFiles(d.value));
        }
      });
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
  const unpinned = [];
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
    const from = named.length ? named[0].from : '';
    const based = list.has(from) || e.deps.some(function (d) {
      return apt.KINDS.indexOf(d.kind) >= 0 &&
        from === '${' + apt.kindArg(d.kind, d.value) + '}';
    });
    if (e.fields !== 5 || named.length !== 1 || !/-fetch$/.test(e.stage) ||
        !declared || !used || !based) {
      bad.push(e.name);
      return;
    }
    const stage = named[0];
    // 2. every RUN that fetches is retried.
    const runs = apt.instructions(stage).filter(function (i) {
      return /^RUN\s/.test(i);
    });
    const scripts = scriptsRun(stage, e.context);
    const fetching = runs.filter(function (i) {
      return FETCH.test(i.replace(/^RUN\s+/, '')) ||
        scripts.some(function (rel) {
          return i.indexOf(path.basename(rel)) >= 0 &&
            FETCH.test(scriptText(rel));
        });
    });
    if (!fetching.length || fetching.some(function (i) {
      return !retried(i);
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
    // 3. pinned.
    const texts = runs.concat(scripts.map(scriptText));
    texts.forEach(function (text) {
      if (DOWNLOAD.test(text) && !/sha256sum -c/.test(text)) {
        unpinned.push(e.name + ': a download with no sha256sum -c');
      }
      if (/\bpip3?\s+install\b/.test(text) &&
          !/--require-hashes/.test(text)) {
        unpinned.push(e.name + ': pip without --require-hashes');
      }
      if (/\bcargo\s+build\b/.test(text) && !/--locked/.test(text)) {
        unpinned.push(e.name + ': cargo without --locked');
      }
    });
    if (/GOSUMDB=off|GONOSUMDB|GONOSUMCHECK|GOINSECURE|-insecure/
      .test(apt.stageText(stage))) {
      unpinned.push(e.name + ': the Go checksum database turned off');
    }
  });
  t.check(entries.length >= 10 && bad.length === 0,
          'every listed stage is in its Dockerfile once, is <x>-fetch FROM ' +
          'a mirrored base or the image of a row it names, is its ARG\'s ' +
          'default, and is selected by a FROM',
          entries.length + ' image(s); off: ' + bad.join(', '));
  t.check(unretried.length === 0,
          'every fetch in a -fetch stage is retried whole, with a wait',
          'off: ' + unretried.join(', '));
  t.check(copying.length === 0,
          'a -fetch stage copies from the context exactly the files its ' +
          'row names, each by name', copying.join('; '));
  t.check(unpinned.length === 0,
          'what a -fetch stage downloads is pinned: sha256sum -c, ' +
          '--require-hashes, --locked, the Go checksum database on',
          unpinned.join('; '));
  log.debug("Leaving checkStages().");
}

function checkCoverage(t, entries, compose) {
  log.debug("Entering checkCoverage().");
  const every = apt.allDockerfiles();
  const guarded = every.filter(function (rel) {
    return !EXEMPT_FILES[rel];
  });
  // A Dockerfile's build context: the one a manifest row gives it, or its
  // own directory (a Dockerfile no row names is built from there).
  const contexts = {};
  apt.KINDS.forEach(function (kind) {
    apt.manifest('.github/' + kind + '-images.txt').forEach(function (e) {
      contexts[e.dockerfile] = e.context;
    });
  });
  const contextOf = function (rel) {
    return contexts[rel] || CONTEXTS[rel] || path.dirname(rel);
  };
  const outside = [];
  let seen = 0;
  guarded.forEach(function (rel) {
    apt.stages(apt.read(rel)).list.forEach(function (s) {
      if (SUFFIX.test(s.name) ||
          (EXEMPT[rel] || []).indexOf(s.name) >= 0) {
        return;
      }
      seen++;
      if (fetches(s, contextOf(rel))) {
        outside.push(rel + ' ' + s.name);
      }
    });
  });
  // Each exemption still exempts something: the file is there and fetches,
  // the stage is there and fetches.
  const stale = [];
  Object.keys(EXEMPT_FILES).forEach(function (rel) {
    if (every.indexOf(rel) < 0 ||
        !apt.stages(apt.read(rel)).list.some(function (s) {
          return fetches(s, contextOf(rel));
        })) {
      stale.push(rel);
    }
  });
  Object.keys(EXEMPT).forEach(function (rel) {
    EXEMPT[rel].forEach(function (name) {
      const s = every.indexOf(rel) < 0 ? null :
        apt.stages(apt.read(rel)).list.filter(function (x) {
          return x.name === name;
        })[0];
      if (!s || !fetches(s, contextOf(rel))) {
        stale.push(rel + ' ' + name);
      }
    });
  });
  t.check(stale.length === 0,
          'every exempted Dockerfile and stage is there and still fetches',
          'nothing left to exempt: ' + stale.join(', '));
  // The guard must be able to see a fetch: the stages it exempts and the
  // dependency stages do.
  const sees = ['enroll-go-fetch', 'samba-krb5-fetch', 'python-fetch',
                'runner-apt', 'runner-npm', 'enroll-java']
    .every(function (name) {
      const s = apt.stages(apt.read('tests/Dockerfile')).list
        .filter(function (x) {
          return x.name === name;
        })[0];
      return s && fetches(s, '.');
    });
  // And a new one of each kind, written into a stage of no kind, is seen;
  // a check of a binary's version is not.
  const synthetic = function (run) {
    return fetches(apt.stages('FROM ubuntu:latest AS tool\nRUN ' + run)
      .list[0], '.');
  };
  const caught = ['curl -fsSL -o a.tgz https://example.org/a.tgz',
    'wget -q https://example.org/a.zip', 'go install example.org/x@v1',
    'cargo install cargo-audit', 'cargo build --release --locked',
    'cargo fetch --locked', 'python3 -m pip install x',
    'git clone https://example.org/x', 'git -C x fetch -q origin abc',
    'npm ci', 'dnf -y install httpd', 'composer install --no-dev',
    'apk add curl'].every(synthetic) &&
    !synthetic('/opt/heimdal/bin/curl --version | grep -q SPNEGO') &&
    !synthetic('ldd /opt/enroll-clients/estclient') &&
    !synthetic('cargo build --release --locked --offline -p x') &&
    !synthetic('git -C pivapplet apply /build/a.patch');
  t.check(guarded.length >= 10 && seen > 40 && sees && caught &&
          outside.length === 0,
          'no download in any of the ' + guarded.length + ' guarded ' +
          'Dockerfiles is outside a -fetch, -apt or -npm stage (the ' +
          'exemptions aside, each with its reason)',
          seen + ' stage(s) looked at; outside: ' + outside.join(', '));

  const built = apt.composeDockerfiles(compose);
  const missing = [];
  entries.forEach(function (e) {
    const arg = argName(e.name);
    const ctx = '  fetch-' + e.name + ': docker-image://${IMAGE_MIRROR:-' +
      'ghcr.io/rcbj/iya-sts/mirror}/fetch/' + e.name + ':${' + arg +
      '_TAG:-absent}\n';
    if (compose.indexOf(ctx) < 0) {
      missing.push('context fetch-' + e.name);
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
          'the compose file carries every fetch-<name> context at its tag ' +
          'variable, and passes every arg with its stage as the default',
          'missing: ' + missing.join(', '));
  log.debug("Leaving checkCoverage().");
}

function checkHashes(t, entries) {
  log.debug("Entering checkHashes().");
  const layout = (/^LAYOUT=(\d+)$/m.exec(apt.read(apt.SCRIPT)) || [])[1];
  const list = apt.mirrored();
  const off = [];
  entries.forEach(function (e) {
    const df = apt.stages(apt.read(e.dockerfile)).list;
    const expected = ['iya-sts fetch-image layout ' + layout,
      'name ' + e.name, 'dockerfile ' + e.dockerfile,
      'platform linux/amd64'];
    [{ kind: 'stage', value: e.stage }].concat(e.deps).forEach(function (d) {
      if (d.kind === 'file') {
        expected.push(apt.sha256(apt.read(d.value)) + '  ' + d.value);
        return;
      }
      if (d.kind === 'dir') {
        expected.push('--- dir ' + d.value);
        npm.dirFiles(d.value).forEach(function (f) {
          expected.push(apt.sha256(fs.readFileSync(path.join(apt.ROOT, f))) +
                        '  ' + f);
        });
        return;
      }
      if (apt.KINDS.indexOf(d.kind) >= 0) {
        expected.push(apt.imageLine(d.kind, d.value));
        return;
      }
      if (d.kind !== 'stage') {
        expected.push('unexpected ' + d.kind);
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
        ref !== 'ghcr.io/rcbj/iya-sts/mirror/fetch/' + e.name + ':' + tag) {
      off.push(e.name);
    }
  });
  t.check(!!layout && off.length === 0,
          'dependency-images.sh hashes each fetch stage\'s text, its base ' +
          'digest or the tag of the image it is built on, and the files it ' +
          'copies, and the tag and ref follow', 'off: ' + off.join(', '));
  log.debug("Leaving checkHashes().");
}

function checkScratch(t) {
  log.debug("Entering checkScratch().");
  const dir = scratchTree();
  const hash = function (kind, name) {
    return apt.scriptOf(kind, ['hash', name], dir).trim();
  };
  try {
    const node = hash('fetch', 'tests-node');
    const samba = hash('fetch', 'tests-samba-krb5');
    const runner = hash('apt', 'tests-runner');
    const python = hash('fetch', 'tests-python');
    t.check(node === script(['hash', 'tests-node']).trim() &&
            python === script(['hash', 'tests-python']).trim(),
            'a copy of the inputs hashes to the same tags', dir);
    const df = path.join(dir, 'tests/Dockerfile');
    const original = fs.readFileSync(df, 'utf8');
    fs.writeFileSync(df, original.replace(
      /^FROM node:24\.22\.1-bookworm AS node-fetch$/m,
      '# a new comment\nFROM node:24.22.1-bookworm AS node-fetch'));
    t.check(hash('fetch', 'tests-node') === node,
            'a changed comment leaves the tag alone', dir);
    fs.writeFileSync(df, original.replace(/^ENV NODE_SHA256=6/m,
      'ENV NODE_SHA256=7'));
    t.check(hash('fetch', 'tests-node') !== node,
            'a changed checksum moves the tag', dir);
    fs.writeFileSync(df, original.replace(/^(\s+)libcrypt-dev /m,
      '$1libcrypt-dev libxml2-dev '));
    t.check(hash('fetch', 'tests-samba-krb5') !== samba &&
            hash('apt', 'tests-runner') !== runner &&
            hash('fetch', 'tests-python') !== python &&
            hash('fetch', 'tests-node') === node,
            'a changed package in the apt stage a fetch stage is built on ' +
            'moves that fetch stage\'s tag, and the tags built from it, ' +
            'and no other', dir);
    fs.writeFileSync(df, original);
    const req = path.join(dir, 'tests/schemathesis/requirements.txt');
    const reqText = fs.readFileSync(req, 'utf8');
    fs.writeFileSync(req, reqText + '\n');
    t.check(hash('fetch', 'tests-python') !== python &&
            hash('apt', 'tests-runner') === runner,
            'a changed requirements file moves the venvs\' tag and not ' +
            'the runner\'s', dir);
    fs.writeFileSync(req, reqText);
    fs.writeFileSync(df, original.replace(
      /^FROM node:24\.22\.1-bookworm AS node-fetch$/m,
      'FROM node:24.22.1-bookworm AS node-fetch\nCOPY VERSION /VERSION'));
    let refused = false;
    try {
      hash('fetch', 'tests-node');
    } catch (e) {
      log.debug("Caught in checkScratch(): " + ((e && e.message) || e));
      refused = true;
    }
    t.check(refused, 'a -fetch stage that copies a file its row does not ' +
            'name makes the script refuse', dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving checkScratch().");
}

function checkWiring(t, entries) {
  log.debug("Entering checkWiring().");
  const scriptBody = apt.read(apt.SCRIPT);
  const wf = apt.read(apt.WORKFLOW);
  const inputsFiles = [MANIFEST, apt.MIRROR_LIST, apt.SCRIPT, apt.WORKFLOW];
  entries.forEach(function (e) {
    inputsFiles.push(e.dockerfile);
    e.deps.forEach(function (d) {
      if (d.kind === 'file') {
        inputsFiles.push(d.value);
      } else if (d.kind === 'dir') {
        inputsFiles.push(d.value + '/**');
      }
    });
  });
  const unwatched = Array.from(new Set(inputsFiles)).filter(function (f) {
    return wf.indexOf('      - ' + f + '\n') < 0;
  });
  t.check(/^KINDS="apt npm fetch"$/m.test(scriptBody) &&
          /^\s+apt\|npm\|fetch\)$/m.test(scriptBody) &&
          /"\$\{SELF\}" "\$\{dep%%:\*\}" publish "\$\{dep#\*:\}"/
            .test(scriptBody),
          'the script has the fetch kind, and publishes the images a row ' +
          'names before the row', apt.SCRIPT);
  t.check(unwatched.length === 0 &&
          /for kind in apt npm fetch; do/.test(wf),
          'the workflow watches every fetch input and publishes the fetch ' +
          'images', 'unwatched: ' + unwatched.join(', '));
  log.debug("Leaving checkWiring().");
}

function run(t) {
  log.debug("Entering run().");
  const entries = apt.manifest(MANIFEST);
  const compose = apt.read(apt.COMPOSE);
  checkStages(t, entries, apt.mirrored());
  checkCoverage(t, entries, compose);
  checkHashes(t, entries);
  checkScratch(t);
  checkWiring(t, entries);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'fetch_images',
  describe: 'the fetch stages\' images: every download in a dependency ' +
            'stage, retried and pinned, the tag dependency-images.sh ' +
            'computes, and the Dockerfiles, compose and the workflow ' +
            'agreeing with it',
  run: run
};
