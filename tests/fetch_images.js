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
//  1. EVERY `-fetch` STAGE OF A GUARDED DOCKERFILE IS A ROW (so a row
//     deleted, or a stage added without one, is refused by name), and
//     every row's stage is in its Dockerfile once, is called `<x>-fetch`,
//     is the default of its `STS_FETCH_<NAME>` ARG (declared before the
//     first FROM), is selected by some `FROM ${STS_FETCH_<NAME>}`, and is
//     FROM a mirrored base or FROM the selector ARG of a row it names
//     (`apt:<name>`), so its base is in its tag;
//  2. EVERY DOWNLOAD IS RETRIED AND NOTHING ELSE IS: each download command
//     (curl, wget, go install/get/mod download, cargo fetch, pip install)
//     in a RUN or a script it runs is inside a loop of four (or the Go
//     stage's five) that breaks on success, exits on the last and sleeps
//     between, and each build (make, configure, autogen, go build/test,
//     cargo build) is OUTSIDE every such loop, cargo `--offline` and Go
//     `GOPROXY=off` — so a compile error costs one build, not four (#2898's
//     review: four Samba builds were eighty minutes). It copies from the
//     build context exactly what its row names;
//  3. EACH DOWNLOAD IS PINNED BY ITSELF: a curl or wget writes a file of
//     its own (`-o`, `-O`, wget's default name) and an `echo "<sha256>
//     FILE" | sha256sum -c` names that file — one checked download covers
//     no other, and a piped one, or one to standard output, cannot be
//     checked and fails; pip runs with --require-hashes, cargo with
//     --locked, and nothing turns the Go checksum database off;
//  4. NO FETCH IN ANY DOCKERFILE OF THE TREE IS OUTSIDE A STAGE A
//     MANIFEST LISTS (#2854, phase 3: it was tests/Dockerfile and the ones
//     the manifest names) — a fetch being a command that downloads in a
//     RUN, or a script the stage copies from the context and a RUN runs
//     that does. A stage is exempt by being a row of some kind, never by
//     being NAMED like one (an unlisted `extra-fetch` was, until #2898's
//     review); the exemptions are named below with their reasons (the
//     prebuilt images themselves, the cloud deployment images, the Maven
//     driver stages, #2264, and the schema-validation image's offline
//     install), and one with nothing left to exempt fails. checkMutations
//     holds 1 to 4 against the changes that once passed them;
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
// The first words of a command that are shell syntax rather than the
// program: a keyword that opens a clause, and an assignment before it.
const KEYWORD = /^(if|then|else|elif|do|while|until|!|time)$/;
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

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

// The tree the checks read: this checkout, with some files replaced. The
// mutation checks (checkMutations) hand it a changed Dockerfile or script
// and nothing is written; everything else reads the checkout through it.
function reader(overlay) {
  log.debug("Entering reader().");
  const changed = overlay || {};
  const read = function (rel) {
    return Object.prototype.hasOwnProperty.call(changed, rel) ?
      changed[rel] : apt.read(rel);
  };
  log.debug("Leaving reader().");
  return read;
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
function scriptsRun(stage, context, read) {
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
        said += '\n' + scriptText(f, read);
        found = true;
      }
    });
  }
  log.debug("Leaving scriptsRun(). " + out.length);
  return out;
}

// A script's commands: its comment lines dropped, so a comment that names
// curl is not a fetch, and its continuations joined, so a command is one
// line as a RUN's is.
function scriptText(rel, read) {
  log.debug("Entering scriptText(). " + rel);
  const text = (read || apt.read)(rel).split('\n').filter(function (line) {
    return !/^\s*#/.test(line);
  }).join('\n').replace(/\\\n/g, ' ');
  log.debug("Leaving scriptText().");
  return text;
}

// The texts a stage's commands are in: each RUN (its `RUN ` dropped) and
// each script a RUN runs, each named for a problem to say where it is.
function stageTexts(stage, context, read) {
  log.debug("Entering stageTexts().");
  const out = apt.instructions(stage).filter(function (i) {
    return /^RUN\s/.test(i);
  }).map(function (i) {
    return { where: 'a RUN', text: i.replace(/^RUN\s+/, '') };
  });
  scriptsRun(stage, context, read).forEach(function (rel) {
    out.push({ where: rel, text: scriptText(rel, read) });
  });
  log.debug("Leaving stageTexts(). " + out.length);
  return out;
}

// Does this stage download anything, in a RUN or a script a RUN runs?
function fetches(stage, context, read) {
  log.debug("Entering fetches().");
  const inAdd = apt.instructions(stage).some(function (i) {
    return /^ADD\s/.test(i) && FETCH.test(i);
  });
  const found = inAdd || stageTexts(stage, context, read)
    .some(function (x) {
      return FETCH.test(x.text);
    });
  log.debug("Leaving fetches().");
  return found;
}

// A text cut into simple commands at `&&`, `||`, `;`, `|`, a newline, a
// parenthesis, a backquote and `$(`, outside quotes; each with the
// separator that ended it, because a download that ends at `|` is piped.
// The words of each are split the same way, quotes removed. Not a shell
// parser: enough for the commands these stages are written in, and a
// command it cannot read is a problem rather than a pass (a curl whose
// output it cannot name is unpinned). tests/tools/shell-commands.js names
// commands far better, but drops the `for`/`done` and the separators,
// which are exactly what these checks read.
function commands(text) {
  log.debug("Entering commands().");
  const out = [];
  let cur = '';
  let quote = '';
  const push = function (end) {
    if (cur.trim()) {
      out.push({ text: cur.trim(), end: end, words: words(cur) });
    }
    cur = '';
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      cur += c;
      if (c === quote) {
        quote = '';
      }
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      cur += c;
      continue;
    }
    const two = text.substr(i, 2);
    if (two === '&&' || two === '||' || two === '$(') {
      push(two);
      i++;
      continue;
    }
    if (';|\n()`'.indexOf(c) >= 0) {
      push(c);
      continue;
    }
    cur += c;
  }
  push('');
  log.debug("Leaving commands(). " + out.length);
  return out;
}

// A command's words, quotes removed: the program first, with the keywords
// and assignments before it dropped (kept on `env`, which a Go build's
// GOPROXY=off is).
function words(text) {
  log.debug("Entering words().");
  const all = (text.trim().match(/("[^"]*"|'[^']*'|\S)+/g) || [])
    .map(function (w) {
      return w.replace(/"([^"]*)"|'([^']*)'/g, function (_m, a, b) {
        return a !== undefined ? a : b;
      });
    });
  const env = [];
  while (all.length && (KEYWORD.test(all[0]) || ASSIGNMENT.test(all[0]))) {
    const w = all.shift();
    if (ASSIGNMENT.test(w)) {
      env.push(w);
    }
  }
  const out = { env: env, argv: all };
  log.debug("Leaving words().");
  return out;
}

// What a command is to these checks: a download (retried, pinned), a build
// (run once, offline), or neither. A `curl --version` is neither (the
// runner checks Heimdal's curl that way). `go install` builds as well as
// downloads, and is a download: enroll-go-fetch's loop retries it whole.
function kindOf(cmd) {
  log.debug("Entering kindOf().");
  let argv = cmd.words.argv;
  let kind = '';
  if (argv.length > 2 && /^python3?$/.test(path.basename(argv[0])) &&
      argv[1] === '-m') {
    argv = argv.slice(2);
  }
  const prog = argv.length ? path.basename(argv[0]) : '';
  const sub = argv[1] || '';
  if ((prog === 'curl' || prog === 'wget') &&
      argv.indexOf('--version') < 0) {
    kind = 'download';
  } else if (prog === 'go' && (/^(install|get)$/.test(sub) ||
             (sub === 'mod' && argv[2] === 'download'))) {
    kind = 'download';
  } else if (prog === 'cargo' && /^(fetch|install|vendor)$/.test(sub)) {
    kind = 'download';
  } else if (/^pip3?$/.test(prog) && sub === 'install') {
    kind = 'download';
  } else if (prog === 'git' && sub === 'clone') {
    kind = 'download';
  } else if (prog === 'make' || prog === 'configure' ||
             prog === 'autogen.sh' ||
             (prog === 'go' && /^(build|test)$/.test(sub)) ||
             (prog === 'cargo' && sub === 'build')) {
    kind = 'build';
  }
  log.debug("Leaving kindOf(). " + kind);
  return { kind: kind, prog: prog, sub: sub, argv: argv };
}

// The file a curl or wget writes: curl's `-o FILE` (or `--output`, or a
// short-option group ending in o), `-O` (the URL's last segment); wget's
// `-O FILE` (`--output-document`) or, with neither, the URL's last
// segment. '' when it names none or writes to standard output.
function outputOf(what) {
  log.debug("Entering outputOf().");
  const argv = what.argv;
  const url = argv.filter(function (w) {
    return /^(https?|ftp):\/\//.test(w);
  })[0] || '';
  const fromUrl = url.replace(/[?#].*$/, '').split('/').pop();
  let out = what.prog === 'wget' ? fromUrl : '';
  for (let i = 1; i < argv.length; i++) {
    const w = argv[i];
    if (what.prog === 'curl' &&
        (w === '--output' || /^-[A-Za-z]*o$/.test(w))) {
      out = argv[i + 1] || '';
    } else if (what.prog === 'curl' &&
               (w === '--remote-name' || /^-[A-Za-z]*O$/.test(w))) {
      out = fromUrl;
    } else if (what.prog === 'wget' &&
               (w === '--output-document' || w === '-O')) {
      out = argv[i + 1] || '';
    }
  }
  out = out === '-' ? '' : out;
  log.debug("Leaving outputOf(). " + out);
  return out;
}

// The files a text holds to a checksum: each `echo "<sha256>  FILE" |
// sha256sum -c` (FILE as written, variables and all).
function checkedFiles(cmds) {
  log.debug("Entering checkedFiles().");
  const out = new Set();
  cmds.forEach(function (c, i) {
    const next = cmds[i + 1];
    if (c.words.argv[0] === 'echo' && c.end === '|' && next &&
        next.words.argv[0] === 'sha256sum' &&
        /^(-c|--check)$/.test(next.words.argv[1] || '')) {
      const line = c.words.argv.slice(1).join(' ').trim().split(/\s+/);
      if (line.length === 2) {
        out.add(line[1]);
      }
    }
  });
  log.debug("Leaving checkedFiles(). " + out.size);
  return out;
}

// Where each command sits: the loops around it. A loop is a RETRY when it
// is `for <v> in 1 2 3 4` (or the Go stage's five) and its body breaks,
// exits or returns 1, and sleeps; any other loop (Samba's over its
// sources) is just a loop.
function placed(cmds) {
  log.debug("Entering placed().");
  const stack = [];
  const loops = [];
  cmds.forEach(function (c) {
    const head = c.text.replace(/^(do|then|else)\s+/, '');
    c.loops = stack.slice();
    if (/^(for|while|until)\s/.test(head)) {
      const loop = { retry: /^for \w+ in 1 2 3 4( 5)?$/.test(head),
                     body: [] };
      stack.push(loop);
      loops.push(loop);
      return;
    }
    if (/^done$/.test(head)) {
      stack.pop();
      return;
    }
    stack.forEach(function (l) {
      l.body.push(c);
    });
  });
  loops.forEach(function (l) {
    const argv = function (c) {
      return c.words.argv.join(' ');
    };
    l.ok = l.retry && l.body.some(function (c) {
      return argv(c) === 'break';
    }) && l.body.some(function (c) {
      return /^(exit|return) 1$/.test(argv(c));
    }) && l.body.some(function (c) {
      return /^sleep\b/.test(argv(c));
    });
  });
  log.debug("Leaving placed(). " + loops.length);
  return cmds;
}

// Every problem with one text of a -fetch stage: a download not inside a
// retry loop, or not pinned; a build inside one, or not offline. The pin of
// a curl or wget is a `sha256sum -c` naming the file IT wrote: one checked
// download covers no other, and a download with no file of its own (piped,
// or to standard output) cannot be checked at all.
function textProblems(where, text) {
  log.debug("Entering textProblems(). " + where);
  const cmds = placed(commands(text));
  const checked = checkedFiles(cmds);
  const unretried = [];
  const unpinned = [];
  cmds.forEach(function (c) {
    const what = kindOf(c);
    const inRetry = c.loops.some(function (l) {
      return l.ok;
    });
    const say = where + ': ' + what.argv.slice(0, 3).join(' ');
    if (what.kind === 'download' && !inRetry) {
      unretried.push(say + ' is not inside a retry loop');
    }
    if (what.kind === 'build' && c.loops.some(function (l) {
      return l.retry;
    })) {
      unretried.push(say + ' is a build inside a retry loop');
    }
    if (what.prog === 'curl' || what.prog === 'wget') {
      if (what.kind !== 'download') {
        return;
      }
      const file = outputOf(what);
      if (c.end === '|' || !file) {
        unpinned.push(say + ' writes no file of its own to check');
      } else if (!checked.has(file)) {
        unpinned.push(say + ' writes ' + file + ', which no sha256sum -c ' +
                      'names');
      }
    }
    if (/^pip3?$/.test(what.prog) && what.kind === 'download' &&
        what.argv.indexOf('--require-hashes') < 0) {
      unpinned.push(say + ' without --require-hashes');
    }
    if (what.prog === 'cargo' && /^(build|fetch|install)$/.test(what.sub) &&
        what.argv.indexOf('--locked') < 0) {
      unpinned.push(say + ' without --locked');
    }
    if (what.prog === 'git' && what.kind === 'download') {
      unpinned.push(say + ': a clone is held to no checksum');
    }
    // A build runs once, so it may download nothing: the downloads were
    // the loop's.
    if (what.kind === 'build' && what.prog === 'cargo' &&
        what.argv.indexOf('--offline') < 0) {
      unretried.push(say + ' without --offline');
    }
    if (what.kind === 'build' && what.prog === 'go' &&
        c.words.env.indexOf('GOPROXY=off') < 0) {
      unretried.push(say + ' without GOPROXY=off');
    }
  });
  log.debug("Leaving textProblems().");
  return { unretried: unretried, unpinned: unpinned };
}

// The stages a manifest of any kind names, by Dockerfile: the only stages
// the coverage check exempts by being a dependency stage. A stage NAMED
// like one (an unlisted `extra-fetch`) is exempt from nothing.
function listedStages() {
  log.debug("Entering listedStages().");
  const out = {};
  apt.KINDS.forEach(function (kind) {
    apt.manifest('.github/' + kind + '-images.txt').forEach(function (e) {
      out[e.dockerfile] = out[e.dockerfile] || [];
      out[e.dockerfile].push(e.stage);
    });
  });
  log.debug("Leaving listedStages().");
  return out;
}

function exempt(listed, rel, name) {
  log.debug("Entering exempt().");
  const out = (listed[rel] || []).indexOf(name) >= 0 ||
    (EXEMPT[rel] || []).indexOf(name) >= 0;
  log.debug("Leaving exempt().");
  return out;
}

// The guarded Dockerfiles: every one of the tree but EXEMPT_FILES.
function guardedFiles() {
  log.debug("Entering guardedFiles().");
  const out = apt.allDockerfiles().filter(function (rel) {
    return !EXEMPT_FILES[rel];
  });
  log.debug("Leaving guardedFiles(). " + out.length);
  return out;
}

// A Dockerfile's build context: the one a manifest row gives it, the one
// CONTEXTS names, or its own directory (a Dockerfile no row names is
// built from there).
function contextOf(rel) {
  log.debug("Entering contextOf().");
  let out = CONTEXTS[rel] || path.dirname(rel);
  apt.KINDS.forEach(function (kind) {
    apt.manifest('.github/' + kind + '-images.txt').forEach(function (e) {
      if (e.dockerfile === rel) {
        out = e.context;
      }
    });
  });
  log.debug("Leaving contextOf(). " + out);
  return out;
}

// Every problem with the listed stages, and with the -fetch stages of the
// guarded Dockerfiles that are not listed, as lists of strings.
function stageProblems(entries, list, read) {
  log.debug("Entering stageProblems().");
  const parsed = {};
  const p = { bad: [], unlisted: [], unretried: [], copying: [],
              unpinned: [] };
  const parse = function (rel) {
    if (!parsed[rel]) {
      parsed[rel] = apt.stages(read(rel));
    }
    return parsed[rel];
  };
  // 1. every -fetch stage of a guarded Dockerfile is a row: a row deleted,
  // or a stage added without one, is caught here by name.
  guardedFiles().forEach(function (rel) {
    parse(rel).list.forEach(function (s) {
      if (/-fetch$/.test(s.name) && !entries.some(function (e) {
        return e.dockerfile === rel && e.stage === s.name;
      })) {
        p.unlisted.push(rel + ' ' + s.name);
      }
    });
  });
  entries.forEach(function (e) {
    const df = parse(e.dockerfile);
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
      p.bad.push(e.name);
      return;
    }
    const stage = named[0];
    // 2. every download is retried and every build runs once; 3. every
    // download is pinned.
    const texts = stageTexts(stage, e.context, read);
    if (!texts.some(function (x) {
      return FETCH.test(x.text);
    })) {
      p.unretried.push(e.name + ': downloads nothing');
    }
    texts.forEach(function (x) {
      const found = textProblems(x.where, x.text);
      found.unretried.forEach(function (s) {
        p.unretried.push(e.name + ': ' + s);
      });
      found.unpinned.forEach(function (s) {
        p.unpinned.push(e.name + ': ' + s);
      });
    });
    if (/GOSUMDB=off|GONOSUMDB|GONOSUMCHECK|GOINSECURE|-insecure/
      .test(apt.stageText(stage))) {
      p.unpinned.push(e.name + ': the Go checksum database turned off');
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
      p.copying.push(e.name + ': copies ' + sources.join(' ') +
                     ', names ' + listed.join(' '));
    }
  });
  log.debug("Leaving stageProblems().");
  return p;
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
  const p = stageProblems(entries, list, reader());
  t.check(p.bad.length === 0 && p.unlisted.length === 0,
          'every -fetch stage of a guarded Dockerfile is a row, and every ' +
          'row\'s stage is in its Dockerfile once, is <x>-fetch FROM a ' +
          'mirrored base or the image of a row it names, is its ARG\'s ' +
          'default, and is selected by a FROM',
          entries.length + ' image(s); off: ' + p.bad.join(', ') +
          '; no row: ' + p.unlisted.join(', '));
  t.check(p.unretried.length === 0,
          'in a -fetch stage every download is inside a retry loop (four ' +
          'attempts, a wait, exit on the last), and every build runs once, ' +
          'outside one, offline',
          p.unretried.join('; '));
  t.check(p.copying.length === 0,
          'a -fetch stage copies from the context exactly the files its ' +
          'row names, each by name', p.copying.join('; '));
  t.check(p.unpinned.length === 0,
          'what a -fetch stage downloads is pinned: each curl or wget\'s ' +
          'own file by sha256sum -c, pip by --require-hashes, cargo by ' +
          '--locked, the Go checksum database on',
          p.unpinned.join('; '));
  log.debug("Leaving checkStages().");
}

// The stages of the guarded Dockerfiles that fetch and are no listed
// dependency stage and no named exception.
function coverageProblems(_entries, read) {
  log.debug("Entering coverageProblems().");
  const guarded = guardedFiles();
  const listed = listedStages();
  const out = { guarded: guarded, outside: [], seen: 0 };
  guarded.forEach(function (rel) {
    apt.stages(read(rel)).list.forEach(function (s) {
      if (exempt(listed, rel, s.name)) {
        return;
      }
      out.seen++;
      if (fetches(s, contextOf(rel), read)) {
        out.outside.push(rel + ' ' + s.name);
      }
    });
  });
  log.debug("Leaving coverageProblems().");
  return out;
}

function checkCoverage(t, entries, compose) {
  log.debug("Entering checkCoverage().");
  const found = coverageProblems(entries, reader());
  // The guard must be able to see a fetch: the stages it exempts and the
  // dependency stages do.
  const sees = ['enroll-go-fetch', 'samba-krb5-fetch', 'python-fetch',
                'runner-apt', 'runner-npm', 'enroll-java']
    .every(function (name) {
      const s = apt.stages(apt.read('tests/Dockerfile')).list
        .filter(function (x) {
          return x.name === name;
        })[0];
      return s && fetches(s, '.', reader());
    });
  // And a new one of each kind, written into a stage of no kind, is seen;
  // a check of a binary's version is not.
  const synthetic = function (run) {
    return fetches(apt.stages('FROM ubuntu:latest AS tool\nRUN ' + run)
      .list[0], '.', reader());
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
  t.check(found.guarded.length >= 10 && found.seen > 40 && sees && caught &&
          found.outside.length === 0,
          'no download in any of the ' + found.guarded.length + ' guarded ' +
          'Dockerfiles is outside a stage a manifest lists (the ' +
          'exemptions aside, each with its reason)',
          found.seen + ' stage(s) looked at; outside: ' +
          found.outside.join(', '));
  // Each exemption still exempts something: the file is there and fetches,
  // the stage is there and fetches.
  const every = apt.allDockerfiles();
  const stale = [];
  Object.keys(EXEMPT_FILES).forEach(function (rel) {
    if (every.indexOf(rel) < 0 ||
        !apt.stages(apt.read(rel)).list.some(function (s) {
          return fetches(s, contextOf(rel), reader());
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
      if (!s || !fetches(s, contextOf(rel), reader())) {
        stale.push(rel + ' ' + name);
      }
    });
  });
  t.check(stale.length === 0,
          'every exempted Dockerfile and stage is there and still fetches',
          'nothing left to exempt: ' + stale.join(', '));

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

// One text with one passage replaced; it must be there exactly once, so a
// mutation whose anchor moved fails rather than testing nothing.
function replaced(text, from, to) {
  log.debug("Entering replaced().");
  const at = text.indexOf(from);
  if (at < 0 || text.indexOf(from, at + 1) >= 0) {
    log.debug("Leaving replaced(). Anchor not found once.");
    return '';
  }
  log.debug("Leaving replaced().");
  return text.slice(0, at) + to + text.slice(at + from.length);
}

// THE GUARD AGAINST WHAT IT ONCE MISSED (#2898's review): three changes,
// each made to a copy of one file held in memory (reader()'s overlay; the
// checkout is not written), each of which passed an earlier version of
// this file with no failure. An unlisted stage named like a dependency
// stage was exempt by its suffix; one checked download in a RUN or a
// script covered every other.
function checkMutations(t, entries, list) {
  log.debug("Entering checkMutations().");
  const df = apt.read('tests/Dockerfile');
  const heimdal = 'tests/kerberos-interop/build-heimdal.sh';
  const extra = 'FROM node:24.22.1-bookworm AS extra-fetch\n' +
    'RUN curl -o /x https://example.org/x\n\n';
  const anchor = '\nFROM ${STS_APT_TESTS_RUNNER}\n';
  const withStage = replaced(df, anchor, '\n' + extra + anchor.slice(1));
  const d1 = replaced(withStage,
                      'COPY --from=chrome /opt/chrome /opt/chrome\n',
                      'COPY --from=chrome /opt/chrome /opt/chrome\n' +
                      'COPY --from=extra-fetch /x /x\n');
  const chrome = replaced(df, '      && echo "${CHROME_SHA256}  ',
                          '      && curl -fsSL -o extra.zip ' +
                          'https://example.org/extra.zip \\\n' +
                          '      && echo "${CHROME_SHA256}  ');
  const heimdalText = apt.read(heimdal);
  const h = replaced(heimdalText,
                     'echo "$HEIMDAL_COMMIT" > "$OUT/HEIMDAL_COMMIT"\n',
                     'echo "$HEIMDAL_COMMIT" > "$OUT/HEIMDAL_COMMIT"\n' +
                     'curl -fsSL -o extra.tgz https://example.org/x.tgz\n');
  const of = function (overlay) {
    const read = reader(overlay);
    const p = stageProblems(entries, list, read);
    p.outside = coverageProblems(entries, read).outside;
    return p;
  };
  const m1 = d1 ? of({ 'tests/Dockerfile': d1 }) : null;
  t.check(!!m1 && m1.unlisted.indexOf('tests/Dockerfile extra-fetch') >= 0 &&
          m1.outside.indexOf('tests/Dockerfile extra-fetch') >= 0,
          'an unlisted extra-fetch stage with an unchecked curl, copied ' +
          'into the final stage, is refused: it has no row, and its fetch ' +
          'is outside a listed stage',
          m1 ? 'no row: ' + m1.unlisted.join(', ') + '; outside: ' +
               m1.outside.join(', ') : 'the Dockerfile anchor moved');
  const m2 = chrome ? of({ 'tests/Dockerfile': chrome }) : null;
  t.check(!!m2 && m2.unpinned.some(function (s) {
    return /^tests-chrome: .*extra\.zip/.test(s);
  }),
          'a second, unchecked curl in chrome-fetch\'s RUN is unpinned, ' +
          'though that RUN checks two others',
          m2 ? m2.unpinned.join('; ') : 'the chrome anchor moved');
  const overlay = {};
  overlay[heimdal] = h;
  const m3 = h ? of(overlay) : null;
  t.check(!!m3 && m3.unpinned.some(function (s) {
    return s.indexOf('tests-heimdal: ' + heimdal) === 0 &&
      /extra\.tgz/.test(s);
  }) && m3.unretried.some(function (s) {
    return s.indexOf('tests-heimdal: ' + heimdal) === 0;
  }),
          'an unchecked curl added to build-heimdal.sh is unpinned and ' +
          'unretried, though the script checks and retries two others',
          m3 ? m3.unpinned.concat(m3.unretried).join('; ') :
               'the heimdal anchor moved');
  // A row deleted is a stage with no row, by name (it was caught only by a
  // count of ten until #2898's review).
  const fewer = stageProblems(entries.filter(function (e) {
    return e.name !== 'tests-heimdal';
  }), list, reader());
  t.check(fewer.unlisted.indexOf('tests/Dockerfile heimdal-fetch') >= 0,
          'a deleted row leaves its -fetch stage with no row, and is refused',
          'no row: ' + fewer.unlisted.join(', '));
  // A download with no file of its own is unpinned however it is retried:
  // piped into tar, or to standard output.
  const loop = function (body) {
    return 'for i in 1 2 3 4; do ' + body + ' && break; ' +
      '[ "$i" -lt 4 ] || exit 1; sleep 60; done';
  };
  const unnamed = [
    loop('curl -fsSL https://example.org/a.tgz | tar -xz'),
    loop('curl -fsSL https://example.org/a.tgz > a.tgz'),
    loop('wget -qO- https://example.org/a.tgz | tar -xz')
  ].every(function (text) {
    return textProblems('x', text).unpinned.length === 1;
  });
  const named = textProblems('x', loop(
    'curl -fsSL -o a.tgz https://example.org/a.tgz && ' +
    'echo "00  a.tgz" | sha256sum -c -') + ' && make');
  t.check(unnamed && named.unpinned.length === 0 &&
          named.unretried.length === 0,
          'a piped curl or wget, or one to standard output, is unpinned; ' +
          'one held to its own file\'s sha256 and retried, with the build ' +
          'once after the loop, is not', JSON.stringify(named));
  log.debug("Leaving checkMutations().");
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
  checkMutations(t, entries, apt.mirrored());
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
