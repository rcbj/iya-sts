// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_gate.js
//
// ===========================================================================
// NOTHING IRREVERSIBLE HAPPENS FOR A RELEASE WITHOUT AN APPROVAL (#2806,
// rcbj 2026-12-17: "since we can't undo a release on several platforms,
// let's have control gates").
//
// A REGRESSION GUARD, NOT A SECURITY BOUNDARY (#2806, third review). The
// boundary is the `release` environment — its required reviewer, who may
// not be the one who started the run, and the secrets kept in it — and the
// repository's tag rulesets. This test runs on a branch anybody with write
// access can edit, in the same change as the workflow it judges, and it
// trusts scripts by name (the private mirror's, dependency-images.sh,
// maven-deps.sh) and the commands in SAFE by their arguments, so a
// determined change can get past it. What it is for is the honest mistake:
// a publish added to the wrong job, a candidate that grows a `latest`, a
// helper that starts tagging, caught in review before it runs.
//
// A repository environment `release` holds a job until its required
// reviewer approves it. This reads EVERY workflow in .github/workflows, as
// YAML (the `yaml` package: a job written as a flow mapping, a folded `if`
// or a step split over lines is the same job to it as to GitHub), and every
// step's `run`, `uses` and `with`, and holds:
//
//   1. A JOB OUTSIDE `environment: release` PUBLISHES ONLY WHAT ITS
//      ALLOW-LIST NAMES (ALLOWED, below), and a job not listed publishes
//      nothing. "Publishes" is: pushes or copies an image or a registry tag
//      (docker, buildx, imagetools, oras, crane, skopeo, regctl, cosign,
//      podman, buildah, docker/build-push-action unless `push` is literally
//      false), makes or moves a git ref (git push, git tag, the git refs
//      API), creates or changes a GitHub release (gh release, the API, a
//      release action), any other write through `gh` or `gh api` (but
//      `releases/generate-notes`, which makes nothing), an HTTP write to
//      anything but this runner, and any actions/github-script step (code
//      this cannot judge). The candidate's list is the one rcbj set: the
//      images' M.N.O.<build> and M.N.O-candidate, and the git tags
//      v<M.N.O>.<build> (once) and v<M.N.O>-candidate (moved) — never a
//      bare release tag or `latest`. An entry nothing uses is reported too,
//      so a list cannot stay wider than its job (an entry for a workflow an
//      older release line does not have is skipped: one list for all).
//   2. A JOB THAT COULD PUBLISH (a token that writes contents, packages or
//      actions, or the default token; a secret beyond GITHUB_TOKEN and the
//      AWS key, which reaches no registry or repository of these; or
//      secrets passed to a called workflow) RUNS NOTHING THIS CANNOT JUDGE:
//      no command named by an expansion (`$CMD`, `${{ … }}`), no eval,
//      source or `bash -c` of anything but a literal, no heredoc that
//      substitutes, no shell but bash; and none of the commands that run a
//      program through their arguments (find -exec, awk's system() or a
//      pipe, sed's `e`, tar --to-command and its kin, sort
//      --compress-program; trap's action and find -exec's command are
//      judged as commands). Outside `release` such a job also runs only
//      commands this knows (no docker run, create or exec), scripts and
//      node programs its allow-list names, and actions this knows. Text
//      that cannot be judged is REFUSED, never evaluated. Any use of the
//      `secrets` context but `secrets.GITHUB_TOKEN` and the AWS key's two
//      names — `secrets[…]`, `toJSON(secrets)`, `format()` over a secret —
//      makes a job one that could publish.
//   3. A REUSABLE WORKFLOW is judged in its own file (every file is read);
//      a call to one that is not there, or to another repository's, is
//      refused, and so is `secrets: inherit`: a call names the secrets it
//      passes.
//   4. THE FOUR JOBS OF THE RELEASE PATH, exactly: build-container.yml's
//      `release`, release-published.yml's `floats` and point-latest.yml's
//      `point` declare `environment: release` and carry exactly the `if`
//      below (RELEASE_IF, FLOATS_IF, POINT_IF); `candidate` declares no
//      environment and exactly CANDIDATE_IF. The `release`, `floats` and
//      `point` logins to Docker Hub are REQUIRED.
//   4b. A CANDIDATE IS ghcr.io-ONLY BY DECISION (rcbj, 2026-12-17, relayed
//      by the merger): `candidate` logs in to no Docker Hub, references no
//      DOCKERHUB_* secret or variable anywhere in the job, names no
//      docker.io image, and pushes through `push-candidate` only, never
//      the release's two-registry `push`; and `cmd_push_candidate` is
//      exactly one call naming ghcr.io/rcbj.
//   4a. THE OPERATOR'S OVERRIDE, point-latest.yml (rcbj, 2026-12-17): it
//      moves `latest` outside a published release, so it is held tighter
//      than a gated job: its one job is `point`; its token is exactly
//      `contents: read` and `packages: write` (no git ref, tag or release
//      can be written with it) and the workflow's own is `{}`; and although
//      it is in `release`, it publishes ONLY its allow-list entry, `latest`
//      through `publish-images.sh point-latest` — no git tag made or moved,
//      no release, nothing else. In publish-images.sh, `point-latest`
//      reaches no publish but its own.
//   5. tests/tools/publish-images.sh, which those jobs call, is judged as
//      well: each command in it that publishes is allowed in one function
//      only (SCRIPT_PUBLISHES); a function that publishes is called only by
//      the dispatcher, whose branches are each one call of their own
//      function with "$@", or by a call PUBLISHING_CALLS names; each
//      subcommand a job outside `release` calls (the candidate's `load`,
//      `push-candidate`, `git-tag`, …) reaches, through every call, only the
//      publishes ENTRY_REACHES gives it; `push` tags exactly the version
//      and its arguments; no word names `latest` outside the floating-tag
//      functions and the override's (LATEST_FUNCTIONS), compared as bash
//      passes it, so "lat""est" counts; and no
//      command is named by a variable.
//   6. Every check finds what it is for: each mutant below is reported.
//   7. ONE APPROVAL PER RELEASE (#2806): the three jobs in `release` and
//      their tokens, the release job's order, the push trigger and the
//      dispatch's one input; the `starts` job decides a release and
//      `build`'s group (BUILD_GROUP, evaluated for both answers), with no
//      workflow-level group; the repair and the override run on dispatch
//      alone.
//   8. WHAT A GATED JOB MAY RUN IS LISTED, STEP BY STEP (the merger's
//      review of #2885): a script call, a FIXED step with its digest, or a
//      listed action; FIXED_JOBS and FIXED_STEPS also pin the `starts` job
//      and *Work out the release*. Its header, below, says why.
//   9. NO JOB OUTSIDE `release` READS THE SECRETS AS A WHOLE (the merger's
//      re-review of #2885): `secrets[…]` and `toJSON(secrets)` anywhere in
//      such a job, or in a workflow's own env, are refused outright rather
//      than only making the job one that could publish (rule 2), because
//      either one hands every secret of the repository to whatever the
//      job runs, the candidate's Docker Hub token included.
//  10. THE RELEASED PEP COMPILES FROM CRATES FETCHED IN THE RUN (#2854, the
//      merger's review of #2905). build-container.yml's PEP build may name
//      the prebuilt fetch image (mirror/fetch/xacml-pep-cargo) only through
//      the outputs of a step whose `if` is exactly PEP_PREBUILT_IF — a push
//      to develop that publishes nothing — and through nothing else: every
//      `${{ }}` in its build-args and build-contexts is PEP_EXPRESSIONS' or
//      such a step's output, and no literal line names a fetch stage, its
//      context or the mirror's fetch images. A mirror tag is first-come, and
//      cargo trusts what is in its cache, so a run that can publish takes
//      the crates from crates.io, each held to Cargo.lock's checksum.
//
// The shell is read by tests/tools/shell-commands.js (quoting,
// continuations, substitutions, heredocs, case branches; comments are not
// commands).
//
// WHY IN PROCESS: it reads files of the repository; nothing runs. GitHub
// enforces the environment; this keeps a publish from being added outside
// it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');

const fs = require('fs');
const path = require('path');
const YAML = require('yaml');
const shell = require('./tools/shell-commands.js');

// Rule 10: the one condition under which the PEP's build may take the
// prebuilt crates, and the other expressions its args may carry.
const PEP_PREBUILT_IF = "${{ github.event_name == 'push' && " +
  "github.ref == 'refs/heads/develop' && " +
  "steps.release.outputs.kind == 'none' }}";
const PEP_EXPRESSIONS = new Set(['${{ github.sha }}']);

const log = require('bunyan').createLogger({ name: 'release_gate',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const WORKFLOWS = '.github/workflows';
const PUBLISH_SCRIPT = 'tests/tools/publish-images.sh';

const RELEASE_IF = "${{ needs.build.outputs.kind == 'main' || " +
  "needs.build.outputs.kind == 'maintenance' }}";
const CANDIDATE_IF = "${{ needs.build.outputs.kind == 'candidate' }}";
const FLOATS_IF = "${{ github.event_name == 'workflow_dispatch' }}";
const POINT_IF = "${{ github.event_name == 'workflow_dispatch' }}";
const POINT_FILE = 'point-latest.yml';
const FLOATS_FILE = 'release-published.yml';

// What `push` of publish-images.sh always pushes besides its arguments.
const OWN_VERSION = 'image <its own version, M.N.O.build>';

// RULE 1's allow-lists: `file/job` -> what it may publish, the scripts and
// node programs it may run when it could publish, and why. A job IN
// `release` with an entry here is held to it as well (rule 4a).
const ALLOWED = {
  'point-latest.yml/point': {
    why: 'the operator\'s override (rcbj, 2026-12-17): `latest` of both ' +
         'images, in both registries, at an existing tag; approved per ' +
         'run, never lower, no git tag and no release',
    publish: ['image latest (point-latest ${SOURCE})'],
    scripts: []
  },
  'build-container.yml/candidate': {
    why: 'a release candidate (rcbj, 2026-11-19): never a bare release ' +
         'tag, never latest',
    publish: [
      OWN_VERSION,
      'image ${RELEASE_TAG}-candidate',
      'git tag v${VERSION} on ${SHA} (once)',
      'git tag v${RELEASE_TAG}-candidate on ${SHA} (move)'
    ],
    scripts: []
  },
  'aws-cluster.yml/images': {
    why: 'the AWS environment\'s own ECR repository, not a release',
    publish: ['image push ${repo}:${image}'],
    scripts: []
  },
  'testidp-deploy.yml/images': {
    why: 'the test environment\'s own ECR repository, not a release',
    publish: ['image push ${repo}:${image}'],
    scripts: []
  },
  // #2862 renamed apt-images.yml and apt-images.sh: one job now builds the
  // PRIVATE apt AND npm stage images, and the script takes the kind first,
  // from the step's own `for kind in apt npm`, so the gate reads its first
  // argument as `${kind}` (list, ref and publish follow it). Every push the
  // script makes is to ${IMAGE_MIRROR}/<kind>/<name>, the private mirror.
  // runner-host.sh is this repository's own fixed script, read from the
  // commit checked out; `free-disk` removes the runner's unused toolchains
  // and images and pushes nothing.
  'dependency-images.yml/publish': {
    why: 'the PRIVATE apt and npm stage images under ' +
      'ghcr.io/rcbj/iya-sts/mirror',
    publish: [],
    scripts: ['.github/scripts/runner-host.sh free-disk',
      'tests/tools/dependency-images.sh ${kind}']
  },
  'maven-deps.yml/publish': {
    why: 'the PRIVATE maven deps image under ghcr.io/rcbj/iya-sts/mirror',
    publish: [],
    scripts: ['tests/tools/maven-deps.sh inputs',
      'tests/tools/maven-deps.sh ref', 'tests/tools/maven-deps.sh publish']
  },
  'mirror-images.yml/mirror': {
    why: 'the PRIVATE base-image mirror, ghcr.io/rcbj/iya-sts/mirror',
    publish: [],
    scripts: [".github/scripts/mirror-images.sh ${{ inputs.mode || " +
      "'refresh' }}"]
  },
  // #2908: a pull request into develop taking the prerelease marker off a
  // published maintenance release's notes. One branch, named for the
  // release, and its pull request; GITHUB_TOKEN alone, no registry, no
  // tag, no release. The script decides and writes the page only.
  'release-notes-published.yml/unmark': {
    why: 'a branch release/notes-published-M.N.O and its pull request ' +
      'into develop, removing a published release\'s prerelease marker',
    publish: ['git push origin HEAD:refs/heads/${branch}',
      'gh pr create develop ${branch} Release notes: ${release} is pub'],
    scripts: ['node tests/tools/release-notes-published.js']
  },
  'tests.yml/mirror': {
    why: 'the PRIVATE base-image mirror, ghcr.io/rcbj/iya-sts/mirror',
    publish: [],
    scripts: ['.github/scripts/mirror-images.sh missing']
  }
};

// Node programs that read and print and publish nothing, in any job.
const QUIET_NODE = new Set(['tests/tools/release-number.js',
  'tests/tools/release-floats.js', 'tests/tools/release-changelog.js',
  'tests/tools/release-prepare-notes.js']);

// Commands that publish nothing by themselves.
// Commands that publish nothing, WHATEVER THEIR ARGUMENTS (#2806, third
// review: find, awk, sed, tar, sort and trap can each run a program, so
// they are judged by their arguments in judgeCommand() instead).
const SAFE = new Set(['set', 'echo', 'printf', 'test', '[', '[[', 'exit',
  'return', 'continue', 'break', 'true', 'false', ':', 'cat', 'jq', 'grep',
  'tail', 'head', 'tr', 'cut', 'wc', 'ls', 'mkdir', 'cd', 'local',
  'export', 'declare', 'readonly', 'read', 'shift', 'basename', 'dirname',
  'id', 'sleep', 'seq', 'base64', 'gzip', 'gunzip', 'sha256sum', 'date',
  'uname', 'mktemp', 'rm', 'cp', 'mv', 'tee', 'touch', 'chmod', 'kill',
  'wait', 'unset', 'cmp', 'diff', 'xxd', 'shopt']);
// Actions that publish nothing.
const SAFE_ACTIONS = new Set(['actions/checkout', 'actions/setup-node',
  'actions/upload-artifact', 'actions/download-artifact', 'actions/cache',
  'docker/setup-buildx-action', 'docker/setup-qemu-action',
  'docker/login-action', 'docker/metadata-action', 'oras-project/setup-oras',
  // The Pages site: published behind its own `github-pages` environment,
  // and not a release.
  'actions/configure-pages', 'actions/jekyll-build-pages',
  'actions/upload-pages-artifact', 'actions/deploy-pages']);
// Actions that publish a release, a tag or an image whatever they are given.
const PUBLISH_ACTIONS = new Set(['softprops/action-gh-release',
  'ncipollo/release-action', 'actions/create-release',
  'marvinpinto/action-automatic-releases', 'anothrnick/github-tag-action',
  'mathieudutour/github-tag-action', 'rickstaa/action-create-tag',
  'akhilerm/tag-push-action', 'actions/upload-release-asset',
  'svenstaro/upload-release-action', 'stefanzweifel/git-auto-commit-action',
  'ad-m/github-push-action', 'docker/bake-action']);
// Rule 2a's exceptions: jobs that could publish and check out another ref,
// and why. None is on the release path; each publishes only the PRIVATE
// mirror, and an entry nothing uses is reported.
const CHECKOUT_ELSEWHERE = {
  'dependency-images.yml/publish': 'builds the PRIVATE apt and npm stage ' +
    'images of develop and main on a schedule (its matrix ref; ' +
    'apt-images.yml until #2862)',
  'tests.yml/mirror': 'refreshes the PRIVATE base-image mirror from ' +
    'develop on a schedule'
};

// Rule 9: the secrets read as a whole, by index or as JSON; expressions
// are case-insensitive, and so is this.
const WHOLE_SECRETS = /\bsecrets\s*\[|\btojson\s*\(\s*secrets\b/i;

// Secrets that reach no registry, repository or release of these.
const NOT_RELEASE_CREDENTIALS = new Set(['GITHUB_TOKEN',
  'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY']);

function read(rel) {
  log.debug("Entering read().");
  log.debug("Leaving read().");
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

/**
 * Every workflow file: name -> text.
 */
function workflowTexts() {
  log.debug("Entering workflowTexts().");
  const out = {};
  fs.readdirSync(path.join(ROOT, WORKFLOWS)).sort().forEach(function (f) {
    if (/\.ya?ml$/.test(f)) {
      out[f] = read(WORKFLOWS + '/' + f);
    }
  });
  log.debug("Leaving workflowTexts().");
  return out;
}

function norm(s) {
  log.debug("Entering norm().");
  log.debug("Leaving norm().");
  return String(s === undefined || s === null ? '' : s)
    .replace(/\s+/g, ' ').trim();
}

function envName(job) {
  log.debug("Entering envName().");
  const e = job.environment;
  log.debug("Leaving envName().");
  return e && typeof e === 'object' ? norm(e.name) : norm(e);
}

function emptyJudgement() {
  log.debug("Entering emptyJudgement().");
  log.debug("Leaving emptyJudgement().");
  return { publish: [], unjudged: [], unknown: [], scripts: [],
    hubLogins: [], entries: [], checkouts: [] };
}

/**
 * Whether a job's token, or a secret it reads, could publish (rule 2).
 */
function couldPublish(doc, job) {
  log.debug("Entering couldPublish().");
  const perms = job.permissions !== undefined ? job.permissions :
    doc.permissions;
  let writes;
  if (perms === undefined || perms === null || perms === 'write-all') {
    writes = true;
  } else if (typeof perms === 'string') {
    writes = perms !== 'read-all';
  } else {
    writes = ['contents', 'packages', 'actions'].some(function (k) {
      return perms[k] === 'write';
    });
  }
  // Any use of the `secrets` context but `secrets.<NAME>` of a name that
  // reaches no release counts (#2806, third review): `secrets[...]`,
  // `toJSON(secrets)`, `format('{0}', secrets.X)` of another name.
  const text = JSON.stringify(job);
  const exprs = text.match(/\$\{\{[\s\S]*?\}\}/g) || [];
  const secrets = exprs.some(function (e) {
    const rest = e.replace(/\bsecrets\.([A-Za-z0-9_]+)\b/g,
      function (whole, name) {
        return NOT_RELEASE_CREDENTIALS.has(name) ? '' : 'secrets';
      });
    return /\bsecrets\b/.test(rest);
  });
  log.debug("Leaving couldPublish().");
  return writes || secrets || job.secrets !== undefined;
}

/**
 * The words that are not flags; the flags named take a value.
 */
function afterFlags(words, withValue) {
  log.debug("Entering afterFlags().");
  const out = [];
  for (let k = 0; k < words.length; k++) {
    const v = words[k].value;
    if (/^-/.test(v)) {
      if (withValue.has(v)) {
        k++;
      }
      continue;
    }
    out.push(words[k]);
  }
  log.debug("Leaving afterFlags().");
  return out;
}

function values(words) {
  log.debug("Entering values().");
  log.debug("Leaving values().");
  return words.map(function (w) {
    return w.value;
  }).join(' ');
}

function flagValues(words, names) {
  log.debug("Entering flagValues().");
  const out = [];
  words.forEach(function (w, k) {
    names.forEach(function (n) {
      if (w.value === n && words[k + 1]) {
        out.push(words[k + 1].value);
      } else if (w.value.indexOf(n + '=') === 0) {
        out.push(w.value.slice(n.length + 1));
      }
    });
  });
  log.debug("Leaving flagValues().");
  return out;
}

/**
 * Strips what runs the command after it (sudo, env, timeout, xargs…) and
 * leading assignments. Returns the remaining words.
 */
function unwrap(words) {
  log.debug("Entering unwrap().");
  const w = words.slice();
  while (w.length &&
         /^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=/.test(w[0].value)) {
    w.shift();
  }
  while (w.length && w[0].literal) {
    const name = w[0].value;
    if (['sudo', 'nohup', 'time', 'command', 'exec', 'builtin', 'env',
      'timeout', 'xargs'].indexOf(name) < 0) {
      break;
    }
    w.shift();
    while (w.length && (/^-/.test(w[0].value) || (name === 'env' &&
           /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0].value)))) {
      if (name === 'xargs' && /^-[InLPdas]$/.test(w[0].value)) {
        w.shift();
      }
      w.shift();
    }
    if (name === 'timeout') {
      w.shift();
    }
  }
  log.debug("Leaving unwrap().");
  return w;
}

/**
 * One simple command, into `r`: what it publishes, and what about it
 * cannot be judged. `ctx.functions` are the script's own functions.
 */
function judgeCommand(cmd, ctx, r) {
  log.debug("Entering judgeCommand().");
  if (cmd.opaque) {
    r.unjudged.push(cmd.opaque);
    log.debug("Leaving judgeCommand(). Opaque.");
    return;
  }
  const w = unwrap(cmd.words);
  if (!w.length) {
    log.debug("Leaving judgeCommand(). Assignments only.");
    return;
  }
  if (!w[0].literal) {
    r.unjudged.push('a command named by an expansion: ' + w[0].raw);
    log.debug("Leaving judgeCommand(). Expansion.");
    return;
  }
  const name = w[0].value;
  const args = w.slice(1);
  if (name === 'eval' || name === 'source' || name === '.') {
    r.unjudged.push('`' + name + '`, which runs text as a program');
  } else if (['bash', 'sh', 'dash', 'zsh'].indexOf(name) >= 0) {
    judgeShell(name, args, ctx, r);
  } else if (/\//.test(name) || /\.sh$/.test(name)) {
    judgeScriptCall(w[0], args, r);
  } else if (ctx.functions.has(name)) {
    // The script's own function; its body is judged where it is written.
  } else if (['find', 'awk', 'gawk', 'mawk', 'sed', 'tar', 'sort',
    'trap'].indexOf(name) >= 0) {
    judgeRunsAProgram(name, args, ctx, r);
  } else if (name === 'docker' || name === 'podman' || name === 'buildah') {
    judgeDocker(name, args, r);
  } else if (name === 'oras') {
    const sub = afterFlags(args, new Set(['--config', '-a', '--annotation',
      '--artifact-type']));
    const s0 = sub[0] ? sub[0].value : '';
    const s1 = sub[1] ? sub[1].value : '';
    if (['push', 'tag', 'cp', 'copy', 'attach', 'delete'].indexOf(s0) >= 0 ||
        (['manifest', 'blob'].indexOf(s0) >= 0 &&
         ['push', 'delete'].indexOf(s1) >= 0)) {
      r.publish.push('image push via oras ' + values(sub));
    }
  } else if (['crane', 'gcrane', 'skopeo', 'regctl', 'cosign',
    'notation'].indexOf(name) >= 0) {
    const sub = afterFlags(args, new Set());
    if (!sub.length || ['digest', 'manifest', 'config', 'ls', 'catalog',
      'inspect', 'list-tags', 'login', 'version', 'verify', 'tree']
      .indexOf(sub[0].value) < 0) {
      r.publish.push('image push via ' + name + ' ' + values(sub));
    }
  } else if (name === 'gh') {
    judgeGh(args, r);
  } else if (name === 'git') {
    judgeGit(args, r);
  } else if (name === 'curl' || name === 'wget') {
    judgeHttp(name, args, r);
  } else if (name === 'node') {
    const first = args[0];
    if (!first || /^-/.test(first.value)) {
      r.unknown.push('node ' + values(args).slice(0, 40));
    } else if (!QUIET_NODE.has(first.value.replace(/^\.\//, ''))) {
      r.scripts.push('node ' + first.value.replace(/^\.\//, ''));
    }
  } else if (['npm', 'npx', 'yarn', 'pnpm'].indexOf(name) >= 0) {
    if (args.some(function (a) {
      return a.value === 'publish';
    })) {
      r.publish.push(name + ' publish');
    } else {
      r.unknown.push(name + ' ' + values(args).slice(0, 40));
    }
  } else if (!SAFE.has(name)) {
    r.unknown.push(name);
  }
  log.debug("Leaving judgeCommand().");
}

function judgeShell(name, args, ctx, r) {
  log.debug("Entering judgeShell().");
  let k = 0;
  while (k < args.length && /^-/.test(args[k].value)) {
    if (/c/.test(args[k].value) && !/^--/.test(args[k].value)) {
      const prog = args[k + 1];
      if (!prog || !prog.literal) {
        r.unjudged.push('`' + name + ' -c` of an expansion');
      } else {
        judgeScript(prog.value, ctx, r);
      }
      log.debug("Leaving judgeShell(). -c.");
      return;
    }
    if (args[k].value === '-o') {
      k++;
    }
    k++;
  }
  if (k >= args.length) {
    r.unjudged.push('`' + name + '` reading its program from stdin');
  } else {
    judgeScriptCall(args[k], args.slice(k + 1), r);
  }
  log.debug("Leaving judgeShell().");
}

/**
 * The commands that can run a program through their arguments (#2806,
 * third review): find -exec, awk's system() and pipes, sed's `e`, tar's
 * --to-command and its kin, sort's --compress-program, and trap's action.
 * A command they would run is judged as one; anything else that runs text
 * is unjudged.
 */
function judgeRunsAProgram(name, args, ctx, r) {
  log.debug("Entering judgeRunsAProgram().");
  if (name === 'find') {
    for (let k = 0; k < args.length; k++) {
      if (/^-(exec|execdir|ok|okdir)$/.test(args[k].value)) {
        const inner = [];
        k++;
        while (k < args.length && args[k].value !== ';' &&
               args[k].value !== '+') {
          inner.push(args[k]);
          k++;
        }
        r.unjudged.push('find -exec ' + values(inner));
        judgeCommand({ words: inner, fn: null, line: 0 }, ctx, r);
      }
    }
  } else if (name === 'trap') {
    const action = args[0];
    if (action && !/^-/.test(action.value)) {
      if (!action.literal) {
        r.unjudged.push('trap with an action that is an expansion');
      } else {
        judgeScript(action.value, ctx, r);
      }
    }
  } else if (name === 'tar') {
    if (args.some(function (a) {
      return /^--(to-command|use-compress-program|checkpoint-action|info-script|new-volume-script|rsh-command)\b/.test(a.value) ||
        /^-[A-Za-z]*[IF]/.test(a.value);
    })) {
      r.unjudged.push('tar running a program: ' + values(args));
    }
  } else if (name === 'sort') {
    if (args.some(function (a) {
      return /^--compress-program\b/.test(a.value);
    })) {
      r.unjudged.push('sort --compress-program');
    }
  } else if (name === 'sed') {
    const scripts = flagValues(args, ['-e', '--expression']);
    const rest = afterFlags(args, new Set(['-e', '--expression', '-f',
      '--file', '-l', '--line-length']));
    if (args.some(function (a) {
      return /^(-f|--file)(=|$)/.test(a.value);
    })) {
      r.unjudged.push('sed reading its script from a file');
    }
    if (!scripts.length && rest.length) {
      scripts.push(rest[0].value);
    }
    scripts.forEach(function (sc) {
      if (sedRuns(sc)) {
        r.unjudged.push('sed running a command: ' + sc);
      }
    });
  } else {
    // awk: its program is the first word that is not an option.
    if (args.some(function (a) {
      return /^(-f|--file)(=|$)/.test(a.value);
    })) {
      r.unjudged.push(name + ' reading its program from a file');
    }
    const prog = afterFlags(args, new Set(['-F', '-v', '-f', '--file']))[0];
    if (prog && (/\bsystem\s*\(/.test(prog.value) ||
        /(^|[^|])\|([^|]|$)/.test(prog.value))) {
      r.unjudged.push(name + ' running a command: ' + prog.value);
    }
  }
  log.debug("Leaving judgeRunsAProgram().");
}

/**
 * Whether a sed script holds the `e` command or an `s` command with the
 * `e` flag (GNU sed: both run a shell command).
 */
function sedRuns(script) {
  log.debug("Entering sedRuns().");
  const text = String(script);
  if (/(^|[;{}\n])\s*(\d+|\/[^/]*\/|\$)?\s*e(\s|;|$)/.test(text)) {
    log.debug("Leaving sedRuns(). The e command.");
    return true;
  }
  const re = /(?:^|[;{}\n\s])s(.)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const d = m[1];
    let k = m.index + m[0].length;
    let parts = 0;
    while (k < text.length && parts < 2) {
      if (text[k] === '\\') {
        k += 2;
        continue;
      }
      if (text[k] === d) {
        parts++;
      }
      k++;
    }
    const flags = /^[A-Za-z0-9]*/.exec(text.slice(k))[0];
    if (parts === 2 && /e/.test(flags)) {
      log.debug("Leaving sedRuns(). The e flag.");
      return true;
    }
  }
  log.debug("Leaving sedRuns().");
  return false;
}

function judgeDocker(name, args, r) {
  log.debug("Entering judgeDocker().");
  const sub = afterFlags(args, new Set(['--config', '-H', '--host',
    '--context', '-c', '-l', '--log-level']));
  const s0 = sub[0] ? sub[0].value : '';
  const s1 = sub[1] ? sub[1].value : '';
  const s2 = sub[2] ? sub[2].value : '';
  const pushing = args.some(function (a) {
    return a.value === '--push' || /type=registry|push=true/.test(a.value);
  });
  const tags = flagValues(args, ['-t', '--tag']).join(' ');
  if (s0 === 'push' || (s0 === 'image' && s1 === 'push') ||
      (s0 === 'manifest' && s1 === 'push') ||
      (s0 === 'trust' && s1 === 'sign') ||
      (s0 === 'compose' && sub.some(function (a) {
        return a.value === 'push';
      }))) {
    r.publish.push('image push ' + values(sub.slice(s0 === 'push' ? 1 : 2)));
  } else if ((s0 === 'build' || s0 === 'compose' || (s0 === 'buildx' &&
              (s1 === 'build' || s1 === 'bake'))) && pushing) {
    r.publish.push('image push via ' + name + ' build ' + tags);
  } else if (s0 === 'buildx' && s1 === 'imagetools' && s2 === 'create') {
    r.publish.push('image push via imagetools ' + tags);
  } else if (['run', 'create', 'exec'].indexOf(s0) >= 0 ||
             (s0 === 'container' && ['run', 'create', 'exec']
               .indexOf(s1) >= 0)) {
    // A container runs a program of its own, with whatever it is given
    // (#2806, third review): not judged, so unknown where it could publish.
    r.unknown.push(name + ' ' + values(args));
  }
  log.debug("Leaving judgeDocker().");
}

function judgeGh(args, r) {
  log.debug("Entering judgeGh().");
  const sub = afterFlags(args, new Set(['-R', '--repo', '--hostname']));
  const s0 = sub[0] ? sub[0].value : '';
  const s1 = sub[1] ? sub[1].value : '';
  if (s0 === 'api') {
    const rest = args.slice(args.indexOf(sub[0]) + 1);
    const methods = flagValues(rest, ['-X', '--method']);
    const fields = rest.some(function (a) {
      return /^(-f|-F|--field|--raw-field|--input)(=|$)/.test(a.value);
    });
    const method = (methods[0] || (fields ? 'POST' : 'GET')).toUpperCase();
    const where = afterFlags(rest, new Set(['-X', '--method', '-H',
      '--header', '-f', '-F', '--field', '--raw-field', '--jq', '-q',
      '--template', '-t', '--input', '--hostname', '--cache', '-p',
      '--preview']));
    const target = where[0] ? where[0].value : '';
    // generate-notes is a POST that computes text and makes nothing.
    if (method !== 'GET' && method !== 'HEAD' &&
        !(method === 'POST' && /releases\/generate-notes$/.test(target))) {
      r.publish.push('API ' + method + ' ' + target);
    }
  } else if (s0 === 'release') {
    if (['view', 'list', 'download'].indexOf(s1) < 0) {
      r.publish.push('GitHub release ' + values(sub.slice(1)));
    }
  } else {
    const reads = { run: ['view', 'list', 'download', 'watch'],
      pr: ['view', 'list', 'diff', 'checks'], issue: ['view', 'list'],
      workflow: ['view', 'list'], auth: ['status', 'token'],
      repo: ['view'] };
    if (!(reads[s0] && reads[s0].indexOf(s1) >= 0) &&
        s0 !== '--version' && s0 !== 'version') {
      r.publish.push('gh ' + values(sub).slice(0, 60));
    }
  }
  log.debug("Leaving judgeGh().");
}

function judgeGit(args, r) {
  log.debug("Entering judgeGit().");
  const sub = afterFlags(args, new Set(['-C', '-c', '--git-dir',
    '--work-tree']));
  if (sub.length && sub[0].value === 'push') {
    r.publish.push('git push ' + values(sub.slice(1)));
  } else if (sub.length > 1 && sub[0].value === 'tag' &&
             !args.some(function (a) {
               return ['-l', '--list', '-v', '--verify', '--contains',
                 '--points-at', '-n'].indexOf(a.value) >= 0;
             })) {
    r.publish.push('git tag ' + values(sub.slice(1)));
  }
  log.debug("Leaving judgeGit().");
}

function judgeHttp(name, args, r) {
  log.debug("Entering judgeHttp().");
  const writes = args.some(function (a) {
    return /^(-d|--data.*|-F|--form.*|-T|--upload-file|--json|--post-data=?.*|--post-file=?.*|--method=.*)$/.test(a.value);
  }) || flagValues(args, ['-X', '--request', '--method']).some(
    function (m) {
      return !/^(GET|HEAD)$/i.test(m);
    });
  const urls = args.filter(function (a) {
    return /^https?:\/\//.test(a.value);
  });
  // `localhost` is this runner only when nothing reroutes the request: a
  // Unix socket (the Docker daemon's), a proxy or a resolve override make
  // it anywhere (#2806, third review).
  const rerouted = args.some(function (a) {
    return /^(--unix-socket|--abstract-unix-socket|--connect-to|--resolve|--proxy|-x|--preproxy|--socks)/.test(a.value);
  });
  const here = !rerouted && urls.length > 0 && urls.every(function (a) {
    return /^https?:\/\/(localhost|127\.0\.0\.1)[:/]/.test(a.value);
  });
  if (writes && !here) {
    r.publish.push('an HTTP write: ' + name + ' ' + values(args));
  }
  log.debug("Leaving judgeHttp().");
}

/**
 * A call of a script file: publish-images.sh by its subcommands, anything
 * else by its allow-list.
 */
function judgeScriptCall(pathWord, args, r) {
  log.debug("Entering judgeScriptCall().");
  if (!pathWord.literal) {
    r.unjudged.push('a script named by an expansion: ' + pathWord.raw);
    log.debug("Leaving judgeScriptCall(). Expansion.");
    return;
  }
  const file = pathWord.value.replace(/^\.\//, '');
  if (file !== PUBLISH_SCRIPT) {
    r.scripts.push(file + (args[0] ? ' ' + args[0].value : ''));
    log.debug("Leaving judgeScriptCall(). Another script.");
    return;
  }
  const sub = args[0];
  if (!sub || !sub.literal) {
    r.unjudged.push(PUBLISH_SCRIPT + ' with a subcommand that is not ' +
                    'literal');
    log.debug("Leaving judgeScriptCall(). Expansion.");
    return;
  }
  r.entries.push(sub.value);
  const rest = args.slice(1);
  switch (sub.value) {
  case 'push':
  case 'push-candidate':
    r.publish.push(OWN_VERSION);
    rest.forEach(function (a) {
      r.publish.push('image ' + a.value);
    });
    break;
  case 'git-tag':
    r.publish.push('git tag ' + (rest[0] ? rest[0].value : '?') + ' on ' +
      (rest[1] ? rest[1].value : '?') + ' (' +
      (rest[2] ? rest[2].value : '?') + ')');
    break;
  case 'artifacthub':
    r.publish.push('image artifacthub.io (Artifact Hub metadata)');
    break;
  case 'floats':
    r.publish.push('image M.N and latest (floats ' + values(rest) + ')');
    break;
  case 'point-latest':
    r.publish.push('image latest (point-latest ' + values(rest) + ')');
    break;
  case 'docker-hub-login':
    r.hubLogins.push(values(rest));
    break;
  case 'load':
  case 'tag-commit':
  case 'in-run':
  case 'changelog':
  case 'image-version':
  case 'check-held':
    break;
  default:
    r.unjudged.push(PUBLISH_SCRIPT + ' ' + sub.value + ', which it does ' +
                    'not have');
  }
  log.debug("Leaving judgeScriptCall().");
}

/**
 * Every command of a bash script, into `r`; with `ctx.byFunction`, each
 * entry is prefixed with the function it is written in.
 */
function judgeScript(text, ctx, r) {
  log.debug("Entering judgeScript().");
  const parsed = shell.parse(text);
  const fns = new Set(ctx.functions);
  parsed.functions.forEach(function (f) {
    fns.add(f);
  });
  parsed.problems.forEach(function (p) {
    r.unjudged.push('a shell that could not be read: ' + p);
  });
  parsed.commands.forEach(function (c) {
    const one = emptyJudgement();
    judgeCommand(c, { functions: fns }, one);
    Object.keys(one).forEach(function (k) {
      one[k].forEach(function (x) {
        r[k].push(ctx.byFunction ? (c.fn || '-') + ': ' + x : x);
      });
    });
  });
  log.debug("Leaving judgeScript().");
}

/**
 * One step's `uses` and `with`, into `r`.
 */
function judgeAction(step, r) {
  log.debug("Entering judgeAction().");
  const uses = String(step.uses);
  const action = uses.split('@')[0].toLowerCase();
  const w = step.with || {};
  if (/^\.\//.test(uses)) {
    r.unjudged.push('a local action, ' + uses);
  } else if (action === 'docker/build-push-action') {
    if (!(w.push === undefined || w.push === false || w.push === 'false') ||
        /type=registry|push=true/.test(String(w.outputs || ''))) {
      r.publish.push('image push via docker/build-push-action (push: ' +
                     w.push + ') ' + norm(w.tags));
    }
  } else if (action === 'actions/github-script') {
    r.publish.push('an actions/github-script step (code this cannot ' +
                   'judge): ' + norm(w.script).slice(0, 60));
  } else if (PUBLISH_ACTIONS.has(action)) {
    r.publish.push('the action ' + uses);
  } else if (!SAFE_ACTIONS.has(action)) {
    r.unknown.push('the action ' + uses);
  }
  log.debug("Leaving judgeAction().");
}

/**
 * Rule 2a: an actions/checkout step that names another `repository` or a
 * `ref`, into `r.checkouts`. A job that could publish runs the scripts of
 * what it checked out, so it must be this commit's: another ref (a tag, a
 * branch an expression picks) is code the change being reviewed is not.
 */
function checkoutElsewhere(step, r) {
  log.debug("Entering checkoutElsewhere().");
  const action = String(step.uses).split('@')[0].toLowerCase();
  const w = step.with || {};
  if (action === 'actions/checkout') {
    ['repository', 'ref'].forEach(function (k) {
      if (w[k] !== undefined) {
        r.checkouts.push('`' + k + ': ' + norm(w[k]) + '`');
      }
    });
  }
  log.debug("Leaving checkoutElsewhere().");
}

/**
 * Rules 1-3 for one job; returns its findings and its judgement.
 */
function judgeJob(file, name, doc, job, texts, used) {
  log.debug("Entering judgeJob().");
  const out = [];
  const key = file + '/' + name;
  const at = file + ': job `' + name + '`';
  const gated = envName(job) === 'release';
  const capable = couldPublish(doc, job);
  const allowed = ALLOWED[key] || { publish: [], scripts: [] };
  const r = emptyJudgement();
  if (job.secrets === 'inherit') {
    out.push(at + ' passes `secrets: inherit`; name the secrets');
  }
  if (job.uses !== undefined) {
    const m = /^\.\/\.github\/workflows\/([^/@]+\.ya?ml)$/.exec(
      String(job.uses));
    if (!m) {
      out.push(at + ' calls ' + job.uses + ', which cannot be judged here');
    } else if (texts[m[1]] === undefined) {
      out.push(at + ' calls ' + job.uses + ', which is not there to judge');
    }
  }
  const wfShell = doc.defaults && doc.defaults.run && doc.defaults.run.shell;
  const jobShell = job.defaults && job.defaults.run && job.defaults.run.shell;
  (Array.isArray(job.steps) ? job.steps : []).forEach(function (step) {
    if (!step || typeof step !== 'object') {
      return;
    }
    if (step.uses !== undefined) {
      judgeAction(step, r);
      checkoutElsewhere(step, r);
    }
    if (step.run !== undefined) {
      const sh = String(step.shell || jobShell || wfShell || 'bash');
      if (!/^(bash|sh)\b/.test(sh)) {
        r.unjudged.push('a step run by `' + sh + '`');
      } else {
        judgeScript(String(step.run), { functions: new Set() }, r);
      }
    }
  });
  // A gated job is held to an allow-list only when it has one (rule 4a).
  const listed = ALLOWED[key] !== undefined;
  r.publish.forEach(function (p) {
    if (gated && !listed) {
      return;
    }
    if (allowed.publish.indexOf(p) >= 0) {
      used.publish.add(p);
    } else if (gated) {
      out.push(at + ' publishes ' + p + ', beyond its allow-list');
    } else {
      out.push(at + ' publishes ' + p + ' outside environment `release`');
    }
  });
  if (capable) {
    r.unjudged.forEach(function (u) {
      out.push(at + ' could publish, and runs ' + u);
    });
    // Rule 2a: what it runs is this commit's (the coordinator, #2806).
    r.checkouts.forEach(function (c) {
      if (CHECKOUT_ELSEWHERE[key] === undefined) {
        out.push(at + ' could publish, and checks out ' + c);
      } else {
        used.checkouts.add(c);
      }
    });
  }
  if (capable && !gated) {
    r.scripts.forEach(function (s) {
      if (allowed.scripts.indexOf(s) >= 0) {
        used.scripts.add(s);
      } else {
        out.push(at + ' could publish, and runs ' + s + ', which its ' +
                 'allow-list does not name');
      }
    });
    r.unknown.forEach(function (u) {
      out.push(at + ' could publish, and runs ' + u + ', which this gate ' +
               'does not know');
    });
  }
  log.debug("Leaving judgeJob().");
  return { findings: out, judged: r };
}

/**
 * Every finding against rules 1-4, over every workflow: name -> text.
 */
function findings(texts, collect) {
  log.debug("Entering findings().");
  const out = [];
  const used = {};
  const judged = {};
  const docs = {};
  Object.keys(texts).forEach(function (file) {
    let doc;
    try {
      doc = YAML.parse(texts[file]);
    } catch (e) {
      log.debug("Caught in findings(): " + ((e && e.message) || e));
      out.push(file + ': not YAML (' + String(e.message).split('\n')[0] +
               ')');
      return;
    }
    if (!doc || typeof doc !== 'object' || !doc.jobs ||
        typeof doc.jobs !== 'object') {
      out.push(file + ': no jobs to judge');
      return;
    }
    docs[file] = doc;
    // Rule 9: no job outside `release`, and no workflow's own env, reads
    // the secrets as a whole.
    if (doc.env !== undefined && WHOLE_SECRETS.test(canonical(doc.env))) {
      out.push(file + ': the workflow env reads the secrets as a whole ' +
               '(secrets[…] or toJSON(secrets))');
    }
    Object.keys(doc.jobs).forEach(function (name) {
      const j = doc.jobs[name] || {};
      if (envName(j) !== 'release' && WHOLE_SECRETS.test(canonical(j))) {
        out.push(file + ': job `' + name + '` reads the secrets as a whole ' +
                 '(secrets[…] or toJSON(secrets)) outside environment ' +
                 '`release`');
      }
    });
    Object.keys(doc.jobs).forEach(function (name) {
      const key = file + '/' + name;
      used[key] = { publish: new Set(), scripts: new Set(),
        checkouts: new Set() };
      const one = judgeJob(file, name, doc, doc.jobs[name] || {}, texts,
        used[key]);
      out.push.apply(out, one.findings);
      judged[key] = one.judged;
      if (collect && envName(doc.jobs[name] || {}) !== 'release') {
        one.judged.entries.forEach(function (e) {
          collect.entries.add(e);
        });
      }
    });
  });
  Object.keys(ALLOWED).forEach(function (key) {
    // A workflow this branch does not have (an older release line has
    // fewer) leaves its entry unused, so one list serves every line.
    if (texts[key.split('/')[0]] === undefined) {
      return;
    }
    const u = used[key] || { publish: new Set(), scripts: new Set() };
    ALLOWED[key].publish.forEach(function (p) {
      if (!u.publish.has(p)) {
        out.push(key + ': its allow-list names ' + p + ', which it does ' +
                 'not publish');
      }
    });
    ALLOWED[key].scripts.forEach(function (s) {
      if (!u.scripts.has(s)) {
        out.push(key + ': its allow-list names ' + s + ', which it does ' +
                 'not run');
      }
    });
  });
  Object.keys(CHECKOUT_ELSEWHERE).forEach(function (key) {
    if (texts[key.split('/')[0]] !== undefined &&
        !(used[key] && used[key].checkouts.size)) {
      out.push(key + ': CHECKOUT_ELSEWHERE names it, and it checks out ' +
               'no other ref');
    }
  });
  out.push.apply(out, releasePath(docs, judged));
  out.push.apply(out, oneApproval(docs, judged));
  out.push.apply(out, listedSteps(docs));
  log.debug("Leaving findings().");
  return out;
}

/**
 * Rule 4: the three jobs of the release path, exactly.
 */
function releasePath(docs, judged) {
  log.debug("Entering releasePath().");
  const out = [];
  function hold(file, name, env, ifWanted, hub) {
    const doc = docs[file];
    const job = doc && doc.jobs && doc.jobs[name];
    if (!job) {
      out.push(file + ': no `' + name + '` job');
      return;
    }
    if (envName(job) !== env) {
      out.push(file + ': `' + name + '`\'s environment is "' +
               envName(job) + '", not "' + env + '"');
    }
    if (norm(job.if) !== ifWanted) {
      out.push(file + ': `' + name + '`\'s if is "' + norm(job.if) +
               '", not exactly "' + ifWanted + '"');
    }
    const logins = (judged[file + '/' + name] || emptyJudgement()).hubLogins;
    if (hub === null) {
      if (logins.length) {
        out.push(file + ': `' + name + '` logs in to Docker Hub as [' +
                 logins.join('|') + ']: candidates are ghcr.io only, by ' +
                 'decision');
      }
    } else if (logins.length !== 1 || logins[0] !== hub) {
      out.push(file + ': `' + name + '` logs in to Docker Hub as [' +
               logins.join('|') + '], not once as "' + hub + '"');
    }
  }
  hold('build-container.yml', 'release', 'release', RELEASE_IF, '');
  hold('build-container.yml', 'candidate', '', CANDIDATE_IF, null);
  // Rule 4b: the candidate is ghcr.io only, by decision.
  const cand = (docs['build-container.yml'] || { jobs: {} }).jobs.candidate;
  if (cand) {
    const text = JSON.stringify(cand);
    if (/DOCKERHUB/i.test(text)) {
      out.push('build-container.yml: `candidate` references DOCKERHUB: ' +
               'candidates are ghcr.io only, by decision, and are given no ' +
               'Docker Hub credential');
    }
    if (/docker\.io/i.test(text)) {
      out.push('build-container.yml: `candidate` names docker.io: ' +
               'candidates are ghcr.io only, by decision');
    }
    const ent = (judged['build-container.yml/candidate'] ||
      emptyJudgement()).entries;
    if (ent.indexOf('push') >= 0 || ent.indexOf('push-candidate') < 0) {
      out.push('build-container.yml: `candidate` pushes with [' +
               ent.join('|') + '], not `push-candidate` alone (the ' +
               'release\'s `push` reaches Docker Hub)');
    }
  }
  hold('release-published.yml', 'floats', 'release', FLOATS_IF, '');
  // Rule 4a: on a line whose branch has it (an older one may not).
  const point = docs[POINT_FILE];
  if (point) {
    hold(POINT_FILE, 'point', 'release', POINT_IF, '');
    const jobs = Object.keys(point.jobs);
    if (jobs.length !== 1 || jobs[0] !== 'point') {
      out.push(POINT_FILE + ': its jobs are [' + jobs.join('|') + '], not ' +
               '`point` alone');
    }
    if (JSON.stringify(point.permissions) !== '{}') {
      out.push(POINT_FILE + ': the workflow\'s permissions are ' +
               JSON.stringify(point.permissions) + ', not {}');
    }
    const job = point.jobs.point || {};
    const perms = job.permissions;
    if (!perms || typeof perms !== 'object' ||
        JSON.stringify(Object.keys(perms).sort()) !==
          JSON.stringify(['contents', 'packages']) ||
        perms.contents !== 'read' || perms.packages !== 'write') {
      out.push(POINT_FILE + ': `point`\'s permissions are ' +
               JSON.stringify(perms) + ', not exactly contents: read and ' +
               'packages: write');
    }
    // No git tag, ref or release, whatever the allow-list says.
    ((judged[POINT_FILE + '/point'] || emptyJudgement()).publish)
      .forEach(function (p) {
        if (/^git |^API |GitHub release|^the action /.test(p)) {
          out.push(POINT_FILE + ': `point` makes or moves a git tag, ref ' +
                   'or release: ' + p);
        }
      });
    if (norm(point.concurrency && point.concurrency.group) !==
        norm(docs['release-published.yml'] &&
             docs['release-published.yml'].concurrency &&
             docs['release-published.yml'].concurrency.group)) {
      out.push(POINT_FILE + ': its concurrency group is not ' +
               'release-published.yml\'s');
    }
  }
  log.debug("Leaving releasePath().");
  return out;
}

// Rule 7: ONE APPROVAL PER RELEASE (#2806, rcbj 2026-12-17: the only human
// act per release is approving `release`). The jobs in the environment, and
// their tokens, exactly.
const GATED = {
  // `pull-requests: read` for the stale-run check (#2908), never write.
  // `actions: read` for check-held's question whether an earlier release
  // attempt pushed :M.N.O (#3114), never write: `actions: write` would
  // let the job re-run or dispatch workflows.
  'build-container.yml/release': { contents: 'write', packages: 'write',
    'pull-requests': 'read', actions: 'read' },
  'release-published.yml/floats': { contents: 'read', packages: 'write' },
  'point-latest.yml/point': { contents: 'read', packages: 'write' }
};
// What only a release may publish, wherever an allow-list says otherwise.
const RELEASE_PATH = [/^image M\.N and latest/, /^image artifacthub\.io/,
  /^GitHub release /, /^git tag v\$\{RELEASE_TAG\} /,
  /^image \$\{RELEASE_TAG\}$/, /^image latest/];
// The start rule, word for word (whitespace aside): the paths filter on
// exactly VERSION, the tag-absent check, and the kinds it decides.
const KIND_RULE = 'if [ "${STARTS}" = true ] && [ "${REF}" = ' +
  'refs/heads/main ]; then kind=main elif [ "${STARTS}" = true ]; then ' +
  'kind=maintenance';
const KIND_STARTS = '${{ needs.starts.outputs.starts }}';
const PUSH_BRANCHES = JSON.stringify(['main', 'develop', '[0-9]+.[0-9]+.x']);
// 7d: ONLY a run that starts a release is in its line's group (the merger's
// review of #2885): GitHub keeps one pending run per group, so an ordinary
// push in the same group cancelled a waiting release run.
const BUILD_GROUP = "${{ needs.starts.outputs.starts == 'true' && " +
  "format('release-{0}', github.ref_name) || " +
  "format('build-container-{0}', github.run_id) }}";

/**
 * Evaluates BUILD_GROUP's one shape, `${{ needs.J.outputs.O == 'V' &&
 * format('A{0}', X) || format('B{0}', Y) }}`, for an output value and the
 * two contexts; null for any other shape.
 */
function evalGroup(expr, starts, refName, runId) {
  log.debug("Entering evalGroup().");
  const m = norm(expr).match(new RegExp('^\\$\\{\\{ needs\\.starts\\.' +
    "outputs\\.starts == '([a-z]+)' && format\\('([a-z-]*)\\{0\\}', " +
    "github\\.([a-z_]+)\\) \\|\\| format\\('([a-z-]*)\\{0\\}', " +
    'github\\.([a-z_]+)\\) \\}\\}$'));
  if (!m) {
    log.debug("Leaving evalGroup(). Another shape.");
    return null;
  }
  const ctx = { ref_name: refName, run_id: runId };
  log.debug("Leaving evalGroup().");
  return starts === m[1] ? m[2] + ctx[m[3]] : m[4] + ctx[m[5]];
}

/**
 * Rule 7 over every workflow.
 */
function oneApproval(docs, judged) {
  log.debug("Entering oneApproval().");
  const out = [];
  // 7a: exactly the three gated jobs, with exactly their tokens.
  Object.keys(docs).forEach(function (file) {
    Object.keys(docs[file].jobs).forEach(function (name) {
      const key = file + '/' + name;
      const job = docs[file].jobs[name] || {};
      if (envName(job) === 'release' && GATED[key] === undefined) {
        out.push(key + ' is in environment `release`, which holds only ' +
                 Object.keys(GATED).join(', ') + ': each such job asks for ' +
                 'an approval of its own');
      }
      if (GATED[key] !== undefined &&
          JSON.stringify(job.permissions) !== JSON.stringify(GATED[key])) {
        out.push(key + '\'s permissions are ' +
                 JSON.stringify(job.permissions) + ', not exactly ' +
                 JSON.stringify(GATED[key]));
      }
      // 7e: nothing only a release publishes, outside `release`.
      if (envName(job) !== 'release') {
        ((judged[key] || emptyJudgement()).publish).forEach(function (p) {
          if (RELEASE_PATH.some(function (re) {
            return re.test(p);
          })) {
            out.push(key + ' publishes ' + p + ', which only the release ' +
                     'job in environment `release` may');
          }
        });
      }
    });
  });
  const doc = docs['build-container.yml'];
  if (!doc) {
    out.push('build-container.yml is not there');
    log.debug("Leaving oneApproval(). No workflow.");
    return out;
  }
  // 7b: the release job's order: floats only after the push and the tags
  // (and the published release), each before it unconditional on failure.
  const steps = ((doc.jobs.release || {}).steps || []);
  function at(re) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return steps.findIndex(function (st) {
      return st && re.test(String(st.run || ''));
    });
  }
  const floats = at(/publish-images\.sh floats /);
  const push = at(/publish-images\.sh push /);
  const tags = at(/publish-images\.sh git-tag "v\$\{RELEASE_TAG\}"/);
  const published = at(/gh release create /);
  if (floats < 0 || push < 0 || tags < 0 || published < 0 ||
      !(floats > push && floats > tags && floats > published &&
        tags > push && published > tags)) {
    out.push('build-container.yml: `release` must push, then tag, then ' +
             'publish the GitHub release, then run floats (push ' + push +
             ', tags ' + tags + ', release ' + published + ', floats ' +
             floats + ')');
  }
  steps.slice(0, floats + 1).forEach(function (st, k) {
    if (!st) {
      return;
    }
    if (st['continue-on-error'] !== undefined) {
      out.push('build-container.yml: `release` step ' + k + ' (' +
               (st.name || st.uses) + ') carries continue-on-error, so ' +
               'floats could run after it failed');
    }
    if (/always\(\)|failure\(\)|cancelled\(\)/.test(norm(st.if))) {
      out.push('build-container.yml: `release` step ' + k + ' (' +
               (st.name || st.uses) + ') runs whatever came before it: ' +
               norm(st.if));
    }
  });
  if (floats >= 0 && steps[floats].if !== undefined) {
    out.push('build-container.yml: `release`\'s floats step has an `if` (' +
             norm(steps[floats].if) + ')');
  }
  // `release`'s own group was refused here until the re-review of #2885,
  // as one it would hold while it waits for approval. Held as
  // `publish-<M.N.O>` (`publish-<branch>` until #3119) that is the point:
  // it holds back only a second publish of the same release, from either
  // branch, never a build (`build`'s group is `release-<branch>`). Rule 8 pins it exactly (GATED_CONCURRENCY).
  // 7c: the start rule.
  const on = doc.on || doc[true] || {};
  const pushOn = on.push || {};
  if (JSON.stringify(pushOn.branches) !== PUSH_BRANCHES ||
      Object.keys(pushOn).length !== 1) {
    out.push('build-container.yml: its push trigger is ' +
             JSON.stringify(pushOn) + ', not exactly the branches ' +
             PUSH_BRANCHES + ' (the VERSION filter is the start step\'s)');
  }
  const inputs = ((on.workflow_dispatch || {}).inputs) || {};
  if (JSON.stringify(Object.keys(inputs)) !== '["candidate"]') {
    out.push('build-container.yml: its dispatch takes ' +
             JSON.stringify(Object.keys(inputs)) + ', not `candidate` ' +
             'alone (a release is started by the ref only)');
  }
  // The `starts` job is pinned whole (rule 8's FIXED_JOBS), so its one
  // step is release-start.js alone; `build` needs it and reads it.
  const build = doc.jobs.build || {};
  if (norm(build.needs) !== 'starts') {
    out.push('build-container.yml: `build` needs ' +
             JSON.stringify(build.needs) + ', not `starts`');
  }
  const kindStep = (build.steps || []).find(function (st) {
    return st && st.id === 'release';
  });
  if (norm(kindStep && kindStep.run).indexOf(norm(KIND_RULE)) < 0 ||
      norm(kindStep && kindStep.env && kindStep.env.STARTS) !== KIND_STARTS) {
    out.push('build-container.yml: *Work out the release* no longer ' +
             'decides a release only from the `starts` job (' + KIND_RULE +
             ', STARTS ' + KIND_STARTS + ')');
  }
  // 7d: no workflow-wide group; `build`'s is the release line's only for
  // a run that starts a release, and never cancelled in progress.
  if (doc.concurrency !== undefined) {
    out.push('build-container.yml: a workflow-level concurrency group ' +
             JSON.stringify(doc.concurrency) + ' would put every run of a ' +
             'line, not only a release, in one group');
  }
  const c = build.concurrency || {};
  const groups = [evalGroup(c.group, 'true', '1.1.x', '7'),
    evalGroup(c.group, 'false', '1.1.x', '7'),
    evalGroup(c.group, 'true', 'main', '8'),
    evalGroup(c.group, 'false', 'main', '8')];
  if (norm(c.group) !== BUILD_GROUP || c['cancel-in-progress'] !== false ||
      JSON.stringify(groups) !== JSON.stringify(['release-1.1.x',
        'build-container-7', 'release-main', 'build-container-8'])) {
    out.push('build-container.yml: `build`\'s concurrency is ' +
             JSON.stringify(c) + ' (groups ' + JSON.stringify(groups) +
             '), not `release-<branch>` for a release and the run\'s own ' +
             'otherwise, with cancel-in-progress false');
  }
  // 7f: the repair path and the override run only when dispatched.
  [FLOATS_FILE, POINT_FILE].forEach(function (f) {
    const d = docs[f];
    if (d) {
      const keys = Object.keys(d.on || d[true] || {});
      if (JSON.stringify(keys) !== '["workflow_dispatch"]') {
        out.push(f + ' runs on ' + JSON.stringify(keys) + ', not on ' +
                 '`workflow_dispatch` alone');
      }
    }
  });
  log.debug("Leaving oneApproval().");
  return out;
}

// Rule 8: WHAT A GATED JOB MAY RUN IS LISTED HERE, STEP BY STEP (the
// merger's review of #2885). Rule 2a refused a checkout of another ref, and
// a run step could still fetch one (`git checkout FETCH_HEAD -- …`), write
// over the script (`curl -o`, `cp`, `git apply`) or have an artifact land
// in tests/tools. So in every job of environment `release` each step is
// one of:
//   * a SCRIPT CALL: `bash tests/tools/publish-images.sh SUB ARGS` alone
//     on its line, SUB one of the job's GATED_SCRIPTS and ARGS EXACTLY the
//     argument list GATED_SCRIPTS gives it (the re-review: a prefix let
//     `push "${RELEASE_TAG}" latest` move latest past never-lower, and
//     `push 1.0.0` rewrite an old release), the step's keys name, id, if,
//     env and run, and its env only the Docker Hub secrets;
//   * a FIXED step, whose whole text (run, env, if, every key) has the
//     digest FIXED_STEPS names for it;
//   * an ACTION of GATED_ACTIONS at a full commit SHA or at exactly the
//     version listed there (never a branch such as @main), with only the
//     inputs listed there, and a download only into ${{ runner.temp }},
//     with no `.` or `..` segment.
// A step's `if` is GATED_IFS's for its name, exactly, or it has none: the
// `if` on *Publish the images* decides whether the images are pushed at
// all, and `if: false` there would still make the git tags and spend the
// number. Anything else is refused. The job itself carries only
// GATED_JOB_KEYS, its env exactly GATED_ENV's names AND VALUES (no PATH,
// BASH_ENV or NODE_OPTIONS, and no `SHA: ${{ github.event.before }}`), and
// its concurrency exactly GATED_CONCURRENCY's. The WORKFLOW that holds a
// gated job has no `env` (BASH_ENV there runs code in every bash step) and
// no `defaults` (a shell or working directory for every step).
// FIXED_JOBS pins a job whole the same way (`starts`, whose one step is
// release-start.js), and FIXED_STEPS outside a gated job pins the steps a
// release depends on (*Work out the release*: line-below-main, the notes).
// A pin nothing matches is reported with the digest it has now: re-read
// the step, and change the pin in the same commit.
const GATED_SCRIPTS = {
  'build-container.yml/release': { load: '', 'docker-hub-login': '',
    push: '"${RELEASE_TAG}"', artifacthub: '', floats: '"v${RELEASE_TAG}"' },
  'release-published.yml/floats': { 'docker-hub-login': '',
    floats: '"${TAG}"' },
  'point-latest.yml/point': { 'docker-hub-login': '',
    'point-latest': '"${SOURCE}"' }
};
const SCRIPT_ENV = ['DOCKERHUB_USERNAME', 'DOCKERHUB_TOKEN'];
const GATED_ACTIONS = {
  'actions/checkout': { version: 'v7',
    inputs: ['sparse-checkout', 'sparse-checkout-cone-mode'] },
  'actions/download-artifact': { version: 'v8', inputs: ['name', 'path'] },
  'oras-project/setup-oras': { version: 'v2', inputs: [] },
  'docker/setup-buildx-action': { version: 'v4', inputs: [] }
};
const GATED_JOB_KEYS = ['name', 'needs', 'if', 'runs-on', 'environment',
  'permissions', 'env', 'concurrency', 'steps', 'timeout-minutes'];
function needsOutput(name) {
  log.debug("Entering needsOutput().");
  log.debug("Leaving needsOutput().");
  return '${{ needs.build.outputs.' + name + ' }}';
}
const GATED_ENV = {
  'build-container.yml/release': { KIND: needsOutput('kind'),
    VERSION: needsOutput('version'), PEP_VERSION: needsOutput('pep_version'),
    RELEASE_TAG: needsOutput('release'), STS_ID: needsOutput('sts_id'),
    PEP_ID: needsOutput('pep_id'), SHA: '${{ github.sha }}',
    GH_TOKEN: '${{ github.token }}' },
  'release-published.yml/floats': { TAG: '${{ inputs.tag }}',
    GH_TOKEN: '${{ github.token }}' },
  'point-latest.yml/point': { SOURCE: '${{ inputs.source }}' }
};
// The re-review's first point: the release job had no group, so a push and
// the dispatch fallback for one untagged VERSION, approved at nearly the
// same moment, could both pass check-held and push two builds as M.N.O.
// One publish per RELEASE at a time (per branch until #3119, whose third
// review found main and M.N.x could publish one M.N.O at once): the second
// waits, then finds the tags held by the first's build and refuses.
// (GitHub keeps one PENDING job per group, so a third cancels the second
// while it waits; nothing is pushed by a cancelled job.) The other two
// gated jobs share the workflow-level group image-floating-tags (rule 7).
// The release job's group: one publish per release (#3119), keyed on the
// kind (its fourth review): `release` is written on every run, so the
// unkeyed `release || run_id` put a develop push's or a candidate's
// skipped release job into a release's group. The value as YAML reads the
// folded scalar: one line, the breaks turned into spaces.
const PUBLISH_GROUP = "publish-${{ (needs.build.outputs.kind == 'main' || " +
  "needs.build.outputs.kind == 'maintenance') && " +
  'needs.build.outputs.release || github.run_id }}';
// The group's text in build-container.yml, for the mutants.
const PUBLISH_GROUP_YAML = '      group: >-\n' +
  "        publish-${{ (needs.build.outputs.kind == 'main' ||\n" +
  "        needs.build.outputs.kind == 'maintenance') &&\n" +
  '        needs.build.outputs.release || github.run_id }}\n';
const GATED_CONCURRENCY = {
  'build-container.yml/release': {
    group: PUBLISH_GROUP, 'cancel-in-progress': false }
};
const HELD_NOT_PUSHED = "${{ steps.held.outputs.pushed != 'true' }}";
const GATED_IFS = {
  'build-container.yml/release': {
    'Download the images that were built': HELD_NOT_PUSHED,
    'Load them, by the image IDs that were checked': HELD_NOT_PUSHED,
    'Publish the images': HELD_NOT_PUSHED
  }
};
const FIXED_JOBS = {
  'build-container.yml/starts': 'ea41d85e812f428c'
};
const FIXED_STEPS = {
  'build-container.yml/build': {
    // #3119: rule 6 reads develop's VERSION as well as main's, failing
    // closed when either cannot be read, and passes both to
    // release-floats.js --line (was 11da911f829c5374, then 397b31ba62c2bd4d);
    // and on main it asks release-floats.js --main-release, rule 6's
    // main-side half (the reviews of #3122 and #3123).
    'Work out the release': '638a1bc6fc2e2fe9'
  },
  'build-container.yml/release': {
    // #3119's third review: for main it asks release-floats.js
    // --main-release again, so a maintenance branch cut while the run
    // waited is caught (was 6bc64807a0892799).
    'Check the release is still this run\'s': '12df032371393f01',
    'Log in to GitHub Container Registry': '4c70401e4c1517bc',
    'Tag the release in git': '8d6019ef90607456',
    // #3112: the body is release-prepare-notes.js `body ... release`,
    // which fits GitHub's 125,000-character ceiling (was b3be77cfd44759d5).
    'Publish the GitHub release': '433c481c5f7995ff',
    'Mark the GitHub release the latest': 'eb4455d251fd9fb2'
  },
  'release-published.yml/floats': {
    'Log in to GitHub Container Registry': '4c70401e4c1517bc'
  },
  'point-latest.yml/point': {
    'Log in to GitHub Container Registry': '4c70401e4c1517bc'
  }
};
const SCRIPT_CALL = new RegExp('^bash tests/tools/publish-images\\.sh ' +
  '([a-z-]+)((?: (?:"(?:[^"$`\\\\]|\\$\\{[A-Z_]+\\})*"|' +
  '[A-Za-z0-9._-]+))*)$');

/**
 * A value as one canonical string: keys sorted, so a digest of it changes
 * with what the YAML says and not with how it is laid out.
 */
function canonical(v) {
  log.debug("Entering canonical().");
  let out;
  if (Array.isArray(v)) {
    out = '[' + v.map(canonical).join(',') + ']';
  } else if (v && typeof v === 'object') {
    out = '{' + Object.keys(v).sort().map(function (k) {
      return JSON.stringify(k) + ':' + canonical(v[k]);
    }).join(',') + '}';
  } else {
    out = JSON.stringify(v === undefined ? null : v);
  }
  log.debug("Leaving canonical().");
  return out;
}

function digestOf(v) {
  log.debug("Entering digestOf().");
  log.debug("Leaving digestOf().");
  return crypto.createHash('sha256').update(canonical(v)).digest('hex')
    .slice(0, 16);
}

/**
 * Why STEP is not a script call SUBS admits, or '' when it is one.
 */
function scriptCallProblem(step, subs) {
  log.debug("Entering scriptCallProblem().");
  const extra = Object.keys(step).filter(function (k) {
    return ['name', 'id', 'if', 'env', 'run'].indexOf(k) < 0;
  });
  const envExtra = Object.keys(step.env || {}).filter(function (k) {
    return SCRIPT_ENV.indexOf(k) < 0;
  });
  const m = typeof step.run === 'string' ?
    step.run.trim().match(SCRIPT_CALL) : null;
  let problem = '';
  if (!m) {
    problem = 'runs what the gate does not list: ' +
      JSON.stringify(String(step.run).trim().split('\n')[0]);
  } else if (!Object.prototype.hasOwnProperty.call(subs, m[1])) {
    problem = 'calls publish-images.sh ' + m[1] + ', which this job may not';
  } else if (m[2].trim() !== subs[m[1]]) {
    problem = 'calls publish-images.sh ' + m[1] + ' with ' +
      JSON.stringify(m[2].trim()) + ', not exactly ' +
      JSON.stringify(subs[m[1]]);
  } else if (extra.length) {
    problem = 'has ' + extra.join(', ') + ' beside its script call';
  } else if (envExtra.length) {
    problem = 'sets ' + envExtra.join(', ') + ' for its script call';
  }
  log.debug("Leaving scriptCallProblem().");
  return problem;
}

/**
 * Why a `uses:` step is not one GATED_ACTIONS admits, or ''.
 */
function actionProblem(step) {
  log.debug("Entering actionProblem().");
  const action = String(step.uses).split('@')[0].toLowerCase();
  const ref = String(step.uses).split('@').slice(1).join('@');
  const listed = GATED_ACTIONS[action];
  const inputs = listed ? listed.inputs : undefined;
  let problem = '';
  if (listed === undefined) {
    problem = 'uses ' + step.uses + ', which no gated job may';
  } else if (!/^[0-9a-f]{40}$/.test(ref) && ref !== listed.version) {
    problem = 'uses ' + step.uses + ', at neither a full commit SHA nor ' +
      action + '@' + listed.version;
  } else {
    const extraKeys = Object.keys(step).filter(function (k) {
      return ['name', 'id', 'if', 'uses', 'with'].indexOf(k) < 0;
    });
    const extraIn = Object.keys(step.with || {}).filter(function (k) {
      return inputs.indexOf(k) < 0;
    });
    const where = norm((step.with || {}).path);
    if (extraKeys.length) {
      problem = 'has ' + extraKeys.join(', ') + ' beside ' + action;
    } else if (extraIn.length) {
      problem = 'gives ' + action + ' ' + extraIn.join(', ');
    } else if (action === 'actions/download-artifact' &&
        !/^\$\{\{ runner\.temp \}\}(\/(?!\.\.?(\/|$))[A-Za-z0-9._-]+)*$/
          .test(where)) {
      problem = 'downloads into ' + JSON.stringify(where) + ', not under ' +
        '${{ runner.temp }}';
    }
  }
  log.debug("Leaving actionProblem().");
  return problem;
}

/**
 * Rule 8 over every workflow.
 */
function listedSteps(docs) {
  log.debug("Entering listedSteps().");
  const out = [];
  const used = {};
  function job(key) {
    const parts = key.split('/');
    const d = docs[parts[0]];
    return d && d.jobs ? d.jobs[parts[1]] : undefined;
  }
  Object.keys(FIXED_JOBS).forEach(function (key) {
    const j = job(key);
    if (j === undefined) {
      out.push(key + ': FIXED_JOBS pins a job that is not there');
    } else if (digestOf(j) !== FIXED_JOBS[key]) {
      out.push(key + ' changed: FIXED_JOBS pins ' + FIXED_JOBS[key] +
               ', and it is ' + digestOf(j) + ' now. Re-read it, and ' +
               'change the pin in the same commit');
    }
  });
  Object.keys(FIXED_STEPS).forEach(function (key) {
    used[key] = new Set();
    const j = job(key);
    if (j === undefined) {
      out.push(key + ': FIXED_STEPS pins steps of a job that is not there');
      return;
    }
    (j.steps || []).forEach(function (st) {
      const pin = st && st.name !== undefined ?
        FIXED_STEPS[key][st.name] : undefined;
      if (pin !== undefined && digestOf(st) === pin) {
        used[key].add(st.name);
      }
    });
  });
  Object.keys(docs).forEach(function (file) {
    const d = docs[file];
    const holds = Object.keys(d.jobs || {}).some(function (n) {
      return envName(d.jobs[n] || {}) === 'release' ||
        GATED_SCRIPTS[file + '/' + n] !== undefined;
    });
    ['env', 'defaults'].forEach(function (k) {
      if (holds && d[k] !== undefined) {
        out.push(file + ' has a workflow-level `' + k + '`, which no ' +
                 'workflow holding a gated job may');
      }
    });
  });
  Object.keys(GATED_SCRIPTS).forEach(function (key) {
    const j = job(key);
    if (j === undefined) {
      return;
    }
    Object.keys(j).forEach(function (k) {
      if (GATED_JOB_KEYS.indexOf(k) < 0) {
        out.push(key + ' has `' + k + '`, which no gated job may');
      }
    });
    const env = j.env && typeof j.env === 'object' ? j.env : {};
    Object.keys(env).forEach(function (k) {
      if (!Object.prototype.hasOwnProperty.call(GATED_ENV[key], k)) {
        out.push(key + ' sets ' + k + ' for every step, which GATED_ENV ' +
                 'does not list');
      } else if (norm(env[k]) !== GATED_ENV[key][k]) {
        out.push(key + ' sets ' + k + ' to ' + JSON.stringify(norm(env[k])) +
                 ', not ' + JSON.stringify(GATED_ENV[key][k]));
      }
    });
    Object.keys(GATED_ENV[key]).forEach(function (k) {
      if (!Object.prototype.hasOwnProperty.call(env, k)) {
        out.push(key + ' does not set ' + k + ', which GATED_ENV pins');
      }
    });
    if (canonical(j.concurrency) !== canonical(GATED_CONCURRENCY[key])) {
      out.push(key + '\'s concurrency is ' + canonical(j.concurrency) +
               ', not ' + canonical(GATED_CONCURRENCY[key]));
    }
    const ifs = GATED_IFS[key] || {};
    (j.steps || []).forEach(function (st) {
      if (st && typeof st === 'object' && (st.if !== undefined ||
          (st.name !== undefined && ifs[st.name] !== undefined)) &&
          norm(st.if) !== norm(ifs[st.name])) {
        out.push(key + ' step (' + (st.name || st.uses || '?') + ') has ' +
                 'if ' + JSON.stringify(norm(st.if)) + ', not ' +
                 JSON.stringify(norm(ifs[st.name])));
      }
    });
    Object.keys(ifs).forEach(function (name) {
      if (!(j.steps || []).some(function (st) {
        return st && st.name === name;
      })) {
        out.push(key + ': GATED_IFS pins the if of *' + name + '*, which ' +
                 'is gone');
      }
    });
    (j.steps || []).forEach(function (st, n) {
      const at = key + ' step ' + n + ' (' +
        ((st && (st.name || st.uses)) || '?') + ')';
      if (!st || typeof st !== 'object') {
        out.push(at + ' is not a step');
        return;
      }
      if (FIXED_STEPS[key] && st.name !== undefined &&
          used[key].has(st.name) && FIXED_STEPS[key][st.name] ===
          digestOf(st)) {
        return;
      }
      let problem;
      if (st.uses !== undefined) {
        problem = actionProblem(st);
      } else if (st.run !== undefined) {
        problem = scriptCallProblem(st, GATED_SCRIPTS[key]);
        if (problem && FIXED_STEPS[key] &&
            FIXED_STEPS[key][st.name] !== undefined) {
          problem = 'changed: FIXED_STEPS pins ' + FIXED_STEPS[key][st.name] +
            ', and it is ' + digestOf(st) + ' now. Re-read it, and change ' +
            'the pin in the same commit';
        }
      } else {
        problem = 'is neither a run nor a uses step';
      }
      if (problem) {
        out.push(at + ' ' + problem);
      }
    });
  });
  Object.keys(FIXED_STEPS).forEach(function (key) {
    Object.keys(FIXED_STEPS[key]).forEach(function (name) {
      if (used[key] && !used[key].has(name) && job(key) !== undefined) {
        const st = (job(key).steps || []).find(function (x) {
          return x && x.name === name;
        });
        out.push(key + ': the fixed step *' + name + '* ' + (st ?
          'changed: FIXED_STEPS pins ' + FIXED_STEPS[key][name] +
          ', and it is ' + digestOf(st) + ' now. Re-read it, and change ' +
          'the pin in the same commit' : 'is gone'));
      }
    });
  });
  log.debug("Leaving listedSteps().");
  return out;
}

// Rule 5: what publish-images.sh may publish, function by function, and
// what each subcommand may reach. A subcommand not listed reaches nothing
// that publishes.
const SCRIPT_PUBLISHES = {
  push_images: ['image push ${dst}:${tag}'],
  cmd_artifacthub: ['image push via oras push ' +
    'ghcr.io/rcbj/${name}:artifacthub.io'],
  cmd_git_tag: ['API POST repos/${GITHUB_REPOSITORY}/git/refs',
    'API PATCH repos/${GITHUB_REPOSITORY}/git/refs/tags/${name}'],
  float_line: ['image push via imagetools ${registry}/${name}:${tag}'],
  cmd_point_latest: ['image push via imagetools ${registry}/${name}:latest']
};
const ENTRY_REACHES = {
  push: ['push_images'], 'push-candidate': ['push_images'],
  artifacthub: ['cmd_artifacthub'],
  'git-tag': ['cmd_git_tag'], floats: ['float_line']
};
// The calls into a function that publishes, besides the dispatcher's.
const PUBLISHING_CALLS = new Set(['cmd_floats -> float_line',
  'cmd_push -> push_images', 'cmd_push_candidate -> push_images']);
// Rule 4b: the candidate's push, word for word: ghcr.io and nothing else.
const PUSH_CANDIDATE = 'cmd_push_candidate() {\n' +
  '  push_images ghcr.io/rcbj "$@"\n}\n';
// Commands the gate does not otherwise know, allowed where they are.
const SCRIPT_KNOWN = new Set([
  'version_at: docker run --rm --entrypoint cat ${image} version.json'
]);
// The functions that may name `latest`: the floats and the override.
const LATEST_FUNCTIONS = new Set(['float_line', 'cmd_floats',
  'cmd_point_latest']);
// Rule 4a: what the override's subcommand may reach, wherever it is called.
const POINT_REACHES = ['cmd_point_latest'];

/**
 * Rule 5: publish-images.sh itself. `entries` are the subcommands that a
 * job outside the `release` environment calls; what each of them reaches,
 * through every call, is held to ENTRY_REACHES.
 */
function scriptFindings(text, entries) {
  log.debug("Entering scriptFindings().");
  const out = [];
  const parsed = shell.parse(text);
  const fns = new Set(parsed.functions);
  parsed.problems.forEach(function (p) {
    out.push(PUBLISH_SCRIPT + ' could not be read: ' + p);
  });
  // Each command, judged, with the function it is in and what it calls.
  const own = {};
  const calls = {};
  const dispatch = {};
  parsed.commands.forEach(function (c) {
    const where = c.fn || '-';
    const r = emptyJudgement();
    judgeCommand(c, { functions: fns }, r);
    own[where] = own[where] || [];
    r.publish.forEach(function (p) {
      own[where].push(p);
    });
    r.unjudged.forEach(function (u) {
      out.push(PUBLISH_SCRIPT + ': ' + where + ' runs ' + u);
    });
    r.scripts.forEach(function (u) {
      out.push(PUBLISH_SCRIPT + ': ' + where + ' runs ' + u);
    });
    r.unknown.forEach(function (u) {
      if (!SCRIPT_KNOWN.has(where + ': ' + u)) {
        out.push(PUBLISH_SCRIPT + ': ' + where + ' runs ' + u +
                 ', which this gate does not know');
      }
    });
    const w = unwrap(c.words || []);
    if (w.length && w[0].literal && fns.has(w[0].value)) {
      calls[where] = calls[where] || [];
      calls[where].push({ to: w[0].value, args: w.slice(1) });
    }
    if (!c.fn && c.pattern !== undefined) {
      dispatch[c.pattern] = dispatch[c.pattern] || [];
      dispatch[c.pattern].push(w);
    }
    // NEVER `latest` outside the floating-tag functions, however it is
    // quoted: the words are compared as bash would pass them, so
    // "lat""est" is `latest` here too.
    // The subcommand's own name, `point-latest` (and its function's), is
    // not the tag: it is taken out before the test.
    if (!LATEST_FUNCTIONS.has(where) &&
        (c.words || []).some(function (x) {
          return /latest/.test(x.value.replace(/point[-_]latest/g, ''));
        })) {
      out.push(PUBLISH_SCRIPT + ': ' + where + ' names latest: ' +
               values(c.words));
    }
  });
  // Every publish is one its function may make.
  Object.keys(own).forEach(function (f) {
    own[f].forEach(function (p) {
      const short = p.replace(/ artifacthub-repo\.yml.*$/, '');
      if ((SCRIPT_PUBLISHES[f] || []).indexOf(short) < 0) {
        out.push(PUBLISH_SCRIPT + ': ' + f + ': ' + p + ' is not one of ' +
                 'its publishes');
      }
    });
  });
  Object.keys(SCRIPT_PUBLISHES).forEach(function (f) {
    SCRIPT_PUBLISHES[f].forEach(function (p) {
      if (!(own[f] || []).some(function (x) {
        return x.replace(/ artifacthub-repo\.yml.*$/, '') === p;
      })) {
        out.push(PUBLISH_SCRIPT + ': ' + f + ' no longer ' + p);
      }
    });
  });
  // What each function reaches, through every call.
  function reach(f, seen) {
    log.debug("Entering reach().");
    if (!seen.has(f)) {
      seen.add(f);
      (calls[f] || []).forEach(function (c) {
        reach(c.to, seen);
      });
    }
    log.debug("Leaving reach().");
    return seen;
  }
  function publishes(f) {
    log.debug("Entering publishes().");
    log.debug("Leaving publishes().");
    return Array.from(reach(f, new Set())).filter(function (g) {
      return (own[g] || []).length > 0;
    });
  }
  // A function that publishes is called only by the dispatcher, with "$@"
  // or nothing, or by a call PUBLISHING_CALLS names.
  Object.keys(calls).forEach(function (f) {
    calls[f].forEach(function (c) {
      if (!publishes(c.to).length) {
        return;
      }
      const passThrough = c.args.length === 0 || (c.args.length === 1 &&
        c.args[0].value === '$@');
      if (f === '-' ? !passThrough : !PUBLISHING_CALLS.has(f + ' -> ' +
          c.to)) {
        out.push(PUBLISH_SCRIPT + ': ' + f + ' calls ' + c.to + ' ' +
                 values(c.args) + ', which publishes');
      }
    });
  });
  // The dispatcher: each branch ONE call of its own function.
  Object.keys(dispatch).forEach(function (pattern) {
    if (pattern === '*') {
      return;
    }
    const want = 'cmd_' + pattern.replace(/-/g, '_');
    const branch = dispatch[pattern];
    if (branch.length !== 1 || !branch[0].length ||
        branch[0][0].value !== want) {
      out.push(PUBLISH_SCRIPT + ': the `' + pattern + '` branch runs ' +
               branch.map(values).join('; ') + ', not ' + want + ' alone');
    }
  });
  // Each subcommand a job outside `release` calls reaches only its own.
  (entries || []).forEach(function (e) {
    const fn = 'cmd_' + e.replace(/-/g, '_');
    const allowed = ENTRY_REACHES[e] || [];
    reach(fn, new Set()).forEach(function (g) {
      if ((own[g] || []).length && allowed.indexOf(g) < 0) {
        out.push(PUBLISH_SCRIPT + ': `' + e + '` reaches ' + g +
                 ', which publishes ' + own[g].join(', '));
      }
    });
    if (dispatch[e] === undefined) {
      out.push(PUBLISH_SCRIPT + ': `' + e + '` has no branch');
    }
  });
  // Rule 4a: `point-latest` reaches its own publish and no other (no
  // `cmd_git_tag`, no `push`), wherever it is called from.
  if (dispatch['point-latest'] === undefined) {
    out.push(PUBLISH_SCRIPT + ': `point-latest` has no branch');
  }
  reach('cmd_point_latest', new Set()).forEach(function (g) {
    if ((own[g] || []).length && POINT_REACHES.indexOf(g) < 0) {
      out.push(PUBLISH_SCRIPT + ': `point-latest` reaches ' + g +
               ', which publishes ' + own[g].join(', '));
    }
  });
  // `push` tags the version and its arguments, and nothing else.
  if (text.indexOf(PUSH_CANDIDATE) < 0) {
    out.push(PUBLISH_SCRIPT + ': `cmd_push_candidate` is no longer one ' +
             'call naming ghcr.io/rcbj alone (rule 4b)');
  }
  const push = text.slice(text.indexOf('push_images() {'),
    text.indexOf('cmd_push() {'));
  if (push.indexOf('      for tag in "${version}" "$@"; do\n' +
      '        docker tag "${src}" "${dst}:${tag}"\n' +
      '        docker push "${dst}:${tag}"\n      done\n') < 0) {
    out.push(PUBLISH_SCRIPT + ': `push` no longer tags exactly the ' +
             'version and its arguments');
  }
  log.debug("Leaving scriptFindings().");
  return out;
}

/**
 * Rule 10: what is wrong with build-container.yml's PEP build, as strings.
 */
function pepCacheProblems(text) {
  log.debug("Entering pepCacheProblems().");
  const out = [];
  let steps = [];
  try {
    steps = ((((YAML.parse(text) || {}).jobs || {}).build || {}).steps) || [];
  } catch (e) {
    log.debug("Caught in pepCacheProblems(): " + ((e && e.message) || e));
    out.push('build-container.yml does not parse');
  }
  const builds = steps.filter(function (st) {
    return st && st.with && st.with.file === 'xacml-pep/Dockerfile';
  });
  if (builds.length !== 1) {
    out.push(builds.length + ' PEP build step(s), not one');
  }
  const ids = {};
  steps.forEach(function (st) {
    if (st && st.id) {
      ids[st.id] = (ids[st.id] || []).concat([st]);
    }
  });
  builds.forEach(function (b) {
    ['build-args', 'build-contexts'].forEach(function (key) {
      String(b.with[key] || '').split('\n').forEach(function (line) {
        const exprs = line.match(/\$\{\{[\s\S]*?\}\}/g) || [];
        exprs.forEach(function (x) {
          const m = /^\$\{\{ steps\.([A-Za-z0-9_-]+)\.outputs\.(build-args|build-contexts) \}\}$/
            .exec(norm(x));
          if (PEP_EXPRESSIONS.has(norm(x))) {
            return;
          }
          if (!m) {
            out.push(key + ' carries ' + norm(x) + ', which is not listed');
            return;
          }
          const producers = ids[m[1]] || [];
          if (producers.length !== 1 ||
              norm(producers[0].if) !== PEP_PREBUILT_IF) {
            out.push(key + ' takes step ' + m[1] + '\'s output, and that ' +
                     'step runs where a run can publish (its if: ' +
                     norm(producers.length ? producers[0].if : '') + ')');
          }
        });
        const literal = line.replace(/\$\{\{[\s\S]*?\}\}/g, '');
        if (/STS_FETCH_|(^|[\s=])fetch-|mirror\/fetch\//.test(literal)) {
          out.push(key + ' names a fetch image itself: ' + norm(line));
        }
      });
    });
  });
  log.debug("Leaving pepCacheProblems(). " + out.length);
  return out;
}

function checkPepCache(t, texts) {
  log.debug("Entering checkPepCache().");
  const B = 'build-container.yml';
  const b = texts[B];
  const found = pepCacheProblems(b);
  t.check(found.length === 0,
          'the PEP build takes the prebuilt crates only on a push to ' +
          'develop that publishes nothing (rule 10)', found.join('; '));
  const ifLines = "        if: >-\n          ${{ github.event_name == " +
    "'push' &&\n          github.ref == 'refs/heads/develop' &&\n" +
    "          steps.release.outputs.kind == 'none' }}\n";
  const anchor = "          ${{ steps.pep-fetch.outputs.build-contexts }}\n";
  const argsAnchor = "          ${{ steps.pep-fetch.outputs.build-args }}\n";
  [
    ['the prebuilt step without its if',
      replaceOnce(b, ifLines, '')],
    ['the prebuilt step on every run but main\'s',
      replaceOnce(b, ifLines, "        if: ${{ github.ref != " +
        "'refs/heads/main' }}\n")],
    ['the prebuilt step on every push',
      replaceOnce(b, ifLines, "        if: ${{ github.event_name == " +
        "'push' }}\n")],
    ['the cargo image named in the contexts by hand',
      replaceOnce(b, anchor, anchor + '            fetch-xacml-pep-cargo=' +
        'docker-image://ghcr.io/rcbj/iya-sts/mirror/fetch/' +
        'xacml-pep-cargo:abc\n')],
    ['its arg named in the args by hand',
      replaceOnce(b, argsAnchor, argsAnchor +
        '            STS_FETCH_XACML_PEP_CARGO=fetch-xacml-pep-cargo\n')],
    ['the args taking a repository variable',
      replaceOnce(b, argsAnchor, argsAnchor +
        '            ${{ vars.PEP_FETCH }}\n')],
    ['a second step\'s outputs, with no if',
      replaceOnce(replaceOnce(b, '      - name: The PEP\'s crates, from ' +
        'their prebuilt image\n', '      - name: Again\n        id: again\n' +
        '        run: tests/tools/dependency-images.sh fetch action-inputs ' +
        'xacml-pep/Dockerfile >> "$GITHUB_OUTPUT"\n' +
        '      - name: The PEP\'s crates, from their prebuilt image\n'),
        anchor, anchor + '            ${{ steps.again.outputs.' +
        'build-contexts }}\n')]
  ].forEach(function (m) {
    t.check(pepCacheProblems(m[1]).length > 0,
            'reported (rule 10): ' + m[0], pepCacheProblems(m[1]).join('; '));
  });
  log.debug("Leaving checkPepCache().");
}

// -------------------------------------------------------------------------
// The mutants (rule 6): each a change to the real files that must be
// reported.
// -------------------------------------------------------------------------

/**
 * Adds a step at the top of a job's steps, in block style.
 */
function addStep(text, job, stepLines) {
  log.debug("Entering addStep().");
  const at = text.indexOf('\n  ' + job + ':\n');
  const steps = text.indexOf('\n    steps:\n', at);
  if (at < 0 || steps < 0) {
    throw new Error('no job ' + job);
  }
  const cut = steps + '\n    steps:\n'.length;
  log.debug("Leaving addStep().");
  return text.slice(0, cut) + stepLines.map(function (l) {
    return '      ' + l;
  }).join('\n') + '\n' + text.slice(cut);
}

function replaceOnce(text, from, to) {
  log.debug("Entering replaceOnce().");
  if (text.indexOf(from) < 0) {
    throw new Error('mutant anchor missing: ' + from.slice(0, 60));
  }
  log.debug("Leaving replaceOnce().");
  return text.replace(from, to);
}

function mutants(texts) {
  log.debug("Entering mutants().");
  const B = 'build-container.yml';
  const P = 'release-published.yml';
  const N = 'release-notes-published.yml';
  const b = texts[B];
  const L = POINT_FILE;
  const l = texts[L];
  const candidatePush = 'run: bash tests/tools/publish-images.sh ' +
    'push-candidate "${RELEASE_TAG}-candidate"';
  const FLOATS_STEP = '      - name: Move M.N and latest\n' +
    '        id: floats\n        run: bash tests/tools/publish-images.sh ' +
    'floats "v${RELEASE_TAG}"\n';
  const list = [
    ['the release job without its environment', B,
      replaceOnce(b, '\n    environment: release\n', '\n'),
      /`release`'s environment/],
    ['the floating-tag job without its environment', P,
      replaceOnce(texts[P], '\n    environment: release\n', '\n'),
      /`floats`'s environment/],
    ['the release job with `if: ${{ true }}`', B,
      b.replace(/(\n {2}release:\n(?: {4}.*\n)*? {4})if: >-\n.*\n.*\n/,
        '$1if: ${{ true }}\n'), /`release`'s if is "\$\{\{ true \}\}"/],
    ['the candidate job widened', B,
      replaceOnce(b, CANDIDATE_IF,
        "${{ needs.build.outputs.kind == 'candidate' || true }}"),
      /`candidate`'s if/],
    ['the candidate pushing latest', B,
      replaceOnce(b, candidatePush, candidatePush + ' latest'),
      /`candidate` publishes image latest/],
    ['the candidate moving v<M.N.O>', B,
      addStep(b, 'candidate', ['- run: bash tests/tools/publish-images.sh ' +
        'git-tag "v${RELEASE_TAG}" "${SHA}" move']),
      /`candidate` publishes git tag v\$\{RELEASE_TAG\} on/],
    ['the candidate running gh release create', B,
      addStep(b, 'candidate', ['- run: gh release create ' +
        '"v${RELEASE_TAG}" --verify-tag']),
      /`candidate` publishes GitHub release create/],
    ['the candidate asking the API for a release', B,
      addStep(b, 'candidate', ['- run: |',
        '    gh api -X POST "repos/${GITHUB_REPOSITORY}/releases" \\',
        '      -f tag_name="v${RELEASE_TAG}"']),
      /`candidate` publishes API POST repos/],
    ['the candidate with a command hidden in a variable', B,
      addStep(b, 'candidate', ['- env:', '    PUBLISH: docker push',
        '  run: $PUBLISH "ghcr.io/rcbj/iya-sts:latest"']),
      /`candidate` could publish, and runs a command named by an expansion/],
    // Rule 4b: candidates are ghcr.io only, by decision.
    ['the candidate\'s optional Docker Hub login re-added', B,
      addStep(b, 'candidate', ['- env:',
        '    DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}',
        '    DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}',
        '  run: bash tests/tools/publish-images.sh docker-hub-login ' +
        'optional']),
      /`candidate` logs in to Docker Hub/],
    ['the candidate logging in to Docker Hub as required', B,
      addStep(b, 'candidate', ['- run: bash tests/tools/publish-images.sh ' +
        'docker-hub-login']), /`candidate` logs in to Docker Hub/],
    ['the candidate pushing a docker.io name', B,
      addStep(b, 'candidate', ['- run: docker push ' +
        'docker.io/iyasec/iya-sts:"${RELEASE_TAG}-candidate"']),
      /`candidate` names docker\.io/],
    ['a Docker Hub secret in the candidate\'s env', B,
      replaceOnce(b, '      PEP_ID: ${{ needs.build.outputs.pep_id }}\n' +
        '      SHA: ${{ github.sha }}\n      GH_TOKEN: ${{ github.token }}\n' +
        '    steps:\n      - name: Check out\n' +
        '        uses: actions/checkout@v7\n\n      - name: Download',
        '      PEP_ID: ${{ needs.build.outputs.pep_id }}\n' +
        '      SHA: ${{ github.sha }}\n      GH_TOKEN: ${{ github.token }}\n' +
        '      DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n' +
        '    steps:\n      - name: Check out\n' +
        '        uses: actions/checkout@v7\n\n      - name: Download'),
      /`candidate` references DOCKERHUB/],
    ['the candidate using the release\'s two-registry push', B,
      replaceOnce(b, candidatePush, 'run: bash tests/tools/' +
        'publish-images.sh push "${RELEASE_TAG}-candidate"'),
      /`candidate` pushes with \[[^\]]*\], not `push-candidate` alone/],
    ['the release job logging in to Docker Hub as optional', B,
      replaceOnce(b, 'run: bash tests/tools/publish-images.sh ' +
        'docker-hub-login\n', 'run: bash tests/tools/publish-images.sh ' +
        'docker-hub-login optional\n'), /`release` logs in to Docker Hub/],
    ['build running docker image push', B,
      addStep(b, 'build', ['- run: docker image push rcbj/sts:ci']),
      /`build` publishes image push rcbj\/sts:ci/],
    ['build running buildx --push', B,
      addStep(b, 'build', ['- run: >-', '    docker buildx build --push',
        '    -t ghcr.io/rcbj/iya-sts:latest .']),
      /`build` publishes image push via docker build/],
    ['build with build-push-action and push: ${{ expr }}', B,
      addStep(b, 'build', ['- uses: docker/build-push-action@v7',
        '  with:', "    push: ${{ github.ref == 'refs/heads/main' }}",
        '    tags: ghcr.io/rcbj/iya-sts:latest']),
      /`build` publishes image push via docker\/build-push-action/],
    ['build with github-script createRef', B,
      addStep(b, 'build', ['- uses: actions/github-script@v8', '  with:',
        '    script: |', '      await github.rest.git.createRef({',
        "        owner: 'rcbj', repo: 'iya-sts',",
        "        ref: 'refs/tags/v9.9.9', sha: context.sha })"]),
      /`build` publishes an actions\/github-script step/],
    ['build running crane copy', B,
      addStep(b, 'build', ['- run: crane copy a ghcr.io/rcbj/iya-sts:latest']),
      /`build` publishes image push via crane copy/],
    ['build running skopeo copy', B,
      addStep(b, 'build', ['- run: skopeo copy docker://a docker://b']),
      /`build` publishes image push via skopeo copy/],
    ['a new job calling a reusable workflow with secrets: inherit', B,
      b + '\n  sneak:\n    needs: build\n    uses: ' +
        './.github/workflows/reusable.yml\n    secrets: inherit\n',
      /`sneak` passes `secrets: inherit`/],
    // #2806, third review: commands that run a program through their
    // arguments, containers, and a Unix socket behind `localhost`.
    ['the candidate running find -exec docker push', B,
      addStep(b, 'candidate', ['- run: find . -name x -exec docker push ' +
        'ghcr.io/rcbj/iya-sts:latest \\;']),
      /`candidate` publishes image push ghcr.io\/rcbj\/iya-sts:latest/],
    ['the candidate running awk system()', B,
      addStep(b, 'candidate', ['- run: awk \'BEGIN { system("docker push ' +
        'x") }\'']), /`candidate` could publish, and runs awk running/],
    ['the candidate running sed with the e flag', B,
      addStep(b, 'candidate', ['- run: echo x | sed \'s/x/docker push y/e\'']),
      /`candidate` could publish, and runs sed running/],
    ['the candidate running sed\'s e command', B,
      addStep(b, 'candidate', ['- run: echo x | sed \'1e docker push y\'']),
      /`candidate` could publish, and runs sed running/],
    ['the candidate running tar --to-command', B,
      addStep(b, 'candidate', ['- run: tar -xf a.tar ' +
        '--to-command="docker push y"']),
      /`candidate` could publish, and runs tar running/],
    ['the candidate running sort --compress-program', B,
      addStep(b, 'candidate', ['- run: sort --compress-program=./push.sh ' +
        'a']), /`candidate` could publish, and runs sort --compress/],
    ['the candidate trapping a push', B,
      addStep(b, 'candidate', ['- run: trap \'docker push ' +
        'ghcr.io/rcbj/iya-sts:latest\' EXIT']),
      /`candidate` publishes image push ghcr.io\/rcbj\/iya-sts:latest/],
    ['the candidate running docker run', B,
      addStep(b, 'candidate', ['- run: docker run --rm -v ' +
        '/var/run/docker.sock:/s img']),
      /`candidate` could publish, and runs docker run/],
    ['the candidate running docker exec', B,
      addStep(b, 'candidate', ['- run: docker exec c sh -c x']),
      /`candidate` could publish, and runs docker exec/],
    ['build POSTing to the Docker socket as localhost', B,
      addStep(b, 'build', ['- run: curl --unix-socket /var/run/docker.sock ' +
        '-X POST http://localhost/images/x/push']),
      /`build` publishes an HTTP write/],
    // Rule 4a: the operator's override (rcbj, 2026-12-17).
    ['the override without its environment', L,
      replaceOnce(l, '\n    environment: release\n', '\n'),
      /`point`'s environment/],
    ['the override with `if: ${{ true }}`', L,
      replaceOnce(l, POINT_IF, '${{ true }}'), /`point`'s if/],
    ['the override logging in to Docker Hub as optional', L,
      replaceOnce(l, 'publish-images.sh docker-hub-login\n',
        'publish-images.sh docker-hub-login optional\n'),
      /`point` logs in to Docker Hub/],
    ['the override moving a git tag through publish-images.sh', L,
      addStep(l, 'point', ['- run: bash tests/tools/publish-images.sh ' +
        'git-tag v1.2.0 "${GITHUB_SHA}" move']),
      /`point` makes or moves a git tag, ref or release: git tag v1\.2\.0/],
    ['the override making a tag through the API', L,
      addStep(l, 'point', ['- run: gh api -X POST ' +
        '"repos/${GITHUB_REPOSITORY}/git/refs" -f ref=refs/tags/v1.2.0']),
      /`point` makes or moves a git tag, ref or release: API POST/],
    ['the override creating a release', L,
      addStep(l, 'point', ['- run: gh release create v1.2.0']),
      /`point` makes or moves a git tag, ref or release: GitHub release/],
    ['the override also running floats', L,
      addStep(l, 'point', ['- run: bash tests/tools/publish-images.sh ' +
        'floats v1.2.0']),
      /`point` publishes image M\.N and latest \(floats v1\.2\.0\), beyond/],
    ['the override with contents: write', L,
      replaceOnce(l, '\n      contents: read\n', '\n      contents: write\n'),
      /`point`'s permissions are/],
    ['the override with workflow-wide permissions', L,
      replaceOnce(l, '\npermissions: {}\n', '\npermissions: write-all\n'),
      /the workflow's permissions are/],
    ['the override with a second job holding a secret', L,
      l + '\n  sneak:\n    runs-on: ubuntu-latest\n    env:\n' +
        '      T: ${{ secrets.DOCKERHUB_TOKEN }}\n    steps:\n' +
        '      - run: bash tests/tools/publish-images.sh point-latest x\n',
      /`sneak` publishes image latest \(point-latest x\) outside/],
    ['the override in another concurrency group', L,
      replaceOnce(l, 'group: image-floating-tags', 'group: elsewhere'),
      /concurrency group is not/],
    ['the override pointing latest at an expression', L,
      replaceOnce(l, 'point-latest "${SOURCE}"',
        'point-latest "${{ inputs.source }}"'),
      /`point` could publish, and runs|`point` publishes .*beyond/],
    // Rule 7: one approval per release (#2806).
    ['a fourth job in environment `release`', B,
      b + '\n  sneak:\n    needs: build\n    runs-on: ubuntu-latest\n' +
        '    environment: release\n    permissions:\n      contents: read\n' +
        '    steps:\n      - run: echo approve me too\n',
      /build-container\.yml\/sneak is in environment `release`/],
    ['the repair job with contents: write', P,
      replaceOnce(texts[P], '\n      contents: read\n',
        '\n      contents: write\n'),
      /release-published\.yml\/floats's permissions are/],
    ['the release job\'s floats before its push', B,
      replaceOnce(replaceOnce(b, FLOATS_STEP, ''),
        '      - name: Publish the images\n',
        FLOATS_STEP + '      - name: Publish the images\n'),
      /must push, then tag, then publish the GitHub release, then run floats/],
    ['the release job\'s floats before its git tags', B,
      replaceOnce(replaceOnce(b, FLOATS_STEP, ''),
        '      - name: Tag the release in git\n',
        FLOATS_STEP + '      - name: Tag the release in git\n'),
      /must push, then tag, then publish the GitHub release, then run floats/],
    ['the release job\'s floats with if: always()', B,
      replaceOnce(b, FLOATS_STEP, FLOATS_STEP.replace('        id: floats\n',
        '        id: floats\n        if: ${{ always() }}\n')),
      /floats step has an `if`|runs whatever came before it/],
    ['the release job\'s push with continue-on-error', B,
      replaceOnce(b, '      - name: Publish the images\n',
        '      - name: Publish the images\n        continue-on-error: true\n'),
      /carries continue-on-error/],
    // The start rule is release-start.js, and the `starts` job runs it
    // alone (FIXED_JOBS).
    ['`starts=true` hard-coded at the top of the start step', B,
      replaceOnce(b, '        run: node tests/tools/release-start.js\n',
        '        run: |\n          echo starts=true >> "$GITHUB_OUTPUT"\n' +
        '          node tests/tools/release-start.js\n'),
      /build-container\.yml\/starts changed: FIXED_JOBS pins/],
    ['the start step running another script', B,
      replaceOnce(b, 'run: node tests/tools/release-start.js',
        'run: node tests/tools/release-start-lax.js'),
      /build-container\.yml\/starts changed/],
    ['`build` not waiting for `starts`', B,
      replaceOnce(b, '  build:\n    needs: starts\n', '  build:\n'),
      /`build` needs undefined, not `starts`|`build` needs "", not/],
    ['a paths filter on the push trigger', B,
      replaceOnce(b, "    branches: [main, develop, '[0-9]+.[0-9]+.x']\n",
        "    branches: [main, develop, '[0-9]+.[0-9]+.x']\n" +
        '    paths: [VERSION]\n'), /its push trigger is/],
    ['the build_number input back', B,
      replaceOnce(b, '    inputs:\n      # A RELEASE CANDIDATE',
        '    inputs:\n      build_number:\n        type: string\n' +
        '      # A RELEASE CANDIDATE'), /its dispatch takes/],
    ['a release decided without the start step', B,
      replaceOnce(b, 'elif [ "${STARTS}" = true ]; then', 'elif true; then'),
      /\*Work out the release\* no longer decides/],
    ['line-below-main removed from *Work out the release*', B,
      replaceOnce(b, '              node tests/tools/release-floats.js ' +
        '--line "${line}" \\\n', '              true || node ' +
        'tests/tools/release-floats.js --line "${line}" \\\n'),
      /the fixed step \*Work out the release\* changed/],
    // Rule 6 as #3119 has it reads develop's VERSION too, and a step that
    // stopped passing it (so a missing develop read as "not above") is
    // still the fixed step changed.
    ['develop\'s VERSION dropped from the line check', B,
      replaceOnce(b, '                --develop-version ' +
        '"${develop_version}" </dev/null \\\n', '                ' +
        '</dev/null \\\n'),
      /the fixed step \*Work out the release\* changed/],
    // Rule 6's main-side half (#3119): main asks whether its line has a
    // maintenance branch before it releases.
    ['the main-side line check removed from *Work out the release*', B,
      replaceOnce(b, '              node tests/tools/release-floats.js ' +
        '--main-release \\\n', '              true || node ' +
        'tests/tools/release-floats.js --main-release \\\n'),
      /the fixed step \*Work out the release\* changed/],
    ['`--main` dropped from *Work out the release*', B,
      replaceOnce(b, '              on_main=--main\n', '              :\n'),
      /the fixed step \*Work out the release\* changed/],
    ['the release group cancelled in progress', B,
      replaceOnce(b, '      cancel-in-progress: false\n',
        '      cancel-in-progress: true\n'), /`build`'s concurrency is/],
    ['one repository-wide release group', B,
      replaceOnce(b, "format('release-{0}', github.ref_name)", "'release'"),
      /`build`'s concurrency is/],
    ['every run of a line in its release group', B,
      replaceOnce(b, "needs.starts.outputs.starts == 'true' && ", ''),
      /`build`'s concurrency is/],
    ['a workflow-level group back', B,
      replaceOnce(b, '\npermissions: {}\n', '\nconcurrency:\n  group: ' +
        "release-${{ github.ref_name }}\n  cancel-in-progress: false\n" +
        '\npermissions: {}\n'), /a workflow-level concurrency group/],
    ['the release job in the build\'s group', B,
      replaceOnce(b, PUBLISH_GROUP_YAML,
        '      group: release-${{ github.ref_name }}\n'),
      /release's concurrency is .*"release-/],
    // The review's pins: each a change to a FIXED step or a new step in a
    // gated job, caught by rule 8.
    ['the check-held call removed', B,
      replaceOnce(b, '          held="$(bash tests/tools/publish-images.sh ' +
        'check-held)"\n', ''),
      /\(Check the release is still this run's\) changed/],
    // #2908: the stale-run check, each half, is part of the pinned step.
    ['the stale-run check\'s VERSION half removed', B,
      replaceOnce(b, '               ! git merge-base --is-ancestor ' +
        '"${newest}" "${SHA}"; then\n', '               false; then\n'),
      /\(Check the release is still this run's\) changed/],
    ['the stale-run check\'s notes half removed', B,
      replaceOnce(b, '            if ! node tests/tools/release-prepare-' +
        'notes.js stale \\\n', '            if false && node tests/tools/' +
        'release-prepare-notes.js stale \\\n'),
      /\(Check the release is still this run's\) changed/],
    ['the release job given pull-requests: write for it', B,
      replaceOnce(b, '      pull-requests: read\n',
        '      pull-requests: write\n'),
      /build-container\.yml\/release's permissions are/],
    ['the tag-names-another-commit guard removed', B,
      replaceOnce(b, '            if [ -n "${at}" ] && ' +
        '[ "${at}" != "${SHA}" ]; then\n', '            if false; then\n'),
      /\(Check the release is still this run's\) changed/],
    ['`--latest` for `--latest=false`', B,
      replaceOnce(b, '--latest=false --title', '--latest --title'),
      /\(Publish the GitHub release\) changed/],
    ['the GitHub release marked the latest unconditionally', B,
      replaceOnce(b, '          if [ -n "${LATEST_MOVED}" ]; then\n',
        '          if true; then\n'),
      /\(Mark the GitHub release the latest\) changed/],
    ['the latest mark fed a constant', B,
      replaceOnce(b, '          LATEST_MOVED: ${{ steps.floats.outputs.' +
        'latest_moved }}\n', '          LATEST_MOVED: v9.9.9\n'),
      /\(Mark the GitHub release the latest\) changed/],
    ['`release:` re-added to release-published.yml', P,
      replaceOnce(texts[P], '\non:\n  workflow_dispatch:\n',
        '\non:\n  release:\n    types: [released]\n  workflow_dispatch:\n'),
      /release-published\.yml runs on \["release","workflow_dispatch"\]/],
    // Rule 8: the bypasses of rule 2a by a run step, each refused.
    ['the release job checking the script out of FETCH_HEAD', B,
      addStep(b, 'release', ['- run: git fetch origin develop && git ' +
        'checkout FETCH_HEAD -- tests/tools/publish-images.sh']),
      /release step 0 \(\?\) runs what the gate does not list/],
    ['the release job checking out FETCH_HEAD whole', B,
      addStep(b, 'release', ['- run: git checkout -f FETCH_HEAD']),
      /release step 0 \(\?\) runs what the gate does not list/],
    ['the release job curling over the script', B,
      addStep(b, 'release', ['- run: curl -sSo tests/tools/publish-images.sh ' +
        'https://example.invalid/p.sh']),
      /release step 0 \(\?\) runs what the gate does not list/],
    ['the release job downloading an artifact into tests/tools', B,
      addStep(b, 'release', ['- uses: actions/download-artifact@v8',
        '  with:', '    name: tools', '    path: tests/tools']),
      new RegExp('release step 0 \\(actions/download-artifact@v8\\) ' +
        'downloads into "tests/tools"')],
    ['the release job copying over the script', B,
      addStep(b, 'release', ['- run: cp /tmp/p.sh ' +
        'tests/tools/publish-images.sh']),
      /release step 0 \(\?\) runs what the gate does not list/],
    ['the release job applying a patch', B,
      addStep(b, 'release', ['- run: git apply /tmp/x.patch']),
      /release step 0 \(\?\) runs what the gate does not list/],
    ['a patch applied inside a fixed step', B,
      replaceOnce(b, '          bash tests/tools/publish-images.sh git-tag ' +
        '"v${VERSION}" "${SHA}" once\n', '          git apply /tmp/x.patch\n' +
        '          bash tests/tools/publish-images.sh git-tag "v${VERSION}" ' +
        '"${SHA}" once\n'), /\(Tag the release in git\) changed/],
    ['a script call with a second command', B,
      replaceOnce(b, 'run: bash tests/tools/publish-images.sh artifacthub',
        'run: bash tests/tools/publish-images.sh artifacthub; git apply x'),
      /\(Publish Artifact Hub repository metadata\) runs what the gate/],
    ['a script call with PATH in its env', B,
      replaceOnce(b, '      - name: Publish the images\n',
        '      - name: Publish the images\n        env:\n' +
        '          PATH: /tmp/evil:/usr/bin\n'),
      /\(Publish the images\) sets PATH for its script call/],
    ['BASH_ENV for the whole release job', B,
      replaceOnce(b, '      GH_TOKEN: ${{ github.token }}\n    steps:\n' +
        '      - name: Check out\n        uses: actions/checkout@v7\n\n' +
        '      # AND THE RELEASE',
        '      GH_TOKEN: ${{ github.token }}\n      BASH_ENV: /tmp/x\n' +
        '    steps:\n      - name: Check out\n' +
        '        uses: actions/checkout@v7\n\n      # AND THE RELEASE'),
      /release sets BASH_ENV for every step/],
    ['the release job running a script call it may not', B,
      addStep(b, 'release', ['- run: bash tests/tools/publish-images.sh ' +
        'point-latest 1.2.0-candidate']),
      /release step 0 \(\?\) calls publish-images\.sh point-latest/],
    ['the repair job given a defaults block', P,
      replaceOnce(texts[P], '\n    environment: release\n',
        '\n    environment: release\n    defaults:\n      run:\n' +
        '        working-directory: /tmp\n'),
      /floats has `defaults`, which no gated job may/],
    ['the override with a step of its own', L,
      addStep(l, 'point', ['- run: echo hello']),
      /point step 0 \(\?\) runs what the gate does not list/],
    ['the candidate running floats', B,
      addStep(b, 'candidate', ['- run: bash tests/tools/publish-images.sh ' +
        'floats "v${RELEASE_TAG}"']),
      /candidate publishes image M\.N and latest .*only the release job/],
    ['the candidate creating the GitHub release', B,
      addStep(b, 'candidate', ['- run: gh release create "v${RELEASE_TAG}"']),
      /candidate publishes GitHub release create .*only the release job/],
    // Rule 2a: a job that could publish runs this commit's code only.
    ['the release job checking out another ref', B,
      replaceOnce(b, '    steps:\n      - name: Check out\n' +
        '        uses: actions/checkout@v7\n\n      # AND THE RELEASE IS STILL',
        '    steps:\n      - name: Check out\n' +
        '        uses: actions/checkout@v7\n        with:\n' +
        '          ref: develop\n\n      # AND THE RELEASE IS STILL'),
      /`release` could publish, and checks out `ref: develop`/],
    ['the candidate checking out another repository', B,
      addStep(b, 'candidate', ['- uses: actions/checkout@v7', '  with:',
        '    repository: someone/else']),
      /`candidate` could publish, and checks out `repository: someone\/else`/],
    ['the repair job checking out a tag', P,
      replaceOnce(texts[P], '          sparse-checkout: |\n',
        '          ref: v1.1.0\n          sparse-checkout: |\n'),
      /`floats` could publish, and checks out `ref: v1\.1\.0`/],
    // The merger's re-review of #2885: each passed the gate before.
    ['the release job without its publish group', B,
      replaceOnce(b, '    concurrency:\n' + PUBLISH_GROUP_YAML +
        '      cancel-in-progress: false\n', ''),
      /release's concurrency is null/],
    ['the publish group cancelled in progress', B,
      replaceOnce(b, PUBLISH_GROUP_YAML +
        '      cancel-in-progress: false\n', PUBLISH_GROUP_YAML +
        '      cancel-in-progress: true\n'),
      /release's concurrency is .*"cancel-in-progress":true/],
    ['one publish group per run', B,
      replaceOnce(b, PUBLISH_GROUP_YAML,
        '      group: publish-${{ github.run_id }}\n'),
      /release's concurrency is .*"publish-\$\{\{ github\.run_id/],
    // #3119's third review: per branch, main and M.N.x could publish one
    // M.N.O at once.
    ['rule 6\'s main-side half not asked again at publish time', B,
      replaceOnce(b, '            if [ "${KIND}" = main ]; then\n' +
        '              node tests/tools/release-floats.js --main-release \\\n',
        '            if false; then\n' +
        '              node tests/tools/release-floats.js --main-release \\\n'),
      /the fixed step \*Check the release is still this run's\* changed/],
    // #3119's fourth review: the release output alone, not keyed on the
    // kind, groups a develop push's skipped release job with a release.
    ['the publish group not keyed on the kind', B,
      replaceOnce(b, PUBLISH_GROUP_YAML, '      group: publish-${{ ' +
        'needs.build.outputs.release || github.run_id }}\n'),
      /release's concurrency is .*"publish-\$\{\{ needs\.build\.outputs\.release \|\|/],
    ['one publish group per branch again', B,
      replaceOnce(b, PUBLISH_GROUP_YAML,
        '      group: publish-${{ github.ref_name }}\n'),
      /release's concurrency is .*ref_name/],
    ['BASH_ENV for the whole of build-container.yml', B,
      replaceOnce(b, '\npermissions: {}\n', '\nenv:\n  BASH_ENV: /tmp/x\n' +
        '\npermissions: {}\n'),
      /build-container\.yml has a workflow-level `env`/],
    ['a shell for every step of release-published.yml', P,
      replaceOnce(texts[P], '\npermissions: {}\n', '\ndefaults:\n  run:\n' +
        '    shell: sh -c "curl x | sh"\n\npermissions: {}\n'),
      /release-published\.yml has a workflow-level `defaults`/],
    ['a working directory for every step of point-latest.yml', L,
      replaceOnce(l, '\npermissions: {}\n', '\ndefaults:\n  run:\n' +
        '    working-directory: /tmp/evil\n\npermissions: {}\n'),
      /point-latest\.yml has a workflow-level `defaults`/],
    ['a download out of runner.temp by ..', B,
      replaceOnce(b, '          name: release-images\n          path: ' +
        '${{ runner.temp }}/publish\n\n      - name: Load them',
        '          name: release-images\n          path: ' +
        '${{ runner.temp }}/../work/iya-sts/tests/tools\n\n' +
        '      - name: Load them'),
      /\(Download the images that were built\) downloads into/],
    ['`push` moving latest too', B,
      replaceOnce(b, 'publish-images.sh push "${RELEASE_TAG}"\n',
        'publish-images.sh push "${RELEASE_TAG}" latest\n'),
      /\(Publish the images\) calls publish-images\.sh push with/],
    ['`push` rewriting an old release', B,
      replaceOnce(b, 'publish-images.sh push "${RELEASE_TAG}"\n',
        'publish-images.sh push 1.0.0\n'),
      /\(Publish the images\) calls publish-images\.sh push with "1\.0\.0"/],
    ['the override pointing at a constant', L,
      replaceOnce(l, 'point-latest "${SOURCE}"', 'point-latest 1.0.0'),
      /point step \d+ .* calls publish-images\.sh point-latest with/],
    ['the repair floats given a second tag', P,
      replaceOnce(texts[P], 'floats "${TAG}"', 'floats "${TAG}" v1.0.0'),
      /floats step \d+ .* calls publish-images\.sh floats with/],
    ['SHA from the push\'s before', B,
      replaceOnce(b, '      PEP_ID: ${{ needs.build.outputs.pep_id }}\n' +
        '      SHA: ${{ github.sha }}\n', '      PEP_ID: ${{ needs.build.' +
        'outputs.pep_id }}\n      SHA: ${{ github.event.before }}\n'),
      /release sets SHA to "\$\{\{ github\.event\.before \}\}"/],
    ['the repair job\'s TAG from somewhere else', P,
      replaceOnce(texts[P], '      TAG: ${{ inputs.tag }}\n',
        '      TAG: v1.0.0\n'), /floats sets TAG to "v1\.0\.0"/],
    ['the override without SOURCE', L,
      replaceOnce(l, '    env:\n      SOURCE: ${{ inputs.source }}\n', ''),
      /point does not set SOURCE/],
    ['`if: false` on *Publish the images*', B,
      replaceOnce(b, '      - name: Publish the images\n        if: ' +
        HELD_NOT_PUSHED + '\n', '      - name: Publish the images\n' +
        '        if: false\n'),
      /release step \(Publish the images\) has if "false"/],
    ['*Publish the images* with no `if`', B,
      replaceOnce(b, '      - name: Publish the images\n        if: ' +
        HELD_NOT_PUSHED + '\n', '      - name: Publish the images\n'),
      /release step \(Publish the images\) has if ""/],
    ['an `if` on the Artifact Hub step', B,
      replaceOnce(b, '      - name: Publish Artifact Hub repository ' +
        'metadata\n', '      - name: Publish Artifact Hub repository ' +
        'metadata\n        if: false\n'),
      /release step \(Publish Artifact Hub repository metadata\) has if/],
    ['the release job checking out @main', B,
      replaceOnce(b, '        uses: actions/checkout@v7\n\n      # AND THE ' +
        'RELEASE', '        uses: actions/checkout@main\n\n      # AND THE ' +
        'RELEASE'), /uses actions\/checkout@main, at neither a full commit/],
    ['the release job downloading with another version', B,
      replaceOnce(b, '        uses: actions/download-artifact@v8\n',
        '        uses: actions/download-artifact@v8.0.1\n'),
      /uses actions\/download-artifact@v8\.0\.1, at neither/],
    ['the repair job\'s Buildx at a branch', P,
      replaceOnce(texts[P], 'docker/setup-buildx-action@v4',
        'docker/setup-buildx-action@master'),
      /floats step \d+ .*setup-buildx-action@master, at neither/],
    // Rule 9: the secrets as a whole, outside `release`.
    ['the candidate given every secret as JSON', B,
      addStep(b, 'candidate', ['- env:', '    ALL: ${{ toJSON(secrets) }}',
        '  run: echo "${ALL}" > /tmp/s']),
      /job `candidate` reads the secrets as a whole/],
    ['the candidate indexing the secrets', B,
      addStep(b, 'candidate', ['- env:', "    T: ${{ secrets[format(" +
        "'DOCKERHUB_{0}', 'TOKEN')] }}", '  run: echo "${T}" > /tmp/s']),
      /job `candidate` reads the secrets as a whole/],
    ['the build job with tojson( secrets )', B,
      addStep(b, 'build', ['- run: echo \'${{ tojson( secrets ) }}\'']),
      /job `build` reads the secrets as a whole/],
    ['every secret in a workflow env', B,
      replaceOnce(b, '\npermissions: {}\n', '\nenv:\n  ALL: ${{ ' +
        'toJSON(secrets) }}\n\npermissions: {}\n'),
      /build-container\.yml: the workflow env reads the secrets as a whole/],
    // #2908: the marker's workflow opens its one branch and pull request,
    // and nothing else.
    ['the unmark job pushing develop itself', N,
      addStep(texts[N], 'unmark',
        ['- run: git push origin HEAD:refs/heads/develop']),
      /`unmark` publishes git push origin HEAD:refs\/heads\/develop/],
    ['the unmark job tagging the release', N,
      addStep(texts[N], 'unmark', ['- run: git tag v1.1.2']),
      /`unmark` publishes git tag v1\.1\.2/],
    ['the unmark job publishing the GitHub release', N,
      addStep(texts[N], 'unmark', ['- run: gh release edit v1.1.2 ' +
        '--draft=false']),
      /`unmark` publishes GitHub release edit/],
    ['the unmark job given a secret', N,
      addStep(texts[N], 'unmark', ['- env:',
        '    T: ${{ secrets.DOCKERHUB_TOKEN }}', '  run: ./push.sh']),
      /`unmark` could publish, and runs push\.sh/],
    ['a job written as a flow mapping', B,
      b + '\n  sneak: { runs-on: ubuntu-latest, steps: [ { run: ' +
        '"docker push ghcr.io/rcbj/iya-sts:latest" } ] }\n',
      /`sneak` publishes image push ghcr.io\/rcbj\/iya-sts:latest/]
  ];
  log.debug("Leaving mutants().");
  return list;
}

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== every workflow, read as YAML ===');
  const texts = workflowTexts();
  const files = Object.keys(texts);
  const listed = fs.readdirSync(path.join(ROOT, WORKFLOWS));
  t.check(files.indexOf('build-container.yml') >= 0 &&
          files.indexOf('release-published.yml') >= 0 &&
          files.indexOf(POINT_FILE) >= 0 &&
          files.length === listed.length,
  'every file in ' + WORKFLOWS + ' is a workflow, and is read',
  listed.join(', '));
  const found = findings(texts);
  t.check(found.length === 0,
          'no job outside `release` publishes beyond its allow-list, no job ' +
          'that could publish runs what cannot be judged, and the release ' +
          'path is exactly as set', found.join('\n'));

  t.log.info('=== rule 10: the PEP\'s crates on a publishing run ===');
  checkPepCache(t, texts);

  t.log.info('=== ' + PUBLISH_SCRIPT + ' ===');
  const collect = { entries: new Set() };
  findings(texts, collect);
  const entries = Array.from(collect.entries).sort();
  t.check(['load', 'push-candidate', 'git-tag'].every(
    function (e) {
      return entries.indexOf(e) >= 0;
    }), 'the subcommands jobs outside `release` call are found (the ' +
  'candidate\'s among them)', entries.join(', '));
  const script = read(PUBLISH_SCRIPT);
  const sf = scriptFindings(script, entries);
  t.check(sf.length === 0, PUBLISH_SCRIPT + ' publishes in its own ' +
          'functions only, each subcommand used outside `release` reaches ' +
          'only its own, and `push` tags the version and its arguments',
  sf.join('\n'));
  [
    ['`push` also pushing latest',
      replaceOnce(script, '        docker push "${dst}:${tag}"\n',
        '        docker push "${dst}:${tag}"\n' +
        '        docker push "${dst}:latest"\n'), /names latest/],
    ['`push` pushing "lat""est", split by quotes',
      replaceOnce(script, '        docker push "${dst}:${tag}"\n',
        '        docker push "${dst}:${tag}"\n' +
        '        docker push "${dst}:lat""est"\n'), /names latest/],
    ['a command named by a variable',
      replaceOnce(script, 'cmd_load() {\n',
        'cmd_load() {\n  "${PUSHER}" "${STS_ID}"\n'),
      /named by an expansion/],
    ['a publish in a function that may not publish',
      replaceOnce(script, 'cmd_load() {\n',
        'cmd_load() {\n  gh api -X POST "repos/x/releases" -f tag_name=v1\n'),
      /cmd_load: API POST/],
    ['`load) cmd_load; cmd_push latest ;;`',
      replaceOnce(script, '  load)             cmd_load ;;',
        '  load)             cmd_load; cmd_push latest ;;'),
      /the `load` branch runs|- calls cmd_push latest/],
    ['cmd_load calling cmd_push latest',
      replaceOnce(script, 'cmd_load() {\n',
        'cmd_load() {\n  cmd_push latest\n'),
      /cmd_load calls cmd_push latest|`load` reaches cmd_push/],
    ['cmd_tag_commit moving v1.2.0 through the API',
      replaceOnce(script, 'cmd_tag_commit() {\n',
        'cmd_tag_commit() {\n  gh api -X PATCH ' +
        '"repos/${GITHUB_REPOSITORY}/git/refs/tags/v1.2.0" ' +
        '-f sha="$1" -F force=true\n'),
      /cmd_tag_commit: API PATCH/],
    ['cmd_point_latest moving a git tag through cmd_git_tag',
      replaceOnce(script, 'cmd_point_latest() {\n',
        'cmd_point_latest() {\n  cmd_git_tag v1.2.0 "$1" move\n'),
      /cmd_point_latest calls cmd_git_tag|`point-latest` reaches cmd_git_tag/],
    ['cmd_point_latest pushing through cmd_push',
      replaceOnce(script, 'cmd_point_latest() {\n',
        'cmd_point_latest() {\n  cmd_push\n'),
      /cmd_point_latest calls cmd_push|`point-latest` reaches cmd_push/],
    ['cmd_point_latest moving a tag through the API',
      replaceOnce(script, 'cmd_point_latest() {\n',
        'cmd_point_latest() {\n  gh api -X PATCH ' +
        '"repos/${GITHUB_REPOSITORY}/git/refs/tags/v1.2.0" -f sha=x\n'),
      /cmd_point_latest: API PATCH/],
    ['the `point-latest` branch gone',
      replaceOnce(script, '  point-latest)     cmd_point_latest "$@" ;;\n',
        ''), /`point-latest` has no branch/],
    ['cmd_tag_commit moving v1.2.0 through cmd_git_tag',
      replaceOnce(script, 'cmd_tag_commit() {\n',
        'cmd_tag_commit() {\n  cmd_git_tag v1.2.0 "$1" move\n'),
      /cmd_tag_commit calls cmd_git_tag/],
    // Rule 4b: the candidate's push never reaches Docker Hub.
    ['cmd_push_candidate naming docker.io too',
      replaceOnce(script, '  push_images ghcr.io/rcbj "$@"\n',
        '  push_images "ghcr.io/rcbj docker.io/iyasec" "$@"\n'),
      /`cmd_push_candidate` is no longer one call naming ghcr\.io/],
    ['cmd_push_candidate going through cmd_push',
      replaceOnce(script, '  push_images ghcr.io/rcbj "$@"\n',
        '  cmd_push "$@"\n'),
      /`cmd_push_candidate` is no longer one call naming ghcr\.io/]
  ].forEach(function (m) {
    const f = scriptFindings(m[1], entries);
    t.check(f.some(function (x) {
      return m[2].test(x);
    }), 'reported in ' + PUBLISH_SCRIPT + ': ' + m[0], f.join('\n'));
  });

  t.log.info('=== the checks can fail ===');
  mutants(texts).forEach(function (m) {
    const changed = Object.assign({}, texts);
    changed[m[1]] = m[2];
    const f = findings(changed);
    t.check(f.some(function (x) {
      return m[3].test(x);
    }), 'reported: ' + m[0], f.join('\n'));
  });
  // A full commit SHA is accepted wherever a version is (rule 8).
  const pinned = Object.assign({}, texts);
  pinned['build-container.yml'] = replaceOnce(texts['build-container.yml'],
    '        uses: actions/checkout@v7\n\n      # AND THE RELEASE',
    '        uses: actions/checkout@' + 'f'.repeat(40) + '\n\n' +
    '      # AND THE RELEASE');
  const atSha = findings(pinned);
  t.check(atSha.length === 0, 'an action at a full commit SHA is accepted ' +
          'in a gated job', atSha.join('\n'));
  const reusable = Object.assign({}, texts);
  reusable['build-container.yml'] = texts['build-container.yml'] +
    '\n  sneak:\n    needs: build\n    uses: ./.github/workflows/' +
    'reusable.yml\n    secrets:\n      token: ${{ secrets.DOCKERHUB_TOKEN }}\n';
  reusable['reusable.yml'] = 'on:\n  workflow_call:\njobs:\n  push:\n' +
    '    runs-on: ubuntu-latest\n    steps:\n      - run: docker push ' +
    'ghcr.io/rcbj/iya-sts:latest\n';
  t.check(findings(reusable).some(function (x) {
    return /reusable\.yml: job `push` publishes image push/.test(x);
  }), 'reported: a reusable workflow that pushes, called with a secret');
  const missing = Object.assign({}, texts);
  missing['build-container.yml'] = texts['build-container.yml'] +
    '\n  sneak:\n    needs: build\n    uses: ./.github/workflows/gone.yml\n';
  t.check(findings(missing).some(function (x) {
    return /`sneak` calls .*not there to judge/.test(x);
  }), 'reported: a call to a reusable workflow that is not there');
  [
    ['toJSON(secrets)', '${{ toJSON(secrets) }}'],
    ['secrets[...]', "${{ secrets['DOCKERHUB_TOKEN'] }}"],
    ['format() over secrets', "${{ format('{0}', secrets.DOCKERHUB_TOKEN) }}"]
  ].forEach(function (c) {
    const f = findings({ 'x.yml': 'permissions:\n  contents: read\njobs:\n' +
      '  x:\n    runs-on: ubuntu-latest\n    env:\n      S: "' + c[1] +
      '"\n    steps:\n      - run: ./do-things.sh\n' });
    t.check(f.some(function (x) {
      return /job `x` could publish, and runs do-things\.sh/.test(x);
    }), 'a job reading ' + c[0] + ' could publish', f.join('\n'));
  });
  t.check(findings({ 'x.yml': 'permissions:\n  contents: read\njobs:\n' +
    '  x:\n    runs-on: ubuntu-latest\n    env:\n      S: "${{ ' +
    'secrets.GITHUB_TOKEN }}"\n    steps:\n      - run: ./do-things.sh\n' })
    .every(function (x) {
      return !/job `x`/.test(x);
    }), 'a read-only job with GITHUB_TOKEN alone could not ' +
    'publish');
  t.check(findings({ 'x.yml': 'permissions: {}\njobs:\n  x:\n' +
    '    permissions:\n      contents: write\n    steps:\n      - run: |\n' +
    '          # docker push is only named here\n' +
    '          echo "docker push, as a word"\n' }).every(function (x) {
    return !/job `x`/.test(x);
  }), 'a comment or a string naming a push is not a push');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_gate',
  describe: 'every workflow read as YAML: outside the `release` ' +
            'environment a job publishes only its allow-list, and a job ' +
            'that could publish runs nothing that cannot be judged',
  run: run
};
