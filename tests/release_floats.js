// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: release_floats.js
//
// ===========================================================================
// WHICH FLOATING IMAGE TAGS A PUBLISHED RELEASE MAY MOVE (#2806, rcbj
// 2026-12-17).
//
// `tests/tools/release-floats.js` decides, when a GitHub release is
// published, whether it may move `latest` and its line's `M.N`: only a
// published release moves anything; `latest` only when it is at least every
// published release; `M.N` only when it is at least every published release
// of its line; and neither ever to a lower M.N.O than the image it names now
// (released or not, its build number ignored). It also says whether a
// maintenance line may release beside main's and develop's VERSIONs (rule
// 6, #3119). Several lines are patched at once, so
// the cases are a release of an older line beside a newer one.
//
// WHY IN PROCESS: the rule runs in a CI workflow, and every case below is a
// set of releases and registry states no running service could be asked
// about. The command line is driven in a child too, with the release tags on
// its stdin, because that is the form the workflow runs.
//
// AND THE COMMANDS AROUND IT FAIL CLOSED (#2806, third review): the merger
// stubbed `latest` to answer 503, and `publish-images.sh floats` read it as
// "no such tag", exited 0 and moved `1.1` and `latest` in both registries.
// The last sections run `publish-images.sh floats` and `check-held` as the
// workflows do, with `curl`, `docker` and `gh` replaced by stubs that play
// a registry (STUBS below): a 503, a 401 or a refused token must fail the
// run and push nothing, and a release's tags must hold THIS build's image
// config, so a full re-run's different image under the same version is
// refused.
//
// AND WHICH PULL REQUESTS A WAITING RUN ALREADY HOLDS (2026-12-18): the
// 1.1.1 run was refused as stale for two of its own ancestors, because a
// shallow clone answered the question. `publish-images.sh in-run` asks
// GitHub's compare API and fails when it cannot tell.
//
// AND THE OPERATOR'S OVERRIDE (rcbj, 2026-12-17): `publish-images.sh
// point-latest SOURCE`, which point-latest.yml runs behind the `release`
// approval, points `latest` at an existing tag outside a published release.
// `pointLatest()` is rule 4 alone (never lower, equal allowed, a build number
// ignored), and the stub registry holds the rest: the same image in both
// registries goes through, copied from the digest read; different images,
// SOURCE absent in one registry, a lower M.N.O than `latest`, and a 503, a
// 401 or a refused token anywhere each fail and move nothing; and no `gh`
// is ever called (no git tag, no release).
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');

const rf = require('./tools/release-floats');

const log = require('bunyan').createLogger({ name: 'release_floats',
  level: process.env.LOG_LEVEL || 'info' });

// 2026-12-17: `latest` names the 1.2.0 candidate, whose release is a draft.
const CANDIDATE_120 = '1.2.0.20261214144905';

const SCRIPT = path.join(__dirname, 'tools', 'publish-images.sh');

// The stubs, each a bash script on PATH ahead of the real ones. STATE holds
// `repo tag answer` lines: an answer is `404`, `401`, `503`, or
// `version:config` (a 200 whose manifest names that config digest).
// TOKEN_FAIL makes every token request for a URL containing it fail.
const STUBS = {
  curl: [
    '#!/bin/bash',
    'out=/dev/null; hdr=/dev/null; url=""; fmt=""',
    'while [ $# -gt 0 ]; do',
    '  case "$1" in',
    '    -o) out="$2"; shift ;;',
    '    -D) hdr="$2"; shift ;;',
    '    -w) fmt="$2"; shift ;;',
    '    -H) shift ;;',
    '    https://*) url="$1" ;;',
    '  esac',
    '  shift',
    'done',
    'echo "curl ${url}" >> "${STUB_DIR}/calls"',
    'case "${url}" in',
    '  *"/token?"*)',
    '    if [ -n "${TOKEN_FAIL:-}" ] && [[ "${url}" == *"${TOKEN_FAIL}"* ]]',
    '    then echo "curl: (22) 503" >&2; exit 22; fi',
    '    echo \'{"token":"t"}\'; exit 0 ;;',
    'esac',
    'rest="${url#https://}"; host="${rest%%/*}"; rest="${rest#*/v2/}"',
    'path="${rest%/manifests/*}"; tag="${rest##*/manifests/}"',
    'if [ "${host}" = ghcr.io ]; then repo="ghcr.io/${path}"; ' +
      'else repo="docker.io/${path}"; fi',
    'answer="$(awk -v r="${repo}" -v t="${tag}" ' +
      '\'$1 == r && $2 == t { print $3 }\' "${STUB_DIR}/state")"',
    'answer="${answer:-404}"',
    // `a|b|…`: the first read answers a, the next b, the last one after.
    'if [[ "${answer}" == *"|"* ]]; then',
    '  key="$(printf %s "${repo}:${tag}" | tr "/:" "__")"',
    '  n="$(cat "${STUB_DIR}/n_${key}" 2>/dev/null || echo 0)"',
    '  echo $((n + 1)) > "${STUB_DIR}/n_${key}"',
    '  IFS="|" read -ra parts <<<"${answer}"',
    '  i="${n}"; [ "${i}" -ge "${#parts[@]}" ] && i=$((${#parts[@]} - 1))',
    '  answer="${parts[${i}]}"',
    'fi',
    'case "${answer}" in',
    '  404|401|503) : > "${out}"; : > "${hdr}"; ' +
      'printf %s "${answer}"; exit 0 ;;',
    'esac',
    'version="${answer%%:*}"; config="${answer#*:}"',
    'digest="sha256:$(printf %s "${repo}:${tag}:${answer}" | sha256sum | ' +
      'cut -c1-64)"',
    'echo "${digest} ${version}" >> "${STUB_DIR}/digests"',
    'printf \'{"config":{"digest":"%s"}}\' "${config}" > "${out}"',
    'printf \'HTTP/1.1 200 OK\\r\\nDocker-Content-Digest: %s\\r\\n\' ' +
      '"${digest}" > "${hdr}"',
    'printf 200'
  ],
  docker: [
    '#!/bin/bash',
    'echo "docker $*" >> "${STUB_DIR}/calls"',
    'if [ "$1" = run ]; then',
    '  image="$5"; digest="${image##*@}"',
    '  v="$(awk -v d="${digest}" \'$1 == d { print $2 }\' ' +
      '"${STUB_DIR}/digests" | tail -n 1)"',
    '  printf \'{"version":"%s"}\' "${v}"',
    'fi',
    'exit 0'
  ],
  gh: [
    '#!/bin/bash',
    'echo "gh $*" >> "${STUB_DIR}/calls"',
    'case "$*" in',
    '  *releases/tags/*) printf \'false\\tfalse\\n\' ;;',
    // check-held's candidate question (#3114): the whole list, as JSON,
    // when RELEASES_JSON is set and no --jq asks for the names alone.
    '  *"releases?per_page"*)',
    '    if [ -n "${GH_FAIL_RELEASES:-}" ]; then exit 1; fi',
    '    if [ -n "${RELEASES_JSON:-}" ] && [[ "$*" != *--jq* ]]; then',
    '      printf \'%s\\n\' "${RELEASES_JSON}"; exit 0; fi',
    '    printf \'%s\\n\' ${RELEASES} ;;',
    // A git tag: GIT_TAGS names the ones that exist; GH_FAIL_TAGS makes
    // the read fail as something other than a 404.
    '  *git/ref/tags/*)',
    '    all="$*"; t="${all##*git/ref/tags/}"; t="${t%% *}"',
    '    if [ -n "${GH_FAIL_TAGS:-}" ]; then',
    '      echo "gh: Server Error (HTTP 500)" >&2; exit 1; fi',
    '    if [[ " ${GIT_TAGS:-} " == *" ${t} "* ]]; then',
    '      printf \'{"object":{"type":"commit","sha":"%s"}}\\n\' ' +
      '"$(printf "%040d" 7)"; exit 0; fi',
    '    echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;',
    // The release runs (the merger's review of #3115): RUNS_JSON is the
    // runs page, JOBS_JSON maps a run id to its jobs page, VERSION_AT is
    // VERSION at every commit; GH_FAIL_RUNS fails the listing.
    '  *build-container.yml/runs*)',
    '    if [ -n "${GH_FAIL_RUNS:-}" ]; then exit 1; fi',
    // RUNS_BY_BRANCH (#3119) maps a branch to its runs page instead.
    '    if [ -n "${RUNS_BY_BRANCH:-}" ]; then',
    '      all="$*"; b="${all##*branch=}"; b="${b%%&*}"',
    '      jq -c --arg b "${b}" \'.[$b] // {"workflow_runs":[]}\' ' +
      '<<<"${RUNS_BY_BRANCH}"; exit 0; fi',
    '    printf \'%s\\n\' "${RUNS_JSON:-}" ;;',
    '  *actions/runs/*/jobs*)',
    // The key is the run id, or `ID/attempts/N` for one attempt's jobs.
    '    all="$*"; id="${all##*actions/runs/}"; id="${id%%/jobs*}"',
    '    if [ -n "${GH_FAIL_ATTEMPTS:-}" ] && [[ "${id}" == */attempts/* ]]',
    '    then exit 1; fi',
    '    j="${JOBS_JSON:-}"; [ -n "${j}" ] || j="{}"',
    '    jq -c --arg r "${id}" \'.[$r] // {"jobs":[]}\' <<<"${j}" ;;',
    // A release job's log: JOBLOGS_JSON maps a job id to the STS_ID its
  // env prints (absent: a log naming none); GH_FAIL_LOGS fails the read.
  '  *actions/jobs/*/logs*)',
  '    if [ -n "${GH_FAIL_LOGS:-}" ]; then exit 1; fi',
  '    all="$*"; id="${all##*actions/jobs/}"; id="${id%%/*}"',
  '    j="${JOBLOGS_JSON:-}"; [ -n "${j}" ] || j="{}"',
  '    sts="$(jq -r --arg r "${id}" \'.[$r] // empty\' <<<"${j}")"',
  '    echo "2026-12-21T16:28:01.6070000Z   KIND: main"',
  '    if [ -n "${sts}" ]; then',
  '      echo "2026-12-21T16:28:01.6071736Z   STS_ID: ${sts}"; fi ;;',
  '  *contents/VERSION*)',
    '    printf \'{"content":"%s"}\\n\' ' +
      '"$(printf \'%s\\n\' "${VERSION_AT:-}" | base64)" ;;',
    '  *) exit 1 ;;',
    'esac'
  ]
};

/**
 * Runs publish-images.sh ARGS against a stub registry in STATE (lines of
 * `repo tag answer`). Returns { status, calls, stderr }.
 */
function stubbed(args, state, env) {
  log.debug("Entering stubbed().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'publish-stub-'));
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  Object.keys(STUBS).forEach(function (name) {
    fs.writeFileSync(path.join(bin, name), STUBS[name].join('\n') + '\n',
      { mode: 0o755 });
  });
  fs.writeFileSync(path.join(dir, 'state'), state.join('\n') + '\n');
  fs.writeFileSync(path.join(dir, 'digests'), '');
  fs.writeFileSync(path.join(dir, 'calls'), '');
  const r = cp.spawnSync('bash', [SCRIPT].concat(args), {
    cwd: path.join(__dirname, '..'),
    encoding: 'utf8',
    env: Object.assign({}, process.env, {
      PATH: bin + ':' + path.dirname(process.execPath) + ':' +
        process.env.PATH,
      STUB_DIR: dir,
      GITHUB_REPOSITORY: 'rcbj/iya-sts',
      GITHUB_REF_NAME: 'main',
      GITHUB_RUN_ID: '99',
      GITHUB_RUN_ATTEMPT: '1',
      GITHUB_STEP_SUMMARY: path.join(dir, 'summary'),
      GITHUB_ENV: path.join(dir, 'env'),
      GITHUB_OUTPUT: path.join(dir, 'output'),
      RUNNER_TEMP: dir
    }, env || {})
  });
  const calls = fs.readFileSync(path.join(dir, 'calls'), 'utf8');
  function maybe(f) {
    return fs.existsSync(path.join(dir, f)) ?
      fs.readFileSync(path.join(dir, f), 'utf8') : '';
  }
  const output = maybe('output');
  const published = maybe('published-images.md');
  const summaryFile = path.join(dir, 'summary');
  const summary = fs.existsSync(summaryFile) ?
    fs.readFileSync(summaryFile, 'utf8') : '';
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug("Leaving stubbed().");
  return { status: r.status, calls: calls, stderr: r.stderr,
    stdout: r.stdout,
    summary: summary, output: output, published: published };
}

/**
 * Both images in both registries, each tag given as `tag answer` (the
 * service's answer; the PEP's is the same with its own config).
 */
function registry(tags) {
  log.debug("Entering registry().");
  const out = [];
  ['ghcr.io/rcbj', 'docker.io/iyasec'].forEach(function (reg) {
    ['iya-sts', 'iya-sts-xacml-pep'].forEach(function (name) {
      Object.keys(tags).forEach(function (tag) {
        let answer = tags[tag];
        if (typeof answer === 'function') {
          answer = answer(reg, name);
        }
        if (answer !== null) {
          out.push(reg + '/' + name + ' ' + tag + ' ' + answer);
        }
      });
    });
  });
  log.debug("Leaving registry().");
  return out;
}

function cfg(c) {
  log.debug("Entering cfg().");
  log.debug("Leaving cfg().");
  return 'sha256:' + c.repeat(64);
}

function imagetoolsCalls(calls) {
  log.debug("Entering imagetoolsCalls().");
  log.debug("Leaving imagetoolsCalls().");
  return calls.split('\n').filter(function (l) {
    return /imagetools create/.test(l);
  });
}

function stubSections(t) {
  log.debug("Entering stubSections().");
  t.log.info('=== publish-images.sh floats against a registry that fails ===');
  const releases = { RELEASES: 'v1.1.0 v1.1.1' };
  function floatsState(latest) {
    return registry({
      '1.1.1': '1.1.1.9:' + cfg('a'),
      '1.1': '1.1.0.5:' + cfg('b'),
      'latest': latest
    });
  }
  const base = stubbed(['floats', 'v1.1.1'],
    floatsState(CANDIDATE_120 + ':' + cfg('c')), releases);
  const baseMoves = imagetoolsCalls(base.calls);
  t.check(base.status === 0 && baseMoves.length === 4 &&
          baseMoves.every(function (l) {
            return /:1\.1 /.test(l);
          }),
  'the stub registry works: 1.1.1 moves `1.1` (four copies) and leaves ' +
  '`latest` on the 1.2.0 candidate', base.stderr + baseMoves.join('\n'));
  t.check(/^latest_moved=$/m.test(base.output),
          'floats says `latest` did not move (latest_moved empty)',
          base.output);
  const moved = stubbed(['floats', 'v1.1.1'],
    floatsState('1.1.0.5:' + cfg('b')), releases);
  t.check(moved.status === 0 && imagetoolsCalls(moved.calls).filter(
    function (l) {
      return /:latest /.test(l);
    }).length === 4 && /^latest_moved=v1\.1\.1$/m.test(moved.output),
  'with `latest` on 1.1.0, 1.1.1 moves it in both registries and says so ' +
  '(latest_moved=v1.1.1, for the release job to mark the GitHub release)',
  moved.stderr.slice(-300) + moved.output);
  // Another line's release job moves `latest` to 1.2.0 between this run's
  // read and its copy: the re-read leaves it.
  const raced = stubbed(['floats', 'v1.1.1'],
    floatsState('1.1.0.5:' + cfg('b') + '|1.2.0.7:' + cfg('e')), releases);
  const racedMoves = imagetoolsCalls(raced.calls);
  t.check(raced.status === 0 && racedMoves.length === 4 &&
          racedMoves.every(function (l) {
            return /:1\.1 /.test(l);
          }) && /^latest_moved=$/m.test(raced.output) &&
          /holds 1\.2\.0\.7 now/.test(raced.stderr),
  'two lines at once: `latest` moved to 1.2.0 by another run after it was ' +
  'read is re-read before the copy and left; `1.1` still moves',
  raced.stderr.slice(-400) + racedMoves.join('\n'));
  const absent = stubbed(['floats', 'v1.1.1'], floatsState(null), releases);
  t.check(absent.status === 0 && imagetoolsCalls(absent.calls).some(
    function (l) {
      return /:latest /.test(l);
    }), 'a `latest` that is ABSENT (404) is moved', absent.stderr);
  [
    ['`latest` answering 503 in ghcr.io', { latest: function (reg) {
      return reg === 'ghcr.io/rcbj' ? '503' : CANDIDATE_120 + ':' + cfg('c');
    } }, {}],
    ['`latest` answering 401 in docker.io', { latest: function (reg) {
      return reg === 'docker.io/iyasec' ? '401' :
        CANDIDATE_120 + ':' + cfg('c');
    } }, {}],
    ['the release\'s own tag answering 503', { '1.1.1': function (reg) {
      return reg === 'docker.io/iyasec' ? '503' : '1.1.1.9:' + cfg('a');
    } }, {}],
    ['the token fetch failing for ghcr.io', {},
      { TOKEN_FAIL: 'ghcr.io/token' }],
    ['the token fetch failing for docker.io', {},
      { TOKEN_FAIL: 'auth.docker.io' }]
  ].forEach(function (c) {
    const tags = Object.assign({
      '1.1.1': '1.1.1.9:' + cfg('a'),
      '1.1': '1.1.0.5:' + cfg('b'),
      'latest': CANDIDATE_120 + ':' + cfg('c')
    }, c[1]);
    const r = stubbed(['floats', 'v1.1.1'], registry(tags),
      Object.assign({}, releases, c[2]));
    t.check(r.status !== 0 && imagetoolsCalls(r.calls).length === 0,
            c[0] + ': the run fails and moves nothing',
            'status ' + r.status + '; ' + imagetoolsCalls(r.calls).join('; ') +
            '; ' + r.stderr.slice(-300));
  });

  t.log.info('=== publish-images.sh check-held: a release\'s tags are ' +
             'made once ===');
  const held = { RELEASE_TAG: '1.1.1', VERSION: '1.1.1.0',
    PEP_VERSION: '1.1.1.0', STS_ID: cfg('5'), PEP_ID: cfg('6') };
  function mine(tag) {
    return function (reg, name) {
      return tag + ':' + (name === 'iya-sts' ? cfg('5') : cfg('6'));
    };
  }
  [
    ['nothing published yet', {}, 0],
    ['every tag already holds this build (a re-run of failed jobs)',
      { '1.1.1': mine('1.1.1.0'), '1.1.1.0': mine('1.1.1.0') }, 0],
    ['ghcr.io\'s :1.1.1 holds another build of the same version, and ' +
     'v1.1.1 is tagged (a full re-run of a release build)',
    { '1.1.1': function (reg, name) {
      return reg === 'ghcr.io/rcbj' && name === 'iya-sts' ?
        '1.1.1.0:' + cfg('9') : mine('1.1.1.0')(reg, name);
    }, '1.1.1.0': mine('1.1.1.0') }, 1, { GIT_TAGS: 'v1.1.1' }],
    ['docker.io\'s PEP :1.1.1.0 holds another image',
      { '1.1.1.0': function (reg, name) {
        return reg === 'docker.io/iyasec' && name !== 'iya-sts' ?
          '1.1.1.0:' + cfg('9') : mine('1.1.1.0')(reg, name);
      } }, 1],
    ['a registry answering 503', { '1.1.1': '503' }, 1],
    ['a registry answering 401', { '1.1.1.0': '401' }, 1]
  ].forEach(function (c) {
    const r = stubbed(['check-held'], registry(c[1]),
      Object.assign({}, held, c[3] || {}));
    t.check(c[2] === 0 ? r.status === 0 : r.status !== 0,
            'check-held, ' + c[0] + ': ' +
            (c[2] === 0 ? 'passes' : 'refuses'),
            'status ' + r.status + '; ' + r.stderr.slice(-300));
    if (c[2] === 0) {
      const all = /re-run/.test(c[0]);
      t.check(r.output === 'pushed=' + all + '\n',
              'check-held, ' + c[0] + ': pushed=' + all, r.output);
      t.check(all ? (r.published.match(/^\| `[^`]+:1\.1\.1\.0` \| `sha256:/gm)
        || []).length === 4 : r.published === '',
      'check-held, ' + c[0] + ': ' + (all ? 'the digest table of the four ' +
        'full-version tags, for the release notes, since nothing is ' +
        'pushed again' : 'no digest table (push writes it)'), r.published);
    }
  });
  const partly = stubbed(['check-held'], registry({
    '1.1.1': mine('1.1.1.0'), '1.1.1.0': function (reg, name) {
      return reg === 'docker.io/iyasec' ? null : mine('1.1.1.0')(reg, name);
    } }), held);
  t.check(partly.status === 0 && partly.output === 'pushed=false\n',
          'check-held, this build in ghcr.io only (a push that failed ' +
          'half way): passes, and pushes again', partly.output +
          partly.stderr.slice(-300));
  const tokenless = stubbed(['check-held'], registry({}),
    Object.assign({ TOKEN_FAIL: 'auth.docker.io' }, held));
  t.check(tokenless.status !== 0,
          'check-held, the token fetch failing: refuses', tokenless.stderr);
  candidateSections(t, held, mine);
  pointSections(t);
  pushSections(t);
  log.debug("Leaving stubSections().");
}

/**
 * What the stub registry answers as REPO:TAG's manifest digest when it
 * holds ANSWER (the stub's own sum, `curl` in STUBS).
 */
function stubDigest(repo, tag, answer) {
  log.debug("Entering stubDigest().");
  const sum = require('crypto').createHash('sha256')
    .update(repo + ':' + tag + ':' + answer).digest('hex');
  log.debug("Leaving stubDigest().");
  return 'sha256:' + sum;
}

/**
 * A CANDIDATE'S :M.N.O IS REPLACED BY THE RELEASE (#3114, rcbj
 * 2026-12-21: builds before a release tag M.N.O, "it will be like that
 * every time"). 1.2.0's state that day: both images' :1.2.0, in both
 * registries, held a build of main that was never released, with no git
 * tag v1.2.0 and no GitHub release. check-held passes (pushed=false, so
 * the push replaces it) with a notice per tag naming the digest; a git
 * tag, a published or draft release, or a release body naming the digest
 * makes it a release's, refused as before; and a question it cannot
 * answer refuses.
 */
function candidateSections(t, held, mine) {
  log.debug("Entering candidateSections().");
  t.log.info('=== publish-images.sh check-held: a candidate\'s :M.N.O is ' +
             'replaced ===');
  function candidate(reg, name) {
    return '1.1.1.7:' + (name === 'iya-sts' ? cfg('c') : cfg('d'));
  }
  const state = registry({ '1.1.1': candidate });
  const ghcrDigest = stubDigest('ghcr.io/rcbj/iya-sts', '1.1.1',
    candidate('ghcr.io/rcbj', 'iya-sts'));
  function release(over) {
    return JSON.stringify([Object.assign({ tag_name: 'v1.1.0',
      name: 'v1.1.0 (1.1.0.5)', draft: false, prerelease: false,
      body: '## Images' }, over)]);
  }
  const older = JSON.stringify([{ tag_name: 'v1.1.0',
    name: 'v1.1.0 (1.1.0.5)', draft: false, prerelease: false,
    body: '| `ghcr.io/rcbj/iya-sts:1.1.0.5` | `sha256:' + '0'.repeat(64) +
      '` |' }]);
  const replaced = stubbed(['check-held'], state,
    Object.assign({ RELEASES_JSON: older }, held));
  const notices = (replaced.stdout.match(/^::notice::.*$/gm) || []);
  t.check(replaced.status === 0 && replaced.output === 'pushed=false\n' &&
          replaced.published === '' && notices.length === 4 &&
          notices.some(function (l) {
            return l.indexOf('ghcr.io/rcbj/iya-sts:1.1.1 holds the ' +
              'candidate ' + ghcrDigest) >= 0;
          }) && notices.every(function (l) {
            return /replaces it with sha256:/.test(l) &&
              !/error|warning|refus/i.test(l);
          }),
  'check-held, a candidate holding :1.1.1 in both registries for both ' +
  'images, no git tag, no release: passes with pushed=false (the push ' +
  'replaces it) and one notice per tag naming the digest replaced',
  replaced.stdout + replaced.output + replaced.stderr.slice(-300));
  t.check((replaced.calls.match(/git\/ref\/tags\/v1\.1\.1/g) || [])
    .length === 1 && (replaced.calls.match(/releases\?per_page/g) || [])
    .length === 1,
  'check-held asks for the git tag and the releases once, not per tag',
  replaced.calls);
  // AN EARLIER RELEASE ATTEMPT'S PUSH IS NOT A CANDIDATE (the merger's
  // review of #3115): a run that reached *Publish the images* for 1.1.1
  // and failed before it tagged git makes :1.1.1 a release's.
  function runs(ids) {
    return JSON.stringify({ workflow_runs: ids.map(function (id) {
      return { id: id, head_sha: 'f'.repeat(40) };
    }) });
  }
  function jobs(conclusion, status) {
    return { jobs: [{ name: 'Publish the release', id: 500, steps: [
      { name: 'Check the release is still this run\'s',
        status: 'completed', conclusion: 'success' },
      { name: 'Publish the images', status: status || 'completed',
        conclusion: conclusion }] }] };
  }
  // A PUSH THAT FAILED HALF WAY, THEN "Re-run failed jobs" (the third
  // review of #3115): attempt 1 pushed this build to ghcr.io and failed at
  // docker.io, whose :1.1.1 is still the candidate's; attempt 2 reuses the
  // build, and its own attempt 1's log names this STS_ID, so it finishes.
  // Against "Re-run all jobs" after the same half push: attempt 1's log
  // names another build, and it is refused.
  function halfPushed(sts) {
    return stubbed(['check-held'], registry({
      '1.1.1': function (reg, name) {
        return reg === 'ghcr.io/rcbj' ? mine('1.1.1.0')(reg, name) :
          candidate(reg, name);
      }, '1.1.1.0': function (reg, name) {
        return reg === 'ghcr.io/rcbj' ? mine('1.1.1.0')(reg, name) : null;
      } }), Object.assign({ RELEASES_JSON: '[]', RUNS_JSON: runs([99, 41]),
      JOBS_JSON: JSON.stringify({ '99/attempts/1': jobs('failure') }),
      JOBLOGS_JSON: JSON.stringify({ 500: sts }), VERSION_AT: '1.1.1',
      GITHUB_RUN_ATTEMPT: '2' }, held));
  }
  const half = halfPushed(held.STS_ID);
  t.check(half.status === 0 && half.output === 'pushed=false\n' &&
          (half.stdout.match(/^::notice::/gm) || []).length === 2 &&
          /actions\/jobs\/500\/logs/.test(half.calls),
  'check-held, attempt 1 pushed this build to ghcr.io and failed at ' +
  'docker.io, and attempt 2 is "Re-run failed jobs": attempt 1\'s log ' +
  'names this build, so it passes, two notices (docker.io), and pushes ' +
  'again', half.stdout + half.stderr.slice(-300));
  const halfRebuilt = halfPushed(cfg('1'));
  t.check(halfRebuilt.status !== 0 &&
          /run 99 \(attempt 1, this run\) already pushed/
            .test(halfRebuilt.stderr) &&
          !/^::notice::/m.test(halfRebuilt.stdout),
  'check-held, the same half push followed by "Re-run all jobs" (attempt ' +
  '1\'s log names another build): refused', halfRebuilt.stderr.slice(-300));

  [
    ['git tag v1.1.1 exists', { GIT_TAGS: 'v1.1.1', RELEASES_JSON: '[]' },
      /git tag v1\.1\.1 exists/],
    ['a published GitHub release v1.1.1 exists',
      { RELEASES_JSON: release({ tag_name: 'v1.1.1',
        name: 'v1.1.1 (1.1.1.7)' }) },
      /a published GitHub release v1\.1\.1 exists/],
    ['a draft GitHub release v1.1.1 exists',
      { RELEASES_JSON: release({ tag_name: 'v1.1.1',
        name: 'v1.1.1 (1.1.1.7)', draft: true }) },
      /a draft GitHub release v1\.1\.1 exists/],
    ['an untagged draft titled for v1.1.1 exists',
      { RELEASES_JSON: release({ tag_name: 'untagged-1',
        name: 'v1.1.1 (1.1.1.7)', draft: true }) },
      /a draft GitHub release untagged-1 exists/],
    ['a release\'s body names the digest :1.1.1 holds',
      { RELEASES_JSON: release({ body: '| x | `' + ghcrDigest + '` |' }) },
      /the GitHub release v1\.1\.0 names it as published/],
    ['the git tag cannot be read (500)',
      { GH_FAIL_TAGS: '1', RELEASES_JSON: '[]' },
      /git tag v1\.1\.1 could not be read|tag v1\.1\.1 could not be read/],
    ['the releases cannot be listed',
      { GH_FAIL_RELEASES: '1' }, /could not be listed/]
  ].forEach(function (c) {
    const r = stubbed(['check-held'], state,
      Object.assign({}, held, c[1]));
    t.check(r.status !== 0 && c[2].test(r.stderr) &&
            /made once|could not/.test(r.stderr) &&
            !/^::notice::/m.test(r.stdout) &&
            !/^pushed=/m.test(r.output),
    'check-held, a digest other than this run\'s under :1.1.1 and ' + c[0] +
    ': refused, as a release\'s', 'status ' + r.status + '; ' +
    r.stderr.slice(-400));
  });
  // THIS run's earlier attempts count too (the second review of #3115):
  // a "Re-run all jobs" builds b2, and attempt 1's b1 under :1.1.1 must
  // not read as a candidate's. Run 99 is this run, 41 and 40 others.
  [
    ['another run reached Publish the images for 1.1.1 and failed after',
      { 41: jobs('success') }, '1.1.1', 1, '1', /run 41 already pushed/],
    ['another run is pushing 1.1.1 now', { 41: jobs(null, 'in_progress') },
      '1.1.1', 1, '1', /run 41 already pushed/],
    ['another run\'s Publish the images was skipped (refused before its ' +
     'push, as 1.2.0\'s run 50843268411 was)', { 41: jobs('skipped') },
    '1.1.1', 0, '1'],
    ['another run pushed a different release (VERSION 1.1.0)',
      { 41: jobs('success') }, '1.1.0', 0, '1'],
    ['THIS run\'s attempt 1 pushed and attempt 2 is a "Re-run all jobs" ' +
     '(a new build)', { '99/attempts/1': jobs('failure') }, '1.1.1', 1, '2',
    /run 99 \(attempt 1, this run\) already pushed/],
    ['THIS run\'s attempt 2 pushed, attempt 3 rebuilt',
      { '99/attempts/1': jobs('skipped'), '99/attempts/2': jobs('success') },
      '1.1.1', 1, '3', /run 99 \(attempt 2, this run\) already pushed/],
    ['THIS run\'s attempt 1 was refused before its push (skipped)',
      { '99/attempts/1': jobs('skipped') }, '1.1.1', 0, '2'],
    ['THIS run\'s jobs show a push, but this is its first attempt',
      { 99: jobs('success') }, '1.1.1', 0, '1'],
    ['THIS run\'s attempt 1 reached its push with THIS build and pushed ' +
     'nothing, and attempt 2 is "Re-run failed jobs"',
    { '99/attempts/1': jobs('failure') }, '1.1.1', 0, '2', null,
    { JOBLOGS_JSON: JSON.stringify({ 500: cfg('5') }) }],
    ['THIS run\'s attempt 1 pushed, and its log cannot be read',
      { '99/attempts/1': jobs('failure') }, '1.1.1', 1, '2',
      /which build attempt 1 of this run \(99\) pushed could not be read/,
      { GH_FAIL_LOGS: '1' }],
    ['THIS run\'s attempt 1 pushed, and its log names no STS_ID',
      { '99/attempts/1': jobs('failure') }, '1.1.1', 1, '2',
      /which build attempt 1 of this run \(99\) pushed could not be read/,
      { JOBLOGS_JSON: '{}' }]
  ].forEach(function (c) {
    const r = stubbed(['check-held'], state, Object.assign({
      RELEASES_JSON: '[]', RUNS_JSON: runs([99, 41, 40]),
      JOBS_JSON: JSON.stringify(c[1]), VERSION_AT: c[2],
      JOBLOGS_JSON: JSON.stringify({ 500: cfg('1') }),
      GITHUB_RUN_ATTEMPT: c[4] }, held, c[6] || {}));
    if (c[3] === 1) {
      t.check(r.status !== 0 && c[5].test(r.stderr) &&
              /made once|could not be read/.test(r.stderr) &&
              !/^::notice::/m.test(r.stdout),
      'check-held, :1.1.1 held by another image and ' + c[0] + ': refused, ' +
      'as a release\'s', 'status ' + r.status + '; ' + r.stderr.slice(-400));
    } else {
      t.check(r.status === 0 && r.output === 'pushed=false\n' &&
              (r.stdout.match(/^::notice::/gm) || []).length === 4,
      'check-held, :1.1.1 held by another image and ' + c[0] + ': a ' +
      'candidate, replaced', 'status ' + r.status + '; ' + r.stdout +
      r.stderr.slice(-400));
    }
  });
  // "Re-run failed jobs" reuses the approved build: attempt 1 left THIS
  // build under :1.1.1, which is "already holds this build", and the
  // release runs are never asked.
  const failedOnly = stubbed(['check-held'],
    registry({ '1.1.1': mine('1.1.1.0') }), Object.assign({
      RELEASES_JSON: '[]', RUNS_JSON: runs([99]),
      JOBS_JSON: JSON.stringify({ '99/attempts/1': jobs('failure') }),
      VERSION_AT: '1.1.1', GITHUB_RUN_ATTEMPT: '2' }, held));
  t.check(failedOnly.status === 0 && failedOnly.output === 'pushed=false\n' &&
          !/actions\/runs/.test(failedOnly.calls) &&
          !/^::notice::/m.test(failedOnly.stdout),
  'check-held, "Re-run failed jobs" after attempt 1 pushed :1.1.1 (this ' +
  'build): passes as before, without asking the release runs',
  failedOnly.stderr.slice(-300) + failedOnly.calls);
  const attemptsFail = stubbed(['check-held'], state, Object.assign({
    RELEASES_JSON: '[]', RUNS_JSON: runs([99]), VERSION_AT: '1.1.1',
    GITHUB_RUN_ATTEMPT: '2', GH_FAIL_ATTEMPTS: '1' }, held));
  t.check(attemptsFail.status !== 0 &&
          /attempt 1 of this run \(99\) could not be read/
            .test(attemptsFail.stderr),
  'check-held, an earlier attempt\'s jobs cannot be read: refused',
  attemptsFail.stderr.slice(-300));
  // ANOTHER BRANCH'S RELEASE OF THE SAME M.N.O (#3119, the reviews of
  // #3122 and #3123): a run on 1.1.x that pushed :1.1.1 makes it a
  // release's for this run on main too, and the runs are asked of main,
  // 1.1.x and this run's branch only, never of develop or another line.
  const otherBranch = stubbed(['check-held'], state, Object.assign({
    RELEASES_JSON: '[]', VERSION_AT: '1.1.1',
    RUNS_BY_BRANCH: JSON.stringify({ '1.1.x': JSON.parse(runs([41])) }),
    JOBS_JSON: JSON.stringify({ 41: jobs('success') }) }, held));
  t.check(otherBranch.status !== 0 && /made once/.test(otherBranch.stderr) &&
          /41/.test(otherBranch.stderr) &&
          !/^::notice::/m.test(otherBranch.stdout),
  'check-held on main, a run on 1.1.x pushed :1.1.1: refused as a ' +
  'release\'s, not replaced as a candidate\'s',
  'status ' + otherBranch.status + '; ' + otherBranch.stderr.slice(-400));
  const listedOn = (otherBranch.calls.match(/runs\?branch=[^&\s]*/g) || [])
    .map(function (q) {
      return q.slice('runs?branch='.length);
    }).sort().join(' ');
  t.check(listedOn === '1.1.x main',
  'the release runs are listed on main and 1.1.x (this run is on main), ' +
  'once each and on no other branch', listedOn);
  const onBranch = stubbed(['check-held'], state, Object.assign({
    RELEASES_JSON: '[]', VERSION_AT: '1.1.1', GITHUB_REF_NAME: '1.1.x',
    RUNS_BY_BRANCH: JSON.stringify({ main: JSON.parse(runs([41])),
      '1.1.x': JSON.parse(runs([41])) }),
    JOBS_JSON: JSON.stringify({ 41: jobs('success') }) }, held));
  t.check(onBranch.status !== 0 && /made once/.test(onBranch.stderr) &&
          (onBranch.calls.match(/actions\/runs\/41\/jobs/g) || [])
            .length === 1,
  'check-held on 1.1.x, a run on main pushed :1.1.1: refused, and a run ' +
  'listed on two branches is read once', 'status ' + onBranch.status +
  '; ' + onBranch.stderr.slice(-300) + onBranch.calls);
  const otherLine = stubbed(['check-held'], state, Object.assign({
    RELEASES_JSON: '[]', VERSION_AT: '1.1.1',
    RUNS_BY_BRANCH: JSON.stringify({ develop: JSON.parse(runs([41])),
      '1.2.x': JSON.parse(runs([42])) }),
    JOBS_JSON: JSON.stringify({ 41: jobs('success'), 42: jobs('success') })
  }, held));
  t.check(otherLine.status === 0 && otherLine.output === 'pushed=false\n' &&
          !/branch=(develop|1\.2\.x)/.test(otherLine.calls),
  'check-held on main, runs only on develop and 1.2.x: never asked, so ' +
  ':1.1.1 is still a candidate\'s', 'status ' + otherLine.status + '; ' +
  otherLine.stderr.slice(-300));
  const runsFail = stubbed(['check-held'], state,
    Object.assign({ RELEASES_JSON: '[]', GH_FAIL_RUNS: '1' }, held));
  t.check(runsFail.status !== 0 && /could not be/.test(runsFail.stderr) &&
          !/^::notice::/m.test(runsFail.stdout),
  'check-held, the release runs cannot be listed: refused',
  runsFail.stderr.slice(-300));

  // The image's own :M.N.O.<build> is never a candidate's to replace.
  const own = stubbed(['check-held'], registry({ '1.1.1.0': candidate }),
    Object.assign({ RELEASES_JSON: '[]' }, held));
  t.check(own.status !== 0 && /:1\.1\.1\.0 already holds/.test(own.stderr) &&
          !/git\/ref\/tags/.test(own.calls),
  'check-held, another image under this run\'s own :1.1.1.0 with no ' +
  'release at all: refused, without asking whether it is a candidate',
  own.stderr.slice(-300) + own.calls);
  log.debug("Leaving candidateSections().");
}

/**
 * The two pushes (rcbj, 2026-12-17: candidates are ghcr.io only, by
 * decision): `push-candidate` reaches ghcr.io alone whatever the
 * environment says; a release's `push` reaches both or refuses.
 */
function pushSections(t) {
  log.debug("Entering pushSections().");
  t.log.info('=== publish-images.sh push and push-candidate ===');
  const images = { VERSION: '1.2.0.20261217000000',
    PEP_VERSION: '1.2.0.20261217000001' };
  function pushes(calls) {
    return calls.split('\n').filter(function (l) {
      return /^docker (push|tag|login) /.test(l);
    });
  }
  // Even with a Docker Hub login recorded and the secrets in the
  // environment, a candidate goes to ghcr.io only.
  const cand = stubbed(['push-candidate', '1.2.0-candidate'], [],
    Object.assign({ DOCKERHUB_PUSH: 'true', DOCKERHUB_USERNAME: 'u',
      DOCKERHUB_TOKEN: 't' }, images));
  const cp1 = pushes(cand.calls);
  t.check(cand.status === 0 && cp1.length === 8 &&
          cp1.every(function (l) {
            return / ghcr\.io\/rcbj\/iya-sts(-xacml-pep)?:/.test(l) &&
              !/docker\.io|iyasec/.test(l);
          }) && !/docker\.io|iyasec/.test(cand.calls) &&
          /ghcr\.io only, by decision/.test(cand.summary),
  'push-candidate: both images, the version and the candidate tag, to ' +
  'ghcr.io only, even with Docker Hub\'s secrets and login in its ' +
  'environment; no docker login, and the summary says it is by decision',
  cand.calls + cand.stderr.slice(-300));
  const rel = stubbed(['push', '1.2.0'], [],
    Object.assign({ DOCKERHUB_PUSH: 'true' }, images));
  const rp = pushes(rel.calls);
  t.check(rel.status === 0 && rp.length === 16 &&
          rp.filter(function (l) {
            return /docker\.io\/iyasec\//.test(l);
          }).length === 8,
  'push (a release): both images to both registries', rel.calls);
  [[{}, 'no login ran'], [{ DOCKERHUB_PUSH: 'false' }, 'DOCKERHUB_PUSH ' +
    'false (the old optional login)']].forEach(function (c) {
    const r = stubbed(['push', '1.2.0'], [], Object.assign({}, images, c[0],
      { DOCKERHUB_PUSH: c[0].DOCKERHUB_PUSH || '' }));
    t.check(r.status !== 0 && pushes(r.calls).length === 0,
            'push (a release), ' + c[1] + ': refused, nothing pushed',
            r.calls + r.stderr.slice(-300));
  });
  const optional = stubbed(['docker-hub-login', 'optional'], [],
    { DOCKERHUB_USERNAME: '', DOCKERHUB_TOKEN: '' });
  t.check(optional.status !== 0 && !/docker login/.test(optional.calls),
          'docker-hub-login takes no `optional` any more: refused',
          optional.stderr.slice(-300));
  const missing = stubbed(['docker-hub-login'], [],
    { DOCKERHUB_USERNAME: '', DOCKERHUB_TOKEN: '' });
  t.check(missing.status !== 0 && !/docker login/.test(missing.calls),
          'docker-hub-login without the secrets: refused',
          missing.stderr.slice(-300));
  log.debug("Leaving pushSections().");
}

/**
 * `publish-images.sh point-latest`, the operator's override, against the
 * stub registry: 2026-12-17's state is ghcr.io's `latest` on the 1.2.0
 * candidate and docker.io's on main's 27 November build.
 */
function pointSections(t) {
  log.debug("Entering pointSections().");
  t.log.info('=== publish-images.sh point-latest: the operator\'s ' +
             'override ===');
  const MAIN_1127 = '1.2.0.20261127085500';
  function cand(reg, name) {
    return CANDIDATE_120 + ':' + (name === 'iya-sts' ? cfg('c') : cfg('d'));
  }
  function today(reg, name) {
    return reg === 'ghcr.io/rcbj' ? cand(reg, name) :
      MAIN_1127 + ':' + (name === 'iya-sts' ? cfg('7') : cfg('8'));
  }
  function pointMoves(calls) {
    return imagetoolsCalls(calls).filter(function (l) {
      return /:latest /.test(l);
    });
  }
  const ok = stubbed(['point-latest', '1.2.0-candidate'],
    registry({ '1.2.0-candidate': cand, latest: today }));
  const okMoves = pointMoves(ok.calls);
  const okAll = imagetoolsCalls(ok.calls);
  t.check(ok.status === 0 && okMoves.length === 4 &&
          okAll.length === 4 && okMoves.every(function (l) {
            return /--prefer-index=false/.test(l) &&
              /@sha256:[0-9a-f]{64}$/.test(l);
          }) && ['ghcr.io/rcbj', 'docker.io/iyasec'].every(function (reg) {
            return ['iya-sts', 'iya-sts-xacml-pep'].every(function (name) {
              return okMoves.some(function (l) {
                return l.indexOf('--tag ' + reg + '/' + name + ':latest ' +
                  reg + '/' + name + '@sha256:') >= 0;
              });
            });
          }),
  'the same image in both registries: `latest` of both images moves in ' +
  'both, each copied from the digest it checked',
  'status ' + ok.status + '; ' + okAll.join('\n') + '; ' +
  ok.stderr.slice(-300));
  t.check(!/^gh /m.test(ok.calls),
          'point-latest calls no gh: no git tag, no release', ok.calls);
  t.check(/operator override/.test(ok.summary) &&
          ok.summary.indexOf(CANDIDATE_120) >= 0 &&
          ok.summary.indexOf(MAIN_1127) < 0 &&
          /\| `docker\.io\/iyasec\/iya-sts-xacml-pep:latest` \|/.test(
            ok.summary),
  'point-latest writes its summary: the override, the version and each ' +
  'image', ok.summary);
  const pinned = stubbed(['point-latest', CANDIDATE_120],
    registry({ [CANDIDATE_120]: cand, latest: cand }));
  t.check(pinned.status === 0 && pointMoves(pinned.calls).length === 4,
          'a full version as SOURCE, and `latest` already on it (a ' +
          're-run): goes through', pinned.stderr.slice(-300));
  const none = stubbed(['point-latest', '1.2.0-candidate'],
    registry({ '1.2.0-candidate': cand }));
  t.check(none.status === 0 && pointMoves(none.calls).length === 4,
          'no `latest` yet in either registry: goes through',
          none.stderr.slice(-300));
  const sameRelease = stubbed(['point-latest', '1.2.0-candidate'],
    registry({ '1.2.0-candidate': cand,
      latest: '1.2.0.20991231000000:' + cfg('9') }));
  t.check(sameRelease.status === 0 &&
          pointMoves(sameRelease.calls).length === 4,
          '`latest` on a later build of the same M.N.O: goes through (the ' +
          'build number is ignored)', sameRelease.stderr.slice(-300));
  [
    ['the service image differs between the registries (config digest)',
      { '1.2.0-candidate': function (reg, name) {
        return reg === 'docker.io/iyasec' && name === 'iya-sts' ?
          CANDIDATE_120 + ':' + cfg('e') : cand(reg, name);
      }, latest: today }, {}],
    ['the PEP image differs between the registries',
      { '1.2.0-candidate': function (reg, name) {
        return reg === 'ghcr.io/rcbj' && name !== 'iya-sts' ?
          CANDIDATE_120 + ':' + cfg('e') : cand(reg, name);
      }, latest: today }, {}],
    ['SOURCE absent in docker.io',
      { '1.2.0-candidate': function (reg, name) {
        return reg === 'docker.io/iyasec' ? null : cand(reg, name);
      }, latest: today }, {}],
    ['SOURCE absent for the PEP in ghcr.io',
      { '1.2.0-candidate': function (reg, name) {
        return reg === 'ghcr.io/rcbj' && name !== 'iya-sts' ? null :
          cand(reg, name);
      }, latest: today }, {}],
    ['a lower M.N.O than `latest` holds in one registry',
      { '1.2.0-candidate': cand, latest: function (reg, name) {
        return reg === 'docker.io/iyasec' ? '1.3.0.0:' + cfg('9') :
          today(reg, name);
      } }, {}],
    ['SOURCE answering 503 in ghcr.io',
      { '1.2.0-candidate': function (reg, name) {
        return reg === 'ghcr.io/rcbj' ? '503' : cand(reg, name);
      }, latest: today }, {}],
    ['SOURCE answering 401 in docker.io',
      { '1.2.0-candidate': function (reg, name) {
        return reg === 'docker.io/iyasec' ? '401' : cand(reg, name);
      }, latest: today }, {}],
    ['`latest` answering 503 in docker.io',
      { '1.2.0-candidate': cand, latest: function (reg, name) {
        return reg === 'docker.io/iyasec' ? '503' : today(reg, name);
      } }, {}],
    ['`latest` answering 401 in ghcr.io',
      { '1.2.0-candidate': cand, latest: function (reg, name) {
        return reg === 'ghcr.io/rcbj' ? '401' : today(reg, name);
      } }, {}],
    ['the token fetch failing for ghcr.io',
      { '1.2.0-candidate': cand, latest: today },
      { TOKEN_FAIL: 'ghcr.io/token' }],
    ['the token fetch failing for docker.io',
      { '1.2.0-candidate': cand, latest: today },
      { TOKEN_FAIL: 'auth.docker.io' }]
  ].forEach(function (c) {
    const r = stubbed(['point-latest', '1.2.0-candidate'], registry(c[1]),
      c[2]);
    t.check(r.status !== 0 && imagetoolsCalls(r.calls).length === 0,
            'point-latest, ' + c[0] + ': fails and moves nothing',
            'status ' + r.status + '; ' +
            imagetoolsCalls(r.calls).join('; ') + '; ' +
            r.stderr.slice(-300));
  });
  [['latest', 'SOURCE `latest` itself'], ['', 'no SOURCE'],
   ['a b', 'a SOURCE that is not a tag'],
   ['-x', 'a SOURCE that starts with a dash'],
   ['a/b', 'a SOURCE with a slash'], ['a:b', 'a SOURCE with a colon'],
   ['x'.repeat(129), 'a SOURCE longer than a tag may be']
  ].forEach(function (c) {
    const r = stubbed(['point-latest', c[0]],
      registry({ '1.2.0-candidate': cand, latest: today }));
    t.check(r.status !== 0 && imagetoolsCalls(r.calls).length === 0,
            'point-latest, ' + c[1] + ': refused', r.stderr.slice(-300));
    // Refused BEFORE any registry is asked (the coordinator, #2806): no
    // token, manifest or pull, so a bad SOURCE reaches nothing.
    t.check(!/^(curl|docker) /m.test(r.calls),
            'point-latest, ' + c[1] + ': makes no registry read at all',
            r.calls);
  });
  log.debug("Leaving pointSections().");
}

/**
 * Runs `publish-images.sh in-run SHA PRS_JSON` with `gh` replaced by a stub
 * that answers the compare API from ANSWERS (`oid status`; a status of
 * `fail` exits 1, as `gh` does when the call fails). Returns
 * { status, stdout, stderr, calls }.
 */
function inRun(sha, oids, answers) {
  log.debug("Entering inRun().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'in-run-stub-'));
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'gh'), [
    '#!/bin/bash',
    'echo "gh $*" >> "${STUB_DIR}/calls"',
    'oid="${2#repos/rcbj/iya-sts/compare/}"; oid="${oid%%...*}"',
    'a="$(awk -v o="${oid}" \'$1 == o { print $2 }\' ' +
      '"${STUB_DIR}/answers")"',
    '[ "${a}" = fail ] && { echo "HTTP 502" >&2; exit 1; }',
    'printf \'%s\\n\' "${a}"'
  ].join('\n') + '\n', { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'answers'), Object.keys(answers)
    .map(function (o) {
      return o + ' ' + answers[o];
    }).join('\n') + '\n');
  fs.writeFileSync(path.join(dir, 'calls'), '');
  const prs = path.join(dir, 'merged.json');
  fs.writeFileSync(prs, JSON.stringify(oids.map(function (o, i) {
    return { number: 100 + i, mergeCommit: o ? { oid: o } : null };
  })));
  const r = cp.spawnSync('bash', [SCRIPT, 'in-run', sha, prs], {
    cwd: path.join(__dirname, '..'),
    encoding: 'utf8',
    env: Object.assign({}, process.env, {
      PATH: bin + ':' + process.env.PATH,
      STUB_DIR: dir,
      GITHUB_REPOSITORY: 'rcbj/iya-sts'
    })
  });
  const calls = fs.readFileSync(path.join(dir, 'calls'), 'utf8');
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug("Leaving inRun().");
  return { status: r.status, stdout: r.stdout, stderr: r.stderr,
    calls: calls };
}

/**
 * WHICH MERGED PULL REQUESTS A RUN HOLDS is GitHub's answer, never a
 * shallow clone's (the 1.1.1 run of 2026-12-18, refused for #2802 and
 * #2812, its own ancestors). Red before: the step asked `git merge-base`
 * in a shallow clone, which failed on a commit it did not hold, and the
 * failure read as "not this run's".
 */
function inRunSections(t) {
  log.debug("Entering inRunSections().");
  t.log.info('=== publish-images.sh in-run: the run\'s own pull ' +
             'requests, asked of GitHub ===');
  const SHA = 'eecd5ded29ff02a8787ebfc5daef24f12f1f40cd';
  const OLD = '35c10cd2ef678e49ee148adcd3a3eb0e3565d474';
  const SAME = SHA;
  const LATER = '1111111111111111111111111111111111111111';
  const SIDE = '2222222222222222222222222222222222222222';
  const r = inRun(SHA, [OLD, SAME, LATER, SIDE, null],
    { [OLD]: 'ahead', [SAME]: 'identical', [LATER]: 'behind',
      [SIDE]: 'diverged' });
  t.check(r.status === 0 && r.stdout === OLD + '\n' + SAME + '\n',
          'in-run: an ancestor (ahead) and the run\'s commit (identical) ' +
          'are the run\'s; a later or a side commit is not, and a pull ' +
          'request with no merge commit is skipped',
          'status ' + r.status + ': ' + JSON.stringify(r.stdout) +
          r.stderr);
  t.check(/compare\/35c10cd2ef678e49ee148adcd3a3eb0e3565d474\.\.\.eecd5d/
            .test(r.calls),
          'in-run asks the compare API OID...SHA (SHA ahead of OID: OID ' +
          'is its ancestor)', r.calls.trim());
  const failed = inRun(SHA, [OLD], { [OLD]: 'fail' });
  t.check(failed.status !== 0 && failed.stdout === '',
          'in-run: a compare call that fails FAILS the step rather than ' +
          'reading as "not this run\'s"',
          'status ' + failed.status + ': ' + failed.stderr.trim());
  const odd = inRun(SHA, [OLD], { [OLD]: '' });
  t.check(odd.status !== 0,
          'in-run: an answer that is no known status fails too',
          'status ' + odd.status + ': ' + odd.stderr.trim());
  log.debug("Leaving inRunSections().");
}

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== the rule ===');
  const cases = [
    { what: 'the first release, nothing published before and no tags yet',
      release: '1.0.0', released: ['v1.0.0'], latest: true, line: true },
    { what: 'a draft (not published) moves nothing',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0'],
      latest: false, line: false },
    { what: '1.1.1 published, 1.2.0 unreleased, `latest` on 1.1.0: both ' +
        'move',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0', 'v1.1.1'],
      currentLatest: '1.1.0.20261120072409', currentLine: '',
      latest: true, line: true },
    { what: '1.1.1 published while `latest` is the 1.2.0 candidate: `1.1` ' +
        'moves, `latest` stays on the candidate',
      release: '1.1.1', released: ['v1.0.0', 'v1.1.0', 'v1.1.1'],
      currentLatest: CANDIDATE_120, currentLine: '',
      latest: false, line: true },
    { what: '1.2.0 then published while `latest` is its own candidate: ' +
        'equal M.N.O, so both move',
      release: '1.2.0', released: ['v1.1.0', 'v1.1.1', 'v1.2.0'],
      currentLatest: CANDIDATE_120, currentLine: '',
      latest: true, line: true },
    { what: '1.1.2 after 1.2.0: its line, not latest',
      release: '1.1.2',
      released: ['v1.0.0', 'v1.1.0', 'v1.1.1', 'v1.2.0', 'v1.1.2'],
      currentLatest: '1.2.0.0', currentLine: '1.1.1.0',
      latest: false, line: true },
    { what: '1.2.1 after 2.0.0: its line, not latest',
      release: '1.2.1',
      released: ['v1.1.2', 'v1.2.0', 'v2.0.0', 'v1.2.1'],
      currentLatest: '2.0.0.0', currentLine: '1.2.0.0',
      latest: false, line: true },
    { what: '2.0.0 itself, with the 1.1 and 1.2 lines out: both move',
      release: '2.0.0', released: ['v1.1.3', 'v1.2.4', 'v2.0.0'],
      currentLatest: '1.2.4.0', currentLine: '',
      latest: true, line: true },
    { what: 'a release below its own line\'s newest moves neither',
      release: '1.1.1', released: ['v1.1.1', 'v1.1.2', 'v1.2.0'],
      currentLatest: '1.2.0.0', currentLine: '1.1.2.0',
      latest: false, line: false },
    { what: 'a re-run of the highest published release: equal moves both',
      release: '1.2.0', released: ['v1.1.0', 'v1.2.0'],
      currentLatest: '1.2.0.0', currentLine: '1.2.0.0',
      latest: true, line: true },
    { what: 'a re-run of an OLDER run of the line, after the line moved ' +
        'on: neither moves back',
      release: '1.1.1', released: ['v1.1.1', 'v1.1.2'],
      currentLatest: '1.1.2.0', currentLine: '1.1.2.0',
      latest: false, line: false },
    { what: '`M.N` holding an unreleased higher patch is not taken back ' +
        'either (main and a same-line branch at once)',
      release: '1.2.4', released: ['v1.2.4'],
      currentLatest: '', currentLine: '1.2.5.20270101000000',
      latest: true, line: false },
    { what: 'a `M.N` image of another line holds nothing back',
      release: '1.1.3', released: ['v1.1.3'],
      currentLatest: '', currentLine: '1.2.0.0',
      latest: true, line: true },
    { what: 'compared as numbers, not as text (1.10.0 above 1.9.9)',
      release: '1.10.0', released: ['v1.9.9', 'v1.2.0', 'v1.10.0'],
      currentLatest: '1.9.9.0', latest: true, line: true },
    { what: 'and 1.9.10 above 1.9.9 in its line, under 1.10.0 overall',
      release: '1.9.10', released: ['v1.9.9', 'v1.10.0', 'v1.9.10'],
      currentLatest: '1.10.0.0', currentLine: '1.9.9.0',
      latest: false, line: true },
    { what: 'build, candidate and malformed tags are not releases',
      release: '1.1.1',
      released: ['v1.1.0', 'v1.1.1', 'v1.2.0.20261214144905',
                 'v1.2.0-candidate', '1.3.0', 'v1.04.0', 'release-9.0.0',
                 'v2.0', '', '  '],
      latest: true, line: true },
    { what: 'whitespace around a tag is trimmed',
      release: '1.1.1', released: ['v1.1.1', '  v1.2.0 \r'],
      latest: false, line: true }
  ];
  cases.forEach(function (c) {
    const got = rf.releaseFloats({ release: c.release, released: c.released,
      currentLatest: c.currentLatest, currentLine: c.currentLine });
    t.check(got.ok === true && got.latest === c.latest &&
            got.line === c.line,
            c.what + ' -> latest ' + c.latest + ', line ' + c.line,
            JSON.stringify(got));
  });
  ['v1.1.1', '1.1', '1.1.1-rc.1', '', '01.1.1', '1.1.x'].forEach(
    function (bad) {
      const got = rf.releaseFloats({ release: bad, released: [] });
      t.check(got.ok === false && /M\.N\.O/.test(got.problem),
              'a release of ' + JSON.stringify(bad) + ' is refused',
              JSON.stringify(got));
    });
  ['latest', '1.2', 'v1.2.0', '1.2.0-candidate'].forEach(function (bad) {
    const got = rf.releaseFloats({ release: '1.2.1', released: ['v1.2.1'],
                                   currentLatest: bad });
    t.check(got.ok === false && /current/.test(got.problem),
            'a current version of ' + JSON.stringify(bad) + ' is refused',
            JSON.stringify(got));
  });

  // TWO LINES PUBLISHED AT ONCE (#2806). The job that moves the tags runs
  // one release at a time across every line, and reads the registry and
  // the published releases afresh each time. Both 1.1.2 and 1.2.1 are
  // published before either job runs, so each sees the other's release.
  t.log.info('=== two lines at once, in either order ===');
  const both = ['v1.1.0', 'v1.1.1', 'v1.2.0', 'v1.1.2', 'v1.2.1'];
  [['1.1.2', '1.2.1'], ['1.2.1', '1.1.2']].forEach(function (order) {
    let latestNow = '1.2.0.0';
    /** @type {Record<string, string>} */
    const lineNow = { '1.1': '1.1.1.0', '1.2': '1.2.0.0' };
    const moved = [];
    order.forEach(function (release) {
      const line = release.split('.').slice(0, 2).join('.');
      const got = rf.releaseFloats({ release: release, released: both,
        currentLatest: latestNow, currentLine: lineNow[line] });
      if (got.ok && got.latest) {
        latestNow = release + '.0';
        moved.push('latest');
      }
      if (got.ok && got.line) {
        lineNow[line] = release + '.0';
        moved.push(line);
      }
    });
    t.check(latestNow === '1.2.1.0' && lineNow['1.1'] === '1.1.2.0' &&
            lineNow['1.2'] === '1.2.1.0',
            order.join(' then ') + ': `latest` and `1.2` end at 1.2.1, ' +
            '`1.1` at 1.1.2 (moved: ' + moved.join(', ') + ')',
            latestNow + ' ' + JSON.stringify(lineNow));
  });
  // And when the releases list misses the higher release (read before it
  // was published, or its release deleted), the registry alone still holds
  // `latest`.
  const registryOnly = rf.releaseFloats({ release: '1.1.2',
    released: ['v1.1.2'], currentLatest: '1.2.1.0' });
  t.check(registryOnly.ok === true && registryOnly.latest === false,
          'the registry holds `latest` even when the releases list is ' +
          'missing the higher one', JSON.stringify(registryOnly));

  t.log.info('=== rule 4 alone, for the operator\'s override ===');
  [
    ['the 1.2.0 candidate over main\'s earlier 1.2.0 build', CANDIDATE_120,
      '1.2.0.20261127085500', true],
    ['a lower build of the same M.N.O (the build ignored)',
      '1.2.0.20261127085500', CANDIDATE_120, true],
    ['no `latest` yet', CANDIDATE_120, '', true],
    ['above `latest`', CANDIDATE_120, '1.1.0.20261120072409', true],
    ['below `latest`', CANDIDATE_120, '1.3.0.0', false],
    ['below `latest` as numbers (1.9 under 1.10)', '1.9.9.5', '1.10.0', false]
  ].forEach(function (c) {
    const got = rf.pointLatest(String(c[1]), String(c[2]));
    t.check(got.ok === true && got.latest === c[3],
            'pointLatest: ' + c[0] + ' -> ' + c[3], JSON.stringify(got));
  });
  [['1.2.0', ''], ['v1.2.0.1', ''], ['1.2.0-candidate', ''],
   [CANDIDATE_120, 'latest']].forEach(function (c) {
    const got = rf.pointLatest(c[0], c[1]);
    t.check(got.ok === false, 'pointLatest refuses ' + JSON.stringify(c),
            JSON.stringify(got));
  });

  t.log.info('=== a maintenance line is below main\'s ===');
  [['1.1', '1.2.0', true], ['1.1', '2.0.0', true], ['1.9', '1.10.3', true],
   ['1.2', '1.2.0', false], ['1.2', '1.2.7', false], ['3.0', '2.0.0', false],
   ['1.10', '1.9.0', false]].forEach(function (c) {
    const got = rf.lineBelowMain(String(c[0]), String(c[1]));
    t.check(got.ok === true && got.below === c[2],
            c[0] + '.x beside a main at ' + c[1] + ' -> ' +
            (c[2] ? 'may' : 'may NOT') + ' release', JSON.stringify(got));
  });
  [['1.1.x', '1.2.0'], ['1', '1.2.0'], ['1.1', 'v1.2.0'], ['', '']]
    .forEach(function (c) {
      const got = rf.lineBelowMain(c[0], c[1]);
      t.check(got.ok === false, 'a line ' + JSON.stringify(c[0]) +
              ' with main ' + JSON.stringify(c[1]) + ' is refused',
              JSON.stringify(got));
    });

  // Rule 6 whole (#3119, rcbj 2026-12-21): main's own line may release from
  // its maintenance branch once develop is on a higher one, so 1.2.1 need
  // not wait for 1.3.0; a line above main's never may, and develop unread
  // is refused rather than read as "not above".
  t.log.info('=== a maintenance line beside main and develop (#3119) ===');
  [['1.2', '1.2.0', '1.3.0', true,
    'main\'s line, develop on the next minor'],
   ['1.2', '1.2.0', '2.0.0', true, 'main\'s line, develop on the next major'],
   ['1.2', '1.2.0', '1.2.0', false, 'main\'s line, develop on it too'],
   ['1.2', '1.2.0', '1.2.5', false,
     'main\'s line, develop on a later patch of it'],
   ['1.2', '1.2.3', '1.1.0', false, 'main\'s line, develop below it'],
   ['1.3', '1.2.0', '1.3.0', false, 'above main\'s line, develop on it'],
   ['1.3', '1.2.0', '1.4.0', false, 'above main\'s line, develop above'],
   ['1.1', '1.2.0', '1.3.0', true, 'below main\'s line'],
   ['1.1', '1.2.0', '1.2.0', true, 'below main\'s line, develop at main\'s'],
   ['1.9', '1.10.0', '1.10.0', true, 'below main\'s line as numbers'],
   ['1.10', '1.10.0', '1.9.0', false, 'develop below as numbers']
  ].forEach(function (c) {
    const got = rf.lineMayRelease(String(c[0]), String(c[1]), String(c[2]));
    t.check(got.ok === true && got.allowed === c[3],
            c[0] + '.x beside main ' + c[1] + ' and develop ' + c[2] +
            ' (' + c[4] + ') -> ' + (c[3] ? 'may' : 'may NOT') + ' release',
            JSON.stringify(got));
  });
  [['1.2', '1.2.0', ''], ['1.2', '1.2.0', undefined],
   ['1.2', '1.2.0', 'v1.3.0'], ['1.2', '1.2.0', '1.3'],
   ['1.1', '1.2.0', ''], ['1.2', '', '1.3.0'], ['1.2.x', '1.2.0', '1.3.0']]
    .forEach(function (c) {
      const got = rf.lineMayRelease(String(c[0]), String(c[1]),
        /** @type {string} */ (c[2]));
      t.check(got.ok === false, 'line ' + JSON.stringify(c[0]) +
              ', main ' + JSON.stringify(c[1]) + ', develop ' +
              JSON.stringify(c[2]) + ' is refused (fails closed)',
              JSON.stringify(got));
    });

  // Rule 6's main-side half (#3119, the reviews of #3122 and #3123): main
  // releases nothing of a line that has its maintenance branch, so a main
  // hotfix to 1.2.1 cannot race 1.2.x for the same patch.
  t.log.info('=== main beside the maintenance branches (#3119) ===');
  const SHA1 = 'a'.repeat(40);
  [['1.2.1', SHA1 + '\trefs/heads/1.2.x\n', false,
    'a 1.2 patch while 1.2.x exists'],
   ['1.2.0', SHA1 + '\trefs/heads/1.2.x\n', false,
     'the line\'s own .0 once 1.2.x exists'],
   ['1.3.0', '', true, 'a new line beside 1.2.x (ls-remote asked 1.3.x)'],
   ['1.2.0', '', true, 'no 1.2.x yet'],
   ['1.2.1', SHA1 + '\trefs/heads/1.2.xy\n' + SHA1 +
     '\trefs/heads/feature/1.2.x\n', true,
   'only branches that merely look like it'],
   ['1.10.1', SHA1 + '\trefs/heads/1.1.x\n', true,
     'another line\'s branch (1.1.x is not 1.10.x)']
  ].forEach(function (c) {
    const got = rf.mainLineFree(String(c[0]), String(c[1]));
    t.check(got.ok === true && got.allowed === c[2],
            'main ' + c[0] + ', ' + c[3] + ' -> ' +
            (c[2] ? 'may' : 'may NOT') + ' release', JSON.stringify(got));
  });
  [['1.2.1', 'fatal: could not read from remote\n'],
   ['1.2.1', 'refs/heads/1.2.x\n'], ['v1.2.1', ''], ['1.2', '']]
    .forEach(function (c) {
      const got = rf.mainLineFree(c[0], c[1]);
      t.check(got.ok === false, 'main ' + JSON.stringify(c[0]) +
              ' with ls-remote answering ' + JSON.stringify(c[1]) +
              ' is refused (fails closed)', JSON.stringify(got));
    });
  // The command asks origin itself: a stub `git` first on PATH answers
  // the branches GIT_HEADS names, when it is asked for them, and exits
  // GIT_STATUS (a failed ls-remote).
  const gitDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rf-git-'));
  fs.writeFileSync(path.join(gitDir, 'git'), [
    '#!/bin/bash',
    'echo "git $*" >> "' + path.join(gitDir, 'calls') + '"',
    'if [ -n "${GIT_STATUS:-}" ]; then',
    '  echo "fatal: unable to access origin" >&2; exit "${GIT_STATUS}"; fi',
    'for b in ${GIT_HEADS:-}; do',
    '  if [ "refs/heads/${b}" = "${!#}" ]; then',
    '    printf \'%s\\trefs/heads/%s\\n\' "' + SHA1 + '" "${b}"; fi',
    'done'
  ].join('\n') + '\n', { mode: 0o755 });
  [['1.2.1', { GIT_HEADS: '1.1.x 1.2.x' }, 1,
    'main 1.2.1 with 1.2.x on origin'],
   ['1.3.0', { GIT_HEADS: '1.1.x 1.2.x' }, 0,
     'main 1.3.0 with 1.2.x on origin'],
   ['1.2.0', { GIT_HEADS: '1.1.x' }, 0, 'main 1.2.0 with no 1.2.x'],
   ['1.2.1', { GIT_HEADS: '', GIT_STATUS: '128' }, 1,
     'main 1.2.1 when ls-remote fails']
  ].forEach(function (c) {
    const env = Object.assign({}, process.env, c[1],
      { PATH: gitDir + path.delimiter + process.env.PATH });
    const got = cp.spawnSync(process.execPath,
      [path.join(__dirname, 'tools', 'release-floats.js'), '--main-release',
        String(c[0])], { input: '', encoding: 'utf8', env: env });
    t.check(got.status === c[2] &&
            got.stdout === 'allowed=' + (c[2] === 0) + '\n',
            '--main-release: ' + c[3] + ' exits ' + c[2] +
            ', printing allowed=' + (c[2] === 0) + ' alone',
            'status ' + got.status + ': ' + JSON.stringify(got.stdout) +
            ' ' + got.stderr.trim());
  });
  const asked = fs.readFileSync(path.join(gitDir, 'calls'), 'utf8');
  t.check(asked.split('\n').filter(Boolean).every(function (l) {
    return /^git ls-remote --heads origin refs\/heads\/1\.[23]\.x$/
      .test(l);
  }), '--main-release asks `git ls-remote --heads origin ' +
  'refs/heads/M.N.x` and nothing else', asked);
  fs.rmSync(gitDir, { recursive: true, force: true });

  t.log.info('=== the command line ===');
  const cli = path.join(__dirname, 'tools', 'release-floats.js');
  const tags = 'v1.0.0\nv1.1.0\nv1.1.1\nv1.2.0\nv1.1.2\n';
  const older = cp.spawnSync(process.execPath, [cli, '--release', '1.1.2',
    '--current-latest', '1.2.0.0', '--current-line', '1.1.1.0'],
    { input: tags, encoding: 'utf8' });
  t.check(older.status === 0 &&
          older.stdout === 'latest=false\nline=true\n',
          'the command prints the two outputs and nothing else on stdout',
          'status ' + older.status + ': ' + JSON.stringify(older.stdout) +
          ' ' + older.stderr.trim());
  const held = cp.spawnSync(process.execPath, [cli, '--release', '1.1.1',
    '--current-latest', CANDIDATE_120],
    { input: 'v1.1.0\nv1.1.1\n', encoding: 'utf8' });
  t.check(held.status === 0 && held.stdout === 'latest=false\nline=true\n',
          '--current-latest naming the 1.2.0 candidate holds 1.1.1 back',
          JSON.stringify(held.stdout));
  const none = cp.spawnSync(process.execPath, [cli, '--release', '1.0.0'],
    { input: '', encoding: 'utf8' });
  t.check(none.status === 0 && none.stdout === 'latest=false\nline=false\n',
          'no published release on stdin moves nothing',
          JSON.stringify(none.stdout));
  const bad = cp.spawnSync(process.execPath, [cli, '--release', 'v1.1.2'],
    { input: tags, encoding: 'utf8' });
  t.check(bad.status !== 0 && bad.stdout === '' &&
          /M\.N\.O/.test(bad.stderr),
          'a malformed release exits non-zero, printing nothing on stdout',
          'status ' + bad.status + ': ' + bad.stderr.trim());
  const missing = cp.spawnSync(process.execPath, [cli],
    { input: tags, encoding: 'utf8' });
  t.check(missing.status !== 0 && missing.stdout === '',
          'no --release exits non-zero', 'status ' + missing.status);
  // The workflow's form, as *Work out the release* runs it (#3119).
  [[['1.1', '1.2.0', '1.3.0'], 0, '--line below main exits 0'],
   [['1.2', '1.2.0', '1.3.0'], 0,
     '--line at main\'s line with develop above it exits 0'],
   [['1.2', '1.2.0', '1.2.0'], 1,
     '--line at main\'s line with develop on it exits 1'],
   [['1.3', '1.2.0', '1.3.0'], 1, '--line above main\'s line exits 1'],
   [['1.2', '1.2.0', null], 1,
     '--line with no --develop-version exits 1'],
   [['1.1', '1.2.0', null], 1,
     '--line below main with no --develop-version exits 1 too'],
   [['1.2', '1.2.0', ''], 1,
     '--line with an empty --develop-version (develop unread) exits 1']
  ].forEach(function (c) {
    const args = [cli, '--line', c[0][0], '--main-version', c[0][1]];
    if (c[0][2] !== null) {
      args.push('--develop-version', c[0][2]);
    }
    const got = cp.spawnSync(process.execPath, args,
      { input: '', encoding: 'utf8' });
    t.check(got.status === c[1] &&
            got.stdout === 'allowed=' + (c[1] === 0) + '\n',
            c[2] + ', printing allowed=' + (c[1] === 0) + ' alone',
            'status ' + got.status + ': ' + JSON.stringify(got.stdout));
  });
  const point = cp.spawnSync(process.execPath, [cli, '--point',
    CANDIDATE_120, '--current-latest', '1.2.0.20261127085500'],
  { input: '', encoding: 'utf8' });
  t.check(point.status === 0 && point.stdout === 'latest=true\n',
          '--point at or above `latest` prints latest=true and exits 0',
          JSON.stringify(point.stdout));
  const pointLow = cp.spawnSync(process.execPath, [cli, '--point',
    CANDIDATE_120, '--current-latest', '1.3.0.0'],
  { input: '', encoding: 'utf8' });
  t.check(pointLow.status === 1 && pointLow.stdout === 'latest=false\n',
          '--point below `latest` prints latest=false and exits 1',
          JSON.stringify(pointLow.stdout));
  stubSections(t);
  inRunSections(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'release_floats',
  describe: 'which floating image tags (latest, M.N) a published release ' +
            'may move, and which maintenance lines may release',
  run: run
};
