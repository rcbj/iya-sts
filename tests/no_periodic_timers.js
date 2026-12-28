// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: no_periodic_timers.js
//
// ===========================================================================
// ANYTHING PERIODIC IS A SCHEDULER JOB — THE DIRECTIVE, ENFORCED (#49,
// 2026-09-22; the plan's T4).
//
// rcbj, 2026-09-21: anything this service does periodically in the
// background is a job on `cluster/scheduler.ts`, and no module starts a
// repeating timer of its own. This test reads the service's own source —
// every `.js` and `.ts` outside the tests, the embedded
// debugger's build output, the remote PEP (a second container) and the
// Terraform — and finds every REPEATING timer:
//
//   * every `setInterval(`;
//   * every `setTimeout(` inside a named function whose call names that
//     function, or which calls itself anywhere in its body — the
//     `setTimeout` chain, however its callback is spelled (an arrow `again`
//     that calls `this.scheduleSweep()` is the same chain).
//
// Each one found must be on ALLOWED below, keyed by file, function and kind,
// with either the scheduler job it BECOMES (an exception until it moves) or
// the reason it is PERMANENT (the heartbeat and the origin-claim renewal the
// scheduler's own leadership stands on, a retry within one operation, a
// debounce, a start-up timeout the recursion rule catches by accident). A new
// repeating timer fails with a pointer to the directive, and an entry whose
// timer has gone fails too — THE LIST ONLY EVER SHRINKS.
//
// It READS STATEMENTS, NOT LINES (root CLAUDE.md, 80 columns): comments and
// string contents are blanked first, the call's argument list is taken by
// matching its parentheses, and a function's body by matching its braces, so
// a call broken across four lines is one call.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({ name: 'no_periodic_timers',
  level: process.env.LOG_LEVEL || 'info' });

// What is not the service's own source.
const SKIP = new RegExp('(^|/)(node_modules|tests|coverage|debugger/embedded|' +
                        'node-ldapjs|deploy|xacml-pep|docs|' +
                        '\\.claude|types|companion)(/|$)');

// AND THE LOAD AND SOAK CLIENTS UNDER utilities/ (2026-12-17). The million-
// person loader and the million-session driver (`utilities/README.md`) run
// on an operator's machine AGAINST a service, over its management API and
// LDAPS; their `setInterval`s are a client's progress line, checkpoint and
// pacing, not work this service does, so there is no scheduler for them to
// be jobs on. `.dockerignore` keeps them out of the image. The rest of
// utilities/ stays walked, so a timer added to a tool the image does ship
// (`config-dump.js`, `register-remote-pep.js`, `keycloak_migrate.js`)
// is still found.
const OUTSIDE_THE_SERVICE = new RegExp('^utilities/(load-users\\.js|' +
                                       'sessions-1m)(/|$)');

// The scheduler itself is the one place a repeating timer belongs.
const THE_SCHEDULER = 'cluster/scheduler.ts';

// ---------------------------------------------------------------------------
// THE RECORDED EXCEPTIONS. `becomes` is the scheduler job a timer turns into
// when it moves (#49's P5); `permanent` is why it stays a timer.
// ---------------------------------------------------------------------------
const ALLOWED = {
  'cluster/cluster.js|scheduleHeartbeat|timeout': { permanent:
    'the cluster heartbeat: the scheduler\'s own leadership is a lease this ' +
    'renews, so it cannot run on the scheduler' },
  'cluster/cluster.js|attempt|timeout': { permanent:
    'an active-passive standby asking for the service lease before it has ' +
    'restored or bound anything — before any scheduler exists' },
  'persistence/persistence.js|adoptStableOrigin|interval': { permanent:
    'the origin-claim renewal, which the directive names beside the ' +
    'heartbeat' },
  'persistence/persistence_postgres.js|connect|timeout': { permanent:
    'a reconnect retry within one attempt to reach the database' },
  'persistence/cluster_portable.js|attempt|timeout': { permanent:
    'not periodic: a jittered pause before a transaction the engine refused ' +
    'with a deadlock or a lock timeout is run again, a few times at most ' +
    '(#677, inTransaction())' },
  'persistence/store_portable.js|go|timeout': { permanent:
    'not periodic: a jittered pause before a transaction MariaDB refused ' +
    'with a deadlock or a lock timeout is run again, a few times at most ' +
    '(#677, retrying())' },
  'persistence/risk_portable.js|go|timeout': { permanent:
    'not periodic: a jittered pause before a statement or transaction ' +
    'MariaDB refused with a deadlock or a lock timeout is run again, a few ' +
    'times at most (#677, retrying())' },
  'ldap/ldap_cluster_connections.ts|noteLocalChange|timeout': { permanent:
    'a debounce: one publish for a burst of connection changes' },
  'attribute-sources/attribute_sources.ts|lookup|timeout': { permanent:
    'not periodic: one lookup\'s timeout, cleared when it settles (#94), ' +
    'caught by the recursion rule because lookup() calls the driver\'s ' +
    'lookup()' },
  'common/request_worker.ts|start|timeout': { permanent:
    'not periodic: a one-shot start-up timeout, caught by the recursion rule ' +
    'because start() is also a method name it calls' },
  'spiffe/spiffe_server.ts|look|timeout': { permanent:
    'not periodic: a bounded wait (30 s) inside one re-key for the realm\'s ' +
    'certificate branch to arrive under a new Root — a delay inside one ' +
    'operation, which the directive leaves where it is' },
  'authn/authn.ts|attempt|timeout': { permanent:
    'not periodic: a session-end claim that rejected is asked again, at ' +
    'most three times inside one sign-out (#242) — a retry within one ' +
    'operation' },
  'authn/web_authn.ts|put|timeout': { permanent:
    'not the service: the sign-in surface\'s runtime, in a BROWSER — the ' +
    'mailed link\'s waiting page asking again whether it was opened (#573), ' +
    'which its <meta> refresh did; cleared whenever a page is drawn' },
  'authn/web_authn.ts|poll|timeout': { permanent:
    'not the service: the same browser poll, asking again while the step ' +
    'still waits (#573)' },
  'debugger/debugger_api_process.ts|fork|timeout': { permanent:
    'not periodic: the api child\'s start-up timeout; its restart is a ' +
    'retry with back-off within supervising one child' },
  // THE WALLET'S QR PAGE POLLS IN THE BROWSER (#574): the `<meta>` refresh
  // the server-drawn page polled with became one timer in the sign-in
  // surface's runtime, re-armed by each answer and stopped when the page
  // changes. It runs in a person's browser, not in this service, so there
  // is no scheduler for it to be a job on. Its source, and the renderers'
  // bundle the image build writes from it.
  'oid4vc/web_vc_signin.ts|schedule|timeout': { permanent:
    'not this service\'s work: the wallet QR page\'s poll, in the browser ' +
    '(#574), where a <meta> refresh was' },
  'authn/authn.bundle.js|schedule|timeout': { permanent:
    'the same poll in the sign-in surface\'s bundle, which the image ' +
    'build writes from oid4vc/web_vc_signin.ts' },
  // AN ANNOUNCEMENT, COLLECTED BY EVERY OPEN TAB (#1086): the console's,
  // the portal's and reports' runtimes each ask their own API for what
  // their Shared Signals receiver kept. In a person's browser, stopped at
  // sign-out; the service's half (the receiver's poll of /ssf/poll) is
  // already the ssf.internal-poll scheduler job.
  'common/web_announcements.ts|tick|timeout': { permanent:
    'not this service\'s work: each open console, portal and reports tab ' +
    'asking for a broadcast announcement, in the browser (#1086)' },
  // AND THE SAME POLL IN THE REPORTS APPLICATION'S RENDERERS' BUNDLE, which
  // the image build writes from `report/web_report_pages.ts` and which
  // carries the runtime, `web_announcements.ts` with it. It was always
  // there; until #2220 `blank()` misread a quote earlier in the bundle and
  // blanked the rest of it as one string, so the timer went unseen. #2220's
  // additions to the bundle moved that misreading past it. The authn
  // bundle's poll above is the precedent.
  'report/report.bundle.js|tick|timeout': { permanent:
    'the announcement poll of common/web_announcements.ts, in the reports ' +
    'bundle the image build writes, in the browser (#1086)' },
  'risk/risk_install.ts|download|timeout': { permanent:
    'not periodic: one download\'s idle timeout, which destroys the ' +
    'request (#2403). Caught by the recursion rule because a redirect ' +
    'calls download() again, at most MAX_REDIRECTS times' },
  'risk/risk_install.ts|fetchText|timeout': { permanent:
    'not periodic: one page fetch\'s idle timeout, which destroys the ' +
    'request (#2403). Caught by the recursion rule because a redirect ' +
    'calls fetchText() again, once' }
};

// ---------------------------------------------------------------------------
// THE RETRY DELAYS THE DETECTOR DOES NOT SEE, RECORDED ALL THE SAME (#2220).
// Two timers re-arm themselves from somewhere other than their own body, so
// the shapes above do not find them, and the ASVS 5.0.0 L3 dependency review
// (docs/v1.3.x/dependencies.md) asked whether each should be a scheduler
// job. Each is a retry delay inside one operation, which the directive
// leaves where it is, and the reason is kept here beside the others. The
// check below holds that each function still arms a `setTimeout`, so an
// entry cannot outlive its timer.
// ---------------------------------------------------------------------------
const RETRY_DELAYS = {
  'persistence/persistence.js|retryAfterFailure': {
    permanent: 'the retry of ONE failed write-behind flush: armed only ' +
      'while a write is failing, disarmed by the first success, 1 s ' +
      'doubling to 30 s. What it writes is this process\'s own dirty ' +
      'state, which no other process (and so no cluster job) can reach, and ' +
      'a per-process job would be periodic work that exists when nothing ' +
      'has failed (#351)' },
  'oauth-oidc/outbound_delivery.ts|later': {
    permanent: 'the retry of ONE delivery at its own due time, armed by the ' +
      'attempt that failed. The kind\'s sweep, already a scheduler job, is ' +
      'the net for a process that stops; the timer only makes the retry ' +
      'land on time rather than up to a sweep interval late' }
};

function walk(dir, out) {
  log.debug('Entering walk().');
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
    const full = path.join(dir, entry.name);
    const rel = path.relative(ROOT, full).split(path.sep).join('/');
    // `model_typespec.js` compiles in a directory of its own here, which can
    // be gone before a file in it is read.
    if (SKIP.test(rel) || OUTSIDE_THE_SERVICE.test(rel) ||
        /^\.model-classes-/.test(entry.name)) {
      return;
    }
    if (entry.isDirectory()) {
      walk(full, out);
    } else if (/\.(js|ts)$/.test(entry.name) &&
               !/\.d\.ts$/.test(entry.name) &&
               // In an image a `.ts` has its compiled `.js` beside it; the
               // source is the `.ts`, and one timer is one finding.
               !(/\.js$/.test(entry.name) &&
                 fs.existsSync(full.replace(/\.js$/, '.ts')))) {
      out.push(rel);
    }
  });
  log.debug('Leaving walk().');
  return out;
}

// Comments, string contents and regex literals blanked, same length, so
// offsets still match. Template expressions remain code: only the literal
// portions of a template are blanked, and nested templates keep their own
// expression depth.
function blank(src) {
  log.debug('Entering blank().');
  let out = '';
  let i = 0;
  const n = src.length;
  const templates = [];
  let previousSignificant = '';
  function append(text, code) {
    out += text;
    if (code) {
      for (let j = text.length - 1; j >= 0; j--) {
        if (!/\s/.test(text[j])) {
          previousSignificant = text[j];
          break;
        }
      }
    }
  }
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    const template = templates[templates.length - 1];
    if (template && !template.expression) {
      if (c === '`') {
        append(c, true);
        i++;
        templates.pop();
        continue;
      }
      if (c === '$' && d === '{') {
        append('${', true);
        i += 2;
        template.expression = true;
        template.braces = 0;
        continue;
      }
      if (c === '\\') {
        const count = Math.min(2, n - i);
        append(' '.repeat(count), false);
        i += count;
        continue;
      }
      append(c === '\n' ? '\n' : ' ', false);
      i++;
      continue;
    }
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') {
        append(' ', false);
        i++;
      }
      continue;
    }
    if (c === '/' && d === '*') {
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        append(src[i] === '\n' ? '\n' : ' ', false);
        i++;
      }
      append('  ', false);
      i += 2;
      continue;
    }
    // A REGEX LITERAL (2026-09-27): `/'/g` read as the start of a string
    // paired every quote after it wrongly, and the file's timers were then
    // charged to the wrong function whenever a comment below it gained an
    // apostrophe. A `/` where an expression may start is a regex; the rule
    // is the usual one, the previous non-blank character being an operator,
    // an opening bracket, or nothing.
    const previous = previousSignificant;
    let wordEnd = i;
    while (wordEnd > 0 && /\s/.test(src[wordEnd - 1])) {
      wordEnd--;
    }
    let wordStart = wordEnd;
    while (wordStart > 0 && /[A-Za-z0-9_$]/.test(src[wordStart - 1])) {
      wordStart--;
    }
    const previousWord = src.slice(wordStart, wordEnd);
    const regexAfterWord =
      /^(?:return|throw|case|delete|void|typeof|instanceof|in|of|yield|await|else|do)$/.test(
        previousWord);
    if (c === '/' &&
        (/^[(,=:[!&|?{};+\-*%<>~^]?$/.test(previous) || regexAfterWord)) {
      append(' ', false);
      i++;
      let inClass = false;
      let closed = false;
      while (i < n && src[i] !== '\n') {
        if (src[i] === '/' && !inClass) {
          append(' ', false);
          i++;
          closed = true;
          break;
        }
        if (src[i] === '\\') {
          const count = Math.min(2, n - i);
          append(' '.repeat(count), false);
          i += count;
          continue;
        }
        if (src[i] === '[') {
          inClass = true;
        } else if (src[i] === ']') {
          inClass = false;
        }
        append(' ', false);
        i++;
      }
      if (closed) {
        previousSignificant = '/';
        while (i < n && /[A-Za-z]/.test(src[i])) {
          append(' ', false);
          i++;
        }
      }
      continue;
    }
    if (c === '"' || c === '\'') {
      append(c, true);
      i++;
      while (i < n && src[i] !== c) {
        if (src[i] === '\\') {
          const count = Math.min(2, n - i);
          append(' '.repeat(count), false);
          i += count;
          continue;
        }
        append(src[i] === '\n' ? '\n' : ' ', false);
        i++;
      }
      append(c, true);
      i++;
      continue;
    }
    if (c === '`') {
      append(c, true);
      i++;
      templates.push({ expression: false, braces: 0 });
      continue;
    }
    if (template && template.expression) {
      if (c === '{') {
        template.braces++;
      } else if (c === '}') {
        if (template.braces === 0) {
          template.expression = false;
        } else {
          template.braces--;
        }
      }
    }
    append(c, true);
    i++;
  }
  log.debug('Leaving blank().');
  return out;
}

function matching(s, i, open, close) {
  log.debug('Entering matching().');
  let depth = 0;
  for (let j = i; j < s.length; j++) {
    if (s[j] === open) {
      depth++;
    } else if (s[j] === close) {
      depth--;
      if (depth === 0) {
        log.debug('Leaving matching().');
        return j;
      }
    }
  }
  log.debug('Leaving matching(). Unbalanced.');
  return s.length;
}

const NOT_NAMES = ['if', 'for', 'while', 'switch', 'catch', 'function',
                   'return', 'constructor'];

// Every named function and method, with its body's span.
function functionsOf(s) {
  log.debug('Entering functionsOf().');
  const out = [];
  const re = new RegExp(
    '(?:function\\s+([A-Za-z_$][\\w$]*)\\s*\\(|' +
    '(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:async\\s+)?' +
    'function\\s*\\(|' +
    '^\\s*(?:(?:private|public|static|async|protected)\\s+)*' +
    '([A-Za-z_$][\\w$]*)\\s*\\([^)]*\\)\\s*(?::\\s*[^{;]+)?\\{)', 'gm');
  let m;
  while ((m = re.exec(s))) {
    const name = m[1] || m[2] || m[3];
    if (NOT_NAMES.indexOf(name) >= 0) {
      continue;
    }
    const body = s.indexOf('{', m.index + m[0].length - 1);
    if (body < 0) {
      continue;
    }
    out.push({ name: name, start: body, end: matching(s, body, '{', '}') });
  }
  log.debug('Leaving functionsOf(). ' + out.length + '.');
  return out;
}

function nameRe(name, suffix) {
  log.debug('Entering nameRe().');
  log.debug('Leaving nameRe().');
  return new RegExp('\\b' + name.replace(/\$/g, '\\$') + '\\b' +
                    (suffix || ''));
}

// Every repeating timer in one file: `{ key, line, kind, fn }`.
function repeatingTimersIn(rel, src) {
  log.debug('Entering repeatingTimersIn(). ' + rel);
  const s = blank(src);
  const fns = functionsOf(s);
  const found = [];
  const re = /\bset(Interval|Timeout)\s*\(/g;
  let m;
  while ((m = re.exec(s))) {
    const kind = m[1] === 'Interval' ? 'interval' : 'timeout';
    const open = s.indexOf('(', m.index);
    const call = s.slice(open, matching(s, open, '(', ')') + 1);
    const enclosing = fns.filter(function (f) {
      return f.start < m.index && f.end > m.index;
    }).sort(function (a, b) {
      return (a.end - a.start) - (b.end - b.start);
    });
    const line = src.slice(0, m.index).split('\n').length;
    let fn = null;
    if (kind === 'interval') {
      fn = enclosing[0] ? enclosing[0].name : '(module)';
    } else {
      const byCall = enclosing.filter(function (f) {
        return nameRe(f.name).test(call);
      })[0];
      const byRecursion = enclosing.filter(function (f) {
        return nameRe(f.name, '\\s*\\(').test(s.slice(f.start + 1, f.end));
      })[0];
      const hit = byCall || byRecursion;
      fn = hit ? hit.name : null;
    }
    if (fn) {
      found.push({ key: rel + '|' + fn + '|' + kind, line: line, kind: kind,
                   fn: fn });
    }
  }
  log.debug('Leaving repeatingTimersIn(). ' + found.length + '.');
  return found;
}

function run(t) {
  log.debug('Entering run().');
  const files = walk(ROOT, []);
  t.check(files.length > 200,
          'the service\'s own source was found to read', String(files.length));
  const found = [];
  files.forEach(function (rel) {
    if (rel === THE_SCHEDULER) {
      return;
    }
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    repeatingTimersIn(rel, src).forEach(function (one) {
      found.push(Object.assign({ file: rel }, one));
    });
  });
  const unlisted = found.filter(function (one) {
    return !ALLOWED[one.key];
  });
  t.check(unlisted.length === 0,
          'every repeating timer in the service is a recorded exception — a ' +
          'new one is a scheduler job instead (root CLAUDE.md, *Anything ' +
          'periodic is a scheduler job*; register it with ' +
          'cluster/scheduler.ts)',
          unlisted.map(function (one) {
            return one.file + ':' + one.line + ' ' + one.kind + ' in ' +
                   one.fn + '()';
          }).join('; '));
  const keys = found.map(function (one) { return one.key; });
  const gone = Object.keys(ALLOWED).filter(function (key) {
    return keys.indexOf(key) < 0;
  });
  t.check(gone.length === 0,
          'every recorded exception still exists: THE LIST ONLY SHRINKS — ' +
          'remove the entry of a timer that moved onto the scheduler',
          gone.join('; '));
  t.check(Object.keys(ALLOWED).every(function (key) {
    const row = ALLOWED[key];
    return !!(row.permanent || row.becomes) && !(row.permanent && row.becomes);
  }), 'each exception says either the job it becomes or why it is permanent');
  // THE RETRY DELAYS (#2220): each named function still arms its timer.
  Object.keys(RETRY_DELAYS).forEach(function (key) {
    const parts = key.split('|');
    const src = blank(fs.readFileSync(path.join(ROOT, parts[0]), 'utf8'));
    // Found by its declaration — a function or a static method, whose
    // parameter types the general reader above does not parse — and its
    // body by matching braces.
    const at = new RegExp('(?:function|static)\\s+' + parts[1] +
                          '\\s*\\(').exec(src);
    const open = at ? src.indexOf('{', at.index) : -1;
    const body = open < 0 ? '' : src.slice(open, matching(src, open, '{',
                                                          '}'));
    t.check(/\bsetTimeout\s*\(/.test(body) &&
            !!RETRY_DELAYS[key].permanent,
            key + ' is a recorded retry delay inside one operation, and ' +
            'still arms its timer');
  });
  // THE TWO THAT MOVED IN P1 ARE NOT ON THE LIST, AND NOT IN THE SOURCE.
  ['authn/authn.ts', 'common/pki_revocation.js'].forEach(function (rel) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    t.check(!/\bsetInterval\s*\(/.test(blank(src)),
            rel + ' starts no interval: its periodic work is a scheduler job');
  });
  // THE DETECTOR ITSELF: it must see the shapes it claims to.
  const shapes = [
    ['function a() { setInterval(f, 1); }', 'x.js|a|interval'],
    ['function tick() {\n  setTimeout(\n    tick,\n    5);\n}',
     'x.js|tick|timeout'],
    ['class C {\n  scheduleSweep(): void {\n    const again = () => {\n' +
     '      this.scheduleSweep();\n    };\n    setTimeout(() => ' +
     '{ again(); }, 5);\n  }\n}', 'x.js|scheduleSweep|timeout'],
    ['function nestedTemplate() { const text = `outer ${`inner ${setTimeout(nestedTemplate, 5)}`} tail`; }',
     'x.js|nestedTemplate|timeout'],
    ['function regexAfterReturn() { const pattern = /[\'"\\/]/g; setTimeout(regexAfterReturn, 5); }',
     'x.js|regexAfterReturn|timeout'],
    ['function escapedQuote() { const text = "escaped \\" quote"; setTimeout(escapedQuote, 5); }',
     'x.js|escapedQuote|timeout'],
    ['function once() { setTimeout(done, 5); } // setInterval(x)', null]
  ];
  shapes.forEach(function (shape) {
    const got = repeatingTimersIn('x.js', shape[0]).map(function (one) {
      return one.key;
    });
    t.check(blank(shape[0]).length === shape[0].length,
            'blank() preserves offsets for ' + shape[0].slice(0, 45));
    t.check(shape[1] ? got.indexOf(shape[1]) >= 0 : got.length === 0,
            'the detector ' + (shape[1] ? 'finds ' + shape[1]
              : 'ignores a one-shot timeout and a timer in a comment'),
            JSON.stringify(got));
  });
  log.debug('Leaving run(). ' + found.length + ' repeating timer(s).');
}

module.exports = {
  name: 'no_periodic_timers',
  describe: 'the directive enforced: every repeating timer outside ' +
            'cluster/scheduler.ts is a recorded exception, and the list only ' +
            'shrinks',
  run: run,
  // The source reader, shared with `tests/no_full_directory_walk_in_jobs.js`
  // (#615), which reads the same files for another directive.
  walk: walk,
  blank: blank,
  matching: matching,
  functionsOf: functionsOf,
  SKIP: SKIP
};
