// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_scheduler.js
//
// ===========================================================================
// THE SCHEDULER OVER HTTP, IN EVERY MODE (#49, 2026-09-22) — the plan's T5.
//
// `tests/scheduler.js` and `tests/scheduler_cluster.js` hold the scheduler
// to its promises in process. This job holds the RUNNING service to them,
// through the two surfaces an operator uses — Monitoring → Scheduler
// (`/admin/scheduler`) and `GET /admin-api/scheduler` — in `memory`,
// `single-node` and `cluster`:
//
//   1. THE PAGE AND THE API AGREE: every job the API lists is a row on the
//      page, by id, the two P1 jobs and the scheduler's own history job among
//      them, and each job's `nextRunAt` is the same to the second;
//   2. A LEADER IS NAMED and it ticks;
//   3. RUN NOW, through the API and through the console's form: the run is
//      queued, then succeeded, on a named node — and an unknown job is 404;
//   4. ADMIN READ RUNS NOTHING: a console session holding only Admin Read is
//      refused the form;
//   5. A REALM'S OWN TOKEN is confined: its view names the realm and shows the
//      service jobs read-only, and Run now on a service job is refused 403;
//   6. IN THE `cluster` MODE (`STS_TEST_CLUSTER_NODES=2`): asked through the
//      balancer, BOTH nodes answer and name the same leader and the same
//      `nextRunAt`; a STEP-DOWN hands the scheduler to the other node; and
//      every slot of the session-expiry job is one run however many nodes
//      could have run it. In every other mode a step-down is refused
//      (STS-SCHED-0010): there is nobody to hand to.
//   7. A REMOVED REALM'S JOBS GO WITH IT (#338): a realm created for the
//      purpose has its realm jobs listed, and once it is removed no answer —
//      through the balancer, from every node — lists a job or a run in it,
//      and the history job is a cluster job every ten minutes.
//   8. A PART OF THE REPORT IS ASKED FOR: a page of the jobs, the runs of one
//      job, those of one outcome, and one run by its id; and asked for by
//      many at once, a run of a job is queued once.
//
// No sleep waits for a job: each wait is a bounded poll on the condition, at
// the tick the service runs at (`scheduler.tickS`).
//
// `local: true` (tests/protocol/MANIFEST.js): it drives this repository's own
// `/admin` and `/admin-api`, which is tests/CLAUDE.md's first question.
// ===========================================================================

const assert = require("assert");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason wait_for.js (beside this file) gives.
  appconfigProblem = e;
  appconfig = {};
}

const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_scheduler",
                                  level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}
const signin = require("./console_signin");

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const EXPECTED_NODES = Number(process.env.STS_TEST_CLUSTER_NODES || 1);
const STAMP = Date.now().toString(36);
const REALM = "sched-" + STAMP;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  ✓ " + what);
  log.debug("Leaving check().");
}

// One request, no redirect followed, the body read both ways.
async function call(method, url, options) {
  log.debug("Entering call(). " + method + " " + url);
  // BOUNDED (cluster, 2026-10-28): in run #5 one GET /admin-api/scheduler,
  // the first after a realm's removal, never answered, and the job sat
  // silent until the launcher killed it at 300 s with nothing in its log to
  // say which request. A request that takes a minute has failed; it fails
  // here, naming itself, so the next hang is a line in this log.
  const opts = Object.assign({ method: method, redirect: "manual",
                               signal: AbortSignal.timeout(60000) },
                             options || {});
  const r = await fetch(url, opts);
  const text = await r.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON — a page or an empty body. The text is kept.
    body = null;
  }
  log.debug("Leaving call(). status=" + r.status);
  return { status: r.status, body: body, text: text,
           location: r.headers.get("location") || "" };
}

// The management API with the run's token, which the preload attaches.
async function api(method, path, payload) {
  log.debug("Entering api(). " + method + " " + path);
  const options = payload === undefined ? {}
    : { headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload) };
  const reply = await call(method, base + path, options);
  log.debug("Leaving api().");
  return reply;
}

// The management API with a token this file chose.
async function apiAs(token, method, path, payload) {
  log.debug("Entering apiAs(). " + method + " " + path);
  const headers = { Authorization: "Bearer " + token };
  const options = { headers: headers };
  if (payload !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  const reply = await call(method, base + path, options);
  log.debug("Leaving apiAs().");
  return reply;
}

// EVERY PAGE OF JOBS (2026-09-23). The job list is paged on `jobsPage`, and
// a REALM job has a row per realm — so once the suite has made enough realms
// the 200 rows of page one no longer hold `scheduler.history`, and jobOf()
// answered null for a job the service was running (cluster mode, job 334).
// A claim about what the list CONTAINS is a claim about the whole list.
async function report(prefix) {
  log.debug("Entering report().");
  const path = (prefix || "") + "/admin-api/scheduler?per=200";
  const r = await api("GET", path);
  assert.strictEqual(r.status, HttpStatus.OK,
                     "GET /admin-api/scheduler answered " +
                     r.status + " " + r.text.slice(0, 300));
  const body = r.body;
  // EVERY NODE THAT ANSWERED A PAGE (2026-10-05). Once the job list runs to
  // two pages a report is two requests, and through a round-robin balancer
  // the FIRST page then lands on one node every time — so counting only
  // page one's `answeredBy` saw one node of two.
  body.answeredNodes = [body.answeredBy && body.answeredBy.node];
  const pages = Number((body.jobsPaging || {}).pages) || 1;
  for (let page = 2; page <= pages; page++) {
    const more = await api("GET", path + "&jobsPage=" + page);
    assert.strictEqual(more.status, HttpStatus.OK,
                       "GET /admin-api/scheduler page " +
                       page + " answered " + more.status);
    body.jobs = (body.jobs || []).concat(more.body.jobs || []);
    body.answeredNodes.push(more.body.answeredBy &&
                            more.body.answeredBy.node);
  }
  log.debug("Leaving report().");
  return body;
}

// THE TWO JOB LISTS, WITH A REALM CREATED MID-WALK ALLOWED FOR (2026-09-28).
// `ids` and `pageIds` are sorted `id@realm` lists. A row on one side only is
// set aside when its realm has rows on both sides and its job has rows for
// some other realm on both sides — the signature of a row inserted behind a
// paged walk's cursor. Anything else is a real difference: `agree` is false
// and the lists are handed back unchanged.
function settleRealmWalk(ids, pageIds) {
  log.debug("Entering settleRealmWalk().");
  const split = function (row) {
    const at = row.lastIndexOf("@");
    return { job: row.slice(0, at), realm: row.slice(at + 1) };
  };
  const index = function (list) {
    const realms = {};
    const jobRealms = {};
    list.forEach(function (row) {
      const p = split(row);
      realms[p.realm] = true;
      (jobRealms[p.job] = jobRealms[p.job] || {})[p.realm] = true;
    });
    return { realms: realms, jobRealms: jobRealms };
  };
  const a = index(ids);
  const b = index(pageIds);
  const inA = {};
  ids.forEach(function (row) {
    inA[row] = true;
  });
  const inB = {};
  pageIds.forEach(function (row) {
    inB[row] = true;
  });
  const onlyOne = ids.filter(function (row) {
    return !inB[row];
  }).concat(pageIds.filter(function (row) {
    return !inA[row];
  }));
  const explained = function (row) {
    const p = split(row);
    if (p.realm === "default" || !a.realms[p.realm] || !b.realms[p.realm]) {
      return false;
    }
    const elsewhere = function (x) {
      return Object.keys(x.jobRealms[p.job] || {}).some(function (r) {
        return r !== p.realm;
      });
    };
    return elsewhere(a) && elsewhere(b);
  };
  if (!onlyOne.length || !onlyOne.every(explained)) {
    log.debug("Leaving settleRealmWalk(). " +
              (onlyOne.length ? "A real difference." : "No difference."));
    return { agree: !onlyOne.length, setAside: [], ids: ids,
             pageIds: pageIds };
  }
  const drop = {};
  onlyOne.forEach(function (row) {
    drop[row] = true;
  });
  log.debug("Leaving settleRealmWalk(). Set aside " + onlyOne.length + ".");
  return { agree: true, setAside: onlyOne,
           ids: ids.filter(function (row) {
             return !drop[row];
           }),
           pageIds: pageIds.filter(function (row) {
             return !drop[row];
           }) };
}

// Polls `fn` until it answers something truthy, at the service's own tick,
// for at most `limitMs`. The condition, not the clock, ends the wait.
async function until(what, fn, limitMs) {
  log.debug("Entering until(). " + what);
  const deadline = Date.now() + (limitMs || 90000);
  for (;;) {
    const got = await fn();
    if (got) {
      log.debug("Leaving until(). Met.");
      return got;
    }
    if (Date.now() > deadline) {
      log.debug("Leaving until(). Timed out.");
      assert.fail("timed out waiting for " + what);
    }
    await new Promise(function (resolve) { setTimeout(resolve, 500); });
  }
}

function jobOf(json, id, realm) {
  log.debug("Entering jobOf().");
  log.debug("Leaving jobOf().");
  return (json.jobs || []).filter(function (j) {
    return j.id === id && (!realm || j.realm === realm);
  })[0] || null;
}

// A console form post: since the cutover (#446) the operation the form at
// `path` is, sent as the console sends it (`console_signin.js`'s `act()`).
async function consolePost(client, path, form) {
  log.debug("Entering consolePost(). " + path);
  const reply = await client.act(path, form);
  log.debug("Leaving consolePost().");
  return reply;
}

// ---------------------------------------------------------------------------
async function thePageAndTheApiAgree(consoleClient) {
  log.debug("Entering thePageAndTheApiAgree().");
  log.info("=== 1. the page and the API list the same jobs ===");
  // THE TWO READINGS ARE TAKEN AGAIN UNTIL THEY AGREE (2026-09-27), at most
  // five times. Under the parallel scheduler other lanes create realms all
  // the time, a realm brings jobs of its own, and a paged walk made while
  // rows are inserted can repeat a row at a page boundary — so the API's
  // list and the page's, read a moment apart, differ for a reason that is
  // not this page. On a list that is not moving they are the same, which is
  // the claim; the rows are de-duplicated and the pair is read again.
  const unique = function (list) {
    log.debug("Entering unique().");
    const seen = {};
    const out = list.filter(function (x) {
      if (seen[x]) {
        return false;
      }
      seen[x] = true;
      return true;
    }).sort();
    log.debug("Leaving unique().");
    return out;
  };
  let json = null;
  let pageJson = null;
  let html = null;
  let ids = [];
  let pageIds = [];
  // How far apart the two reads the nextRunAt check compares were made, for
  // that check's allowance (below).
  let readGapMs = 0;
  let readEndedMs = 0;
  // The `id@realm` rows set aside as a realm created mid-walk (below).
  let walkSetAside = [];
  for (let attempt = 1; attempt <= 5; attempt++) {
    const readStarted = Date.now();
    json = await report();
    pageJson = await consoleClient.get("/admin/scheduler?format=json&per=200");
    // EVERY PAGE, as report() reads the API's (2026-09-23): a comparison of
    // all the API's jobs with one page of the console's would fail on a
    // service with more than 200 job rows, about pages drawing exactly what
    // they should.
    const pagesOf = Number(((pageJson.body || {}).jobsPaging || {}).pages) ||
                    1;
    for (let page = 2; page <= pagesOf; page++) {
      const more = await consoleClient.get("/admin/scheduler?format=json" +
                                    "&per=200&jobsPage=" + page);
      pageJson.body.jobs = pageJson.body.jobs.concat((more.body || {}).jobs ||
                                                     []);
    }
    // THE READS END WITH THE PAGE'S LAST JSON PAGE, NOT ITS FIRST (run 29,
    // memory, 2026-11-14). The nextRunAt check compares every job of both
    // sides, and a job on page two or later of the console's JSON was read
    // by that later request. The stamp was taken after page one, so
    // process.memory-report (5 min, a per-process job whose nextRunAt is
    // the next slot boundary after the instant asked, `slotAt()`) read
    // 21:25:00 on the API, before the boundary, and 21:30:00 on a later
    // page of the console's JSON, fetched after it — while readEndedMs said
    // 21:24:56.6, so `earlier <= readEndedMs` was false and a correct pair
    // of answers failed. The service was right both times; the window was
    // short. The HTML pages below are not compared by that check, so they
    // stay outside it.
    readEndedMs = Date.now();
    readGapMs = readEndedMs - readStarted;
    // **`per=200` HERE TOO, AND IT IS THE POINT RATHER THAN A CONVENIENCE**
    // (2026-09-22). The jobs table is PAGED now — `admin-ui/CLAUDE.md`, *every
    // list that can grow without a bound is paged*; a REALM job has a row per
    // realm, so a service with fifty realms has fifty rows of each. The check
    // below asks for a row per job the API lists, so it has to ask for a page
    // big enough to hold them: without this it failed on `signing.rotate`,
    // which sorts onto the second page, about a page that was drawing exactly
    // what it should. The JSON fetch above already asks the same way.
    // THE DRAWN PAGE IS A THIRD READ, AND IT JOINS THE AGREEMENT (run #551,
    // memory, 2026-11-19). It is not the page JSON above drawn: the console
    // client asks the operation again for each page and draws that answer.
    // In run #551 the API and the page's JSON agreed, and then
    // `svcd-mwo2zegimq15i` was removed (21:47:30.223) while this walk was
    // under way — every row behind it moved up by that realm's rows, so the
    // ones at the head of the next page landed on a page already read, and
    // `report.retention.here@<realm>` "had no row" on a page that drew
    // exactly what it was answered. So the rows the drawn pages were drawn
    // FROM are compared with the API's like the JSON's, and read again on
    // the same terms; the check below still asks for a row per job.
    html = await consoleClient.get("/admin/scheduler?per=200");
    let htmlJobs = (html.body || {}).jobs || [];
    const htmlPagesOf = Number(((html.body || {}).jobsPaging || {}).pages) ||
                        1;
    for (let page = 2; page <= htmlPagesOf; page++) {
      const more = await consoleClient.get(
        "/admin/scheduler?per=200&jobsPage=" + page);
      html.text += more.text;
      htmlJobs = htmlJobs.concat((more.body || {}).jobs || []);
    }
    ids = json.jobs.map(function (j) { return j.id + "@" + j.realm; })
      .sort();
    ids = unique(ids);
    pageIds = unique((pageJson.body.jobs || []).map(function (j) {
      return j.id + "@" + j.realm;
    }));
    const htmlIds = unique(htmlJobs.map(function (j) {
      return j.id + "@" + j.realm;
    }));
    if (JSON.stringify(ids) === JSON.stringify(pageIds) &&
        JSON.stringify(ids) === JSON.stringify(htmlIds)) {
      break;
    }
    // A REALM CREATED DURING THE WALK LOSES THE ROWS THAT LAND BEHIND IT
    // (2026-09-28, CI run 36380417724, cluster). Each read walks the job
    // table a page at a time while other lanes create realms, and a row
    // inserted into a page a walk has already read is seen by that walk
    // never — while the same realm's other rows, landing ahead of the cursor,
    // are. So one side can lack `signing.retire@<realm>` while holding that
    // realm's other jobs, and with realms made all the time in cluster mode
    // five readings need not find a quiet moment. Such a row is set aside
    // ONLY where its realm is on both sides and its job is listed for some
    // other realm on both sides: a job a process never registered is missing
    // for every realm or is a service-wide row, and still fails below. The
    // drawn pages' walk is held to the same rule, against the API's.
    const settled = settleRealmWalk(ids, pageIds);
    const settledDrawn = settleRealmWalk(ids, htmlIds);
    if (settled.agree && settledDrawn.agree) {
      const aside = unique(settled.setAside.concat(settledDrawn.setAside));
      const kept = function (row) {
        log.debug("Entering kept().");
        log.debug("Leaving kept().");
        return aside.indexOf(row) < 0;
      };
      log.info("the API and the page agree but for " + aside.length +
               " row(s) of realms created during the walk, set aside: " +
               aside.join(", "));
      walkSetAside = aside;
      ids = ids.filter(kept);
      pageIds = pageIds.filter(kept);
      break;
    }
    // Which read moved is named, so a log shows whether it was the JSON or
    // the drawn pages' walk that a reread was for.
    log.info("the API and the page were read while the job list moved " +
             "(attempt " + attempt + "; " +
             (settled.agree ? "" : "the page's JSON differs") +
             (settled.agree || settledDrawn.agree ? "" : ", ") +
             (settledDrawn.agree ? "" : "the drawn pages differ") +
             "); reading both again");
    await new Promise(function (resolve) { setTimeout(resolve, 2000); });
  }
  check("the API lists the two jobs P1 moved and the scheduler's own",
        function () {
          ["authn.session-expiry", "pki.crl-directory-refresh",
           "scheduler.history"].forEach(function (id) {
            assert.ok(jobOf(json, id), id + " is not in " + ids.join(", "));
          });
        });
  check("the page's JSON lists exactly the same jobs", function () {
    assert.strictEqual(pageJson.status, HttpStatus.OK, "it answered " + pageJson
      .status);
    assert.deepStrictEqual(pageIds, ids);
  });
  check("and every job is a row of the drawn page, by id", function () {
    assert.strictEqual(html.status, HttpStatus.OK, "it answered " + html
      .status);
    json.jobs.filter(function (j) {
      return walkSetAside.indexOf(j.id + "@" + j.realm) < 0;
    }).forEach(function (j) {
      assert.ok(html.text.indexOf('id="job-' + j.id + "-" + j.realm + '"') >= 0,
                j.id + " has no row on /admin/scheduler");
    });
  });
  check("each job's nextRunAt is the same on both, to the second",
        function () {
          json.jobs.forEach(function (j) {
            const other = jobOf(pageJson.body, j.id, j.realm);
            // A DUE RUN BETWEEN THE TWO READS (2026-11-16): a job with no
            // next run once it has run — persistence.granting-key-backfill
            // (#1311) — read due on the API (02:28:00, read at 02:28:22 in
            // a GitHub cluster run) and finished by the page's read, which
            // said null. A time already past on one read and null on the
            // other is that run, not a disagreement.
            const due = function (at) {
              log.debug("Entering due().");
              log.debug("Leaving due().");
              return at !== null && Date.parse(at) <= Date.now();
            };
            if ((j.nextRunAt === null && due(other.nextRunAt)) ||
                (other.nextRunAt === null && due(j.nextRunAt))) {
              return;
            }
            if (j.nextRunAt === null || other.nextRunAt === null) {
              assert.strictEqual(j.nextRunAt, other.nextRunAt, j.id);
              return;
            }
            const delta = Math.abs(Date.parse(j.nextRunAt) -
                                   Date.parse(other.nextRunAt));
            // WHOLE SLOTS APART IS AGREEMENT (2026-09-27): the two reads
            // are made one after the other, and for a job whose interval is
            // a few seconds (persistence.change-log-pull, 5 s) slot
            // boundaries can fall between them — the cluster run in CI saw
            // 5 s exactly, and the single-node run 10 s, with the API's
            // paged read taking more than five. Both then name the right
            // next run for the instant they were asked, so the difference
            // may be any whole number of slots that fits in the time the
            // reads took; a disagreement is anything else.
            const every = Number(j.schedule && j.schedule.everyMs) || 0;
            const slots = every > 0 ? Math.round(delta / every) : 0;
            const wholeSlots = every > 0 && every <= 60000 && slots >= 1 &&
              Math.abs(delta - slots * every) < 1000 &&
              delta <= readGapMs + every;
            // A SLOT DUE BETWEEN THE READS (2026-09-28): a job whose slot
            // had come due but not yet run answers that slot as its next
            // run, and the other read, made after it ran, answers the one
            // after. So one whole interval apart, the earlier of the two
            // already past when the reads ended, is agreement at any
            // interval (a 5-minute job met it at 17:50:00 in memory mode).
            // AND SEVERAL WHOLE INTERVALS (2026-10-13): a job already
            // overdue by more than one interval when the first read was made
            // — a per-realm job the leader had not reached yet, with the
            // hundreds of throwaway realms single-node holds by then — runs
            // its overdue slot between the reads, and the scheduler then
            // skips the slots it missed, so the second read names the next
            // future slot: two intervals apart (oauth2.device-code-sweep,
            // 23:55 and 00:05, single-node on b6568346). Lateness itself is
            // the page's overdue mark, not this check's business.
            const earlier = Math.min(Date.parse(j.nextRunAt),
                                     Date.parse(other.nextRunAt));
            const intervals = every > 0 ? Math.round(delta / every) : 0;
            const ranBetween = every > 0 && intervals >= 1 &&
              Math.abs(delta - intervals * every) < 1000 &&
              earlier <= readEndedMs;
            assert.ok(delta < 1000 || wholeSlots || ranBetween,
                      j.id + ": " + j.nextRunAt + " and " +
                      other.nextRunAt + " (the reads took " + readGapMs +
                      " ms)");
          });
        });
  log.debug("Leaving thePageAndTheApiAgree().");
}

async function aLeaderTicks() {
  log.debug("Entering aLeaderTicks().");
  log.info("=== 2. a leader is named and ticks ===");
  const json = await until("a live leader", async function () {
    const r = await report();
    return r.leader && r.leader.known && r.leader.live ? r : null;
  });
  check("the scheduler has a live leader: " + json.leader.nodeName +
        " pid " + json.leader.pid, function () {
    assert.ok(json.leader.pid, JSON.stringify(json.leader));
  });
  check("the session-expiry job has run on its own schedule", function () {
    const job = jobOf(json, "authn.session-expiry");
    assert.ok(job.state === "off" || job.lastRun || job.running,
              JSON.stringify(job));
  });
  log.debug("Leaving aLeaderTicks().");
  return json;
}

async function runNow(consoleClient) {
  log.debug("Entering runNow().");
  log.info("=== 3. Run now, through the API and the console ===");
  const before = await report();
  const target = ["pki.crl-directory-refresh", "scheduler.history"]
    .filter(function (id) {
      const j = jobOf(before, id);
      return j && j.state === "enabled" && j.manual;
    })[0];
  assert.ok(target, "precondition: neither the CRL refresh nor the history " +
            "job can be run now: " + JSON.stringify(before.jobs));
  const queued = await api("POST", "/admin-api/scheduler/run", { job: target });
  check("POST /admin-api/scheduler/run queues a run of " + target + " (202)",
        function () {
          assert.strictEqual(queued.status, HttpStatus.ACCEPTED, queued.text
            .slice(0, 300));
          assert.ok(queued.body.runId, queued.text.slice(0, 300));
        });
  const done = await until("the queued run to finish", async function () {
    const r = await api("GET", "/admin-api/scheduler?run=" +
                        encodeURIComponent(queued.body.runId));
    const d = r.body && r.body.detail;
    return d && (d.state === "succeeded" || d.state === "failed") ? d : null;
  });
  check("the leader runs it: succeeded, manual, on a named node",
        function () {
          assert.strictEqual(done.state, "succeeded", JSON.stringify(done));
          assert.strictEqual(done.trigger, "manual");
          assert.ok(done.nodeName || done.host, JSON.stringify(done));
        });
  const unconfirmed = await api("POST", "/admin-api/scheduler/run", {
    job: "signing.rotate-now", params: { emergency: true } });
  check("Run now of an emergency key rotation without its confirmation is " +
        "refused, and queues nothing (#3174)", function () {
    assert.strictEqual(unconfirmed.status, HttpStatus.BAD_REQUEST,
                       unconfirmed.text.slice(0, 300));
    assert.ok(!unconfirmed.body.runId, unconfirmed.text.slice(0, 300));
    assert.ok(/compromised/.test(unconfirmed.text),
              unconfirmed.text.slice(0, 300));
  });
  const viaConsole = await consolePost(consoleClient, "/admin/scheduler",
                                       { action: "run", job: target });
  // The form is the operation since the cutover (#446): 202, with the run.
  const consoleRunId = String((viaConsole.json || {}).runId || "");
  check("the console's Run now form queues one too, and answers its run",
        function () {
          assert.strictEqual(viaConsole.status, HttpStatus.ACCEPTED,
                             viaConsole.text.slice(0, 300));
          assert.ok(consoleRunId, viaConsole.text.slice(0, 300));
        });
  await until("the console's run to finish", async function () {
    const r = await api("GET", "/admin-api/scheduler?run=" +
                        encodeURIComponent(consoleRunId));
    const d = r.body && r.body.detail;
    return d && d.state === "succeeded" ? d : null;
  });
  const unknown = await api("POST", "/admin-api/scheduler/run",
                            { job: "no.such-job" });
  check("an unknown job is refused 404", function () {
    assert.strictEqual(unknown.status, HttpStatus.NOT_FOUND, unknown.text
      .slice(0, 300));
  });
  log.debug("Leaving runNow().");
}

async function adminReadRunsNothing() {
  log.debug("Entering adminReadRunsNothing().");
  log.info("=== 4. Admin Read runs nothing ===");
  const reader = "sched-read-" + STAMP;
  const consoleClient = await signin.signInToTheConsole(base, reader, log,
                                                        { grant: "read" });
  const page = await consoleClient.get("/admin/scheduler");
  check("an Admin Read session reads the page", function () {
    assert.strictEqual(page.status, HttpStatus.OK, "it answered " + page
      .status);
  });
  check("and is drawn no Run now button", function () {
    assert.ok(page.text.indexOf(">Run now</button>") < 0,
              "a Run now button is drawn for Admin Read");
  });
  const refused = await consolePost(consoleClient, "/admin/scheduler",
                                    { action: "run",
                                      job: "scheduler.history" });
  check("and its form post is refused", function () {
    assert.strictEqual(refused.status, HttpStatus.FORBIDDEN, "it answered " +
                       refused.status +
                       " " + refused.text.slice(0, 200));
  });
  log.debug("Leaving adminReadRunsNothing().");
}

async function aRealmTokenIsConfined() {
  log.debug("Entering aRealmTokenIsConfined().");
  log.info("=== 5. a realm's own token is confined ===");
  const made = await api("POST", "/admin-api/realms/create",
                         { id: REALM, domain: REALM + ".example.net",
                           name: "Scheduler test " + STAMP });
  assert.ok(made.status === HttpStatus.OK, "precondition: creating " + REALM +
            " answered " + made.status + " " + made.text.slice(0, 300));
  const R = "/realm/" + REALM;
  const regenerated = await api("POST", R +
    "/admin-api/applications/regenerate-secret",
    { application: "sts-api-client" });
  const secret = regenerated.body && regenerated.body.clientSecret;
  assert.ok(secret, "precondition: regenerating the realm's " +
    "sts-api-client secret answered " + regenerated.status);
  const minted = await call("POST", base + R + "/oauth2/token", {
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: "Basic " +
                 Buffer.from("sts-api-client:" + secret)
                   .toString("base64") },
    body: new URLSearchParams({ grant_type: "client_credentials",
                                scope: "admin:read admin:write",
                                resource: base + R + "/admin-api" })
      .toString()
  });
  const token = minted.body && minted.body.access_token;
  assert.ok(token, "precondition: the realm's token endpoint answered " +
            minted.status + " " + minted.text.slice(0, 200));
  const view = await apiAs(token, "GET", R + "/admin-api/scheduler");
  check("the realm's token reads the scheduler, confined to its realm",
        function () {
          assert.strictEqual(view.status, HttpStatus.OK, view.text.slice(0,
            300));
          assert.strictEqual(view.body.confinedToRealm, REALM);
        });
  check("and sees the service jobs read-only", function () {
    const job = jobOf(view.body, "authn.session-expiry");
    assert.ok(job && job.readOnly, JSON.stringify(job));
  });
  const refused = await apiAs(token, "POST", R + "/admin-api/scheduler/run",
                              { job: "authn.session-expiry" });
  check("Run now on a service job is refused 403", function () {
    assert.strictEqual(refused.status, HttpStatus.FORBIDDEN, refused.text
      .slice(0, 300));
  });
  const stepDown = await apiAs(token, "POST",
                               R + "/admin-api/scheduler/step-down", {});
  check("and so is a step-down", function () {
    assert.strictEqual(stepDown.status, HttpStatus.FORBIDDEN, stepDown.text
      .slice(0, 300));
  });
  log.debug("Leaving aRealmTokenIsConfined().");
}

async function theClusterAgrees() {
  log.debug("Entering theClusterAgrees().");
  if (EXPECTED_NODES < 2) {
    log.info("=== 6. one node: a step-down has nobody to hand to ===");
    const refused = await api("POST", "/admin-api/scheduler/step-down", {});
    check("a step-down is refused, STS-SCHED-0010's answer", function () {
      assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST, refused.text
        .slice(0, 300));
      assert.ok(/not clustered/.test(refused.text), refused.text);
    });
    log.debug("Leaving theClusterAgrees(). One node.");
    return;
  }
  // EVERY node, not two (#311): the AWS environments run three, and
  // STS_TEST_CLUSTER_NODES says how many; the local cluster mode sets 2.
  log.info("=== 6. " + EXPECTED_NODES + " nodes agree, and hand over ===");
  const seen = {};
  const answers = [];
  for (let i = 0; i < 8 * EXPECTED_NODES; i++) {
    const r = await report();
    r.answeredNodes.forEach(function (node) {
      if (node) {
        seen[node] = true;
      }
    });
    answers.push(r);
  }
  const readsEndedMs = Date.now();
  check("every node answered through the balancer", function () {
    assert.strictEqual(Object.keys(seen).length, EXPECTED_NODES,
                       JSON.stringify(Object.keys(seen)));
  });
  check("and every answer names the same leader", function () {
    const leaders = answers.map(function (r) { return r.leader.node; })
      .filter(function (v, i, a) { return a.indexOf(v) === i; });
    assert.strictEqual(leaders.length, 1, JSON.stringify(leaders));
  });
  check("and the same next run of the history job, to the second",
        function () {
          const job = jobOf(answers[0], "scheduler.history");
          const every = Number(job.schedule && job.schedule.everyMs) || 0;
          const times = answers.map(function (r) {
            return Date.parse(jobOf(r, "scheduler.history").nextRunAt);
          });
          const low = Math.min.apply(null, times);
          const spread = Math.max.apply(null, times) - low;
          // A SLOT DUE DURING THE READS (2026-10-13): sixteen reports took
          // about 70 s on two nodes, the 01:50 slot ran between them, and
          // the last answered 02:00 — one interval on, the earlier already
          // past when the reads ended. That is the nodes agreeing about the
          // instant each was asked, as thePageAndTheApiAgree() allows.
          const ranBetween = every > 0 && Math.abs(spread - every) < 1000 &&
            low <= readsEndedMs;
          assert.ok(spread < 1000 || ranBetween, JSON.stringify(times));
        });
  const was = answers[0].leader.node;
  const asked = await api("POST", "/admin-api/scheduler/step-down", {});
  check("a step-down is accepted (202)", function () {
    assert.strictEqual(asked.status, HttpStatus.ACCEPTED, asked.text.slice(0,
      300));
  });
  const after = await until("another node to lead", async function () {
    const r = await report();
    return r.leader.known && r.leader.node !== was && r.leader.live ? r : null;
  });
  check("the other node leads: " + after.leader.nodeName, function () {
    assert.notStrictEqual(after.leader.node, was);
  });
  const runs = await api("GET", "/admin-api/scheduler?job=" +
                         "authn.session-expiry&outcome=succeeded&per=500");
  check("every slot of the session-expiry job is one succeeded run",
        function () {
          // ZERO RUNS IS A FAILURE (2026-11-14). Counting doubles among no
          // runs finds none, so this check passed on an empty answer and
          // asserted nothing about #883 until #1764 made a job-filtered
          // report read that job's own slots. The job runs every few
          // minutes and the stack has been up longer than one, so an
          // empty list means the report is not reading them.
          assert.strictEqual(runs.status, HttpStatus.OK, runs.text.slice(0,
            300));
          const list = (runs.body && runs.body.runs) || [];
          assert.ok(list.length > 0,
                    "no succeeded run of authn.session-expiry was " +
                    "reported, so no slot could be checked for a double " +
                    "run: " + runs.text.slice(0, 300));
          const bySlot = {};
          list.forEach(function (r) {
            bySlot[r.dueAt] = (bySlot[r.dueAt] || 0) + 1;
          });
          const doubles = Object.keys(bySlot).filter(function (k) {
            return bySlot[k] > 1;
          });
          assert.strictEqual(doubles.length, 0, JSON.stringify(doubles));
        });
  log.debug("Leaving theClusterAgrees().");
}

async function aRemovedRealmsJobsGo() {
  log.debug("Entering aRemovedRealmsJobsGo().");
  log.info("=== 7. a removed realm's jobs go with it (#338) ===");
  const gone = "sched-gone-" + STAMP;
  const made = await api("POST", "/admin-api/realms/create",
                         { id: gone, domain: gone + ".example.net",
                           name: "Scheduler removal test " + STAMP });
  assert.ok(made.status === HttpStatus.OK, "precondition: creating " + gone +
            " answered " + made.status + " " + made.text.slice(0, 300));
  await until("every node to list the new realm's jobs", async function () {
    for (let i = 0; i < 4 * EXPECTED_NODES; i++) {
      const r = await report();
      if (!jobOf(r, "signing.rotate", gone)) {
        return null;
      }
    }
    return true;
  });
  check("the new realm's realm jobs are listed on every node", function () {
    assert.ok(true);
  });
  const removed = await api("POST", "/admin-api/realms/remove", { id: gone });
  check("the realm is removed (200)", function () {
    assert.strictEqual(removed.status, HttpStatus.OK, removed.text.slice(0,
      300));
  });
  await until("no node to list a job in the removed realm", async function () {
    for (let i = 0; i < 4 * EXPECTED_NODES; i++) {
      const r = await report();
      const left = (r.jobs || []).filter(function (j) {
        return j.realm === gone;
      });
      if (left.length) {
        return null;
      }
    }
    return true;
  });
  check("no answer lists a job in the removed realm", function () {
    assert.ok(true);
  });
  // The realm is the call's own: the operation takes no `realm` (#1476).
  const runs = await api("GET", "/admin-api/scheduler?per=500");
  check("nor a run in it", function () {
    const inGone = ((runs.body && runs.body.runs) || []).filter(function (r) {
      return r.realm === gone;
    });
    assert.strictEqual(inGone.length, 0, JSON.stringify(inGone.slice(0, 3)));
  });
  const queued = await api("POST", "/admin-api/scheduler/run",
                           { job: "signing.rotate-now", realm: gone });
  check("and a Run now in it is refused", function () {
    assert.strictEqual(queued.status, HttpStatus.BAD_REQUEST, queued.text
      .slice(0, 300));
  });
  const history = jobOf(await report(), "scheduler.history");
  check("the history job is a cluster job every ten minutes", function () {
    assert.ok(history && history.kind === "cluster" &&
              history.schedule.everyMs === 600000, JSON.stringify(history));
  });
  log.debug("Leaving aRemovedRealmsJobsGo().");
}

async function aPartOfTheReport() {
  log.debug("Entering aPartOfTheReport().");
  log.info("=== 8. a page, a filter, one run; and one run asked by many ===");
  const HISTORY = "scheduler.history";
  const page = await api("GET", "/admin-api/scheduler?per=3");
  check("a page of three holds three jobs, and says how many there are",
        function () {
          assert.strictEqual(page.status, HttpStatus.OK, page.text.slice(0,
            300));
          assert.strictEqual(page.body.jobs.length, 3, page.text.slice(0,
            300));
          assert.ok(page.body.runs.length <= 3, "it holds " +
                    page.body.runs.length + " runs");
          const paging = page.body.jobsPaging;
          assert.ok(paging.total > 3, JSON.stringify(paging));
          assert.strictEqual(paging.pages, Math.ceil(paging.total / 3),
                             JSON.stringify(paging));
        });
  const next = await api("GET",
                         "/admin-api/scheduler?per=3&jobsPage=2");
  check("and the next page holds others", function () {
    const first = page.body.jobs.map(function (j) {
      return j.id + "@" + j.realm;
    });
    assert.ok(next.body.jobs.length > 0, next.text.slice(0, 300));
    next.body.jobs.forEach(function (j) {
      assert.ok(first.indexOf(j.id + "@" + j.realm) < 0,
                j.id + "@" + j.realm + " is on both pages");
    });
  });
  // ASKED BY MANY AT ONCE. A run that is queued is the one everybody else
  // who asks is given; the leader may start it between two of the requests,
  // and whoever asks after that is given the next. How many runs that makes
  // is a question of how fast the service answers, so it is not asked; that
  // no run was queued while another was still waiting is.
  const asked = [];
  for (let i = 0; i < 12; i++) {
    asked.push(api("POST", "/admin-api/scheduler/run", { job: HISTORY }));
  }
  const answers = await Promise.all(asked);
  const made = [];
  check("twelve who ask at once are each given a run, one of them its first",
        function () {
          answers.forEach(function (r) {
            assert.strictEqual(r.status, HttpStatus.ACCEPTED, r.text.slice(0,
              300));
            if (made.indexOf(r.body.runId) < 0) {
              made.push(r.body.runId);
            }
          });
          const joined = answers.filter(function (r) {
            return r.body.alreadyQueued === true;
          }).length;
          assert.strictEqual(made.length + joined, answers.length,
                             made.length + " run(s), " + joined +
                             " who were told of one already queued");
        });
  const details = [];
  for (let i = 0; i < made.length; i++) {
    await until("the run " + made[i] + " to succeed", async function () {
      const r = await api("GET", "/admin-api/scheduler?run=" +
                          encodeURIComponent(made[i]));
      if (r.body && r.body.found && r.body.detail.state === "succeeded") {
        details.push(r.body.detail);
        return true;
      }
      return false;
    });
  }
  check("and no run was queued while another was still waiting", function () {
    const inOrder = details.map(function (d) {
      return { id: d.runId, queued: new Date(d.queuedAt).getTime(),
               started: new Date(d.startedAt).getTime() };
    }).sort(function (a, b) {
      return a.queued - b.queued;
    });
    inOrder.forEach(function (one, i) {
      assert.ok(one.queued > 0 && one.started >= one.queued,
                JSON.stringify(one));
      assert.ok(i === 0 || inOrder[i - 1].started <= one.queued,
                JSON.stringify([inOrder[i - 1], one]));
    });
  });
  const runId = made[0];
  const ofOne = await api("GET", "/admin-api/scheduler?job=" + HISTORY +
                          "&outcome=succeeded&per=200");
  check("the runs of one job that succeeded are those alone, this one " +
        "among them", function () {
    const runs = ofOne.body.runs;
    assert.ok(runs.some(function (r) {
      return r.runId === runId;
    }), "the run is not among " + runs.length);
    runs.forEach(function (r) {
      assert.strictEqual(r.jobId, HISTORY, JSON.stringify(r));
      assert.strictEqual(r.state, "succeeded", JSON.stringify(r));
    });
    assert.deepStrictEqual(ofOne.body.filters,
                           { job: HISTORY, outcome: "succeeded" });
  });
  const none = await api("GET", "/admin-api/scheduler?run=no-such-run");
  check("a run nobody made is not found, with 200", function () {
    assert.strictEqual(none.status, HttpStatus.OK, none.text.slice(0, 300));
    assert.strictEqual(none.body.found, false, none.text.slice(0, 300));
    assert.strictEqual(none.body.detail, null, none.text.slice(0, 300));
  });
  log.debug("Leaving aPartOfTheReport().");
}

async function main() {
  log.debug("Entering main().");
  const admin = "sched-admin-" + STAMP;
  const consoleClient = await signin.signInToTheConsole(base, admin, log,
                                                        { grant: "write" });
  await aLeaderTicks();
  await thePageAndTheApiAgree(consoleClient);
  await runNow(consoleClient);
  await adminReadRunsNothing();
  await aRealmTokenIsConfined();
  await theClusterAgrees();
  await aRemovedRealmsJobsGo();
  await aPartOfTheReport();
  log.info("sts_scheduler: " + checks + " check(s) passed.");
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error("sts_scheduler FAILED: " + ((e && e.stack) || e));
  process.exit(1);
});
