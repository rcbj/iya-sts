// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// ===========================================================================
// MANIFEST.js — protocol jobs and their execution settings.
//
// The tests and helpers in tests/protocol/ are maintained by iya-sts. Some
// began as MIT-licensed copies of id-proto-debugger code; that history and
// license are retained in REUSE.toml, but there is no source-of-truth checkout,
// byte comparison or sync operation. The two repositories may change
// independently. Port a protocol-compatibility change back only when a
// concrete parent test or wire-compatibility need calls for it.
//
// This manifest exists because run-report.js needs an explicit job list and a
// job/helper split. The split is intentional: inferring jobs from URL options
// misclassified both helpers and jobs, which silently left some protocol jobs
// unscheduled. Support-module lists below document the helpers used here; they
// do not define which repository owns or may edit them.
// ===========================================================================

// ---------------------------------------------------------------------------
// THE JOBS. Each is spawned as its own process by `tools/run-report.js`, with
// this directory as its cwd — which is what makes `CONFIG_FILE=./env/local.js`
// resolve, and what makes each job's `require('./random_username.js')` find the
// copy beside it rather than one over there.
//
// `browser: true` means the job drives Chrome through selenium-webdriver. There
// are THREE that are coverage of this working tree's own pages, which is why
// `--no-browser` names them when it leaves them out — and, since #571, the
// five OpenID conformance drivers whose plans sign somebody in, which play
// the suite's person in Chrome (`conformance_browser.js`) because the
// suite's own browser cannot run the scripted sign-in screen. Those stay in
// their conformance lanes: one Chrome each, one page at a time.
// `sts_admin_console.js` walks every page; `sts_xacml_editor.js` drives ONE
// page in depth — the guided policy editor, whose forty forms per render, whose
// menus and whose nested-form hazard are markup rather than behaviour, and are
// therefore invisible to the in-process suite that already holds its grammar.
// They are not redundant: the first would notice the editor page failing to
// draw, and nothing but the second notices it drawing a menu against the wrong
// row's path. The third, `sts_portal_device_webauthn.js` (#258), is the
// portal's: the one scripted step on `/portal/devices`, run by Chrome against
// a virtual authenticator, which no HTTP job can make. And
// `sts_eudi_wallet_portal.js` (#668) hands the portal's offers and sign-in
// requests to a real wallet's web UI in the same Chrome — the eudi-dev
// wallet, a child of the job — which no wallet written here can stand in
// for. Its native counterpart, `sts_oid4vc_wallet.js` (#694), needs no
// browser: rcbj/oid4vc-wallet answers from its command line, and the job
// follows what it prints in a cookie jar.
//
// ---------------------------------------------------------------------------
// `docker: true` MEANS THE JOB NEEDS A REMOTE PEP CONTAINER, AND IT IS A
// FALLBACK FLAG RATHER THAN A REQUIREMENT. There is ONE such job,
// `sts_xacml_remote_pep.js`, and the ordinary way it gets its container is that
// the LAUNCHER brought one up:
//
//   * `./local-run-tests.sh` added `--profile xacml` to the project it already
//     started the service in and published the PEP on a free host port, until
//     it was removed on 2026-09-16;
//   * `./run-tests.sh` declares an `xacml-pep` service in
//     `docker-compose-run-tests.yml`, on the bridge the tests container shares
//     with the service.
//
// Each exports (or exported) `XACML_PEP_URL`, `XACML_PEP_NAME` and
// `XACML_PEP_REALM`, and the job drives that container over HTTP and shells
// out to nothing. **THAT IS WHY THE LAUNCHER OWNS IT**: the containerized
// runner is a container with no docker in it, deliberately, so a job that
// started its own could never run in the stack that gates this repository.
//
// The flag matters only when NEITHER launcher is involved — a bare
// `node tests/tools/run-report.js`, or a coverage run, both of which drive a
// service that is a plain process with no compose network to join. There the
// job builds the image and starts a container itself, which needs a daemon; and
// where there is none, `tools/run-report.js` reports the job SKIPPED with the
// reason — amber in the report, `<skipped>` in the JUnit, a line in the summary
// — instead of failing it or, worse, going green.
//
// **THAT SKIP IS A DELIBERATE EXCLUSION AND NOT A CAPABILITY TEST DODGED**,
// which is the distinction `tests/CLAUDE.md` draws between a skip and a
// failure, and it is now a narrow one: it is reachable only by driving a
// service nobody's launcher started, on a machine with no docker.
// ---------------------------------------------------------------------------
//
// Every job listed below is maintained in this repository. Many exercise this
// service's own console and API; others drive protocol behavior over HTTP or
// use separate client implementations as interoperability checks. A job stays
// here because this is the code it tests, not because another checkout owns or
// schedules it. Changes to wire behavior are ported to id-proto-debugger only
// when a specific compatibility need is recorded and reviewed.
// ---------------------------------------------------------------------------
// WHICH JOBS RUN AT THE SAME TIME (2026-09-26). `tools/run-report.js` runs
// the protocol jobs in LANES: every job is in lane `main` unless it names
// another, the lanes run side by side, and a lane runs its jobs one at a
// time in this file's order. Two keys decide it:
//
//   lane: '<name>'     the lane this job runs in. `bulk` holds the three
//                      directory bulk loads — half the protocol half's time,
//                      in their own realm-less names, touching nothing the
//                      other jobs read — so they run beside everything else.
//                      They stay one lane among themselves because each
//                      raises `ldap.maxEntries` to what it is about to add,
//                      and two raising at once can lower each other's.
//                      In the cluster mode the lane runs LAST instead, after
//                      every other protocol job (STS_TEST_BULK_LAST,
//                      tools/modes.sh, 2026-09-27): two nodes on one store
//                      could not carry both loads within the sign-ins' bounds.
//                      SINCE 2026-11-18 IT IS ALSO THE HEAVY LANE: a job that
//                      loads the RUNNER rather than the service (it starts
//                      service processes of its own) runs there too, so it
//                      and the bulk loads are staggered — one at a time —
//                      and never beside each other; see
//                      sts_persistence_postgres.js's entry for the evidence
//                      and why that is a lane and not `exclusive`.
//                      `conformance`, `conformance-fapi` and
//                      `conformance-b` hold the OpenID conformance plans
//                      (about two and a quarter hours one after another, the
//                      memory mode's long pole): each plan is a throwaway
//                      realm of its own against the suite's server, with its
//                      callback listener on an ephemeral port. The OpenID
//                      Connect job (42 min serially, and it runs its plans
//                      CONFORMANCE_PLAN_CONCURRENCY at a time) and the FAPI
//                      job (33 min) each have a lane alone; the other four
//                      (19 min together) share `conformance-b`. Those times
//                      are from before 2026-10-23, when every plan of the
//                      OpenID Connect, Federation, OpenID4VCI and OpenID4VP
//                      jobs gained a classical twin: about twice as long.
//   exclusive: true    nothing else in the protocol half runs while this job
//                      does: every lane drains first, and none starts again
//                      until it ends. For a job that changes what EVERY other
//                      job depends on — `revoke-all` (which revokes each
//                      job's own /admin-api token) and `build-root` (which
//                      replaces the listener certificate a job's truststore
//                      was pinned to when it started) — and
//                      `sts_realm_count_limit.js` (#368), which holds
//                      realms.maxCount at the live count, so any other job's
//                      realm create would be refused while it runs.
//
// A new job that does any of those of those owes `exclusive: true`; a new job that
// is long, self-contained and in no way order-dependent may be given a lane.
// `run-report.js --serial` runs everything one at a time, as before.
// ---------------------------------------------------------------------------
// JOBS BEHIND A SWITCH (rcbj, 2026-11-15). One more key:
//
//   optIn: '<switch>'  the job runs only when its switch is ON. The one
//                      switch is `444`: the jobs #444 CREATED (D12's
//                      over-the-wire jobs, phases 3-8, #1803 and #1808),
//                      run only under STS_TEST_444=on, which
//                      `./run-tests.sh --with-444` sets. Off — the default
//                      — each is reported SKIPPED with the reason, never
//                      dropped and never counted as passed. rcbj: "put a
//                      flag around all #444 related tests", so that the
//                      integrator's runs test the TypeScript implementation
//                      while the #444 session keeps its own.
//
// A job #444 only EXTENDED keeps no marker: it existed before and still
// guards what it guarded then. A NEW #444 job owes `optIn: '444'`.
// `OPT_IN_SWITCHES` below is the closed set of values and the variable each
// reads; tests/suite_444_switch.js fails on any other value.
// ---------------------------------------------------------------------------
const OPT_IN_SWITCHES = {
  '444': { env: 'STS_TEST_444', launcherFlag: '--with-444',
           defaultValue: 'off' }
};

const JOBS = [
  // FIRST, AND ABOUT THE STACK RATHER THAN THE SERVICE (2026-09-14, #46): that
  // the `cluster` mode's jobs really reach both nodes — both kinds of client,
  // round robin through the load balancer — and that every other mode's reach
  // one. A mode that is not what it says would otherwise be reported green by
  // every job after it. Its header argues why it is local and why it is first.
  { file: 'sts_cluster_alternation.js',  browser: false },
  { file: 'sts_main_port_pooling.js',    browser: false },
  { file: 'sts_realm_listener.js',       browser: false },
  { file: 'admin_api.js',                browser: false,
    exclusive: true },
  { file: 'ldp_vc_issuance.js',          browser: false },
  { file: 'ldp_vc_refresh.js',           browser: false },
  // OURS SINCE 2026-10-03 (#186): rcbj's decision that iya-sts moves away
  // from the parent's copies. Taken from the parent's then-current file and
  // changed HERE to detect appAllowedToDelegateTo (appTrustedToImpersonate
  // was merged into appDelegationSemantics). Porting back is decided case by
  // case; the de-vendoring ticket carries the rest.
  { file: 'oauth2_sts_endpoints.js',     browser: false },
  // THE GATE IN FRONT OF THAT API, as opposed to what is behind it
  // (2026-09-09). `sts_admin_api_operations.js` walks every documented
  // operation; this one asserts that none of them can be reached
  // without an access token audienced to this API and carrying the
  // scope the action needs. Two jobs because they fail for different
  // reasons: one goes red when an operation drifts from its document,
  // the other when the surface stops refusing.
  { file: 'sts_admin_api_auth.js',       browser: false },
  { file: 'sts_admin_api_operations.js', browser: false,
    exclusive: true },
  // THE CONSOLE SIGNS IN AT ONCE AFTER THE ROOT IS REPLACED (#296,
  // 2026-09-27), and again after a second replacement inside the first
  // re-issue's claim window — the STS-AUTHN-0208 case. Exclusive, because it
  // replaces the service Root (and so the listener's certificate) twice,
  // which a job running beside it would see as a TLS failure.
  // `local: true`: this repository's console, PKI and authorization server.
  { file: 'sts_console_after_root.js',   browser: false,
    exclusive: true },
  // AN HOUR (2026-09-19): it walks every console page in a real browser, and
  // against a three-node cluster across the internet (run-suite.sh testidp)
  // that took longer than the 20-minute default, killed while still passing.
  { file: 'sts_admin_console.js',        browser: true,
    timeoutMs: 3600000, exclusive: true },
  // A TRUST REALM'S OWN ADMINISTRATORS (2026-09-14, #32): the realm chooser,
  // a realm administrator confined to their realm in the console and through
  // a realm's own management API token, and the service administrator over
  // every realm. Its two realms are left standing; it touches the default
  // realm's roster only when that realm's bootstrap window is closed, and
  // then revokes what it granted.
  { file: 'sts_realm_administrators.js', browser: false },
  // A TOKEN IS JUDGED IN THE REALM THAT ISSUED IT: a service
  // administrator's token used at two realms, before and after what ends
  // it. `local: true`: the realms' administrators are ours. It removes its
  // realm and its people when it passes.
  { file: 'sts_token_standing.js', browser: false },
  // THE SECURITY ADMINISTRATOR (#645, 2026-11-02): Admin Write refused a
  // Directory → Policies save, a grant of the role and a holder's account;
  // a person holding only the role let through to the save and refused an
  // ordinary write. `local: true`: the role and the gate are ours. It grants
  // the role to a person of its own and takes it back.
  { file: 'sts_security_admin.js',       browser: false },
  // The last Security Administrator of a realm does not close their own
  // account on the portal (#3345), one after another and two at once. A
  // realm of its own. `local: true`: the roster and the page are ours.
  { file: 'sts_last_security_administrator.js', browser: false },
  // HOW MANY REALMS ONE CLUSTER MAY HOLD (#368): the create past
  // realms.maxCount is refused (through /admin-api and the console),
  // lowering the cap removes nothing, and a write of the cap from inside
  // another realm is refused. EXCLUSIVE: it holds the cap at the live count,
  // so a parallel lane's realm create would be refused STS-CORE-0161. It
  // always puts the cap back, and leaves its one realm standing.
  { file: 'sts_realm_count_limit.js', browser: false,
    exclusive: true },
  // THE CONSOLE BEFORE ITS BOOTSTRAP ADMINISTRATOR ARRIVES (#103,
  // 2026-09-22): development's open window, product's closed one, a
  // client-certificate sign-in holding no role — and, in product, one naming
  // `admin` refused and claiming nothing — and the password sign-in that
  // claims a realm's console. Its realm is left standing; in the default realm
  // it only signs a certificate holder in, which in product claims nothing.
  { file: 'sts_console_bootstrap_product.js', browser: false },
  // THE EMBEDDED DEBUGGER'S SIGN-IN, OVER THE WIRE (#1717, 2026-11-18): a
  // default-realm console administrator signs in through the listener's
  // code flow and loads the UI and the real api child; with no session the
  // administrator's own Bearer and DPoP tokens open nothing; with it, a junk
  // Authorization breaks nothing, the header reaches the api intact (its
  // UserInfo relay answers that person), and a DPoP proof passed through is
  // not a replay at its target. SKIPPED where the debugger is not embedded
  // (every product mode). `local: true`: the listener and its gate are ours.
  // Its client and person are deleted on a pass.
  { file: 'sts_debugger_signin.js',      browser: false, local: true },
  // REALM SELF-REGISTRATION (#1395). Discovery, a native create, a
  // collision, a poisoned body and a social start that names no
  // provider; the security review's wire cases (no JSON social finish,
  // one answer for a held address, a reserved name, a claim source), and
  // a pending person refused at the sign-in screen, a passwordless start,
  // the password grant, a management API token and an LDAP bind, then
  // approved as the control. `local: true`: the routes and the switches
  // are ours. The people and the client it creates are deleted, and the
  // settings are put back.
  { file: 'registration.js',             browser: false, local: true },
  // AN AGENT IS A DIRECTORY ENTRY (#3028). Create starts pending, the
  // owner and the sponsor are people, and an explicit act is the only
  // way the lifecycle moves. `local: true`: the register and the
  // management API are ours. The realm is removed.
  { file: 'sts_agent_identity.js',       browser: false, local: true },
  // A DELEGATION RELATIONSHIP (#3028). An administrator grants,
  // suspends, resumes, revokes and reads one relationship. One
  // direction is not the other, and a child cannot widen. Revoking
  // the parent stores the child revoked. `local: true`: the routes
  // are ours. The realm is removed.
  { file: 'sts_agent_delegation.js',     browser: false, local: true },
  // THE CONSOLE'S PAGE OF THOSE (#3028), in Chrome: the list and its filter,
  // one delegation, and suspend, resume and revoke with a reason, as an
  // administrator of the realm, as one who only reads, and as another realm's
  // administrator, who finds none of them. `local: true`: the page is ours.
  // Two realms, which the runner removes when it passed.
  { file: 'sts_agent_delegations_console.js', browser: true, local: true,
    timeoutMs: 600000 },
  // WHAT RECORDING A CLIENT WILL REVOKE (#3028), in Chrome: the console says
  // how many tokens and for how many people, and asks; declined, accepted,
  // none, a rotation, and a count that could not be had. `local: true`: the
  // page is ours. Two realms, one in development mode and one in product,
  // which the runner removes when it passed.
  { file: 'sts_agent_client_tokens_console.js', browser: true, local: true,
    timeoutMs: 600000 },
  // AND THE ONE OF THE RESTRICTION HOLDS (#3028, section 14), in Chrome:
  // from an agent and from a delegation to the holds where it runs, placed
  // and restored with a reason, by whoever may and offered to nobody else.
  // One realm, which the runner removes when it passed.
  { file: 'sts_agent_holds_console.js',  browser: true, local: true,
    timeoutMs: 600000 },
  // PROTOCOLS → XACML (#3028), in Chrome: what a field names is searched for,
  // in a template, a rule, an AuthZEN caller's scope, a decision and a
  // refused form. `local: true`: the page is ours. One realm, which the
  // runner removes when it passed.
  { file: 'sts_xacml_fields_console.js', browser: true, local: true,
    timeoutMs: 600000 },
  // DIRECTORY → AGENTS → HOSTS (#3271), in Chrome: from an agent whose host
  // nobody registered to the host, its session, a change and its end.
  // `local: true`: the page is ours. One realm, which the runner removes
  // when it passed.
  { file: 'sts_agent_hosts_console.js',  browser: true, local: true,
    timeoutMs: 600000 },
  // THE AGENT SUPERVISOR (#3271), in Chrome: two of them suspend, review,
  // quarantine and release an agent and lift a hold in the user portal, and
  // the second of two at once is told who was first. `local: true`: the role
  // is ours. One realm, which the runner removes when it passed.
  { file: 'sts_agent_supervision.js',    browser: true, local: true,
    timeoutMs: 600000 },
  // AN ACT THAT A SIGN-IN INTERRUPTS (#3028), in Chrome: the session ends
  // elsewhere, and the console and the reports application say what was not
  // sent, with a choice back in its own form and in no other. One realm,
  // which the runner removes when it passed.
  { file: 'sts_sign_in_interrupted.js',  browser: true, local: true,
    timeoutMs: 600000 },
  // AN EXECUTION SESSION (#3028). Terminating one leaves another
  // that names the same delegation live, and the ended row stays
  // readable. A missing id is refused. `local: true`: the routes
  // are ours. The realms are removed.
  { file: 'sts_agent_session.js',        browser: false, local: true },
  // SHARED SIGNALS ABOUT AGENTS (#3028). Two applications receive on poll
  // streams: every event type from its own door reaches the one concerned
  // and never the other, 150 events all arrive, a partner's signed
  // compromise suspends the agent, and a realm that tells nobody refuses it
  // all the same. `local: true`: the types are ours. It listens as the
  // partner. The realms are removed.
  { file: 'sts_agent_signals.js',        browser: false, local: true },
  // A STANDING APPROVAL (#3028, section 13): given only with a person's own
  // approval under a policy that allows it, a hundred runs at eight at a
  // time, and what is outside its limits asks. Holds, a new kind of error,
  // a review, a shorter schedule, a revocation. The activity deletes files;
  // one step is a payment. `local: true`: the operations are ours. The realm
  // is removed.
  { file: 'sts_agent_standing.js',       browser: false, local: true },
  // ONE TRANSACTION AN AGENT NAMES, APPROVED BY THE PERSON (#3028, section
  // 12): asked at the token exchange, answered in the portal, spent once of
  // eight at once. Each changed value, a replay, a denial, a withdrawal, a
  // hold, an ended delegation and an expiry issue nothing. A passkey where
  // the delegation says so, and the delegation's backup approver group after
  // half the time.
  // It waits a minute. `local: true`: the register is ours. The realm is
  // removed.
  { file: 'sts_agent_approval.js',       browser: false, local: true },
  // ONE APPROVAL AND MANY EXCHANGES AT ONCE (#3028), at the nodes
  // STS_TEST_NODE_URLS names or at the one there is: one is issued, over and
  // over, and the audit log says that two processes were asked. `local:
  // true`: the register is ours. The realm is removed.
  { file: 'sts_agent_approval_nodes.js', browser: false, local: true },
  // THE SAME APPROVAL ASKED FOR OVER CIBA (#3322), at every node at once: one
  // request to answer, one answer, one token. `local: true`: the register is
  // ours. The realm is removed.
  { file: 'sts_agent_ciba_approval.js',  browser: false, local: true },
  // WHO IS MAILED THAT A REQUEST WAITS (#3028), read in the suite's mail
  // catcher: the person, then the backup group in its turn, once each, with
  // a link to the page and no token. It skips itself without MAILPIT_API_URL. `local:
  // true`: the register is ours. The realm is removed.
  { file: 'sts_agent_approval_mail.js',  browser: false, local: true },
  // WHO ANSWERS FOR AN AGENT AND WHAT STOPS IT (#3028, section 23): its
  // start, quarantine, the deputy while the owner is away, one person as the
  // sponsor, and who takes over from a sponsor who leaves, each seen at the
  // token exchange, client credentials, introspection and AuthZEN.
  // `local: true`: the register is ours. The realm is removed.
  { file: 'sts_agent_governance.js',     browser: false, local: true },
  // THE SAME TWO OVER GNAP (#3028, sections 12 and 13): one grant, whose
  // client asks for one action after another on it (RFC 9635 section 5.3).
  // Approved and denied in the portal, repeated inside a standing approval,
  // pending again outside it, and a derived grant (RFC 9767). `local: true`:
  // the right and the register are ours. The realm is removed.
  { file: 'sts_agent_gnap_approval.js',  browser: false, local: true },
  // TRANSACTION TOKENS (#3028, section 22): issued to a client bound to an
  // agent host or named by policy, replaced eight times at the most, and
  // refused at every door as anything else. The lab's gateway and tool run
  // on sockets of the job's own. It waits twelve seconds for one to expire.
  // `local: true`: the token and its rules are ours. The realm is removed.
  { file: 'sts_agent_txn_token.js',      browser: false, local: true },
  // A CREDENTIAL OF AN AGENT (#3028). An OAuth client, a certificate
  // fingerprint or a SPIFFE ID is a reference. A live reference is
  // unique. Suspending, expiring, revoking or terminating the agent
  // changes those credentials. Nothing confers authority, and no token
  // changes. `local: true`: the register is ours. The realm is removed.
  { file: 'sts_agent_credentials.js',    browser: false, local: true },
  // AN AGENT HOST AND A HOLD (#3028). An agent's token exchange is
  // refused with no host, issued on one, refused while the person is
  // held there and issued again once restored. The body supplies no
  // host list, no session and no addressee's role. `local: true`: the
  // routes are ours. The realm is removed.
  { file: 'sts_agent_host.js',           browser: false, local: true },
  // A HOST'S SESSIONS AND THE AGENT METRICS (#3028). A host's client opens
  // a session by authenticating and no request body does; what it does is
  // counted in the session and the realm, unique and present apart; and
  // who configures a host from the portal. `local: true`: the register and
  // the metrics are ours. The realm is removed.
  { file: 'sts_agent_host_metrics.js',   browser: false, local: true },
  // A WORKLOAD ATTESTATION (#3028). The bytes are hashed and not stored.
  // The same digest is refused on every agent. A person records one from an
  // emailed link too, read from Mailpit. `local: true`: the register is
  // ours. The realm is removed.
  { file: 'sts_agent_workload.js',       browser: false, local: true },
  // AN AGENT'S JWT-SVID AT A TOKEN EXCHANGE (#3028). Its own workload is
  // accepted; another agent's, an expired one and a revoked one are not,
  // and with no delegation nothing is issued. `local: true`: the register
  // is ours. The default realm, where the Workload API's socket is.
  { file: 'sts_agent_svid.js',           browser: false, local: true },
  // ACTS ON ONE AGENT AT ONCE (#3028): whatever was accepted is stored, and
  // a suspend or a revoke among them stands. `local: true`: ours.
  { file: 'sts_agent_races.js',          browser: false, local: true },
  // AN AGENT AND THE REGISTER OVER SCIM (#3028): a delegated token whose
  // subject is a person is refused an entry under ou=agents, and that
  // person's own token is not. `local: true`: ours.
  { file: 'sts_agent_scim.js',           browser: false, local: true },
  // AN AGENT ASKING FOR A TOKEN (#3028, section 9), at the endpoint of
  // each protocol: RFC 8693, a GNAP derivation and a WS-Trust request. No
  // delegation, no token; with one, the overlap; and nothing once it is
  // revoked or the credential suspended. `local: true`: the register, the
  // relationships and the hosts are ours.
  { file: 'sts_agent_token.js',          browser: false, local: true },
  { file: 'sts_agent_gnap.js',           browser: false, local: true },
  { file: 'sts_agent_wstrust.js',        browser: false, local: true },
  // THE LONGEST CHAIN, AND A TOKEN AT ITS END (#3028, section 21): as many
  // agents as a delegation may be deep, each exchanging the token of the one
  // before it. The last token names them all, and one delegation revoked in
  // the middle ends it. `local: true`: the relationships are ours. The realm
  // is removed.
  { file: 'sts_agent_longest_chain.js',  browser: false, local: true,
    timeoutMs: 600000 },
  // THE SCIM AGENT RESOURCE (#3028, section 20). Off by default. On, it is
  // the register's own acts: scim:write alone changes nothing, the owner
  // changes the one agent, and an agent holding ADMIN_WRITE changes neither
  // itself nor its owner and sponsor. `local: true`: the resource and its
  // rule are ours. The realm is removed.
  { file: 'sts_agent_scim_resource.js',  browser: false, local: true },
  // AN AGENT, WHO APPROVES FOR IT, AND ITS OWN CLIENT (#3028). An agent
  // holding ADMIN_WRITE changes nobody who may approve what it asks for, nor
  // its own OAuth client, the one of the agent above it, or the application
  // that owns it: over /admin-api, SCIM and RFC 7592. `local: true`: the
  // rule is ours. The realm is removed.
  { file: 'sts_agent_own_client.js',     browser: false, local: true },
  // AN AGENT AND WHAT LIMITS AGENTS (#3028). An agent holding ADMIN_WRITE
  // changes over /admin-api no setting the agent rules read, no policy, not
  // the role it holds or who administers, and undoes no revocation, whatever
  // the realm's own policy says. `local: true`: the rule is ours. The realm
  // is removed.
  { file: 'sts_agent_limits.js',         browser: false, local: true },
  // AN AGENT'S CREDENTIAL OVER OPENID4VCI AND OPENID4VP (#3028, section
  // 20). Issued to the agent, its owner or an administrator; refused by the
  // Verifier, and by the published status list, once the agent is suspended
  // or revoked. `local: true`: the types are ours. The realm is removed.
  { file: 'sts_agent_credential.js',     browser: false, local: true },
  // AN ASSERTION ABOUT AN AGENT FROM ANOTHER ISSUER (#3028, section 20). With
  // no platform registered none is accepted, and one about a person never
  // names a local agent. `local: true`: the registration is ours. The realm
  // is removed.
  { file: 'sts_agent_platform.js',       browser: false, local: true },
  // A WORKLOAD GRANT FROM ONE REALM, REDEEMED IN ANOTHER (#3517).
  // `local: true`: both ends are ours. The realms are removed.
  { file: 'sts_agent_wag.js',            browser: false, local: true },
  // AN AGENT REGISTERS ITSELF (#3309): RFC 7591 and one extension member.
  // `local: true`: the extension is ours. The realm is removed.
  { file: 'sts_agent_registration.js',   browser: false, local: true },
  { file: 'sts_agent_idjag.js',          browser: false, local: true },
  // A CLIENT THAT DESCRIBES ITSELF AT ITS OWN client_id (#3516): the code
  // flow with PKCE by key and public clients, the refusals, an identity
  // assertion asked for and redeemed, and a replaced key. Documents are on a
  // listener of the job's (OUTBOUND_TEST_HOST); its product half needs
  // OUTBOUND_TEST_CA_DIR. `local: true`: written here.
  { file: 'sts_client_id_metadata.js',   browser: false, local: true },
  // MODEL CONTEXT PROTOCOL AUTHORIZATION (#3716), this service as the
  // authorization server: a client that starts with an MCP server's address
  // alone, two MCP servers, the refusals, both extensions and product mode
  // (mcp_kit.js, LOCAL_HELPERS). `local: true`: written here.
  { file: 'sts_mcp_authorization.js',    browser: false, local: true },
  // AN ID-JAG IS REDEEMED AT THE RESOURCE AUTHORIZATION SERVER WHOSE
  // ISSUER IS ITS AUDIENCE (#3028, 2026-12-26). The default server issues
  // and does not decide the API. Two Resource Authorization Servers in
  // one realm do not share an allow. `local: true`: the profile is ours.
  // The realm is removed.
  { file: 'sts_agent_resource_as.js',    browser: false, local: true },
  // A GATEWAY THAT ASKS FOR THE ID-JAG ITSELF, registered as an application
  // and as an agent (#3028, 2026-12-29), between two realms.
  { file: 'sts_agent_gateway_idjag.js',  browser: false, local: true },
  // The same between two realms, one of which trusts the other's keys.
  { file: 'sts_agent_federation.js',     browser: false, local: true },
  // An agent's work across three realms as three trust domains (#3513).
  // `local: true`: the profiles are ours.
  { file: 'sts_cross_domain_agents.js',  browser: false, local: true },
  // A SAML sign-in becomes a refresh token and an ID-JAG (#3513).
  // `local: true`.
  { file: 'sts_identity_assertion_saml.js', browser: false, local: true },
  // RFC 10092's grant between two realms that share no identity provider
  // (#3513). `local: true`.
  { file: 'sts_identity_chaining.js', browser: false, local: true },
  // WHAT AN AGENT MAY DO, BY THE REALM'S POLICY (#3028): AuthZEN questions
  // over mutual TLS, the policy edited between them, and each decision read
  // back. In two realms of its own. `local: true`: the policy is ours.
  { file: 'sts_agent_authz.js',          browser: false, local: true },
  // AGENTS, A TOOL GATEWAY AND TOOLS (#3028, section 11), in the companion
  // container: seven scripts over real tokens, each call decided by the
  // realm. The second job reads one run back by any of its session ids.
  // In a realm each. `local: true`: the lab is ours. They skip where
  // STS_COMPANION_URL is unset, which is an AWS target's case.
  { file: 'sts_agent_mcp.js',            browser: false, local: true },
  { file: 'sts_agent_gateway_approval.js', browser: false, local: true },
  { file: 'sts_agent_audit.js',          browser: false, local: true },
  // EVERY DOOR ASKS THE SAME POLICIES ABOUT AN AGENT (#3028): one fact, or
  // only the realm's policy, is changed and each door must answer alike. In a
  // realm of its own. `local: true`: the policies are ours.
  { file: 'sts_agent_policy.js',         browser: false, local: true },
  // THE RISK OF AN AGENT (#3028, section 15): a score decides the next
  // request and may end a session, as the realm's policy says, and a low one
  // permits nothing. What an agent nobody assessed counts as, the compromise
  // mark, this service's own scoring of refused credentials, and more
  // assessments than are kept. In a realm of its own. `local: true`: the
  // operations are ours.
  { file: 'sts_agent_risk.js',           browser: false, local: true },
  // THE SAME IN THE CONSOLE, IN CHROME: an administrator scores and marks an
  // agent and is refused taking the mark off, a Security Administrator takes
  // it off, and a person with no role sees nothing. `local: true`: the page
  // is ours. The realm is removed.
  { file: 'sts_agent_risk_console.js',   browser: true, local: true },
  // THE AGENTS PAGE OF THE CONSOLE AND OF THE PORTAL, IN CHROME (#3272,
  // #3256): the tabs and their old addresses, an agent registered with its
  // people found by a search, one agent's tabs, the portal's tabs by what a
  // person has, what was typed outliving a look at another tab, and a narrow
  // window. `local: true`: the pages are ours. The realm is removed.
  { file: 'sts_agent_pages.js',          browser: true, local: true },
  // WHERE A REASON IS CHOSEN IN A TABLE (#3322): the list and its table keep
  // to their section, in a normal and a narrow window, in English and in
  // German; and the agent pages draw a time as the console does.
  // `local: true`: the pages are ours. The realm is removed.
  { file: 'sts_reason_control.js',       browser: true, local: true },
  // WHAT AN AGENT'S REQUESTS MUST HOLD (#3267): the versioned schemas on its
  // entry, made with no act of anybody, a tool's own beside them, and nobody
  // who may change one. In a realm of its own. `local: true`: the act is ours.
  { file: 'sts_agent_schemas.js',        browser: false, local: true },
  // WHAT TIME DOES TO AN AGENT (#3028): an emailed evidence link after its
  // fifteen minutes, and an agent in quarantine counted against its
  // platform's limit once its place is no longer held. In a service the job
  // starts itself, in memory, whose clock it moves.
  { file: 'sts_agent_moved_clock.js',    browser: false, local: true },
  // WHO ADMINISTERS AN AGENT, BY THE REALM'S ACCESS-CONTROL POLICY (#3028):
  // an owner, an operator, a stranger and an administrator ask the same
  // thing before and after the policy is edited, and with none deciding.
  // `local: true`: the policy is ours. The realm is removed.
  { file: 'sts_agent_admin_policy.js',   browser: false, local: true },
  // A direct name for mutual TLS beside a CDN (#1342). `local: true`: the
  // alias, the handoff and the edge certificate view are ours.
  // Exclusive (#2478): global.mtlsBaseUrl is the service's, so the job sets
  // it on the process, and while it does every realm's mtls_endpoint_aliases
  // and AuthZEN evaluation endpoints name a host no other job dials.
  { file: 'sts_mtls_direct_name.js',     browser: false, local: true,
    exclusive: true },
  // LANGUAGE-TAGGED CLAIMS (#1328): claims_locales on an authorization
  // request and on UserInfo, in a realm of its own so the default realm's
  // discovery snapshots stay en-US. `local: true`: the attribute, the
  // portal page and the admin action are ours.
  { file: 'sts_claims_locales.js',       browser: false, local: true },
  { file: 'sts_consent.js',              browser: false },
  // WITHDRAWN MEANS WITHDRAWN (#172, 2026-09-23): a consent withdrawn through
  // /admin-api, globally and on /portal/consents ends the grant it covered,
  // a re-consent revives nothing, and oauth2.refreshRequiresConsent refuses a
  // grant nobody consented to. `local: true`: the register, its operations
  // and the portal are ours. Its realm is left standing.
  { file: 'sts_consent_withdrawal.js',   browser: false },
  { file: 'sts_delegated_permissions_example.js', browser: false },
  // A SCOPE IS TIED TO THE CLIENT (#110, 2026-09-22): the protected scopes
  // refused at issuance and re-checked by SCIM, Shared Signals and
  // /admin-api, registration's `scope` as the declaration, and product mode
  // holding every other scope to it. `local: true`: the policy is ours. Its
  // realm is left standing.
  { file: 'sts_scope_policy.js',         browser: false },
  // WHO MAY ACT FOR WHOM (#108, 2026-09-23): WS-Trust OnBehalfOf / ActAs and
  // the RFC 8693 token exchange held to the delegation policy, may_act, the
  // nested act and the policy resource. `local: true`: the policy is ours.
  // Its realm is left standing.
  { file: 'sts_delegation_policy.js',    browser: false },
  // ASSERTIONS AS RFC 8693 SUBJECT AND ACTOR TOKENS (#114, 2026-10-03): an
  // RFC 7523 JWT, an RFC 7522 SAML 2.0 and a SAML 1.1 assertion from issuers
  // declared through /admin-api, exchanged; the replay history shared with
  // the jwt-bearer grant; oauth2.tokenExchangeAudience's two rules and the
  // SAML Recipient under forwarding. `local: true`: the feature is ours. Its
  // realm is left standing.
  { file: 'sts_token_exchange_assertions.js', browser: false },
  // WHAT AN EXCHANGE ANSWERS (#156, 2026-10-05): no `"scope": ""`, no
  // id_token beside a token whose scope names no openid, and the subject's
  // scope carried forward when the exchange asks for none. `local: true`:
  // the response is ours. Its realm is left standing.
  { file: 'sts_token_exchange_response.js', browser: false },
  // A FOUR-TIER TOKEN-EXCHANGE CHAIN OVER HTTP (#467, 2026-10-06): a web
  // application, an API gateway, a service bus and a service provider — the
  // parent's oauth2_delegation_chain.js without its browser — once as an
  // impersonation (no actor_token) and once as a delegation (each tier's
  // client_credentials token as actor_token, `act` nested). app1-scope on
  // every token, every hop naming its target by a registered audience.
  // The delegation job forks at the bus (#549): esb1 exchanges once for
  // sp1 and once for sp2, asking for read, write and admin on each — read
  // and write delegated to it, admin not — and admin must never be issued;
  // and every token about the person carries roles, groups and a custom
  // claim.
  // `local: true`: the scenario is ours. Their entries are left standing.
  { file: 'sts_token_exchange_chain_impersonation.js', browser: false },
  { file: 'sts_token_exchange_chain_delegation.js', browser: false },
  // THE SAME FOUR TIERS IN SAML ASSERTIONS OVER WS-TRUST (#473, 2026-10-06):
  // a UsernameToken sign-in to the web application, then three RSTs, once
  // with <wst:OnBehalfOf> (impersonation, no delegate on any assertion) and
  // once with <wst14:ActAs> (delegation, the SAML Delegation Restriction
  // naming every requester least to most recent, the web application
  // first). Every AppliesTo the next tier's registered identifier. `local:
  // true`: the scenario is ours. Their entries are left standing.
  { file: 'sts_wstrust_chain_impersonation.js', browser: false },
  { file: 'sts_wstrust_chain_delegation.js', browser: false },
  // AND AGAIN WITH JWT RESPONSE TOKENS (#473): every RST asks for
  // urn:ietf:params:oauth:token-type:jwt and each hop presents the JWT the
  // last produced. The JWT is held to RFC 9068 (typ at+jwt, its claims,
  // verified against /oauth2/jwks) and RFC 8693 (act for ActAs, nested,
  // `iss` in every entry, urn:sts:client: in product; none for
  // OnBehalfOf). They need #476 and #477.
  { file: 'sts_wstrust_jwt_chain_impersonation.js', browser: false },
  { file: 'sts_wstrust_jwt_chain_delegation.js', browser: false },
  // AND AGAIN WITH SAML 1.1 TOKENS (#487): every RST asks for the SAML Token
  // Profile's SAML 1.1 type. The assertions carry the application's SAML 1.1
  // attributes, and an ActAs names no delegate, since SAML 1.1 has no
  // Delegation Restriction; the chain is in the register.
  { file: 'sts_wstrust_saml11_chain_impersonation.js', browser: false },
  { file: 'sts_wstrust_saml11_chain_delegation.js', browser: false },
  // AND WITH EACH TIER ON A TOKEN IT WAS ISSUED FOR ITSELF (#519): the
  // OnBehalfOf chain once per token type, each tier's application first
  // asking, with its own client secret, for a token about itself and for
  // itself, and presenting THAT in wsse:Security — no service account beside
  // any application; then the matrix of every requester credential × every
  // OnBehalfOf input × every issued type (36 RSTs). `local: true`: the
  // scenario is ours. Its entries are left standing.
  { file: 'sts_wstrust_own_token_chain.js', browser: false },
  // A REQUESTER AUTHENTICATED BY A WS-SECURITY SIGNATURE (#521): a person
  // and an application issued message-signing certificates through
  // /admin-api, their signed RSTs answered, and in product a replay, an
  // altered part and a revoked certificate refused. `local: true`: the
  // feature is ours. Its entries are left standing.
  { file: 'sts_wstrust_signed_requests.js', browser: false },
  // AND IN KERBEROS (#486): the same four tiers as service principals,
  // reached over MS-KKDCP. Impersonation is protocol transition — apigw1's
  // S4U2Self for a user who signed in to webapp1 without Kerberos, then
  // S4U2Proxy to esb1 and sp1 — and delegation is bob's own ticket to
  // webapp1 presented by S4U2Proxy at every hop, the PAC's
  // S4U_DELEGATION_INFO naming webapp1, apigw1 and esb1 at sp1. `local:
  // true`: the scenario is ours. Their entries are left standing.
  { file: 'sts_kerberos_chain_impersonation.js', browser: false },
  { file: 'sts_kerberos_chain_delegation.js', browser: false },
  // THE SAME CHAIN WITH ORDINARY APPLICATIONS AS ITS TIERS (#2668): each
  // tier an application listing its SPN on `krb5ServicePrincipalName`, the
  // keys on that entry, every act and box named by the application.
  // `local: true`: the rule is ours. Entries are left standing.
  { file: 'sts_kerberos_chain_applications.js', browser: false,
    local: true },
  // AND IN GNAP (#497): the same four tiers as GNAP parties. Impersonation
  // is a trusted client presenting the person's ID Token (issued to it) as
  // a user assertion, then two RFC 9767 derivations; delegation is the
  // person approving webapp1's grant, then the same derivations, the
  // original client traced through the grant every token names. `local:
  // true`: GNAP exists here and nowhere else. Entries are left standing.
  { file: 'sts_gnap_chain_impersonation.js', browser: false },
  { file: 'sts_gnap_chain_delegation.js', browser: false },
  // LOCALISED (#571, rcbj's decision): it signs in at /authn/login, which
  // is a static surface over /authn-api since #571, through
  // `authn_signin.js`; the parent's copy posts the form that is gone.
  { file: 'sts_dpop.js',                 browser: false },
  // GNAP (2026-09-12). `local: true` on the second of tests/CLAUDE.md's
  // reasons: GNAP exists in this repository and nowhere else, so there is no
  // copy anywhere to sync from. Three jobs because there are three parties —
  // the client instance (core), the resource server (rs, RFC 9767) and a
  // Shared Signals receiver (signals) — and each asserts through its own door.
  // All three drive `gnap_client.js`, a client written from the RFCs with no
  // code from `gnap/`, and each runs in a throwaway realm it leaves behind.
  //
  // `testPeer: true` (#586): since the demonstration resource server became
  // development only (#585), and was deleted (#593), the resource server
  // these jobs present tokens at is the TEST PEER's (tests/peer/), and a
  // run with no peer — an AWS
  // target — reports the job SKIPPED with that reason, as `conformance` and
  // `samlPeer` are.
  { file: 'sts_gnap_core.js',            browser: false,
    testPeer: true },
  { file: 'sts_gnap_rs.js',              browser: false,
    testPeer: true },
  { file: 'sts_gnap_signals.js',         browser: false,
    testPeer: true },
  // #432: the access-token status list from OAuth's side — an RFC 9068
  // token's status claim, the list fetched, verified and read by the job's
  // own code, and the bit set by RFC 7009 revocation. `local: true` on the
  // second question: asserted over HTTP, so written here. GNAP's half is
  // `sts_gnap_rs.js` section 8.
  { file: 'sts_access_token_status.js',  browser: false },
  // #1368: what a realm is configured to sign and accept is what it publishes.
  { file: 'sts_signature_policy.js',     browser: false, local: true },
  // #1368: a post-quantum authority's CRL and OCSP response, verified here.
  { file: 'sts_pki_pq_revocation.js',    browser: false, local: true },
  // #1299: oauth2.dpopReplayCacheSize is a PER-REALM cap, consulted at the
  // DPoP replay check. `local: true`: the setting and the per-realm store are
  // ours, and it is asserted over HTTP. It must run in single-node and cluster
  // (dispatched workers), which is the case it exists for — a worker reading
  // the PROCESS value rather than the ambient realm's would be a product bug
  // the fuzz stack's process-env floor hides. It leaves two realms standing.
  { file: 'sts_dpop_replay_realm_cap.js', browser: false, local: true },
  // #107: a key proved by mutual TLS under the pinned and PKI trust models,
  // revocation in both, the binding to an application entry, rotation at the
  // authority, the per-client override and the product default. Presents
  // client certificates on the main port; the foreign leaf names a CRL this
  // job serves (test_crl_host.js).
  { file: 'sts_gnap_mtls.js',            browser: false },
  // #432 phase 1: GNAP impersonation by user assertion and RFC 9767
  // derivation asked of #186's delegation policy, in whichever mode the
  // service is in — product's refusals by their audited codes, development's
  // "would have been refused" — the act chain on a derived token, the depth
  // cap, and the acts on /admin-api/delegation. A throwaway realm left behind.
  { file: 'sts_gnap_delegation.js',      browser: false },
  { file: 'sts_gnap_catalogue.js',       browser: false },
  // #432 phase 5: an identifier's owner from a registered resource set
  // (a non-owner refused on the approval page, a group member approving),
  // a limit lowered on the page and read off the token by the job, and the
  // test peer's resource server spending to the limit, refunding a failed
  // operation and refusing past it (#586: it was the demonstration resource
  // server's, which is development only since #585). A throwaway realm left
  // behind. `testPeer: true`, as sts_gnap_core.js is.
  { file: 'sts_gnap_limits.js',          browser: false,
    testPeer: true },
  // #432 phase 6: per-type interaction (never, always, a consent action)
  // against a client trusted to skip, a remembered approval not standing in
  // for always, the step-up an mfa type demands and its refusal, and
  // approval by an absent owner on /portal/ciba while the client polls. A
  // throwaway realm left behind.
  { file: 'sts_gnap_interaction.js',     browser: false },
  // A grant modified while its owner is being asked, on the approval page
  // and on the portal: what is approved is what was shown.
  { file: 'sts_gnap_modified_while_asked.js', browser: false },
  // CERTIFICATE ENROLLMENT (2026-09-13): ACME, EST and SCEP, each driven by an
  // independent client written from its RFC with no code from acme/, est/ or
  // scep/, each in a throwaway realm it leaves behind.
  // ===== ACME jobs =====
  { file: 'sts_acme_enrollment.js',      browser: false },
  // ===== EST jobs =====
  { file: 'sts_est_enrollment.js',       browser: false },
  // ===== SCEP jobs =====
  // It waits out a sixty-second challenge lifetime for the expiry case, which
  // is why the watchdog is raised.
  { file: 'sts_scep_enrollment.js',      browser: false,
    timeoutMs: 600000 },
  // The portal's /portal/certificates page: a person's own enrollment
  // credentials and certificates, driven with two signed-in browsers.
  { file: 'sts_portal_certificates.js',  browser: false },
  // AN OWNER ADMINISTERS WHAT THEY OWN (#607): signed in as the portal with
  // both resources and the owner scopes, the owner token refreshed for
  // /admin-api; a role, a group, an application and a service account read
  // and changed within the access-control policy's owner rule, and refused
  // outside it — a list, another's object, the last owner, an application's
  // scopes, an administrator's mark, a person taken off everything, and a
  // person who owns nothing issued no owner scope.
  { file: 'sts_portal_owner_edits.js',   browser: false },
  // THE REAL CLIENTS (#207-#211, 2026-09-26): certbot and lego against
  // ACME, libest's estclient against EST, sscep and micromdm's scepclient
  // against SCEP — each at the version tests/Dockerfile pins, driven as an
  // operator would run it, in a throwaway realm (estclient: the default
  // realm, and a throwaway realm named in the EST label position, #251 —
  // the one way an EST client can name one). tests/CLAUDE.md, *THE
  // CERTIFICATE ENROLLMENT CLIENTS*.
  { file: 'sts_acme_certbot.js',         browser: false,
    timeoutMs: 900000 },
  { file: 'sts_acme_lego.js',            browser: false,
    timeoutMs: 900000 },
  // `exclusive` since #429: it turns TLS 1.2 on service-wide for its run.
  { file: 'sts_est_libest.js',           browser: false,
    timeoutMs: 600000, exclusive: true },
  { file: 'sts_scep_sscep.js',           browser: false,
    timeoutMs: 600000 },
  { file: 'sts_scep_micromdm.js',        browser: false,
    timeoutMs: 600000 },
  // And two more SCEP clients (#249, #250): certmonger's daemon and
  // scep-submit, and jscep through tests/tools/jscep-driver.
  { file: 'sts_scep_certmonger.js',      browser: false,
    timeoutMs: 600000 },
  { file: 'sts_scep_jscep.js',           browser: false,
    timeoutMs: 600000 },
  // ssfAllowedEvents (2026-09-12): an application entry limiting which Shared
  // Signals event types a stream it owns is sent. `local: true` because the
  // attribute is this repository's own and the assertion spans an /admin-api
  // write and a protocol delivery.
  { file: 'sts_ssf_allowed_events.js',   browser: false },
  // THE SUBJECT'S ISSUER IS THE ONE THE RECEIVER DISCOVERED (#154,
  // 2026-10-05): an administrator's set-password, disable and enable send
  // CAEP and RISC events whose iss_sub names the person under the SET's own
  // iss, read from the realm's SSF configuration at the URL the suite
  // reaches — on a stream about everybody and on one that added the person
  // under that issuer. `local: true`: this repository's own transmitter, in
  // a throwaway realm it leaves behind.
  { file: 'sts_ssf_subject_issuer.js',   browser: false },
  // SSF 1.0 FINAL OVER THE WIRE (#144, 2026-09-22): stream ownership (another
  // receiver's stream is a 404 on all ten endpoints), a Transmitter-Supplied
  // aud, the RFC 9493 names and the final complex subject, the inserted-path
  // discovery form, verification, status in section 8.1.5's order, and a
  // push to the test peer's receiver (/ssf/receive's own checks went with
  // it, #593). `local: true`: this repository's own transmitter, in a
  // throwaway realm it leaves behind.
  { file: 'sts_ssf_conformance.js',      browser: false },
  // CAEP INTEROPERABILITY PROFILE SCOPE NAMES (#334): ssf.read and
  // ssf.manage, write includes read, and neither colon name is published,
  // in a throwaway realm. A client is issued one only while it holds the
  // matching native role. `local: true`.
  { file: 'sts_ssf_caep_scopes.js',      browser: false },
  // A SHARED SIGNALS RECEIVER AUTHENTICATED BY ITS TLS CLIENT CERTIFICATE
  // (#1049): the application's certificate alone drives its own stream,
  // reaches nobody else's, is held to its declared scopes and SSF roles, and
  // is refused from another realm and once revoked. `local: true`.
  { file: 'sts_ssf_client_certificate.js', browser: false },
  // OPENID CONNECT CORE OVER THE WIRE (#118, 2026-09-22): the ID Token's
  // hashes by its alg, errors in the fragment, POST at the authorization
  // endpoint, openid/prompt/nonce rules, id_token_hint, section 5.4's claims,
  // the code's bindings in every mode, pairwise subjects and offline_access.
  // `local: true`: this repository's own authorization server, in a throwaway
  // realm it leaves behind.
  { file: 'sts_oidc_core.js',            browser: false },
  { file: 'sts_discovery_realms.js',     browser: false },
  // THREE REALMS WHOSE DOMAINS OVERLAP (#85, 2026-09-26): dev.iyasec.io,
  // test.iyasec.io and prod.iyasec.io, an application and a person in each
  // under its own dc= RDNs, each person signed in by the authorization code
  // flow at their own realm, and no realm (nor the default one) knowing
  // another's person by name, DN or subject, or its application. `local:
  // true`: this repository's realms, directory and authorization server.
  // The realms are left standing and a kept stack reuses them.
  { file: 'sts_realm_overlapping_domains.js', browser: false },
  // TWO REALMS, TWO UNRELATED DOMAINS (#87, 2026-09-26): an application, a
  // person and a group in each at exactly the DN expected, each person signed
  // in by the authorization code flow, the whole of each realm's tree under
  // its own base with every DN-valued attribute pointing inside it, and
  // neither realm knowing the other's objects. `local: true`: this
  // repository's realms, directory and authorization server.
  { file: 'sts_two_realm_domains.js',    browser: false },
  // RFC 7009 TOKEN REVOCATION (#102, 2026-09-22): client authentication by
  // mode, another client's token refused invalid_grant, the token types, an
  // unknown hint, and a refresh token taking its grant with it. `local:
  // true`: this repository's own authorization server, in a throwaway realm.
  { file: 'sts_token_revocation.js',     browser: false },
  // OPENID CONNECT RP-INITIATED LOGOUT OVER THE WIRE (#124 with #115,
  // 2026-09-23): refusals as pages, the registered return with state by GET
  // and POST, each mode's answer for a client that registered none, and a
  // foreign hint refused. `local: true`: this repository's own OP, in a
  // throwaway realm it leaves behind.
  { file: 'sts_rp_initiated_logout.js',  browser: false },
  // FORM POST RESPONSE MODE's INTERSTITIAL (#126, 2026-09-23): with nobody
  // signed in, an error for a form_post request offers a FORM POSTing the
  // fields — and form_post.jwt the one `response` field — never a GET link.
  // `local: true`: this repository's own authorization server, in a
  // throwaway realm with RFC 9700 mode on.
  { file: 'sts_form_post.js',            browser: false },
  // OPENID CONNECT SESSION MANAGEMENT OVER THE WIRE (#121, 2026-09-23): off
  // by default, then the discovery member, the OP iframe's narrowed
  // frame-ancestors and its script, and prompt=none's session_state checked
  // by section 3's formula. `local: true`: this repository's own OP, in a
  // throwaway realm it leaves behind.
  { file: 'sts_session_management.js',  browser: false },
  { file: 'sts_fapi_baseline.js',        browser: false },
  { file: 'sts_fapi_advanced.js',        browser: false },
  { file: 'sts_fapi2.js',                browser: false },
  { file: 'sts_fapi2_message_signing.js', browser: false },
  // OPENID CONNECT FRONT-CHANNEL LOGOUT OVER THE WIRE (#122, 2026-09-22):
  // the discovery member, section 2's origin rule at registration, at
  // /admin-api and when a sign-out reads a stored URI, the iss of a named
  // authorization server on the iframe, frame-src, and section 4's return.
  // `local: true`: this repository's own authorization server, in a
  // throwaway realm it leaves behind.
  { file: 'sts_frontchannel_logout.js',  browser: false },
  // CAEP FROM EVERY DOOR (#145, 2026-09-22): credential-change for a person
  // created with a password and for a signing key pair (x509 with issuer and
  // serial), fp_ua on session-established, and token-claims-change for a
  // SCIM change and a group joined — only for a person holding live tokens.
  // `local: true`: this repository's own transmitter, in a throwaway realm.
  { file: 'sts_caep_credential_changes.js', browser: false },
  // CAEP FROM THE DOORS THAT ARE NOT A DIRECTORY ATTRIBUTE (#238, #243):
  // token-claims-change for a role given, a group a role names, a
  // verification recorded (verified_claims), an address SCIM wrote
  // (email_verified) and a custom claim added (the fan-out), and
  // assurance-level-change in NIST-IAL. `local: true`: this repository's own
  // transmitter, in a throwaway realm.
  { file: 'sts_caep_claims_doors.js', browser: false },
  // THE HIERARCHY TELLS THE PEOPLE UNDER IT (#244, 2026-09-26): a reissued
  // Issuing CA orphans a person's key pair (credential-change x509 revoke),
  // and a revoked Issuing CA walks down to its leaves, with RISC
  // credential-compromise for keyCompromise. A throwaway realm's
  // authorities only.
  { file: 'sts_ca_hierarchy_signals.js', browser: false },
  // THE OTHER KEYS A RELYING PARTY PINS (#245, 2026-09-26): an OpenID
  // Federation rotation and emergency, a SPIFFE JWT authority rotation, and
  // an ordinary krbtgt rotation that keeps nothing, each announced as this
  // service's own event, in a throwaway realm.
  { file: 'sts_service_key_signals.js', browser: false },
  // A DELETED PERSON'S SESSION ENDS WITH THEM (#241, 2026-09-26): SCIM
  // DELETE, then the same browser's cookie no longer signs in, and a poll
  // stream holds session-revoked (initiated by admin) and account-purged.
  // `local: true`: this repository's directory, sessions and transmitter.
  { file: 'sts_account_delete_sessions.js', browser: false },
  // AN APPLICATION'S STREAM IS ABOUT THE PEOPLE SIGNED IN TO IT (#2234):
  // two applications, two people each signed in to one, Add Subject's 403,
  // a sign-out's and a disable's ending events reaching only the
  // application whose session they ended, `all` in its own realm, and an
  // application's own credential change unfiltered. `local: true`: this
  // repository's sessions and transmitter.
  { file: 'sts_ssf_application_sessions.js', browser: false, local: true },
  // A PERSON'S PAGE SHOWS EVERY WAY THEY AUTHENTICATED (rcbj, 2026-11-16):
  // one fresh person per mechanism — the code flow and its refresh,
  // GET /tls/sign-in, the password grant, an RFC 7523 self-assertion,
  // WS-Trust, SAML 2.0, SAML 1.1, WS-Federation; in product the code flow
  // and RFC 7523 — and GET /admin-api/users?user= holds the sign-in on the
  // Authentications tab and what it produced under Sessions & tokens.
  // `local: true`: this repository's console model of a person.
  { file: 'sts_user_activity_every_mechanism.js', browser: false },
  // The same for GNAP (rcbj, 2026-11-16): a person approves a redirect
  // interaction, and their page holds the sign-in, the session with the
  // GNAP token under it, and the grant. A job of its own because its access
  // type is the test peer's resource server, so `testPeer: true` skips it
  // where there is no peer without skipping the other mechanisms.
  { file: 'sts_user_activity_gnap.js', browser: false, testPeer: true },
  // AN OAUTH GRANT REVOKED IS CAEP's session-revoked, AND CIBA AND THE
  // PRE-AUTHORIZED OFFER ARE SESSION-PRESENTED (#239, #240, 2026-09-26):
  // /oauth2/revoke (user), a refresh replay (risk-level-change and policy),
  // /admin-api/tokens (admin), a CIBA approval and its tokens on the
  // approving session, and the OpenID4VCI offer a person makes on
  // /portal/wallet (#589). `local: true`: this repository's own
  // transmitter.
  { file: 'sts_caep_oauth_grants.js',    browser: false },
  // AN OPENID4VCI PRE-AUTHORIZED CODE NAMES ITS PERSON (#158, 2026-10-05): a
  // cross-device offer redeemed by an anonymous wallet gives an access token
  // whose `sub` is the person's ID Token `sub` — in development for an
  // offer made before the person had an entry — and whose `client_id` is
  // the anonymous wallet's defined value. `local: true`: this repository's
  // own credential issuer.
  { file: 'sts_oid4vci_preauth_subject.js', browser: false },
  // RISC ON ITS OWN (#146, 2026-09-22): a reset link marked compromised
  // (account-credential-change-required, recovery-activated,
  // credential-compromise), a disable's reason, an address recycled, and the
  // account holder's section 2.8 opt-out on /portal/signals through the
  // scheduler job. `local: true`: this repository's own transmitter and
  // portal, in a throwaway realm.
  { file: 'sts_risc_acts.js',            browser: false },
  // RISC, THE HOLDER'S CHOICE, SETS AND RECOVERY (#233, #234, #235,
  // 2026-09-26): a register reset and clear keep a pending and an effective
  // opt-out; every value of mail, telephoneNumber and mobile compared as a
  // set over SCIM (a second address, a mobile, a removal, its recycling);
  // a first and a changed address, an activation link for somebody who
  // exists and a recovery code spent at sign-in. `local: true`: this
  // repository's own transmitter, portal and sign-in, in a throwaway realm.
  { file: 'sts_risc_register_recovery.js', browser: false },
  // CREDENTIAL SIGNALS FROM THE DOORS #231, #236 AND #237 CLOSED
  // (2026-09-26): an EAB key, a SCEP challenge and a self-issued subject
  // made and removed; a key pair revoked for keyCompromise (RISC
  // credential-compromise x509); and over LDAPS a credential attribute
  // refused (53) for an administrator, a userPassword delete (revoke) and
  // pwdReset (account-credential-change-required). `local: true`: this
  // repository's own transmitter and directory, in a throwaway product realm.
  { file: 'sts_credential_signals.js',   browser: false },
  // SHARED SIGNALS ABOUT AN APPLICATION (#221 P5, 2026-10-06): a receiver
  // adds an application (SSF's complex subject, `application` opaque
  // client_id) to its poll stream, the application's client secret is
  // rotated on /admin-api, and ONE credential-change (client-secret, update)
  // about the application arrives; another application's does not.
  // `local: true`: this repository's own transmitter and management API, in
  // a throwaway realm.
  { file: 'sts_application_signals.js', browser: false },
  // SERVICE ACCOUNTS (#221 P1, P2, P4): the flag through /admin-api, the
  // users list's tag and filter, the third policy kind, Rotate now's
  // refusals and Monitoring → Service accounts. `local: true`: this
  // repository's own management API, in a throwaway realm.
  { file: 'sts_service_accounts.js',     browser: false },
  // THE SCHEDULER (#49, 2026-09-22): Monitoring → Scheduler and GET
  // /admin-api/scheduler agree, Run now runs once on the leader, a realm's
  // token is confined, and in the `cluster` mode both nodes name one leader
  // and a step-down hands it over. `local: true`: this repository's own
  // /admin and /admin-api.
  // ITS OWN WATCHDOG (2026-11-03). Sections 6 and 7 poll every node's full
  // job list until they agree, and a realm job has a row per realm, so the
  // job's time grows with the realms the jobs before it leave standing:
  // 185 s, 220 s and 272 s in three cluster runs, then cut off at the
  // default 300 s in section 7. Asking one realm's rows would make it
  // constant; until then the bound says what it costs.
  { file: 'sts_scheduler.js',            browser: false, local: true,
    timeoutMs: 600000 },
  // MONITORING → WORKER POOLS (#327, 2026-09-28): GET /admin-api/worker-pools
  // answers the request and surface pools with the seven figures, adding
  // up, drawn by the front process; no post-quantum pool since #363; the
  // page and its ?format=json agree; a realm's token is refused.
  // `local: true`: this repository's own /admin and /admin-api.
  { file: 'sts_worker_pools.js',         browser: false },
  // MONITORING → NODE HEALTH (#329, 2026-09-28): GET /admin-api/node-health
  // answers the container's CPU and memory (read, or unavailable in a
  // sentence) and every process's memory, the totals the rows' sum, the
  // workers of /admin-api/worker-pools each listed; the page and its
  // ?format=json; a full garbage collection on demand, front, all and one
  // thread (#611); a realm's token is refused both. `local: true`: this
  // repository's own /admin and /admin-api.
  { file: 'sts_node_health.js',          browser: false },
  // RISK DATASETS AND THE FAILURE HISTORY (#62 P1, 2026-09-22): an operator
  // list imported, looked up, refused on a bad SHA-256, replaced and rolled
  // back — through the balancer in `cluster`, so both nodes follow — and a
  // refused SCIM Basic password recorded under a digest, never the name.
  // `local: true`: this repository's own /admin and /admin-api.
  { file: 'sts_admin_risk.js',           browser: false },
  // A RISK DATASET UPLOADED AS A FILE (#215): a synthetic .gz and .zip
  // through the console's multipart form (a real session and CSRF token)
  // and through POST /admin-api/risk/upload, each watched from loading to
  // active, and the refusals — over the cap, a zip of two files, a bomb, a
  // missing token, the wrong body type. `local: true`: this repository's own
  // /admin and /admin-api.
  { file: 'sts_admin_risk_upload.js',    browser: false },
  // AN ANNOUNCEMENT TO EVERYBODY SIGNED IN (#1086): the broadcast page's
  // view, a refusal, the send to the three receiver streams, and an open
  // console tab's ask finding it once the internal poll has collected it —
  // through the balancer in `cluster`. `local: true`: this repository's own
  // /admin-api.
  { file: 'sts_broadcast_announcement.js', browser: false },
  // POST-LOGIN ACTIVITIES (#1096): in a throwaway realm, the policy's kind
  // on GET /admin-api/policies, off by default; then on, a person with no
  // passkey invited to register a post-quantum one is held at
  // /authn/post-login with no session, Skip starts the held session and the
  // code reaches the client, and the next sign-in is not asked; a named
  // profile a group names (#1239), not deleted while named. `local: true`: this repository's own /authn
  // and /admin-api.
  { file: 'sts_post_login_activity.js', browser: false },
  // THE MAIL-ENCRYPTION ACTIVITY (#2009 P2): in a throwaway realm, a person
  // whose mail is S/MIME to an RSA certificate (made here with openssl)
  // held at /authn/post-login once the policy's mail block is on; the
  // passkey act and an RSA certificate refused at that step, an OpenPGP
  // challenge drawn on it, and an ML-KEM certificate finishing it, the code
  // reaching the client and the next sign-in not asked. `local: true`: this
  // repository's own /authn and /admin-api.
  { file: 'sts_post_login_mail.js', browser: false, local: true },
  // THE POST-LOGIN PIV RE-ISSUE (#2009 P3): the PIV block off then on, the
  // sign-in held for a piv-auth certificate due for renewal, the step's
  // refusals, a new 9a certificate enrolled with its import command, and
  // Continue starting the held session. `local: true`: this repository's
  // own /authn and /admin-api.
  { file: 'sts_post_login_piv.js', browser: false, local: true },
  // DYNAMIC SELECTABLE ROLES (#1072): a dynamic role made and given its
  // ALFA eligibility policy over /admin-api, the administrator's test, the
  // sign-in screen's box, the role step (a fabricated role refused, the
  // offered one chosen), the ID Token's roles claim carrying it only when
  // chosen, a person the policy does not permit offered nothing, and the
  // box turned off by appDynamicRoleSelection. `local: true`: this
  // repository's own /authn, /oauth2 and /admin-api.
  { file: 'sts_dynamic_roles.js', browser: false, local: true },
  // GOOGLE'S ANDROID ATTESTATION STATUS LIST (#256): a synthetic list
  // uploaded through POST /admin-api/risk/upload with no terms to accept,
  // active with a row per REVOKED or SUSPENDED entry, named by
  // /admin-api/device-registration's androidStatus on every process; a
  // document that is not the list refused; a newer list replacing it.
  // `local: true`: this repository's own /admin-api.
  { file: 'sts_android_attestation_status.js', browser: false },
  // MONITORING → GEOLOCATION (#255, 2026-09-26): the live window counting
  // this job's own sign-in, every window and level in its shape with every
  // count at or over risk.geoMinimumCount or held back, the four refusals,
  // and the page — drawing.map, the outlines file, the map the console's
  // bundle lays out from them (#444 phase 2b) with no script, the zoom
  // trail, the outlines credited, ?format=json the API's answer. Loads no
  // dataset.
  // `local: true`: this repository's own /admin and /admin-api.
  { file: 'sts_admin_geolocation.js',    browser: false },
  // EVERY CLOSED SET AN ADMINISTRATOR CAN TYPE INTO (#86, 2026-09-26): each
  // enum the OpenAPI document declares — request bodies, query parameters —
  // refused outside its set with the one sentence, and accepted from it
  // without the operation running; each console control a set is registered
  // for refused as a real form; each runtime enum setting refused through
  // both doors. Discovered from the document, never listed. `local: true`:
  // this repository's own /admin and /admin-api.
  // ITS OWN WATCHDOG (run 21): about 1,300 refusals sent one at a time, so
  // its time is the stack's latency times that count. In cluster mode it
  // took 142-175s in runs 17-20 and every section took twice as long in
  // run 21, which reached the 300s default during section 4 and was killed.
  // 900s is the bound the other whole-document walks carry.
  { file: 'sts_admin_closed_sets.js',    browser: false,
    timeoutMs: 900000 },
  // SIGNING KEY ROTATION OVER HTTP (#42/#48, 2026-09-22): the refusals, a
  // rotation keeping the retired key verifying, the /admin/keys Rotate form,
  // and an emergency after which an earlier token is refused — in a
  // throwaway realm, so the emergency signs nobody else out. `local: true`:
  // this repository's own /admin and /admin-api.
  { file: 'sts_key_rotation.js',         browser: false },
  // DATA ENCRYPTION KEY ROTATION (#391 P2): POST /admin-api/encryption's
  // two acts followed to their runs' ends, or their 400 where the data keys
  // are derived per run. It rotates one class of the default realm's keys,
  // which changes nothing another job can see: a value sealed under either
  // key opens. `local: true`: this repository's own /admin-api. Its own
  // watchdog (2026-10-13): two whole-store passes may take ten minutes each
  // on two nodes, past the 300 s default.
  { file: 'sts_data_keys.js',            browser: false,
    timeoutMs: 1500000 },
  { file: 'sts_signer_groups.js',        browser: false },
  // THE CONSOLE AND THE PORTAL RENEW THEIR TOKENS INSIDE THE SAME SESSION
  // (2026-09-12). Both surfaces are this repository's own, and section 5 waits
  // out a sixty-second sign-on session, which is why the watchdog is raised.
  { file: 'sts_hosted_surface_renewal.js', browser: false,
    timeoutMs: 420000 },
  { file: 'sts_jws_verification.js',     browser: false },
  { file: 'sts_route_inputs.js',         browser: false },
  { file: 'sts_global_logout.js',        browser: false },
  // A WATCHDOG OF ITS OWN (2026-09-27): it calls all 766 method/path pairs
  // and follows every link, and in the cluster mode it runs beside the bulk
  // loads' lane on two nodes and one postgres — 25 s on 09-24, before the
  // lanes, then 101 s, 138 s and over 300 s, killed with nothing wrong.
  // Single-node stays under 30 s.
  { file: 'sts_metadata.js',             browser: false,
    timeoutMs: 900000 },
  // THE DOCUMENTS THEMSELVES, as opposed to the index that lists them
  // (2026-09-10). `sts_metadata.js` drives /admin/sts-metadata and signs
  // into the console to do it; this one holds every metadata document the
  // protocol families publish — nineteen of them — and holds NOTHING ELSE:
  // no cookie, no Authorization header, no certificate. Two jobs because
  // they fail for opposite reasons: one goes red when the index and the
  // router disagree, the other when a document a client must read before it
  // can authenticate stops answering somebody who cannot yet authenticate.
  // It is `local: true` on sts_route_inputs.js's argument — its coverage
  // check reads this working tree's own PROTOCOLS table.
  { file: 'sts_metadata_anonymous.js',   browser: false },
  { file: 'sts_portal_sessions.js',      browser: false },
  { file: 'sts_portal_backup_codes.js',  browser: false },
  { file: 'sts_portal_directory_attributes.js', browser: false },
  // RFC 6238, over HTTP. `local: true` on sts_portal_sessions.js's argument —
  // it drives this service's own /portal, /admin and /admin-api. It is NOT
  // covered by tests/totp.js beside it and the split is worth knowing: that
  // file checks the ARITHMETIC against both RFCs' published vectors and sends
  // no request, and this one computes a code with an implementation of its own
  // and asserts that the DOORS are wired up. Neither implies the other.
  { file: 'sts_portal_totp.js',          browser: false },
  // THE PERSON'S OWN RFC 7523 SIGNING KEY (2026-09-12). `local: true` on the
  // job above's argument: it drives this repository's own /portal and
  // /admin-api. It is the SEAM between four modules that are each asserted
  // apart in process — the page renders and writes, common/pki.js issues,
  // common/person_assertions.js seals and resolves, and
  // oauth-oidc/assertion_grant.js verifies — and the one claim none of them
  // can make alone: the PEM this page shows once obtains a token as its holder
  // and obtains nothing as anybody else.
  { file: 'sts_portal_signing_key.js',   browser: false },
  // THE SECRET STORE (2026-09-12). `local: true`: it drives this repository's
  // own /admin-api. It asserts the half `openbao/seed.js` cannot — that the
  // RUNNING SERVICE took the path the store was built for.
  //
  // **IT HAS TWO GATES AND THE FIRST VERSION HAD ONE**, which cost two of the
  // three modes. The DATABASE PASSWORD comes out of the store in EVERY mode,
  // because the compose file's connection string carries none at all; the
  // KEY-ENCRYPTION KEY is only read where the keystore is ON. Gating the whole
  // file on "is anything coming from vault" therefore ran the key half in
  // `memory` and `postgres` and failed with `no key was read at all` about a
  // service behaving exactly as those modes define. It skips whole against a
  // service with no stack behind it, and runs the database half alone where
  // the keystore is off — saying which it is doing either way.
  { file: 'sts_secret_store.js',         browser: false },
  // RFC 7521 / RFC 7523 (2026-09-10). `local: true` on the THIRD argument
  // `tests/CLAUDE.md` gives and at its plainest: every assertion spans an
  // AUTHORING door and a PROTOCOL door. A signing key pair does not exist
  // until `/admin-api/pki` issues one and an assertion issuer is not trusted
  // until `oauthAssertionIssuer` is written through
  // `/admin-api/applications` — so there is no question worth asking
  // `/oauth2/token` until both have been used, which is the shape
  // `sts_xacml_endpoints.js` has with a repository that starts empty.
  //
  // It is NOT covered by `tests/pki.js` or `tests/assertion_grant.js` beside
  // it, and the split is the usual one: those two assert what the MODULES
  // decide — the path check, the ninety-six encryption combinations, the
  // twelve claims that may never reach a token — and send no request, so
  // neither can see a grant that is registered and unreachable or a key pair
  // written to the wrong six attributes.
  // SECTION 13 SINCE 2026-09-11 IS A PERSON AS THE ISSUER, and it is in this
  // job rather than one of its own because it is the same grant at the same
  // endpoint with one field different on the issue — a second job would be a
  // second place to keep the realm, the CA and the signer in step.
  { file: 'sts_jwt_bearer_grant.js',     browser: false },
  // RFC 7521 / RFC 7522 (2026-09-11), the SAML 2.0 profile of the same
  // framework. `local: true` on the job above's argument word for word — the
  // key pair comes from `/admin-api/pki` and the trust decision from
  // `/admin-api/applications`, so there is no question worth asking
  // `/oauth2/token` until both of this repository's own doors have been used.
  //
  // AFTER `sts_jwt_bearer_grant.js` on purpose, and it is the ONE ordering
  // here that is about an assertion rather than about state: section 6 of this
  // job presents each profile's key pair at the OTHER profile's grant, which
  // is the claim the whole feature rests on. Reading the JWT job's result
  // first is what tells a reader of the report that the RFC 7523 half was
  // already green when the crossing was refused.
  //
  // It is NOT covered by `tests/saml_assertion_grant.js` beside it, on the
  // usual split: that file asserts what the MODULE decides — the eleven items
  // of section 3 as a table, the two attribute sets read out of the source —
  // and sends no request, so it cannot see a grant that is registered and
  // unreachable, a metadata member that promises what the endpoint refuses, or
  // a console control that issues for the wrong profile.
  { file: 'sts_saml2_bearer_grant.js',   browser: false },
  // WHAT A SAML PROVIDER NOBODY REGISTERED CAN CAUSE (#112, 2026-09-23): the
  // per-provider paths of both profiles are 404 in a product realm and minted
  // in a development one, and a Metadata Query lookup an anonymous
  // AuthnRequest starts — against this job's own responder — registers the
  // entity in development and asks nothing in product with no trust anchor.
  // `local: true`: this repository's own identity provider and /admin-api,
  // in two throwaway realms.
  { file: 'sts_saml_unregistered.js',    browser: false },
  // WHO MAY START A SAML SIGN-IN, OVER THE WIRE (#715): #711's contract —
  // SAML 2.0's unsolicited Response and SAML 1.1's TARGET-only link off
  // until an application or the realm opts in, the service provider's own
  // start refused per application, the relying party in the logout
  // inventory, the mechanism re-prompt's one trip — in a realm of its own
  // in the process's mode, so `single-node` and `cluster` run it in product
  // with real passwords and registered addresses. `tests/saml_initiation.js`
  // holds the same in process, and the risk step-up HTTP cannot set up.
  // `local: true`: this repository's own identity providers and /admin-api.
  { file: 'sts_idp_initiated_saml.js',   browser: false },
  // THE CRL AND OCSP ENDPOINTS, AND THE REVOCATION PANE (2026-09-11).
  // `local: true` on the FIRST of `tests/CLAUDE.md`'s two questions: most of
  // what it drives is `/admin-api/pki` and a pane on `/admin/pki`, and the
  // tree that adds a control to that console is the tree that should go red
  // when the control loses its operation.
  //
  // AFTER the two assertion-grant jobs on purpose, and it is an ordering about
  // STATE: both of those issue key pairs from this hierarchy, so by the time
  // this job runs each authority has leaves to revoke. Running first would
  // leave it asserting against whatever the startup happened to certify, which
  // is fewer certificates and a narrower test for no reason.
  //
  // It is NOT covered by `tests/pki_revocation.js` beside it, on the usual
  // split — that file holds the REGISTER and the two documents, in process,
  // with an OpenSSL-built request and an OpenSSL verification of the CRL, and
  // sends no request. Four things only a socket can show: that the four
  // endpoints answer with NO CREDENTIAL while the console page stays gated
  // (a revocation list behind an admin gate is a revocation nobody acts on,
  // and that is one line of middleware away from being true); that the media
  // types are what a revocation client dispatches on; that the DER survives
  // the transport rather than arriving stringified, which every in-process
  // assertion about its structure would still pass; and that the console's
  // two controls reach the register at all.
  { file: 'sts_pki_revocation.js',       browser: false },
  // A CERTIFICATE AUTHORITY BUILD THAT ANSWERS AT ONCE (#1651): the run a
  // worker queued, started by the real leader and polled to its answer.
  { file: 'sts_pki_async_build.js', browser: false, local: true },
  // EVERY REVOCATION ADDRESS EVERY CERTIFICATE NAMES, FOLLOWED AS WRITTEN, IN
  // EVERY TRUST REALM (2026-09-13). `local: true` on `tests/CLAUDE.md`'s third
  // kind: whether an address inside a certificate answers from where the
  // runner stands is decided by how the LAUNCHER published this stack's ports
  // and told the service which ones it got — `PKI_DISTRIBUTION_PORT`,
  // `PKI_DISTRIBUTION_LDAP_PORT` or a whole `PKI_DISTRIBUTION_BASE_URL` — and
  // no copy over there could hold that. The job beside it built its paths by
  // hand and was green while every certificate named a port nothing answered
  // on; this one rewrites nothing, and holds each CRL, OCSP answer and
  // caIssuers certificate to RFC 5280, RFC 4516/4523, RFC 5019 and RFC 6960.
  // A WATCHDOG OF ITS OWN (2026-09-27): it walks EVERY realm the jobs before
  // it left standing, so its time grows with the suite — 125 s with 44
  // realms, 250 s with 64 and over 300 s with 68 in the cluster mode, where
  // it was killed in section F with nothing wrong.
  //
  // **25 MINUTES SINCE RUN #300 (2026-11-15)**, where the cluster mode killed
  // it at 900 s in section G with every check before it passed. It was not
  // waiting on anything: G had followed 1244 of 1361 authorities at a steady
  // 4.8 a second, about 25 s from the end. Run #250 took 521 s over 1291
  // authorities in 92 realms, run #300 had 1361 in 97 (+5 %), and every
  // section ran 1.5-2.1x slower (B 174 s -> 335 s, F 130 s -> 227 s, G
  // 7.3 -> 4.8 authorities a second) — the band the whole cluster mode moved
  // in on that runner (sts_directory_bulk_load_scim 1.8x, sts_scim_conformance
  // 1.9x), with node B at 97.5 % CPU. Its cost is LINEAR in the authorities:
  // each CRL, OCSP answer and caIssuers certificate is found by (scope, ca)
  // and built for that authority alone (common/pki_revocation.js
  // authorityFor()), with no read barrier refused (no STS-STORE-0039 on
  // either node while it ran). So the leash grows with the suite's realms,
  // not the service.
  { file: 'sts_pki_distribution_points.js', browser: false,
    reuseConnections: true, timeoutMs: 1500000 },
  // THE POSTGRESQL METRICS PAGE (2026-09-11). `local: true` on the first of
  // `tests/CLAUDE.md`'s two questions — it drives `/admin/database` and
  // `/admin-api/database`, and the tree that adds a page to that console is
  // the tree that should go red when the page stops answering.
  //
  // **IT IS THE ONLY JOB IN EITHER SUITE THAT ASSERTS ANYTHING ABOUT THE
  // DATABASE'S OWN CATALOG**, and the only one whose subject is a surface
  // whose SHAPE this repository does not decide: the page draws the columns
  // PostgreSQL hands back, so what a test can hold is that they arrive and
  // never which ones. `tests/database_metrics.js` beside it holds everything
  // that needs no server — every statement a read, the probe table against
  // the page's sections — and can assert none of this.
  //
  // **IT SKIPS RATHER THAN FAILS WHEN `persistence.mode` IS NOT `postgres`,
  // AND THAT IS A NARROW EXCEPTION THIS SUITE OTHERWISE REFUSES.** The
  // standing rule is that a job which cannot run FAILS naming what it needed,
  // because a skip is how a suite comes to report green having driven
  // nothing. What earns the exception is that this one cannot arrange its own
  // precondition at all: `persistence.mode` is RESTART-ONLY — the store is
  // opened before the listener binds — so unlike a job that needs a realm or
  // a setting, there is no door it could knock on. It says so in the log and
  // still asserts the no-database sentence on the way past, which is the half
  // that IS true of a memory-mode service.
  { file: 'sts_database_metrics.js',     browser: false },
  // THE TWO SECOND-FACTOR MECHANISM PAGES AND THE ROSTER THAT ABSORBED
  // /admin/mfa (2026-09-10). `local: true` on sts_portal_totp.js's argument
  // one step further along: every assertion in it is about this service's own
  // console or its /admin-api, and the tree that MOVES a control is the tree
  // that should go red when the control lands nowhere.
  //
  // It is NOT covered by tests/webauthn_policy.js beside it and the split is
  // the usual one: that file asserts what the settings module DECIDES — none
  // of which is reachable over HTTP — and this one asserts that any of it
  // reaches a page, an operation and a button. A settings group whose page was
  // renamed and now has none is invisible in process and obvious in a request.
  //
  // AFTER sts_portal_totp.js on purpose: that job enrols an authenticator and
  // clears it, and this one asserts a clear REFUSES for somebody holding
  // nothing. Running before it would be asserting against a person this job
  // created, which is what it does; running after leaves that unchanged and
  // keeps the two clears in the order a reader of the report expects.
  { file: 'sts_second_factor_pages.js',  browser: false },
  // A REAL WEBAUTHN CEREMONY AGAINST THE SIGN-IN SCREEN (2026-09-10), and the
  // job that proves the two credential stores became one. `local: true` for
  // sts_consent.js's third reason: the ceremony is a protocol surface and
  // would sit happily in the parent suite, and what makes the claim worth
  // anything is reading the credential back out of `GET /admin-api/users` —
  // this repository's own API, and the register the sign-in screen consults.
  //
  // It carries an AUTHENTICATOR of its own — a real P-256 key, real CBOR, a
  // real signature — rather than importing `authn/webauthn.js`, on
  // sts_dpop.js's rule: two ends of one exchange from one implementation would
  // make a shared misunderstanding pass.
  //
  // AFTER the pages job because that one asserts a clear REFUSES for somebody
  // holding nothing, and this one enrols a key and clears it. Reversed, the
  // pages job would be asserting against this job's person.
  { file: 'sts_webauthn_second_factor.js', browser: false },
  // BACKUP KEYS (2026-09-10): two enrolled from /portal/keys, the first taken
  // away, the second still signing them in. `local: true` on the job above's
  // argument — the ceremony is driven at this repository's own portal and the
  // credential is read back out of its own API — and it carries its own
  // AUTHENTICATOR for `sts_dpop.js`'s reason, three of them in fact: the
  // original, the backup, and one that is never enrolled.
  //
  // AFTER `sts_webauthn_second_factor.js`, which asserts the SIGN-IN door's
  // enrol-on-first-use path. This one needs `/portal/keys` to be the door and
  // would otherwise be asserting against a store the other job is still
  // filling.
  { file: 'sts_portal_backup_keys.js',   browser: false },
  // PASSKEYS AS DISCOVERABLE CREDENTIALS (#474): a passkey registered
  // through an activation link under a minted user handle, then signed in
  // with and no username — all in a throwaway realm of its own, whose own
  // passkey policy (#527) allows it, so the change reaches no screen
  // another lane loads.
  // `local: true`: this repository's own sign-in screen and API.
  { file: 'sts_passkey_usernameless.js', browser: false },
  // A CLASSICAL PASSKEY AND A POST-QUANTUM ONE SIDE BY SIDE (#643): both
  // enrolled at `/account-api/keys` in a throwaway realm with
  // `webauthn.pqcAlongsideClassical` on, each lane's handle, algorithms and
  // name, the Signal API's data per lane, and a usernameless sign-in with
  // either. A realm of its own, because the switch changes every passkey
  // enrolment in its realm.
  // `local: true`: this repository's own portal, sign-in screen and API.
  { file: 'sts_passkey_dual_lane.js', browser: false },
  // MANY PEOPLE, ONE PASSKEY EACH, THROUGH THE MANAGEMENT API (#957).
  // POST /admin-api/users/create, then begin-passkey-enrolment and
  // finish-passkey-enrolment with a software authenticator. A throwaway
  // realm: adminEnrolment must not come on in the default realm. Not lane
  // `bulk` — that lane is the five-thousand-person timings, and this job
  // does not share BULK_USERS. `local: true`: this repository's own API.
  { file: 'sts_passkey_bulk_enrolment.js', browser: false },
  // A POST-QUANTUM PASSKEY REQUIRED (#718): the passkey policy's
  // postQuantumRequired set through `/admin-api`, then an ES256 key and an
  // ML-DSA-65 key (no lane on its row) each signing in, the save refused
  // where no ML-DSA is offered, the portal's and the console's warnings and
  // enrolment narrowed to ML-DSA. A realm of its own, because the row holds
  // every passkey in its realm. `local: true`: this repository's own API,
  // portal and sign-in screen.
  { file: 'sts_passkey_post_quantum_required.js', browser: false },
  // AN APPLICATION'S PASSKEY POLICY (#609): the named passkey policies
  // naming an application, read back through `GET /admin-api/applications`'s
  // `page.passkeyPolicies` in precedence order with the one that applies
  // marked, and the policy page's application search over the Applications
  // list, its Add saved by identifier. `local: true`: this repository's own
  // API. In a throwaway realm, because named policies change what a sign-in
  // gets. #940 adds profile registration algorithms and modes, verifies
  // their ordered save/read, and refuses classical-only beside
  // postQuantumRequired.
  { file: 'sts_passkey_policy_application.js', browser: false },
  // POLICY EXPORT AND IMPORT (#1713): two throwaway realms, an export
  // signed under the exporter's Policy Export Signing CA with its whole chain,
  // its own realm trusting it, the importer asked first, a yes pinned to the
  // Issuing CA shown, the chain in the importer's signer truststore and the
  // profile read back. `local: true`: the console's API is ours.
  { file: 'sts_policy_transfer.js', browser: false },
  // A SECURITY KEY'S ATTESTATION, VERIFIED (#105): keys enrolled at
  // /portal/keys in a throwaway realm with statements this job makes — an
  // x5c packed statement under a root minted at run time and configured as
  // the realm's anchor, a self attestation, a forged one, none — under
  // require-trusted, an AAGUID allow-list and verify-if-present, and what
  // each proved read back from /portal/keys, /admin-api/users and the
  // console. `local: true` on the first question: the portal, the API and
  // the console are this repository's. After the backup-keys job, for the
  // same reason that one follows the sign-in job.
  { file: 'sts_webauthn_attestation.js', browser: false },
  // THE FIVE PASSWORD-ONLY DOORS AND APP PASSWORDS (#101, 2026-09-22): a
  // second-factor person's own password refused at an LDAPS bind, a WS-Trust
  // UsernameToken, SCIM, SSF and EST Basic in product — with a wrong
  // password's answer, byte for byte — and accepted in development; an app
  // password made on /portal/app-passwords and on /admin-api accepted only at
  // its doors, never at the sign-in screen, revoked with a CAEP
  // credential-change. `local: true` for the ownership reason: the portal
  // page, the API operations and the five doors are this repository's. In a
  // throwaway realm, so the settings it moves (authn.passwordAloneDoors) move
  // nobody else's; it reaches 636 as `sts_ldaps.js` does.
  { file: 'sts_second_factor_doors.js',  browser: false },
  { file: 'sts_pki_workbench.js',        browser: false },
  // AN APPLICATION'S CREDENTIALS (2026-09-13): its key pair replaced by an
  // issue from this realm's CA or by an uploaded certificate — an external
  // authority's with its full chain — and its client secret regenerated.
  // `local: true` on the first of `tests/CLAUDE.md`'s questions: the controls
  // are this console's and their operations this API's, and the assertion
  // spans those doors and `/oauth2/token` — the replaced key refused, the
  // application's own accepted, the old secret refused in RFC 9700 mode.
  { file: 'sts_application_credentials.js', browser: false },
  // AN APPLICATION AS AN LDIF FILE (#546): exported from one throwaway
  // realm without and with its credentials, imported into another, its
  // client secret getting a token there, and the same file again and one
  // carrying a derived attribute refused. `local: true` on the first of
  // `tests/CLAUDE.md`'s questions: the operations are this API's.
  { file: 'sts_application_ldif.js',     browser: false },
  // A PERSON'S RFC 7523 AND RFC 7522 KEY PAIRS (2026-09-13), the same
  // arrangement for the Credentials section of `/admin/users?user=`: issued
  // and uploaded through `/admin-api/pki` with `target=person`, and used at
  // `/oauth2/token` — a person's SAML assertion about themselves accepted and
  // about somebody else refused, the replaced key refused, the held key
  // accepted, one profile taken off leaving the other.
  { file: 'sts_user_credentials.js',     browser: false },
  // OAUTH 2.1 MODE (2026-09-13), on the third reason: the mode is a realm
  // setting written through `/admin-api/realms/create` and every assertion is
  // at `/oauth2/*` — a public client with PKCE and no token-request
  // redirect_uri getting a token where an RFC 9700 realm beside it refuses the
  // same request, and the refusals 2.1 adds.
  { file: 'sts_oauth21.js',              browser: false },
  // THE OAUTH 2.0 / OIDC MONITORING PAGE (2026-09-13), with RFC 9126 pushed
  // authorization requests as its first section. `local: true` on the first
  // question and the third reason: the page and its operations are this
  // console's and this API's, and the assertion that matters spans them and
  // `/oauth2/par` and `/oauth2/authorize` — a request pushed there is listed
  // and counted here, and one withdrawn here, through the API or a real
  // console form, is refused invalid_request_uri there.
  { file: 'sts_oauth2_monitor.js',       browser: false },
  // RFC 9470 STEP-UP AUTHENTICATION (2026-09-13), on the third reason: a
  // resource application's requirement and `oauth2.stepUpAcrValues` are
  // written through `/admin-api` and counted on the monitor, and every
  // assertion is at `/oauth2/*` — a one-factor session sent to sign in again
  // for acr_values=mfa, stepped up with a TOTP code enrolled at
  // `/portal/mfa`, and the challenge a resource server and UserInfo send.
  // After the monitor job, in a throwaway realm it leaves standing. The
  // resource server is the TEST PEER's since #586 (the service's stand-in is
  // development only, #585), so `testPeer: true`: SKIPPED, with the reason,
  // in a run with no peer.
  { file: 'sts_step_up.js',              browser: false,
    testPeer: true },
  // FAPI 2.0 HTTP Signatures at the resource servers (#178): a signed
  // request verified at /scim/v2 in a throwaway realm, its signed answer
  // verified by the job's own RFC 9421 code with the realm's published key,
  // the refusals, oauth2.httpSignatures and the client's
  // oauthHttpSignedRequests, both written through /admin-api.
  { file: 'sts_fapi_http_signatures.js', browser: false },
  { file: 'sts_roles.js',              browser: false },
  { file: 'sts_roles_builtin.js',        browser: false },
  // OWNED HERE SINCE 2026-10-05, TEMPORARILY (rcbj): rcbj/iya-sts#160 made the
  // SAML 1.1 responder answer only its own SourceID and send the empty
  // response for any artifact it does not hand over, and the parent's copy
  // still resolved a relying party's artifact at the unscoped responder and
  // expected Requester for a replay. Fixed here first; it goes back to the
  // parent with rcbj/id-proto-debugger#353, and this flag comes off then.
  { file: 'sts_saml11.js',               browser: false },
  // IDENTITY-PROVIDER-INITIATED SIGN-IN OVER THE WIRE (#715): `/launch/{app}`
  // for SAML 2.0, SAML 1.1, WS-Federation and OpenID Connect, the switches
  // set through /admin-api, the launch record /oauth2/authorize honours
  // (across nodes in `cluster`), the launch window waited out, and the links
  // /admin-api and /account-api carry. `tests/launch.js` is the in-process,
  // development-only half; this is the product-mode coverage. `local: true`:
  // the door and every API it is read through are ours. Its realm is left
  // standing; the one setting it changes it resets.
  { file: 'sts_idp_initiated_launch.js', browser: false },
  // Identity-provider-initiated WS-Federation sign-in over the wire (#715):
  // `/wsfed/initiate/{rp}` off by default, registered relying parties only,
  // no wreply, the registered reply address with wctx intact, the sign-out
  // inventory, the realm setting through /admin-api and the entry
  // overrides, in a throwaway realm in the run's mode — product in
  // single-node and cluster. `tests/wsfed_initiation.js` is the in-process
  // half, and holds the risk step-up HTTP cannot set up.
  { file: 'sts_idp_initiated_wsfed.js',  browser: false },
  // OWNED HERE SINCE 2026-09-21, when it was a byte-identical copy of the
  // parent's: its no-certificate case had to stop registering a signing
  // certificate in development (the service encrypts to one, so the in-clear
  // check could not pass), and rcbj's rule that day moved the writing of
  // protocol jobs here. The parent's copy is no longer the source of truth.
  // The body is still in the parent's style, not this repository's.
  { file: 'sts_saml_encryption.js',      browser: false },
  // Signs a UserInfo response and an ID Token with every advertised
  // algorithm, and one SLH-DSA-SHAKE-128s signature takes 190-310s under the
  // coverage run's instrumentation (2026-09-15). The job took 434s on a run
  // that passed and would be past the coverage watchdog's 900s on a runner
  // twice as slow, which is why it is raised — its own busy window, ten
  // minutes per request, is what reports a mock that has really stopped.
  { file: 'sts_userinfo_protected.js',   browser: false,
    timeoutMs: 1500000 },
  { file: 'sts_xacml_editor.js',         browser: true },
  { file: 'sts_xacml_endpoints.js',      browser: false },
  // THE AUTHZEN API OVER HTTP (#563, #1165): the interop Todo scenario in
  // ALFA, the doors, the batch and the metadata, in a realm of its own.
  // `local: true`: the API is ours.
  { file: 'sts_authzen.js',              browser: false },
  // EXTERNAL AUTHORIZATION (#3257): the gRPC method gateways call, asked on
  // the service's own port with a certificate the realm issued: the ready
  // rules of an MCP server, every refusal, one approved call and two hundred
  // at once. `local: true`: the API is ours. The realm is removed.
  { file: 'sts_authzen_ext_authz.js',    browser: false, local: true },
  // APPLICATION-SCOPED FINE-GRAINED AUTHORIZATION OVER HTTP (#564 P6): the
  // default policy (never root, withheld from the pull), the switch and its
  // coverage refusal, the token and authorization endpoints, the exchange
  // bound, a refresh after the policy changes, AuthZEN against the
  // application's policy, and the orphan — in a realm of its own.
  // `local: true`: the policies and the API are ours.
  { file: 'sts_fga.js',                  browser: false },
  // USER-MANAGED ACCESS 2.0 OVER HTTP (#1168 phase 7, #1196): both PAT
  // grants, registration, need_info, the claims interaction, the RPT and
  // its PCT, introspection with a PAT, request_submitted answered on the
  // portal, upgrade, revocation, an application as owner, the negatives and
  // uma.enabled off — the job as resource server and client, in a realm of
  // its own. `local: true`: UMA is ours.
  { file: 'sts_uma.js',                  browser: false },
  { file: 'sts_xacml_remote_pep.js',     browser: false,
    docker: true },
  // A REMOTE PEP REVERSE-PROXY CLUSTER BEHIND A LOAD BALANCER (2026-11-16,
  // rcbj: "add the reverse proxy cluster test. Model it after the two node
  // remote pep cluster we have on 8081"): two members on their own RFC 7523
  // keys, one cluster's routes in front of the companion's /pep-app, an
  // HAProxy sticky by source on 9543 and round robin on 9443 — public, a
  // role holder, an administrator and a person without the role, one route
  // edit and the audit, asserted by the SAME functions first against one
  // standalone PEP holding the document as its own and then against the
  // cluster through the balancer and on each member. The LAUNCHER provides the
  // topology (the `pep-cluster` profile, STS_TEST_PEP_CLUSTER_MODES), so it
  // runs in CI; with none it declines to run, saying why. Not `docker`: it
  // starts nothing. A realm of its own, left standing. `local: true`: the
  // remote PEP, its cluster and the proxy are ours. ITS OWN WATCHDOG
  // (2026-11-16): the listener table changes and observes about a hundred
  // settings at some ten seconds each, so the shared 300 s killed it two
  // listeners in, every row passing, on the first local memory run.
  { file: 'sts_xacml_pep_proxy_cluster.js', browser: false, local: true,
    timeoutMs: 2400000 },
  // #2026: an embedded remote PEP (#1206) on its own DPoP-bound tokens, as
  // the iya-pep package sends them: registration refused unbound, bound
  // elsewhere, with an unsupported protocol version and with mode on a
  // container (each code on the audit log), then accepted with kind,
  // application, mode and protocol version on /admin-api/xacml/peps; a
  // heartbeat's policyEvents, and the next heartbeat refused once the
  // binding moves; AuthZEN in central mode scoped to the bound application
  // (xacml_pep_embedded in process). In a realm of its own.
  { file: 'sts_xacml_pep_embedded.js', browser: false, local: true },
  // #2027: the policy pull scoped to a bound application, pulled as the
  // iya-pep package pulls it: an enforcing application's own policy to its
  // local PEP and nobody else, the root and its closure for one that
  // enforces nothing, the scope's own token (304, unmoved by a change
  // outside it), the refusals with their codes, and the row's pullScope
  // and audit (xacml_pep_scope in process). In a realm of its own.
  { file: 'sts_xacml_pep_scope.js', browser: false, local: true },
  // #2028: a policy change heard over Shared Signals. A deploy to the root
  // an application is decided by puts one pep-policies-changed SET on the
  // bound application's poll stream and none on another application's, and
  // ssfAllowedEvents naming only caep withholds it and lists the PEP in the
  // application's pepEventsExcluded (pep_policies_changed in process). In a
  // realm of its own.
  { file: 'sts_pep_policies_changed.js', browser: false, local: true },
  // THE SOCKETS AND DOORS A DEPLOYED CLUSTER IS MOST LIKELY TO BREAK
  // (2026-09-18): every one of these families was covered in process and by
  // nothing driven over the network, so a stack behind a load balancer said
  // nothing about them. Each drives its protocol against the address the
  // service is reached at, in both modes.
  { file: 'sts_ldaps.js',                browser: false },
  // WHO MAY READ WHAT OVER LDAPS, PER IDENTITY (#106, 2026-09-23): a product
  // realm and a development realm, each with people, groups, an application
  // and an administrator of its own, asked over 636 as a directory client
  // asks — so both modes are asserted whichever mode the stack runs in.
  { file: 'sts_ldap_read_authorization.js', browser: false },
  { file: 'sts_kerberos_spnego.js',      browser: false },
  // A PASSWORD ALONE IS NO TICKET FOR A TWO-FACTOR ACCOUNT (#173,
  // 2026-09-22): over TCP 88, the product refusal after the password
  // verified, RFC 6113 FAST armored by a host's TGT, RFC 6560 OTP with the
  // password as the PIN and the portal's own once-only step, and the RFC 8129
  // indicator in the tickets — with real MIT kinit where it is installed.
  // `local: true`: this repository's KDC, portal and API.
  { file: 'sts_kerberos_fast_otp.js',    browser: false },
  // A CERTIFICATE AS THE KERBEROS PRE-AUTHENTICATION (#179, 2026-10-05):
  // over TCP 88 in both modes, a smart-card logon certificate enrolled over
  // EST with a key made at run time, then real MIT `kinit -X` (hw-authent),
  // the password alone refused in product once a second factor is required,
  // another person's certificate a client name mismatch, and `kinit -n` as
  // FAST armor for `kinit -T` — the MIT half skipped where kinit or its
  // PKINIT plugin is absent. `local: true`: this repository's KDC and EST.
  { file: 'sts_kerberos_pkinit.js',      browser: false },
  // A PERSON'S KEYTAB (#59, 2026-09-22): from the administrator's reset, a
  // generated password and /portal/kerberos, each read with `klist -k` and
  // SIGNED IN WITH by MIT `kinit -k -t` and by `krb5_wire.js` using the
  // keytab's key — against the KDC at the published address, in both modes.
  { file: 'sts_kerberos_keytab.js',      browser: false },
  // #186 (2026-10-03): Kerberos S4U2Self, S4U2Proxy, forwarded TGTs and
  // PA-S4U-X509-USER over TCP 88, decided by the one delegation policy — the
  // job builds its own services (create-service) and people, so it runs in
  // either mode. It replaces, here, the parent's in-process delegation jobs,
  // which lose their fixture rules without a directory (kerberos/CLAUDE.md).
  { file: 'sts_kerberos_delegation.js',  browser: false },
  // KERBEROS TOKENS IN WS-TRUST AND THE TOKEN EXCHANGE (#658, 2026-11-03):
  // over TCP 88 and HTTP, in either mode (it builds its own services and
  // person): a person's AP-REQ for the service SPN as the WS-Trust
  // requester, an S4U2Proxy ticket inside ActAs, a GSS Kerberos token issued
  // for the back end and opened with its keytab, and the same ticket as an
  // RFC 8693 subject_token for an access token and for a Kerberos token.
  { file: 'sts_kerberos_tokens.js',      browser: false },
  // A KERBEROS SIGN-OUT OUTLIVES THE NEXT AS EXCHANGE (#111, 2026-09-23):
  // over TCP 88, a TGT from before a global sign-out refused
  // KDC_ERR_TGT_REVOKED, a new AS exchange straight after it accepted, the
  // old TGT and a renewal of it still refused, and restore-kerberos refused
  // in product — in both modes.
  { file: 'sts_kerberos_signout.js',     browser: false },
  // RC4-HMAC AND DIGEST MD5 ARE DEVELOPMENT'S (#182, 2026-09-23): over TCP
  // 88, an AS-REQ or TGS-REQ offering only rc4-hmac, an RC4 TGS subkey, an
  // RC4 initiator subkey at the acceptor and RC4 FAST armor refused in
  // product and working in development; no RC4 key in a product keytab; MIT
  // kinit restricted to rc4-hmac; krb5.enctypes naming 23 and
  // scim.digestMd5 refused in a product realm; SCIM Digest MD5 off by
  // default, and accepted in development only when turned on.
  { file: 'sts_kerberos_rc4.js',         browser: false },
  // #169 (2026-09-23): the krbtgt key, in a throwaway realm's KDC over
  // MS-KKDCP — rotate-krbtgt queued on the scheduler, a TGT outliving it
  // through the kept kvno, rotate-krbtgt-invalidate refusing every earlier
  // TGT 44, the scheduler's two jobs, and the console and the API agreeing
  // on the kvno — in both modes. `local: true`: this repository's KDC,
  // scheduler and API.
  { file: 'sts_kerberos_krbtgt_rotation.js', browser: false },
  // KERBEROS PAC CLIENT CLAIMS (#493): a throwaway realm with
  // krb5.pacClaims on, its claim set and one service's own row through
  // /admin-api, and a service ticket for each of two services opened with the
  // service's keytab — PAC_CLIENT_CLAIMS_INFO decoded by the claim ids the
  // API names, the service's own row in place of the realm's, none with the
  // setting off. `local: true`: this repository's KDC and API.
  { file: 'sts_kerberos_pac_claims.js',  browser: false },
  // SAMBA'S RAW KERBEROS KDC TESTS (#204, 2026-09-26): python/samba/tests/
  // krb5 from a pinned Samba built into the tests image (GPL-3.0, never
  // vendored), every module run unchanged by tests/kerberos-interop/
  // samba_krb5_driver.py against a throwaway development realm's KDC on TCP
  // 88 — the AD-only tests skipped by reason, every failure fixed or a
  // documented exception. `local: true`: this repository's KDC.
  { file: 'sts_kerberos_samba.js',       browser: false,
    timeoutMs: 900000 },
  // KERBEROS TRUSTS OVER /admin-api (#430 Phase 4): two throwaway trust
  // realms and the seven acts of /admin-api/kerberos/trusts between them —
  // add, pair, rotate-key with mirror (kvno and grace), disable, enable and
  // remove — each read back, every read searched for key material, and an
  // application's Across trusts panel in its applications answer.
  // `local: true`: this repository's trust records and API.
  { file: 'sts_kerberos_trusts_api.js',  browser: false },
  // HEIMDAL'S CLIENT TOOLS BESIDE MIT'S (#205, 2026-09-26): kinit, klist,
  // kgetcred, kvno, ktutil, gss-token and a Heimdal-GSSAPI curl, built into
  // the tests image from a pinned commit — AS and TGS per realm (FAST-armored
  // by Heimdal, hide-client-names), keytabs, FAST, RC4 by mode and SPNEGO at
  // /authn/spnego, in both modes. `local: true`: this repository's KDC.
  { file: 'sts_kerberos_heimdal.js',     browser: false },
  // Both gRPC surfaces over the network. Since #166 (2026-09-23) also the
  // Workload API's TCP port in product: refused where the network is not
  // declared to authenticate source addresses, and entries selecting this
  // job's own peer: address where it is.
  { file: 'sts_spiffe_grpc.js',          browser: false },
  // THE SPIFFE BROKER API (#170, 2026-09-23): a development realm and a
  // product realm's Broker endpoint over mutual TLS — refused without a
  // broker SVID, the reference refusals with their google.rpc.ErrorInfo, and
  // a process and a pod reference answered; the broker list through
  // /admin-api. `local: true`: this repository's endpoint and API.
  { file: 'sts_spiffe_broker.js',        browser: false },
  { file: 'sts_oid4vp_wallet.js',        browser: false },
  // SIOPv2 AS THE RELYING PARTY (#129, 2026-09-23): the Entity
  // Configuration, a key enrolled by an administrator and by proof, the
  // self-issued sign-in and its refusals, and the Verifier's form_post.
  // `local: true`: this repository's own door.
  { file: 'sts_siop.js',                 browser: false },
  // A PERSON'S DID (#693, 2026-11-03): a did:jwk proved and an administrator's
  // by value, the preferred DID, the `did` claim in the ID Token and at
  // UserInfo and never in the access token or introspection, left out for a
  // claims request without the scope, a pairwise client (until it opts in),
  // an undeclared client, a cleared preference and a disabled account; and
  // OpenID4VCI holder binding to the proved DID by a `kid` proof, with its
  // refusals. In a throwaway realm in the stack's mode. `local: true`: this
  // repository's claim, binding and enrolment.
  { file: 'sts_did_claim.js',            browser: false },
  // A did:web PROVED AT THE TEST PEER (#693, 2026-11-03): the peer's `did`
  // role (tests/peer/peer_did.js) publishes the document, and records each
  // fetch — enrolled by proof with its key pinned after one fetch, a token
  // failing its other checks dialling nothing, the sign-in, a key rotated
  // under the pin refused, proved again, a withdrawn document, and a
  // product realm never dialling the peer's private address. Needs the
  // peer (`testPeer`). `local: true`.
  { file: 'sts_siop_did_web.js',         browser: false,
    testPeer: true },
  // A did:web THIS REALM PUBLISHES FOR A PERSON (#1291, 2026-11-03): wallet
  // custody end to end over the sign-in surface — the wallet's round trip
  // with did_act=publish, the document at /users/<rid>/did.json, a sign-in
  // with the did:web — the two-proof key change and its refusals, versions
  // answered from the history, holder binding naming the version, realm
  // custody from the portal, the disabled account's 410 and its restoring,
  // and the person's and an administrator's deactivations. In a throwaway
  // realm in the stack's mode (product pins global.publicBaseUrl first).
  // `local: true`: this repository's feature.
  { file: 'sts_person_did.js',           browser: false },
  // A PERSON'S PROFILE PHOTO (#719, 2026-11-05): the upload's refusals, the
  // public address and its headers, the metadata gone, the portal's card, and
  // removal. Reaches the default realm's people only. `local: true`: this
  // repository's portal and account API.
  { file: 'sts_profile_photo.js',        browser: false },
  // THE NATIVE OID4VC WALLET (#694, 2026-11-04): rcbj/oid4vc-wallet (built
  // into the tests image, tests/Dockerfile's oid4vc-wallet stage) run as
  // this job's child from its command line — `accept`, `present
  // --approve|--refuse`, `self-issued` — with a throwaway HOME and its
  // storage key in a file, never a desktop key ring. In a throwaway realm on
  // a host of two labels (the runner maps `<host>.example.com`, since a
  // did:web cannot name `sts`): a portal offer accepted as a batch, each
  // copy's index VALID and on its portal row; an OpenID4VP sign-in approved
  // and refused; the JWK thumbprint, did:jwk and did:key enrolled, each
  // signing in, the thumbprint removed and refused (STS-VC-0091); a did:web
  // this realm publishes with the wallet's key, signing in; Remove all, every
  // index INVALID, the revoked copy refused (STS-VC-0072). `local: true`:
  // this repository's portal, issuer, Verifier and self-issued sign-in.
  { file: 'sts_oid4vc_wallet.js',        browser: false },
  // THE x509_san_dns AND x509_hash CLIENT IDENTIFIERS (#230, 2026-09-26):
  // each prefix's Request Object checked as a wallet checks it — the x5c
  // chain to the service Root, the signature, the dNSName or the hash — a
  // mismatch refused, the realm's own setting, and the Verifier refusing a
  // name that is not the Response URI's host. `local: true`: this
  // repository's Verifier.
  { file: 'sts_oid4vp_x509.js',          browser: false },
  // A POST-QUANTUM mdoc OVER THE WIRE (#2716, after #2687): a throwaway
  // development realm's oid4vci.mdocSigningAlgorithm set to ML-DSA-65 and
  // then ML-DSA-87-ES384; an mso_mdoc issued through OpenID4VCI to a device
  // key of the same algorithm, its MSO and its x5chain to the ML-DSA-87
  // IACA checked independently, presented by OpenID4VP with a DeviceAuth in
  // that algorithm and accepted; refused under the wallet compatibility mode
  // and with keys.postQuantumSigning off; ES256 named first, and ML-DSA-87
  // once the setting is unset (#3753). The wallet is mdoc_wallet_kit.js
  // (LOCAL_HELPERS). `local: true`:
  // this repository's issuer and Verifier.
  { file: 'sts_oid4vp_mdoc_pq.js',       browser: false, local: true },
  // OPENID CONNECT NATIVE SSO AND THE DEVICE REGISTER (#130, 2026-09-23):
  // the device secret and its ou=devices entry, the section 4 exchange and
  // its refusals, RFC 8693's token types, a session ending, revocation.
  // `local: true`: this repository's authorization server and API.
  { file: 'sts_native_sso.js',           browser: false },
  // THE DEVICE REGISTER (#164 phase 1, #218, 2026-09-26): a person's and an
  // application's device registered through /admin-api, the lists and their
  // filters and paging, keys added and refused, the bound, Monitoring →
  // Devices, Device registration and /admin/ldap/devices. `local: true`:
  // this repository's register and API.
  { file: 'sts_devices.js',              browser: false },
  // THE ADMINISTRATIVE SURFACE NEEDS A COMPLIANT REGISTERED DEVICE (#2179):
  // the one job that turns devices.requireCompliantDeviceForAdmin on (every
  // suite stack runs with it off), in a throwaway realm it removes when it
  // passes — unarmed admission, arming, the armed refusals, refresh,
  // programs and a program's recovery, over the HTTP console helper.
  // `local: true`: the policy, the console and the API are ours.
  { file: 'sts_admin_device_requirement.js', browser: false, local: true },
  // MONITORING → TLS CONNECTION (#597, 2026-10-12): `/tls`,
  // `/tls/forwarded` and the two open truststore acts unrouted; the console
  // page and its operation, `GET /admin-api/tls-connection`, describing a
  // request with no client certificate and its forwarding headers, and one
  // presenting a certificate whose Root this job added through
  // `/admin-api/tls/trust/add` (and removes again). `local: true`: this
  // repository's console and management API.
  { file: 'sts_tls_connection.js',       browser: false },
  // MONITORING → PASSKEYS (#942, 2026-10-23): the console page's shell,
  // `GET /admin-api/passkey-report`'s shape and gate, a group's population
  // (a person made here, in a group made here, counted and listed as
  // holding no passkey), the refused filters, the CSV and JSON export, and
  // Recount now queued on the scheduler. `local: true`: this repository's
  // console and management API.
  { file: 'sts_passkey_report.js',       browser: false },
  // PARANOID PKI MODE (#1360). `local: true`: this repository's settings and
  // console. The settings job writes the default realm's master for a moment
  // to prove the one row a request can reach at the client truststore, which
  // every listener reads, so it is `exclusive`.
  { file: 'sts_paranoid_pki_settings.js', browser: false, local: true,
    exclusive: true },
  { file: 'sts_paranoid_pki_console.js', browser: true, local: true },
  { file: 'sts_console_first_press.js', browser: true, local: true },
  { file: 'sts_paranoid_pki_tls.js', browser: false, local: true,
    exclusive: true },
  { file: 'sts_paranoid_pki_outbound.js', browser: false, local: true },
  { file: 'sts_paranoid_pki_signers.js', browser: false, local: true },
  { file: 'sts_paranoid_pki_attestation.js', browser: false, local: true },
  // DIRECTORY → POST-LOGIN ACTIVITIES (#1111, 2026-10-28; #1123): the
  // console page's shell, the five operations in the document and the gate,
  // the view and its group chooser, the refusals (a missing group 0530),
  // and a post-login activity narrowed to two groups made here started,
  // paused, resumed and ended. `local: true`: this repository's console and
  // management API.
  { file: 'sts_post_login_activities.js', browser: false },
  // EVERY POST-LOGIN ACTIVITY STARTED OVER /admin-api (#2009 P4): in a
  // realm of its own, the view offering all three, `pqc-mail-encryption`
  // and `piv-reissue` started for a group made here, refused twice for the
  // same people (0492), paused, resumed and ended; the passkey migration
  // beside them for the same group; an activity outside the three refused
  // by the schema. What each reminder says is in process
  // (`tests/post_login_started_kinds.js`).
  { file: 'sts_post_login_started_kinds.js', browser: false, local: true },
  // DIRECTORY → HARDWARE TOKENS (#1955 P1): the console page's shell, the
  // two operations in the document and the gate, the view's paging and
  // filters, and the lost-key act's refusals. The register's behaviour
  // with real tokens is tests/hardware_tokens.js, in process: nothing over
  // HTTP can make a token, which is recorded only from attestation.
  { file: 'sts_hardware_tokens.js', browser: false, local: true },
  // IMPORTED OATH TOKENS OVER HTTP (#1955 P4): a PSKC seed file made in the
  // run imported under its pre-shared key (the wrong key refused), listed,
  // assigned to a person, refused twice, retired by the lost-key act and
  // removed; no answer carries the secret, the key or an error code. What a
  // code does at a sign-in is tests/hotp.js and tests/oath_tokens.js.
  { file: 'sts_oath_tokens.js', browser: false, local: true },
  // IMPORTED OATH TOKENS WITH oathtool (#2062, umbrella #2055): a PSKC
  // file made in the run imported by the administrator, each token claimed
  // on the portal and used at /authn with codes OATH Toolkit's oathtool
  // computes from its seed — HOTP's counter moved and a reused code
  // refused, TOTP's spent step refused and the next one accepted — the
  // tokens on the entries (ldapsearch), and refused once reported lost.
  // `clientLab: true`: skipped where there is no lab.
  { file: 'sts_oath_oathtool.js', browser: false, local: true,
    clientLab: true },
  // YUBIKEY OTP AND YK-VAL 2.0 OVER HTTP (#1955 P5): a CSV and a client
  // made in the run, the verify endpoint's statuses and HMAC, and the
  // three settings put back on the realm this job created. The policy
  // row is tests/yubiotp.js, in process.
  { file: 'sts_yubiotp.js', browser: false, local: true },
  // YUBIKEY OTP THROUGH pam_yubico (#2061, umbrella #2055): Yubico's PAM
  // module in the client lab, driven by pamtester, asks /wsapi/2.0/verify
  // about OTPs Yubico's reference generator (ykgenerate) makes for a token
  // imported from a CSV made at run time: signed in, a replay, a forged
  // OTP and a wrong client key refused, the token on the entry (ldapsearch)
  // and, reported lost on the portal, refused and off it. `clientLab: true`.
  { file: 'sts_yubiotp_pam.js', browser: false, local: true,
    clientLab: true },
  // A YUBIKEY PIV KEY ATTESTATION OVER EST (#1955 P2), in a throwaway realm:
  // an attested request recorded as a hardware token, an attestation of
  // another key and of another slot refused, enrol-piv on /admin-api, and
  // escrow refused off, issued (or 503 without a key-encryption key) on,
  // and not recovered without PIV_KEY_RECOVERY. Its Yubico-shaped chain is
  // made at run time; the verifier's refusals in full are
  // tests/piv_attestation.js, in process.
  { file: 'sts_piv_attestation.js', browser: false, local: true },
  // PIV ON A CARD WITH THE CLIENTS A PERSON USES (#2059): a key generated
  // on the client lab's PIV card (PivApplet attesting as a YubiKey 5) and
  // attested, enrolled through the portal and EST, signing in over mutual
  // TLS (curl's PKCS#11 engine) and PKINIT (MIT kinit over OpenSC), the card
  // reported lost and both refused, a stock PivApplet card refused.
  // `clientLab: true`: skipped without CLIENT_LAB_URL (tests/CLAUDE.md,
  // *THE CLIENT LAB*).
  { file: 'sts_piv_card.js', browser: false, local: true, clientLab: true },
  // S/MIME MAIL DECRYPTED WITH THE KEY ON A PIV CARD (#2058): a 9d key on
  // the client lab's card, its attested certificate registered on the
  // portal as the person's S/MIME certificate, the service's mail delivered
  // to the lab's postfix over STARTTLS and opened by openssl cms through
  // OpenSC; without the card's key it cannot be. `clientLab: true`.
  { file: 'sts_piv_smime.js', browser: false, local: true, clientLab: true },
  // CERTIFICATE SIGN-IN PROFILES AND RFC 9440 OVER REAL HANDSHAKES (#2012):
  // an outside chain bound by issuer and serial through a realm's
  // certSignIn.profiles, outside the profile, a name binding refused without
  // lowAffinity, and a forwarded Client-Cert believed from the named proxy
  // only. Posts two test Roots to the client truststore and removes them;
  // every setting is the throwaway realm's. The logic in full is
  // tests/certificate_binding.js, in process. Since #2081 also every
  // stored binding method and email, each with the account disabled,
  // renewal under the same key and a new one, and an expired leaf; the
  // values worked out by openssl as docs/v1.3.x/configure-tls.md says.
  // Since #2089 revocation end to end (a leaf its CA's CRL lists, one whose
  // CRL is never published) in development and in a product-mode realm.
  { file: 'sts_cert_sign_in_profiles.js', browser: false, local: true },
  // THE CERTIFICATE SIGN-IN HANDOFF OVER A REAL SECOND LISTENER (#2081): a
  // throwaway realm's own listener on STS_TEST_REALM_LISTENER_PORT asking
  // for a certificate, certificate-sign-in mapped to it; the screen's link,
  // the listener's 303 back, the act on the main port, and the refusals
  // (used, another browser, a certificate bound to nobody, the option off);
  // and (#2089) with tls.mainPortDisableOptionalClientCertificate on, no
  // certificate arriving on the main port, a password sign-in completing
  // and the card still signing in through the listener. Exclusive: that
  // port is the one sts_realm_listener.js binds too, and section D changes
  // the main port for every connection.
  { file: 'sts_cert_handoff.js', browser: false, local: true,
    exclusive: true },
  // OpenPGP KEYS AND THE WEB KEY DIRECTORY OVER HTTP (#1955 P6): a key made
  // here registered through /admin-api/openpgp on its proof, and the
  // directory answering it on a domain only this job uses; the depth is
  // tests/openpgp_keys.js, in process.
  { file: 'sts_openpgp.js', browser: false, local: true },
  // OpenPGP MAIL BETWEEN TWO PEOPLE, THE KEY ON THE CARD (#2057, umbrella
  // #2055): the recipient's key generated on the client lab's OpenPGP card
  // (gpg --card-edit), the portal's challenge clear-signed on it,
  // registered and published; a sender finds it by name through the Web
  // Key Directory (gpg --auto-key-locate wkd, openpgpkey.<domain> on a
  // custom listener the job adds and takes away), encrypts and sends with
  // sendmail to the lab's postfix; decrypted on the card, and not with the
  // card out; this service's emailed code arriving PGP/MIME and decrypted
  // on the card; withdrawn, 404. `clientLab: true`. Holds port 443.
  { file: 'sts_openpgp_card_mail.js', browser: false, local: true,
    clientLab: true },
  // SSH USER CERTIFICATES OVER HTTP (#1955 P3): a key made here, issued
  // and revoked through /account-api, checked as an OpenSSH certificate
  // and a KRL without this service's own parser. The issuer's decisions
  // are tests/ssh_user_ca.js, in process. This job is not opt-in.
  { file: 'sts_ssh_user_ca.js', browser: false, local: true },
  // SSH USER CERTIFICATES AGAINST A REAL sshd (#2060, umbrella #2055):
  // OpenSSH in the client lab trusting the realm's CA and KRL, a key in
  // ssh-agent and one on the virtual PIV card (ssh -I) certified through
  // the device grant, the certificate on the person's entry read and
  // REMOVED with a real ldapmodify over LDAPS (a revocation), a write-back
  // taken off again, the person's own revoke, and ssh refused after each
  // KRL refresh. `clientLab: true`: skipped where there is no lab.
  { file: 'sts_ssh_client_lab.js', browser: false, local: true,
    clientLab: true },
  // LINKING A WEBAUTHN PLATFORM CREDENTIAL ON /portal/devices, IN A REAL
  // BROWSER (#258, 2026-10-06): Chrome's virtual authenticators enrol a
  // roaming key and a platform key on /portal/keys; the roaming one is
  // passed over and refused when forced; with script blocked the armed
  // page's real button answers in a sentence and links nothing; the armed
  // response is `script-src 'self'` with frame-ancestors; the script runs
  // the ceremony — linked in development, refused in product (an
  // unattested key, STS-DEVICE-0024) — and in development the device holds
  // the key and a later WebAuthn sign-in recognises it. `local: true`: the
  // portal and the API it is read back through are this repository's. AFTER
  // sts_devices.js, which holds the register this one writes to.
  { file: 'sts_portal_device_webauthn.js', browser: true },
  // THE USER PORTAL WITH A REAL WALLET (#668): the eudi-dev wallet (built
  // into the tests image from rcbj/eudi-dev, tests/Dockerfile's eudi-wallet
  // stage) run as this job's child beside Chrome, its consent dialog pressed
  // like the portal's buttons. In a throwaway realm whose web wallet it is:
  // an IdentityCredential offered on /portal/wallet and stored as a batch,
  // each copy's status-list index on its portal row and VALID; a wallet
  // sign-in disclosing `sub` alone; Remove on one copy and Remove all; every
  // index INVALID in the published list, decoded here, and the removed
  // credential refused (STS-VC-0072); a self-issued key enrolled, signing
  // in, removed, and refused (STS-VC-0091). `local: true`: this
  // repository's portal, issuer, Verifier and status list.
  { file: 'sts_eudi_wallet_portal.js',   browser: true },
  // A TPM KEY ATTESTATION'S FRESHNESS OVER EST (#257, 2026-10-06):
  // /nonce (draft-ietf-lamps-attestation-freshness section 5.1), a device
  // enrolment over a fresh TPM2_Certify statement built here, the same
  // statement replayed (unproven in development, refused in product), and
  // the nonce request's refusals. `local: true`: this repository's EST
  // server and device register.
  { file: 'sts_est_attestation_freshness.js', browser: false },
  // OPENID CONNECT CIBA (#131, 2026-09-23): the endpoint's refusals, poll
  // with an approval on /portal/ciba, deny, the user code, and ping and
  // push in development. `local: true`: this repository's own endpoint.
  { file: 'sts_ciba.js',                 browser: false },
  // GRANT MANAGEMENT FOR OAUTH 2.0 AND FAPI-CIBA (#142, 2026-09-24): create,
  // merge, replace, the grant management API and the console's twin; and
  // CIBA under a FAPI profile.
  { file: 'sts_grant_management.js',     browser: false },
  { file: 'sts_fapi_ciba.js',            browser: false },
  // OPENID CONNECT CLAIMS AGGREGATION (#147, 2026-09-24): a realm of this
  // service as the Claims Provider of another — the register, linking on the
  // portal, aggregated and distributed claims, revocation. `local: true`:
  // this repository's authorization server, portal and API.
  { file: 'sts_claims_aggregation.js',   browser: false },
  // SCIM 2.0 CONFORMANCE (#206, 2026-09-26): python-scim's scim2-tester and
  // scim2/test-suite, both installed in the tests image, against /scim/v2 of
  // a throwaway realm; every error and warning fixed or a documented
  // exception. `local: true`: this repository's SCIM surface.
  { file: 'sts_scim_conformance.js',     browser: false,
    timeoutMs: 900000 },
  // THE OUTBOUND SCIM CLIENT (#552, 2026-10-13): a scim-client in one
  // throwaway realm provisioning into ANOTHER realm's own /scim/v2 on this
  // service — OAuth 2.0 client_credentials at the target's token endpoint,
  // the service's certificate trusted through the client's own CA
  // certificates (the job's anchor) — a person and a group pushed, a change
  // and a disable propagated, the queue drained with no dead letter.
  // `local: true`: this repository's SCIM client and service provider.
  { file: 'sts_scim_client.js',          browser: false },
  // TLSFUZZER (#212, 2026-09-26): every applicable tlsfuzzer script, pinned
  // and fetched into the tests image by tests/tlsfuzzer/build-tlsfuzzer.sh,
  // against the main HTTPS port and LDAPS 636 through
  // tests/tlsfuzzer/sts_adapter.py; every failure fixed or a documented
  // exception in tlsfuzzer_kit.js. `local: true`: this repository's TLS
  // listeners and their policy (tls/tls_server.js).
  // EXCLUSIVE SINCE #429: it turns TLS 1.2 on service-wide for its run
  // (every listener is TLS 1.3 only by default), which no other job may
  // see half-way through.
  { file: 'sts_tlsfuzzer.js',            browser: false,
    timeoutMs: 2700000, exclusive: true },
  // SCHEMATHESIS AGAINST THE FOUR APIS AND THE PROTOCOL SURFACE (#1299,
  // OURS): provisions three realm profiles and a fuzz person, then runs the
  // CLI (pinned in the tests image by tests/schemathesis/build-schemathesis.sh)
  // through tests/schemathesis/auth_proxy.js against each (realm x surface).
  // `local` because it drives this service's own /admin-api to provision;
  // `exclusive` because it creates realms and fuzzes the whole surface hard;
  // the `fuzz` mode of run-tests.sh stands up its own network-isolated
  // product stack. schemathesis_kit.js holds the PLAN and the run.
  { file: 'sts_schemathesis.js',         browser: false, local: true,
    timeoutMs: 21600000, exclusive: true },
  // CREDENTIAL-LEVEL NEGATIVE AUTHENTICATION FUZZING (#2248): a second kit
  // builds and mutates credentials with the repository's protocol helpers,
  // presents them at each consuming surface on the same isolated product
  // stack, and checks both the refusal and its operator audit record. The
  // OAuth/OIDC access, ID and refresh token families, the SAML 1.1 and
  // 2.0 assertion families, the GNAP access-token family and the Kerberos
  // AP-REQ and KDC doors are live. One fuzz-base lane runs it so CI does
  // not duplicate the credential work four times.
  { file: 'sts_credential_fuzz.js',       browser: false, local: true,
    timeoutMs: 21600000, exclusive: true },
  // THE W3C VERIFIABLE CREDENTIALS AND DID TEST SUITES (#194-#199,
  // 2026-09-26): each Working Group suite, pinned and installed in the tests
  // image by tests/vc-suites/fetch-suites.sh, run against the W3C VC API
  // (oid4vc/vc_api.ts) of a throwaway development realm that turns it on
  // (vcApi.enabled, off by default since #598) — or, for
  // the DID suite, over fixtures generated from this service's DIDs and
  // resolver. Every failure fixed or a documented exception. `local: true`:
  // this repository's oid4vc/ and its test adapter.
  { file: 'sts_vc_data_model_suite.js',  browser: false,
    timeoutMs: 900000 },
  { file: 'sts_vc_di_eddsa_suite.js',    browser: false,
    timeoutMs: 900000 },
  { file: 'sts_vc_di_ecdsa_suite.js',    browser: false,
    timeoutMs: 900000 },
  { file: 'sts_vc_bitstring_status_suite.js', browser: false,
    timeoutMs: 900000 },
  { file: 'sts_vc_jose_cose_suite.js',   browser: false,
    timeoutMs: 900000 },
  { file: 'sts_did_test_suite.js',       browser: false,
    timeoutMs: 900000 },
  // THE W3C VC API AS A PRODUCT SURFACE (#598, 2026-10-12): off by default
  // (501), the token in a PRODUCT realm, its own keys (a VC-JOSE-COSE
  // credential verifies against no key of the realm's JWKS), the options it
  // refuses, and the status-list publish on /admin-api. `local: true`: this
  // repository's oid4vc/vc_api.ts.
  { file: 'sts_vc_api_product.js',       browser: false },
  // OPENID CONNECT ENTERPRISE EXTENSIONS (#148, 2026-09-26): session_expiry,
  // tenant and aud_sub in the ID Token (the first two when a claims request
  // names them, #1292), tenant refused for another realm,
  // domain_hint's home-realm discovery. `local: true`: this repository's
  // authorization server and API.
  { file: 'sts_enterprise_extensions.js', browser: false },
  // A PINNED KEY PAIR SIGNS THE REALM'S ID TOKENS (#263, 2026-09-27): in a
  // throwaway realm with pki.pinnedSigners on, an RSA key generated at test
  // time pinned into jose RS256 through /admin-api signs the ID token, which
  // verifies against its JWKS entry; unpin restores the generated key.
  // `local: true`: this repository's PKI, authorization server and API.
  { file: 'sts_pinned_signer.js', browser: false },
  // THE EPHEMERAL SUBJECT IDENTIFIER (#149, 2026-09-26): one random `sub`
  // per authentication across the ID Token, UserInfo and a refresh, another
  // for the next, and an id_token_hint mapped back. `local: true`: this
  // repository's authorization server.
  { file: 'sts_ephemeral_subjects.js',   browser: false },
  // RFC 8628 AND OPENID CONNECT KEY BINDING (#150, 2026-09-26): the device
  // flow end to end through /portal/device, c_s256, a bound ID Token, its
  // refresh and section 7, and an ML-DSA-44 DPoP key. `local: true`.
  { file: 'sts_device_key_binding.js',   browser: false },
  // OPENID PROVIDER COMMANDS (#151, 2026-09-26): registration, metadata,
  // account commands, the callback, automatic suspend and reactivate, a
  // resumed tenant stream and a retried delivery, against the TEST PEER's
  // relying party since #596 (the service's mock was deleted, #591 P5), so
  // `testPeer: true`: SKIPPED, with the reason, in a run with no peer.
  // `local: true`.
  { file: 'sts_provider_commands.js',    browser: false,
    testPeer: true },
  // WHAT SOMEBODY OUTSIDE THIS SERVICE WRITES DOES NOT TAKE A PAGE DOWN
  // (#1353), and a federation act's answer names no credential (#1354).
  // `local: true`.
  { file: 'sts_outside_values.js',       browser: false },
  // A FEDERATION PARTNER'S SHARED SIGNALS (#153, 2026-09-26; #373 and #374,
  // 2026-10-01): one realm's transmitter as the partner, another realm
  // receiving through federation relationships by poll and push, blocking
  // the partner's sign-ins of a linked person, and a signals-only (`ssf`)
  // relationship recording without acting. `local: true`.
  { file: 'sts_ssf_foreign_receiver.js', browser: false },
  // THE OPENID FOUNDATION'S CONFORMANCE SUITE (#176, 2026-09-24): FAPI 2.0
  // Security Profile and Message Signing, FAPI 1.0 Advanced and FAPI-CIBA,
  // each plan a throwaway realm, every module run, and a FAILED module a
  // failure. `conformance: true` — like `docker: true`, a DELIBERATE
  // exclusion the runner reports as SKIPPED with its reason: the suite is
  // three containers and a JVM, which ./run-tests.sh brings up only in the
  // modes named by STS_TEST_CONFORMANCE_MODES (`memory` by default) and
  // hands the job as CONFORMANCE_SUITE_URL. An hour's watchdog: the plans
  // took about sixteen minutes together on 2026-09-24. `local: true`: this
  // repository's authorization server.
  { file: 'sts_fapi_conformance.js',     browser: true,
    conformance: true, timeoutMs: 3600000, lane: 'conformance-fapi' },
  // THE SAME SUITE, EVERY OTHER PLAN THAT APPLIES (#187, 2026-09-24): the
  // OpenID Provider certification profiles, oidcc-test-plan's client
  // authentication and response-mode variants, and the four logout plans.
  // `conformance: true` for the FAPI job's reason; the plans share
  // `conformance_suite.js` (LOCAL_HELPERS) and fail on an unexplained
  // WARNING as well as a FAILED module. `local: true`: this repository's
  // OpenID Provider. Every plan also runs as its classical twin since
  // 2026-10-23 (`conformance_suite.js`, THE CLASSICAL TWINS), which doubled
  // the plans, so the watchdog went from three hours to four and a half.
  { file: 'sts_oidcc_conformance.js',    browser: true,
    conformance: true, timeoutMs: 16200000, lane: 'conformance' },
  // THE SAME SUITE AS THE OPENID PROVIDER (#930, 2026-11-02): its OpenID
  // Connect relying-party plans — basic, implicit, hybrid, configuration,
  // dynamic, the three form-post ones, third-party-initiated login, logout
  // and refresh tokens — against an inbound OpenID Connect federation
  // relationship, the one way this service is somebody's relying party. A
  // lane of its own, `conformance-rp`, beside the OpenID Provider job's,
  // which is the memory mode's long pole by hours: about two hundred
  // modules, most a sign-in of a few seconds and a negative one's
  // five-second wait. A two-hour watchdog. `local: true`: this repository's
  // federation relying party. No classical twin (its header says why).
  { file: 'sts_oidcc_rp_conformance.js', browser: true,
    conformance: true, timeoutMs: 7200000, lane: 'conformance-rp' },
  // THE SAME SUITE AS A FAPI AUTHORIZATION SERVER (#931, 2026-11-13): its
  // three FAPI client plans — FAPI 1.0 Advanced (with private_key_jwt and
  // with tls_client_auth, both over the relationship's TLS client
  // certificate), FAPI 2.0 Security Profile and Message Signing — against
  // an inbound OpenID Connect federation relationship held to `fedFapi`,
  // each also as its classical twin. A lane of its own,
  // `conformance-fapi-client`, so `conformance-rp` does not grow. A
  // two-hour watchdog until the first run sizes it. `local: true`: this
  // repository's federation FAPI client.
  { file: 'sts_fapi_client_conformance.js', browser: true,
    conformance: true, timeoutMs: 7200000,
    lane: 'conformance-fapi-client' },
  // Shared Signals (#187): the transmitter and CAEP interop plans, push and
  // poll, the CAEP events emitted by the job as the module asks for them.
  { file: 'sts_ssf_oidf_conformance.js', browser: false,
    conformance: true, timeoutMs: 3600000,
    lane: 'conformance-b' },
  // Shared Signals, the other direction (#932): the receiver and CAEP
  // interop receiver plans, push and poll — the suite the transmitter, the
  // job the administrator pressing the relationship's stream buttons — and
  // the CAEP session-revoked's effect on the person's sessions asserted. No
  // classical twin: the suite verifies nothing this realm signs. In
  // `conformance-b`, whose jobs together stay well under the OpenID Connect
  // lane, the conformance half's longest pole, so the bound does not move.
  { file: 'sts_ssf_receiver_conformance.js', browser: false,
    conformance: true, timeoutMs: 3600000,
    lane: 'conformance-b' },
  // OpenID Federation 1.1 (#187, #933): the deployed-entity plan for a
  // Leaf realm and for the Trust Anchor, the plan in which the suite plays
  // a whole federation and a realm is the OpenID Provider that joined it,
  // and the plan in which this service is that federation's relying party.
  // This job and the two below run each plan twice since 2026-10-23 (the
  // classical twins); those two stay at two hours. The fourth plan takes
  // this job's watchdog from two hours to three: four plans and their
  // twins are eight sixths of the job the two-hour ceiling covered.
  { file: 'sts_oidfed_conformance.js',   browser: true,
    conformance: true, timeoutMs: 10800000,
    lane: 'conformance-b' },
  // OpenID4VCI 1.0 (#187): the issuer plan wallet-initiated, offered and
  // pre-authorized, and the HAIP issuer plan; the job plays the issuer's
  // operator, delivering the offer and the transaction code.
  { file: 'sts_oid4vci_conformance.js',  browser: true,
    conformance: true, timeoutMs: 7200000,
    lane: 'conformance-b' },
  // OpenID4VP 1.0 (#187): the verifier plan, by direct_post and
  // direct_post.jwt; the job plays the End-User the Verifier sends to the
  // wallet, and makes the suite's issuer key at run time. Since #935 also
  // the HAIP verifier plan, for SD-JWT VC and ISO mdoc: four more plans with
  // the twins, about a third more than the twelve that took seven and a
  // half minutes (2026-11-02), well inside the two hours here.
  { file: 'sts_oid4vp_conformance.js',   browser: false,
    conformance: true, timeoutMs: 7200000,
    lane: 'conformance-b' },
  // AuthZEN Authorization API 1.0 (#936, rcbj's decision of 2026-11-13):
  // the six PDP plans, the suite the PEP, in a throwaway realm whose
  // `authzen.callerAuthentication` is `bearer`, every plan at
  // pdp_auth_type=api_key with static metadata. The mtls variant is
  // opt-in in the job (CONFORMANCE_PLANS=mtls-*): release-v5.3.1 aborts
  // it before the PDP is called. No browser, no classical twin (the
  // suite verifies nothing the realm signs). Six plans of plain JSON
  // requests, a few minutes together, so `conformance-b`, whose jobs stay
  // well under the OpenID Connect lane; an hour's watchdog.
  { file: 'sts_authzen_conformance.js',  browser: false,
    conformance: true, timeoutMs: 3600000,
    lane: 'conformance-b' },
  // THE SAML INTEROPERABILITY PEERS (#189-#192, 2026-09-24): four independent
  // SAML service providers, each a second container under the `saml-peers`
  // compose profile (tests/saml-peers/), each driven by a job of its own
  // against a development and a product realm, with the peer's own log as the
  // error-and-warning source. `samlPeer` — like `conformance`, a DELIBERATE
  // exclusion the runner reports as SKIPPED with its reason where the
  // launcher brought no peer up (STS_TEST_SAML_PEERS_MODES, `memory` and
  // `single-node` by default). Keycloak's watchdog covers its JVM starting
  // when its job hands it the anchor. `local: true`: this repository's
  // identity providers, and these jobs are written here.
  { file: 'sts_saml_interop_shibboleth.js', browser: false,
    samlPeer: 'shibboleth', timeoutMs: 900000 },
  { file: 'sts_saml_interop_pysaml2.js', browser: false,
    samlPeer: 'pysaml2', timeoutMs: 900000 },
  { file: 'sts_saml_interop_simplesamlphp.js', browser: false,
    samlPeer: 'simplesamlphp', timeoutMs: 900000 },
  { file: 'sts_saml_interop_keycloak.js', browser: false,
    samlPeer: 'keycloak', timeoutMs: 1200000 },
  // THE MCP GATEWAYS (#3028, section 19): gateways nobody here wrote,
  // unmodified, in front of tools, with this service issuing every token and
  // making every decision. LiteLLM's realm is three applications.
  // `agentGateway` is the exclusion `samlPeer` is, for the modes
  // STS_TEST_AGENT_GATEWAYS_MODES names (none by default).
  { file: 'sts_agent_gateway_agentgateway.js', browser: false, local: true,
    agentGateway: 'agentgateway', timeoutMs: 600000 },
  // The same product as a protected MCP server: Model Context Protocol
  // authorization with this service as its authorization server (#3716).
  { file: 'sts_mcp_agentgateway.js', browser: false, local: true,
    agentGateway: 'agentgateway', timeoutMs: 600000 },
  { file: 'sts_agent_gateway_contextforge.js', browser: false, local: true,
    agentGateway: 'contextforge', timeoutMs: 900000 },
  { file: 'sts_agent_gateway_litellm.js', browser: false, local: true,
    agentGateway: 'litellm', timeoutMs: 900000 },
  { file: 'sts_agent_gateway_toolhive.js', browser: false, local: true,
    agentGateway: 'toolhive', timeoutMs: 600000 },
  // TWO GATEWAYS THAT ASK BY EXTERNAL AUTHORIZATION (#3257), each configured
  // as the documentation says, in front of one MCP server.
  { file: 'sts_ext_authz_envoy.js', browser: false, local: true,
    agentGateway: 'envoy', timeoutMs: 600000 },
  { file: 'sts_ext_authz_agentgateway.js', browser: false, local: true,
    agentGateway: 'agentgatewaygrpc', timeoutMs: 600000 },
  // THE USE CASES OF THE AGENT WHITE PAPER, END TO END (#3028): people on the
  // real pages in a browser, agents, services and a model provider in the
  // companion, and this service, over the companion's own gateway and each
  // of the two above that the run has (agent_e2e_kit.js, LOCAL_HELPERS).
  // The watchdog covers all three, one after another: a realm of its own
  // each, and ContextForge a minute to start.
  { file: 'sts_agent_e2e_read_only.js', browser: true, local: true,
    timeoutMs: 1200000 },
  // The agentgateway tutorial video, scene by scene, with every token's
  // claims checked (sts_agent_e2e_tutorial.js's header).
  { file: 'sts_agent_e2e_tutorial.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_unattended.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_retrieval.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_workload.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_discovery.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_withdrawn.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_legacy.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_hand_off.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_outside_agent.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_approval.js', browser: true, local: true,
    timeoutMs: 1200000 },
  { file: 'sts_agent_e2e_recurring.js', browser: true, local: true,
    timeoutMs: 1200000 },
  // OPENID FEDERATION 1.1 (#132, 2026-09-23): the default realm a Trust
  // Anchor and a throwaway realm its subordinate — Entity Configurations,
  // fetch, list, resolve, Trust Marks, a registered subordinate and the
  // keys. `local: true`: this repository's own endpoints.
  { file: 'sts_oidfed.js',               browser: false },
  // THE THREE OPENID FEDERATION EXTENSIONS (#135, #136, #137, 2026-09-24):
  // the Extended Subordinate Listing, suspension and each subordinate's
  // history, and the Entity Collection with a crawl through /admin-api.
  { file: 'sts_oidfed_extensions.js',    browser: false },
  // A peer that is slow to answer holds up no other write of the realm's
  // register, with an https peer of the job's own.
  { file: 'sts_oidfed_slow_peer.js', browser: false, local: true },
  // What answers a policy that asks more of somebody a partner signed in, and
  // what does not; and conditional access's cap on a remote PEP's token.
  { file: 'sts_federation_step_up_limits.js', browser: false, local: true },
  { file: 'sts_pep_identity_restrictions.js', browser: false, local: true },
  // A STATUS REFERENCE ON EVERY PRESENTED CREDENTIAL (#165, 2026-09-23): a
  // foreign credential naming none refused unless its issuer is exempted by
  // certificate thumbprint or the rule is own-only, the ldp_vc query asking
  // for credentialStatus, and `off` refused and ignored in product.
  { file: 'sts_oid4vp_status_reference.js', browser: false },
  { file: 'sts_federation_realms.js',    browser: false },
  // WHICH PEOPLE A PARTNER MAY ASSERT (#109, 2026-09-22): the subject
  // policies, the linking sign-in, the administrator refusal, the links set
  // and removed through /admin-api and SCIM — over HTTP, in either mode.
  { file: 'sts_federation_subject_policy.js', browser: false },
  { file: 'sts_federation_consumer.js', browser: false },
  // A PARTNER'S SIGN-OUT (#167, 2026-09-23): SAML 2.0 Single Logout between
  // two realms in both directions, a partner written here for every
  // LogoutRequest refusal and SessionNotOnOrAfter, OpenID Connect
  // Back-Channel, Front-Channel and RP-Initiated Logout, a WS-Federation
  // cleanup confirmed in the browser — over HTTP, in either mode.
  { file: 'sts_federation_signout.js',   browser: false },
  // A PARTNER'S ENCRYPTED ASSERTION OR ID TOKEN (#168, 2026-09-23): the
  // published keys, SAML 2.0 EncryptedAssertion/EncryptedID/
  // EncryptedAttribute from the IdP realm and from an encryptor written here
  // (RSA-OAEP and ECDH-ES), WS-Federation, a JWE ID Token, every refused
  // algorithm, plaintext in product, rotation and its grace period.
  { file: 'sts_federation_encryption.js', browser: false },
  // AN APPLICATION'S OWN WS-TRUST DECRYPTION KEY PAIR (#1668, rcbj's
  // request of 2026-11-19): issued from the realm's CA through /admin-api,
  // the certificate downloaded, a wholly encrypted RST to it answered and
  // one to the realm's key refused (STS-WSTRUST-0083), a client-made pair
  // uploaded and used, and the pair removed. `local: true`: ours.
  { file: 'sts_wstrust_decryption_key.js', browser: false, local: true },
  // THE WS-TRUST XPATH BUILDER (#2046). `local: true`: this repository's
  // console, in Chrome — each of the five fields' builder, the exact
  // expression it writes, the exact values in the field's card and its
  // switch, and the application `/admin-api` answers after Save. Its own
  // application and console user, removed in a `finally`.
  { file: 'sts_wstrust_xpath_builder.js', browser: true, local: true },
  // CERTIFICATE SIGN-IN'S SETTINGS EDITORS (#2096, rcbj 2026-11-24, for
  // #2080's editors). `local: true`: this repository's console, in Chrome,
  // in a throwaway realm reached through the switcher — `wire()` driven
  // where `tests/cert_sign_in_editor.js` holds only the pure functions: a
  // certSignIn.profiles profile written with the editor (an issuer picked
  // from the client truststore, presets, the low-affinity lock), reordered,
  // saved and read back exactly; a hand-written value saved byte for byte;
  // piv.attestationAnchors' PEM list; listeners.applications; and a
  // person's binding values derived from an uploaded certificate, added
  // and removed. Its truststore Root is removed and every setting reset.
  { file: 'sts_cert_sign_in_editors.js', browser: true, local: true },
  // FORMS DRAWN AFTER THE PAGE, IN A TRUST REALM (#2098). `local: true`:
  // this repository's console and portal, in Chrome, in a throwaway realm:
  // the WS-Trust protection list redrawn by a ticked box posts its + and
  // trash into the realm, the + is claimed and the save read back; the
  // delegate search's Choose posts into the realm and names the delegate.
  // Its default-realm console user is removed in a `finally`.
  { file: 'sts_realm_late_forms.js', browser: true, local: true },
  // A SETTING THAT IS A LIST, EDITED IN THE CONSOLE, IN A BROWSER (#3256):
  // the box that finds a setting, a line added and removed from the
  // keyboard, the mark for what is not saved, the text a Save stores, an
  // entry the editor cannot read, an old address, a narrow window and
  // Arabic. A throwaway realm.
  { file: 'sts_setting_entries_console.js', browser: true, local: true },
  // EVERY SAML 2.0, SAML 1.1, WS-TRUST AND WS-FEDERATION DOCUMENT THIS
  // SERVICE EMITS, AGAINST THE PUBLISHED OASIS AND W3C XML SCHEMAS (#188,
  // 2026-09-24): metadata, Responses on every binding, the ArtifactResponse,
  // logout in both directions, the SAML 1.1 responder, each WS-Trust
  // version's answers and faults, the WS-Federation sign-in response, and
  // the federation module's outbound requests — in a development and a
  // product realm, validated by `xmllint --nonet` against the schemas the
  // tests image fetched and pinned (tests/xml-schemas/). `local: true`:
  // this repository's own documents.
  { file: 'sts_xml_schema_validation.js', browser: false },
  // #171 (2026-09-23): the outbound transport policy over HTTP — the write
  // doors in a product realm, SSF push to this job's own listeners in both
  // modes (a skip ignored in product, a CA file honoured), the RFC 9728
  // import under federation's policy, and XACML's in-force view.
  { file: 'sts_outbound_tls.js',         browser: false },
  // #2474, #2481: security.outboundAllowedHosts written through a
  // development realm's own config/set, observed at oidc_partner_kit.js's
  // stand-in OpenID Provider (OUTBOUND_TEST_HOST): another host listed,
  // check-partner refused before the dial; the partner's host listed, its
  // key set read; another spelling of it still naming it. The realm is
  // removed on a pass.
  { file: 'sts_outbound_allowed_hosts.js', browser: false, local: true },
  // #2715 (follow-up of #2694): fedFapiSigningAlg and fedDpopAlg as the
  // partner sees them — oidc_partner_kit.js's stand-in as a FAPI 2.0
  // authorization server and, on the same listener, a Bluesky server,
  // directory and data server (OUTBOUND_TEST_HOST). Under the default,
  // ML-DSA-65 and ML-DSA-65-ES256, the client assertion, request object and
  // every DPoP proof verified by the job's own code (node crypto, noble);
  // STS-FED-0270 for a Bluesky server not listing the choice. The realm is
  // removed on a pass.
  { file: 'sts_federation_signing_algs.js', browser: false, local: true },
  // A partner's genuine answer in the wrong place: used twice, at another
  // relationship, in another browser, past its window, or addressed
  // elsewhere, in SAML 1.1, SAML 2.0 and WS-Federation and in both modes.
  // Its product realm needs a key-encryption key and a store, as every
  // product and store stack has.
  { file: 'sts_federation_answer_binding.js', browser: false, local: true },
  // What the registers keep, take and answer: a registered client's
  // credentials in no stored document, one policy root under ten promotions
  // at once, ALFA that would lose a rule refused, one device per key, and a
  // declared wtrealm. Its product realm needs what the job above needs.
  { file: 'sts_register_rules.js',       browser: false, local: true },
  // #104 (2026-09-23): the deliberate defects and the loosening SPIFFE
  // switches — refused on write in a product realm, and ignored where they
  // are read once a realm holding them is switched to product (the ID
  // Token's nonce, a SET's signature, GET /spiffe's view).
  { file: 'sts_development_only_settings.js', browser: false },
  // #181 (2026-09-23): six more of that class — the RISC subject type, the
  // KDC's clock offset, the SAML signature switches, the Workload API header
  // and the SHA-1 / RSA 1.5 values — refused on write in a product realm
  // (and on an application's override), ignored where they are read once a
  // realm holding them is switched; and GET /admin/mode and /admin-api/mode.
  { file: 'sts_mode_weak_settings.js',   browser: false },
  // The configuration dump shows every parameter and no secret.
  { file: 'sts_config_dump.js', browser: false, local: true },
  // A setting's Reset on a console page, in the default realm and another.
  { file: 'sts_setting_reset.js', browser: false, local: true },
  // ---------------------------------------------------------------------
  // #444's D12, PHASES 3 AND 4 (2026-11-15): what only the in-process
  // tests held, carried over the wire so it stays covered when Rust
  // replaces Node, and the over-the-wire proof of the Rust runtime. Each
  // header names the tests/*.js file(s) it carries; d12-list.md (beside
  // the #444 briefs) records what moved to class (d) and why. Every job
  // works in throwaway realms of its own and removes them only when
  // STS_TEST_REMOVE_REALMS=1, a private probe's switch: tests/CLAUDE.md's
  // NO JOB REMOVES A REALM is the rule for a suite run. The `exclusive`
  // ones write a process-wide setting and put it back.
  // ---------------------------------------------------------------------
  // D12 (#444): a realm's sign-in appearance over the wire — the default
  // look, the contrast and colour refusals, a theme on every shell, the
  // logo's refusals and serving, the preview (tests/branding*.js).
  { file: 'sts_branding.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the rules every response follows — HSTS, charset, cross-site
  // cookie writes, __Host- both ways, Permissions-Policy and COOP/CORP, the
  // Qualys sentences, non-object JSON bodies, /healthcheck on both
  // listeners (asvs_response_rules, cookie_wire, qualys_hardening,
  // parse_body_non_object, healthcheck).
  { file: 'sts_response_headers.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the main port's transport over real sockets — the 431 that
  // always arrives, a large body over one HTTP/2 session, an early answer
  // to a 24 MB upload (parser_refusal, http2_large_body, lingering_close).
  { file: 'sts_http_transport.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the CORS allowlist asked of the service itself, in two
  // throwaway realms (tests/cors.js).
  { file: 'sts_cors.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the static public surfaces — the front door, the seven
  // description pages, the removed diagnostic pages, the footer, /web's
  // files and the error page's timed continue.
  { file: 'sts_static_surfaces.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): every ACME, EST and SCEP answer held to
  // tests/enrollment_model_wire.snapshot.json over the wire.
  { file: 'sts_enrollment_model_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what a realm may carry (config_realm_layer.js) and a realm's
  // DNS domain (realm_domain.js) — overrides, realms.*, every restart-only row
  // walked, domain shape/seeding/uniqueness/fixity, naming contexts over LDAP.
  { file: 'sts_realm_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): issued_sets.js and the two delegation_map_* files — one token
  // response one set, mixed after a revocation; one application one box.
  { file: 'sts_issued_sets_and_delegation_map.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): return_address_provenance.js — SAML 1.1 sightings, product
  // refusal STS-REG-0049, confirm/discard codes, in a realm switched by
  // realms/set.
  { file: 'sts_return_addresses.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): rate_limiter.js and scan_and_rate_limits.js — the client-secret
  // limiter at its realm-configured limit, and the second-factor roster's cap.
  { file: 'sts_rate_limits.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): custom_listeners.js — the listener write rules by code, the
  // mapping, the sockets. Writes listeners.custom and the service mapping and
  // puts both back; console and API stay on main. Needs four free ports
  // (STS_TEST_CUSTOM_LISTENER_PORTS, default 8095-8098) the runner reaches.
  { file: 'sts_custom_listeners.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): realm_retiring.js part A — a removal held open by a push
  // receiver that never answers; sets realms.removalDeliveryTimeoutS=20 and
  // resets it. Needs OUTBOUND_TEST_HOST/GNAP_PUSH_HOST (as sts_outbound_tls).
  { file: 'sts_realm_retiring.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): the main port over HTTP/2 and HTTP/1.1 alike — answers,
  // a certificate-bound token, multiplexing, the stream cap / GOAWAY / idle
  // bounds, http.http2 off and back, the :authority/host refusal, CONNECT
  // and OPTIONS *. Toggles process-wide http.* settings and resets them.
  { file: 'sts_main_port_http2.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // #3235: DPoP requests signed with ML-DSA-87 are past 16 KiB of headers and
  // are answered, over HTTP/1.1 and HTTP/2; past 64 KiB is 431. A realm of
  // its own, and no process-wide setting.
  { file: 'sts_large_request_headers.js', browser: false, local: true },
  // D12 (#444): the listeners' TLS policy off real handshakes — defaults,
  // disableTls12, tls13CipherSuites, pqcOnly (STS-TLS-0043), the main
  // port's client-certificate toggles, a realm listener's own TLS 1.2 on
  // STS_TEST_REALM_LISTENER_PORT, and the RFC 6066 resumption rules through
  // openssl s_client. Process-wide settings, reset in a finally; posts and
  // removes a Root.
  { file: 'sts_listener_tls_policy.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): a person's TLS client certificate from the portal, its
  // refusals by code, /tls/sign-in in the issuing realm, the RFC 7523 key
  // pair not an identity, revocation by another person refused.
  { file: 'sts_tls_client_certificates.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a connection that fails at the TLS layer — the alert read,
  // the FIN at once, the descriptor held — on every way in. Not meaningful
  // behind an L4 balancer that closes its own side (cluster mode).
  { file: 'sts_tls_alert_close.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): the ICAP malware scan through the logo door, against
  // stand-ins in the job's process reached at OUTBOUND_TEST_HOST.
  { file: 'sts_malware_scan.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): the PROXY v2 reader and the CDN edge secret. In full only
  // with global.proxyProtocol=v2 and STS_TEST_PROXY_PROTOCOL_DIRECT (and
  // STS_TEST_EDGE_SECRET for the edge's with-secret half); otherwise it
  // asserts the off behaviour.
  { file: 'sts_proxy_protocol.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): single-use values spent once across nodes — a code, its
  // RFC 9700 replay, one refresh token at two nodes, a PAR request_uri, a
  // DPoP proof, a TOTP code, a consent answer. STS_TEST_NODE_URLS names the
  // nodes; unset, the base twice (the balancer in cluster mode).
  { file: 'sts_cluster_single_use.js', browser: false, local: true,
    optIn: '444' },
  // #1590: a Shared Signals stream paused, enabled, patched or deleted at
  // one node while the other is polled for it: what was asked is what both
  // answer afterwards. The nodes are STS_TEST_NODE_URLS, as above.
  { file: 'sts_ssf_cluster_streams.js', browser: false, local: true },
  // #1590 P6: a realm created at node A becomes whole at node B — a
  // LIVENESS check: partial sightings are counted, not failed, until #2931
  // applies a page in one turn — and a refused field-grid save writes
  // nothing at either (its modifyTimestamp held). STS_TEST_NODE_URLS names
  // the nodes.
  { file: 'sts_unit_atomicity.js', browser: false, local: true },
  // #3251: a new realm's first keys asked for at every node at once: one set,
  // the current and the next key of each algorithm together.
  { file: 'sts_realm_first_keys.js', browser: false, local: true },
  // D12 (#444): the directory's socket rules in a product and a
  // development realm — binds and reads (directory_read_security,
  // directory_read_authorization), writes (directory_write_authorization),
  // a refusal's diagnosticMessage, each attribute's own matching rule, and
  // an LDAP add of an application registering it.
  { file: 'sts_ldap_rules.js', browser: false, local: true,
    optIn: '444' },
  // #3619: every true-or-false attribute of an application, written over
  // LDAP with a wrong value, in lower case, twice and cleared.
  { file: 'sts_ldap_application_flags.js', browser: false, local: true },
  // An application's subject type and step-up requirement, written over LDAP
  // with wrong and right values, twice and cleared.
  { file: 'sts_ldap_application_values.js', browser: false, local: true },
  // #3279: with two-person approval on, LDAP and SCIM give nobody an
  // administrator role, in a development and a product realm.
  { file: 'sts_dual_control_directory.js', browser: false, local: true },
  // A policy, a group and a person each deleted, made again under the name
  // and changed at once (#3327): over several workers and nodes.
  { file: 'sts_directory_made_again.js', browser: false, local: true },
  // D12 (#444): a group by hand and its members, SCIM Bulk deletes in one
  // batch, a product realm's seed and LDAPS policy, and a DN longer than
  // MariaDB's key refused at the door (only on a MariaDB store).
  { file: 'sts_directory_writes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): SASL EXTERNAL over LDAPS with the certificate a person
  // issued themselves on the portal, in each of the three modes and from
  // an outside authority. Flips two process-wide LDAPS toggles and adds
  // two truststore anchors, all put back.
  { file: 'sts_ldap_sasl_external.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): the management API's gate as a caller meets it — the audit
  // actor read back off /admin-api/audit for console and client tokens, a
  // body `actor` refused (STS-API-0009), /admin-api/me per caller, every
  // indexed operation walked for scope and realm, and a token refused
  // STS-API-0126 once /logout's selective sign-out ends its session.
  { file: 'sts_admin_api_gate.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): adminApi.authRequired=false is development's alone, and the
  // published document with the gate off; a default-realm console token in
  // product under a realm's prefix. Turns the process-wide gate off and the
  // default realm to product for a while, so it is a barrier.
  { file: 'sts_admin_api_auth_required_mode.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): what /admin-api, /account-api, /authn-api and /report-api
  // refuse by name — an undeclared parameter, a wrong-typed value and an
  // undefined header, each 400 with its code recorded and never sent.
  { file: 'sts_api_request_names.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the delegation picture as one answer, verifications started
  // and read at /admin-api, the Kerberos account policy, and the roles and
  // sessions pagers.
  { file: 'sts_admin_api_reads.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the bootstrap administrator, an administrator's credential
  // controls (reset links, a required TOTP set-up), the administrators'
  // second-factor policy and unstorable enrolment names.
  { file: 'sts_admin_bootstrap.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an application's field rules over /admin-api — CORS origins
  // and what CORS answers, the one-valued description, primary names, a
  // create's secret and its lifetime, reveal-secret, the delegation lists'
  // self-reference and searches, appMayAct's may_act, the flow lists.
  { file: 'sts_application_fields.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): application roles (naming, the per-application roles claim on
  // ID Tokens, the requirement refused at the token endpoint, member types,
  // the Roles tab) and a permission's identifier and name rules.
  { file: 'sts_app_roles.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the attribute policy, named profiles and custom attributes in
  // a product and a development realm, and the LDAPS socket in product.
  { file: 'sts_attribute_policy.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a group's owners through /admin-api and an LDAP delete.
  { file: 'sts_group_owners.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): audit export to a syslog collector and a webhook the job runs
  // (OUTBOUND_TEST_HOST), its acts and refusals; the client address on rows.
  { file: 'sts_audit_export.js', browser: false, local: true,
    optIn: '444' },
  // One session's audit rows (#1332). Not a #444 job: it runs with the
  // suite, without STS_TEST_444.
  { file: 'sts_audit_session.js', browser: false, local: true },
  // D12 (#444): a person's attribute editor and field grid through
  // /admin-api, the codes behind a person's key-pair refusals, and who
  // wrote an address deciding whether it is verified (console, SCIM, LDAP).
  { file: 'sts_person_editor.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the owners of roles and applications, what is closed to
  // owners (GET /admin-api/ownership, set-protected), and an RFC 9396 type
  // named after an inherited member refused (STS-OAUTH-0453).
  { file: 'sts_owners.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a deleted application, person or group leaves every role
  // and group that named it, and whoever is made again under the name holds
  // nothing; LDAP's referential integrity and a rename's memberships.
  { file: 'sts_role_member_forget.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): named locale profiles and named authentication policies
  // (saved, named, deleted, read by the shells and the sign-in screen), and
  // webauthn.algorithms as an ordered choice through /admin-api.
  { file: 'sts_named_policies.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the issuance policy's protocol-declaration rule in a
  // product realm, and every Protocols page's endpoint list concrete and
  // routed under its realm.
  { file: 'sts_protocol_declaration.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the setting doors over the wire: a SAML NameID format is an
  // absolute URI (STS-CORE-0006); NUL and lone surrogates refused at the
  // setting and realm doors (STS-CORE-0171); a write says it is gone on
  // restart with no store; /admin-api/users' count age and cap.
  { file: 'sts_setting_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the console as a client: its files compressed per
  // Accept-Encoding and never an /admin-api answer; its tokens DPoP-bound
  // (STS-OAUTH-0943); a console role granted only to a person who exists
  // (STS-ADMIN-0920).
  { file: 'sts_console_client.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444, #600, #1240): a service account's owners (STS-SVCACCT-0023,
  // 0024, 0031, 0032, 0033) and the named service-account policy it names,
  // at the API, over LDAPS and at the sign-in screen.
  { file: 'sts_service_account_policies.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444, #302, #303, #551): a role, not a scope, authorizes an
  // issuance: the console roles, a person's and an application's admin
  // scopes, gated permissions, delegation alone on client_credentials and
  // the Shared Signals roles.
  { file: 'sts_role_permissions.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444, #496, #94): in product an application nobody registered, or
  // development only saw, gets nothing in WS-Trust, WS-Federation, OAuth,
  // SAML 2.0 and SAML 1.1; and what a partner's fedAttributeMap may write.
  { file: 'sts_unregistered_applications.js', browser: false, local: true,
    optIn: '444' },
  // #444's D12, PHASE 5 (2026-11-15): OAuth 2.0 and OpenID Connect, the
  // reports application and /report-api, and sessions, sign-in and
  // credentials — what only the in-process tests held, carried over the
  // wire so it stays covered when Rust replaces Node. Each header names the
  // tests/*.js file(s) it carries; d12-list.md (beside the #444 briefs)
  // records what moved to class (d) and why, and what is still owed. Every
  // job works in throwaway realms of its own and removes them only when
  // STS_TEST_REMOVE_REALMS=1 (tests/CLAUDE.md, NO JOB REMOVES A REALM). The
  // one `exclusive` job saves the default realm's passkey profile and
  // resets it. The jobs that run a listener the service dials read
  // OUTBOUND_TEST_HOST.
  // ---------------------------------------------------------------------
  // D12 (#444), PHASE 5 (G01): extended sts_access_token_status.js (the
  // list's members, Vary, STS-OAUTH-0819, one index per token, the RS
  // discovery) and sts_oidc_core.js section q (client_response_attributes)
  // — rows unchanged. New:
  // D12 (#444): an application's own custom claims, attribute selections,
  // the realm's custom attributes, permission-mapped and scope-gated claims,
  // read out of real tokens (application_claims, application_claim_
  // selections, custom_attribute_claims, permission_claims, scope_claims).
  { file: 'sts_application_claims.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the seeded API resource objects and the sts-api-client, and
  // a resource refused as a client at every OAuth endpoint, STS-OAUTH-0985
  // (api_resource_objects).
  { file: 'sts_api_resource_objects.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a public client asked every time and its answer counted
  // once; a pending consent claimed only by its person in product, STS-
  // AUTHN-0552 (consent_public_client_once, consent_claim_by_owner).
  { file: 'sts_consent_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a deleted client confers nothing, a deleted owner owns
  // nothing, a rename carries ownership, an application's own roles go with
  // it — through /admin-api and the LDAP socket (deleted_references).
  { file: 'sts_deleted_references.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): OpenID Connect for Identity Assurance as a relying party sees
  // it — request rules, recording refusals, answers, stale values, the
  // development/product split (identity_assurance).
  { file: 'sts_identity_assurance.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): one issuer per realm in WS-Trust, WS-Federation, its
  // metadata and SAML metadata, in both modes (issuer_names).
  { file: 'sts_issuer_names.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 7521/7522/7523 grant rules over the wire — the
  // encryption matrix at the token endpoint (20 JWEs built with node's
  // crypto), 0029/0030, RSA1_5, the PBES2 ceiling and the realm's floor,
  // claims never copied from an assertion; product's unknown subject
  // (0510), a replayed client assertion (0012); a person's key pairs held
  // to pki.personSigningKeyMax (PKI-0223/0224/0225). assertion_grant,
  // assertion_grant_unknown_subject, used_assertions, rfc7523_person_issuer.
  { file: 'sts_assertion_grant_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): software statements at a realm's /oauth2/register and RFC
  // 7592 (both modes, ADMIN-0915), oauthConfidential following the method
  // (REG-0363, REG-0008), and every declared method named to a client that
  // sent no credential (OAUTH-0019). software_statement, oauth_confidential,
  // client_auth_declared_methods.
  { file: 'sts_client_registration_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 8693 in development and product — declared types
  // (0628), product's verification (0555/0556/0557), the issuance policy's
  // codes (0618/0619/0621/0790/0792-0795), the act naming what an exchange
  // produced. token_exchange_product, token_exchange_declared_type,
  // token_exchange_jti.
  { file: 'sts_token_exchange_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444), phase 5 (G03): FAPI, RFC 8705 and the redirect, public-client
  // and registered-target rules. The five FAPI jobs above (sts_fapi2.js,
  // sts_fapi2_message_signing.js, sts_fapi_advanced.js, sts_fapi_baseline.js,
  // sts_fapi_http_signatures.js) were EXTENDED in place and keep their rows;
  // these four are new.
  // D12 (#444): which addresses an OAuth redirect may be, in a development
  // and a product realm — RFC 7591's allowlist (STS-REG-0070), the
  // management API's writes (0071) around a legacy value put there over
  // LDAP, the front-channel URI's origin (0171) (tests/redirect_uri_schemes.js).
  { file: 'sts_redirect_uri_schemes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): public clients in a product realm — PKCE, rotation,
  // claims from the directory, client credentials refused, a confidential
  // client unchanged, the method a create writes, an undeclared method
  // (STS-OAUTH-0553) (tests/public_clients_product.js).
  { file: 'sts_public_clients_product.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an RFC 8707 resource, a GNAP right's locations and every
  // audience name a registered target, in both modes (STS-OAUTH-0950, 0951,
  // STS-GNAP-0903, 0904) (tests/registered_targets.js).
  { file: 'sts_registered_targets.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 8705 both halves over real handshakes with the main port
  // — the Credentials door and its refusals, the explicit mapping against a
  // foreign CA openssl makes (posted as a client trust anchor, recorded first
  // and removed at the end), section 3.4, UserInfo, introspection, refresh
  // rebinding, registration, /admin-api bound tokens and #1050
  // (tests/rfc8705_mtls.js).
  { file: 'sts_rfc8705_mtls.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444), PHASE 5, SIGNING AND JOSE (G04). Each works in throwaway
  // realms of its own, chooses each realm's mode, and removes them only when
  // STS_TEST_REMOVE_REALMS=1. None writes a process-wide setting.
  // D12 (#444): a token's x5u/x5c/both/none per use case and per realm, the
  // chain the x5u names verified leaf to Root, signed_metadata's cache, ES256
  // and HS256 ID Tokens (tests/jose_certificate_header.js).
  { file: 'sts_jose_certificate_header.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): keys.kidFormat — the RFC 9278 thumbprint URI as a token's
  // kid, computed and verified here, the second JWKS entries, per realm
  // (tests/jose_kid.js).
  { file: 'sts_jose_kid.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): keys.postQuantumSigning off in one realm — JWKS, three
  // metadata documents, a registration naming ML-DSA-44
  // (tests/pq_signing_switch.js).
  { file: 'sts_pq_signing_switch.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): keys.signingAlgorithms and keys.jwksCertificateUrl per
  // realm, and ES256K in a product realm, at the JWKS, discovery, the crypto
  // report and the token endpoint (tests/signing_algorithm_allowlist.js).
  { file: 'sts_signing_algorithm_allowlist.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the pre-phase-5 algorithm-list pins over the wire, SAML
  // algorithm support, a post-quantum attester advertised
  // (tests/signature_policy_metadata.js).
  { file: 'sts_signature_policy_metadata.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the refresh token as a JWE at the token, introspection and
  // revocation endpoints, its refusals by code, per realm, an algorithm
  // change (tests/refresh_token_encryption.js).
  { file: 'sts_refresh_token_encryption.js', browser: false, local: true,
    optIn: '444' },
  // #2712: a named authorization server's own refresh_token_signing_alg,
  // refresh_token_encryption_alg and _enc (ML-DSA-65 in ML-KEM-768, the
  // composite ML-DSA-65-ES384 in HPKE-10-KE) at its own token and
  // introspection endpoints, their refusals by code, and the realm's
  // CNSA 1.0 default beside them. Not a #444 job, so it runs by default.
  { file: 'sts_named_server_refresh_tokens.js', browser: false, local: true },
  // D12 (#444): /admin-api/keys/history through a rotation and an emergency
  // rotation — retired, dropped with the certificate kept, no private
  // material (tests/signing_history.js).
  { file: 'sts_signing_history.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an RFC 7523 signer's chain at the token endpoint — forged,
  // pinned, expired, mismatched, external, unreadable, another realm's, a
  // rebuilt branch, and client authentication in product
  // (tests/signer_chain_validation.js).
  { file: 'sts_signer_chain_validation.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 9126 pushed authorization requests over the wire —
  // discovery, the push and the flow, section 2.3's refusals, client
  // authentication by mode, the request_uri's refusals, section 2.4, the
  // require policy, pushed request objects, DPoP binding, the store's cap
  // and the monitor's rows and counters (tests/par.js).
  { file: 'sts_par.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 9101 / OIDC Core 6 request objects — by value, every
  // algorithm, unsigned, typ, the require settings, request_uri fetched
  // from this job's own listener, this job's own JWE, named servers, the
  // round trip, registration and /admin-api/crypto
  // (tests/rfc9101_request_objects.js). Needs OUTBOUND_TEST_HOST.
  { file: 'sts_rfc9101_request_objects.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a request object's jti accepted once — the passes, a held
  // flow, by reference, at PAR, the switch and the used-assertion history
  // (tests/rfc9101_request_object_jti.js). Needs OUTBOUND_TEST_HOST.
  { file: 'sts_rfc9101_request_object_jti.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): RFC 9701 JWT introspection responses verified and
  // decrypted by the job's own code, section 5's intended-for rule, named
  // servers, OAuth 2.1 and product (tests/rfc9701_introspection.js).
  { file: 'sts_rfc9701_introspection.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the five sender-constraint settings, one realm each, at
  // the token endpoint, UserInfo and /admin-api
  // (tests/sender_constraints.js).
  { file: 'sts_sender_constraints.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): OpenID Connect dynamic registration — every registration
  // rule by its code, RFC 7592, enforcement, a fetched jwks_uri from this
  // job's own listener, the display URIs (tests/oidc_registration.js).
  // Needs OUTBOUND_TEST_HOST.
  { file: 'sts_oidc_registration.js', browser: false, local: true,
    optIn: '444' },
  // #1329: language-tagged client metadata and the consent catalog's scope
  // sentences, on the sign-in and consent views. No listener of its own.
  { file: 'sts_localized_metadata.js', browser: false, local: true },
  // D12 (#444): authorization_code_once.js — a code presented once whatever
  // the outcome (STS-OAUTH-0789), its 30-second floor waited out, the replay
  // revoking what the first redemption and its refresh bought, two at once,
  // oauth2.codeReplayIdempotent's control (STS-OAUTH-0958).
  { file: 'sts_authorization_code_once.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): oidc_code_attempts.js — a code-flow sign-in and a single
  // sign-on on the applications' and the person's authentication attempts,
  // one session.presented row per single sign-on, consent included.
  { file: 'sts_oidc_code_attempts.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): opaque_access_token.js — a 43-character handle, a miss like
  // any other, revocation, the setting cleared, a full store refused (pins a
  // 500 recorded STS-OAUTH-0228, not STS-OAUTH-0979).
  { file: 'sts_opaque_access_token.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): refresh_rotation_policy.js — rotation on its own switch
  // (STS-OAUTH-0138), the client binding behind RFC 9700 mode (0140), the
  // widened scope in every mode (0142), OAuth 2.1's unnamed and undeclared
  // clients (0297, 0299), /oauth2/oauth21's section 4.3.1 row.
  { file: 'sts_refresh_rotation_policy.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): rfc9068_access_tokens.js section 3 — the issued header and
  // claims, roles of the client not a namesake, UserInfo and /admin-api
  // refusing an ID Token (STS-OAUTH-0247), a foreign audience (0114), the
  // token endpoint's audience refusals (0244, 0245, 0246).
  { file: 'sts_rfc9068_access_tokens.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): asvs_product_limits.js, asvs_protocol_rules.js and
  // asvs_all_or_nothing.js — what product mode limits, per realm, with each
  // opt-out written on the realm; pins a trust realm's console roles unseen
  // at SCIM and SSF.
  { file: 'sts_asvs_product_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): implicit_token_responses.js — the implicit grant beside
  // id_token, the RFC 9700 waiver and the per-application token response
  // types, dynamic registration's list, the administrator's write
  // (STS-OAUTH-0133, 0163, 0998, 0999, 0127; STS-REG-0183, 0364, 0203).
  { file: 'sts_implicit_token_responses.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 7009 revocation in BOTH modes in one run — the
  // development half, the realm switched to product, STS-OAUTH-0612 naming
  // both clients, a rotating chain, a named server narrowing the methods
  // (tests/rfc7009_revocation.js).
  { file: 'sts_rfc7009_revocation.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): which scopes a client may be issued and that the issuance
  // policy decides it — protected scopes in both modes, product's default
  // set, a refresh narrowed, delegated permissions, an operator's
  // role-issuance document without a rule, RFC 9396 types, an exchange's
  // scope (tests/scope_policy.js, tests/scope_rules_policy.js).
  { file: 'sts_scope_rules_policy.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): /admin-api/grants, claim-providers, commands and deliveries
  // paged, each list on its own parameter, clamped, searched, walked
  // (tests/oauth_lists_paging.js).
  { file: 'sts_oauth_lists_paging.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the 2026-09-12 hard-coded-value sweep's endpoint half — the
  // password grant by mode, the DPoP nonce per realm, registration, the
  // Transaction Code, the demonstration's routes gone, OpenID4VCI tokens in
  // product (STS-VC-0086), did:web per realm, a grant assertion with no iat
  // (tests/oauth_oid4vc_hardcoded.js).
  { file: 'sts_oauth_oid4vc_hardcoded.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 9470 without the test peer — max_age, the return
  // marker, STS-OAUTH-0500/0502/0503/0504, UserInfo as the resource server,
  // a TOTP step-up, the write doors, the monitor's eight counters exactly
  // (tests/rfc9470_step_up.js).
  { file: 'sts_rfc9470_step_up.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 9396 rich authorization requests, every feature a
  // client sees, the parser's codes 0450-0460, 0153 and 0937 off the audit
  // log (tests/rfc9396_authorization_details.js).
  { file: 'sts_rfc9396_authorization_details.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): the OAuth 2.0 / OIDC conversation of
  // tests/oauth_model_wire.js in four realms, every one of its 464
  // non-browser steps held to tests/oauth_model_wire.snapshot.json after
  // the realm, the origin and what only TLS changes are put back. The
  // snapshot must move beside the job when the in-process file goes
  // (OAUTH_WIRE_SNAPSHOT).
  { file: 'sts_oauth_model_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 9728 imports through load-resource-metadata — members,
  // extensions, signed_metadata, eleven refusals by code, section 3.1/3.3,
  // product's internal-address refusals with nothing dialled, the plan,
  // the fetch policy, the create-time checks (protected_resource_metadata).
  // Runs a listener of its own on OUTBOUND_TEST_HOST.
  { file: 'sts_protected_resource_metadata.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the sign-out as a static surface over /authn-api/logout —
  // shell, index, view, CSRF binding, result, a WS-Federation fan-out's
  // signed-out document, the JSON door, the recent-sign-in rule (logout_api).
  // Waits a minute out for section 9.
  { file: 'sts_logout_api.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what the OpenID conformance suite asked, asked directly —
  // EdDSA off by default, tenant/session_expiry, the profile scope, RFC 6749
  // sections 6 and 4.1.2 in every mode, the request_uri fragment, a missing
  // response_type, RFC 9700's one-sentence redirect refusal
  // (oidcc_conformance_defaults, oidcc_conformance_findings).
  { file: 'sts_oidcc_conformance_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): Back-Channel Logout's registration rules and every
  // delivery's fate against relying parties this job runs — retry, the two
  // dead letters, wsignout1.0, forgetting one RP, the setting off, and
  // section 2.7's refresh revocation (backchannel_logout,
  // backchannel_logout_gaps).
  { file: 'sts_backchannel_logout_deliveries.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): RP-Initiated Logout against a live session — validate
  // before ending, the confirmation and its sentences, the hint, the
  // return and its warning box, the authorization endpoint's error page,
  // the second sign-in's reason (rp_initiated_logout).
  { file: 'sts_rp_initiated_logout_sessions.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): the console's, portal's and reports' clients learn nothing
  // from an invented Host, in either mode; DPoP proofs through the token
  // endpoint's verifier (oidc_rp_addresses, oidc_rp_dpop).
  { file: 'sts_oidc_rp_clients.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): OpenID Provider Commands against a relying party this job
  // runs — the Command Token, roles and last_access as kept, aud_sub
  // learned and sent back, a dead letter retried by hand, automatic
  // commands, the acts, registration (provider_commands).
  { file: 'sts_provider_commands_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444), PHASE 5, the reports application. Each job signs its
  // people in as the public client sts-report (report_signin.js, or its
  // own copy of that flow with the scope chosen) in a throwaway realm, and
  // removes the realm only when STS_TEST_REMOVE_REALMS=1.
  // D12 (#444): report_query.js — the query document's refusals and caps,
  // the CSV/JSON/PDF formats, the catalog and OpenAPI document, the
  // definitions/schedules/jobs lists; pins report.schedule never queuing.
  { file: 'sts_report_query.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): report_access_policy.js — REPORT_USE/REPORT_ADMIN issuance
  // to people, applications and the console roster, the access-control
  // policy per row, permitReportSharing no, 0017/0018.
  { file: 'sts_report_access_policy.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): report_parameter_names.js — a parameter name of 1 to 64
  // characters in a saved bag, a run and a filter (0004, 0030).
  { file: 'sts_report_parameter_names.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): report_passkey_ceremonies.js and report_post_login.js — the
  // passkeyCeremonies and postLoginProgress sources over real rows.
  { file: 'sts_report_sources.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444), PHASE 5, SIGN-IN AND ACCOUNTS (fork G10). Each works in
  // throwaway realms and removes them only when STS_TEST_REMOVE_REALMS=1.
  // D12 (#444): the sign-in surface over /authn-api — the screen's shell,
  // index, view and binding, its acts, the steps after it (code page, set-up,
  // passkey ceremony, start over), the consent screen and who is asking, no
  // bearer id in the audit log (authn_api, authn_mfa_api, authn_consent_api).
  { file: 'sts_authn_api_surface.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a disabled account at every door a client reaches, in a
  // development and a product realm; SCIM's active; a SCIM DELETE's Logout
  // Token at the test peer (account_disable, account_delete A6).
  { file: 'sts_account_disable.js', browser: false, local: true,
    optIn: '444',
    testPeer: true },
  // D12 (#444): /account-api's table and body rules; SSH certificate
  // issuance, ownership, revocation and RFC 8628 device-grant CLI use.
  { file: 'sts_account_api.js', browser: false, local: true,
    optIn: '444' },
  // #2447: one-time transaction identifiers on /account-api, in a
  // throwaway realm. Not a #444 job, so every suite schedules it.
  // Removed only when STS_TEST_REMOVE_REALMS=1.
  { file: 'transaction_protection.js', browser: false, local: true },
  // D12 (#444): an application's allowed sign-in mechanisms and second
  // factors as a named authentication policy, at the screen, OAuth and
  // WS-Federation (authn_mechanism_enforcement, mfa_mechanism_enforcement).
  { file: 'sts_authn_mechanism_enforcement.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): evidence to clear a second factor, context-specific words,
  // authn.sessionsEndedBefore, the delay after a wrong password, and what a
  // sign-out revokes by mode (asvs_identity_rules, asvs_session_limits).
  { file: 'sts_asvs_identity_and_session.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the wallet sign-in's shells and /authn-api/wallet — the
  // index, the start view, the binding codes, the start and the poll, the
  // enrolment's refusals (authn_api_wallet).
  { file: 'sts_authn_api_wallet.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the sign-in screen's certificate first factor over a real
  // handshake on the main port, EST-enrolled, and its five refusals
  // (authn_certificate_signin).
  { file: 'sts_authn_certificate_signin.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): launch.js's target rules — a registered redirect URI passed
  // on as target_link_uri, everything else refused 400 STS-LAUNCH-0007,
  // the observed-only address included (sts_idp_initiated_launch.js holds
  // the rest of the door).
  { file: 'sts_launch.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): hosted_session_bounds.js — the console's, the portal's and
  // reports' own session bound: the confirm door (STS-REG-0368/0369), a
  // mixed save writing nothing, the audit row, and the portal's bound
  // enforced at the authorization endpoint (30 s, waited out).
  { file: 'sts_hosted_session_bounds.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): authn_policy.js and authn_policy_by_group.js — the profile's
  // refusals (STS-AUTHN-0242/0243/0244), inheritance and reset, a group
  // naming a policy (STS-LDAP-0195, STS-AUTHN-0541/0534) and precedence
  // decided at the sign-in screen.
  { file: 'sts_authn_policy.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): session_cap.js — authn.maxSessions and
  // authn.maxSessionsPerSubject at the sign-in screen (STS-AUTHN-0337,
  // STS-AUTHN-0292), every cap a realm setting.
  { file: 'sts_session_cap.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): stable_subject.js and authn_session_refusals.js — entryUUID
  // over LDAP (STS-LDAP-0076), sub = urn:uuid:<entryUUID> through a rename
  // and a re-create, SCIM ids, no entry no token (STS-WSTRUST-0017), and a
  // refused session answered with the screen (STS-AUTHN-0180).
  { file: 'sts_stable_subject.js', browser: false, local: true,
    optIn: '444' },
  // #3215: a person is read by the whole name the directory holds, in a
  // development and a product realm: RFC 7523 and RFC 7522 assertions, the
  // sign-in screen, sign-out and disable, and SPNEGO between two realms.
  { file: 'sts_person_name_resolution.js', browser: false, local: true },
  // D12 (#444): session_reauthentication.js — prompt=login keeps the sid,
  // rotates the <sid>.<handle> cookie, keeps refresh tokens in RFC 9700
  // mode, tells CAEP nothing; another person replaces the session.
  { file: 'sts_session_reauthentication.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): eap_acr_values.js section E — phr and phrh requested and
  // earned by real passkeys (passkey_wire_kit.js), STS-AUTHN-0459 and
  // STS-OAUTH-0970.
  { file: 'sts_eap_acr_values.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): credential_removal_sessions.js — a removed passkey, app and
  // recovery-code set end the sessions they signed in and no other.
  { file: 'sts_credential_removal_sessions.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): Device Bound Session Credentials over the wire — the offer,
  // registration, the bound cookie honoured and its absence not, refresh,
  // a replayed or foreign proof ending the session, several accounts each
  // bound on its own, Secure-Session-Skipped (STS-AUTHN-0460), include_site,
  // deviceBoundRequired (STS-AUTHN-0461, 0462) (tests/device_bound_sessions.js).
  { file: 'sts_device_bound_sessions.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a remembered browser (#265) — the bearer device, the
  // cookie, the skip off and on, the console still asking, another browser,
  // a copied cookie compromising the device (tests/browser_devices.js).
  { file: 'sts_browser_devices.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): several accounts signing out — the account step off
  // (STS-LOGOUT-0013) and on, the default moved, a gone account
  // (STS-LOGOUT-0012), every account, RP-Initiated Logout's choice, SAML
  // SLO by SessionIndex, WS-Federation (tests/multi_account_logout.js).
  { file: 'sts_multi_account_logout.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): several accounts when two tabs act at once — sign-ins,
  // selections (STS-AUTHN-0348), sign-outs, a session revoked under a flow,
  // an administrator ending one, the set on /admin-api/sessions
  // (tests/multi_account_concurrency.js).
  { file: 'sts_multi_account_concurrency.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): several signed-in accounts' rules sts_multi_account.js does
  // not ask — the setting off unchanged (SAML, IsPassive's sentence, the OP
  // iframe's script by SHA-256, the shells), ForceAuthn, a NameID naming
  // nobody, a transient NameID, IsPassive's generic sentence and its
  // account.ambiguous row, SAML 1.1, wfresh, Session Management's list run
  // in a VM, re-authentication, tickets, a dead account (STS-AUTHN-0345),
  // forget (0347), the full-set rule (0340), adoption and the wallet
  // enrolment (STS-VC-0093) (multi_account_protocols, multi_account_sessions).
  { file: 'sts_multi_account_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the portal's API — a realm's custom attributes in a product
  // realm (STS-LDAP-0169/0206/0207/0208/0164, STS-PORTAL-0626..0629), the
  // delegate search (STS-PORTAL-0620, the stsProvisionedBy stamp refused at
  // every door, STS-LDAP-0076 over LDAPS), an empty self-issued list, and
  // Resources I own (portal_custom_attributes, portal_delegate_search,
  // portal_list_refusals, portal_owned).
  { file: 'sts_portal_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what a passkey sign-in asks and refuses — discoverable
  // credentials and the user handle, synced passkeys under
  // backupEligibility, product's first-use refusal, one choice or one per
  // passkey, a key carrying no role (passkey_discoverable,
  // passkey_backup_eligible, passkey_first_use_product,
  // passkey_aggregate_devices, passkey_no_role).
  { file: 'sts_passkey_signin_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what the passkey policy's rows do to a ceremony — named
  // profiles by group and application, the names a prompt shows, the
  // clients offered no ML-DSA and the learned register (passkey_named_
  // policies, passkey_names, passkey_client_rules).
  { file: 'sts_passkey_policy_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what a passkey's attestation is held to — its algorithms
  // recorded and enforced (ML-DSA chains made at run time), the rules at
  // sign-in, a security key's serial (passkey_attestation_algorithm,
  // passkey_attestation_signin, passkey_enterprise_serial). Needs Node 24
  // (the service's native ML-DSA signing makes the chains).
  { file: 'sts_passkey_attestation_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the passkey policy's profile — the built-in rows, whole
  // saves and their refusals, what a security key is asked, the
  // usernameless door, synced keys, a minimum security-key PIN length
  // (CTAP 2.1 minPinLength) and a sign-in with no username required
  // (passkey_policy, passkey_pin_length, passkey_require_usernameless).
  { file: 'sts_passkey_policy_profile.js', browser: false, local: true,
    optIn: '444' },
  // #1955 P7: legacy U2F credentials imported and used with the appid
  // extension (the AppID's hash only with appid true), appidExclude on a
  // registration, and credProtect asked and enforced. Throwaway realms of
  // its own; every key made when it runs.
  { file: 'sts_webauthn_u2f_import.js', browser: false, local: true },
  // D12 (#444): appPasskeyPolicy and a group's stsPasskeyPolicy, their
  // refusals, which profile a sign-in gets by client_id and by group
  // precedence, the application read's card data, the delete refused while
  // named (passkey_policy_on_application).
  { file: 'sts_passkey_policy_references.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a realm with no passkey profile follows the DEFAULT realm's
  // (passkey_policy P3). Exclusive: it saves the default realm's profile,
  // which every realm without one follows, and resets it in a finally.
  { file: 'sts_passkey_policy_inheritance.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): the classical retry of an ML-DSA registration at the portal
  // and at the sign-in step, list-and-refuse, a post-quantum passkey
  // required for one application, both lanes
  // (passkey_post_quantum_fallback, passkey_post_quantum_required).
  { file: 'sts_passkey_post_quantum_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the passkey refusals as rules of a realm's own role-issuance
  // document, written from the template and edited (passkey_xacml D).
  { file: 'sts_passkey_xacml.js', browser: false, local: true,
    optIn: '444' },
  // EXTENDED, no row change: sts_passkey_post_quantum_required.js (codes
  // STS-AUTHN-0357 and 0228 off the audit log, opt-in realm removal) and
  // sts_passkey_report.js (section g, a realm with real enrolments). Both
  // stay `browser: false` and keep their current flags; sts_passkey_report
  // now also needs STS_LDAP_PORT (plain 389) for its LDAP delete.
  // D12 (#444): webauthn_addresses, webauthn_policy, webauthn_session,
  // webauthn_ceremony_log and webauthn_enterprise_attestation over the wire
  // — the origin and RP ID a ceremony is held to (product refusing a
  // misfit), what the options offer, the primary/second-factor policy codes
  // (0044/0045/0046/0531), a key as the only credential, the ceremony and
  // algorithm-mismatch audit rows, enterprise attestation by RP ID (0500).
  // Throwaway realms through passkey_wire_kit.js.
  { file: 'sts_webauthn_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): post_login, post_login_started and post_login_references —
  // the post-quantum passkey migration at the sign-in (held, the upgrade
  // replacing the classical key in place, alongside, a device that cannot,
  // the classical fallback), the policy's codes, the group and application
  // references (0195, 0203, 0543), and a started activity asking its groups
  // with the policy off.
  { file: 'sts_post_login_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): second_factor_doors.js and totp_password_only_doors.js —
  // the five password-only doors by code in two product realms (an entry's
  // stsMfaRequired, an authenticator app, a passkey, the realm's policy),
  // the TOTP person admitted in development, authn.passwordAloneDoors, and
  // every app-password refusal off /admin-api/audit.
  { file: 'sts_second_factor_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): password_policy.js and password_named_policies.js — the
  // default profile, its history and generator, the profile as an entry,
  // the LDAP door, named profiles by group and application, precedence at
  // the forced change, STS-AUTHN-0108/0540.
  { file: 'sts_password_policy_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): recovery_assurance.js — recoveryAssurance any / not-weaker
  // / operator-only at the reset link, an administrator's set-password,
  // the keytab door (STS-KRB-0128) and a recovery code (STS-AUTHN-0380).
  { file: 'sts_recovery_assurance.js', browser: false, local: true,
    optIn: '444' },
  // ---------------------------------------------------------------------
  // #444's D12, PHASE 6 (2026-11-15): PKI and certificate enrollment —
  // ACME, EST, SCEP, stored certificates, the CA's build, the signer
  // truststore and pinned signers. Same rules as phase 5's block: throwaway
  // realms, codes off /admin-api/audit, realms removed only when
  // STS_TEST_REMOVE_REALMS=1; none is exclusive.
  // ---------------------------------------------------------------------
  // D12 (#444): the ACME envelope read strictly, by code (STS-ACME-0012,
  // 0013, 0014, 0018, 0024, 0025, 0032) (acme_jws, acme_protocol).
  { file: 'sts_acme_envelope.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the enrollment core's rules and EST's door by code
  // (cert_enrollment, est_handlers, application_enrollment).
  { file: 'sts_enrollment_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): SCEP's CMS rules by code — an empty transactionID, a
  // messageDigest not the content's, an envelope for another key
  // (scep_enrollment).
  { file: 'sts_scep_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a certificate stored on an application or a person through
  // the admin doors, and the certificate details view (stored_certificates,
  // application_stored_certificates, application_entry_unowned,
  // certificate_details).
  { file: 'sts_stored_certificate_doors.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what a realm's CA is built from — the key and signature
  // settings, the alternative key, a rebuild recertifying the signing keys
  // (pki_defaults, pki_hybrid, pki_rebuild_recertifies).
  { file: 'sts_pki_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the signer truststore's admission and refusals, and pinned
  // signers (signer_truststore, pinned_signers).
  { file: 'sts_signer_trust.js', browser: false, local: true,
    optIn: '444' },
  // #2118 phase 4: named truststores and their use cases through
  // /admin-api/truststores, in throwaway realms; the default realm's
  // service-wide half is tests/truststores_api.js's, in process.
  { file: 'sts_truststores.js', browser: false, local: true },
  // D12 (#444): the main port's chain ends with the service Root, byte for
  // byte (tls_presented_root).
  { file: 'sts_tls_presented_root.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an outside certificate is the one entry storing it, at the
  // sign-in screen, /tls/sign-in, SCIM, SSF and /xacml (stored_certificates,
  // application_stored_certificates). Posts a test Root to the client
  // truststore and removes it.
  { file: 'sts_client_certificate_mapping.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the remaining enrollment codes — EST's /nonce, a realm named
  // twice, re-enrollment, clientAuth, ML-KEM templates, a product
  // application's secret and Basic switch, ACME's CA profile and replaces
  // (cert_enrollment, est_handlers, application_enrollment).
  { file: 'sts_enrollment_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the CA build's refusals, the xml pin slots and a pinned key
  // signing at once with pki.pinnedSignerLeadMinutes 0 (pki_defaults,
  // pki_hybrid, pki_rebuild_recertifies, pinned_signers).
  { file: 'sts_pki_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a certificate follows its holder's entry through a rename
  // and a delete over LDAP (certificate_holder_rename).
  { file: 'sts_certificate_holder_rename.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a presented certificate's revocation under hard-fail — a
  // served CRL, an unanswered one, noRevAvail beside a CRL DP
  // (revocation_status). Posts test Roots to the client truststore and
  // removes them; needs OUTBOUND_TEST_HOST for its CRL.
  { file: 'sts_revocation_hard_fail.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the directory copy of a realm's CRL over the LDAP socket,
  // unbound, in development and product (crl_directory_publication).
  { file: 'sts_crl_directory_publication.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): paranoid mode against certificates the service's own CA
  // issued and revoked, at the main port's handshake and at an outbound
  // dial (listener_path_rules, outbound_gate). Exclusive: writes
  // pki.paranoid and pki.revocationCheck on the default realm and resets
  // them in a finally; needs OUTBOUND_TEST_HOST.
  { file: 'sts_paranoid_pki_own_ca.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // D12 (#444): another ACME account's revocation, and an X25519 key the CA
  // cannot certify (cert_enrollment).
  { file: 'sts_enrollment_accounts.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the service Root and the process branch refuse a composite
  // key and change nothing (pki_hybrid, pki_rebuild_recertifies).
  // Exclusive: they are every job's.
  { file: 'sts_pki_process_scope.js', browser: false, local: true,
    optIn: '444',
    exclusive: true },
  // ---------------------------------------------------------------------
  // #444's D12, PHASE 7 (2026-11-15): federation, SAML, WS-Trust and
  // WS-Federation. Same rules as phase 5's and 6's blocks: throwaway realms,
  // codes off /admin-api/audit, realms removed only when
  // STS_TEST_REMOVE_REALMS=1; none is exclusive. sts_idp_initiated_saml.js
  // (above) was extended with its codes.
  // ---------------------------------------------------------------------
  // D12 (#444): every WS-Trust refusal a request reaches on both SOAP
  // versions, the JWT's RFC 9068 / 8693 shape, SAML 1.1 as a token type, the
  // AppliesTo's claim settings, wstrustJwtScope's warnings and the reserved
  // password at LDAPS and /sts (wstrust_fault_codes, wstrust_jwt_claims,
  // wstrust_saml11, wstrust_token_claims, wstrust_scope_warnings,
  // reserved_password_refusal).
  { file: 'sts_wstrust_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the requester by WS-Security message signature and by TLS
  // client certificate, each refusal by code (wstrust_message_signature,
  // wstrust_client_certificate). Posts an outside test Root to the client
  // truststore and removes it.
  { file: 'sts_wstrust_requester_auth.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the WSDL, the capability document, WS-MEX and the WSDL
  // against the published schemas (wstrust_metadata). Needs xmllint and
  // STS_XML_SCHEMA_DIR, as sts_xml_schema_validation.js does.
  { file: 'sts_wstrust_metadata.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): WS-Federation's SAML 2.0 token names its session, and wauth
  // as a step-up (wsfed_saml2_token, wsfed_wauth_step_up).
  { file: 'sts_wsfed_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): one trip to the screen per SAML request, the AuthnRequest's
  // envelope, back-channel logout, the attribute authority, the metadata
  // and its TLS leaf, a relying party's written metadata, the
  // identity-provider-initiated list (saml2_force_authn,
  // saml_interop_findings, saml_listener_key, saml11_metadata_written,
  // saml_idp_initiated_tab).
  { file: 'sts_saml_sso_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a service provider's signatures on both bindings, the
  // signing policy, observed certificates, metadata consumption and expiry,
  // encryption with no certificate (saml_request_signatures,
  // saml_signature_algorithms, saml_metadata_lifecycle).
  { file: 'sts_saml_signatures.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what a partner's sign-in creates, stamps and joins — the
  // service as its own partner (federation_jit, stable_subject F,
  // portal_delegate_search A, mail_address_sources 4,
  // federation_group_authority, sourced_attributes).
  { file: 'sts_federation_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the federation pages' shell and the unconverted ACS
  // (federation_pages).
  { file: 'sts_federation_pages.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): who may resolve a SAML 2.0 and SAML 1.1 artifact the
  // service minted for a signed-in browser, the SourceID rule across
  // realms, HTTP-POST-SimpleSign both ways, and the artifact stores' bounds
  // and lifetimes (saml_artifact_and_simplesign, saml_artifact_digests B, C,
  // E, F).
  { file: 'sts_saml_artifacts.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): RFC 7522 section 3 item by item at a running token
  // endpoint, the lenient readings of items 4 and 6, a registered
  // certificate and the replay, and a registered copy of a revoked
  // certificate (saml_assertion_grant, STS-PKI-0129).
  { file: 'sts_saml2_bearer_items.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the SAML, WS-Trust and WS-Federation half of the
  // hard-coded-values sweep — delivery addresses in both modes, the
  // signature algorithm and organisation settings, WS-Trust's credential
  // rules, the SAML 1.1 responder's queries, the WS-Federation metadata's
  // honesty (saml_family_hardcoded B, C, E, G, H, I).
  { file: 'sts_saml_family_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the rest of what the SAML interoperability harnesses
  // found — a LogoutRequest's Destination, the logout link's query
  // signature, /saml2/unsolicited, product's attribute authority, SAML 1.1
  // for Shibboleth and its product responder — and Single Logout's
  // signatures and the console's SAML 2.0 actions (saml_interop_findings A,
  // C, D, E, G; saml_request_signatures I, J).
  { file: 'sts_saml_interop_rules.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): every XML Signature family the service verifies — RSA,
  // PSS, ECDSA, EdDSA, DSA, ML-DSA, SLH-DSA — on both bindings and on
  // signed metadata, Single Logout for a subset, SHA-1 and RSA-MD5
  // (saml_signature_algorithms 1, 2). Needs node 24's ML-DSA and SLH-DSA
  // keys (the tests image's runtime).
  { file: 'sts_saml_signature_families.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a service provider's metadata after it is consumed — the
  // refresher run through /admin-api/scheduler, a realm trust anchor and
  // aggregates, MDQ against this job's listener, product's refusals for an
  // unknown entityID (saml_metadata_lifecycle 3b, 3c, D, F). Its listener
  // is dialled at OUTBOUND_TEST_HOST, in a realm with
  // federation.outboundAllowHttp on.
  { file: 'sts_saml_metadata_sources.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what WS-Trust and WS-Federation answer, held to
  // tests/ws_model_wire.snapshot.json's development and product passes,
  // over the wire (ws_model_wire).
  { file: 'sts_ws_model_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what a WS-Trust delegation leaves in the delegation
  // register and on /admin-api/users, and SAML 1.1 on behalf of somebody
  // (wstrust_jwt_claims N, wstrust_fault_codes D, wstrust_saml11 T2).
  { file: 'sts_wstrust_register.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an inbound OpenID Connect relationship against a stand-in
  // OpenID Provider on the runner (oidc_partner_kit.js) — the code flow's,
  // the hybrid's and the fragment's refusals by code, discovery, login
  // initiation, refresh through scheduler/run, self-registration and
  // Request Objects, WebFinger (federation_oidc_rp 1-8, 9b). Its listener
  // is dialled at OUTBOUND_TEST_HOST, in a realm with
  // federation.outboundAllowHttp and outboundSkipTlsVerification on.
  { file: 'sts_federation_oidc_rp.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): this service as a FAPI client of that stand-in — what each
  // profile forces, DPoP and private_key_jwt as the partner sees them,
  // JARM, nonces, registrations, refresh, 1-advanced over mutual TLS
  // (federation_fapi_client, federation_oidc_rp 10).
  { file: 'sts_federation_fapi_client.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a partner's sign-out, every refusal by its code, in a
  // development and a product realm, against partners written here
  // (federation_signout 0, 2-6).
  { file: 'sts_federation_signout_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a partner's encrypted assertion or ID Token, every refusal
  // by its code, in both modes (federation_encryption 0, 3-6). Its product
  // realm needs a process that holds a key-encryption key and persists
  // keys, as every product and store stack does.
  { file: 'sts_federation_encryption_codes.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): which people a partner may assert — the product profile
  // form and its refusals, another browser, one link per person,
  // any-existing (federation_subject_policy 1i-00, 1m-0, 3c, 5;
  // federation_consumer_providers N3-N8).
  { file: 'sts_federation_subject_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): Discord, GitHub and Google through their own profiles
  // against provider-shaped servers on the runner, and the portal's
  // disconnect of the only way in (federation_consumer_providers A, D, E,
  // F, N11-N12). Dialled at OUTBOUND_TEST_HOST.
  { file: 'sts_federation_consumer_providers.js', browser: false,
    optIn: '444',
    local: true },
  // D12 (#444): one sign-in through each named social provider's dummy —
  // companion/social_idps.js served by this job, dialled at
  // OUTBOUND_TEST_HOST (social_idp_signins).
  { file: 'sts_social_idp_signins.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a federation partner's Shared Signals from a stand-in
  // transmitter on the runner: discovery, a poll stream, session-revoked,
  // account-disabled's block (STS-FED-0156) and its lifting
  // (ssf_transmitters B-G, I).
  { file: 'sts_ssf_transmitters.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): OpenID Federation's refusals by code — an unresolved
  // entity, the current key, a suspended subordinate, the extensions'
  // parameters, automatic and explicit registration, and every later
  // request object of an automatic RP (oidfed_entity, oidfed_extensions,
  // oidfed_registration, oidcc_conformance_findings 4).
  { file: 'sts_oidfed_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what both SAML identity providers answer, held to
  // tests/saml_model_wire.snapshot.json's development AND product passes,
  // over the wire (saml_model_wire).
  { file: 'sts_saml_model_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a service provider's LogoutRequest whose NameID is
  // encrypted to the realm — rsa-1_5 refused in product before any key
  // operation (STS-KEYS-0070), rsa-oaep decrypted, development unwrapping
  // it, another key's STS-SAML-0020.
  { file: 'sts_saml_encrypted_logout.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the SAML halves of an application's claim settings, read
  // out of real assertions — its own attribute rows by audience (SAML 2.0
  // NameFormat, SAML 1.1 namespace), its selection replacing the realm's,
  // the realm's custom attributes as text (application_claims C,
  // application_claim_selections C, custom_attribute_claims D).
  { file: 'sts_application_saml_claims.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): a session the service itself scored MEDIUM (a development
  // realm's risk.mediumScorePercent 1, observed, then enforced) meeting
  // the identity-provider-initiated doors of WS-Federation, SAML 2.0 and
  // SAML 1.1: stepped up once, refused when still unmet (wsfed_initiation
  // g, saml_initiation D).
  // A risk that rises ends a session through conditional access.
  { file: 'sts_risk_ends_session.js', browser: false, local: true },
  // A rise of risk its policy could not decide on, answered at the person's
  // next sign-in or by the risk.owed-reactions job, once.
  { file: 'sts_risk_owed_reactions.js', browser: false, local: true },
  // Received signals the signal-response policy could not decide on, from a
  // partner by push and by poll and at the portal, answered by the
  // ssf.owed-signals job, once and in order.
  { file: 'sts_ssf_owed_signals.js', browser: false, local: true },
  { file: 'sts_risk_initiation.js', browser: false, local: true,
    optIn: '444' },
  // ---------------------------------------------------------------------
  // #444's D12, PHASE 8 (2026-11-15): GNAP, XACML, AuthZEN, fine-grained
  // authorization and UMA. Same rules as phase 5's to 7's blocks:
  // throwaway realms, codes off /admin-api/audit, realms removed only when
  // STS_TEST_REMOVE_REALMS=1; none is exclusive. The GNAP jobs share
  // gnap_wire_kit.js (LOCAL_HELPERS) over oauth_wire_kit.js and
  // gnap_flow.js; none needs the test peer.
  // ---------------------------------------------------------------------
  // D12 (#444): an unregistered key as an instance of a registered GNAP
  // client, in a product and a development realm, and the instance
  // records it is handed (gnap_unregistered_instances, gnap_instances).
  // Waits a minute for gnap.grantLifetimeS 60 to pass.
  { file: 'sts_gnap_instances_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): which layer refuses a GNAP document — the bound, the
  // schema, the walker — each by its code (gnap_request).
  { file: 'sts_gnap_request_layers.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): what ends a GNAP grant from outside the protocol — one
  // session's sign-out, the grant's own row on /admin-api/sessions, a
  // global sign-out, a disabled account, a deleted client entry — in a
  // product realm (gnap_revocation).
  { file: 'sts_gnap_revocation_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the access-type catalogue's door and each built-in rule of
  // a GNAP right by its code, and RFC 9396 reading the same catalogue at
  // /oauth2/token (gnap_catalogue, gnap_limits_ownership).
  { file: 'sts_gnap_catalogue_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): who must be asked for a GNAP grant, the step-up and
  // approval by an absent owner, each refusal by its code
  // (gnap_interaction). Waits a minute for gnap.ownerApprovalLifetimeS.
  { file: 'sts_gnap_interaction_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): GNAP impersonation and derivation asked of the delegation
  // policy in a product realm of the job's own, each refusal by its code
  // (gnap_delegation).
  { file: 'sts_gnap_delegation_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): per-client opaque identifiers, a user reference from
  // another client, the grant lifetime and the per-person revoke, by code
  // (gnap_person_grants). Waits a minute for gnap.grantLifetimeS 60.
  { file: 'sts_gnap_person_grants_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): GNAP's interaction pages as a static surface over
  // /gnap-api — the shell, the index, the protocol's answers, the view,
  // the binding of an act, the answer and the user code — with grants made
  // at /gnap (gnap_interact_api).
  { file: 'sts_gnap_interact_api_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an application's own gnap_access_token rows in the GNAP
  // tokens a person's grants release (application_claims E, left by
  // phase 7).
  { file: 'sts_gnap_application_claims.js', browser: false, local: true,
    optIn: '444' },
  // A conditional access cap on a GNAP application: its access token's
  // lifetime and rights, and its ID Token's exp. A throwaway realm.
  { file: 'sts_gnap_restrictions.js',    browser: false, local: true },
  // D12 (#444): the AuthZEN mapping contract, the tab's acts, the
  // evaluation, the batch and the access request profile, each refusal by
  // its code (authzen_map, authzen_evaluation, authzen_admin,
  // authzen_access_request). Posts three outside test Roots to
  // the client truststore and removes them (tools/pep-credential.js).
  { file: 'sts_authzen_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an application's own fine-grained policy, the switch, the
  // types and issuance, each refusal by its code, and applications named
  // like Object.prototype's members (fga_policies, fga_console,
  // fga_issuance, fga_owned_policy_names). Pins remove-access-type-row's
  // refusal answered 500 (STS-API-0139), a suspected defect.
  { file: 'sts_fga_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): User-Managed Access 2.0 — the protection API, the
  // uma-ticket grant and /admin-api/uma — each refusal by its code
  // (uma_protection, uma_grant, uma_admin).
  { file: 'sts_uma_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): an issuance Deny names the rule kind that made it — the
  // audit row's sentence for another rule's Deny, with and without an
  // obligation, and the role sentence (issuance_refusal_reason).
  { file: 'sts_issuance_refusal_reason.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the XACML store, the PIP and the JSON Profile through
  // /admin-api/xacml and POST /xacml/pdp (xacml_service). Posts an outside
  // test Root to the client truststore and removes it.
  { file: 'sts_xacml_service.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the Policy Administration Point's templates, edits and
  // refusals through the editor's API (xacml_pap).
  { file: 'sts_xacml_pap.js', browser: false, local: true,
    optIn: '444' },
  // #2025: an embedded remote PEP bound to its application through
  // /admin-api/xacml (set-pep-application, clear-pep-application,
  // issue-pep-credential with an application), the application's page, the
  // clean-up when the application is deleted, and the audit rows
  // (xacml_pep_binding in process). In a realm of its own.
  { file: 'sts_xacml_pep_binding.js', browser: false, local: true },
  // D12 (#444): the AuthZEN binding for OAuth 2.0 token exchange over
  // /access/v1/evaluation(s), in both modes (authzen_token_exchange).
  // Posts an outside test Root to the client truststore and removes it.
  { file: 'sts_authzen_token_exchange.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the access-control policy as a request reaches it — the
  // portal's own account, a realm's override refusing it, disabled and
  // deleted, xacml.enforceAccess off, and /admin-api/mode's row
  // (access_policy).
  { file: 'sts_access_policy.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the delegation facts' doors and the register — may_act,
  // semantics, not-delegated, the attributes' grammar (STS-REG-0194) and
  // the paged policy view (delegation_policy J, K, N).
  { file: 'sts_delegation_facts.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): every GNAP endpoint's answer held to the recorded wire,
  // in a development and a product realm (gnap_model_wire).
  { file: 'sts_gnap_model_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): every AuthZEN answer held to the recorded wire, in a
  // development and a product realm (authzen_model_wire). Posts six
  // outside test Roots to the client truststore and removes them.
  { file: 'sts_authzen_model_wire.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): AuthZEN search's and the access request profile's
  // remaining refusals by code (authzen_evaluation, authzen_access_request).
  // Waits a minute for a denial to expire. Posts an outside test Root to
  // the client truststore and removes it.
  { file: 'sts_authzen_search_access.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the AuthZEN tab's view and its acts' effects
  // (authzen_admin).
  { file: 'sts_authzen_admin_view.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): the enable's grant to the realm's REMOTE_PEPS holders, the
  // exchange's bound (STS-FGA-0017), a policy denying delete (0014) and
  // AuthZEN as the granted holder (STS-AUTHZEN-0046) (fga_pep_grant,
  // fga_issuance, fga_authzen). Posts two outside test Roots to the client
  // truststore and removes them.
  { file: 'sts_fga_grant_codes.js', browser: false, local: true,
    optIn: '444' },
  // D12 (#444): UMA's PAT refusals and the claims interaction endpoint by
  // code (uma_protection 0103, 0105-0107; uma_claims 0400, 0407).
  // Who an RPT is issued to and what it is upgraded from. Its own realm.
  { file: 'sts_uma_party.js', browser: false, local: true },
  // The mail to an owner whose approval a request waits for, from the
  // `capture` transport's outbox. Its own realm.
  { file: 'sts_uma_owner_mail.js', browser: false, local: true },
  // Whom a declared issuer's `<name>@partner.example` names: nobody, at both
  // assertion grants, the token exchange and a UMA claim_token. Its own
  // product realm.
  { file: 'sts_assertion_outside_names.js', browser: false, local: true },
  { file: 'sts_uma_pat_codes.js', browser: false, local: true,
    optIn: '444' },
  // #293 WP1 (2026-10-13): clients an administrator created through
  // /admin-api, in a development and a product realm — the device grant
  // for a client declaring it (and refused one that does not), PAR required
  // on one client's entry, and `id_token token` / `code token` refused in
  // product (STS-OAUTH-0126).
  { file: 'sts_admin_client_policies.js', browser: false },
  // #293 WP4 (2026-10-13): client_secret_jwt issued and (in product)
  // refused, and RFC 8705's tls_client_auth and self_signed_tls_client_auth
  // over a real handshake on the main port, for clients created through
  // /admin-api, in a development and a product realm.
  { file: 'sts_client_authentication.js', browser: false },
  // #293 WP2 (2026-10-13): a JAR client created through /admin-api, its
  // request objects and key set served by this job — registered request_uri
  // and jwks_uri, the registered algorithm, signed objects required; product
  // refusing a plain-http request_uri at registration, and the https flow
  // where a directory is shared with the service.
  { file: 'sts_jar_admin_client.js',     browser: false },
  // #293 WP3 (2026-10-13): OpenID Connect Back-Channel Logout delivered to
  // the test peer's `bcl` role (tests/peer/peer_bcl.js), which verifies each
  // Logout Token as a relying party must; a product realm whose
  // security.outboundAllowedHosts admits no internal address refusing the
  // peer's private address (STS-OAUTH-0534). Needs the peer (`testPeer`).
  { file: 'sts_backchannel_logout.js',   browser: false,
    testPeer: true },
  // SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561), over HTTP in a
  // throwaway realm that inherits the stack's mode, one cookie jar and two
  // people: both kept live and the picker, login_hint, prompt=select_account
  // and prompt=none (account_selection_required), SAML 2.0 IsPassive and a
  // <Subject> hint, WS-Federation, the sign-out's account step, RP-Initiated
  // Logout by id_token_hint's sid, one account signed out while the other
  // stays, and forget. `local: true`: the sign-in surface, the picker and
  // the sign-out are this repository's.
  { file: 'sts_multi_account.js',        browser: false },
  // ONE ACCOUNT PER TAB IN THE PORTAL, IN A REAL BROWSER (#561): two Chrome
  // tabs sharing one cookie jar, a different account in each, a reload
  // keeping each, and one signed out from its tab leaving the other tab's
  // working. One browser, serially.
  { file: 'sts_multi_account_tabs.js',   browser: true },
  // The mail channel (#63): delivery to the Mailpit the stack runs, a
  // product realm of its own, verification, a self-service reset, a dead
  // letter. Skips its delivery sections where there is no catcher.
  { file: 'sts_mail.js',                 browser: false },
  // The emailed code and sign-in link (#64): the authentication policy on
  // the Policies resource, and both mechanisms as a first and a second
  // factor, in a product realm, delivered to the same catcher.
  { file: 'sts_email_factor.js',         browser: false },
  // The language chooser over HTTP in a realm (#539): the action prefixed
  // once, the 303 to a local return only, the cookie, ui_locales first, and
  // discovery's ui_locales_supported.
  { file: 'sts_language_chooser.js',     browser: false },
  // The prose the server writes into a view (#543): /admin-api translates
  // a setting's label and description only for a request naming a language,
  // changes nothing else, and never the OpenAPI document.
  { file: 'sts_server_prose.js',         browser: false },
  // #64's addresses: an administrator's verified, a person's own change
  // pending until its link is followed, and the recovery-code reset.
  { file: 'sts_email_verification.js',   browser: false },
  // A person's attributes set, added to and removed from through
  // /admin-api (#228), in a realm of its own.
  { file: 'sts_person_attributes.js',    browser: false },
  // Sign-in names (#644): a live stsPseudonym resolves as that person's
  // uid, a pending email does not, and the portal and the console edit
  // the same attribute.
  { file: 'sts_pseudonyms.js',           browser: false },
  // Attribute sources against the stack's real PostgreSQL and MariaDB
  // (#94, #356): a database, a read-only account and a table of the job's
  // own, TLS verified against the source's own chain, the password read
  // from a shared file, a sign-in carrying the attribute claim, and refuse
  // on failure. A dialect whose URL is unset is skipped; both unset, or no
  // shared directory, skips the job.
  { file: 'sts_attribute_sources.js',    browser: false },
  // Secret push destinations (#221 P3): the register over /admin-api in a
  // realm of its own — the write credential in no answer and refused by
  // reveal-secret, and in development a file destination on the shared
  // directory, test-pushed and read back. Refused in product mode.
  { file: 'sts_secret_destinations.js',  browser: false },
  // THIS SERVICE'S POSTGRES PERSISTENCE, ACROSS A REAL RESTART (moved from
  // the parent project, 2026-10-23): it starts iya-sts processes of its own
  // against a database it creates in the stack's postgres, restarts them, and
  // asserts what came back, what did not, coordination on and off, that the
  // connection is TLS as postgres reports it, that the database's certificate
  // is verified, and that a missing database stops the start. Skips where no
  // database is supplied (an AWS target, ./run-coverage.sh).
  //
  // IN THE `bulk` LANE SINCE 2026-11-18: it is the one job that loads the
  // RUNNER (two iya-sts processes of its own at once, each with a request
  // worker: the runner container went from ~0.2-0.6 GB to 1.6 GB in it), and
  // in every mode but cluster it ran beside the bulk loads, which start with
  // the last segment. GitHub run #468's resources.log: single-node, beside
  // sts_directory_bulk_load_scim and _ldap, the mode's lowest available
  // memory (2.5 GB) and the CPU saturated in 14 % of its samples; cells, the
  // run queue at 7.0 against the mode's 4.0. In the lane it runs before the
  // three loads, one at a time with them, and beside the `main` lane's one
  // job; it touches nothing another job reads (its own database, its own
  // processes), which is what a lane asks. Measured cost, from the same
  // logs: about +3.5 minutes in single-node, mariadb and cells (the lane,
  // ~15-18 minutes, is the last segment's long pole), -0.5 in memory, none
  // in cluster. `exclusive: true` would separate it from the loads too, but
  // it would push the whole lane past it and cost ~+10.5 minutes there —
  // single-node's 175 minutes of jobs against its 190-minute bound.
  //
  // WHAT THIS DOES NOT FIX: the cluster mode's watchdog kill (#468, 300 s,
  // one second after "Test completed successfully", its teardown dropping
  // the database). There the lane is already deferred and the job ran with
  // nothing beside it; the pressure was the stack itself — both nodes at
  // 5.1-5.2 GB resident, 6 GB of swap in use, 0.7-0.8 GB available.
  { file: 'sts_persistence_postgres.js', browser: false, lane: 'bulk' },
  // OAuth 2.0 Attestation-Based Client Authentication (#229): a client
  // attester made at run time, the challenge endpoint, PAR, the code and
  // refresh token bound to the client instance, the DPoP combined mode and
  // introspection, in a realm of its own.
  { file: 'sts_client_attestation.js',   browser: false },
  { file: 'vc_did.js',                   browser: false },
  // ---------------------------------------------------------------------
  // TWO CELLS OF ONE SERVICE (#98, 2026-09-28). Each runs only in the
  // `cells` mode (`./run-tests.sh --modes=cells`), which hands the runner
  // both cells by name (STS_TEST_CELL_A_URL, STS_TEST_CELL_B_URL), and
  // declines to run in every other mode, naming the variable. `local`:
  // they drive this repository's own `/admin-api` and a stack only this
  // repository's launcher builds. What they share is cells_kit.js.
  //
  //   sts_cells_map.js        each cell reports both, the peer reachable
  //                           over the channel, a tiered store, no address
  //   sts_cells_routing.js    a login name is unique across cells (409 at
  //                           the other), and a creation naming another
  //                           cell as home is made there (D1)
  //   sts_cells_traveller.js  a flow started at cell A for a person homed
  //                           at cell B restarts at home, pinned, and is
  //                           served there through A — code, tokens, one
  //                           key set (D8, D9) — and a pushed request made
  //                           at B is found from A (D10)
  //   sts_cells_transfer.js   a realm that lists `ca>us` holds the session
  //                           at A with a projection; a disable at home
  //                           ends it at A (D4, D6)
  //   sts_cells_release.js    another cell's residents are refused under
  //                           the strict default and listed once the realm
  //                           permits it (D11)
  //   sts_cells_rehome.js     a person moved from B to A: what they held
  //                           ended, entryUUID and sub kept, signed in at A;
  //                           a jurisdiction the realm forbids refused (8.8)
  //   sts_cells_console.js    an administrator signs in to /admin through
  //                           cell B, and /admin/cells draws both cells
  //   sts_cells_ldap.js       a bind at cell B's LDAPS for a person homed
  //                           at A is verified at home (D2)
  //   sts_cells_kerberos.js   an AS and a TGS exchange at cell B's TCP 88
  //                           for a person homed at A are answered at home,
  //                           a sign-out at A included (#588)
  //   sts_cells_scim_client.js  one outbound SCIM client across both cells
  //                           (#553): a refused transfer pushes nothing,
  //                           both cells' people pushed from home, a group
  //                           keeping both cells' members, a shared pause, a
  //                           move that is not a deactivation, and a group
  //                           deleted only when both cells answer (it cuts
  //                           and restores the link, so it runs before
  //                           sts_cells_unreachable.js)
  //   sts_cells_agents.js     an agent whose owner is homed at B, asked for
  //                           at A: refused by the transfer rule, then
  //                           registered, approved, used, held and
  //                           withdrawn (#3259)
  //   sts_cells_unreachable.js  cell B cut off from A (tests/tools/
  //                           cell_link.js): fail-closed refuses a refresh,
  //                           a sign-in and a bind; fail-open refreshes a
  //                           held session (D6). Restores the link. LAST of
  //                           the cells jobs, so a link it failed to
  //                           restore costs no other
  // ---------------------------------------------------------------------
  { file: 'sts_cells_map.js',            browser: false },
  { file: 'sts_cells_routing.js',        browser: false },
  { file: 'sts_cells_traveller.js',      browser: false },
  { file: 'sts_cells_transfer.js',       browser: false },
  { file: 'sts_cells_release.js',        browser: false },
  { file: 'sts_cells_rehome.js',         browser: false },
  { file: 'sts_cells_console.js',        browser: false },
  { file: 'sts_cells_ldap.js',           browser: false },
  { file: 'sts_cells_kerberos.js',       browser: false },
  { file: 'sts_cells_scim_client.js',    browser: false },
  { file: 'sts_cells_agents.js',         browser: false },
  { file: 'sts_cells_unreachable.js',    browser: false },
  // ---------------------------------------------------------------------
  // LAST, ALL THREE OF THEM, AND THE ORDER IS THE WHOLE OF WHY IT IS SAFE
  // (2026-09-06).
  //
  // The three bulk-load jobs put five thousand people, fifty groups and five
  // thousand memberships EACH into the DEFAULT REALM and delete none of it —
  // that is what they are for, and their headers argue both halves. Every job
  // above them therefore runs against the directory it has always run against,
  // and the one that walks every console page does so before the store has
  // fifteen thousand rows in it. A job added after this line inherits a large
  // directory; one added above it does not.
  //
  // **THEY DO THE SAME WORK THROUGH THREE DIFFERENT DOORS** — SCIM, the raw
  // LDAP socket and this service's own management API — and everything they
  // share is in `bulk_load.js`, so a difference between their numbers is a
  // difference in the door. Each stamps every name it invents with its own
  // door (`bulk-scim-…`, `bulk-ldap-…`, `bulk-api-…`), which is what lets
  // three of them run in one suite against one directory that nothing deletes
  // from.
  //
  // **THE ORDER AMONG THE THREE IS DELIBERATE AND IT IS NOT ALPHABETICAL.**
  // SCIM first, LDAP second, `/admin-api` last, because each raises
  // `ldap.maxEntries` for what IT is about to add and the one that runs last
  // leaves the highest ceiling — so a person poking at the service afterwards
  // is not up against a full directory. Reversing them works and leaves a
  // ceiling sized for the smallest of the three runs.
  //
  // **AND THEY CARRY A TIMEOUT OF THEIR OWN**, which no other entry here does.
  // Ten thousand sequential writes take about four minutes against a warm
  // local service and more in a container on a loaded CI host, against the
  // runner's 300s default — so without this each would be killed partway
  // through and reported as a hang rather than as the measurement it is.
  //
  // **THE LDAP ONE NEEDS THE DIRECTORY'S OWN SOCKET**, which
  // `docker-compose.yml` deliberately does not publish. The launchers arrange
  // it and hand the job `STS_LDAP_URL` — `./run-tests.sh` by putting
  // the runner on the bridge with the service, and `./local-run-tests.sh`
  // (removed 2026-09-16) by layering `tests/docker-compose-ldap.yml` with a
  // free host port. It is NOT
  // marked `docker: true`: that flag is for a job needing a DAEMON, and this
  // one needs a port. Run by hand with neither, it FAILS naming the variable
  // rather than reporting green having driven nothing.
  { file: 'sts_directory_bulk_load_scim.js', browser: false,
    timeoutMs: 1800000,
    reuseConnections: true, lane: 'bulk' },
  { file: 'sts_directory_bulk_load_ldap.js', browser: false,
    timeoutMs: 1800000,
    reuseConnections: true, lane: 'bulk' },
  { file: 'sts_directory_bulk_load_api.js',  browser: false,
    timeoutMs: 1800000,
    reuseConnections: true, lane: 'bulk' },
  // FIFTY THOUSAND OVER LDAP, and LAST — it leaves the directory an order of
  // magnitude larger than the three above found it, so every job that walks a
  // page or reads a register has run before it. It drives
  // sts_directory_bulk_load_ldap.js's file at a different scale rather than
  // copying its client; that file argues why. The watchdog is sized for the
  // failure it exists to report — a quadratic come back — rather than for the
  // half minute the adds actually take.
  //
  // **DISABLED 2026-09-13, TO MAKE THE SUITE FASTER.** Commented out rather
  // than deleted: the file is kept and nothing else in the suite depends on
  // it, so putting this entry back is the whole of re-enabling it. While it is
  // out, nothing holds the LDAP add path to constant time past five thousand.
  // { file: 'sts_directory_bulk_load_ldap_50k.js', browser: false,
  //   timeoutMs: 3600000 }
];

// ---------------------------------------------------------------------------
// THE HELPERS, and `env/local.js`. None of these is a job; every one of them is
// reached by a `require` from at least one job above, which is the whole reason
// it is here. The set was computed as the transitive local-require closure of
// the jobs, not chosen. Nothing copies a new require in from the parent
// (#430, 2026-10-23): a `require('./x.js')` that names nothing in this
// directory fails at load as MODULE_NOT_FOUND, a failed job with a name in
// it rather than a silent gap.
// ---------------------------------------------------------------------------
const HELPERS = [
  'browser_flags.js',
  'expectation.js',
  'jwt_vc_json_common.js',
  'module_paths.js',
  // Required by jwt_vc_json_common.js since the parent's 2026-09-17 copy;
  // missing here from 5ecc178 until 2026-09-18, which failed every job that
  // loads that helper with MODULE_NOT_FOUND — exactly what the note above
  // says a missing helper looks like.
  'page_load.js',
  'random_username.js',
  'wait_for.js',
  'env/local.js'
];

// ---------------------------------------------------------------------------
// THE HELPERS THAT ARE OURS (2026-09-06). Same idea as a job's `local: true`.
// `HELPERS` above began as the parent's require closure. `--vendor-check` is
// gone with the sync (#430, 2026-10-23): a file in either list is maintained
// here, and neither list says which repository may edit it. See the header.
//
// They stay listed rather than merely present so that closure is written
// down. A helper that nothing lists is still loaded by the `require` that
// names it; the list is the record, not a gate that reports it GONE
// upstream.
const LOCAL_HELPERS = [
  // Which jobs may skip in which kind of run (#3423); the runner reads it,
  // and tests/expected_skips.js holds it to this file. A job that declines
  // somewhere owes it a line.
  'EXPECTED_SKIPS.js',
  // D12 (#444, phase 5): the plumbing of the six OAuth wire jobs above —
  // throwaway realms, applications and a person through /admin-api, a
  // cookie-keeping browser, the sign-in and consent screens through
  // authn_signin.js, JWS and JWE signed and sealed here, DPoP proofs, a
  // listener the service dials, codes off /admin-api/audit, the opt-in
  // realm removal.
  'oauth_wire_kit.js',
  'passkey_wire_kit.js',
  // D12 (#444, phase 7): the RST and fault plumbing of the WS-Trust jobs,
  // and the AuthnRequests, service provider keys and screen walk of the
  // SAML jobs, over oauth_wire_kit.js.
  'wstrust_wire_kit.js',
  'saml_wire_kit.js',
  // D12 (#444, phase 7): a stand-in OpenID Provider on the runner (plain
  // http, TLS and mutual TLS) that the federation jobs' realms dial.
  'oidc_partner_kit.js',
  // D12 (#444, phase 8): a GNAP realm per mode bound to gnap_flow.js's
  // resource-owner harness, entries with gnap_client.js's keys, a
  // resource server introspecting, a scheduler job run and waited for.
  'gnap_wire_kit.js',
  // LOCALISED (#571, rcbj's decision): it signs in at /authn/login, a
  // static surface over /authn-api since #571, through `authn_signin.js`;
  // it was a copy of the parent's (listed in HELPERS until then).
  'sts_applications.js',
  // LOCALISED (#576, on #569's rule): it passes the consent screen, a page
  // of the sign-in surface over /authn-api/consent since #576, through
  // `authn_signin.js`; it was a copy of the parent's (listed in HELPERS
  // until then).
  'consent_screen.js',
  // A GET sent as a browser's top-level navigation (#1443), which Node's
  // fetch cannot send: sts_backchannel_logout.js, sts_multi_account.js.
  'navigation.js',
  // Whether a page, an answer or a token names an address, by parsing
  // every URL in it rather than searching for a substring (CodeQL
  // js/incomplete-url-substring-sanitization, 2026-11-20).
  'url_match.js',
  // #2654: a recorded `<random>` accepting any random value in its place,
  // for every `*_model_wire` test's firstDifference().
  'wire_random.js',
  // The sign-in screen over `/authn-api` (#571): the shell, the view and
  // the act, with the CSRF binding — what every job that signs somebody in
  // at /authn/login goes through since the screen became a static surface.
  'authn_signin.js',
  // #2716: an ISO/IEC 18013-5 mdoc holder — CBOR, enough DER for a
  // certificate chain, ES256, ML-DSA and composite device keys through
  // pqc.js, the OpenID4VP session transcript and the DeviceResponse — for
  // sts_oid4vp_mdoc_pq.js. Requires nothing of the service.
  'mdoc_wallet_kit.js',
  // The wallet's pages over `/authn-api/wallet` (#574): the start, the wait
  // page's view, the collection and the Digital Credentials API's answer,
  // with the same binding — what `sts_oid4vp_wallet.js` and `sts_siop.js`
  // drive since the wallet's pages became routes of the sign-in surface.
  'wallet_signin.js',
  // A second opinion on a bbs-2023 credential (#1878): a proof derived from
  // it and verified by Digital Bazaar's bbs-2023-cryptosuite, from the tests
  // image's /opt/vc-suites — ldp_vc_issuance.js, ldp_vc_refresh.js and
  // vc_did.js check the issuer with it.
  'bbs_w3c.js',
  // The console's sign-in and a client of the operations its pages are
  // drawn from (#446). Copied from the parent on 2026-09-06 and written here
  // since; the static console (#446) made it a different helper from the
  // parent's, which signs in to a cookie-holding console.
  'console_signin.js',
  // A person whose password is their own in every mode (#2160): a
  // temporary password set by the job's administrator door, then the
  // person's own change at the sign-in screen, since a typed password is
  // temporary in product.
  'own_password.js',
  // What the static console asks for after a press, completed in the
  // browser as an administrator would (#2196): the write scope's popup
  // (#2189), its Continue, and a sign-in again (#2173), in the popup or on
  // the page, never a refusal swallowed. The browser console jobs press
  // their forms through it.
  'console_steps.js',
  // The portal's sign-in and a client of the operations its pages are drawn
  // from (#568): the static portal signs in as the public client
  // `sts-user-portal` and draws every page from `/account-api`.
  'portal_signin.js',
  // #2248's credential-level OAuth adapter: issue JWT / opaque access, ID and
  // refresh credentials through the portal, then send mutations and read the
  // audit through an independently signed-in console session.
  'credential_fuzz_oauth.js',
  // #2248's SAML adapter: RFC 7522 bearer assertions, the SAML 1.1 token
  // exchange, and both federation assertion-consumer doors.
  'credential_fuzz_saml.js',
  // #2248's GNAP adapter: a jwt-signed access token at POST /gnap/introspect.
  // An inactive answer is HTTP 200 {active:false}; the adapter maps that to
  // a refusal and reads STS-GNAP-0547 (or a more specific ended code) on
  // the audit.
  'credential_fuzz_gnap.js',
  // #2248's Kerberos adapter: a service ticket at GET /authn/spnego and
  // a TGS-REQ on TCP 88. The KDC has no replay cache, so that vector is
  // the acceptor's only.
  'credential_fuzz_kerberos.js',
  // #2248's credential family, mutation and refusal/audit contract.
  'credential_fuzz_kit.js',
  // The reporting application's sign-in (#1299): a DPoP-bound
  // `report:use report:admin` token for the public client `sts-report`, for
  // the Schemathesis auth proxy. There is no other report-api sign-in helper.
  'report_signin.js',
  // What the OpenID conformance suite's drivers share (#187): the suite's
  // API, a plan run module by module, and the ledger of argued failures and
  // known warnings. `sts_fapi_conformance.js` keeps its own copy (#176).
  'conformance_suite.js',
  // The person in front of the conformance suite (#571, rcbj's decision):
  // headless Chrome, one per job and one page at a time, opening each
  // address a module asks a person to visit and signing in on the real
  // scripted screen, which the suite's own HtmlUnit browser cannot draw.
  'conformance_browser.js',
  // A Kerberos client over raw TCP 88 and MS-KKDCP — AS, TGS, the GSS-wrapped
  // AP-REQ and SPNEGO — for `sts_kerberos_spnego.js` (2026-09-18). It reuses
  // the service's codec for the encodings and works out key usages and
  // checksums itself, so the exchange is not the KDC agreeing with itself.
  // Since #173 it also carries a FAST, OTP and authentication-indicator
  // client for `sts_kerberos_fast_otp.js`, written apart from the KDC's.
  'krb5_wire.js',
  // What the three sts_directory_bulk_load_*.js jobs share, which is
  // everything except the door.
  'bulk_load.js',
  // A SAML 2.0 assertion and an XML Signature, built by this suite's own code
  // — `sts_saml2_bearer_grant.js` signs with it, and so does the in-process
  // `tests/saml_assertion_grant.js`, which was the first require from `tests/`
  // into this directory and argues it at the top of that file (several
  // in-process files have followed it, here and to the enrollment and GNAP
  // clients below). There is ONE independent XML Signature implementation here
  // on purpose: a second copy would be a second place for exclusive
  // canonicalization to be wrong, which is the one thing a wrong copy would
  // hide.
  'saml_xmldsig.js',
  // GNAP's independent client instance (RFC 9421 signatures, RFC 9530 digests,
  // detached and attached JWS, the interaction hash) and the resource-owner
  // harness the three GNAP jobs share. Node built-ins only; nothing from gnap/.
  'gnap_client.js',
  'gnap_flow.js',
  // ACME's independent client (RFC 8555 flattened JWS, RFC 7638, the External
  // Account Binding MAC, RFC 9773's certificate identifier). Node's crypto, the
  // common/crypto_impl for CSRs (its own since #1280) and pkijs; nothing
  // from acme/.
  'acme_client.js',
  // EST's independent client (RFC 7030, RFC 8951): a DER reader, the
  // certs-only, csrattrs and multipart parsers, and a KEM template CSR.
  // Node built-ins only; nothing from est/ or common/cert_enrollment.js.
  'est_client.js',
  // The client lab's agent (#2056): its clients and virtual cards driven by
  // a job, files in and out.
  'client_lab.js',
  // SCEP's independent client (RFC 8894): node-forge for the PKCS#10, the
  // self-signed signer and the envelope, forge.asn1 and node's crypto for the
  // SignedData and the CertRep. Nothing from scep/ or cert_enrollment.js.
  'scep_client.js',
  // What the five real-client enrollment jobs share (#207-#211): the
  // management API, a trust bundle FILE for a client that is not node, a
  // bounded runner that masks secrets, the portal sign-in under a realm, a
  // CRL reader and `openssl req` at run time. Nothing from the service.
  'enroll_clients_kit.js',
  // tlsfuzzer's PLAN (#212): every script run, not applicable or run as a
  // refusal, each exception with its reason, and the runner that drives
  // tests/tlsfuzzer/sts_adapter.py; shared by sts_tlsfuzzer.js and the
  // in-process tests/tlsfuzzer_debugger.js. Nothing from the service.
  'tlsfuzzer_kit.js',
  // The remote XACML PEP's half of the Schemathesis PLAN (2026-11-16): its
  // surfaces, their auth and checks, and the provisioning of the PEP lane;
  // required by schemathesis_kit.js, which sts_schemathesis.js runs.
  'schemathesis_pep.js',
  // A registered OAuth client and a PKCE pair, for the jobs that start an
  // authorization request: product mode refuses an unknown client_id and a
  // public client without PKCE (2026-09-18).
  'oauth_fixtures.js',
  // What the service under test IS — its mode, its Kerberos realm, its base DN
  // — read from /admin-api/config rather than assumed (2026-09-18).
  'service_facts.js',
  // A CA MADE AT RUN TIME (#171): a listener certificate the service can be
  // told to trust through a `…CaFile` setting, for the jobs that run a push
  // or notify listener of their own — product mode ignores every skip of
  // verification — and the directory shared with the service its certificate
  // is written to. common/crypto_impl's encoder (its own since #1280); no
  // key material is committed.
  'outbound_test_ca.js',
  // A CRL DISTRIBUTION POINT FOR A CA A TEST MADE (#174): an empty list
  // signed by that CA, served from the job's own process on the address the
  // service dials a job's listeners at. A product-mode service refuses a
  // foreign certificate that names no list, so every chain this suite mints
  // names one — `tests/tools/pep-credential.js` included.
  'test_crl_host.js',
  // WHAT THE FOUR SAML INTEROPERABILITY JOBS SHARE (#189-#192): the check
  // ledger, the management API, a browser that walks the peer's origin and
  // the service's, and the peer's own log as the error-and-warning source.
  'saml_peer_kit.js',
  // A ZIP ARCHIVE BUILT FROM THE FORMAT (#215), for the dataset upload's
  // tests — `sts_admin_risk_upload.js` and the in-process
  // `tests/risk_upload.js`: one entry, several, a directory and __MACOSX/
  // beside the data, a declared size that lies. Node's zlib; nothing from
  // yauzl, which is the reader under test.
  'zip_writer.js',
  // WHAT THE NINE `sts_cells_*.js` JOBS SHARE (#98): each cell's management
  // API with a token minted at that cell, a cookie jar and a browser that
  // follows no redirect, a JWT checked against a key set with node's own
  // crypto, and a bounded wait for the global tier. Nothing from the
  // service. `sts_scim_client.js` reads it too, in the cells mode only, to
  // wait for a setting at cell B (CI run #250).
  'cells_kit.js',
  // WHAT THE TWO TOKEN-EXCHANGE CHAIN JOBS SHARE (#467): the four tiers'
  // provisioning, a browser's authorization-code walk with a desktop
  // User-Agent, the client_credentials and exchange requests, introspection,
  // and the delegation register and graph read back. Nothing from the
  // service.
  'token_exchange_chain_kit.js',
  // WHAT THE FOUR WS-TRUST CHAIN JOBS SHARE (#473): the four tiers and the
  // requesters' service accounts, the UsernameToken sign-in, the
  // OnBehalfOf / ActAs requests, an assertion or a JWT read and its
  // signature verified as a relying party would, and the register read
  // back. It takes the protocol-independent half from
  // token_exchange_chain_kit.js.
  'wstrust_chain_kit.js',
  // WHAT THE TWO KERBEROS CHAIN JOBS SHARE (#486): the four service
  // principals and their keys, the S4U2Self and S4U2Proxy requests over
  // krb5_wire.js, each ticket opened by the tier it is for (the AP-REQ, the
  // PAC's server signature, S4U_DELEGATION_INFO), and the register read
  // back. It takes the protocol-independent half from
  // token_exchange_chain_kit.js.
  'kerberos_chain_kit.js',
  // WHAT THE TWO GNAP CHAIN JOBS SHARE (#497): the four GNAP parties and
  // their keys, the catalogue they declare, the OpenID Connect sign-in, the
  // user assertion, the approval and the RFC 9767 derivations over
  // gnap_client.js, each token verified and introspected by its tier, the
  // original grant, the register and the optional capture. It takes the
  // protocol-independent half from token_exchange_chain_kit.js.
  'gnap_chain_kit.js',
  // WHAT THE THREE AGENT ISSUANCE JOBS SHARE (#3028): an agent with a client
  // credential, its host and a person's delegation, over /admin-api.
  'agent_job_kit.js',
  // AN AGENT AT A REAL TOKEN EXCHANGE (#3028), for the agent jobs about
  // something else: a person, a web application, and agents that hold a
  // delegation. Not a job.
  'agent_exchange_kit.js',
  // The realm, the policy and the gateway of the two external authorization
  // jobs' (#3257), and what they do with a real one.
  'ext_authz_kit.js',
  'ext_authz_gateway_kit.js',
  // A SERVICE AN AGENT JOB STARTS ITSELF, WITH A CLOCK IT MOVES (#3028). Not
  // a job.
  'agent_own_service_kit.js',
  // THE PEOPLE OF AN AGENT SCENARIO (#3028): each a browser of their own on
  // the portal or the console. Not a job.
  'agent_e2e_people.js',
  // THE COMPANION'S AGENT LAB, SET UP FOR A REALM (#3028): its clients with
  // the keys the lab made, their delegations and the tools. Not a job.
  'agent_lab_kit.js',
  'agent_trail_verifier.js',
  // The doors an agent is stopped at, for the governance job. Not a job.
  'agent_stop_door_kit.js',
  // THE SCIM AND THE CREDENTIAL JOB'S REALM (#3028): its people, their
  // tokens, and applications with a secret. Not a job.
  'agent_door_kit.js',
  // #3028, section 19: a realm set up for one real MCP gateway, and the tool
  // servers behind it.
  'agent_gateway_kit.js',
  'agent_gateway_tools.js',
  // An MCP server and an MCP client written from the specification (#3716).
  'mcp_kit.js',
  // THE USE CASES' KIT (#3028): one scenario over every gateway and the check
  // that page, token, tool and audit log agree; the gateways and what each
  // cannot do; the realm with its people, agents and services; a person on
  // the pages; what the two modes answer differently; and the run as one
  // readable page.
  'agent_e2e_kit.js',
  'agent_e2e_gateways.js',
  'agent_e2e_world.js',
  'agent_e2e_people.js',
  'agent_e2e_front.js',
  'agent_e2e_program.js',
  'agent_e2e_modes.js',
  'agent_e2e_report.js',
  // The tutorial's world, for its job and the local demonstration.
  'agent_e2e_tutorial_world.js',
  // A workload's JWT-SVID from the Workload API, as a workload asks.
  'agent_svid_kit.js',
  // THE CHAIN JOBS' OPTIONAL RECORD OF WHAT EACH LAYER WAS ISSUED: off
  // unless STS_CHAIN_CAPTURE names a directory, then `<job>.json` there with
  // every token, assertion or ticket, decoded. Required by the three chain
  // kits above and by the GNAP one. Nothing from the service.
  'chain_capture.js',
  // THE TEST PEER, FROM A JOB'S SIDE (#586): whether this run has one, a
  // tenant configured for a realm, the registrations each role needs, and
  // the readback of what reached the peer. The peer itself is tests/peer/,
  // a container of the stack; nothing from the service.
  'test_peer.js',
  // Maps a client_credentials application onto SSF_READ and SSF_MANAGE
  // before a job mints ssf.read or ssf.manage. Idempotent.
  'ssf_roles.js'
];

// ---------------------------------------------------------------------------
// THE WALLET AND CRYPTO MODULES, from client/src/. The first seven are named
// by a job; the last six are their transitive requires, computed rather than
// chosen — so a module that grows a new `require('./x.js')` over there arrives
// here as MODULE_NOT_FOUND at load, which is a failed job with a name in it.
//
// The modules the jobs reach in THIS repository — `bbs2023.js` in
// common/crypto_impl/ (this service's own since #663; the other engines
// since #1280), `client_auth.js` in oauth-oidc/ — are the code under test,
// not copies of the client's. `run-report.js` points MOCK_STS_DIR at the
// repository root so `module_paths.js` finds them where they actually live.
// ---------------------------------------------------------------------------
const CLIENT_MODULES = [
  // named directly by a job
  'did.js',
  'jose_jwe.js',
  'jws.js',
  'metadata_client.js',
  'pqc.js',
  'sd_jwt_vc.js',
  'vci_wallet.js',
  // reached only through the seven above
  'crypto_bytes.js',
  'dpop.js',
  'op_metadata.js',
  'pk_encryption.js',
  'symmetric_crypto.js',
  'vci_metadata.js'
];

module.exports = { JOBS: JOBS, HELPERS: HELPERS,
                   LOCAL_HELPERS: LOCAL_HELPERS,
                   CLIENT_MODULES: CLIENT_MODULES,
                   OPT_IN_SWITCHES: OPT_IN_SWITCHES };
