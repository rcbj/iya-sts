// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_authzen_access_request_rules.js
//
// ===========================================================================
// THE AUTHZEN ACCESS REQUESTS OVER THE WIRE (#444, D12): what
// `tests/authzen_access_request.js` and `authzen_access_request_nodes.js`
// hold in process and a client can see from outside, beyond what
// `sts_authzen.js`, `sts_authzen_codes.js`, `sts_authzen_search_access.js`
// and `sts_authzen_model_wire.js` ask already.
//
//   O. ONCE: one denial submitted six times at once is one request; each of
//      eight requests approved and denied at once has one decision, and its
//      state is that one; an approval is good for its tuple until it is
//      revoked, and for no other caller;
//   F. THE HOSTED FORM: no form_url by default; on, only the denial's
//      subject may open it (0147), a link nobody issued is 0146, emergency
//      access needs a justification (0083), the request made there is the
//      PEP's too, the ticket and the list are its subject's, and off a
//      submission is 0149;
//   P. THE APPROVER'S PAGE: what waits is listed to the approver the advice
//      names and to nobody else, the subject may not approve their own
//      request (0088), an approval given there is listed and revoked there,
//      and nobody else may revoke it;
//   C. THE CATALOGS: 403 while off (0153); on, the document, the items'
//      search, page and cursor (0151), the fields and what is granted, the
//      dependent catalog (0163, 0164), and a submission held to them (0152,
//      0165);
//   A. THE ACTOR: ignored while off; on, the caller itself is recorded, a
//      chain nobody vouched for is 0154 and a malformed one 0155;
//   B. SEVERAL AT ONCE: refused while off; on, the shape (0156, 0157, 0158),
//      one pending bundle, partial once decided apart, each approval for its
//      own item alone;
//   K. CALLBACKS, with a listener of this job's: a delivery that is not
//      answered 2xx is tried again by the scheduler's job and then
//      delivered, one POST for each, its bearer signed for the endpoint; a
//      refused bulk callback (0160), and one for a bundle once its last item
//      has ended; a standing subscription, one POST;
//   S. THE REALM'S NUMBERS: how long to wait, how long an emergency lasts,
//      how many denials are recorded, how often a callback is tried;
//   R. BY AN ACTOR: the owner of the application a verified chain names
//      decides once `authzen.accessRequestActorRouting` is on, and an
//      issuer's assertion proves a chain once, by a key set assigned to it
//      (0154, 0166, 0167);
//   T. ANOTHER TOKEN OF THIS REALM is neither a denial nor an approval,
//      whatever a person's attributes put in its claims (0073, 0084);
//   U. A resource of User-Managed Access is never denied so that it may be
//      requested here;
//   G. SHARED SIGNALS: off, no event; on, one to the application's stream;
//   L. A request nobody decided expires, and an approval is no longer than
//      `authzen.accessRequestMaxApprovalS`.
//
// OWNED HERE (local: true): the AuthZEN API is ours. Posts outside test
// Roots to the client truststore and removes them.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const https = require("https");
const K = require("./oauth_wire_kit.js").kit(
  "sts_authzen_access_request_rules");
const credentials = require("../tools/pep-credential.js");
const serviceTrust = require("../tools/service_trust.js");
const portalSignin = require("./portal_signin.js");
const ssfRoles = require("./ssf_roles.js");
const testCa = require("./outbound_test_ca.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const ADVICE = "urn:sts:xacml:advice:access-request";
const AR = "/access/v1/access-requests";
const SECRET = "arr-" + K.STAMP + "-secret";
const PASSWORD = "Arr-" + K.STAMP + "-Pass-9!";
const POLICY = [
  'namespace arr {',
  '    attribute act { category = actionCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"',
  '        type = string }',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    attribute approval { category = environmentCat',
  '        id = "urn:sts:xacml:authzen:approval-id" type = string }',
  '    policy arrRoot {',
  '        id = "urn:test:arr-root"',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule approved {',
  '            permit',
  '            condition integerGreaterThan(stringBagSize(approval), 0)',
  '        }',
  '        rule requestableRead {',
  '            deny',
  '            target clause act == "read"',
  '            on deny {',
  '                advice "' + ADVICE + '" {',
  '                    "' + ADVICE + ':approver-group" = "arrapprovers"',
  '                    "' + ADVICE + ':emergency" = "true"',
  '                }',
  '            }',
  '        }',
  '        rule requestableChoice {',
  '            deny',
  '            target clause act == "choose"',
  '            on deny {',
  '                advice "' + ADVICE + '" {',
  '                    "' + ADVICE + ':approver-group" = "arrapprovers"',
  '                    "' + ADVICE + ':entitlement" = "reader|Reads"',
  '                    "' + ADVICE + ':entitlement" = "writer|Writes"',
  '                    "' + ADVICE + ':entitlement-risk" = "writer|high"',
  '                    "' + ADVICE + ':entitlement-owner" = "writer|Team"',
  '                    "' + ADVICE + ':entitlement-scope" = ' +
  '"reader|eu|Europe"',
  '                }',
  '            }',
  '        }',
  '        rule requestableByActor {',
  '            deny',
  '            target clause act == "invoke"',
  '            on deny {',
  '                advice "' + ADVICE + '" {',
  '                    "' + ADVICE + ':approver-actor-owners" = "true"',
  '                }',
  '            }',
  '        }',
  '    }',
  '}'
].join('\n');

const added = [];
const stored = [];
const creds = {};
const portals = {};
let realm = null;
let PREFIX = "";
let appDn = "";

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

function get(url) {
  log.debug("Entering get().");
  log.debug("Leaving get().");
  return K.send(url).then(function (r) {
    return { status: r.status, body: r.json, text: r.text };
  });
}

function post(url, payload) {
  log.debug("Entering post().");
  log.debug("Leaving post().");
  return K.send(url, { json: payload || {} }).then(function (r) {
    return { status: r.status, body: r.json, text: r.text };
  });
}

// One request of an enforcement point, with its certificate.
function pep(cred, method, path, payload, headers) {
  log.debug("Entering pep(). " + method + " " + path);
  return new Promise(function (resolve, reject) {
    const target = new URL(K.base + PREFIX + path);
    const data = payload === undefined ? null : JSON.stringify(payload);
    const request = https.request({
      host: target.hostname, port: target.port || 443,
      path: target.pathname + target.search, method: method,
      ca: serviceTrust.trustedCa(), cert: cred.certPem, key: cred.keyPem,
      headers: Object.assign(data ? { "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(data) } : {}, headers || {})
    }, function (response) {
      let text = "";
      response.on("data", function (chunk) {
        text += chunk;
      });
      response.on("end", function () {
        let body = null;
        try {
          body = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in pep(): " + ((e && e.message) || e));
          // Not JSON: the caller reads the status and the text.
          body = null;
        }
        log.debug("Leaving pep(). " + response.statusCode);
        resolve({ status: response.statusCode, json: body, text: text,
                  headers: response.headers });
      });
    });
    request.on("error", reject);
    if (data) {
      request.write(data);
    }
    request.end();
  });
}

function refused(n) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return function (r) {
    assert.strictEqual(r.status, n, r.status + " " +
                       String(r.text || JSON.stringify(r.json)).slice(0, 300));
  };
}

// A refusal by its code, which is on the audit log and never in the answer.
async function coded(code, what, act, verdict) {
  log.debug("Entering coded(). " + code);
  const c = await K.coded(realm, code, act);
  check(what + " (" + code + ")", function () {
    verdict(c.answer);
    assert.ok(c.rose >= 1, code + " rose " + c.rose + " " +
              String(c.answer.text).slice(0, 300));
    assert.ok(String(c.answer.text || "").indexOf("STS-") < 0,
              "no code is sent");
  });
  log.debug("Leaving coded().");
  return c.answer;
}

function question(id, extra) {
  log.debug("Entering question(). " + id);
  log.debug("Leaving question().");
  return Object.assign({ subject: { type: "user", id: "arralice" },
                         action: { name: "read" },
                         resource: { type: "document", id: id },
                         context: { application: "todo-app" } }, extra || {});
}

// A question denied so that it may be requested, and the denial.
async function denied(asked, cred) {
  log.debug("Entering denied().");
  const r = await pep(cred || creds.pep, "POST", "/access/v1/evaluation",
                      asked);
  const context = (r.json || {}).context || {};
  const ar = context.access_request || {};
  assert.ok(r.json && r.json.decision === false && ar.binding_token,
            "a requestable denial: " + r.text.slice(0, 400));
  log.debug("Leaving denied().");
  return { asked: asked, context: context, request: ar,
           evaluationId: context.evaluation_id,
           denial: { expires_at: ar.expires_at,
                     binding_token: ar.binding_token } };
}

function submission(one, extra) {
  log.debug("Entering submission().");
  log.debug("Leaving submission().");
  return Object.assign({}, one.asked, { denial: one.denial }, extra || {});
}

async function submitted(one, extra, cred) {
  log.debug("Entering submitted().");
  const r = await pep(cred || creds.pep, "POST", AR, submission(one, extra));
  assert.strictEqual(r.status, HttpStatus.ACCEPTED, r.text.slice(0, 400));
  log.debug("Leaving submitted().");
  return r.json.task;
}

function decide(act, id) {
  log.debug("Entering decide(). " + act);
  log.debug("Leaving decide().");
  return K.send(api("/xacml/authzen/" + act + "-access-request"),
                { json: { request: id } });
}

function statusOf(id, cred) {
  log.debug("Entering statusOf(). " + id);
  log.debug("Leaving statusOf().");
  return pep(cred || creds.pep, "GET", AR + "/" + id);
}

// The question again, with the approval.
async function again(asked, approval, cred) {
  log.debug("Entering again().");
  const r = await pep(cred || creds.pep, "POST", "/access/v1/evaluation",
    Object.assign({}, asked, { context: Object.assign({}, asked.context,
                                                      { approval: approval })
    }));
  log.debug("Leaving again().");
  return r.json && r.json.decision;
}

async function portal(who) {
  log.debug("Entering portal(). " + who);
  if (!portals[who]) {
    portals[who] = await portalSignin.signInToThePortal(K.rb(realm), who,
      null, { password: PASSWORD });
  }
  log.debug("Leaving portal().");
  return portals[who];
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("arr", "development");
  PREFIX = "/realm/" + realm;
  for (const name of ["arralice", "arrbob", "arrcarol", "arrpep",
                      "arrother"]) {
    await K.ok(api("/users/create"), { username: name, invent: false,
      password: PASSWORD, attributes: { cn: name, sn: name, givenName: name,
        mail: name + "@arr.example" } }, "created " + name);
  }
  for (const k of ["pep", "other", "app"]) {
    creds[k] = await credentials.mint({ subject: "CN=arr-" + k + "-" +
                                        K.STAMP + ",O=Outside" });
    const posted = await credentials.trustRecorded(K.base, creds[k].anchorPem,
                                                   added);
    assert.ok(posted.ok, "the truststore took the test Root: " +
              posted.status);
  }
  const io = { get: get, post: post };
  stored.push(await credentials.storeOnEntry(io, K.base, PREFIX, "arrpep",
                                             creds.pep.leaf.pem));
  stored.push(await credentials.storeOnEntry(io, K.base, PREFIX, "arrother",
                                             creds.other.leaf.pem));
  const made = await K.ok(api("/applications/create"), {
    identifier: "arrapp", protocols: ["oauth2", "ssf"],
    fields: { oauthClientId: "arrapp", oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthAllowedScope: ["ssf.read", "ssf.manage"],
              oauthGrantType: ["client_credentials"] } }, "created arrapp");
  appDn = (made.application || {}).dn;
  await K.ok(api("/applications/add-certificate"), { application: "arrapp",
    certificate: creds.app.leaf.pem }, "arrapp's certificate");
  for (const member of ["arrpep", "arrother", made.application.dn]) {
    await K.ok(api("/groups/add-member"), { group: "authzen-peps",
      member: member }, member + " in authzen-peps");
  }
  for (const caller of ["arrpep", "arrother", "arrapp"]) {
    await K.ok(api("/xacml/authzen/set-scope"), { caller: caller,
      applications: ["todo-app"] }, caller + "'s scope");
  }
  // The subject is in the group too, and may not approve their own request.
  await K.ok(api("/groups/create"), { group: "arrapprovers",
    members: ["arrbob", "arralice"] }, "the approvers");
  await K.ok(api("/xacml/import-alfa"), { name: "arr-root", alfa: POLICY },
             "the root policy");
  log.debug("Leaving setUp().");
}

async function once() {
  log.debug("Entering once().");
  log.info("=== O. once ===");
  const one = await denied(question("o-1"));
  const all = await Promise.all([1, 2, 3, 4, 5, 6].map(function () {
    return pep(creds.pep, "POST", AR, submission(one));
  }));
  check("O1. one denial submitted six times at once is one request",
        function () {
    const ids = all.map(function (r) {
      assert.strictEqual(r.status, HttpStatus.ACCEPTED, r.text.slice(0, 300));
      return r.json.task.id;
    });
    assert.strictEqual(new Set(ids).size, 1, ids.join(" "));
  });
  const keyed = await denied(question("o-key"));
  const twice = await Promise.all([1, 2, 3].map(function () {
    return pep(creds.pep, "POST", AR, submission(keyed),
               { "Idempotency-Key": "arr-" + K.STAMP });
  }));
  check("O2. and with an Idempotency-Key", function () {
    assert.strictEqual(new Set(twice.map(function (r) {
      return r.json && r.json.task && r.json.task.id;
    })).size, 1, twice.map(function (r) {
      return r.text;
    }).join(" ").slice(0, 400));
  });
  const verdicts = [];
  for (let i = 0; i < 8; i += 1) {
    const task = await submitted(await denied(question("o-race-" + i)));
    const both = await Promise.all([decide("approve", task.id),
                                    decide("deny", task.id)]);
    const now = await statusOf(task.id);
    verdicts.push({ approve: both[0].status, deny: both[1].status,
                    status: now.json && now.json.task.status,
                    result: !!(now.json && now.json.result) });
  }
  check("O3. a request approved and denied at once has one decision",
        function () {
    verdicts.forEach(function (one) {
      const isApproved = one.approve === HttpStatus.OK;
      assert.notStrictEqual(isApproved, one.deny === HttpStatus.OK,
                            JSON.stringify(one));
      assert.strictEqual(one.status, isApproved ? "approved" : "denied",
                         JSON.stringify(one));
      assert.strictEqual(one.result, isApproved, JSON.stringify(one));
    });
  });
  const id = all[0].json.task.id;
  await decide("approve", id);
  const approval = (await statusOf(id)).json.result.approval;
  const uses = [await again(one.asked, approval),
                await again(one.asked, approval),
                await again(question("o-2"), approval),
                await again(one.asked, approval, creds.other),
                await again(one.asked, { id: approval.id })];
  check("O4. an approval is good for its question, as often as it is asked, " +
        "and for no other question and no other caller", function () {
    assert.deepStrictEqual(uses, [true, true, false, false, true]);
  });
  const altered = String(approval.state).replace(/\.([^.]*)$/, ".AAAA");
  const bad = await again(one.asked, { id: approval.id, state: altered });
  check("O5. its state altered, it is not used", function () {
    assert.strictEqual(bad, false);
  });
  const ended = await Promise.all([decide("revoke", id),
                                   decide("revoke", id)]);
  const after = [await again(one.asked, approval),
                 await again(one.asked, { id: approval.id })];
  check("O6. revoked twice at once it is revoked by one, and is used no " +
        "more", function () {
    assert.deepStrictEqual(ended.map(function (r) {
      return r.status;
    }).sort(), [HttpStatus.OK, HttpStatus.BAD_REQUEST]);
    assert.deepStrictEqual(after, [false, false]);
  });
  log.debug("Leaving once().");
}

async function form() {
  log.debug("Entering form().");
  log.info("=== F. the hosted form ===");
  const alice = await portal("arralice");
  const carol = await portal("arrcarol");
  const PAGE = "/portal/access-request";
  const off = await denied(question("f-off"));
  check("F1. no form_url while the form is off", function () {
    assert.strictEqual(off.request.form_url, undefined);
  });
  await coded("STS-AUTHZEN-0149", "F2. nor is a request made there",
              function () {
    return alice.act(PAGE, { evaluation_id: off.evaluationId });
  }, refused(HttpStatus.FORBIDDEN));
  await K.set(realm, "authzen.accessRequestForm", true);
  const one = await denied(question("f-1"));
  const view = await alice.page(PAGE, { evaluation_id: one.evaluationId });
  check("F3. on, the subject is shown what was denied", function () {
    assert.ok(one.request.form_url, JSON.stringify(one.request));
    assert.strictEqual(view.status, HttpStatus.OK, view.text);
    assert.strictEqual(view.json.mode, "denial");
    assert.strictEqual(view.json.request.resource.id, "f-1");
    assert.strictEqual(view.json.request.emergency, true);
  });
  await coded("STS-AUTHZEN-0147", "F4. nobody else is", function () {
    return carol.page(PAGE, { evaluation_id: one.evaluationId });
  }, refused(HttpStatus.NOT_FOUND));
  await coded("STS-AUTHZEN-0146", "F5. a link nobody issued shows nothing",
              function () {
    return alice.page(PAGE, { evaluation_id: "evl_none" });
  }, refused(HttpStatus.NOT_FOUND));
  await coded("STS-AUTHZEN-0083", "F6. emergency access needs a reason",
              function () {
    return alice.act(PAGE, { evaluation_id: one.evaluationId,
                             emergency: "true" });
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0147", "F7. and nobody else may ask",
              function () {
    return carol.act(PAGE, { evaluation_id: one.evaluationId });
  }, refused(HttpStatus.NOT_FOUND));
  const made = await alice.act(PAGE, { evaluation_id: one.evaluationId,
    business_justification: "the quarter's end", duration: "3600" });
  const id = new URL(String((made.json || {}).go), K.base).searchParams
    .get("request");
  check("F8. the subject asks", function () {
    assert.strictEqual(made.status, HttpStatus.OK, made.text);
    assert.ok(/^arq_/.test(String(id)), made.text);
  });
  await coded("STS-AUTHZEN-0076", "F9. once", function () {
    return alice.act(PAGE, { evaluation_id: one.evaluationId });
  }, refused(HttpStatus.CONFLICT));
  const same = await pep(creds.pep, "POST", AR, submission(one));
  const other = await pep(creds.pep, "POST", AR, submission(one, {
    requested_access: { emergency: true },
    context: { application: "todo-app", business_justification: "now" } }));
  check("F10. the PEP that submits the denial is given that request, and " +
        "refused another in its place", function () {
    assert.strictEqual(same.status, HttpStatus.ACCEPTED, same.text);
    assert.strictEqual(same.json.task.id, id);
    assert.ok(same.json.task.links.ticket, same.text);
    assert.strictEqual(other.status, HttpStatus.CONFLICT, other.text);
  });
  const ticket = await alice.page(PAGE, { request: id });
  const mine = await alice.page(PAGE, {});
  check("F11. the ticket and the list are the subject's", function () {
    assert.strictEqual(ticket.json.task.id, id, ticket.text);
    assert.strictEqual(ticket.json.task.origin, "form");
    assert.ok(mine.json.mine.some(function (row) {
      return row.id === id;
    }), mine.text.slice(0, 400));
  });
  await coded("STS-AUTHZEN-0147", "F12. and nobody else's", function () {
    return carol.page(PAGE, { request: id });
  }, refused(HttpStatus.NOT_FOUND));
  await K.unset(realm, "authzen.accessRequestForm");
  log.debug("Leaving form().");
}

async function approver() {
  log.debug("Entering approver().");
  log.info("=== P. the approver's page ===");
  const PAGE = "/portal/access-requests";
  const bob = await portal("arrbob");
  const alice = await portal("arralice");
  const carol = await portal("arrcarol");
  const one = await denied(question("p-1"));
  const task = await submitted(one);
  const lists = function (r, name) {
    return (r.json[name] || []).some(function (row) {
      return row.id === task.id;
    });
  };
  const shown = [];
  for (const who of [bob, alice, carol]) {
    shown.push(lists(await who.page(PAGE), "rows"));
  }
  check("P1. it waits for the approver the advice names, not for its " +
        "subject, and not for anybody else", function () {
    assert.deepStrictEqual(shown, [true, false, false]);
  });
  await coded("STS-AUTHZEN-0088", "P2. its subject may not approve it",
              function () {
    return alice.act(PAGE, { request: task.id, action: "approve" });
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0088", "P3. nor somebody the advice does not name",
              function () {
    return carol.act(PAGE, { request: task.id, action: "approve" });
  }, refused(HttpStatus.BAD_REQUEST));
  const yes = await bob.act(PAGE, { request: task.id, action: "approve" });
  const now = await statusOf(task.id);
  const listed = await bob.page(PAGE);
  check("P4. the approver approves, and it is among those they gave",
        function () {
    assert.strictEqual(yes.status, HttpStatus.OK, yes.text);
    assert.strictEqual(now.json.task.status, "approved", now.text);
    assert.ok(lists(listed, "granted"), listed.text.slice(0, 400));
    assert.ok(!lists(listed, "rows"));
  });
  await coded("STS-AUTHZEN-0088", "P5. nobody else revokes it", function () {
    return carol.act(PAGE, { request: task.id, action: "revoke" });
  }, refused(HttpStatus.BAD_REQUEST));
  const ended = await bob.act(PAGE, { request: task.id, action: "revoke" });
  const used = await again(one.asked, now.json.result.approval);
  check("P6. they revoke it, and it is used no more", function () {
    assert.strictEqual(ended.status, HttpStatus.OK, ended.text);
    assert.strictEqual(used, false);
  });
  log.debug("Leaving approver().");
}

async function catalogs() {
  log.debug("Entering catalogs().");
  log.info("=== C. the catalogs ===");
  const choice = function (id) {
    return question(id, { action: { name: "choose" } });
  };
  const at = function (one, rest) {
    return AR + "/catalogs/" + one.evaluationId + (rest || "");
  };
  const off = await denied(choice("c-off"));
  await coded("STS-AUTHZEN-0153", "C1. there are none while they are off",
              function () {
    return pep(creds.pep, "GET", at(off));
  }, refused(HttpStatus.FORBIDDEN));
  await K.set(realm, "authzen.accessRequestCatalogs", true);
  const one = await denied(choice("c-1"));
  const doc = await pep(creds.pep, "GET", at(one));
  const items = await pep(creds.pep, "GET", at(one, "/entitlements"));
  const found = await pep(creds.pep, "GET", at(one, "/entitlements?q=WRI"));
  const page = await pep(creds.pep, "GET", at(one, "/entitlements?limit=1"));
  const next = await pep(creds.pep, "GET", at(one, "/entitlements?limit=1" +
    "&cursor=" + encodeURIComponent(page.json.next_cursor)));
  check("C2. on, the document and the items answer the denial's caller",
        function () {
    assert.ok(one.request.request_catalogs_url, JSON.stringify(one.request));
    assert.deepStrictEqual(Object.keys(doc.json.fields).length, 1, doc.text);
    assert.deepStrictEqual(items.json.items, [
      { value: "reader", label: "Reads" },
      { value: "writer", label: "Writes" }], items.text);
    assert.strictEqual(found.json.total, 1, found.text);
    assert.strictEqual(page.json.items[0].value, "reader", page.text);
    assert.strictEqual(next.json.items[0].value, "writer", next.text);
    assert.strictEqual(next.json.next_cursor, undefined);
  });
  await coded("STS-AUTHZEN-0151", "C3. a cursor of another search is refused",
              function () {
    return pep(creds.pep, "GET", at(one, "/entitlements?q=x&cursor=" +
      encodeURIComponent(page.json.next_cursor)));
  }, refused(HttpStatus.BAD_REQUEST));
  const others = await pep(creds.other, "GET", at(one));
  check("C4. another caller is shown nothing", function () {
    assert.ok(others.status >= HttpStatus.BAD_REQUEST, others.text);
  });
  await coded("STS-AUTHZEN-0152", "C5. a submission chooses one of them",
              function () {
    return pep(creds.pep, "POST", AR, submission(one));
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0164", "C6. the dependent catalog is off",
              function () {
    return pep(creds.pep, "GET", at(one, "/entitlement-scopes?entitlement=" +
                                    "reader"));
  }, refused(HttpStatus.FORBIDDEN));
  await K.set(realm, "authzen.accessRequestCatalogScopes", true);
  await K.set(realm, "authzen.accessRequestCatalogItemFields", true);
  const both = await pep(creds.pep, "GET", at(one));
  const scopes = await pep(creds.pep, "GET",
    at(one, "/entitlement-scopes?entitlement=reader"));
  check("C7. on, it lists what is under an entitlement", function () {
    assert.strictEqual(Object.keys(both.json.fields).length, 2, both.text);
    assert.deepStrictEqual(scopes.json.items,
                           [{ value: "eu", label: "Europe" }], scopes.text);
  });
  await coded("STS-AUTHZEN-0163", "C8. and under none that is not listed",
              function () {
    return pep(creds.pep, "GET", at(one, "/entitlement-scopes"));
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0165", "C9. a scope of another entitlement is " +
              "refused", function () {
    return pep(creds.pep, "POST", AR, submission(one, { requested_access: {
      entitlement: "writer", entitlement_scope: "eu" } }));
  }, refused(HttpStatus.BAD_REQUEST));
  const task = await submitted(one, { requested_access: {
    entitlement: "writer" } });
  const before = await pep(creds.pep, "GET", at(one, "/entitlements"));
  await decide("approve", task.id);
  const held = await pep(creds.pep, "GET", at(one, "/entitlements"));
  await decide("revoke", task.id);
  const after = await pep(creds.pep, "GET", at(one, "/entitlements"));
  check("C10. an item says its risk, its owner, and whether it is granted " +
        "while its approval is", function () {
    assert.deepStrictEqual(before.json.items[1], { value: "writer",
      label: "Writes", risk_level: "high", owner: "Team" }, before.text);
    assert.strictEqual(held.json.items[1].granted, true, held.text);
    assert.strictEqual(held.json.items[0].granted, undefined, held.text);
    assert.strictEqual(after.json.items[1].granted, undefined, after.text);
  });
  for (const name of ["Catalogs", "CatalogScopes", "CatalogItemFields"]) {
    await K.unset(realm, "authzen.accessRequest" + name);
  }
  log.debug("Leaving catalogs().");
}

// The administrator's row of a request.
async function rowOf(id) {
  log.debug("Entering rowOf(). " + id);
  const r = await K.send(api("/xacml/authzen"));
  const rows = ((r.json || {}).accessRequests || {}).rows || [];
  log.debug("Leaving rowOf().");
  return rows.filter(function (row) {
    return row.id === id;
  })[0];
}

async function actor() {
  log.debug("Entering actor().");
  log.info("=== A. the actor ===");
  const chain = { client: { actor: { id: "arr-somebody" } } };
  const ignored = await submitted(await denied(question("a-off")), chain);
  const plain = await rowOf(ignored.id);
  check("A1. ignored while it is off", function () {
    assert.ok(plain, "the administrator is shown the request");
    assert.strictEqual(plain.actor, undefined, JSON.stringify(plain));
  });
  await K.set(realm, "authzen.accessRequestActor", true);
  const one = await denied(question("a-1"));
  await coded("STS-AUTHZEN-0154", "A2. a chain nobody vouched for is refused",
              function () {
    return pep(creds.pep, "POST", AR, submission(one, chain));
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0155", "A3. and a malformed one", function () {
    return pep(creds.pep, "POST", AR, submission(one, {
      client: { actor: { id: "arrapp", act: "x" } } }));
  }, refused(HttpStatus.BAD_REQUEST));
  // A caller by certificate is named by the DN of its entry.
  const mine = await denied(question("a-2"), creds.app);
  const own = await submitted(mine, { client: { actor: { id: appDn },
    source: { session_id: "s-1" } } }, creds.app);
  const row = await rowOf(own.id);
  check("A4. the caller itself is recorded, with its source", function () {
    assert.deepStrictEqual(row.actor.chain, [{ id: appDn }],
                           JSON.stringify(row));
    assert.strictEqual(row.actor.verifiedBy, "caller");
    assert.strictEqual(row.source.session_id, "s-1");
  });
  await K.unset(realm, "authzen.accessRequestActor");
  log.debug("Leaving actor().");
}

async function bundleOf(cred, ids, extra) {
  log.debug("Entering bundleOf().");
  const items = [];
  for (const id of ids) {
    const one = await denied(question(id), cred);
    items.push({ resource: one.asked.resource, action: one.asked.action,
                 denial: one.denial });
  }
  log.debug("Leaving bundleOf().");
  return Object.assign({ subject: { type: "user", id: "arralice" },
                         context: { application: "todo-app" },
                         items: items }, extra || {});
}

async function bulk() {
  log.debug("Entering bulk().");
  log.info("=== B. several at once ===");
  const body = await bundleOf(creds.pep, ["b-1", "b-2"]);
  const off = await pep(creds.pep, "POST", AR, body);
  check("B1. refused while it is off", function () {
    assert.strictEqual(off.status, HttpStatus.BAD_REQUEST, off.text);
  });
  await K.set(realm, "authzen.accessRequestBulk", true);
  await K.set(realm, "authzen.accessRequestMaxBulkItems", 2);
  await coded("STS-AUTHZEN-0157", "B2. more items than the most",
              function () {
    return pep(creds.pep, "POST", AR, Object.assign({}, body, {
      items: body.items.concat(body.items) }));
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0156", "B3. a resource beside the items",
              function () {
    return pep(creds.pep, "POST", AR, Object.assign({}, body, {
      resource: { type: "document", id: "b-1" } }));
  }, refused(HttpStatus.BAD_REQUEST));
  await coded("STS-AUTHZEN-0158", "B4. an item with no denial of its own",
              function () {
    return pep(creds.pep, "POST", AR, Object.assign({}, body, {
      items: [body.items[0], { resource: body.items[1].resource,
                               action: body.items[1].action }] }));
  }, refused(HttpStatus.BAD_REQUEST));
  const headers = { "Idempotency-Key": "arr-bulk-" + K.STAMP };
  const all = await Promise.all(new Array(8).fill(0).map(function () {
    return pep(creds.pep, "POST", AR, body, headers);
  }));
  const id = all[0].json && all[0].json.task && all[0].json.task.id;
  check("B5. two items are one pending bundle, sent eight times at once",
        function () {
    all.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.ACCEPTED, r.text.slice(0, 400));
      assert.strictEqual(r.json.task.id, id);
      assert.strictEqual(r.json.task.items.length, 2);
    });
  });
  const view = await K.send(api("/xacml/authzen"));
  const rows = view.json.accessRequests.rows;
  const task = function (name) {
    return rows.filter(function (row) {
      return row.resource.id === name;
    })[0];
  };
  await decide("approve", task("b-1").id);
  const half = await statusOf(id);
  await decide("deny", task("b-2").id);
  const done = await statusOf(id);
  const items = done.json.task.items;
  const uses = [await again(question("b-1"), items[0].result.approval),
                await again(question("b-2"), items[0].result.approval)];
  check("B6. it is pending until both are decided, then partial, and the " +
        "approval is its own item's", function () {
    assert.strictEqual(half.json.task.status, "pending", half.text);
    assert.strictEqual(done.json.task.status, "partial", done.text);
    assert.deepStrictEqual(items.map(function (one) {
      return one.status;
    }), ["approved", "denied"]);
    assert.strictEqual(items[1].result, undefined);
    assert.deepStrictEqual(uses, [true, false]);
  });
  await K.unset(realm, "authzen.accessRequestMaxBulkItems");
  await K.unset(realm, "authzen.accessRequestBulk");
  log.debug("Leaving bulk().");
}

// This job's listener: what it was sent, and what each path answers.
async function listening(answers) {
  log.debug("Entering listening().");
  const credential = await testCa.selfSignedCertificate(K.HOST);
  const got = [];
  const server = https.createServer({ key: credential.key,
                                      cert: credential.cert },
    function (req, res) {
      let text = "";
      req.on("data", function (chunk) {
        text += chunk;
      });
      req.on("end", function () {
        got.push({ path: req.url, body: text ? JSON.parse(text) : {},
                   bearer: String(req.headers.authorization || "")
                     .replace(/^Bearer /, "") });
        const script = answers[req.url] || [HttpStatus.NOT_FOUND];
        res.writeHead(script.length > 1 ? script.shift() : script[0]);
        res.end();
      });
    });
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  log.debug("Leaving listening().");
  return { got: got, server: server,
           origin: "https://" + K.HOST + ":" + server.address().port,
           at: function (path) {
             return got.filter(function (one) {
               return one.path === path;
             });
           } };
}

async function until(what, most) {
  log.debug("Entering until().");
  for (let i = 0; i < most * 2 && !what(); i += 1) {
    await K.sleep(500);
  }
  log.debug("Leaving until().");
}

async function callbacks() {
  log.debug("Entering callbacks().");
  log.info("=== K. callbacks, and L. a request nobody decides ===");
  const listener = await listening({ "/flaky": [503, 204], "/bulk": [204],
                                     "/standing": [204], "/no": [400],
                                     "/once": [503, 204],
                                     "/later": [503, 204] });
  const url = function (path) {
    return listener.origin + path;
  };
  try {
    await K.set(realm, "federation.outboundSkipTlsVerification", true);
    await K.ok(api("/xacml/authzen/set-callbacks"), { caller: "arrapp",
      callbacks: [url("/flaky"), url("/no"), url("/bulk"),
                  url("/once"), url("/later"),
                  url("/standing") + " subscribe"].join("\n") },
      "registered the callbacks");
    // The one nobody decides is made first, and both are waited for at once.
    await K.set(realm, "authzen.accessRequestLifetimeS", 60);
    const left = await submitted(await denied(question("l-1"), creds.app),
                                 {}, creds.app);
    await K.unset(realm, "authzen.accessRequestLifetimeS");

    const flaky = await submitted(await denied(question("k-1"), creds.app),
      { callback: { endpoint: url("/flaky"), state: "s-1" } }, creds.app);
    const quiet = await submitted(await denied(question("k-2"), creds.app),
      { callback: { endpoint: url("/no"), events: ["denied"] } }, creds.app);
    const no = await submitted(await denied(question("k-3"), creds.app),
      { callback: { endpoint: url("/no") } }, creds.app);
    for (const one of [flaky, quiet, no]) {
      const r = await decide("approve", one.id);
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    }
    await until(function () {
      return listener.at("/flaky").length && listener.at("/no").length;
    }, 20);
    const first = listener.at("/flaky")[0] || {};
    const said = K.decode(first.bearer) || { payload: {} };
    check("K1. an approval is told where it was asked to be, signed for it",
          function () {
      assert.strictEqual(first.body.state, "s-1", JSON.stringify(first));
      assert.strictEqual(first.body.task.id, flaky.id);
      assert.strictEqual(first.body.task.status, "approved");
      assert.strictEqual(said.payload.aud, url("/flaky"));
      assert.strictEqual(said.payload.task_id, flaky.id);
      assert.strictEqual(said.payload.status, "approved");
      assert.ok(first.body.result === undefined &&
                JSON.stringify(first.body).indexOf("apr_") < 0,
                "the approval itself is not sent");
    });

    // One that is tried once at most, and one that waits an hour first.
    const tried = async function (path, setting, value) {
      await K.set(realm, setting, value);
      const task = await submitted(await denied(question("k" + path),
                                                creds.app),
        { callback: { endpoint: url(path) } }, creds.app);
      await decide("approve", task.id);
      await until(function () {
        return listener.at(path).length;
      }, 20);
      await K.sleep(1000);
      await K.unset(realm, setting);
      return task;
    };
    const once = await tried("/once", "authzen.callbackAttempts", 1);
    const later = await tried("/later", "authzen.callbackBackoffS", 3600);

    await K.set(realm, "authzen.accessRequestBulk", true);
    const body = await bundleOf(creds.app, ["k-b1", "k-b2"],
                                { callback: { endpoint: url("/bulk") } });
    await coded("STS-AUTHZEN-0160", "K2. a bundle's callback is refused " +
                "while it is off", function () {
      return pep(creds.app, "POST", AR, body);
    }, refused(HttpStatus.BAD_REQUEST));
    await K.set(realm, "authzen.accessRequestBulkCallbacks", true);
    const made = await pep(creds.app, "POST", AR, body);
    assert.strictEqual(made.status, HttpStatus.ACCEPTED, made.text);
    const view = await K.send(api("/xacml/authzen"));
    const ids = view.json.accessRequests.rows.filter(function (row) {
      return /^k-b/.test(row.resource.id);
    }).map(function (row) {
      return row.id;
    });
    const ended = await Promise.all([decide("approve", ids[0]),
                                     decide("deny", ids[1])]);
    await until(function () {
      return listener.at("/bulk").length;
    }, 20);
    check("K3. on, a bundle whose two items end at once is told of once",
          function () {
      ended.forEach(function (r) {
        assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      });
      assert.strictEqual(listener.at("/bulk").length, 1);
      const task = listener.at("/bulk")[0].body.task;
      assert.strictEqual(task.id, made.json.task.id);
      assert.strictEqual(task.status, "partial");
    });
    await K.unset(realm, "authzen.accessRequestBulkCallbacks");
    await K.unset(realm, "authzen.accessRequestBulk");

    await K.set(realm, "authzen.accessRequestStandingCallbacks", true);
    const subscribed = await submitted(await denied(question("k-s"),
                                                    creds.app), {}, creds.app);
    await K.unset(realm, "authzen.accessRequestStandingCallbacks");
    await decide("deny", subscribed.id);
    await until(function () {
      return listener.at("/standing").length;
    }, 20);
    check("K4. a request that names no callback is told where its " +
          "application subscribed", function () {
      const all = listener.at("/standing");
      assert.strictEqual(all.length, 1, JSON.stringify(all));
      assert.strictEqual(all[0].body.task.id, subscribed.id);
      assert.strictEqual(all[0].body.task.status, "denied");
    });

    // The job runs every minute, and the first wait is a minute.
    log.info("waiting for the job to try again, at most four minutes");
    await until(function () {
      return listener.at("/flaky").length > 1;
    }, 240);
    await K.sleep(2000);
    const row = await rowOf(flaky.id);
    const failed = await rowOf(no.id);
    check("K5. one that was answered 503 is tried again and delivered",
          function () {
      assert.strictEqual(listener.at("/flaky").length, 2);
      assert.strictEqual(row.callbackDelivery.state, "delivered",
                         JSON.stringify(row.callbackDelivery));
      assert.deepStrictEqual(row.callbackDelivery.attempts.map(
        function (one) {
          return one.status;
        }), [503, 204]);
    });
    check("K6. one that was answered 400 is not, and an event nobody asked " +
          "for is not sent", function () {
      assert.deepStrictEqual(listener.at("/no").map(function (one) {
        return one.body.task.id;
      }), [no.id]);
      assert.strictEqual(failed.callbackDelivery.state, "failed",
                         JSON.stringify(failed.callbackDelivery));
    });
    const spent = await rowOf(once.id);
    const slow = await rowOf(later.id);
    check("K7. nor is one tried as often as the realm lets it, or one whose " +
          "wait is an hour", function () {
      assert.strictEqual(listener.at("/once").length, 1);
      assert.strictEqual(spent.callbackDelivery.state, "failed",
                         JSON.stringify(spent.callbackDelivery));
      assert.strictEqual(listener.at("/later").length, 1);
      assert.strictEqual(slow.callbackDelivery.state, "pending",
                         JSON.stringify(slow.callbackDelivery));
    });
    const over = await statusOf(left.id, creds.app);
    const late = await decide("approve", left.id);
    check("L1. a request nobody decided in its time is expired, and is not " +
          "approved after it", function () {
      assert.strictEqual(over.json.task.status, "expired", over.text);
      assert.strictEqual(late.status, HttpStatus.BAD_REQUEST, K.shown(late));
    });
  } finally {
    listener.server.close();
    await K.unset(realm, "federation.outboundSkipTlsVerification");
  }
  await K.set(realm, "authzen.accessRequestMaxApprovalS", 60);
  const short = await submitted(await denied(question("l-2")), {
    requested_access: { requested_until: new Date(Date.now() + 7200000)
      .toISOString() } });
  const at = Date.now();
  await decide("approve", short.id);
  await K.unset(realm, "authzen.accessRequestMaxApprovalS");
  const now = await statusOf(short.id);
  check("L2. an approval lasts no longer than the realm lets it",
        function () {
    const left = Date.parse(now.json.result.approval.approved_until) - at;
    assert.ok(left > 0 && left <= 65000, now.text);
  });
  log.debug("Leaving callbacks().");
}

// How long an approval lasts, in seconds from when it was given.
function lasts(answer) {
  log.debug("Entering lasts().");
  const approval = answer.json.result.approval;
  log.debug("Leaving lasts().");
  return (Date.parse(approval.approved_until) -
          Date.parse(approval.approved_at)) / 1000;
}

async function numbers() {
  log.debug("Entering numbers().");
  log.info("=== S. the realm's numbers ===");
  await K.set(realm, "authzen.accessRequestRetryAfterS", 7);
  const waits = await submitted(await denied(question("s-1")));
  const pending = await statusOf(waits.id);
  await K.unset(realm, "authzen.accessRequestRetryAfterS");
  check("S1. a caller is told how long to wait", function () {
    assert.strictEqual(pending.headers["retry-after"], "7");
  });
  await K.set(realm, "authzen.accessRequestEmergencyS", 90);
  const now = await pep(creds.pep, "POST", AR, submission(
    await denied(question("s-2")), {
      requested_access: { emergency: true, justification: "on call" },
      context: { application: "todo-app",
                 business_justification: "on call" } }));
  await K.unset(realm, "authzen.accessRequestEmergencyS");
  check("S2. an emergency lasts as long as the realm says", function () {
    assert.strictEqual(now.status, HttpStatus.CREATED, now.text);
    assert.strictEqual(lasts(now), 90, now.text);
  });
  // The realm holds more than one already.
  await K.set(realm, "authzen.accessRequestMaxDenials", 1);
  const full = await denied(question("s-3"));
  await K.unset(realm, "authzen.accessRequestMaxDenials");
  await coded("STS-AUTHZEN-0073", "S3. a denial there was no room for is " +
              "not found by its id", function () {
    return pep(creds.pep, "POST", AR, Object.assign({}, full.asked, {
      denial: { evaluation_id: full.evaluationId || "eval_none",
                expires_at: full.request.expires_at } }));
  }, refused(HttpStatus.BAD_REQUEST));
  const held = await pep(creds.pep, "POST", AR, submission(full));
  check("S4. and is requested by its token", function () {
    assert.strictEqual(held.status, HttpStatus.ACCEPTED, held.text);
  });
  log.debug("Leaving numbers().");
}

const AGENTS = "https://agents.example.com";

// What an issuer of agents says of a chain, for this realm.
function assertion(key, claims) {
  log.debug("Entering assertion().");
  const now = Math.floor(Date.now() / 1000);
  const part = function (value) {
    return Buffer.from(JSON.stringify(value)).toString("base64url");
  };
  const input = part({ alg: "ES256", kid: "agents-1", typ: "JWT" }) + "." +
    part(Object.assign({ iss: AGENTS, sub: "agent-7",
      aud: K.rb(realm) + AR, azp: appDn, iat: now, exp: now + 300,
      jti: "jti-" + nodeCrypto.randomBytes(8).toString("hex"),
      act: { sub: "orchestrator-1" } }, claims || {}));
  const signature = nodeCrypto.sign("sha256", Buffer.from(input),
    { key: key, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving assertion().");
  return input + "." + signature.toString("base64url");
}

async function byActor() {
  log.debug("Entering byActor().");
  log.info("=== R. by an actor ===");
  await K.ok(api("/applications/add-owner"), { application: "arrapp",
    owner: "arrcarol" }, "arrcarol owns arrapp");
  const carol = await portal("arrcarol");
  const PAGE = "/portal/access-requests";
  await K.set(realm, "authzen.accessRequestActor", true);
  const invoke = question("r-1", { action: { name: "invoke" } });
  const task = await submitted(await denied(invoke, creds.app),
    { client: { actor: { id: appDn, type: "service" } } }, creds.app);
  await coded("STS-AUTHZEN-0088", "R1. the owner of the actor is nobody " +
              "while routing is off", function () {
    return carol.act(PAGE, { request: task.id, action: "approve" });
  }, refused(HttpStatus.BAD_REQUEST));
  await K.set(realm, "authzen.accessRequestActorRouting", true);
  const done = await carol.act(PAGE, { request: task.id, action: "approve" });
  await K.unset(realm, "authzen.accessRequestActorRouting");
  check("R2. on, they approve it", function () {
    assert.strictEqual(done.status, HttpStatus.OK, done.text);
  });

  const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const asserted = async function (jwt) {
    return pep(creds.app, "POST", AR, submission(
      await denied(question("r-2"), creds.app), { client: { actor: {
        id: "agent-7", type: "ai_agent", act: { sub: "orchestrator-1" },
        assertion: jwt } } }));
  };
  const by = function (claims) {
    return function () {
      return asserted(assertion(pair.privateKey, claims));
    };
  };
  await coded("STS-AUTHZEN-0154", "R3. an assertion is not read while that " +
              "is off", by(), refused(HttpStatus.BAD_REQUEST));
  await K.set(realm, "authzen.accessRequestActorAssertions", true);
  await coded("STS-AUTHZEN-0166", "R4. nor is one believed whose issuer has " +
              "no keys here", by(), refused(HttpStatus.BAD_REQUEST));
  await K.ok(api("/truststores/create"), { name: "arr-agents", kind: "jwks",
    party: "actor-issuer:" + AGENTS, jwks: { keys: [Object.assign(
      { kid: "agents-1", alg: "ES256" },
      pair.publicKey.export({ format: "jwk" }))] } }, "the issuer's keys");
  await K.ok(api("/truststores/assign"), {
    useCase: "authzen-actor-assertion", truststores: ["arr-agents"] },
    "assigned");
  const good = assertion(pair.privateKey);
  const both = await Promise.all([asserted(good), asserted(good)]);
  const taken = both.filter(function (r) {
    return r.status === HttpStatus.ACCEPTED;
  });
  const row = taken.length ? await rowOf(taken[0].json.task.id) : {};
  check("R5. one presented twice at once is believed once, and each link is " +
        "its issuer's", function () {
    assert.strictEqual(taken.length, 1, both[0].text + both[1].text);
    assert.strictEqual(row.actor.assertedBy, AGENTS, JSON.stringify(row));
    assert.deepStrictEqual(row.actor.chain.map(function (link) {
      return [link.id, link.issuer];
    }), [["agent-7", AGENTS], ["orchestrator-1", AGENTS]]);
  });
  await coded("STS-AUTHZEN-0167", "R6. nor again", function () {
    return asserted(good);
  }, refused(HttpStatus.BAD_REQUEST));
  const later = Math.floor(Date.now() / 1000) + 3600;
  for (const one of [["another audience", { aud: "https://else.example" }],
                     ["another caller", { azp: "somebody" }],
                     ["an hour", { exp: later }]]) {
    await coded("STS-AUTHZEN-0166", "R7. one for " + one[0] + " is refused",
                by(one[1]), refused(HttpStatus.BAD_REQUEST));
  }
  await coded("STS-AUTHZEN-0154", "R8. and one of another chain",
              by({ act: { sub: "someone-else" } }),
              refused(HttpStatus.BAD_REQUEST));
  await K.unset(realm, "authzen.accessRequestActorAssertions");
  await K.unset(realm, "authzen.accessRequestActor");
  log.debug("Leaving byActor().");
}

// The claims of a denial that are text: the ones a person may have as
// attributes, and the ones an administrator types.
const COPIED = ["typ", "caller"];
const TYPED = ["evaluation_id", "denial_expires_at", "binding_hash"];

// The tokens of a code flow that somebody whose attributes are those claims
// signs in to, meant for the endpoint of the access requests.
async function tokensLike(said) {
  log.debug("Entering tokensLike().");
  const at = K.rb(realm) + AR;
  const back = "https://rp.arr.example.test/cb";
  const copied = {};
  for (const name of COPIED) {
    copied[name] = said[name];
    await K.ok(api("/policies/define-person-attribute"), { name: name,
      label: name, syntax: "string" }, "defined " + name);
  }
  await K.ok(api("/users/create"), { username: "arrcopy", invent: false,
    password: PASSWORD, attributes: Object.assign({ cn: "arrcopy",
      sn: "arrcopy", givenName: "arrcopy", mail: "arrcopy@arr.example" },
      copied) }, "created arrcopy");
  for (const set of ["access_token", "id_token"]) {
    await K.ok(api("/claims/attributes"), { set: set, attributes: COPIED },
               "released in the " + set);
    await K.ok(api("/claims/replace"), { set: set,
      claims: TYPED.map(function (name) {
        return { name: name, value: said[name] };
      }) }, "typed in the " + set);
  }
  await K.ok(api("/applications/create"), { identifier: at, name: "arr-like",
    kind: "oauth2-client", protocols: ["oauth2", "oidc"], fields: {
      oauthClientId: [at], oauthClientSecret: SECRET,
      oauthTokenEndpointAuthMethod: "client_secret_post",
      oauthRedirectUri: [back], oauthAllowedScope: ["openid"],
      oauthGrantType: ["authorization_code"],
      oauthResponseType: ["code"] } }, "registered a client of that name");
  await K.ok(api("/consent/grant-global-consent"), { client: at,
    scope: "openid" }, "consented");
  const pkce = K.pkce();
  const b = K.browser();
  const first = await b.go(K.rb(realm) + "/oauth2/authorize?" +
    new URLSearchParams({ response_type: "code", client_id: at,
      redirect_uri: back, scope: "openid", state: "s", nonce: "n",
      resource: at, code_challenge: pkce.challenge,
      code_challenge_method: "S256" }));
  const r = await K.signIn(realm, b, first, "arrcopy", PASSWORD);
  const code = new URL(r.location).searchParams.get("code");
  assert.ok(code, "a code: " + K.shown(r));
  const got = await fetch(K.rb(realm) + "/oauth2/token", { method: "POST",
    body: new URLSearchParams({ grant_type: "authorization_code", code: code,
      redirect_uri: back, client_id: at, client_secret: SECRET, resource: at,
      code_verifier: pkce.verifier }) });
  const tokens = await got.json();
  assert.ok(tokens.access_token && tokens.id_token, JSON.stringify(tokens));
  log.debug("Leaving tokensLike().");
  return tokens;
}

async function anotherToken() {
  log.debug("Entering anotherToken().");
  log.info("=== T. another token of this realm ===");
  await refusedClaim("typ");
  const one = await denied(question("t-1"));
  const said = K.decode(one.denial.binding_token).payload;
  const tokens = await tokensLike(said);
  const access = K.decode(tokens.access_token).payload;
  check("T2. an access token for the endpoint has the caller and the hash " +
        "of the denial, and its own type", function () {
    assert.ok([].concat(access.aud).some(function (aud) {
      return aud === said.aud;
    }), JSON.stringify(access));
    assert.strictEqual(access.caller, said.caller, JSON.stringify(access));
    assert.strictEqual(access.binding_hash, said.binding_hash);
    assert.strictEqual(access.typ, "Bearer");
  });
  await coded("STS-AUTHZEN-0073", "T3. and is no denial", function () {
    return pep(creds.pep, "POST", AR, Object.assign({}, one.asked, {
      denial: { binding_token: tokens.access_token,
                expires_at: one.denial.expires_at } }));
  }, refused(HttpStatus.BAD_REQUEST));
  const task = await submitted(one);
  await decide("approve", task.id);
  const approval = (await statusOf(task.id)).json.result.approval;
  const asked = function (state) {
    return pep(creds.pep, "POST", "/access/v1/evaluation",
      question("t-1", { context: { application: "todo-app",
        approval: { id: approval.id, state: state } } }));
  };
  const good = await asked(approval.state);
  check("T4. an approval is used with its own state", function () {
    assert.strictEqual(good.json.decision, true, good.text);
  });
  await coded("STS-AUTHZEN-0084", "T5. and not with an access token",
              function () {
    return asked(tokens.access_token);
  }, function (r) {
    assert.strictEqual(r.json.decision, false, r.text);
  });
  log.debug("Leaving anotherToken().");
}

// No administrator types a claim of that name into a token.
async function refusedClaim(name) {
  log.debug("Entering refusedClaim().");
  for (const set of ["access_token", "id_token"]) {
    const r = await K.send(api("/claims/replace"), { json: { set: set,
      claims: [{ name: name, value: "x" }] } });
    check("T1. a claim named " + name + " is refused in the " + set,
          function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
    });
  }
  log.debug("Leaving refusedClaim().");
}

async function ofUma() {
  log.debug("Entering ofUma().");
  log.info("=== U. a resource of User-Managed Access ===");
  const asked = question("u-1", { resource: { type: "uma_resource",
                                              id: "u-1" } });
  for (const on of [false, true]) {
    await K.set(realm, "uma.enabled", on);
    const r = await pep(creds.pep, "POST", "/access/v1/evaluation", asked);
    check("U1. is denied, and says nothing of how to request it, with UMA " +
          (on ? "on" : "off"), function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.decision, false);
      assert.ok(!(r.json.context || {}).access_request, r.text);
    });
  }
  await K.unset(realm, "uma.enabled");
  log.debug("Leaving ofUma().");
}

async function signals() {
  log.debug("Entering signals().");
  log.info("=== G. Shared Signals ===");
  const TYPE = "urn:iya:sts:secevent:event-type:access-request-finished";
  await ssfRoles.mapApplication(function (url, body) {
    return K.send(url, { json: body });
  }, api(""), "arrapp", "ssf.read ssf.manage");
  const got = await fetch(K.rb(realm) + "/oauth2/token", { method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials",
      client_id: "arrapp", client_secret: SECRET,
      scope: "ssf.read ssf.manage" }) });
  const token = (await got.json()).access_token;
  assert.ok(token, "arrapp's token");
  const ssf = async function (path, body) {
    const r = await fetch(K.rb(realm) + "/ssf/" + path, { method: "POST",
      headers: { "Content-Type": "application/json",
                 Authorization: "Bearer " + token },
      body: JSON.stringify(body) });
    return { status: r.status, json: await r.json() };
  };
  const stream = await ssf("stream", { events_requested: [TYPE],
    delivery: { method: "urn:ietf:rfc:8936" } });
  assert.strictEqual(stream.status, HttpStatus.CREATED,
                     JSON.stringify(stream.json));
  const heard = [];
  const listen = async function () {
    const r = await ssf("poll", { stream_id: stream.json.stream_id,
      returnImmediately: true, maxEvents: 100 });
    const sets = r.json.sets || {};
    Object.keys(sets).forEach(function (jti) {
      const claims = JSON.parse(Buffer.from(sets[jti].split(".")[1],
                                            "base64url").toString());
      heard.push(claims);
    });
    await ssf("poll", { stream_id: stream.json.stream_id,
      ack: Object.keys(sets), returnImmediately: true, maxEvents: 0 });
    return heard.length;
  };
  const quiet = await submitted(await denied(question("g-off"), creds.app),
                                {}, creds.app);
  await decide("deny", quiet.id);
  await K.sleep(1500);
  await listen();
  check("G1. nothing is told while it is off", function () {
    assert.deepStrictEqual(heard, []);
  });
  await K.set(realm, "authzen.accessRequestSignals", true);
  const person = await submitted(await denied(question("g-person")));
  await decide("deny", person.id);
  const said = await submitted(await denied(question("g-on"), creds.app),
                               {}, creds.app);
  await decide("deny", said.id);
  for (let i = 0; i < 40; i += 1) {
    if (await listen()) {
      break;
    }
    await K.sleep(500);
  }
  await K.sleep(1500);
  await listen();
  await K.unset(realm, "authzen.accessRequestSignals");
  const mine = heard.filter(function (one) {
    return one.events[TYPE] && one.events[TYPE].task_id === said.id;
  });
  check("G2. on, the application is told once of its own, and nobody of a " +
        "person's", function () {
    assert.strictEqual(mine.length, 1, JSON.stringify(heard));
    assert.strictEqual(mine[0].events[TYPE].status, "denied");
    assert.strictEqual(mine[0].sub_id.application.id, "arrapp");
    assert.ok(!heard.some(function (one) {
      return JSON.stringify(one).indexOf(person.id) >= 0;
    }), JSON.stringify(heard));
  });
  log.debug("Leaving signals().");
}

async function test() {
  log.debug("Entering test().");
  try {
    await setUp();
    await once();
    await form();
    await approver();
    await catalogs();
    await actor();
    await numbers();
    await byActor();
    await anotherToken();
    await ofUma();
    await signals();
    await bulk();
    await callbacks();
  } finally {
    await credentials.forgetStored({ get: get, post: post }, K.base, stored);
    await credentials.settleAnchors(K.base, added, null);
  }
  log.debug("Leaving test().");
}

K.main(test, 77);
