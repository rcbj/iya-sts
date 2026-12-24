// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_spiffe_registry.js
//
// ---------------------------------------------------------------------------
// WHAT THE SPIFFE REGISTRY GRANTS AND WHAT IT REFUSES TO HOLD (#444, D12,
// phase 9)
//
// The protocol half of `tests/spiffe_authorized_entries.js`,
// `tests/spiffe_join_token_ttl.js`, `tests/spiffe_pattern_settings.js`, the
// registry part of `tests/spiffe_workload_tcp_product.js` and what a client
// can see of `tests/unit_spiffe_calls.js`:
//
//   1. an agent is told only about the entries beneath it: its own, their
//      children, the node aliases its selectors match and their children;
//      not another agent's, not an expired one, not an alias with no
//      selectors. GetAuthorizedEntries and SyncAuthorizedEntries agree;
//   2. BatchNewX509SVID and NewJWTSVID issue an agent nothing from another
//      agent's entry (STS-SPIFFE-0077);
//   3. a batch answers per item: a refused entry leaves the others standing;
//   4. a join token's lifetime is bounded (STS-ADMIN-0858);
//   5. a pattern that could run away is refused where it is saved
//      (STS-CORE-0183);
//   6. in product mode an entry must select its workload: one with nothing
//      but `transport:` and `endpoint:`, or no selector, is refused at both
//      doors, on create and on update (STS-SPIFFE-0122).
//
// Two realms of the job's own, each with a SPIRE Server API socket; SPIFFE
// is off in both when the job ends.
//
// OWNED HERE (local: true): no counterpart exists in the parent project.
// ---------------------------------------------------------------------------

const assert = require("assert");
const { Command, Option } = require("commander");
const { declineToRun } = require("./expectation.js");
const HttpStatus = require("../../common/http_status");
const K = require("./spiffe_wire_kit.js").spiffeKit("sts_spiffe_registry");

const { log, check, status } = K;
const DEV_PORT = 1;
const PROD_PORT = 2;

function selectorOf(text) {
  log.debug("Entering selectorOf().");
  const at = text.indexOf(":");
  log.debug("Leaving selectorOf().");
  return { type: text.slice(0, at), value: text.slice(at + 1) };
}

// An entry as BatchCreateEntry takes it.
function entry(realm, at, parent, selectors, extra) {
  log.debug("Entering entry(). " + at);
  log.debug("Leaving entry().");
  return Object.assign({ spiffe_id: K.idOf(realm.tdId + at),
    parent_id: K.idOf(parent), selectors: selectors.map(selectorOf) },
    extra || {});
}

function entries(realm, who) {
  log.debug("Entering entries().");
  log.debug("Leaving entries().");
  return K.server(realm, K.svc.Entry, who);
}

function nameList(made, ids) {
  log.debug("Entering nameList().");
  log.debug("Leaving nameList().");
  return Object.keys(made).filter(function (name) {
    return ids.indexOf(made[name]) >= 0;
  }).sort().join(",");
}

// 1. One SyncAuthorizedEntries exchange, `ids` what the agent says it holds.
function sync(realm, who, ids) {
  log.debug("Entering sync().");
  const client = entries(realm, who);
  log.debug("Leaving sync().");
  return new Promise(function (resolve) {
    const stream = client.SyncAuthorizedEntries(
      { deadline: Date.now() + 20000 });
    let settled = false;
    const done = function (answer) {
      if (settled) {
        return;
      }
      settled = true;
      stream.cancel();
      client.close();
      resolve(answer);
    };
    stream.on("data", function (value) {
      done({ error: null, value: value });
    });
    stream.on("error", function (error) {
      done({ error: error, value: null });
    });
    stream.on("end", function () {
      done({ error: { code: -1, details: "no answer" }, value: null });
    });
    stream.write({ ids: ids });
  });
}

async function authorized(realm, admin) {
  log.debug("Entering authorized().");
  const a = await K.agent(realm);
  const b = await K.agent(realm);
  const own = K.selectorsOf(await K.agentRow(realm, a.id));
  assert.ok(own.length, "agent A was recorded with a selector");
  const root = realm.tdId + "/spire/server";
  const plan = {
    underA: entry(realm, "/probe/under-a", a.id, ["unix:uid:1"]),
    grandchildA: entry(realm, "/probe/grandchild-a",
                       realm.tdId + "/probe/under-a", ["unix:uid:2"]),
    underB: entry(realm, "/probe/under-b", b.id, ["unix:uid:3"]),
    alias: entry(realm, "/probe/rack-1", root, [own[0]]),
    underAlias: entry(realm, "/probe/under-rack",
                      realm.tdId + "/probe/rack-1", ["unix:uid:4"]),
    emptyAlias: entry(realm, "/probe/everyone", root, []),
    expiredA: entry(realm, "/probe/expired-a", a.id, ["unix:uid:5"],
                    { expires_at: "1" })
  };
  const wrote = await K.unary(entries(realm, admin), "BatchCreateEntry",
    { entries: Object.keys(plan).map(function (name) {
      return plan[name];
    }) });
  assert.ok(!wrote.error, K.show(wrote));
  const made = {};
  Object.keys(plan).forEach(function (name, i) {
    const row = wrote.value.results[i];
    assert.ok(row.entry && row.entry.id, name + ": " + K.show(row));
    made[name] = row.entry.id;
  });
  const told = async function (who) {
    log.debug("Entering told().");
    const r = await K.unary(entries(realm, who), "GetAuthorizedEntries", {});
    log.debug("Leaving told().");
    return r.error ? "status " + r.error.code
      : nameList(made, r.value.entries.map(function (one) {
        return one.id;
      }));
  };
  const forA = await told(a.identity);
  const forB = await told(b.identity);
  const forNobody = await told(null);
  check("1. agent A is told of its entry, that entry's child, the node " +
        "alias its selectors match and the alias's child, and of no other",
        function () {
    assert.strictEqual(forA, "alias,grandchildA,underA,underAlias");
  });
  check("1. agent B is told only of the entry beneath it, and a caller " +
        "with no identity is UNAUTHENTICATED", function () {
    assert.strictEqual(forB, "underB");
    assert.strictEqual(forNobody, "status " + status.UNAUTHENTICATED);
  });
  const stream = await sync(realm, a.identity, [made.underA]);
  check("1. SyncAuthorizedEntries lists the same set's revisions, and sends " +
        "in full only what the agent did not say it holds", function () {
    assert.ok(!stream.error, K.show(stream));
    assert.strictEqual(nameList(made, stream.value.entry_revisions
      .map(function (one) {
        return one.id;
      })), "alias,grandchildA,underA,underAlias");
    assert.strictEqual(nameList(made, stream.value.entries
      .map(function (one) {
        return one.id;
      })), "alias,grandchildA,underAlias");
  });

  // 2.
  const svids = function (who) {
    log.debug("Entering svids().");
    log.debug("Leaving svids().");
    return K.server(realm, K.svc.Svid, who);
  };
  const csr = (await K.certificationRequest()).csr;
  const x509 = async function (name) {
    log.debug("Entering x509(). " + name);
    const r = await K.unary(svids(a.identity), "BatchNewX509SVID",
      { params: [{ entry_id: made[name], csr: csr }] });
    assert.ok(!r.error, K.show(r));
    log.debug("Leaving x509().");
    return r.value.results[0];
  };
  const jwt = function (name) {
    log.debug("Entering jwt(). " + name);
    log.debug("Leaving jwt().");
    return K.unary(svids(a.identity), "NewJWTSVID",
      { entry_id: made[name], audience: ["urn:probe:registry"] });
  };
  const foreign = await K.coded(realm.id, "STS-SPIFFE-0077", function () {
    return x509("underB");
  });
  const mine = await x509("underA");
  check("2. BatchNewX509SVID refuses agent A an entry beneath agent B, " +
        "recorded as STS-SPIFFE-0077, and answers its own", function () {
    assert.strictEqual(foreign.answer.status.code, status.PERMISSION_DENIED,
                       K.show(foreign.answer));
    assert.ok(!foreign.answer.svid);
    assert.ok(foreign.rose >= 1, "no STS-SPIFFE-0077 was recorded");
    assert.strictEqual(mine.status.code, status.OK, K.show(mine));
    assert.strictEqual(mine.svid.id.path, "/probe/under-a");
  });
  const jwtForeign = await jwt("underB");
  const jwtOwn = await jwt("underAlias");
  check("2. NewJWTSVID refuses it too, and answers an entry under A's node " +
        "alias", function () {
    assert.strictEqual(jwtForeign.error && jwtForeign.error.code,
                       status.PERMISSION_DENIED, K.show(jwtForeign));
    assert.ok(!jwtOwn.error, K.show(jwtOwn));
    assert.strictEqual(jwtOwn.value.svid.id.path, "/probe/under-rack");
  });

  // 3.
  const count = async function () {
    log.debug("Entering count().");
    const r = await K.unary(entries(realm, admin), "CountEntries", {});
    log.debug("Leaving count().");
    return Number(r.value.count);
  };
  const before = await count();
  const mixed = await K.unary(entries(realm, admin), "BatchCreateEntry", {
    entries: [entry(realm, "/probe/mixed-1", root, ["unix:uid:11"]),
      { spiffe_id: { trust_domain: "elsewhere.example", path: "/x" },
        parent_id: K.idOf(root), selectors: [selectorOf("unix:uid:12")] },
      entry(realm, "/probe/mixed-3", root, ["unix:uid:13"])] });
  const after = await count();
  check("3. a batch answers per item: the entry refused leaves the two " +
        "beside it standing", function () {
    assert.ok(!mixed.error, K.show(mixed));
    assert.deepStrictEqual(mixed.value.results.map(function (one) {
      return one.status.code;
    }), [status.OK, status.INVALID_ARGUMENT, status.OK], K.show(mixed));
    assert.strictEqual(after, before + 2);
  });
  log.debug("Leaving authorized().");
}

// 4.
async function lifetimes(realm) {
  log.debug("Entering lifetimes().");
  const ask = function (ttl) {
    log.debug("Entering ask(). " + ttl);
    log.debug("Leaving ask().");
    return K.coded(realm.id, "STS-ADMIN-0858", function () {
      return K.send(realm.api + "/spiffe/agents/join-token",
                    { json: { ttl: ttl } });
    });
  };
  const before = (await K.state(realm.id)).counts.agents;
  for (const ttl of [8640000000000, 0]) {
    const r = await ask(ttl);
    check("4. a join token of " + ttl + " seconds is refused, and no token " +
          "is answered", function () {
      assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                         r.answer.text.slice(0, 300));
      assert.ok(!(r.answer.json && r.answer.json.token));
      assert.ok(r.rose >= 1, "no STS-ADMIN-0858 was recorded");
    });
  }
  for (const ttl of [1e308, "abc"]) {
    const r = await ask(ttl);
    check("4. and one of " + ttl + " is a refusal, not a fault", function () {
      assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                         r.answer.text.slice(0, 300));
    });
  }
  const after = (await K.state(realm.id)).counts.agents;
  check("4. and no agent came of any of them", function () {
    assert.strictEqual(after, before);
  });
  log.debug("Leaving lifetimes().");
}

// 5.
async function patterns(realm) {
  log.debug("Entering patterns().");
  const dns = "spiffe.httpChallengeAllowedDnsPatterns";
  const ids = "spiffe.dockerSigstoreAllowedIdentities";
  const save = function (key, value) {
    log.debug("Entering save().");
    log.debug("Leaving save().");
    return K.send(K.base + "/admin-api/realms/set",
                  { json: { id: realm.id, key: key, value: value } });
  };
  const wrongs = [
    [dns, "^(a+)+\\.example\\.com$", /exponential/],
    [dns, "^[a-z]+\\.example\\.com$,(x|xy)*", /exponential/],
    [dns, "(a)\\1", /backreference/],
    [dns, "a".repeat(257), /characters long/],
    [dns, "([a-z", /does not compile/],
    [ids, "https://issuer.example=^(a|aa)*@example\\.com$", /exponential/],
    [ids, "^https://(x+)+$=someone@example.com", /exponential/]];
  for (const [key, value, why] of wrongs) {
    const r = await save(key, value);
    check("5. " + key + " = \"" + value.slice(0, 40) + "\" is refused where " +
          "it is saved, saying why", function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST,
                         r.text.slice(0, 300));
      assert.ok(why.test(r.text), r.text.slice(0, 400));
    });
  }
  const rights = [[dns, "^[a-z0-9-]+\\.example\\.com$,^agent[0-9]+\\.in$"],
    [ids, "https://token.actions.githubusercontent.com=https://github.com/" +
          "acme/app/.github/workflows/build.yml@refs/heads/main"],
    [ids, "https://accounts.example=^[a-z]+@example\\.com$"],
    [dns, ""], [ids, ""]];
  const answers = [];
  for (const [key, value] of rights) {
    answers.push(await save(key, value));
  }
  check("5. ordinary patterns, exact pairs and an empty list are saved",
        function () {
    answers.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    });
  });
  log.debug("Leaving patterns().");
}

// 6.
async function selection(realm) {
  log.debug("Entering selection().");
  const admin = await K.administrator(realm);
  const root = realm.tdId + "/spire/server";
  const create = function (at, selectors) {
    log.debug("Entering create(). " + selectors);
    log.debug("Leaving create().");
    return K.send(realm.api + "/spiffe/entries/create", { json: {
      spiffeId: realm.tdId + at, selectors: selectors } });
  };
  const shapes = ["transport:tcp", "endpoint:192.0.2.9:8092",
                  "transport:tcp, endpoint:192.0.2.9:8092", ""];
  for (const shape of shapes) {
    const r = await K.coded(realm.id, "STS-SPIFFE-0122", function () {
      return create("/probe/refused", shape);
    });
    check("6. product refuses an entry selecting " + (shape || "nothing") +
          " at /admin-api, recorded and not sent", function () {
      assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                         r.answer.text.slice(0, 300));
      assert.ok(/product mode/.test(r.answer.text), r.answer.text);
      assert.strictEqual(r.answer.text.indexOf("STS-SPIFFE-"), -1);
      assert.ok(r.rose >= 1, "no STS-SPIFFE-0122 was recorded");
    });
  }
  const good = await create("/probe/console-ok",
                            "transport:tcp, peer:192.0.2.1");
  check("6. and holds one that selects a peer address", function () {
    assert.strictEqual(good.status, HttpStatus.OK, good.text.slice(0, 300));
  });
  const narrowed = await K.send(realm.api + "/spiffe/entries/update",
    { json: { entry: good.json.id, field: "selectors",
              value: "endpoint:x:1" } });
  check("6. which cannot be updated to an endpoint alone", function () {
    assert.strictEqual(narrowed.status, HttpStatus.BAD_REQUEST,
                       narrowed.text.slice(0, 300));
  });
  const batch = await K.unary(entries(realm, admin), "BatchCreateEntry", {
    entries: [entry(realm, "/probe/grpc-refused", root, ["transport:tcp"]),
      entry(realm, "/probe/grpc-ok", root,
            ["transport:tcp", "peer:192.0.2.1"])] });
  check("6. BatchCreateEntry refuses the transport-only item " +
        "INVALID_ARGUMENT and creates the one beside it", function () {
    assert.ok(!batch.error, K.show(batch));
    const [bad, fine] = batch.value.results;
    assert.strictEqual(bad.status.code, status.INVALID_ARGUMENT,
                       K.show(bad));
    assert.strictEqual(fine.status.code, status.OK, K.show(fine));
  });
  const id = batch.value.results[1].entry.id;
  const update = await K.unary(entries(realm, admin), "BatchUpdateEntry", {
    entries: [{ id: id, selectors: [selectorOf("transport:tcp")] }],
    input_mask: { selectors: true } });
  const held = await K.unary(entries(realm, admin), "GetEntry", { id: id });
  check("6. and BatchUpdateEntry refuses narrowing that one to the " +
        "transport, leaving it as it was", function () {
    assert.ok(!update.error, K.show(update));
    assert.strictEqual(update.value.results[0].status.code,
                       status.INVALID_ARGUMENT, K.show(update));
    assert.ok(!held.error, K.show(held));
    assert.strictEqual(held.value.selectors.length, 2, K.show(held));
  });
  log.debug("Leaving selection().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving the SPIFFE registry at " + K.base);
  const dev = await K.spiffeRealm("spregd", "development",
                                  { server: DEV_PORT });
  if (!dev.target) {
    declineToRun(log, "this runner cannot reach the realm's own SPIRE " +
                      "Server API port, " + dev.serverPort + ".");
    log.debug("Leaving test(). Skipped.");
    return;
  }
  await authorized(dev, await K.administrator(dev));
  await lifetimes(dev);
  await patterns(dev);
  const made = await K.send(dev.api + "/spiffe/entries/create", { json: {
    spiffeId: dev.tdId + "/probe/dev", selectors: "transport:tcp" } });
  check("6. development holds an entry selecting only transport:tcp",
        function () {
    assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  });
  await selection(await K.spiffeRealm("spregp", "product",
                                      { server: PROD_PORT }));
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_spiffe_registry")
  .description("What the SPIFFE registry grants an agent, and the entries, " +
    "lifetimes and patterns it refuses.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.mainWithSpiffe(test, 28);
