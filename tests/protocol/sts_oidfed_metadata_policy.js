// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oidfed_metadata_policy.js
//
// ===========================================================================
// WHAT A TRUST CHAIN'S METADATA POLICIES AND CONSTRAINTS MAKE OF A LEAF, OVER
// THE WIRE (OpenID Federation 1.1 section 6, #132, #133; #444 D12, phase 9;
// `tests/oidfed_metadata_policy.js`).
//
// The entities are this job's own (`oidfed_peer_kit.js`), and a throwaway
// development realm trusts their anchor. For each case the anchor says one
// thing about an Intermediate, the Intermediate another about a leaf, and the
// leaf is resolved by POST /admin-api/oidfed/resolve: the metadata it has
// then, or why it is refused.
//
//   1. section 6.1.5's worked example, to Figure 12;
//   2. table 1 of 6.1.3.1.8: `essential` against `subset_of`, row by row;
//   3. each operator merged down the chain, and the merges that are errors;
//   4. the combinations 6.1.3.1 refuses, in one statement and after a merge,
//      and those it allows;
//   5. an operator nobody knows: ignored, and refused once it is critical;
//   6. `scope` acted on as its values;
//   7. the constraints of 6.2.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_oidfed_metadata_policy");
const peers = require("./oidfed_peer_kit.js").peerKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const RP = "openid_relying_party";
const SHAPE = /\.p\.\w+ must be (a boolean|an array)\.$/;
const COMBINATION = /\.p(, merged down the chain)?: .* \(6\.1\.[34]\.1\)\.$/;
const MERGE = /\.p\.\w+: .*two superiors .* \(6\.1\.3\.1\)\.$/;
const CRITICAL = /"regexp", which the chain declares critical/;
const APPLYING = /^openid_relying_party\.p: .* \(6\.1\.4\.2\)\.$/;
const ESSENTIAL = /\.p is essential and absent \(6\.1\.3\.1\.7\)\.$/;
const PATH = / allows 0 Intermediate\(s\) below it .* has 1 \(6\.2\.1\)\.$/;
const NAMING = /the naming constraints \S+ set \(6\.2\.2\)\.$/;
let realm = null;
let fed = null;
let made = 0;

function policy(ops) {
  log.debug("Entering policy().");
  log.debug("Leaving policy().");
  return ops ? { openid_relying_party: ops } : undefined;
}

// A leaf beneath an Intermediate beneath the anchor, resolved: `o.ta` and
// `o.int` are what each says of the entity below it, `o.leaf` the leaf's
// relying party metadata, `o.more` its other entity types.
async function resolved(o) {
  log.debug("Entering resolved().");
  made += 1;
  fed.entity("int" + made, { under: ["ta"], about: o.ta || {} });
  const id = fed.origin + "/leaf" + made;
  const metadata = Object.assign({}, o.more);
  metadata[RP] = Object.assign({ redirect_uris: [id + "/cb"] }, o.leaf);
  const leaf = fed.entity("leaf" + made, { under: ["int" + made],
    about: o.int || {}, metadata: metadata });
  const r = await K.send(K.rb(realm) + "/admin-api/oidfed/resolve",
                         { json: { sub: leaf.id } });
  log.debug("Leaving resolved(). " + r.status);
  return r;
}

function metadataOf(r) {
  log.debug("Entering metadataOf().");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving metadataOf().");
  return r.json.resolution.metadata;
}

// One parameter `p` with these operators from the anchor and from the
// Intermediate, and the leaf's value of it: the value it has when resolved.
async function value(taOps, intOps, given) {
  log.debug("Entering value().");
  const r = await resolved({
    ta: taOps ? { metadata_policy: policy({ p: taOps }) } : {},
    int: intOps ? { metadata_policy: policy({ p: intOps }) } : {},
    leaf: given === undefined ? {} : { p: given } });
  log.debug("Leaving value().");
  return metadataOf(r)[RP].p;
}

function sorted(list) {
  log.debug("Entering sorted().");
  log.debug("Leaving sorted().");
  return Array.isArray(list) ? list.slice().sort() : list;
}

// The answer is a refusal that says this why.
async function refused(what, why, o) {
  log.debug("Entering refused(). " + what);
  const r = await resolved(o);
  assert.strictEqual(r.status, HttpStatus.BAD_REQUEST,
                     what + ": " + K.shown(r));
  const said = r.json.errors[0].split("Trust Anchor: ")[1] || "";
  log.info(what + ": " + said);
  assert.ok(why.test(said), what + ": " + K.shown(r));
  log.debug("Leaving refused().");
  return said;
}

async function example() {
  log.debug("Entering example().");
  log.info("=== 1. section 6.1.5 ===");
  const org = "https://org.example.org/";
  const r = await resolved({
    ta: { metadata_policy: policy({
      grant_types: { default: ["authorization_code"],
                     subset_of: ["authorization_code", "refresh_token"],
                     superset_of: ["authorization_code"] },
      token_endpoint_auth_method: { essential: true,
        one_of: ["private_key_jwt", "self_signed_tls_client_auth"] },
      token_endpoint_auth_signing_alg: { one_of: ["PS256", "ES256"] },
      subject_type: { value: "pairwise" },
      contacts: { add: ["helpdesk@federation.example.org"] } }) },
    int: { metadata_policy: policy({
      grant_types: { subset_of: ["authorization_code"] },
      token_endpoint_auth_method: { one_of: ["self_signed_tls_client_auth"] },
      contacts: { add: ["helpdesk@org.example.org"] } }),
      metadata: policy({ sector_identifier_uri: org + "sector-ids.json",
                         policy_uri: org + "policy.html" }) },
    leaf: { redirect_uris: ["https://rp.example.org/callback"],
            response_types: ["code"],
            token_endpoint_auth_method: "self_signed_tls_client_auth",
            contacts: ["rp_admins@rp.example.org"] } });
  K.check("1a. the resolved metadata is Figure 12", function () {
    const rp = metadataOf(r)[RP];
    assert.deepStrictEqual(Object.assign({}, rp,
                                         { contacts: sorted(rp.contacts) }), {
      redirect_uris: ["https://rp.example.org/callback"],
      grant_types: ["authorization_code"],
      response_types: ["code"],
      token_endpoint_auth_method: "self_signed_tls_client_auth",
      subject_type: "pairwise",
      sector_identifier_uri: org + "sector-ids.json",
      policy_uri: org + "policy.html",
      contacts: ["helpdesk@federation.example.org",
                 "helpdesk@org.example.org", "rp_admins@rp.example.org"] });
  });
  log.debug("Leaving example().");
}

async function table() {
  log.debug("Entering table().");
  log.info("=== 2. table 1 of 6.1.3.1.8 ===");
  const got = [];
  for (const row of [[true, ["a", "e"]], [false, ["a", "e"]],
                     [true, ["d", "e"]], [false, ["d", "e"]],
                     [false, undefined]]) {
    got.push(await value({ essential: row[0], subset_of: ["a", "b", "c"] },
                         null, row[1]));
  }
  await refused("essential and absent", ESSENTIAL, { ta: {
    metadata_policy: policy({ p: { essential: true,
                                   subset_of: ["a", "b", "c"] } }) } });
  K.check("2a. essential with subset_of gives the table's six outputs",
          function () {
    assert.deepStrictEqual(got, [["a"], ["a"], [], [], undefined]);
  });
  log.debug("Leaving table().");
}

async function merges() {
  log.debug("Entering merges().");
  log.info("=== 3. merges ===");
  const both = function (a, b, leaf) {
    log.debug("Entering both().");
    log.debug("Leaving both().");
    return { ta: { metadata_policy: policy({ p: a }) },
             int: { metadata_policy: policy({ p: b }) },
             leaf: leaf || {} };
  };
  const same = await value({ value: "x" }, { value: "x" }, "y");
  const dflt = await value({ default: "x" }, { default: "x" });
  await refused("two values", MERGE, both({ value: "x" }, { value: "y" }));
  await refused("two defaults", MERGE,
                both({ default: "x" }, { default: "y" }));
  K.check("3a. value and default merge only when equal", function () {
    assert.deepStrictEqual([same, dflt], ["x", "x"]);
  });
  const added = await value({ add: ["a"] }, { add: ["b", "a"] }, ["c"]);
  const above = await value({ superset_of: ["a"] }, { superset_of: ["b"] },
                            ["a", "b", "c"]);
  await refused("a superset not held", APPLYING, both({ superset_of: ["a"] },
    { superset_of: ["b"] }, { p: ["a"] }));
  K.check("3b. add and superset_of merge to the union", function () {
    assert.deepStrictEqual(sorted(added), ["a", "b", "c"]);
    assert.deepStrictEqual(sorted(above), ["a", "b", "c"]);
  });
  const below = await value({ subset_of: ["a", "b"] },
                            { subset_of: ["b", "c"] }, ["a", "b", "c"]);
  const nothing = await value({ subset_of: ["a"] }, { subset_of: ["c"] },
                              ["a", "c"]);
  const chosen = await value({ one_of: ["a", "b"] }, { one_of: ["b"] }, "b");
  await refused("a choice no longer there", APPLYING,
                both({ one_of: ["a", "b"] }, { one_of: ["b"] }, { p: "a" }));
  await refused("an empty one_of", MERGE,
                both({ one_of: ["a"] }, { one_of: ["c"] }, { p: "a" }));
  K.check("3c. subset_of and one_of to the intersection; an empty one_of is " +
          "an error, an empty subset_of is not", function () {
    assert.deepStrictEqual([below, nothing, chosen], [["b"], [], "b"]);
  });
  await refused("essential below", ESSENTIAL,
                both({ essential: false }, { essential: true }));
  await refused("essential above", ESSENTIAL,
                both({ essential: true }, { essential: false }));
  const neither = await value({ essential: false }, { essential: false });
  K.check("3d. essential is true once any superior says so", function () {
    assert.strictEqual(neither, undefined);
  });
  const members = await value({ value: { a: 1, b: [1, { c: 2, d: 3 }] } },
                              { value: { b: [1, { d: 3, c: 2 }], a: 1 } });
  K.check("3e. object values are equal whatever the order of their members",
          function () {
    assert.deepStrictEqual(members, { a: 1, b: [1, { c: 2, d: 3 }] });
  });
  log.debug("Leaving merges().");
}

async function combinations() {
  log.debug("Entering combinations().");
  log.info("=== 4. combinations ===");
  const no = [
    { one_of: ["a"], add: ["a"] }, { one_of: ["a"], subset_of: ["a"] },
    { one_of: ["a"], superset_of: ["a"] }, { value: ["a"], add: ["b"] },
    { value: "a", one_of: ["b"] }, { value: ["a", "x"], subset_of: ["a"] },
    { value: ["a"], superset_of: ["a", "b"] },
    { value: null, essential: true }, { value: null, default: "a" },
    { add: ["x"], subset_of: ["a"] },
    { subset_of: ["a"], superset_of: ["a", "b"] }];
  for (const ops of no) {
    await refused(JSON.stringify(ops), COMBINATION,
                  { ta: { metadata_policy: policy({ p: ops }) } });
  }
  for (const ops of [{ essential: "yes" }, { add: "a" }]) {
    await refused(JSON.stringify(ops), SHAPE,
                  { ta: { metadata_policy: policy({ p: ops }) } });
  }
  await refused("after the merge", COMBINATION, {
    ta: { metadata_policy: policy({ p: { value: ["a"] } }) },
    int: { metadata_policy: policy({ p: { subset_of: ["b"] } }) } });
  K.check("4a. each combination 6.1.3.1 does not allow is refused, in one " +
          "statement and after a merge", function () {
    assert.strictEqual(no.length, 11);
  });
  const yes = [
    await value({ value: ["a"], add: ["a"], subset_of: ["a", "b"],
                  superset_of: ["a"], essential: true }, null, ["b"]),
    await value({ value: null, subset_of: ["a"] }, null, ["a"]),
    await value({ one_of: ["a"], default: "a", essential: true }, null)];
  K.check("4b. and those it allows are applied: a value of null takes the " +
          "parameter away", function () {
    assert.deepStrictEqual(yes, [["a"], undefined, "a"]);
  });
  log.debug("Leaving combinations().");
}

async function critical() {
  log.debug("Entering critical().");
  log.info("=== 5. critical operators ===");
  const ignored = await value({ regexp: "^a", default: "a" }, null);
  await refused("critical where it stands", CRITICAL, { ta: {
    metadata_policy: policy({ p: { regexp: "^a" } }),
    metadata_policy_crit: ["regexp"] }, leaf: { p: "a" } });
  await refused("critical by another statement", CRITICAL, {
    ta: { metadata_policy: policy({ p: { default: "a" } }),
          metadata_policy_crit: ["regexp"] },
    int: { metadata_policy: policy({ p: { regexp: "^a" } }) },
    leaf: { p: "a" } });
  K.check("5a. an unknown operator is ignored, and refused once any " +
          "statement of the chain makes it critical", function () {
    assert.strictEqual(ignored, "a");
  });
  log.debug("Leaving critical().");
}

async function scope() {
  log.debug("Entering scope().");
  log.info("=== 6. scope ===");
  const r = await resolved({ ta: { metadata_policy: policy({ scope: {
    subset_of: ["openid", "email", "profile"], superset_of: ["openid"] } }) },
    leaf: { scope: "openid email admin" } });
  K.check("6a. scope is narrowed as its values and joined again",
          function () {
    assert.strictEqual(metadataOf(r)[RP].scope, "openid email");
  });
  const text = await refused("a string for a list", APPLYING, {
    ta: { metadata_policy: policy({ p: { subset_of: ["a"] } }) },
    leaf: { p: "a b" } });
  K.check("6b. any other string is not a list to an operator of lists",
          function () {
    assert.ok(/^openid_relying_party\.p: subset_of acts on an array/
      .test(text), text);
  });
  log.debug("Leaving scope().");
}

async function constraints() {
  log.debug("Entering constraints().");
  log.info("=== 7. constraints ===");
  const names = function (rule, list) {
    log.debug("Entering names().");
    const naming = {};
    naming[rule] = list;
    log.debug("Leaving names().");
    return { ta: { constraints: { naming_constraints: naming } } };
  };
  for (const o of [{ ta: { constraints: { max_path_length: 1 } } },
                   { int: { constraints: { max_path_length: 0 } } },
                   names("permitted", [K.HOST]),
                   names("excluded", ["other.example.org"])]) {
    metadataOf(await resolved(o));
  }
  const long = await refused("a path too long", PATH,
    { ta: { constraints: { max_path_length: 0 } } });
  K.check("7a. max_path_length counts the Intermediates below the superior " +
          "that sets it", function () {
    assert.strictEqual(long.indexOf(fed.origin + "/ta allows 0 "), 0, long);
  });
  const outside = await refused("not among the permitted", NAMING,
    names("permitted", [".example.org"]));
  const excluded = await refused("excluded", NAMING,
                                 names("excluded", [K.HOST]));
  K.check("7b. an entity outside the permitted names, or among the excluded " +
          "ones, is refused", function () {
    assert.ok(/ is outside the naming /.test(outside), outside);
    assert.ok(/ is excluded by the naming /.test(excluded), excluded);
  });
  const more = { openid_provider: { issuer: "https://op.example.org" },
                 federation_entity: { organization_name: "Kept" } };
  const all = await resolved({ more: more });
  const only = await resolved({ more: more, ta: { constraints: {
    allowed_entity_types: ["openid_relying_party"] } } });
  const named = await resolved({ ta: { constraints: {
    allowed_entity_types: ["federation_entity"] } } });
  K.check("7c. allowed_entity_types takes the others away and never " +
          "federation_entity, which it may not name", function () {
    assert.deepStrictEqual(Object.keys(metadataOf(all)).sort(),
      ["federation_entity", "openid_provider", RP]);
    assert.deepStrictEqual(Object.keys(metadataOf(only)).sort(),
      ["federation_entity", RP]);
    assert.strictEqual(named.status, HttpStatus.BAD_REQUEST, K.shown(named));
  });
  log.debug("Leaving constraints().");
}

async function test() {
  log.debug("Entering test().");
  realm = await K.realm("omp", "development", {
    "federation.outboundSkipTlsVerification": "true" });
  fed = await peers.federation();
  try {
    const ta = fed.entity("ta", {});
    await K.ok(K.rb(realm) + "/admin-api/oidfed/add-trust-anchor",
               { entityId: ta.id, jwks: ta.jwks }, "named the anchor");
    await example();
    await table();
    await merges();
    await combinations();
    await critical();
    await scope();
    await constraints();
  } finally {
    fed.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 15);
