// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_group_authority.js
//
// ===========================================================================
// A PARTNER'S GROUP NAME THAT GRANTS SOMETHING HERE IS NOT JOINED, OVER THE
// WIRE (#109; #444 D12, phase 7).
//
// `tests/federation_group_authority.js` calls `applyFederatedGroups()` in a
// child process. Its cases 1, 2 and 7 (a plain name, the settings' rosters,
// the audit rows) are `sts_federation_rules.js` G1-G3; the rest are here.
// The partner is an OpenID Provider written HERE: an ID Token by form_post
// under this job's key, the key pasted into the relationship, so nothing is
// dialled. `fedProvisionGroups` is on, the token carries `groups`, and each
// name is made to grant something through `/admin-api` before the partner
// sends it:
//
//   0. the control: a plain name sent in the same way is created and joined;
//   3. a role names the group as its member, and no such group exists yet:
//      refused (STS-FED-0164) and NOT created;
//   4. the group owns another group: refused, and not joined;
//   5. an XACML policy names the group as an attribute's value: refused and
//      not created;
//   6. a group this relationship created, which a role names afterwards: a
//      second person sent with it is not joined, and the first person's
//      membership stands.
//
// Each refused person still signs in: the name is what is refused.
//
// NOT HERE: the windowed directory (W0-W5), which is what one of Node's
// worker processes holds, and no request can ask which process answers.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_federation_group_authority");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const REFUSED = "STS-FED-0164";
const ISSUER = "https://fga-partner-" + K.STAMP + ".invalid";
const CLIENT = "fga-client-" + K.STAMP;
const REL = "fga-oidc";
const KEY = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
let SP = null;
let ACS = "";

function api(path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(SP) + "/admin-api" + path,
                body === undefined ? {} : { json: body });
}

function act(path, body, what) {
  log.debug("Entering act(). " + path);
  log.debug("Leaving act().");
  return K.ok(K.rb(SP) + "/admin-api" + path, body, what);
}

function idToken(claims) {
  log.debug("Entering idToken().");
  const part = function (value) {
    return Buffer.from(JSON.stringify(value)).toString("base64url");
  };
  const input = part({ alg: "RS256", typ: "JWT", kid: "fga-1" }) + "." +
                part(claims);
  log.debug("Leaving idToken().");
  return input + "." + nodeCrypto.sign("sha256", Buffer.from(input),
                                       KEY.privateKey).toString("base64url");
}

async function setUp() {
  log.debug("Entering setUp().");
  SP = await K.realm("fga", "development");
  const jwk = Object.assign(KEY.publicKey.export({ format: "jwk" }),
                            { kid: "fga-1", alg: "RS256", use: "sig" });
  await act("/federation/create", { id: REL, role: "service-provider",
    protocol: "oidc", peer: ISSUER }, "created the relationship");
  const settings = { fedSsoUrl: ISSUER + "/authorize", fedClientId: CLIENT,
    fedResponseType: "id_token", fedScope: "openid",
    fedJwks: JSON.stringify({ keys: [jwk] }), fedAllowUnencrypted: "TRUE",
    fedSubjectPolicy: "jit-namespaced", fedAutocreateUsers: "TRUE",
    fedProvisionGroups: "TRUE" };
  for (const field of Object.keys(settings)) {
    await act("/federation/set", { id: REL, field: field,
                                   value: settings[field] }, "set " + field);
  }
  await act("/federation/enable", { id: REL }, "enabled the relationship");
  const view = await api("/federation?relationship=" + REL);
  ACS = view.json.endpoints.assertionConsumerService;
  log.debug("Leaving setUp().");
}

// ONE SIGN-IN of `sub` with these groups: the last answer.
async function signIn(sub, groups) {
  log.debug("Entering signIn(). " + sub);
  const b = K.browser();
  const begun = await b.go(K.rb(SP) + "/federation/login/" + REL);
  const asked = new URL(begun.location).searchParams;
  const now = Math.floor(Date.now() / 1000);
  let r = await b.go(ACS, { form: { state: asked.get("state"),
    id_token: idToken({ iss: ISSUER, aud: CLIENT, sub: sub, iat: now,
                        exp: now + 300, nonce: asked.get("nonce"),
                        groups: groups }) } });
  for (let i = 0; i < 8 && r.status >= HttpStatus.MULTIPLE_CHOICES &&
       r.status < HttpStatus.BAD_REQUEST && r.location; i += 1) {
    r = await b.go(new URL(r.location, K.base).toString());
  }
  log.debug("Leaving signIn(). " + r.status);
  return r;
}

// Whether the person the partner calls `sub` is in the group, by their own
// entry's view.
async function joined(sub, group) {
  log.debug("Entering joined(). " + group);
  const r = await api("/users?user=" + encodeURIComponent(REL + "~" + sub));
  assert.ok(r.json && r.json.ldap && r.json.ldap.found,
            "nobody was made for " + sub + ": " + K.shown(r));
  log.debug("Leaving joined().");
  return r.text.toLowerCase().indexOf("cn=" + group.toLowerCase() + ",") >= 0;
}

// Whether a group of that name exists, found by its DN: the answer also
// repeats what was asked for.
async function exists(group) {
  log.debug("Entering exists(). " + group);
  const r = await api("/groups?q=" + encodeURIComponent(group));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving exists().");
  return r.text.toLowerCase().indexOf("cn=" + group.toLowerCase() + ",") >= 0;
}

// A new person sent with `group`: the answer, whether STS-FED-0164 rose,
// and what became of the name.
async function sent(group) {
  log.debug("Entering sent(). " + group);
  const sub = "fga-" + K.rand(4);
  const got = await K.coded(SP, REFUSED, function () {
    return signIn(sub, [group]);
  });
  const out = { r: got.answer, rose: got.rose, sub: sub,
                joined: await joined(sub, group),
                exists: await exists(group) };
  log.debug("Leaving sent().");
  return out;
}

function shown(got) {
  log.debug("Entering shown().");
  log.debug("Leaving shown().");
  return JSON.stringify({ status: got.r.status, rose: got.rose,
                          joined: got.joined, exists: got.exists });
}

async function test() {
  log.debug("Entering test().");
  await setUp();

  const later = "fga-later-" + K.rand(2);
  const plain = await sent(later);
  K.check("0. a plain name is created and the person joined, with no refusal",
          function () {
            assert.strictEqual(plain.r.status, HttpStatus.OK,
                               K.shown(plain.r));
            assert.ok(plain.exists && plain.joined, shown(plain));
          });

  const approvers = "fga-approvers-" + K.rand(2);
  const role = "fga-approver-" + K.rand(2);
  await act("/roles/create-role", { role: role }, "created the role");
  await act("/roles/add-member", { role: role, kind: "group",
                                   member: approvers },
            "gave the role to a group nobody made");
  const byRole = await sent(approvers);
  K.check("3. a name a role names as its member group is refused (" +
          REFUSED + ") and not created", function () {
    assert.strictEqual(byRole.r.status, HttpStatus.OK, K.shown(byRole.r));
    assert.ok(byRole.rose >= 1 && !byRole.joined && !byRole.exists,
              shown(byRole));
  });

  const owners = "fga-owners-" + K.rand(2);
  const owned = "fga-owned-" + K.rand(2);
  await act("/groups/create", { group: owners }, "created the owners");
  await act("/groups/create", { group: owned }, "created the owned group");
  await act("/groups/add-owner", { group: owned, owner: owners },
            "made one group the other's owner");
  const byOwner = await sent(owners);
  K.check("4. a group that owns another group is refused (" + REFUSED +
          ") and not joined", function () {
    assert.strictEqual(byOwner.r.status, HttpStatus.OK, K.shown(byOwner.r));
    assert.ok(byOwner.rose >= 1 && !byOwner.joined, shown(byOwner));
  });

  const named = "fga-policy-group-" + K.rand(2);
  await act("/xacml/import-alfa", { name: "fga-policy", alfa: [
    "namespace fga {",
    "    attribute groupName { category = subjectCat",
    "        id = \"urn:sts:xacml:group\"",
    "        type = string }",
    "    policy fgaPolicy {",
    "        id = \"urn:test:fga-policy\"",
    "        apply denyOverrides",
    "        rule named { permit target clause groupName == \"" + named +
      "\" }",
    "    }",
    "}"].join("\n") }, "stored a policy naming the group");
  const byPolicy = await sent(named);
  K.check("5. a name an XACML policy names as an attribute's value is " +
          "refused (" + REFUSED + ") and not created", function () {
    assert.strictEqual(byPolicy.r.status, HttpStatus.OK,
                       K.shown(byPolicy.r));
    assert.ok(byPolicy.rose >= 1 && !byPolicy.joined && !byPolicy.exists,
              shown(byPolicy));
  });

  await act("/roles/add-member", { role: role, kind: "group", member: later },
            "gave the role to the group the partner made");
  const second = await sent(later);
  const firstStays = await joined(plain.sub, later);
  K.check("6. a group the relationship made is not joined by anybody else " +
          "once a role names it (" + REFUSED + ")", function () {
    assert.strictEqual(second.r.status, HttpStatus.OK, K.shown(second.r));
    assert.ok(second.rose >= 1 && !second.joined && second.exists,
              shown(second));
    assert.ok(firstStays, "the first person's membership is gone");
  });
  log.debug("Leaving test().");
}

K.main(test, 5);
