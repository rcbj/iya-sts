// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_scim.js
//
// ===========================================================================
// SCIM AND THE AGENT REGISTER (#3028), in process.
//
// There is no Agent resource. A User is a person under ou=users, and a
// new Group is cn=<name>,ou=groups. Neither names an entry whose
// immediate parent RDN is exactly ou=agents. The guard is
// Scim.agentRegisterRefusal(), asked before a person or a group is
// written or deleted. Any other parent is not this question, so a
// person write is unchanged.
//
// An agent caller of such an entry is 403, STS-AGENT-0004, "An agent
// does not administer the register." The code is marked and is not in
// the JSON. A stored OAuth client id, urn:uuid: of an agent id, a
// stored SPIFFE ID, and a DN whose immediate parent RDN is exactly
// ou=agents are that caller. A bare username is not. A client id is
// not an agent id. An application is not an agent because its kind is
// application. The refusal writes nothing.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require("fs");
const HttpStatus = require('../common/http_status');
const path = require("path");
const nodeCrypto = require("crypto");
const ldap = require("../ldap/ldap_server");
const applications = require("../common/applications");
const agents = require("../common/agents");
const errorCodes = require("../common/error_codes");
const scim = require("../scim/scim");

const log = require("bunyan").createLogger({ name: "agent_scim",
  level: process.env.LOG_LEVEL || "info" });

const NOT_ADMIN = "An agent does not administer the register.";

function codeOf(result) {
  log.debug("Entering codeOf().");
  const code = errorCodes.codeOf(result);
  log.debug("Leaving codeOf().");
  return code;
}

function caller(fields) {
  log.debug("Entering caller().");
  const auth = {
    ok: true,
    scheme: "bearer",
    principal: "",
    isClient: false,
    scopes: [],
    clientId: "",
    sub: "",
    anonymous: false
  };
  Object.keys(fields || {}).forEach(function (name) {
    auth[name] = fields[name];
  });
  log.debug("Leaving caller().");
  return { scimAuth: auth };
}

function ask(fields, dn) {
  log.debug("Entering ask().");
  const result = scim.agentRegisterRefusal(caller(fields), dn);
  log.debug("Leaving ask().");
  return result;
}

function refused(t, result, what) {
  log.debug("Entering refused().");
  const text = JSON.stringify(result);
  t.check(!!result && result.status === HttpStatus.FORBIDDEN &&
    result.message === NOT_ADMIN &&
    codeOf(result) === "STS-AGENT-0004" &&
    text.indexOf("STS-") < 0, what,
    text + " " + (result && result.message));
  log.debug("Leaving refused().");
}

function open(t, result, what) {
  log.debug("Entering open().");
  t.check(result === null, what, JSON.stringify(result));
  log.debug("Leaving open().");
}

function make(owner, sponsor, purpose) {
  log.debug("Entering make().");
  const result = agents.act("create", {
    owner: owner, sponsor: sponsor, purpose: purpose
  }, "the-admin");
  log.debug("Leaving make().");
  return result;
}

function issue(id, kind, ref) {
  log.debug("Entering issue().");
  const result = agents.act("issueCredential", {
    id: id, kind: kind, ref: ref
  }, "the-admin");
  log.debug("Leaving issue().");
  return result;
}

function run(t) {
  log.debug("Entering run().");
  const stamp = String(process.pid) + "s" +
    nodeCrypto.randomBytes(3).toString("hex");
  const alice = "asc-alice-" + stamp;
  const bob = "asc-bob-" + stamp;
  const madeAlice = ldap.createUser(alice, { invent: false,
    attributes: { givenName: "Alice", sn: "Scim",
      mail: alice + "@example.test", cn: "Alice Scim" } });
  const madeBob = ldap.createUser(bob, { invent: false,
    attributes: { givenName: "Bob", sn: "Scim",
      mail: bob + "@example.test", cn: "Bob Scim" } });
  t.check(madeAlice && madeAlice.ok !== false && madeAlice.dn &&
    madeBob && madeBob.ok !== false,
    "precondition: the two people were created",
    JSON.stringify([madeAlice, madeBob]));
  const personDn = madeAlice && madeAlice.dn;
  const base = ldap.baseDn();
  const agent = make(alice, bob, "scim " + stamp);
  const agentId = agent.agent && agent.agent.id;
  const agentDn = (agent.agent && agent.agent.dn) ||
    ("cn=" + agentId + "," + ldap.agentsDn());
  t.check(agent.ok === true && !!agentId &&
    String(agentDn).toLowerCase().indexOf("ou=agents") >= 0,
    "precondition: the agent was created under ou=agents",
    JSON.stringify(agent));

  const client = "asc-app-" + stamp;
  const unbound = "asc-free-" + stamp;
  const madeClient = applications.createApplication({
    identifier: client });
  const madeFree = applications.createApplication({
    identifier: unbound });
  const storedClient = issue(agentId, "oauth-client", client);
  const spiffe = "spiffe://example.test/workload/scim-" + stamp;
  const storedSpiffe = issue(agentId, "spiffe", spiffe);
  t.check(madeClient.ok === true && madeFree.ok === true &&
    storedClient.ok === true && storedSpiffe.ok === true,
    "precondition: the client and the SPIFFE ID were stored",
    JSON.stringify({ client: storedClient, spiffe: storedSpiffe }));

  const resolved = {
    principal: client,
    isClient: true,
    clientId: client,
    kind: "application"
  };
  open(t, ask(resolved, personDn),
    "1. a person DN is not the register, even for an agent caller");
  open(t, ask({ principal: "urn:uuid:" + agentId }, personDn),
    "1. a person DN is not the register for urn:uuid of an agent");
  open(t, ask({ principal: spiffe }, personDn),
    "1. a person DN is not the register for a stored SPIFFE ID");
  open(t, ask({ principal: agentDn }, personDn),
    "1. a person DN is not the register for an agent DN");

  const before = ldap.readPerson(personDn);
  const sentence = "still a person " + stamp;
  const attrs = Object.assign({}, before && before.attributes,
    { description: [sentence] });
  const wrote = ldap.writePerson(personDn, attrs,
    { mailSource: "scim" });
  const again = ldap.readPerson(personDn);
  const desc = again && again.attributes &&
    again.attributes.description;
  t.check(wrote && wrote.ok === true &&
    ldap.normalizeDn(wrote.dn) === ldap.normalizeDn(personDn) &&
    String(wrote.dn).toLowerCase().indexOf("ou=users") >= 0 &&
    String(wrote.dn).toLowerCase().indexOf("ou=agents") < 0 &&
    desc && desc[0] === sentence,
    "2. a person write still lands under ou=users",
    JSON.stringify({ wrote: wrote, desc: desc }));

  refused(t, ask(resolved, agentDn),
    "3. a stored OAuth client id does not administer the register");
  refused(t, ask({
    principal: client, isClient: true, clientId: "",
    kind: "application"
  }, agentDn),
    "3. a client token whose principal is that id does not either");
  open(t, ask({
    principal: client, isClient: false, clientId: "",
    kind: "application"
  }, agentDn),
    "3. that same text as a bare username is not an agent");
  open(t, ask({
    principal: client, isClient: true, clientId: unbound,
    kind: "application"
  }, agentDn),
    "3. a client id that is set is not replaced by the principal");

  refused(t, ask({ principal: "urn:uuid:" + agentId }, agentDn),
    "4. urn:uuid of the agent id does not administer the register");
  refused(t, ask({
    principal: alice, sub: "urn:uuid:" + agentId
  }, agentDn),
    "4. the same subject on sub does not either");
  open(t, ask({ principal: "URN:uuid:" + agentId }, agentDn),
    "4. a URN prefix in another case is not that subject");
  const stray = "11111111-1111-4111-8111-" +
    nodeCrypto.randomBytes(6).toString("hex");
  open(t, ask({ principal: "urn:uuid:" + stray }, agentDn),
    "4. urn:uuid of an id the register does not hold is not an agent");
  open(t, ask({ principal: agentId }, agentDn),
    "4. the bare agent id is a username, not an agent");

  refused(t, ask({ principal: spiffe }, agentDn),
    "5. a stored SPIFFE ID does not administer the register");
  refused(t, ask({ principal: alice, sub: spiffe }, agentDn),
    "5. the same SPIFFE ID on sub does not either");
  open(t, ask({
    principal: "spiffe://example.test/workload/other-" + stamp
  }, agentDn),
    "5. a SPIFFE ID nobody stored is not an agent");

  refused(t, ask({ principal: agentDn }, agentDn),
    "6. a DN under ou=agents does not administer the register");
  refused(t, ask({ principal: alice, sub: agentDn }, agentDn),
    "6. the same DN on sub does not either");
  open(t, ask({ principal: alice }, agentDn),
    "6. a person is not refused for writing an agent DN");
  open(t, ask({ anonymous: true, principal: agentDn }, agentDn),
    "6. an anonymous caller is not an agent");
  open(t, scim.agentRegisterRefusal({}, agentDn),
    "6. a request with no caller is not an agent");
  open(t, scim.agentRegisterRefusal(null, agentDn),
    "6. a missing request is not an agent");

  open(t, ask({
    principal: agentId, isClient: true, clientId: agentId,
    kind: "application"
  }, agentDn),
    "7. a client id equal to the agent id is not that agent");
  open(t, ask({
    principal: unbound, isClient: true, clientId: unbound,
    kind: "application"
  }, agentDn),
    "7. an unbound application is not an agent");

  open(t, ask(resolved, "cn=asc-" + stamp + ",ou=agentsmith," + base),
    "8. ou=agentsmith is not ou=agents");
  open(t, ask(resolved, "cn=asc-" + stamp + ",ou=secret-agents," + base),
    "8. ou=secret-agents is not ou=agents");
  open(t, ask(resolved,
    "uid=carol,ou=users,ou=agents," + base),
    "8. a later ou=agents is not the immediate parent");
  open(t, ask(resolved, ldap.agentsDn()),
    "8. the ou=agents container is not an entry under it");
  open(t, ask(resolved, "cn=asc-" + stamp + "," + ldap.groupsDn()),
    "8. a group under ou=groups is not the register");
  refused(t, ask(resolved,
    "cn=asc-" + stamp + ",ou=agents,ou=spiffe," + base),
    "8. a child of ou=agents,ou=spiffe has that parent");
  refused(t, ask(resolved, "cn=asc-" + stamp + ",OU=Agents," + base),
    "8. the parent RDN is compared without case");
  refused(t, ask(resolved, "cn=asc\\,x,ou=agents," + base),
    "8. an escaped comma stays in the first RDN");

  const source = fs.readFileSync(path.join(__dirname, "..", "scim",
    "scim.ts"), "utf8");
  const calls = source.split("this.agentRegisterRefusal(").length - 1;
  t.check(calls === 4,
    "9. the guard is asked at both writes and both deletes",
    String(calls));
  log.debug("Leaving run().");
}

module.exports = {
  name: "agent_scim",
  describe: "SCIM refuses an agent caller of an ou=agents entry with " +
    "STS-AGENT-0004, and a person write is not that refusal (#3028)",
  run: run
};
