#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// keycloak_migrate.js — copy a Keycloak realm export into an iya-sts realm.
//
// A host-side operator tool, the same arrangement as load-users.js: it runs
// where Node can see this file, not inside the service, and it has no bunyan
// logger. The Entering/Leaving pair is the service's rule for a module that
// logs through that logger. This file writes to the terminal instead, which
// is why it does not.
//
// It is not a console page and it adds no route. `plan` reads Keycloak's
// JSON and writes a plan. `apply` posts that plan to the management API,
// to SCIM, and, for UMA resource registration, to the protection API.
//
// What the translation refuses to invent:
//
// * Keycloak's `openid-connect` protocol is both OAuth and OpenID Connect
//   here. There is no separate OAuth protocol in an export.
// * An empty oauthGrantType restricts nothing, so every OAuth client gets
//   an explicit list. The device, CIBA and UMA grants are stored as the
//   URNs the directory's closed set names, not the short words.
// * A password hash, an OTP device, a session and a federated identity are
//   not credentials this directory can store. SCIM's changePassword is
//   unsupported. They are named once and left behind.
// * Keycloak Authorization Services are permissions and roles. They are
//   not fine-grained authorization policies and not XACML.
// * A resource's URIs are not stored by the protection API. The resource's
//   name, type, description and scopes are.
// * `description` is not a directory attribute of an application. The
//   Keycloak name becomes the application's name.
// * generate-secret writes nothing. A confidential client whose export has
//   no secret is given one by regenerate-secret, which does write, and
//   that value is printed once.
// * A role on a group is not walked into nested groups. A person placed in
//   a group is also placed in each ancestor, so the parent's role reaches
//   them as a member of the parent.
//
// The plan holds client secrets copied from the export. Protect the file.
"use strict";

const fs = require("fs");
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = {
  OK: 200,
  ACCEPTED: 202,
  MULTIPLE_CHOICES: 300,
  BAD_REQUEST: 400,
  FORBIDDEN: 403,
  CONFLICT: 409
};

const GRANT_CODE = "authorization_code";
const GRANT_IMPLICIT = "implicit";
const GRANT_REFRESH = "refresh_token";
const GRANT_CLIENT = "client_credentials";
const GRANT_PASSWORD = "password";
const GRANT_DEVICE = "urn:ietf:params:oauth:grant-type:device_code";
const GRANT_CIBA = "urn:openid:params:grant-type:ciba";
const GRANT_UMA = "urn:ietf:params:oauth:grant-type:uma-ticket";

const SIMPLE_SCOPES = [
  "openid", "profile", "email", "address", "phone", "offline_access"
];
const UNMAPPED_SCOPES = {
  "web-origins": true,
  acr: true,
  roles: true,
  "microprofile-jwt": true,
  basic: true,
  role_list: true,
  saml_organization: true,
  service_account: true
};

const BUILT_IN_CLIENTS = {
  account: true,
  "account-console": true,
  "admin-cli": true,
  broker: true,
  "realm-management": true,
  "security-admin-console": true
};

const BUILT_IN_ROLES = {
  EVERYBODY: true,
  ALL_AUTHENTICATED_USERS: true,
  ALL_UNAUTHENTICATED_USERS: true,
  ALL_APPLICATIONS: true,
  ALL_AUTHENTICATED_APPLICATIONS: true,
  ALL_UNAUTHENTICATED_APPLICATIONS: true,
  REMOTE_PEPS: true,
  XACML_USER: true,
  AUTHZEN_PEPS: true,
  PIV_KEY_RECOVERY: true,
  OWNER_READ: true,
  OWNER_WRITE: true,
  ADMIN_READ: true,
  ADMIN_WRITE: true,
  SECURITY_ADMIN: true,
  ADMIN_CONSOLE: true,
  DEVICE_COMPLIANCE: true,
  SSF_READ: true,
  SSF_MANAGE: true,
  REPORT_USE: true,
  REPORT_ADMIN: true
};

const PHASES = [
  "realm-roles",
  "applications",
  "client-roles",
  "permissions",
  "uma-switch",
  "authz-bindings",
  "users",
  "groups",
  "members",
  "uma-register"
];

const MARKED = {
  regenerateApplicationClientSecret: true,
  addRoleMember: true
};

const ALREADY = [
  "already in this registry",
  "already a role",
  "already authorizes",
  "already holds",
  "already defines",
  "uniqueness"
];

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const BULK_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

const LEFT_BEHIND = "Passwords, one-time passwords, sessions and federated " +
  "identities are not migrated. People will need a new password.";

const BOOL_FLAGS = {
  "dry-run": "dryRun",
  "keep-going": "keepGoing",
  "allow-http": "allowHttp",
  help: "help",
  "skip-users": "skipUsers",
  "skip-groups": "skipGroups",
  "skip-uma": "skipUma",
  "skip-authorization": "skipAuthorization",
  "skip-disabled": "skipDisabled"
};

function pushUnique(list, text) {
  if (!text) {
    return;
  }
  if (list.indexOf(text) < 0) {
    list.push(text);
  }
}

function parseJsonish(value) {
  if (Array.isArray(value)) {
    return value;
  }
  if (value && typeof value === "object") {
    return value;
  }
  if (typeof value !== "string") {
    return value;
  }
  const text = value.trim();
  if (!text || (text.charAt(0) !== "[" && text.charAt(0) !== "{")) {
    return value;
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    return {
      __parseError: String((err && err.message) || err),
      raw: text
    };
  }
}

function asArray(value, warnings, what) {
  const parsed = parseJsonish(value);
  if (parsed && parsed.__parseError) {
    pushUnique(warnings, what + " was not valid JSON (" +
      parsed.__parseError + ") and was skipped.");
    return [];
  }
  if (Array.isArray(parsed)) {
    return parsed;
  }
  if (parsed === undefined || parsed === null || parsed === "") {
    return [];
  }
  return [parsed];
}

function directoryName(value) {
  let text = String(value == null ? "" : value);
  text = text.replace(/["+,;<>\\\u0000-\u001f\u007f]/g, "-");
  text = text.replace(/^[# ]+/, "");
  text = text.replace(/[ ]+$/, "");
  if (!text) {
    text = "unnamed";
  }
  return text;
}

function roleToken(value, realmWide) {
  let text = String(value == null ? "" : value).trim();
  text = text.replace(/[^A-Za-z0-9 ._:@-]/g, "-");
  if (realmWide) {
    text = text.replace(/@/g, "-");
  }
  text = text.replace(/^[^A-Za-z0-9]+/, "");
  if (text.length > 64) {
    text = text.slice(0, 64);
  }
  text = text.replace(/[^A-Za-z0-9]+$/, "");
  return text;
}

function scopeToken(value) {
  const text = String(value == null ? "" : value).trim();
  const cleaned = text.replace(/["\\\s|]/g, "-");
  if (!cleaned || !/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(cleaned)) {
    return "";
  }
  if (/STS-[A-Z]+-\d+/.test(cleaned)) {
    return "";
  }
  return cleaned;
}

function safeText(value) {
  const text = String(value == null ? "" : value).trim();
  if (/STS-[A-Z]+-\d+/.test(text)) {
    return "";
  }
  return text.replace(/[\r\n]/g, " ");
}

function truthy(value) {
  if (value === true) {
    return true;
  }
  const text = String(value == null ? "" : value).trim().toLowerCase();
  return text === "true" || text === "1" || text === "yes";
}

function flag(value) {
  if (value === undefined || value === null || value === "") {
    return "";
  }
  const text = String(value).trim().toUpperCase();
  if (text === "TRUE" || text === "1" || text === "YES") {
    return "TRUE";
  }
  if (text === "FALSE" || text === "0" || text === "NO") {
    return "FALSE";
  }
  return "";
}

function unique(list) {
  const out = [];
  list.forEach(function (one) {
    if (one && out.indexOf(one) < 0) {
      out.push(one);
    }
  });
  return out;
}

function isKeycloakBuiltinRole(name) {
  const text = String(name || "");
  if (text === "offline_access" || text === "uma_authorization") {
    return true;
  }
  return text.indexOf("default-roles-") === 0;
}

function nameIdFormat(value) {
  const text = String(value || "").trim();
  if (!text) {
    return "";
  }
  if (text.indexOf("nameid-format:") >= 0) {
    return text;
  }
  const known = {
    username: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    email: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    persistent: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    transient: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
  };
  return known[text] || "";
}

function originOf(url, warnings, what) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch (err) {
    pushUnique(warnings, what + " is not a URL (" +
      String((err && err.message) || err) + ").");
    return "";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    pushUnique(warnings, what + " is not an http(s) origin.");
    return "";
  }
  return parsed.origin;
}

function resolveHttp(value, rootUrl, warnings, what) {
  const text = String(value || "").trim();
  if (!text) {
    return "";
  }
  if (text.indexOf("*") >= 0) {
    pushUnique(warnings, what + " " + text + " contains a wildcard. " +
      "iya-sts matches redirect URIs exactly, so it was not copied.");
    return "";
  }
  let absolute = text;
  if (text.charAt(0) === "/") {
    if (!/^https?:\/\//i.test(String(rootUrl || ""))) {
      pushUnique(warnings, what + " " + text + " is relative and rootUrl " +
        "is not an absolute http(s) URL, so it was not copied.");
      return "";
    }
    absolute = String(rootUrl).replace(/\/+$/, "") + text;
  }
  if (!/^https?:\/\//i.test(absolute)) {
    pushUnique(warnings, what + " " + text +
      " is not an http(s) URL, so it was not copied.");
    return "";
  }
  return absolute;
}

function permissionBase(client, realmName) {
  const root = String(client.rootUrl || "").trim();
  if (/^https?:\/\//i.test(root)) {
    return root.replace(/\/+$/, "") + "/";
  }
  const realm = String(realmName || "realm").trim().toLowerCase()
    .replace(/[^a-z0-9._~-]/g, "-").replace(/^-+|-+$/g, "") || "realm";
  const id = String(client.clientId || "client").trim().toLowerCase()
    .replace(/[^a-z0-9._~-]/g, "-").replace(/^-+|-+$/g, "") || "client";
  return "api://keycloak/" + realm + "/" + id + "/";
}

function recognize(doc) {
  const empty = {
    kind: "empty",
    realmName: "",
    clients: [],
    users: [],
    groups: [],
    roles: { realm: [], client: {} }
  };
  if (Array.isArray(doc)) {
    if (!doc.length) {
      return empty;
    }
    const clients = doc.filter(function (one) {
      return one && one.clientId && !one.username;
    });
    const users = doc.filter(function (one) {
      return one && one.username && !one.clientId;
    });
    if (clients.length && !users.length) {
      return {
        kind: "clients", realmName: "", clients: clients,
        users: [], groups: [], roles: { realm: [], client: {} }
      };
    }
    if (users.length && !clients.length) {
      return {
        kind: "users", realmName: "", clients: [], users: users,
        groups: [], roles: { realm: [], client: {} }
      };
    }
    return empty;
  }
  if (!doc || typeof doc !== "object") {
    return empty;
  }
  if (doc.clientId && !doc.clients) {
    return {
      kind: "client",
      realmName: String(doc.realm || ""),
      clients: [doc],
      users: [],
      groups: [],
      roles: doc.roles || { realm: [], client: {} }
    };
  }
  if (Array.isArray(doc.users) && !doc.clients && !doc.realm) {
    return {
      kind: "users",
      realmName: "",
      clients: [],
      users: doc.users,
      groups: doc.groups || [],
      roles: doc.roles || { realm: [], client: {} }
    };
  }
  return {
    kind: "realm",
    realmName: String(doc.realm || doc.realmName || ""),
    clients: doc.clients || [],
    users: doc.users || [],
    groups: doc.groups || [],
    roles: doc.roles || { realm: [], client: {} }
  };
}

function absorb(side, into, key) {
  const found = recognize(side);
  if (found[key] && found[key].length) {
    into[key] = found[key];
  }
}

function indexBy(list, field) {
  const out = {};
  (list || []).forEach(function (one) {
    if (one && one[field]) {
      out[one[field]] = one;
    }
  });
  return out;
}

function walkGroups(nodes, out) {
  (nodes || []).forEach(function (node) {
    if (!node) {
      return;
    }
    const name = String(node.name || "").trim();
    const path = String(node.path || ("/" + name));
    const children = [];
    (node.subGroups || []).forEach(function (child) {
      if (!child) {
        return;
      }
      children.push(String(child.path || (path + "/" + (child.name || ""))));
    });
    out.push({
      sourceId: String(node.id || ""),
      name: name,
      path: path,
      childPaths: children,
      realmRoles: node.realmRoles || [],
      clientRoles: node.clientRoles || {}
    });
    walkGroups(node.subGroups, out);
  });
}

function ancestorPaths(path) {
  const parts = String(path || "").split("/").filter(Boolean);
  const out = [];
  let built = "";
  parts.forEach(function (part) {
    built = built + "/" + part;
    out.push(built);
  });
  return out;
}

function displayNamesFor(groups, warnings) {
  const counts = {};
  groups.forEach(function (group) {
    const leaf = directoryName(group.name || group.path.split("/").pop());
    counts[leaf] = (counts[leaf] || 0) + 1;
  });
  const used = {};
  groups.forEach(function (group) {
    const leaf = directoryName(group.name || group.path.split("/").pop());
    let display = leaf;
    if (counts[leaf] > 1) {
      display = directoryName(String(group.path || leaf)
        .replace(/^\//, "").replace(/\//g, "-"));
      pushUnique(warnings, "Group path " + group.path +
        " shares its name. It is created as " + display + ".");
    }
    let candidate = display;
    let n = 2;
    while (used[candidate]) {
      const suffix = "-" + n;
      candidate = display.slice(0, Math.max(1, 64 - suffix.length)) + suffix;
      n = n + 1;
    }
    used[candidate] = true;
    group.displayName = candidate;
  });
}

function clientScopes(client) {
  return unique([]
    .concat(client.defaultClientScopes || [])
    .concat(client.optionalClientScopes || [])
    .map(function (one) {
      return String(one || "").trim();
    }));
}

function addStep(plan, step) {
  plan.steps.push(step);
}

function planRole(plan, spec) {
  const realmWide = !spec.application;
  const local = roleToken(spec.name, realmWide);
  if (!local) {
    pushUnique(plan.warnings, "Role \"" + spec.name +
      "\" has no usable name and was skipped.");
    return "";
  }
  if (local !== String(spec.name || "").trim()) {
    pushUnique(plan.warnings, "Role \"" + spec.name +
      "\" was renamed to \"" + local + "\".");
  }
  if (BUILT_IN_ROLES[local] || isKeycloakBuiltinRole(local)) {
    pushUnique(plan.warnings, "Role \"" + local +
      "\" is reserved and was not created.");
    return "";
  }
  const full = spec.application ? local + "@" + spec.application : local;
  if (spec.application) {
    if (local.indexOf("@") >= 0 || full.length > 64 ||
        !/^[A-Za-z0-9]/.test(local)) {
      pushUnique(plan.warnings, "Role \"" + full +
        "\" does not fit an application role name and was skipped.");
      return "";
    }
    if (!plan.migrated[spec.application]) {
      pushUnique(plan.warnings, "Role \"" + local + "\" belongs to \"" +
        spec.application + "\", which is not being migrated, and was " +
        "skipped.");
      return "";
    }
  }
  if (plan.roleKeys[full]) {
    return full;
  }
  plan.roleKeys[full] = true;
  const body = { role: local };
  const description = safeText(spec.description);
  if (description) {
    body.description = description;
  }
  if (spec.application) {
    body.application = spec.application;
  }
  addStep(plan, {
    id: "role:" + full,
    phase: spec.application ? "client-roles" : "realm-roles",
    summary: "Create role " + full,
    transport: "admin",
    method: "POST",
    path: "/admin-api/roles/create-role",
    operationId: "createRole",
    body: body
  });
  if (spec.composite && !isKeycloakBuiltinRole(spec.name)) {
    pushUnique(plan.warnings, "Role \"" + full +
      "\" is composite in Keycloak. iya-sts does not nest roles, so " +
      "holding it does not grant the roles it contained.");
  }
  return full;
}

function planMembership(plan, role, kind, member, phase) {
  if (!role || !member) {
    return;
  }
  const key = role + "\n" + kind + "\n" + member;
  if (plan.memberKeys[key]) {
    return;
  }
  plan.memberKeys[key] = true;
  addStep(plan, {
    id: "member:" + kind + ":" + member + ":" + role,
    phase: phase || "members",
    summary: "Grant " + role + " to " + kind + " " + member,
    transport: "admin",
    method: "POST",
    path: "/admin-api/roles/add-member",
    operationId: "addRoleMember",
    body: { role: role, kind: kind, member: member }
  });
}

function planPermissionGrant(plan, role, permission) {
  if (!role || !permission) {
    return;
  }
  const key = role + "\n" + permission;
  if (plan.grantKeys[key]) {
    return;
  }
  plan.grantKeys[key] = true;
  addStep(plan, {
    id: "authorize:" + role + ":" + permission,
    phase: "authz-bindings",
    summary: "Let " + role + " authorize " + permission,
    transport: "admin",
    method: "POST",
    path: "/admin-api/roles/add-permission",
    operationId: "addRolePermission",
    body: { role: role, permission: permission }
  });
}

function planOidc(plan, client, opts) {
  const id = String(client.clientId);
  const attrs = client.attributes || {};
  const warnings = plan.warnings;
  const scopes = clientScopes(client);
  const standard = !!client.standardFlowEnabled;
  const implicit = !!client.implicitFlowEnabled;
  const direct = !!client.directAccessGrantsEnabled;
  const service = !!client.serviceAccountsEnabled;
  const authz = !!client.authorizationServicesEnabled &&
    opts.includeAuthorization;
  const uma = !!client.authorizationServicesEnabled && opts.includeUma;
  const bearer = !!client.bearerOnly;
  // A bearer-only resource server that registers UMA resources needs a
  // protection token, and that token is client_credentials. `none` cannot
  // take one, so the secret is kept and the client is confidential. A
  // bearer-only client with no authorization services stays public.
  const bearerNeedsSecret = bearer && uma && !client.publicClient;
  const isPublic = !!client.publicClient || (bearer && !bearerNeedsSecret);
  const openid = scopes.indexOf("openid") >= 0;
  const grants = [];
  const responses = [];
  if (standard) {
    grants.push(GRANT_CODE);
    responses.push("code");
  }
  if (implicit && openid) {
    grants.push(GRANT_IMPLICIT);
    responses.push("id_token");
    responses.push("id_token token");
    if (standard) {
      responses.push("code id_token");
      responses.push("code id_token token");
    }
  } else if (implicit) {
    grants.push(GRANT_IMPLICIT);
    responses.push("token");
    if (standard) {
      responses.push("code token");
    }
  }
  if (direct) {
    grants.push(GRANT_PASSWORD);
  }
  if (service) {
    grants.push(GRANT_CLIENT);
  }
  if (scopes.indexOf("offline_access") >= 0 &&
      (standard || implicit) &&
      grants.indexOf(GRANT_REFRESH) < 0) {
    grants.push(GRANT_REFRESH);
  }
  if (standard && grants.indexOf(GRANT_REFRESH) < 0) {
    grants.push(GRANT_REFRESH);
  }
  if (truthy(attrs["oauth2.device.authorization.grant.enabled"])) {
    grants.push(GRANT_DEVICE);
  }
  if (truthy(attrs["oidc.ciba.grant.enabled"])) {
    grants.push(GRANT_CIBA);
  }
  if (uma) {
    if (grants.indexOf(GRANT_UMA) < 0) {
      grants.push(GRANT_UMA);
    }
    if (grants.indexOf(GRANT_CLIENT) < 0) {
      grants.push(GRANT_CLIENT);
      if (bearer) {
        pushUnique(warnings, id + " is bearer-only. client_credentials " +
          "was added so a protection token can be minted.");
      }
    }
    if (bearerNeedsSecret) {
      pushUnique(warnings, id + " is bearer-only and is recorded as a " +
        "confidential client so it can obtain a protection token.");
    }
  }
  if (!grants.length) {
    grants.push(GRANT_CODE);
    pushUnique(warnings, id + " had no grant Keycloak would issue. " +
      "authorization_code is recorded so the list is not empty, and " +
      "product mode refuses an authorize request that has no redirect.");
    if (responses.indexOf("code") < 0) {
      responses.push("code");
    }
  }
  if (!responses.length) {
    responses.push("none");
  }
  const fields = { oauthClientId: id };
  fields.oauthGrantType = unique(grants);
  fields.oauthResponseType = unique(responses);
  let methods = [];
  if (isPublic) {
    methods = ["none"];
    if (client.secret) {
      pushUnique(warnings, id + " is public and had a secret in the " +
        "export. The secret was not copied.");
    }
    plan.credentials[id] = "none";
  } else {
    const authenticator = String(client.clientAuthenticatorType ||
      "client-secret");
    if (authenticator === "client-jwt") {
      methods = ["private_key_jwt"];
      pushUnique(warnings, id + " authenticates with a private key. " +
        "Upload the key or the JWKS before it can take a token. " +
        "The export's key was not copied.");
      plan.credentials[id] = "none";
    } else if (authenticator === "client-secret-jwt") {
      methods = ["client_secret_jwt"];
    } else if (authenticator === "client-x509") {
      methods = ["tls_client_auth"];
      pushUnique(warnings, id + " authenticates with a certificate. " +
        "Add that certificate before it can take a token.");
      plan.credentials[id] = "none";
    } else {
      methods = ["client_secret_basic", "client_secret_post"];
    }
  }
  fields.oauthTokenEndpointAuthMethod = methods;
  if (!isPublic && methods.indexOf("none") < 0 &&
      methods.indexOf("tls_client_auth") < 0 &&
      methods.indexOf("private_key_jwt") < 0) {
    if (client.secret) {
      fields.oauthClientSecret = String(client.secret);
      plan.credentials[id] = "export";
    } else {
      plan.credentials[id] = "regenerate";
    }
  }
  const allowed = [];
  const unmapped = [];
  scopes.forEach(function (scope) {
    if (SIMPLE_SCOPES.indexOf(scope) >= 0) {
      allowed.push(scope);
      return;
    }
    if (UNMAPPED_SCOPES[scope]) {
      unmapped.push(scope);
      return;
    }
    const token = scopeToken(scope);
    if (token) {
      allowed.push(token);
    }
  });
  if (uma && allowed.indexOf("uma_protection") < 0) {
    allowed.push("uma_protection");
  }
  if (allowed.length) {
    fields.oauthAllowedScope = unique(allowed);
  } else {
    pushUnique(warnings, id + " named no scope that can be declared. " +
      "oauthAllowedScope was left unset, so product mode uses the " +
      "realm's undeclared-client scopes.");
  }
  if (unmapped.length) {
    pushUnique(warnings, id + ": " + unmapped.join(", ") +
      " are Keycloak client scopes with no scope of that name here.");
  }
  if (client.fullScopeAllowed === true) {
    pushUnique(warnings, id + " allows every realm client scope in " +
      "Keycloak. That allowance was not copied.");
  }
  if (client.consentRequired === true) {
    pushUnique(warnings, id + " requires consent. Global consent was " +
      "not set; each person consents.");
  } else if (allowed.length) {
    const simple = allowed.filter(function (scope) {
      return SIMPLE_SCOPES.indexOf(scope) >= 0;
    });
    if (simple.length) {
      fields.oauthGlobalConsent = simple;
    }
  }
  const pkce = String(attrs["pkce.code.challenge.method"] || "");
  if (pkce && pkce !== "S256") {
    pushUnique(warnings, id + " asks for PKCE " + pkce +
      ". Product mode requires S256 for the realm. There is no " +
      "per-application PKCE attribute.");
  }
  const redirects = [];
  (client.redirectUris || []).forEach(function (one) {
    const resolved = resolveHttp(one, client.rootUrl, warnings,
      id + " redirect");
    if (resolved && redirects.indexOf(resolved) < 0) {
      redirects.push(resolved);
    }
  });
  if (redirects.length) {
    fields.oauthRedirectUri = redirects;
  }
  const origins = [];
  let derive = false;
  (client.webOrigins || []).forEach(function (one) {
    const text = String(one || "").trim();
    if (!text) {
      return;
    }
    if (text === "*") {
      pushUnique(warnings, id + " allows every web origin. iya-sts " +
        "does not, so that origin was not copied.");
      return;
    }
    if (text === "+") {
      derive = true;
      return;
    }
    if (text.indexOf("*") >= 0) {
      pushUnique(warnings, id + " web origin " + text +
        " contains a wildcard and was not copied.");
      return;
    }
    const origin = originOf(text, warnings, id + " web origin " + text);
    if (origin && origins.indexOf(origin) < 0) {
      origins.push(origin);
    }
  });
  if (derive) {
    redirects.forEach(function (one) {
      const origin = originOf(one, warnings, id + " redirect origin");
      if (origin && origins.indexOf(origin) < 0) {
        origins.push(origin);
      }
    });
  }
  if (origins.length) {
    fields.appCorsOrigin = origins;
  }
  const logout = String(attrs["post.logout.redirect.uris"] || "")
    .split("##");
  const postLogout = [];
  logout.forEach(function (one) {
    const resolved = resolveHttp(one, client.rootUrl, warnings,
      id + " post-logout redirect");
    if (resolved && postLogout.indexOf(resolved) < 0) {
      postLogout.push(resolved);
    }
  });
  if (postLogout.length) {
    fields.oauthPostLogoutRedirectUri = postLogout;
  }
  const front = resolveHttp(attrs["frontchannel.logout.url"],
    client.rootUrl, warnings, id + " front-channel logout");
  if (front) {
    fields.oauthFrontchannelLogoutUri = front;
  }
  const back = resolveHttp(attrs["backchannel.logout.url"],
    client.rootUrl, warnings, id + " back-channel logout");
  if (back) {
    fields.oauthBackchannelLogoutUri = back;
  }
  const frontSession = flag(
    attrs["frontchannel.logout.session.required"]);
  if (frontSession) {
    fields.oauthFrontchannelLogoutSessionRequired = frontSession;
  }
  const backSession = flag(
    attrs["backchannel.logout.session.required"]);
  if (backSession) {
    fields.oauthBackchannelLogoutSessionRequired = backSession;
  }
  const home = /^https?:\/\//i.test(String(client.baseUrl || ""))
    ? String(client.baseUrl) : "";
  const rootHome = home || (/^https?:\/\//i.test(String(client.rootUrl ||
    "")) ? String(client.rootUrl) : "");
  if (rootHome) {
    fields.appHomePageUrl = rootHome;
  }
  const protocols = ["oauth2"];
  if (!bearer && (standard || implicit || openid)) {
    protocols.push("oidc");
  }
  if (uma) {
    protocols.push("uma");
  }
  const base = (authz || uma) ? permissionBase(client, plan.keycloakRealm)
    : "";
  if (base) {
    fields.oauthPermissionBaseUri = base;
    fields.oauthAudience = base;
    plan.bases[id] = base;
  }
  const name = safeText(client.name) || safeText(client.description) || id;
  if (safeText(client.description) &&
      safeText(client.description) !== name) {
    pushUnique(warnings, id + " description was not copied. An " +
      "application has no description attribute. The name is \"" +
      name + "\".");
  }
  addStep(plan, {
    id: "app:" + id,
    phase: "applications",
    summary: "Create application " + id,
    transport: "admin",
    method: "POST",
    path: "/admin-api/applications/create",
    operationId: "createApplication",
    body: {
      identifier: id,
      name: name,
      protocols: protocols,
      fields: fields
    }
  });
  if (plan.credentials[id] === "regenerate") {
    addStep(plan, {
      id: "secret:" + id,
      phase: "applications",
      summary: "Generate a client secret for " + id,
      transport: "admin",
      method: "POST",
      path: "/admin-api/applications/regenerate-secret",
      operationId: "regenerateApplicationClientSecret",
      body: { application: id },
      rememberSecret: id
    });
  }
  return { id: id, base: base, authz: authz, uma: uma };
}

function planSaml(plan, client) {
  const id = String(client.clientId);
  const attrs = client.attributes || {};
  const warnings = plan.warnings;
  const fields = {};
  fields.samlEntityId = id;
  const acs = [];
  ["saml_assertion_consumer_url_post",
    "saml_assertion_consumer_url_redirect"].forEach(function (key) {
    const resolved = resolveHttp(attrs[key], client.rootUrl, warnings,
      id + " assertion consumer");
    if (resolved && acs.indexOf(resolved) < 0) {
      acs.push(resolved);
    }
  });
  if (acs.length) {
    fields.samlAssertionConsumerService = acs;
  } else {
    pushUnique(warnings, id + " is SAML and named no assertion " +
      "consumer URL.");
  }
  const sls = [];
  ["saml_single_logout_service_url_post",
    "saml_single_logout_service_url_redirect"].forEach(function (key) {
    const resolved = resolveHttp(attrs[key], client.rootUrl, warnings,
      id + " single logout");
    if (resolved && sls.indexOf(resolved) < 0) {
      sls.push(resolved);
    }
  });
  if (sls.length) {
    fields.samlSingleLogoutService = sls;
  }
  const format = nameIdFormat(attrs.saml_name_id_format);
  if (format) {
    fields.saml2NameIdFormat = format;
  } else if (attrs.saml_name_id_format) {
    pushUnique(warnings, id + " NameID format \"" +
      attrs.saml_name_id_format + "\" was not recognized and was " +
      "not copied.");
  }
  const signAssertion = flag(attrs["saml.assertion.signature"]);
  if (signAssertion) {
    fields.saml2SignAssertion = signAssertion;
  }
  const signResponse = flag(attrs["saml.server.signature"]);
  if (signResponse) {
    fields.saml2SignResponse = signResponse;
  }
  const encrypt = flag(attrs["saml.encrypt"]);
  if (encrypt) {
    fields.saml2EncryptAssertion = encrypt;
  }
  const name = safeText(client.name) || safeText(client.description) || id;
  addStep(plan, {
    id: "app:" + id,
    phase: "applications",
    summary: "Create SAML application " + id,
    transport: "admin",
    method: "POST",
    path: "/admin-api/applications/create",
    operationId: "createApplication",
    body: {
      identifier: id,
      name: name,
      protocols: ["saml2"],
      fields: fields
    }
  });
  plan.credentials[id] = "none";
}

function policyScopes(policy, settings, warnings, where) {
  const resources = {};
  (settings.resources || []).forEach(function (resource) {
    if (!resource) {
      return;
    }
    resources[resource._id || resource.id || resource.name] = resource;
    resources[resource.name] = resource;
  });
  const scopeNames = {};
  (settings.scopes || []).forEach(function (scope) {
    if (scope && scope.id) {
      scopeNames[scope.id] = scope.name;
    }
  });
  const cfg = policy.config || {};
  const granted = [];
  if (policy.type === "resource") {
    asArray(cfg.resources, warnings, where).forEach(function (rid) {
      const resource = resources[rid];
      if (!resource) {
        pushUnique(warnings, where + " names a resource that is not " +
          "in the export.");
        return;
      }
      (resource.scopes || []).forEach(function (scope) {
        granted.push(scope && scope.name ? scope.name : scope);
      });
    });
  }
  if (policy.type === "scope" || policy.type === "resource") {
    asArray(cfg.scopes, warnings, where).forEach(function (one) {
      if (one && typeof one === "object") {
        granted.push(one.name || scopeNames[one.id] || "");
        return;
      }
      granted.push(scopeNames[one] || one);
    });
  }
  return unique(granted.map(function (one) {
    return String(one || "");
  }));
}

function appliedPolicies(policy, byId, byName, warnings, depth) {
  if (!policy || depth > 1) {
    return [];
  }
  const ids = asArray((policy.config || {}).applyPolicies, warnings,
    policy.name || "a permission");
  const out = [];
  ids.forEach(function (pid) {
    const found = byId[pid] || byName[pid];
    if (!found) {
      pushUnique(warnings, "Permission \"" + (policy.name || pid) +
        "\" applies a policy that is not in the export.");
      return;
    }
    if (found.type === "aggregate") {
      appliedPolicies(found, byId, byName, warnings, depth + 1)
        .forEach(function (one) {
          out.push(one);
        });
      return;
    }
    out.push(found);
  });
  return out;
}

function planAuthorization(plan, client, source, opts) {
  const settings = client.authorizationSettings || {};
  const warnings = plan.warnings;
  const id = String(client.clientId);
  const base = plan.bases[id] || "";
  if (opts.includeAuthorization) {
    pushUnique(warnings, "Keycloak resources are folded into the " +
      "application's permissions. A scope granted on one resource is " +
      "granted for the application.");
    pushUnique(warnings, "Keycloak decision strategies are not copied. " +
      "A permission is either on the role or it is not.");
  }
  const scopeList = [];
  (settings.scopes || []).forEach(function (scope) {
    if (scope && scope.name) {
      scopeList.push(scope.name);
    }
  });
  (settings.resources || []).forEach(function (resource) {
    (resource && resource.scopes || []).forEach(function (scope) {
      if (scope && scope.name) {
        scopeList.push(scope.name);
      }
    });
    if (resource && resource.ownerManagedAccess && opts.includeUma) {
      pushUnique(warnings, id + " resource \"" + (resource.name || "") +
        "\" is owner-managed in Keycloak. It is registered under the " +
        "application, which is not the same as a person's ownership.");
    }
    if (opts.includeUma && resource) {
      const names = [];
      (resource.scopes || []).forEach(function (scope) {
        const token = scopeToken(scope && scope.name);
        if (token) {
          names.push(token);
        }
      });
      if (names.length) {
        const body = {
          name: safeText(resource.name) || names[0],
          resource_scopes: unique(names)
        };
        const type = safeText(resource.type);
        const description = safeText(resource.description ||
          (resource.displayName));
        if (type) {
          body.type = type;
        }
        if (description) {
          body.description = description;
        }
        if (resource.uris && resource.uris.length) {
          pushUnique(warnings, id + " resource \"" + body.name +
            "\" had URIs. The protection API does not store them.");
        }
        plan.umaRegistrations.push({
          clientId: id,
          body: body
        });
      }
    }
  });
  if (opts.includeAuthorization && base) {
    unique(scopeList).forEach(function (scope) {
      const token = scopeToken(scope);
      if (!token) {
        pushUnique(warnings, id + " scope \"" + scope +
          "\" is not an OAuth scope token and was not defined.");
        return;
      }
      if (token !== String(scope).trim()) {
        pushUnique(warnings, id + " scope \"" + scope +
          "\" was defined as \"" + token + "\".");
      }
      const key = id + "\n" + token;
      if (plan.defined[key]) {
        return;
      }
      plan.defined[key] = true;
      addStep(plan, {
        id: "permission:" + id + ":" + token,
        phase: "permissions",
        summary: "Define " + token + " on " + id,
        transport: "admin",
        method: "POST",
        path: "/admin-api/permissions/define-permission",
        operationId: "definePermission",
        body: { resource: id, name: token }
      });
    });
  }
  if (opts.includeUma) {
    if (!plan.umaSwitch) {
      plan.umaSwitch = true;
      addStep(plan, {
        id: "uma-enabled",
        phase: "uma-switch",
        summary: "Turn uma.enabled on",
        transport: "admin",
        method: "POST",
        path: "/admin-api/config/set-many",
        operationId: "setSettings",
        body: { action: "set-many", "uma.enabled": "true" }
      });
    }
    addStep(plan, {
      id: "uma-server:" + id,
      phase: "uma-switch",
      summary: "Make " + id + " a UMA resource server",
      transport: "admin",
      method: "POST",
      path: "/admin-api/uma/enable-resource-server",
      operationId: "enableUmaResourceServer",
      body: { application: id }
    });
    addStep(plan, {
      id: "uma-owns:" + id,
      phase: "uma-switch",
      summary: "Let " + id + " own the resources it registers",
      transport: "admin",
      method: "POST",
      path: "/admin-api/uma/set-owns-resources",
      operationId: "setUmaOwnsResources",
      body: { application: id, value: "TRUE" }
    });
  }
  if (!opts.includeAuthorization) {
    return;
  }
  const policies = settings.policies || [];
  const byId = indexBy(policies, "id");
  const byName = indexBy(policies, "name");
  policies.forEach(function (policy) {
    if (!policy || (policy.type !== "scope" && policy.type !== "resource")) {
      return;
    }
    const scopes = policyScopes(policy, settings, warnings,
      policy.name || id);
    const tokens = [];
    scopes.forEach(function (scope) {
      const token = scopeToken(scope);
      if (token) {
        tokens.push(base + token);
      }
    });
    if (!tokens.length) {
      return;
    }
    appliedPolicies(policy, byId, byName, warnings, 0)
      .forEach(function (sourcePolicy) {
        grantFromPolicy(plan, source, sourcePolicy, tokens, warnings);
      });
  });
}

function grantFromPolicy(plan, source, policy, permissions, warnings) {
  const type = policy.type;
  if (type === "js" || type === "regex" || type === "time") {
    pushUnique(warnings, "Policy \"" + (policy.name || type) +
      "\" (" + type + ") cannot be translated and was skipped.");
    return;
  }
  if (type === "role") {
    asArray((policy.config || {}).roles, warnings, policy.name || "role")
      .forEach(function (entry) {
        const rid = entry && entry.id ? entry.id : entry;
        const found = source.rolesById[rid];
        if (!found) {
          pushUnique(warnings, "Role policy \"" + (policy.name || "") +
            "\" names a role that is not in the export.");
          return;
        }
        const full = planRole(plan, {
          name: found.name,
          application: found.clientId || "",
          description: found.description
        });
        permissions.forEach(function (permission) {
          planPermissionGrant(plan, full, permission);
        });
      });
    return;
  }
  if (type !== "group" && type !== "user" && type !== "client") {
    pushUnique(warnings, "Policy \"" + (policy.name || type) +
      "\" of type " + type + " was not translated.");
    return;
  }
  const local = roleToken("kc-" + (policy.name || type), true);
  const full = planRole(plan, {
    name: local,
    description: "Keycloak " + type + " policy " + (policy.name || "")
  });
  if (!full) {
    return;
  }
  permissions.forEach(function (permission) {
    planPermissionGrant(plan, full, permission);
  });
  if (type === "group") {
    asArray((policy.config || {}).groups, warnings, policy.name || "group")
      .forEach(function (entry) {
        const gid = entry && entry.id ? entry.id : entry;
        const path = source.groupPathById[gid];
        const group = source.groupByPath[path];
        if (!group) {
          pushUnique(warnings, "Group policy \"" + (policy.name || "") +
            "\" names a group that is not in the export.");
          return;
        }
        planMembership(plan, full, "group", group.displayName, "members");
        if (entry && entry.extendChildren) {
          pushUnique(warnings, "Policy \"" + (policy.name || "") +
            "\" extends to child groups. Those people are members of " +
            "each ancestor group instead.");
        }
      });
    return;
  }
  if (type === "user") {
    asArray((policy.config || {}).users, warnings, policy.name || "user")
      .forEach(function (uid) {
        const user = source.usersById[uid];
        if (!user) {
          pushUnique(warnings, "User policy \"" + (policy.name || "") +
            "\" names a person who is not in the export.");
          return;
        }
        const username = String(user.username || "");
        if (username.indexOf("service-account-") === 0) {
          planMembership(plan, full, "application",
            username.slice("service-account-".length), "authz-bindings");
          return;
        }
        planMembership(plan, full, "user", directoryName(username),
          "members");
      });
    return;
  }
  asArray((policy.config || {}).clients, warnings, policy.name || "client")
    .forEach(function (cid) {
      const clientId = source.clientIdByUuid[cid] || "";
      if (!clientId || !plan.migrated[clientId]) {
        pushUnique(warnings, "Client policy \"" + (policy.name || "") +
          "\" names an application that is not being migrated.");
        return;
      }
      planMembership(plan, full, "application", clientId,
        "authz-bindings");
    });
}

function planUsersAndGroups(plan, source, opts) {
  const warnings = plan.warnings;
  source.groups.forEach(function (group) {
    (group.realmRoles || []).forEach(function (roleName) {
      const full = plan.catalogue[roleName] || "";
      if (full && opts.includeGroups) {
        planMembership(plan, full, "group", group.displayName, "members");
      }
    });
    const clientRoles = group.clientRoles || {};
    Object.keys(clientRoles).forEach(function (clientId) {
      (clientRoles[clientId] || []).forEach(function (roleName) {
        const full = plan.catalogue[clientId + "\n" + roleName] || "";
        if (full && opts.includeGroups) {
          planMembership(plan, full, "group", group.displayName,
            "members");
        }
      });
    });
  });
  source.users.forEach(function (user) {
    const username = String(user.username || "").trim();
    if (!username) {
      return;
    }
    if (username.toLowerCase() === "invalid") {
      pushUnique(warnings, "The username \"invalid\" is refused and " +
        "was skipped.");
      return;
    }
    const service = username.indexOf("service-account-") === 0;
    const clientOfService = service
      ? username.slice("service-account-".length) : "";
    const memberName = directoryName(username);
    if (!service && memberName !== username) {
      pushUnique(warnings, "Username \"" + username +
        "\" was renamed to \"" + memberName + "\".");
    }
    const realmRoles = []
      .concat(user.realmRoles || [])
      .concat(source.defaultRoles);
    if (!service && opts.includeUsers) {
      const given = safeText(user.firstName) || memberName;
      const family = safeText(user.lastName) || memberName;
      const email = safeText(user.email);
      if (!email) {
        pushUnique(warnings, memberName + " has no email. Product " +
          "mode's attribute policy requires mail.");
      }
      const groups = [];
      (user.groups || []).forEach(function (path) {
        if (!opts.includeGroups) {
          return;
        }
        ancestorPaths(path).forEach(function (one) {
          const group = source.groupByPath[one];
          if (group && groups.indexOf(group.displayName) < 0) {
            groups.push(group.displayName);
          }
        });
        if (!source.groupByPath[path]) {
          pushUnique(warnings, memberName + " is in " + path +
            ", and that group is not in the export.");
        }
      });
      plan.users.push({
        userName: memberName,
        givenName: given,
        familyName: family,
        displayName: (safeText(user.firstName) ||
          safeText(user.lastName))
          ? [safeText(user.firstName), safeText(user.lastName)]
            .filter(Boolean).join(" ")
          : memberName,
        email: email,
        active: user.enabled !== false,
        groups: groups
      });
      groups.forEach(function (display) {
        const group = source.groupByDisplay[display];
        if (group && group.members.indexOf(memberName) < 0) {
          group.members.push(memberName);
        }
      });
    }
    realmRoles.forEach(function (roleName) {
      const full = plan.catalogue[roleName] || "";
      if (!full) {
        return;
      }
      if (service) {
        if (plan.migrated[clientOfService]) {
          planMembership(plan, full, "application", clientOfService,
            "authz-bindings");
        }
        return;
      }
      if (opts.includeUsers) {
        planMembership(plan, full, "user", memberName, "members");
      }
    });
    const clientRoles = user.clientRoles || {};
    Object.keys(clientRoles).forEach(function (clientId) {
      (clientRoles[clientId] || []).forEach(function (roleName) {
        const full = plan.catalogue[clientId + "\n" + roleName] || "";
        if (!full) {
          return;
        }
        if (service) {
          if (plan.migrated[clientOfService]) {
            planMembership(plan, full, "application", clientOfService,
              "authz-bindings");
          }
          return;
        }
        if (opts.includeUsers) {
          planMembership(plan, full, "user", memberName, "members");
        }
      });
    });
  });
  if (opts.includeGroups) {
    source.groups.forEach(function (group) {
      const children = [];
      (group.childPaths || []).forEach(function (path) {
        const child = source.groupByPath[path];
        if (child) {
          children.push(child.displayName);
        }
      });
      plan.groups.push({
        displayName: group.displayName,
        path: group.path,
        members: group.members,
        childGroups: children
      });
    });
  }
}

function catalogueRoles(plan, source) {
  (source.roles.realm || []).forEach(function (role) {
    if (!role || !role.name) {
      return;
    }
    if (isKeycloakBuiltinRole(role.name)) {
      const contained = role.composites && role.composites.realm;
      if (String(role.name).indexOf("default-roles-") === 0 &&
          Array.isArray(contained)) {
        contained.forEach(function (name) {
          if (!isKeycloakBuiltinRole(name) &&
              source.defaultRoles.indexOf(name) < 0) {
            source.defaultRoles.push(name);
          }
        });
      }
      pushUnique(plan.warnings, "Keycloak role \"" + role.name +
        "\" was not created.");
      return;
    }
    const full = planRole(plan, {
      name: role.name,
      description: role.description,
      composite: !!role.composite
    });
    if (full) {
      plan.catalogue[role.name] = full;
    }
  });
  const clientRoles = source.roles.client || {};
  Object.keys(clientRoles).forEach(function (clientId) {
    (clientRoles[clientId] || []).forEach(function (role) {
      if (!role || !role.name || isKeycloakBuiltinRole(role.name)) {
        return;
      }
      const full = planRole(plan, {
        name: role.name,
        application: clientId,
        description: role.description,
        composite: !!role.composite
      });
      if (full) {
        plan.catalogue[clientId + "\n" + role.name] = full;
      }
    });
  });
  source.defaultRoles.forEach(function (name) {
    if (!plan.catalogue[name]) {
      const full = planRole(plan, { name: name });
      if (full) {
        plan.catalogue[name] = full;
      }
    }
  });
}

function planFromExport(doc, options) {
  const opts = options || {};
  const includeUsers = opts.includeUsers !== false;
  const includeGroups = opts.includeGroups !== false;
  const includeUma = opts.includeUma !== false;
  const includeAuthorization = opts.includeAuthorization !== false;
  const found = recognize(doc);
  if (opts.usersDoc) {
    absorb(opts.usersDoc, found, "users");
  }
  if (opts.groupsDoc) {
    absorb(opts.groupsDoc, found, "groups");
  }
  const plan = {
    version: 1,
    keycloakRealm: found.realmName,
    warnings: [],
    steps: [],
    users: [],
    groups: [],
    umaRegistrations: [],
    credentials: {},
    counts: {}
  };
  plan.warnings.push(LEFT_BEHIND);
  plan.roleKeys = {};
  plan.memberKeys = {};
  plan.grantKeys = {};
  plan.defined = {};
  plan.migrated = {};
  plan.bases = {};
  plan.catalogue = {};
  plan.umaSwitch = false;
  const rolesById = {};
  (found.roles.realm || []).forEach(function (role) {
    if (role && role.id) {
      rolesById[role.id] = {
        name: role.name,
        clientId: "",
        description: role.description
      };
    }
  });
  Object.keys(found.roles.client || {}).forEach(function (clientId) {
    (found.roles.client[clientId] || []).forEach(function (role) {
      if (role && role.id) {
        rolesById[role.id] = {
          name: role.name,
          clientId: clientId,
          description: role.description
        };
      }
    });
  });
  const groups = [];
  walkGroups(found.groups, groups);
  const extraPaths = {};
  if (includeGroups) {
    (found.users || []).forEach(function (user) {
      (user && user.groups || []).forEach(function (path) {
        ancestorPaths(path).forEach(function (one) {
          extraPaths[one] = true;
        });
      });
    });
  }
  const knownPaths = {};
  groups.forEach(function (group) {
    knownPaths[group.path] = true;
  });
  Object.keys(extraPaths).forEach(function (path) {
    if (knownPaths[path]) {
      return;
    }
    const leaf = path.split("/").filter(Boolean).pop() || path;
    groups.push({
      sourceId: "",
      name: leaf,
      path: path,
      childPaths: [],
      realmRoles: [],
      clientRoles: {},
      synthesized: true
    });
    pushUnique(plan.warnings, "Group " + path +
      " was named by a person and was not in the group tree. A group " +
      "was added for it.");
  });
  groups.forEach(function (group) {
    group.members = [];
  });
  displayNamesFor(groups, plan.warnings);
  const groupByPath = {};
  const groupByDisplay = {};
  const groupPathById = {};
  groups.forEach(function (group) {
    groupByPath[group.path] = group;
    groupByDisplay[group.displayName] = group;
    if (group.sourceId) {
      groupPathById[group.sourceId] = group.path;
    }
  });
  (found.clients || []).forEach(function (client) {
    if (!client || !client.clientId) {
      pushUnique(plan.warnings, "A client with no clientId was skipped.");
      return;
    }
    const id = String(client.clientId);
    if (BUILT_IN_CLIENTS[id]) {
      return;
    }
    if (client.enabled === false && opts.skipDisabled) {
      pushUnique(plan.warnings, "Skipped disabled client " + id + ".");
      return;
    }
    if (client.enabled === false) {
      pushUnique(plan.warnings, id + " is disabled in Keycloak. " +
        "iya-sts has no disabled flag, so the application is created " +
        "enabled.");
    }
    let protocol = String(client.protocol || "");
    if (!protocol) {
      protocol = "openid-connect";
      pushUnique(plan.warnings, id + " named no protocol. It was read " +
        "as openid-connect.");
    }
    const mappers = client.protocolMappers || [];
    if (mappers.length) {
      pushUnique(plan.warnings, id + ": " + mappers.length +
        " protocol mapper(s) were not copied.");
    }
    if (protocol === "saml") {
      planSaml(plan, client);
      plan.migrated[id] = true;
      return;
    }
    if (protocol !== "openid-connect") {
      pushUnique(plan.warnings, "Skipped " + id + ": protocol " +
        protocol + " is not openid-connect or saml.");
      return;
    }
    planOidc(plan, client, {
      includeAuthorization: includeAuthorization,
      includeUma: includeUma
    });
    plan.migrated[id] = true;
  });
  const source = {
    roles: found.roles,
    rolesById: rolesById,
    users: found.users || [],
    usersById: indexBy(found.users || [], "id"),
    groups: groups,
    groupByPath: groupByPath,
    groupByDisplay: groupByDisplay,
    groupPathById: groupPathById,
    clientIdByUuid: {},
    defaultRoles: []
  };
  (found.clients || []).forEach(function (client) {
    if (client && client.id && client.clientId) {
      source.clientIdByUuid[client.id] = String(client.clientId);
    }
  });
  catalogueRoles(plan, source);
  function rememberRole(name, application) {
    if (!name || isKeycloakBuiltinRole(name)) {
      return;
    }
    const key = application ? application + "\n" + name : name;
    if (plan.catalogue[key]) {
      return;
    }
    const full = planRole(plan, {
      name: name,
      application: application || ""
    });
    if (full) {
      plan.catalogue[key] = full;
    }
  }
  (found.users || []).forEach(function (user) {
    (user && user.realmRoles || []).forEach(function (name) {
      rememberRole(name, "");
    });
    Object.keys((user && user.clientRoles) || {}).forEach(function (cid) {
      (user.clientRoles[cid] || []).forEach(function (name) {
        rememberRole(name, cid);
      });
    });
  });
  groups.forEach(function (group) {
    (group.realmRoles || []).forEach(function (name) {
      rememberRole(name, "");
    });
    Object.keys(group.clientRoles || {}).forEach(function (cid) {
      (group.clientRoles[cid] || []).forEach(function (name) {
        rememberRole(name, cid);
      });
    });
  });
  (found.clients || []).forEach(function (client) {
    if (!client || !client.clientId || !plan.migrated[client.clientId]) {
      return;
    }
    if (!client.authorizationServicesEnabled) {
      return;
    }
    if (!includeAuthorization && !includeUma) {
      return;
    }
    planAuthorization(plan, client, source, {
      includeAuthorization: includeAuthorization,
      includeUma: includeUma
    });
  });
  planUsersAndGroups(plan, source, {
    includeUsers: includeUsers,
    includeGroups: includeGroups
  });
  let secrets = 0;
  Object.keys(plan.credentials).forEach(function (clientId) {
    if (plan.credentials[clientId] === "export") {
      secrets = secrets + 1;
    }
  });
  if (secrets) {
    plan.warnings.unshift("This plan contains " + secrets +
      " client secret(s) copied from the export. Protect the file.");
  }
  if (plan.umaRegistrations.length) {
    pushUnique(plan.warnings, "Applying this plan twice registers UMA " +
      "resources again. Delete the earlier ones before a second apply.");
  }
  plan.counts = {
    applications: Object.keys(plan.migrated).length,
    roles: Object.keys(plan.roleKeys).length,
    users: plan.users.length,
    groups: plan.groups.length,
    umaResources: plan.umaRegistrations.length,
    steps: plan.steps.length
  };
  delete plan.roleKeys;
  delete plan.memberKeys;
  delete plan.grantKeys;
  delete plan.defined;
  delete plan.migrated;
  delete plan.bases;
  delete plan.catalogue;
  delete plan.umaSwitch;
  return plan;
}

function classifyOutcome(status, body) {
  const parts = [];
  const value = body || {};
  if (typeof body === "string") {
    parts.push(body);
  } else {
    ["error", "error_description", "message", "why", "detail", "scimType"]
      .forEach(function (key) {
        if (value[key]) {
          parts.push(String(value[key]));
        }
      });
    if (Array.isArray(value.errors)) {
      parts.push(value.errors.join(" "));
    }
  }
  const text = parts.join(" ").toLowerCase();
  if (status === HttpStatus.ACCEPTED || value.pending === true) {
    return "pending";
  }
  if (value.error === "transaction_required") {
    return "transaction";
  }
  let already = false;
  ALREADY.forEach(function (one) {
    if (text.indexOf(one) >= 0) {
      already = true;
    }
  });
  if (already && (status === HttpStatus.BAD_REQUEST ||
      status === HttpStatus.CONFLICT ||
      value.ok === false)) {
    return "skip";
  }
  if (status >= HttpStatus.OK &&
      status < HttpStatus.MULTIPLE_CHOICES && value.ok !== false) {
    return "ok";
  }
  return "fail";
}

function loopback(hostname) {
  const host = String(hostname || "").toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function httpProblem(base, allowHttp) {
  let parsed;
  try {
    parsed = new URL(base);
  } catch (err) {
    return "The base URL is not a URL (" +
      String((err && err.message) || err) + ").";
  }
  if (parsed.protocol === "https:") {
    return "";
  }
  if (parsed.protocol === "http:" && loopback(parsed.hostname)) {
    return "";
  }
  if (parsed.protocol === "http:" && allowHttp) {
    return "";
  }
  return "Refusing plain http:// to " + parsed.hostname +
    ". http:// is accepted for a loopback address. Pass --allow-http " +
    "to use plain HTTP to any other host.";
}

function realmPrefix(realm) {
  const id = String(realm || "").trim();
  if (!id) {
    return "";
  }
  return "/realm/" + encodeURIComponent(id);
}

function scimQuote(value) {
  return "\"" + String(value).replace(/\\/g, "\\\\").replace(/"/g, "\\\"") +
    "\"";
}

function resourceId(body, location) {
  if (body && body.id) {
    return String(body.id);
  }
  if (body && body.response && body.response.id) {
    return String(body.response.id);
  }
  const loc = String(location || (body && body.meta && body.meta.location) ||
    "");
  const parts = loc.split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : "";
}

function outcomeText(body) {
  if (!body) {
    return "";
  }
  if (typeof body === "string") {
    return body.slice(0, 300);
  }
  if (Array.isArray(body.errors) && body.errors.length) {
    return String(body.errors[0]).slice(0, 300);
  }
  return String(body.error_description || body.message || body.detail ||
    body.error || "").slice(0, 300);
}

function userResource(user) {
  const body = {
    schemas: [USER_SCHEMA],
    userName: user.userName,
    name: {
      givenName: user.givenName,
      familyName: user.familyName
    },
    displayName: user.displayName,
    active: user.active !== false
  };
  if (user.email) {
    body.emails = [{ value: user.email, type: "work" }];
  }
  return body;
}

function groupOrder(groups) {
  const byName = {};
  groups.forEach(function (group) {
    byName[group.displayName] = group;
  });
  const ordered = [];
  const seen = {};
  function visit(group, stack) {
    if (!group || seen[group.displayName]) {
      return;
    }
    if (stack[group.displayName]) {
      return;
    }
    stack[group.displayName] = true;
    (group.childGroups || []).forEach(function (child) {
      visit(byName[child], stack);
    });
    seen[group.displayName] = true;
    ordered.push(group);
  }
  groups.forEach(function (group) {
    visit(group, {});
  });
  return ordered;
}

function chunks(list, size) {
  const out = [];
  for (let i = 0; i < list.length; i += size) {
    out.push(list.slice(i, i + size));
  }
  return out;
}

function printStep(kind, summary) {
  const label = (kind + "   ").slice(0, 4);
  console.log(label + "  " + summary);
}

async function requestJson(opts) {
  const headers = { accept: "application/json" };
  if (opts.token) {
    headers.authorization = "Bearer " + opts.token;
  }
  if (opts.basic) {
    headers.authorization = "Basic " + opts.basic;
  }
  if (opts.body !== undefined) {
    headers["content-type"] = opts.contentType || "application/json";
  }
  if (opts.transaction) {
    headers["iya-transaction-id"] = opts.transaction;
  }
  const response = await fetch(opts.url, {
    method: opts.method || "POST",
    headers: headers,
    body: opts.body === undefined ? undefined
      : (opts.contentType === "application/x-www-form-urlencoded"
        ? opts.body : JSON.stringify(opts.body)),
    signal: AbortSignal.timeout(opts.timeoutMs || 60000)
  });
  const text = await response.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch (err) {
      json = { error: "not-json", message: text.slice(0, 300),
        parseError: String((err && err.message) || err) };
    }
  }
  return { status: response.status, json: json, text: text };
}

async function mintToken(env, scope, resource) {
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    scope: scope,
    resource: resource
  });
  const basic = Buffer.from(env.clientId + ":" + env.secret).toString("base64");
  const response = await requestJson({
    url: env.origin + "/oauth2/token",
    contentType: "application/x-www-form-urlencoded",
    body: body,
    basic: basic
  });
  if (response.status < HttpStatus.OK ||
      response.status >= HttpStatus.MULTIPLE_CHOICES ||
      !response.json || !response.json.access_token) {
    throw new Error("Token request for " + scope + " answered " +
      response.status + " " + outcomeText(response.json));
  }
  return response.json.access_token;
}

async function mintTransaction(env, token, operationId) {
  const response = await requestJson({
    url: env.origin + "/admin-api/transactions",
    token: token,
    body: { operation: operationId, type: "api" }
  });
  if (response.json && response.json.transactionId) {
    return response.json.transactionId;
  }
  return "";
}

async function adminCall(env, token, step, secrets) {
  let transaction = "";
  if (MARKED[step.operationId]) {
    transaction = await mintTransaction(env, token, step.operationId);
  }
  let response = await requestJson({
    url: env.origin + step.path,
    method: step.method,
    token: token,
    body: step.body,
    transaction: transaction
  });
  let kind = classifyOutcome(response.status, response.json);
  if (kind === "transaction" && !transaction) {
    transaction = await mintTransaction(env, token, step.operationId);
    if (transaction) {
      response = await requestJson({
        url: env.origin + step.path,
        method: step.method,
        token: token,
        body: step.body,
        transaction: transaction
      });
      kind = classifyOutcome(response.status, response.json);
    }
  }
  if ((kind === "ok" || kind === "skip") && step.body &&
      step.body.fields && step.body.fields.oauthClientSecret) {
    secrets[step.body.identifier] =
      String(step.body.fields.oauthClientSecret);
  }
  if (kind === "ok" && step.rememberSecret && response.json &&
      response.json.clientSecret) {
    secrets[step.rememberSecret] = String(response.json.clientSecret);
    console.log("secret  " + step.rememberSecret + "  " +
      response.json.clientSecret);
  }
  return { kind: kind, detail: outcomeText(response.json),
    status: response.status };
}

async function lookupScim(env, token, kind, name) {
  const filter = (kind === "Users" ? "userName eq " : "displayName eq ") +
    scimQuote(name);
  const response = await requestJson({
    url: env.origin + "/scim/v2/" + kind + "?filter=" +
      encodeURIComponent(filter),
    method: "GET",
    token: token
  });
  const resources = response.json && response.json.Resources;
  if (response.status >= HttpStatus.OK &&
      response.status < HttpStatus.MULTIPLE_CHOICES &&
      Array.isArray(resources) && resources[0]) {
    return resources[0];
  }
  return null;
}

async function applyUsers(env, token, users, keepGoing, failures) {
  const ids = {};
  const blocks = chunks(users, 100);
  for (let b = 0; b < blocks.length; b++) {
    const block = blocks[b];
    const operations = block.map(function (user, index) {
      return {
        method: "POST",
        path: "/Users",
        bulkId: "u" + index,
        data: userResource(user)
      };
    });
    const response = await requestJson({
      url: env.origin + "/scim/v2/Bulk",
      token: token,
      body: {
        schemas: [BULK_SCHEMA],
        Operations: operations
      }
    });
    const answered = response.json && response.json.Operations;
    if (!Array.isArray(answered)) {
      const detail = "SCIM bulk answered " + response.status + " " +
        outcomeText(response.json);
      block.forEach(function (user) {
        printStep("fail", "Create user " + user.userName);
        failures.push(user.userName + ": " + detail);
      });
      if (!keepGoing) {
        return ids;
      }
      continue;
    }
    for (let i = 0; i < block.length; i++) {
      const user = block[i];
      const op = answered.filter(function (one) {
        return one && one.bulkId === "u" + i;
      })[0] || answered[i] || {};
      const status = Number(op.status || response.status);
      const body = op.response || op;
      const kind = classifyOutcome(status, body);
      if (kind === "ok" || kind === "skip") {
        let id = resourceId(body, op.location);
        if (!id) {
          const existing = await lookupScim(env, token, "Users",
            user.userName);
          id = existing ? resourceId(existing) : "";
        }
        if (id) {
          ids[user.userName] = id;
        }
        printStep(kind === "skip" ? "skip" : "ok",
          "Create user " + user.userName);
      } else {
        printStep("fail", "Create user " + user.userName);
        failures.push(user.userName + ": " + outcomeText(body));
        if (!keepGoing) {
          return ids;
        }
      }
    }
  }
  return ids;
}

async function applyGroups(env, token, groups, userIds, keepGoing, failures) {
  const ids = {};
  const ordered = groupOrder(groups);
  for (let i = 0; i < ordered.length; i++) {
    const group = ordered[i];
    const members = [];
    (group.members || []).forEach(function (name) {
      if (userIds[name]) {
        members.push({ value: userIds[name] });
      }
    });
    (group.childGroups || []).forEach(function (name) {
      if (ids[name]) {
        members.push({ value: ids[name] });
      }
    });
    const response = await requestJson({
      url: env.origin + "/scim/v2/Groups",
      token: token,
      body: {
        schemas: [GROUP_SCHEMA],
        displayName: group.displayName,
        members: members
      }
    });
    const kind = classifyOutcome(response.status, response.json);
    if (kind === "ok") {
      ids[group.displayName] = resourceId(response.json);
      printStep("ok", "Create group " + group.displayName);
      continue;
    }
    if (kind !== "skip") {
      printStep("fail", "Create group " + group.displayName);
      failures.push(group.displayName + ": " + outcomeText(response.json));
      if (!keepGoing) {
        return ids;
      }
      continue;
    }
    const existing = await lookupScim(env, token, "Groups",
      group.displayName);
    const id = existing ? resourceId(existing) : "";
    ids[group.displayName] = id;
    printStep("skip", "Create group " + group.displayName);
    if (!id || !existing) {
      continue;
    }
    const have = {};
    (existing.members || []).forEach(function (member) {
      if (member && member.value) {
        have[member.value] = true;
      }
    });
    const missing = members.filter(function (member) {
      return !have[member.value];
    });
    if (!missing.length) {
      continue;
    }
    const patched = await requestJson({
      url: env.origin + "/scim/v2/Groups/" + encodeURIComponent(id),
      method: "PATCH",
      token: token,
      body: {
        schemas: [PATCH_SCHEMA],
        Operations: [{ op: "add", path: "members", value: missing }]
      }
    });
    if (patched.status === HttpStatus.FORBIDDEN) {
      console.error(group.displayName + " already exists and its " +
        "members were not updated. The SCIM client needs to hold " +
        "ADMIN_WRITE to change members of an existing group.");
      continue;
    }
    const patchedKind = classifyOutcome(patched.status, patched.json);
    if (patchedKind === "fail") {
      printStep("fail", "Update members of " + group.displayName);
      failures.push(group.displayName + ": " + outcomeText(patched.json));
      if (!keepGoing) {
        return ids;
      }
    }
  }
  return ids;
}

async function applyUma(env, plan, secrets, failures) {
  const warned = {};
  for (let i = 0; i < plan.umaRegistrations.length; i++) {
    const item = plan.umaRegistrations[i];
    const secret = secrets[item.clientId];
    if (!secret) {
      if (!warned[item.clientId]) {
        warned[item.clientId] = true;
        console.error(item.clientId + " has no client secret, so its " +
          "UMA resources were not registered. The resource server was " +
          "still enabled.");
      }
      printStep("skip", "Register UMA resource " +
        (item.body && item.body.name));
      continue;
    }
    const resource = env.base + env.prefix + "/uma";
    const body = new URLSearchParams({
      grant_type: "client_credentials",
      scope: "uma_protection",
      resource: resource
    });
    const basic = Buffer.from(item.clientId + ":" + secret)
      .toString("base64");
    const tokenResponse = await requestJson({
      url: env.origin + "/oauth2/token",
      contentType: "application/x-www-form-urlencoded",
      body: body,
      basic: basic
    });
    if (!tokenResponse.json || !tokenResponse.json.access_token) {
      printStep("fail", "Protection token for " + item.clientId);
      failures.push(item.clientId + " protection token: " +
        outcomeText(tokenResponse.json));
      continue;
    }
    const registered = await requestJson({
      url: env.origin + "/uma/rreg",
      token: tokenResponse.json.access_token,
      body: item.body
    });
    const kind = classifyOutcome(registered.status, registered.json);
    const name = item.body && item.body.name;
    if (kind === "fail") {
      printStep("fail", "Register UMA resource " + name);
      failures.push(name + ": " + outcomeText(registered.json));
    } else {
      printStep(kind === "skip" ? "skip" : "ok",
        "Register UMA resource " + name);
    }
  }
}

async function applyPlan(plan, options) {
  const opts = options || {};
  (plan.warnings || []).forEach(function (warning) {
    console.error("warning  " + warning);
  });
  const steps = (plan.steps || []).slice().sort(function (a, b) {
    return PHASES.indexOf(a.phase) - PHASES.indexOf(b.phase);
  });
  if (opts.dryRun) {
    steps.forEach(function (step) {
      printStep("plan", step.summary);
    });
    (plan.users || []).forEach(function (user) {
      printStep("plan", "Create user " + user.userName);
    });
    groupOrder(plan.groups || []).forEach(function (group) {
      printStep("plan", "Create group " + group.displayName);
    });
    (plan.umaRegistrations || []).forEach(function (item) {
      printStep("plan", "Register UMA resource " +
        (item.body && item.body.name));
    });
    return { ok: true, failed: 0 };
  }
  const problem = httpProblem(opts.base, opts.allowHttp);
  if (problem) {
    throw new Error(problem);
  }
  if (opts.caFile && process.env.NODE_EXTRA_CA_CERTS !== opts.caFile) {
    throw new Error("Set NODE_EXTRA_CA_CERTS=" + opts.caFile +
      " and run the command again. Node reads that variable when the " +
      "process starts.");
  }
  const prefix = realmPrefix(opts.stsRealm);
  const base = String(opts.base || "").replace(/\/+$/, "");
  const env = {
    base: base,
    prefix: prefix,
    origin: base + prefix,
    clientId: opts.clientId,
    secret: opts.secret
  };
  const needsScim = (plan.users && plan.users.length) ||
    (plan.groups && plan.groups.length);
  const admin = await mintToken(env, "admin:read admin:write",
    base + prefix + "/admin-api");
  let scim = "";
  if (needsScim) {
    scim = await mintToken(env, "scim:write", base + prefix + "/scim/v2");
  }
  const secrets = {};
  const failures = [];
  let usersDone = false;
  let groupsDone = false;
  let umaDone = false;
  let userIds = {};
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    if (!usersDone && PHASES.indexOf(step.phase) > PHASES.indexOf("users")) {
      userIds = await applyUsers(env, scim, plan.users || [],
        opts.keepGoing, failures);
      usersDone = true;
      if (failures.length && !opts.keepGoing) {
        break;
      }
    }
    if (!groupsDone &&
        PHASES.indexOf(step.phase) > PHASES.indexOf("groups")) {
      await applyGroups(env, scim, plan.groups || [], userIds,
        opts.keepGoing, failures);
      groupsDone = true;
      if (failures.length && !opts.keepGoing) {
        break;
      }
    }
    const result = await adminCall(env, admin, step, secrets);
    printStep(result.kind, step.summary);
    if (result.kind === "fail" || result.kind === "transaction") {
      failures.push(step.summary + ": " + (result.detail ||
        "transaction id required"));
      if (!opts.keepGoing) {
        break;
      }
    }
  }
  if (!usersDone && (plan.users || []).length &&
      (opts.keepGoing || !failures.length)) {
    userIds = await applyUsers(env, scim, plan.users || [],
      opts.keepGoing, failures);
    usersDone = true;
  }
  if (!groupsDone && (plan.groups || []).length &&
      (opts.keepGoing || !failures.length)) {
    await applyGroups(env, scim, plan.groups || [], userIds,
      opts.keepGoing, failures);
    groupsDone = true;
  }
  if (!umaDone && (opts.keepGoing || !failures.length)) {
    await applyUma(env, plan, secrets, failures);
    umaDone = true;
  }
  failures.forEach(function (failure) {
    console.error("failed  " + failure);
  });
  return { ok: failures.length === 0, failed: failures.length };
}

function readJson(file) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new Error("Could not read " + file + ": " +
      String((err && err.message) || err));
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(file + " is not JSON: " +
      String((err && err.message) || err));
  }
}

function camel(flag) {
  return flag.replace(/-([a-z])/g, function (_match, letter) {
    return letter.toUpperCase();
  });
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") {
      break;
    }
    if (arg.indexOf("--") !== 0) {
      out._.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const flag = (eq < 0 ? arg : arg.slice(0, eq)).slice(2);
    if (BOOL_FLAGS[flag]) {
      out[BOOL_FLAGS[flag]] = true;
      continue;
    }
    const value = eq < 0 ? argv[i + 1] : arg.slice(eq + 1);
    if (eq < 0) {
      i = i + 1;
    }
    if (value === undefined) {
      throw new Error("--" + flag + " needs a value.");
    }
    out[camel(flag)] = value;
  }
  return out;
}

function help() {
  console.log("Usage:");
  console.log("  keycloak_migrate.js plan --realm realm.json " +
    "[--users users.json] [--groups groups.json] [--out plan.json]");
  console.log("  keycloak_migrate.js apply --plan plan.json " +
    "[--base https://localhost:8081]");
  console.log("  keycloak_migrate.js apply --realm realm.json [the same]");
  console.log("");
  console.log("plan reads Keycloak JSON and writes a plan. It does not");
  console.log("connect. apply posts the plan. --dry-run prints it and");
  console.log("writes nothing.");
  console.log("");
  console.log("--skip-users  --skip-groups  --skip-uma");
  console.log("--skip-authorization  --skip-disabled  --keep-going");
  console.log("--sts-realm REALM   prefix /realm/REALM on every URL");
  console.log("--client-id ID      default sts-api-client, or CLIENT_ID");
  console.log("--client-secret-file FILE    or CLIENT_SECRET_FILE");
  console.log("--ca-file FILE      start Node with NODE_EXTRA_CA_CERTS");
  console.log("--base URL          or STS_URL or STS_BASE");
  console.log("--allow-http        plain HTTP to a host that is not");
  console.log("                    loopback. Loopback HTTP is accepted.");
  console.log("");
  console.log("The client needs admin:read and admin:write on");
  console.log("/admin-api, and scim:write on /scim/v2 when people or");
  console.log("groups are included. A second apply that fills in members");
  console.log("of a group that already exists also needs the client to");
  console.log("hold ADMIN_WRITE. Product mode redeems Iya-Transaction-ID");
  console.log("on regenerate-secret and add-member; the tool requests");
  console.log("one per call.");
}

function loadSecret(file) {
  try {
    return fs.readFileSync(file, "utf8").trim();
  } catch (err) {
    throw new Error("Could not read the client secret file " + file +
      ": " + String((err && err.message) || err));
  }
}

function optionsFrom(args) {
  return {
    includeUsers: !args.skipUsers,
    includeGroups: !args.skipGroups,
    includeUma: !args.skipUma,
    includeAuthorization: !args.skipAuthorization,
    skipDisabled: !!args.skipDisabled,
    usersDoc: args.users ? readJson(args.users) : null,
    groupsDoc: args.groups ? readJson(args.groups) : null
  };
}

async function cli(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    console.error(String((err && err.message) || err));
    return 2;
  }
  if (args.help || !args._.length) {
    help();
    return args.help ? 0 : 2;
  }
  const command = args._[0];
  if (command !== "plan" && command !== "apply") {
    console.error("Unknown command \"" + command + "\". Use plan or apply.");
    help();
    return 2;
  }
  try {
    let plan;
    if (command === "apply" && args.plan && !args.realm) {
      plan = readJson(args.plan);
    } else {
      if (!args.realm) {
        throw new Error("--realm is required.");
      }
      plan = planFromExport(readJson(args.realm), optionsFrom(args));
    }
    if (command === "plan") {
      const text = JSON.stringify(plan, null, 2) + "\n";
      if (args.out) {
        fs.writeFileSync(args.out, text);
        console.error("Wrote " + args.out + " (" + plan.counts.applications +
          " applications, " + plan.counts.users + " users, " +
          plan.counts.groups + " groups).");
      } else {
        process.stdout.write(text);
      }
      (plan.warnings || []).forEach(function (warning) {
        console.error("warning  " + warning);
      });
      return 0;
    }
    if (args.dryRun) {
      const result = await applyPlan(plan, { dryRun: true });
      return result.ok ? 0 : 1;
    }
    const base = args.base || process.env.STS_URL || process.env.STS_BASE ||
      "";
    if (!base) {
      throw new Error("Set --base or STS_URL. apply has to know where " +
        "the service is.");
    }
    const secretFile = args.clientSecretFile ||
      process.env.CLIENT_SECRET_FILE || "";
    if (!secretFile) {
      throw new Error("Set --client-secret-file or CLIENT_SECRET_FILE.");
    }
    const result = await applyPlan(plan, {
      dryRun: false,
      keepGoing: !!args.keepGoing,
      allowHttp: !!args.allowHttp,
      base: base,
      stsRealm: args.stsRealm || "",
      clientId: args.clientId || process.env.CLIENT_ID || "sts-api-client",
      secret: loadSecret(secretFile),
      caFile: args.caFile || ""
    });
    return result.ok ? 0 : 1;
  } catch (err) {
    console.error(String((err && err.message) || err));
    return 1;
  }
}

if (require.main === module) {
  cli(process.argv.slice(2)).then(function (code) {
    process.exit(code);
  }).catch(function (err) {
    console.error(String((err && err.message) || err));
    process.exit(1);
  });
}

module.exports = {
  planFromExport: planFromExport,
  classifyOutcome: classifyOutcome,
  directoryName: directoryName,
  parseArgs: parseArgs,
  httpProblem: httpProblem,
  GRANT_CODE: GRANT_CODE,
  GRANT_DEVICE: GRANT_DEVICE,
  GRANT_CIBA: GRANT_CIBA,
  GRANT_UMA: GRANT_UMA
};
