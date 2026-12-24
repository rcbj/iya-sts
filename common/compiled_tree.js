// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: compiled_tree.js
//
// ---------------------------------------------------------------------------
// IS THIS TREE COMPILED? (#50, 2026-09-16)
//
// Part of this service is TypeScript, and rcbj's rule is that it is compiled
// only inside an image build — never on the host (issue #50). A checkout
// therefore holds `x.ts` with no `x.js` beside it, and `node server.js` or
// `npm test` run there would die at the first `require` of that module with
// "Cannot find module", which names the module and not the reason.
//
// `refuseUncompiledTree()` is called FIRST by `server.js` and `tests/run.js`
// and says the reason instead: which sources are uncompiled, and that the
// service and its in-process suite run in containers
// (`./docker-npm-test.sh`, `./run-tests.sh`). Inside an image built by
// `build-typescript.sh` every `.ts` has its `.js` (or, in the service image,
// no `.ts` is left), and this answers nothing.
//
// **WHERE IT LOOKS** is where `tsconfig.build.json` compiles: `.ts` files one
// level down, in the service's own directories, and at the package root
// (`sts_metadata.ts`, #50), declarations aside.
//
// **NO LOGGER, AND THEREFORE NO Entering/Leaving LINES**, for
// `config_file.js`'s reason: this runs before anything that could make one,
// and must not require anything of this service. What it has to say goes to
// stderr and the process exits.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

// Top-level directories that are not the service's own sources — the
// exclusions `build-typescript.sh` and `tsconfig.build.json` use.
// What the image build writes from the model (#1390). A tree without these
// is not built, whatever its `.js` files say.
const POLICY_KINDS = ['password', 'authn', 'passkey', 'locale', 'attributes',
  'postLogin', 'serviceAccount'].map(function (kind) {
  return 'policy.' + kind;
});
const GENERATED = ['application', 'role', 'device', 'agent',
  'agentDelegation', 'agentPlatform', 'serviceAccount', 'spiffe',
  'xacmlPolicy', 'xacmlPep', 'xacmlPepCluster', 'federationRelationship']
  .concat(POLICY_KINDS)
  .map(function (id) {
    return 'models/generated/' + id + '.schema.json';
  }).concat(POLICY_KINDS.map(function (id) {
    return 'models/generated/' + id + '.fields.json';
  })).concat(['models/generated/directory.names.json',
    'models/generated/domain.json',
    'models/generated/openapi.every.json',
    'models/generated/transactions.json',
    'models/generated/directory.facts.json',
    'models/generated/directory.protected.json',
    'models/generated/persistence.postgres.json',
    'models/generated/persistence.mariadb.json',
    'models/generated/openapi.report.json',
    'models/generated/openapi.authn.json',
    'models/generated/openapi.account.json',
    'models/generated/openapi.management.json',
    'models/generated/openapi.console.json',
    'models/generated/openapi.gnap.json',
    'models/generated/scim.json',
    'models/generated/oauth.json',
    'models/generated/gnap.json',
    'models/generated/authzen.json',
    'models/generated/ssf.json',
    'models/generated/enrollment.json',
    'models/generated/spiffe.json',
    'models/generated/saml.json',
    'models/generated/ws.json']);

/**
 * The top-level directories that are not the service's own sources, as the
 * TypeScript build excludes them.
 */
const NOT_SOURCES = ['node_modules', 'tests', 'node-ldapjs', 'xacml-pep',
                     'docs', 'deploy', 'types', '.git', '.claude',
                     '.github'];

// The `.ts` sources in one listing with no `.js` of the same name beside
// them, each prefixed with `prefix` (the directory, or '' for the root).
function twinless(names, prefix, out) {
  names.forEach(function (name) {
    if (!/\.ts$/.test(name) || /\.d\.ts$/.test(name)) {
      return;
    }
    const twin = name.slice(0, -3) + '.js';
    if (names.indexOf(twin) < 0) {
      out.push(prefix + name);
    }
  });
}

// Every `x.ts` at the root of `root` and every `dir/x.ts` under it with no
// `.js` beside it, as paths relative to `root`.
/**
 * Lists every `.ts` source with no compiled `.js` beside it, at the root and
 * one directory down.
 *
 * @param root - the package root; this tree's when omitted
 * @returns the sources found, as relative paths, and a problem when the root
 *   could not be read
 */
function uncompiledSources(root) {
  const base = root || ROOT;
  const out = [];
  let dirs = [];
  try {
    dirs = fs.readdirSync(base, { withFileTypes: true });
  } catch (e) {
    // An unreadable root is not this check's question; the require that
    // follows will say what is wrong with it.
    return { found: out, problem: String((e && e.message) || e) };
  }
  dirs.forEach(function (dir) {
    if (!dir.isDirectory() || NOT_SOURCES.indexOf(dir.name) >= 0) {
      return;
    }
    let names = [];
    try {
      names = fs.readdirSync(path.join(base, dir.name));
    } catch (e) {
      // A directory that cannot be listed holds nothing this check can
      // report; recorded on the answer rather than swallowed.
      out.push(dir.name + '/ (unreadable: ' + ((e && e.message) || e) + ')');
      return;
    }
    twinless(names, dir.name + '/', out);
  });
  // The package root's own sources, compiled in place like the rest.
  twinless(dirs.filter(function (entry) {
    return entry.isFile();
  }).map(function (entry) {
    return entry.name;
  }), '', out);
  return { found: out.sort(), problem: '' };
}

// Exits the process, with the reason, when the tree is not compiled. `what`
// names the caller for the message: 'node server.js', 'npm test'.
/**
 * Exits the process with STS-CORE-0093 and the reason when the tree holds
 * uncompiled TypeScript.
 *
 * Called first by `server.js` and `tests/run.js`.
 *
 * @param what - the caller, for the message (`node server.js`, `npm test`)
 */
function refuseUncompiledTree(what) {
  const answer = uncompiledSources(ROOT);
  GENERATED.forEach(function (relative) {
    if (!fs.existsSync(path.join(ROOT, relative))) {
      answer.found.push(relative);
    }
  });
  if (!answer.found.length) {
    return;
  }
  console.error(
    '[STS-CORE-0093] ' + (what || 'this process') + ' cannot run from this ' +
    'tree: ' + answer.found.length + ' file(s) were not built: TypeScript ' +
    'with no compiled .js beside it, or a file generated from the model (' +
    answer.found.slice(0, 5).join(', ') +
    (answer.found.length > 5 ? ', ...' : '') + '). TypeScript here is ' +
    'compiled only inside an image build (issue #50), so the service and its ' +
    'in-process suite run in containers: ./docker-npm-test.sh for npm test, ' +
    './run-tests.sh for the whole suite. On the host, ' +
    '`tests/node_modules/.bin/tsc -p tsconfig.json` checks the types and ' +
    'writes nothing.');
  process.exit(1);
}

/**
 * Is this tree compiled: the check that refuses to run a checkout whose
 * TypeScript has no compiled `.js` (#50).
 *
 * It requires nothing of this service and has no logger.
 *
 * @namespace
 */
module.exports = {
  NOT_SOURCES: NOT_SOURCES,
  GENERATED: GENERATED,
  uncompiledSources: uncompiledSources,
  refuseUncompiledTree: refuseUncompiledTree
};
