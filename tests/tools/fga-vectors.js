// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/fga-vectors.js
//
// ---------------------------------------------------------------------------
// FINE-GRAINED AUTHORIZATION'S MAPPING, AS NODE DOES IT (#444, the `authzen`
// slice): the vectors `rust/crates/sts-pdp/tests/fga_vectors.rs` reads, run
// by `crypto-vectors.js` (`fga-node.json`).
//
// Each declared type is read through the registry's grammar, and `uncovered`
// and `digest` are what `xacml/fga_map.ts` says of it. Under it stand the
// details put to it, each with the XACML request it becomes, or the refusal.
// A type the registry refuses is left out: nothing ever maps a detail of it.
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const SCHEMA = {
  type: 'object', additionalProperties: false,
  properties: {
    type: { const: 'document_access' },
    actions: { type: 'array', items: { type: 'string' } },
    locations: { type: 'array' }, identifier: { type: 'string' },
    classification: { type: 'string' },
    owner: { type: 'object', additionalProperties: false,
             properties: { department: { type: 'string' },
                           country: { type: 'string' } } },
    note: { type: 'string' }
  }
};
const ROWS = [
  { path: 'classification', attributeId: 'urn:example:classification' },
  { path: 'owner.department', attributeId: 'urn:example:department' },
  { path: 'owner.country', attributeId: 'urn:example:country',
    category: 'action', multiplicity: 'bag', description: 'where' }
];
const TYPED = [['string', 's'], ['integer', 'i'], ['double', 'd'],
               ['boolean', 'b'], ['dateTime', 't'], ['date', 'y'],
               ['anyURI', 'u'], ['rfc822Name', 'm']];

const DEFINITIONS = [
  { type: 'document_access', description: 'Documents', actions: ['read'],
    schema: SCHEMA, xacml: ROWS, notForPolicy: ['note'] },
  { type: 'document_access', schema: SCHEMA, xacml: ROWS },
  { type: 'document_access', schema: SCHEMA, xacml: ROWS.slice(0, 2),
    notForPolicy: [' note '] },
  { type: 'document_access', schema: SCHEMA, notForPolicy: ['owner'] },
  { notForPolicy: ['note'], xacml: ROWS, schema: SCHEMA,
    type: 'document_access' },
  { type: 'document_access' },
  { type: 'document_access', schema: true },
  { type: 'document_access', schema: { type: 'object',
    properties: { z: {}, 10: {}, 9: {}, '\ufb33': {}, '\ud83d\ude00': {} } } },
  { type: 'document_access', schema: { unevaluatedProperties: false,
    properties: { a: true } } },
  { type: 'document_access', schema: { unevaluatedProperties: false,
    anyOf: [{}], properties: { a: true } } },
  { type: 'document_access', schema: { additionalProperties: false,
    patternProperties: { '^x': {} } } },
  { type: 'document_access', schema: { additionalProperties: false,
    patternProperties: {}, properties: { owner: false, a: {} } },
    xacml: [{ path: 'owner.x', attributeId: 'urn:x' }] },
  { type: 'document_access', xacml: TYPED.map(function (one) {
    return { path: one[1], attributeId: 'urn:typed:' + one[1],
             dataType: one[0], category: 'environment' };
  }).concat([{ path: 'bag', attributeId: 'urn:typed:bag',
               dataType: 'integer', multiplicity: 'bag' }]) }
];

const FULL = {
  type: 'document_access', actions: ['read', 'delete'],
  locations: ['https://docs.example'], datatypes: ['a'], identifier: 'doc-1',
  privileges: ['admin'], classification: 'secret',
  owner: { department: 'hr', country: 'US' }, note: 'x'
};
const ODD = [null, true, 7, 1.5, '', ' ', 'text', [], ['a'], ['a', null],
             ['a', 1], [['a']], {}, { a: 1 }, { department: 'x' },
             { department: { deep: 1 } }, { country: ['US', 'FR'] }];

function details() {
  const out = [null, [], 'document_access', {}, { type: 'other' },
               { type: 'document_access' }, FULL,
               { type: 'document_access', bag: [1, 2, '3'] },
               { type: 'document_access', bag: [1, 'x'] },
               { type: 'document_access', constructor: 'x' }];
  Object.keys(FULL).forEach(function (name) {
    ODD.forEach(function (value) {
      out.push(Object.assign({}, FULL, { [name]: value }));
    });
  });
  ['text', '7', 7, 7.5, 1e21, true, 'true', '2026-01-01', 'a@b.example',
   '2026-01-01T00:00:00Z', '1.5', ' 7 '].forEach(function (value) {
    TYPED.forEach(function (one) {
      out.push({ type: 'document_access', [one[1]]: value });
    });
  });
  return out;
}

const ASKED = [
  { realm: 'acme', protocol: 'oauth2', application: 'docs', stage: 'token',
    clientId: 'web', grantType: 'authorization_code',
    subject: { id: 'alice', kind: 'user' } },
  { realm: 'default', protocol: 'oauth2', application: 'docs', stage: 'par',
    clientId: 'web', grantType: '', subject: { id: '', kind: '' } },
  { realm: 'acme', protocol: 'oauth2', application: 'docs', stage: 'odd',
    clientId: '', grantType: '', subject: { id: '', kind: '' } },
  { realm: 'acme', protocol: 'oauth2', application: '', stage: 'token',
    clientId: '', grantType: '', subject: { id: '', kind: '' } }
];

function build(root) {
  const applications = require(path.join(root, 'common', 'applications'));
  const fga = require(path.join(root, 'xacml', 'fga_map'));
  const all = details();
  const types = [];
  let refused = 0;
  DEFINITIONS.forEach(function (raw) {
    const read = applications.authorizationDetailsTypeOf(JSON.stringify(raw));
    if (!read || read.problem) {
      refused += 1;
      return;
    }
    const cases = [];
    all.forEach(function (detail, i) {
      ASKED.forEach(function (trusted, j) {
        // The other callers' facts matter to the whole detail only.
        if (j > 0 && i !== 6) {
          return;
        }
        const made = fga.request(detail, read, trusted);
        cases.push({ detail: detail, trusted: trusted,
                     refusal: made.refusal || null,
                     request: made.request || null });
      });
    });
    types.push({ definition: raw, uncovered: fga.uncovered(read),
                 digest: fga.digest(read), cases: cases });
  });
  return { types: types, refused: refused };
}

module.exports = { build: build };
