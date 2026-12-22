// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/scim-vectors.js
//
// ---------------------------------------------------------------------------
// SCIM 2.0 AS NODE ANSWERS IT (#444, phase 7, the `scim` slice): the vectors
// `rust/crates/sts-scim/tests/scim_vectors.rs` reads, run by
// `crypto-vectors.js` (`scim-node.json`) in a child of its own.
//
//   text        String(), Number(), dates, order and encoding of the values
//               an answer shows;
//   map         toScimUser(), toScimGroup(), fromScimUser(),
//               fromScimGroup(), prune() and the mapping tables;
//   realm       the custom attributes both ways, and /Schemas and
//               /ResourceTypes as realms publish them.
//   filter      filters read, evaluated case-insensitively as the service
//               does it, and as `attributes` and `excludedAttributes`;
//   patch       PATCH bodies over resources, and what each came to;
//   service     requests to every route, and what each answered and left;
//   auth        credentials of every scheme, and HOBA registrations;
//   client      deliveries to a service provider, and what it answered.
//
// Every case carries its input, so the Rust side makes none of its own. A
// builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const crypto = require('crypto');
const path = require('path');

const USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
const ENTERPRISE =
  'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
const OWN = 'urn:ietf:params:scim:schemas:extension:iya-sts:2.0:User';
const CUSTOM =
  'urn:ietf:params:scim:schemas:extension:iya-sts:2.0:CustomAttributes';
const UUID = '6f1c1d5e-0000-4000-8000-00000000000';

function text() {
  const values = [null, true, false, 0, -0, 1, 1.5, -2.25, 1e21, 1.5e300,
    1e-7, 0.000001, 1e20, Number('9007199254740993'), '', 'a',
    ' \u00a0x\ufeff ', [], [1, null, 'x', [2, 3]], {}, { a: 1 }];
  const numbers = ['', ' ', '12', ' 12 ', '-3.5', '+4', '1e3', '0x1f', '0b11',
    '0o17', 'Infinity', '-Infinity', 'inf', 'nan', 'NaN', '1_000', '1.', '.5',
    '.', '1e', '0x', '--1'];
  const dates = ['2026-01-02', '2026-01-02T03:04:05Z',
    '2026-01-02T03:04:05.678Z', '2026-01-02T03:04:05.6789Z',
    '2026-01-02T03:04:05+02:00', '2026-01-02T03:04:05-11:30',
    '2026-02-30', '2026-13-01', '2026-00-10', '2026-01-32',
    '2026-01-02T24:00:00Z', '2026-01-02T24:00:01Z', '2026-01-02T03:60:00Z',
    '2026-01', '2026', '+012026-01-02', '-000001-01-02', 'nonsense', '',
    '2026-01-02T03:04Z', '2026-01-02T', '1969-12-31T23:59:59.999Z',
    '2000-02-29T00:00:00Z', '0001-01-01', '9999-12-31T23:59:59Z'];
  const words = ['alice', 'Alice', 'ALICE', 'bob', 'Bob', 'élan', 'elan',
    'Élan', 'zoe', 'zoë', 'Zoë', '10', '9', '_x', '-x', 'a b', 'ab', 'a-b',
    '', 'ångström', 'angstrom', 'o\'neil', 'oneil', 'Ωmega', 'naïve',
    'naive', 'naivf'];
  const iso = /^(-?(?:[1-9][0-9]*)?[0-9]{4})-(1[0-2]|0[1-9])-(3[01]|0[1-9]|[12][0-9])(T(2[0-3]|[01][0-9]):([0-5][0-9]):([0-5][0-9])(\.[0-9]+)?(Z|[+-](?:2[0-3]|[01][0-9]):[0-5][0-9])?)?$/;
  return {
    strings: values.map(function (v) {
      return { value: v, text: String(v), truthy: !!v };
    }),
    numbers: numbers.map(function (t) {
      return { text: t, number: String(Number(t)) };
    }),
    dates: dates.map(function (t) {
      const at = new Date(t).getTime();
      return { text: t, ms: Number.isNaN(at) ? null : at,
               iso: Number.isNaN(at) ? null : new Date(at).toISOString(),
               isIso: iso.test(t) };
    }),
    encoded: ['a b/c', 'é,=+"', '~!*\'()-_.', 'uid=a,dc=b'].map(function (t) {
      return { text: t, encoded: encodeURIComponent(t) };
    }),
    sorted: words.slice(0).sort(function (a, b) {
      return a.localeCompare(b);
    }),
    words: words
  };
}

// Entries well and badly furnished, as the directory holds them.
function entries() {
  const full = {
    objectclass: ['top', 'person'], entryuuid: [UUID + '1'], uid: ['alice'],
    cn: ['Alice Example'], sn: ['Example'], givenname: ['Alice'],
    displayname: ['Alice E'], title: ['Dr'], schacpersonaltitle: ['Prof'],
    employeetype: ['Employee'], preferredlanguage: ['en-GB'],
    labeleduri: ['https://alice.example/me'], mail: ['a@x.example', 'b@y.ex'],
    telephonenumber: ['+1 1'], mobile: ['+1 2', '+1 3'], street: ['1 High St'],
    l: ['Ghent'], st: ['OV'], postalcode: ['9000'], c: ['BE'],
    postaladdress: ['1 High St$9000 Ghent$BE'], employeenumber: ['42'],
    departmentnumber: ['R&D'], o: ['Org'], ou: ['Div'],
    manager: ['uid=bob,ou=users,dc=example,dc=com'], salutation: ['Mx'],
    birthfamilyname: ['Born'], placeofbirthcountry: ['BE'],
    scimexternalid: ['ext-1'], schacdateofbirth: ['19700101'],
    createtimestamp: ['20260102030405Z'], modifytimestamp: ['20260203040506Z']
  };
  return [
    { dn: 'uid=alice,ou=users,dc=example,dc=com', attributes: full,
      createdAt: '2025-01-01T00:00:00Z', modifiedAt: '2025-01-02T00:00:00Z' },
    { dn: 'uid=locked,ou=users,dc=example,dc=com',
      attributes: { uid: ['locked'], pwdaccountlockedtime: ['000001010000Z'],
                    entryuuid: [UUID + '2'] },
      createdAt: '20260102030405Z', modifiedAt: '20260102030405Z' },
    { dn: 'cn=No Uid,ou=users,dc=example,dc=com',
      attributes: { cn: ['No Uid'] }, createdAt: '', modifiedAt: 'soon' },
    { dn: 'cn=bare,ou=users,dc=example,dc=com', attributes: {},
      createdAt: '20269999999999Z', modifiedAt: '2026' },
    { dn: 'uid=odd,ou=users,dc=example,dc=com',
      attributes: { uid: [' '], mail: [], sn: [''],
                    postaladdress: ['$$'] },
      createdAt: '20260102030405Z', modifiedAt: '20260102030405Z' }
  ];
}

function map(scimMap) {
  const at = { User: 'https://sts.example/scim/v2/Users/',
               Group: 'https://sts.example/scim/v2/Groups/' };
  const groups = [{ dn: 'cn=staff,ou=groups', cn: 'staff', id: UUID + '9' },
                  { dn: 'cn=old,ou=groups', cn: '', id: '' }];
  const users = entries().map(function (entry, i) {
    return { entry: entry, rdnName: i === 3 ? '' : 'rdn-' + i,
             resource: scimMap.toScimUser(entry, {
               groups: groups, location: at.User, locations: at,
               rdnName: i === 3 ? '' : 'rdn-' + i }) };
  });
  const members = [
    { dn: 'uid=alice,ou=users', id: UUID + '1', kind: 'user', present: true },
    { dn: 'cn=sub,ou=groups', id: UUID + '3', kind: 'group', present: true },
    { dn: 'uid=gone,ou=users', id: UUID + '4', kind: 'user', present: false },
    { dn: 'uid=noid,ou=users', id: '', kind: 'user', present: true }];
  const groupEntries = [
    { dn: 'cn=staff,ou=groups', attributes: { cn: ['staff', 'crew'],
      scimexternalid: ['g-1'], entryuuid: [UUID + '9'] },
      createdAt: '20260102030405Z', modifiedAt: '20260102030406Z' },
    { dn: 'cn=nameless,ou=groups', attributes: {}, createdAt: '',
      modifiedAt: '' }];
  const sent = [
    { userName: 'alice' }, {}, { userName: '  ' }, { userName: null },
    { userName: 'alice', active: false }, { userName: 'alice', active: true },
    { userName: 'alice', active: null }, { userName: 'a', active: 'TRUE' },
    { userName: 'a', active: 'no' },
    { userName: 'alice', name: { givenName: 'A', familyName: 'B',
                                 formatted: 'A B' },
      displayName: 'x', title: '', externalId: 'e', profileUrl: 'http://x',
      emails: [{ value: 'a@x' }, { value: 'A@X', type: 'work' },
               { value: 'h@x', type: 'home' }, { type: 'work' }],
      phoneNumbers: [{ value: '1' }, { value: '2', type: 'mobile' },
                     { value: '3', type: 'WORK' }],
      addresses: [{ streetAddress: 's', formatted: 'a\nb', country: 'BE' },
                  { locality: 'ignored' }],
      [ENTERPRISE]: { department: 'D', manager: { value: 'm' } },
      [OWN]: { salutation: 'Mx', placeOfBirthCountry: 'BE' } },
    { userName: 7, name: 'text', emails: 'text', addresses: [],
      [ENTERPRISE]: null }];
  const existing = [
    {}, { mail: ['old@x'], schacDateOfBirth: ['19700101'],
          pwdaccountlockedtime: ['20260101000000Z'], entryDN: ['x'],
          createTimestamp: ['x'], UID: ['old'], federationLink: ['f'] }];
  const from = [];
  sent.forEach(function (resource) {
    existing.forEach(function (held) {
      from.push({ resource: resource, existing: held,
                  answer: scimMap.fromScimUser(resource, held) });
    });
  });
  const sentGroups = [
    { displayName: 'staff' }, {}, { displayName: ' ' }, { displayName: ' g ',
      externalId: 'e', members: [{ value: ' a ' }, { value: '' }, null, {},
                                 { value: 'b' }] },
    { displayName: 'g', members: 'text' }, { displayName: 'g', members: [] }];
  const heldGroups = [
    {}, { cn: ['old'], member: ['m'], uniqueMember: ['u'], memberuid: ['i'],
          objectClass: ['posixGroup'], description: ['kept'],
          entrydn: ['x'] }];
  const fromGroups = [];
  sentGroups.forEach(function (resource) {
    heldGroups.forEach(function (held) {
      fromGroups.push({ resource: resource, existing: held,
                        answer: scimMap.fromScimGroup(resource, held) });
    });
  });
  return {
    locations: at, groups: groups, members: members, users: users,
    groupResources: groupEntries.map(function (entry) {
      return { entry: entry, resource: scimMap.toScimGroup(entry, {
        members: members, location: at.Group, locations: at }) };
    }),
    fromUsers: from, fromGroups: fromGroups,
    pruned: users.map(function (one) {
      return { resource: one.resource, pruned: scimMap.prune(one.resource) };
    }).concat([{ a: [], b: {}, c: { d: '' }, e: null, f: 0, g: false,
                 h: [''], i: [{}] }].map(function (one) {
      return { resource: one, pruned: scimMap.prune(one) };
    })),
    mapping: scimMap.describeMapping()
  };
}

function definitionSets() {
  return [
    [],
    [{ name: 'badge', label: 'Badge', syntax: 'string', multi: false,
       description: 'The badge.' },
     { name: 'shoeSize', label: '', syntax: 'integer', multi: false },
     { name: 'remote', label: 'Remote', syntax: 'boolean', multi: true },
     { name: 'hired', label: 'Hired', syntax: 'date', multi: false },
     { name: 'sites', label: 'Sites', syntax: 'uri', multi: true },
     { name: 'not a name', label: 'No', syntax: 'string', multi: false }]];
}

// The values the fake policy refuses, so a refusal's sentence is seen.
function check(name, values) {
  return values.indexOf('refused') >= 0
    ? { error: 'refused is not a value of ' + name }
    : { values: values.map(function (v) { return v.trim(); }) };
}

async function realm(ROOT, SCIMMY) {
  const ScimRealmSchema =
    require(path.join(ROOT, 'scim/scim_realm_schema'));
  const scimMap = require(path.join(ROOT, 'scim/scim_map'));
  const quiet = { debug: function () { }, warn: function () { },
                  info: function () { }, error: function () { } };
  const policies = [null, [], ['mail', 'mobile', 'cn', 'uid'],
    ['BADGE', 'street', 'departmentNumber', 'manager'],
    ['schacDateOfBirth'], ['schacDateOfBirth', 'carLicense', 'sn']];
  const stored = [
    {}, { badge: ['B1', 'B2'], SHOESIZE: ['42'], remote: ['TRUE', 'false'],
          hired: ['20260102'], sites: ['https://a', ' '] },
    { shoesize: ['many'], hired: ['soon'], badge: [' '] },
    { shoeSize: ['9007199254740993'], remote: ['yes'] }];
  const bodies = [
    {}, { [CUSTOM]: { badge: 'x', shoeSize: 3, remote: [true, false],
                      hired: '2026-01-02', sites: ['https://a'] } },
    { [CUSTOM]: { shoeSize: 1.5 } }, { [CUSTOM]: { shoeSize: 1e17 } },
    { [CUSTOM]: { shoeSize: '3' } }, { [CUSTOM]: { badge: 'refused' } },
    { [CUSTOM]: { badge: null, sites: [' ', 'x'] } }, { [CUSTOM]: {} }];
  const raws = [null, {}, { [CUSTOM]: {} },
                { [CUSTOM.toUpperCase() + ':badge']: null }];
  const out = [];
  definitionSets().forEach(function (definitions) {
    policies.forEach(function (required) {
      const schema = new ScimRealmSchema({
        SCIMMY: SCIMMY, log: quiet,
        realms: { currentId: function () { return 'vectors'; } },
        attributePolicy: {
          definitions: function () { return definitions; },
          required: function () { return required || []; },
          enforced: function () { return required !== null; } },
        personEditor: { checkCreateValues: check },
        scimMap: scimMap });
      const base = function (list) {
        const out = JSON.parse(JSON.stringify(list));
        if (Array.isArray(out.Resources)) {
          // As `forTheWire()` sends it.
          out.itemsPerPage = out.Resources.length;
        }
        return out;
      };
      const one = { definitions: definitions, required: required };
      one.schemas = schema.publishSchemas(base(schemaList(SCIMMY, schema)));
      one.types = schema.publishResourceTypes(base(typeList(SCIMMY)));
      one.single = schema.publishSchemas(
        base(SCIMMY.Schemas.User.definition.describe()));
      one.toScim = stored.map(function (attributes) {
        return { attributes: attributes, answer: schema.toScim(attributes) };
      });
      one.fromScim = [];
      ['POST', 'PUT', 'PATCH'].forEach(function (verb) {
        bodies.forEach(function (data) {
          raws.forEach(function (raw) {
            const answer = schema.fromScim(data, verb, raw);
            const attributes = { Badge: ['old'], keep: ['k'] };
            if (answer && !answer.error) {
              schema.applyTo(attributes, answer);
            }
            one.fromScim.push({ verb: verb, data: data, raw: raw,
                                answer: answer, applied: attributes });
          });
        });
      });
      out.push(one);
    });
  });
  return out;
}

// What /Schemas and /ResourceTypes list before the realm's half is applied,
// with the realm's own attributes in the open extension.
function schemaList(SCIMMY, schema) {
  const own = schema.extension().describe();
  const list = SCIMMY.Schemas.declared().map(function (one) {
    return one.id === CUSTOM ? own : one.describe();
  });
  return new SCIMMY.Messages.ListResponse(list);
}

function typeList(SCIMMY) {
  return new SCIMMY.Messages.ListResponse(
    Object.values(SCIMMY.Resources.declared()).map(function (R) {
      return new SCIMMY.Schemas.ResourceType(R.describe());
    }));
}

// A step's answer, or what it threw: a refusal in SCIM's shape or a value of
// the wrong kind, whose sentence belongs to the engine and is not compared.
function outcome(SCIMMY, step) {
  try {
    const answer = step();
    return { ok: answer === undefined ? null
      : JSON.parse(JSON.stringify(answer)) };
  } catch (e) {
    if (e instanceof SCIMMY.Types.Error) {
      return { status: e.status, scimType: e.scimType || null,
               detail: e.message, code: codeOf(e) || null };
    }
    return { crashed: e.message };
  }
}

let codeOf = function () {
  return null;
};

function people() {
  const at = 'https://sts.example/scim/v2/Users/';
  return [
    { schemas: [USER], id: 'u1', userName: 'Alice', displayName: 'Alice E',
      title: 'Dr', active: true, externalId: 'EXT-1',
      name: { givenName: 'Alice', familyName: 'Example' },
      emails: [{ value: 'Alice@X.example', type: 'work', primary: true },
               { value: 'home@x.example' }],
      phoneNumbers: [{ value: '+1', type: 'mobile' },
                   { value: '+2', type: 'work' }],
      groups: [{ value: 'g1', display: 'staff' }],
      [ENTERPRISE]: { department: 'R&D', employeeNumber: '42',
                      manager: { value: 'u2' } },
      meta: { resourceType: 'User', created: '2026-01-02T03:04:05Z',
              lastModified: '2026-02-03T04:05:06Z', location: at + 'u1' } },
    { schemas: [USER], id: 'u2', userName: 'bob', active: false,
      name: {}, emails: [], phoneNumbers: [], addresses: [],
      meta: { resourceType: 'User', created: '2025-01-02T03:04:05Z',
              lastModified: '2025-01-02T03:04:05Z', location: at + 'u2' } },
    { schemas: [USER], id: 'u3', userName: 'carol "c"', title: '',
      [OWN]: { salutation: 'Mx' }, emails: [{ value: 'c@x', type: 'work' }],
      meta: { resourceType: 'User', location: at + 'u3' } }];
}

const FILTERS = [
  'userName eq "alice"', 'USERNAME Eq "ALICE"', 'userName ne "alice"',
  'userName co "li"', 'userName sw "a"', 'userName ew "e"',
  'userName gt "alice"', 'userName ge "alice"', 'userName lt "b"',
  'userName le "bob"', 'title pr', 'not (title pr)', 'title np',
  'externalId eq "ext-1"', 'externalId eq "EXT-1"', 'id eq "u1"',
  'id eq "U1"', 'active eq true', 'active eq false', 'active eq "true"',
  'active gt true', 'active ne true', 'name.givenName eq "alice"',
  'name.familyName co "xamp"', 'name[givenName eq "Alice"]',
  'emails.value eq "alice@x.example"', 'phoneNumbers.type eq "MOBILE"',
  'phoneNumbers[type eq "work"]',
  'emails[type eq "work"]', 'emails[type eq "work" and primary eq true]',
  'emails[type eq "work" and value co "home"]', 'emails co "x"',
  'emails.primary eq true', 'phoneNumbers.value eq "+1"',
  'meta.created gt "2025-06-01T00:00:00Z"',
  'meta.lastModified le "2025-01-02T03:04:05Z"',
  'meta.resourceType eq "User"', 'groups.display eq "STAFF"',
  ENTERPRISE + ':department eq "r&d"', ENTERPRISE + ':manager.value eq "u2"',
  ENTERPRISE + ':employeeNumber eq "42"', OWN + ':salutation eq "mx"',
  USER + ':userName eq "bob"',
  'userName eq "alice" or userName eq "bob"',
  'userName eq "alice" and active eq true',
  'userName eq "bob" and active eq true',
  '(userName eq "alice" or userName eq "bob") and active eq false',
  'not (userName eq "alice")', 'not (userName eq "alice" or title pr)',
  'userName eq "alice" and not (active eq false)',
  'userName sw "a" or (title pr and active eq true)',
  'userName eq "carol \\"c\\""', 'userName eq bob', 'userName eq null',
  'userName eq 5', 'title eq ""', 'missing eq "x"', 'missing pr',
  '', ' ', 'userName', 'userName eq', 'eq "x"', 'userName is "x"',
  'userName eq "x" and', 'and userName eq "x"', '(userName eq "x"',
  'userName eq "x")', 'emails[type eq "work"', 'emails]', '"', '\\',
  'userName eq "a" userName eq "b"', '()', '[]', 'not', 'or', 'pr',
  'userName pr pr', 'userName eq "\n"', 'a.b.c.d pr', '1 eq 1',
  'userName eq "ÄÖ"', '😀 eq "x"'];

const LISTS = ['userName', 'userName,emails', 'emails.value', 'emails.type',
  'name.givenName', 'name', 'id', 'meta', 'meta.location', 'schemas',
  ENTERPRISE, ENTERPRISE + ':department', ENTERPRISE + ':manager.value',
  OWN, 'USERNAME', 'username', 'missing', 'userName,missing', 'groups',
  'userName, emails', ',', 'emails[type eq "work"]', 'password', 'active',
  'title,active,externalId', ENTERPRISE + ':missing'];

function filters(SCIMMY, scim) {
  const user = SCIMMY.Resources.User;
  const list = people();
  return {
    people: list,
    evaluated: FILTERS.map(function (text) {
      return { filter: text, answer: outcome(SCIMMY, function () {
        const filter = new user({ filter: text }).filter;
        return scim.applyFilter(filter, copy(list), user.schema.definition)
          .map(function (one) { return one.id; });
      }) };
    }),
    projected: ['attributes', 'excludedAttributes'].reduce(
      function (out, name) {
        LISTS.forEach(function (text) {
          list.forEach(function (one) {
            out.push({ name: name, text: text, id: one.id,
              answer: outcome(SCIMMY, function () {
                const cut = new user({ [name]: text }).attributes;
                return new SCIMMY.Schemas.User(copy(one), 'out', undefined,
                                               cut);
              }) });
          });
        });
        return out;
      }, [])
  };
}

// The library keeps what it is given, so every case is given its own.
function copy(value) {
  return JSON.parse(JSON.stringify(value));
}

const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

function patchBodies() {
  const one = function (op, path, value) {
    const out = { op: op };
    if (path !== undefined) {
      out.path = path;
    }
    if (value !== undefined) {
      out.value = value;
    }
    return { schemas: [PATCH], Operations: [out] };
  };
  const out = [undefined, null, [], 'text', {}, { schemas: [PATCH] },
    { schemas: ['x'], Operations: [{ op: 'add' }] },
    { schemas: [PATCH, 'x'], Operations: [{ op: 'add' }] },
    { schemas: [PATCH], Operations: {} },
    { schemas: [PATCH], Operations: [] },
    { schemas: [PATCH], Operations: [5] },
    { schemas: [PATCH], Operations: [[]] },
    { schemas: [PATCH], Operations: [null] },
    { schemas: [PATCH], Operations: [{}] },
    { schemas: [PATCH], Operations: [{ op: null }] },
    { schemas: [PATCH], Operations: [{ op: 'move', path: 'title' }] },
    { schemas: [PATCH], Operations: [{ op: 'add', path: 5, value: 1 }] },
    { schemas: [PATCH], Operations: [{ op: 'remove', path: null }] },
    { schemas: [PATCH], Operations: [
      { op: 'add', path: 'title', value: 'x' },
      { op: 'remove', path: 'title' }] },
    { schemas: [PATCH], Operations: [
      { op: 'Replace', path: 'title', value: 'x' },
      { op: 'ADD', path: 'nickName', value: 'y' },
      { op: 'remove', path: 'emails' },
      { op: 'add', path: 'emails', value: [{ value: 'n@x' }] }] }];
  const paths = ['title', 'TITLE', 'Title', 'userName', 'username', 'id',
    'meta', 'schemas', 'active', 'name', 'name.givenName', 'name.givenname',
    'name.GIVENNAME', 'name.missing', 'emails', 'emails.value',
    'emails.type', 'emails[type eq "work"]', 'emails[type eq "work"].value',
    'emails[type eq "none"]', 'emails[type eq "none"].value',
    'emails[bad', 'emails[value pr].type', 'emails[type eq]', 'missing',
    'missing.more', '', '.', 'name[givenName pr]', 'title.more',
    'name.givenName[x eq 1]', 'groups', 'addresses',
    'phoneNumbers[type eq "mobile"]',
    'phoneNumbers[type eq "mobile"].value', 'phoneNumbers[type eq "fax"]',
    'addresses[type eq "work"].locality', 'nickName', 'externalId',
    ENTERPRISE, ENTERPRISE.toLowerCase(), ENTERPRISE + ':department',
    (ENTERPRISE + ':department').toLowerCase(), ENTERPRISE + ':manager',
    ENTERPRISE + ':manager.value', ENTERPRISE + ':missing',
    ENTERPRISE + ':costCenter', OWN + ':salutation', OWN,
    USER + ':userName', 'urn:x:y', 'password'];
  const values = [undefined, 'text', '', 5, 0, true, false, null, [], {},
    ['a', 'b'], { value: 'v@x' }, { value: 'v@x', type: 'home' },
    [{ value: 'v@x', type: 'work' }, { value: 'w@x' }], [null], [''],
    { value: 'v@x', type: 'work' }, [{ type: 'mobile', value: '+1' }],
    { type: 'strange' }, { givenName: 'G' }, { GivenName: 'G' },
    { foo: 1 }, { department: 'D' }, { department: 'D', foo: 1 },
    { manager: {} }, { salutation: 'Mr' }];
  ['add', 'remove', 'replace'].forEach(function (op) {
    paths.forEach(function (path) {
      values.forEach(function (value) {
        out.push(one(op, path, value));
      });
    });
    [undefined, null, 'x', [], {}, 5, { title: 'x' }, { TITLE: 'x' },
     { title: 'x', name: { givenName: 'N' }, emails: [{ value: 'z' }] },
     { 'name.givenName': 'N', 'emails[type eq "work"].value': 'q' },
     { 'emails[type eq "none"].value': 'q' }, { userName: null },
     { [ENTERPRISE]: { department: 'D' } },
     { [ENTERPRISE + ':department']: 'D' }, { id: 'other' }, { id: 'u1' },
     { missing: 1 }].forEach(function (value) {
      out.push(one(op, undefined, value));
    });
  });
  return out;
}

async function patches(SCIMMY, scim) {
  const user = SCIMMY.Resources.User;
  const resources = people();
  const out = [];
  for (const [at, source] of resources.entries()) {
    for (const body of patchBodies()) {
      const own = body === undefined ? body
        : scim.normalisePatch(copy(body), user);
      let answer;
      let differs = null;
      try {
        if (own === undefined || Object(own) !== own || Array.isArray(own)) {
          await new user('u1').patch(own);
        }
        const start = new SCIMMY.Schemas.User(copy(source), 'out');
        let last = null;
        const changed = await new SCIMMY.Messages.PatchOp(own)
          .apply(start, function (instance) {
            last = instance;
            return instance;
          });
        differs = changed !== undefined;
        answer = outcome(SCIMMY, function () {
          return new SCIMMY.Schemas.User(last, 'out');
        });
      } catch (e) {
        answer = outcome(SCIMMY, function () {
          throw e;
        });
      }
      out.push({ source: at, body: body, absent: body === undefined,
                 answer: answer, differs: differs });
    }
  }
  return { people: resources, cases: out };
}

// ---------------------------------------------------------------------------
// The service itself: its own routes, over a directory of a few entries that
// `rust/crates/sts-scim/tests/support/mod.rs` keeps in the same way. Every
// case starts from the same directory.
// ---------------------------------------------------------------------------

const PEOPLE = 'ou=users,dc=x';
const GROUPS = 'ou=groups,dc=x';

function seed() {
  const all = {};
  const at = function (dn, attributes, n) {
    all[dn] = Object.assign({ entryuuid: ['id-' + n] }, attributes);
  };
  const person = function (name, n, more) {
    at('uid=' + name + ',' + PEOPLE, Object.assign({ uid: [name],
      cn: [name + ' cn'], sn: ['Sn'] }, more || {}), n);
  };
  person('alice', 1, { mail: ['a@x'], title: ['Dr'], givenname: ['Al'],
                       manager: ['uid=bob,' + PEOPLE],
                       federationlink: ['p|i|s1'] });
  person('bob', 2, { departmentnumber: ['D'] });
  person('admin', 3);
  person('sec', 4);
  person('boot', 5);
  person('parent', 6);
  person('last', 7);
  at('cn=staff,' + GROUPS, { cn: ['staff'], description: ['d'],
    member: ['uid=alice,' + PEOPLE, 'cn=inner,' + GROUPS] }, 11);
  at('cn=inner,' + GROUPS, { cn: ['inner'] }, 12);
  at('cn=role,' + GROUPS, { cn: ['role'] }, 13);
  at('cn=secadmins,' + GROUPS, { cn: ['secadmins'] }, 14);
  at('cn=parent,' + GROUPS, { cn: ['parent'] }, 15);
  return all;
}

function fakeDirectory(state) {
  const under = function (dn, base) {
    return dn.toLowerCase().endsWith(',' + base);
  };
  const shown = function (dn) {
    return { dn: dn, attributes: copy(state.entries[dn]),
             createdAt: '2026-01-02T03:04:05Z',
             modifiedAt: '2026-01-02T03:04:05Z' };
  };
  const dns = function (base) {
    return Object.keys(state.entries).filter(function (dn) {
      return under(dn, base);
    });
  };
  const locate = function (id, base) {
    return dns(base).filter(function (dn) {
      return dn.toLowerCase() === String(id).toLowerCase() ||
             state.entries[dn].entryuuid[0] === id;
    })[0];
  };
  const group = function (dn) {
    const entry = shown(dn);
    entry.members = (entry.attributes.member || []).map(function (one) {
      return { dn: one, kind: under(one, GROUPS) ? 'group' : 'user',
               present: !!state.entries[one] };
    });
    return entry;
  };
  const write = function (dn, attributes) {
    const old = state.entries[dn] || {};
    const said = [].concat(attributes.title || attributes.description ||
                           [])[0];
    if (said === 'protected' || said === 'protected-bare') {
      return { ok: false, reason: 'protected-field',
               errors: said === 'protected' ? ['Not yours.'] : [] };
    }
    if (said === 'full' || said === 'schema') {
      return { ok: false, reason: said };
    }
    const next = { entryuuid: old.entryuuid || ['new-' + (++state.made)] };
    Object.keys(attributes).forEach(function (name) {
      if (name.toLowerCase() !== 'entryuuid') {
        next[name.toLowerCase()] = [].concat(attributes[name]).map(String);
      }
    });
    if (old.uid) {
      next.uid = next.uid || old.uid;
    }
    state.entries[dn] = next;
    return { ok: true, created: !old.entryuuid };
  };
  const remove = function (id, base) {
    const dn = locate(id, base);
    const name = dn ? dn.split(',')[0].split('=')[1] : '';
    const reason = !dn ? 'noSuchObject' : name === 'boot' ? 'protected'
      : name === 'parent' ? 'notLeaf'
      : name === 'last' ? 'last-security-administrator' : '';
    if (reason) {
      return { ok: false, reason: reason, errors: ['The last one.'] };
    }
    delete state.entries[dn];
    return { ok: true };
  };
  return {
    usersDn: function () { return PEOPLE; },
    groupsDn: function () { return GROUPS; },
    maxEntries: function () { return 99; },
    directoryIsWindowed: function () { return state.windowed; },
    allPersons: function () { return dns(PEOPLE).map(shown); },
    readPerson: function (id) {
      const dn = locate(id, PEOPLE);
      return dn ? shown(dn) : null;
    },
    existingUserEntry: function (name) {
      const dn = dns(PEOPLE).filter(function (one) {
        return state.entries[one].uid[0].toLowerCase() ===
               String(name).toLowerCase();
      })[0];
      return dn ? shown(dn) : null;
    },
    usernameOfEntry: function (entry) { return entry.attributes.uid[0]; },
    groupsOfUser: function (dn) {
      return { groups: dns(GROUPS).filter(function (one) {
        return (state.entries[one].member || []).indexOf(dn) >= 0;
      }).map(function (one) {
        return { dn: one, cn: state.entries[one].cn[0] };
      }) };
    },
    objectFor: function (key) {
      const dn = locate('uid=' + key + ',' + PEOPLE, PEOPLE);
      return { found: !!dn, dn: dn };
    },
    normalizeDn: function (dn) { return String(dn).toLowerCase(); },
    resourceIdOfDn: function (dn) {
      return state.entries[dn] ? state.entries[dn].entryuuid[0] : dn;
    },
    dnForResourceId: function (id) {
      if (id === 'boom') {
        throw new Error('The directory is away.');
      }
      return locate(id, PEOPLE) || locate(id, GROUPS) || id;
    },
    createUser: function (name, options) {
      const dn = 'uid=' + name + ',' + PEOPLE;
      if (/[,=]/.test(name)) {
        return { ok: false, errors: ['A name', 'with no comma.'] };
      }
      if (locate(dn, PEOPLE)) {
        return { ok: false, existing: true, errors: ['It is taken.'] };
      }
      state.entries[dn] = { entryuuid: ['new-' + (++state.made)],
                            uid: [name] };
      if (options.invent !== false) {
        state.entries[dn].preferredlanguage = ['en'];
      }
      return { ok: true, dn: dn };
    },
    populateVcAttributesAt: function (dn) {
      state.entries[dn].placeofbirthcountry = ['XX'];
    },
    writePerson: write,
    deletePerson: function (id) { return remove(id, PEOPLE); },
    readGroupEntry: function (id) {
      const dn = locate(id, GROUPS);
      return dn ? group(dn) : null;
    },
    allGroupEntries: function () { return dns(GROUPS).map(group); },
    nameUsableInDn: function (name) { return !/[,=+<>#;"\\]/.test(name); },
    groupDnFor: function (name) { return 'cn=' + name + ',' + GROUPS; },
    writeGroupEntry: function (dn, attributes) {
      const gone = (attributes.member || []).filter(function (one) {
        return !state.entries[one];
      });
      if (gone.length) {
        return { ok: false, reason: 'danglingMember', members: gone };
      }
      if ([].concat(attributes.description || [])[0] === 'last') {
        return { ok: false, reason: 'last-security-administrator',
                 errors: ['The last one.'] };
      }
      return write(dn, attributes);
    },
    deleteGroupEntry: function (id) { return remove(id, GROUPS); },
    personBatchStep: function () { return null; },
    inPersonBatch: function (fn) { return fn(); },
    claimCreate: function (what) {
      const name = String(what.username || what.group || '');
      const reason = /^long/.test(name) ? 'name'
        : /^away/.test(name) ? 'store' : /^busy/.test(name) ? 'used' : '';
      return Promise.resolve(reason
        ? { ok: false, reason: reason, message: reason + ' ' + name }
        : { ok: true, settle: function (well) {
          state.settled.push(name + ' ' + well);
        } });
    }
  };
}

function serviceCases() {
  const out = [];
  const add = function (method, url, body, more) {
    out.push(Object.assign({ method: method, url: url,
      body: body === undefined ? '' : typeof body === 'string' ? body
        : JSON.stringify(body), as: 'admin' }, more || {}));
  };
  const get = function (url, more) { add('GET', url, undefined, more); };
  const U = '/Users';
  const G = '/Groups';
  // Reads, sorted, paged, filtered and cut.
  ['/Users', '/Groups', '/Users/id-1', '/Groups/id-11', '/Users/none',
   '/Users/uid=bob,ou=users,dc=x', '/Groups/id-1', '/Groups/none',
   '/Users/a"b', '/Users/a\\b', '/Me', '/Nothing', '/Users/id-1/more', '/',
   '/ServiceProviderConfig', '/ResourceTypes', '/ResourceTypes/User',
   '/ResourceTypes/none', '/Schemas', '/Schemas/' + USER, '/Schemas/none',
   '/Schemas?filter=id eq "x"', '/ResourceTypes?filter=x',
   '/ResourceTypes?count=x'].forEach(function (url) {
    get(url);
  });
  ['sortBy=userName', 'sortBy=userName&sortOrder=descending',
   'sortBy=userName&sortOrder=sideways', 'sortBy=name.familyName',
   'sortBy=title', 'sortBy=title&sortOrder=descending', 'sortBy=emails',
   'sortBy=emails.value', 'sortBy=missing', 'sortBy=meta.created',
   'sortBy=userName&startIndex=2&count=2', 'startIndex=3', 'startIndex=0',
   'startIndex=-4', 'startIndex=99', 'startIndex=x', 'startIndex=1.5',
   'startIndex= 2 ', 'count=0', 'count=-1', 'count=2', 'count=999',
   'count=x', 'count=1e1', 'count=2&count=3', 'count=',
   'filter=userName eq "bob"', 'filter=userName eq "BOB"',
   'filter=userName sw "a"', 'filter=title pr', 'filter=nonsense(',
   'filter=userName gt "b"&sortBy=userName&sortOrder=descending',
   'filter=groups.display eq "staff"', 'filter=active gt true',
   'filter=userName eq "bob" or userName eq "alice"', 'filter=',
   'filter=%20', 'filter=' + 'a'.repeat(4097),
   'filter=userName eq "' + '\\\\'.repeat(9) + '"',
   'attributes=userName', 'attributes=userName,name.givenName',
   'attributes=emails', 'attributes=missing', 'attributes=id',
   'attributes=groups.display', 'attributes=meta', 'attributes=urn:x',
   'attributes=' + ENTERPRISE + ':manager', 'attributes=' + OWN,
   'excludedAttributes=userName', 'excludedAttributes=emails,groups',
   'excludedAttributes=id', 'excludedAttributes=meta',
   'attributes=userName&excludedAttributes=userName',
   'attributes= userName , title '].forEach(function (query) {
    get(U + '?' + query);
    get(U + '/id-1?' + query);
    get(U + '?' + query, { windowed: true });
    if (!/^filter=(groups|active|title|userName)/.test(query)) {
      get(G + '?' + query);
    }
  });
  [undefined, '[', {}, [], { schemas: 'x' }, { schemas: [SEARCH] },
   { schemas: [SEARCH], filter: 'userName eq "bob"' },
   { schemas: [SEARCH], filter: 'displayName eq "staff"' },
   { schemas: [SEARCH], filter: 5 }, { schemas: [SEARCH], count: 'x' },
   { schemas: [SEARCH], count: 1, startIndex: 2 },
   { schemas: [SEARCH], count: 3 }, { schemas: [SEARCH], count: null },
   { schemas: [SEARCH], count: 0 }, { schemas: [SEARCH], startIndex: 0 },
   { schemas: [SEARCH], startIndex: 50 },
   { schemas: [SEARCH], sortBy: 'id' },
   { schemas: [SEARCH], sortBy: 'id', sortOrder: 'descending' },
   { schemas: [SEARCH], sortOrder: 'up' },
   { schemas: [SEARCH], attributes: ['userName', 'displayName'] },
   { schemas: [SEARCH], attributes: 'id' },
   { schemas: [SEARCH], attributes: '' },
   { schemas: [SEARCH], excludedAttributes: ['meta'] }
  ].forEach(function (body) {
    ['/.search', '/Users/.search', '/Groups/.search'].forEach(
      function (url) { add('POST', url, body); });
  });
  // Creates.
  const user = function (name, more) {
    return Object.assign({ schemas: [USER], userName: name,
                           name: { familyName: 'F' } }, more || {});
  };
  const link = function (subject) {
    return { [OWN]: { federationLinks: [{ relationship: 'p', issuer: 'i',
                                          subject: subject }] } };
  };
  const users = [undefined, '[', '5', [], {}, { userName: 'zoe' },
    { schemas: [USER] }, user('zoe'), user(' zoe '), user(''), user(5),
    user('INVALID'), user('alice'), user('ALICE'), user('a,b'),
    user('long'), user('away'), user('busy'), user('zoe', { name: {} }),
    user('zoe', { emails: [{ value: 'z@x', type: 'work' }] }),
    user('zoe', { emails: 'z' }), user('zoe', { preferredLanguage: 'fr' }),
    user('zoe', { title: 'full' }), user('zoe', { title: 'schema' }),
    user('zoe', { title: 'protected' }),
    user('zoe', { title: 'protected-bare' }), user('zoe', link('s2')),
    user('zoe', link('s1')), user('zoe', link('')),
    user('zoe', { [OWN]: { federationLinks: [] } }),
    user('zoe', { [ENTERPRISE]: { manager: { value: 'id-2' } } }),
    user('zoe', { [ENTERPRISE]: { manager: { value: 'boom' } } }),
    user('zoe', { [ENTERPRISE]: { manager: { value: 'nobody' } } }),
    user('zoe', { active: false }), user('zoe', { id: 'mine' }),
    user('zoe', { meta: { resourceType: 'User' } }),
    user('zoe', { displayName: 'Z' }), user('é ü/ö'),
    '{"userName":"zoe","__proto__":{"a":1}}'];
  users.forEach(function (body) {
    add('POST', U, body);
    add('PUT', U + '/id-1', body);
  });
  add('POST', U, user('zoe'), { invent: false });
  add('POST', U + '?attributes=userName', user('zoe'));
  add('POST', U + '?excludedAttributes=id', user('zoe'));
  add('POST', U + '?count=x', user('zoe'));
  add('POST', U, user('zoe'), { limits: { payload: 10, operations: 1 } });
  const group = function (name, more) {
    return Object.assign({ schemas: [
      'urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: name },
      more || {});
  };
  const members = function () {
    return { members: Array.from(arguments).map(function (one) {
      return { value: one };
    }) };
  };
  const groups = [undefined, {}, group('new'), group(' new '), group(''),
    group('staff'), group('a,b'), group('role'), group('secadmins'),
    group('long'), group('away'), group('busy'),
    group('new', members('id-1', 'id-12')), group('new', members('gone')),
    group('new', members('gone', 'uid=lost,ou=users,dc=x')),
    group('new', members('boom')), group('new', members()),
    group('new', { members: 'id-1' }), group('new', { members: [{}] }),
    group('new', { externalId: 'e' }), { members: [] }];
  groups.forEach(function (body) {
    add('POST', G, body);
    add('PUT', G + '/id-11', body);
    add('PUT', G + '/id-13', body);
  });
  add('PUT', U + '/none', user('zoe'));
  add('PUT', U + '/none', user('invalid'));
  add('PUT', G + '/none', group('x'));
  // PATCH.
  const patch = function (operations) {
    return { schemas: [PATCH], Operations: operations };
  };
  const set = function (path, value) {
    return patch([{ op: 'replace', path: path, value: value }]);
  };
  [undefined, {}, patch([]), set('title', 'Mx'), set('title', 'Dr'),
   set('title', 'full'), set('title', 'protected'), set('userName', 'bob'),
   set('userName', 'al'), set('userName', 'invalid'),
   set('name.familyName', ''), set('active', false),
   patch([{ op: 'remove', path: 'emails' }]),
   patch([{ op: 'remove', path: 'name.familyName' }]),
   patch([{ op: 'remove', path: OWN + ':federationLinks' }]),
   set(ENTERPRISE + ':manager', { value: 'id-3' }),
   set(ENTERPRISE, { department: 'New' }),
   patch([{ op: 'remove', path: ENTERPRISE + ':manager' }]),
   patch([{ op: 'move', path: 'title' }]), set('missing', 1),
   patch([{ op: 'add', path: 'emails',
            value: [{ value: 'n@x', type: 'work' }] }])
  ].forEach(function (body) {
    add('PATCH', U + '/id-1', body);
    add('PATCH', '/Me', body, { as: 'alice' });
  });
  add('PATCH', U + '/id-1?attributes=title', set('title', 'Mx'));
  add('PATCH', U + '/none', set('title', 'Mx'));
  add('PATCH', G + '/none', set('displayName', 'Mx'));
  [set('displayName', 'other'), set('displayName', 'role'),
   patch([{ op: 'add', path: 'members', value: [{ value: 'id-2' }] }]),
   patch([{ op: 'add', path: 'members', value: [{ value: 'gone' }] }]),
   patch([{ op: 'remove', path: 'members[value eq "id-1"]' }]),
   patch([{ op: 'remove', path: 'members' }]),
   set('members', [{ value: 'id-2' }])].forEach(function (body) {
    add('PATCH', G + '/id-11', body);
    add('PATCH', G + '/id-13', body);
    add('PATCH', G + '/id-14', body);
    add('PATCH', G + '/id-14', body, { as: 'sec' });
    add('PATCH', G + '/id-13', body, { protect: false });
  });
  // Who may change whom, conditions, and deletes.
  ['id-1', 'id-2', 'id-3', 'id-4', 'id-5', 'id-6', 'id-7', 'none']
    .forEach(function (id) {
      ['admin', 'sec', 'app', 'secapp'].forEach(function (as) {
        [true, false].forEach(function (protect) {
          const who = { as: as, protect: protect };
          add('DELETE', U + '/' + id, undefined, who);
          add('PATCH', U + '/' + id, set('title', 'New'), who);
        });
      });
    });
  ['id-11', 'id-12', 'id-13', 'id-14', 'id-15', 'id-1', 'none']
    .forEach(function (id) {
      ['admin', 'sec'].forEach(function (as) {
        [true, false].forEach(function (protect) {
          add('DELETE', G + '/' + id, undefined,
              { as: as, protect: protect });
        });
      });
    });
  ['PUT', 'PATCH', 'DELETE', 'GET', 'POST'].forEach(function (method) {
    ['*', ' * ', 'W/"1"', ''].forEach(function (value) {
      const body = method === 'PATCH' ? set('title', 'x') : user('alice');
      add(method, method === 'POST' ? U : U + '/id-1', body,
          { ifMatch: value });
    });
    add(method, '/Me', user('alice'), { as: 'alice' });
    add(method, '/Me', user('alice'), { as: 'nobody' });
    add(method, '/Nothing/x', user('alice'));
    add(method, U, user('zoe'), { enabled: false });
  });
  ['DELETE', 'PUT', 'PATCH'].forEach(function (method) {
    add(method, U, {});
    add(method, '/Bulk', {});
  });
  // Bulk.
  const bulk = function (operations, more) {
    return Object.assign({ schemas: [BULK], Operations: operations },
                         more || {});
  };
  const post = function (id, data, path) {
    return { method: 'POST', path: path || U, bulkId: id, data: data };
  };
  const del = function (id) {
    return { method: 'DELETE', path: U + '/' + id };
  };
  [undefined, '[', {}, { schemas: [BULK] }, { schemas: ['x'] },
   { schemas: [BULK, 'x'], Operations: [del('id-1')] }, bulk([]),
   bulk({}), bulk([del('id-1')], { failOnErrors: 'x' }),
   bulk([del('id-1')], { failOnErrors: -1 }),
   bulk([del('id-1')], { failOnErrors: 1.5 }),
   bulk([5]), bulk([{}]), bulk([{ method: 5 }]), bulk([{ method: 'GET' }]),
   bulk([{ method: 'PUT' }]), bulk([{ method: 'PUT', path: 5 }]),
   bulk([{ method: 'PUT', path: '/Other/1' }]),
   bulk([{ method: 'PUT', path: 'xUsers/id-1', data: user('alice') }]),
   bulk([{ method: 'POST', path: U }]),
   bulk([{ method: 'POST', path: U, bulkId: 5 }]),
   bulk([{ method: 'POST', path: U + '/x', bulkId: 'a' }]),
   bulk([{ method: 'PUT', path: U }]), bulk([{ method: 'PATCH', path: U }]),
   bulk([{ method: 'PUT', path: U + '/id-1' }]),
   bulk([{ method: 'PUT', path: U + '/id-1', data: [] }]),
   bulk([post('a', user('zoe'))]), bulk([post('a', user('alice'))]),
   bulk([post('a', user('zoe')), post('b', user('zoe'))]),
   bulk([post('a', user('zoe')), post('b', group('new',
     members('bulkId:a', 'id-1')), G)]),
   bulk([post('a', user('zoe')), post('b', user('yan')),
         post('c', group('new', members('bulkId:a', 'bulkId:b')), G)]),
   bulk([post('b', group('new', members('bulkId:a')), G),
         post('a', user('zoe'))]),
   bulk([post('b', group('new', members('bulkId:a')), G)]),
   bulk([post('a', user('alice')),
         post('b', group('new', members('bulkId:a')), G)]),
   bulk([post('a', user('alice')),
         post('b', group('new', members('bulkId:a')), G)],
        { failOnErrors: 1 }),
   bulk([post('a', user('zoe')), { method: 'PATCH', path: G + '/id-11',
     data: patch([{ op: 'add', path: 'members',
                    value: [{ value: 'bulkId:a' }] }]) }]),
   bulk([{ method: 'put', path: U + '/id-1', data: user('alice') }]),
   bulk([{ method: 'PUT', path: U + '/id-1', data: user('alice') }]),
   bulk([{ method: 'PATCH', path: U + '/id-1', data: set('title', 'N') }]),
   bulk([{ method: 'PATCH', path: U + '/id-1', data: set('title', 'Dr') }]),
   bulk([{ method: 'PATCH', path: U + '/id-1', data: {} }]),
   bulk([del('id-1'), del('id-1'), del('id-2')]),
   bulk([del('id-1'), del('id-1'), del('id-2')], { failOnErrors: 1 }),
   bulk([del('no'), del('id-1'), del('no'), del('id-2')],
        { failOnErrors: 2 }),
   bulk([del('id-1'), post('a', user('alice')),
         post('b', group('new', members('bulkId:a')), G)]),
   bulk([del('id-1'), del('id-2'), del('id-3'), del('id-4'), del('id-5'),
         del('id-6')])].forEach(function (body) {
    add('POST', '/Bulk', body);
  });
  add('POST', '/Bulk', bulk([del('id-1')]),
      { limits: { payload: 10, operations: 5 } });
  return out;
}

const SEARCH = 'urn:ietf:params:scim:api:messages:2.0:SearchRequest';
const BULK = 'urn:ietf:params:scim:api:messages:2.0:BulkRequest';

// Express's own matching, as far as these paths need it: routes in order.
function matching(routes, method, url) {
  for (const route of routes) {
    const names = [];
    const pattern = new RegExp('^' + route.path
      .replace(/[.]/g, '\\.').replace(/\*$/, '(.*)')
      .replace(/:([a-z]+)/g, function (all, name) {
        names.push(name);
        return '([^/]+)';
      }) + '/?$', 'i');
    const found = route.method === method && pattern.exec(url);
    if (found) {
      const params = {};
      names.forEach(function (name, i) {
        params[name] = found[i + 1];
      });
      return { handler: route.handler, params: params };
    }
  }
  return null;
}

async function service(ROOT) {
  const load = function (name) {
    return require(path.join(ROOT, name));
  };
  const state = {};
  const flags = {};
  Object.assign(load('ldap/ldap_server'), fakeDirectory(state));
  const audits = [];
  load('common/audit').audit = function (row) {
    audits.push({ action: row.action, actor: row.actor, target: row.target,
                  summary: row.summary, attributes: row.detail.attributes });
  };
  const stats = load('common/admin_stats');
  stats.identityOf = function (name) { return { key: name }; };
  stats.recordScim = function () {};
  load('ldap/directory_create_claims').refusalMessage = function (held) {
    return held.message;
  };
  const rbac = load('admin-ui/admin_rbac');
  rbac.holdsSecurity = function (name) { return name === 'sec'; };
  rbac.administers = function (name) {
    return ['admin', 'sec'].indexOf(name) >= 0 ? ['realm'] : [];
  };
  const roles = load('common/roles');
  roles.rolesOf = function (who) {
    return who.name === 'secapp' ? ['SECURITY_ADMIN'] : [];
  };
  roles.roleGroupOf = function (name) {
    return /^(cn=)?(role|secadmins)(,|$)/i.test(name) ? 'ROLE' : null;
  };
  const policy = load('common/attribute_policy');
  policy.deriveCommonName = function (held) {
    if (held.cn || held.CN || !held.sn) {
      return false;
    }
    held.cn = ['derived ' + [].concat(held.sn)[0]];
    return true;
  };
  policy.createRefusal = function (held, who) {
    return held.sn ? null : { message: who.uid + ' needs a surname.' };
  };
  policy.editRefusal = function (before, after) {
    return before.sn && !after.sn ? { message: 'It keeps its surname.' }
      : null;
  };
  load('federation/federation').peopleLinkedBy = function (value) {
    return Object.keys(state.entries).filter(function (dn) {
      return (state.entries[dn].federationlink || []).indexOf(value) >= 0;
    }).map(function (dn) {
      return { dn: dn, username: state.entries[dn].uid[0] };
    });
  };
  const links = load('federation/federation_links');
  links.resolveRequest = function (asked) {
    return asked.subject
      ? { ok: true, value: [asked.relationship, asked.issuer,
                            asked.subject].join('|') }
      : { ok: false, code: 'STS-FED-0105', why: 'A link has a subject.' };
  };
  links.parse = function (value) {
    const parts = value.split('|');
    return { relationship: parts[0], issuer: parts[1], subject: parts[2] };
  };
  const config = load('common/config');
  const value = config.value;
  config.value = function (key) {
    return Object.prototype.hasOwnProperty.call(flags, key) ? flags[key]
      : value.apply(config, arguments);
  };
  load('scim/scim_auth').authenticateSpent = function (req, need) {
    if (need === 'none') {
      return Promise.resolve({ ok: true, scheme: 'anonymous', principal: '',
                               anonymous: true });
    }
    return Promise.resolve({ ok: true, scheme: 'basic', principal: req.as,
                             isClient: /app$/.test(req.as), headers: {} });
  };
  const routes = [];
  const app = {};
  ['get', 'post', 'put', 'patch', 'delete'].forEach(function (method) {
    app[method] = function (where, handler) {
      routes.push({ method: method.toUpperCase(), path: where,
                    handler: handler });
    };
  });
  load('scim/scim').registerRoutes(app);
  const out = [];
  let base = '';
  for (const one of serviceCases()) {
    Object.assign(state, { entries: seed(), made: 0, settled: [],
                           windowed: !!one.windowed });
    audits.length = 0;
    const limits = one.limits || { payload: 100000, operations: 5 };
    Object.assign(flags, {
      'scim.enabled': one.enabled !== false,
      'scim.inventOnCreate': one.invent !== false,
      'scim.protectAdministrators': one.protect !== false,
      'scim.maxResults': 5,
      'scim.bulkMaxOperations': limits.operations,
      'scim.bulkMaxPayloadSize': limits.payload,
      'admin.securityAdministratorsGroup': 'secadmins',
      [load('common/security_operations').SECURITY_GROUP_SETTING]:
        'secadmins'
    });
    const cut = one.url.indexOf('?');
    const where = cut < 0 ? one.url : one.url.slice(0, cut);
    const query = {};
    const pairs = cut < 0 ? [] : one.url.slice(cut + 1).split('&')
      .map(function (pair) {
        const at = pair.indexOf('=');
        return [pair.slice(0, at), pair.slice(at + 1).replace(/%20/g, ' ')];
      });
    pairs.forEach(function (pair) {
      query[pair[0]] = pair[0] in query
        ? [].concat(query[pair[0]], pair[1]) : pair[1];
    });
    const found = matching(routes, one.method, '/scim/v2' + where);
    const headers = { host: 'sts.example',
                      'content-type': 'application/scim+json' };
    if (one.ifMatch !== undefined) {
      headers['if-match'] = one.ifMatch;
    }
    const req = { method: one.method, path: '/scim/v2' + where,
      originalUrl: '/scim/v2' + one.url, url: '/scim/v2' + one.url,
      headers: headers, query: query, params: found ? found.params : {},
      body: one.body, protocol: 'https', secure: true, as: one.as,
      get: function (name) { return headers[name.toLowerCase()]; },
      socket: { encrypted: true } };
    base = load('common/helpers').baseUrlOf(req);
    const answer = found && await new Promise(function (resolve) {
      const got = { status: 0, location: null };
      const res = { headersSent: false,
        set: function (name, text) {
          if (name === 'Location') {
            got.location = text;
          }
          return res;
        },
        status: function (n) { got.status = n; return res; },
        type: function () { return res; },
        end: function (text) {
          got.body = text;
          got.code = codeOf(res) || null;
          resolve(got);
        } };
      const timer = setTimeout(function () {
        resolve({ hung: true });
      }, 2000);
      timer.unref();
      found.handler(req, res);
    });
    out.push({ asked: Object.assign({}, one, { where: where, query: pairs,
                                               limits: limits }),
               answer: answer, audits: copy(audits),
               settled: state.settled.slice(0),
               entries: copy(state.entries) });
  }
  return { base: base, cases: out };
}

// ---------------------------------------------------------------------------
// The turnstile: every scheme, well shown and badly. A case is a story: its
// steps share the nonces and challenges handed out. Randomness is the count
// of the calls for it, so a step can use a nonce an earlier one was given.
// ---------------------------------------------------------------------------

const ORIGIN = 'https://sts.example:8443';

function filled(n, bytes) {
  return Buffer.alloc(bytes, n);
}

function hashed(name, text) {
  return crypto.createHash(name).update(text, 'utf8').digest('hex');
}

// A Digest credential over the n-th value the service drew.
function digestOf(n, more) {
  const p = Object.assign({ username: 'alice', realm: 'SCIM',
    nonce: filled(n, 18).toString('base64'), uri: '/scim/v2/Users',
    qop: 'auth', nc: '00000001', cnonce: 'c', algorithm: 'SHA-256',
    password: 'shared', method: 'GET' }, more || {});
  const name = { 'SHA-256': 'sha256', 'SHA-512-256': 'sha512-256',
                 MD5: 'md5' }[p.algorithm.replace(/-sess$/i, '')
                 .toUpperCase()] || 'sha256';
  const h = function (text) { return hashed(name, text); };
  let ha1 = h(p.username + ':' + p.realm + ':' + p.password);
  if (/-sess$/i.test(p.algorithm)) {
    ha1 = h(ha1 + ':' + p.nonce + ':' + p.cnonce);
  }
  const ha2 = h(p.method + ':' + p.uri);
  const response = p.response !== undefined ? p.response
    : p.qop ? h([ha1, p.nonce, p.nc, p.cnonce, 'auth', ha2].join(':'))
      : h([ha1, p.nonce, ha2].join(':'));
  const out = [];
  ['username', 'realm', 'nonce', 'uri', 'cnonce', 'userhash']
    .forEach(function (key) {
      if (p[key] !== undefined && p[key] !== null) {
        out.push(key + '="' + p[key] + '"');
      }
    });
  ['algorithm', 'qop', 'nc'].forEach(function (key) {
    if (p[key]) {
      out.push(key + '=' + p[key]);
    }
  });
  out.push('response="' + response + '"');
  return 'Digest ' + out.join(', ');
}

function hobaOf(n, keys, more) {
  const p = Object.assign({ kid: 'k1', nonce: 'n1', origin: ORIGIN,
    realm: 'SCIM', challenge: filled(n, 16).toString('base64url'),
    key: keys.own.privateKey, alg: '0' }, more || {});
  const tbs = [p.nonce, p.alg, p.origin, p.realm, p.kid, p.challenge]
    .map(function (one) {
      return Buffer.byteLength(one) + ':' + one;
    }).join('');
  const signature = crypto.sign('sha256', Buffer.from(tbs), p.key)
    .toString('base64url');
  return 'HOBA result="' + [p.kid, p.challenge, p.nonce,
                            p.signature || signature].join('.') + '"';
}

function basicOf(text) {
  return 'Basic ' + Buffer.from(text).toString('base64');
}

function tokenOf(claims, more) {
  const said = Object.assign({ scheme: 'bearer', verified: true,
    claims: Object.assign({ typ: 'Bearer', jti: 'j', scope:
      'scim:read scim:write', client_id: 'app' }, claims) }, more || {});
  return (said.scheme === 'dpop' ? 'DPoP ' : 'Bearer ') +
    Buffer.from(JSON.stringify(said)).toString('base64url');
}

function authCases(keys) {
  const out = [];
  const add = function (steps, more) {
    out.push(Object.assign({ steps: [].concat(steps).map(function (one) {
      return Object.assign({ method: 'GET', target: '/scim/v2/Users',
        need: 'read', at: 0 }, typeof one === 'string'
        ? { authorization: one } : one);
    }) }, more || {}));
  };
  const none = {};
  const product = { flags: { verifiesCredentials: true,
    opensTestControls: false, autoCreates: false,
    restrictsUnscopedPeople: true } };
  // Nothing, and nothing this service offers.
  [{}, product, { settings: { 'scim.authDiscovery': true } },
   { settings: { 'scim.digestMd5': true } },
   { settings: { 'scim.authRealm': ' a "b" é ', 'scim.scopeRead': 'r',
                 'scim.scopeWrite': 'w' } },
   { settings: { 'scim.authRealm': '"é"' } },
   { settings: { 'scim.authBearer': false, 'scim.authBasic': false,
                 'scim.authDigest': false, 'scim.authHoba': false,
                 'scim.authCookie': false, 'scim.authClientCert': false } },
   { settings: { 'scim.authBasic': false } }].forEach(function (more) {
    ['none', 'read', 'write'].forEach(function (need) {
      [none, { authorization: 'Negotiate x' }, { authorization: ' ' },
       { authorization: 'Digest x' }, { authorization: basicOf('alice:x') },
       { authorization: tokenOf({}) },
       { cookie: '{"id":"s1","username":"alice","acr":"2"}' }
      ].forEach(function (step) {
        add(Object.assign({ need: need }, step), more);
      });
    });
  });
  // Tokens.
  [{}, { username: 'bob', sub: 'x' }, { sub: 'app' },
   { sub: 'urn:sts:client:app' }, { sub: 'urn:uuid:alice' },
   { sub: 'urn:uuid:other' }, { sub: 'x', client_id: '' }, { sub: '' },
   { typ: 'Refresh' }, { typ: undefined }, { jti: 'revoked' },
   { scope: 'scim:read' }, { scope: 'scim:write' }, { scope: '' },
   { scope: 'scim:readwrite' }, { scope: undefined },
   { client_id: 'undeclared' }, { client_id: undefined }, { sub: ' ' }
  ].forEach(function (claims) {
    ['read', 'write', 'none'].forEach(function (need) {
      add({ authorization: tokenOf(claims), need: need });
      add({ authorization: tokenOf(claims, { scheme: 'dpop',
        jkt: 'abcdefghijklmnopq' }), need: need }, product);
    });
  });
  add(tokenOf({}, { verified: false }));
  add([tokenOf({}, { refuse: { status: 401, code: 'STS-OAUTH-0002',
    headers: { 'WWW-Authenticate': 'DPoP error="invalid_token"' },
    body: { error: 'invalid_token', error_description: 'Too old.' } } })]);
  add([tokenOf({}, { refuse: { body: {} } })]);
  // Basic.
  ['alice:x', 'alice:', ':x', ' :x', 'alice', '', 'a:b:c', ' alice :x',
   'alice:invalid', 'alice:wrong', 'alice:app', 'blocked:x', 'denied:x',
   'nosession:x', 'uncounted:x', 'é:x'].forEach(function (text) {
    add(basicOf(text));
    add(Object.assign({ authorization: basicOf(text), need: 'write' }),
        product);
  });
  ['Basic', 'Basic ', 'basic ' + Buffer.from('a:b').toString('base64'),
   'BASIC   ' + Buffer.from('a:b').toString('base64url') + '==',
   'Basic YTpiYQ', 'Basic YTpiYR==', 'Basic *&^', 'Basic YT pi',
   'Basic /zo/', '  Basic YTpi  '].forEach(function (header) {
    add(header);
  });
  // Digest: a first answer hands out the nonce drawn first.
  const digests = [{}, { password: 'other' }, { algorithm: 'SHA-512-256' },
    { algorithm: 'SHA-256-sess' }, { algorithm: 'sha-256' },
    { algorithm: 'MD5' }, { algorithm: 'MD5-sess' }, { algorithm: 'SHA-1' },
    { algorithm: '' }, { qop: 'auth-int' }, { qop: 'AUTH' }, { qop: '' },
    { nc: '' }, { cnonce: '' }, { cnonce: null }, { username: '' },
    { username: ' alice ' }, { nonce: '' }, { nonce: 'made-up' },
    { response: '' }, { response: 'ABC' }, { uri: '/scim/v2/Groups' },
    { uri: '' }, { uri: null }, { userhash: 'true' }, { userhash: 'TRUE' },
    { userhash: 'false' }, { method: 'POST' }, { realm: 'Other' },
    { username: 'a\\"b' }, { username: 'denied' }];
  digests.forEach(function (more) {
    [{}, { settings: { 'scim.digestMd5': true } }].forEach(function (how) {
      add([none, digestOf(1, more)], how);
    });
  });
  add([none, digestOf(1, { response: digestOf(1)
    .split('response="')[1].slice(0, -1).toUpperCase() })]);
  add([none, digestOf(1), digestOf(1), digestOf(1, { nc: '00000002' }),
       digestOf(1, { nc: '00000002', cnonce: 'd' })]);
  add([none, { authorization: digestOf(1), at: 299000 },
       { authorization: digestOf(1, { nc: '2' }), at: 300000 },
       { authorization: digestOf(1, { nc: '3' }), at: 300001 },
       { authorization: digestOf(1, { nc: '4' }), at: 300002 }]);
  add([none, none, none, none, digestOf(1), digestOf(10)],
      { settings: { 'scim.maxDigestNonces': 2 } });
  add([none, digestOf(1)], { cluster: 'used' });
  add([none, digestOf(1)], { cluster: 'away' });
  add([none, digestOf(1)], product);
  ['Digest', 'Digest username=alice', 'Digest username="a, b", nonce="',
   'Digest a==,b="c\\"d"', 'Digest nonce="x" username="y" response=z']
    .forEach(function (header) {
      add([none, header]);
    });
  // HOBA: the challenge is the third value the first answer draws.
  const hobas = [{}, { nonce: 'n2' }, { kid: 'k2' }, { kid: 'k3' },
    { kid: 'kec' }, { kid: 'kbad' }, { kid: 'none' },
    { key: keys.other.privateKey }, { origin: 'https://sts.example' },
    { origin: 'http://sts.example:8443' }, { realm: 'x' }, { alg: '1' },
    { challenge: 'made-up' }, { signature: '***' }, { signature: 'AAAA' },
    { nonce: '' }, { nonce: 'a.b' }];
  hobas.forEach(function (more) {
    add([none, hobaOf(3, keys, more)]);
  });
  [['https://sts.example', 'https://sts.example:443'],
   ['http://sts.example/realm/a', 'http://sts.example:80'],
   ['HTTPS://sts.example:1/x', 'https://sts.example:1']]
    .forEach(function (pair) {
      add([none, hobaOf(3, keys, { origin: pair[1] })], { base: pair[0] });
    });
  add([none, hobaOf(1, keys)], product);
  add([none, hobaOf(3, keys), hobaOf(3, keys),
       hobaOf(3, keys, { nonce: 'n2' })]);
  add([none, { authorization: hobaOf(3, keys), at: 300000 },
       { authorization: hobaOf(3, keys, { nonce: '2' }), at: 300001 },
       { authorization: hobaOf(3, keys, { nonce: '3' }), at: 300002 }]);
  add([none, hobaOf(3, keys), hobaOf(3, keys, { nonce: '2' }),
       hobaOf(3, keys, { nonce: '3' }), hobaOf(3, keys)],
      { settings: { 'scim.maxHobaSeen': 2 } });
  add([none, none, none, hobaOf(3, keys), hobaOf(9, keys)],
      { settings: { 'scim.maxHobaChallenges': 2 } });
  add([none, hobaOf(3, keys)], { cluster: 'used' });
  add([none, hobaOf(3, keys)], { cluster: 'away' });
  ['HOBA', 'HOBA result=a.b.c', 'HOBA result="a.b.c.d.e"',
   'HOBA result="..."'].forEach(function (header) {
    add([none, header]);
  });
  // A session, and a certificate.
  ['{"id":"s1","username":"alice","acr":""}', '{"id":"s1","username":" "}',
   '{"id":"s1","username":"denied","acr":"1"}'].forEach(function (cookie) {
    add({ cookie: cookie });
    add({ cookie: cookie, authorization: 'Other x' });
    add({ cookie: cookie, need: 'write' }, product);
  });
  [{ kind: 'none' }, { kind: 'revoked', code: 'STS-PKI-0117' },
   { kind: 'revoked' }, { kind: 'notStored' }, { kind: 'storedTwice' },
   { kind: 'refused' }, { kind: 'unknown' },
   { kind: 'application', name: 'app', fingerprint: 'AB' },
   { kind: 'application', name: 'undeclared' },
   { kind: 'stored', name: 'alice', dn: 'uid=alice', fingerprint: 'AB' },
   { kind: 'stored', name: 'alice', dn: '' },
   { kind: 'subject', dn: 'CN=x', fingerprint: 'AB' },
   { kind: 'subject', dn: 'CN=x' }, { kind: 'subject', dn: '' }
  ].forEach(function (certificate) {
    [{}, product].forEach(function (more) {
      ['none', 'read', 'write'].forEach(function (need) {
        add({ certificate: certificate, need: need }, more);
      });
      add({ certificate: certificate, authorization: 'Other x' }, more);
    });
  });
  // Registering a HOBA key, and using it.
  const pem = function (key) {
    return key.export({ type: 'spki', format: 'pem' });
  };
  const register = function (more) {
    return Object.assign({ register: Object.assign({
      pub: pem(keys.other.publicKey), kid: 'new', username: 'bob' },
    more || {}) });
  };
  const as = function (step, name, authenticated) {
    return Object.assign({ cookie: JSON.stringify({ id: 's', username: name,
      acr: '1', authenticated: authenticated }) }, step);
  };
  const registrations = [register(), register({ pub: '' }),
    register({ pub: 'junk' }), register({ pub: pem(keys.ec.publicKey) }),
    register({ pub: pem(keys.pss.publicKey) }), register({ kid: '' }),
    register({ kid: 'a.b' }), register({ kid: 'a b' }),
    register({ kid: ' new ' }), register({ kid: 'k1' }),
    register({ kid: 'k1', username: 'alice' }), register({ username: '' }),
    register({ username: ' ' }), register({ username: 'zoe' }),
    register({ username: 'a,b' }), as(register(), 'bob', true),
    as(register(), 'BOB', true), as(register(), 'alice', true),
    as(register(), 'bob', false), as(register({ username: '' }), 'bob', true),
    as(register({ username: 'zoe' }), 'zoe', true)];
  registrations.forEach(function (step) {
    add(step);
    add(step, product);
  });
  add([none, register(), hobaOf(3, keys, { kid: 'new',
    key: keys.other.privateKey }), register({ pub: pem(keys.own.publicKey) }),
  hobaOf(3, keys, { kid: 'new', nonce: '2', key: keys.other.privateKey }),
  hobaOf(3, keys, { kid: 'new', nonce: '3' })]);
  add(register(), { settings: { 'scim.authHoba': false } });
  return out;
}

async function auth(ROOT) {
  const load = function (name) {
    return require(path.join(ROOT, name));
  };
  const { ScimAuth } = load('scim/scim_auth');
  const pair = function (kind, options) {
    return crypto.generateKeyPairSync(kind, options);
  };
  const keys = { own: pair('rsa', { modulusLength: 2048 }),
                 other: pair('rsa', { modulusLength: 2048 }),
                 ec: pair('ec', { namedCurve: 'P-256' }),
                 pss: pair('rsa-pss', { modulusLength: 2048 }) };
  const der = function (key) {
    return key.export({ type: 'spki', format: 'der' }).toString('base64');
  };
  const held = ['k1 ' + der(keys.own.publicKey),
                'k2 ' + der(keys.other.publicKey),
                'kec ' + der(keys.ec.publicKey), 'kbad AAAA'];
  const state = {};
  let one = null;
  let step = null;
  let now = 0;
  const seen = [];
  const hashes = {};
  const errorCodes = load('common/error_codes');
  const real = load('common/crypto');
  let drawn = 0;
  const stsCrypto = Object.assign({}, real, {
    randomBytes: function (n) { return filled(++drawn, n); },
    httpDigestHash: function (name, text) {
      const hex = real.httpDigestHash(name, text);
      if (name !== 'sha256') {
        hashes[name + ' ' + text] = hex;
      }
      return hex;
    }
  });
  const flag = function (name, or) {
    return function () {
      return one.flags && name in one.flags ? one.flags[name] : or;
    };
  };
  const mode = Object.assign({}, load('common/mode'), {
    verifiesCredentials: flag('verifiesCredentials', false),
    opensTestControls: flag('opensTestControls', true),
    autoCreates: flag('autoCreates', true),
    restrictsUnscopedPeople: flag('restrictsUnscopedPeople', false),
    gatesScim: function () { return true; },
    valueInForce: function (key) { return config.value(key); }
  });
  const BASE = { 'scim.authDiscovery': false, 'scim.digestMd5': false,
    'scim.digestPassword': 'shared', 'scim.digestNonceSeconds': 300,
    'scim.hobaMaxAgeSeconds': 300, 'scim.maxDigestNonces': 100,
    'scim.maxHobaChallenges': 100, 'scim.maxHobaSeen': 100 };
  const config = { value: function (key) {
    return Object.assign({}, BASE, one.settings || {})[key];
  } };
  const verify = function (username, password) {
    return password === 'invalid' ? { ok: false, reason: 'reserved-refusal' }
      : password === 'wrong' ? errorCodes.mark({ ok: false, reason: 'no' },
                                               'STS-SCIM-0036')
        : password === 'app' ? { ok: true, reason: 'app-password',
                                 appPassword: { name: 'mail' } }
          : { ok: true };
  };
  const sessionOf = function (req) {
    if (!req.headers.cookie) {
      return null;
    }
    const said = JSON.parse(req.headers.cookie);
    return { id: said.id, acr: said.acr, authenticated: said.authenticated,
             user: { username: said.username } };
  };
  const gateOf = function (c) {
    return { revoked: { ok: true }, notStored: { ok: false,
      error: 'NOT_STORED', why: 'nowhere' },
    storedTwice: { ok: false, error: 'STORED_TWICE', why: 'twice' },
    refused: { ok: false, error: 'OTHER', why: 'other' },
    application: { ok: true, identity: { accepted: true,
      kind: 'application', username: c.name } },
    stored: { ok: true, identity: { accepted: true, stored: true,
      kind: 'person', username: c.name, dn: c.dn } },
    subject: { ok: true } }[c.kind];
  };
  const directory = fakeDirectory(state);
  directory.personsHolding = function (name) {
    return directory.allPersons().filter(function (entry) {
      return entry.attributes[name.toLowerCase()];
    });
  };
  const websecurity = load('common/websecurity');
  websecurity.doorBlocked = function (door, req, name) {
    return name === 'blocked' ? {} : null;
  };
  ['doorFailed', 'doorSucceeded'].forEach(function (act) {
    websecurity[act] = function (door, req, name) {
      seen.push(act + ' ' + name);
    };
  });
  load('common/helpers').nameForSubject = function (sub) {
    return sub === 'urn:uuid:alice' ? 'alice' : '';
  };
  load('admin-ui/admin_rbac').rolesOf = function (name) {
    return { groups: [{ cn: 'g-' + name }] };
  };
  load('ssf/account_signals').credentialChanged = function (row) {
    seen.push('signal ' + row.username + ' ' + row.changeType);
  };
  const RealDate = Date.now;
  Date.now = function () { return now; };
  const out = [];
  try {
    for (one of authCases(keys)) {
      Object.assign(state, { entries: seed(), made: 0, settled: [] });
      state.entries['uid=alice,' + PEOPLE].hobapublickey = held.slice(0);
      drawn = 0;
      const turnstile = new ScimAuth(Object.assign(ScimAuth.defaultDeps(), {
        stsCrypto: stsCrypto, mode: mode, config: config,
        directory: directory,
        credentials: { verify: verify,
          verifyAsync: function (username, password) {
            return Promise.resolve(verify(username, password));
          } },
        baseUrlOf: function () { return one.base || ORIGIN; },
        dpop: { presentedAccessToken: function (req, res) {
          const said = JSON.parse(Buffer.from(
            req.headers.authorization.split(' ')[1], 'base64url')
            .toString());
          const no = said.refuse;
          if (!no) {
            return said;
          }
          if (no.code) {
            errorCodes.mark(res, no.code);
          }
          Object.keys(no.headers || {}).forEach(function (name) {
            res.set(name, no.headers[name]);
          });
          if (no.status) {
            res.status(no.status);
          }
          res.json(no.body);
          return null;
        } },
        stats: { isRevoked: function (jti) { return jti === 'revoked'; },
          recordAuthentication: function (row) {
            if (row.presented === 'uncounted') {
              throw new Error('no');
            }
            seen.push(['recorded', row.presented, row.method,
                       row.amr.join(' '), row.note].join(' | '));
          } },
        authn: { sessionOf: sessionOf,
          startSession: function (res, name, amr, acr, protocol, options) {
            if (name === 'nosession') {
              throw new Error('no');
            }
            seen.push(['session', name, options.key, options.application]
              .join(' | '));
            return { id: 'sid-' + name, user: { username: name } };
          } },
        accessGate: { RESOURCE: { SCIM: 'scim' },
          ACTION: { READ: 'read', WRITE: 'write' },
          check: function (asked) {
            seen.push(['asked', asked.action, asked.subject.name,
              (asked.requiredRoles || []).join(' '),
              (asked.subject.groups || []).join(' '),
              asked.subject.sessionId || '', asked.context.method,
              asked.context.path, asked.context.scheme].join(' | '));
            return asked.subject.name === 'denied'
              ? { allowed: false, why: 'Not today.' } : { allowed: true };
          } },
        tlsServer: { dnRfc4514: function (subject) { return subject.dn; } },
        audit: { failure: function (code, row) {
          seen.push(['audit', code, row.target, row.summary].join(' | '));
        } },
        clusterClaims: { claim: function () {
          return Promise.resolve(one.cluster
            ? { ok: false, reason: one.cluster, why: 'gone' }
            : { ok: true });
        } },
        scopePolicy: { declares: function (application) {
          return application === 'app';
        } },
        loadTlsClientCertificates: function () {
          return { checkSocket: function () {
            if (step.certificate.kind === 'unknown') {
              throw new Error('no');
            }
            return gateOf(step.certificate);
          } };
        },
        digestNonces: new Map(), digestCounts: new Map(),
        hobaChallenges: new Map(), hobaSeen: new Map()
      }));
      const answers = [];
      for (step of one.steps) {
        now = 1000000 + step.at;
        seen.length = 0;
        const c = step.certificate;
        const headers = {};
        ['authorization', 'cookie'].forEach(function (name) {
          if (step[name] !== undefined) {
            headers[name] = step[name];
          }
        });
        const req = { method: step.method, originalUrl: step.target,
          url: step.target, headers: headers,
          certificateRevocation: c && c.kind === 'revoked'
            ? (c.code ? errorCodes.mark({ refused: true, why: 'gone' },
                                        c.code)
              : { refused: true, why: 'gone' }) : null,
          socket: c && c.kind !== 'none' ? { authorized: true,
            getPeerCertificate: function () {
              return { subject: { dn: c.dn === undefined ? 'CN=other'
                                    : c.dn },
                       fingerprint256: c.fingerprint };
            } } : {} };
        if (step.register) {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          req.body = new URLSearchParams(step.register).toString();
        }
        const answer = step.register ? turnstile.registerHobaKey(req)
          : await turnstile.authenticateSpent(req, step.need);
        answers.push({ answer: copy(answer), code: codeOf(answer) || null,
                       seen: seen.slice(0), entries: step.register
                         ? copy(state.entries) : undefined });
      }
      const published = turnstile.schemesForConfig(ORIGIN).concat(
        turnstile.schemesBeyondTheCanonicalList(ORIGIN));
      out.push(Object.assign({}, one, { answers: answers,
        published: published, primary: turnstile.primarySchemeId(),
        describes: turnstile.describe() }));
    }
  } finally {
    Date.now = RealDate;
  }
  return { origin: ORIGIN, hashes: hashes, held: held, cases: out };
}

function seeded(seed) {
  let x = seed >>> 0;
  return function (n) {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    return (x >>> 8) % n;
  };
}

// ---------------------------------------------------------------------------
// The outbound client: what is asked of a service provider, one request
// after another, and what is remembered. The service provider is a script
// that answers by the seed; its answers are kept in the order they were
// given, which is all the replay needs.
// ---------------------------------------------------------------------------

function uuidOf(n) {
  return '00000000-0000-4000-8000-0000000000' + (n < 10 ? '0' : '') + n;
}

function clientSeed(pick) {
  const out = {};
  ['ann', 'ben', 'cat', 'boss', 'root', 'doubt'].forEach(function (name, n) {
    const held = { entryuuid: [uuidOf(n + 1)], uid: [name], cn: [name],
                   sn: ['Sn'] };
    if (pick(2)) {
      held.mail = [name + '@x', 'b@x'].slice(0, 1 + pick(2));
    }
    if (pick(3) === 0) {
      held.manager = ['uid=' + ['ann', 'ben', 'none'][pick(3)] + ',' +
                      PEOPLE];
      held.departmentnumber = ['D'];
    }
    if (pick(3) === 0) {
      held.badge = ['B"1', ' '];
      held.shoesize = [['42', 'many', '-7'][pick(3)]];
      held.remote = ['TRUE', 'false'];
      held.hired = ['20260102'];
    }
    if (pick(8) === 0) {
      held.stsaccountdisabled = ['TRUE'];
      held.pwdaccountlockedtime = ['000001010000Z'];
    }
    out['uid=' + name + ',' + PEOPLE] = held;
  });
  const people = Object.keys(out);
  ['staff', 'admins', 'odd', 'empty'].forEach(function (name, n) {
    const held = { entryuuid: [uuidOf(n + 11)], cn: [name] };
    const members = name === 'empty' ? [] : people.filter(function () {
      return pick(2);
    });
    if (name === 'staff' && pick(2)) {
      members.push('cn=odd,' + GROUPS, 'uid=gone,' + PEOPLE);
    }
    if (members.length) {
      held.member = members;
    }
    out['cn=' + name + ',' + GROUPS] = held;
  });
  return out;
}

function clientOf(pick) {
  const one = function (list) { return list[pick(list.length)]; };
  const id = one(['app', 'app', 'App Two']);
  return { id: id, identifier: id, dn: '', enabled: pick(30) !== 0,
    baseUrl: one(['https://sp.example/scim/v2', 'https://sp.example/scim//',
                  'http://sp.example:8080']),
    authMethod: one(['basic', 'basic', 'oauth2', 'none']), username: 'us:er',
    passwordSet: true, tokenEndpoint: one(['https://as.example/token',
      'https://as.example/token', 'http://as.example/token']),
    oauthClientId: 'cl ient', oauthClientSecretSet: true,
    oauthClientAuth: one(['client_secret_basic', 'client_secret_post']),
    oauthScope: one(['', 'a b']), oauthResource: one(['', 'https://sp/']),
    tlsSource: one(['none', 'none', 'uploaded']), tlsCertificate: 'PEM',
    tlsPrivateKeySet: true, caCertificates: '',
    scopeMode: one(['all', 'all', 'groups', 'filter']),
    scopeGroups: one([['staff'], ['STAFF', 'x'], [' cn=Staff,' + GROUPS]]),
    scopeFilter: one(['(mail=*)', '(uid=ANN)', '(|(cn=ann)(cn=boss))',
                      '(userPassword=*)', '(entryDN=uid=ben,' + PEOPLE + ')',
                      '(cn~=ann)']),
    groupMode: one(['none', 'all', 'all', 'selected', 'member-groups']),
    groups: one([['staff', 'admins'], ['cn=odd,' + GROUPS], ['none']]),
    deprovision: one(['deactivate', 'delete']),
    reconcileMinutes: one(['0', '5', '60']),
    maxRequestsPerSecond: '', jurisdiction: '', cells: [] };
}

function providerOf(pick, state) {
  const one = function (list) { return list[pick(list.length)]; };
  const odd = function (n) { return pick(n) === 0; };
  const json = function (status, body, headers) {
    return { status: status, headers: headers || {},
             text: typeof body === 'string' ? body : JSON.stringify(body) };
  };
  const wrong = function (status, type) {
    return json(status, { status: one([String(status), status, '418', 'x']),
      scimType: type || one([undefined, 'invalidValue', 'no good', '9x']) },
    odd(3) ? { 'retry-after': one(['7', '-5', 'Fri, 09 Oct 2026 08:54:20 GMT',
                                   'soon', '99999999']) } : {});
  };
  const features = { patch: pick(3) > 0, filter: pick(4) > 0,
                     etag: pick(2) > 0, custom: pick(2) > 0 };
  const failing = odd(6) ? 3 : 14;
  const etag = function () {
    return one([{}, { etag: 'W/"' + pick(9) + '"' }]);
  };
  const resource = function (id) {
    return { schemas: [USER], id: id, displayName: one(['staff', 'x']),
             userName: 'ann', active: true, groups: [{ value: 'g' }],
             meta: one([{ version: 'W/"m' + pick(9) + '"' }, {}]),
             members: ['r1', 'r2', 'r3', 'x"9', ''].filter(function () {
               return pick(2);
             }).map(function (value) { return { value: value }; }) };
  };
  return function (options) {
    const at = options.path;
    if (/token$/.test(at)) {
      return odd(9) ? one([wrong(401), json(200, {}), json(200, 'no json'),
                           { kind: 'timeout', why: 'no answer in 5ms' }])
        : json(200, { access_token: 'T' + state.replies.length,
                      expires_in: one([undefined, 30, '600', 3600, 'x']) });
    }
    if (odd(failing)) {
      return one([{ kind: 'network', why: 'reset' },
                  { kind: 'timeout', why: 'no answer in 5ms' },
                  wrong(500), wrong(503), wrong(429), wrong(401), wrong(403),
                  wrong(404), wrong(400), wrong(302)]);
    }
    if (/ServiceProviderConfig$/.test(at)) {
      return odd(20) ? json(200, one(['', '[]', '"x"', 'null', '{}']))
        : json(200, { patch: { supported: features.patch },
            filter: { supported: features.filter,
                      maxResults: one([0, 2, '3', 200, null]) },
            etag: { supported: features.etag } });
    }
    if (/ResourceTypes$/.test(at)) {
      const user = { name: 'User', endpoint: one(['/Users', 'People']),
        schemaExtensions: [].concat(
          features.custom ? [{ schema: CUSTOM, required: odd(3) }] : [],
          odd(4) ? [{ schema: ENTERPRISE, required: true }] : [],
          odd(12) ? [{ schema: 'urn:x', required: true }] : []) };
      const group = { id: 'Group', endpoint: '/Groups' };
      return json(200, one([{ Resources: [user, group] }, [user, group],
                            { Resources: [user, { name: 'Other' }] }]));
    }
    if (/Schemas/.test(at)) {
      const doc = { id: CUSTOM, attributes: [
        { name: 'Badge', type: 'string' },
        { name: 'shoeSize', type: one(['integer', 'decimal', 'string']) },
        { name: 'remote', type: one(['boolean', 'string']),
          multiValued: pick(3) > 0 },
        { name: 'hired', type: one(['dateTime', undefined, 'boolean']) },
        { name: 'fixed', type: 'string', mutability: 'readOnly' },
        { name: 'deep', type: 'complex' }].slice(pick(3)) };
      return /Schemas\//.test(at)
        ? (odd(3) ? wrong(404) : json(200, odd(9) ? { id: 'x' } : doc))
        : json(200, one([{ Resources: [doc] }, [doc], { Resources: [] }]));
    }
    if (options.method === 'GET' && /startIndex=\d+&count=\d+/.test(at) &&
        !/filter=(externalId|userName|displayName)%20eq/.test(at)) {
      if (odd(9)) {
        return wrong(400, 'tooMany');
      }
      const list = [1, 2, 3, 4, 5, 6, 11, 12, 13, 14, 40].filter(
        function () { return pick(3) === 0; }).map(function (n) {
        return { id: one(['r' + n, 'r' + n, '']),
                 externalId: odd(6) ? 'x' : uuidOf(n) };
      });
      return json(200, one([{ Resources: list, totalResults: list.length },
                            { Resources: list },
                            { Resources: [], totalResults: 0 }]));
    }
    if (options.method === 'GET' && /filter=/.test(at)) {
      return odd(12) ? wrong(400, 'tooMany')
        : json(200, { Resources: ['r1', 'r2'].slice(0, one([0, 0, 1, 1, 1,
                                                            1, 2]))
          .map(function (id) {
            return Object.assign(resource(id), odd(3)
              ? { externalId: uuidOf(1 + pick(3)) } : {});
          }) });
    }
    if (options.method === 'GET') {
      return json(200, resource('r1'), etag());
    }
    if (options.method === 'POST') {
      return one([json(201, resource('n' + state.replies.length), etag()),
                  json(201, resource('n' + state.replies.length), etag()),
                  wrong(409, 'uniqueness'), wrong(409, 'uniqueness'),
                  odd(4) ? json(201, {}) : json(201, resource('z')),
                  wrong(409, odd(3) ? 'mutability' : 'uniqueness')]);
    }
    return one([json(200, resource('r1'), etag()), json(204, ''),
                json(200, resource('r1'), etag()),
                odd(2) ? wrong(412) : wrong(400, 'invalidVers'),
                odd(3) ? wrong(404) : json(200, resource('r1'), etag())]);
  };
}

function ruleCases(clients, Rules, ScimClients) {
  const base = clientOf(function () { return 0; });
  const odd = { baseUrl: ['', ' ', 'x', 'https://u:p@h/', 'https://u@h/',
    'https://h/?q', 'https://h/?', 'https://h/#f', 'https://h/#', 'ftp://h/',
    'http://h/', ' https://h ', '//h', 'https://'],
  authMethod: ['none', 'bearer', 'oauth2', ''], username: [''],
  passwordSet: [false], scopeMode: ['groups', 'filter', 'x'],
  scopeFilter: ['', '(', 'x', '(a=b)', '(&(a=b)(c=*))'], groupMode: ['x',
    'selected'], deprovision: ['', 'x'], tlsSource: ['issued', 'uploaded',
    'x'], reconcileMinutes: ['', '-1', '1.5', '525600', '525601', 'x', ' 1'],
  maxRequestsPerSecond: ['0', '1', '100000', '100001', 'x', '-1'] };
  const variants = [base];
  Object.keys(odd).forEach(function (name) {
    odd[name].forEach(function (value) {
      variants.push(Object.assign({}, base, { [name]: value }));
      variants.push(Object.assign({}, base, { authMethod: 'oauth2',
        scopeMode: 'filter', tokenEndpoint: String(odd.baseUrl[
          variants.length % odd.baseUrl.length]), oauthClientId: '',
        oauthClientSecretSet: false, oauthClientAuth: 'x',
        tlsSource: 'issued', tlsCertificate: '', scopeGroups: [],
        groups: [] }, { [name]: value }));
    });
  });
  const states = [];
  const pick = seeded(99);
  for (let i = 0; i < 60; i++) {
    const make = function () {
      return { failures: pick(3), pausedUntil: pick(3), probe: ['', 'a',
        'b'][pick(3)], probeAt: pick(3), run: pick(2),
      lastReconcileAt: pick(2), lastReconcile: [null, { ok: true },
        { ok: false }][pick(3)] };
    };
    const mine = make();
    const theirs = make();
    states.push({ mine: mine, theirs: theirs,
                  merged: ScimClients.mergePause(mine, theirs) });
  }
  const bodies = [null, 5, 'x', [], {}, { status: '409' }, { status: 409 },
    { status: ' 409 ', scimType: 'uniqueness' }, { status: '99' },
    { status: 600 }, { status: 404.5 }, { status: null }, { status: true },
    { status: [409] }, { scimType: 'a b' }, { scimType: '1a' },
    { scimType: 'a'.repeat(40) }, { scimType: 'a'.repeat(41) },
    { scimType: 5 }, { scimType: '' }];
  const values = [null, true, false, 0, 5, 1.5, -3, 1e16, '', ' ', '5',
    '-5', '+5', ' 5 ', '1.5', '1e3', 'Infinity', '0x10', 'TRUE', 'yes',
    '2026-01-02', '2026-01-02T03:04:05Z', '2026-01-02 03', '20260102',
    ' x '];
  const kinds = ['integer', 'decimal', 'boolean', 'dateTime', 'string',
                 'reference', 'other'];
  return {
    problems: variants.map(function (c) {
      return { client: c, answers: [true, false].map(function (http) {
        clients.httpAllowed = function () { return http; };
        return clients.problemsOf(c);
      }) };
    }),
    errors: bodies.map(function (body) {
      return { body: body, answer: Rules.errorOf(body) };
    }),
    merges: states,
    values: [].concat.apply([], kinds.map(function (kind) {
      return values.map(function (value) {
        const out = ScimClients.customValue(kind, value);
        return { kind: kind, value: value,
                 answer: out === undefined ? null : out };
      });
    })),
    filters: ['', 'a"b', 'a\\b', '\n\u0001é\u2028', 'x'].map(function (v) {
      return { value: v, answer: Rules.eqFilter('userName', v) };
    })
  };
}

async function client(ROOT) {
  const load = function (name) {
    return require(path.join(ROOT, name));
  };
  const { ScimClients } = load('scim/scim_client');
  const Rules = load('scim/scim_client_rules');
  const RealmSchema = load('scim/scim_realm_schema');
  const fedHttp = load('federation/federation_http');
  const quiet = { debug: function () { }, warn: function () { },
                  info: function () { }, error: function () { } };
  const NOW = 1791535000000;
  const definitions = definitionSets().slice(-1)[0];
  const vetHost = fedHttp.vetHost;
  const state = {};
  const directory = fakeDirectory(state);
  const lower = function (dn) { return String(dn).toLowerCase(); };
  Object.assign(directory, {
    entryByUuid: function (uuid) {
      return directory.readPerson(uuid) || directory.readGroupEntry(uuid);
    },
    isPersonEntry: function (entry) {
      return lower(entry.dn).endsWith(',' + PEOPLE);
    },
    normalizeDn: lower,
    usernameOfEntry: function (entry) { return entry.attributes.uid[0]; },
    groupsOfUser: function (dn) {
      return { groups: directory.allGroupEntries().filter(function (group) {
        return (group.attributes.member || []).indexOf(dn) >= 0;
      }).map(function (group) {
        return { dn: group.dn, cn: group.attributes.cn[0] };
      }) };
    }
  });
  const custom = new RealmSchema({ SCIMMY: null, log: quiet,
    realms: { currentId: function () { return 'vectors'; } },
    attributePolicy: { definitions: function () { return definitions; },
      required: function () { return []; },
      enforced: function () { return false; } },
    personEditor: { checkCreateValues: check },
    scimMap: load('scim/scim_map') });
  const realms = { currentId: function () { return 'default'; },
    get: function () { return { id: 'default' }; },
    list: function () { return [{ id: 'default' }]; },
    run: function (_realm, work) { return work(); } };
  const out = [];
  const make = function (one, pick) {
    const map = function (held) {
      const all = new Map(Object.entries(held || {}));
      return { all: all, realmMap: function () { return all; } };
    };
    const stores = { deliveries: map(), links: map(one.links),
      states: map(one.pause ? { [one.client.identifier]: one.pause } : {}),
      pauses: map(), keptOut: map(one.kept) };
    const seen = { requests: [], queued: [], audits: [] };
    const answers = pick ? providerOf(pick, state) : null;
    const clients = new ScimClients(Object.assign(
      ScimClients.defaultDeps(), {
        log: quiet, stores: stores, realms: realms,
        now: function () { return NOW; },
        random: function () { return 0.5; },
        config: { value: function (key) {
          return one.settings[key.replace('scimClient.', '')];
        } },
        audit: { audit: function (row) {
          seen.audits.push({ action: row.action, outcome: row.outcome,
            code: row.errorCode || null, target: row.target,
            summary: row.summary });
        } },
        applications: function () {
          return { scimClientCredentialOf: function (_id, name) {
            return name === 'scimClientPassword' ? 'pä:ss' : 's&cret +%';
          } };
        },
        directory: function () { return directory; },
        consoleRoster: function () {
          return { administers: function (name) {
            if (name === 'doubt' && one.doubt.person) {
              throw new Error('away');
            }
            return { boss: ['SECURITY_ADMIN', 'ADMIN_READ'],
                     root: ['bootstrap', 'ADMIN_WRITE'] }[name] || [];
          } };
        },
        roleRegister: function () {
          return { roleGroupOf: function (name) {
            if (/odd/.test(name) && one.doubt.group) {
              throw new Error('away');
            }
            return /^(cn=)?admins(,|$)/.test(name) ? 'ADMIN_WRITE' : '';
          } };
        },
        cells: function () {
          return { isMulti: function () { return false; } };
        },
        customAttributes: function () {
          return { definitions: function () { return definitions; },
                   toScim: function (held) { return custom.toScim(held); } };
        },
        transport: function (options, body) {
          const headers = {};
          Object.keys(options.headers).forEach(function (name) {
            if (name !== 'Content-Length') {
              headers[name] = options.headers[name];
            }
          });
          const usual = options.protocol === 'https:' ? 443 : 80;
          seen.requests.push({ method: options.method,
            url: options.protocol + '//' + options.hostname +
              (Number(options.port) === usual ? '' : ':' + options.port) +
              options.path, headers: headers, body: body });
          const reply = answers(options);
          state.replies.push(reply);
          return Promise.resolve(Object.assign({}, reply));
        }
      }));
    clients.httpAllowed = function () { return one.http; };
    clients.tlsOptions = function () {
      if (one.tls) {
        throw new Error(one.tls);
      }
      return {};
    };
    clients.list = function () {
      const row = Object.assign({}, one.client);
      row.problems = clients.problemsOf(row);
      row.usable = !row.problems.length;
      return [row];
    };
    clients.enqueue = function (c, type, uuid, name) {
      seen.queued.push([c.identifier, type, uuid, name || '']);
    };
    clients.deliverSoon = function () { };
    clients.delivery.liveRow = function (_realm, id) {
      return one.pending.indexOf(id) >= 0 ? { state: 'pending' } : null;
    };
    return { clients: clients, stores: stores, seen: seen };
  };
  const plain = { client: clientOf(function () { return 0; }), doubt: {},
                  settings: {}, pending: [] };
  try {
    fedHttp.vetHost = function (host) {
      return { ok: !state.refused, why: state.refused, host: host };
    };
    const rules = ruleCases(make(plain).clients, Rules, ScimClients);
    for (let n = 0; n < 2500; n++) {
      const pick = seeded(n * 7919 + 13);
      const c = clientOf(pick);
      const one = { client: c, http: pick(4) > 0,
        settings: { backoffMs: [500, 2000, 30000][pick(3)],
                    maxBackoffMs: [60000, 1000][pick(2)],
                    etagRetries: pick(3), pageSize: [1, 2, 100][pick(3)],
                    timeoutMs: 5 },
        doubt: { person: pick(8) === 0, group: pick(8) === 0 },
        tls: pick(60) === 0 ? 'no key' : '',
        refused: pick(60) === 0 ? 'a private address' : '',
        pending: [], links: {}, kept: {}, pause: null };
      const id = function (type, m) {
        return c.identifier + '|' + type + '|' + uuidOf(m);
      };
      Object.assign(state, { entries: clientSeed(pick), made: 0,
                             replies: [], refused: one.refused });
      [1, 2, 3, 4, 5, 6, 40].forEach(function (m) {
        if (pick(2)) {
          one.links[id('User', m)] = Object.assign({
            remoteId: pick(9) ? 'r' + m : '', etag: ['', 'W/"1"'][pick(2)],
            inactive: pick(4) === 0, dn: 'uid=old,' + PEOPLE,
            name: 'old' + m }, pick(2) ? { owned: { title: 'one',
              emails: 'many', [ENTERPRISE + ':department']: 'one',
              [CUSTOM + ':badge']: 'one', [CUSTOM + ':gone']: 'many' } }
            : {});
        }
      });
      [11, 12, 13, 14, 41].forEach(function (m) {
        if (pick(2)) {
          const name = ['staff', 'admins', 'odd', 'empty'][m - 11] || 'left';
          one.links[id('Group', m)] = Object.assign({ remoteId: 'q' + m,
            etag: '', dn: 'cn=' + name + ',' + GROUPS, name: name },
          pick(2) ? { members: ['r3', 'x"9'] } : {});
        }
      });
      if (pick(3) === 0) {
        one.kept[id('User', 4)] = { type: 'User', uuid: uuidOf(4),
          name: 'boss', reason: 'console-role',
          roles: pick(2) ? ['ADMIN_READ', 'SECURITY_ADMIN'] : ['OLD'] };
        one.kept[id('User', 1)] = { type: 'User', uuid: uuidOf(1),
          name: 'ann', reason: 'not-known', roles: [] };
        one.kept[id('Group', 12)] = { type: 'Group', uuid: uuidOf(12),
          name: 'admins', reason: 'role-group', roles: ['ADMIN_WRITE'] };
      }
      const row = function () {
        const group = pick(3) === 0;
        const m = group ? [11, 11, 12, 13, 14, 41][pick(6)]
          : [1, 1, 2, 3, 4, 5, 6, 40][pick(8)];
        const type = group ? 'Group' : 'User';
        return { id: id(type, m), realm: 'default', clientId: c.identifier,
                 type: type, uuid: uuidOf(m), name: ['', 'n' + m][pick(2)] };
      };
      if (pick(3) === 0) {
        one.pending = [id('User', 1)];
        one.pause = { failures: pick(4),
          pausedUntil: NOW + [-5, 0, 5][pick(3)],
          probe: [id('User', 1), id('User', 2), ''][pick(3)],
          probeAt: NOW - 9, run: pick(3) };
      }
      // Before it is changed by what is done.
      const kept = copy(one);
      kept.entries = copy(state.entries);
      const { clients, stores, seen } = make(one, pick);
      kept.acts = [];
      const what = n % 10;
      if (what === 0) {
        const result = await clients.reconcile(clients.list()[0], 'x');
        kept.acts.push({ act: 'reconcile', answer: result });
      } else if (what === 1) {
        const dn = Object.keys(state.entries)[pick(10)];
        const event = { realm: 'default', dn: dn, username: 'u',
          kind: ['changed', 'deleted', 'membership'][pick(3)],
          after: pick(2) ? copy(state.entries[dn]) : null,
          group: pick(2) ? 'cn=left,' + GROUPS : undefined };
        clients.observe(event);
        kept.acts.push({ act: 'observe', event: event,
          uuid: event.after ? event.after.entryuuid[0] : '' });
      } else {
        for (let i = 0; i < 1 + pick(4); i++) {
          const at = row();
          const hold = clients.holdUntil(at, NOW);
          const answer = await clients.sendRow(at);
          const j = answer.judgement;
          const tries = 1 + pick(4);
          kept.acts.push({ act: 'deliver', row: at, hold: hold,
            status: answer.status, judgement: j, tries: tries,
            delay: j.ok ? 0 : clients.retryDelay(tries,
              { retryAfterMs: j.patch && j.patch.retryAfterMs }) });
        }
      }
      kept.replies = state.replies;
      kept.after = { links: Object.fromEntries(stores.links.all),
        kept: Object.fromEntries(stores.keptOut.all),
        pause: stores.states.all.get(c.identifier) || null };
      Object.assign(kept, seen);
      out.push(copy(kept));
    }
    return { now: NOW, definitions: definitions, rules: rules, cases: out };
  } finally {
    fedHttp.vetHost = vetHost;
  }
}

async function build(ROOT) {
  require(path.join(ROOT, 'common/protocol_stack'));
  // The copy the service itself loaded, with its resources declared.
  const SCIMMY =
    require(path.join(ROOT, 'scim/scim')).Scim.defaultDeps().SCIMMY;
  const scimMap = require(path.join(ROOT, 'scim/scim_map'));
  const { Scim } = require(path.join(ROOT, 'scim/scim'));
  const scim = new Scim(Scim.defaultDeps());
  codeOf = require(path.join(ROOT, 'common/error_codes')).codeOf;
  return {
    urns: { user: USER, enterprise: ENTERPRISE, own: OWN, custom: CUSTOM },
    text: text(),
    map: map(scimMap),
    realm: await realm(ROOT, SCIMMY),
    filter: filters(SCIMMY, scim),
    patch: await patches(SCIMMY, scim),
    client: await client(ROOT),
    // The last two take the service's own modules apart.
    service: await service(ROOT),
    auth: await auth(ROOT)
  };
}

module.exports = { build: build };
