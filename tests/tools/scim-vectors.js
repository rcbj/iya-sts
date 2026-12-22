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
//   patch       PATCH bodies over resources, and what each came to.
//
// Every case carries its input, so the Rust side makes none of its own. A
// builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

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
    1e-7, 0.000001, 1e20, 9007199254740993, '', 'a',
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
        return JSON.parse(JSON.stringify(list));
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
  'emails.value eq "alice@x.example"', 'phoneNumbers.type eq "MOBILE"', 'phoneNumbers[type eq "work"]',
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
    patch: await patches(SCIMMY, scim)
  };
}

module.exports = { build: build };
