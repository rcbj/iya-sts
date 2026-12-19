// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ldap/person_editor.ts
//
// ===========================================================================
// WHAT AN ADMINISTRATOR MAY CHANGE ON A PERSON'S ENTRY, ONE ATTRIBUTE AT A
// TIME (#228, 2026-09-26).
//
// `/admin/applications` has had a general attribute editor since the registry
// became writable — Set, Add to, Remove from, over a table of what is
// DECLARED — and a person's page had nothing of the kind. Everything on a
// person could be CREATED (`/admin/users/new`), and after that the only doors
// were the narrow ones: the address (`set-mail`), the credentials, the flags,
// or an `ldapmodify`. rcbj's ticket asks for the application page's
// mechanism on the user page, for the attributes that are neither sensitive
// nor managed; this file is where that line is drawn, and
// `admin-core/admin_actions.ts` (`set-attribute`, `add-attribute`,
// `remove-attribute`), the console's section on `/admin/users?user=` and
// `POST /admin-api/users/{action}` are the three doors onto it.
//
// ---------------------------------------------------------------------------
// WHAT IS EDITABLE: THE SCHEMA, MINUS WHAT IS MANAGED (rcbj, 2026-09-26).
//
// The universe is the list `common/inetorgperson.ts` already keeps — the
// union of person, organizationalPerson and inetOrgPerson, plus the Identity
// Assurance group — and the credential catalogue's (`oid4vc/vc_claims.ts`)
// rows that are on neither (`schacDateOfBirth`, `c`, `employeeStatus`). Two
// lists that exist to say what a person here IS, and not a third one: an
// attribute somebody adds to either appears here with nothing else to edit.
//
// **IT IS AN ALLOWLIST FOR `inetorgperson.ts`'s REASON**: an entry here
// carries whatever anybody put on it, including this service's own `sts*`
// credentials, `memberOf` (which grants the console roles — see
// `ldap_server.js`'s write authorization) and the sighting attributes a
// sign-in records. An attribute that is on neither list is not offered and is
// refused by name, so a new credential attribute cannot become editable by
// accident.
//
// From that universe, four kinds are taken out, and each is a refusal with a
// reason rather than an omission — a caller asking for one is told which
// door to use instead:
//
//   * **SECRET** — `userPassword`. A password is set through
//     `credentials.setPassword()`, which hashes it and asks the policy; an
//     attribute door that took it would write one in the clear.
//   * **BINARY** — the certificates, the photographs, `audio` and
//     `userPKCS12` (which carries a private key). Octets, not text; a text
//     box cannot hold one honestly.
//   * **MANAGED** — `uid`, the username, which names the entry and is what
//     every username lookup reads (a rename is not an attribute edit); and
//     `mail`, which has its own action (`set-mail`, drawn beside this
//     editor on the person's page) because a write of it is VERIFIED and the
//     former address is told (#63, #64).
//   * **THE ENTRY'S OWN NAME** — whichever attribute the entry's RDN is
//     built from. `uid` for everybody this service creates, so that is
//     already covered; but an entry a client certificate created is
//     `cn=<name>,ou=users`, and an edit of its `cn` would leave the DN saying
//     one thing and the entry another. Asked PER ENTRY, which is why
//     `editorFor()` answers a person rather than the schema.
//
// ---------------------------------------------------------------------------
// ONE VALUE OR SEVERAL: THE SCHEMA'S ANSWER, NOT A PREFERENCE.
//
// `set` replaces every value with one (an empty value clears the attribute);
// `add` and `remove` act on one value. `add` is refused on an attribute the
// schema declares SINGLE-VALUE — `displayName`, `employeeNumber` and
// `preferredLanguage` (RFC 2798), `c` (RFC 4519 2.2), `schacDateOfBirth`
// (SCHAC) — and on this service's own attributes that stand for one fact
// (`employeeStatus`, the three place-of-birth parts), because a second value
// is a second answer to a question with one. Everything else is multi-valued
// in its RFC, and `add` is how an operator records a second telephone
// number.
//
// **A MUST ATTRIBUTE CANNOT BE EMPTIED.** `cn` and `sn` are on `person`'s
// MUST list (RFC 4519 3.12), so clearing either, or removing its last value,
// is refused — the same rule a schema-checking directory would apply.
//
// **NOR, IN PRODUCT MODE, CAN AN ATTRIBUTE THE REALM'S ATTRIBUTE POLICY
// REQUIRES (#396)** — `common/attribute_policy.ts`, `givenName` and `mail`
// by default. Only taking a value AWAY is refused: a person created before
// the policy said so, who never held one, may still be edited in every other
// attribute, and is given one here like anybody else.
//
// ---------------------------------------------------------------------------
// A REALM'S CUSTOM ATTRIBUTES ARE IN THE UNIVERSE TOO (#396).
//
// `common/attribute_policy.ts` keeps a register of attributes an
// administrator defined for the realm (`ou=attributeDefinitions`), each with
// a syntax and whether it holds one value or several. They are a THIRD list
// beside the schema and the catalogue, read per call like the other two, so
// a definition is editable here, settable at a create and checked against its
// syntax the moment it exists. They are drawn under a group of their own,
// Custom. The register refuses a name either of the other lists knows, a
// name beginning `sts` and `memberOf`, so the allowlist's reason above still
// holds: nothing becomes editable that an administrator did not name.
//
// ---------------------------------------------------------------------------
// THE VALUES ARE CHECKED WHERE THE SCHEMA GIVES THEM A SHAPE, and nowhere
// else. Every value is trimmed, is at most `MAX_VALUE_LENGTH` characters and
// carries no control character. Beyond that:
//
//   * a COUNTRY (`c`, `schacCountryOfCitizenship`, `placeOfBirthCountry`) is
//     an assigned ISO 3166-1 alpha-2 code, stored upper-case — what
//     `common/country_codes.js` turns into the alpha-3 an issued claim
//     carries, and a code it does not know would be sent as typed;
//   * `schacDateOfBirth` is a real date, stored `YYYYMMDD` (SCHAC's form)
//     and accepted as `YYYY-MM-DD` too, since that is the `birthdate` claim's;
//   * `preferredLanguage` is RFC 2798 2.7's Accept-Language syntax;
//   * `labeledURI` is RFC 2079's URI, optionally followed by a label — and
//     the URI must be http or https, because it is released as the
//     `website` claim and a relying party renders it as a link;
//   * `seeAlso`, `manager` and `secretary` hold a DN. It is checked for the
//     SHAPE of one and not for an entry being there: the directory's
//     referential integrity covers group membership only (`GET
//     /admin/ldap/service`, #1671), and a manager in another directory is an
//     ordinary thing to record.
//
// ---------------------------------------------------------------------------
// WHAT AN EDIT DOES BESIDES THE WRITE — nothing this file decides.
//
// The write goes through the directory's slot (below), which changes the one
// attribute in place, touches the directory (so it persists and replicates)
// and hands the before and after to `ldap_server.js`'s account observer — the
// same observer a SCIM PATCH and an `ldapmodify` reach, so Shared Signals
// reads an edit here exactly as it reads one arriving by either of those. An
// Identity Assurance verification (#127) covers a value only while the entry
// still holds it, so editing a verified value lets that verification lapse
// for it; that is `common/identity_assurance.ts`'s rule, and this file does
// not need to know it.
//
// The audit row names the attribute and the act and NOT the value: these are
// personal data, and the directory is where they are kept.
//
// ---------------------------------------------------------------------------
// THE DIRECTORY'S SLOT, AND WHY IT IS ONE.
//
// Reading and writing an entry is `ldap/ldap_server.js`'s, and this file
// cannot require it: that module is JavaScript and registers its
// `/admin/ldap/*` routes when it is required (rule 1), so a require from here
// — which `admin-core/admin_views.ts` loads long before position 21 — would
// drag those routes ahead of the console's. The other direction is the
// ordinary one: `ldap_server.js` requires this file and fills
// `setDirectory()` at its own require, as it fills the mail channel's and the
// identity-assurance register's. The slot is validated WHOLE — a directory
// that could read and not write would draw a form whose every button fails.
//
// A LIBRARY (rule 3): it registers no route.
// ===========================================================================

import helpers = require('../common/helpers');
import Classes = require('../common/domain_classes');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import inetOrgPerson = require('../common/inetorgperson');
import vcClaims = require('../oid4vc/vc_claims');
import countryCodes = require('../common/country_codes');
// The realm's custom attributes and its required ones (#396). A library that
// requires this module only lazily, so the require here closes no cycle.
import attributePolicy = require('../common/attribute_policy');
// The person references the policy kinds declare (#1235, rule 3cx): a leaf.
import PolicySelection = require('../common/policy_selection');
// The digest behind `valuesToken()` (#2484): a leaf, so the require closes
// no cycle and moves no route.
import stsCrypto = require('../common/crypto');

// One editable attribute, as the page draws it and the API publishes it.
interface EditableRow {
  name: string;
  label: string;
  schema: string;
  multi: boolean;
  must: boolean;
  format: string;
  note: string;
  // The field grid's (2026-10-01): which tab draws it, an example of a valid
  // value, and whether the simple view of the create form offers it.
  group: string;
  example: string;
  simple: boolean;
  // A realm's own attribute, from the attribute policy's register (#396).
  custom: boolean;
  // A POLICY REFERENCE (#1235): `default` and the realm's named policies of
  // the kind that declared it, the only values a write may set.
  choices?: string[];
}

// One attribute of the universe that is NOT editable, with the door to use.
interface Withheld {
  name: string;
  label: string;
  kind: string;
  why: string;
}

// What the directory's slot answers about one person.
interface LocatedPerson {
  dn: string;
  // Lower-cased names, array values — the stored map, or a copy of it.
  attributes: Record<string, unknown[]>;
  // The lower-cased attribute type(s) of the entry's RDN.
  naming: string[];
}

interface PersonDirectory {
  locate(key: string): LocatedPerson | null;
  // Replace one attribute's values (none removes it) and report it. Answers
  // whether the entry was written. `{ ok: false }` is a description that
  // carries an operator code: nothing was written, and the object is
  // truthy (#1416).
  write(dn: string, name: string, values: string[]): boolean | {
    ok: false;
    errors?: string[];
    reason?: string;
  };
  // A COMPARE THE STORE DECIDES (#2503), called in the same turn as a
  // `write()` that compared first: settles once that write has committed,
  // `held: false` when another process changed a compared attribute (which
  // then holds the stored values again). Optional: a directory without it
  // decides every compare in this process.
  guard?(dn: string, compared: string[], written?: string[]): Promise<{
    held: boolean;
    conflicts: string[];
    error?: string;
  }>;
}

interface EditRequest {
  attribute?: unknown;
  mode?: unknown;
  value?: unknown;
}

interface EditContext {
  actor?: string;
  via?: string;
}

interface PersonEditorDeps {
  log: { debug(message: string): void; warn(message: string): void };
  errorCodes: typeof errorCodes;
  // The schema's rows, and the credential catalogue's.
  schemaRows: () => Array<{ ldap: string; label: string; rfc: string;
                            must?: boolean; secret?: boolean;
                            binary?: boolean }>;
  catalogueRows: () => Array<{ ldap: string; label: string;
                               schema: string }>;
  // The realm's custom attributes (#396), and what the attribute policy
  // makes of an edit.
  customRows: () => Array<{ name: string; label: string; syntax: string;
                            multi: boolean; description: string }>;
  // WHOSE PROFILE (#1241): `subject.attributes` is the person's entry (as
  // the edit leaves it), from which the attribute policy reads their uid and
  // their own `stsAttributePolicy`, and their groups by the uid.
  editRefusal: (before: Record<string, unknown>,
                after: Record<string, unknown>,
                subject?: { attributes?: Record<string, unknown> }) =>
    { removed: string[]; message: string } | null;
  requiredNames: (subject?: { attributes?: Record<string, unknown> }) =>
    string[];
  alpha3: (code: string) => string;
  audit: (row: Record<string, unknown>) => void;
}

// The longest value an edit may write. A postal address or a description is
// the long case; a directory value longer than this is a document, and a
// document does not belong in a person's entry.
/**
 * The longest value an attribute edit may write: 1024 characters.
 */
import LdapProperties = require('./properties');
const MAX_VALUE_LENGTH = LdapProperties.MAX_VALUE_LENGTH;

// SINGLE-VALUE in the schema that defines each (see the header), and this
// service's own attributes that stand for one fact. Lower-cased.
const SINGLE_VALUED = ['displayname', 'employeenumber', 'preferredlanguage',
                       'c', 'schacdateofbirth', 'employeestatus',
                       'placeofbirthcountry', 'placeofbirthregion',
                       'placeofbirthlocality',
                       // #1292: SCHAC's gender is SINGLE-VALUE, and the
                       // other four stand for one fact each, as the OpenID
                       // Connect claim each becomes is one value.
                       'schacgender', 'middlename', 'timezone',
                       'pictureurl', 'profileurl'];

// The shaped attributes, lower-cased name -> format. See the header.
const FORMATS: Record<string, string> = {
  c: 'country', schaccountryofcitizenship: 'country',
  placeofbirthcountry: 'country',
  schacdateofbirth: 'date',
  preferredlanguage: 'language',
  labeleduri: 'uri',
  // #1292: an http(s) URL, as `labeledURI`; the OpenID Connect claim each
  // becomes is a URL, so a label after it is not offered in the example.
  pictureurl: 'uri', profileurl: 'uri',
  seealso: 'dn', manager: 'dn', secretary: 'dn'
};

// What each format asks for, in the words a refusal and the page use. The
// last three are a custom attribute's syntaxes (#396); `date`, `uri` and
// `dn` serve both.
const FORMAT_HINTS: Record<string, string> = {
  country: 'an ISO 3166-1 alpha-2 country code, such as SE',
  date: 'a date, YYYYMMDD or YYYY-MM-DD',
  language: 'a language range, such as en-GB or "da, en-gb;q=0.8"',
  uri: 'an http or https URL, optionally followed by a space and a label',
  dn: 'a distinguished name, such as uid=bob,ou=users,dc=example,dc=com',
  integer: 'a whole number, such as 42 or -7',
  boolean: 'TRUE or FALSE',
  email: 'an email address, such as alice@example.com'
};

// A custom attribute's syntax (#396) as the format its values are checked
// against; `string` has none.
const SYNTAX_FORMATS: Record<string, string> = {
  string: '', integer: 'integer', boolean: 'boolean', date: 'date',
  email: 'email', uri: 'uri', dn: 'dn'
};

// An example of a valid value for a custom attribute, by its syntax.
const SYNTAX_EXAMPLES: Record<string, string> = {
  string: 'Some text', integer: '42', boolean: 'TRUE', date: '20260131',
  email: 'alice@example.com', uri: 'https://example.com/',
  dn: 'uid=bob,ou=users,dc=example,dc=com'
};

// RFC 5322 section 3.4.1's addr-spec in the dot-atom form every address
// this service sends to has: a local part and a domain, no whitespace. The
// SHAPE of one; whether it delivers is the mail channel's question.
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// MANAGED: in the universe, and written by a door of its own.
const MANAGED: Record<string, string> = {
  uid: 'It is the username: it names the entry and every sign-in finds the ' +
       'person by it. A rename is not an attribute edit.',
  mail: 'It has a control of its own (Set the address on the person\'s ' +
        'page, or POST /admin-api/users/set-mail), because a write of it is ' +
        'VERIFIED and the former address is told it changed.',
  stsLocalizedClaims: 'It has a door of its own (the claim-languages ' +
        'control, or POST /admin-api/users/set-localized-claims), because ' +
        'a write of it is a language of one of eight claims and the ' +
        'generic editor cannot check that (#1328).'
};

// ---------------------------------------------------------------------------
// THE FIELD GRID'S GROUPS (rcbj, 2026-10-01): a person's page draws the
// editable attributes as typed fields, one tab per group with its own Save,
// and `/admin/users/new` draws the same fields under the same headings — the
// application page's model. The groups are named here, beside the list they
// partition, so the two pages cannot group one attribute two ways. An
// attribute no group names is drawn under Other, so a row added to the schema
// or the catalogue is drawn the day it is added.
// ---------------------------------------------------------------------------
const FIELD_GROUPS = [
  { id: 'name', label: 'Name',
    what: 'What the person is called: the two names every person must hold ' +
          '(cn and sn), the parts of them, and the names they were known by.',
    attributes: ['cn', 'sn', 'givenName', 'middleName', 'displayName',
                 'initials', 'schacGender',
                 'schacPersonalTitle', 'salutation', 'alsoKnownAs',
                 'birthFamilyName', 'birthGivenName', 'birthMiddleName'] },
  { id: 'contact', label: 'Contact',
    what: 'How to reach them, and in which language. The email address is ' +
          'set by its own control, because an address an administrator sets ' +
          'is marked verified and the former one is told.',
    attributes: ['telephoneNumber', 'mobile', 'homePhone', 'pager',
                 'facsimileTelephoneNumber', 'preferredLanguage',
                 'timeZone', 'labeledURI', 'profileUrl', 'pictureUrl'] },
  { id: 'organization', label: 'Organization',
    what: 'Where they sit in the organization.',
    attributes: ['title', 'o', 'ou', 'businessCategory', 'departmentNumber',
                 'employeeNumber', 'employeeType', 'employeeStatus',
                 'roomNumber', 'physicalDeliveryOfficeName', 'manager',
                 'secretary', 'carLicense'] },
  { id: 'address', label: 'Address',
    what: 'Postal addresses, work and home.',
    attributes: ['street', 'l', 'st', 'postalCode', 'c', 'postalAddress',
                 'postOfficeBox', 'homePostalAddress', 'registeredAddress',
                 'destinationIndicator', 'preferredDeliveryMethod'] },
  { id: 'identity', label: 'Identity',
    what: 'Facts an identity-assurance verification is about: birth and ' +
          'citizenship.',
    attributes: ['schacDateOfBirth', 'placeOfBirthCountry',
                 'placeOfBirthRegion', 'placeOfBirthLocality',
                 'schacCountryOfCitizenship', 'x500UniqueIdentifier'] },
  // THE POLICIES A PERSON NAMES (#1235, rule 3cx): one attribute per policy
  // kind that a person selects, each declared by its kind
  // (`PolicySelection.declareReference('person', ...)`). `groupOf()` never answers
  // it: a declared reference is put here by name when the universe is built.
  { id: 'policies', label: 'Policies',
    what: 'The named policy of each kind that this person names: `default`, ' +
          'or one of this realm\'s named policies of that kind (Directory > ' +
          'Policies). It competes on precedence with the policy the ' +
          'application names and the policies the person\'s groups name.',
    attributes: [] as string[] },
  // A REALM'S OWN ATTRIBUTES (#396), drawn after the schema's groups.
  // `groupOf()` never answers it: a custom row is put here by name when the
  // universe is built.
  { id: 'custom', label: 'Custom',
    what: 'This realm\'s own attributes, defined on Directory > Policies > ' +
          'Attribute policy.',
    attributes: [] as string[] },
  { id: 'other', label: 'Other',
    what: 'Everything else the schema gives a person.',
    attributes: [] as string[] }
];

// AN EXAMPLE OF A VALID VALUE FOR EVERY EDITABLE ATTRIBUTE, drawn as the
// box's placeholder (the application grid's rule, 2026-10-01). Lower-cased
// names. `tests/person_fields.js` fails on an editable attribute with none.
const FIELD_EXAMPLES: Record<string, string> = {
  cn: 'Alice Smith', sn: 'Smith', givenname: 'Alice',
  displayname: 'Alice Smith', initials: 'A. J.',
  schacpersonaltitle: 'Dr', salutation: 'Dear Dr Smith',
  alsoknownas: 'Ally Smith', birthfamilyname: 'Jones',
  birthgivenname: 'Alice', birthmiddlename: 'Jane',
  telephonenumber: '+1 555 0100', mobile: '+1 555 0101',
  homephone: '+1 555 0102', pager: '+1 555 0103',
  facsimiletelephonenumber: '+1 555 0104', preferredlanguage: 'en-GB',
  labeleduri: 'https://example.com/~alice Alice\'s page',
  title: 'Principal Engineer', o: 'Example Corp', ou: 'Engineering',
  businesscategory: 'Software', departmentnumber: '4711',
  employeenumber: 'E-10042', employeetype: 'Employee',
  employeestatus: 'active', roomnumber: '3.14',
  physicaldeliveryofficename: 'Headquarters',
  manager: 'uid=bob,ou=users,dc=example,dc=com',
  secretary: 'uid=carol,ou=users,dc=example,dc=com', carlicense: 'ABC 123',
  street: '1 Main Street', l: 'Springfield', st: 'Illinois',
  postalcode: '62701', c: 'US', postaladdress: '1 Main Street$Springfield',
  postofficebox: 'PO Box 42', homepostaladdress: '9 Elm Road$Springfield',
  registeredaddress: '1 Main Street$Springfield',
  destinationindicator: 'USNYC', preferreddeliverymethod: 'telephone',
  schacdateofbirth: '19800131', placeofbirthcountry: 'US',
  placeofbirthregion: 'Illinois', placeofbirthlocality: 'Springfield',
  schaccountryofcitizenship: 'US', x500uniqueidentifier: '#\'0101\'B',
  description: 'Joined in 2026',
  stspivcarduuid: '3f2b7c1e-9d4a-4e6b-8c2f-1a5d7e9b0c34',
  stscertificatebinding: 'issuer-serial:' +
    '5b0e8a1f3c9d2e7b4a6f1c8d3e9b2a7f5c1d8e3b9a2f7c4d1e8b3a9f2c7d4e1b:' +
    '1a2b3c4d',
  seealso: 'cn=staff,ou=groups,dc=example,dc=com',
  internationalisdnnumber: '+1 555 0105', telexnumber: '123456 ACME US',
  teletexterminalidentifier: 'ACME-01', x121address: '31102100000123',
  mail: 'alice@example.com',
  middlename: 'Jane', schacgender: '2', timezone: 'Europe/Stockholm',
  pictureurl: 'https://example.com/~alice/photo.jpg',
  profileurl: 'https://example.com/~alice/'
};

// WHAT THE SIMPLE VIEW OFFERS: the names, the address and the contact details
// somebody creating or looking after a person usually has. Lower-cased. ONE
// LIST FOR TWO PAGES (#500, 2026-10-07): the simple view of `/admin/users/new`
// and the simple view of each sub-tab of a person's Attributes tab, which
// shows these and keeps the rest of the tab behind its advanced view. A
// sub-tab of fewer than six fields has no advanced view (rcbj), so a row
// here for one of those changes only the create form. The sub-tabs' sets
// were last held to the shape of an application's Every protocol and OAuth
// sub-tabs: the fields an operator fills in, not every one the schema has.
const SIMPLE_FIELDS = ['cn', 'sn', 'givenname', 'displayname', 'mail',
                       'telephonenumber', 'mobile', 'preferredlanguage',
                       'title', 'o', 'ou', 'departmentnumber',
                       'employeenumber', 'employeetype', 'manager',
                       'street', 'l', 'st', 'postalcode', 'c',
                       'schacdateofbirth', 'schaccountryofcitizenship',
                       'placeofbirthcountry', 'description'];

/**
 * Returns the field grid group an attribute is drawn in.
 *
 * @param name - the attribute, in any case
 * @returns the group's id, `other` when no group names it
 */
function groupOf(name: string): string {
  helpers.log.debug("Entering groupOf().");
  const key = String(name || '').toLowerCase();
  const group = FIELD_GROUPS.filter(function (one) {
    return one.attributes.some(function (attr) {
      return attr.toLowerCase() === key;
    });
  })[0];
  helpers.log.debug("Leaving groupOf().");
  return group ? group.id : 'other';
}

/**
 * The three edits: `set` (replace every value with one, or clear with an empty
 * value), `add` and `remove` (one value).
 */
const MODES = ['set', 'add', 'remove'];

// C0 controls, DEL and the C1 range. A newline in particular: nothing in a
// person's entry is a multi-line value here (`postalAddress` separates its
// lines with `$`, RFC 4517 3.3.28), and one would reach an LDIF export as a
// line break in the middle of a value.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

// RFC 2616 14.4 (which RFC 2798 2.7 cites through RFC 2068): a list of
// language ranges, each with an optional quality value.
const LANGUAGE_RANGE = /^(\*|[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*)(\s*;\s*q\s*=\s*(0(\.\d{0,3})?|1(\.0{0,3})?))?$/;

// The shape of a DN: one or more `type=value` RDNs. What a DN MEANS is the
// directory's business; this only refuses a value that is not one.
//
// WRITTEN SO THAT NO TWO PARTS CAN CLAIM THE SAME CHARACTER (2026-10-30).
// The first version had `\s*` on both sides of each comma and at the end,
// beside a value class `[^,=]+` that also matches whitespace: a value's
// trailing spaces could be the value's or the separator's, and a string of
// many `+ ,A=` repetitions with no match at the end made the engine try
// every split — exponential backtracking (CodeQL js/redos). Now a value
// starts with a non-blank and runs to the comma, taking any spaces before
// it, and only the space AFTER a comma or `=` is the separator's. The one
// value this refuses that the old shape passed is an all-blank one.
const DN_SHAPE = /^\s*[A-Za-z][A-Za-z0-9-]*\s*=\s*[^,=\s][^,=]*(,\s*[A-Za-z][A-Za-z0-9-]*\s*=\s*[^,=\s][^,=]*)*$/;

// The directory, through its slot. Module-level rather than on the instance,
// for `common/mail.ts`'s reason: `ldap_server.js` fills it at its own require,
// which may come before the composition root installs this module.
let directory: PersonDirectory | null = null;

/**
 * What an administrator may change on a person's entry, one attribute at a
 * time: the schema's person attributes and the credential catalogue's, minus
 * the secret, binary and managed ones and the attribute the entry is named by.
 *
 * An attribute outside that allowlist is refused by name. `add` is refused on a
 * single-valued attribute.
 */
class PersonEditor {
  /**
   * The longest value an edit may write; the module's `MAX_VALUE_LENGTH`.
   */
  static readonly MAX_VALUE_LENGTH = MAX_VALUE_LENGTH;
  /**
   * The three edits; the module's `MODES`.
   */
  static readonly MODES = MODES;

  /**
   * Builds the editor from its dependencies.
   *
   * @param deps - the modules it reads, from `PersonEditor.defaultDeps()` or
   * the composition root
   */
  constructor(private readonly deps: PersonEditorDeps) {
    deps.log.debug("Entering PersonEditor.constructor().");
    deps.log.debug("Leaving PersonEditor.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the real modules the editor depends on, as the composition root
   * passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): PersonEditorDeps {
    helpers.log.debug("Entering PersonEditor.defaultDeps().");
    helpers.log.debug("Leaving PersonEditor.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      schemaRows: function schemaRows() {
        helpers.log.debug("Entering schemaRows().");
        helpers.log.debug("Leaving schemaRows().");
        return inetOrgPerson.attributes();
      },
      catalogueRows: function catalogueRows() {
        helpers.log.debug("Entering catalogueRows().");
        helpers.log.debug("Leaving catalogueRows().");
        return vcClaims.personFields();
      },
      alpha3: countryCodes.alpha3,
      customRows: function customRows() {
        helpers.log.debug("Entering customRows().");
        helpers.log.debug("Leaving customRows().");
        return attributePolicy.definitions();
      },
      editRefusal: function editRefusal(before, after, subject) {
        helpers.log.debug("Entering editRefusal().");
        helpers.log.debug("Leaving editRefusal().");
        return attributePolicy.editRefusal(before, after, subject);
      },
      requiredNames: function requiredNames(subject) {
        helpers.log.debug("Entering requiredNames().");
        helpers.log.debug("Leaving requiredNames().");
        return attributePolicy.required(subject);
      },
      // LAZILY: `common/audit.js` is a leaf, but it is the audit log's to be
      // loaded where the service loads it.
      audit: function audit(row) {
        helpers.log.debug("Entering audit().");
        require('../common/audit').record(row);
        helpers.log.debug("Leaving audit().");
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE UNIVERSE, split in two: what may be edited, and what is withheld and
  // why. Computed per call from the two lists, so a row added to either
  // appears here with nothing else to change.
  // -------------------------------------------------------------------------
  private universe(): { editable: EditableRow[]; withheld: Withheld[] } {
    const { log, schemaRows, catalogueRows, customRows } = this.deps;
    log.debug("Entering PersonEditor.universe().");
    const editable: EditableRow[] = [];
    const withheld: Withheld[] = [];
    const seen = new Set<string>();
    const consider = function (name: string, label: string, schema: string,
                               flags: { must?: boolean; secret?: boolean;
                                        binary?: boolean;
                                        custom?: { syntax: string;
                                                   multi: boolean } }) {
      log.debug("Entering consider(). " + name);
      const key = name.toLowerCase();
      if (seen.has(key)) {
        log.debug("Leaving consider(). Already listed.");
        return;
      }
      seen.add(key);
      if (flags.secret) {
        withheld.push({ name: name, label: label, kind: 'secret',
          why: 'It is a credential. The password controls on the ' +
               'person\'s page reset it, and POST ' +
               '/admin-api/users/set-password sets one, hashing it under ' +
               'the password policy.' });
        log.debug("Leaving consider(). Secret.");
        return;
      }
      if (flags.binary) {
        withheld.push({ name: name, label: label, kind: 'binary',
          why: 'Its values are octets, not text, and a text box cannot hold ' +
               'one honestly. An LDAP client writes it.' });
        log.debug("Leaving consider(). Binary.");
        return;
      }
      if (MANAGED[key]) {
        withheld.push({ name: name, label: label, kind: 'managed',
                        why: MANAGED[key] });
        log.debug("Leaving consider(). Managed.");
        return;
      }
      const custom = flags.custom;
      const format = custom ? (SYNTAX_FORMATS[custom.syntax] || '')
                            : (FORMATS[key] || '');
      // A POLICY REFERENCE (#1235): one value, from a closed set. Its
      // example is the first choice (`default`), a value the box may hold.
      // `tests/person_fields.js` fails an editable attribute with none.
      const reference = PolicySelection.referenceOf('person', name);
      editable.push({ name: name, label: label, schema: schema,
                      multi: reference ? false
                        : custom ? custom.multi
                          : SINGLE_VALUED.indexOf(key) < 0,
                      must: !!flags.must, format: format,
                      note: format ? FORMAT_HINTS[format] : '',
                      group: reference ? 'policies'
                        : custom ? 'custom' : groupOf(name),
                      example: reference ? reference.choices[0]
                        : custom
                          ? (SYNTAX_EXAMPLES[custom.syntax] || '')
                          : (FIELD_EXAMPLES[key] || ''),
                      simple: reference ? true
                        : SIMPLE_FIELDS.indexOf(key) >= 0,
                      custom: !!custom,
                      choices: reference ? reference.choices : undefined });
      log.debug("Leaving consider(). Editable.");
    };
    schemaRows().forEach(function (row) {
      consider(row.ldap, row.label, row.rfc, row);
    });
    catalogueRows().forEach(function (row) {
      consider(row.ldap, row.label, row.schema, {});
    });
    // THE REALM'S OWN, LAST (#396): a name the two lists above already hold
    // is never one, since the register refuses it, and `seen` would keep
    // the schema's row if one ever were.
    let custom: Array<{ name: string; label: string; syntax: string;
                        multi: boolean }> = [];
    try {
      custom = customRows();
    } catch (e) {
      log.debug("Caught in PersonEditor.universe(): " +
                ((e && e.message) || e));
      // A register that cannot be read adds nothing: the schema's and the
      // catalogue's attributes are still every person's.
      custom = [];
    }
    custom.forEach(function (row) {
      consider(row.name, row.label,
               'custom attribute (' + row.syntax + ')',
               { custom: { syntax: row.syntax, multi: !!row.multi } });
    });
    // THE POLICY REFERENCES THE KINDS DECLARED (#1235), last: a kind's
    // person attribute (`stsServiceAccountPolicy`) is in neither list above,
    // and the directory is schemaless, so the declaration is what puts it on
    // the Policies tab. One the lists already hold keeps their row.
    PolicySelection.referencesOn('person').forEach(function (row) {
      consider(row.attribute, 'The ' + row.noun + ' this person names',
               'policy reference (#1235)', {});
    });
    // AN OUTSIDE PIV OR CAC CARD'S UUID (#1955 P2, D8), an administrator's to
    // record: it maps a card certificate from one of the realm's
    // `piv.externalIssuers` to this person. On neither list above (it is
    // this service's own, and never the portal's: a person naming a card UUID
    // themselves would sign in as whoever carries that card). The directory
    // normalises it and refuses a malformed or a second holder's
    // (`ldap_server.js`'s `pivCardUuidRefusal()`, STS-PIV-0034 and -0035).
    consider('stsPivCardUuid', 'Outside PIV or CAC card UUIDs',
             'FIPS 201-3 card UUID (#1955)', {});
    // A CERTIFICATE SIGN-IN BINDING (#2012), an administrator's to record
    // for the card UUID's reason: it binds a certificate a realm's
    // `certSignIn.profiles` covers to this person, so a person writing one
    // would choose whose certificate signs them in. The directory
    // canonicalises it and refuses a malformed or a second holder's
    // (`ldap_server.js`'s `certificateBindingRefusal()`, STS-TLS-0069 and
    // -0070).
    consider('stsCertificateBinding', 'Certificate sign-in bindings',
             'certificate binding (#2012)', {});
    log.debug("Leaving PersonEditor.universe(). " + editable.length +
              " editable, " + withheld.length + " withheld.");
    return { editable: editable, withheld: withheld };
  }

  // Every editable attribute, whoever the person is.
  /**
   * Lists every editable attribute, whoever the person is.
   *
   * @returns the rows
   */
  editableAttributes(): EditableRow[] {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.editableAttributes().");
    log.debug("Leaving PersonEditor.editableAttributes().");
    return this.universe().editable;
  }

  // The attributes of the schema that are NOT editable, each with the door to
  // use instead.
  /**
   * Lists the schema's attributes that are not editable, each with the door to
   * use instead.
   *
   * @returns the rows
   */
  withheldAttributes(): Withheld[] {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.withheldAttributes().");
    log.debug("Leaving PersonEditor.withheldAttributes().");
    return this.universe().withheld;
  }

  // Whether a directory has been installed, for a page deciding whether to
  // draw a form at all.
  /**
   * Says whether a directory has been installed.
   *
   * @returns true when one has
   */
  available(): boolean {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.available().");
    log.debug("Leaving PersonEditor.available().");
    return !!directory;
  }

  // -------------------------------------------------------------------------
  // ONE PERSON'S EDITOR: every editable attribute with the values the entry
  // holds, and whether THIS entry lets it be edited — false, with the reason,
  // for the attribute the entry is named by. `null` where there is no
  // directory or no such person, which the page reads as "draw nothing".
  // -------------------------------------------------------------------------
  /**
   * Returns one person's editor: every editable attribute with the values the
   * entry holds, and whether this entry lets it be edited (not the attribute
   * the entry is named by).
   *
   * @param key - the person's username or DN
   * @returns `{ dn, attributes, withheld, mail }`, or null where there is no
   * directory or no such person
   */
  editorFor(key: string) {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.editorFor(). key=" + key);
    const person = directory ? directory.locate(String(key || '')) : null;
    if (!person) {
      log.debug("Leaving PersonEditor.editorFor(). " +
                (directory ? "Nobody there." : "No directory."));
      return null;
    }
    const universe = this.universe();
    // WHAT THE REALM'S ATTRIBUTE POLICY REQUIRES (#396), marked per row so
    // the page can say which boxes an edit may not empty — of THIS person,
    // under the profile they and their groups name (#1241).
    let required: string[] = [];
    try {
      required = this.deps.requiredNames({ attributes: person.attributes })
        .map(function (one) {
          return one.toLowerCase();
        });
    } catch (e) {
      log.debug("Caught in PersonEditor.editorFor(): " +
                ((e && e.message) || e));
      // Unmarked rather than undrawn: the edit itself still asks.
      required = [];
    }
    const attributes = universe.editable.map(function (row) {
      const held = person.attributes[row.name.toLowerCase()] || [];
      const naming = person.naming.indexOf(row.name.toLowerCase()) >= 0;
      return Object.assign({}, row, {
        values: held.map(String),
        required: required.indexOf(row.name.toLowerCase()) >= 0,
        editable: !naming,
        why: naming
          ? 'The entry is named by it (' + person.dn + '), so an edit would ' +
            'leave the DN and the entry disagreeing.'
          : ''
      });
    });
    // One concept of each kind for the entry (#1390). The rows above stay
    // by attribute name: the editor is a grid of whatever the realm offers.
    const user = Classes.User.fromEntry(person.attributes);
    const credential = Classes.Credential.fromEntry(person.attributes);
    log.debug("Leaving PersonEditor.editorFor(). " + person.dn);
    // The address as well, withheld from the editor but drawn beside it by
    // the page, whose `set-mail` form starts from it.
    return { dn: person.dn, attributes: attributes,
             withheld: universe.withheld,
             mail: user.email || '',
             // Sign-in names (#644), withheld from the attribute grid the
             // same way mail is: the page draws them beside the address.
             pseudonyms: credential.pseudonym || [],
             pseudonymPending: credential.pseudonymVerifyAddress || '' };
  }

  // -------------------------------------------------------------------------
  // A VALUE IN THE FORM THE DIRECTORY STORES IT, for the comparisons an
  // edit makes (#2081). `ldap_server.js` canonicalises a certificate sign-in
  // binding as it writes it (`certificateBindingRefusal()`), so a binding
  // added as `openssl` prints it (`issuer-ski:…:35:9A:…`) is held as
  // `issuer-ski:…:359a…`, and a remove naming it as it was added found
  // nothing to remove. Canonicalised here the same way, by
  // `certificate_binding.bindingValueOf()`, it is found; a value outside the
  // grammar is left as it is, for the directory to refuse (STS-TLS-0069).
  // An ADD differing from a held value only in spelling is therefore
  // refused as already held (STS-LDAP-0107), never stored twice. #2080's
  // binding editor on the console writes through this same door, so it
  // gets the same canonical form. Required LAZILY: the binding module adds
  // a settings write rule when it loads, which belongs where
  // `common/protocol_stack.ts` loads it.
  private comparable(row: EditableRow, value: string): string {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.comparable(). " + row.name);
    if (row.name.toLowerCase() !== 'stscertificatebinding' || value === '') {
      log.debug("Leaving PersonEditor.comparable(). As given.");
      return value;
    }
    let canonical = '';
    try {
      canonical = String(require('../common/certificate_binding')
        .bindingValueOf(value) || '');
    } catch (e) {
      log.debug("Caught in PersonEditor.comparable(): " +
                ((e && e.message) || e));
      // The directory's own check still runs at the write.
      canonical = '';
    }
    log.debug("Leaving PersonEditor.comparable(). " +
              (canonical ? 'Canonical.' : 'Not a binding.'));
    return canonical || value;
  }

  // THE ONE CHECK OF A VALUE, and its normal form. Answers `{ value }` or
  // `{ error, why }` — the words of a refusal, which the caller codes, and
  // which rule refused it (`tooLong`, `control`, `format`), so a caller that
  // answers in a person's language can say it there (#1395).
  // -------------------------------------------------------------------------
  private normalised(row: EditableRow, raw: unknown):
      { value?: string; error?: string; why?: string } {
    const { log, alpha3 } = this.deps;
    log.debug("Entering PersonEditor.normalised(). " + row.name);
    const value = String(raw == null ? '' : raw).trim();
    if (value.length > MAX_VALUE_LENGTH) {
      log.debug("Leaving PersonEditor.normalised(). Too long.");
      return { error: 'is ' + value.length + ' characters long, and a value ' +
                      'here may be at most ' + MAX_VALUE_LENGTH,
               why: 'tooLong' };
    }
    if (CONTROL.test(value)) {
      log.debug("Leaving PersonEditor.normalised(). A control character.");
      return { error: 'contains a control character (a line break, a tab); ' +
                      'a multi-line postal address separates its lines ' +
                      'with $',
               why: 'control' };
    }
    const shaped = this.shaped(row.format, value, alpha3);
    log.debug("Leaving PersonEditor.normalised().");
    return shaped.error !== undefined
      ? { error: shaped.error, why: 'format' } : shaped;
  }

  // A value against its format, where it has one.
  private shaped(format: string, value: string,
                 alpha3: (code: string) => string):
      { value?: string; error?: string } {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.shaped(). " + (format || 'none'));
    const hint = format ? 'is not ' + FORMAT_HINTS[format] : '';
    if (!format || value === '') {
      log.debug("Leaving PersonEditor.shaped(). Nothing to check.");
      return { value: value };
    }
    if (format === 'country') {
      const code = value.toUpperCase();
      const known = /^[A-Z]{2}$/.test(code) && alpha3(code) !== code;
      log.debug("Leaving PersonEditor.shaped(). " + known);
      return known ? { value: code } : { error: hint };
    }
    if (format === 'date') {
      const m = /^(\d{4})-?(\d{2})-?(\d{2})$/.exec(value);
      const when = m ? new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1,
                                         Number(m[3]))) : null;
      const real = !!(m && when &&
                      when.getUTCFullYear() === Number(m[1]) &&
                      when.getUTCMonth() === Number(m[2]) - 1 &&
                      when.getUTCDate() === Number(m[3]));
      log.debug("Leaving PersonEditor.shaped(). " + real);
      return real ? { value: m[1] + m[2] + m[3] } : { error: hint };
    }
    if (format === 'language') {
      const ok = value.split(',').every(function (part) {
        return LANGUAGE_RANGE.test(part.trim());
      });
      log.debug("Leaving PersonEditor.shaped(). " + ok);
      return ok ? { value: value } : { error: hint };
    }
    if (format === 'uri') {
      const at = value.search(/\s/);
      const uri = at < 0 ? value : value.slice(0, at);
      let ok = false;
      try {
        const parsed = new URL(uri);
        ok = parsed.protocol === 'https:' || parsed.protocol === 'http:';
      } catch (e) {
        log.debug("Caught in PersonEditor.shaped(): " +
                  ((e && e.message) || e));
        // Not a URL at all: refused below with the same words as a URL of
        // the wrong scheme.
      }
      log.debug("Leaving PersonEditor.shaped(). " + ok);
      return ok ? { value: value } : { error: hint };
    }
    // A CUSTOM ATTRIBUTE'S THREE (#396).
    if (format === 'integer') {
      const ok = /^-?(0|[1-9][0-9]{0,17})$/.test(value);
      log.debug("Leaving PersonEditor.shaped(). " + ok);
      return ok ? { value: value } : { error: hint };
    }
    if (format === 'boolean') {
      const upper = value.toUpperCase();
      const ok = upper === 'TRUE' || upper === 'FALSE';
      log.debug("Leaving PersonEditor.shaped(). " + ok);
      return ok ? { value: upper } : { error: hint };
    }
    if (format === 'email') {
      const ok = EMAIL_SHAPE.test(value);
      log.debug("Leaving PersonEditor.shaped(). " + ok);
      return ok ? { value: value } : { error: hint };
    }
    // `dn`, the last format.
    const ok = DN_SHAPE.test(value);
    log.debug("Leaving PersonEditor.shaped(). " + ok);
    return ok ? { value: value } : { error: hint };
  }

  // -------------------------------------------------------------------------
  // THE VALUES A CREATE WRITES, held to the rules an edit is (2026-10-01).
  // `/admin/users/new` draws the same fields as a person's Attributes tab, so
  // a value the tab would refuse must not be written by a create: the shape
  // of a country code, a date, a DN, the length, no control character, and
  // one value for a single-valued attribute. Answers null for an attribute
  // this editor does not know, which the create's own catalogue decides.
  // -------------------------------------------------------------------------
  /**
   * Checks the values a create would write for one attribute against the
   * editor's rules, and returns them in their normal form.
   *
   * @param name - the attribute, in any case
   * @param values - the values, empty ones already removed
   * @returns null when the editor does not know the attribute; otherwise
   * `{ name, values }`, or `{ error, reason }`: the English naming what
   * was wrong, and the same as a catalog key and its parameters
   * (`reason.key` one of `several`, `tooLong`, `control`, `format.<format>`,
   * `policy`), which a caller answering in a person's language translates
   * (#1395, rcbj 2026-12-19). The English is unchanged for every caller.
   */
  checkCreateValues(name: string, values: unknown[]):
      { name?: string; values?: string[]; error?: string;
        reason?: { key: string; params: Record<string, string> } } | null {
    const { log } = this.deps;
    log.debug("Entering PersonEditor.checkCreateValues(). " + name);
    const row = this.universe().editable.filter(function (one) {
      return one.name.toLowerCase() === String(name || '').toLowerCase();
    })[0];
    if (!row) {
      log.debug("Leaving PersonEditor.checkCreateValues(). Not ours.");
      return null;
    }
    const list = [].concat(values || []).map(String);
    if (!row.multi && list.length > 1) {
      log.debug("Leaving PersonEditor.checkCreateValues(). Several values.");
      return { error: row.name + ' holds one value, and ' + list.length +
                      ' were given.',
               reason: { key: 'several',
                         params: { name: row.name,
                                   count: String(list.length) } } };
    }
    const out: string[] = [];
    for (const one of list) {
      const checked = this.normalised(row, one);
      if (checked.error !== undefined) {
        log.debug("Leaving PersonEditor.checkCreateValues(). Refused.");
        const key = checked.why === 'format'
          ? 'format.' + row.format : String(checked.why || 'format');
        return { error: 'The value for ' + row.name + ' ' + checked.error +
                        '.',
                 reason: { key: key,
                           params: { name: row.name,
                                     length: String(String(one).trim()
                                       .length),
                                     max: String(MAX_VALUE_LENGTH) } } };
      }
      const value = String(checked.value);
      // A POLICY REFERENCE SET AT A CREATE (#1241) names a policy the realm
      // holds, as `update()` asks of an edit: the attribute policy reads a
      // newcomer's own reference from what the create writes.
      const notHeld = row.choices
        ? PolicySelection.referenceProblem(value, row.choices, row.name)
        : null;
      if (notHeld) {
        log.debug("Leaving PersonEditor.checkCreateValues(). Not a policy " +
                  "here.");
        return { error: notHeld,
                 reason: { key: 'policy',
                           params: { name: row.name,
                                     value: value.slice(0, 80),
                                     choices: [].concat(row.choices || [])
                                       .join(', ') } } };
      }
      if (value !== '' && !out.some(function (held) {
        return held.toLowerCase() === value.toLowerCase();
      })) {
        out.push(value);
      }
    }
    log.debug("Leaving PersonEditor.checkCreateValues().");
    return { name: row.name, values: out };
  }

  // A refusal, coded.
  private refused(code: string, message: string,
                  extra?: Record<string, unknown>) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PersonEditor.refused(). " + code);
    log.debug("Leaving PersonEditor.refused().");
    return errorCodes.mark(Object.assign({ ok: false, errors: [message] },
                                         extra || {}), code);
  }

  // -------------------------------------------------------------------------
  // THE EDIT. `mode` is `set`, `add` or `remove`; see the header for what
  // each does and what each refuses.
  // -------------------------------------------------------------------------
  /**
   * Makes one edit to one attribute of a person's entry, after validating the
   * attribute, the mode and the value. Audited.
   *
   * @param key - the person's username or DN
   * @param request - `attribute`, `mode` (`set`, `add` or `remove`) and
   * `value`
   * @param context - `actor` and `via`, for the audit row
   * @returns `{ ok: true, dn, attribute, mode, values, message }`, or
   * `{ ok: false, errors }` marked with its error code
   */
  update(key: string, request: EditRequest, context?: EditContext) {
    const { log, audit } = this.deps;
    const ctx = context || {};
    const name = String((request && request.attribute) || '').trim();
    const mode = String((request && request.mode) || '').trim();
    log.debug("Entering PersonEditor.update(). key=" + key + " " + mode +
              " " + name);
    if (!directory) {
      log.warn(errorCodes.tag('STS-LDAP-0101') + 'ldap: a person\'s ' +
               'attribute edit found no directory installed.');
      log.debug("Leaving PersonEditor.update(). No directory.");
      return this.refused('STS-LDAP-0101', 'No directory is loaded in this ' +
                          'process, so there is no entry to change.');
    }
    if (MODES.indexOf(mode) < 0) {
      log.debug("Leaving PersonEditor.update(). Not a mode.");
      return this.refused('STS-LDAP-0105', '"' + mode.slice(0, 40) + '" is ' +
                          'not an edit; it is set, add or remove.');
    }
    const universe = this.universe();
    const row = universe.editable.filter(function (one) {
      return one.name.toLowerCase() === name.toLowerCase();
    })[0];
    if (!row) {
      const withheld = universe.withheld.filter(function (one) {
        return one.name.toLowerCase() === name.toLowerCase();
      })[0];
      log.debug("Leaving PersonEditor.update(). Not editable.");
      return this.refused('STS-LDAP-0103', withheld
        ? withheld.name + ' is not edited here. ' + withheld.why
        : 'A person here has no attribute called "' + name.slice(0, 64) +
          '" that this editor changes. The ' + universe.editable.length +
          ' it does are listed on the person\'s page and under ' +
          '`attributeEditor` in GET /admin-api/users?user=; credentials, ' +
          'group memberships and what this service records about sign-ins ' +
          'are not among them.');
    }
    const person = directory.locate(String(key || ''));
    if (!person) {
      log.debug("Leaving PersonEditor.update(). Nobody there.");
      return this.refused('STS-LDAP-0102', 'There is no person called "' +
                          String(key || '').slice(0, 80) + '" in this ' +
                          'realm\'s directory.');
    }
    const lower = row.name.toLowerCase();
    if (person.naming.indexOf(lower) >= 0) {
      log.debug("Leaving PersonEditor.update(). The entry's own name.");
      return this.refused('STS-LDAP-0104', row.name + ' names this entry (' +
                          person.dn + '), so it is not edited here: the DN ' +
                          'and the entry would disagree.');
    }
    if (mode === 'add' && !row.multi) {
      log.debug("Leaving PersonEditor.update(). Single-valued.");
      return this.refused('STS-LDAP-0105', row.name + ' holds one value, so ' +
                          'it is set rather than added to.');
    }
    const checked = this.normalised(row, request.value);
    if (checked.error !== undefined) {
      log.debug("Leaving PersonEditor.update(). The value was refused.");
      return this.refused('STS-LDAP-0106', 'The value for ' + row.name + ' ' +
                          checked.error + '.');
    }
    const value = this.comparable(row, String(checked.value));
    if (mode !== 'set' && value === '') {
      log.debug("Leaving PersonEditor.update(). No value.");
      return this.refused('STS-LDAP-0106', 'Name the value to ' + mode +
                          '.');
    }
    // A POLICY REFERENCE NAMES A POLICY THE REALM HOLDS (#1235), the
    // application's CHOICES_CHECKED_HERE rule: one that does not would be
    // a reference the kind has to treat as missing.
    const notHeld = row.choices
      ? PolicySelection.referenceProblem(value, row.choices, row.name) : null;
    if (notHeld) {
      log.debug("Leaving PersonEditor.update(). Not a policy here.");
      return this.refused('STS-LDAP-0106', notHeld);
    }
    // AND ONLY BY A HOLDER THE KIND ALLOWS (#1240): the service-account
    // policy is named by a service account and nobody else. The kind says
    // who in its declaration; a clear is always allowed.
    const declared = row.choices && value !== ''
      ? PolicySelection.referenceOf('person', row.name) : null;
    const notHolder = declared && declared.holderRefusal
      ? declared.holderRefusal(person.attributes, value) : null;
    if (notHolder) {
      log.debug("Leaving PersonEditor.update(). Not a holder of it.");
      return this.refused(notHolder.code, notHolder.message);
    }
    const before = (person.attributes[lower] || []).map(String);
    // A HOT PATH, run once per held value: no Entering/Leaving pair here,
    // which would drown the log in a line per value compared.
    const same = function (one: string) {
      return one.toLowerCase() === value.toLowerCase();
    };
    let after: string[];
    if (mode === 'set') {
      after = value === '' ? [] : [value];
    } else if (mode === 'add') {
      if (before.some(same)) {
        log.debug("Leaving PersonEditor.update(). Already held.");
        return this.refused('STS-LDAP-0107', row.name + ' already holds "' +
                            value.slice(0, 80) + '".');
      }
      after = before.concat([value]);
    } else {
      if (!before.some(same)) {
        log.debug("Leaving PersonEditor.update(). Not held.");
        return this.refused('STS-LDAP-0108', row.name + ' does not hold "' +
                            value.slice(0, 80) + '".');
      }
      after = before.filter(function (one) {
        return !same(one);
      });
    }
    if (row.must && !after.length) {
      log.debug("Leaving PersonEditor.update(). A MUST attribute.");
      return this.refused('STS-LDAP-0109', row.name + ' is required of ' +
                          'every person by the schema (RFC 4519 3.12), so ' +
                          'it cannot be left empty. Set another value ' +
                          'instead.');
    }
    // AND WHAT THE REALM'S ATTRIBUTE POLICY REQUIRES (#396), in product
    // mode: only a value taken AWAY, never one the person already lacked —
    // under the profile that applies to the person as this edit leaves them
    // (#1241), so a change of their own `stsAttributePolicy` is asked of
    // the profile it names.
    const leaves: Record<string, unknown> =
      Object.assign({}, person.attributes, { [lower]: after });
    const policy = this.deps.editRefusal({ [lower]: before },
                                         { [lower]: after },
                                         { attributes: leaves });
    if (policy) {
      log.debug("Leaving PersonEditor.update(). Required by the policy.");
      return this.refused('STS-LDAP-0164', policy.message);
    }
    const written = directory.write(person.dn, lower, after);
    // `{ ok: false }` is truthy. writePersonAttribute() answers it when a
    // description carries an operator code and writes nothing (#1416).
    // The success answer below quotes every value, which is how that code
    // would leave this process. Audit the failure before that return, and
    // do not audit it as a success. `false` is still "not a person".
    if (written && typeof written === 'object') {
      // The directory's own code where it gave one: STS-LDAP-0211 for the
      // description, STS-PIV-0034 / -0035 for a card UUID (#1955 P2).
      const refusedCode = errorCodes.codeOf(written) || 'STS-LDAP-0211';
      audit({ category: 'admin', action: 'admin.user.attribute',
              actor: String(ctx.actor || ''), target: person.dn,
              outcome: 'failure', errorCode: refusedCode,
              // THE ATTRIBUTE AND THE ACT, NOT THE VALUE — see the header.
              summary: 'could not ' + mode + ' ' + row.name + ' on ' +
                       person.dn,
              detail: { attribute: row.name, mode: mode,
                        values: after.length, via: String(ctx.via || '') } });
      log.debug("Leaving PersonEditor.update(). Not written.");
      // error-code: none — the directory's code, read off its answer above
      return this.refused(refusedCode, (written.errors || [])[0] ||
                          'The directory did not store the change.');
    }
    if (!written) {
      audit({ category: 'admin', action: 'admin.user.attribute',
              actor: String(ctx.actor || ''), target: person.dn,
              outcome: 'failure', errorCode: 'STS-LDAP-0110',
              summary: 'could not ' + mode + ' ' + row.name + ' on ' +
                       person.dn,
              detail: { attribute: row.name, mode: mode,
                        values: after.length, via: String(ctx.via || '') } });
      log.debug("Leaving PersonEditor.update(). Not written.");
      return this.refused('STS-LDAP-0110', 'The directory did not store the ' +
                          'change to ' + row.name + ' on ' + person.dn + '.');
    }
    audit({ category: 'admin', action: 'admin.user.attribute',
            actor: String(ctx.actor || ''), target: person.dn,
            outcome: 'success',
            summary: mode + ' ' + row.name + ' on ' + person.dn,
            detail: { attribute: row.name, mode: mode,
                      values: after.length, via: String(ctx.via || '') } });
    log.debug("Leaving PersonEditor.update(). " + mode + " " + row.name +
              ": " + before.length + " -> " + after.length + " value(s).");
    return { ok: true, dn: person.dn, attribute: row.name, mode: mode,
             values: after,
             message: (after.length
               ? row.name + ' on ' + person.dn + ' is now ' +
                 after.map(function (one) {
                   return '"' + one + '"';
                 }).join(', ') + '.'
               : row.name + ' was removed from ' + person.dn + '.') };
  }

  // -------------------------------------------------------------------------
  // EVERY VALUE OF ONE ATTRIBUTE, REPLACED IN ONE WRITE, AND ONLY IF NOBODY
  // CHANGED IT MEANWHILE (#2484).
  //
  // `update()` is one value at a time, so a caller that wanted a list
  // replaced made one call per value added or removed: a person's Overview
  // edit of three telephone numbers was up to six directory writes, each
  // observed, replicated and audited on its own, with every other writer
  // free to interleave between them. This is the whole change as ONE write
  // of the attribute through the directory's slot.
  //
  // **WHAT IS SHARED, AND HOW IT IS HELD.** The shared state is the stored
  // entry. `locate()`, the comparison and `write()` run in one synchronous
  // turn with no `await` between them, so within this process no other
  // request can change the attribute between the check and the write: the
  // compare and the set are one step. `seen` is the token
  // (`valuesToken()`) of the values the caller was SHOWN; when it is given
  // and the attribute no longer holds exactly those values the write is
  // refused, `STS-LDAP-0303`, with `conflict: true`, and nothing is
  // written. That turns a lost update (two tabs, an administrator and the
  // person) into a refusal the person can act on.
  //
  // **AND ACROSS PROCESSES THE STORE DECIDES IT (#2503).** Two request
  // workers or nodes each hold their own copy of an entry until replication
  // reaches the other, so two writes of one person's attribute in the same
  // instant could each pass their own compare. With `seen` given, the write
  // is GUARDED in the same turn (`directory.guard()`, `persistence/
  // CLAUDE.md`'s *A guarded directory write*): the flush that carries it
  // asks the store, under the row lock it merges with, whether the
  // attribute is still what this process based the write on. If another
  // process changed it first the write does not hold, the stored values are
  // back here, and the answer is the same `STS-LDAP-0303` 409. So the
  // answer, and the audit row, wait for the commit: a promise. Without
  // `seen` nothing is compared and the write is last-writer-wins, answered
  // at once, as in 1.1.
  // -------------------------------------------------------------------------
  /**
   * The token of a list of values, as `replaceValues()` compares it: the
   * SHA-256 (base64url) of the values sorted, exactly as stored.
   *
   * @param values - the values, in any order
   * @returns the token
   */
  static valuesToken(values: unknown[] | null | undefined): string {
    helpers.log.debug("Entering PersonEditor.valuesToken().");
    const list = [].concat(values || []).map(String).sort();
    const out = String(stsCrypto.digest('sha256', JSON.stringify(list),
                                        'base64url'));
    helpers.log.debug("Leaving PersonEditor.valuesToken().");
    return out;
  }

  /**
   * Replaces every value of one attribute of a person's entry in one write,
   * after validating the attribute and every value, and only while the
   * attribute still holds what `seen` names. Audited.
   *
   * @param key - the person's username or DN
   * @param name - the attribute
   * @param values - every value it is to hold afterwards; none removes it
   * @param seen - `valuesToken()` of the values the caller was shown, or
   * null for no comparison
   * @param context - `actor` and `via`, for the audit row
   * @returns `{ ok: true, dn, attribute, mode: 'replace', values, changed,
   * message }`, or `{ ok: false, errors }` marked with its error code
   * (`conflict: true` on `STS-LDAP-0303`); a PROMISE of it when a write
   * made with `seen` is decided by the store (#2503)
   */
  replaceValues(key: string, name: string, values: unknown[],
                seen: string | null, context?: EditContext): any {
    const { log, audit } = this.deps;
    const ctx = context || {};
    const asked = String(name || '').trim();
    log.debug("Entering PersonEditor.replaceValues(). key=" + key + " " +
              asked);
    if (!directory) {
      log.warn(errorCodes.tag('STS-LDAP-0101') + 'ldap: a person\'s ' +
               'attribute replace found no directory installed.');
      log.debug("Leaving PersonEditor.replaceValues(). No directory.");
      return this.refused('STS-LDAP-0101', 'No directory is loaded in this ' +
                          'process, so there is no entry to change.');
    }
    const universe = this.universe();
    const row = universe.editable.filter(function (one) {
      return one.name.toLowerCase() === asked.toLowerCase();
    })[0];
    if (!row) {
      const withheld = universe.withheld.filter(function (one) {
        return one.name.toLowerCase() === asked.toLowerCase();
      })[0];
      log.debug("Leaving PersonEditor.replaceValues(). Not editable.");
      return this.refused('STS-LDAP-0103', withheld
        ? withheld.name + ' is not edited here. ' + withheld.why
        : 'A person here has no attribute called "' + asked.slice(0, 64) +
          '" that this editor changes.');
    }
    const checked = this.checkCreateValues(row.name, values);
    if (!checked || checked.error !== undefined) {
      log.debug("Leaving PersonEditor.replaceValues(). A value was refused.");
      return this.refused('STS-LDAP-0106', (checked && checked.error) ||
                          row.name + ' is not an attribute this editor ' +
                          'changes.');
    }
    const self = this;
    const after: string[] = [];
    (checked.values || []).forEach(function (one) {
      const value = self.comparable(row, one);
      if (value !== '' && !after.some(function (held) {
        return held.toLowerCase() === value.toLowerCase();
      })) {
        after.push(value);
      }
    });
    // FROM HERE TO THE WRITE NOTHING YIELDS: see the header above.
    const person = directory.locate(String(key || ''));
    if (!person) {
      log.debug("Leaving PersonEditor.replaceValues(). Nobody there.");
      return this.refused('STS-LDAP-0102', 'There is no person called "' +
                          String(key || '').slice(0, 80) + '" in this ' +
                          'realm\'s directory.');
    }
    const lower = row.name.toLowerCase();
    if (person.naming.indexOf(lower) >= 0) {
      log.debug("Leaving PersonEditor.replaceValues(). The entry's own " +
                "name.");
      return this.refused('STS-LDAP-0104', row.name + ' names this entry (' +
                          person.dn + '), so it is not edited here: the DN ' +
                          'and the entry would disagree.');
    }
    // AND ONLY BY A HOLDER THE KIND ALLOWS (#1240), as `update()` asks.
    const declared = row.choices
      ? PolicySelection.referenceOf('person', row.name) : null;
    for (const value of after) {
      const notHolder = declared && declared.holderRefusal
        ? declared.holderRefusal(person.attributes, value) : null;
      if (notHolder) {
        log.debug("Leaving PersonEditor.replaceValues(). Not a holder.");
        return this.refused(notHolder.code, notHolder.message);
      }
    }
    const before = (person.attributes[lower] || []).map(String);
    if (seen !== null && seen !== undefined &&
        PersonEditor.valuesToken(before) !== String(seen)) {
      log.debug("Leaving PersonEditor.replaceValues(). Changed meanwhile.");
      return this.refused('STS-LDAP-0303', row.name + ' changed after it ' +
                          'was shown, so nothing was written. Look at it ' +
                          'again and make the change once more.',
                          { conflict: true });
    }
    const same = before.length === after.length &&
      before.every(function (one) {
        return after.indexOf(one) >= 0;
      });
    if (same) {
      log.debug("Leaving PersonEditor.replaceValues(). Unchanged.");
      return { ok: true, dn: person.dn, attribute: row.name,
               mode: 'replace', values: after, changed: false,
               message: row.name + ' on ' + person.dn + ' was already ' +
                        'that.' };
    }
    if (row.must && !after.length) {
      log.debug("Leaving PersonEditor.replaceValues(). A MUST attribute.");
      return this.refused('STS-LDAP-0109', row.name + ' is required of ' +
                          'every person by the schema (RFC 4519 3.12), so ' +
                          'it cannot be left empty. Set another value ' +
                          'instead.');
    }
    const leaves: Record<string, unknown> =
      Object.assign({}, person.attributes, { [lower]: after });
    const policy = this.deps.editRefusal({ [lower]: before },
                                         { [lower]: after },
                                         { attributes: leaves });
    if (policy) {
      log.debug("Leaving PersonEditor.replaceValues(). Required by the " +
                "policy.");
      return this.refused('STS-LDAP-0164', policy.message);
    }
    const written = directory.write(person.dn, lower, after);
    const detail = { attribute: row.name, mode: 'replace',
                     values: after.length, via: String(ctx.via || '') };
    if (!written || typeof written === 'object') {
      // `{ ok: false }` carries the directory's own code (#1416); `false`
      // is "not a person". Either way nothing was written.
      const refusedCode = written && typeof written === 'object'
        ? (errorCodes.codeOf(written) || 'STS-LDAP-0211') : 'STS-LDAP-0110';
      audit({ category: 'admin', action: 'admin.user.attribute',
              actor: String(ctx.actor || ''), target: person.dn,
              outcome: 'failure', errorCode: refusedCode,
              summary: 'could not replace ' + row.name + ' on ' + person.dn,
              detail: detail });
      log.debug("Leaving PersonEditor.replaceValues(). Not written.");
      // error-code: none — the directory's code, read off its answer above
      return this.refused(refusedCode,
                          (written && typeof written === 'object' &&
                           (written.errors || [])[0]) ||
                          'The directory did not store the change to ' +
                          row.name + ' on ' + person.dn + '.');
    }
    // GUARDED IN THIS TURN when the caller compared (#2503): see the header.
    const guarded = seen !== null && seen !== undefined &&
                    typeof directory.guard === 'function'
      ? directory.guard(person.dn, [lower]) : null;
    if (guarded) {
      log.debug("Leaving PersonEditor.replaceValues(). Decided by the " +
                "store.");
      return guarded.then(function (verdict) {
        if (verdict && verdict.held) {
          return self.replaced(person.dn, row.name, before, after, detail,
                               ctx);
        }
        audit({ category: 'admin', action: 'admin.user.attribute',
                actor: String(ctx.actor || ''), target: person.dn,
                outcome: 'failure', errorCode: 'STS-LDAP-0303',
                summary: 'could not replace ' + row.name + ' on ' +
                         person.dn + ': another process changed it first',
                detail: detail });
        return self.refused('STS-LDAP-0303', row.name + ' changed after ' +
                            'it was shown, so nothing was written. Look at ' +
                            'it again and make the change once more.',
                            { conflict: true });
      });
    }
    log.debug("Leaving PersonEditor.replaceValues(). Written.");
    return this.replaced(person.dn, row.name, before, after, detail, ctx);
  }

  // A replace that was written (and, guarded, held): audited and answered.
  private replaced(dn: string, attribute: string, before: string[],
                   after: string[], detail: Record<string, unknown>,
                   ctx: EditContext) {
    const { log, audit } = this.deps;
    log.debug("Entering PersonEditor.replaced().");
    const person = { dn: dn };
    const row = { name: attribute };
    audit({ category: 'admin', action: 'admin.user.attribute',
            actor: String(ctx.actor || ''), target: person.dn,
            outcome: 'success',
            summary: 'replace ' + row.name + ' on ' + person.dn,
            detail: detail });
    log.debug("Leaving PersonEditor.replaced(). " + before.length +
              " -> " + after.length + " value(s).");
    return { ok: true, dn: person.dn, attribute: row.name, mode: 'replace',
             values: after, changed: true,
             message: (after.length
               ? row.name + ' on ' + person.dn + ' is now ' +
                 after.map(function (one) {
                   return '"' + one + '"';
                 }).join(', ') + '.'
               : row.name + ' was removed from ' + person.dn + '.') };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2); see
// `common/instance_slot.ts`. The exports below are FACADES for the
// JavaScript callers, and `setDirectory` is a plain function (see
// `directory` above).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<PersonEditor>(
  'ldap/person_editor',
  () => new PersonEditor(PersonEditor.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The person attribute editor behind `/admin/users` and `/admin-api/users`'s
 * attribute actions.
 *
 * Exports the `PersonEditor` class, its constants, the directory slot, and
 * facades that forward to the installed instance.
 *
 * @namespace
 */
export = {
  PersonEditor: PersonEditor,
  /**
   * Installs the instance the facades forward to.
   */
  installInstance: (instance: PersonEditor): void => slot.install(instance),
  /**
   * Says where the current instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  MAX_VALUE_LENGTH: MAX_VALUE_LENGTH,
  // For `tests/sanitizer_shapes.js`, which holds the shape to its
  // backtracking bound; the editor reaches it through normalised() only.
  DN_SHAPE: DN_SHAPE,
  MODES: MODES,
  /**
   * The field grid's groups, in tab order; an attribute none names is in
   * `other`.
   */
  FIELD_GROUPS: FIELD_GROUPS,
  /**
   * An example of a valid value, by lower-cased attribute name.
   */
  FIELD_EXAMPLES: FIELD_EXAMPLES,
  groupOf: groupOf,
  // The directory's slot (rule 3e), filled by `ldap/ldap_server.js`. Both
  // members or nothing: see the header.
  /**
   * Fills the directory slot with `locate()` and `write()`, or empties it with
   * null; a directory lacking either is refused.
   *
   * @param d - the directory, or null
   * @returns true when it was installed
   */
  setDirectory: function (d: PersonDirectory | null): boolean {
    helpers.log.debug("Entering setDirectory().");
    if (d && (typeof d.locate !== 'function' ||
              typeof d.write !== 'function')) {
      helpers.log.warn('ldap/person_editor: a directory without both ' +
                       'locate() and write() was offered and refused.');
      helpers.log.debug("Leaving setDirectory(). Refused.");
      return false;
    }
    directory = d || null;
    helpers.log.debug("Leaving setDirectory().");
    return true;
  },
  available: slot.forward('available'),
  editableAttributes: slot.forward('editableAttributes'),
  withheldAttributes: slot.forward('withheldAttributes'),
  editorFor: slot.forward('editorFor'),
  checkCreateValues: slot.forward('checkCreateValues'),
  update: slot.forward('update'),
  // #2484: every value of one attribute in one write, compared first.
  replaceValues: slot.forward('replaceValues'),
  valuesToken: PersonEditor.valuesToken
};
