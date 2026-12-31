// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_pip.ts
//
// ---------------------------------------------------------------------------
// THE POLICY INFORMATION POINT: WHERE AN ATTRIBUTE THE REQUEST DID NOT CARRY
// COMES FROM.
//
// XACML's architecture has the PDP ask for attributes it needs and a PIP
// answer. Here the PIP is the EMBEDDED DIRECTORY: a designator in the
// access-subject category is looked up on the entry of the person the request
// names, and any attribute that entry holds can be returned. That is the whole
// of phase one of this component, deliberately — no LDAP filter language, no
// second source, no caching policy.
//
// ---------------------------------------------------------------------------
// THE ONE RULE THAT MATTERS, AND IT IS ABOUT WHAT "NOT THERE" MEANS.
//
// An attribute the directory does not hold returns an EMPTY BAG. Not false,
// not null, not an error. Whether that empty bag ends the decision is settled
// by `MustBePresent` on the designator and by the function it is handed to —
// and NOT here:
//
//   `string-one-and-only` on an empty bag   → Indeterminate
//   `string-is-in` on an empty bag          → False
//   a designator with MustBePresent="true"  → Indeterminate
//
// Getting this backwards is the classic PIP defect and it fails in the
// permissive direction: a PIP that returned `false` for a missing attribute
// makes the first case decide something instead of refusing to, and a policy
// that should have been Indeterminate returns Permit. So this file never
// invents a value, never substitutes a default, and never converts an absence
// into a presence. `xacml_pdp.js`'s `resolveDesignator()` is the only place an
// empty bag becomes an error, and it does so because the policy asked.
//
// ---------------------------------------------------------------------------
// THE REQUEST WINS OVER THE DIRECTORY, AND THAT ORDERING IS DELIBERATE.
//
// `xacml_pdp.js` consults this resolver only when the request carried nothing
// for that designator. A PEP that asserted an attribute is describing THIS
// REQUEST; the directory is describing the world. Where they disagree the
// request is the more specific claim, and a PIP that overrode it would make a
// PEP unable to say anything about the transaction in front of it.
//
// ---------------------------------------------------------------------------
// WHO THE REQUEST IS ABOUT.
//
// The subject is `urn:oasis:names:tc:xacml:1.0:subject:subject-id` in the
// access-subject category, and it may be a bare name (`bob`), a DN, or a
// certificate subject — all three of which `ldap_server.js`'s `locateEntry()`
// already knows how to resolve, which is exactly why this file calls that
// rather than building a fourth lookup. A request with no subject-id gets an
// empty bag for every subject attribute; it does not get an error, because a
// resource-only or environment-only decision is perfectly ordinary.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `XacmlPip` takes the logger, the error-code registry, the engine's
// vocabulary and its datatypes through its constructor. The directory slot
// (`setDirectory()`) is a STATIC method of it, because `ldap/ldap_server.js`
// fills it before the composition root builds the instance (#50, R2), and is
// still exported under its old name, as are `ATTRIBUTE_PREFIX` and — as
// FACADES — `resolverFor`, `locateSubject`, `rawAttribute`,
// `directoryAttributeFor`, `subjectOf` and `available`, forwarding to the
// instance the composition root builds and installs — for
// `ldap/ldap_server.js` and the other callers that are not converted. A
// process without the root builds a default when this module loads.
// `XacmlPip` is exported for the root.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
// The error-code registry (a leaf), for the one data failure below whose only
// record is a log line. Not a module the remote PEP container copies.
import errorCodes = require('../common/error_codes');
import model = require('./xacml_model');
import datatypes = require('./xacml_datatypes');
// THE ROLE DESIGNATOR (#303): a subject's configured roles, from the register
// and — for the console roles and a person — the console roster, the same
// answer token issuance gets. A library (rule 3). Not copied into the remote
// PEP either: that container asks `POST /xacml/pip`, which asks this.
import rolePermissions = require('../common/role_permissions');
import templates = require('./xacml_templates');
// Which attributes are credentials: a leaf over the model's tables.
import DirectorySecrets = require('../ldap/directory_secrets');

// The two issuance-vocabulary attributes this PIP answers or reads (#303).
/**
 * The attribute identifier of the role designator, answered with the
 * subject's configured roles (#303).
 */
const ROLE_ATTRIBUTE = templates.ISSUANCE_ATTRIBUTE.ROLE;
/**
 * The access-subject attribute that says whether the subject is a person
 * (`user`) or an application acting as itself.
 */
const SUBJECT_KIND_ATTRIBUTE = templates.ISSUANCE_ATTRIBUTE.SUBJECT_KIND;

// The directory functions this module calls. Installed by
// `ldap/ldap_server.js`.
interface PipDirectory {
  locateEntry(subject: string): { stored?: any } | null | undefined;
  [name: string]: any;
}

interface XacmlPipDeps {
  log: { debug(message: string): void; warn(message: string): void };
  errorCodes: { tag(code: string): string };
  model: typeof model;
  datatypes: { parseValue(type: string, lexical: string): any };
  rolePermissions: { configuredRolesOf(subject: any): string[] };
  // The owner rule's facts (#607), asked lazily: who owns an object,
  // whether it is closed to its owners, and who a person is as an owner.
  ownership: () => {
    objectOf(kind: unknown, name: unknown): any;
    identityOf(username: unknown): { keys: string[] };
  };
}

// THE OWNER RULE'S ATTRIBUTES (#607): the three this PIP answers, and the
// three it reads them by.
const OWNER_ATTRIBUTE = {
  OBJECT_KIND: templates.ISSUANCE_ATTRIBUTE.OBJECT_KIND,
  OBJECT_ID: templates.ISSUANCE_ATTRIBUTE.OBJECT_ID,
  OBJECT_OWNER: templates.ISSUANCE_ATTRIBUTE.OBJECT_OWNER,
  OBJECT_PROTECTED: templates.ISSUANCE_ATTRIBUTE.OBJECT_PROTECTED,
  OWNER_SUBJECT: templates.ISSUANCE_ATTRIBUTE.OWNER_SUBJECT,
  OWNER_IDENTITY: templates.ISSUANCE_ATTRIBUTE.OWNER_IDENTITY
};

// Installed by `ldap/ldap_server.js` at require time, the way every other
// consumer of the directory receives it. See `xacml_store.ts`'s header for why
// this is an inverted install rather than a require.
let directory: PipDirectory | null = null;
let warnedAboutNoDirectory = false;

// ---------------------------------------------------------------------------
// AN ATTRIBUTE NAME THIS PIP WILL LOOK FOR ON AN ENTRY.
//
// A designator's AttributeId is a URI and a directory attribute is a short
// name, so something has to bridge them. Two forms are accepted and NOTHING
// else is guessed:
//
//   * a bare name — `mail`, `departmentNumber`, `employeeType` — used as it
//     stands. This is what a policy author writes and what the PAP's editor
//     will offer from the directory's own schema.
//   * the URN prefix this service uses for its own attributes,
//     `urn:sts:xacml:attribute:<name>`, so that a policy which wants to
//     be explicit about where an attribute comes from can be.
//
// A standard XACML URI like `urn:oasis:names:tc:xacml:1.0:subject:subject-id`
// is NOT mapped to a directory attribute. It names the subject, the request
// carries it, and inventing a directory lookup for it would let a policy
// silently read a different subject-id from the one being decided about.
// ---------------------------------------------------------------------------
/**
 * The prefix of an attribute identifier naming a directory attribute
 * explicitly: `urn:sts:xacml:attribute:<name>`.
 */
const ATTRIBUTE_PREFIX = 'urn:sts:xacml:attribute:';

/**
 * The Policy Information Point: answers a PDP's subject designators out of
 * the embedded directory.
 *
 * An attribute the directory does not hold is an empty bag, never false or
 * a default; whether that ends the decision is the policy's business.
 */
class XacmlPip {
  /**
   * The directory-attribute identifier prefix, as a static member.
   */
  static readonly ATTRIBUTE_PREFIX = ATTRIBUTE_PREFIX;

  /**
   * Builds a PIP over the dependencies given.
   *
   * @param deps - the logger, error-code registry, engine vocabulary,
   * datatypes and role register
   */
  constructor(private readonly deps: XacmlPipDeps) {
    deps.log.debug("Entering XacmlPip.constructor().");
    deps.log.debug("Leaving XacmlPip.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies built from the real modules, as the composition
   * root passes them.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): XacmlPipDeps {
    helpers.log.debug("Entering XacmlPip.defaultDeps().");
    helpers.log.debug("Leaving XacmlPip.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      model: model,
      datatypes: datatypes,
      rolePermissions: rolePermissions,
      ownership: function ownership() {
        helpers.log.debug("Entering ownership().");
        helpers.log.debug("Leaving ownership().");
        return require('../common/ownership');
      }
    };
  }

  // The first value of one attribute in one category of the request, or ''.
  private valueOf(request: any, categoryId: string,
                  attributeId: string): string {
    const { log } = this.deps;
    log.debug('Entering XacmlPip.valueOf().');
    let found = '';
    request.categories.forEach(function (category) {
      if (found || category.category !== categoryId) {
        return;
      }
      category.attributes.forEach(function (attribute) {
        if (!found && attribute.attributeId === attributeId &&
            attribute.values.length) {
          found = String(attribute.values[0].lexical);
        }
      });
    });
    log.debug('Leaving XacmlPip.valueOf().');
    return found;
  }

  // -------------------------------------------------------------------------
  // THE OWNER RULE'S FACTS (#607). The PEP names the object — its kind and
  // how the request named it — and the person; who owns the object, whether
  // it is closed to its owners and who the person is as an owner come from
  // the directory, through `common/ownership.ts`, so a decision asked here,
  // at `/admin/xacml/decide` or by a remote PEP is the same decision.
  //
  // `null` for a designator this is not about. An object that is not there,
  // or a register that cannot be read, answers an EMPTY bag — never
  // `protected: false` — and the rule asks for `false`, so the object stays
  // closed: not knowing is not permission.
  // -------------------------------------------------------------------------
  private ownerFact(request: any, designator: any,
                    objectFacts: () => any): any[] | null {
    const { log, model, datatypes } = this.deps;
    log.debug('Entering XacmlPip.ownerFact().');
    const parse = function (values: string[]): any[] {
      log.debug('Entering parse().');
      const out = [];
      values.forEach(function (one) {
        try {
          out.push(datatypes.parseValue(designator.dataType, one));
        } catch (e) {
          // A policy asking for these at another datatype gets nothing for
          // the value, as for a directory value.
          log.debug('Caught in parse(): ' + ((e && e.message) || e));
        }
      });
      log.debug('Leaving parse().');
      return out;
    };
    const id = designator.attributeId;
    if (designator.category === model.CATEGORY.RESOURCE &&
        (id === OWNER_ATTRIBUTE.OBJECT_OWNER ||
         id === OWNER_ATTRIBUTE.OBJECT_PROTECTED)) {
      const facts = objectFacts();
      if (!facts || !facts.found) {
        log.debug('Leaving XacmlPip.ownerFact(). No such object.');
        return [];
      }
      log.debug('Leaving XacmlPip.ownerFact(). The object\'s.');
      return id === OWNER_ATTRIBUTE.OBJECT_OWNER
        ? parse(facts.owners.map(function (dn: string) {
          return String(dn).toLowerCase().replace(/\s*,\s*/g, ',').trim();
        }))
        : parse([facts.protected ? 'true' : 'false']);
    }
    if (designator.category === model.CATEGORY.ACCESS_SUBJECT &&
        id === OWNER_ATTRIBUTE.OWNER_IDENTITY) {
      const person = this.valueOf(request, model.CATEGORY.ACCESS_SUBJECT,
                                  OWNER_ATTRIBUTE.OWNER_SUBJECT) ||
                     this.subjectOf(request);
      if (!person) {
        log.debug('Leaving XacmlPip.ownerFact(). Nobody named.');
        return [];
      }
      let keys: string[] = [];
      try {
        keys = this.deps.ownership().identityOf(person).keys;
      } catch (e) {
        log.debug('Caught in XacmlPip.ownerFact(): ' +
                  ((e && e.message) || e));
        keys = [];
      }
      log.debug('Leaving XacmlPip.ownerFact(). The person\'s.');
      return parse(keys);
    }
    log.debug('Leaving XacmlPip.ownerFact(). Not an owner fact.');
    return null;
  }

  // STATIC, BECAUSE THE SLOT IS FILLED BEFORE THE ROOT BUILDS THE INSTANCE
  // (#50, R2). `ldap/ldap_server.js` fills it at ITS load, which happens
  // inside the require that loads this module and so before
  // `common/protocol_stack.ts` reaches this module's build line; a facade
  // there would build a default instance and the root's install would be
  // refused. What it installs is module-level, so it needs no instance.
  /**
   * Installs the directory lookup the PIP reads entries through.
   *
   * Static because `ldap/ldap_server.js` fills it before the composition root
   * builds the instance.
   * @param fns - an object with `locateEntry()`, or null to remove it
   */
  static setDirectory(fns: PipDirectory | null | undefined): void {
    const { log } = helpers;
    log.debug('Entering XacmlPip.setDirectory().');
    directory = fns || null;
    log.debug('Leaving XacmlPip.setDirectory(). The PIP ' +
              (directory ? 'has the directory.' : 'has none.'));
  }

  /**
   * Tells whether a directory has been installed.
   *
   * Logs one warning the first time it answers no.
   * @returns true when the PIP can look entries up
   */
  available(): boolean {
    const { log } = this.deps;
    log.debug("Entering XacmlPip.available().");
    if (directory) {
      log.debug("Leaving XacmlPip.available().");
      return true;
    }
    if (!warnedAboutNoDirectory) {
      warnedAboutNoDirectory = true;
      log.warn('xacml: the embedded directory was never loaded, so the PIP ' +
               'answers nothing. Every decision then sees only the ' +
               'attributes the REQUEST carried, which is the pure-XACML ' +
               'behaviour the conformance suite runs under and is not a ' +
               'failure.');
    }
    log.debug("Leaving XacmlPip.available().");
    return false;
  }

  /**
   * Maps an attribute identifier to the directory attribute it names.
   *
   * A prefixed identifier gives the name after the prefix; a bare LDAP-style
   * name is taken as itself; a standard XACML URI is never mapped, and nor
   * is a credential attribute (`DirectorySecrets.isSecret()`) under any of
   * its names: it is no fact a policy decides on, and no PEP is given one.
   * @param attributeId - the designator's attribute identifier
   * @returns the directory attribute name, or null when it names none
   */
  directoryAttributeFor(attributeId: unknown): string | null {
    const { log } = this.deps;
    log.debug('Entering XacmlPip.directoryAttributeFor(). id=' + attributeId);
    const id = String(attributeId || '');
    if (id.indexOf(ATTRIBUTE_PREFIX) === 0) {
      const name = id.slice(ATTRIBUTE_PREFIX.length);
      if (DirectorySecrets.isSecret(name)) {
        log.debug('Leaving XacmlPip.directoryAttributeFor(). A credential.');
        return null;
      }
      log.debug('Leaving XacmlPip.directoryAttributeFor(). Prefixed: ' + name);
      return name || null;
    }
    if (/^[A-Za-z][A-Za-z0-9;-]*$/.test(id)) {
      if (DirectorySecrets.isSecret(id)) {
        log.debug('Leaving XacmlPip.directoryAttributeFor(). A credential.');
        return null;
      }
      log.debug('Leaving XacmlPip.directoryAttributeFor(). A bare name.');
      return id;
    }
    log.debug('Leaving XacmlPip.directoryAttributeFor(). Not a directory ' +
              'attribute.');
    return null;
  }

  // The subject the request is about, or null. Read out of the request rather
  // than out of any session: a PDP decides about the subject the PEP named,
  // and this service's own sign-on session is a different thing that has no
  // business influencing somebody else's authorization question.
  /**
   * Reads the first access-subject `subject-id` value out of a request.
   *
   * @param request - a parsed XACML request
   * @returns the subject's lexical value, or null when the request names none
   */
  subjectOf(request: any): string | null {
    const { log, model } = this.deps;
    log.debug('Entering XacmlPip.subjectOf().');
    let found = null;
    request.categories.forEach(function (category) {
      if (found || category.category !== model.CATEGORY.ACCESS_SUBJECT) {
        return;
      }
      category.attributes.forEach(function (attribute) {
        if (found || attribute.attributeId !== model.ATTRIBUTE.SUBJECT_ID) {
          return;
        }
        if (attribute.values.length) {
          found = attribute.values[0].lexical;
        }
      });
    });
    log.debug('Leaving XacmlPip.subjectOf(). ' + (found ? found : 'none'));
    return found;
  }

  // Whether the request is about a person (`user`, the default) or an
  // application acting as itself (#303) — `SUBJECT_KIND_ATTRIBUTE` in the
  // access-subject category. Anything but `application` is a person, which
  // is what a request that never heard of the attribute meant.
  /**
   * Tells whether a request is about a person or an application.
   *
   * @param request - a parsed XACML request
   * @returns `application` when the request says so, otherwise `user`
   */
  subjectKindOf(request: any): string {
    const { log, model } = this.deps;
    log.debug('Entering XacmlPip.subjectKindOf().');
    let kind = 'user';
    request.categories.forEach(function (category) {
      if (category.category !== model.CATEGORY.ACCESS_SUBJECT) {
        return;
      }
      category.attributes.forEach(function (attribute) {
        if (attribute.attributeId === SUBJECT_KIND_ATTRIBUTE &&
            attribute.values.length &&
            String(attribute.values[0].lexical) === 'application') {
          kind = 'application';
        }
      });
    });
    log.debug('Leaving XacmlPip.subjectKindOf(). ' + kind);
    return kind;
  }

  // THE ROLE DESIGNATOR (#303). The subject's CONFIGURED roles, as strings
  // parsed at the designator's datatype. The built-in ones are not answered:
  // they are facts about the request — who authenticated, over what — that
  // a PIP naming a subject cannot know, and a PEP asserts them where it can.
  // The subject is taken as authenticated: a PEP asking about a named
  // subject is deciding for somebody it already accepted.
  private rolesFor(request: any, designator: any): any[] {
    const { log, datatypes, rolePermissions } = this.deps;
    log.debug('Entering XacmlPip.rolesFor().');
    const name = this.subjectOf(request);
    if (!name) {
      log.debug('Leaving XacmlPip.rolesFor(). No subject.');
      return [];
    }
    let held = [];
    try {
      held = rolePermissions.configuredRolesOf({
        kind: this.subjectKindOf(request), name: name, authenticated: true });
    } catch (e) {
      // A register that cannot be read answers an empty bag, which is what
      // this PIP answers for every failure (see the header): the PDP decides
      // on less rather than not at all.
      log.debug('Caught in XacmlPip.rolesFor(): ' + ((e && e.message) || e));
      held = [];
    }
    const out = [];
    held.forEach(function (role) {
      try {
        out.push(datatypes.parseValue(designator.dataType, String(role)));
      } catch (e) {
        // A role name that is not a value of the designator's type — a
        // policy asking for roles as integers — is dropped, as a directory
        // value would be.
        log.debug('Caught in XacmlPip.rolesFor(): ' + ((e && e.message) || e));
      }
    });
    log.debug('Leaving XacmlPip.rolesFor(). ' + out.length + ' role(s).');
    return out;
  }

  // An attribute off a directory entry, matched without regard to case. See
  // the call site for why this is not `attributes[name]`.
  //
  // **EXPORTED as `rawAttribute()` for `POST /xacml/pip`**, which has to tell
  // a caller apart the two ways a bag can be empty on an entry that exists:
  // the entry does not hold the attribute at all, or it holds values that will
  // not parse at the datatype the policy declared. `resolverFor()` below
  // cannot distinguish them and deliberately must not — a PDP has to see one
  // empty bag — but the warning it logs about the second is the only trace of
  // it, and a caller in another container cannot read this service's log.
  /**
   * Reads an attribute off a directory entry, matching its name without
   * regard to case.
   *
   * Exported as `rawAttribute()` for `POST /xacml/pip`, which must tell an
   * absent attribute from one whose values do not parse.
   * @param attributes - the entry's attribute map
   * @param name - the attribute name
   * @returns the stored value or values, or null when the entry lacks it
   */
  attributeOf(attributes: Record<string, any> | null | undefined,
              name: string): any {
    const { log } = this.deps;
    log.debug("Entering XacmlPip.attributeOf().");
    if (!attributes) {
      log.debug("Leaving XacmlPip.attributeOf().");
      return null;
    }
    const wanted = String(name).toLowerCase();
    const keys = Object.keys(attributes);
    for (let i = 0; i < keys.length; i += 1) {
      if (keys[i].toLowerCase() === wanted) {
        log.debug("Leaving XacmlPip.attributeOf().");
        return attributes[keys[i]];
      }
    }
    log.debug("Leaving XacmlPip.attributeOf().");
    return null;
  }

  // -------------------------------------------------------------------------
  // DOES THIS SUBJECT RESOLVE TO AN ENTRY AT ALL?
  //
  // Exported for `POST /xacml/pip`, which has to tell a caller WHY a bag came
  // back empty — and *there is no such person* and *that person holds no such
  // attribute* are opposite answers needing opposite fixes. The resolver below
  // cannot answer it: an empty array is all it has to say, deliberately,
  // because a PDP must not be able to tell the two apart and decide
  // differently.
  //
  // It goes through the SAME `locateEntry()` the resolver uses rather than a
  // second lookup, so "resolves" means one thing here — the fourth-lookup
  // mistake this file's header refuses to make, met from the other direction.
  // -------------------------------------------------------------------------
  /**
   * Looks a subject up in the directory through the resolver's own lookup.
   *
   * @param subject - a name, a DN or a certificate subject
   * @returns the stored entry, or null when there is none or no directory
   */
  locateSubject(subject: unknown): any {
    const { log } = this.deps;
    log.debug('Entering XacmlPip.locateSubject().');
    if (!subject || !this.available()) {
      log.debug('Leaving XacmlPip.locateSubject(). Nothing to look up.');
      return null;
    }
    const located = directory.locateEntry(String(subject));
    const stored = located && located.stored ? located.stored : null;
    log.debug('Leaving XacmlPip.locateSubject(). ' +
              (stored ? 'Found.' : 'No entry.'));
    return stored;
  }

  // -------------------------------------------------------------------------
  // THE RESOLVER `xacml_pdp.js` IS HANDED.
  //
  // Returns an array of PARSED values at the designator's declared datatype,
  // or an empty array. Never null, never a bag — the PDP wraps it, because the
  // PDP owns the bag's type and a resolver that built one could disagree with
  // the designator about what type it just returned.
  // -------------------------------------------------------------------------
  /**
   * Returns the attribute resolver a PDP is handed for one request.
   *
   * The subject's entry is looked up once per decision. The resolver answers
   * only access-subject designators, as an array of values parsed at the
   * designator's datatype; a value that does not parse is dropped with a
   * warning.
   * @param request - the parsed XACML request being decided
   * @returns a function from a designator to an array of parsed values
   */
  resolverFor(request: any): (designator: any) => any[] {
    const self = this;
    const { log, errorCodes, model, datatypes } = this.deps;
    log.debug('Entering XacmlPip.resolverFor().');
    // Resolved once per decision, not once per designator: a policy that reads
    // six attributes about one person must not be able to see six different
    // people because somebody wrote to the directory in between.
    let entry;
    let looked = false;

    const subjectEntry = function subjectEntry(): any {
      log.debug("Entering XacmlPip.resolverFor().subjectEntry().");
      if (looked) {
        log.debug("Leaving XacmlPip.resolverFor().subjectEntry().");
        return entry;
      }
      looked = true;
      entry = null;
      if (!self.available()) {
        log.debug("Leaving XacmlPip.resolverFor().subjectEntry().");
        return null;
      }
      const subject = self.subjectOf(request);
      if (!subject) {
        log.debug('resolverFor(): the request names no subject-id, so no ' +
                  'entry is looked up.');
        log.debug("Leaving XacmlPip.resolverFor().subjectEntry().");
        return null;
      }
      const located = directory.locateEntry(subject);
      entry = located && located.stored ? located.stored : null;
      log.debug("Leaving XacmlPip.resolverFor().subjectEntry().");
      return entry;
    };

    log.debug("Leaving XacmlPip.resolverFor().");
    // The object the owner rule asks about, looked up once per decision for
    // `subjectEntry()`'s reason.
    let object;
    let objectLooked = false;
    const objectFacts = function objectFacts(): any {
      log.debug('Entering objectFacts().');
      if (objectLooked) {
        log.debug('Leaving objectFacts(). Already looked.');
        return object;
      }
      objectLooked = true;
      object = null;
      const kind = self.valueOf(request, model.CATEGORY.RESOURCE,
                                OWNER_ATTRIBUTE.OBJECT_KIND);
      const id = self.valueOf(request, model.CATEGORY.RESOURCE,
                              OWNER_ATTRIBUTE.OBJECT_ID);
      if (kind && id) {
        try {
          object = self.deps.ownership().objectOf(kind, id);
        } catch (e) {
          log.debug('Caught in objectFacts(): ' + ((e && e.message) || e));
          object = null;
        }
      }
      log.debug('Leaving objectFacts().');
      return object;
    };

    return function resolve(designator) {
      log.debug('Entering XacmlPip.resolverFor().resolve(). id=' +
                designator.attributeId);
      // THE OWNER RULE'S THREE (#607) — the one place this PIP answers a
      // RESOURCE designator, because the object is in the directory too.
      const owned = self.ownerFact(request, designator, objectFacts);
      if (owned) {
        log.debug('Leaving XacmlPip.resolverFor().resolve(). An owner ' +
                  'fact.');
        return owned;
      }
      if (designator.category !== model.CATEGORY.ACCESS_SUBJECT) {
        // ONLY the subject category, in this phase. A resource or environment
        // attribute has no entry to be looked up on, and answering them out of
        // the person's entry would be an attribute appearing in a category it
        // does not belong to — which a policy author cannot see and cannot
        // debug.
        log.debug('Leaving XacmlPip.resolverFor().resolve(). Not a subject ' +
                  'attribute.');
        return [];
      }
      if (designator.attributeId === ROLE_ATTRIBUTE) {
        log.debug('Leaving XacmlPip.resolverFor().resolve(). The role ' +
                  'designator.');
        return self.rolesFor(request, designator);
      }
      const name = self.directoryAttributeFor(designator.attributeId);
      if (!name) {
        log.debug('Leaving XacmlPip.resolverFor().resolve(). Not a ' +
                  'directory attribute name.');
        return [];
      }
      const stored = subjectEntry();
      if (!stored) {
        log.debug('Leaving XacmlPip.resolverFor().resolve(). No entry for ' +
                  'the subject.');
        return [];
      }
      // CASE-INSENSITIVELY, because LDAP attribute type names are (RFC 4512)
      // and this directory normalises them to lower case on the way in. A
      // lookup for the camel-case name a policy author wrote — `employeeType`,
      // which is the standard inetOrgPerson spelling — finds nothing on an
      // entry that plainly has it. The same mistake in `xacml_store.ts` made
      // the whole repository read back empty; here it is quieter and worse,
      // because a missing attribute is a legitimate answer, so the PDP simply
      // decides as though the person had no roles and says nothing at all.
      const raw = self.attributeOf(stored.attributes, name);
      if (raw === undefined || raw === null) {
        log.debug('Leaving XacmlPip.resolverFor().resolve(). The entry does ' +
                  'not hold it.');
        return [];
      }
      const list = Array.isArray(raw) ? raw : [raw];
      const values = [];
      list.forEach(function (item) {
        try {
          values.push(datatypes.parseValue(designator.dataType,
                                           String(item)));
        } catch (error) {
          log.debug('Caught in XacmlPip.resolverFor().resolve(): ' +
                    ((error && error.message) || error));
          // A directory value that will not parse at the type the POLICY asked
          // for is DROPPED, with a warning, rather than making the decision
          // Indeterminate. The directory is schemaless — anything can be
          // written into any attribute — so a policy asking for
          // `employeeNumber` as an integer will meet a non-numeric one
          // eventually, and one bad value among five must not take the other
          // four with it. What it costs is that a wholly unparseable attribute
          // looks exactly like a missing one; the warning is the only place
          // that difference is visible, and it names both the attribute and
          // the type.
          log.warn(errorCodes.tag('STS-XACML-0061') +
                   'xacml: the directory value "' + item + '" on attribute "' +
                   name + '" is not a valid ' + designator.dataType +
                   ', so it is not returned to the PDP: ' + error.message);
        }
      });
      log.debug('Leaving XacmlPip.resolverFor().resolve(). ' + values.length +
                ' value(s).');
      return values;
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<XacmlPip>(
  'xacml/xacml_pip',
  () => new XacmlPip(XacmlPip.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The XACML Policy Information Point over the embedded directory.
 *
 * Exports the `XacmlPip` class for the composition root and facades that
 * forward to the installed instance.
 * @namespace
 */
export = {
  XacmlPip: XacmlPip,
  installInstance: (instance: XacmlPip): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  setDirectory: XacmlPip.setDirectory,
  resolverFor: slot.forward('resolverFor'),
  locateSubject: slot.forward('locateSubject'),
  rawAttribute: slot.forward('attributeOf'),
  directoryAttributeFor: slot.forward('directoryAttributeFor'),
  subjectOf: slot.forward('subjectOf'),
  subjectKindOf: slot.forward('subjectKindOf'),
  ROLE_ATTRIBUTE: ROLE_ATTRIBUTE,
  SUBJECT_KIND_ATTRIBUTE: SUBJECT_KIND_ATTRIBUTE,
  available: slot.forward('available'),
  ATTRIBUTE_PREFIX: XacmlPip.ATTRIBUTE_PREFIX
};
