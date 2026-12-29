// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_context.ts
//
// ---------------------------------------------------------------------------
// THE FACTS ONE DECISION IS ALLOWED TO SEE (#1396).
//
// Everything here is computed by this service. A caller-supplied attribute
// is not copied in, and a missing signal is omitted rather than sent as
// an empty string: an empty protocol would make "protocol equals SAML"
// false, and a false deny-condition is a permit. The one exception is the
// application id, which is always sent, empty when no application was
// named, so "this policy applies to these applications" is false for an
// issuance that names none — an unscoped policy stays the one that matches.
//
// Every condition type also gets an availability attribute
// (`present`, `empty`, `missing` or `na`), and the request always
// carries whether a step-up can be asked and whether the signal store
// could be read. Those three are how a policy decides without this
// file folding the answer: a missing signal is a value the PDP can
// compare, not an attribute whose absence throws.
//
// Not-applicable is reserved for a signal that cannot exist: an identity
// provider when the sign-in was not federated, a delegation actor when
// nothing was delegated, an MFA origin when MFA was not performed, a
// device platform when there is no device, and risk when the subject is
// not a user and nobody supplied a risk block. Risk that was supplied as
// null is unknown, including for a workload: null means "none was
// assessed", which is not the same as "this subject has no such signal".
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import P = require('./properties');
import CaTime = require('./ca_time');
import CaNetwork = require('./ca_network');
import CaCompile = require('./ca_compile');

const log = helpers.log;

type Json = any;

// The gate's map, copied so this file does not require it. A session has
// no protocol unless the caller named one. The strings are the gate's.
const PROTOCOL_OF_KIND: { [key: string]: string } = {
  'issue-access-token': 'OAuth 2.0',
  'issue-id-token': 'OpenID Connect',
  'issue-refresh-token': 'OAuth 2.0',
  'issue-authorization-code': 'OAuth 2.0',
  'issue-saml-assertion': 'SAML',
  'issue-wsfed-token': 'WS-Federation',
  'issue-wstrust-token': 'WS-Trust',
  'issue-kerberos-ticket': 'Kerberos',
  'issue-certificate': 'Certificate enrollment'
};

/**
 * Builds the XACML request and says, per condition, whether its signal
 * is present, empty, missing or not applicable.
 */
class CaContext {
  /**
   * The decision's facts and the request the PDP is given.
   *
   * @param raw - the issuance question, or a simulation context of the
   *   same shape
   * @param docs - the realm's policy documents, read for the networks
   *   and the zones they name
   * @param signals - `{ types }` from the store, or null when the store
   *   could not be read
   * @returns `{ facts, request }`
   */
  static prepare(raw: Json, docs: Json[], signals: Json): Json {
    log.debug('Entering CaContext.prepare().');
    const asked = raw && typeof raw === 'object' ? raw : {};
    const now = CaContext.instant(asked.now);
    const subject = asked.subject && typeof asked.subject === 'object' ?
      asked.subject : {};
    const name = String(subject.name || asked.username || '').trim();
    const kind = String(subject.kind || '').trim();
    const issuance = String(asked.kind || '').trim();
    const slots = CaContext.slots(asked, now, docs, signals, {
      name: name, kind: kind, issuance: issuance
    });
    const canStepUp = CaContext.canStepUp(asked, issuance);
    const request = CaContext.request(slots, canStepUp);
    log.debug('Leaving CaContext.prepare().');
    return {
      facts: {
        now: now,
        subjectName: name,
        subjectKind: kind,
        issuance: issuance,
        canStepUp: canStepUp,
        hypothetical: asked.hypothetical === true,
        signalState: slots.signalState,
        slots: slots.byType,
        clocks: slots.clocks
      },
      request: request
    };
  }

  /**
   * The protocol an issuance of a kind belongs to, as the gate names it.
   *
   * @param kind - the issuance's kind
   * @returns the protocol, '' for one that names none
   */
  static protocolOf(kind: unknown): string {
    log.debug('Entering CaContext.protocolOf().');
    log.debug('Leaving CaContext.protocolOf().');
    return PROTOCOL_OF_KIND[String(kind || '')] || '';
  }

  /**
   * Whether the signal a condition asks about was supplied.
   *
   * @param facts - the facts from `prepare`
   * @param cond - the normalized condition
   * @returns `present`, `empty`, `missing` or `na`
   */
  static availability(facts: Json, cond: Json): string {
    log.debug('Entering CaContext.availability().');
    if (cond && cond.type === 'time.window') {
      const key = CaTime.zoneKey(cond.window && cond.window.zone);
      const known = facts.clocks && facts.clocks[key];
      log.debug('Leaving CaContext.availability(). A window.');
      return known ? 'present' : 'missing';
    }
    const slot = facts.slots && facts.slots[cond.type];
    log.debug('Leaving CaContext.availability().');
    return slot ? slot.state : 'missing';
  }

  // A STEP-UP IS THE DOOR'S OWN FACT (#1396 review). A browser being
  // behind the issuance is not enough: the local sign-in screen, the
  // authorization endpoint and SAML have no road back for a factor that
  // asks conditional access again, so choosing step-up there only turned
  // into a refusal under the wrong code. A door that has that road says
  // so (`caStepUp`), and every other one is answered `unsupported-step-up`
  // (STS-CA-0005). A simulation may say `canStepUp` for the door it
  // imagines.
  private static canStepUp(asked: Json, issuance: string): boolean {
    log.debug('Entering CaContext.canStepUp().');
    const door = asked.caStepUp === true ||
      (asked.hypothetical === true && asked.canStepUp === true);
    const can = door && asked.browser !== false &&
      P.BROWSER_KINDS.indexOf(issuance) >= 0;
    log.debug('Leaving CaContext.canStepUp(). ' + can);
    return can;
  }

  private static instant(value: unknown): Date {
    log.debug('Entering CaContext.instant().');
    if (value instanceof Date && !isNaN(value.getTime())) {
      log.debug('Leaving CaContext.instant(). Given.');
      return value;
    }
    if (typeof value === 'string' || typeof value === 'number') {
      const parsed = new Date(value);
      if (!isNaN(parsed.getTime())) {
        log.debug('Leaving CaContext.instant(). Parsed.');
        return parsed;
      }
    }
    log.debug('Leaving CaContext.instant(). Now.');
    return new Date();
  }

  private static slots(asked: Json, now: Date, docs: Json[], signals: Json,
                      who: Json): Json {
    log.debug('Entering CaContext.slots().');
    const byType: { [key: string]: Json } = {};
    const put = function (type: string, state: string, values: string[]) {
      byType[type] = { state: state, values: values };
    };
    const text = function (value: unknown): string {
      return String(value == null ? '' : value).trim();
    };
    if (who.name) {
      put('identity.subject', 'present', [who.name]);
    } else {
      put('identity.subject', 'missing', []);
    }
    if (who.kind) {
      put('identity.kind', 'present', [who.kind]);
    } else {
      put('identity.kind', 'missing', []);
    }
    const subject = asked.subject && typeof asked.subject === 'object' ?
      asked.subject : {};
    CaContext.putBag(put, 'identity.group', CaContext.list(subject.groups));
    CaContext.putBag(put, 'identity.role', CaContext.list(subject.roles));
    CaContext.putBag(put, 'identity.attribute',
      CaContext.attributes(subject.attributes));
    const application = CaContext.application(asked.application);
    // The names the application goes by (#3426), all of them; `own` are the
    // ones no other application has as its identifier.
    const names = asked.applicationNames ||
      { all: [application.id], own: [application.id] };
    put('application.id', 'present', names.all);
    byType['application.id'].own = names.own;
    CaContext.putText(put, 'application.classification',
                      application.classification);
    CaContext.putText(put, 'application.sensitivity', application.sensitivity);
    CaContext.putText(put, 'resource.id', CaContext.resource(asked.resource));
    CaContext.putBag(put, 'audience', CaContext.list(asked.audience));
    CaContext.putBag(put, 'scope',
      CaContext.list(asked.scopes !== undefined ? asked.scopes : asked.scope));
    const protocol = text(asked.protocol) ||
      PROTOCOL_OF_KIND[who.issuance] || '';
    CaContext.putText(put, 'protocol', protocol);
    CaContext.putText(put, 'flow', text(asked.flow) || text(asked.grant));
    CaContext.putText(put, 'operation',
      text(asked.operation) || who.issuance);
    put('interactive', 'present', [CaContext.interactive(asked, who.issuance) ?
      'true' : 'false']);
    CaContext.risk(put, asked.risk, who.kind);
    CaContext.authentication(put, asked);
    CaContext.network(put, asked, docs);
    CaContext.device(put, asked);
    CaContext.federation(put, asked.federation);
    CaContext.delegation(put, asked.delegation);
    CaContext.session(put, asked.session, now);
    const signalState = CaContext.signals(put, asked, signals);
    const timing = CaContext.clocks(now, docs);
    log.debug('Leaving CaContext.slots().');
    return {
      byType: byType, clocks: timing.clocks,
      zoneAvailability: timing.zoneAvailability,
      signalState: signalState
    };
  }

  private static putBag(put: (type: string, state: string,
                              values: string[]) => void,
                        type: string, values: string[] | null): void {
    log.debug('Entering CaContext.putBag().');
    if (values === null) {
      put(type, 'missing', []);
      log.debug('Leaving CaContext.putBag(). Missing.');
      return;
    }
    put(type, values.length ? 'present' : 'empty', values);
    log.debug('Leaving CaContext.putBag().');
  }

  private static putText(put: (type: string, state: string,
                               values: string[]) => void,
                         type: string, value: string): void {
    log.debug('Entering CaContext.putText().');
    if (!value) {
      put(type, 'missing', []);
      log.debug('Leaving CaContext.putText(). Missing.');
      return;
    }
    put(type, 'present', [value]);
    log.debug('Leaving CaContext.putText().');
  }

  // Null means the caller did not supply the list. An array, including
  // an empty one, was supplied.
  private static list(value: unknown): string[] | null {
    log.debug('Entering CaContext.list().');
    if (value === undefined || value === null) {
      log.debug('Leaving CaContext.list(). Absent.');
      return null;
    }
    const source = Array.isArray(value) ? value :
      (typeof value === 'string' ? value.split(/\s+/) : null);
    if (!source) {
      log.debug('Leaving CaContext.list(). Not a list.');
      return null;
    }
    const out: string[] = [];
    source.forEach(function (one) {
      const text = String(one == null ? '' : one).trim();
      if (text && out.indexOf(text) < 0) {
        out.push(text);
      }
    });
    log.debug('Leaving CaContext.list(). ' + out.length);
    return out;
  }

  private static attributes(value: unknown): string[] | null {
    log.debug('Entering CaContext.attributes().');
    if (value === undefined || value === null) {
      log.debug('Leaving CaContext.attributes(). Absent.');
      return null;
    }
    if (!Array.isArray(value)) {
      log.debug('Leaving CaContext.attributes(). Not a list.');
      return null;
    }
    const out: string[] = [];
    value.forEach(function (one) {
      let text = '';
      if (one && typeof one === 'object' && !Array.isArray(one)) {
        const row = one as Json;
        text = String(row.name == null ? '' : row.name).trim() + '=' +
          String(row.value == null ? '' : row.value).trim();
      } else {
        text = String(one == null ? '' : one).trim();
      }
      if (text.indexOf('=') > 0 && out.indexOf(text) < 0) {
        out.push(text);
      }
    });
    log.debug('Leaving CaContext.attributes(). ' + out.length);
    return out;
  }

  private static application(value: unknown): Json {
    log.debug('Entering CaContext.application().');
    if (typeof value === 'string') {
      log.debug('Leaving CaContext.application(). A handle.');
      return { id: value.trim(), classification: '', sensitivity: '' };
    }
    if (value && typeof value === 'object') {
      const row = value as Json;
      log.debug('Leaving CaContext.application(). An object.');
      return {
        id: String(row.id || row.clientId || row.client_id || '').trim(),
        classification: String(row.classification || '').trim(),
        sensitivity: String(row.sensitivity || '').trim()
      };
    }
    log.debug('Leaving CaContext.application(). None.');
    return { id: '', classification: '', sensitivity: '' };
  }

  private static resource(value: unknown): string {
    log.debug('Entering CaContext.resource().');
    if (typeof value === 'string') {
      log.debug('Leaving CaContext.resource().');
      return value.trim();
    }
    if (value && typeof value === 'object') {
      log.debug('Leaving CaContext.resource(). An object.');
      return String((value as Json).id || '').trim();
    }
    log.debug('Leaving CaContext.resource(). None.');
    return '';
  }

  private static interactive(asked: Json, issuance: string): boolean {
    log.debug('Entering CaContext.interactive().');
    if (typeof asked.interactive === 'boolean') {
      log.debug('Leaving CaContext.interactive(). Given.');
      return asked.interactive;
    }
    if (asked.browser === false) {
      log.debug('Leaving CaContext.interactive(). Not a browser.');
      return false;
    }
    log.debug('Leaving CaContext.interactive().');
    return P.BROWSER_KINDS.indexOf(issuance) >= 0;
  }

  private static risk(put: (type: string, state: string, values: string[]) =>
                        void,
                      raw: unknown, kind: string): void {
    log.debug('Entering CaContext.risk().');
    if (raw === undefined && kind && kind !== 'user') {
      CaContext.riskMissing(put, 'na');
      log.debug('Leaving CaContext.risk(). Not applicable.');
      return;
    }
    if (raw === undefined || raw === null || typeof raw !== 'object') {
      CaContext.riskMissing(put, 'missing');
      log.debug('Leaving CaContext.risk(). Unknown.');
      return;
    }
    const body = raw as Json;
    if (typeof body.score === 'number' && isFinite(body.score)) {
      put('risk.score', 'present', [String(body.score)]);
    } else {
      put('risk.score', 'missing', []);
    }
    const level = String(body.level == null ? '' : body.level).trim();
    CaContext.putText(put, 'risk.level', level);
    let user = '';
    if (typeof body.user === 'boolean') {
      user = body.user ? 'true' : 'false';
    } else if (body.user !== undefined && body.user !== null) {
      user = String(body.user).trim();
    }
    CaContext.putText(put, 'risk.user', user);
    const indicators: string[] = [];
    const critical: string[] = [];
    const add = function (id: string, isCritical: boolean) {
      if (!id) {
        return;
      }
      if (indicators.indexOf(id) < 0) {
        indicators.push(id);
      }
      if (isCritical && critical.indexOf(id) < 0) {
        critical.push(id);
      }
    };
    if (Array.isArray(body.indicators)) {
      body.indicators.forEach(function (one: unknown) {
        if (typeof one === 'string') {
          add(one.trim(), false);
        } else if (one && typeof one === 'object') {
          const row = one as Json;
          add(String(row.id == null ? '' : row.id).trim(),
              String(row.severity || '').toLowerCase() === 'critical');
        }
      });
    }
    if (Array.isArray(body.signals)) {
      body.signals.forEach(function (one: unknown) {
        add(String(one == null ? '' : one).trim(), false);
      });
    }
    if (Array.isArray(body.critical)) {
      body.critical.forEach(function (one: unknown) {
        add(String(one == null ? '' : one).trim(), true);
      });
    }
    put('risk.indicator', indicators.length ? 'present' : 'empty',
        indicators);
    put('risk.indicator.critical', critical.length ? 'present' : 'empty',
        critical);
    log.debug('Leaving CaContext.risk().');
  }

  private static riskMissing(put: (type: string, state: string,
                                   values: string[]) => void,
                             state: string): void {
    log.debug('Entering CaContext.riskMissing().');
    ['risk.score', 'risk.level', 'risk.user', 'risk.indicator',
     'risk.indicator.critical'].forEach(function (type) {
      put(type, state, []);
    });
    log.debug('Leaving CaContext.riskMissing().');
  }

  private static authentication(put: (type: string, state: string,
                                      values: string[]) => void,
                               asked: Json): void {
    log.debug('Entering CaContext.authentication().');
    const authn = asked.authentication &&
      typeof asked.authentication === 'object' ? asked.authentication : null;
    const mfa = asked.mfa && typeof asked.mfa === 'object' ? asked.mfa : null;
    CaContext.putBag(put, 'amr', authn ? CaContext.list(authn.amr) : null);
    const acr = authn ? String(authn.acr || '').trim() :
      String(asked.acr || '').trim();
    CaContext.putText(put, 'acr', acr);
    let freshness: number | null = null;
    if (typeof asked.freshness === 'number' && isFinite(asked.freshness)) {
      freshness = asked.freshness;
    } else if (authn && typeof authn.freshnessSeconds === 'number' &&
               isFinite(authn.freshnessSeconds)) {
      freshness = authn.freshnessSeconds;
    }
    if (freshness !== null && freshness >= 0) {
      put('freshness', 'present', [String(Math.floor(freshness))]);
    } else {
      put('freshness', 'missing', []);
    }
    if (!authn && !mfa) {
      put('mfa.performed', 'missing', []);
      put('mfa.origin', 'missing', []);
      log.debug('Leaving CaContext.authentication(). No authentication.');
      return;
    }
    const amr = authn && Array.isArray(authn.amr) ? authn.amr : null;
    let performed: boolean | null = null;
    if (mfa && typeof mfa.performed === 'boolean') {
      performed = mfa.performed;
    } else if (amr) {
      performed = amr.some(function (one: unknown) {
        const text = String(one || '').toLowerCase();
        return text === 'mfa' || text === 'otp' || text === 'hwk' ||
          text === 'otp-app';
      });
    }
    if (performed === null) {
      put('mfa.performed', 'missing', []);
      put('mfa.origin', 'missing', []);
      log.debug('Leaving CaContext.authentication(). MFA unknown.');
      return;
    }
    put('mfa.performed', 'present', [performed ? 'true' : 'false']);
    if (!performed) {
      put('mfa.origin', 'na', []);
      log.debug('Leaving CaContext.authentication(). No MFA.');
      return;
    }
    const origin = mfa ? String(mfa.origin || '').trim().toLowerCase() : '';
    if (origin === 'local' || origin === 'upstream') {
      put('mfa.origin', 'present', [origin]);
    } else {
      put('mfa.origin', 'missing', []);
    }
    log.debug('Leaving CaContext.authentication().');
  }

  private static network(put: (type: string, state: string,
                               values: string[]) => void,
                         asked: Json, docs: Json[]): void {
    log.debug('Entering CaContext.network().');
    const block = asked.network && typeof asked.network === 'object' ?
      asked.network : {};
    const risk = asked.risk && typeof asked.risk === 'object' ? asked.risk : {};
    const address = String(block.address || block.ip || asked.ip ||
                           risk.ip || '').trim();
    const country = String(block.country || asked.country ||
                           risk.country || '').trim();
    CaContext.putText(put, 'network.country', country);
    const matched = CaNetwork.matchedNames(address, CaContext.networks(docs));
    if (matched === null) {
      put('network.cidr', 'missing', []);
      log.debug('Leaving CaContext.network(). Address unknown.');
      return;
    }
    put('network.cidr', matched.length ? 'present' : 'empty', matched);
    log.debug('Leaving CaContext.network(). ' + matched.length);
  }

  private static networks(docs: Json[]): { name: string, cidr: string }[] {
    log.debug('Entering CaContext.networks().');
    const out: { name: string, cidr: string }[] = [];
    (docs || []).forEach(function (doc) {
      (doc.conditions || []).forEach(function (cond: Json) {
        if (!cond || cond.type !== 'network.cidr') {
          return;
        }
        (cond.values || []).forEach(function (value: unknown) {
          const named = CaNetwork.named(value);
          if (!named) {
            return;
          }
          const seen = out.some(function (one) {
            return one.name === named.name && one.cidr === named.cidr;
          });
          if (!seen) {
            out.push(named);
          }
        });
      });
    });
    log.debug('Leaving CaContext.networks(). ' + out.length);
    return out;
  }

  private static device(put: (type: string, state: string,
                              values: string[]) => void,
                        asked: Json): void {
    log.debug('Entering CaContext.device().');
    if (!Object.prototype.hasOwnProperty.call(asked, 'device') ||
        asked.device === undefined) {
      put('device.registered', 'missing', []);
      put('device.compliant', 'missing', []);
      put('device.platform', 'missing', []);
      log.debug('Leaving CaContext.device(). Not supplied.');
      return;
    }
    if (asked.device === null) {
      put('device.registered', 'present', ['false']);
      put('device.compliant', 'present', ['false']);
      put('device.platform', 'na', []);
      log.debug('Leaving CaContext.device(). None.');
      return;
    }
    const body = asked.device;
    CaContext.flag(put, 'device.registered', body.registered);
    CaContext.flag(put, 'device.compliant', body.compliant);
    CaContext.putText(put, 'device.platform',
                      String(body.platform || '').trim());
    log.debug('Leaving CaContext.device().');
  }

  private static flag(put: (type: string, state: string, values: string[]) =>
                        void,
                      type: string, value: unknown): void {
    log.debug('Entering CaContext.flag().');
    if (typeof value !== 'boolean') {
      put(type, 'missing', []);
      log.debug('Leaving CaContext.flag(). Missing.');
      return;
    }
    put(type, 'present', [value ? 'true' : 'false']);
    log.debug('Leaving CaContext.flag().');
  }

  private static federation(put: (type: string, state: string,
                                  values: string[]) => void,
                           value: unknown): void {
    log.debug('Entering CaContext.federation().');
    if (value === undefined || value === null || typeof value !== 'object') {
      put('federation.federated', 'missing', []);
      put('federation.idp', 'missing', []);
      log.debug('Leaving CaContext.federation(). Not supplied.');
      return;
    }
    const body = value as Json;
    if (body.federated === false) {
      put('federation.federated', 'present', ['false']);
      put('federation.idp', 'na', []);
      log.debug('Leaving CaContext.federation(). Local.');
      return;
    }
    if (body.federated === true) {
      put('federation.federated', 'present', ['true']);
      CaContext.putText(put, 'federation.idp', String(body.idp || '').trim());
      log.debug('Leaving CaContext.federation(). Federated.');
      return;
    }
    put('federation.federated', 'missing', []);
    put('federation.idp', 'missing', []);
    log.debug('Leaving CaContext.federation(). Unknown.');
  }

  private static delegation(put: (type: string, state: string,
                                  values: string[]) => void,
                           value: unknown): void {
    log.debug('Entering CaContext.delegation().');
    if (value === undefined || value === null || typeof value !== 'object') {
      put('delegation.delegated', 'missing', []);
      put('delegation.actor', 'missing', []);
      log.debug('Leaving CaContext.delegation(). Not supplied.');
      return;
    }
    const body = value as Json;
    if (body.delegated === false) {
      put('delegation.delegated', 'present', ['false']);
      put('delegation.actor', 'na', []);
      log.debug('Leaving CaContext.delegation(). Not delegated.');
      return;
    }
    if (body.delegated === true) {
      put('delegation.delegated', 'present', ['true']);
      CaContext.putText(put, 'delegation.actor',
                        String(body.actor || '').trim());
      log.debug('Leaving CaContext.delegation(). Delegated.');
      return;
    }
    put('delegation.delegated', 'missing', []);
    put('delegation.actor', 'missing', []);
    log.debug('Leaving CaContext.delegation(). Unknown.');
  }

  private static session(put: (type: string, state: string,
                               values: string[]) => void,
                         value: unknown, now: Date): void {
    log.debug('Entering CaContext.session().');
    if (!value || typeof value !== 'object') {
      put('session.age', 'missing', []);
      log.debug('Leaving CaContext.session(). None.');
      return;
    }
    const body = value as Json;
    let age: number | null = null;
    if (typeof body.ageSeconds === 'number' && isFinite(body.ageSeconds)) {
      age = body.ageSeconds;
    } else if (typeof body.age === 'number' && isFinite(body.age)) {
      age = body.age;
    } else if (body.started) {
      const started = new Date(body.started).getTime();
      if (!isNaN(started)) {
        age = Math.floor((now.getTime() - started) / 1000);
      }
    }
    if (age === null || age < 0) {
      put('session.age', 'missing', []);
      log.debug('Leaving CaContext.session(). Unknown age.');
      return;
    }
    put('session.age', 'present', [String(Math.floor(age))]);
    log.debug('Leaving CaContext.session().');
  }

  private static signals(put: (type: string, state: string,
                               values: string[]) => void,
                         asked: Json, stored: Json): string {
    log.debug('Entering CaContext.signals().');
    if (stored === null) {
      put('signal.type', 'missing', []);
      log.debug('Leaving CaContext.signals(). The store was unreadable.');
      return 'unavailable';
    }
    const types: string[] = [];
    const add = function (one: unknown) {
      const text = String(one == null ? '' : one).trim();
      if (text && types.indexOf(text) < 0) {
        types.push(text);
      }
    };
    if (stored && Array.isArray(stored.types)) {
      stored.types.forEach(add);
    }
    const block = asked.signal;
    if (block && typeof block === 'object' && Array.isArray(block.type)) {
      block.type.forEach(add);
    } else if (block && typeof block === 'object' &&
               typeof block.type === 'string') {
      add(block.type);
    }
    put('signal.type', types.length ? 'present' : 'empty', types);
    log.debug('Leaving CaContext.signals(). ' + types.length);
    return types.length ? 'present' : 'empty';
  }

  private static clocks(now: Date, docs: Json[]): Json {
    log.debug('Entering CaContext.clocks().');
    const zones: { [key: string]: boolean } = {};
    (docs || []).forEach(function (doc) {
      (doc.conditions || []).forEach(function (cond: Json) {
        if (cond && cond.type === 'time.window' && cond.window &&
            cond.window.zone) {
          zones[cond.window.zone] = true;
        }
      });
    });
    const clocks: Json = {};
    const zoneAvailability: { [key: string]: string } = {};
    Object.keys(zones).forEach(function (zone) {
      const key = CaTime.zoneKey(zone);
      const clock = CaTime.clock(now, zone);
      // An invalid zone has no clock. The attribute is still written,
      // as missing, so a policy that reads it does not throw. The
      // compiler treats that zone as unknown on its own.
      if (clock) {
        clocks[key] = clock;
        zoneAvailability[key] = 'present';
      } else {
        zoneAvailability[key] = 'missing';
      }
    });
    log.debug('Leaving CaContext.clocks().');
    return { clocks: clocks, zoneAvailability: zoneAvailability };
  }

  private static request(slots: Json, canStepUp: boolean): Json {
    log.debug('Entering CaContext.request().');
    const categories: { [key: string]: Json[] } = {};
    const add = function (category: string, attributeId: string,
                          dataType: string, values: string[]) {
      if (!categories[category]) {
        categories[category] = [];
      }
      categories[category].push({
        attributeId: attributeId,
        issuer: null,
        includeInResult: false,
        values: values.map(function (lexical) {
          return { type: dataType, lexical: lexical };
        })
      });
    };
    Object.keys(slots.byType).forEach(function (type) {
      const slot = slots.byType[type];
      // Availability is written for a missing signal too. The value
      // is not: an empty string would compare equal to nothing and
      // look like a miss rather than an unknown.
      add(P.ENVIRONMENT_CATEGORY, P.ATTR_AVAILABILITY + type,
          P.TYPE_STRING, [slot.state]);
      if (slot.state !== 'present' && slot.state !== 'empty') {
        return;
      }
      const place = CaCompile.placement(type);
      if (!place) {
        return;
      }
      add(place.category, place.id, place.dataType, slot.values);
      if (type === 'application.id') {
        add(place.category, P.ATTR_APPLICATION_OWN, place.dataType, slot.own);
      }
    });
    const zones = slots.zoneAvailability || {};
    Object.keys(zones).forEach(function (key) {
      add(P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_AVAILABLE + key,
          P.TYPE_STRING, [zones[key]]);
    });
    Object.keys(slots.clocks).forEach(function (key) {
      const clock = slots.clocks[key];
      add(P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_MINUTES + key, P.TYPE_INTEGER,
          [String(clock.minutes)]);
      add(P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_DOW + key, P.TYPE_INTEGER,
          [String(clock.dow)]);
      add(P.ENVIRONMENT_CATEGORY, P.ATTR_TIME_DATE + key, P.TYPE_STRING,
          [clock.date]);
    });
    add(P.ENVIRONMENT_CATEGORY, P.ATTR_CAN_STEP_UP, P.TYPE_BOOLEAN,
        [canStepUp ? 'true' : 'false']);
    add(P.ENVIRONMENT_CATEGORY, P.ATTR_SIGNAL_STORE, P.TYPE_STRING,
        [slots.signalState || 'empty']);
    const list = Object.keys(categories).map(function (category) {
      return {
        category: category, id: null, content: null,
        attributes: categories[category]
      };
    });
    log.debug('Leaving CaContext.request(). ' + list.length);
    return {
      returnPolicyIdList: false,
      combinedDecision: false,
      categories: list
    };
  }
}

export = CaContext;
