// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tool_policy.ts
//
// ---------------------------------------------------------------------------
// THE AGENT TOOL POLICY (#3028, section 10).
//
// One policy in the existing repository, `ou=policies`, named
// `agent-tool`. `install` and `replaceDeny` write it through
// `xacml_store.write`. The document is ALFA compiled the same way a
// route policy is compiled. It is not a second store and it is not
// seeded when this module loads.
//
// The repository is already the ambient realm's. The realm argument
// is the decision realm the caller names; it is not a host for a
// second repository. A later judge records explanations under that
// realm in `agent_authorization`, and the revision on the row is
// `xacml_store.revision()` read at that call. A number the caller
// passes is not that revision.
//
// `judge` loads the relationship with `agent_delegations.liveById`. A
// relationship object, a policy, a revision and a gateway on the
// input are not read. A row that is missing, not active, expired, or
// not yet in force is not a relationship. The deny list is the
// `agent-deny` descriptions in the stored document, read back on
// every call. `high` appends this operation and resource on a copy.
// The stored document is not modified. A description of what the
// agent can do is handed to the decision as the caller named it, and
// the decision's own rule is what refuses it. This module has no
// laboratory decision.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');

const POLICY_NAME = 'agent-tool';

const POLICY_ID = 'urn:sts:xacml:policy:agent-tool';

const MARK = 'agent-deny|';

const PLAIN = /^[A-Za-z0-9._:/-]+$/;

interface DenyRule {
  operation: string;
  resource: string;
}

interface JudgeInput {
  subject?: unknown;
  operation?: unknown;
  resource?: unknown;
  relationshipId?: unknown;
  capabilities?: unknown;
  realm?: unknown;
  high?: unknown;
}

// The same two shapes `agent_authorization.decide` returns. Named
// here so this module still requires that one inside `judge`, when
// it is called, rather than at load.
interface JudgedPermit {
  ok: true;
  decision: 'permit';
}

interface JudgedDeny {
  ok: false;
  errors: string[];
  decision: 'deny';
}

type Judged = JudgedPermit | JudgedDeny;

/**
 * The tool policy in the XACML repository, and the decision that
 * reads it. One instance. It holds no deny list of its own.
 */
class AgentToolPolicy {
  /**
   * Builds the policy. There is nothing to inject: the repository
   * and the decision are the modules this one requires when called.
   */
  constructor() {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.constructor().");
    log.debug("Leaving AgentToolPolicy.constructor().");
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentToolPolicy.text().");
    return out;
  }

  /**
   * Whether this text can sit in an ALFA string and in the deny
   * mark. A quote, a bar or markup would be a second encoding.
   *
   * @param value - one operation or resource
   * @returns true when the text is safe to write
   */
  private plain(value: string): boolean {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.plain().");
    const yes = PLAIN.test(value);
    log.debug("Leaving AgentToolPolicy.plain().");
    return yes;
  }

  /**
   * An ALFA double-quoted string. The caller has already kept the
   * text inside `plain`.
   *
   * @param value - the text
   * @returns the quoted literal
   */
  private quote(value: string): string {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.quote().");
    const out = '"' + value + '"';
    log.debug("Leaving AgentToolPolicy.quote().");
    return out;
  }

  /**
   * The deny rules the caller named, dropping one that cannot be
   * written as a single mark. The caller's array is not modified.
   *
   * @param rules - the caller's list
   * @returns the rules that can be stored
   */
  private rulesOf(rules: unknown): DenyRule[] {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.rulesOf().");
    const out: DenyRule[] = [];
    const list = Array.isArray(rules) ? rules : [];
    for (let i = 0; i < list.length; i += 1) {
      const row = list[i];
      if (!row || typeof row !== 'object') {
        continue;
      }
      const operation = this.text(
        (row as { operation?: unknown }).operation);
      const resource = this.text(
        (row as { resource?: unknown }).resource);
      if (this.plain(operation) && this.plain(resource)) {
        out.push({ operation: operation, resource: resource });
      }
    }
    log.debug("Leaving AgentToolPolicy.rulesOf().");
    return out;
  }

  /**
   * The ALFA document. The permit clause names the delegation
   * attribute. It does not name a description of the agent. Each
   * deny rule carries `agent-deny|operation|resource` so the next
   * read can find it in the stored XML. resource-id is anyURI, the
   * standard type of that attribute.
   *
   * @param rules - the deny rules to embed
   * @returns the ALFA text
   */
  private alfa(rules: DenyRule[]): string {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.alfa().");
    let denies = '';
    for (let i = 0; i < rules.length; i += 1) {
      const rule = rules[i];
      const mark = MARK + rule.operation + '|' + rule.resource;
      denies += '        rule deny' + i + ' {\n' +
        '            description = ' + this.quote(mark) + '\n' +
        '            deny\n' +
        '            target clause actionId == ' +
        this.quote(rule.operation) + '\n' +
        '            target clause resourceId == anyURI(' +
        this.quote(rule.resource) + ')\n' +
        '        }\n';
    }
    const text = 'namespace agentTool {\n' +
      '    attribute delegated {\n' +
      '        category = subjectCat\n' +
      '        id = "urn:sts:agent:delegated"\n' +
      '        type = string\n' +
      '    }\n' +
      '    attribute actionId {\n' +
      '        category = actionCat\n' +
      '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"\n' +
      '        type = string\n' +
      '    }\n' +
      '    attribute resourceId {\n' +
      '        category = resourceCat\n' +
      '        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"\n' +
      '        type = anyURI\n' +
      '    }\n' +
      '    policy tool {\n' +
      '        id = ' + this.quote(POLICY_ID) + '\n' +
      '        version = "1.0"\n' +
      '        description = "The operation must be in the stored' +
      ' delegation."\n' +
      '        apply denyOverrides\n' +
      denies +
      '        rule allowDelegated {\n' +
      '            permit\n' +
      '            target clause delegated == "true"\n' +
      '        }\n' +
      '    }\n' +
      '}\n';
    log.debug("Leaving AgentToolPolicy.alfa().");
    return text;
  }

  /**
   * Compiles the ALFA to the XML the repository stores.
   *
   * @param rules - the deny rules to embed
   * @returns the XML document
   */
  private compile(rules: DenyRule[]): string {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.compile().");
    const alfa = require('./xacml_alfa');
    const xml = require('./xacml_xml');
    const document = xml.writePolicy(alfa.parse(this.alfa(rules)));
    log.debug("Leaving AgentToolPolicy.compile().");
    return String(document || '');
  }

  /**
   * Writes the document when it differs from the stored one. An
   * unchanged document does not bump the revision.
   *
   * @param realm - the decision realm, for the log
   * @param rules - the deny rules to store
   * @returns the repository's write result, or the unchanged row
   */
  private publish(realm: unknown, rules: DenyRule[]): unknown {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.publish().");
    log.debug("AgentToolPolicy.publish() realm " +
      this.text(realm) + ".");
    const store = require('./xacml_store');
    const document = this.compile(rules);
    const prior = store.read(POLICY_NAME);
    if (prior && prior.document === document && prior.enabled) {
      log.debug("Leaving AgentToolPolicy.publish(). Unchanged.");
      return { ok: true, id: POLICY_NAME, kind: 'unchanged' };
    }
    const written = store.write(POLICY_NAME, document, {
      enabled: true,
      isRoot: false,
      description: 'The operation must be in the stored delegation.'
    });
    log.debug("Leaving AgentToolPolicy.publish().");
    return written;
  }

  /**
   * The deny rules in the stored document. A missing policy is an
   * empty list, which the decision then treats as no explicit deny.
   * The document is not modified.
   *
   * @returns the rules, in document order
   */
  private storedRules(): DenyRule[] {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.storedRules().");
    const store = require('./xacml_store');
    const row = store.read(POLICY_NAME);
    const document = row && typeof row.document === 'string' ?
      row.document : '';
    const out: DenyRule[] = [];
    const pattern = /agent-deny\|([^|<]+)\|([^<|]+)/g;
    let found = pattern.exec(document);
    while (found) {
      const operation = String(found[1] || '').trim();
      const resource = String(found[2] || '').trim();
      if (this.plain(operation) && this.plain(resource)) {
        out.push({ operation: operation, resource: resource });
      }
      found = pattern.exec(document);
    }
    log.debug("Leaving AgentToolPolicy.storedRules().");
    return out;
  }

  /**
   * Whether the row can be decided. Active, not expired, and already
   * in force. Suspended, revoked, expired and a future start are not.
   *
   * @param row - the relationship `read` returned
   * @returns true when the row is live
   */
  private live(row: unknown): boolean {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.live().");
    const record = row && typeof row === 'object' ?
      row as { status?: unknown; expiresAt?: unknown;
        notBefore?: unknown } : null;
    let yes = false;
    if (record && record.status === 'active') {
      const expires = this.text(record.expiresAt);
      const starts = this.text(record.notBefore);
      const now = Date.now();
      const expired = !!expires && Date.parse(expires) <= now;
      const waiting = !!starts && Date.parse(starts) > now;
      yes = !expired && !waiting;
    }
    log.debug("Leaving AgentToolPolicy.live().");
    return yes;
  }

  /**
   * The live relationship for this id. A throw, a missing row and a
   * row that is not live are no relationship. The caller's object is
   * not consulted.
   *
   * @param id - the relationship id
   * @returns the row, or null
   */
  private relationshipOf(id: string): unknown {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.relationshipOf().");
    const delegations = require('../common/agent_delegations');
    let loaded: unknown = null;
    try {
      // Not read(): what may be used now, less what the delegator lost.
      loaded = delegations.liveById(id);
    } catch (e) {
      // The register could not be read. That is not a relationship
      // the caller supplied, and it is not a permit.
      const err = e as { message?: string };
      log.debug("Caught in AgentToolPolicy.relationshipOf(): " +
        ((err && err.message) || e));
      log.debug("Leaving AgentToolPolicy.relationshipOf(). Thrown.");
      return null;
    }
    const answer = loaded && typeof loaded === 'object' ?
      loaded as { ok?: unknown; relationship?: unknown } : null;
    const row = answer && answer.ok === true ?
      answer.relationship : null;
    const out = this.live(row) ? row : null;
    log.debug("Leaving AgentToolPolicy.relationshipOf().");
    return out;
  }

  /**
   * Writes the tool policy with the deny rules already stored, or
   * with none the first time. The caller's realm is logged and is
   * not a second repository.
   *
   * @param realm - the decision realm
   * @returns the repository's answer
   */
  install(realm: unknown): unknown {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.install().");
    const written = this.publish(realm, this.storedRules());
    log.debug("Leaving AgentToolPolicy.install().");
    return written;
  }

  /**
   * Replaces the stored deny list. The next judge reads the document
   * back. The previous explanation is not rewritten.
   *
   * @param realm - the decision realm
   * @param rules - `{ operation, resource }` entries
   * @returns the repository's answer
   */
  replaceDeny(realm: unknown, rules: unknown): unknown {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.replaceDeny().");
    const written = this.publish(realm, this.rulesOf(rules));
    log.debug("Leaving AgentToolPolicy.replaceDeny().");
    return written;
  }

  /**
   * Decides one operation. The revision is the repository's, read
   * here. The relationship is the stored row. `high` adds one deny
   * on a copy of the list the document held.
   *
   * @param input - subject, operation, resource, relationshipId,
   *   capabilities, realm, and high
   * @returns the decision `agent_authorization` returned
   */
  judge(input: unknown): Judged {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.judge().");
    const body = input && typeof input === 'object' ?
      input as JudgeInput : {};
    const store = require('./xacml_store');
    const authorization = require('./agent_authorization');
    const denies = this.storedRules().slice();
    if (body.high === true) {
      denies.push({
        operation: this.text(body.operation),
        resource: this.text(body.resource)
      });
    }
    const result = authorization.decide({
      subject: body.subject,
      operation: body.operation,
      resource: body.resource,
      relationship: this.relationshipOf(
        this.text(body.relationshipId)),
      capabilities: body.capabilities,
      policy: { revision: store.revision(), deny: denies },
      realm: body.realm
    });
    log.debug("Leaving AgentToolPolicy.judge().");
    return result;
  }

  /**
   * The explanations the decision recorded for that realm.
   *
   * @param realm - the realm argument
   * @returns the copied rows
   */
  explanations(realm: unknown): unknown {
    const { log } = helpers;
    log.debug("Entering AgentToolPolicy.explanations().");
    const authorization = require('./agent_authorization');
    const rows = authorization.explanations(realm);
    log.debug("Leaving AgentToolPolicy.explanations().");
    return rows;
  }
}

const agentToolPolicy = new AgentToolPolicy();

function install(realm: unknown): unknown {
  const { log } = helpers;
  log.debug("Entering install().");
  const written = agentToolPolicy.install(realm);
  log.debug("Leaving install().");
  return written;
}

function replaceDeny(realm: unknown, rules: unknown): unknown {
  const { log } = helpers;
  log.debug("Entering replaceDeny().");
  const written = agentToolPolicy.replaceDeny(realm, rules);
  log.debug("Leaving replaceDeny().");
  return written;
}

function judge(input: unknown): Judged {
  const { log } = helpers;
  log.debug("Entering judge().");
  const result = agentToolPolicy.judge(input);
  log.debug("Leaving judge().");
  return result;
}

function explanations(realm: unknown): unknown {
  const { log } = helpers;
  log.debug("Entering explanations().");
  const rows = agentToolPolicy.explanations(realm);
  log.debug("Leaving explanations().");
  return rows;
}

export = {
  AgentToolPolicy: AgentToolPolicy,
  install: install,
  replaceDeny: replaceDeny,
  judge: judge,
  explanations: explanations
};
