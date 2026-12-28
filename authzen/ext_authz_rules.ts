// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ext_authz_rules.ts
//
// ---------------------------------------------------------------------------
// WHICH QUESTION A GATEWAY'S REQUEST IS (#3257).
//
// A gateway that asks by external authorization says which HTTP request it
// holds, and AuthZEN is asked about an action on a resource. An application's
// rules say which one a request is. One rule is one JSON object, one value of
// `appExtAuthzRule` on the application's entry:
//
//   { "path": "/invoices/{id}", "method": "GET",
//     "action": "invoice.read", "type": "invoice", "id": "{id}" }
//   { "path": "/mcp", "method": "POST", "rpc": "tools/call", "tool": "pay",
//     "action": "payroll.pay", "type": "tool", "id": "payroll" }
//
// `{name}` in a path is one segment; a last `**` is one or more. `id` may
// repeat a name of the path, and `{tool}` where the rule is for `tools/call`.
// With `rpc` the request is one JSON-RPC message, and the rule is for that
// method of it. `"query": "allow"` lets the request have a query, which no
// policy sees.
//
// A RULE DECIDES NOTHING. It names the question, and the policy answers it.
// So a request no rule names is refused, and so is `initialize` of an MCP
// server until a rule names it.
//
// THE MOST SPECIFIC RULE NAMES THE QUESTION, whatever order the values are
// stored in: a directory's values have none. Segments are compared from the
// left, a literal before a name before `**`, and then a named tool before
// any. Two rules that would tie are one key, refused when the second is
// written, and read as nothing if they are there all the same.
//
// LETTER CASE IS NEVER A WAY ROUND A RULE. A request that would be another,
// more specific rule's but for its case is refused: a server that ignores
// case would serve it as that one.
//
// A LIBRARY (rule 3): static, over the logger and the attribute catalogue's
// check for an operator's error code.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import catalogue = require('./authzen_catalogue');
import AuthzenProperties = require('./properties');

const { log } = helpers;

/** One rule, read. */
interface Rule {
  path: string;
  method: string;
  rpc: string;
  tool: string;
  query: string;
  action: string;
  type: string;
  id: string;
}

/** One rule, or why it is not one. */
interface Parsed {
  rule?: Rule;
  code?: string;
  problem?: string;
}

/** What a request is, as far as a rule asks. */
interface Asked {
  path: string;
  method: string;
  rpc?: string;
  tool?: string;
}

/** The question a rule names, or why there is none. */
interface Named {
  rule?: Rule;
  id?: string;
  why?: 'none' | 'ambiguous' | 'case';
}

const RULE_MEMBERS = Object.freeze(['path', 'method', 'rpc', 'tool',
                                    'query', 'action', 'type', 'id']);

const METHODS = Object.freeze(['GET', 'HEAD', 'POST', 'PUT', 'PATCH',
                               'DELETE', 'OPTIONS']);

// RFC 3986's pchar less `;` and `%`: a path parameter and an escape are
// each read differently by different servers.
const LITERAL = /^[A-Za-z0-9\-._~!$&'()*+,=:@]+$/;

const NAME = /^\{([A-Za-z][A-Za-z0-9_]{0,31})\}$/;

const PLACE = /\{([^{}]*)\}/g;

const RPC = /^[A-Za-z][A-Za-z0-9_/.-]{0,127}$/;

const TOOL = /^[A-Za-z0-9_][A-Za-z0-9_.\-/:]{0,127}$/;

const TEXT = /^[\x20-\x7e]{1,256}$/;

const CALL = 'tools/call';

const REST = '**';

/**
 * The rules an application's requests are read by.
 */
class ExtAuthzRules {
  static readonly CALL = CALL;
  static readonly TOOL = TOOL;
  static readonly RPC = RPC;
  static readonly METHODS = METHODS;
  static readonly MEMBERS = RULE_MEMBERS;

  static readonly MOST = AuthzenProperties.EXT_AUTHZ_MAX_RULES;

  // The two refusals of a write.
  static readonly CODE_RULE = 'STS-AUTHZEN-0180';
  static readonly CODE_TWICE = 'STS-AUTHZEN-0181';

  /**
   * Reads one rule.
   *
   * @param value - the stored JSON text, or an object with its members
   * @returns the rule, or a code and a sentence
   */
  static parse(value: unknown): Parsed {
    log.debug("Entering ExtAuthzRules.parse().");
    let given: any = value;
    if (typeof value === 'string') {
      try {
        given = JSON.parse(value);
      } catch (e) {
        log.debug("Caught in ExtAuthzRules.parse(): " +
                  ((e && (e as Error).message) || e));
        given = null;
      }
    }
    if (!given || typeof given !== 'object' || Array.isArray(given)) {
      log.debug("Leaving ExtAuthzRules.parse(). Not an object.");
      return ExtAuthzRules.refused('A gateway rule is a JSON object.');
    }
    const text = function (name: string): string {
      log.debug("Entering text(). " + name);
      log.debug("Leaving text().");
      return given[name] === undefined || given[name] === null ? ''
        : (typeof given[name] === 'string' ? given[name].trim() : '\u0000');
    };
    const rule: Rule = {
      path: text('path'), method: text('method').toUpperCase(),
      rpc: text('rpc'), tool: text('tool'),
      query: text('query').toLowerCase(), action: text('action'),
      type: text('type'), id: text('id')
    };
    if (!rule.method && rule.rpc) {
      rule.method = 'POST';
    }
    if (rule.query === 'refuse') {
      rule.query = '';
    }
    const problem = Object.keys(given).some(function (name) {
      return RULE_MEMBERS.indexOf(name) < 0;
    }) ? 'A gateway rule has the members ' + RULE_MEMBERS.join(', ') +
         ' and no other.'
      : (catalogue.operatorCodeProblem(rule)
        ? 'A gateway rule may not contain an operator error code.'
        : ExtAuthzRules.problemOf(rule));
    log.debug("Leaving ExtAuthzRules.parse(). " + !problem);
    return problem ? ExtAuthzRules.refused(problem) : { rule: rule };
  }

  // A refusal of one rule.
  private static refused(problem: string): Parsed {
    log.debug("Entering ExtAuthzRules.refused().");
    log.debug("Leaving ExtAuthzRules.refused().");
    return { code: ExtAuthzRules.CODE_RULE, problem: problem };
  }

  // What is wrong with a rule's members, or ''.
  private static problemOf(rule: Rule): string {
    log.debug("Entering ExtAuthzRules.problemOf().");
    const names = ExtAuthzRules.namesOf(rule.path);
    let problem = '';
    if (!names) {
      problem = 'path must start with "/" and be made of plain segments, ' +
        '{name} for one segment, each name once, and ** for the rest at ' +
        'the end. It has no query, no escape and no ";".';
    } else if (METHODS.indexOf(rule.method) < 0) {
      problem = 'method must be one of ' + METHODS.join(', ') + '.';
    } else if (rule.rpc && (rule.method !== 'POST' || !RPC.test(rule.rpc))) {
      problem = 'rpc must be the name of a JSON-RPC method, such as ' +
        CALL + ', of a POST.';
    } else if (rule.tool && (rule.rpc !== CALL || !TOOL.test(rule.tool))) {
      problem = 'tool must be the name of a tool, in a rule whose rpc is ' +
        CALL + '.';
    } else if (rule.query && rule.query !== 'allow') {
      problem = 'query must be refuse or allow.';
    } else if (!TEXT.test(rule.action) || !TEXT.test(rule.type) ||
               /[{}]/.test(rule.action + rule.type)) {
      problem = 'action and type must be 1 to 256 printable characters, ' +
        'with no "{" and no "}".';
    } else if (!TEXT.test(rule.id) ||
               /[{}]/.test(rule.id.replace(PLACE, '')) ||
               (rule.id.match(PLACE) || []).some(function (one) {
                 const name = one.slice(1, -1);
                 return names.indexOf(name) < 0 &&
                   !(name === 'tool' && rule.rpc === CALL);
               })) {
      problem = 'id must be 1 to 256 printable characters. A {name} in it ' +
        'must be one of the path\'s, or {tool} where rpc is ' + CALL + '.';
    }
    log.debug("Leaving ExtAuthzRules.problemOf(). " + !problem);
    return problem;
  }

  // The names in a path pattern, or null when it is not one.
  private static namesOf(path: string): string[] | null {
    log.debug("Entering ExtAuthzRules.namesOf().");
    const names: string[] = [];
    const segments = path.split('/');
    const most = AuthzenProperties.EXT_AUTHZ_MAX_SEGMENTS;
    let good = path.charAt(0) === '/' && path.length <=
      AuthzenProperties.EXT_AUTHZ_MAX_PATTERN && segments.length <= most;
    segments.slice(1).forEach(function (one, i, all) {
      const last = i === all.length - 1;
      const name = NAME.exec(one);
      if (name) {
        // `{tool}` is the call's, so a path may not have one of its own.
        good = good && names.indexOf(name[1]) < 0 && name[1] !== 'tool';
        names.push(name[1]);
      } else if (one !== REST || !last) {
        // Only the last segment may be empty: a path that ends in "/".
        good = good && (one === '' ? last
          : one !== '.' && one !== '..' && one !== REST &&
            LITERAL.test(one));
      }
    });
    log.debug("Leaving ExtAuthzRules.namesOf(). " + good);
    return good ? names : null;
  }

  /**
   * What two rules may not share: the requests they are for, with the names
   * in the path left out.
   *
   * @param rule - the rule
   * @returns the key
   */
  static keyOf(rule: Rule): string {
    log.debug("Entering ExtAuthzRules.keyOf().");
    const shape = rule.path.split('/').map(function (one) {
      return NAME.test(one) ? '{}' : one;
    }).join('/');
    log.debug("Leaving ExtAuthzRules.keyOf().");
    return [rule.method, shape, rule.rpc, rule.tool].join(' ').trim();
  }

  /**
   * The value stored for a rule: its members in one order, and none that is
   * empty.
   *
   * @param rule - the rule
   * @returns the JSON text
   */
  static valueOf(rule: Rule): string {
    log.debug("Entering ExtAuthzRules.valueOf().");
    const out: Record<string, string> = {};
    RULE_MEMBERS.forEach(function (name) {
      const value = String((rule as any)[name] || '');
      if (value) {
        out[name] = value;
      }
    });
    log.debug("Leaving ExtAuthzRules.valueOf().");
    return JSON.stringify(out);
  }

  /**
   * An application's rules, as stored.
   *
   * @param values - the attribute's values
   * @returns the rules, and what is wrong with the list. A list with
   *   anything wrong in it is not to be used: the rule that cannot be read
   *   may be the one that would have been the most specific
   */
  static listOf(values: unknown): { rules: Rule[], problems: string[] } {
    log.debug("Entering ExtAuthzRules.listOf().");
    const list = values === undefined || values === null || values === ''
      ? [] : ([] as unknown[]).concat(values as any);
    const rules: Rule[] = [];
    const problems: string[] = [];
    list.forEach(function (one) {
      const read = ExtAuthzRules.parse(one);
      const clash = read.rule ? ExtAuthzRules.clash(rules, read.rule) : '';
      if (!read.rule || clash) {
        problems.push(clash || String(read.problem));
        return;
      }
      rules.push(read.rule);
    });
    if (list.length > AuthzenProperties.EXT_AUTHZ_MAX_RULES) {
      problems.push(ExtAuthzRules.tooMany());
    }
    log.debug("Leaving ExtAuthzRules.listOf(). " + rules.length);
    return { rules: rules, problems: problems };
  }

  /**
   * The sentence for a list that is too long.
   *
   * @returns the sentence
   */
  static tooMany(): string {
    log.debug("Entering ExtAuthzRules.tooMany().");
    log.debug("Leaving ExtAuthzRules.tooMany().");
    return 'An application has at most ' +
      AuthzenProperties.EXT_AUTHZ_MAX_RULES + ' gateway rules.';
  }

  /**
   * Why a rule cannot stand beside others: one is for the same requests, or
   * one reads the body of the same path and the other does not.
   *
   * @param rules - the rules there are
   * @param rule - the one to add
   * @returns a sentence, or ''
   */
  static clash(rules: Rule[], rule: Rule): string {
    log.debug("Entering ExtAuthzRules.clash().");
    const key = ExtAuthzRules.keyOf(rule);
    const place = ExtAuthzRules.keyOf(Object.assign({}, rule,
                                                    { rpc: '', tool: '' }));
    const same = rules.some(function (one) {
      return ExtAuthzRules.keyOf(one) === key;
    });
    const mixed = rules.some(function (one) {
      return !one.rpc !== !rule.rpc && ExtAuthzRules.keyOf(Object.assign(
        {}, one, { rpc: '', tool: '' })) === place;
    });
    log.debug("Leaving ExtAuthzRules.clash(). " + (same || mixed));
    return same ? 'There is already a gateway rule for ' + key + '.'
      : (mixed ? 'The rules for ' + place + ' either all name an rpc ' +
                 'method or none does.' : '');
  }

  // How specific a pattern is, one digit a segment from the left.
  private static weightOf(rule: Rule): string {
    log.debug("Entering ExtAuthzRules.weightOf().");
    log.debug("Leaving ExtAuthzRules.weightOf().");
    return rule.path.split('/').slice(1).map(function (one) {
      return one === REST ? '0' : (NAME.test(one) ? '1' : '2');
    }).join('');
  }

  // Whether a pattern covers a path: its names' values, or null.
  private static covers(rule: Rule, path: string, folded: boolean):
      Record<string, string> | null {
    log.debug("Entering ExtAuthzRules.covers().");
    // A HOT PATH, once a segment and rule: no Entering/Leaving pair.
    const fold = function (text: string): string {
      return folded ? text.toUpperCase().toLowerCase() : text;
    };
    const pattern = rule.path.split('/').slice(1);
    const given = path.split('/').slice(1);
    const rest = pattern[pattern.length - 1] === REST;
    const found: Record<string, string> = {};
    const good = (rest ? given.length >= pattern.length &&
                         given[pattern.length - 1] !== ''
      : given.length === pattern.length) &&
      pattern.every(function (one, i) {
        const name = NAME.exec(one);
        if (name) {
          found[name[1]] = given[i];
          return given[i] !== '';
        }
        return (rest && i === pattern.length - 1) ||
          fold(one) === fold(given[i]);
      });
    log.debug("Leaving ExtAuthzRules.covers(). " + good);
    return good ? found : null;
  }

  // The most specific rules for a method and a path: all of one pattern.
  private static at(rules: Rule[], asked: Asked, folded: boolean): Rule[] {
    log.debug("Entering ExtAuthzRules.at().");
    const covering = rules.filter(function (one) {
      return one.method === asked.method &&
        !!ExtAuthzRules.covers(one, asked.path, folded);
    });
    const best = covering.map(ExtAuthzRules.weightOf).sort().pop();
    log.debug("Leaving ExtAuthzRules.at(). " + covering.length);
    return covering.filter(function (one) {
      return ExtAuthzRules.weightOf(one) === best;
    });
  }

  /**
   * Whether a request's body has to be read as one JSON-RPC message to say
   * which question it is.
   *
   * @param rules - the application's rules
   * @param asked - the method and the path
   * @returns true when the rules for that path name rpc methods
   */
  static readsBody(rules: Rule[], asked: Asked): boolean {
    log.debug("Entering ExtAuthzRules.readsBody().");
    const out = ExtAuthzRules.at(rules, asked, false).some(function (one) {
      return !!one.rpc;
    });
    log.debug("Leaving ExtAuthzRules.readsBody(). " + out);
    return out;
  }

  /**
   * The question a request is.
   *
   * @param rules - the application's rules
   * @param asked - the request: its path as sent and already checked, its
   *   method, and the JSON-RPC method and tool where the body was read
   * @returns the rule and the resource's id, or why there is none
   */
  static named(rules: Rule[], asked: Asked): Named {
    log.debug("Entering ExtAuthzRules.named().");
    const pick = function (folded: boolean): Rule[] {
      log.debug("Entering pick(). " + folded);
      // A HOT PATH, twice a rule: no Entering/Leaving pair.
      const same = function (one: string, other: string): boolean {
        return folded ? one.toUpperCase().toLowerCase() ===
          other.toUpperCase().toLowerCase() : one === other;
      };
      const here = ExtAuthzRules.at(rules, asked, folded)
        .filter(function (one) {
          return same(one.rpc, asked.rpc || '') &&
            (!one.tool || same(one.tool, asked.tool || ''));
        });
      const tool = here.filter(function (one) {
        return !!one.tool;
      });
      log.debug("Leaving pick(). " + here.length);
      return tool.length ? tool : here;
    };
    const exact = pick(false);
    const near = pick(true);
    let out: Named;
    if (exact.length > 1) {
      out = { why: 'ambiguous' };
    } else if (near.length !== exact.length || near[0] !== exact[0]) {
      out = { why: 'case' };
    } else if (!exact.length) {
      out = { why: 'none' };
    } else {
      const found = Object.assign({ tool: asked.tool || '' },
        ExtAuthzRules.covers(exact[0], asked.path, false));
      out = { rule: exact[0], id: exact[0].id.replace(PLACE,
        function (_whole: string, name: string): string {
          return String((found as Record<string, string>)[name]);
        }) };
    }
    log.debug("Leaving ExtAuthzRules.named(). " + (out.why || 'Named.'));
    return out;
  }

  /**
   * The ready set for an MCP server at one path. Opening and closing a
   * session, and the messages that keep it, are `mcp.connect` on the server;
   * its list of tools is `mcp.list` on the server; and a call is `mcp.call`
   * on the tool, by its name. What each may do is the policy's to say.
   *
   * @param path - where the server is
   * @param server - the resource id of the server itself
   * @returns the rules
   */
  static mcpSet(path: string, server: string): Rule[] {
    log.debug("Entering ExtAuthzRules.mcpSet().");
    const rule = function (method: string, rpc: string, action: string,
                           type: string, id: string): Rule {
      log.debug("Entering rule(). " + method + ' ' + rpc);
      log.debug("Leaving rule().");
      return { path: path, method: method, rpc: rpc, tool: '', query: '',
               action: action, type: type, id: id };
    };
    log.debug("Leaving ExtAuthzRules.mcpSet().");
    return ['initialize', 'notifications/initialized',
            'notifications/cancelled', 'ping'].map(function (one) {
      return rule('POST', one, 'mcp.connect', 'mcp-server', server);
    }).concat([
      rule('GET', '', 'mcp.connect', 'mcp-server', server),
      rule('DELETE', '', 'mcp.connect', 'mcp-server', server),
      rule('POST', 'tools/list', 'mcp.list', 'mcp-server', server),
      rule('POST', CALL, 'mcp.call', 'tool', '{tool}')
    ]);
  }
}

export = ExtAuthzRules;
