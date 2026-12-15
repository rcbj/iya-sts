// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: http_status_rules.js
//
// ---------------------------------------------------------------------------
// WHERE A BARE HTTP STATUS NUMBER IS STILL A NUMBER.
//
// `common/http_status.ts` is the table. This file is the reader that finds
// a numeric code sitting where that table's name should be, so the rewrite
// and `tests/http_status.js` cannot disagree about what "where" means.
//
// A number counts when it is one of the table's codes AND it is:
//
//   * the status argument of `.status(`, `.statusCode(`, `.writeHead(`,
//     `.sendStatus(` or `.redirect(`;
//   * compared with an expression that ends in `status` or `statusCode`;
//   * assigned to one, or named by an object property `status` / `statusCode`;
//   * the other argument of equal / strictEqual / deepEqual (and the not-
//     variants) when one argument is that expression;
//   * a `case` of a `switch` on that expression;
//   * an element of an array whose `.includes` / `.indexOf` / `.has` is
//     that expression;
//   * the argument of a function or method whose parameter is named
//     `status` or `statusCode`.
//
// It does NOT count inside a string, a comment or a regular expression, nor
// as the operand of `<` `>` `<=` `>=` when the number is 100, 599, 600 or
// 999: those are the edges of "is this a three-digit status", not a
// response. A number inside another call, or in brackets, is that call's
// business.
//
// NO ENTERING/LEAVING PAIR ON ANY FUNCTION HERE. Each one runs once per
// token, or once per file of a walk of the whole tree, and a log line per
// call would drown the run. The hot-path exception, for the file.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

// The same codes as `common/http_status.ts`. The test checks the class
// against this table in both directions.
const CODES = {
  100: 'CONTINUE',
  101: 'SWITCHING_PROTOCOLS',
  200: 'OK',
  201: 'CREATED',
  202: 'ACCEPTED',
  203: 'NON_AUTHORITATIVE_INFORMATION',
  204: 'NO_CONTENT',
  205: 'RESET_CONTENT',
  206: 'PARTIAL_CONTENT',
  300: 'MULTIPLE_CHOICES',
  301: 'MOVED_PERMANENTLY',
  302: 'FOUND',
  303: 'SEE_OTHER',
  304: 'NOT_MODIFIED',
  305: 'USE_PROXY',
  307: 'TEMPORARY_REDIRECT',
  308: 'PERMANENT_REDIRECT',
  400: 'BAD_REQUEST',
  401: 'UNAUTHORIZED',
  402: 'PAYMENT_REQUIRED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  405: 'METHOD_NOT_ALLOWED',
  406: 'NOT_ACCEPTABLE',
  407: 'PROXY_AUTHENTICATION_REQUIRED',
  408: 'REQUEST_TIMEOUT',
  409: 'CONFLICT',
  410: 'GONE',
  411: 'LENGTH_REQUIRED',
  412: 'PRECONDITION_FAILED',
  413: 'CONTENT_TOO_LARGE',
  414: 'URI_TOO_LONG',
  415: 'UNSUPPORTED_MEDIA_TYPE',
  416: 'RANGE_NOT_SATISFIABLE',
  417: 'EXPECTATION_FAILED',
  421: 'MISDIRECTED_REQUEST',
  422: 'UNPROCESSABLE_CONTENT',
  426: 'UPGRADE_REQUIRED',
  429: 'TOO_MANY_REQUESTS',
  500: 'INTERNAL_SERVER_ERROR',
  501: 'NOT_IMPLEMENTED',
  502: 'BAD_GATEWAY',
  503: 'SERVICE_UNAVAILABLE',
  504: 'GATEWAY_TIMEOUT',
  505: 'HTTP_VERSION_NOT_SUPPORTED',
  507: 'INSUFFICIENT_STORAGE',
  508: 'LOOP_DETECTED'
};

// Inequality against one of these asks "is it a three-digit status at
// all", not "is it this response". `status <= 599` is SCIM's ceiling.
const RANGE_EDGE = new Set(['100', '599', '600', '999']);

const CMP = new Set(['==', '===', '!=', '!==', '<', '>', '<=', '>=']);
const INEQ = new Set(['<', '>', '<=', '>=']);

const KEYWORDS = new Set([
  'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger',
  'default', 'delete', 'do', 'else', 'export', 'extends', 'false',
  'finally', 'for', 'function', 'if', 'import', 'in', 'instanceof',
  'new', 'null', 'return', 'super', 'switch', 'this', 'throw', 'true',
  'try', 'typeof', 'var', 'void', 'while', 'with', 'yield', 'let',
  'static', 'implements', 'interface', 'package', 'private', 'protected',
  'public', 'await', 'enum', 'async', 'of', 'from', 'as', 'readonly',
  'override', 'abstract', 'type', 'declare', 'namespace', 'module',
  'satisfies', 'infer', 'keyof', 'unique', 'undefined'
]);

// A keyword that can sit immediately before a regular expression.
const REGEX_KEYWORD = new Set([
  'return', 'throw', 'case', 'delete', 'typeof', 'void', 'in', 'of',
  'instanceof', 'else', 'do', 'yield', 'await', 'new'
]);

const MODIFIER = new Set([
  'public', 'private', 'protected', 'readonly', 'override', 'static',
  'async', 'abstract'
]);

const ASSERT = new Set([
  'equal', 'notEqual', 'strictEqual', 'notStrictEqual', 'deepEqual',
  'deepStrictEqual'
]);

const STATUS_METHOD = new Set([
  'status', 'statusCode', 'writeHead', 'sendStatus', 'redirect'
]);

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.claude', 'node-ldapjs', 'coverage', 'apidocs',
  '.terraform', 'embedded', 'target', '__pycache__', 'vectors'
]);

// Generated bundles. They are gitignored build output, and a walk that
// rewrote one would be undone by the next image build.
function skipFileName(name) {
  return name.endsWith('.bundle.js') || name.endsWith('-spa.js') ||
    name.endsWith('.js.br') || name.endsWith('.js.gz') ||
    name === 'browser-check.js' || name.endsWith('.d.ts') ||
    name.endsWith('.min.js');
}

function skipDir(name) {
  return SKIP_DIRS.has(name) || name.indexOf('wt-iya-sts-') === 0;
}

/**
 * The name `common/http_status.ts` gives this code, or null.
 *
 * @param {string} text the token's text
 * @returns {string|null}
 */
function codeName(text) {
  if (!/^[0-9]+$/.test(text)) {
    return null;
  }
  return CODES[text] || null;
}

/**
 * Tokens of `text`, with comments, strings and regular expressions omitted.
 * Template expressions (`${ ... }`) are tokenized as code.
 *
 * @param {string} text
 * @returns {{type:string, text:string, start:number, end:number}[]}
 */
function tokenize(text) {
  const tokens = [];
  const n = text.length;
  let i = 0;
  if (text.startsWith('#!')) {
    while (i < n && text[i] !== '\n') {
      i++;
    }
  }
  /** @type {string[]} */
  const mode = ['code'];
  let exprBrace = 0;

  function push(type, start, end) {
    tokens.push({ type: type, text: text.slice(start, end), start: start,
      end: end });
  }

  function startsRegex() {
    if (tokens.length === 0) {
      return true;
    }
    const prev = tokens[tokens.length - 1];
    if (prev.type === 'kw') {
      return REGEX_KEYWORD.has(prev.text);
    }
    if (prev.type === 'num' || prev.type === 'ident') {
      return false;
    }
    // `)` and `]` end a value, so `/` divides. `}` ends a block or an
    // object; a statement can follow, and a statement can open with a
    // regular expression. The cost of the other reading is a missed
    // status number inside an object literal that divides, which this
    // tree does not do.
    if (prev.text === ')' || prev.text === ']') {
      return false;
    }
    return true;
  }

  function scanRegex(start) {
    let j = start + 1;
    let inClass = false;
    while (j < n) {
      const c = text[j];
      if (c === '\\') {
        j += 2;
        continue;
      }
      if (c === '\n') {
        return -1;
      }
      if (c === '[') {
        inClass = true;
      } else if (c === ']' && inClass) {
        inClass = false;
      } else if (c === '/' && !inClass) {
        j++;
        while (j < n && /[a-zA-Z]/.test(text[j])) {
          j++;
        }
        return j;
      }
      j++;
    }
    return -1;
  }

  while (i < n) {
    const c = text[i];
    if (mode[mode.length - 1] === 'tmpl') {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '`') {
        mode.pop();
        i++;
        continue;
      }
      if (c === '$' && text[i + 1] === '{') {
        mode.push('code');
        exprBrace = 0;
        i += 2;
        continue;
      }
      i++;
      continue;
    }
    if (mode.length > 1 && c === '}' && exprBrace === 0) {
      mode.pop();
      i++;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f') {
      i++;
      continue;
    }
    if (c === '/' && text[i + 1] === '/') {
      i += 2;
      while (i < n && text[i] !== '\n') {
        i++;
      }
      continue;
    }
    if (c === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) {
        i++;
      }
      i = Math.min(n, i + 2);
      continue;
    }
    if (c === '"' || c === '\'') {
      const q = c;
      i++;
      while (i < n && text[i] !== q) {
        if (text[i] === '\\') {
          i += 2;
        } else {
          i++;
        }
      }
      i++;
      continue;
    }
    if (c === '`') {
      mode.push('tmpl');
      i++;
      continue;
    }
    if (c === '{') {
      push('p', i, i + 1);
      if (mode.length > 1) {
        exprBrace++;
      }
      i++;
      continue;
    }
    if (c === '}') {
      push('p', i, i + 1);
      if (mode.length > 1 && exprBrace > 0) {
        exprBrace--;
      }
      i++;
      continue;
    }
    if (c === '/' && text[i + 1] !== '=' && startsRegex()) {
      const end = scanRegex(i);
      if (end > i) {
        push('regex', i, end);
        i = end;
        continue;
      }
    }
    const three = text.slice(i, i + 3);
    if (three === '===' || three === '!==' || three === '>>>' ||
        three === '...' || three === '**=') {
      push('p', i, i + 3);
      i += 3;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (two === '==' || two === '!=' || two === '<=' || two === '>=' ||
        two === '=>' || two === '&&' || two === '||' || two === '??' ||
        two === '?.' || two === '++' || two === '--' || two === '+=' ||
        two === '-=' || two === '*=' || two === '/=' || two === '%=' ||
        two === '&=' || two === '|=' || two === '^=' || two === '<<' ||
        two === '>>' || two === '**') {
      push('p', i, i + 2);
      i += 2;
      continue;
    }
    if ('()[].,;?:<>=!+-*%&|^~@#'.indexOf(c) >= 0) {
      push('p', i, i + 1);
      i++;
      continue;
    }
    if (c >= '0' && c <= '9') {
      const start = i;
      if (c === '0' && (text[i + 1] === 'x' || text[i + 1] === 'X')) {
        i += 2;
        while (i < n && /[0-9a-fA-F]/.test(text[i])) {
          i++;
        }
      } else {
        while (i < n && text[i] >= '0' && text[i] <= '9') {
          i++;
        }
        if (text[i] === '.' && text[i + 1] >= '0' && text[i + 1] <= '9') {
          i++;
          while (i < n && text[i] >= '0' && text[i] <= '9') {
            i++;
          }
        }
        if (text[i] === 'e' || text[i] === 'E') {
          const e = i;
          i++;
          if (text[i] === '+' || text[i] === '-') {
            i++;
          }
          if (text[i] >= '0' && text[i] <= '9') {
            while (i < n && text[i] >= '0' && text[i] <= '9') {
              i++;
            }
          } else {
            i = e;
          }
        }
      }
      if (text[i] === 'n') {
        i++;
      }
      push('num', start, i);
      continue;
    }
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c === '_' ||
        c === '$') {
      const start = i;
      i++;
      while (i < n) {
        const d = text[i];
        if ((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z') ||
            (d >= '0' && d <= '9') || d === '_' || d === '$') {
          i++;
        } else {
          break;
        }
      }
      const word = text.slice(start, i);
      push(KEYWORDS.has(word) ? 'kw' : 'ident', start, i);
      continue;
    }
    // An unrecognised character (a unicode identifier, a stray). Skip one
    // so a later status number is still found.
    i++;
  }
  return tokens;
}

/**
 * How many tokens, from `i`, are one status expression: `status`,
 * `statusCode`, `res.status`, `res?.statusCode`, with surrounding
 * parentheses. Zero when it is not.
 *
 * @param {{type:string, text:string}[]} tokens
 * @param {number} i
 * @returns {number}
 */
function statusExprLength(tokens, i) {
  let j = i;
  let opens = 0;
  while (tokens[j] && tokens[j].text === '(') {
    opens++;
    j++;
  }
  if (!tokens[j]) {
    return 0;
  }
  if (tokens[j].text !== 'this' && tokens[j].type !== 'ident' &&
      tokens[j].type !== 'kw') {
    return 0;
  }
  let k = j + 1;
  let last = tokens[j].text;
  const first = tokens[j].text;
  while (tokens[k] && (tokens[k].text === '.' || tokens[k].text === '?.') &&
      tokens[k + 1] &&
      (tokens[k + 1].type === 'ident' || tokens[k + 1].type === 'kw')) {
    last = tokens[k + 1].text;
    k += 2;
  }
  if (last !== 'status' && last !== 'statusCode') {
    return 0;
  }
  if (first === 'HttpStatus') {
    return 0;
  }
  while (opens > 0 && tokens[k] && tokens[k].text === ')') {
    k++;
    opens--;
  }
  if (opens > 0) {
    return 0;
  }
  return k - i;
}

/**
 * Index of the token that closes the opener at `openIdx`.
 *
 * @param {{text:string}[]} tokens
 * @param {number} openIdx
 * @returns {number}
 */
function matchingClose(tokens, openIdx) {
  const open = tokens[openIdx].text;
  const close = open === '(' ? ')' : open === '{' ? '}' : open === '[' ? ']'
    : null;
  if (!close) {
    return -1;
  }
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    if (tokens[i].text === open) {
      depth++;
    } else if (tokens[i].text === close) {
      depth--;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

/**
 * The first identifier of a parameter that is not a modifier, or ''.
 *
 * @param {{type:string, text:string}[]} slice
 * @returns {string}
 */
function paramName(slice) {
  let i = 0;
  if (slice[i] && slice[i].text === '...') {
    i++;
  }
  while (slice[i] && slice[i].type === 'kw' && MODIFIER.has(slice[i].text)) {
    i++;
  }
  if (slice[i] && (slice[i].type === 'ident' || slice[i].type === 'kw') &&
      !MODIFIER.has(slice[i].text)) {
    return slice[i].text;
  }
  return '';
}

/**
 * Split the parameter list that opens at `openIdx`.
 *
 * @param {{type:string, text:string}[]} tokens
 * @param {number} openIdx
 * @returns {{params:{type:string, text:string}[][], closeIdx:number}}
 */
function splitParams(tokens, openIdx) {
  const params = [];
  let depth = 1;
  let start = openIdx + 1;
  let i = openIdx + 1;
  while (i < tokens.length && depth > 0) {
    const t = tokens[i].text;
    if (t === '(' || t === '{' || t === '[' || t === '<') {
      depth++;
    } else if (t === ')' || t === '}' || t === ']' || t === '>') {
      depth--;
      if (depth === 0) {
        break;
      }
    } else if (t === ',' && depth === 1) {
      params.push(tokens.slice(start, i));
      start = i + 1;
    }
    i++;
  }
  if (start < i) {
    params.push(tokens.slice(start, i));
  }
  return { params: params, closeIdx: i };
}

/**
 * Index just after a TypeScript type that starts at `i`.
 *
 * @param {{text:string, type:string}[]} tokens
 * @param {number} i
 * @returns {number}
 */
function skipType(tokens, i) {
  if (!tokens[i]) {
    return i;
  }
  if (tokens[i].text === '{') {
    const end = matchingClose(tokens, i);
    return end < 0 ? i : end + 1;
  }
  if (tokens[i].text === '(') {
    const end = matchingClose(tokens, i);
    i = end < 0 ? i : end + 1;
    if (tokens[i] && tokens[i].text === '=>') {
      i++;
      return skipType(tokens, i);
    }
    return i;
  }
  if (tokens[i].type === 'ident' || tokens[i].type === 'kw' ||
      tokens[i].type === 'num') {
    i++;
    while (tokens[i] && tokens[i].text === '.' && tokens[i + 1]) {
      i += 2;
    }
    if (tokens[i] && tokens[i].text === '<') {
      let depth = 0;
      while (tokens[i]) {
        if (tokens[i].text === '<') {
          depth++;
        } else if (tokens[i].text === '>') {
          depth--;
          i++;
          if (depth === 0) {
            break;
          }
          continue;
        }
        i++;
      }
    }
    while (tokens[i] && tokens[i].text === '[') {
      const end = matchingClose(tokens, i);
      if (end < 0) {
        break;
      }
      i = end + 1;
    }
  } else {
    return i;
  }
  if (tokens[i] && (tokens[i].text === '|' || tokens[i].text === '&')) {
    return skipType(tokens, i + 1);
  }
  return i;
}

/**
 * Index of the `{` that opens `class`'s body, the class's names, and the
 * token index of the class keyword. Names are the class name and, for
 * `const Foo = class`, the const's name too.
 *
 * @param {{type:string, text:string}[]} tokens
 * @param {number} classIdx
 * @returns {{open:number, names:string[]}|null}
 */
function classHeader(tokens, classIdx) {
  const names = [];
  const prev = tokens[classIdx - 1];
  const before = tokens[classIdx - 2];
  if (prev && prev.text === '=' && before &&
      (before.type === 'ident' || before.type === 'kw')) {
    names.push(before.text);
  }
  let i = classIdx + 1;
  if (tokens[i] && (tokens[i].type === 'ident' || tokens[i].type === 'kw') &&
      tokens[i].text !== 'extends' && tokens[i].text !== 'implements') {
    names.push(tokens[i].text);
    i++;
  }
  if (tokens[i] && tokens[i].text === '<') {
    let depth = 0;
    while (tokens[i]) {
      if (tokens[i].text === '<') {
        depth++;
      } else if (tokens[i].text === '>') {
        depth--;
        i++;
        if (depth === 0) {
          break;
        }
        continue;
      }
      i++;
    }
  }
  // `extends` and `implements` clauses, including a `{` inside a type
  // argument, end at the body brace only when angles and parens are shut.
  let angle = 0;
  let paren = 0;
  while (tokens[i]) {
    const t = tokens[i].text;
    if (t === '<') {
      angle++;
    } else if (t === '>') {
      angle = Math.max(0, angle - 1);
    } else if (t === '(') {
      paren++;
    } else if (t === ')') {
      paren = Math.max(0, paren - 1);
    } else if (t === '{' && angle === 0 && paren === 0) {
      return { open: i, names: names };
    } else if (t === ';' && angle === 0 && paren === 0) {
      return null;
    }
    i++;
  }
  return null;
}

/**
 * Functions and methods in `tokens` whose parameter is `status` or
 * `statusCode`. `methods` is keyed `Class.method`.
 *
 * @param {{type:string, text:string, start:number}[]} tokens
 * @returns {{functions:Map<string, number>, methods:Map<string, number>}}
 */
function collectSignatures(tokens) {
  const functions = new Map();
  const methods = new Map();
  /** @type {{depth:number, names:string[]}[]} */
  const classes = [];
  let brace = 0;
  /** @type {Map<number, string[]>} */
  const classAt = new Map();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].text === 'class') {
      const header = classHeader(tokens, i);
      if (header) {
        classAt.set(header.open, header.names);
      }
    }
  }
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.text === '{') {
      brace++;
      if (classAt.has(i)) {
        classes.push({ depth: brace, names: classAt.get(i) || [] });
      }
      continue;
    }
    if (t.text === '}') {
      if (classes.length && classes[classes.length - 1].depth === brace) {
        classes.pop();
      }
      brace--;
      continue;
    }
    // `name = (params) =>` or `name(params) {`, and `function name(`.
    let nameIdx = -1;
    let parenIdx = -1;
    if (t.type === 'ident' && tokens[i + 1] && tokens[i + 1].text === '(') {
      nameIdx = i;
      parenIdx = i + 1;
    } else if ((t.type === 'ident' || t.type === 'kw') &&
        tokens[i + 1] && tokens[i + 1].text === '=' &&
        tokens[i + 2] && tokens[i + 2].text === '(') {
      nameIdx = i;
      parenIdx = i + 2;
    } else if (t.text === 'function' && tokens[i + 1] &&
        tokens[i + 1].type === 'ident' && tokens[i + 2] &&
        tokens[i + 2].text === '(') {
      nameIdx = i + 1;
      parenIdx = i + 2;
    }
    if (parenIdx < 0) {
      continue;
    }
    const name = tokens[nameIdx].text;
    if (KEYWORDS.has(name) && t.text !== 'function') {
      continue;
    }
    const split = splitParams(tokens, parenIdx);
    if (!tokens[split.closeIdx] || tokens[split.closeIdx].text !== ')') {
      continue;
    }
    let after = split.closeIdx + 1;
    if (tokens[after] && tokens[after].text === ':') {
      after = skipType(tokens, after + 1);
    }
    const next = tokens[after] && tokens[after].text;
    if (next !== '{' && next !== '=>') {
      continue;
    }
    let statusAt = -1;
    split.params.forEach(function (slice, index) {
      const called = paramName(slice);
      if (called === 'status' || called === 'statusCode') {
        statusAt = index;
      }
    });
    if (statusAt < 0) {
      continue;
    }
    const cls = classes.length ? classes[classes.length - 1] : null;
    if (cls && t.text !== 'function') {
      cls.names.forEach(function (className) {
        methods.set(className + '.' + name, statusAt);
      });
    }
    if (!cls || t.text === 'function') {
      functions.set(name, statusAt);
    }
  }
  return { functions: functions, methods: methods };
}

/**
 * End index (exclusive) of the expression that starts at `start`, stopping
 * at a comma, semicolon or closer at the expression's own depth.
 *
 * @param {{text:string}[]} tokens
 * @param {number} start
 * @param {number} limit
 * @returns {number}
 */
function expressionEnd(tokens, start, limit) {
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let angle = 0;
  let i = start;
  while (i < limit && i < tokens.length) {
    const t = tokens[i].text;
    if (paren === 0 && bracket === 0 && brace === 0 && angle === 0 &&
        (t === ',' || t === ';' || t === ')' || t === '}' || t === ']')) {
      break;
    }
    if (t === '(') {
      paren++;
    } else if (t === ')') {
      paren--;
    } else if (t === '[') {
      bracket++;
    } else if (t === ']') {
      bracket--;
    } else if (t === '{') {
      brace++;
    } else if (t === '}') {
      brace--;
    } else if (t === '<') {
      angle++;
    } else if (t === '>') {
      angle = Math.max(0, angle - 1);
    }
    i++;
  }
  return i;
}

/**
 * Record HTTP-status numeric leaves in `tokens[start, end)`. A number that
 * is a comparison operand, a nested call's argument or a bracket index is
 * left alone.
 *
 * @param {{type:string, text:string, start:number, end:number}[]} tokens
 * @param {number} start
 * @param {number} end
 * @param {Map<number, {start:number, end:number, name:string, kind:string}>} out
 * @param {string} kind
 */
function markLeaves(tokens, start, end, out, kind) {
  let i = start;
  while (i < end) {
    const t = tokens[i];
    if (t.text === '(' && i > start) {
      const prev = tokens[i - 1];
      if (prev && (prev.type === 'ident' || prev.type === 'kw' ||
          prev.text === ')' || prev.text === ']')) {
        const close = matchingClose(tokens, i);
        i = close < 0 ? i + 1 : close + 1;
        continue;
      }
    }
    if (t.text === '[') {
      const close = matchingClose(tokens, i);
      i = close < 0 ? i + 1 : close + 1;
      continue;
    }
    if (t.type === 'num') {
      const prev = tokens[i - 1];
      const next = tokens[i + 1];
      const compared = (prev && CMP.has(prev.text)) ||
        (next && next.text && CMP.has(next.text));
      if (!compared) {
        const name = codeName(t.text);
        if (name) {
          out.set(t.start, { start: t.start, end: t.end, name: name,
            kind: kind });
        }
      }
    }
    i++;
  }
}

/**
 * The argument ranges of the call whose `(` is `parenIdx`.
 *
 * @param {{text:string}[]} tokens
 * @param {number} parenIdx
 * @returns {{start:number, end:number}[]}
 */
function callArgs(tokens, parenIdx) {
  const close = matchingClose(tokens, parenIdx);
  if (close < 0) {
    return [];
  }
  const args = [];
  let start = parenIdx + 1;
  let depth = 0;
  for (let i = parenIdx + 1; i < close; i++) {
    const t = tokens[i].text;
    if (t === '(' || t === '{' || t === '[' || t === '<') {
      depth++;
    } else if (t === ')' || t === '}' || t === ']' || t === '>') {
      depth = Math.max(0, depth - 1);
    } else if (t === ',' && depth === 0) {
      args.push({ start: start, end: i });
      start = i + 1;
    }
  }
  if (start < close) {
    args.push({ start: start, end: close });
  } else if (args.length === 0 && parenIdx + 1 === close) {
    return [];
  }
  return args;
}

/**
 * Every bare HTTP status number in `text`.
 *
 * `globalMethods` is `Class.method` to the index of its `status` parameter,
 * collected from the other files. This file's own signatures are read here.
 *
 * @param {string} text
 * @param {Map<string, number>} globalMethods
 * @returns {{start:number, end:number, name:string, kind:string}[]}
 */
function findReplacements(text, globalMethods) {
  const tokens = tokenize(text);
  const local = collectSignatures(tokens);
  /** @type {Map<number, {start:number, end:number, name:string, kind:string}>} */
  const found = new Map();
  /** @type {{depth:number, names:string[]}[]} */
  const classes = [];
  let brace = 0;
  /** @type {Map<number, string[]>} */
  const classAt = new Map();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].text === 'class') {
      const header = classHeader(tokens, i);
      if (header) {
        classAt.set(header.open, header.names);
      }
    }
  }

  function currentClass() {
    return classes.length ? classes[classes.length - 1].names : [];
  }

  function considerCompare(numIdx, op) {
    const num = tokens[numIdx];
    if (INEQ.has(op) && RANGE_EDGE.has(num.text)) {
      return;
    }
    const name = codeName(num.text);
    if (!name) {
      return;
    }
    found.set(num.start, { start: num.start, end: num.end, name: name,
      kind: 'compare' });
  }

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.text === '{') {
      brace++;
      if (classAt.has(i)) {
        classes.push({ depth: brace, names: classAt.get(i) || [] });
      }
    } else if (t.text === '}') {
      if (classes.length && classes[classes.length - 1].depth === brace) {
        classes.pop();
      }
      brace--;
    }

    // Comparison, number on either side.
    if (t.type === 'num' && tokens[i - 1] && CMP.has(tokens[i - 1].text)) {
      const len = statusExprLength(tokens, i - 2);
      // The expression ends at the token immediately before the operator.
      if (len > 0 && i - 2 - len + 1 >= 0) {
        const start = i - 1 - len;
        if (start >= 0 && statusExprLength(tokens, start) === len) {
          considerCompare(i, tokens[i - 1].text);
        }
      } else if (i >= 2) {
        // Walk back: the operator's other side is the status expression
        // that ENDS at i-2. Match by trying the length from a candidate.
        const endAt = i - 2;
        // Parentheses and property chains: probe a window.
        for (let back = 1; back <= 8 && endAt - back + 1 >= 0; back++) {
          const start = endAt - back + 1;
          if (statusExprLength(tokens, start) === back) {
            considerCompare(i, tokens[i - 1].text);
            break;
          }
        }
      }
    }
    if (t.type === 'num' && tokens[i + 1] && CMP.has(tokens[i + 1].text)) {
      const len = statusExprLength(tokens, i + 2);
      if (len > 0) {
        considerCompare(i, tokens[i + 1].text);
      }
    }

    // Property `status: <expr>` and assignment `status = <expr>`.
    if ((t.text === 'status' || t.text === 'statusCode') &&
        tokens[i + 1] &&
        (tokens[i + 1].text === ':' || tokens[i + 1].text === '=')) {
      const prev = tokens[i - 1];
      const isProp = tokens[i + 1].text === ':' && prev &&
        (prev.text === '{' || prev.text === ',');
      const isAssign = tokens[i + 1].text === '=' &&
        (!prev || prev.text === '.' || prev.text === '?.' ||
          prev.text === ';' || prev.text === '{' || prev.text === '}' ||
          prev.text === '(' || prev.type === 'kw');
      // `foo.status =` is a property access: previous is `.`.
      // A bare `status =` at statement position too.
      const propAccess = tokens[i + 1].text === '=' && prev &&
        (prev.text === '.' || prev.text === '?.');
      if (isProp || isAssign || propAccess) {
        const expr = i + 2;
        const limit = expressionEnd(tokens, expr, tokens.length);
        markLeaves(tokens, expr, limit, found,
          isProp ? 'property' : 'assign');
      }
    }

    // Calls.
    if (t.text === '(' && i > 0) {
      const callee = tokens[i - 1];
      if (!callee || (callee.type !== 'ident' && callee.type !== 'kw')) {
        continue;
      }
      const args = callArgs(tokens, i);
      const dotted = tokens[i - 2] &&
        (tokens[i - 2].text === '.' || tokens[i - 2].text === '?.');
      if (dotted && STATUS_METHOD.has(callee.text) && args[0]) {
        markLeaves(tokens, args[0].start, args[0].end, found, 'call');
      }
      if (ASSERT.has(callee.text) && args.length >= 2) {
        const left = statusExprLength(tokens, args[0].start);
        const right = statusExprLength(tokens, args[1].start);
        if (left > 0 && args[0].start + left === args[0].end) {
          markLeaves(tokens, args[1].start, args[1].end, found, 'assert');
        } else if (right > 0 && args[1].start + right === args[1].end) {
          markLeaves(tokens, args[0].start, args[0].end, found, 'assert');
        }
      }
      let statusAt = -1;
      if (dotted) {
        const obj = tokens[i - 3];
        if (obj && (obj.text === 'this' || obj.text === 'super')) {
          const names = currentClass();
          for (let n = 0; n < names.length; n++) {
            const key = names[n] + '.' + callee.text;
            if (globalMethods.has(key)) {
              statusAt = globalMethods.get(key);
              break;
            }
            if (local.methods.has(key)) {
              statusAt = local.methods.get(key);
              break;
            }
          }
        } else if (obj && (obj.type === 'ident' || obj.type === 'kw')) {
          const key = obj.text + '.' + callee.text;
          if (globalMethods.has(key)) {
            statusAt = globalMethods.get(key);
          } else if (local.methods.has(key)) {
            statusAt = local.methods.get(key);
          }
        }
      } else if (local.functions.has(callee.text)) {
        statusAt = local.functions.get(callee.text);
      }
      if (statusAt >= 0 && args[statusAt]) {
        markLeaves(tokens, args[statusAt].start, args[statusAt].end, found,
          'param');
      }
      if (dotted &&
          (callee.text === 'includes' || callee.text === 'indexOf' ||
            callee.text === 'has') && args[0]) {
        const len = statusExprLength(tokens, args[0].start);
        if (len > 0 && args[0].start + len === args[0].end) {
          // The receiver is the `[` ... `]` immediately before `.includes`.
          const dot = i - 2;
          const bracket = tokens[dot - 1];
          if (bracket && bracket.text === ']') {
            let open = -1;
            let depth = 0;
            for (let b = dot - 1; b >= 0; b--) {
              if (tokens[b].text === ']') {
                depth++;
              } else if (tokens[b].text === '[') {
                depth--;
                if (depth === 0) {
                  open = b;
                  break;
                }
              }
            }
            if (open >= 0) {
              markLeaves(tokens, open + 1, dot - 1, found, 'includes');
            }
          }
        }
      }
    }

    // `switch (status) { case 200:`.
    if (t.text === 'switch' && tokens[i + 1] && tokens[i + 1].text === '(') {
      const close = matchingClose(tokens, i + 1);
      const len = statusExprLength(tokens, i + 2);
      if (close > i && len > 0 && i + 2 + len === close &&
          tokens[close + 1] && tokens[close + 1].text === '{') {
        const body = matchingClose(tokens, close + 1);
        let depth = 0;
        for (let c = close + 2; c < body; c++) {
          if (tokens[c].text === '{') {
            depth++;
          } else if (tokens[c].text === '}') {
            depth--;
          } else if (depth === 0 && tokens[c].text === 'case' &&
              tokens[c + 1] && tokens[c + 1].type === 'num') {
            const name = codeName(tokens[c + 1].text);
            if (name) {
              found.set(tokens[c + 1].start, {
                start: tokens[c + 1].start, end: tokens[c + 1].end,
                name: name, kind: 'case' });
            }
          }
        }
      }
    }
  }
  return Array.from(found.values());
}

/**
 * Source files under `root`, skipping dependencies, the submodule, build
 * output and a compiled `.js` that has a `.ts` beside it.
 *
 * @param {string} root
 * @returns {string[]}
 */
function sourceFiles(root) {
  /** @type {string[]} */
  const out = [];
  function walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      // An unreadable directory has nothing to scan.
      return;
    }
    const names = entries.map(function (entry) { return entry.name; });
    entries.forEach(function (entry) {
      if (entry.name === '.' || entry.name === '..') {
        return;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!skipDir(entry.name)) {
          walk(full);
        }
        return;
      }
      if (!entry.isFile() || skipFileName(entry.name)) {
        return;
      }
      if (!/\.(js|ts)$/.test(entry.name)) {
        return;
      }
      if (entry.name.endsWith('.js')) {
        const twin = entry.name.slice(0, -3) + '.ts';
        if (names.indexOf(twin) >= 0) {
          return;
        }
      }
      out.push(full);
    });
  }
  walk(root);
  return out;
}

module.exports = {
  CODES: CODES,
  codeName: codeName,
  tokenize: tokenize,
  collectSignatures: collectSignatures,
  findReplacements: findReplacements,
  sourceFiles: sourceFiles
};

// A handful of shapes the rewrite depends on. Run with
// `node tests/tools/http_status_rules.js`. Not a test the harness loads:
// this file lives under tests/tools/.
if (require.main === module) {
  /** @type {{name:string, text:string, want:string[]}[]} */
  const cases = [
    { name: 'res.status', text: 'res.status(200);', want: ['OK'] },
    { name: 'writeHead ternary',
      text: 'res.writeHead(body ? 200 : 202);',
      want: ['OK', 'ACCEPTED'] },
    { name: 'compare',
      text: 'if (status === 404 || r.status !== 204) {}',
      want: ['NOT_FOUND', 'NO_CONTENT'] },
    { name: 'compare left',
      text: 'return 200 === res.statusCode;',
      want: ['OK'] },
    { name: 'range edge stays',
      text: 'if (status < 100 || status > 999) {}',
      want: [] },
    { name: 'scim ceiling stays',
      text: 'return status >= 100 && status <= 599;',
      want: [] },
    { name: 'class floor',
      text: 'if (status >= 200 && status < 300) {}',
      want: ['OK', 'MULTIPLE_CHOICES'] },
    { name: 'string and comment',
      text: 'const s = "res.status(200)"; // status(404)\nres.status(403);',
      want: ['FORBIDDEN'] },
    { name: 'regex',
      text: 'const re = /status\\(200\\)/; res.status(201);',
      want: ['CREATED'] },
    { name: 'template',
      text: 'const s = `x ${res.status(500)}`;',
      want: ['INTERNAL_SERVER_ERROR'] },
    { name: 'assert',
      text: 'assert.strictEqual(page.status, 200);',
      want: ['OK'] },
    { name: 'assert ternary',
      text: 't.equal(got.status, stranger ? 400 : 200, "m");',
      want: ['BAD_REQUEST', 'OK'] },
    { name: 'property',
      text: 'return { status: 201, statusCode: 204 };',
      want: ['CREATED', 'NO_CONTENT'] },
    { name: 'assign',
      text: 'descriptor.status = 401; res.statusCode = 503;',
      want: ['UNAUTHORIZED', 'SERVICE_UNAVAILABLE'] },
    { name: 'param',
      text: 'function send(res, status, body) { return status; }\n' +
        'send(res, 201, {});\n' +
        'class Api { send(res, status, body) {} run(res) {' +
        'this.send(res, cond ? 200 : 400, {}); } }',
      want: ['CREATED', 'OK', 'BAD_REQUEST'] },
    { name: 'not a status param',
      text: 'function refuse(code, why) { return code; } refuse(49, "n");',
      want: [] },
    { name: 'redirect',
      text: 'res.redirect(303, url);',
      want: ['SEE_OTHER'] },
    { name: 'includes',
      text: 'if ([200, 204, 202].includes(status)) {}',
      want: ['OK', 'NO_CONTENT', 'ACCEPTED'] },
    { name: 'switch',
      text: 'switch (res.status) { case 200: break; case 404: break; }',
      want: ['OK', 'NOT_FOUND'] },
    { name: 'typed param',
      text: 'class Api {\n' +
        '  private send(res: any, status: number, body: any): void {}\n' +
        '  run(res: any): void { this.send(res, 201, {}); }\n}\n',
      want: ['CREATED'] },
    { name: 'nested call left',
      text: 'class Api { send(res, status, body) {} run(res) {' +
        'this.send(res, foo(200) ? 201 : 500, 1); } }',
      want: ['CREATED', 'INTERNAL_SERVER_ERROR'] },
    { name: 'optional',
      text: 'if (res?.status === 304) {}',
      want: ['NOT_MODIFIED'] },
    { name: 'timeout is not a status',
      text: 'setTimeout(fn, 200); const n = 404;',
      want: [] }
  ];
  let failed = 0;
  cases.forEach(function (one) {
    const got = findReplacements(one.text, new Map()).map(function (r) {
      return r.name;
    }).sort();
    const want = one.want.slice().sort();
    if (got.join(',') !== want.join(',')) {
      failed++;
      process.stderr.write(one.name + ': got ' + got.join(',') +
        ' want ' + want.join(',') + '\n');
    }
  });
  if (failed) {
    process.stderr.write(failed + ' self-test(s) failed\n');
    process.exit(1);
  }
  process.stdout.write('http_status_rules: ' + cases.length + ' self-tests ' +
    'passed\n');
}
