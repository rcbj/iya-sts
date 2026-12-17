// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: shell-commands.js
//
// ---------------------------------------------------------------------------
// THE SIMPLE COMMANDS OF A BASH SCRIPT, FOR A TEST THAT JUDGES THEM (#2806).
//
// tests/release_gate.js has to know what every `run:` of every workflow, and
// tests/tools/publish-images.sh, would execute: which program, with which
// words. A regular expression over the text cannot say that (it finds
// `docker push` in a comment or a string, and misses `docker image push`
// split over a continuation line), so this reads the script the way bash
// splits it, far enough to name each simple command:
//
//   * quoting: '…' is literal; "…" and bare words keep their expansions as
//     text (`${RELEASE_TAG}-candidate` stays that), and a word is LITERAL
//     only when nothing in it is expanded;
//   * `\` and a continuation line; comments; heredoc bodies (skipped, but
//     an unquoted body holding `$(` or a backtick is reported as a command
//     that cannot be judged, since bash would run it);
//   * the separators `;` `&` `&&` `|` `||` `|&` and newlines, and `( )`;
//   * `$( … )`, backticks and `<( … )`/`>( … )`, whose commands are
//     commands too; `$(( … ))` and `${ … }`, which are not;
//   * redirections, dropped with their target;
//   * `[[ … ]]` read as one command, `case … in` patterns skipped, `for x in`
//     lists skipped, and function definitions recorded by name.
//
// It is NOT bash: it does not expand anything, and anything it cannot place
// (an unclosed quote, a `$(` with no end) is reported as unparsed, so the
// caller refuses rather than guesses. Every command carries the function it
// was written in (`fn`), for a script judged function by function, and a
// command in a branch of a `case` carries the branch's pattern
// (`pattern`), so a dispatcher's branches can be told apart.
//
// No Entering/Leaving pair inside the character loop: it runs once per
// character of every script and would drown the log; the exported functions
// log as usual.
// ---------------------------------------------------------------------------

/**
 * @typedef {{ raw: string, value: string, literal: boolean }} Word
 * @typedef {{ words: Word[], fn: (string|null), line: number,
 *             opaque?: string, pattern?: string }} Command
 */

var log = {
  debug: function () {}
};
try {
  log = require('bunyan').createLogger({ name: 'shell-commands',
    level: process.env.LOG_LEVEL || 'info' });
} catch (e) {
  // A child with no bunyan (the module is plain node otherwise) logs nothing.
  log.debug('Caught in shell-commands: ' + ((e && e.message) || e));
}

const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'fi', 'do', 'done',
  'while', 'until', '!', '{', '}', 'time', 'esac']);

/**
 * Lexes a script. Returns { commands, functions, problems }.
 * @param {string} text
 * @returns {{ commands: Command[], functions: string[], problems: string[] }}
 */
function parse(text) {
  log.debug('Entering parse().');
  /** @type {Command[]} */
  const commands = [];
  /** @type {string[]} */
  const functions = [];
  /** @type {string[]} */
  const problems = [];
  const src = String(text);
  let line = 1;
  let i = 0;
  /** @type {string|null} */
  let fn = null;
  // The depth of braces of the function being read, to know when it ends.
  let fnDepth = -1;
  let braceDepth = 0;
  /** @type {Array<{delim: string, strip: boolean, quoted: boolean}>} */
  let pendingHeredocs = [];

  // A hot path, as the header says: no Entering/Leaving pair here.
  function peek(k) {
    return src.charAt(i + (k || 0));
  }

  // Reads to the `)` closing a `$(` (i just past it), honouring quotes.
  // Returns the inner text.
  function readParenBody() {
    const start = i;
    let depth = 1;
    while (i < src.length) {
      const c = src.charAt(i);
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === "'") {
        const end = src.indexOf("'", i + 1);
        if (end < 0) {
          break;
        }
        i = end + 1;
        continue;
      }
      if (c === '"') {
        i++;
        while (i < src.length && src.charAt(i) !== '"') {
          if (src.charAt(i) === '\\') {
            i++;
          }
          i++;
        }
        i++;
        continue;
      }
      if (c === '(') {
        depth++;
      } else if (c === ')') {
        depth--;
        if (depth === 0) {
          const body = src.slice(start, i);
          i++;
          return body;
        }
      }
      i++;
    }
    problems.push('line ' + line + ': a `$(` or `(` that never closes');
    i = src.length;
    return src.slice(start);
  }

  // Reads to the `}` closing a `${` (i just past it).
  function readBraceBody() {
    const start = i;
    let depth = 1;
    while (i < src.length) {
      const c = src.charAt(i);
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '{') {
        depth++;
      } else if (c === '}') {
        depth--;
        if (depth === 0) {
          i++;
          return src.slice(start, i - 1);
        }
      }
      i++;
    }
    problems.push('line ' + line + ': a `${` that never closes');
    return src.slice(start);
  }

  // The commands inside a substitution, added with this line and function.
  function nested(body, at) {
    const inner = parse(body);
    inner.commands.forEach(function (c) {
      c.line += at - 1;
      c.fn = c.fn || fn;
      commands.push(c);
    });
    inner.problems.forEach(function (p) {
      problems.push(p);
    });
  }

  /** @type {Word[]} */
  let words = [];
  let raw = '';
  let value = '';
  let literal = true;
  let inWord = false;
  let commandLine = line;
  // `[[ … ]]` is one command; inside it && || ( ) < > are words.
  let doubleBracket = false;
  // case: 0 none, 1 reading the word after `case`, 2 patterns, 3 commands.
  /** @type {number[]} */
  const caseStack = [];
  /** @type {string[]} */
  const casePatterns = [];
  let patternText = '';
  let skipRestOfCommand = false;

  function endWord() {
    if (inWord) {
      words.push({ raw: raw, value: value, literal: literal });
    }
    raw = '';
    value = '';
    literal = true;
    inWord = false;
  }

  function endCommand() {
    endWord();
    if (words.length && !skipRestOfCommand) {
      /** @type {Command} */
      const cmd = { words: words, fn: fn, line: commandLine };
      if (caseStack[caseStack.length - 1] === 3) {
        // The `case` pattern this command is a branch of (`a|b`).
        cmd.pattern = casePatterns[caseStack.length - 1];
      }
      commands.push(cmd);
    }
    words = [];
    skipRestOfCommand = false;
    doubleBracket = false;
    commandLine = line;
  }

  // What the words so far say about the command being read, once a word
  // is complete: keywords stripped, `case`, `for`, `[[`, a function.
  function wordDone() {
    endWord();
    const w = words[words.length - 1];
    if (!w) {
      return;
    }
    const top = caseStack[caseStack.length - 1];
    if (top === 1 && w.value === 'in') {
      caseStack[caseStack.length - 1] = 2;
      words = [];
      return;
    }
    if (top === 1) {
      words = [];
      return;
    }
    if (words.length === 1) {
      if (w.value === 'esac' && caseStack.length) {
        caseStack.pop();
        words = [];
        return;
      }
      if (w.value === '{') {
        braceDepth++;
        words = [];
        return;
      }
      if (w.value === '}') {
        braceDepth--;
        if (fn !== null && braceDepth === fnDepth) {
          fn = null;
          fnDepth = -1;
        }
        words = [];
        return;
      }
      if (KEYWORDS.has(w.value)) {
        words = [];
        return;
      }
      if (w.value === 'case') {
        caseStack.push(1);
        words = [];
        return;
      }
      if (w.value === 'for' || w.value === 'select') {
        skipRestOfCommand = true;
        return;
      }
      if (w.value === '[[') {
        doubleBracket = true;
        return;
      }
      if (w.value === 'function') {
        words = [];
        functionKeyword = true;
        return;
      }
      if (functionKeyword) {
        functionKeyword = false;
        defineFunction(w.value.replace(/\(\)$/, ''));
        return;
      }
      if (/^[A-Za-z_][A-Za-z0-9_:-]*\(\)$/.test(w.value)) {
        defineFunction(w.value.slice(0, -2));
        return;
      }
    }
    if (doubleBracket && w.value === ']]') {
      doubleBracket = false;
    }
  }

  let functionKeyword = false;
  function defineFunction(name) {
    functions.push(name);
    fn = name;
    fnDepth = braceDepth;
    words = [];
    skipRestOfCommand = false;
  }

  function startHeredocBodies() {
    // i is just past a newline.
    const docs = pendingHeredocs;
    pendingHeredocs = [];
    docs.forEach(function (d) {
      const startLine = line;
      for (;;) {
        if (i >= src.length) {
          problems.push('line ' + startLine + ': a heredoc `' + d.delim +
                        '` that never ends');
          return;
        }
        let end = src.indexOf('\n', i);
        if (end < 0) {
          end = src.length;
        }
        let l = src.slice(i, end);
        i = end + 1;
        line++;
        if (d.strip) {
          l = l.replace(/^\t+/, '');
        }
        if (l === d.delim) {
          return;
        }
        if (!d.quoted && /\$\(|`/.test(l)) {
          commands.push({ words: [], fn: fn, line: line - 1,
            opaque: 'a command substitution inside a heredoc' });
        }
      }
    });
  }

  function readHeredocOperator() {
    // i is at the first `<` of `<<`.
    i += 2;
    let strip = false;
    if (peek() === '-') {
      strip = true;
      i++;
    }
    while (peek() === ' ' || peek() === '\t') {
      i++;
    }
    let delim = '';
    let quoted = false;
    while (i < src.length && !/[\s;&|<>()]/.test(peek())) {
      const c = peek();
      if (c === "'" || c === '"') {
        quoted = true;
        const end = src.indexOf(c, i + 1);
        delim += src.slice(i + 1, end < 0 ? src.length : end);
        i = end < 0 ? src.length : end + 1;
        continue;
      }
      if (c === '\\') {
        quoted = true;
        i++;
      }
      delim += src.charAt(i);
      i++;
    }
    pendingHeredocs.push({ delim: delim, strip: strip, quoted: quoted });
  }

  // A redirection's target is dropped with it.
  let dropNextWord = false;

  while (i < src.length) {
    const c = src.charAt(i);
    const top = caseStack[caseStack.length - 1];

    // In a case's pattern list, everything up to the `)` is a pattern.
    if (top === 2 && !inWord && words.length === 0) {
      if (c === ')') {
        caseStack[caseStack.length - 1] = 3;
        casePatterns[caseStack.length - 1] = patternText.trim();
        patternText = '';
        i++;
        continue;
      }
      if (c === '\n') {
        line++;
        i++;
        continue;
      }
      if (/\s/.test(c)) {
        i++;
        continue;
      }
      const rest = src.slice(i, i + 4);
      if (/^esac\b/.test(rest + ' ')) {
        caseStack.pop();
        i += 4;
        continue;
      }
      if (c === "'" || c === '"') {
        const end = src.indexOf(c, i + 1);
        patternText += src.slice(i + 1, end < 0 ? src.length : end);
        i = end < 0 ? src.length : end + 1;
        continue;
      }
      if (c === '\\') {
        patternText += peek(1);
        i += 2;
        continue;
      }
      patternText += c;
      i++;
      continue;
    }

    if (c === '\\') {
      if (peek(1) === '\n') {
        i += 2;
        line++;
        continue;
      }
      inWord = true;
      raw += src.slice(i, i + 2);
      value += peek(1);
      i += 2;
      continue;
    }
    if (c === '#' && !inWord) {
      const end = src.indexOf('\n', i);
      i = end < 0 ? src.length : end;
      continue;
    }
    if (c === "'") {
      const end = src.indexOf("'", i + 1);
      if (end < 0) {
        problems.push('line ' + line + ': an unclosed single quote');
        break;
      }
      const body = src.slice(i + 1, end);
      line += (body.match(/\n/g) || []).length;
      inWord = true;
      raw += src.slice(i, end + 1);
      value += body;
      i = end + 1;
      continue;
    }
    if (c === '"') {
      inWord = true;
      raw += c;
      i++;
      let closed = false;
      while (i < src.length) {
        const d = src.charAt(i);
        if (d === '"') {
          raw += d;
          i++;
          closed = true;
          break;
        }
        if (d === '\\') {
          raw += src.slice(i, i + 2);
          value += /[$`"\\\n]/.test(peek(1)) ? peek(1) : src.slice(i, i + 2);
          if (peek(1) === '\n') {
            line++;
          }
          i += 2;
          continue;
        }
        if (d === '$' && peek(1) === '(' && peek(2) !== '(') {
          const at = line;
          i += 2;
          const body = readParenBody();
          nested(body, at);
          line += (body.match(/\n/g) || []).length;
          raw += '$(' + body + ')';
          value += '$(' + body + ')';
          literal = false;
          continue;
        }
        if (d === '`') {
          const end = src.indexOf('`', i + 1);
          const body = src.slice(i + 1, end < 0 ? src.length : end);
          nested(body, line);
          raw += '`' + body + '`';
          value += '`' + body + '`';
          literal = false;
          i = end < 0 ? src.length : end + 1;
          continue;
        }
        if (d === '$') {
          literal = false;
        }
        if (d === '\n') {
          line++;
        }
        raw += d;
        value += d;
        i++;
      }
      if (!closed) {
        problems.push('line ' + line + ': an unclosed double quote');
      }
      continue;
    }
    if (c === '$') {
      inWord = true;
      literal = false;
      if (peek(1) === '(' && peek(2) === '(') {
        i += 3;
        const body = readParenBody();
        // The second `)` of `))`.
        if (peek() === ')') {
          i++;
        }
        raw += '$((' + body + '))';
        value += '$((' + body + '))';
        continue;
      }
      if (peek(1) === '(') {
        const at = line;
        i += 2;
        const body = readParenBody();
        nested(body, at);
        line += (body.match(/\n/g) || []).length;
        raw += '$(' + body + ')';
        value += '$(' + body + ')';
        continue;
      }
      if (peek(1) === '{') {
        i += 2;
        const body = readBraceBody();
        raw += '${' + body + '}';
        value += '${' + body + '}';
        continue;
      }
      raw += c;
      value += c;
      i++;
      continue;
    }
    if (c === '`') {
      inWord = true;
      literal = false;
      const end = src.indexOf('`', i + 1);
      const body = src.slice(i + 1, end < 0 ? src.length : end);
      nested(body, line);
      raw += '`' + body + '`';
      value += '`' + body + '`';
      i = end < 0 ? src.length : end + 1;
      continue;
    }
    if (doubleBracket && c === '\n') {
      // A `[[ … ]]` may go on after `&&` on the next line.
      wordDone();
      line++;
      i++;
      continue;
    }
    if (doubleBracket && !/[\s;]/.test(c)) {
      // Inside [[ ]] the operators are words.
      if (/[&|()<>]/.test(c)) {
        inWord = true;
        raw += c;
        value += c;
        i++;
        continue;
      }
    }
    if ((c === '<' || c === '>') && (peek(1) === '(')) {
      // Process substitution: its commands are commands; the word is not.
      endWord();
      const at = line;
      i += 2;
      const body = readParenBody();
      nested(body, at);
      line += (body.match(/\n/g) || []).length;
      continue;
    }
    if (c === '<' && peek(1) === '<' && peek(2) !== '<') {
      if (inWord && /^[0-9]+$/.test(raw)) {
        raw = '';
        value = '';
        inWord = false;
      }
      endWord();
      readHeredocOperator();
      continue;
    }
    if (c === '<' || c === '>' || (c === '&' && peek(1) === '>')) {
      // A redirection; a word of digits before it is its fd.
      if (inWord && /^[0-9]+$/.test(raw)) {
        raw = '';
        value = '';
        inWord = false;
      }
      wordDone();
      i++;
      while (/[<>&|]/.test(peek())) {
        i++;
      }
      // `>&2`, `2>&1`: the target is a digit or `-`, attached.
      if (src.charAt(i - 1) === '&' && /[0-9-]/.test(peek())) {
        while (/[0-9-]/.test(peek())) {
          i++;
        }
        continue;
      }
      dropNextWord = true;
      continue;
    }
    if (c === ' ' || c === '\t') {
      if (dropNextWord && inWord) {
        raw = '';
        value = '';
        inWord = false;
        literal = true;
        dropNextWord = false;
      }
      wordDone();
      i++;
      continue;
    }
    if (c === '\n' || c === ';' || c === '&' || c === '|' ||
        c === '(' || c === ')') {
      if (dropNextWord && inWord) {
        raw = '';
        value = '';
        inWord = false;
        literal = true;
        dropNextWord = false;
      }
      if (c === '(' && inWord && /^[A-Za-z_][A-Za-z0-9_]*\+?=$/.test(raw)) {
        // An array assignment, `x=(a b)` or `x+=(c)`: one word.
        const at = line;
        i++;
        const body = readParenBody();
        // Its words are data, but a `$(` in them still runs.
        // Read as the arguments of `:`, so only they count.
        nested(': ' + body, at);
        line += (body.match(/\n/g) || []).length;
        raw += '(' + body + ')';
        value += '(' + body + ')';
        literal = false;
        continue;
      }
      if (c === '(' && inWord && peek(1) === ')') {
        // `name()` of a function definition.
        raw += '()';
        value += '()';
        i += 2;
        wordDone();
        continue;
      }
      wordDone();
      if (c === ';' && peek(1) === ';' && caseStack.length) {
        endCommand();
        caseStack[caseStack.length - 1] = 2;
        i += 2;
        continue;
      }
      endCommand();
      if (c === '\n') {
        line++;
        i++;
        commandLine = line;
        if (pendingHeredocs.length) {
          startHeredocBodies();
          commandLine = line;
        }
        continue;
      }
      i++;
      while (/[&|]/.test(peek()) && c !== '(' && c !== ')') {
        i++;
      }
      continue;
    }
    inWord = true;
    raw += c;
    value += c;
    i++;
  }
  if (dropNextWord && inWord) {
    inWord = false;
  }
  endCommand();
  log.debug('Leaving parse().');
  return { commands: commands, functions: functions, problems: problems };
}

module.exports = { parse: parse };
