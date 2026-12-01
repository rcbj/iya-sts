// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_regex.c
 *
 * ---------------------------------------------------------------------------
 * `.matches()`: A REGULAR EXPRESSION WRITTEN BY WHOEVER WROTE THE BLOCK.
 *
 * The pattern comes from a token, so it is hostile: a backtracking engine
 * would let one block take exponential time. This is a Thompson NFA run as
 * a Pike VM — every thread advanced in lockstep, one character at a time —
 * so the cost is the program's size times the text's length, both bounded
 * (BSC_REGEX_MAX_PROG instructions, BSC_MAX_STRING bytes), and the run
 * checks the call's time budget as it goes. The search is unanchored, as the
 * reference implementation's (Rust's `regex` crate) is.
 *
 * THE SUBSET: literals; `.` (anything but a newline); classes `[...]` with
 * ranges and negation; `\d \w \s` and their negations (ASCII, where Rust's
 * are Unicode — a difference only for non-ASCII digits, letters and
 * spaces); `\n \t \r \f \v` and any escaped punctuation; `^` and `$` (the
 * whole text's start and end); groups `(...)`, `(?:...)`, `(?P<name>...)`;
 * `|`; `* + ?` and `{n}`, `{n,}`, `{n,m}` (counts up to 1000), lazy or
 * not. Anything else — backreferences, look-around, `\b`, flags, Unicode
 * classes — is REFUSED, with an Execution error, never guessed at.
 * ---------------------------------------------------------------------------
 */
#include "bsc.h"

#include <string.h>

#define BSC_REGEX_MAX_PROG 4096u
#define BSC_REGEX_MAX_NODES 4096u
#define BSC_REGEX_MAX_COUNT 1000u

typedef enum { I_CHAR = 1, I_ANY, I_CLASS, I_BOL, I_EOL, I_SPLIT, I_JMP,
               I_MATCH } iop;
typedef struct {
  uint8_t op;
  uint32_t a;       /* CHAR: code point; CLASS: index; SPLIT/JMP: target */
  uint32_t b;       /* SPLIT: second target */
} inst;

typedef struct {
  uint32_t lo, hi;
} range;

typedef struct {
  range *r;
  uint32_t n;
  int negate;
} cls;

typedef enum { R_CHAR = 1, R_ANY, R_CLASS, R_BOL, R_EOL, R_CAT, R_ALT,
               R_REP, R_EMPTY } rkind;
typedef struct rnode rnode;
struct rnode {
  rkind kind;
  uint32_t cp;
  uint32_t cls;
  rnode *a, *b;     /* CAT: a then b; ALT: a | b; REP: a */
  uint32_t min, max;    /* REP: max UINT32_MAX for unbounded */
  int empty;        /* compiles to no instruction at all */
};

typedef struct {
  bsc_ctx *ctx;
  const uint8_t *s;
  size_t n, pos;
  unsigned depth;
  uint32_t nnodes;
  cls *classes;
  uint32_t nclasses, ccap;
  inst *prog;
  uint32_t nprog;
} rx;

static int refuse(rx *r, const char *why) {
  (void)why;
  return bsc_fail(r->ctx, BSC_E_EXECUTION, NULL, "InvalidRegex");
}

static int next_cp(const uint8_t *s, size_t n, size_t *pos, uint32_t *cp) {
  if (*pos >= n) {
    return -1;
  }
  uint8_t c = s[*pos];
  size_t len = c < 0x80 ? 1u : c < 0xe0 ? 2u : c < 0xf0 ? 3u : 4u;
  if (*pos + len > n) {
    return -1;
  }
  uint32_t v = len == 1u ? c : len == 2u ? (c & 0x1fu) :
               len == 3u ? (c & 0x0fu) : (c & 0x07u);
  for (size_t k = 1; k < len; k++) {
    v = (v << 6) | (s[*pos + k] & 0x3fu);
  }
  *pos += len;
  *cp = v;
  return 0;
}

static rnode *node(rx *r, rkind kind) {
  if (++r->nnodes > BSC_REGEX_MAX_NODES) {
    refuse(r, "too many nodes");
    return NULL;
  }
  rnode *n = bsc_alloc(r->ctx, sizeof(*n));
  if (n) {
    n->kind = kind;
    n->empty = kind == R_EMPTY;
  }
  return n;
}

static int add_range(rx *r, cls *c, uint32_t lo, uint32_t hi, uint32_t *cap) {
  if (c->n == *cap) {
    uint32_t ncap = *cap ? *cap * 2u : 8u;
    if (ncap > 1024u) {
      return refuse(r, "a class is too large");
    }
    range *nr = bsc_alloc_array(r->ctx, ncap, sizeof(range));
    if (!nr) {
      return -1;
    }
    if (c->n) {
      memcpy(nr, c->r, c->n * sizeof(range));
    }
    c->r = nr;
    *cap = ncap;
  }
  c->r[c->n].lo = lo;
  c->r[c->n].hi = hi;
  c->n++;
  return 0;
}

/* \d \w \s and their negations, as ranges (a negation's complement). */
static int add_shorthand(rx *r, cls *c, uint32_t letter, uint32_t *cap) {
  static const range D[] = { { '0', '9' } };
  static const range W[] = { { '0', '9' }, { 'A', 'Z' }, { '_', '_' },
                             { 'a', 'z' } };
  static const range S[] = { { '\t', '\r' }, { ' ', ' ' } };
  const range *set;
  uint32_t n;
  switch (letter | 0x20u) {
  case 'd':
    set = D;
    n = 1;
    break;
  case 'w':
    set = W;
    n = 4;
    break;
  default:
    set = S;
    n = 2;
    break;
  }
  if (letter >= 'a') {
    for (uint32_t i = 0; i < n; i++) {
      if (add_range(r, c, set[i].lo, set[i].hi, cap) < 0) {
        return -1;
      }
    }
    return 0;
  }
  uint32_t lo = 0;
  for (uint32_t i = 0; i < n; i++) {
    if (set[i].lo > lo && add_range(r, c, lo, set[i].lo - 1u, cap) < 0) {
      return -1;
    }
    lo = set[i].hi + 1u;
  }
  return add_range(r, c, lo, 0x10ffffu, cap);
}

static int new_class(rx *r, uint32_t *idx) {
  if (r->nclasses == r->ccap) {
    uint32_t ncap = r->ccap ? r->ccap * 2u : 8u;
    if (ncap > 1024u) {
      return refuse(r, "too many classes");
    }
    cls *nc = bsc_alloc_array(r->ctx, ncap, sizeof(cls));
    if (!nc) {
      return -1;
    }
    if (r->nclasses) {
      memcpy(nc, r->classes, r->nclasses * sizeof(cls));
    }
    r->classes = nc;
    r->ccap = ncap;
  }
  memset(&r->classes[r->nclasses], 0, sizeof(cls));
  *idx = r->nclasses++;
  return 0;
}

/* An escape after '\\': a code point (*cp) or a shorthand class (*cls). */
static int escape(rx *r, uint32_t *cp, int *shorthand) {
  uint32_t c;
  if (next_cp(r->s, r->n, &r->pos, &c) < 0) {
    return refuse(r, "a trailing backslash");
  }
  *shorthand = 0;
  switch (c) {
  case 'd': case 'D': case 'w': case 'W': case 's': case 'S':
    *shorthand = 1;
    *cp = c;
    return 0;
  case 'n':
    *cp = '\n';
    return 0;
  case 't':
    *cp = '\t';
    return 0;
  case 'r':
    *cp = '\r';
    return 0;
  case 'f':
    *cp = '\f';
    return 0;
  case 'v':
    *cp = '\v';
    return 0;
  default:
    if (c < 0x80 && !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z'))) {
      *cp = c;
      return 0;
    }
    return refuse(r, "an unsupported escape");
  }
}

static int parse_class(rx *r, rnode **out) {
  uint32_t idx, cap = 0;
  if (new_class(r, &idx) < 0) {
    return -1;
  }
  cls *c = &r->classes[idx];
  if (r->pos < r->n && r->s[r->pos] == '^') {
    c->negate = 1;
    r->pos++;
  }
  int first = 1;
  for (;;) {
    if (r->pos >= r->n) {
      return refuse(r, "a class is not closed");
    }
    if (r->s[r->pos] == ']' && !first) {
      r->pos++;
      break;
    }
    if (r->s[r->pos] == '[') {
      return refuse(r, "a nested or POSIX class");
    }
    first = 0;
    uint32_t lo;
    int sh = 0;
    if (r->s[r->pos] == '\\') {
      r->pos++;
      if (escape(r, &lo, &sh) < 0) {
        return -1;
      }
      if (sh) {
        c = &r->classes[idx];
        if (add_shorthand(r, c, lo, &cap) < 0) {
          return -1;
        }
        continue;
      }
    } else if (next_cp(r->s, r->n, &r->pos, &lo) < 0) {
      return refuse(r, "a class is not closed");
    }
    uint32_t hi = lo;
    if (r->pos + 1u < r->n && r->s[r->pos] == '-' &&
        r->s[r->pos + 1u] != ']') {
      r->pos++;
      if (r->s[r->pos] == '\\') {
        r->pos++;
        if (escape(r, &hi, &sh) < 0 || sh) {
          return refuse(r, "a range ends in a class");
        }
      } else if (next_cp(r->s, r->n, &r->pos, &hi) < 0) {
        return refuse(r, "a range is not closed");
      }
      if (hi < lo) {
        return refuse(r, "a range runs backwards");
      }
    }
    if (add_range(r, &r->classes[idx], lo, hi, &cap) < 0) {
      return -1;
    }
  }
  rnode *n = node(r, R_CLASS);
  if (!n) {
    return -1;
  }
  n->cls = idx;
  *out = n;
  return 0;
}

static int parse_alt(rx *r, rnode **out);

static int parse_count(rx *r, uint32_t *v) {
  *v = 0;
  int any = 0;
  while (r->pos < r->n && r->s[r->pos] >= '0' && r->s[r->pos] <= '9') {
    *v = *v * 10u + (uint32_t)(r->s[r->pos] - '0');
    if (*v > BSC_REGEX_MAX_COUNT) {
      return refuse(r, "a repetition count is too large");
    }
    r->pos++;
    any = 1;
  }
  return any ? 0 : refuse(r, "a repetition count is missing");
}

static int parse_atom(rx *r, rnode **out) {
  uint8_t c = r->s[r->pos];
  if (c == '(') {
    r->pos++;
    if (r->pos < r->n && r->s[r->pos] == '?') {
      r->pos++;
      if (r->pos < r->n && r->s[r->pos] == ':') {
        r->pos++;
      } else if (r->pos < r->n && (r->s[r->pos] == 'P' ||
                                   r->s[r->pos] == '<')) {
        if (r->s[r->pos] == 'P') {
          r->pos++;
        }
        if (r->pos >= r->n || r->s[r->pos] != '<') {
          return refuse(r, "an unsupported group");
        }
        while (r->pos < r->n && r->s[r->pos] != '>') {
          r->pos++;
        }
        if (r->pos >= r->n) {
          return refuse(r, "a group name is not closed");
        }
        r->pos++;
      } else {
        return refuse(r, "flags and look-around are not supported");
      }
    }
    if (++r->depth > BSC_MAX_DEPTH) {
      return refuse(r, "groups are nested too deep");
    }
    if (parse_alt(r, out) < 0) {
      return -1;
    }
    r->depth--;
    if (r->pos >= r->n || r->s[r->pos] != ')') {
      return refuse(r, "a group is not closed");
    }
    r->pos++;
    return 0;
  }
  if (c == '[') {
    r->pos++;
    return parse_class(r, out);
  }
  rnode *n;
  if (c == '.') {
    r->pos++;
    n = node(r, R_ANY);
  } else if (c == '^') {
    r->pos++;
    n = node(r, R_BOL);
  } else if (c == '$') {
    r->pos++;
    n = node(r, R_EOL);
  } else if (c == '\\') {
    r->pos++;
    uint32_t cp;
    int sh;
    if (escape(r, &cp, &sh) < 0) {
      return -1;
    }
    if (sh) {
      uint32_t idx, cap = 0;
      if (new_class(r, &idx) < 0 ||
          add_shorthand(r, &r->classes[idx], cp, &cap) < 0) {
        return -1;
      }
      n = node(r, R_CLASS);
      if (n) {
        n->cls = idx;
      }
    } else {
      n = node(r, R_CHAR);
      if (n) {
        n->cp = cp;
      }
    }
  } else if (c == '*' || c == '+' || c == '?' || c == '{' || c == ')') {
    return refuse(r, "a repetition or ')' with nothing before it");
  } else {
    uint32_t cp;
    if (next_cp(r->s, r->n, &r->pos, &cp) < 0) {
      return refuse(r, "the pattern is not UTF-8");
    }
    n = node(r, R_CHAR);
    if (n) {
      n->cp = cp;
    }
  }
  if (!n) {
    return -1;
  }
  *out = n;
  return 0;
}

static int parse_repeat(rx *r, rnode **out) {
  rnode *atom;
  if (parse_atom(r, &atom) < 0) {
    return -1;
  }
  unsigned stacked = 0;
  while (r->pos < r->n) {
    uint8_t c = r->s[r->pos];
    uint32_t min, max;
    if (c == '*') {
      min = 0;
      max = UINT32_MAX;
      r->pos++;
    } else if (c == '+') {
      min = 1;
      max = UINT32_MAX;
      r->pos++;
    } else if (c == '?') {
      min = 0;
      max = 1;
      r->pos++;
    } else if (c == '{') {
      r->pos++;
      if (parse_count(r, &min) < 0) {
        return -1;
      }
      max = min;
      if (r->pos < r->n && r->s[r->pos] == ',') {
        r->pos++;
        if (r->pos < r->n && r->s[r->pos] == '}') {
          max = UINT32_MAX;
        } else if (parse_count(r, &max) < 0) {
          return -1;
        }
      }
      if (r->pos >= r->n || r->s[r->pos] != '}' || max < min) {
        return refuse(r, "a repetition is malformed");
      }
      r->pos++;
    } else {
      break;
    }
    if (r->pos < r->n && r->s[r->pos] == '?') {
      r->pos++;   /* lazy: the same language, which is all a match asks */
    }
    if (++stacked > 4u) {
      return refuse(r, "repetitions are stacked too deep");
    }
    rnode *rep = node(r, R_REP);
    if (!rep) {
      return -1;
    }
    rep->a = atom;
    rep->min = min;
    rep->max = max;
    /* A repetition of something that compiles to nothing compiles to
     * nothing, and is compiled as nothing: `((){1000}){1000}` would
     * otherwise walk its empty group a million times without emitting an
     * instruction, so the program-size bound never stops it (#2413's
     * security review). */
    rep->empty = atom->empty || max == 0u;
    atom = rep;
  }
  *out = atom;
  return 0;
}

static int parse_concat(rx *r, rnode **out) {
  rnode *acc = node(r, R_EMPTY);
  if (!acc) {
    return -1;
  }
  while (r->pos < r->n && r->s[r->pos] != '|' && r->s[r->pos] != ')') {
    rnode *next = NULL;
    if (parse_repeat(r, &next) < 0) {
      return -1;
    }
    rnode *cat = node(r, R_CAT);
    if (!cat) {
      return -1;
    }
    cat->a = acc;
    cat->b = next;
    cat->empty = acc->empty && next->empty;
    acc = cat;
  }
  *out = acc;
  return 0;
}

static int parse_alt(rx *r, rnode **out) {
  rnode *left;
  if (parse_concat(r, &left) < 0) {
    return -1;
  }
  while (r->pos < r->n && r->s[r->pos] == '|') {
    r->pos++;
    rnode *right;
    if (parse_concat(r, &right) < 0) {
      return -1;
    }
    rnode *alt = node(r, R_ALT);
    if (!alt) {
      return -1;
    }
    alt->a = left;
    alt->b = right;
    left = alt;
  }
  *out = left;
  return 0;
}

/* ---- compiling -------------------------------------------------------- */
static int emit(rx *r, uint8_t op, uint32_t a, uint32_t b) {
  if (r->nprog >= BSC_REGEX_MAX_PROG) {
    return refuse(r, "the program is too large");
  }
  r->prog[r->nprog].op = op;
  r->prog[r->nprog].a = a;
  r->prog[r->nprog].b = b;
  r->nprog++;
  return 0;
}

static int compile(rx *r, const rnode *n, unsigned depth) {
  if (depth > 8u * BSC_MAX_DEPTH) {
    return refuse(r, "too deep");
  }
  if (n->empty) {
    return 0;
  }
  /* Compiling is bounded by the program's size, and checks the call's
   * time budget too, as the matching does. */
  if (bsc_check_deadline(r->ctx) < 0) {
    return -1;
  }
  uint32_t at;
  switch (n->kind) {
  case R_EMPTY:
    return 0;
  case R_CHAR:
    return emit(r, I_CHAR, n->cp, 0);
  case R_ANY:
    return emit(r, I_ANY, 0, 0);
  case R_CLASS:
    return emit(r, I_CLASS, n->cls, 0);
  case R_BOL:
    return emit(r, I_BOL, 0, 0);
  case R_EOL:
    return emit(r, I_EOL, 0, 0);
  case R_CAT: {
    /* A concatenation is a left-deep chain as long as the pattern: walk
     * its spine with a loop, so the recursion is only as deep as the
     * groups and repetitions are nested. */
    uint32_t len = 0;
    for (const rnode *k = n; k->kind == R_CAT; k = k->a) {
      len++;
    }
    const rnode **parts = bsc_alloc_array(r->ctx, len + 1u,
                                          sizeof(*parts));
    if (!parts) {
      return -1;
    }
    const rnode *k = n;
    for (uint32_t i = len; i > 0; i--) {
      parts[i] = k->b;
      k = k->a;
    }
    parts[0] = k;
    for (uint32_t i = 0; i <= len; i++) {
      if (compile(r, parts[i], depth + 1u) < 0) {
        return -1;
      }
    }
    return 0;
  }
  case R_ALT: {
    at = r->nprog;
    if (emit(r, I_SPLIT, at + 1u, 0) < 0 || compile(r, n->a, depth + 1u) < 0) {
      return -1;
    }
    uint32_t jmp = r->nprog;
    if (emit(r, I_JMP, 0, 0) < 0) {
      return -1;
    }
    r->prog[at].b = r->nprog;
    if (compile(r, n->b, depth + 1u) < 0) {
      return -1;
    }
    r->prog[jmp].a = r->nprog;
    return 0;
  }
  case R_REP: {
    for (uint32_t i = 0; i < n->min; i++) {
      if (compile(r, n->a, depth + 1u) < 0) {
        return -1;
      }
    }
    if (n->max == UINT32_MAX) {
      at = r->nprog;
      if (emit(r, I_SPLIT, at + 1u, 0) < 0 ||
          compile(r, n->a, depth + 1u) < 0 || emit(r, I_JMP, at, 0) < 0) {
        return -1;
      }
      r->prog[at].b = r->nprog;
      return 0;
    }
    uint32_t *pending = bsc_alloc_array(r->ctx, n->max - n->min + 1u,
                                        sizeof(uint32_t));
    uint32_t np = 0;
    if (!pending) {
      return -1;
    }
    for (uint32_t i = n->min; i < n->max; i++) {
      pending[np++] = r->nprog;
      if (emit(r, I_SPLIT, r->nprog + 1u, 0) < 0 ||
          compile(r, n->a, depth + 1u) < 0) {
        return -1;
      }
    }
    for (uint32_t k = 0; k < np; k++) {
      r->prog[pending[k]].b = r->nprog;
    }
    return 0;
  }
  default:
    return refuse(r, "an unknown node");
  }
}

/* ---- the Pike VM ------------------------------------------------------ */
typedef struct {
  uint32_t *pcs;
  uint32_t n;
} tlist;

static int in_class(const cls *c, uint32_t cp) {
  int hit = 0;
  for (uint32_t i = 0; i < c->n && !hit; i++) {
    hit = cp >= c->r[i].lo && cp <= c->r[i].hi;
  }
  return c->negate ? !hit : hit;
}

/* Follow the epsilon edges from pc and add every consuming instruction
 * (and MATCH) reached to the list; an explicit stack, not recursion. */
static int addthread(rx *r, tlist *l, uint32_t *mark, uint32_t gen,
                     uint32_t *stack, uint32_t pc, size_t pos,
                     size_t textlen) {
  uint32_t sp = 0;
  stack[sp++] = pc;
  while (sp) {
    uint32_t at = stack[--sp];
    if (at >= r->nprog || mark[at] == gen) {
      continue;
    }
    mark[at] = gen;
    const inst *i = &r->prog[at];
    switch (i->op) {
    case I_JMP:
      stack[sp++] = i->a;
      break;
    case I_SPLIT:
      stack[sp++] = i->b;
      stack[sp++] = i->a;
      break;
    case I_BOL:
      if (pos == 0) {
        stack[sp++] = at + 1u;
      }
      break;
    case I_EOL:
      if (pos == textlen) {
        stack[sp++] = at + 1u;
      }
      break;
    default:
      l->pcs[l->n++] = at;
    }
  }
  return 0;
}

/* ---- one compiled program per pattern, per call ------------------------
 *
 * A check of `.matches()` runs once per binding a rule body produces, and
 * a pattern's parse tree, program and run lists are tens of KiB of the
 * call's arena: compiled afresh each time, a few hundred evaluations of one
 * legitimate pattern exhausted the 32 MiB arena and refused the token
 * (#2413's security review). So a pattern is compiled once per call (per
 * authorization) and its program and run lists are kept, keyed by its
 * bytes, for every later evaluation in that call. A Pike VM run leaves
 * nothing behind but marks, and `gen` keeps counting across runs, so the
 * lists are reused as they are. The cache holds REGEX_CACHE programs; past
 * that, a pattern is compiled into the slot of the oldest. */
#define REGEX_CACHE 32u

typedef struct {
  const uint8_t *pat;
  size_t patlen;
  rx r;
  uint32_t *mark, *stack;
  uint32_t *cl, *nl;
  uint32_t gen;
} compiled;

typedef struct {
  compiled slot[REGEX_CACHE];
  uint32_t n, next;
} regex_cache;

static compiled *compiled_for(bsc_ctx *ctx, const uint8_t *pat,
                              size_t patlen) {
  regex_cache *cache = ctx->regex_cache;
  if (!cache) {
    cache = bsc_alloc(ctx, sizeof(*cache));
    if (!cache) {
      return NULL;
    }
    ctx->regex_cache = cache;
  }
  for (uint32_t i = 0; i < cache->n; i++) {
    compiled *c = &cache->slot[i];
    if (c->patlen == patlen && memcmp(c->pat, pat, patlen) == 0) {
      return c;
    }
  }
  compiled fresh;
  memset(&fresh, 0, sizeof(fresh));
  rx *r = &fresh.r;
  r->ctx = ctx;
  r->s = pat;
  r->n = patlen;
  if (patlen > BSC_MAX_STRING) {
    refuse(r, "the pattern is too long");
    return NULL;
  }
  rnode *root;
  if (parse_alt(r, &root) < 0) {
    return NULL;
  }
  if (r->pos != r->n) {
    refuse(r, "an unbalanced ')'");
    return NULL;
  }
  r->prog = bsc_alloc_array(ctx, BSC_REGEX_MAX_PROG + 1u, sizeof(inst));
  if (!r->prog || compile(r, root, 0) < 0 || emit(r, I_MATCH, 0, 0) < 0) {
    return NULL;
  }
  fresh.mark = bsc_alloc_array(ctx, r->nprog, sizeof(uint32_t));
  fresh.stack = bsc_alloc_array(ctx, 2u * r->nprog + 2u, sizeof(uint32_t));
  fresh.cl = bsc_alloc_array(ctx, r->nprog, sizeof(uint32_t));
  fresh.nl = bsc_alloc_array(ctx, r->nprog, sizeof(uint32_t));
  uint8_t *copy = bsc_alloc(ctx, patlen ? patlen : 1u);
  if (!fresh.mark || !fresh.stack || !fresh.cl || !fresh.nl || !copy) {
    return NULL;
  }
  memcpy(copy, pat, patlen);
  fresh.pat = copy;
  fresh.patlen = patlen;
  fresh.r.s = copy;
  fresh.gen = 1;
  uint32_t at;
  if (cache->n < REGEX_CACHE) {
    at = cache->n++;
  } else {
    at = cache->next;
    cache->next = (cache->next + 1u) % REGEX_CACHE;
  }
  cache->slot[at] = fresh;
  return &cache->slot[at];
}

int bsc_regex_match(bsc_ctx *ctx, const uint8_t *pat, size_t patlen,
                    const uint8_t *text, size_t textlen) {
  compiled *c = compiled_for(ctx, pat, patlen);
  if (!c) {
    return -1;
  }
  rx r = c->r;
  uint32_t *mark = c->mark;
  uint32_t *stack = c->stack;
  tlist cl = { c->cl, 0 };
  tlist nl = { c->nl, 0 };
  if (c->gen > (UINT32_MAX >> 1)) {
    memset(mark, 0, r.nprog * sizeof(uint32_t));
    c->gen = 1;
  }
  uint32_t gen = ++c->gen;
  size_t pos = 0;
  addthread(&r, &cl, mark, gen, stack, 0, 0, textlen);
  for (;;) {
    for (uint32_t k = 0; k < cl.n; k++) {
      if (r.prog[cl.pcs[k]].op == I_MATCH) {
        c->gen = gen;
        return 1;
      }
    }
    if (pos >= textlen) {
      c->gen = gen;
      return 0;
    }
    if (bsc_check_deadline(ctx) < 0) {
      c->gen = gen;
      return -1;
    }
    uint32_t cp;
    size_t next = pos;
    if (next_cp(text, textlen, &next, &cp) < 0) {
      return refuse(&r, "the text is not UTF-8");
    }
    gen++;
    nl.n = 0;
    for (uint32_t k = 0; k < cl.n; k++) {
      const inst *i = &r.prog[cl.pcs[k]];
      int ok = (i->op == I_CHAR && i->a == cp) ||
               (i->op == I_ANY && cp != '\n') ||
               (i->op == I_CLASS && in_class(&r.classes[i->a], cp));
      if (ok) {
        addthread(&r, &nl, mark, gen, stack, cl.pcs[k] + 1u, next,
                  textlen);
      }
    }
    /* Unanchored: a new thread starts at every position. */
    addthread(&r, &nl, mark, gen, stack, 0, next, textlen);
    tlist tmp = cl;
    cl = nl;
    nl = tmp;
    pos = next;
  }
}
