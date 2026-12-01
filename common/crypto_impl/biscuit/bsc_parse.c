// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_parse.c
 *
 * ---------------------------------------------------------------------------
 * THE DATALOG TEXT GRAMMAR (SPECIFICATIONS.md, "Grammar"), PARSED INTO
 * bsc.h's TYPES, with `{name}` parameters filled from the caller's values.
 *
 * What this service hands it is its own Datalog (gnap/token_biscuit.ts)
 * and a resource server's attenuation block; neither is a token a client
 * presents, but the second is somebody else's text, so it is parsed under
 * the same rules as everything else here: a cursor that never reads past
 * the end, a recursion depth limit (BSC_MAX_DEPTH) on terms and on
 * expressions, and the engine's caps on every list.
 *
 * Expressions are parsed into a small tree first and emitted as ops second,
 * because three operators put an operand in a CLOSURE rather than on the
 * stack: `a && b` and `a || b` are `a, closure(b), LazyAnd/LazyOr`;
 * `a.try_or(b)` is `closure(a), b, TryOr`; `.all()`/`.any()` take a closure
 * with one parameter. Precedence, lowest first: `||`, `&&`, the comparisons
 * (not associative), `^`, `|`, `&`, `+ -`, `* /`, then `!` and methods. The
 * text operators map as `===`/`!==` strict and `==`/`!=` heterogeneous
 * (Datalog 3.3), which is also how the reference implementation reads them.
 *
 * Refused here, with a Language error: an unbound variable in a rule's head
 * (an unsafe rule), a variable in a fact, a parameter nobody gave a value,
 * an `extern::` call (no host function is ever registered, so a block
 * written with one could only fail), and a policy anywhere but the
 * authorizer.
 * ---------------------------------------------------------------------------
 */
#include "bsc.h"

#include <string.h>

typedef struct {
  bsc_tables *t;
  bsc_ctx *ctx;
  const char *s;
  size_t n;
  size_t pos;
  const bsc_param *params;
  size_t nparams;
  unsigned depth;
  uint32_t nops;
} parser;

/* ---- errors and the cursor -------------------------------------------- */
static int perr(parser *p, const char *why) {
  if (p->ctx->cat == BSC_OK) {
    p->ctx->cat = BSC_E_LANGUAGE;
    size_t from = p->pos < p->n ? p->pos : p->n;
    size_t len = p->n - from;
    if (len > sizeof(p->ctx->sub) - 1u) {
      len = sizeof(p->ctx->sub) - 1u;
    }
    memcpy(p->ctx->sub, p->s + from, len);
    p->ctx->sub[len] = '\0';
    size_t w = strlen(why);
    if (w > sizeof(p->ctx->detail) - 1u) {
      w = sizeof(p->ctx->detail) - 1u;
    }
    memcpy(p->ctx->detail, why, w);
    p->ctx->detail[w] = '\0';
  }
  return -1;
}

static int peek(parser *p) {
  return p->pos < p->n ? (unsigned char)p->s[p->pos] : -1;
}

static int peek_at(parser *p, size_t k) {
  return p->pos + k < p->n ? (unsigned char)p->s[p->pos + k] : -1;
}

static void skip_ws(parser *p) {
  for (;;) {
    int c = peek(p);
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
      p->pos++;
    } else if (c == '/' && peek_at(p, 1) == '/') {
      while (p->pos < p->n && p->s[p->pos] != '\n') {
        p->pos++;
      }
    } else if (c == '/' && peek_at(p, 1) == '*') {
      p->pos += 2u;
      while (p->pos + 1u < p->n &&
             !(p->s[p->pos] == '*' && p->s[p->pos + 1u] == '/')) {
        p->pos++;
      }
      p->pos = p->pos + 2u <= p->n ? p->pos + 2u : p->n;
    } else {
      return;
    }
  }
}

static int lit(parser *p, const char *word) {
  size_t k = strlen(word);
  if (p->n - p->pos >= k && !memcmp(p->s + p->pos, word, k)) {
    p->pos += k;
    return 1;
  }
  return 0;
}

static int is_name_start(int c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80;
}

static int is_name_char(int c) {
  return is_name_start(c) || (c >= '0' && c <= '9') || c == '_' || c == ':';
}

/* A keyword: the word, then something that cannot continue a name. */
static int keyword(parser *p, const char *word) {
  size_t k = strlen(word);
  if (p->n - p->pos >= k && !memcmp(p->s + p->pos, word, k) &&
      !is_name_char(peek_at(p, k))) {
    p->pos += k;
    return 1;
  }
  return 0;
}

static int at_keyword(parser *p, const char *word) {
  size_t save = p->pos;
  int yes = keyword(p, word);
  p->pos = save;
  return yes;
}

static int expect(parser *p, char c) {
  skip_ws(p);
  if (peek(p) != (unsigned char)c) {
    char why[40] = "expected '?'";
    why[10] = c;
    return perr(p, why);
  }
  p->pos++;
  return 0;
}

static int name(parser *p, uint32_t *id) {
  size_t start = p->pos;
  if (!is_name_start(peek(p))) {
    return perr(p, "expected a name");
  }
  while (is_name_char(peek(p))) {
    p->pos++;
  }
  if (!bsc_utf8_valid((const uint8_t *)p->s + start, p->pos - start)) {
    return perr(p, "a name is not UTF-8");
  }
  return bsc_intern(p->t->in, (const uint8_t *)p->s + start, p->pos - start,
                    id);
}

static int variable(parser *p, uint32_t *id) {
  if (peek(p) != '$') {
    return perr(p, "expected a variable");
  }
  p->pos++;
  size_t start = p->pos;
  while (is_name_char(peek(p)) || (peek(p) >= '0' && peek(p) <= '9')) {
    p->pos++;
  }
  if (p->pos == start) {
    return perr(p, "a variable has no name");
  }
  return bsc_intern(p->t->in, (const uint8_t *)p->s + start, p->pos - start,
                    id);
}

/* ---- growable arrays -------------------------------------------------- */
static void *grow(bsc_ctx *ctx, void *arr, uint32_t n, uint32_t *cap,
                  size_t size, uint32_t max) {
  if (n < *cap) {
    return arr;
  }
  if (n >= max) {
    bsc_fail(ctx, BSC_E_LANGUAGE, "", "a list is longer than this engine "
             "accepts");
    return NULL;
  }
  uint32_t ncap = *cap ? *cap * 2u : 4u;
  if (ncap > max) {
    ncap = max;
  }
  void *out = bsc_alloc_array(ctx, ncap, size);
  if (!out) {
    return NULL;
  }
  if (n) {
    memcpy(out, arr, (size_t)n * size);
  }
  *cap = ncap;
  return out;
}

#define PUSH(ctx, arr, n, cap, max) \
  (((arr) = grow((ctx), (arr), (n), &(cap), sizeof(*(arr)), (max))) != NULL)

/* ---- terms ------------------------------------------------------------ */
static int parse_term(parser *p, int allow_var, int in_set, bsc_term *out);

static int days_from_civil(int64_t y, unsigned m, unsigned d,
                           int64_t *days) {
  /* Howard Hinnant's algorithm, proleptic Gregorian. */
  y -= m <= 2u;
  int64_t era = (y >= 0 ? y : y - 399) / 400;
  int64_t yoe = y - era * 400;
  int64_t doy = (153 * (int64_t)(m + (m > 2u ? -3 : 9)) + 2) / 5 +
                (int64_t)d - 1;
  int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  *days = era * 146097 + doe - 719468;
  return 0;
}

static int digits(parser *p, unsigned count, unsigned *v) {
  *v = 0;
  for (unsigned i = 0; i < count; i++) {
    int c = peek(p);
    if (c < '0' || c > '9') {
      return -1;
    }
    *v = *v * 10u + (unsigned)(c - '0');
    p->pos++;
  }
  return 0;
}

/* RFC 3339: YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM). */
static int parse_date(parser *p, bsc_term *out) {
  unsigned y, mo, d, h, mi, s;
  if (digits(p, 4, &y) < 0 || !lit(p, "-") || digits(p, 2, &mo) < 0 ||
      !lit(p, "-") || digits(p, 2, &d) < 0 ||
      !(lit(p, "T") || lit(p, "t")) || digits(p, 2, &h) < 0 ||
      !lit(p, ":") || digits(p, 2, &mi) < 0 || !lit(p, ":") ||
      digits(p, 2, &s) < 0) {
    return perr(p, "a date is not RFC 3339");
  }
  if (lit(p, ".")) {
    if (peek(p) < '0' || peek(p) > '9') {
      return perr(p, "a date's fraction has no digits");
    }
    while (peek(p) >= '0' && peek(p) <= '9') {
      p->pos++;
    }
  }
  int64_t offset = 0;
  if (lit(p, "Z") || lit(p, "z")) {
    offset = 0;
  } else if (peek(p) == '+' || peek(p) == '-') {
    int sign = peek(p) == '-' ? -1 : 1;
    unsigned oh, om;
    p->pos++;
    if (digits(p, 2, &oh) < 0 || !lit(p, ":") || digits(p, 2, &om) < 0 ||
        oh > 23u || om > 59u) {
      return perr(p, "a date's offset is malformed");
    }
    offset = sign * (int64_t)(oh * 3600u + om * 60u);
  } else {
    return perr(p, "a date has no offset");
  }
  static const unsigned mdays[] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31,
                                    30, 31 };
  if (mo < 1u || mo > 12u || d < 1u || d > mdays[mo - 1u] || h > 23u ||
      mi > 59u || s > 60u) {
    return perr(p, "a date is out of range");
  }
  int leap = (y % 4u == 0 && y % 100u != 0) || y % 400u == 0;
  if (mo == 2u && d == 29u && !leap) {
    return perr(p, "a date is out of range");
  }
  int64_t days;
  days_from_civil(y, mo, d, &days);
  int64_t secs = days * 86400 + (int64_t)(h * 3600u + mi * 60u + s) -
                 offset;
  if (secs < 0) {
    return perr(p, "a date is before 1970");
  }
  out->type = BSC_T_DATE;
  out->v.date = (uint64_t)secs;
  return 0;
}

static int parse_number(parser *p, bsc_term *out) {
  int neg = 0;
  if (peek(p) == '-') {
    neg = 1;
    p->pos++;
  }
  if (peek(p) < '0' || peek(p) > '9') {
    return perr(p, "expected a number");
  }
  uint64_t v = 0;
  while (peek(p) >= '0' && peek(p) <= '9') {
    unsigned dgt = (unsigned)(peek(p) - '0');
    if (v > (UINT64_MAX - dgt) / 10u) {
      return perr(p, "an integer is out of range");
    }
    v = v * 10u + dgt;
    p->pos++;
  }
  if (neg) {
    if (v > (uint64_t)INT64_MAX + 1u) {
      return perr(p, "an integer is out of range");
    }
    out->v.i = v == (uint64_t)INT64_MAX + 1u ? INT64_MIN : -(int64_t)v;
  } else {
    if (v > (uint64_t)INT64_MAX) {
      return perr(p, "an integer is out of range");
    }
    out->v.i = (int64_t)v;
  }
  out->type = BSC_T_INT;
  return 0;
}

/* Does a date start here (digits, '-', two digits, '-')? */
static int at_date(parser *p) {
  size_t k = 0;
  while (peek_at(p, k) >= '0' && peek_at(p, k) <= '9') {
    k++;
  }
  return k >= 1 && peek_at(p, k) == '-' && peek_at(p, k + 3u) == '-';
}

static int parse_string(parser *p, bsc_term *out) {
  p->pos++;   /* the opening quote */
  bsc_buf b;
  bsc_buf_init(&b, p->ctx);
  for (;;) {
    int c = peek(p);
    if (c < 0) {
      return perr(p, "a string is not closed");
    }
    p->pos++;
    if (c == '"') {
      break;
    }
    if (c == '\\') {
      int e = peek(p);
      p->pos++;
      switch (e) {
      case '"':
      case '\\':
        bsc_buf_byte(&b, (uint8_t)e);
        break;
      case 'n':
        bsc_buf_byte(&b, '\n');
        break;
      case 't':
        bsc_buf_byte(&b, '\t');
        break;
      case 'r':
        bsc_buf_byte(&b, '\r');
        break;
      default:
        return perr(p, "a string has an unknown escape");
      }
    } else {
      bsc_buf_byte(&b, (uint8_t)c);
    }
    if (b.len > BSC_MAX_STRING) {
      return perr(p, "a string is longer than this engine accepts");
    }
  }
  if (b.failed || !bsc_utf8_valid(b.p, b.len)) {
    return perr(p, "a string is not UTF-8");
  }
  out->type = BSC_T_STR;
  return bsc_intern(p->t->in, b.p ? b.p : (const uint8_t *)"", b.len,
                    &out->v.id);
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static int parse_hex(parser *p, bsc_term *out) {
  size_t start = p->pos;
  while (hexval(peek(p)) >= 0) {
    p->pos++;
  }
  size_t len = p->pos - start;
  if (len % 2u || len / 2u > BSC_MAX_STRING) {
    return perr(p, "a hex: value has an odd number of digits");
  }
  uint8_t *bytes = bsc_alloc(p->ctx, len / 2u + 1u);
  if (!bytes) {
    return -1;
  }
  for (size_t i = 0; i < len / 2u; i++) {
    bytes[i] = (uint8_t)(hexval(p->s[start + 2u * i]) * 16 +
                         hexval(p->s[start + 2u * i + 1u]));
  }
  out->type = BSC_T_BYTES;
  out->v.bytes.p = bytes;
  out->v.bytes.len = (uint32_t)(len / 2u);
  return 0;
}

static int param_term(parser *p, const char *nm, size_t len,
                      bsc_term *out) {
  for (size_t i = 0; i < p->nparams; i++) {
    const bsc_param *q = &p->params[i];
    if (q->name_len != len || memcmp(q->name, nm, len) != 0) {
      continue;
    }
    switch (q->type) {
    case BSC_PARAM_STR:
      if (!bsc_utf8_valid(q->s, q->slen)) {
        return perr(p, "a parameter's string is not UTF-8");
      }
      out->type = BSC_T_STR;
      return bsc_intern(p->t->in, q->s, q->slen, &out->v.id);
    case BSC_PARAM_INT:
      out->type = BSC_T_INT;
      out->v.i = q->i;
      return 0;
    case BSC_PARAM_BOOL:
      out->type = BSC_T_BOOL;
      out->v.b = q->b != 0;
      return 0;
    case BSC_PARAM_DATE:
      out->type = BSC_T_DATE;
      out->v.date = q->date;
      return 0;
    default:
      return perr(p, "a parameter has an unknown type");
    }
  }
  return perr(p, "a parameter has no value");
}

/* After '{': a parameter, a set, or a map. */
static int parse_brace(parser *p, int allow_var, bsc_term *out) {
  p->pos++;
  /* {name} — a parameter. */
  if (is_name_start(peek(p)) || peek(p) == '_') {
    size_t start = p->pos;
    while (is_name_char(peek(p)) || peek(p) == '_') {
      p->pos++;
    }
    size_t len = p->pos - start;
    int word = (len == 4u && (!memcmp(p->s + start, "true", 4) ||
                              !memcmp(p->s + start, "null", 4))) ||
               (len == 5u && !memcmp(p->s + start, "false", 5));
    if (peek(p) == '}' && !word) {
      p->pos++;
      return param_term(p, p->s + start, len, out);
    }
    p->pos = start;
  }
  skip_ws(p);
  if (peek(p) == '}') {   /* {} — the empty map */
    p->pos++;
    out->type = BSC_T_MAP;
    out->v.map.ents = NULL;
    out->v.map.n = 0;
    return 0;
  }
  if (peek(p) == ',') {   /* {,} — the empty set */
    p->pos++;
    if (expect(p, '}') < 0) {
      return -1;
    }
    out->type = BSC_T_SET;
    out->v.list.items = NULL;
    out->v.list.n = 0;
    return 0;
  }
  bsc_term first;
  if (parse_term(p, 0, 1, &first) < 0) {
    return -1;
  }
  skip_ws(p);
  if (peek(p) == ':') {
    if (first.type != BSC_T_INT && first.type != BSC_T_STR) {
      return perr(p, "a map key is neither integer nor string");
    }
    out->type = BSC_T_MAP;
    uint32_t cap = 0;
    out->v.map.ents = NULL;
    out->v.map.n = 0;
    for (;;) {
      if (expect(p, ':') < 0) {
        return -1;
      }
      skip_ws(p);
      if (!PUSH(p->ctx, out->v.map.ents, out->v.map.n, cap,
                BSC_MAX_COLLECTION)) {
        return -1;
      }
      bsc_mapent *e = &out->v.map.ents[out->v.map.n++];
      e->key = first;
      if (parse_term(p, 0, 0, &e->val) < 0) {
        return -1;
      }
      skip_ws(p);
      if (peek(p) == '}') {
        p->pos++;
        break;
      }
      if (expect(p, ',') < 0) {
        return -1;
      }
      skip_ws(p);
      if (parse_term(p, 0, 0, &first) < 0) {
        return -1;
      }
      if (first.type != BSC_T_INT && first.type != BSC_T_STR) {
        return perr(p, "a map key is neither integer nor string");
      }
    }
    bsc_map_normalise(p->t->in, out);
    for (uint32_t k = 1; k < out->v.map.n; k++) {
      if (bsc_term_equal(&out->v.map.ents[k - 1].key,
                         &out->v.map.ents[k].key)) {
        return perr(p, "a map repeats a key");
      }
    }
    return 0;
  }
  (void)allow_var;
  out->type = BSC_T_SET;
  uint32_t cap = 0;
  out->v.list.items = NULL;
  out->v.list.n = 0;
  for (;;) {
    if (!PUSH(p->ctx, out->v.list.items, out->v.list.n, cap,
              BSC_MAX_COLLECTION)) {
      return -1;
    }
    out->v.list.items[out->v.list.n++] = first;
    skip_ws(p);
    if (peek(p) == '}') {
      p->pos++;
      break;
    }
    if (expect(p, ',') < 0) {
      return -1;
    }
    skip_ws(p);
    if (parse_term(p, 0, 1, &first) < 0) {
      return -1;
    }
  }
  bsc_set_normalise(p->t->in, out);
  return 0;
}

static int parse_term(parser *p, int allow_var, int in_set, bsc_term *out) {
  memset(out, 0, sizeof(*out));
  if (++p->depth > BSC_MAX_DEPTH) {
    return perr(p, "terms are nested deeper than this engine accepts");
  }
  int rc;
  skip_ws(p);
  int c = peek(p);
  if (c == '$') {
    if (!allow_var) {
      rc = perr(p, "a variable where only values are allowed");
    } else {
      out->type = BSC_T_VAR;
      rc = variable(p, &out->v.id);
    }
  } else if (c == '"') {
    rc = parse_string(p, out);
  } else if (c == '{') {
    if (in_set) {
      rc = perr(p, "a set or map inside a set");
    } else {
      rc = parse_brace(p, allow_var, out);
    }
  } else if (c == '[') {
    p->pos++;
    out->type = BSC_T_ARRAY;
    uint32_t cap = 0;
    rc = 0;
    skip_ws(p);
    if (peek(p) == ']') {
      p->pos++;
    } else {
      for (;;) {
        bsc_term one;
        if (parse_term(p, 0, 0, &one) < 0 ||
            !PUSH(p->ctx, out->v.list.items, out->v.list.n, cap,
                  BSC_MAX_COLLECTION)) {
          rc = -1;
          break;
        }
        out->v.list.items[out->v.list.n++] = one;
        skip_ws(p);
        if (peek(p) == ']') {
          p->pos++;
          break;
        }
        if (expect(p, ',') < 0) {
          rc = -1;
          break;
        }
      }
    }
  } else if (keyword(p, "true")) {
    out->type = BSC_T_BOOL;
    out->v.b = 1;
    rc = 0;
  } else if (keyword(p, "false")) {
    out->type = BSC_T_BOOL;
    out->v.b = 0;
    rc = 0;
  } else if (keyword(p, "null")) {
    out->type = BSC_T_NULL;
    rc = 0;
  } else if (lit(p, "hex:")) {
    rc = parse_hex(p, out);
  } else if ((c >= '0' && c <= '9') && at_date(p)) {
    rc = parse_date(p, out);
  } else if ((c >= '0' && c <= '9') || (c == '-' && peek_at(p, 1) >= '0' &&
                                        peek_at(p, 1) <= '9')) {
    rc = parse_number(p, out);
  } else {
    rc = perr(p, "expected a term");
  }
  p->depth--;
  return rc;
}

/* ---- expressions: a tree, then ops ------------------------------------ */
typedef enum { N_TERM = 1, N_UNARY, N_BINARY, N_CLOSURE } nkind;
typedef struct node node;
struct node {
  nkind kind;
  uint8_t code;
  bsc_term term;
  node *a;
  node *b;
  uint32_t param;     /* N_CLOSURE: the parameter, or UINT32_MAX */
};

static node *mk(parser *p, nkind kind, uint8_t code, node *a, node *b) {
  node *n = bsc_alloc(p->ctx, sizeof(*n));
  if (n) {
    n->kind = kind;
    n->code = code;
    n->a = a;
    n->b = b;
    n->param = UINT32_MAX;
  }
  return n;
}

static node *closure(parser *p, uint32_t param, node *body) {
  node *n = mk(p, N_CLOSURE, 0, body, NULL);
  if (n) {
    n->param = param;
  }
  return n;
}

static node *parse_expr(parser *p);

/* A closure argument: `$p -> expr`. */
static node *parse_lambda(parser *p) {
  skip_ws(p);
  uint32_t param;
  if (variable(p, &param) < 0) {
    return NULL;
  }
  skip_ws(p);
  if (!lit(p, "->")) {
    perr(p, "expected '->'");
    return NULL;
  }
  if (++p->depth > BSC_MAX_DEPTH) {
    perr(p, "closures are nested deeper than this engine accepts");
    return NULL;
  }
  node *body = parse_expr(p);
  p->depth--;
  return body ? closure(p, param, body) : NULL;
}

static node *parse_primary(parser *p) {
  skip_ws(p);
  if (peek(p) == '(') {
    p->pos++;
    if (++p->depth > BSC_MAX_DEPTH) {
      perr(p, "an expression is nested deeper than this engine accepts");
      return NULL;
    }
    node *inner = parse_expr(p);
    p->depth--;
    if (!inner || expect(p, ')') < 0) {
      return NULL;
    }
    return mk(p, N_UNARY, BSC_U_PARENS, inner, NULL);
  }
  node *n = mk(p, N_TERM, 0, NULL, NULL);
  if (!n || parse_term(p, 1, 0, &n->term) < 0) {
    return NULL;
  }
  return n;
}

static node *parse_postfix(parser *p) {
  node *recv = parse_primary(p);
  while (recv) {
    skip_ws(p);
    if (peek(p) != '.' || !is_name_start(peek_at(p, 1))) {
      break;
    }
    p->pos++;
    if (lit(p, "extern::")) {
      perr(p, "an extern:: call: no external function is registered");
      return NULL;
    }
    size_t start = p->pos;
    while (is_name_char(peek(p)) || peek(p) == '_') {
      p->pos++;
    }
    size_t len = p->pos - start;
    const char *m = p->s + start;
    if (expect(p, '(') < 0) {
      return NULL;
    }
    skip_ws(p);
#define IS(word) (len == sizeof(word) - 1u && !memcmp(m, word, len))
    if (IS("length") || IS("type")) {
      if (expect(p, ')') < 0) {
        return NULL;
      }
      recv = mk(p, N_UNARY, IS("length") ? BSC_U_LENGTH : BSC_U_TYPEOF, recv,
                NULL);
      continue;
    }
    node *arg;
    uint8_t code;
    if (IS("all") || IS("any")) {
      arg = parse_lambda(p);
      code = IS("all") ? BSC_B_ALL : BSC_B_ANY;
    } else {
      if (IS("contains")) {
        code = BSC_B_CONTAINS;
      } else if (IS("starts_with")) {
        code = BSC_B_PREFIX;
      } else if (IS("ends_with")) {
        code = BSC_B_SUFFIX;
      } else if (IS("matches")) {
        code = BSC_B_REGEX;
      } else if (IS("intersection")) {
        code = BSC_B_INTERSECTION;
      } else if (IS("union")) {
        code = BSC_B_UNION;
      } else if (IS("get")) {
        code = BSC_B_GET;
      } else if (IS("try_or")) {
        code = BSC_B_TRYOR;
      } else {
        perr(p, "an unknown method");
        return NULL;
      }
      arg = parse_expr(p);
    }
#undef IS
    if (!arg || expect(p, ')') < 0) {
      return NULL;
    }
    if (code == BSC_B_TRYOR) {
      recv = closure(p, UINT32_MAX, recv);
      if (!recv) {
        return NULL;
      }
    }
    recv = mk(p, N_BINARY, code, recv, arg);
  }
  return recv;
}

static node *parse_unary(parser *p) {
  skip_ws(p);
  if (peek(p) == '!' && peek_at(p, 1) != '=') {
    p->pos++;
    if (++p->depth > BSC_MAX_DEPTH) {
      perr(p, "an expression is nested deeper than this engine accepts");
      return NULL;
    }
    node *a = parse_unary(p);
    p->depth--;
    return a ? mk(p, N_UNARY, BSC_U_NEGATE, a, NULL) : NULL;
  }
  return parse_postfix(p);
}

/* The binary operator at the cursor for a precedence level, or -1. */
static int binop_at(parser *p, int level, size_t *len) {
  skip_ws(p);
  int c = peek(p), d = peek_at(p, 1), e = peek_at(p, 2);
  switch (level) {
  case 1:
    if (c == '|' && d == '|') {
      *len = 2;
      return BSC_B_LAZYOR;
    }
    return -1;
  case 2:
    if (c == '&' && d == '&') {
      *len = 2;
      return BSC_B_LAZYAND;
    }
    return -1;
  case 3:
    if (c == '=' && d == '=' && e == '=') {
      *len = 3;
      return BSC_B_EQ;
    }
    if (c == '!' && d == '=' && e == '=') {
      *len = 3;
      return BSC_B_NE;
    }
    if (c == '=' && d == '=') {
      *len = 2;
      return BSC_B_HEQ;
    }
    if (c == '!' && d == '=') {
      *len = 2;
      return BSC_B_HNE;
    }
    if (c == '<' && d == '=') {
      *len = 2;
      return BSC_B_LE;
    }
    if (c == '>' && d == '=') {
      *len = 2;
      return BSC_B_GE;
    }
    if (c == '<' && d != '-') {
      *len = 1;
      return BSC_B_LT;
    }
    if (c == '>') {
      *len = 1;
      return BSC_B_GT;
    }
    return -1;
  case 4:
    if (c == '^') {
      *len = 1;
      return BSC_B_BITXOR;
    }
    return -1;
  case 5:
    if (c == '|' && d != '|') {
      *len = 1;
      return BSC_B_BITOR;
    }
    return -1;
  case 6:
    if (c == '&' && d != '&') {
      *len = 1;
      return BSC_B_BITAND;
    }
    return -1;
  case 7:
    if (c == '+') {
      *len = 1;
      return BSC_B_ADD;
    }
    if (c == '-' && d != '>') {
      *len = 1;
      return BSC_B_SUB;
    }
    return -1;
  case 8:
    if (c == '*') {
      *len = 1;
      return BSC_B_MUL;
    }
    if (c == '/' && d != '/' && d != '*') {
      *len = 1;
      return BSC_B_DIV;
    }
    return -1;
  default:
    return -1;
  }
}

static node *parse_level(parser *p, int level) {
  if (level > 8) {
    return parse_unary(p);
  }
  node *left = parse_level(p, level + 1);
  size_t len;
  int op;
  while (left && (op = binop_at(p, level, &len)) >= 0) {
    p->pos += len;
    node *right = parse_level(p, level + 1);
    if (!right) {
      return NULL;
    }
    if (op == BSC_B_LAZYAND || op == BSC_B_LAZYOR) {
      right = closure(p, UINT32_MAX, right);
      if (!right) {
        return NULL;
      }
    }
    left = mk(p, N_BINARY, (uint8_t)op, left, right);
    if (level == 3 && left && binop_at(p, 3, &len) >= 0) {
      perr(p, "comparisons are not associative: add parentheses");
      return NULL;
    }
  }
  return left;
}

static node *parse_expr(parser *p) {
  return parse_level(p, 1);
}

typedef struct {
  bsc_op *ops;
  uint32_t n, cap;
} opvec;

static int emit(parser *p, const node *n, opvec *v);

static int emit_op(parser *p, opvec *v, bsc_op op) {
  if (++p->nops > BSC_MAX_OPS) {
    return perr(p, "an expression has more operations than this engine "
                   "accepts");
  }
  if (!PUSH(p->ctx, v->ops, v->n, v->cap, BSC_MAX_OPS)) {
    return -1;
  }
  v->ops[v->n++] = op;
  return 0;
}

static int emit_closure(parser *p, const node *n, opvec *v) {
  bsc_closure *c = bsc_alloc(p->ctx, sizeof(*c));
  if (!c) {
    return -1;
  }
  if (n->param != UINT32_MAX) {
    c->params = bsc_alloc(p->ctx, sizeof(uint32_t));
    if (!c->params) {
      return -1;
    }
    c->params[0] = n->param;
    c->nparams = 1;
  }
  opvec body = { NULL, 0, 0 };
  if (emit(p, n->a, &body) < 0) {
    return -1;
  }
  c->ops = body.ops;
  c->nops = body.n;
  bsc_op op;
  memset(&op, 0, sizeof(op));
  op.kind = BSC_OP_CLOSURE;
  op.closure = c;
  return emit_op(p, v, op);
}

static int emit(parser *p, const node *n, opvec *v) {
  bsc_op op;
  memset(&op, 0, sizeof(op));
  switch (n->kind) {
  case N_TERM:
    op.kind = BSC_OP_VALUE;
    op.value = n->term;
    return emit_op(p, v, op);
  case N_UNARY:
    if (emit(p, n->a, v) < 0) {
      return -1;
    }
    op.kind = BSC_OP_UNARY;
    op.code = n->code;
    return emit_op(p, v, op);
  case N_BINARY:
    if ((n->a->kind == N_CLOSURE ? emit_closure(p, n->a, v) :
         emit(p, n->a, v)) < 0 ||
        (n->b->kind == N_CLOSURE ? emit_closure(p, n->b, v) :
         emit(p, n->b, v)) < 0) {
      return -1;
    }
    op.kind = BSC_OP_BINARY;
    op.code = n->code;
    return emit_op(p, v, op);
  case N_CLOSURE:
    return emit_closure(p, n, v);
  default:
    return perr(p, "an unknown expression node");
  }
}

/* ---- predicates, rule bodies, rules ----------------------------------- */
static int parse_pred(parser *p, int allow_var, bsc_pred *out) {
  skip_ws(p);
  if (name(p, &out->name) < 0 || expect(p, '(') < 0) {
    return -1;
  }
  uint32_t cap = 0;
  out->terms = NULL;
  out->nterms = 0;
  skip_ws(p);
  if (peek(p) == ')') {
    p->pos++;
    return 0;
  }
  for (;;) {
    if (!PUSH(p->ctx, out->terms, out->nterms, cap, BSC_MAX_TERMS)) {
      return -1;
    }
    if (parse_term(p, allow_var, 0, &out->terms[out->nterms++]) < 0) {
      return -1;
    }
    skip_ws(p);
    if (peek(p) == ')') {
      p->pos++;
      return 0;
    }
    if (expect(p, ',') < 0) {
      return -1;
    }
  }
}

static int parse_pubkey(parser *p, bsc_pubkey *k) {
  memset(k, 0, sizeof(*k));
  if (lit(p, "ed25519/")) {
    k->alg = BSC_ALG_ED25519;
  } else if (lit(p, "secp256r1/")) {
    k->alg = BSC_ALG_P256;
  } else {
    return perr(p, "a scope names neither authority, previous nor a key");
  }
  bsc_term bytes;
  if (parse_hex(p, &bytes) < 0) {
    return -1;
  }
  if ((k->alg == BSC_ALG_ED25519 && bytes.v.bytes.len != 32u) ||
      (k->alg == BSC_ALG_P256 &&
       (bytes.v.bytes.len != 33u || (bytes.v.bytes.p[0] != 2u &&
                                     bytes.v.bytes.p[0] != 3u)))) {
    return perr(p, "a scope's public key has the wrong size");
  }
  memcpy(k->key, bytes.v.bytes.p, bytes.v.bytes.len);
  k->len = bytes.v.bytes.len;
  return 0;
}

/* After `trusting`: authority, previous and keys, comma-separated. */
static int parse_scopes(parser *p, bsc_scope **out, uint32_t *nout) {
  uint32_t cap = 0;
  *out = NULL;
  *nout = 0;
  for (;;) {
    skip_ws(p);
    if (!PUSH(p->ctx, *out, *nout, cap, BSC_MAX_KEYS)) {
      return -1;
    }
    bsc_scope *s = &(*out)[(*nout)++];
    if (keyword(p, "authority")) {
      s->kind = BSC_SCOPE_AUTHORITY;
    } else if (keyword(p, "previous")) {
      s->kind = BSC_SCOPE_PREVIOUS;
    } else {
      bsc_pubkey k;
      if (parse_pubkey(p, &k) < 0 ||
          bsc_keytab_add(p->ctx, p->t->keys, &k, &s->key) < 0) {
        return -1;
      }
      s->kind = BSC_SCOPE_KEY;
    }
    skip_ws(p);
    if (peek(p) != ',') {
      return 0;
    }
    p->pos++;
  }
}

/* Does a predicate start here: a name, then '('? */
static int at_pred(parser *p) {
  if (!is_name_start(peek(p)) || at_keyword(p, "true") ||
      at_keyword(p, "false") || at_keyword(p, "null") ||
      (p->n - p->pos >= 4u && !memcmp(p->s + p->pos, "hex:", 4))) {
    return 0;
  }
  size_t k = 0;
  while (is_name_char(peek_at(p, k))) {
    k++;
  }
  while (peek_at(p, k) == ' ' || peek_at(p, k) == '\t' ||
         peek_at(p, k) == '\n' || peek_at(p, k) == '\r') {
    k++;
  }
  return peek_at(p, k) == '(';
}

/* A rule body: predicates and expressions, then an optional scope. */
static int parse_body(parser *p, bsc_rule *r) {
  uint32_t pcap = 0, ecap = 0;
  for (;;) {
    skip_ws(p);
    if (at_pred(p)) {
      if (!PUSH(p->ctx, r->body, r->nbody, pcap, BSC_MAX_BODY) ||
          parse_pred(p, 1, &r->body[r->nbody++]) < 0) {
        return -1;
      }
    } else {
      p->nops = 0;
      node *n = parse_expr(p);
      opvec v = { NULL, 0, 0 };
      if (!n || emit(p, n, &v) < 0 ||
          !PUSH(p->ctx, r->exprs, r->nexprs, ecap, BSC_MAX_EXPRS)) {
        return -1;
      }
      r->exprs[r->nexprs].ops = v.ops;
      r->exprs[r->nexprs].nops = v.n;
      r->nexprs++;
    }
    skip_ws(p);
    if (peek(p) != ',') {
      break;
    }
    p->pos++;
  }
  skip_ws(p);
  if (keyword(p, "trusting")) {
    return parse_scopes(p, &r->scopes, &r->nscopes);
  }
  return 0;
}

/* Variables of a term, for the safety check. */
static int term_has(const bsc_term *t, uint32_t var) {
  return t->type == BSC_T_VAR && t->v.id == var;
}

static int bound_in_body(const bsc_rule *r, uint32_t var) {
  for (uint32_t i = 0; i < r->nbody; i++) {
    for (uint32_t k = 0; k < r->body[i].nterms; k++) {
      if (term_has(&r->body[i].terms[k], var)) {
        return 1;
      }
    }
  }
  return 0;
}

static int check_safe(parser *p, const bsc_rule *r) {
  for (uint32_t k = 0; r->has_head && k < r->head.nterms; k++) {
    const bsc_term *t = &r->head.terms[k];
    if (t->type == BSC_T_VAR && !bound_in_body(r, t->v.id)) {
      return perr(p, "the rule contains variables that are not bound by "
                     "predicates in the rule's body");
    }
  }
  return 0;
}

static int parse_queries(parser *p, bsc_rule **out, uint32_t *nout) {
  uint32_t cap = 0;
  *out = NULL;
  *nout = 0;
  for (;;) {
    if (!PUSH(p->ctx, *out, *nout, cap, BSC_MAX_QUERIES)) {
      return -1;
    }
    bsc_rule *q = &(*out)[(*nout)++];
    memset(q, 0, sizeof(*q));
    if (parse_body(p, q) < 0) {
      return -1;
    }
    skip_ws(p);
    if (!keyword(p, "or")) {
      return 0;
    }
  }
}

int bsc_parse_rule(bsc_tables *t, const char *src, size_t n,
                   bsc_rule *out) {
  parser p;
  memset(&p, 0, sizeof(p));
  p.t = t;
  p.ctx = t->ctx;
  p.s = src;
  p.n = n;
  memset(out, 0, sizeof(*out));
  out->has_head = 1;
  if (parse_pred(&p, 1, &out->head) < 0) {
    return -1;
  }
  skip_ws(&p);
  if (!lit(&p, "<-")) {
    return perr(&p, "expected '<-'");
  }
  if (parse_body(&p, out) < 0 || check_safe(&p, out) < 0) {
    return -1;
  }
  skip_ws(&p);
  if (peek(&p) == ';') {
    p.pos++;
    skip_ws(&p);
  }
  if (p.pos != p.n) {
    return perr(&p, "text after the rule");
  }
  return 0;
}

int bsc_parse_block(bsc_tables *t, const char *src, size_t n,
                    const bsc_param *params, size_t nparams,
                    int allow_policies, bsc_block *out) {
  parser p;
  memset(&p, 0, sizeof(p));
  p.t = t;
  p.ctx = t->ctx;
  p.s = src;
  p.n = n;
  p.params = params;
  p.nparams = nparams;
  memset(out, 0, sizeof(*out));
  uint32_t fcap = 0, rcap = 0, ccap = 0, pcap = 0;
  skip_ws(&p);
  if (keyword(&p, "trusting")) {
    if (parse_scopes(&p, &out->scopes, &out->nscopes) < 0 ||
        expect(&p, ';') < 0) {
      return -1;
    }
  }
  for (;;) {
    skip_ws(&p);
    if (p.pos >= p.n) {
      break;
    }
    int reject = 0;
    if (keyword(&p, "check") || (reject = keyword(&p, "reject")) != 0) {
      skip_ws(&p);
      uint32_t kind;
      if (reject) {
        if (!keyword(&p, "if")) {
          return perr(&p, "expected 'reject if'");
        }
        kind = BSC_CHECK_REJECT;
      } else if (keyword(&p, "if")) {
        kind = BSC_CHECK_IF;
      } else if (keyword(&p, "all")) {
        kind = BSC_CHECK_ALL;
      } else {
        return perr(&p, "expected 'check if' or 'check all'");
      }
      if (!PUSH(p.ctx, out->checks, out->nchecks, ccap, BSC_MAX_ITEMS)) {
        return -1;
      }
      bsc_check *c = &out->checks[out->nchecks++];
      c->kind = kind;
      if (parse_queries(&p, &c->queries, &c->nqueries) < 0) {
        return -1;
      }
    } else if (at_keyword(&p, "allow") || at_keyword(&p, "deny")) {
      uint32_t kind = BSC_POLICY_DENY;
      if (keyword(&p, "allow")) {
        kind = BSC_POLICY_ALLOW;
      } else {
        keyword(&p, "deny");
      }
      if (!allow_policies) {
        return perr(&p, "a policy (allow if, deny if) belongs to the "
                        "authorizer, not to a block");
      }
      skip_ws(&p);
      if (!keyword(&p, "if")) {
        return perr(&p, "expected 'if'");
      }
      if (!PUSH(p.ctx, out->policies, out->npolicies, pcap, BSC_MAX_ITEMS)) {
        return -1;
      }
      bsc_policy *pol = &out->policies[out->npolicies++];
      pol->kind = kind;
      if (parse_queries(&p, &pol->queries, &pol->nqueries) < 0) {
        return -1;
      }
    } else {
      bsc_pred head;
      if (parse_pred(&p, 1, &head) < 0) {
        return -1;
      }
      skip_ws(&p);
      if (lit(&p, "<-")) {
        if (!PUSH(p.ctx, out->rules, out->nrules, rcap, BSC_MAX_ITEMS)) {
          return -1;
        }
        bsc_rule *r = &out->rules[out->nrules++];
        memset(r, 0, sizeof(*r));
        r->head = head;
        r->has_head = 1;
        if (parse_body(&p, r) < 0 || check_safe(&p, r) < 0) {
          return -1;
        }
      } else {
        for (uint32_t k = 0; k < head.nterms; k++) {
          if (head.terms[k].type == BSC_T_VAR) {
            return perr(&p, "a fact holds a variable");
          }
        }
        if (!PUSH(p.ctx, out->facts, out->nfacts, fcap, BSC_MAX_ITEMS)) {
          return -1;
        }
        out->facts[out->nfacts++] = head;
      }
    }
    if (expect(&p, ';') < 0) {
      return -1;
    }
  }
  out->version = bsc_block_required_version(out);
  return 0;
}
