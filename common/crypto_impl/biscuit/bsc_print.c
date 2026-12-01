// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_print.c
 *
 * Datalog back to text, in the form the specification's samples print: a
 * refusal names the check that failed (`check if time($t), $t < 2030-…`),
 * and gnap/token_biscuit.ts puts that text in its refusal. An expression is
 * printed from its ops by rebuilding the tree on a stack of buffers; `( )`
 * appear exactly where a Parens op is, which is where the source had them.
 * The stack is bounded by the expression's op count (BSC_MAX_OPS).
 */
#include "bsc.h"

#include <string.h>

static int str_escaped(bsc_buf *b, const uint8_t *p, size_t n) {
  bsc_buf_byte(b, '"');
  for (size_t i = 0; i < n; i++) {
    switch (p[i]) {
    case '"':
      bsc_buf_str(b, "\\\"");
      break;
    case '\\':
      bsc_buf_str(b, "\\\\");
      break;
    case '\n':
      bsc_buf_str(b, "\\n");
      break;
    case '\r':
      bsc_buf_str(b, "\\r");
      break;
    case '\t':
      bsc_buf_str(b, "\\t");
      break;
    default:
      bsc_buf_byte(b, p[i]);
    }
  }
  return bsc_buf_byte(b, '"');
}

static void two(bsc_buf *b, unsigned v) {
  char d[2] = { (char)('0' + (v / 10u) % 10u), (char)('0' + v % 10u) };
  bsc_buf_put(b, d, 2);
}

int bsc_print_date(bsc_buf *b, uint64_t secs) {
  /* Civil from days (Howard Hinnant), for dates since 1970. */
  uint64_t days = secs / 86400u;
  uint64_t rem = secs % 86400u;
  int64_t z = (int64_t)days + 719468;
  int64_t era = z / 146097;
  int64_t doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = yoe + era * 400;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  int64_t d = doy - (153 * mp + 2) / 5 + 1;
  int64_t m = mp < 10 ? mp + 3 : mp - 9;
  y += m <= 2;
  if (y > 9999) {
    /* Past RFC 3339's four digits: the seconds, unambiguous. */
    return bsc_buf_u64(b, secs);
  }
  char yy[4] = { (char)('0' + (y / 1000) % 10), (char)('0' + (y / 100) % 10),
                 (char)('0' + (y / 10) % 10), (char)('0' + y % 10) };
  bsc_buf_put(b, yy, 4);
  bsc_buf_byte(b, '-');
  two(b, (unsigned)m);
  bsc_buf_byte(b, '-');
  two(b, (unsigned)d);
  bsc_buf_byte(b, 'T');
  two(b, (unsigned)(rem / 3600u));
  bsc_buf_byte(b, ':');
  two(b, (unsigned)((rem / 60u) % 60u));
  bsc_buf_byte(b, ':');
  two(b, (unsigned)(rem % 60u));
  return bsc_buf_byte(b, 'Z');
}

int bsc_print_pubkey(bsc_buf *b, const bsc_pubkey *k) {
  bsc_buf_str(b, k->alg == BSC_ALG_P256 ? "secp256r1/" : "ed25519/");
  return bsc_buf_hex(b, k->key, k->len);
}

int bsc_print_term(bsc_buf *b, const bsc_interner *in, const bsc_term *t) {
  const bsc_str *s;
  switch (t->type) {
  case BSC_T_VAR:
    s = bsc_intern_get(in, t->v.id);
    bsc_buf_byte(b, '$');
    return s ? bsc_buf_put(b, s->p, s->len) : bsc_buf_u64(b, t->v.id);
  case BSC_T_INT:
    return bsc_buf_i64(b, t->v.i);
  case BSC_T_STR:
    s = bsc_intern_get(in, t->v.id);
    return s ? str_escaped(b, s->p, s->len) : bsc_buf_str(b, "\"?\"");
  case BSC_T_DATE:
    return bsc_print_date(b, t->v.date);
  case BSC_T_BYTES:
    bsc_buf_str(b, "hex:");
    return bsc_buf_hex(b, t->v.bytes.p, t->v.bytes.len);
  case BSC_T_BOOL:
    return bsc_buf_str(b, t->v.b ? "true" : "false");
  case BSC_T_NULL:
    return bsc_buf_str(b, "null");
  case BSC_T_SET:
    if (t->v.list.n == 0) {
      return bsc_buf_str(b, "{,}");
    }
    bsc_buf_byte(b, '{');
    for (uint32_t i = 0; i < t->v.list.n; i++) {
      if (i) {
        bsc_buf_str(b, ", ");
      }
      bsc_print_term(b, in, &t->v.list.items[i]);
    }
    return bsc_buf_byte(b, '}');
  case BSC_T_ARRAY:
    bsc_buf_byte(b, '[');
    for (uint32_t i = 0; i < t->v.list.n; i++) {
      if (i) {
        bsc_buf_str(b, ", ");
      }
      bsc_print_term(b, in, &t->v.list.items[i]);
    }
    return bsc_buf_byte(b, ']');
  case BSC_T_MAP:
    bsc_buf_byte(b, '{');
    for (uint32_t i = 0; i < t->v.map.n; i++) {
      if (i) {
        bsc_buf_str(b, ", ");
      }
      bsc_print_term(b, in, &t->v.map.ents[i].key);
      bsc_buf_str(b, ": ");
      bsc_print_term(b, in, &t->v.map.ents[i].val);
    }
    return bsc_buf_byte(b, '}');
  default:
    return bsc_buf_str(b, "?");
  }
}

int bsc_print_pred(bsc_buf *b, const bsc_interner *in, const bsc_pred *p) {
  const bsc_str *s = bsc_intern_get(in, p->name);
  if (s) {
    bsc_buf_put(b, s->p, s->len);
  }
  bsc_buf_byte(b, '(');
  for (uint32_t i = 0; i < p->nterms; i++) {
    if (i) {
      bsc_buf_str(b, ", ");
    }
    bsc_print_term(b, in, &p->terms[i]);
  }
  return bsc_buf_byte(b, ')');
}

/* ---- expressions ------------------------------------------------------ */
static const char *const INFIX[] = {
  [BSC_B_LT] = " < ", [BSC_B_GT] = " > ", [BSC_B_LE] = " <= ",
  [BSC_B_GE] = " >= ", [BSC_B_EQ] = " === ", [BSC_B_ADD] = " + ",
  [BSC_B_SUB] = " - ", [BSC_B_MUL] = " * ", [BSC_B_DIV] = " / ",
  [BSC_B_AND] = " && ", [BSC_B_OR] = " || ", [BSC_B_BITAND] = " & ",
  [BSC_B_BITOR] = " | ", [BSC_B_BITXOR] = " ^ ", [BSC_B_NE] = " !== ",
  [BSC_B_HEQ] = " == ", [BSC_B_HNE] = " != ", [BSC_B_LAZYAND] = " && ",
  [BSC_B_LAZYOR] = " || "
};

static const char *const METHOD[] = {
  [BSC_B_CONTAINS] = "contains", [BSC_B_PREFIX] = "starts_with",
  [BSC_B_SUFFIX] = "ends_with", [BSC_B_REGEX] = "matches",
  [BSC_B_INTERSECTION] = "intersection", [BSC_B_UNION] = "union",
  [BSC_B_ALL] = "all", [BSC_B_ANY] = "any", [BSC_B_GET] = "get",
  [BSC_B_TRYOR] = "try_or"
};

static int print_ops(bsc_buf *out, const bsc_tables *t, const bsc_op *ops,
                     uint32_t nops, unsigned depth);

/* An operand's text, at most OPERAND_CAP bytes of it. Each operation's
 * text is built from its operands', so an expression of n operations
 * copied O(n^2) bytes into the arena; with every operand capped it is
 * O(n). A refusal names the check; a check whose expression is longer
 * than that is named by its beginning (#2413's security review). */
#define OPERAND_CAP 512u

static void put_operand(bsc_buf *b, const bsc_buf *a) {
  if (a->len <= OPERAND_CAP) {
    bsc_buf_put(b, a->p, a->len);
    return;
  }
  bsc_buf_put(b, a->p, OPERAND_CAP);
  bsc_buf_str(b, "...");
}

static int print_closure(bsc_buf *b, const bsc_tables *t,
                         const bsc_closure *c, unsigned depth) {
  for (uint32_t i = 0; i < c->nparams; i++) {
    const bsc_str *s = bsc_intern_get(t->in, c->params[i]);
    bsc_buf_byte(b, '$');
    if (s) {
      bsc_buf_put(b, s->p, s->len);
    }
    bsc_buf_str(b, i + 1u < c->nparams ? ", " : " -> ");
  }
  return print_ops(b, t, c->ops, c->nops, depth + 1u);
}

static int print_ops(bsc_buf *out, const bsc_tables *t, const bsc_op *ops,
                     uint32_t nops, unsigned depth) {
  if (depth > BSC_MAX_DEPTH) {
    return bsc_buf_str(out, "...");
  }
  bsc_buf *stack = bsc_alloc_array(t->ctx, nops + 1u, sizeof(bsc_buf));
  if (!stack) {
    return -1;
  }
  uint32_t top = 0;
  for (uint32_t i = 0; i < nops; i++) {
    const bsc_op *op = &ops[i];
    bsc_buf next;
    bsc_buf_init(&next, t->ctx);
    if (op->kind == BSC_OP_VALUE) {
      bsc_print_term(&next, t->in, &op->value);
    } else if (op->kind == BSC_OP_CLOSURE) {
      print_closure(&next, t, op->closure, depth);
    } else if (op->kind == BSC_OP_UNARY) {
      if (top < 1u) {
        return bsc_buf_str(out, "<invalid>");
      }
      bsc_buf *a = &stack[--top];
      const bsc_str *f;
      switch (op->code) {
      case BSC_U_NEGATE:
        bsc_buf_byte(&next, '!');
        put_operand(&next, a);
        break;
      case BSC_U_PARENS:
        bsc_buf_byte(&next, '(');
        put_operand(&next, a);
        bsc_buf_byte(&next, ')');
        break;
      case BSC_U_LENGTH:
        put_operand(&next, a);
        bsc_buf_str(&next, ".length()");
        break;
      case BSC_U_TYPEOF:
        put_operand(&next, a);
        bsc_buf_str(&next, ".type()");
        break;
      default:
        f = bsc_intern_get(t->in, op->ffi);
        put_operand(&next, a);
        bsc_buf_str(&next, ".extern::");
        if (f) {
          bsc_buf_put(&next, f->p, f->len);
        }
        bsc_buf_str(&next, "()");
      }
    } else {
      if (top < 2u) {
        return bsc_buf_str(out, "<invalid>");
      }
      bsc_buf *bb = &stack[--top];
      bsc_buf *a = &stack[--top];
      if (op->code < sizeof(INFIX) / sizeof(INFIX[0]) && INFIX[op->code]) {
        put_operand(&next, a);
        bsc_buf_str(&next, INFIX[op->code]);
        put_operand(&next, bb);
      } else if (op->code == BSC_B_FFI) {
        const bsc_str *f = bsc_intern_get(t->in, op->ffi);
        put_operand(&next, a);
        bsc_buf_str(&next, ".extern::");
        if (f) {
          bsc_buf_put(&next, f->p, f->len);
        }
        bsc_buf_byte(&next, '(');
        put_operand(&next, bb);
        bsc_buf_byte(&next, ')');
      } else {
        const char *m = op->code < sizeof(METHOD) / sizeof(METHOD[0]) &&
                        METHOD[op->code] ? METHOD[op->code] : "?";
        put_operand(&next, a);
        bsc_buf_byte(&next, '.');
        bsc_buf_str(&next, m);
        bsc_buf_byte(&next, '(');
        put_operand(&next, bb);
        bsc_buf_byte(&next, ')');
      }
    }
    stack[top++] = next;
  }
  if (top != 1u) {
    return bsc_buf_str(out, "<invalid>");
  }
  return bsc_buf_put(out, stack[0].p, stack[0].len);
}

static int print_scopes(bsc_buf *b, const bsc_tables *t,
                        const bsc_scope *s, uint32_t n) {
  if (!n) {
    return 0;
  }
  bsc_buf_str(b, " trusting ");
  for (uint32_t i = 0; i < n; i++) {
    if (i) {
      bsc_buf_str(b, ", ");
    }
    if (s[i].kind == BSC_SCOPE_AUTHORITY) {
      bsc_buf_str(b, "authority");
    } else if (s[i].kind == BSC_SCOPE_PREVIOUS) {
      bsc_buf_str(b, "previous");
    } else if (s[i].key < t->keys->n) {
      bsc_print_pubkey(b, &t->keys->keys[s[i].key]);
    }
  }
  return 0;
}

static int print_body(bsc_buf *b, const bsc_tables *t, const bsc_rule *r) {
  for (uint32_t i = 0; i < r->nbody; i++) {
    if (i) {
      bsc_buf_str(b, ", ");
    }
    bsc_print_pred(b, t->in, &r->body[i]);
  }
  for (uint32_t i = 0; i < r->nexprs; i++) {
    if (i || r->nbody) {
      bsc_buf_str(b, ", ");
    }
    print_ops(b, t, r->exprs[i].ops, r->exprs[i].nops, 0);
  }
  return print_scopes(b, t, r->scopes, r->nscopes);
}

int bsc_print_rule(bsc_buf *b, const bsc_tables *t, const bsc_rule *r) {
  if (r->has_head) {
    bsc_print_pred(b, t->in, &r->head);
    bsc_buf_str(b, " <- ");
  }
  return print_body(b, t, r);
}

static int print_queries(bsc_buf *b, const bsc_tables *t,
                         const bsc_rule *q, uint32_t n) {
  for (uint32_t i = 0; i < n; i++) {
    if (i) {
      bsc_buf_str(b, " or ");
    }
    print_body(b, t, &q[i]);
  }
  return 0;
}

int bsc_print_check(bsc_buf *b, const bsc_tables *t, const bsc_check *c) {
  bsc_buf_str(b, c->kind == BSC_CHECK_ALL ? "check all " :
                 c->kind == BSC_CHECK_REJECT ? "reject if " : "check if ");
  return print_queries(b, t, c->queries, c->nqueries);
}

int bsc_print_policy(bsc_buf *b, const bsc_tables *t, const bsc_policy *p) {
  bsc_buf_str(b, p->kind == BSC_POLICY_DENY ? "deny if " : "allow if ");
  return print_queries(b, t, p->queries, p->nqueries);
}

int bsc_print_block(bsc_buf *b, const bsc_tables *t, const bsc_block *blk) {
  if (blk->nscopes) {
    bsc_buf tmp;
    bsc_buf_init(&tmp, t->ctx);
    print_scopes(&tmp, t, blk->scopes, blk->nscopes);
    bsc_buf_put(b, tmp.p + 1, tmp.len - 1u);   /* without its leading space */
    bsc_buf_str(b, ";\n");
  }
  for (uint32_t i = 0; i < blk->nfacts; i++) {
    bsc_print_pred(b, t->in, &blk->facts[i]);
    bsc_buf_str(b, ";\n");
  }
  for (uint32_t i = 0; i < blk->nrules; i++) {
    bsc_print_rule(b, t, &blk->rules[i]);
    bsc_buf_str(b, ";\n");
  }
  for (uint32_t i = 0; i < blk->nchecks; i++) {
    bsc_print_check(b, t, &blk->checks[i]);
    bsc_buf_str(b, ";\n");
  }
  for (uint32_t i = 0; i < blk->npolicies; i++) {
    bsc_print_policy(b, t, &blk->policies[i]);
    bsc_buf_str(b, ";\n");
  }
  return b->failed ? -1 : 0;
}
