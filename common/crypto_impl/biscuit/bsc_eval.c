// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_eval.c
 *
 * ---------------------------------------------------------------------------
 * THE DATALOG WORLD: FACTS, RULES TO A FIXPOINT, CHECKS, POLICIES, QUERIES
 * (SPECIFICATIONS.md, "Datalog fact generation", "Authorizer", "Scopes").
 *
 * ORIGINS. Every fact carries the set of blocks that allowed it to exist, as
 * a bit set: bit i for token block i (at most BSC_MAX_BLOCKS), bit 63 for
 * the authorizer. A fact a block states has that block's bit; a fact a rule
 * makes has the union of its rule's block and every fact it matched. A rule
 * (or a check's or a policy's query) matches only facts whose origin is a
 * SUBSET of the origins it trusts: its own block and the authorizer always,
 * plus what its `trusting` annotation names — or its block's, or by
 * default `authority` — where `previous` is every block up to its own (and
 * means nothing in the authorizer) and a public key is every block carrying
 * an external signature by that key. So a block's facts never reach the
 * authority's checks or the authorizer's queries, which is what makes a
 * biscuit attenuable and not amplifiable.
 *
 * EVALUATION is the specification's: apply every rule to the facts until
 * none makes a new one; then the checks (the authorizer's, then each
 * block's, in order), then the policies in order, the first that matches
 * deciding. A failed check does not stop the others, so a refusal lists all
 * of them, as the reference implementation's does. An error while
 * evaluating an expression (overflow, a type error, a shadowed variable…)
 * ends the authorization with that error, wherever it happens.
 *
 * LIMITS: the caller's max_facts (the world's size once rules have added
 * to it), max_iterations, max_time_micro and max_ops. max_time_micro is a
 * CLOCK_MONOTONIC deadline, checked (the clock read every 64 steps) inside
 * rule matching, on EVERY expression operation and closure call, on every
 * element a quantifier or a set operation visits, while a regular
 * expression is compiled and while it runs, and between iterations — and
 * read once more, unconditionally, before a run, a query or an
 * authorization answers, so an answer that arrives after the deadline is a
 * Timeout and never a result. Until #2413's security review the deadline
 * was checked only in rule matching, the regex VM and between iterations,
 * so `check if [1..32].all($a -> [1..32].all($b -> ...))` six levels deep,
 * or five hundred chained `.intersection()`s of a 1024-element set, ran
 * for seconds past a one-second budget on a pool thread nothing can
 * cancel. max_ops (BSC_DEFAULT_MAX_OPS when 0) bounds the same work in
 * units that do not depend on the clock: one per operation executed, per
 * closure call, per element a quantifier, `.contains()`, `.intersection()`
 * or `.union()` visits. A limit hit is a RunLimit error, never a pass. Expression evaluation runs on a stack the world allocates once,
 * with closures nested at most BSC_MAX_DEPTH deep.
 * ---------------------------------------------------------------------------
 */
#define _GNU_SOURCE
#include "bsc.h"

#include <string.h>

#define AUTH ((uint32_t)BSC_AUTH_BIT)
#define BIT(i) (1ull << (i))
#define STACK_CAP (2u * BSC_MAX_OPS + 16u)

typedef struct {
  bsc_pred p;
  uint64_t origin;
  uint32_t hash;
} wfact;

typedef struct {
  uint32_t *items;
  uint32_t n, cap;
} idxlist;

typedef struct {
  const bsc_rule *r;
  uint32_t block;           /* the block id, AUTH for the authorizer */
  uint64_t trusted;
  uint32_t vars[BSC_MAX_VARS];
  uint32_t nvars;
} crule;

struct bsc_world {
  bsc_tables *t;
  bsc_ctx *ctx;
  bsc_limits lim;
  wfact *facts;
  uint32_t nfacts, fcap;
  uint32_t *hslots;
  uint32_t nhslots;
  idxlist *byname;
  uint32_t nbyname;
  const bsc_block *blocks[BSC_MAX_BLOCKS];
  uint32_t nblocks;
  const bsc_block *auth;
  crule *rules;
  uint32_t nrules;
  int compiled;
  bsc_term *stack;
  uint32_t sp;
  uint64_t iterations;
};

/* ---- the clock -------------------------------------------------------- */
int bsc_check_deadline(bsc_ctx *ctx) {
  if (ctx->cat == BSC_E_RUNLIMIT) {
    return -1;
  }
  if (!ctx->deadline_ns || (++ctx->ticks & 63u)) {
    return 0;
  }
  if (bsc_now_ns() > ctx->deadline_ns) {
    return bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Timeout");
  }
  return 0;
}

static int exec_err(bsc_world *w, const char *what) {
  return bsc_fail(w->ctx, BSC_E_EXECUTION, NULL, what);
}

/* The deadline read now, whatever the tick: -1 (Timeout recorded) when it
 * has passed. Asked before anything answers. */
int bsc_deadline_passed(bsc_ctx *ctx) {
  if (ctx->cat == BSC_E_RUNLIMIT) {
    return -1;
  }
  if (ctx->deadline_ns && bsc_now_ns() > ctx->deadline_ns) {
    return bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Timeout");
  }
  return 0;
}

/* One unit of expression work: an operation, a closure call, an element
 * visited. -1 (a RunLimit recorded) past max_ops or the deadline. A hot
 * path: no logging, and the clock is read every 64 units. */
static int spend(bsc_world *w, uint64_t units) {
  bsc_ctx *ctx = w->ctx;
  ctx->work += units;
  if (ctx->work > ctx->max_work) {
    return bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "TooManyOperations");
  }
  return bsc_check_deadline(ctx);
}

/* ---- the world -------------------------------------------------------- */
bsc_world *bsc_world_new(bsc_tables *t, const bsc_limits *lim) {
  bsc_world *w = bsc_alloc(t->ctx, sizeof(*w));
  if (!w) {
    return NULL;
  }
  w->t = t;
  w->ctx = t->ctx;
  w->lim = *lim;
  w->nhslots = 1024u;
  w->hslots = bsc_alloc_array(t->ctx, w->nhslots, sizeof(uint32_t));
  w->stack = bsc_alloc_array(t->ctx, STACK_CAP, sizeof(bsc_term));
  if (!w->hslots || !w->stack) {
    return NULL;
  }
  uint64_t budget = lim->max_time_us ? lim->max_time_us : 1000000u;
  if (budget > 60u * 1000000u) {
    budget = 60u * 1000000u;
  }
  t->ctx->deadline_ns = bsc_now_ns() + budget * 1000u;
  t->ctx->work = 0;
  t->ctx->max_work = lim->max_ops ? lim->max_ops : BSC_DEFAULT_MAX_OPS;
  return w;
}

static uint32_t fact_hash(const bsc_pred *p, uint64_t origin) {
  uint32_t h = 2166136261u ^ p->name;
  h = (h ^ (uint32_t)origin ^ (uint32_t)(origin >> 32)) * 16777619u;
  for (uint32_t i = 0; i < p->nterms; i++) {
    h = (h ^ bsc_term_hash(&p->terms[i])) * 16777619u;
  }
  return h;
}

static int same_fact(const wfact *f, const bsc_pred *p, uint64_t origin) {
  if (f->origin != origin || f->p.name != p->name ||
      f->p.nterms != p->nterms) {
    return 0;
  }
  for (uint32_t i = 0; i < p->nterms; i++) {
    if (!bsc_term_equal(&f->p.terms[i], &p->terms[i])) {
      return 0;
    }
  }
  return 1;
}

static int rehash(bsc_world *w) {
  uint32_t n = w->nhslots * 2u;
  uint32_t *slots = bsc_alloc_array(w->ctx, n, sizeof(uint32_t));
  if (!slots) {
    return -1;
  }
  for (uint32_t i = 0; i < w->nfacts; i++) {
    uint32_t s = w->facts[i].hash & (n - 1u);
    while (slots[s]) {
      s = (s + 1u) & (n - 1u);
    }
    slots[s] = i + 1u;
  }
  w->hslots = slots;
  w->nhslots = n;
  return 0;
}

/* Add a fact; *added is 1 when it was new. */
static int add_fact(bsc_world *w, const bsc_pred *p, uint64_t origin,
                    int *added) {
  uint32_t h = fact_hash(p, origin);
  uint32_t s = h & (w->nhslots - 1u);
  *added = 0;
  while (w->hslots[s]) {
    const wfact *f = &w->facts[w->hslots[s] - 1u];
    if (f->hash == h && same_fact(f, p, origin)) {
      return 0;
    }
    s = (s + 1u) & (w->nhslots - 1u);
  }
  if (w->nfacts == w->fcap) {
    uint32_t cap = w->fcap ? w->fcap * 2u : 256u;
    wfact *nf = bsc_alloc_array(w->ctx, cap, sizeof(wfact));
    if (!nf) {
      return -1;
    }
    if (w->nfacts) {
      memcpy(nf, w->facts, w->nfacts * sizeof(wfact));
    }
    w->facts = nf;
    w->fcap = cap;
  }
  wfact *f = &w->facts[w->nfacts];
  f->p = *p;
  f->origin = origin;
  f->hash = h;
  w->hslots[s] = w->nfacts + 1u;
  uint32_t idx = w->nfacts++;
  if (p->name >= w->nbyname) {
    uint32_t n = w->nbyname ? w->nbyname : 64u;
    while (n <= p->name) {
      n *= 2u;
    }
    idxlist *nl = bsc_alloc_array(w->ctx, n, sizeof(idxlist));
    if (!nl) {
      return -1;
    }
    if (w->nbyname) {
      memcpy(nl, w->byname, w->nbyname * sizeof(idxlist));
    }
    w->byname = nl;
    w->nbyname = n;
  }
  idxlist *l = &w->byname[p->name];
  if (l->n == l->cap) {
    uint32_t cap = l->cap ? l->cap * 2u : 8u;
    uint32_t *items = bsc_alloc_array(w->ctx, cap, sizeof(uint32_t));
    if (!items) {
      return -1;
    }
    if (l->n) {
      memcpy(items, l->items, l->n * sizeof(uint32_t));
    }
    l->items = items;
    l->cap = cap;
  }
  l->items[l->n++] = idx;
  *added = 1;
  if (w->nfacts * 2u > w->nhslots) {
    return rehash(w);
  }
  return 0;
}

static int term_has_var(const bsc_term *t) {
  return t->type == BSC_T_VAR;
}

int bsc_world_add_block(bsc_world *w, const bsc_block *b, uint32_t id) {
  if (id == AUTH) {
    w->auth = b;
  } else {
    if (id >= BSC_MAX_BLOCKS) {
      return bsc_fail(w->ctx, BSC_E_FORMAT, "DeserializationError",
                      "too many blocks");
    }
    w->blocks[id] = b;
    if (id + 1u > w->nblocks) {
      w->nblocks = id + 1u;
    }
  }
  for (uint32_t i = 0; i < b->nfacts; i++) {
    for (uint32_t k = 0; k < b->facts[i].nterms; k++) {
      if (term_has_var(&b->facts[i].terms[k])) {
        return bsc_fail(w->ctx, BSC_E_FORMAT, "DeserializationError",
                        "a fact holds a variable");
      }
    }
    int added;
    if (add_fact(w, &b->facts[i], BIT(id), &added) < 0) {
      return -1;
    }
  }
  w->compiled = 0;
  return 0;
}

/* ---- trusted origins -------------------------------------------------- */
static uint64_t trusted_for(bsc_world *w, const bsc_scope *scopes,
                            uint32_t nscopes, const bsc_block *blk,
                            uint32_t id) {
  if (!nscopes && blk) {
    scopes = blk->scopes;
    nscopes = blk->nscopes;
  }
  uint64_t mask = BIT(id) | BIT(AUTH);
  if (!nscopes) {
    return mask | BIT(0);
  }
  for (uint32_t i = 0; i < nscopes; i++) {
    switch (scopes[i].kind) {
    case BSC_SCOPE_AUTHORITY:
      mask |= BIT(0);
      break;
    case BSC_SCOPE_PREVIOUS:
      if (id != AUTH) {
        mask |= id >= 63u ? ~0ull : (BIT(id + 1u) - 1u);
      }
      break;
    default:
      for (uint32_t j = 0; j < w->nblocks; j++) {
        const bsc_block *o = w->blocks[j];
        if (o && o->external && o->external_key == scopes[i].key) {
          mask |= BIT(j);
        }
      }
    }
  }
  return mask;
}

/* ---- compiling a rule: its variables, each a slot --------------------- */
static int add_var(crule *c, uint32_t id) {
  for (uint32_t i = 0; i < c->nvars; i++) {
    if (c->vars[i] == id) {
      return 0;
    }
  }
  if (c->nvars >= BSC_MAX_VARS) {
    return -1;
  }
  c->vars[c->nvars++] = id;
  return 0;
}

static int pred_vars(crule *c, const bsc_pred *p) {
  for (uint32_t k = 0; k < p->nterms; k++) {
    if (p->terms[k].type == BSC_T_VAR && add_var(c, p->terms[k].v.id) < 0) {
      return -1;
    }
  }
  return 0;
}

static int slot_of(const crule *c, uint32_t id) {
  for (uint32_t i = 0; i < c->nvars; i++) {
    if (c->vars[i] == id) {
      return (int)i;
    }
  }
  return -1;
}

static int compile_rule(bsc_world *w, const bsc_rule *r, uint32_t id,
                        const bsc_block *blk, crule *c) {
  memset(c, 0, sizeof(*c));
  c->r = r;
  c->block = id;
  c->trusted = trusted_for(w, r->scopes, r->nscopes, blk, id);
  for (uint32_t i = 0; i < r->nbody; i++) {
    if (pred_vars(c, &r->body[i]) < 0) {
      return bsc_fail(w->ctx, BSC_E_FORMAT, "DeserializationError",
                      "a rule has more variables than this engine accepts");
    }
  }
  return 0;
}

static int block_rule_safe(const crule *c) {
  const bsc_rule *r = c->r;
  for (uint32_t k = 0; r->has_head && k < r->head.nterms; k++) {
    if (r->head.terms[k].type == BSC_T_VAR &&
        slot_of(c, r->head.terms[k].v.id) < 0) {
      return 0;
    }
  }
  return 1;
}

static int invalid_block_rule(bsc_world *w, uint32_t index,
                              const bsc_rule *r) {
  bsc_buf *b = &w->ctx->logic;
  bsc_buf text;
  bsc_buf_init(&text, w->ctx);
  bsc_print_rule(&text, w->t, r);
  bsc_buf_str(b, "{\"InvalidBlockRule\":[");
  bsc_buf_u64(b, index);
  bsc_buf_byte(b, ',');
  bsc_buf_json_string(b, text.p, text.len);
  bsc_buf_str(b, "]}");
  return bsc_fail(w->ctx, BSC_E_LOGIC, NULL, "");
}

static int compile_all(bsc_world *w) {
  if (w->compiled) {
    return 0;
  }
  uint32_t n = w->auth ? w->auth->nrules : 0u;
  for (uint32_t i = 0; i < w->nblocks; i++) {
    n += w->blocks[i] ? w->blocks[i]->nrules : 0u;
  }
  w->rules = bsc_alloc_array(w->ctx, n ? n : 1u, sizeof(crule));
  if (!w->rules) {
    return -1;
  }
  w->nrules = 0;
  for (uint32_t i = 0; i <= w->nblocks; i++) {
    const bsc_block *b = i < w->nblocks ? w->blocks[i] : w->auth;
    uint32_t id = i < w->nblocks ? i : AUTH;
    if (!b) {
      continue;
    }
    for (uint32_t k = 0; k < b->nrules; k++) {
      crule *c = &w->rules[w->nrules];
      if (compile_rule(w, &b->rules[k], id, b, c) < 0) {
        return -1;
      }
      if (!block_rule_safe(c)) {
        return invalid_block_rule(w, k, &b->rules[k]);
      }
      w->nrules++;
    }
  }
  w->compiled = 1;
  return 0;
}

/* ---- expressions ------------------------------------------------------ */
typedef struct {
  uint32_t id;
  const bsc_term *val;
} envent;

typedef struct {
  bsc_world *w;
  const crule *c;
  const bsc_term **bind;
  envent env[BSC_MAX_DEPTH + 1u];
  uint32_t nenv;
} evalenv;

static int eval_ops(evalenv *e, const bsc_op *ops, uint32_t n,
                    unsigned depth, bsc_term *out);

static int lookup(evalenv *e, uint32_t id, bsc_term *out) {
  for (uint32_t i = e->nenv; i > 0; i--) {
    if (e->env[i - 1u].id == id) {
      *out = *e->env[i - 1u].val;
      return 0;
    }
  }
  int s = slot_of(e->c, id);
  if (s < 0 || !e->bind[s]) {
    return exec_err(e->w, "UnknownVariable");
  }
  *out = *e->bind[s];
  return 0;
}

static int call_closure(evalenv *e, const bsc_term *fn, const bsc_term *arg,
                        unsigned depth, bsc_term *out) {
  if (fn->type != BSC_T_CLOSURE) {
    return exec_err(e->w, "InvalidType");
  }
  if (spend(e->w, 1u) < 0) {
    return -1;
  }
  const bsc_closure *c = fn->v.closure;
  if (c->nparams != (arg ? 1u : 0u)) {
    return exec_err(e->w, "InvalidType");
  }
  if (depth > BSC_MAX_DEPTH || e->nenv >= BSC_MAX_DEPTH) {
    return exec_err(e->w, "InvalidStack");
  }
  if (arg) {
    uint32_t id = c->params[0];
    for (uint32_t i = 0; i < e->nenv; i++) {
      if (e->env[i].id == id) {
        return exec_err(e->w, "ShadowedVariable");
      }
    }
    if (slot_of(e->c, id) >= 0) {
      return exec_err(e->w, "ShadowedVariable");
    }
    e->env[e->nenv].id = id;
    e->env[e->nenv].val = arg;
    e->nenv++;
  }
  int rc = eval_ops(e, c->ops, c->nops, depth + 1u, out);
  if (arg) {
    e->nenv--;
  }
  return rc;
}

static int str_of(evalenv *e, const bsc_term *t, const bsc_str **s) {
  *s = bsc_intern_get(e->w->t->in, t->v.id);
  return *s ? 0 : exec_err(e->w, "UnknownSymbol");
}

static int make_bool(bsc_term *out, int v) {
  memset(out, 0, sizeof(*out));
  out->type = BSC_T_BOOL;
  out->v.b = v ? 1 : 0;
  return 0;
}

/* 1 the list holds x, 0 it does not, -1 the budget ran out. */
static int list_has(evalenv *e, const bsc_term *list, const bsc_term *x) {
  for (uint32_t i = 0; i < list->v.list.n; i++) {
    if (spend(e->w, 1u) < 0) {
      return -1;
    }
    if (bsc_term_equal(&list->v.list.items[i], x)) {
      return 1;
    }
  }
  return 0;
}

static int set_op(evalenv *e, const bsc_term *a, const bsc_term *b,
                  int unite, bsc_term *out) {
  uint32_t cap = a->v.list.n + (unite ? b->v.list.n : 0u);
  bsc_term *items = bsc_alloc_array(e->w->ctx, cap ? cap : 1u,
                                    sizeof(bsc_term));
  if (!items) {
    return -1;
  }
  uint32_t n = 0;
  for (uint32_t i = 0; i < a->v.list.n; i++) {
    int has = 1;
    if (!unite && (has = list_has(e, b, &a->v.list.items[i])) < 0) {
      return -1;
    }
    if (unite && spend(e->w, 1u) < 0) {
      return -1;
    }
    if (has) {
      items[n++] = a->v.list.items[i];
    }
  }
  for (uint32_t i = 0; unite && i < b->v.list.n; i++) {
    if (spend(e->w, 1u) < 0) {
      return -1;
    }
    items[n++] = b->v.list.items[i];
  }
  memset(out, 0, sizeof(*out));
  out->type = BSC_T_SET;
  out->v.list.items = items;
  out->v.list.n = n;
  bsc_set_normalise(e->w->t->in, out);
  return 0;
}

static int interned(evalenv *e, const char *s, bsc_term *out) {
  memset(out, 0, sizeof(*out));
  out->type = BSC_T_STR;
  return bsc_intern(e->w->t->in, (const uint8_t *)s, strlen(s), &out->v.id);
}

static int unary(evalenv *e, uint8_t code, bsc_term *a) {
  static const char *const NAMES[] = {
    [BSC_T_INT] = "integer", [BSC_T_STR] = "string", [BSC_T_DATE] = "date",
    [BSC_T_BYTES] = "bytes", [BSC_T_BOOL] = "bool", [BSC_T_SET] = "set",
    [BSC_T_NULL] = "null", [BSC_T_ARRAY] = "array", [BSC_T_MAP] = "map"
  };
  const bsc_str *s;
  switch (code) {
  case BSC_U_NEGATE:
    if (a->type != BSC_T_BOOL) {
      return exec_err(e->w, "InvalidType");
    }
    a->v.b = !a->v.b;
    return 0;
  case BSC_U_PARENS:
    return 0;
  case BSC_U_LENGTH: {
    int64_t len;
    if (a->type == BSC_T_STR) {
      if (str_of(e, a, &s) < 0) {
        return -1;
      }
      len = s->len;
    } else if (a->type == BSC_T_BYTES) {
      len = a->v.bytes.len;
    } else if (a->type == BSC_T_SET || a->type == BSC_T_ARRAY) {
      len = a->v.list.n;
    } else if (a->type == BSC_T_MAP) {
      len = a->v.map.n;
    } else {
      return exec_err(e->w, "InvalidType");
    }
    memset(a, 0, sizeof(*a));
    a->type = BSC_T_INT;
    a->v.i = len;
    return 0;
  }
  case BSC_U_TYPEOF:
    if (a->type < BSC_T_INT || a->type > BSC_T_MAP) {
      return exec_err(e->w, "InvalidType");
    }
    return interned(e, NAMES[a->type], a);
  default:
    /* No host function is ever registered: an external call cannot be
     * answered, so it is an error, never a guess. */
    return exec_err(e->w, "UndefinedExtern");
  }
}

static int cmp_order(evalenv *e, const bsc_term *a, const bsc_term *b,
                     int *c) {
  if (a->type == BSC_T_INT && b->type == BSC_T_INT) {
    *c = a->v.i < b->v.i ? -1 : a->v.i > b->v.i;
    return 0;
  }
  if (a->type == BSC_T_DATE && b->type == BSC_T_DATE) {
    *c = a->v.date < b->v.date ? -1 : a->v.date > b->v.date;
    return 0;
  }
  return exec_err(e->w, "InvalidType");
}

static int ints(evalenv *e, const bsc_term *a, const bsc_term *b) {
  return a->type == BSC_T_INT && b->type == BSC_T_INT ? 0 :
         exec_err(e->w, "InvalidType");
}

static int set_int(bsc_term *out, int64_t v) {
  memset(out, 0, sizeof(*out));
  out->type = BSC_T_INT;
  out->v.i = v;
  return 0;
}

static int prefix_of(const bsc_term *a, const bsc_term *b, int suffix) {
  if (b->v.list.n > a->v.list.n) {
    return 0;
  }
  uint32_t off = suffix ? a->v.list.n - b->v.list.n : 0u;
  for (uint32_t i = 0; i < b->v.list.n; i++) {
    if (!bsc_term_equal(&a->v.list.items[off + i], &b->v.list.items[i])) {
      return 0;
    }
  }
  return 1;
}

/* A map's entry as the two-element array `any`/`all` hand a closure. */
static int entry_array(evalenv *e, const bsc_mapent *m, bsc_term *out) {
  bsc_term *items = bsc_alloc_array(e->w->ctx, 2u, sizeof(bsc_term));
  if (!items) {
    return -1;
  }
  items[0] = m->key;
  items[1] = m->val;
  memset(out, 0, sizeof(*out));
  out->type = BSC_T_ARRAY;
  out->v.list.items = items;
  out->v.list.n = 2u;
  return 0;
}

static int quantify(evalenv *e, const bsc_term *coll, const bsc_term *fn,
                    int all, unsigned depth, bsc_term *out) {
  uint32_t n;
  if (coll->type == BSC_T_SET || coll->type == BSC_T_ARRAY) {
    n = coll->v.list.n;
  } else if (coll->type == BSC_T_MAP) {
    n = coll->v.map.n;
  } else {
    return exec_err(e->w, "InvalidType");
  }
  for (uint32_t i = 0; i < n; i++) {
    bsc_term arg, r;
    if (spend(e->w, 1u) < 0) {
      return -1;
    }
    if (coll->type == BSC_T_MAP) {
      if (entry_array(e, &coll->v.map.ents[i], &arg) < 0) {
        return -1;
      }
    } else {
      arg = coll->v.list.items[i];
    }
    if (call_closure(e, fn, &arg, depth, &r) < 0) {
      return -1;
    }
    if (r.type != BSC_T_BOOL) {
      return exec_err(e->w, "InvalidType");
    }
    if (all ? !r.v.b : r.v.b) {
      return make_bool(out, !all);
    }
  }
  return make_bool(out, all);
}

static int binary(evalenv *e, uint8_t code, const bsc_term *a,
                  const bsc_term *b, unsigned depth, bsc_term *out) {
  const bsc_str *x, *y;
  int c = 0;
  int64_t r;
  switch (code) {
  case BSC_B_LT:
  case BSC_B_GT:
  case BSC_B_LE:
  case BSC_B_GE:
    if (cmp_order(e, a, b, &c) < 0) {
      return -1;
    }
    return make_bool(out, code == BSC_B_LT ? c < 0 : code == BSC_B_GT ?
                     c > 0 : code == BSC_B_LE ? c <= 0 : c >= 0);
  case BSC_B_EQ:
  case BSC_B_NE:
    if (a->type != b->type) {
      return exec_err(e->w, "InvalidType");
    }
    return make_bool(out, bsc_term_equal(a, b) == (code == BSC_B_EQ));
  case BSC_B_HEQ:
    return make_bool(out, bsc_term_equal(a, b));
  case BSC_B_HNE:
    return make_bool(out, !bsc_term_equal(a, b));
  case BSC_B_CONTAINS:
    if (a->type == BSC_T_SET) {
      if (b->type == BSC_T_SET) {
        for (uint32_t i = 0; i < b->v.list.n; i++) {
          int has = list_has(e, a, &b->v.list.items[i]);
          if (has <= 0) {
            return has < 0 ? -1 : make_bool(out, 0);
          }
        }
        return make_bool(out, 1);
      }
      int has = list_has(e, a, b);
      return has < 0 ? -1 : make_bool(out, has);
    }
    if (a->type == BSC_T_ARRAY) {
      int has = list_has(e, a, b);
      return has < 0 ? -1 : make_bool(out, has);
    }
    if (a->type == BSC_T_MAP) {
      if (b->type != BSC_T_INT && b->type != BSC_T_STR) {
        return make_bool(out, 0);
      }
      for (uint32_t i = 0; i < a->v.map.n; i++) {
        if (bsc_term_equal(&a->v.map.ents[i].key, b)) {
          return make_bool(out, 1);
        }
      }
      return make_bool(out, 0);
    }
    if (a->type == BSC_T_STR && b->type == BSC_T_STR) {
      if (str_of(e, a, &x) < 0 || str_of(e, b, &y) < 0) {
        return -1;
      }
      return make_bool(out, y->len == 0 ||
                       memmem(x->p, x->len, y->p, y->len) != NULL);
    }
    return exec_err(e->w, "InvalidType");
  case BSC_B_PREFIX:
  case BSC_B_SUFFIX:
    if (a->type == BSC_T_STR && b->type == BSC_T_STR) {
      if (str_of(e, a, &x) < 0 || str_of(e, b, &y) < 0) {
        return -1;
      }
      if (y->len > x->len) {
        return make_bool(out, 0);
      }
      return make_bool(out, y->len == 0 ||
                       !memcmp(code == BSC_B_PREFIX ? x->p :
                               x->p + x->len - y->len, y->p, y->len));
    }
    if (a->type == BSC_T_ARRAY && b->type == BSC_T_ARRAY) {
      return make_bool(out, prefix_of(a, b, code == BSC_B_SUFFIX));
    }
    return exec_err(e->w, "InvalidType");
  case BSC_B_REGEX: {
    if (a->type != BSC_T_STR || b->type != BSC_T_STR) {
      return exec_err(e->w, "InvalidType");
    }
    if (str_of(e, a, &x) < 0 || str_of(e, b, &y) < 0) {
      return -1;
    }
    int m = bsc_regex_match(e->w->ctx, y->p, y->len, x->p, x->len);
    return m < 0 ? -1 : make_bool(out, m);
  }
  case BSC_B_ADD:
    if (a->type == BSC_T_STR && b->type == BSC_T_STR) {
      if (str_of(e, a, &x) < 0 || str_of(e, b, &y) < 0) {
        return -1;
      }
      if ((size_t)x->len + y->len > BSC_MAX_STRING) {
        return exec_err(e->w, "Overflow");
      }
      uint8_t *cat = bsc_alloc(e->w->ctx, (size_t)x->len + y->len + 1u);
      if (!cat) {
        return -1;
      }
      memcpy(cat, x->p, x->len);
      memcpy(cat + x->len, y->p, y->len);
      memset(out, 0, sizeof(*out));
      out->type = BSC_T_STR;
      return bsc_intern(e->w->t->in, cat, (size_t)x->len + y->len,
                        &out->v.id);
    }
    if (ints(e, a, b) < 0) {
      return -1;
    }
    if (__builtin_add_overflow(a->v.i, b->v.i, &r)) {
      return exec_err(e->w, "Overflow");
    }
    return set_int(out, r);
  case BSC_B_SUB:
    if (ints(e, a, b) < 0) {
      return -1;
    }
    if (__builtin_sub_overflow(a->v.i, b->v.i, &r)) {
      return exec_err(e->w, "Overflow");
    }
    return set_int(out, r);
  case BSC_B_MUL:
    if (ints(e, a, b) < 0) {
      return -1;
    }
    if (__builtin_mul_overflow(a->v.i, b->v.i, &r)) {
      return exec_err(e->w, "Overflow");
    }
    return set_int(out, r);
  case BSC_B_DIV:
    if (ints(e, a, b) < 0) {
      return -1;
    }
    if (b->v.i == 0) {
      return exec_err(e->w, "DivideByZero");
    }
    if (a->v.i == INT64_MIN && b->v.i == -1) {
      return exec_err(e->w, "Overflow");
    }
    return set_int(out, a->v.i / b->v.i);
  case BSC_B_AND:
  case BSC_B_OR:
    if (a->type != BSC_T_BOOL || b->type != BSC_T_BOOL) {
      return exec_err(e->w, "InvalidType");
    }
    return make_bool(out, code == BSC_B_AND ? (a->v.b && b->v.b) :
                     (a->v.b || b->v.b));
  case BSC_B_INTERSECTION:
  case BSC_B_UNION:
    if (a->type != BSC_T_SET || b->type != BSC_T_SET) {
      return exec_err(e->w, "InvalidType");
    }
    return set_op(e, a, b, code == BSC_B_UNION, out);
  case BSC_B_BITAND:
  case BSC_B_BITOR:
  case BSC_B_BITXOR:
    if (ints(e, a, b) < 0) {
      return -1;
    }
    return set_int(out, code == BSC_B_BITAND ? (a->v.i & b->v.i) :
                   code == BSC_B_BITOR ? (a->v.i | b->v.i) :
                   (a->v.i ^ b->v.i));
  case BSC_B_LAZYAND:
  case BSC_B_LAZYOR: {
    if (a->type != BSC_T_BOOL) {
      return exec_err(e->w, "InvalidType");
    }
    if (code == BSC_B_LAZYAND ? !a->v.b : a->v.b) {
      return make_bool(out, a->v.b);
    }
    bsc_term rr;
    if (call_closure(e, b, NULL, depth, &rr) < 0) {
      return -1;
    }
    if (rr.type != BSC_T_BOOL) {
      return exec_err(e->w, "InvalidType");
    }
    return make_bool(out, rr.v.b);
  }
  case BSC_B_ALL:
  case BSC_B_ANY:
    return quantify(e, a, b, code == BSC_B_ALL, depth, out);
  case BSC_B_GET:
    memset(out, 0, sizeof(*out));
    out->type = BSC_T_NULL;
    if (a->type == BSC_T_ARRAY) {
      if (b->type != BSC_T_INT) {
        return exec_err(e->w, "InvalidType");
      }
      if (b->v.i >= 0 && (uint64_t)b->v.i < a->v.list.n) {
        *out = a->v.list.items[b->v.i];
      }
      return 0;
    }
    if (a->type == BSC_T_MAP) {
      for (uint32_t i = 0; i < a->v.map.n; i++) {
        if (bsc_term_equal(&a->v.map.ents[i].key, b)) {
          *out = a->v.map.ents[i].val;
          break;
        }
      }
      return 0;
    }
    return exec_err(e->w, "InvalidType");
  case BSC_B_TRYOR: {
    /* The left side runs; an EXECUTION error there is caught and the
     * right side answers. A run limit is never caught. */
    bsc_ctx *ctx = e->w->ctx;
    if (ctx->cat != BSC_OK) {
      return -1;
    }
    if (call_closure(e, a, NULL, depth, out) == 0) {
      return 0;
    }
    if (ctx->cat != BSC_E_EXECUTION) {
      return -1;
    }
    ctx->cat = BSC_OK;
    ctx->detail[0] = '\0';
    *out = *b;
    return 0;
  }
  default:
    return exec_err(e->w, "UndefinedExtern");
  }
}

static int eval_ops(evalenv *e, const bsc_op *ops, uint32_t n,
                    unsigned depth, bsc_term *out) {
  bsc_world *w = e->w;
  uint32_t base = w->sp;
  int rc = 0;
  for (uint32_t i = 0; i < n && rc == 0; i++) {
    const bsc_op *op = &ops[i];
    if (spend(w, 1u) < 0) {
      rc = -1;
      break;
    }
    if (w->sp >= STACK_CAP) {
      rc = exec_err(w, "InvalidStack");
      break;
    }
    switch (op->kind) {
    case BSC_OP_VALUE:
      if (op->value.type == BSC_T_VAR) {
        rc = lookup(e, op->value.v.id, &w->stack[w->sp]);
      } else {
        w->stack[w->sp] = op->value;
      }
      if (rc == 0) {
        w->sp++;
      }
      break;
    case BSC_OP_CLOSURE:
      memset(&w->stack[w->sp], 0, sizeof(bsc_term));
      w->stack[w->sp].type = BSC_T_CLOSURE;
      w->stack[w->sp].v.closure = op->closure;
      w->sp++;
      break;
    case BSC_OP_UNARY:
      if (w->sp <= base) {
        rc = exec_err(w, "InvalidStack");
        break;
      }
      rc = unary(e, op->code, &w->stack[w->sp - 1u]);
      break;
    default: {
      if (w->sp < base + 2u) {
        rc = exec_err(w, "InvalidStack");
        break;
      }
      bsc_term a = w->stack[w->sp - 2u];
      bsc_term b = w->stack[w->sp - 1u];
      w->sp -= 2u;
      bsc_term r;
      rc = binary(e, op->code, &a, &b, depth, &r);
      if (rc == 0) {
        w->stack[w->sp++] = r;
      }
    }
    }
  }
  if (rc == 0 && w->sp != base + 1u) {
    rc = exec_err(w, "InvalidStack");
  }
  if (rc == 0) {
    *out = w->stack[base];
    if (out->type == BSC_T_CLOSURE && depth == 0) {
      rc = exec_err(w, "InvalidType");
    }
  }
  w->sp = base;
  return rc;
}

/* 1 every expression is true, 0 one is not, -1 an error. */
static int exprs_true(bsc_world *w, const crule *c, const bsc_term **bind) {
  evalenv e;
  e.w = w;
  e.c = c;
  e.bind = bind;
  e.nenv = 0;
  for (uint32_t i = 0; i < c->r->nexprs; i++) {
    bsc_term out;
    if (eval_ops(&e, c->r->exprs[i].ops, c->r->exprs[i].nops, 0, &out) < 0) {
      return -1;
    }
    if (out.type != BSC_T_BOOL || !out.v.b) {
      return 0;
    }
  }
  return 1;
}

/* ---- matching a rule body --------------------------------------------- */
typedef struct matcher matcher;
struct matcher {
  bsc_world *w;
  const crule *c;
  const bsc_term *bind[BSC_MAX_VARS];
  uint64_t origin;
  /* What a complete match does: 1 stop, 0 go on, -1 error. */
  int (*on_match)(matcher *m);
  void *arg;
  uint32_t count;
};

static int match_from(matcher *m, uint32_t i) {
  const bsc_rule *r = m->c->r;
  if (i == r->nbody) {
    return m->on_match(m);
  }
  const bsc_pred *pat = &r->body[i];
  bsc_world *w = m->w;
  if (pat->name >= w->nbyname) {
    return 0;
  }
  const idxlist *l = &w->byname[pat->name];
  uint32_t n = l->n;
  for (uint32_t k = 0; k < n; k++) {
    if (bsc_check_deadline(w->ctx) < 0) {
      return -1;
    }
    const wfact *f = &w->facts[l->items[k]];
    if (f->p.nterms != pat->nterms || (f->origin & ~m->c->trusted)) {
      continue;
    }
    uint32_t newly[BSC_MAX_TERMS];
    uint32_t nnew = 0;
    int ok = 1;
    for (uint32_t t = 0; t < pat->nterms && ok; t++) {
      const bsc_term *pt = &pat->terms[t];
      if (pt->type == BSC_T_VAR) {
        int s = slot_of(m->c, pt->v.id);
        if (s < 0) {
          ok = 0;
        } else if (m->bind[s]) {
          ok = bsc_term_equal(m->bind[s], &f->p.terms[t]);
        } else {
          m->bind[s] = &f->p.terms[t];
          newly[nnew++] = (uint32_t)s;
        }
      } else {
        ok = bsc_term_equal(pt, &f->p.terms[t]);
      }
    }
    int rc = 0;
    if (ok) {
      uint64_t saved = m->origin;
      m->origin |= f->origin;
      rc = match_from(m, i + 1u);
      m->origin = saved;
    }
    for (uint32_t q = 0; q < nnew; q++) {
      m->bind[newly[q]] = NULL;
    }
    if (rc != 0) {
      return rc;
    }
  }
  return 0;
}

static int run_match(bsc_world *w, const crule *c,
                     int (*on_match)(matcher *), void *arg,
                     uint32_t *count) {
  matcher m;
  memset(&m, 0, sizeof(m));
  m.w = w;
  m.c = c;
  m.on_match = on_match;
  m.arg = arg;
  int rc = match_from(&m, 0);
  if (count) {
    *count = m.count;
  }
  return rc < 0 ? -1 : rc;
}

/* ---- the fixpoint ----------------------------------------------------- */
typedef struct {
  bsc_pred *preds;
  uint64_t *origins;
  uint32_t n, cap;
} pending;

static int instantiate(bsc_world *w, const bsc_pred *head,
                       const crule *c, const bsc_term **bind,
                       bsc_pred *out) {
  out->name = head->name;
  out->nterms = head->nterms;
  out->terms = bsc_alloc_array(w->ctx, head->nterms ? head->nterms : 1u,
                               sizeof(bsc_term));
  if (!out->terms) {
    return -1;
  }
  for (uint32_t k = 0; k < head->nterms; k++) {
    const bsc_term *t = &head->terms[k];
    if (t->type == BSC_T_VAR) {
      int s = slot_of(c, t->v.id);
      if (s < 0 || !bind[s]) {
        return exec_err(w, "UnknownVariable");
      }
      out->terms[k] = *bind[s];
    } else {
      out->terms[k] = *t;
    }
  }
  return 0;
}

static int on_rule_match(matcher *m) {
  int t = exprs_true(m->w, m->c, m->bind);
  if (t <= 0) {
    return t;
  }
  pending *p = m->arg;
  if (p->n == p->cap) {
    uint32_t cap = p->cap ? p->cap * 2u : 64u;
    bsc_pred *np = bsc_alloc_array(m->w->ctx, cap, sizeof(bsc_pred));
    uint64_t *no = bsc_alloc_array(m->w->ctx, cap, sizeof(uint64_t));
    if (!np || !no) {
      return -1;
    }
    if (p->n) {
      memcpy(np, p->preds, p->n * sizeof(bsc_pred));
      memcpy(no, p->origins, p->n * sizeof(uint64_t));
    }
    p->preds = np;
    p->origins = no;
    p->cap = cap;
  }
  if (m->w->lim.max_facts && p->n > m->w->lim.max_facts) {
    return bsc_fail(m->w->ctx, BSC_E_RUNLIMIT, NULL, "TooManyFacts");
  }
  if (instantiate(m->w, &m->c->r->head, m->c, m->bind, &p->preds[p->n]) < 0) {
    return -1;
  }
  p->origins[p->n] = m->origin | BIT(m->c->block);
  p->n++;
  return 0;
}

int bsc_world_run(bsc_world *w) {
  if (compile_all(w) < 0) {
    return -1;
  }
  for (;;) {
    if (w->iterations >= w->lim.max_iterations) {
      return bsc_fail(w->ctx, BSC_E_RUNLIMIT, NULL, "TooManyIterations");
    }
    w->iterations++;
    pending p;
    memset(&p, 0, sizeof(p));
    for (uint32_t i = 0; i < w->nrules; i++) {
      if (run_match(w, &w->rules[i], on_rule_match, &p, NULL) < 0) {
        return -1;
      }
    }
    uint32_t added = 0;
    for (uint32_t i = 0; i < p.n; i++) {
      int a;
      if (add_fact(w, &p.preds[i], p.origins[i], &a) < 0) {
        return -1;
      }
      added += (uint32_t)a;
    }
    if (!added) {
      return bsc_deadline_passed(w->ctx);
    }
    /* max_facts bounds what the RULES make: the facts the blocks and the
     * authorizer state are bounded by the token's size and the engine's
     * caps, and the reference implementation counts them the same way. */
    if (w->lim.max_facts && w->nfacts > w->lim.max_facts) {
      return bsc_fail(w->ctx, BSC_E_RUNLIMIT, NULL, "TooManyFacts");
    }
    if (bsc_check_deadline(w->ctx) < 0) {
      return -1;
    }
  }
}

/* ---- queries, checks, policies ---------------------------------------- */
typedef struct {
  bsc_rows *rows;
  uint32_t cap;
} rowsink;

static int on_query_match(matcher *m) {
  int t = exprs_true(m->w, m->c, m->bind);
  if (t <= 0) {
    return t;
  }
  rowsink *sink = m->arg;
  bsc_pred head;
  if (instantiate(m->w, &m->c->r->head, m->c, m->bind, &head) < 0) {
    return -1;
  }
  bsc_rows *rows = sink->rows;
  for (uint32_t i = 0; i < rows->n; i++) {
    int same = rows->rows[i].n == head.nterms;
    for (uint32_t k = 0; same && k < head.nterms; k++) {
      same = bsc_term_equal(&rows->rows[i].terms[k], &head.terms[k]);
    }
    if (same) {
      return 0;
    }
  }
  if (rows->n >= 10000u) {
    return bsc_fail(m->w->ctx, BSC_E_RUNLIMIT, NULL, "TooManyFacts");
  }
  if (rows->n == sink->cap) {
    uint32_t cap = sink->cap ? sink->cap * 2u : 16u;
    bsc_row *nr = bsc_alloc_array(m->w->ctx, cap, sizeof(bsc_row));
    if (!nr) {
      return -1;
    }
    if (rows->n) {
      memcpy(nr, rows->rows, rows->n * sizeof(bsc_row));
    }
    rows->rows = nr;
    sink->cap = cap;
  }
  rows->rows[rows->n].terms = head.terms;
  rows->rows[rows->n].n = head.nterms;
  rows->n++;
  return 0;
}

int bsc_world_query(bsc_world *w, const bsc_rule *query, bsc_rows *out) {
  memset(out, 0, sizeof(*out));
  if (compile_all(w) < 0) {
    return -1;
  }
  crule c;
  if (compile_rule(w, query, AUTH, NULL, &c) < 0) {
    return -1;
  }
  if (!block_rule_safe(&c)) {
    return bsc_fail(w->ctx, BSC_E_LANGUAGE, "",
                    "the query's head holds a variable its body does not "
                    "bind");
  }
  rowsink sink = { out, 0 };
  if (run_match(w, &c, on_query_match, &sink, NULL) < 0) {
    return -1;
  }
  return bsc_deadline_passed(w->ctx);
}

static int on_any(matcher *m) {
  int t = exprs_true(m->w, m->c, m->bind);
  return t < 0 ? -1 : t;   /* stop at the first true */
}

static int on_all(matcher *m) {
  m->count++;
  int t = exprs_true(m->w, m->c, m->bind);
  if (t < 0) {
    return -1;
  }
  if (!t) {
    *(int *)m->arg = 1;   /* a match that fails: the check fails */
    return 1;
  }
  return 0;
}

/* 1 the query matches, 0 it does not, -1 an error. */
static int query_holds(bsc_world *w, const bsc_rule *q, const bsc_block *blk,
                       uint32_t id, int all) {
  crule c;
  if (compile_rule(w, q, id, blk, &c) < 0) {
    return -1;
  }
  if (!all) {
    return run_match(w, &c, on_any, NULL, NULL);
  }
  int failed = 0;
  uint32_t count = 0;
  if (run_match(w, &c, on_all, &failed, &count) < 0) {
    return -1;
  }
  return !failed && count > 0;
}

/* 1 the check passes, 0 it fails, -1 an error. */
static int check_passes(bsc_world *w, const bsc_check *chk,
                        const bsc_block *blk, uint32_t id) {
  for (uint32_t i = 0; i < chk->nqueries; i++) {
    int h = query_holds(w, &chk->queries[i], blk, id,
                        chk->kind == BSC_CHECK_ALL);
    if (h < 0) {
      return -1;
    }
    if (h) {
      /* One query matching passes a check, and fails a `reject if`. */
      return chk->kind == BSC_CHECK_REJECT ? 0 : 1;
    }
  }
  return chk->kind == BSC_CHECK_REJECT ? 1 : 0;
}

static void failed_check(bsc_world *w, bsc_buf *list, uint32_t *n,
                         uint32_t id, uint32_t check_id,
                         const bsc_check *chk) {
  bsc_buf text;
  bsc_buf_init(&text, w->ctx);
  bsc_print_check(&text, w->t, chk);
  bsc_buf_str(list, *n ? ",{" : "{");
  if (id == AUTH) {
    bsc_buf_str(list, "\"Authorizer\":{\"check_id\":");
  } else {
    bsc_buf_str(list, "\"Block\":{\"block_id\":");
    bsc_buf_u64(list, id);
    bsc_buf_str(list, ",\"check_id\":");
  }
  bsc_buf_u64(list, check_id);
  bsc_buf_str(list, ",\"rule\":");
  bsc_buf_json_string(list, text.p, text.len);
  bsc_buf_str(list, "}}");
  (*n)++;
}

int bsc_world_authorize(bsc_world *w, uint32_t *policy) {
  if (compile_all(w) < 0) {
    return -1;
  }
  bsc_buf list;
  bsc_buf_init(&list, w->ctx);
  uint32_t failures = 0;
  for (uint32_t i = 0; w->auth && i < w->auth->nchecks; i++) {
    int ok = check_passes(w, &w->auth->checks[i], w->auth, AUTH);
    if (ok < 0) {
      return -1;
    }
    if (!ok) {
      failed_check(w, &list, &failures, AUTH, i, &w->auth->checks[i]);
    }
  }
  for (uint32_t b = 0; b < w->nblocks; b++) {
    const bsc_block *blk = w->blocks[b];
    for (uint32_t i = 0; blk && i < blk->nchecks; i++) {
      int ok = check_passes(w, &blk->checks[i], blk, b);
      if (ok < 0) {
        return -1;
      }
      if (!ok) {
        failed_check(w, &list, &failures, b, i, &blk->checks[i]);
      }
    }
  }
  int matched = -1;
  uint32_t kind = BSC_POLICY_ALLOW;
  for (uint32_t k = 0; w->auth && k < w->auth->npolicies && matched < 0;
       k++) {
    const bsc_policy *pol = &w->auth->policies[k];
    for (uint32_t q = 0; q < pol->nqueries; q++) {
      int h = query_holds(w, &pol->queries[q], w->auth, AUTH, 0);
      if (h < 0) {
        return -1;
      }
      if (h) {
        matched = (int)k;
        kind = pol->kind;
        break;
      }
    }
  }
  /* Neither an authorization nor a refusal is answered after the
   * deadline: either would be a result the budget did not pay for. */
  if (bsc_deadline_passed(w->ctx) < 0) {
    return -1;
  }
  if (!failures && matched >= 0 && kind == BSC_POLICY_ALLOW) {
    *policy = (uint32_t)matched;
    return 0;
  }
  bsc_buf *b = &w->ctx->logic;
  b->len = 0;
  if (matched >= 0) {
    bsc_buf_str(b, "{\"Unauthorized\":{\"policy\":{");
    bsc_buf_str(b, kind == BSC_POLICY_ALLOW ? "\"Allow\":" : "\"Deny\":");
    bsc_buf_u64(b, (uint64_t)matched);
    bsc_buf_str(b, "},\"checks\":[");
  } else {
    bsc_buf_str(b, "{\"NoMatchingPolicy\":{\"checks\":[");
  }
  bsc_buf_put(b, list.p, list.len);
  bsc_buf_str(b, "]}}");
  return bsc_fail(w->ctx, BSC_E_LOGIC, NULL, "");
}
