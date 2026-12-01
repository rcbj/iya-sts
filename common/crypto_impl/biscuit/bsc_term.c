// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_term.c
 *
 * Datalog terms: a total order (so a set and a map have one canonical
 * form), deep equality and a hash. Strings are interned once per call, so
 * two strings are equal exactly when their ids are; the ORDER of strings is
 * by their bytes, which is why the comparison takes the interner.
 *
 * Every function here recurses into collections. A term's depth is bounded
 * where it is made (BSC_MAX_DEPTH in the decoder and the parser, and the
 * expression evaluator's own collections are one level deep over terms
 * that already were), so the recursion is bounded too.
 */
#include "bsc.h"

#include <stdlib.h>
#include <string.h>

static int cmp_u64(uint64_t a, uint64_t b) {
  return a < b ? -1 : (a > b ? 1 : 0);
}

static int cmp_bytes(const uint8_t *a, uint32_t al, const uint8_t *b,
                     uint32_t bl) {
  uint32_t n = al < bl ? al : bl;
  int c = n ? memcmp(a, b, n) : 0;
  if (c) {
    return c < 0 ? -1 : 1;
  }
  return cmp_u64(al, bl);
}

int bsc_term_cmp(const bsc_interner *in, const bsc_term *a,
                 const bsc_term *b) {
  if (a->type != b->type) {
    return a->type < b->type ? -1 : 1;
  }
  switch (a->type) {
  case BSC_T_INT:
    return a->v.i < b->v.i ? -1 : (a->v.i > b->v.i ? 1 : 0);
  case BSC_T_DATE:
    return cmp_u64(a->v.date, b->v.date);
  case BSC_T_BOOL:
    return cmp_u64((uint64_t)!!a->v.b, (uint64_t)!!b->v.b);
  case BSC_T_NULL:
    return 0;
  case BSC_T_VAR:
    return cmp_u64(a->v.id, b->v.id);
  case BSC_T_STR: {
    if (a->v.id == b->v.id) {
      return 0;
    }
    const bsc_str *x = bsc_intern_get(in, a->v.id);
    const bsc_str *y = bsc_intern_get(in, b->v.id);
    if (!x || !y) {
      return cmp_u64(a->v.id, b->v.id);
    }
    return cmp_bytes(x->p, x->len, y->p, y->len);
  }
  case BSC_T_BYTES:
    return cmp_bytes(a->v.bytes.p, a->v.bytes.len, b->v.bytes.p,
                     b->v.bytes.len);
  case BSC_T_SET:
  case BSC_T_ARRAY: {
    uint32_t n = a->v.list.n < b->v.list.n ? a->v.list.n : b->v.list.n;
    for (uint32_t i = 0; i < n; i++) {
      int c = bsc_term_cmp(in, &a->v.list.items[i], &b->v.list.items[i]);
      if (c) {
        return c;
      }
    }
    return cmp_u64(a->v.list.n, b->v.list.n);
  }
  case BSC_T_MAP: {
    uint32_t n = a->v.map.n < b->v.map.n ? a->v.map.n : b->v.map.n;
    for (uint32_t i = 0; i < n; i++) {
      int c = bsc_term_cmp(in, &a->v.map.ents[i].key, &b->v.map.ents[i].key);
      if (!c) {
        c = bsc_term_cmp(in, &a->v.map.ents[i].val, &b->v.map.ents[i].val);
      }
      if (c) {
        return c;
      }
    }
    return cmp_u64(a->v.map.n, b->v.map.n);
  }
  default:
    return 0;
  }
}

int bsc_term_equal(const bsc_term *a, const bsc_term *b) {
  if (a->type != b->type) {
    return 0;
  }
  switch (a->type) {
  case BSC_T_INT:
    return a->v.i == b->v.i;
  case BSC_T_DATE:
    return a->v.date == b->v.date;
  case BSC_T_BOOL:
    return !!a->v.b == !!b->v.b;
  case BSC_T_NULL:
    return 1;
  case BSC_T_VAR:
  case BSC_T_STR:
    return a->v.id == b->v.id;
  case BSC_T_BYTES:
    return a->v.bytes.len == b->v.bytes.len &&
           (a->v.bytes.len == 0 ||
            !memcmp(a->v.bytes.p, b->v.bytes.p, a->v.bytes.len));
  case BSC_T_SET:
  case BSC_T_ARRAY:
    if (a->v.list.n != b->v.list.n) {
      return 0;
    }
    for (uint32_t i = 0; i < a->v.list.n; i++) {
      if (!bsc_term_equal(&a->v.list.items[i], &b->v.list.items[i])) {
        return 0;
      }
    }
    return 1;
  case BSC_T_MAP:
    if (a->v.map.n != b->v.map.n) {
      return 0;
    }
    for (uint32_t i = 0; i < a->v.map.n; i++) {
      if (!bsc_term_equal(&a->v.map.ents[i].key, &b->v.map.ents[i].key) ||
          !bsc_term_equal(&a->v.map.ents[i].val, &b->v.map.ents[i].val)) {
        return 0;
      }
    }
    return 1;
  default:
    return 0;
  }
}

static uint32_t mix(uint32_t h, uint64_t v) {
  for (unsigned i = 0; i < 8u; i++) {
    h ^= (uint32_t)(v & 0xffu);
    h *= 16777619u;
    v >>= 8;
  }
  return h;
}

uint32_t bsc_term_hash(const bsc_term *t) {
  uint32_t h = mix(2166136261u, t->type);
  switch (t->type) {
  case BSC_T_INT:
    return mix(h, (uint64_t)t->v.i);
  case BSC_T_DATE:
    return mix(h, t->v.date);
  case BSC_T_BOOL:
    return mix(h, (uint64_t)!!t->v.b);
  case BSC_T_VAR:
  case BSC_T_STR:
    return mix(h, t->v.id);
  case BSC_T_BYTES:
    for (uint32_t i = 0; i < t->v.bytes.len; i++) {
      h ^= t->v.bytes.p[i];
      h *= 16777619u;
    }
    return h;
  case BSC_T_SET:
  case BSC_T_ARRAY:
    for (uint32_t i = 0; i < t->v.list.n; i++) {
      h = mix(h, bsc_term_hash(&t->v.list.items[i]));
    }
    return h;
  case BSC_T_MAP:
    for (uint32_t i = 0; i < t->v.map.n; i++) {
      h = mix(h, bsc_term_hash(&t->v.map.ents[i].key));
      h = mix(h, bsc_term_hash(&t->v.map.ents[i].val));
    }
    return h;
  default:
    return h;
  }
}

/* Insertion sort: collections are capped at BSC_MAX_COLLECTION, and a
 * sort that needs no allocation and no callback context is the simpler
 * thing to trust. */
/* Heapsort: O(n log n) and in place. It was an insertion sort, quadratic
 * on the union of two interleaved sets, which an expression can build as
 * often as its operation budget allows (#2413's security review). */
static void sift_down(const bsc_interner *in, bsc_term *a, uint32_t root,
                      uint32_t n) {
  for (;;) {
    uint32_t child = 2u * root + 1u;
    if (child >= n) {
      return;
    }
    if (child + 1u < n && bsc_term_cmp(in, &a[child], &a[child + 1u]) < 0) {
      child++;
    }
    if (bsc_term_cmp(in, &a[root], &a[child]) >= 0) {
      return;
    }
    bsc_term x = a[root];
    a[root] = a[child];
    a[child] = x;
    root = child;
  }
}

void bsc_set_normalise(const bsc_interner *in, bsc_term *t) {
  bsc_term *a = t->v.list.items;
  uint32_t n = t->v.list.n;
  for (uint32_t i = n / 2u; i > 0; i--) {
    sift_down(in, a, i - 1u, n);
  }
  for (uint32_t end = n; end > 1u; end--) {
    bsc_term x = a[0];
    a[0] = a[end - 1u];
    a[end - 1u] = x;
    sift_down(in, a, 0, end - 1u);
  }
  uint32_t out = 0;
  for (uint32_t i = 0; i < n; i++) {
    if (out == 0 || !bsc_term_equal(&a[out - 1], &a[i])) {
      a[out++] = a[i];
    }
  }
  t->v.list.n = out;
}

void bsc_map_normalise(const bsc_interner *in, bsc_term *t) {
  bsc_mapent *a = t->v.map.ents;
  uint32_t n = t->v.map.n;
  for (uint32_t i = 1; i < n; i++) {
    bsc_mapent x = a[i];
    uint32_t j = i;
    while (j > 0 && bsc_term_cmp(in, &a[j - 1].key, &x.key) > 0) {
      a[j] = a[j - 1];
      j--;
    }
    a[j] = x;
  }
}
