// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_core.c
 *
 * The call's arena, its byte buffers, the string interner, the key and
 * symbol tables, base64url, UTF-8 validation and the monotonic clock. See
 * bsc.h for the three rules every file here keeps.
 */
#define _POSIX_C_SOURCE 200809L
#include "bsc.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

struct bsc_chunk {
  bsc_chunk *next;
  size_t size;
  size_t used;
  /* data follows, max_align_t aligned */
};

#define BSC_ALIGN 16u
#define BSC_CHUNK_MIN (64u * 1024u)

const char *const bsc_default_symbols[BSC_DEFAULT_SYMBOLS] = {
  "read", "write", "resource", "operation", "right", "time", "role",
  "owner", "tenant", "namespace", "user", "team", "service", "admin",
  "email", "group", "member", "ip_address", "client", "client_ip",
  "domain", "path", "version", "cluster", "node", "hostname", "nonce",
  "query"
};

void bsc_ctx_init(bsc_ctx *ctx) {
  memset(ctx, 0, sizeof(*ctx));
  ctx->arena.cap = BSC_ARENA_CAP;
  bsc_buf_init(&ctx->logic, ctx);
}

static size_t round_up(size_t n) {
  return (n + (BSC_ALIGN - 1u)) & ~(size_t)(BSC_ALIGN - 1u);
}

void bsc_ctx_free(bsc_ctx *ctx) {
  bsc_chunk *c = ctx->arena.head;
  while (c) {
    bsc_chunk *next = c->next;
    /* Secrets never live in the arena unencrypted past their use (they
     * are cleansed where they are used), but a cleanse of the whole
     * arena costs little and closes the case a refactor forgets. */
    bsc_cleanse(c, round_up(sizeof(*c)) + c->size);
    free(c);
    c = next;
  }
  ctx->arena.head = NULL;
  ctx->arena.used = 0;
}

void *bsc_alloc(bsc_ctx *ctx, size_t n) {
  bsc_arena *a = &ctx->arena;
  if (n == 0) {
    n = 1;
  }
  if (n > a->cap) {
    bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Memory");
    return NULL;
  }
  n = round_up(n);
  bsc_chunk *c = a->head;
  if (!c || c->size - c->used < n) {
    size_t size = n > BSC_CHUNK_MIN ? n : BSC_CHUNK_MIN;
    if (a->used + size > a->cap) {
      bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Memory");
      return NULL;
    }
    size_t header = round_up(sizeof(bsc_chunk));
    c = malloc(header + size);
    if (!c) {
      bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Memory");
      return NULL;
    }
    c->next = a->head;
    c->size = size;
    c->used = 0;
    a->head = c;
    a->used += size;
  }
  uint8_t *base = (uint8_t *)c + round_up(sizeof(bsc_chunk));
  void *out = base + c->used;
  c->used += n;
  memset(out, 0, n);
  return out;
}

void *bsc_alloc_array(bsc_ctx *ctx, size_t count, size_t size) {
  if (size != 0 && count > SIZE_MAX / size) {
    bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Memory");
    return NULL;
  }
  return bsc_alloc(ctx, count * size);
}

static void copy_text(char *dst, size_t cap, const char *src) {
  size_t i = 0;
  if (src) {
    for (; src[i] && i + 1 < cap; i++) {
      dst[i] = src[i];
    }
  }
  dst[i] = '\0';
}

int bsc_fail(bsc_ctx *ctx, bsc_errcat cat, const char *sub,
             const char *detail) {
  /* The first error wins: a later failure is usually a consequence. */
  if (ctx->cat == BSC_OK) {
    ctx->cat = cat;
    copy_text(ctx->sub, sizeof(ctx->sub), sub);
    copy_text(ctx->detail, sizeof(ctx->detail), detail);
  }
  return -1;
}

/* ---- buffers ---------------------------------------------------------- */
void bsc_buf_init(bsc_buf *b, bsc_ctx *ctx) {
  memset(b, 0, sizeof(*b));
  b->ctx = ctx;
}

static bsc_ctx *buf_ctx(bsc_buf *b) {
  return b->ctx;
}

static int buf_reserve(bsc_buf *b, size_t extra) {
  if (b->failed) {
    return -1;
  }
  if (extra > SIZE_MAX - b->len) {
    b->failed = 1;
    return bsc_fail(buf_ctx(b), BSC_E_RUNLIMIT, NULL, "Memory");
  }
  if (b->len + extra <= b->cap) {
    return 0;
  }
  size_t cap = b->cap ? b->cap : 64u;
  while (cap < b->len + extra) {
    if (cap > SIZE_MAX / 2u) {
      b->failed = 1;
      return bsc_fail(buf_ctx(b), BSC_E_RUNLIMIT, NULL, "Memory");
    }
    cap *= 2u;
  }
  uint8_t *p = bsc_alloc(buf_ctx(b), cap);
  if (!p) {
    b->failed = 1;
    return -1;
  }
  if (b->len) {
    memcpy(p, b->p, b->len);
  }
  b->p = p;
  b->cap = cap;
  return 0;
}

int bsc_buf_put(bsc_buf *b, const void *p, size_t n) {
  if (n == 0) {
    return b->failed ? -1 : 0;
  }
  if (buf_reserve(b, n) < 0) {
    return -1;
  }
  memcpy(b->p + b->len, p, n);
  b->len += n;
  return 0;
}

int bsc_buf_byte(bsc_buf *b, uint8_t c) {
  return bsc_buf_put(b, &c, 1);
}

int bsc_buf_str(bsc_buf *b, const char *s) {
  return bsc_buf_put(b, s, strlen(s));
}

int bsc_buf_u64(bsc_buf *b, uint64_t v) {
  char tmp[24];
  size_t i = sizeof(tmp);
  do {
    tmp[--i] = (char)('0' + (v % 10u));
    v /= 10u;
  } while (v && i > 0);
  return bsc_buf_put(b, tmp + i, sizeof(tmp) - i);
}

int bsc_buf_i64(bsc_buf *b, int64_t v) {
  if (v < 0) {
    if (bsc_buf_byte(b, '-') < 0) {
      return -1;
    }
    /* -(v + 1) + 1 avoids negating INT64_MIN. */
    return bsc_buf_u64(b, (uint64_t)(-(v + 1)) + 1u);
  }
  return bsc_buf_u64(b, (uint64_t)v);
}

int bsc_buf_json_string(bsc_buf *b, const uint8_t *p, size_t n) {
  static const char hexd[] = "0123456789abcdef";
  if (bsc_buf_byte(b, '"') < 0) {
    return -1;
  }
  for (size_t i = 0; i < n; i++) {
    uint8_t c = p[i];
    if (c == '"' || c == '\\') {
      char e[2] = { '\\', (char)c };
      if (bsc_buf_put(b, e, 2) < 0) {
        return -1;
      }
    } else if (c < 0x20 || c == 0x7f) {
      char e[6] = { '\\', 'u', '0', '0', hexd[c >> 4], hexd[c & 15] };
      if (bsc_buf_put(b, e, 6) < 0) {
        return -1;
      }
    } else if (bsc_buf_byte(b, c) < 0) {
      return -1;
    }
  }
  return bsc_buf_byte(b, '"');
}

int bsc_buf_hex(bsc_buf *b, const uint8_t *p, size_t n) {
  static const char hexd[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    char e[2] = { hexd[p[i] >> 4], hexd[p[i] & 15] };
    if (bsc_buf_put(b, e, 2) < 0) {
      return -1;
    }
  }
  return 0;
}

/* Strict UTF-8 (RFC 3629): no overlongs, no surrogates, nothing past
 * U+10FFFF. Protobuf `string` fields must hold it. */
int bsc_utf8_valid(const uint8_t *p, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint8_t c = p[i];
    if (c < 0x80) {
      i++;
      continue;
    }
    size_t need;
    uint32_t cp;
    if (c >= 0xc2 && c <= 0xdf) {
      need = 1;
      cp = c & 0x1fu;
    } else if (c >= 0xe0 && c <= 0xef) {
      need = 2;
      cp = c & 0x0fu;
    } else if (c >= 0xf0 && c <= 0xf4) {
      need = 3;
      cp = c & 0x07u;
    } else {
      return 0;
    }
    if (n - i <= need) {
      return 0;
    }
    for (size_t k = 1; k <= need; k++) {
      uint8_t d = p[i + k];
      if ((d & 0xc0u) != 0x80u) {
        return 0;
      }
      cp = (cp << 6) | (d & 0x3fu);
    }
    if ((need == 2 && cp < 0x800u) || (need == 3 && cp < 0x10000u) ||
        cp > 0x10ffffu || (cp >= 0xd800u && cp <= 0xdfffu)) {
      return 0;
    }
    i += need + 1;
  }
  return 1;
}

/* ---- base64url (RFC 4648 section 5) ----------------------------------- */
static int b64val(char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  if (c == '-') {
    return 62;
  }
  if (c == '_') {
    return 63;
  }
  return -1;
}

/* The URL-safe alphabet, with or without `=` padding at the end only. */
int bsc_b64url_decode(bsc_ctx *ctx, const char *s, size_t n,
                      uint8_t **out, size_t *outlen) {
  while (n > 0 && s[n - 1] == '=') {
    n--;
  }
  if (n % 4u == 1u) {
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "the token is not base64url");
  }
  size_t len = (n / 4u) * 3u + (n % 4u ? (n % 4u) - 1u : 0u);
  uint8_t *p = bsc_alloc(ctx, len + 1u);
  if (!p) {
    return -1;
  }
  size_t o = 0;
  uint32_t acc = 0;
  unsigned bits = 0;
  for (size_t i = 0; i < n; i++) {
    int v = b64val(s[i]);
    if (v < 0) {
      return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                      "the token is not base64url");
    }
    acc = (acc << 6) | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o >= len) {
        return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                        "the token is not base64url");
      }
      p[o++] = (uint8_t)((acc >> bits) & 0xffu);
    }
  }
  /* The unused low bits of the last character must be zero: one value
   * has one encoding. */
  if (bits && (acc & ((1u << bits) - 1u))) {
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "the token is not canonical base64url");
  }
  *out = p;
  *outlen = o;
  return 0;
}

int bsc_b64url_encode(bsc_buf *b, const uint8_t *p, size_t n) {
  static const char al[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t i = 0;
  while (i + 3u <= n) {
    uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) |
                 p[i + 2];
    char e[4] = { al[(v >> 18) & 63], al[(v >> 12) & 63],
                  al[(v >> 6) & 63], al[v & 63] };
    if (bsc_buf_put(b, e, 4) < 0) {
      return -1;
    }
    i += 3u;
  }
  if (n - i == 1u) {
    uint32_t v = (uint32_t)p[i] << 16;
    char e[4] = { al[(v >> 18) & 63], al[(v >> 12) & 63], '=', '=' };
    return bsc_buf_put(b, e, 4);
  }
  if (n - i == 2u) {
    uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8);
    char e[4] = { al[(v >> 18) & 63], al[(v >> 12) & 63],
                  al[(v >> 6) & 63], '=' };
    return bsc_buf_put(b, e, 4);
  }
  return 0;
}

uint64_t bsc_now_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* ---- the interner ----------------------------------------------------- */
static uint32_t fnv1a(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h;
}

int bsc_intern_init(bsc_interner *in, bsc_ctx *ctx) {
  memset(in, 0, sizeof(*in));
  in->ctx = ctx;
  in->cap = 256;
  in->nslots = 512;
  in->strs = bsc_alloc_array(ctx, in->cap, sizeof(bsc_str));
  in->slots = bsc_alloc_array(ctx, in->nslots, sizeof(uint32_t));
  if (!in->strs || !in->slots) {
    return -1;
  }
  for (uint32_t i = 0; i < BSC_DEFAULT_SYMBOLS; i++) {
    uint32_t id;
    if (bsc_intern(in, (const uint8_t *)bsc_default_symbols[i],
                   strlen(bsc_default_symbols[i]), &id) < 0) {
      return -1;
    }
  }
  return 0;
}

static int intern_grow(bsc_interner *in) {
  uint32_t nslots = in->nslots * 2u;
  uint32_t *slots = bsc_alloc_array(in->ctx, nslots, sizeof(uint32_t));
  if (!slots) {
    return -1;
  }
  for (uint32_t id = 0; id < in->n; id++) {
    uint32_t h = in->strs[id].hash & (nslots - 1u);
    while (slots[h]) {
      h = (h + 1u) & (nslots - 1u);
    }
    slots[h] = id + 1u;
  }
  in->slots = slots;
  in->nslots = nslots;
  return 0;
}

int bsc_intern(bsc_interner *in, const uint8_t *p, size_t n, uint32_t *id) {
  if (n > BSC_MAX_STRING) {
    return bsc_fail(in->ctx, BSC_E_FORMAT, "DeserializationError",
                    "a string is longer than this engine accepts");
  }
  uint32_t h = fnv1a(p, n);
  uint32_t s = h & (in->nslots - 1u);
  while (in->slots[s]) {
    const bsc_str *e = &in->strs[in->slots[s] - 1u];
    if (e->hash == h && e->len == n && (n == 0 || !memcmp(e->p, p, n))) {
      *id = in->slots[s] - 1u;
      return 0;
    }
    s = (s + 1u) & (in->nslots - 1u);
  }
  if (in->n >= 4u * 1024u * 1024u) {
    return bsc_fail(in->ctx, BSC_E_RUNLIMIT, NULL, "Memory");
  }
  if (in->n == in->cap) {
    uint32_t cap = in->cap * 2u;
    bsc_str *strs = bsc_alloc_array(in->ctx, cap, sizeof(bsc_str));
    if (!strs) {
      return -1;
    }
    memcpy(strs, in->strs, in->n * sizeof(bsc_str));
    in->strs = strs;
    in->cap = cap;
  }
  uint8_t *copy = bsc_alloc(in->ctx, n + 1u);
  if (!copy) {
    return -1;
  }
  if (n) {
    memcpy(copy, p, n);
  }
  bsc_str *e = &in->strs[in->n];
  e->p = copy;
  e->len = (uint32_t)n;
  e->hash = h;
  in->slots[s] = in->n + 1u;
  *id = in->n++;
  if (in->n * 2u > in->nslots) {
    return intern_grow(in);
  }
  return 0;
}

const bsc_str *bsc_intern_get(const bsc_interner *in, uint32_t id) {
  return id < in->n ? &in->strs[id] : NULL;
}

/* ---- tables ----------------------------------------------------------- */
int bsc_keytab_add(bsc_ctx *ctx, bsc_keytab *t, const bsc_pubkey *k,
                   uint32_t *idx) {
  for (uint32_t i = 0; i < t->n; i++) {
    if (t->keys[i].alg == k->alg && t->keys[i].len == k->len &&
        !memcmp(t->keys[i].key, k->key, k->len)) {
      *idx = i;
      return 0;
    }
  }
  if (t->n >= BSC_MAX_KEYS * 4u) {
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "too many public keys");
  }
  if (t->n == t->cap) {
    uint32_t cap = t->cap ? t->cap * 2u : 8u;
    bsc_pubkey *keys = bsc_alloc_array(ctx, cap, sizeof(bsc_pubkey));
    if (!keys) {
      return -1;
    }
    if (t->n) {
      memcpy(keys, t->keys, t->n * sizeof(bsc_pubkey));
    }
    t->keys = keys;
    t->cap = cap;
  }
  t->keys[t->n] = *k;
  *idx = t->n++;
  return 0;
}

int bsc_symtab_push(bsc_ctx *ctx, bsc_symtab *t, uint32_t id) {
  if (t->n >= BSC_MAX_SYMBOLS * (BSC_MAX_BLOCKS + 1u)) {
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "too many symbols");
  }
  if (t->n == t->cap) {
    uint32_t cap = t->cap ? t->cap * 2u : 64u;
    uint32_t *ids = bsc_alloc_array(ctx, cap, sizeof(uint32_t));
    if (!ids) {
      return -1;
    }
    if (t->n) {
      memcpy(ids, t->ids, t->n * sizeof(uint32_t));
    }
    t->ids = ids;
    t->cap = cap;
  }
  t->ids[t->n++] = id;
  return 0;
}
