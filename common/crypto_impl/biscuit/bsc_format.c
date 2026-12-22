// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_format.c
 *
 * ---------------------------------------------------------------------------
 * THE WIRE FORMAT (schema.proto, Biscuit v3): Biscuit, SignedBlock,
 * PublicKey, Proof, ExternalSignature, Block and the Datalog messages,
 * decoded into bsc.h's types and encoded back.
 *
 * DECODING IS STRICT WHERE THE SPECIFICATION IS, AND FAILS CLOSED WHERE IT
 * IS SILENT:
 *   * a required field missing, a singular field repeated, a wire type the
 *     field cannot have, a oneof with two members, an enum value the schema
 *     does not list: refused (unknown FIELDS are skipped, as proto2 says);
 *   * a block's Datalog version outside 3..6: refused (one BELOW what its
 *     contents need is accepted, as the reference implementation writes
 *     such blocks — see decode_block_bytes());
 *   * a symbol a block declares that the table it extends already holds
 *     (the specification's "different blocks do not contain the same
 *     symbol"), or a public key likewise: refused;
 *   * a symbol or key index nothing defines: refused;
 *   * a variable in a fact, a set or a collection; a set inside a set; a
 *     map with a repeated key; nesting deeper than BSC_MAX_DEPTH: refused;
 *   * an expression whose ops do not leave exactly one value on the stack
 *     (or a closure body that does not): refused here, before evaluation.
 *
 * THIRD-PARTY BLOCKS (a block with an external signature) use a symbol
 * table and a public-key table of their own, starting from the defaults
 * and from empty; what they declare does not join the token's tables.
 *
 * Strings and variable names are interned as they are decoded, so the
 * evaluator compares ids; public keys go into the call's key table, so a
 * scope names a key by one index whichever block's table it came from.
 * ---------------------------------------------------------------------------
 */
#include "bsc.h"

#include <string.h>

typedef struct {
  bsc_tables *t;
  bsc_ctx *ctx;
  int third_party;
  /* A third-party block's own tables (interned ids, key indexes). */
  uint32_t *local_syms;
  uint32_t nlocal_syms;
  uint32_t *local_keys;
  uint32_t nlocal_keys;
  uint32_t nops;      /* ops decoded in the current expression */
} dec;

static int ferr(bsc_ctx *ctx, const char *why) {
  return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError", why);
}

/* ---- the tables ------------------------------------------------------- */
int bsc_tables_init(bsc_tables *t, bsc_ctx *ctx, bsc_interner *in,
                    bsc_keytab *keys) {
  memset(t, 0, sizeof(*t));
  t->ctx = ctx;
  t->in = in;
  t->keys = keys;
  t->gen = 1;
  return 0;
}

static int grow_ids(bsc_ctx *ctx, uint32_t **arr, uint32_t *cap,
                    uint32_t need) {
  if (need < *cap) {
    return 0;
  }
  uint32_t ncap = *cap ? *cap : 256u;
  while (ncap <= need) {
    if (ncap > UINT32_MAX / 2u) {
      return bsc_fail(ctx, BSC_E_RUNLIMIT, NULL, "Memory");
    }
    ncap *= 2u;
  }
  uint32_t *n = bsc_alloc_array(ctx, ncap, sizeof(uint32_t));
  if (!n) {
    return -1;
  }
  if (*cap) {
    memcpy(n, *arr, *cap * sizeof(uint32_t));
  }
  *arr = n;
  *cap = ncap;
  return 0;
}

/* The token table's index of an interned id, or -1. */
static int64_t token_index_of(bsc_tables *t, uint32_t id) {
  if (id < BSC_DEFAULT_SYMBOLS) {
    return id;
  }
  if (id < t->sym_index_cap && t->sym_index[id]) {
    return (int64_t)BSC_SYMBOL_OFFSET + t->sym_index[id] - 1u;
  }
  return -1;
}

static int token_sym_add(bsc_tables *t, uint32_t id) {
  if (grow_ids(t->ctx, &t->sym_index, &t->sym_index_cap, id) < 0) {
    return -1;
  }
  if (bsc_symtab_push(t->ctx, &t->token_syms, id) < 0) {
    return -1;
  }
  t->sym_index[id] = t->token_syms.n;
  return 0;
}

static int token_key_add(bsc_tables *t, uint32_t keyidx) {
  if (t->ntoken_keys >= BSC_MAX_KEYS) {
    return ferr(t->ctx, "too many public keys in the token's table");
  }
  if (grow_ids(t->ctx, &t->token_keys, &t->token_keys_cap,
               t->ntoken_keys) < 0) {
    return -1;
  }
  t->token_keys[t->ntoken_keys++] = keyidx;
  return 0;
}

static int resolve_sym(dec *d, uint64_t idx, uint32_t *id) {
  if (idx < BSC_DEFAULT_SYMBOLS) {
    *id = (uint32_t)idx;
    return 0;
  }
  if (idx < BSC_SYMBOL_OFFSET) {
    return ferr(d->ctx, "a symbol index names no default symbol");
  }
  uint64_t k = idx - BSC_SYMBOL_OFFSET;
  if (d->third_party) {
    if (k >= d->nlocal_syms) {
      return ferr(d->ctx, "a symbol index is past the block's table");
    }
    *id = d->local_syms[k];
    return 0;
  }
  if (k >= d->t->token_syms.n) {
    return ferr(d->ctx, "a symbol index is past the token's table");
  }
  *id = d->t->token_syms.ids[k];
  return 0;
}

static int resolve_key(dec *d, uint64_t idx, uint32_t *key) {
  if (d->third_party) {
    if (idx >= d->nlocal_keys) {
      return ferr(d->ctx, "a public key index is past the block's table");
    }
    *key = d->local_keys[idx];
    return 0;
  }
  if (idx >= d->t->ntoken_keys) {
    return ferr(d->ctx, "a public key index is past the token's table");
  }
  *key = d->t->token_keys[idx];
  return 0;
}

/* ---- small helpers ---------------------------------------------------- */
static int count_field(bsc_ctx *ctx, const uint8_t *p, uint32_t n,
                       uint32_t field, uint32_t *count) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  *count = 0;
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    if (f.field == field) {
      (*count)++;
    }
  }
  return rc;
}

static int want(bsc_ctx *ctx, const bsc_field *f, uint32_t wire) {
  if (f->wire != wire) {
    return ferr(ctx, "a field has the wrong wire type");
  }
  return 0;
}

int bsc_decode_pubkey(bsc_ctx *ctx, const uint8_t *p, size_t n,
                      bsc_pubkey *out) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_alg = 0, has_key = 0;
  memset(out, 0, sizeof(*out));
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    if (f.field == 1) {
      if (want(ctx, &f, 0) < 0 || has_alg++) {
        return ferr(ctx, "a public key's algorithm is malformed");
      }
      if (f.u != BSC_ALG_ED25519 && f.u != BSC_ALG_P256) {
        return bsc_fail(ctx, BSC_E_FORMAT, "UnknownSignatureAlgorithm",
                        "a public key names an unknown algorithm");
      }
      out->alg = (uint32_t)f.u;
    } else if (f.field == 2) {
      if (want(ctx, &f, 2) < 0 || has_key++) {
        return ferr(ctx, "a public key's bytes are malformed");
      }
      if (f.len > sizeof(out->key)) {
        return bsc_fail(ctx, BSC_E_FORMAT, "InvalidKeySize",
                        "a public key has the wrong size");
      }
      memcpy(out->key, f.p, f.len);
      out->len = f.len;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_alg || !has_key) {
    return ferr(ctx, "a public key lacks its algorithm or its bytes");
  }
  if (out->alg == BSC_ALG_ED25519 && out->len != 32u) {
    return bsc_fail(ctx, BSC_E_FORMAT, "InvalidKeySize",
                    "an Ed25519 public key is not 32 bytes");
  }
  if (out->alg == BSC_ALG_P256 &&
      (out->len != 33u || (out->key[0] != 2u && out->key[0] != 3u))) {
    return bsc_fail(ctx, BSC_E_FORMAT, "InvalidKey",
                    "a secp256r1 public key is not a compressed point");
  }
  return 0;
}

/* ---- the outer structure ---------------------------------------------- */
static int decode_external(bsc_ctx *ctx, const uint8_t *p, uint32_t n,
                           bsc_signed_block *sb) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_sig = 0, has_key = 0;
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    if (f.field == 1) {
      if (want(ctx, &f, 2) < 0 || has_sig++) {
        return ferr(ctx, "an external signature is malformed");
      }
      sb->ext_sig = f.p;
      sb->ext_sig_len = f.len;
    } else if (f.field == 2) {
      if (want(ctx, &f, 2) < 0 || has_key++) {
        return ferr(ctx, "an external signature's key is malformed");
      }
      if (bsc_decode_pubkey(ctx, f.p, f.len, &sb->ext_key) < 0) {
        return -1;
      }
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_sig || !has_key) {
    return ferr(ctx, "an external signature lacks a member");
  }
  sb->has_external = 1;
  return 0;
}

static int decode_signed_block(bsc_ctx *ctx, const uint8_t *p, uint32_t n,
                               bsc_signed_block *sb) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_block = 0, has_key = 0, has_sig = 0, has_ext = 0, has_ver = 0;
  memset(sb, 0, sizeof(*sb));
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    switch (f.field) {
    case 1:
      if (want(ctx, &f, 2) < 0 || has_block++) {
        return ferr(ctx, "a signed block's data is malformed");
      }
      sb->data = f.p;
      sb->data_len = f.len;
      break;
    case 2:
      if (want(ctx, &f, 2) < 0 || has_key++) {
        return ferr(ctx, "a signed block's next key is malformed");
      }
      if (bsc_decode_pubkey(ctx, f.p, f.len, &sb->next_key) < 0) {
        return -1;
      }
      break;
    case 3:
      if (want(ctx, &f, 2) < 0 || has_sig++) {
        return ferr(ctx, "a signed block's signature is malformed");
      }
      sb->sig = f.p;
      sb->sig_len = f.len;
      break;
    case 4:
      if (want(ctx, &f, 2) < 0 || has_ext++) {
        return ferr(ctx, "a signed block's external signature is "
                         "malformed");
      }
      if (decode_external(ctx, f.p, f.len, sb) < 0) {
        return -1;
      }
      break;
    case 5:
      if (want(ctx, &f, 0) < 0 || has_ver++ || f.u > UINT32_MAX) {
        return ferr(ctx, "a signed block's version is malformed");
      }
      sb->sig_version = (uint32_t)f.u;
      break;
    default:
      break;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_block || !has_key || !has_sig) {
    return ferr(ctx, "a signed block lacks a required member");
  }
  if (sb->sig_version > 1u) {
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "a signed block names an unknown signature version");
  }
  return 0;
}

int bsc_decode_token(bsc_ctx *ctx, const uint8_t *p, size_t n,
                     bsc_token *out) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_auth = 0, has_proof = 0;
  uint32_t nblocks = 0;
  memset(out, 0, sizeof(*out));
  if (count_field(ctx, p, (uint32_t)n, 3, &nblocks) < 0) {
    return -1;
  }
  if (nblocks + 1u > BSC_MAX_BLOCKS) {
    return ferr(ctx, "the token has more blocks than this engine accepts");
  }
  out->blocks = bsc_alloc_array(ctx, nblocks + 1u, sizeof(bsc_signed_block));
  if (!out->blocks) {
    return -1;
  }
  uint32_t next = 1;
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    switch (f.field) {
    case 1:
      if (want(ctx, &f, 0) < 0 || out->has_root_key_id++ ||
          f.u > UINT32_MAX) {
        return ferr(ctx, "the root key id is malformed");
      }
      out->root_key_id = (uint32_t)f.u;
      break;
    case 2:
      if (want(ctx, &f, 2) < 0 || has_auth++) {
        return ferr(ctx, "the authority block is malformed");
      }
      if (decode_signed_block(ctx, f.p, f.len, &out->blocks[0]) < 0) {
        return -1;
      }
      break;
    case 3:
      if (want(ctx, &f, 2) < 0) {
        return -1;
      }
      if (decode_signed_block(ctx, f.p, f.len, &out->blocks[next++]) < 0) {
        return -1;
      }
      break;
    case 4: {
      if (want(ctx, &f, 2) < 0 || has_proof++) {
        return ferr(ctx, "the proof is malformed");
      }
      bsc_rd pr = { f.p, f.len, 0 };
      bsc_field g;
      int prc, members = 0;
      while ((prc = bsc_pb_next(ctx, &pr, &g)) == 1) {
        if (g.field == 1 || g.field == 2) {
          if (want(ctx, &g, 2) < 0 || members++) {
            return ferr(ctx, "the proof is malformed");
          }
          out->sealed = g.field == 2;
          out->proof = g.p;
          out->proof_len = g.len;
        }
      }
      if (prc < 0) {
        return -1;
      }
      if (members != 1) {
        return ferr(ctx, "the proof holds neither a secret nor a "
                         "signature");
      }
      break;
    }
    default:
      break;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_auth || !has_proof) {
    return ferr(ctx, "the token lacks its authority block or its proof");
  }
  out->nblocks = nblocks + 1u;
  if (out->blocks[0].has_external) {
    return ferr(ctx, "the authority block carries an external signature");
  }
  return 0;
}

/* ---- terms ------------------------------------------------------------ */
#define ALLOW_VAR 1
#define IN_SET 2

static int decode_term(dec *d, const uint8_t *p, uint32_t n, unsigned depth,
                       int flags, bsc_term *out);

static int decode_list(dec *d, const uint8_t *p, uint32_t n, unsigned depth,
                       int flags, bsc_term *out) {
  uint32_t count;
  if (count_field(d->ctx, p, n, 1, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_COLLECTION) {
    return ferr(d->ctx, "a collection is larger than this engine accepts");
  }
  out->v.list.items = bsc_alloc_array(d->ctx, count ? count : 1u,
                                      sizeof(bsc_term));
  if (!out->v.list.items) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  uint32_t i = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != 1) {
      continue;
    }
    if (want(d->ctx, &f, 2) < 0) {
      return -1;
    }
    if (decode_term(d, f.p, f.len, depth + 1u, flags,
                    &out->v.list.items[i++]) < 0) {
      return -1;
    }
  }
  if (rc < 0) {
    return -1;
  }
  out->v.list.n = i;
  return 0;
}

static int decode_map(dec *d, const uint8_t *p, uint32_t n, unsigned depth,
                      bsc_term *out) {
  uint32_t count;
  if (count_field(d->ctx, p, n, 1, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_COLLECTION) {
    return ferr(d->ctx, "a map is larger than this engine accepts");
  }
  out->v.map.ents = bsc_alloc_array(d->ctx, count ? count : 1u,
                                    sizeof(bsc_mapent));
  if (!out->v.map.ents) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  uint32_t i = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != 1) {
      continue;
    }
    if (want(d->ctx, &f, 2) < 0) {
      return -1;
    }
    bsc_mapent *e = &out->v.map.ents[i++];
    bsc_rd er = { f.p, f.len, 0 };
    bsc_field g;
    int erc, has_key = 0, has_val = 0;
    while ((erc = bsc_pb_next(d->ctx, &er, &g)) == 1) {
      if (g.field == 1) {
        if (want(d->ctx, &g, 2) < 0 || has_key++) {
          return ferr(d->ctx, "a map key is malformed");
        }
        bsc_rd kr = { g.p, g.len, 0 };
        bsc_field k;
        int krc, members = 0;
        while ((krc = bsc_pb_next(d->ctx, &kr, &k)) == 1) {
          if (k.field == 1 || k.field == 2) {
            if (want(d->ctx, &k, 0) < 0 || members++) {
              return ferr(d->ctx, "a map key is malformed");
            }
            if (k.field == 1) {
              e->key.type = BSC_T_INT;
              e->key.v.i = (int64_t)k.u;
            } else {
              e->key.type = BSC_T_STR;
              if (resolve_sym(d, k.u, &e->key.v.id) < 0) {
                return -1;
              }
            }
          }
        }
        if (krc < 0) {
          return -1;
        }
        if (members != 1) {
          return ferr(d->ctx, "a map key is neither integer nor string");
        }
      } else if (g.field == 2) {
        if (want(d->ctx, &g, 2) < 0 || has_val++) {
          return ferr(d->ctx, "a map value is malformed");
        }
        if (decode_term(d, g.p, g.len, depth + 1u, 0, &e->val) < 0) {
          return -1;
        }
      }
    }
    if (erc < 0) {
      return -1;
    }
    if (!has_key || !has_val) {
      return ferr(d->ctx, "a map entry lacks its key or its value");
    }
  }
  if (rc < 0) {
    return -1;
  }
  out->v.map.n = i;
  bsc_map_normalise(d->t->in, out);
  for (uint32_t k = 1; k < out->v.map.n; k++) {
    if (bsc_term_equal(&out->v.map.ents[k - 1].key,
                       &out->v.map.ents[k].key)) {
      return ferr(d->ctx, "a map repeats a key");
    }
  }
  return 0;
}

static int decode_term(dec *d, const uint8_t *p, uint32_t n, unsigned depth,
                       int flags, bsc_term *out) {
  if (depth > BSC_MAX_DEPTH) {
    return ferr(d->ctx, "a term is nested deeper than this engine accepts");
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, members = 0;
  memset(out, 0, sizeof(*out));
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field < 1 || f.field > 10) {
      continue;
    }
    if (members++) {
      return ferr(d->ctx, "a term holds two values");
    }
    switch (f.field) {
    case 1:
      if (want(d->ctx, &f, 0) < 0) {
        return -1;
      }
      if (!(flags & ALLOW_VAR)) {
        return ferr(d->ctx, "a variable where only values are allowed");
      }
      if (f.u > UINT32_MAX) {
        return ferr(d->ctx, "a variable index is out of range");
      }
      out->type = BSC_T_VAR;
      if (resolve_sym(d, f.u, &out->v.id) < 0) {
        return -1;
      }
      break;
    case 2:
      if (want(d->ctx, &f, 0) < 0) {
        return -1;
      }
      out->type = BSC_T_INT;
      out->v.i = (int64_t)f.u;
      break;
    case 3:
      if (want(d->ctx, &f, 0) < 0) {
        return -1;
      }
      out->type = BSC_T_STR;
      if (resolve_sym(d, f.u, &out->v.id) < 0) {
        return -1;
      }
      break;
    case 4:
      if (want(d->ctx, &f, 0) < 0) {
        return -1;
      }
      out->type = BSC_T_DATE;
      out->v.date = f.u;
      break;
    case 5:
      if (want(d->ctx, &f, 2) < 0) {
        return -1;
      }
      out->type = BSC_T_BYTES;
      out->v.bytes.p = f.p;
      out->v.bytes.len = f.len;
      break;
    case 6:
      if (want(d->ctx, &f, 0) < 0 || f.u > 1u) {
        return ferr(d->ctx, "a boolean is neither 0 nor 1");
      }
      out->type = BSC_T_BOOL;
      out->v.b = (int)f.u;
      break;
    case 7:
      if (want(d->ctx, &f, 2) < 0) {
        return -1;
      }
      if (flags & IN_SET) {
        return ferr(d->ctx, "a set inside a set");
      }
      out->type = BSC_T_SET;
      if (decode_list(d, f.p, f.len, depth, IN_SET, out) < 0) {
        return -1;
      }
      bsc_set_normalise(d->t->in, out);
      break;
    case 8:
      if (want(d->ctx, &f, 2) < 0 || f.len != 0) {
        return ferr(d->ctx, "a null term is not empty");
      }
      out->type = BSC_T_NULL;
      break;
    case 9:
      if (want(d->ctx, &f, 2) < 0) {
        return -1;
      }
      out->type = BSC_T_ARRAY;
      if (decode_list(d, f.p, f.len, depth, 0, out) < 0) {
        return -1;
      }
      break;
    case 10:
      if (want(d->ctx, &f, 2) < 0) {
        return -1;
      }
      out->type = BSC_T_MAP;
      if (decode_map(d, f.p, f.len, depth, out) < 0) {
        return -1;
      }
      break;
    default:
      break;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!members) {
    return ferr(d->ctx, "a term holds no value");
  }
  return 0;
}

static int decode_pred(dec *d, const uint8_t *p, uint32_t n, int allow_var,
                       bsc_pred *out) {
  uint32_t count;
  if (count_field(d->ctx, p, n, 2, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_TERMS) {
    return ferr(d->ctx, "a predicate has more terms than this engine "
                        "accepts");
  }
  out->terms = bsc_alloc_array(d->ctx, count ? count : 1u, sizeof(bsc_term));
  if (!out->terms) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_name = 0;
  uint32_t i = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field == 1) {
      if (want(d->ctx, &f, 0) < 0 || has_name++) {
        return ferr(d->ctx, "a predicate's name is malformed");
      }
      if (resolve_sym(d, f.u, &out->name) < 0) {
        return -1;
      }
    } else if (f.field == 2) {
      if (want(d->ctx, &f, 2) < 0) {
        return -1;
      }
      if (decode_term(d, f.p, f.len, 0, allow_var ? ALLOW_VAR : 0,
                      &out->terms[i++]) < 0) {
        return -1;
      }
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_name) {
    return ferr(d->ctx, "a predicate has no name");
  }
  out->nterms = i;
  return 0;
}

/* ---- expressions ------------------------------------------------------ */
static int decode_ops(dec *d, const uint8_t *p, uint32_t n, uint32_t field,
                      unsigned depth, bsc_op **ops, uint32_t *nops);

static int decode_closure(dec *d, const uint8_t *p, uint32_t n,
                          unsigned depth, bsc_closure **out) {
  bsc_closure *c = bsc_alloc(d->ctx, sizeof(*c));
  if (!c) {
    return -1;
  }
  /* Count params, packed or not. */
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  uint32_t np = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field == 1) {
      if (f.wire == 0) {
        np++;
      } else if (f.wire == 2) {
        for (uint32_t k = 0; k < f.len; k++) {
          if (!(f.p[k] & 0x80u)) {
            np++;   /* one varint ends at each byte without the top bit */
          }
        }
      } else {
        return ferr(d->ctx, "a closure parameter is malformed");
      }
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (np > BSC_MAX_VARS) {
    return ferr(d->ctx, "a closure has more parameters than this engine "
                        "accepts");
  }
  c->params = bsc_alloc_array(d->ctx, np ? np : 1u, sizeof(uint32_t));
  if (!c->params) {
    return -1;
  }
  r.pos = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != 1) {
      continue;
    }
    if (f.wire == 0) {
      if (f.u > UINT32_MAX ||
          resolve_sym(d, f.u, &c->params[c->nparams++]) < 0) {
        return ferr(d->ctx, "a closure parameter is malformed");
      }
    } else {
      bsc_rd pr = { f.p, f.len, 0 };
      while (pr.pos < pr.len) {
        /* A packed run is bare varints, read here by hand, bounded. */
        uint64_t v = 0;
        unsigned i = 0;
        for (;;) {
          if (pr.pos >= pr.len || i >= 10u) {
            return ferr(d->ctx, "a packed closure parameter is malformed");
          }
          uint8_t b = pr.p[pr.pos++];
          v |= (uint64_t)(b & 0x7fu) << (7u * i++);
          if (!(b & 0x80u)) {
            break;
          }
        }
        if (v > UINT32_MAX ||
            resolve_sym(d, v, &c->params[c->nparams++]) < 0) {
          return ferr(d->ctx, "a closure parameter is malformed");
        }
      }
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (decode_ops(d, p, n, 2, depth + 1u, &c->ops, &c->nops) < 0) {
    return -1;
  }
  *out = c;
  return 0;
}

static int decode_kind(dec *d, const uint8_t *p, uint32_t n, uint32_t max,
                       bsc_op *op) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_kind = 0, has_ffi = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field == 1) {
      if (want(d->ctx, &f, 0) < 0 || has_kind++ || f.u > max) {
        return ferr(d->ctx, "an operation's kind is malformed");
      }
      op->code = (uint8_t)f.u;
    } else if (f.field == 2) {
      if (want(d->ctx, &f, 0) < 0 || has_ffi++) {
        return ferr(d->ctx, "an operation's ffi name is malformed");
      }
      if (resolve_sym(d, f.u, &op->ffi) < 0) {
        return -1;
      }
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_kind) {
    return ferr(d->ctx, "an operation has no kind");
  }
  return 0;
}

static int decode_ops(dec *d, const uint8_t *p, uint32_t n, uint32_t field,
                      unsigned depth, bsc_op **ops, uint32_t *nops) {
  if (depth > BSC_MAX_DEPTH) {
    return ferr(d->ctx, "closures are nested deeper than this engine "
                        "accepts");
  }
  uint32_t count;
  if (count_field(d->ctx, p, n, field, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_OPS || d->nops + count > BSC_MAX_OPS) {
    return ferr(d->ctx, "an expression has more operations than this "
                        "engine accepts");
  }
  d->nops += count;
  *ops = bsc_alloc_array(d->ctx, count ? count : 1u, sizeof(bsc_op));
  if (!*ops) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  uint32_t i = 0;
  int64_t height = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != field) {
      continue;
    }
    if (want(d->ctx, &f, 2) < 0) {
      return -1;
    }
    bsc_op *op = &(*ops)[i++];
    bsc_rd orr = { f.p, f.len, 0 };
    bsc_field g;
    int orc, members = 0;
    while ((orc = bsc_pb_next(d->ctx, &orr, &g)) == 1) {
      if (g.field < 1 || g.field > 4) {
        continue;
      }
      if (want(d->ctx, &g, 2) < 0 || members++) {
        return ferr(d->ctx, "an operation is malformed");
      }
      switch (g.field) {
      case 1:
        op->kind = BSC_OP_VALUE;
        if (decode_term(d, g.p, g.len, 0, ALLOW_VAR, &op->value) < 0) {
          return -1;
        }
        height++;
        break;
      case 2:
        op->kind = BSC_OP_UNARY;
        if (decode_kind(d, g.p, g.len, BSC_U_FFI, op) < 0) {
          return -1;
        }
        if (height < 1) {
          return ferr(d->ctx, "a unary operation has no operand");
        }
        break;
      case 3:
        op->kind = BSC_OP_BINARY;
        if (decode_kind(d, g.p, g.len, BSC_B_LAST, op) < 0) {
          return -1;
        }
        if (height < 2) {
          return ferr(d->ctx, "a binary operation lacks an operand");
        }
        height--;
        break;
      case 4:
        op->kind = BSC_OP_CLOSURE;
        if (decode_closure(d, g.p, g.len, depth, &op->closure) < 0) {
          return -1;
        }
        height++;
        break;
      default:
        break;
      }
    }
    if (orc < 0) {
      return -1;
    }
    if (members != 1) {
      return ferr(d->ctx, "an operation holds no operation");
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (height != 1) {
    return ferr(d->ctx, "an expression does not leave exactly one value");
  }
  *nops = i;
  return 0;
}

static int decode_expr(dec *d, const uint8_t *p, uint32_t n, bsc_expr *out) {
  d->nops = 0;
  return decode_ops(d, p, n, 1, 0, &out->ops, &out->nops);
}

/* ---- scopes, rules, checks -------------------------------------------- */
static int decode_scope(dec *d, const uint8_t *p, uint32_t n,
                        bsc_scope *out) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, members = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field == 1) {
      if (want(d->ctx, &f, 0) < 0 || members++ || f.u > 1u) {
        return ferr(d->ctx, "a scope is malformed");
      }
      out->kind = f.u == 0 ? BSC_SCOPE_AUTHORITY : BSC_SCOPE_PREVIOUS;
    } else if (f.field == 2) {
      if (want(d->ctx, &f, 0) < 0 || members++) {
        return ferr(d->ctx, "a scope is malformed");
      }
      out->kind = BSC_SCOPE_KEY;
      if ((int64_t)f.u < 0 || resolve_key(d, f.u, &out->key) < 0) {
        return ferr(d->ctx, "a scope names no public key");
      }
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (members != 1) {
    return ferr(d->ctx, "a scope is empty");
  }
  return 0;
}

static int decode_scopes(dec *d, const uint8_t *p, uint32_t n,
                         uint32_t field, bsc_scope **out, uint32_t *nout) {
  uint32_t count;
  if (count_field(d->ctx, p, n, field, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_KEYS) {
    return ferr(d->ctx, "too many scopes");
  }
  *out = bsc_alloc_array(d->ctx, count ? count : 1u, sizeof(bsc_scope));
  if (!*out) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  uint32_t i = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != field) {
      continue;
    }
    if (want(d->ctx, &f, 2) < 0 ||
        decode_scope(d, f.p, f.len, &(*out)[i++]) < 0) {
      return -1;
    }
  }
  if (rc < 0) {
    return -1;
  }
  *nout = i;
  return 0;
}

static int decode_rule(dec *d, const uint8_t *p, uint32_t n, int has_head,
                       bsc_rule *out) {
  uint32_t nbody, nexpr;
  if (count_field(d->ctx, p, n, 2, &nbody) < 0 ||
      count_field(d->ctx, p, n, 3, &nexpr) < 0) {
    return -1;
  }
  if (nbody > BSC_MAX_BODY || nexpr > BSC_MAX_EXPRS) {
    return ferr(d->ctx, "a rule is larger than this engine accepts");
  }
  out->body = bsc_alloc_array(d->ctx, nbody ? nbody : 1u, sizeof(bsc_pred));
  out->exprs = bsc_alloc_array(d->ctx, nexpr ? nexpr : 1u, sizeof(bsc_expr));
  if (!out->body || !out->exprs) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, heads = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    switch (f.field) {
    case 1:
      if (want(d->ctx, &f, 2) < 0 || heads++) {
        return ferr(d->ctx, "a rule's head is malformed");
      }
      if (decode_pred(d, f.p, f.len, 1, &out->head) < 0) {
        return -1;
      }
      break;
    case 2:
      if (want(d->ctx, &f, 2) < 0 ||
          decode_pred(d, f.p, f.len, 1, &out->body[out->nbody++]) < 0) {
        return -1;
      }
      break;
    case 3:
      if (want(d->ctx, &f, 2) < 0 ||
          decode_expr(d, f.p, f.len, &out->exprs[out->nexprs++]) < 0) {
        return -1;
      }
      break;
    default:
      break;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!heads) {
    return ferr(d->ctx, "a rule has no head");
  }
  /* A check's query carries a head the evaluation ignores (its name is
   * independent of every fact name: sample test016). */
  out->has_head = has_head;
  return decode_scopes(d, p, n, 4, &out->scopes, &out->nscopes);
}

static int decode_queries(dec *d, const uint8_t *p, uint32_t n,
                          bsc_rule **out, uint32_t *nout) {
  uint32_t count;
  if (count_field(d->ctx, p, n, 1, &count) < 0) {
    return -1;
  }
  if (count == 0 || count > BSC_MAX_QUERIES) {
    return ferr(d->ctx, "a check has no query, or too many");
  }
  *out = bsc_alloc_array(d->ctx, count, sizeof(bsc_rule));
  if (!*out) {
    return -1;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  uint32_t i = 0;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != 1) {
      continue;
    }
    if (want(d->ctx, &f, 2) < 0 ||
        decode_rule(d, f.p, f.len, 0, &(*out)[i++]) < 0) {
      return -1;
    }
  }
  if (rc < 0) {
    return -1;
  }
  *nout = i;
  return 0;
}

static int decode_check(dec *d, const uint8_t *p, uint32_t n,
                        bsc_check *out) {
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_kind = 0;
  out->kind = BSC_CHECK_IF;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field == 2) {
      if (want(d->ctx, &f, 0) < 0 || has_kind++ || f.u > 2u) {
        return ferr(d->ctx, "a check's kind is malformed");
      }
      out->kind = (uint32_t)f.u;
    }
  }
  if (rc < 0) {
    return -1;
  }
  return decode_queries(d, p, n, &out->queries, &out->nqueries);
}

/* ---- the block -------------------------------------------------------- */
static int add_block_symbols(dec *d, const uint8_t *p, uint32_t n) {
  bsc_tables *t = d->t;
  uint32_t count;
  if (count_field(d->ctx, p, n, 1, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_SYMBOLS) {
    return ferr(d->ctx, "a block declares more symbols than this engine "
                        "accepts");
  }
  if (d->third_party) {
    d->local_syms = bsc_alloc_array(d->ctx, count ? count : 1u,
                                    sizeof(uint32_t));
    if (!d->local_syms) {
      return -1;
    }
    t->gen++;
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != 1) {
      continue;
    }
    if (want(d->ctx, &f, 2) < 0) {
      return -1;
    }
    if (!bsc_utf8_valid(f.p, f.len)) {
      return ferr(d->ctx, "a symbol is not UTF-8");
    }
    uint32_t id;
    if (bsc_intern(t->in, f.p, f.len, &id) < 0) {
      return -1;
    }
    if (id < BSC_DEFAULT_SYMBOLS) {
      return bsc_fail(d->ctx, BSC_E_FORMAT, "SymbolTableOverlap",
                      "a block declares a default symbol");
    }
    if (d->third_party) {
      if (grow_ids(d->ctx, &t->mark, &t->mark_cap, id) < 0) {
        return -1;
      }
      if (t->mark[id] == t->gen) {
        return bsc_fail(d->ctx, BSC_E_FORMAT, "SymbolTableOverlap",
                        "a block declares a symbol twice");
      }
      t->mark[id] = t->gen;
      d->local_syms[d->nlocal_syms++] = id;
    } else {
      if (token_index_of(t, id) >= 0) {
        return bsc_fail(d->ctx, BSC_E_FORMAT, "SymbolTableOverlap",
                        "a block declares a symbol the token already has");
      }
      if (token_sym_add(t, id) < 0) {
        return -1;
      }
    }
  }
  return rc;
}

static int add_block_keys(dec *d, const uint8_t *p, uint32_t n) {
  bsc_tables *t = d->t;
  uint32_t count;
  if (count_field(d->ctx, p, n, 8, &count) < 0) {
    return -1;
  }
  if (count > BSC_MAX_KEYS) {
    return ferr(d->ctx, "a block declares too many public keys");
  }
  if (d->third_party) {
    d->local_keys = bsc_alloc_array(d->ctx, count ? count : 1u,
                                    sizeof(uint32_t));
    if (!d->local_keys) {
      return -1;
    }
  }
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc;
  while ((rc = bsc_pb_next(d->ctx, &r, &f)) == 1) {
    if (f.field != 8) {
      continue;
    }
    bsc_pubkey k;
    uint32_t idx;
    if (want(d->ctx, &f, 2) < 0 ||
        bsc_decode_pubkey(d->ctx, f.p, f.len, &k) < 0 ||
        bsc_keytab_add(d->ctx, t->keys, &k, &idx) < 0) {
      return -1;
    }
    uint32_t *list = d->third_party ? d->local_keys : t->token_keys;
    uint32_t nlist = d->third_party ? d->nlocal_keys : t->ntoken_keys;
    for (uint32_t i = 0; i < nlist; i++) {
      if (list[i] == idx) {
        return bsc_fail(d->ctx, BSC_E_FORMAT, "PublicKeyTableOverlap",
                        "a block declares a public key already in the "
                        "table");
      }
    }
    if (d->third_party) {
      d->local_keys[d->nlocal_keys++] = idx;
    } else if (token_key_add(t, idx) < 0) {
      return -1;
    }
  }
  return rc;
}

static int decode_block_bytes(dec *d, const uint8_t *p, uint32_t n,
                              bsc_block *out) {
  bsc_ctx *ctx = d->ctx;
  uint32_t counts[9] = { 0 };
  bsc_rd r = { p, n, 0 };
  bsc_field f;
  int rc, has_version = 0, has_context = 0;
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    if (f.field < 9) {
      counts[f.field]++;
    }
    if (f.field == 3) {
      if (want(ctx, &f, 0) < 0 || has_version++) {
        return ferr(ctx, "a block's version is malformed");
      }
      if (f.u < BSC_MIN_VERSION || f.u > BSC_MAX_VERSION) {
        return bsc_fail(ctx, BSC_E_FORMAT, "Version",
                        "a block's Datalog version is outside 3..6");
      }
      out->version = (uint32_t)f.u;
    } else if (f.field == 2) {
      if (want(ctx, &f, 2) < 0 || has_context++) {
        return ferr(ctx, "a block's context is malformed");
      }
      if (!bsc_utf8_valid(f.p, f.len)) {
        return ferr(ctx, "a block's context is not UTF-8");
      }
      out->context = f.p;
      out->context_len = f.len;
      out->has_context = 1;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (!has_version) {
    return bsc_fail(ctx, BSC_E_FORMAT, "Version",
                    "a block names no Datalog version");
  }
  if (counts[4] > BSC_MAX_ITEMS || counts[5] > BSC_MAX_ITEMS ||
      counts[6] > BSC_MAX_ITEMS) {
    return ferr(ctx, "a block holds more facts, rules or checks than this "
                     "engine accepts");
  }
  if (add_block_symbols(d, p, n) < 0 || add_block_keys(d, p, n) < 0) {
    return -1;
  }
  out->facts = bsc_alloc_array(ctx, counts[4] ? counts[4] : 1u,
                               sizeof(bsc_pred));
  out->rules = bsc_alloc_array(ctx, counts[5] ? counts[5] : 1u,
                               sizeof(bsc_rule));
  out->checks = bsc_alloc_array(ctx, counts[6] ? counts[6] : 1u,
                                sizeof(bsc_check));
  if (!out->facts || !out->rules || !out->checks) {
    return -1;
  }
  r.pos = 0;
  while ((rc = bsc_pb_next(ctx, &r, &f)) == 1) {
    switch (f.field) {
    case 4: {
      if (want(ctx, &f, 2) < 0) {
        return -1;
      }
      bsc_rd fr = { f.p, f.len, 0 };
      bsc_field g;
      int frc, preds = 0;
      bsc_pred *fact = &out->facts[out->nfacts++];
      while ((frc = bsc_pb_next(ctx, &fr, &g)) == 1) {
        if (g.field == 1) {
          if (want(ctx, &g, 2) < 0 || preds++ ||
              decode_pred(d, g.p, g.len, 0, fact) < 0) {
            return ferr(ctx, "a fact is malformed");
          }
        }
      }
      if (frc < 0) {
        return -1;
      }
      if (!preds) {
        return ferr(ctx, "a fact has no predicate");
      }
      break;
    }
    case 5:
      if (want(ctx, &f, 2) < 0 ||
          decode_rule(d, f.p, f.len, 1, &out->rules[out->nrules++]) < 0) {
        return -1;
      }
      break;
    case 6:
      if (want(ctx, &f, 2) < 0 ||
          decode_check(d, f.p, f.len, &out->checks[out->nchecks++]) < 0) {
        return -1;
      }
      break;
    default:
      break;
    }
  }
  if (rc < 0) {
    return -1;
  }
  if (decode_scopes(d, p, n, 7, &out->scopes, &out->nscopes) < 0) {
    return -1;
  }
  /* A block whose contents need a NEWER version than it declares is NOT
   * refused: the reference implementation (`@biscuit-auth/biscuit-wasm`
   * 0.6.0) declares 3.0 for blocks holding arrays, maps and `.get()`, which
   * are 3.3 features, and those tokens must verify here. The declared
   * version is still held to 3..6 above, which is what the specification
   * says an implementation MUST refuse; minting writes the version the
   * contents need (bsc_block_required_version()). */
  return 0;
}

int bsc_decode_block(bsc_tables *t, const bsc_signed_block *sb,
                     uint32_t index, bsc_block *out) {
  dec d;
  memset(&d, 0, sizeof(d));
  memset(out, 0, sizeof(*out));
  d.t = t;
  d.ctx = t->ctx;
  d.third_party = sb->has_external;
  if (sb->has_external) {
    if (index == 0) {
      return ferr(t->ctx, "the authority block carries an external "
                          "signature");
    }
    out->external = 1;
    if (bsc_keytab_add(t->ctx, t->keys, &sb->ext_key,
                       &out->external_key) < 0) {
      return -1;
    }
  }
  if (decode_block_bytes(&d, sb->data, sb->data_len, out) < 0) {
    return -1;
  }
  if (out->external && out->version < 5u) {
    return bsc_fail(t->ctx, BSC_E_FORMAT, "Version",
                    "a third-party block's Datalog version is below 3.2");
  }
  return 0;
}

/* ---- the version a block's contents need ----------------------------- */
static uint32_t vmax(uint32_t a, uint32_t b) {
  return a > b ? a : b;
}

static uint32_t term_version(const bsc_term *t) {
  switch (t->type) {
  case BSC_T_NULL:
  case BSC_T_ARRAY:
  case BSC_T_MAP:
    return 6u;
  case BSC_T_SET: {
    uint32_t v = 3u;
    for (uint32_t i = 0; i < t->v.list.n; i++) {
      v = vmax(v, term_version(&t->v.list.items[i]));
    }
    return v;
  }
  default:
    return 3u;
  }
}

static uint32_t ops_version(const bsc_op *ops, uint32_t n) {
  uint32_t v = 3u;
  for (uint32_t i = 0; i < n; i++) {
    const bsc_op *op = &ops[i];
    switch (op->kind) {
    case BSC_OP_VALUE:
      v = vmax(v, term_version(&op->value));
      break;
    case BSC_OP_UNARY:
      if (op->code == BSC_U_TYPEOF || op->code == BSC_U_FFI) {
        v = vmax(v, 6u);
      }
      break;
    case BSC_OP_BINARY:
      if (op->code == BSC_B_NE || op->code == BSC_B_BITAND ||
          op->code == BSC_B_BITOR || op->code == BSC_B_BITXOR) {
        v = vmax(v, 4u);
      } else if (op->code >= BSC_B_HEQ) {
        v = vmax(v, 6u);
      }
      break;
    case BSC_OP_CLOSURE:
      v = vmax(v, 6u);
      v = vmax(v, ops_version(op->closure->ops, op->closure->nops));
      break;
    default:
      break;
    }
  }
  return v;
}

static uint32_t pred_version(const bsc_pred *p) {
  uint32_t v = 3u;
  for (uint32_t i = 0; i < p->nterms; i++) {
    v = vmax(v, term_version(&p->terms[i]));
  }
  return v;
}

static uint32_t rule_version(const bsc_rule *r) {
  uint32_t v = r->nscopes ? 4u : 3u;
  if (r->has_head) {
    v = vmax(v, pred_version(&r->head));
  }
  for (uint32_t i = 0; i < r->nbody; i++) {
    v = vmax(v, pred_version(&r->body[i]));
  }
  for (uint32_t i = 0; i < r->nexprs; i++) {
    v = vmax(v, ops_version(r->exprs[i].ops, r->exprs[i].nops));
  }
  return v;
}

uint32_t bsc_block_required_version(const bsc_block *b) {
  uint32_t v = b->nscopes ? 4u : 3u;
  if (b->external) {
    v = vmax(v, 5u);
  }
  for (uint32_t i = 0; i < b->nfacts; i++) {
    v = vmax(v, pred_version(&b->facts[i]));
  }
  for (uint32_t i = 0; i < b->nrules; i++) {
    v = vmax(v, rule_version(&b->rules[i]));
  }
  for (uint32_t i = 0; i < b->nchecks; i++) {
    const bsc_check *c = &b->checks[i];
    if (c->kind == BSC_CHECK_ALL) {
      v = vmax(v, 4u);
    } else if (c->kind == BSC_CHECK_REJECT) {
      v = vmax(v, 6u);
    }
    for (uint32_t q = 0; q < c->nqueries; q++) {
      v = vmax(v, rule_version(&c->queries[q]));
    }
  }
  return v;
}

/* ---- encoding --------------------------------------------------------- */
typedef struct {
  bsc_tables *t;
  bsc_ctx *ctx;
  bsc_buf new_syms;       /* the block's `symbols` field, as it grows */
  bsc_buf new_keys;       /* its `publicKeys` field */
} enc;

static int enc_sym(enc *e, uint32_t id, uint64_t *idx) {
  int64_t have = token_index_of(e->t, id);
  if (have >= 0) {
    *idx = (uint64_t)have;
    return 0;
  }
  const bsc_str *s = bsc_intern_get(e->t->in, id);
  if (!s) {
    return bsc_fail(e->ctx, BSC_E_INTERNAL, NULL, "an unknown symbol id");
  }
  if (bsc_pb_bytes(&e->new_syms, 1, s->p, s->len) < 0 ||
      token_sym_add(e->t, id) < 0) {
    return -1;
  }
  *idx = BSC_SYMBOL_OFFSET + e->t->token_syms.n - 1u;
  return 0;
}

static int enc_pubkey(bsc_buf *b, const bsc_pubkey *k) {
  return bsc_pb_uint(b, 1, k->alg) < 0 ? -1 :
         bsc_pb_bytes(b, 2, k->key, k->len);
}

static int enc_key(enc *e, uint32_t keyidx, uint64_t *idx) {
  for (uint32_t i = 0; i < e->t->ntoken_keys; i++) {
    if (e->t->token_keys[i] == keyidx) {
      *idx = i;
      return 0;
    }
  }
  bsc_buf kb;
  bsc_buf_init(&kb, e->ctx);
  if (enc_pubkey(&kb, &e->t->keys->keys[keyidx]) < 0 ||
      bsc_pb_bytes(&e->new_keys, 8, kb.p, kb.len) < 0 ||
      token_key_add(e->t, keyidx) < 0) {
    return -1;
  }
  *idx = e->t->ntoken_keys - 1u;
  return 0;
}

static int enc_term(enc *e, bsc_buf *b, const bsc_term *t);

static int enc_list(enc *e, bsc_buf *b, const bsc_term *t) {
  for (uint32_t i = 0; i < t->v.list.n; i++) {
    bsc_buf one;
    bsc_buf_init(&one, e->ctx);
    if (enc_term(e, &one, &t->v.list.items[i]) < 0 ||
        bsc_pb_bytes(b, 1, one.p, one.len) < 0) {
      return -1;
    }
  }
  return 0;
}

static int enc_term(enc *e, bsc_buf *b, const bsc_term *t) {
  uint64_t idx;
  switch (t->type) {
  case BSC_T_VAR:
    return enc_sym(e, t->v.id, &idx) < 0 ? -1 : bsc_pb_uint(b, 1, idx);
  case BSC_T_INT:
    return bsc_pb_uint(b, 2, (uint64_t)t->v.i);
  case BSC_T_STR:
    return enc_sym(e, t->v.id, &idx) < 0 ? -1 : bsc_pb_uint(b, 3, idx);
  case BSC_T_DATE:
    return bsc_pb_uint(b, 4, t->v.date);
  case BSC_T_BYTES:
    return bsc_pb_bytes(b, 5, t->v.bytes.p, t->v.bytes.len);
  case BSC_T_BOOL:
    return bsc_pb_uint(b, 6, t->v.b ? 1u : 0u);
  case BSC_T_NULL:
    return bsc_pb_bytes(b, 8, NULL, 0);
  case BSC_T_SET:
  case BSC_T_ARRAY: {
    bsc_buf inner;
    bsc_buf_init(&inner, e->ctx);
    if (enc_list(e, &inner, t) < 0) {
      return -1;
    }
    return bsc_pb_bytes(b, t->type == BSC_T_SET ? 7u : 9u, inner.p,
                        inner.len);
  }
  case BSC_T_MAP: {
    bsc_buf inner;
    bsc_buf_init(&inner, e->ctx);
    for (uint32_t i = 0; i < t->v.map.n; i++) {
      const bsc_mapent *m = &t->v.map.ents[i];
      bsc_buf key, val, ent;
      bsc_buf_init(&key, e->ctx);
      bsc_buf_init(&val, e->ctx);
      bsc_buf_init(&ent, e->ctx);
      if (m->key.type == BSC_T_INT) {
        if (bsc_pb_uint(&key, 1, (uint64_t)m->key.v.i) < 0) {
          return -1;
        }
      } else if (enc_sym(e, m->key.v.id, &idx) < 0 ||
                 bsc_pb_uint(&key, 2, idx) < 0) {
        return -1;
      }
      if (enc_term(e, &val, &m->val) < 0 ||
          bsc_pb_bytes(&ent, 1, key.p, key.len) < 0 ||
          bsc_pb_bytes(&ent, 2, val.p, val.len) < 0 ||
          bsc_pb_bytes(&inner, 1, ent.p, ent.len) < 0) {
        return -1;
      }
    }
    return bsc_pb_bytes(b, 10, inner.p, inner.len);
  }
  default:
    return bsc_fail(e->ctx, BSC_E_INTERNAL, NULL, "an unknown term type");
  }
}

static int enc_pred(enc *e, bsc_buf *b, const bsc_pred *p) {
  uint64_t idx;
  if (enc_sym(e, p->name, &idx) < 0 || bsc_pb_uint(b, 1, idx) < 0) {
    return -1;
  }
  for (uint32_t i = 0; i < p->nterms; i++) {
    bsc_buf one;
    bsc_buf_init(&one, e->ctx);
    if (enc_term(e, &one, &p->terms[i]) < 0 ||
        bsc_pb_bytes(b, 2, one.p, one.len) < 0) {
      return -1;
    }
  }
  return 0;
}

static int enc_ops(enc *e, bsc_buf *b, uint32_t field, const bsc_op *ops,
                   uint32_t n) {
  for (uint32_t i = 0; i < n; i++) {
    const bsc_op *op = &ops[i];
    bsc_buf one, inner;
    bsc_buf_init(&one, e->ctx);
    bsc_buf_init(&inner, e->ctx);
    uint64_t idx;
    switch (op->kind) {
    case BSC_OP_VALUE:
      if (enc_term(e, &inner, &op->value) < 0 ||
          bsc_pb_bytes(&one, 1, inner.p, inner.len) < 0) {
        return -1;
      }
      break;
    case BSC_OP_UNARY:
    case BSC_OP_BINARY:
      if (bsc_pb_uint(&inner, 1, op->code) < 0) {
        return -1;
      }
      if (op->code == (op->kind == BSC_OP_UNARY ? BSC_U_FFI : BSC_B_FFI) &&
          (enc_sym(e, op->ffi, &idx) < 0 ||
           bsc_pb_uint(&inner, 2, idx) < 0)) {
        return -1;
      }
      if (bsc_pb_bytes(&one, op->kind == BSC_OP_UNARY ? 2u : 3u, inner.p,
                       inner.len) < 0) {
        return -1;
      }
      break;
    case BSC_OP_CLOSURE:
      for (uint32_t k = 0; k < op->closure->nparams; k++) {
        if (enc_sym(e, op->closure->params[k], &idx) < 0 ||
            bsc_pb_uint(&inner, 1, idx) < 0) {
          return -1;
        }
      }
      if (enc_ops(e, &inner, 2, op->closure->ops, op->closure->nops) < 0 ||
          bsc_pb_bytes(&one, 4, inner.p, inner.len) < 0) {
        return -1;
      }
      break;
    default:
      return bsc_fail(e->ctx, BSC_E_INTERNAL, NULL, "an unknown op");
    }
    if (bsc_pb_bytes(b, field, one.p, one.len) < 0) {
      return -1;
    }
  }
  return 0;
}

static int enc_scope(enc *e, bsc_buf *b, uint32_t field,
                     const bsc_scope *s) {
  bsc_buf one;
  bsc_buf_init(&one, e->ctx);
  if (s->kind == BSC_SCOPE_KEY) {
    uint64_t idx;
    if (enc_key(e, s->key, &idx) < 0 || bsc_pb_uint(&one, 2, idx) < 0) {
      return -1;
    }
  } else if (bsc_pb_uint(&one, 1, s->kind == BSC_SCOPE_PREVIOUS) < 0) {
    return -1;
  }
  return bsc_pb_bytes(b, field, one.p, one.len);
}

static int enc_rule(enc *e, bsc_buf *b, const bsc_rule *r,
                    uint32_t query_name) {
  bsc_buf head;
  bsc_buf_init(&head, e->ctx);
  if (r->has_head) {
    if (enc_pred(e, &head, &r->head) < 0) {
      return -1;
    }
  } else {
    /* A check's query is a Rule whose head the specification leaves to
     * the writer; `query` (default symbol 27) with no terms. */
    bsc_pred q = { query_name, NULL, 0 };
    if (enc_pred(e, &head, &q) < 0) {
      return -1;
    }
  }
  if (bsc_pb_bytes(b, 1, head.p, head.len) < 0) {
    return -1;
  }
  for (uint32_t i = 0; i < r->nbody; i++) {
    bsc_buf one;
    bsc_buf_init(&one, e->ctx);
    if (enc_pred(e, &one, &r->body[i]) < 0 ||
        bsc_pb_bytes(b, 2, one.p, one.len) < 0) {
      return -1;
    }
  }
  for (uint32_t i = 0; i < r->nexprs; i++) {
    bsc_buf one;
    bsc_buf_init(&one, e->ctx);
    if (enc_ops(e, &one, 1, r->exprs[i].ops, r->exprs[i].nops) < 0 ||
        bsc_pb_bytes(b, 3, one.p, one.len) < 0) {
      return -1;
    }
  }
  for (uint32_t i = 0; i < r->nscopes; i++) {
    if (enc_scope(e, b, 4, &r->scopes[i]) < 0) {
      return -1;
    }
  }
  return 0;
}

int bsc_encode_block(bsc_tables *t, const bsc_block *blk, bsc_buf *out) {
  enc e;
  memset(&e, 0, sizeof(e));
  e.t = t;
  e.ctx = t->ctx;
  bsc_buf_init(&e.new_syms, t->ctx);
  bsc_buf_init(&e.new_keys, t->ctx);
  bsc_buf body;
  bsc_buf_init(&body, t->ctx);
  const uint32_t query_name = 27u;   /* the default symbol `query` */
  for (uint32_t i = 0; i < blk->nfacts; i++) {
    bsc_buf p, f;
    bsc_buf_init(&p, t->ctx);
    bsc_buf_init(&f, t->ctx);
    if (enc_pred(&e, &p, &blk->facts[i]) < 0 ||
        bsc_pb_bytes(&f, 1, p.p, p.len) < 0 ||
        bsc_pb_bytes(&body, 4, f.p, f.len) < 0) {
      return -1;
    }
  }
  for (uint32_t i = 0; i < blk->nrules; i++) {
    bsc_buf r;
    bsc_buf_init(&r, t->ctx);
    if (enc_rule(&e, &r, &blk->rules[i], query_name) < 0 ||
        bsc_pb_bytes(&body, 5, r.p, r.len) < 0) {
      return -1;
    }
  }
  for (uint32_t i = 0; i < blk->nchecks; i++) {
    const bsc_check *c = &blk->checks[i];
    bsc_buf cb;
    bsc_buf_init(&cb, t->ctx);
    for (uint32_t q = 0; q < c->nqueries; q++) {
      bsc_buf r;
      bsc_buf_init(&r, t->ctx);
      if (enc_rule(&e, &r, &c->queries[q], query_name) < 0 ||
          bsc_pb_bytes(&cb, 1, r.p, r.len) < 0) {
        return -1;
      }
    }
    if (c->kind != BSC_CHECK_IF && bsc_pb_uint(&cb, 2, c->kind) < 0) {
      return -1;
    }
    if (bsc_pb_bytes(&body, 6, cb.p, cb.len) < 0) {
      return -1;
    }
  }
  for (uint32_t i = 0; i < blk->nscopes; i++) {
    if (enc_scope(&e, &body, 7, &blk->scopes[i]) < 0) {
      return -1;
    }
  }
  if (bsc_buf_put(out, e.new_syms.p, e.new_syms.len) < 0) {
    return -1;
  }
  if (blk->has_context &&
      bsc_pb_bytes(out, 2, blk->context, blk->context_len) < 0) {
    return -1;
  }
  uint32_t version = bsc_block_required_version(blk);
  if (bsc_pb_uint(out, 3, version) < 0 ||
      bsc_buf_put(out, body.p, body.len) < 0 ||
      bsc_buf_put(out, e.new_keys.p, e.new_keys.len) < 0) {
    return -1;
  }
  return 0;
}

static int enc_signed_block(bsc_ctx *ctx, bsc_buf *b,
                            const bsc_signed_block *sb) {
  bsc_buf key;
  bsc_buf_init(&key, ctx);
  if (bsc_pb_bytes(b, 1, sb->data, sb->data_len) < 0 ||
      enc_pubkey(&key, &sb->next_key) < 0 ||
      bsc_pb_bytes(b, 2, key.p, key.len) < 0 ||
      bsc_pb_bytes(b, 3, sb->sig, sb->sig_len) < 0) {
    return -1;
  }
  if (sb->has_external) {
    bsc_buf ext, ek;
    bsc_buf_init(&ext, ctx);
    bsc_buf_init(&ek, ctx);
    if (bsc_pb_bytes(&ext, 1, sb->ext_sig, sb->ext_sig_len) < 0 ||
        enc_pubkey(&ek, &sb->ext_key) < 0 ||
        bsc_pb_bytes(&ext, 2, ek.p, ek.len) < 0 ||
        bsc_pb_bytes(b, 4, ext.p, ext.len) < 0) {
      return -1;
    }
  }
  if (sb->sig_version && bsc_pb_uint(b, 5, sb->sig_version) < 0) {
    return -1;
  }
  return 0;
}

int bsc_encode_token(bsc_ctx *ctx, const bsc_token *tok, bsc_buf *out) {
  if (tok->has_root_key_id && bsc_pb_uint(out, 1, tok->root_key_id) < 0) {
    return -1;
  }
  for (uint32_t i = 0; i < tok->nblocks; i++) {
    bsc_buf sb;
    bsc_buf_init(&sb, ctx);
    if (enc_signed_block(ctx, &sb, &tok->blocks[i]) < 0 ||
        bsc_pb_bytes(out, i == 0 ? 2u : 3u, sb.p, sb.len) < 0) {
      return -1;
    }
  }
  bsc_buf proof;
  bsc_buf_init(&proof, ctx);
  if (bsc_pb_bytes(&proof, tok->sealed ? 2u : 1u, tok->proof,
                   tok->proof_len) < 0) {
    return -1;
  }
  return bsc_pb_bytes(out, 4, proof.p, proof.len);
}
