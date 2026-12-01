// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_api.c
 *
 * The engine's entry points (bsc_api.h): each sets up a call (its arena,
 * interner, key table and token tables), does its work, renders the answer
 * as JSON and copies it out of the arena before the arena is released.
 */
#include "bsc_api.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  bsc_ctx ctx;
  bsc_interner in;
  bsc_keytab keys;
  bsc_tables t;
  bsc_token tok;
  bsc_block *blocks;
} bsc_call;

static int call_init(bsc_call *c) {
  memset(c, 0, sizeof(*c));
  bsc_ctx_init(&c->ctx);
  if (bsc_intern_init(&c->in, &c->ctx) < 0) {
    return -1;
  }
  return bsc_tables_init(&c->t, &c->ctx, &c->in, &c->keys);
}

static char *out_of_arena(bsc_buf *b) {
  if (b->failed) {
    return NULL;
  }
  char *out = malloc(b->len + 1u);
  if (!out) {
    return NULL;
  }
  if (b->len) {
    memcpy(out, b->p, b->len);
  }
  out[b->len] = '\0';
  return out;
}

void bsc_result_free(char *result) {
  free(result);
}

/* The recorded error, as the JSON object token_biscuit.ts reads. */
static int render_error(bsc_ctx *ctx, bsc_buf *b) {
  const char *detail = ctx->detail;
  size_t dlen = strlen(detail);
  switch (ctx->cat) {
  case BSC_E_FORMAT:
    bsc_buf_str(b, "{\"Format\":{");
    if (!strcmp(ctx->sub, "Signature")) {
      bsc_buf_str(b, "\"Signature\":{\"InvalidSignature\":");
      bsc_buf_json_string(b, (const uint8_t *)detail, dlen);
      bsc_buf_str(b, "}");
    } else {
      const char *sub = ctx->sub[0] ? ctx->sub : "DeserializationError";
      bsc_buf_json_string(b, (const uint8_t *)sub, strlen(sub));
      bsc_buf_byte(b, ':');
      bsc_buf_json_string(b, (const uint8_t *)detail, dlen);
    }
    return bsc_buf_str(b, "}}");
  case BSC_E_LANGUAGE:
    bsc_buf_str(b, "{\"Language\":{\"ParseError\":{\"errors\":[{"
                   "\"message\":");
    bsc_buf_json_string(b, (const uint8_t *)detail, dlen);
    bsc_buf_str(b, ",\"input\":");
    bsc_buf_json_string(b, (const uint8_t *)ctx->sub, strlen(ctx->sub));
    return bsc_buf_str(b, "}]}}}");
  case BSC_E_EXECUTION:
    bsc_buf_str(b, "{\"Execution\":");
    bsc_buf_json_string(b, (const uint8_t *)detail, dlen);
    return bsc_buf_byte(b, '}');
  case BSC_E_RUNLIMIT:
    bsc_buf_str(b, "{\"RunLimit\":");
    bsc_buf_json_string(b, (const uint8_t *)detail, dlen);
    return bsc_buf_byte(b, '}');
  case BSC_E_LOGIC:
    bsc_buf_str(b, "{\"FailedLogic\":");
    bsc_buf_put(b, ctx->logic.p, ctx->logic.len);
    return bsc_buf_byte(b, '}');
  default:
    bsc_buf_str(b, "{\"Internal\":");
    bsc_buf_json_string(b, (const uint8_t *)detail, dlen);
    return bsc_buf_byte(b, '}');
  }
}

/* Every refusal in one shape. The error is rendered into a fresh buffer
 * of a fresh arena when the call's own arena is what ran out. */
static char *refusal(bsc_call *c, const char *stage) {
  bsc_ctx spare;
  bsc_ctx *ctx = &c->ctx;
  if (ctx->cat == BSC_E_RUNLIMIT && !strcmp(ctx->detail, "Memory")) {
    bsc_ctx_init(&spare);
    spare.cat = ctx->cat;
    memcpy(spare.detail, ctx->detail, sizeof(spare.detail));
    ctx = &spare;
  }
  bsc_buf b;
  bsc_buf_init(&b, ctx);
  bsc_buf_str(&b, "{\"ok\":false,\"stage\":");
  bsc_buf_json_string(&b, (const uint8_t *)stage, strlen(stage));
  bsc_buf_str(&b, ",\"error\":");
  if (ctx->cat == BSC_OK) {
    bsc_fail(ctx, BSC_E_INTERNAL, NULL, "a refusal with no error");
  }
  render_error(ctx, &b);
  bsc_buf_byte(&b, '}');
  char *out = out_of_arena(&b);
  if (ctx == &spare) {
    bsc_ctx_free(&spare);
  }
  bsc_ctx_free(&c->ctx);
  return out;
}

static int root_key(bsc_ctx *ctx, uint32_t alg, const uint8_t *key,
                    size_t len, bsc_pubkey *out) {
  memset(out, 0, sizeof(*out));
  if ((alg != BSC_ALG_ED25519 && alg != BSC_ALG_P256) ||
      len > sizeof(out->key) ||
      (alg == BSC_ALG_ED25519 && len != 32u) ||
      (alg == BSC_ALG_P256 && len != 33u)) {
    return bsc_fail(ctx, BSC_E_KEY, NULL, "the root public key is unusable");
  }
  out->alg = alg;
  out->len = (uint32_t)len;
  memcpy(out->key, key, len);
  return 0;
}

/* The token text: decoded, its signature chain verified under the root
 * key, then every block's Datalog decoded in order. */
static int load_token(bsc_call *c, const char *token, size_t n,
                      const bsc_pubkey *root) {
  if (n > BSC_MAX_TOKEN_TEXT) {
    return bsc_fail(&c->ctx, BSC_E_FORMAT, "DeserializationError",
                    "the token is longer than this engine accepts");
  }
  uint8_t *raw;
  size_t rawlen;
  if (bsc_b64url_decode(&c->ctx, token, n, &raw, &rawlen) < 0 ||
      bsc_decode_token(&c->ctx, raw, rawlen, &c->tok) < 0 ||
      bsc_verify_token(&c->ctx, &c->tok, root) < 0) {
    return -1;
  }
  c->blocks = bsc_alloc_array(&c->ctx, c->tok.nblocks, sizeof(bsc_block));
  if (!c->blocks) {
    return -1;
  }
  for (uint32_t i = 0; i < c->tok.nblocks; i++) {
    if (bsc_decode_block(&c->t, &c->tok.blocks[i], i, &c->blocks[i]) < 0) {
      return -1;
    }
  }
  return 0;
}

static void json_pubkey(bsc_buf *b, const bsc_pubkey *k) {
  bsc_buf_byte(b, '"');
  bsc_buf_str(b, k->alg == BSC_ALG_P256 ? "secp256r1/" : "ed25519/");
  bsc_buf_hex(b, k->key, k->len);
  bsc_buf_byte(b, '"');
}

static void json_revocation_ids(bsc_buf *b, const bsc_token *tok) {
  bsc_buf_str(b, "\"revocationIds\":[");
  for (uint32_t i = 0; i < tok->nblocks; i++) {
    if (i) {
      bsc_buf_byte(b, ',');
    }
    bsc_buf_byte(b, '"');
    bsc_buf_hex(b, tok->blocks[i].sig, tok->blocks[i].sig_len);
    bsc_buf_byte(b, '"');
  }
  bsc_buf_byte(b, ']');
}

char *bsc_inspect(const char *token, size_t token_len, uint32_t root_alg,
                  const uint8_t *root_key_bytes, size_t root_key_len) {
  bsc_call c;
  bsc_pubkey root;
  if (call_init(&c) < 0) {
    return refusal(&c, "library");
  }
  if (root_key(&c.ctx, root_alg, root_key_bytes, root_key_len, &root) < 0) {
    return refusal(&c, "key");
  }
  if (load_token(&c, token, token_len, &root) < 0) {
    return refusal(&c, "parse");
  }
  bsc_buf b;
  bsc_buf_init(&b, &c.ctx);
  bsc_buf_str(&b, "{\"ok\":true,\"blocks\":");
  bsc_buf_u64(&b, c.tok.nblocks);
  bsc_buf_str(&b, ",\"sealed\":");
  bsc_buf_str(&b, c.tok.sealed ? "true" : "false");
  if (c.tok.has_root_key_id) {
    bsc_buf_str(&b, ",\"rootKeyId\":");
    bsc_buf_u64(&b, c.tok.root_key_id);
  }
  bsc_buf_byte(&b, ',');
  json_revocation_ids(&b, &c.tok);
  bsc_buf_str(&b, ",\"blockInfo\":[");
  for (uint32_t i = 0; i < c.tok.nblocks; i++) {
    const bsc_signed_block *sb = &c.tok.blocks[i];
    const bsc_block *blk = &c.blocks[i];
    bsc_buf_str(&b, i ? ",{" : "{");
    bsc_buf_str(&b, "\"version\":");
    bsc_buf_u64(&b, blk->version);
    bsc_buf_str(&b, ",\"signatureVersion\":");
    bsc_buf_u64(&b, sb->sig_version);
    bsc_buf_str(&b, ",\"nextKey\":");
    json_pubkey(&b, &sb->next_key);
    bsc_buf_str(&b, ",\"external\":");
    if (sb->has_external) {
      json_pubkey(&b, &sb->ext_key);
    } else {
      bsc_buf_str(&b, "null");
    }
    bsc_buf_str(&b, ",\"facts\":");
    bsc_buf_u64(&b, blk->nfacts);
    bsc_buf_str(&b, ",\"rules\":");
    bsc_buf_u64(&b, blk->nrules);
    bsc_buf_str(&b, ",\"checks\":");
    bsc_buf_u64(&b, blk->nchecks);
    bsc_buf_byte(&b, '}');
  }
  bsc_buf_str(&b, "]}");
  char *out = out_of_arena(&b);
  bsc_ctx_free(&c.ctx);
  return out;
}

/* Sign a token whose blocks' data and next keys are set: block 0 by the
 * root secret, block i by the secret of block i-1's next key. */
static int sign_chain(bsc_ctx *ctx, bsc_token *tok, bsc_secret *root,
                      bsc_secret **next) {
  for (uint32_t i = 0; i < tok->nblocks; i++) {
    if (bsc_sign_block(ctx, i ? next[i - 1u] : root, tok, i) < 0) {
      return -1;
    }
  }
  return 0;
}

char *bsc_rebuild(const char *token, size_t token_len, uint32_t root_alg,
                  const uint8_t *root_key_bytes, size_t root_key_len,
                  const uint8_t *root_secret, size_t root_secret_len) {
  bsc_call c;
  bsc_pubkey root;
  if (call_init(&c) < 0) {
    return refusal(&c, "library");
  }
  if (root_key(&c.ctx, root_alg, root_key_bytes, root_key_len, &root) < 0) {
    return refusal(&c, "key");
  }
  /* The new root is of the old root's algorithm (root_alg), and each
   * block's new next key of the algorithm its old one had, so a rebuilt
   * token signs every block with the algorithm the original did. */
  bsc_secret *signer = bsc_secret_from_raw(&c.ctx, root_alg,
                                           root_secret, root_secret_len);
  if (!signer) {
    c.ctx.cat = BSC_OK;
    bsc_fail(&c.ctx, BSC_E_KEY, NULL, "the root secret is unusable");
    return refusal(&c, "key");
  }
  if (load_token(&c, token, token_len, &root) < 0) {
    bsc_secret_free(signer);
    return refusal(&c, "parse");
  }
  bsc_tables t2;
  bsc_token out;
  memset(&out, 0, sizeof(out));
  out.nblocks = c.tok.nblocks;
  out.blocks = bsc_alloc_array(&c.ctx, out.nblocks, sizeof(bsc_signed_block));
  bsc_secret **next = bsc_alloc_array(&c.ctx, out.nblocks,
                                      sizeof(bsc_secret *));
  int rc = (!out.blocks || !next ||
            bsc_tables_init(&t2, &c.ctx, &c.in, &c.keys) < 0) ? -1 : 0;
  for (uint32_t i = 0; rc == 0 && i < out.nblocks; i++) {
    if (c.blocks[i].external) {
      rc = bsc_fail(&c.ctx, BSC_E_FORMAT, "DeserializationError",
                    "a third-party block cannot be re-signed");
      break;
    }
    bsc_buf data;
    bsc_buf_init(&data, &c.ctx);
    next[i] = bsc_secret_generate(&c.ctx, c.tok.blocks[i].next_key.alg);
    if (bsc_encode_block(&t2, &c.blocks[i], &data) < 0 || !next[i] ||
        bsc_secret_public(&c.ctx, next[i], &out.blocks[i].next_key) < 0) {
      rc = -1;
      break;
    }
    out.blocks[i].data = data.p;
    out.blocks[i].data_len = (uint32_t)data.len;
  }
  uint8_t *proof = NULL;
  size_t prooflen = 0;
  if (rc == 0) {
    rc = sign_chain(&c.ctx, &out, signer, next);
  }
  if (rc == 0) {
    rc = bsc_secret_raw(&c.ctx, next[out.nblocks - 1u], &proof, &prooflen);
  }
  for (uint32_t i = 0; next && i < out.nblocks; i++) {
    bsc_secret_free(next[i]);
  }
  bsc_secret_free(signer);
  if (rc < 0) {
    return refusal(&c, "library");
  }
  out.proof = proof;
  out.proof_len = (uint32_t)prooflen;
  bsc_buf raw;
  bsc_buf_init(&raw, &c.ctx);
  bsc_buf b;
  bsc_buf_init(&b, &c.ctx);
  if (bsc_encode_token(&c.ctx, &out, &raw) < 0) {
    return refusal(&c, "library");
  }
  bsc_cleanse(proof, prooflen);
  bsc_buf_str(&b, "{\"ok\":true,\"value\":\"");
  bsc_b64url_encode(&b, raw.p, raw.len);
  bsc_buf_str(&b, "\",");
  json_revocation_ids(&b, &out);
  bsc_buf_byte(&b, '}');
  char *result = out_of_arena(&b);
  bsc_ctx_free(&c.ctx);
  return result;
}
