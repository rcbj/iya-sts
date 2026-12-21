// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/fuzz/bsc_fuzz.c
 *
 * ---------------------------------------------------------------------------
 * THE BISCUIT ENGINE'S FUZZ TARGETS (#2413), for its tests only.
 *
 * One entry point, LLVMFuzzerTestOneInput(), so the same file is a libFuzzer
 * target (clang -fsanitize=fuzzer) and, built with -DBSC_FUZZ_DRIVER, a
 * standalone random-mutation fuzzer of its own (bsc_fuzz_driver.c) for a
 * compiler with no libFuzzer. Both run under AddressSanitizer and UBSan in
 * tests/biscuit_native_sanitized.js, for a bounded time, seeded with the
 * official samples and this service's own tokens.
 *
 * The first input byte picks the target; the rest is its input:
 *
 *   0  DECODER: the bytes as a serialized Biscuit — the outer message, every
 *      signed block's Datalog decoded WITHOUT the signature check (so the
 *      block decoder is reached by mutated bytes, which a verified path
 *      would refuse first), then the signature chain itself.
 *   1  TEXT: the bytes as token TEXT (base64url) through the public
 *      inspect() door.
 *   2  AUTHORIZER (when the engine has one): the bytes as a serialized
 *      Biscuit whose blocks are decoded unverified and loaded into a world,
 *      run to a fixpoint under small run limits, and authorized.
 *   3  DATALOG TEXT (when the engine has a parser): the bytes as an
 *      authorizer's source — what a resource server's attenuation block and
 *      the authorizer are written in — parsed, printed, encoded as a block,
 *      and run as a world of its own.
 * ---------------------------------------------------------------------------
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../bsc_api.h"

static const uint8_t ROOT[32] = {
  0x10, 0x55, 0xc7, 0x50, 0xb1, 0xa1, 0x50, 0x59, 0x37, 0xaf, 0x15, 0x37,
  0xc6, 0x26, 0xba, 0x32, 0x63, 0x99, 0x5c, 0x33, 0xa6, 0x47, 0x58, 0xaa,
  0xaf, 0xb1, 0x27, 0x5b, 0x03, 0x12, 0xe2, 0x84
};

static void decode_target(const uint8_t *p, size_t n, int run_world) {
  bsc_ctx ctx;
  bsc_interner in;
  bsc_keytab keys;
  bsc_tables t;
  bsc_token tok;
  memset(&keys, 0, sizeof(keys));
  bsc_ctx_init(&ctx);
  if (bsc_intern_init(&in, &ctx) < 0 ||
      bsc_tables_init(&t, &ctx, &in, &keys) < 0 ||
      bsc_decode_token(&ctx, p, n, &tok) < 0) {
    bsc_ctx_free(&ctx);
    return;
  }
  bsc_block *blocks = bsc_alloc_array(&ctx, tok.nblocks, sizeof(bsc_block));
  uint32_t decoded = 0;
  while (blocks && decoded < tok.nblocks &&
         bsc_decode_block(&t, &tok.blocks[decoded], decoded,
                          &blocks[decoded]) == 0) {
    decoded++;
  }
#ifdef BSC_HAVE_WORLD
  if (run_world && blocks && decoded == tok.nblocks) {
    bsc_limits lim = { 2000u, 20u, 50000u, 0u };
    bsc_world *w = bsc_world_new(&t, &lim);
    int ok = w != NULL;
    for (uint32_t i = 0; ok && i < decoded; i++) {
      ok = bsc_world_add_block(w, &blocks[i], i) == 0;
    }
    if (ok && bsc_world_run(w) == 0) {
      uint32_t policy;
      (void)bsc_world_authorize(w, &policy);
    }
  }
#else
  (void)run_world;
#endif
  bsc_pubkey root;
  memset(&root, 0, sizeof(root));
  root.alg = BSC_ALG_ED25519;
  root.len = 32;
  memcpy(root.key, ROOT, 32);
  ctx.cat = BSC_OK;
  (void)bsc_verify_token(&ctx, &tok, &root);
  bsc_ctx_free(&ctx);
}

#ifdef BSC_HAVE_WORLD
static void text_target(const uint8_t *p, size_t n) {
  bsc_ctx ctx;
  bsc_interner in;
  bsc_keytab keys;
  bsc_tables t;
  bsc_block blk;
  memset(&keys, 0, sizeof(keys));
  bsc_ctx_init(&ctx);
  if (bsc_intern_init(&in, &ctx) == 0 &&
      bsc_tables_init(&t, &ctx, &in, &keys) == 0 &&
      bsc_parse_block(&t, (const char *)p, n, NULL, 0, 1, &blk) == 0) {
    bsc_buf out;
    bsc_buf_init(&out, &ctx);
    bsc_print_block(&out, &t, &blk);
    bsc_buf enc;
    bsc_buf_init(&enc, &ctx);
    (void)bsc_encode_block(&t, &blk, &enc);
    bsc_limits lim = { 2000u, 20u, 50000u, 0u };
    bsc_world *w = bsc_world_new(&t, &lim);
    if (w && bsc_world_add_block(w, &blk, BSC_AUTH_BIT) == 0 &&
        bsc_world_run(w) == 0) {
      uint32_t policy;
      (void)bsc_world_authorize(w, &policy);
    }
  }
  bsc_ctx_free(&ctx);
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) {
    return 0;
  }
  uint8_t which = data[0];
  data++;
  size--;
  if (which % 4u == 0) {
    decode_target(data, size, 0);
  } else if (which % 4u == 1) {
    char *out = bsc_inspect((const char *)data, size, BSC_ALG_ED25519, ROOT,
                            sizeof(ROOT));
    bsc_result_free(out);
  } else if (which % 4u == 2) {
    decode_target(data, size, 1);
  } else {
#ifdef BSC_HAVE_WORLD
    text_target(data, size);
#endif
  }
  return 0;
}
