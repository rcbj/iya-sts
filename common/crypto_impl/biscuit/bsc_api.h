// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_api.h
 *
 * The engine's whole public surface (#2413). Every entry point takes plain
 * C values, runs in its own arena (bsc.h), holds no global state, and
 * answers a JSON document in memory from malloc() that the caller releases
 * with bsc_result_free(). They are reentrant: bsc_napi.c runs them on
 * libuv's thread pool, several at once. A NULL answer means malloc() itself
 * failed.
 *
 * Every answer is {"ok":true,...} or {"ok":false,"stage":S,"error":E}:
 * S is `key` (the caller's key is unusable), `parse` (the token did not
 * decode or verify), `build` (the caller's Datalog did not parse) or
 * `library`; E is the error in the shape gnap/token_biscuit.ts reads
 * ({"Format":...}, {"Language":...}, {"FailedLogic":...},
 * {"Execution":...}, {"RunLimit":...}).
 */
#ifndef BSC_API_H
#define BSC_API_H

#include <stddef.h>
#include <stdint.h>

#include "bsc.h"

/* Decode and verify a token; describe its blocks. */
char *bsc_inspect(const char *token, size_t token_len, uint32_t root_alg,
                  const uint8_t *root_key, size_t root_key_len);

/* Decode and verify a token, then make a NEW token from the same Datalog:
 * every block re-encoded by this engine, signed in a fresh chain whose
 * root is `root_secret` (an Ed25519 secret's 32 bytes). For tests: it is
 * the encoder and the signer under a token this engine did not write. */
char *bsc_rebuild(const char *token, size_t token_len, uint32_t root_alg,
                  const uint8_t *root_key, size_t root_key_len,
                  const uint8_t *root_secret, size_t root_secret_len);

void bsc_result_free(char *result);

#endif
