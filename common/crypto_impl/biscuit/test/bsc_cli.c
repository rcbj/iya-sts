// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/test/bsc_cli.c
 *
 * A command-line front for the Biscuit engine, for its TESTS only (#2413):
 * tests/biscuit_native_sanitized.js builds it with AddressSanitizer and
 * UBSan in the tests image and runs the official samples and the service's
 * own tokens through it, so the engine's memory safety is checked on the
 * same inputs its conformance is. It is never built into an image the
 * service runs from.
 *
 *   bsc_cli inspect   TOKEN-FILE ALG KEY-HEX
 *   bsc_cli rebuild   TOKEN-FILE ALG KEY-HEX SECRET-HEX
 *   bsc_cli authorize TOKEN-FILE ALG KEY-HEX AUTHORIZER-FILE [QUERY...]
 *
 * TOKEN-FILE holds the token as base64url text; the answer is the engine's
 * JSON on stdout.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../bsc_api.h"

static char *slurp(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    return NULL;
  }
  size_t cap = 4096, n = 0;
  char *buf = malloc(cap);
  while (buf) {
    size_t got = fread(buf + n, 1, cap - n, f);
    n += got;
    if (n < cap) {
      break;
    }
    cap *= 2;
    char *more = realloc(buf, cap);
    if (!more) {
      free(buf);
      buf = NULL;
    }
    buf = more;
  }
  fclose(f);
  if (buf) {
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
      n--;
    }
    buf[n < cap ? n : cap - 1] = '\0';
  }
  *len = n;
  return buf;
}

static int unhex(const char *s, uint8_t *out, size_t cap, size_t *len) {
  size_t n = strlen(s);
  if (n % 2 || n / 2 > cap) {
    return -1;
  }
  for (size_t i = 0; i < n / 2; i++) {
    unsigned v;
    if (sscanf(s + 2 * i, "%2x", &v) != 1) {
      return -1;
    }
    out[i] = (uint8_t)v;
  }
  *len = n / 2;
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 5) {
    fprintf(stderr, "usage: bsc_cli inspect|rebuild|authorize ...\n");
    return 2;
  }
  size_t toklen = 0;
  char *tok = slurp(argv[2], &toklen);
  uint8_t key[64], secret[64];
  size_t keylen = 0, secretlen = 0;
  uint32_t alg = (uint32_t)strtoul(argv[3], NULL, 10);
  if (!tok || unhex(argv[4], key, sizeof(key), &keylen) < 0) {
    fprintf(stderr, "bsc_cli: unreadable arguments\n");
    free(tok);
    return 2;
  }
  char *out = NULL;
  if (!strcmp(argv[1], "inspect")) {
    out = bsc_inspect(tok, toklen, alg, key, keylen);
  } else if (!strcmp(argv[1], "rebuild") && argc >= 6 &&
             unhex(argv[5], secret, sizeof(secret), &secretlen) == 0) {
    out = bsc_rebuild(tok, toklen, alg, key, keylen, secret, secretlen);
  }
#ifdef BSC_CLI_AUTHORIZE
  else if (!strcmp(argv[1], "authorize") && argc >= 6) {
    size_t srclen = 0;
    char *src = slurp(argv[5], &srclen);
    bsc_limits lim = { 10000u, 100u, 2000000u, 0u };
    const char *const *queries = (const char *const *)(argv + 6);
    out = src ? bsc_authorize(tok, toklen, alg, key, keylen, src, srclen,
                              NULL, 0, queries, (size_t)(argc - 6), &lim) :
                NULL;
    free(src);
  }
#endif
  free(tok);
  if (!out) {
    fprintf(stderr, "bsc_cli: no answer\n");
    return 3;
  }
  printf("%s\n", out);
  bsc_result_free(out);
  return 0;
}
