// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/fuzz/bsc_fuzz_driver.c
 *
 * A standalone random-mutation fuzzer for bsc_fuzz.c's targets (#2413), for
 * a compiler with no libFuzzer (gcc). AFL's havoc stage in miniature: each
 * round takes a seed, applies one to eight mutations (bit flips, byte
 * values, interesting integers, a deleted, duplicated or inserted run, a
 * splice with another seed, and an increment or decrement of a byte that
 * is likely a protobuf length), and hands the result to every target. A
 * crash is AddressSanitizer's or UBSan's to report; before each input is
 * run it is written to CRASH-FILE, so a crash leaves the input behind.
 *
 *   bsc_fuzz_driver SECONDS SEED CRASH-FILE SEED-FILE...
 *
 * Prints the number of executions on the last line.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define MAX_INPUT 16384u

static uint64_t rng_state;

static uint64_t rng(void) {
  /* xorshift64*: fast and reproducible from the seed. */
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return rng_state * 2685821657736338717ull;
}

static size_t below(size_t n) {
  return n ? (size_t)(rng() % n) : 0;
}

typedef struct {
  uint8_t *p;
  size_t n;
} seed;

static int load(const char *path, seed *s) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    return -1;
  }
  s->p = malloc(MAX_INPUT);
  s->n = s->p ? fread(s->p, 1, MAX_INPUT, f) : 0;
  fclose(f);
  return s->p ? 0 : -1;
}

static size_t mutate(uint8_t *buf, size_t n, const seed *seeds,
                     size_t nseeds) {
  static const int64_t interesting[] = { 0, 1, -1, 0x7f, 0x80, 0xff, 0x100,
                                         0x3ff, 0x400, 0x7fff, 0xffff,
                                         0x7fffffff, -128 };
  unsigned rounds = 1u + (unsigned)below(8);
  for (unsigned r = 0; r < rounds; r++) {
    size_t at = below(n);
    switch (below(9)) {
    case 0:
      if (n) {
        buf[at] ^= (uint8_t)(1u << below(8));
      }
      break;
    case 1:
      if (n) {
        buf[at] = (uint8_t)rng();
      }
      break;
    case 2:
      if (n) {
        buf[at] = (uint8_t)interesting[below(sizeof(interesting) /
                                             sizeof(interesting[0]))];
      }
      break;
    case 3: {   /* delete a run */
      size_t len = 1u + below(16);
      if (at + len <= n) {
        memmove(buf + at, buf + at + len, n - at - len);
        n -= len;
      }
      break;
    }
    case 4: {   /* duplicate a run */
      size_t len = 1u + below(16);
      if (at + len <= n && n + len <= MAX_INPUT) {
        memmove(buf + at + len, buf + at, n - at);
        n += len;
      }
      break;
    }
    case 5: {   /* insert random bytes */
      size_t len = 1u + below(8);
      if (n + len <= MAX_INPUT) {
        memmove(buf + at + len, buf + at, n - at);
        for (size_t i = 0; i < len; i++) {
          buf[at + i] = (uint8_t)rng();
        }
        n += len;
      }
      break;
    }
    case 6: {   /* splice with another seed */
      const seed *o = &seeds[below(nseeds)];
      size_t from = below(o->n);
      size_t len = below(o->n - from + 1u);
      if (at + len <= MAX_INPUT && o->n) {
        memcpy(buf + at, o->p + from, len);
        if (at + len > n) {
          n = at + len;
        }
      }
      break;
    }
    case 7:   /* nudge a probable length byte */
    case 8:
      if (n) {
        buf[at] = (uint8_t)(buf[at] + (below(2) ? 1 : 0xff));
      }
      break;
    default:
      break;
    }
  }
  return n;
}

int main(int argc, char **argv) {
  if (argc < 5) {
    fprintf(stderr, "usage: bsc_fuzz_driver SECONDS SEED CRASH SEED...\n");
    return 2;
  }
  double seconds = strtod(argv[1], NULL);
  rng_state = strtoull(argv[2], NULL, 10) | 1u;
  const char *crash = argv[3];
  size_t nseeds = (size_t)(argc - 4);
  seed *seeds = calloc(nseeds, sizeof(seed));
  for (size_t i = 0; seeds && i < nseeds; i++) {
    if (load(argv[4 + i], &seeds[i]) < 0) {
      fprintf(stderr, "bsc_fuzz_driver: cannot read %s\n", argv[4 + i]);
      return 2;
    }
  }
  uint8_t *buf = malloc(MAX_INPUT + 1u);
  if (!seeds || !buf) {
    return 2;
  }
  struct timespec start, now;
  clock_gettime(CLOCK_MONOTONIC, &start);
  uint64_t execs = 0;
  for (;;) {
    if ((execs & 63u) == 0) {
      clock_gettime(CLOCK_MONOTONIC, &now);
      double elapsed = (double)(now.tv_sec - start.tv_sec) +
                       (double)(now.tv_nsec - start.tv_nsec) / 1e9;
      if (elapsed >= seconds) {
        break;
      }
    }
    const seed *s = &seeds[below(nseeds)];
    size_t n = s->n;
    memcpy(buf + 1, s->p, n);
    if (execs & 1u) {
      n = mutate(buf + 1, n, seeds, nseeds);
    }
    buf[0] = (uint8_t)rng();
    FILE *f = fopen(crash, "wb");
    if (f) {
      fwrite(buf, 1, n + 1u, f);
      fclose(f);
    }
    LLVMFuzzerTestOneInput(buf, n + 1u);
    execs++;
  }
  remove(crash);
  printf("executions %llu\n", (unsigned long long)execs);
  for (size_t i = 0; i < nseeds; i++) {
    free(seeds[i].p);
  }
  free(seeds);
  free(buf);
  return 0;
}
