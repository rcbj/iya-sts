// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_napi.c
 *
 * ---------------------------------------------------------------------------
 * THE BISCUIT ENGINE AS A NODE ADDON (#2413), N-API (node_api.h) AND
 * NOTHING MORE, so one build serves the node the image carries.
 *
 *   mint(rootAlg, rootSecret, source, params)
 *   authorize(token, rootAlg, rootKey, source, params, queries, limits)
 *   attenuate(token, rootAlg, rootKey, source, params)
 *   inspect(token, rootAlg, rootKey)
 *   rebuild(token, rootAlg, rootKey, rootSecret)        (tests only)
 *
 * `params` is an array of [name, kind, value]: kind 's' a string, 'i' an
 * integer (a number or a BigInt), 'b' a boolean, 'd' a date (seconds since
 * the epoch). `limits` is { max_facts, max_iterations, max_time_micro,
 * max_ops }.
 *
 * Every function answers a Promise of the engine's JSON text, and the work
 * runs as napi_async_work on LIBUV'S THREAD POOL — the pattern
 * common/pq_native.js uses for post-quantum signing — so a token's Datalog
 * never runs on the event loop. The arguments are COPIED out of JavaScript
 * on the loop thread before the work is queued (the pool thread may touch
 * no JavaScript value), and a secret's copy is cleansed (OPENSSL_cleanse)
 * as soon as the engine returns, whether it succeeded or not.
 *
 * CANCELLATION: none is offered. A unit of work is bounded instead — by the
 * engine's caps and, for an authorization, by the caller's run limits:
 * max_time_micro is a wall-clock budget the engine checks inside rule
 * matching, on every expression operation, closure call and element a
 * quantifier or set operation visits, while a regular expression compiles
 * and runs, and once more before anything answers; max_ops bounds the same
 * expression work in units that do not depend on the clock. So a hostile
 * token holds a pool thread for about max_time_micro and no longer, and
 * nothing it computed after that is answered. (Until #2413's security
 * review the deadline was checked only in rule matching, the regex VM and
 * between fixpoint iterations, and a block of nested quantifiers ran for
 * seconds past a one-second budget: this paragraph said otherwise.)
 *
 * The symbols OpenSSL's functions resolve to are the node binary's own: the
 * addon links no libcrypto, so it uses the very library common/crypto.js
 * does.
 * ---------------------------------------------------------------------------
 */
#define NAPI_VERSION 8
#include <node_api.h>

#include <stdlib.h>
#include <string.h>

#include "bsc_api.h"

#define MAX_ARG_TEXT (1024u * 1024u)
#define MAX_PARAMS 4096u

typedef enum { JOB_INSPECT = 1, JOB_REBUILD, JOB_MINT, JOB_AUTHORIZE,
               JOB_ATTENUATE } job_kind;

typedef struct {
  job_kind kind;
  napi_async_work work;
  napi_deferred deferred;
  char *token;
  size_t token_len;
  uint32_t alg;
  uint8_t *key;
  size_t key_len;
  uint8_t *secret;
  size_t secret_len;
  char *source;
  size_t source_len;
  bsc_param *params;
  size_t nparams;
  char **queries;
  size_t nqueries;
  bsc_limits limits;
  char *result;
} job;

static void throw_type(napi_env env, const char *why) {
  napi_throw_type_error(env, NULL, why);
}

/* A string argument copied out as UTF-8, or NULL with a TypeError. */
static char *copy_string(napi_env env, napi_value v, size_t *len) {
  napi_valuetype t;
  if (napi_typeof(env, v, &t) != napi_ok || t != napi_string) {
    throw_type(env, "a string argument was expected");
    return NULL;
  }
  size_t n = 0;
  if (napi_get_value_string_utf8(env, v, NULL, 0, &n) != napi_ok ||
      n > MAX_ARG_TEXT) {
    throw_type(env, "a string argument is too long");
    return NULL;
  }
  char *s = malloc(n + 1u);
  if (!s) {
    throw_type(env, "out of memory");
    return NULL;
  }
  if (napi_get_value_string_utf8(env, v, s, n + 1u, &n) != napi_ok) {
    free(s);
    throw_type(env, "a string argument could not be read");
    return NULL;
  }
  *len = n;
  return s;
}

/* A Buffer or Uint8Array argument copied out, or NULL with a TypeError. */
static uint8_t *copy_bytes(napi_env env, napi_value v, size_t *len) {
  bool is_buf = false, is_ta = false;
  void *data = NULL;
  size_t n = 0;
  napi_is_buffer(env, v, &is_buf);
  if (is_buf) {
    napi_get_buffer_info(env, v, &data, &n);
  } else {
    napi_is_typedarray(env, v, &is_ta);
    if (is_ta) {
      napi_typedarray_type tt;
      napi_value ab;
      size_t off;
      napi_get_typedarray_info(env, v, &tt, &n, &data, &ab, &off);
      if (tt != napi_uint8_array) {
        is_ta = false;
      }
    }
  }
  if ((!is_buf && !is_ta) || n > 4096u) {
    throw_type(env, "a Buffer argument was expected");
    return NULL;
  }
  uint8_t *p = malloc(n ? n : 1u);
  if (!p) {
    throw_type(env, "out of memory");
    return NULL;
  }
  if (n) {
    memcpy(p, data, n);
  }
  *len = n;
  return p;
}

static int get_u32(napi_env env, napi_value v, uint32_t *out) {
  if (napi_get_value_uint32(env, v, out) != napi_ok) {
    throw_type(env, "an integer argument was expected");
    return -1;
  }
  return 0;
}

static int get_i64(napi_env env, napi_value v, int64_t *out) {
  napi_valuetype t;
  napi_typeof(env, v, &t);
  if (t == napi_bigint) {
    bool lossless = false;
    if (napi_get_value_bigint_int64(env, v, out, &lossless) != napi_ok ||
        !lossless) {
      throw_type(env, "an integer parameter is out of range");
      return -1;
    }
    return 0;
  }
  double d;
  if (t != napi_number || napi_get_value_double(env, v, &d) != napi_ok ||
      d != d || d < -9007199254740991.0 || d > 9007199254740991.0 ||
      d != (double)(int64_t)d) {
    throw_type(env, "an integer parameter must be a safe integer");
    return -1;
  }
  *out = (int64_t)d;
  return 0;
}

static void params_free(bsc_param *p, size_t n) {
  for (size_t i = 0; p && i < n; i++) {
    free((void *)p[i].name);
    free((void *)p[i].s);
  }
  free(p);
}

/* [[name, kind, value], ...] into bsc_param, copied. */
static int copy_params(napi_env env, napi_value v, job *j) {
  bool is_array = false;
  uint32_t n = 0;
  if (napi_is_array(env, v, &is_array) != napi_ok || !is_array ||
      napi_get_array_length(env, v, &n) != napi_ok || n > MAX_PARAMS) {
    throw_type(env, "parameters must be an array of [name, kind, value]");
    return -1;
  }
  j->params = calloc(n ? n : 1u, sizeof(bsc_param));
  if (!j->params) {
    throw_type(env, "out of memory");
    return -1;
  }
  for (uint32_t i = 0; i < n; i++) {
    napi_value entry, name, kind, value;
    bsc_param *p = &j->params[i];
    j->nparams = i + 1u;
    size_t klen = 0;
    char *k = NULL;
    if (napi_get_element(env, v, i, &entry) != napi_ok ||
        napi_get_element(env, entry, 0, &name) != napi_ok ||
        napi_get_element(env, entry, 1, &kind) != napi_ok ||
        napi_get_element(env, entry, 2, &value) != napi_ok ||
        !(p->name = copy_string(env, name, &p->name_len)) ||
        !(k = copy_string(env, kind, &klen))) {
      free(k);
      return -1;
    }
    int rc = 0;
    if (klen == 1 && k[0] == 's') {
      p->type = BSC_PARAM_STR;
      p->s = (const uint8_t *)copy_string(env, value, &p->slen);
      rc = p->s ? 0 : -1;
    } else if (klen == 1 && k[0] == 'i') {
      p->type = BSC_PARAM_INT;
      rc = get_i64(env, value, &p->i);
    } else if (klen == 1 && k[0] == 'd') {
      int64_t secs;
      p->type = BSC_PARAM_DATE;
      rc = get_i64(env, value, &secs);
      if (rc == 0 && secs < 0) {
        throw_type(env, "a date parameter is before 1970");
        rc = -1;
      }
      p->date = (uint64_t)secs;
    } else if (klen == 1 && k[0] == 'b') {
      bool b;
      p->type = BSC_PARAM_BOOL;
      if (napi_get_value_bool(env, value, &b) != napi_ok) {
        throw_type(env, "a boolean parameter was expected");
        rc = -1;
      }
      p->b = b ? 1 : 0;
    } else {
      throw_type(env, "a parameter's kind is one of s, i, b, d");
      rc = -1;
    }
    free(k);
    if (rc < 0) {
      return -1;
    }
  }
  return 0;
}

static int copy_queries(napi_env env, napi_value v, job *j) {
  bool is_array = false;
  uint32_t n = 0;
  if (napi_is_array(env, v, &is_array) != napi_ok || !is_array ||
      napi_get_array_length(env, v, &n) != napi_ok || n > 256u) {
    throw_type(env, "queries must be an array of strings");
    return -1;
  }
  j->queries = calloc(n ? n : 1u, sizeof(char *));
  if (!j->queries) {
    throw_type(env, "out of memory");
    return -1;
  }
  for (uint32_t i = 0; i < n; i++) {
    napi_value q;
    size_t len;
    j->nqueries = i + 1u;
    if (napi_get_element(env, v, i, &q) != napi_ok ||
        !(j->queries[i] = copy_string(env, q, &len))) {
      return -1;
    }
  }
  return 0;
}

static int limit_member(napi_env env, napi_value obj, const char *name,
                        uint64_t *out) {
  napi_value v;
  bool has = false;
  if (napi_has_named_property(env, obj, name, &has) != napi_ok || !has) {
    return 0;
  }
  int64_t n;
  if (napi_get_named_property(env, obj, name, &v) != napi_ok ||
      get_i64(env, v, &n) < 0 || n < 0) {
    return -1;
  }
  *out = (uint64_t)n;
  return 0;
}

static int copy_limits(napi_env env, napi_value v, job *j) {
  j->limits.max_facts = 10000u;
  j->limits.max_iterations = 100u;
  j->limits.max_time_us = 1000000u;
  napi_valuetype t;
  napi_typeof(env, v, &t);
  if (t == napi_undefined || t == napi_null) {
    return 0;
  }
  if (t != napi_object) {
    throw_type(env, "limits must be an object");
    return -1;
  }
  return (limit_member(env, v, "max_facts", &j->limits.max_facts) < 0 ||
          limit_member(env, v, "max_iterations",
                       &j->limits.max_iterations) < 0 ||
          limit_member(env, v, "max_time_micro",
                       &j->limits.max_time_us) < 0 ||
          limit_member(env, v, "max_ops", &j->limits.max_ops) < 0) ? -1 : 0;
}

static void cleanse_secret(job *j) {
  if (j->secret) {
    bsc_cleanse(j->secret, j->secret_len);
  }
}

static void job_free(job *j) {
  free(j->token);
  free(j->key);
  if (j->secret) {
    cleanse_secret(j);
    free(j->secret);
  }
  free(j->source);
  params_free(j->params, j->nparams);
  for (size_t i = 0; j->queries && i < j->nqueries; i++) {
    free(j->queries[i]);
  }
  free(j->queries);
  bsc_result_free(j->result);
  free(j);
}

static void execute(napi_env env, void *data) {
  (void)env;
  job *j = data;
  switch (j->kind) {
  case JOB_INSPECT:
    j->result = bsc_inspect(j->token, j->token_len, j->alg, j->key,
                            j->key_len);
    break;
  case JOB_REBUILD:
    j->result = bsc_rebuild(j->token, j->token_len, j->alg, j->key,
                            j->key_len, j->secret, j->secret_len);
    break;
  case JOB_MINT:
    j->result = bsc_mint(j->alg, j->secret, j->secret_len, j->source,
                         j->source_len, j->params, j->nparams);
    break;
  case JOB_AUTHORIZE:
    j->result = bsc_authorize(j->token, j->token_len, j->alg, j->key,
                              j->key_len, j->source, j->source_len,
                              j->params, j->nparams,
                              (const char *const *)j->queries, j->nqueries,
                              &j->limits);
    break;
  case JOB_ATTENUATE:
    j->result = bsc_attenuate(j->token, j->token_len, j->alg, j->key,
                              j->key_len, j->source, j->source_len,
                              j->params, j->nparams);
    break;
  default:
    break;
  }
  /* The secret is no longer needed once the engine has returned. */
  cleanse_secret(j);
}

static void complete(napi_env env, napi_status status, void *data) {
  job *j = data;
  napi_value v;
  if (status == napi_ok && j->result &&
      napi_create_string_utf8(env, j->result, NAPI_AUTO_LENGTH, &v) ==
        napi_ok) {
    napi_resolve_deferred(env, j->deferred, v);
  } else {
    napi_value msg, err;
    napi_create_string_utf8(env, "the biscuit engine could not answer",
                            NAPI_AUTO_LENGTH, &msg);
    napi_create_error(env, NULL, msg, &err);
    napi_reject_deferred(env, j->deferred, err);
  }
  /* The answer may hold a minted token's proof secret: cleansed before
   * it is freed. */
  if (j->result) {
    bsc_cleanse(j->result, strlen(j->result));
  }
  napi_delete_async_work(env, j->work);
  job_free(j);
}

static napi_value queue(napi_env env, job *j, const char *name) {
  napi_value promise, resource;
  if (napi_create_promise(env, &j->deferred, &promise) != napi_ok ||
      napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &resource) !=
        napi_ok ||
      napi_create_async_work(env, NULL, resource, execute, complete, j,
                             &j->work) != napi_ok ||
      napi_queue_async_work(env, j->work) != napi_ok) {
    job_free(j);
    throw_type(env, "the biscuit engine could not queue its work");
    return NULL;
  }
  return promise;
}

static job *new_job(napi_env env, job_kind kind) {
  job *j = calloc(1, sizeof(*j));
  if (!j) {
    throw_type(env, "out of memory");
    return NULL;
  }
  j->kind = kind;
  return j;
}

static napi_value args(napi_env env, napi_callback_info info, size_t want,
                       napi_value *argv) {
  size_t argc = 8;
  napi_value all[8];
  napi_get_cb_info(env, info, &argc, all, NULL, NULL);
  if (argc < want) {
    throw_type(env, "missing arguments");
    return NULL;
  }
  for (size_t i = 0; i < want; i++) {
    argv[i] = all[i];
  }
  return argv[0];
}

/* (token, rootAlg, rootKey, ...): the three leading arguments. */
static int token_args(napi_env env, napi_value *argv, job *j) {
  return (!(j->token = copy_string(env, argv[0], &j->token_len)) ||
          get_u32(env, argv[1], &j->alg) < 0 ||
          !(j->key = copy_bytes(env, argv[2], &j->key_len))) ? -1 : 0;
}

static napi_value js_inspect(napi_env env, napi_callback_info info) {
  napi_value argv[3];
  job *j;
  if (!args(env, info, 3, argv) || !(j = new_job(env, JOB_INSPECT))) {
    return NULL;
  }
  if (token_args(env, argv, j) < 0) {
    job_free(j);
    return NULL;
  }
  return queue(env, j, "biscuit.inspect");
}

static napi_value js_rebuild(napi_env env, napi_callback_info info) {
  napi_value argv[4];
  job *j;
  if (!args(env, info, 4, argv) || !(j = new_job(env, JOB_REBUILD))) {
    return NULL;
  }
  if (token_args(env, argv, j) < 0 ||
      !(j->secret = copy_bytes(env, argv[3], &j->secret_len))) {
    job_free(j);
    return NULL;
  }
  return queue(env, j, "biscuit.rebuild");
}

static napi_value js_mint(napi_env env, napi_callback_info info) {
  napi_value argv[4];
  job *j;
  if (!args(env, info, 4, argv) || !(j = new_job(env, JOB_MINT))) {
    return NULL;
  }
  if (get_u32(env, argv[0], &j->alg) < 0 ||
      !(j->secret = copy_bytes(env, argv[1], &j->secret_len)) ||
      !(j->source = copy_string(env, argv[2], &j->source_len)) ||
      copy_params(env, argv[3], j) < 0) {
    job_free(j);
    return NULL;
  }
  return queue(env, j, "biscuit.mint");
}

static napi_value js_authorize(napi_env env, napi_callback_info info) {
  napi_value argv[7];
  job *j;
  if (!args(env, info, 7, argv) || !(j = new_job(env, JOB_AUTHORIZE))) {
    return NULL;
  }
  if (token_args(env, argv, j) < 0 ||
      !(j->source = copy_string(env, argv[3], &j->source_len)) ||
      copy_params(env, argv[4], j) < 0 || copy_queries(env, argv[5], j) < 0 ||
      copy_limits(env, argv[6], j) < 0) {
    job_free(j);
    return NULL;
  }
  return queue(env, j, "biscuit.authorize");
}

static napi_value js_attenuate(napi_env env, napi_callback_info info) {
  napi_value argv[5];
  job *j;
  if (!args(env, info, 5, argv) || !(j = new_job(env, JOB_ATTENUATE))) {
    return NULL;
  }
  if (token_args(env, argv, j) < 0 ||
      !(j->source = copy_string(env, argv[3], &j->source_len)) ||
      copy_params(env, argv[4], j) < 0) {
    job_free(j);
    return NULL;
  }
  return queue(env, j, "biscuit.attenuate");
}

static napi_value init(napi_env env, napi_value exports) {
  napi_property_descriptor props[] = {
    { "inspect", NULL, js_inspect, NULL, NULL, NULL, napi_enumerable, NULL },
    { "rebuild", NULL, js_rebuild, NULL, NULL, NULL, napi_enumerable, NULL },
    { "mint", NULL, js_mint, NULL, NULL, NULL, napi_enumerable, NULL },
    { "authorize", NULL, js_authorize, NULL, NULL, NULL, napi_enumerable,
      NULL },
    { "attenuate", NULL, js_attenuate, NULL, NULL, NULL, napi_enumerable,
      NULL }
  };
  napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]),
                         props);
  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
