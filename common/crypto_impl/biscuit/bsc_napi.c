// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_napi.c
 *
 * ---------------------------------------------------------------------------
 * THE BISCUIT ENGINE AS A NODE ADDON (#2413), N-API (node_api.h) AND
 * NOTHING MORE, so one build serves the node the image carries.
 *
 * Every function answers a Promise of the engine's JSON text, and the work
 * runs as napi_async_work on LIBUV'S THREAD POOL — the pattern
 * common/pq_native.js uses for post-quantum signing — so a token's Datalog
 * never runs on the event loop. The arguments are COPIED out of JavaScript
 * on the loop thread before the work is queued (the pool thread may touch
 * no JavaScript value), and a secret's copy is cleansed (OPENSSL_cleanse)
 * when the work is done, whether it succeeded or not.
 *
 * CANCELLATION: none is offered. A unit of work is bounded instead — by the
 * engine's caps and, for an authorization, by the caller's run limits
 * (max_time_micro is a wall-clock budget the engine checks inside rule
 * matching), so a hostile token holds a pool thread for at most that long.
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

typedef enum { JOB_INSPECT = 1, JOB_REBUILD } job_kind;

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

static void job_free(job *j) {
  free(j->token);
  free(j->key);
  if (j->secret) {
    bsc_cleanse(j->secret, j->secret_len);
    free(j->secret);
  }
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
  default:
    break;
  }
  /* The secret is no longer needed once the engine has returned. */
  if (j->secret) {
    bsc_cleanse(j->secret, j->secret_len);
  }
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

/* (token, rootAlg, rootKey[, secret]) */
static napi_value token_job(napi_env env, napi_callback_info info,
                            job_kind kind, size_t want, const char *name) {
  size_t argc = 4;
  napi_value argv[4];
  napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
  if (argc < want) {
    throw_type(env, "missing arguments");
    return NULL;
  }
  job *j = calloc(1, sizeof(*j));
  if (!j) {
    throw_type(env, "out of memory");
    return NULL;
  }
  j->kind = kind;
  if (!(j->token = copy_string(env, argv[0], &j->token_len)) ||
      get_u32(env, argv[1], &j->alg) < 0 ||
      !(j->key = copy_bytes(env, argv[2], &j->key_len)) ||
      (want > 3 && !(j->secret = copy_bytes(env, argv[3],
                                            &j->secret_len)))) {
    job_free(j);
    return NULL;
  }
  return queue(env, j, name);
}

static napi_value js_inspect(napi_env env, napi_callback_info info) {
  return token_job(env, info, JOB_INSPECT, 3, "biscuit.inspect");
}

static napi_value js_rebuild(napi_env env, napi_callback_info info) {
  return token_job(env, info, JOB_REBUILD, 4, "biscuit.rebuild");
}

static napi_value init(napi_env env, napi_value exports) {
  napi_property_descriptor props[] = {
    { "inspect", NULL, js_inspect, NULL, NULL, NULL, napi_enumerable, NULL },
    { "rebuild", NULL, js_rebuild, NULL, NULL, NULL, napi_enumerable, NULL }
  };
  napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]),
                         props);
  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
