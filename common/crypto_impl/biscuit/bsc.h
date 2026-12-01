// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc.h
 *
 * ---------------------------------------------------------------------------
 * THE BISCUIT V3 ENGINE'S INTERNAL TYPES (#2413, ASVS 5.0.0 11.2.1).
 *
 * This service's own implementation of the Biscuit v3 token format, written
 * from the specification (biscuit-auth/biscuit SPECIFICATIONS.md and
 * schema.proto) and nothing else. The format logic is ours; every signature
 * primitive is OpenSSL's libcrypto, reached through EVP (bsc_sig.c).
 *
 * EVERY BYTE A CLIENT PRESENTS IS HOSTILE. Three rules follow, and every file
 * here keeps them:
 *
 *   1. ONE ARENA PER CALL. Everything a call allocates comes from its arena,
 *      which has a hard cap and is released as a whole when the call ends.
 *      No object outlives its call, so nothing can be freed twice or used
 *      after it is freed, and a hostile input that asks for too much memory
 *      meets the cap (BSC_ARENA_CAP) as an error, not as a crash.
 *   2. EVERY READ IS BOUNDS-CHECKED, through bsc_rd (bsc_pb.c) or the
 *      parser's cursor (bsc_parse.c). Nothing indexes raw input directly.
 *   3. EVERY RECURSION HAS A DEPTH LIMIT (BSC_MAX_DEPTH), and every count a
 *      token can raise has a cap (the BSC_MAX_* constants below).
 *
 * Errors are recorded on the call's context (bsc_ctx) as a category and a
 * detail, and every function returns 0 or -1; bsc_api.c renders the
 * recorded error as the JSON shape gnap/token_biscuit.ts reads.
 * ---------------------------------------------------------------------------
 */
#ifndef BSC_H
#define BSC_H

#include <stddef.h>
#include <stdint.h>

/* ---- caps ------------------------------------------------------------- */
#define BSC_ARENA_CAP (32u * 1024u * 1024u)
#define BSC_MAX_TOKEN_TEXT (64u * 1024u)
#define BSC_MAX_BLOCKS 62u          /* bit 63 is the authorizer's origin */
#define BSC_MAX_SYMBOLS 4096u       /* per block */
#define BSC_MAX_ITEMS 4096u         /* facts, rules, checks, policies */
#define BSC_MAX_BODY 32u            /* predicates in one rule body */
#define BSC_MAX_TERMS 32u           /* terms in one predicate */
#define BSC_MAX_COLLECTION 1024u    /* elements of a set, array or map */
#define BSC_MAX_OPS 1024u           /* ops in one expression */
#define BSC_MAX_EXPRS 32u           /* expressions in one rule */
#define BSC_MAX_QUERIES 32u         /* queries in one check or policy */
#define BSC_MAX_DEPTH 32u           /* nesting of terms, closures, parse */
#define BSC_MAX_VARS 64u            /* distinct variables in one rule */
#define BSC_MAX_KEYS 256u           /* public keys in one table */
#define BSC_MAX_STRING (16u * 1024u)
#define BSC_AUTH_BIT 63u            /* the authorizer's origin bit */
#define BSC_DEFAULT_SYMBOLS 28u
#define BSC_SYMBOL_OFFSET 1024u

/* ---- block versions (v3.0 .. v3.3) ------------------------------------ */
#define BSC_MIN_VERSION 3u
#define BSC_MAX_VERSION 6u

/* ---- the arena -------------------------------------------------------- */
typedef struct bsc_chunk bsc_chunk;
typedef struct {
  bsc_chunk *head;
  size_t used;   /* bytes handed out, all chunks */
  size_t cap;
} bsc_arena;

/* ---- error categories (bsc_api.c renders them) ------------------------ */
typedef enum {
  BSC_OK = 0,
  BSC_E_FORMAT,      /* {"Format": {<sub>: <detail>}} */
  BSC_E_LANGUAGE,    /* {"Language": {"ParseError": ...}} */
  BSC_E_EXECUTION,   /* {"Execution": <detail>} */
  BSC_E_RUNLIMIT,    /* {"RunLimit": <detail>} */
  BSC_E_LOGIC,       /* {"FailedLogic": ...} (built by bsc_eval.c) */
  BSC_E_KEY,         /* the caller's key is unusable */
  BSC_E_INTERNAL     /* OpenSSL refused an operation it should not */
} bsc_errcat;

/* ---- a growable byte buffer in the arena ------------------------------ */
typedef struct {
  struct bsc_ctx *ctx;
  uint8_t *p;
  size_t len;
  size_t cap;
  int failed;
} bsc_buf;

typedef struct bsc_ctx {
  bsc_arena arena;
  bsc_errcat cat;
  char sub[48];       /* e.g. "Signature", "DeserializationError" */
  char detail[256];   /* a sentence, or the execution error's name */
  bsc_buf logic;      /* the FailedLogic JSON body, when cat == LOGIC */
  /* the run's clock and budget (bsc_eval.c) */
  uint64_t deadline_ns;
  uint64_t ticks;
  /* the run's work: expression operations, closure calls and collection
   * elements visited, against max_ops (bsc_eval.c) */
  uint64_t work;
  uint64_t max_work;
  /* .matches()'s compiled patterns, per call (bsc_regex.c) */
  void *regex_cache;
} bsc_ctx;

/* ---- interned strings: one id per distinct byte string, per call ------ */
typedef struct {
  uint32_t len;
  uint32_t hash;
  const uint8_t *p;
} bsc_str;

typedef struct {
  bsc_ctx *ctx;
  bsc_str *strs;      /* by id */
  uint32_t n, cap;
  uint32_t *slots;    /* open addressing: id + 1, 0 empty */
  uint32_t nslots;
} bsc_interner;

/* ---- public keys ------------------------------------------------------ */
#define BSC_ALG_ED25519 0u
#define BSC_ALG_P256 1u
typedef struct {
  uint32_t alg;
  uint32_t len;
  uint8_t key[33];
} bsc_pubkey;

/* ---- terms ------------------------------------------------------------ */
typedef enum {
  BSC_T_VAR = 1, BSC_T_INT, BSC_T_STR, BSC_T_DATE, BSC_T_BYTES, BSC_T_BOOL,
  BSC_T_SET, BSC_T_NULL, BSC_T_ARRAY, BSC_T_MAP,
  /* Only ever on the expression evaluator's stack, never in a fact. */
  BSC_T_CLOSURE = 100
} bsc_ttype;

typedef struct bsc_closure bsc_closure;

typedef struct bsc_term bsc_term;
typedef struct bsc_mapent bsc_mapent;
struct bsc_term {
  uint8_t type;
  union {
    int64_t i;          /* INT */
    uint64_t date;      /* DATE: seconds since the epoch */
    uint32_t id;        /* STR: interned id; VAR: interned name id */
    int b;              /* BOOL */
    struct { const uint8_t *p; uint32_t len; } bytes;
    struct { bsc_term *items; uint32_t n; } list;   /* SET, ARRAY */
    struct { bsc_mapent *ents; uint32_t n; } map;   /* MAP */
    const bsc_closure *closure;                       /* CLOSURE */
  } v;
};
struct bsc_mapent {
  bsc_term key;   /* INT or STR */
  bsc_term val;
};

/* ---- expressions ------------------------------------------------------ */
typedef enum {
  BSC_U_NEGATE = 0, BSC_U_PARENS, BSC_U_LENGTH, BSC_U_TYPEOF, BSC_U_FFI
} bsc_unop;
typedef enum {
  BSC_B_LT = 0, BSC_B_GT, BSC_B_LE, BSC_B_GE, BSC_B_EQ, BSC_B_CONTAINS,
  BSC_B_PREFIX, BSC_B_SUFFIX, BSC_B_REGEX, BSC_B_ADD, BSC_B_SUB, BSC_B_MUL,
  BSC_B_DIV, BSC_B_AND, BSC_B_OR, BSC_B_INTERSECTION, BSC_B_UNION,
  BSC_B_BITAND, BSC_B_BITOR, BSC_B_BITXOR, BSC_B_NE, BSC_B_HEQ, BSC_B_HNE,
  BSC_B_LAZYAND, BSC_B_LAZYOR, BSC_B_ALL, BSC_B_ANY, BSC_B_GET, BSC_B_FFI,
  BSC_B_TRYOR
} bsc_binop;
#define BSC_B_LAST BSC_B_TRYOR

typedef enum { BSC_OP_VALUE = 1, BSC_OP_UNARY, BSC_OP_BINARY,
               BSC_OP_CLOSURE } bsc_opkind;

typedef struct bsc_op bsc_op;
struct bsc_closure {
  uint32_t *params;   /* interned variable names */
  uint32_t nparams;
  bsc_op *ops;
  uint32_t nops;
};

struct bsc_op {
  uint8_t kind;
  uint8_t code;       /* bsc_unop / bsc_binop */
  uint32_t ffi;       /* the interned ffi name, when code is FFI */
  bsc_term value;     /* OP_VALUE */
  bsc_closure *closure;
};

typedef struct {
  bsc_op *ops;
  uint32_t nops;
} bsc_expr;

/* ---- scopes ----------------------------------------------------------- */
#define BSC_SCOPE_AUTHORITY 0u
#define BSC_SCOPE_PREVIOUS 1u
#define BSC_SCOPE_KEY 2u
typedef struct {
  uint32_t kind;
  uint32_t key;       /* index into the call's key table, kind KEY */
} bsc_scope;

/* ---- predicates, rules, checks, policies ------------------------------ */
typedef struct {
  uint32_t name;      /* interned */
  bsc_term *terms;
  uint32_t nterms;
} bsc_pred;

typedef struct {
  bsc_pred head;      /* name UINT32_MAX for a query with no head */
  int has_head;
  bsc_pred *body;
  uint32_t nbody;
  bsc_expr *exprs;
  uint32_t nexprs;
  bsc_scope *scopes;
  uint32_t nscopes;
} bsc_rule;

#define BSC_CHECK_IF 0u
#define BSC_CHECK_ALL 1u
#define BSC_CHECK_REJECT 2u
typedef struct {
  uint32_t kind;
  bsc_rule *queries;
  uint32_t nqueries;
} bsc_check;

#define BSC_POLICY_ALLOW 0u
#define BSC_POLICY_DENY 1u
typedef struct {
  uint32_t kind;
  bsc_rule *queries;
  uint32_t nqueries;
} bsc_policy;

/* ---- a block of Datalog (one token block, or the authorizer) ---------- */
typedef struct {
  uint32_t version;       /* the declared Datalog version, 3..6 */
  const uint8_t *context;
  uint32_t context_len;
  int has_context;
  bsc_pred *facts;
  uint32_t nfacts;
  bsc_rule *rules;
  uint32_t nrules;
  bsc_check *checks;
  uint32_t nchecks;
  bsc_policy *policies;   /* the authorizer only */
  uint32_t npolicies;
  bsc_scope *scopes;      /* block-level scope annotation */
  uint32_t nscopes;
  int external;           /* carries an external signature */
  uint32_t external_key;  /* its key, index into the call's key table */
} bsc_block;

/* ---- a decoded token -------------------------------------------------- */
typedef struct {
  const uint8_t *data;    /* the serialized Block, as signed */
  uint32_t data_len;
  bsc_pubkey next_key;
  const uint8_t *sig;
  uint32_t sig_len;
  int has_external;
  const uint8_t *ext_sig;
  uint32_t ext_sig_len;
  bsc_pubkey ext_key;
  uint32_t sig_version;   /* 0 when absent */
} bsc_signed_block;

typedef struct {
  int has_root_key_id;
  uint32_t root_key_id;
  bsc_signed_block *blocks;   /* [0] is the authority block */
  uint32_t nblocks;
  int sealed;
  const uint8_t *proof;       /* next secret, or the final signature */
  uint32_t proof_len;
} bsc_token;

/* ---- the per-call symbol and key tables ------------------------------- */
typedef struct {
  uint32_t *ids;        /* interned ids, by symbol index - offset */
  uint32_t n, cap;
} bsc_symtab;

typedef struct {
  bsc_pubkey *keys;     /* every distinct key the call has seen */
  uint32_t n, cap;
} bsc_keytab;

/* ---- bsc_core.c ------------------------------------------------------- */
void bsc_ctx_init(bsc_ctx *ctx);
void bsc_ctx_free(bsc_ctx *ctx);
void *bsc_alloc(bsc_ctx *ctx, size_t n);
void *bsc_alloc_array(bsc_ctx *ctx, size_t count, size_t size);
int bsc_fail(bsc_ctx *ctx, bsc_errcat cat, const char *sub,
             const char *detail);
void bsc_buf_init(bsc_buf *b, bsc_ctx *ctx);
int bsc_buf_put(bsc_buf *b, const void *p, size_t n);
int bsc_buf_byte(bsc_buf *b, uint8_t c);
int bsc_buf_str(bsc_buf *b, const char *s);
int bsc_buf_u64(bsc_buf *b, uint64_t v);
int bsc_buf_i64(bsc_buf *b, int64_t v);
int bsc_buf_json_string(bsc_buf *b, const uint8_t *p, size_t n);
int bsc_buf_hex(bsc_buf *b, const uint8_t *p, size_t n);
int bsc_utf8_valid(const uint8_t *p, size_t n);
int bsc_b64url_decode(bsc_ctx *ctx, const char *s, size_t n,
                      uint8_t **out, size_t *outlen);
int bsc_b64url_encode(bsc_buf *b, const uint8_t *p, size_t n);
uint64_t bsc_now_ns(void);

int bsc_intern_init(bsc_interner *in, bsc_ctx *ctx);
/* The id of these bytes, interning a copy when new; -1 on the cap. */
int bsc_intern(bsc_interner *in, const uint8_t *p, size_t n, uint32_t *id);
const bsc_str *bsc_intern_get(const bsc_interner *in, uint32_t id);
extern const char *const bsc_default_symbols[BSC_DEFAULT_SYMBOLS];

int bsc_keytab_add(bsc_ctx *ctx, bsc_keytab *t, const bsc_pubkey *k,
                   uint32_t *idx);
int bsc_symtab_push(bsc_ctx *ctx, bsc_symtab *t, uint32_t id);

/* ---- bsc_pb.c: the bounds-checked protobuf reader and writer ---------- */
typedef struct {
  const uint8_t *p;
  size_t len;
  size_t pos;
} bsc_rd;

typedef struct {
  uint32_t field;
  uint32_t wire;        /* 0 varint, 1 fixed64, 2 bytes, 5 fixed32 */
  uint64_t u;           /* varint / fixed value */
  const uint8_t *p;     /* wire 2 */
  uint32_t len;
} bsc_field;

/* 1 a field was read, 0 at the end, -1 malformed (error recorded). */
int bsc_pb_next(bsc_ctx *ctx, bsc_rd *r, bsc_field *f);
int bsc_pb_varint(bsc_buf *b, uint64_t v);
int bsc_pb_key(bsc_buf *b, uint32_t field, uint32_t wire);
int bsc_pb_uint(bsc_buf *b, uint32_t field, uint64_t v);
int bsc_pb_bytes(bsc_buf *b, uint32_t field, const uint8_t *p, size_t n);

/* ---- bsc_format.c ----------------------------------------------------- */
typedef struct {
  bsc_ctx *ctx;
  bsc_interner *in;
  bsc_keytab *keys;         /* every key the call has seen (shared) */
  bsc_symtab token_syms;    /* the token's own table (non-third-party) */
  uint32_t *token_keys;     /* key indexes, the token's own key table */
  uint32_t ntoken_keys, token_keys_cap;
  /* By interned id: the token table's index + 1, or 0 (bsc_format.c). */
  uint32_t *sym_index;
  uint32_t sym_index_cap;
  /* By interned id: a generation mark, for a block's own duplicates. */
  uint32_t *mark;
  uint32_t mark_cap;
  uint32_t gen;
} bsc_tables;

int bsc_tables_init(bsc_tables *t, bsc_ctx *ctx, bsc_interner *in,
                    bsc_keytab *keys);
int bsc_decode_token(bsc_ctx *ctx, const uint8_t *p, size_t n,
                     bsc_token *out);
int bsc_decode_pubkey(bsc_ctx *ctx, const uint8_t *p, size_t n,
                      bsc_pubkey *out);
/* Decode block `index` of a token into Datalog, extending the tables. */
int bsc_decode_block(bsc_tables *t, const bsc_signed_block *sb,
                     uint32_t index, bsc_block *out);
/* The lowest Datalog version a block's contents need. */
uint32_t bsc_block_required_version(const bsc_block *b);
int bsc_encode_block(bsc_tables *t, const bsc_block *b, bsc_buf *out);
int bsc_encode_token(bsc_ctx *ctx, const bsc_token *tok, bsc_buf *out);

/* ---- bsc_sig.c -------------------------------------------------------- */
typedef struct bsc_secret bsc_secret;  /* an EVP_PKEY, opaque here */
int bsc_verify_token(bsc_ctx *ctx, const bsc_token *tok,
                     const bsc_pubkey *root);
bsc_secret *bsc_secret_from_raw(bsc_ctx *ctx, uint32_t alg,
                                const uint8_t *raw, size_t n);
bsc_secret *bsc_secret_generate(bsc_ctx *ctx, uint32_t alg);
void bsc_secret_free(bsc_secret *s);
int bsc_secret_public(bsc_ctx *ctx, bsc_secret *s, bsc_pubkey *out);
/* The secret's raw bytes into the arena (the caller cleanses them). */
int bsc_secret_raw(bsc_ctx *ctx, bsc_secret *s, uint8_t **out,
                   size_t *len);
/* Sign block `index` (signature payload v1) and fill its signature. */
int bsc_sign_block(bsc_ctx *ctx, bsc_secret *signer, bsc_token *tok,
                   uint32_t index);
void bsc_cleanse(void *p, size_t n);

/* ---- bsc_parse.c ------------------------------------------------------ */
#define BSC_PARAM_STR 1u
#define BSC_PARAM_INT 2u
#define BSC_PARAM_BOOL 3u
#define BSC_PARAM_DATE 4u
typedef struct {
  const char *name;
  size_t name_len;
  uint32_t type;
  int64_t i;
  uint64_t date;
  int b;
  const uint8_t *s;
  size_t slen;
} bsc_param;

/* Parse a block (allow_policies 0) or the authorizer (1). */
int bsc_parse_block(bsc_tables *t, const char *src, size_t n,
                    const bsc_param *params, size_t nparams,
                    int allow_policies, bsc_block *out);
/* Parse one rule (a query's `head <- body`). */
int bsc_parse_rule(bsc_tables *t, const char *src, size_t n,
                   bsc_rule *out);

/* ---- bsc_print.c ------------------------------------------------------ */
int bsc_print_term(bsc_buf *b, const bsc_interner *in, const bsc_term *t);
int bsc_print_pred(bsc_buf *b, const bsc_interner *in, const bsc_pred *p);
int bsc_print_rule(bsc_buf *b, const bsc_tables *t, const bsc_rule *r);
int bsc_print_check(bsc_buf *b, const bsc_tables *t, const bsc_check *c);
int bsc_print_policy(bsc_buf *b, const bsc_tables *t, const bsc_policy *p);
int bsc_print_block(bsc_buf *b, const bsc_tables *t, const bsc_block *blk);
int bsc_print_date(bsc_buf *b, uint64_t secs);
int bsc_print_pubkey(bsc_buf *b, const bsc_pubkey *k);

/* ---- bsc_term.c ------------------------------------------------------- */
int bsc_term_cmp(const bsc_interner *in, const bsc_term *a,
                 const bsc_term *b);
int bsc_term_equal(const bsc_term *a, const bsc_term *b);
uint32_t bsc_term_hash(const bsc_term *t);
/* Sort and de-duplicate a set's elements in place. */
void bsc_set_normalise(const bsc_interner *in, bsc_term *t);
void bsc_map_normalise(const bsc_interner *in, bsc_term *t);

/* ---- bsc_regex.c ------------------------------------------------------ */
/* 1 matches, 0 does not, -1 the pattern is refused (error recorded). */
int bsc_regex_match(bsc_ctx *ctx, const uint8_t *pat, size_t patlen,
                    const uint8_t *text, size_t textlen);

/* ---- bsc_eval.c ------------------------------------------------------- */
typedef struct {
  uint64_t max_facts;
  uint64_t max_iterations;
  uint64_t max_time_us;
  uint64_t max_ops;   /* 0: BSC_DEFAULT_MAX_OPS (bsc_eval.c) */
} bsc_limits;

/* The work an authorization may do evaluating expressions, counted in
 * units that do not depend on the clock — one per operation executed, per
 * closure call, per element a quantifier or a set operation visits.
 *
 * WHY A MILLION: the tokens this service mints (gnap/token_biscuit.ts)
 * hold facts and three checks whose expressions are one comparison each,
 * and its authorizer adds a request's checks of the same shape, so
 * verifying one costs units in the tens to low hundreds (the tests report
 * it: biscuit_native_datalog.js C, gnap_token_formats.js), four orders of
 * magnitude below. A unit is tens of nanoseconds, so a million is a few
 * tens of milliseconds of one pool thread: well inside the 250 ms the
 * service's LIMITS allow, so the budget, not the clock, is what normally
 * stops a hostile block, and it stops it at the same point on every node,
 * however loaded. */
#define BSC_DEFAULT_MAX_OPS 1000000u
int bsc_deadline_passed(bsc_ctx *ctx);

typedef struct {
  bsc_term *terms;
  uint32_t n;
} bsc_row;

typedef struct {
  bsc_row *rows;
  uint32_t n;
} bsc_rows;

typedef struct bsc_world bsc_world;
bsc_world *bsc_world_new(bsc_tables *t, const bsc_limits *lim);
int bsc_world_add_block(bsc_world *w, const bsc_block *b, uint32_t id);
int bsc_world_run(bsc_world *w);
int bsc_world_query(bsc_world *w, const bsc_rule *query, bsc_rows *out);
/* 0 authorized (policy index in *policy), -1 refused (error recorded). */
int bsc_world_authorize(bsc_world *w, uint32_t *policy);
int bsc_check_deadline(bsc_ctx *ctx);

#endif
