// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_sig.c
 *
 * ---------------------------------------------------------------------------
 * THE SIGNATURE CHAIN, ON OPENSSL (ASVS 5.0.0 11.2.1).
 *
 * Every signature this engine makes or checks is OpenSSL's: Ed25519 through
 * EVP_DigestSign / EVP_DigestVerify with no digest (RFC 8032 PureEdDSA),
 * and ECDSA over secp256r1 with SHA-256, DER signatures, through the same
 * two calls. Keys become EVP_PKEY objects here and nowhere else; a secret's
 * raw bytes are cleansed (OPENSSL_cleanse) as soon as OpenSSL holds them.
 * Nothing in this file implements a primitive.
 *
 * THE PAYLOADS (SPECIFICATIONS.md, "Signed payload generation"):
 *
 *   v0 (deprecated; what `@biscuit-auth/biscuit-wasm` 0.6.0 writes):
 *     data || le32(alg of the next key) || next key
 *     -- the specification's prose lists the key before the algorithm, but
 *     its sealing formula (data + alg + pk + sig) and every token the
 *     reference implementation writes put the algorithm first; this order
 *     verifies every v0 sample and the oracle's tokens.
 *   v1 (written here):
 *     "\0BLOCK\0" "\0VERSION\0" le32(1) "\0PAYLOAD\0" data
 *     "\0ALGORITHM\0" le32(alg) "\0NEXTKEY\0" next key
 *     [ "\0PREVSIG\0" previous signature ]        every block but the first
 *     [ "\0EXTERNALSIG\0" external signature ]    a third-party block
 *   the external signature payload (v1 only; v0 is refused):
 *     "\0EXTERNAL\0" "\0VERSION\0" le32(1) "\0PAYLOAD\0" data
 *     "\0PREVSIG\0" previous signature
 *   a sealed token's final signature, by the last next key:
 *     data || le32(alg) || next key || signature of the last block
 *
 * The chain: block 0 is verified with the root key, each block i+1 with
 * block i's next key; then the proof — the last next key's secret, whose
 * public half must BE that key, or (sealed) a signature by it.
 * ---------------------------------------------------------------------------
 */
#include "bsc.h"

#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>

struct bsc_secret {
  uint32_t alg;
  EVP_PKEY *pkey;
  /* A secp256r1 secret's public point, compressed, computed with it: an
   * OpenSSL that answers the key's public half in another encoding (3.0
   * and 3.5 differ) then cannot change what the proof check compares. */
  uint8_t p256_pub[33];
};

void bsc_cleanse(void *p, size_t n) {
  if (p && n) {
    OPENSSL_cleanse(p, n);
  }
}

static int sig_fail(bsc_ctx *ctx, const char *detail) {
  return bsc_fail(ctx, BSC_E_FORMAT, "Signature", detail);
}

/* ---- keys ------------------------------------------------------------- */
static EVP_PKEY *p256_from_params(bsc_ctx *ctx, const uint8_t *pub,
                                  size_t publen, const BIGNUM *priv) {
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_CTX *pctx = NULL;
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM *params = NULL;
  if (!bld ||
      !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                       "prime256v1", 0) ||
      !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub,
                                        publen) ||
      (priv && !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY,
                                       priv))) {
    goto done;
  }
  params = OSSL_PARAM_BLD_to_param(bld);
  pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  if (!params || !pctx || EVP_PKEY_fromdata_init(pctx) <= 0 ||
      EVP_PKEY_fromdata(pctx, &pkey, priv ? EVP_PKEY_KEYPAIR :
                        EVP_PKEY_PUBLIC_KEY, params) <= 0) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
done:
  if (!pkey) {
    bsc_fail(ctx, BSC_E_FORMAT, "InvalidKey",
             "a secp256r1 key is not a point on the curve");
  }
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  EVP_PKEY_CTX_free(pctx);
  return pkey;
}

static EVP_PKEY *public_pkey(bsc_ctx *ctx, const bsc_pubkey *k) {
  if (k->alg == BSC_ALG_ED25519) {
    EVP_PKEY *p = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
                                              k->key, k->len);
    if (!p) {
      bsc_fail(ctx, BSC_E_FORMAT, "InvalidKey",
               "an Ed25519 public key OpenSSL will not read");
    }
    return p;
  }
  if (k->alg == BSC_ALG_P256) {
    return p256_from_params(ctx, k->key, k->len, NULL);
  }
  bsc_fail(ctx, BSC_E_FORMAT, "UnknownSignatureAlgorithm",
           "an unknown signature algorithm");
  return NULL;
}

/* An ECDSA P-256 signature's s, from its DER Ecdsa-Sig-Value, is in the
 * lower half of the group order: 1, 0 when s > n/2 or the encoding is not
 * one SEQUENCE of two short-form INTEGERs.
 *
 * (r, s) and (r, n - s) are both valid signatures of one message, and a
 * block's revocation identifier IS its signature, so a P-256 block's
 * identifier is malleable: whoever holds the token can write the other one.
 * THE VERIFIER STILL ACCEPTS A HIGH s (#2413's security review, 2026-12-01),
 * because the specification names SEC1 and RFC 6979 and says nothing of s,
 * the reference implementation (RustCrypto `p256` through `ecdsa` 0.16)
 * neither normalises when it signs nor refuses when it verifies (30 of 64
 * tokens it minted under a P-256 root carried a high s), and both official
 * P-256 samples, test036 and test037, carry one: refusing would refuse the
 * specification's own examples. What this costs the service is nothing it
 * relies on: its tokens are minted under an Ed25519 root, and a revocation
 * it publishes names the authority block's identifier, which every token
 * derived from it carries and Ed25519 does not let anybody rewrite.
 *
 * What this engine WRITES is a low s only (bsc_sign_block(), for a block
 * appended after a P-256 next key), so its own identifiers are the
 * canonical ones. */
static const uint8_t P256_HALF_N[32] = {
  0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
  0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
  0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8
};

static int der_int(const uint8_t *p, size_t len, size_t *at,
                   const uint8_t **v, size_t *vlen) {
  if (*at + 2u > len || p[*at] != 0x02u || (p[*at + 1u] & 0x80u)) {
    return -1;
  }
  size_t n = p[*at + 1u];
  if (n == 0u || *at + 2u + n > len) {
    return -1;
  }
  *v = p + *at + 2u;
  *vlen = n;
  *at += 2u + n;
  return 0;
}

static int p256_low_s(const uint8_t *sig, size_t siglen) {
  if (siglen < 2u || sig[0] != 0x30u || (sig[1] & 0x80u) ||
      (size_t)sig[1] + 2u != siglen) {
    return 0;
  }
  size_t at = 2u;
  const uint8_t *r, *s;
  size_t rlen, slen;
  if (der_int(sig, siglen, &at, &r, &rlen) < 0 ||
      der_int(sig, siglen, &at, &s, &slen) < 0 || at != siglen) {
    return 0;
  }
  (void)r;
  (void)rlen;
  while (slen > 0u && s[0] == 0u) {
    s++;
    slen--;
  }
  if (slen > 32u) {
    return 0;
  }
  uint8_t padded[32] = { 0 };
  memcpy(padded + (32u - slen), s, slen);
  return memcmp(padded, P256_HALF_N, sizeof(padded)) <= 0;
}

/* 1 verifies, 0 does not, -1 the signature could not even be read. */
static int verify_one(bsc_ctx *ctx, const bsc_pubkey *k, const uint8_t *msg,
                      size_t msglen, const uint8_t *sig, size_t siglen) {
  if (k->alg == BSC_ALG_ED25519 && siglen != 64u) {
    return bsc_fail(ctx, BSC_E_FORMAT, "BlockSignatureDeserializationError",
                    "block signature deserialization error: an Ed25519 "
                    "signature is not 64 bytes");
  }
  if (k->alg == BSC_ALG_P256 && (siglen < 8u || siglen > 72u)) {
    return bsc_fail(ctx, BSC_E_FORMAT, "BlockSignatureDeserializationError",
                    "block signature deserialization error: an ECDSA "
                    "signature is not a DER SEQUENCE of two integers");
  }
  EVP_PKEY *pkey = public_pkey(ctx, k);
  if (!pkey) {
    return -1;
  }
  EVP_MD_CTX *md = EVP_MD_CTX_new();
  int ok = 0;
  if (md && EVP_DigestVerifyInit(md, NULL, k->alg == BSC_ALG_P256 ?
                                 EVP_sha256() : NULL, NULL, pkey) == 1) {
    ok = EVP_DigestVerify(md, sig, siglen, msg, msglen) == 1;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  return ok;
}

static void put_le32(bsc_buf *b, uint32_t v) {
  uint8_t le[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16),
                    (uint8_t)(v >> 24) };
  bsc_buf_put(b, le, 4);
}

static void put_tag(bsc_buf *b, const char *tag) {
  /* Each tag is "\0NAME\0": its NULs are part of it. */
  bsc_buf_byte(b, 0);
  bsc_buf_str(b, tag);
  bsc_buf_byte(b, 0);
}

static int block_payload(bsc_buf *b, const bsc_signed_block *sb,
                         const bsc_signed_block *prev) {
  if (sb->sig_version == 0) {
    bsc_buf_put(b, sb->data, sb->data_len);
    put_le32(b, sb->next_key.alg);
    bsc_buf_put(b, sb->next_key.key, sb->next_key.len);
  } else {
    put_tag(b, "BLOCK");
    put_tag(b, "VERSION");
    put_le32(b, 1u);
    put_tag(b, "PAYLOAD");
    bsc_buf_put(b, sb->data, sb->data_len);
    put_tag(b, "ALGORITHM");
    put_le32(b, sb->next_key.alg);
    put_tag(b, "NEXTKEY");
    bsc_buf_put(b, sb->next_key.key, sb->next_key.len);
    if (prev) {
      put_tag(b, "PREVSIG");
      bsc_buf_put(b, prev->sig, prev->sig_len);
    }
    if (sb->has_external) {
      put_tag(b, "EXTERNALSIG");
      bsc_buf_put(b, sb->ext_sig, sb->ext_sig_len);
    }
  }
  return b->failed ? -1 : 0;
}

static int external_payload(bsc_buf *b, const bsc_signed_block *sb,
                            const bsc_signed_block *prev) {
  put_tag(b, "EXTERNAL");
  put_tag(b, "VERSION");
  put_le32(b, 1u);
  put_tag(b, "PAYLOAD");
  bsc_buf_put(b, sb->data, sb->data_len);
  put_tag(b, "PREVSIG");
  bsc_buf_put(b, prev->sig, prev->sig_len);
  return b->failed ? -1 : 0;
}

static const char *INVALID =
  "signature error: Verification equation was not satisfied";

int bsc_verify_token(bsc_ctx *ctx, const bsc_token *tok,
                     const bsc_pubkey *root) {
  const bsc_pubkey *key = root;
  for (uint32_t i = 0; i < tok->nblocks; i++) {
    const bsc_signed_block *sb = &tok->blocks[i];
    const bsc_signed_block *prev = i ? &tok->blocks[i - 1u] : NULL;
    if (sb->has_external) {
      if (!prev) {
        return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                        "the authority block carries an external "
                        "signature");
      }
      if (sb->sig_version != 1u) {
        return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                        "a third-party block is not signed with payload "
                        "version 1");
      }
      bsc_buf ep;
      bsc_buf_init(&ep, ctx);
      if (external_payload(&ep, sb, prev) < 0) {
        return -1;
      }
      int v = verify_one(ctx, &sb->ext_key, ep.p, ep.len, sb->ext_sig,
                         sb->ext_sig_len);
      if (v < 0) {
        return -1;
      }
      if (!v) {
        return sig_fail(ctx, INVALID);
      }
    }
    bsc_buf payload;
    bsc_buf_init(&payload, ctx);
    if (block_payload(&payload, sb, prev) < 0) {
      return -1;
    }
    int v = verify_one(ctx, key, payload.p, payload.len, sb->sig,
                       sb->sig_len);
    if (v < 0) {
      return -1;
    }
    if (!v) {
      return sig_fail(ctx, INVALID);
    }
    key = &sb->next_key;
  }
  const bsc_signed_block *last = &tok->blocks[tok->nblocks - 1u];
  if (tok->sealed) {
    bsc_buf payload;
    bsc_buf_init(&payload, ctx);
    bsc_buf_put(&payload, last->data, last->data_len);
    put_le32(&payload, last->next_key.alg);
    bsc_buf_put(&payload, last->next_key.key, last->next_key.len);
    bsc_buf_put(&payload, last->sig, last->sig_len);
    if (payload.failed) {
      return -1;
    }
    int v = verify_one(ctx, key, payload.p, payload.len, tok->proof,
                       tok->proof_len);
    if (v < 0) {
      return -1;
    }
    return v ? 0 : sig_fail(ctx, INVALID);
  }
  bsc_secret *s = bsc_secret_from_raw(ctx, key->alg, tok->proof,
                                      tok->proof_len);
  if (!s) {
    return -1;
  }
  bsc_pubkey pub;
  int rc = bsc_secret_public(ctx, s, &pub);
  bsc_secret_free(s);
  if (rc < 0) {
    return -1;
  }
  if (pub.alg != key->alg || pub.len != key->len ||
      CRYPTO_memcmp(pub.key, key->key, key->len) != 0) {
    return bsc_fail(ctx, BSC_E_FORMAT, "Signature",
                    "the proof's secret is not the last block's next key");
  }
  return 0;
}

/* ---- secrets ---------------------------------------------------------- */
bsc_secret *bsc_secret_from_raw(bsc_ctx *ctx, uint32_t alg,
                                const uint8_t *raw, size_t n) {
  bsc_secret *s = bsc_alloc(ctx, sizeof(*s));
  if (!s) {
    return NULL;
  }
  s->alg = alg;
  if (alg == BSC_ALG_ED25519) {
    if (n != 32u) {
      bsc_fail(ctx, BSC_E_FORMAT, "InvalidKeySize",
               "an Ed25519 secret is not 32 bytes");
      return NULL;
    }
    s->pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, raw, n);
  } else if (alg == BSC_ALG_P256) {
    if (n != 32u) {
      bsc_fail(ctx, BSC_E_FORMAT, "InvalidKeySize",
               "a secp256r1 secret is not 32 bytes");
      return NULL;
    }
    BIGNUM *d = BN_secure_new();
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *q = g ? EC_POINT_new(g) : NULL;
    uint8_t pub[65];
    size_t publen = 0;
    if (d && g && q && BN_bin2bn(raw, (int)n, d) &&
        !BN_is_zero(d) && BN_cmp(d, EC_GROUP_get0_order(g)) < 0 &&
        EC_POINT_mul(g, q, d, NULL, NULL, NULL) == 1) {
      publen = EC_POINT_point2oct(g, q, POINT_CONVERSION_UNCOMPRESSED, pub,
                                  sizeof(pub), NULL);
    }
    if (publen == sizeof(pub) &&
        EC_POINT_point2oct(g, q, POINT_CONVERSION_COMPRESSED, s->p256_pub,
                           sizeof(s->p256_pub), NULL) ==
          sizeof(s->p256_pub)) {
      s->pkey = p256_from_params(ctx, pub, publen, d);
    }
    BN_clear_free(d);
    EC_POINT_free(q);
    EC_GROUP_free(g);
  } else {
    bsc_fail(ctx, BSC_E_FORMAT, "UnknownSignatureAlgorithm",
             "an unknown signature algorithm");
    return NULL;
  }
  if (!s->pkey) {
    bsc_fail(ctx, BSC_E_FORMAT, "InvalidKey",
             "a secret key OpenSSL will not read");
    return NULL;
  }
  return s;
}

bsc_secret *bsc_secret_generate(bsc_ctx *ctx, uint32_t alg) {
  if (alg == BSC_ALG_P256) {
    /* A P-256 secret is 32 random bytes below the group order:
     * bsc_secret_from_raw() refuses zero and anything at or above n, which
     * a uniform draw meets with probability about 2^-32. */
    uint8_t raw[32];
    bsc_secret *p = NULL;
    if (RAND_priv_bytes(raw, (int)sizeof(raw)) == 1) {
      p = bsc_secret_from_raw(ctx, BSC_ALG_P256, raw, sizeof(raw));
    } else {
      bsc_fail(ctx, BSC_E_INTERNAL, NULL, "OpenSSL could not draw a key");
    }
    OPENSSL_cleanse(raw, sizeof(raw));
    return p;
  }
  if (alg != BSC_ALG_ED25519) {
    bsc_fail(ctx, BSC_E_INTERNAL, NULL,
             "only Ed25519 and P-256 keys are generated");
    return NULL;
  }
  bsc_secret *s = bsc_alloc(ctx, sizeof(*s));
  if (!s) {
    return NULL;
  }
  s->alg = alg;
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
  if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
      EVP_PKEY_keygen(pctx, &s->pkey) <= 0) {
    s->pkey = NULL;
  }
  EVP_PKEY_CTX_free(pctx);
  if (!s->pkey) {
    bsc_fail(ctx, BSC_E_INTERNAL, NULL, "OpenSSL could not make a key");
    return NULL;
  }
  return s;
}

void bsc_secret_free(bsc_secret *s) {
  if (s) {
    EVP_PKEY_free(s->pkey);
    s->pkey = NULL;
  }
}

int bsc_secret_public(bsc_ctx *ctx, bsc_secret *s, bsc_pubkey *out) {
  memset(out, 0, sizeof(*out));
  out->alg = s->alg;
  if (s->alg == BSC_ALG_ED25519) {
    size_t len = 32u;
    if (EVP_PKEY_get_raw_public_key(s->pkey, out->key, &len) != 1 ||
        len != 32u) {
      return bsc_fail(ctx, BSC_E_INTERNAL, NULL,
                      "OpenSSL could not give a public key");
    }
    out->len = 32u;
    return 0;
  }
  memcpy(out->key, s->p256_pub, sizeof(s->p256_pub));
  out->len = 33u;
  return 0;
}

int bsc_secret_raw(bsc_ctx *ctx, bsc_secret *s, uint8_t **out,
                   size_t *len) {
  uint8_t *p = bsc_alloc(ctx, 32u);
  if (!p) {
    return -1;
  }
  if (s->alg == BSC_ALG_ED25519) {
    size_t n = 32u;
    if (EVP_PKEY_get_raw_private_key(s->pkey, p, &n) != 1 || n != 32u) {
      return bsc_fail(ctx, BSC_E_INTERNAL, NULL,
                      "OpenSSL could not give a secret");
    }
  } else {
    BIGNUM *d = NULL;
    int ok = EVP_PKEY_get_bn_param(s->pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d) ==
               1 && BN_bn2binpad(d, p, 32) == 32;
    BN_clear_free(d);
    if (!ok) {
      return bsc_fail(ctx, BSC_E_INTERNAL, NULL,
                      "OpenSSL could not give a secret");
    }
  }
  *out = p;
  *len = 32u;
  return 0;
}

int bsc_sign_block(bsc_ctx *ctx, bsc_secret *signer, bsc_token *tok,
                   uint32_t index) {
  bsc_signed_block *sb = &tok->blocks[index];
  sb->sig_version = 1u;
  bsc_buf payload;
  bsc_buf_init(&payload, ctx);
  if (block_payload(&payload, sb, index ? &tok->blocks[index - 1u] :
                    NULL) < 0) {
    return -1;
  }
  /* A P-256 signature is made again until its s is in the lower half (a
   * fresh random k each time, so one in two tries on average), so the
   * revocation identifier this engine writes is the canonical one of the
   * two a P-256 signature has (p256_low_s() says why the verifier still
   * accepts the other). 64 tries all high is a 2^-64 event, and is refused
   * rather than written. */
  size_t siglen = 0;
  uint8_t *sig = NULL;
  int ok = 0;
  for (unsigned tries = 0; tries < 64u && !ok; tries++) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    siglen = 0;
    ok = md && EVP_DigestSignInit(md, NULL, signer->alg == BSC_ALG_P256 ?
                                  EVP_sha256() : NULL, NULL,
                                  signer->pkey) == 1 &&
         EVP_DigestSign(md, NULL, &siglen, payload.p, payload.len) == 1 &&
         siglen <= 80u && (sig = bsc_alloc(ctx, siglen)) != NULL &&
         EVP_DigestSign(md, sig, &siglen, payload.p, payload.len) == 1;
    EVP_MD_CTX_free(md);
    if (ok && signer->alg == BSC_ALG_P256 && !p256_low_s(sig, siglen)) {
      ok = 0;
    }
    if (!sig) {
      break;
    }
  }
  if (!ok) {
    return bsc_fail(ctx, BSC_E_INTERNAL, NULL, "OpenSSL could not sign");
  }
  sb->sig = sig;
  sb->sig_len = (uint32_t)siglen;
  return 0;
}
