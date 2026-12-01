// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

/*
 * File: common/crypto_impl/biscuit/bsc_pb.c
 *
 * The protobuf wire format (proto2), read with every length checked against
 * what is left and written in ascending field order. The reader hands back
 * one field at a time; the decoders in bsc_format.c decide what each field
 * means and refuse a wire type a field cannot have. Groups (wire types 3
 * and 4) are refused outright: Biscuit's schema has none.
 */
#include "bsc.h"

static int read_varint(bsc_ctx *ctx, bsc_rd *r, uint64_t *out) {
  uint64_t v = 0;
  for (unsigned i = 0; i < 10u; i++) {
    if (r->pos >= r->len) {
      return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                      "a varint runs past the end of its message");
    }
    uint8_t b = r->p[r->pos++];
    if (i == 9u && b > 1u) {
      return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                      "a varint is longer than 64 bits");
    }
    v |= (uint64_t)(b & 0x7fu) << (7u * i);
    if (!(b & 0x80u)) {
      *out = v;
      return 0;
    }
  }
  return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                  "a varint is longer than 64 bits");
}

int bsc_pb_next(bsc_ctx *ctx, bsc_rd *r, bsc_field *f) {
  if (r->pos >= r->len) {
    return 0;
  }
  uint64_t key;
  if (read_varint(ctx, r, &key) < 0) {
    return -1;
  }
  uint64_t field = key >> 3;
  f->wire = (uint32_t)(key & 7u);
  if (field == 0 || field > 536870911u) {
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "a field number is out of range");
  }
  f->field = (uint32_t)field;
  f->u = 0;
  f->p = NULL;
  f->len = 0;
  switch (f->wire) {
  case 0:
    return read_varint(ctx, r, &f->u) < 0 ? -1 : 1;
  case 1:
    if (r->len - r->pos < 8u) {
      return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                      "a fixed64 runs past the end of its message");
    }
    for (unsigned i = 0; i < 8u; i++) {
      f->u |= (uint64_t)r->p[r->pos + i] << (8u * i);
    }
    r->pos += 8u;
    return 1;
  case 5:
    if (r->len - r->pos < 4u) {
      return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                      "a fixed32 runs past the end of its message");
    }
    for (unsigned i = 0; i < 4u; i++) {
      f->u |= (uint64_t)r->p[r->pos + i] << (8u * i);
    }
    r->pos += 4u;
    return 1;
  case 2: {
    uint64_t len;
    if (read_varint(ctx, r, &len) < 0) {
      return -1;
    }
    if (len > r->len - r->pos || len > UINT32_MAX) {
      return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                      "a length runs past the end of its message");
    }
    f->p = r->p + r->pos;
    f->len = (uint32_t)len;
    r->pos += (size_t)len;
    return 1;
  }
  default:
    return bsc_fail(ctx, BSC_E_FORMAT, "DeserializationError",
                    "an unsupported protobuf wire type");
  }
}

int bsc_pb_varint(bsc_buf *b, uint64_t v) {
  uint8_t tmp[10];
  unsigned n = 0;
  do {
    uint8_t c = (uint8_t)(v & 0x7fu);
    v >>= 7;
    if (v) {
      c |= 0x80u;
    }
    tmp[n++] = c;
  } while (v && n < sizeof(tmp));
  return bsc_buf_put(b, tmp, n);
}

int bsc_pb_key(bsc_buf *b, uint32_t field, uint32_t wire) {
  return bsc_pb_varint(b, ((uint64_t)field << 3) | wire);
}

int bsc_pb_uint(bsc_buf *b, uint32_t field, uint64_t v) {
  if (bsc_pb_key(b, field, 0) < 0) {
    return -1;
  }
  return bsc_pb_varint(b, v);
}

int bsc_pb_bytes(bsc_buf *b, uint32_t field, const uint8_t *p, size_t n) {
  if (bsc_pb_key(b, field, 2) < 0 || bsc_pb_varint(b, n) < 0) {
    return -1;
  }
  return bsc_buf_put(b, p, n);
}
