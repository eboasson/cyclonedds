// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <stdbool.h>
#include <string.h>

#include "dds/ddsrt/align.h"
#include "dds/ddsrt/static_assert.h"
#include "dds/ddsc/dds_float128.h"

/* The type builder lays out FLOAT128 with size 16 and alignment 8, and
   generated C code has to be laid out the same way */
DDSRT_STATIC_ASSERT (sizeof (dds_float128_t) == 16);
DDSRT_STATIC_ASSERT (dds_alignof (dds_float128_t) == 8);

#define F128_EXP_BIAS 16383
#define F128_EXP_INF_NAN 0x7fff
#define F128_FRAC_BITS 112
#define F128_FRAC_HI_MASK UINT64_C (0x0000ffffffffffff)
#define F128_QUIET_BIT_HI (UINT64_C (1) << 47)

#define X87_EXP_BIAS 16383
#define X87_EXP_INF_NAN 0x7fff
#define X87_INTEGER_BIT (UINT64_C (1) << 63)
#define X87_QUIET_BIT (UINT64_C (1) << 62)

/* A significand of up to 128 bits */
struct u128 { uint64_t hi, lo; };

static dds_float128_t make_f128 (bool sign, uint32_t exp, uint64_t frac_hi, uint64_t frac_lo)
{
  dds_float128_t r;
  r.h = ((uint64_t) sign << 63) | ((uint64_t) exp << 48) | (frac_hi & F128_FRAC_HI_MASK);
  r.l = frac_lo;
  return r;
}

static dds_float128_t make_f128_nan (bool sign)
{
  return make_f128 (sign, F128_EXP_INF_NAN, F128_QUIET_BIT_HI, 0);
}

/* Index of the most significant bit set in X, X != 0 */
static int msb64 (uint64_t x)
{
  int n = 0;
  assert (x != 0);
  for (int s = 32; s > 0; s /= 2)
  {
    if (x >> s)
    {
      x >>= s;
      n += s;
    }
  }
  return n;
}

static int msb128 (struct u128 x)
{
  return x.hi ? 64 + msb64 (x.hi) : msb64 (x.lo);
}

/* X << N, for X < 2^64 and 0 <= N < 128 - msb64 (X) */
static struct u128 shl64 (uint64_t x, int n)
{
  assert (n >= 0 && n < 128);
  if (n == 0)
    return (struct u128) { 0, x };
  else if (n < 64)
    return (struct u128) { x >> (64 - n), x << n };
  else
    return (struct u128) { x << (n - 64), 0 };
}

/* The exact binary128 encoding of (-1)^SIGN * M * 2^Q, for M != 0 and a
   value in the range of binary128 that it can represent exactly */
static dds_float128_t f128_from_scaled (bool sign, uint64_t m, int32_t q)
{
  const int k = msb64 (m);
  const int32_t e = q + k; /* 2^e <= value < 2^(e+1) */
  assert (e <= F128_EXP_BIAS);
  if (e >= 1 - F128_EXP_BIAS)
  {
    /* normal: put the leading bit at bit 112, make_f128 drops it */
    const struct u128 s = shl64 (m, F128_FRAC_BITS - k);
    return make_f128 (sign, (uint32_t) (e + F128_EXP_BIAS), s.hi, s.lo);
  }
  else
  {
    /* subnormal: the fraction is the value in units of 2^-16494 */
    const int32_t shift = q + F128_EXP_BIAS - 1 + F128_FRAC_BITS;
    assert (shift >= 0);
    const struct u128 s = shl64 (m, (int) shift);
    return make_f128 (sign, 0, s.hi, s.lo);
  }
}

/* S >> N rounded to nearest, ties to even, for S < 2^113 and N >= 1, with
   *CARRY set if the result is 2^64 (the result is then 0) */
static uint64_t shift_round (struct u128 s, int32_t n, bool *carry)
{
  assert (n >= 1);
  assert ((s.hi >> 49) == 0);
  *carry = false;
  if (n > 113)
    return 0; /* S < 2^113 <= 2^(n-1), less than half the unit */

  /* kept = S >> n, rem = S mod 2^n, half = 2^(n-1) */
  struct u128 kept, rem, half;
  if (n < 64)
  {
    kept = (struct u128) { s.hi >> n, (s.lo >> n) | (s.hi << (64 - n)) };
    rem = (struct u128) { 0, s.lo & ((UINT64_C (1) << n) - 1) };
    half = (struct u128) { 0, UINT64_C (1) << (n - 1) };
  }
  else if (n == 64)
  {
    kept = (struct u128) { 0, s.hi };
    rem = (struct u128) { 0, s.lo };
    half = (struct u128) { 0, UINT64_C (1) << 63 };
  }
  else
  {
    kept = (struct u128) { 0, s.hi >> (n - 64) };
    rem = (struct u128) { s.hi & ((UINT64_C (1) << (n - 64)) - 1), s.lo };
    half = (struct u128) { UINT64_C (1) << (n - 65), 0 };
  }
  /* the result has at most 64 bits as callers shift away at least 49 bits */
  assert (kept.hi == 0);
  const bool above = rem.hi > half.hi || (rem.hi == half.hi && rem.lo > half.lo);
  const bool tie = rem.hi == half.hi && rem.lo == half.lo;
  if (above || (tie && (kept.lo & 1)))
  {
    if (++kept.lo == 0)
      *carry = true;
  }
  return kept.lo;
}

/* The fields of a binary128 number */
struct f128_fields {
  bool sign;
  uint32_t exp;
  uint64_t frac_hi, frac_lo;
};

static struct f128_fields f128_split (dds_float128_t v)
{
  return (struct f128_fields) {
    .sign = (v.h >> 63) != 0,
    .exp = (uint32_t) ((v.h >> 48) & F128_EXP_INF_NAN),
    .frac_hi = v.h & F128_FRAC_HI_MASK,
    .frac_lo = v.l
  };
}

/* The significand S and exponent Q of a finite non-zero binary128 number,
   value = S * 2^Q */
static struct u128 f128_significand (const struct f128_fields *f, int32_t *q)
{
  assert (f->exp != F128_EXP_INF_NAN);
  if (f->exp == 0)
  {
    *q = 1 - F128_EXP_BIAS - F128_FRAC_BITS;
    return (struct u128) { f->frac_hi, f->frac_lo };
  }
  else
  {
    *q = (int32_t) f->exp - F128_EXP_BIAS - F128_FRAC_BITS;
    return (struct u128) { f->frac_hi | (UINT64_C (1) << 48), f->frac_lo };
  }
}

/* The upper N bits of the fraction of a binary128 number, 1 <= N <= 64 */
static uint64_t f128_upper_fraction (const struct f128_fields *f, int n)
{
  assert (n >= 1 && n <= 64);
  if (n <= 48)
    return f->frac_hi >> (48 - n);
  else
    return (f->frac_hi << (n - 48)) | (f->frac_lo >> (64 - (n - 48)));
}

dds_float128_t dds_float128_from_double (double v)
{
  uint64_t bits;
  DDSRT_STATIC_ASSERT (sizeof (bits) == sizeof (v));
  memcpy (&bits, &v, sizeof (bits));
  const bool sign = (bits >> 63) != 0;
  const uint32_t exp = (uint32_t) ((bits >> 52) & 0x7ff);
  const uint64_t frac = bits & ((UINT64_C (1) << 52) - 1);
  if (exp == 0x7ff)
  {
    if (frac == 0)
      return make_f128 (sign, F128_EXP_INF_NAN, 0, 0);
    /* a quiet NaN with the fraction in the upper 52 bits of the 112 */
    const uint64_t qfrac = frac | (UINT64_C (1) << 51);
    return make_f128 (sign, F128_EXP_INF_NAN, qfrac >> 4, qfrac << 60);
  }
  else if (exp == 0)
  {
    if (frac == 0)
      return make_f128 (sign, 0, 0, 0);
    return f128_from_scaled (sign, frac, -1074);
  }
  else
  {
    return f128_from_scaled (sign, frac | (UINT64_C (1) << 52), (int32_t) exp - 1075);
  }
}

double dds_float128_to_double (dds_float128_t v)
{
  const struct f128_fields f = f128_split (v);
  const uint64_t sign_bit = (uint64_t) f.sign << 63;
  const uint64_t inf = sign_bit | (UINT64_C (0x7ff) << 52);
  uint64_t bits;
  if (f.exp == F128_EXP_INF_NAN)
  {
    if (f.frac_hi == 0 && f.frac_lo == 0)
      bits = inf;
    else
      bits = inf | (UINT64_C (1) << 51) | f128_upper_fraction (&f, 52);
  }
  else if (f.exp == 0 && f.frac_hi == 0 && f.frac_lo == 0)
  {
    bits = sign_bit;
  }
  else
  {
    int32_t q;
    const struct u128 s = f128_significand (&f, &q);
    int32_t e = q + msb128 (s);
    bool carry;
    if (e > 1023)
      bits = inf;
    else if (e >= -1022)
    {
      /* normal: s has its leading bit at bit 112 because binary128 has the
         larger exponent range, round it to 53 bits */
      uint64_t m = shift_round (s, F128_FRAC_BITS - 52, &carry);
      assert (!carry);
      if (m >> 53)
      {
        m >>= 1;
        e++;
      }
      if (e > 1023)
        bits = inf;
      else
        bits = sign_bit | (((uint64_t) (e + 1022) << 52) + m);
    }
    else
    {
      /* subnormal: round to a multiple of 2^-1074, rounding up to 2^52 gives
         the encoding of the smallest normal number */
      const uint64_t m = shift_round (s, -1074 - q, &carry);
      assert (!carry);
      bits = sign_bit | m;
    }
  }
  double r;
  memcpy (&r, &bits, sizeof (r));
  return r;
}

dds_float128_t dds_float128_from_x87 (uint16_t sign_exponent, uint64_t significand)
{
  const bool sign = (sign_exponent >> 15) != 0;
  const uint32_t exp = sign_exponent & X87_EXP_INF_NAN;
  if (exp == X87_EXP_INF_NAN)
  {
    const uint64_t frac = significand & ~X87_INTEGER_BIT;
    if (!(significand & X87_INTEGER_BIT))
      return make_f128_nan (sign); /* pseudo-infinity or pseudo-NaN */
    else if (frac == 0)
      return make_f128 (sign, F128_EXP_INF_NAN, 0, 0);
    /* a quiet NaN with the 63 fraction bits in the upper bits of the 112 */
    const uint64_t qfrac = frac | X87_QUIET_BIT;
    return make_f128 (sign, F128_EXP_INF_NAN, qfrac >> 15, qfrac << 49);
  }
  else if (exp != 0 && !(significand & X87_INTEGER_BIT))
  {
    return make_f128_nan (sign); /* unnormal */
  }
  else if (significand == 0)
  {
    return make_f128 (sign, 0, 0, 0);
  }
  else if (exp == 0)
  {
    /* denormal or pseudo-denormal: significand * 2^(1 - 16383 - 63) */
    return f128_from_scaled (sign, significand, 1 - X87_EXP_BIAS - 63);
  }
  else
  {
    return f128_from_scaled (sign, significand, (int32_t) exp - X87_EXP_BIAS - 63);
  }
}

void dds_float128_to_x87 (dds_float128_t v, uint16_t *sign_exponent, uint64_t *significand)
{
  const struct f128_fields f = f128_split (v);
  const uint16_t sign_bit = (uint16_t) (f.sign ? 0x8000 : 0);
  if (f.exp == F128_EXP_INF_NAN)
  {
    *sign_exponent = (uint16_t) (sign_bit | X87_EXP_INF_NAN);
    if (f.frac_hi == 0 && f.frac_lo == 0)
      *significand = X87_INTEGER_BIT;
    else
      *significand = X87_INTEGER_BIT | X87_QUIET_BIT | f128_upper_fraction (&f, 63);
  }
  else if (f.exp == 0 && f.frac_hi == 0 && f.frac_lo == 0)
  {
    *sign_exponent = sign_bit;
    *significand = 0;
  }
  else
  {
    int32_t q;
    const struct u128 s = f128_significand (&f, &q);
    int32_t e = q + msb128 (s);
    bool carry;
    if (e >= 1 - X87_EXP_BIAS)
    {
      /* normal: the same exponent range as binary128, so the leading bit is at
         bit 112, round it to 64 bits */
      uint64_t m = shift_round (s, F128_FRAC_BITS - 63, &carry);
      if (carry)
      {
        m = X87_INTEGER_BIT;
        e++;
      }
      if (e > X87_EXP_BIAS)
      {
        *sign_exponent = (uint16_t) (sign_bit | X87_EXP_INF_NAN);
        *significand = X87_INTEGER_BIT;
      }
      else
      {
        *sign_exponent = (uint16_t) (sign_bit | (uint32_t) (e + X87_EXP_BIAS));
        *significand = m;
      }
    }
    else
    {
      /* denormal: round to a multiple of 2^-16445, rounding up to 2^63 gives
         the smallest normal number */
      const uint64_t m = shift_round (s, 1 - X87_EXP_BIAS - 63 - q, &carry);
      assert (!carry);
      *sign_exponent = (uint16_t) (sign_bit | ((m & X87_INTEGER_BIT) ? 1 : 0));
      *significand = m;
    }
  }
}
