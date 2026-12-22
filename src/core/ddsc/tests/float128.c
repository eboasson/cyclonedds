// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <float.h>
#include <math.h>
#include <string.h>

#include "dds/dds.h"
#include "dds/ddsrt/bswap.h"
#include "dds/ddsc/dds_float128.h"

#include "test_common.h"

static uint64_t dbl_bits (double d)
{
  uint64_t b;
  memcpy (&b, &d, sizeof (b));
  return b;
}

static double bits_dbl (uint64_t b)
{
  double d;
  memcpy (&d, &b, sizeof (d));
  return d;
}

static dds_float128_t f128 (uint64_t hi, uint64_t lo)
{
  const dds_float128_t v = DDS_FLOAT128_INIT (hi, lo);
  return v;
}

static void check_f128 (dds_float128_t v, uint64_t hi, uint64_t lo)
{
  if (v.h != hi || v.l != lo)
    tprintf ("got %016"PRIx64" %016"PRIx64" expected %016"PRIx64" %016"PRIx64"\n", v.h, v.l, hi, lo);
  CU_ASSERT_EQ (v.h, hi);
  CU_ASSERT_EQ (v.l, lo);
}

/* A simple deterministic generator for the round-trip tests */
static uint64_t next_random (uint64_t *state)
{
  uint64_t x = *state;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  return (*state = x);
}

CU_Test (ddsc_float128, layout)
{
  CU_ASSERT_EQ (sizeof (dds_float128_t), 16);
  CU_ASSERT_EQ (dds_alignof (dds_float128_t), 8);
  /* the same layout as the 128-bit integers the serializer reads and writes */
  const dds_float128_t v = DDS_FLOAT128_INIT (UINT64_C (0x0123456789abcdef), UINT64_C (0xfedcba9876543210));
  ddsrt_uint128_t u;
  memcpy (&u, &v, sizeof (u));
  CU_ASSERT_EQ (u.h, UINT64_C (0x0123456789abcdef));
  CU_ASSERT_EQ (u.l, UINT64_C (0xfedcba9876543210));
  CU_ASSERT_EQ (v.h, u.h);
  CU_ASSERT_EQ (v.l, u.l);
}

CU_Test (ddsc_float128, from_double)
{
  static const struct { uint64_t d; uint64_t hi, lo; } tests[] = {
    { 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, /* +0 */
    { 0x8000000000000000, 0x8000000000000000, 0x0000000000000000 }, /* -0 */
    { 0x3ff0000000000000, 0x3fff000000000000, 0x0000000000000000 }, /* 1 */
    { 0xc000000000000000, 0xc000000000000000, 0x0000000000000000 }, /* -2 */
    { 0x3fe0000000000000, 0x3ffe000000000000, 0x0000000000000000 }, /* 0.5 */
    { 0x3fd5555555555555, 0x3ffd555555555555, 0x5000000000000000 }, /* 1/3 as a double */
    { 0x3ff0000000000001, 0x3fff000000000000, 0x1000000000000000 }, /* 1 + 2^-52 */
    { 0x7fefffffffffffff, 0x43feffffffffffff, 0xf000000000000000 }, /* DBL_MAX */
    { 0x0010000000000000, 0x3c01000000000000, 0x0000000000000000 }, /* DBL_MIN */
    { 0x0000000000000001, 0x3bcd000000000000, 0x0000000000000000 }, /* 2^-1074 */
    { 0x800fffffffffffff, 0xbc00ffffffffffff, 0xe000000000000000 }, /* largest negative subnormal */
    { 0x0000000000000003, 0x3bce800000000000, 0x0000000000000000 }, /* 3 * 2^-1074 */
    { 0x7ff0000000000000, 0x7fff000000000000, 0x0000000000000000 }, /* +inf */
    { 0xfff0000000000000, 0xffff000000000000, 0x0000000000000000 }, /* -inf */
    { 0x7ff8000000000000, 0x7fff800000000000, 0x0000000000000000 }, /* quiet NaN */
    { 0xfff8000000000005, 0xffff800000000000, 0x5000000000000000 }, /* negative quiet NaN with payload */
    { 0x7ff0000000000001, 0x7fff800000000000, 0x1000000000000000 }, /* signaling NaN becomes quiet */
    { 0x7ff4000000000000, 0x7fffc00000000000, 0x0000000000000000 }  /* signaling NaN, payload in top bit */
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("from_double %016"PRIx64"\n", tests[i].d);
    check_f128 (dds_float128_from_double (bits_dbl (tests[i].d)), tests[i].hi, tests[i].lo);
  }
}

CU_Test (ddsc_float128, to_double)
{
  static const struct { uint64_t hi, lo; uint64_t d; } tests[] = {
    { 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, /* +0 */
    { 0x8000000000000000, 0x0000000000000000, 0x8000000000000000 }, /* -0 */
    { 0x3fff000000000000, 0x0000000000000000, 0x3ff0000000000000 }, /* 1 */
    { 0x3ffd555555555555, 0x5555555555555555, 0x3fd5555555555555 }, /* 1/3 rounds down */
    { 0x3ffe555555555555, 0x5555555555555555, 0x3fe5555555555555 }, /* 2/3 rounds down too */
    { 0x3ffe555555555555, 0x5ff0000000000000, 0x3fe5555555555556 }, /* above half: up */
    { 0x3fff000000000000, 0x0800000000000000, 0x3ff0000000000000 }, /* 1 + 2^-53: tie, even down */
    { 0x3fff000000000000, 0x0800000000000001, 0x3ff0000000000001 }, /* just above the tie: up */
    { 0x3fff000000000000, 0x07ffffffffffffff, 0x3ff0000000000000 }, /* just below the tie: down */
    { 0x3fff000000000000, 0x1800000000000000, 0x3ff0000000000002 }, /* 1 + 3 * 2^-53: tie, even up */
    { 0xbfff000000000000, 0x1800000000000000, 0xbff0000000000002 }, /* negative ties */
    { 0x3fffffffffffffff, 0xf800000000000000, 0x4000000000000000 }, /* rounds up to 2 */
    { 0x43feffffffffffff, 0xf000000000000000, 0x7fefffffffffffff }, /* DBL_MAX */
    { 0x43feffffffffffff, 0xf7ffffffffffffff, 0x7fefffffffffffff }, /* below DBL_MAX + half ulp */
    { 0x43feffffffffffff, 0xf800000000000000, 0x7ff0000000000000 }, /* DBL_MAX + half ulp: tie, up to inf */
    { 0xc3ff000000000000, 0x0000000000000000, 0xfff0000000000000 }, /* -2^1024 */
    { 0x7ffe000000000000, 0x0000000000000000, 0x7ff0000000000000 }, /* 2^16383 */
    { 0x3c01000000000000, 0x0000000000000000, 0x0010000000000000 }, /* DBL_MIN */
    { 0x3c00ffffffffffff, 0xf000000000000000, 0x0010000000000000 }, /* DBL_MIN - 2^-1075: tie, even up */
    { 0x3c00ffffffffffff, 0xe000000000000000, 0x000fffffffffffff }, /* largest subnormal */
    { 0x3bcd000000000000, 0x0000000000000000, 0x0000000000000001 }, /* 2^-1074 */
    { 0x3bcc000000000000, 0x0000000000000000, 0x0000000000000000 }, /* 2^-1075: tie, even down to 0 */
    { 0xbbcc000000000000, 0x0000000000000000, 0x8000000000000000 }, /* -2^-1075: -0 */
    { 0x3bcc000000000000, 0x0000000000000001, 0x0000000000000001 }, /* above 2^-1075: up */
    { 0x3bcd800000000000, 0x0000000000000000, 0x0000000000000002 }, /* 1.5 * 2^-1074: tie, even up */
    { 0x3bce400000000000, 0x0000000000000000, 0x0000000000000002 }, /* 2.5 * 2^-1074: tie, even down */
    { 0x3bcb000000000000, 0x0000000000000000, 0x0000000000000000 }, /* 2^-1076: down */
    { 0x0001000000000000, 0x0000000000000000, 0x0000000000000000 }, /* smallest normal binary128 */
    { 0x0000000000000000, 0x0000000000000001, 0x0000000000000000 }, /* smallest subnormal binary128 */
    { 0x8000ffffffffffff, 0xffffffffffffffff, 0x8000000000000000 }, /* largest negative subnormal binary128 */
    { 0x7fff000000000000, 0x0000000000000000, 0x7ff0000000000000 }, /* +inf */
    { 0xffff000000000000, 0x0000000000000000, 0xfff0000000000000 }, /* -inf */
    { 0x7fff800000000000, 0x0000000000000000, 0x7ff8000000000000 }, /* quiet NaN */
    { 0xffff800000000000, 0x5000000000000000, 0xfff8000000000005 }, /* negative NaN, payload kept */
    { 0x7fff000000000000, 0x0000000000000001, 0x7ff8000000000000 }, /* payload below the double's fraction */
    { 0x7fff123456789abc, 0xdef0123456789abc, 0x7ff923456789abcd }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint64_t d = dbl_bits (dds_float128_to_double (f128 (tests[i].hi, tests[i].lo)));
    tprintf ("to_double %016"PRIx64" %016"PRIx64" -> %016"PRIx64" expected %016"PRIx64"\n", tests[i].hi, tests[i].lo, d, tests[i].d);
    CU_ASSERT_EQ (d, tests[i].d);
  }
}

CU_Test (ddsc_float128, double_round_trip)
{
  uint64_t state = UINT64_C (0x9e3779b97f4a7c15);
  for (int i = 0; i < 100000; i++)
  {
    const uint64_t d = next_random (&state);
    const dds_float128_t v = dds_float128_from_double (bits_dbl (d));
    const uint64_t r = dbl_bits (dds_float128_to_double (v));
    if (isnan (bits_dbl (d)))
    {
      /* quieted, otherwise the same */
      CU_ASSERT_EQ_FATAL (r, d | (UINT64_C (1) << 51));
    }
    else
    {
      CU_ASSERT_EQ_FATAL (r, d);
      /* the lower 60 bits of the binary128 fraction are zero */
      CU_ASSERT_EQ_FATAL (v.l & ((UINT64_C (1) << 60) - 1), 0);
    }
  }
}

/* A binary128 value between two adjacent doubles converts to the nearer of
   the two, and to the one with an even significand if it is halfway */
CU_Test (ddsc_float128, to_double_neighbours)
{
  uint64_t state = UINT64_C (0x0123456789abcdef);
  for (int i = 0; i < 100000; i++)
  {
    /* a normal double d and a binary128 value between d and the next one */
    uint64_t d = next_random (&state) & UINT64_C (0x7fffffffffffffff);
    if ((d >> 52) == 0 || (d >> 52) >= 0x7fe)
      continue;
    const dds_float128_t base = dds_float128_from_double (bits_dbl (d));
    const uint64_t extra = next_random (&state) & ((UINT64_C (1) << 60) - 1);
    const dds_float128_t v = f128 (base.h, base.l | extra);
    const uint64_t half = UINT64_C (1) << 59;
    uint64_t expected = d;
    if (extra > half || (extra == half && (d & 1)))
      expected++;
    CU_ASSERT_EQ_FATAL (dbl_bits (dds_float128_to_double (v)), expected);
  }
}

CU_Test (ddsc_float128, from_x87)
{
  static const struct { uint16_t se; uint64_t m; uint64_t hi, lo; } tests[] = {
    { 0x0000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, /* +0 */
    { 0x8000, 0x0000000000000000, 0x8000000000000000, 0x0000000000000000 }, /* -0 */
    { 0x3fff, 0x8000000000000000, 0x3fff000000000000, 0x0000000000000000 }, /* 1 */
    { 0x3ffd, 0xaaaaaaaaaaaaaaab, 0x3ffd555555555555, 0x5556000000000000 }, /* 1/3 */
    { 0x7ffe, 0xffffffffffffffff, 0x7ffeffffffffffff, 0xfffe000000000000 }, /* largest */
    { 0xfffe, 0xffffffffffffffff, 0xfffeffffffffffff, 0xfffe000000000000 }, /* most negative */
    { 0x0001, 0x8000000000000000, 0x0001000000000000, 0x0000000000000000 }, /* smallest normal */
    { 0x0000, 0x7fffffffffffffff, 0x0000ffffffffffff, 0xfffe000000000000 }, /* largest denormal */
    { 0x0000, 0x0000000000000001, 0x0000000000000000, 0x0002000000000000 }, /* smallest denormal */
    { 0x8000, 0x0000000000000003, 0x8000000000000000, 0x0006000000000000 }, /* negative denormal */
    { 0x0000, 0x8000000000000000, 0x0001000000000000, 0x0000000000000000 }, /* pseudo-denormal */
    { 0x0000, 0xc000000000000000, 0x0001800000000000, 0x0000000000000000 }, /* pseudo-denormal */
    { 0x7fff, 0x8000000000000000, 0x7fff000000000000, 0x0000000000000000 }, /* +inf */
    { 0xffff, 0x8000000000000000, 0xffff000000000000, 0x0000000000000000 }, /* -inf */
    { 0x7fff, 0xc000000000000000, 0x7fff800000000000, 0x0000000000000000 }, /* quiet NaN */
    { 0xffff, 0xc000000000000001, 0xffff800000000000, 0x0002000000000000 }, /* NaN with payload */
    { 0x7fff, 0x8000000000000001, 0x7fff800000000000, 0x0002000000000000 }, /* signaling NaN becomes quiet */
    { 0x7fff, 0x0000000000000000, 0x7fff800000000000, 0x0000000000000000 }, /* pseudo-infinity */
    { 0xffff, 0x4000000000000000, 0xffff800000000000, 0x0000000000000000 }, /* pseudo-NaN */
    { 0x3fff, 0x4000000000000000, 0x7fff800000000000, 0x0000000000000000 }, /* unnormal */
    { 0xbfff, 0x0000000000000000, 0xffff800000000000, 0x0000000000000000 }  /* pseudo-zero */
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("from_x87 %04"PRIx16" %016"PRIx64"\n", tests[i].se, tests[i].m);
    check_f128 (dds_float128_from_x87 (tests[i].se, tests[i].m), tests[i].hi, tests[i].lo);
  }
}

CU_Test (ddsc_float128, to_x87)
{
  static const struct { uint64_t hi, lo; uint16_t se; uint64_t m; } tests[] = {
    { 0x0000000000000000, 0x0000000000000000, 0x0000, 0x0000000000000000 }, /* +0 */
    { 0x8000000000000000, 0x0000000000000000, 0x8000, 0x0000000000000000 }, /* -0 */
    { 0x3fff000000000000, 0x0000000000000000, 0x3fff, 0x8000000000000000 }, /* 1 */
    { 0x3ffd555555555555, 0x5555555555555555, 0x3ffd, 0xaaaaaaaaaaaaaaab }, /* 1/3 rounds up */
    { 0x3fff000000000000, 0x0001000000000000, 0x3fff, 0x8000000000000000 }, /* 1 + 2^-64: tie, even down */
    { 0x3fff000000000000, 0x0003000000000000, 0x3fff, 0x8000000000000002 }, /* 1 + 3 * 2^-64: tie, even up */
    { 0x3fff000000000000, 0x0001000000000001, 0x3fff, 0x8000000000000001 }, /* above the tie: up */
    { 0x3fffffffffffffff, 0xffffffffffffffff, 0x4000, 0x8000000000000000 }, /* rounds up to 2 */
    { 0x7ffeffffffffffff, 0xfffe000000000000, 0x7ffe, 0xffffffffffffffff }, /* largest x87 */
    { 0x7ffeffffffffffff, 0xffff000000000000, 0x7fff, 0x8000000000000000 }, /* largest + half ulp: inf */
    { 0xfffeffffffffffff, 0xffffffffffffffff, 0xffff, 0x8000000000000000 }, /* most negative binary128: -inf */
    { 0x0001000000000000, 0x0000000000000000, 0x0001, 0x8000000000000000 }, /* smallest normal */
    { 0x0000000000000000, 0x0002000000000000, 0x0000, 0x0000000000000001 }, /* smallest denormal */
    { 0x0000000000000000, 0x0001000000000000, 0x0000, 0x0000000000000000 }, /* half of it: tie, even down */
    { 0x8000000000000000, 0x0003000000000000, 0x8000, 0x0000000000000002 }, /* 1.5 of it: tie, even up */
    { 0x0000000000000000, 0x0001000000000001, 0x0000, 0x0000000000000001 }, /* above the tie: up */
    { 0x0000000000000000, 0x0000000000000001, 0x0000, 0x0000000000000000 }, /* smallest binary128 */
    { 0x0000ffffffffffff, 0xffff000000000000, 0x0001, 0x8000000000000000 }, /* rounds up to normal */
    { 0x0000ffffffffffff, 0xfffe000000000000, 0x0000, 0x7fffffffffffffff }, /* largest denormal */
    { 0x7fff000000000000, 0x0000000000000000, 0x7fff, 0x8000000000000000 }, /* +inf */
    { 0xffff000000000000, 0x0000000000000000, 0xffff, 0x8000000000000000 }, /* -inf */
    { 0x7fff800000000000, 0x0000000000000000, 0x7fff, 0xc000000000000000 }, /* quiet NaN */
    { 0xffff800000000000, 0x0002000000000000, 0xffff, 0xc000000000000001 }, /* NaN with payload */
    { 0x7fff000000000000, 0x0000000000000001, 0x7fff, 0xc000000000000000 }  /* payload below x87 fraction */
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint16_t se;
    uint64_t m;
    dds_float128_to_x87 (f128 (tests[i].hi, tests[i].lo), &se, &m);
    tprintf ("to_x87 %016"PRIx64" %016"PRIx64" -> %04"PRIx16" %016"PRIx64"\n", tests[i].hi, tests[i].lo, se, m);
    CU_ASSERT_EQ (se, tests[i].se);
    CU_ASSERT_EQ (m, tests[i].m);
  }
}

CU_Test (ddsc_float128, x87_round_trip)
{
  uint64_t state = UINT64_C (0xfedcba9876543210);
  for (int i = 0; i < 100000; i++)
  {
    const uint64_t r = next_random (&state);
    uint16_t se = (uint16_t) (r >> 48);
    uint64_t m = next_random (&state);
    const uint16_t exp = se & 0x7fff;
    /* only canonical encodings: the integer bit is set iff the exponent is
       not 0, and NaNs are quiet */
    if (exp == 0)
      m &= ~(UINT64_C (1) << 63);
    else
      m |= UINT64_C (1) << 63;
    if (exp == 0x7fff && (m & ~(UINT64_C (1) << 63)) != 0)
      m |= UINT64_C (1) << 62;
    const dds_float128_t v = dds_float128_from_x87 (se, m);
    uint16_t se1;
    uint64_t m1;
    dds_float128_to_x87 (v, &se1, &m1);
    CU_ASSERT_EQ_FATAL (se1, se);
    CU_ASSERT_EQ_FATAL (m1, m);
    /* doubles convert the same directly and through x87 */
    const double d = bits_dbl (next_random (&state));
    if (!isnan (d))
    {
      const dds_float128_t vd = dds_float128_from_double (d);
      dds_float128_to_x87 (vd, &se1, &m1);
      const dds_float128_t vx = dds_float128_from_x87 (se1, m1);
      CU_ASSERT_EQ_FATAL (vx.h, vd.h);
      CU_ASSERT_EQ_FATAL (vx.l, vd.l);
    }
  }
}

/* CUnit finds the tests without looking at the preprocessor, so the tests
   for conversions that a platform may not have are always there */
CU_Test (ddsc_float128, long_double)
{
#ifdef DDS_FLOAT128_HAS_LONG_DOUBLE
  static const double values[] = { 0.0, -0.0, 1.0, -2.5, 1.0 / 3.0, DBL_MAX, DBL_MIN, 4.9406564584124654e-324, INFINITY, -INFINITY };
  for (size_t i = 0; i < sizeof (values) / sizeof (values[0]); i++)
  {
    const long double ld = (long double) values[i];
    const dds_float128_t a = dds_float128_from_long_double (ld);
    const dds_float128_t b = dds_float128_from_double (values[i]);
    CU_ASSERT_EQ (a.h, b.h);
    CU_ASSERT_EQ (a.l, b.l);
    const long double r = dds_float128_to_long_double (a);
    CU_ASSERT (r == ld);
    CU_ASSERT_EQ (signbit (r), signbit (ld));
  }
  /* 1/3 in long double precision converts exactly and back */
  const long double third = 1.0L / 3.0L;
  CU_ASSERT (dds_float128_to_long_double (dds_float128_from_long_double (third)) == third);
#if LDBL_MANT_DIG > DBL_MANT_DIG
  CU_ASSERT ((double) third == dds_float128_to_double (dds_float128_from_long_double (third)));
#endif
#else
  CU_PASS ("no conversions between long double and dds_float128_t");
#endif
}

CU_Test (ddsc_float128, native)
{
#ifdef DDS_FLOAT128_HAS_NATIVE
  uint64_t state = UINT64_C (0x1122334455667788);
  for (int i = 0; i < 100000; i++)
  {
    const double d = bits_dbl (next_random (&state));
    if (isnan (d))
      continue;
    const dds_native_float128_t n = (dds_native_float128_t) d;
    const dds_float128_t a = dds_float128_from_native (n);
    const dds_float128_t b = dds_float128_from_double (d);
    CU_ASSERT_EQ_FATAL (a.h, b.h);
    CU_ASSERT_EQ_FATAL (a.l, b.l);
    /* a value that is not a double, rounded by the compiler */
    const uint64_t hi = next_random (&state), lo = next_random (&state);
    const dds_float128_t c = DDS_FLOAT128_INIT (hi, lo);
    const dds_native_float128_t nc = dds_float128_to_native (c);
    if (nc != nc)
      continue;
    CU_ASSERT_EQ_FATAL (dbl_bits ((double) nc), dbl_bits (dds_float128_to_double (c)));
  }
#else
  CU_PASS ("no native binary128 type");
#endif
}
