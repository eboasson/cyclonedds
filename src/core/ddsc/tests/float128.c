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
#include "dds/ddsrt/endian.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsc/dds_float128.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsi/ddsi_serdata.h"

#include "test_common.h"
#include "Float128Types.h"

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

/* The generated C code for IDL long double */

static const dds_float128_t F_ONE = DDS_FLOAT128_INIT (UINT64_C (0x3fff000000000000), 0);
static const dds_float128_t F_MZERO = DDS_FLOAT128_INIT (UINT64_C (0x8000000000000000), 0);
static const dds_float128_t F_TINY = DDS_FLOAT128_INIT (0, 1);
static const dds_float128_t F_NAN = DDS_FLOAT128_INIT (UINT64_C (0x7fff800000000000), UINT64_C (0x0123456789abcdef));
static const dds_float128_t F_INF = DDS_FLOAT128_INIT (UINT64_C (0xffff000000000000), 0);
static const dds_float128_t F_THIRD = DDS_FLOAT128_INIT (UINT64_C (0x3ffd555555555555), UINT64_C (0x5555555555555555));

static bool f128_eq (dds_float128_t a, dds_float128_t b)
{
  return a.h == b.h && a.l == b.l;
}

CU_Test (ddsc_float128, idl_mapping)
{
  /* the constants are long double literals */
  CU_ASSERT_EQ (sizeof (Float128Types_HALF), sizeof (long double));
  CU_ASSERT (Float128Types_HALF == 0.5L);
  /* idlc evaluates the expression in the long double of the platform */
  CU_ASSERT (Float128Types_THIRD == 1.0L / 3.0L);
  CU_ASSERT_EQ (sizeof (Float128Types_TWO), sizeof (long double));
  CU_ASSERT (Float128Types_TWO == 2.0L);
  CU_ASSERT (Float128Types_MINUS_ZERO == 0.0L && signbit (Float128Types_MINUS_ZERO));
  const dds_float128_t half = dds_float128_from_double ((double) Float128Types_HALF);
  CU_ASSERT (f128_eq (half, (dds_float128_t) DDS_FLOAT128_INIT (UINT64_C (0x3ffe000000000000), 0)));

  /* long double is a dds_float128_t, also through a typedef */
  Float128Types_ld t = F_ONE;
  Float128Types_ld2 a2 = { F_TINY, F_THIRD };
  Float128Types_members m;
  m.v = t;
  m.a[0] = a2[0];
  m.s._buffer = dds_sequence_long_double_allocbuf (1);
  m.s._buffer[0] = F_NAN;
  CU_ASSERT (f128_eq (m.v, F_ONE) && f128_eq (m.a[0], F_TINY) && f128_eq (m.s._buffer[0], F_NAN));
  dds_free (m.s._buffer);
  CU_ASSERT_EQ (sizeof (m.t), 16);
  CU_ASSERT_EQ (offsetof (Float128Types_members, v), 8);
  CU_ASSERT_EQ (Float128Types_members_desc.m_align, 8);
  CU_ASSERT_EQ (offsetof (Float128Types_u, _u), 8);
}

/* Expected serialized data, built independently of the serializer */
struct expected {
  unsigned char b[512];
  uint32_t n;
  bool be;
  uint32_t xcdrv;
};

static void exp_align (struct expected *e, uint32_t a)
{
  /* XCDR2 aligns 8-byte and larger primitives to 4 bytes */
  if (e->xcdrv == DDSI_RTPS_CDR_ENC_VERSION_2 && a > 4)
    a = 4;
  while (e->n % a)
    e->b[e->n++] = 0;
}

static void exp_u8 (struct expected *e, uint8_t v)
{
  e->b[e->n++] = v;
}

static void exp_u32 (struct expected *e, uint32_t v)
{
  exp_align (e, 4);
  for (int i = 0; i < 4; i++)
    e->b[e->n++] = (unsigned char) (v >> (e->be ? 24 - 8 * i : 8 * i));
}

static void exp_u64 (struct expected *e, uint64_t v)
{
  for (int i = 0; i < 8; i++)
    e->b[e->n++] = (unsigned char) (v >> (e->be ? 56 - 8 * i : 8 * i));
}

static void exp_f128 (struct expected *e, dds_float128_t v)
{
  /* the 16 bytes of binary128 in the byte order of the data */
  exp_align (e, 8);
  if (e->be)
  {
    exp_u64 (e, v.h);
    exp_u64 (e, v.l);
  }
  else
  {
    exp_u64 (e, v.l);
    exp_u64 (e, v.h);
  }
}

static void exp_init (struct expected *e, bool be, uint32_t xcdrv)
{
  memset (e, 0, sizeof (*e));
  e->be = be;
  e->xcdrv = xcdrv;
}

typedef void (*make_expected_fn) (struct expected *e, const void *sample);

/* Writes SAMPLE in both versions and byte orders and checks the bytes
   against EXPECTED if not null, reads back the data and checks that the
   result writes the same bytes, and checks that printing works */
static void check_wire (const dds_topic_descriptor_t *desc, const void *sample, make_expected_fn make_expected)
{
  const struct dds_cdrstream_allocator *allocator = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc cdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, desc), DDS_RETCODE_OK);
  const uint32_t reprs = dds_stream_supported_data_representations (cdesc.ops.ops);
  for (uint32_t xcdrv = DDSI_RTPS_CDR_ENC_VERSION_1; xcdrv <= DDSI_RTPS_CDR_ENC_VERSION_2; xcdrv++)
  {
    const uint32_t flag = (xcdrv == DDSI_RTPS_CDR_ENC_VERSION_1) ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2;
    if (!(reprs & flag))
      continue;
    for (int be = 0; be <= 1; be++)
    {
      tprintf ("%s XCDR%"PRIu32" %s\n", desc->m_typename, xcdrv, be ? "BE" : "LE");
      dds_ostream_t os;
      bool ok;
      if (be)
      {
        dds_ostreamBE_init ((dds_ostreamBE_t *) &os, allocator, 0, xcdrv);
        ok = dds_stream_write_sampleBE ((dds_ostreamBE_t *) &os, allocator, sample, &cdesc);
      }
      else
      {
        dds_ostreamLE_init ((dds_ostreamLE_t *) &os, allocator, 0, xcdrv);
        ok = dds_stream_write_sampleLE ((dds_ostreamLE_t *) &os, allocator, sample, &cdesc);
      }
      CU_ASSERT_FATAL (ok);
      if (make_expected)
      {
        struct expected e;
        exp_init (&e, be, xcdrv);
        make_expected (&e, sample);
        CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, e.b, e.n);
      }

      const bool swap = (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN) ? be : !be;
      uint32_t actual_size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, swap, xcdrv, &cdesc, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (actual_size, os.m_index);
      void *read = ddsrt_calloc (1, desc->m_size);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdrv);
      dds_stream_read_sample (&is, read, allocator, &cdesc);

      char buf[1000];
      dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdrv);
      (void) dds_stream_print_sample (&is, &cdesc, buf, sizeof (buf));
      tprintf ("sample: %s\n", buf);

      /* what was read writes the same bytes as the original in native order */
      dds_ostream_t os1, os2;
      dds_ostream_init (&os1, allocator, 0, xcdrv);
      dds_ostream_init (&os2, allocator, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os1, allocator, sample, &cdesc));
      CU_ASSERT_FATAL (dds_stream_write_sample (&os2, allocator, read, &cdesc));
      CU_ASSERT_MEMEQ (os2.m_buffer, os2.m_index, os1.m_buffer, os1.m_index);
      dds_ostream_fini (&os1, allocator);
      dds_ostream_fini (&os2, allocator);
      dds_sample_free (read, desc, DDS_FREE_ALL);
      dds_ostream_fini (&os, allocator);
    }
  }
  dds_cdrstream_desc_fini (&cdesc, allocator);
}

static void expected_members (struct expected *e, const void *vsample)
{
  const Float128Types_members *s = vsample;
  exp_u8 (e, s->o);
  exp_f128 (e, s->v);
  exp_f128 (e, s->a[0]);
  exp_f128 (e, s->a[1]);
  exp_u8 (e, s->p);
  exp_u32 (e, s->s._length);
  for (uint32_t i = 0; i < s->s._length; i++)
    exp_f128 (e, s->s._buffer[i]);
  exp_f128 (e, s->t);
}

CU_Test (ddsc_float128, wire_members)
{
  dds_float128_t seq[] = { F_NAN, F_INF };
  const Float128Types_members sample = {
    .o = 0x11, .v = F_ONE, .a = { F_MZERO, F_TINY }, .p = 0x22,
    .s = { ._length = 2, ._maximum = 2, ._buffer = seq, ._release = false }, .t = F_THIRD
  };
  check_wire (&Float128Types_members_desc, &sample, expected_members);

  /* the alignment is 8 in XCDR1 and 4 in XCDR2, the bytes are those of a
     128-bit integer */
  struct expected e;
  exp_init (&e, true, DDSI_RTPS_CDR_ENC_VERSION_1);
  expected_members (&e, &sample);
  CU_ASSERT_EQ (e.n, 112);
  static const unsigned char one_be[16] = { 0x3f, 0xff };
  CU_ASSERT_MEMEQ (e.b + 8, 16, one_be, 16);
  exp_init (&e, false, DDSI_RTPS_CDR_ENC_VERSION_2);
  expected_members (&e, &sample);
  CU_ASSERT_EQ (e.n, 108);
  static const unsigned char one_le[16] = { [14] = 0xff, [15] = 0x3f };
  CU_ASSERT_MEMEQ (e.b + 4, 16, one_le, 16);
}

static void expected_u (struct expected *e, const Float128Types_u *u)
{
  exp_u32 (e, (uint32_t) u->_d);
  switch (u->_d)
  {
    case 1: exp_f128 (e, u->_u.v); break;
    case 2: exp_f128 (e, u->_u.a[0]); exp_f128 (e, u->_u.a[1]); break;
    case 3:
      exp_u32 (e, u->_u.s._length);
      for (uint32_t i = 0; i < u->_u.s._length; i++)
        exp_f128 (e, u->_u.s._buffer[i]);
      break;
    case 4: exp_f128 (e, *u->_u.ext); break;
    default: exp_u8 (e, u->_u.o); break;
  }
}

static void expected_with_union (struct expected *e, const void *vsample)
{
  const Float128Types_with_union *s = vsample;
  exp_u8 (e, s->o);
  expected_u (e, &s->x);
  expected_u (e, &s->y);
}

CU_Test (ddsc_float128, wire_union)
{
  dds_float128_t seq[] = { F_THIRD, F_MZERO, F_INF };
  dds_float128_t ext = F_NAN;
  const Float128Types_with_union samples[] = {
    { .o = 1, .x = { ._d = 1, ._u.v = F_ONE }, .y = { ._d = 3, ._u.s = { ._length = 3, ._maximum = 3, ._buffer = seq } } },
    { .o = 2, .x = { ._d = 2, ._u.a = { F_TINY, F_THIRD } }, .y = { ._d = 4, ._u.ext = &ext } },
    { .o = 3, .x = { ._d = 9, ._u.o = 0x33 }, .y = { ._d = 1, ._u.v = F_MZERO } }
  };
  for (size_t i = 0; i < sizeof (samples) / sizeof (samples[0]); i++)
    check_wire (&Float128Types_with_union_desc, &samples[i], expected_with_union);
}

CU_Test (ddsc_float128, wire_appendable_mutable)
{
  dds_float128_t seq[] = { F_THIRD, F_INF };
  dds_float128_t opt = F_TINY, ext = F_NAN;
  const Float128Types_appendable_members app = {
    .o = 1, .a = { F_ONE, F_MZERO }, .s = { ._length = 2, ._maximum = 2, ._buffer = seq }, .opt = &opt, .ext = &ext
  };
  check_wire (&Float128Types_appendable_members_desc, &app, 0);
  const Float128Types_appendable_members app_noopt = {
    .o = 1, .a = { F_ONE, F_MZERO }, .s = { ._length = 0 }, .opt = NULL, .ext = &ext
  };
  check_wire (&Float128Types_appendable_members_desc, &app_noopt, 0);
  const Float128Types_mutable_members mut = {
    .v = F_THIRD, .o = 2, .opt = &opt, .s = { ._length = 2, ._maximum = 2, ._buffer = seq }
  };
  check_wire (&Float128Types_mutable_members_desc, &mut, 0);

  /* in XCDR2, a mutable member of type long double has 16 bytes, which a
     member header can only give with a separate length */
  const struct dds_cdrstream_allocator *allocator = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc cdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, &Float128Types_mutable_members_desc), DDS_RETCODE_OK);
  const Float128Types_mutable_members mut1 = { .v = F_ONE, .o = 2 };
  dds_ostreamBE_t os;
  dds_ostreamBE_init (&os, allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_sampleBE (&os, allocator, &mut1, &cdesc));
  static const unsigned char expected[] = {
    0, 0, 0, 44, /* DHEADER */
    0x40, 0, 0, 3, 0, 0, 0, 16, /* EMHEADER with LC 4 for id 3, NEXTINT */
    0x3f, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 1, 2, 0, 0, 0, /* LC 0 for id 1, padding */
    0x40, 0, 0, 8, 0, 0, 0, 4, 0, 0, 0, 0 /* LC 4 for id 8, empty sequence */
  };
  CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, sizeof (expected));
  dds_ostreamBE_fini (&os, allocator);
  dds_cdrstream_desc_fini (&cdesc, allocator);
}

static void be16 (unsigned char *dst, dds_float128_t v)
{
  for (int i = 0; i < 8; i++)
  {
    dst[i] = (unsigned char) (v.h >> (56 - 8 * i));
    dst[8 + i] = (unsigned char) (v.l >> (56 - 8 * i));
  }
}

CU_Test (ddsc_float128, key_hash)
{
  const struct dds_cdrstream_allocator *allocator = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc cdesc;

  /* a single long double key is a fixed-size key of 16 bytes: the key hash
     holds them in big-endian order (XTypes 1.3, 7.6.8) */
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, &Float128Types_key_scalar_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ (cdesc.flagset & (DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH),
    DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH);
  const Float128Types_key_scalar ks = { .k = F_THIRD, .v = 7 };
  unsigned char expected[32];
  be16 (expected, F_THIRD);
  dds_ostreamBE_t os;
  dds_ostreamBE_init (&os, allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, allocator, (const char *) &ks, &cdesc));
  CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, 16);
  Float128Types_key_scalar ks1 = { .v = 0 };
  CU_ASSERT_FATAL (dds_stream_read_keyhash (os.x.m_buffer, &ks1, allocator, &cdesc, DDS_STREAM_NORMALIZE_FLAG_NONE));
  CU_ASSERT (f128_eq (ks1.k, F_THIRD));
  dds_ostreamBE_fini (&os, allocator);
  dds_cdrstream_desc_fini (&cdesc, allocator);

  /* an array of two is 32 bytes, too large for a fixed key; the key hash is
     the MD5 hash of the big-endian bytes, which extracting the key from data
     in either version gives too */
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, &Float128Types_key_array_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ (cdesc.flagset & (DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH), 0);
  const Float128Types_key_array ka = { .v = 7, .k = { F_ONE, F_NAN } };
  be16 (expected, F_ONE);
  be16 (expected + 16, F_NAN);
  dds_ostreamBE_init (&os, allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, allocator, (const char *) &ka, &cdesc));
  CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, 32);
  dds_ostreamBE_fini (&os, allocator);
  for (uint32_t xcdrv = DDSI_RTPS_CDR_ENC_VERSION_1; xcdrv <= DDSI_RTPS_CDR_ENC_VERSION_2; xcdrv++)
  {
    dds_ostream_t data;
    dds_ostream_init (&data, allocator, 0, xcdrv);
    CU_ASSERT_FATAL (dds_stream_write_sample (&data, allocator, &ka, &cdesc));
    dds_istream_t is;
    dds_istream_init_well_formed (&is, data.m_index, data.m_buffer, xcdrv);
    dds_ostreamBE_init (&os, allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_data (&is, &os, allocator, &cdesc));
    CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, 32);
    dds_ostreamBE_fini (&os, allocator);
    dds_ostream_fini (&data, allocator);
  }
  dds_cdrstream_desc_fini (&cdesc, allocator);
}

/* Printing a sample gives all 32 hex digits of the bits of a long double */
CU_Test (ddsc_float128, print_sample)
{
  const struct dds_cdrstream_allocator *allocator = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc cdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, &Float128Types_key_array_desc), DDS_RETCODE_OK);
  const Float128Types_key_array sample = { .v = 7, .k = { F_TINY, F_ONE } };
  for (uint32_t xcdrv = DDSI_RTPS_CDR_ENC_VERSION_1; xcdrv <= DDSI_RTPS_CDR_ENC_VERSION_2; xcdrv++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, allocator, 0, xcdrv);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, allocator, &sample, &cdesc));
    char buf[200];
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdrv);
    (void) dds_stream_print_sample (&is, &cdesc, buf, sizeof (buf));
    CU_ASSERT_STREQ (buf, "{7,{00000000000000000000000000000001,3fff0000000000000000000000000000}}");
    dds_ostream_t oskey;
    dds_ostream_init (&oskey, allocator, 0, xcdrv);
    CU_ASSERT_FATAL (dds_stream_write_key (&oskey, DDS_CDR_KEY_SERIALIZATION_SAMPLE, allocator, (const char *) &sample, &cdesc));
    dds_istream_init_well_formed (&is, oskey.m_index, oskey.m_buffer, xcdrv);
    (void) dds_stream_print_key (&is, &cdesc, buf, sizeof (buf));
    CU_ASSERT (strstr (buf, "{00000000000000000000000000000001,3fff0000000000000000000000000000}") != NULL);
    dds_ostream_fini (&oskey, allocator);
    dds_ostream_fini (&os, allocator);
  }
  dds_cdrstream_desc_fini (&cdesc, allocator);
}

typedef void (*make_key_sample_fn) (void *sample, dds_float128_t k, int32_t v);

static void make_key_scalar (void *vs, dds_float128_t k, int32_t v)
{
  Float128Types_key_scalar *s = vs;
  s->k = k;
  s->v = v;
}

static void make_key_array (void *vs, dds_float128_t k, int32_t v)
{
  Float128Types_key_array *s = vs;
  s->v = v;
  s->k[0] = F_ONE;
  s->k[1] = k;
}

static void make_key_nested (void *vs, dds_float128_t k, int32_t v)
{
  Float128Types_key_nested *s = vs;
  s->i.o = 1;
  s->i.k = k;
  s->v = dds_float128_from_double (v);
}

static void make_key_mutable (void *vs, dds_float128_t k, int32_t v)
{
  Float128Types_key_mutable *s = vs;
  s->k = k;
  s->o = (uint8_t) v;
}

CU_Test (ddsc_float128, key_instances)
{
  const struct {
    const dds_topic_descriptor_t *desc;
    make_key_sample_fn make;
    bool v_is_key;
  } tests[] = {
    { &Float128Types_key_scalar_desc, make_key_scalar, false },
    { &Float128Types_key_array_desc, make_key_array, false },
    { &Float128Types_key_nested_desc, make_key_nested, false },
    { &Float128Types_key_mutable_desc, make_key_mutable, true }
  };
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const dds_data_representation_id_t reprs[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
    struct dds_cdrstream_desc cdesc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, tests[i].desc), DDS_RETCODE_OK);
    const uint32_t supported = dds_stream_supported_data_representations (cdesc.ops.ops);
    dds_cdrstream_desc_fini (&cdesc, &dds_cdrstream_default_allocator);
    for (size_t r = 0; r < sizeof (reprs) / sizeof (reprs[0]); r++)
    {
      /* XCDR1 cannot delimit the appendable struct in key_nested */
      if (!(supported & (reprs[r] == DDS_DATA_REPRESENTATION_XCDR1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
        continue;
      tprintf ("%s XCDR%d\n", tests[i].desc->m_typename, reprs[r] == DDS_DATA_REPRESENTATION_XCDR1 ? 1 : 2);
      char topic_name[100];
      create_unique_topic_name ("ddsc_float128_key", topic_name, sizeof (topic_name));
      const dds_entity_t tp = dds_create_topic (pp, tests[i].desc, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp, 0);
      dds_qos_t *qos = dds_create_qos ();
      dds_qset_data_representation (qos, 1, &reprs[r]);
      dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
      dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
      const dds_entity_t wr = dds_create_writer (pp, tp, qos, NULL);
      const dds_entity_t rd = dds_create_reader (pp, tp, qos, NULL);
      dds_delete_qos (qos);
      CU_ASSERT_GT_FATAL (wr, 0);
      CU_ASSERT_GT_FATAL (rd, 0);

      /* +0 and -0, and NaNs with different bits, are different instances,
         equal keys are the same instance */
      const dds_float128_t keys[] = { F_ONE, F_MZERO, (dds_float128_t) DDS_FLOAT128_INIT (0, 0), F_NAN, F_TINY };
      const size_t nkeys = sizeof (keys) / sizeof (keys[0]);
      void *sample = ddsrt_calloc (1, tests[i].desc->m_size);
      dds_instance_handle_t ih[sizeof (keys) / sizeof (keys[0])];
      for (size_t k = 0; k < nkeys; k++)
      {
        tests[i].make (sample, keys[k], 1);
        CU_ASSERT_EQ_FATAL (dds_write (wr, sample), DDS_RETCODE_OK);
        ih[k] = dds_lookup_instance (wr, sample);
        CU_ASSERT_NEQ_FATAL (ih[k], DDS_HANDLE_NIL);
        for (size_t k1 = 0; k1 < k; k1++)
          CU_ASSERT_NEQ (ih[k], ih[k1]);
      }
      if (!tests[i].v_is_key)
      {
        for (size_t k = 0; k < nkeys; k++)
        {
          tests[i].make (sample, keys[k], 2);
          CU_ASSERT_EQ_FATAL (dds_write (wr, sample), DDS_RETCODE_OK);
          CU_ASSERT_EQ (dds_lookup_instance (wr, sample), ih[k]);
        }
      }

      /* the reader has the same instances, and reads the same keys */
      void *buf[10] = { NULL };
      dds_sample_info_t si[10];
      const int32_t n = dds_take (rd, buf, si, 10, 10);
      CU_ASSERT_EQ_FATAL (n, (int32_t) (tests[i].v_is_key ? nkeys : 2 * nkeys));
      for (int32_t j = 0; j < n; j++)
      {
        CU_ASSERT_FATAL (si[j].valid_data);
        size_t k;
        for (k = 0; k < nkeys; k++)
        {
          tests[i].make (sample, keys[k], 1);
          if (dds_lookup_instance (rd, sample) == si[j].instance_handle)
            break;
        }
        CU_ASSERT_LT (k, nkeys);
      }
      dds_return_loan (rd, buf, n);
      dds_sample_free (sample, tests[i].desc, DDS_FREE_ALL);
      CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
    }
  }
  CU_ASSERT_EQ (dds_delete (pp), DDS_RETCODE_OK);
}
