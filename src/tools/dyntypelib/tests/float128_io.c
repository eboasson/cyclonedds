/*
 * Copyright(c) 2026 ZettaScale Technology and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
 * v. 1.0 which is available at http://www.eclipse.org/org/documents/edl-v10.php.
 *
 * SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
 */

#include <float.h>
#include <math.h>
#include <string.h>

#include "CUnit/Test.h"
#include "dds/ddsrt/bswap.h"
#include "float128_io.h"

static void check_bits (const dtl_float128_t *x, uint64_t hi, uint64_t lo)
{
  ddsrt_uint128_t u;
  memcpy (&u, x->x, sizeof (u));
  CU_ASSERT_EQ (u.h, hi);
  CU_ASSERT_EQ (u.l, lo);
}

CU_Test (dyntypelib, float128_from_binary)
{
  dtl_float128_t x;
  dtl_float128_from_float64 (&x, 1.0 / 3.0);
  check_bits (&x, UINT64_C (0x3ffd555555555555), UINT64_C (0x5000000000000000));
  dtl_float128_from_float64 (&x, -0.0);
  check_bits (&x, UINT64_C (0x8000000000000000), 0);
  dtl_float128_from_float64 (&x, 4.9406564584124654e-324);
  check_bits (&x, UINT64_C (0x3bcd000000000000), 0);
  dtl_float128_from_float32 (&x, 1.5f);
  check_bits (&x, UINT64_C (0x3fff800000000000), 0);
  dtl_float128_from_float32 (&x, 1.40129846e-45f); /* 2^-149 */
  check_bits (&x, UINT64_C (0x3f6a000000000000), 0);
  dtl_float128_from_float32 (&x, -INFINITY);
  check_bits (&x, UINT64_C (0xffff000000000000), 0);
  dtl_float128_from_float32 (&x, NAN);
  CU_ASSERT_EQ (((const ddsrt_uint128_t *) (const void *) x.x)->h & UINT64_C (0x7fff800000000000), UINT64_C (0x7fff800000000000));
}

CU_Test (dyntypelib, float_to_string)
{
  static const struct { double v; const char *s; } dtests[] = {
    { 0.0, "0" }, { -0.0, "-0" }, { 1.5, "1.5" }, { 0.1, "0.1" }, { 1.0 / 3.0, "0.3333333333333333" },
    { DBL_MAX, "17976931348623157e292" }, { DBL_MIN, "22250738585072014e-324" },
    { 4.9406564584124654e-324, "5e-324" }, { INFINITY, "inf" }, { -INFINITY, "-inf" }, { NAN, "nan" }
  };
  static const struct { float v; const char *s; } ftests[] = {
    { 0.0f, "0" }, { -0.0f, "-0" }, { 1.5f, "1.5" }, { 0.1f, "0.1" }, { 1.0f / 3.0f, "0.33333334" },
    { FLT_MAX, "34028235e31" }, { FLT_MIN, "11754944e-45" }, { 1.40129846e-45f, "1e-45" },
    { INFINITY, "inf" }, { NAN, "nan" }
  };
  char buf[DTL_FLOAT128_STRING_BUFSZ];
  for (size_t i = 0; i < sizeof (dtests) / sizeof (dtests[0]); i++)
  {
    CU_ASSERT_EQ_FATAL (dtl_float64_to_string (buf, sizeof (buf), dtests[i].v), DDS_RETCODE_OK);
    CU_ASSERT_STREQ (buf, dtests[i].s);
    double r;
    CU_ASSERT_FATAL (dtl_float64_from_string (buf, &r));
    CU_ASSERT (memcmp (&r, &dtests[i].v, sizeof (r)) == 0 || (isnan (r) && isnan (dtests[i].v)));
  }
  for (size_t i = 0; i < sizeof (ftests) / sizeof (ftests[0]); i++)
  {
    CU_ASSERT_EQ_FATAL (dtl_float32_to_string (buf, sizeof (buf), ftests[i].v), DDS_RETCODE_OK);
    CU_ASSERT_STREQ (buf, ftests[i].s);
    float r;
    CU_ASSERT_FATAL (dtl_float32_from_string (buf, &r));
    CU_ASSERT (memcmp (&r, &ftests[i].v, sizeof (r)) == 0 || (isnan (r) && isnan (ftests[i].v)));
  }
}
