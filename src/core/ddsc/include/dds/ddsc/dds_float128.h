// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

/** @file
 *
 * @brief IEEE 754 binary128 numbers in the C language binding
 *
 * C has no portable type for IEEE 754 binary128 (quadruple precision)
 * floating-point numbers, which is what the IDL type `long double` (XTypes
 * `Float128`) is on the wire. The C binding therefore stores such a number
 * as the 128 bits of its binary128 encoding in a @ref dds_float128_t, and
 * this header provides conversions to and from the floating-point types of
 * C that the platform has.
 */
#ifndef DDS_FLOAT128_H
#define DDS_FLOAT128_H

#include <float.h>
#include <stdint.h>
#include <string.h>

#include "dds/export.h"
#include "dds/ddsrt/endian.h"

#if defined (__cplusplus)
extern "C" {
#endif

#if defined (__GNUC__) || defined (__clang__)
#define DDS_FLOAT128_ALIGN_ __attribute__ ((aligned (8)))
#elif defined (_MSC_VER)
#define DDS_FLOAT128_ALIGN_ __declspec (align (8))
#else
#define DDS_FLOAT128_ALIGN_
#endif

/**
 * @ingroup implementation
 * @brief An IEEE 754 binary128 number, the C mapping of IDL `long double`
 *
 * The 128 bits of the binary128 encoding as a native-endian 128-bit unsigned
 * integer: `h` holds the sign bit, the 15-bit exponent and the upper 48 bits
 * of the fraction, `l` the lower 64 bits of the fraction. The order of the
 * two fields is that of the halves of a 128-bit integer in memory, so that
 * on a little-endian machine `l` comes first. The size is 16 bytes and the
 * alignment 8 bytes on all platforms.
 *
 * Applications convert values with @ref dds_float128_from_double,
 * @ref dds_float128_to_double and, if the platform has them, the conversions
 * to and from `long double` and the native binary128 type. Use
 * @ref DDS_FLOAT128_INIT to initialize one from its bits.
 *
 * Instances with key members of this type are distinguished by these bits,
 * so +0 and -0, and NaNs with different bits, are different instances.
 */
#if DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN
typedef struct DDS_FLOAT128_ALIGN_ dds_float128 {
  uint64_t l; /**< lower 64 bits of the fraction */
  uint64_t h; /**< sign, exponent and upper 48 bits of the fraction */
} dds_float128_t;
/** @brief Initializer of a @ref dds_float128_t from the upper and lower 64 bits of its encoding */
#define DDS_FLOAT128_INIT(hi, lo) { (lo), (hi) }
#else
typedef struct DDS_FLOAT128_ALIGN_ dds_float128 {
  uint64_t h; /**< sign, exponent and upper 48 bits of the fraction */
  uint64_t l; /**< lower 64 bits of the fraction */
} dds_float128_t;
#define DDS_FLOAT128_INIT(hi, lo) { (hi), (lo) }
#endif

#undef DDS_FLOAT128_ALIGN_

/**
 * @ingroup implementation
 * @brief Converts a double to binary128
 *
 * The conversion is exact for all finite values, including subnormals and
 * signed zeros, and for infinities. A NaN becomes a quiet NaN with the same
 * sign and with the fraction of the double in the upper bits of the fraction.
 *
 * @param[in] v the value to convert
 * @returns the binary128 encoding of `v`
 */
DDS_EXPORT dds_float128_t dds_float128_from_double (double v);

/**
 * @ingroup implementation
 * @brief Converts a binary128 number to the nearest double
 *
 * Rounds to nearest, ties to even, giving an infinity for values too large
 * for a double, and a subnormal or a signed zero for values too small. A NaN
 * becomes a quiet NaN with the same sign and with the upper bits of the
 * fraction.
 *
 * @param[in] v the value to convert
 * @returns the double nearest to `v`
 */
DDS_EXPORT double dds_float128_to_double (dds_float128_t v);

/**
 * @ingroup implementation
 * @brief Converts an x87 80-bit extended precision number to binary128
 *
 * The x87 format is the `long double` of C on x86 platforms other than
 * Windows: `sign_exponent` has the sign bit and the 15-bit exponent, which
 * are the same as those of binary128, `significand` the 64-bit significand
 * with its explicit integer bit. The conversion is exact for all finite
 * values and for infinities, including pseudo-denormals. A NaN becomes a
 * quiet NaN with the same sign and fraction bits, and encodings that x87
 * hardware treats as invalid (pseudo-NaN, pseudo-infinity and unnormal)
 * become a quiet NaN with the same sign.
 *
 * @param[in] sign_exponent sign bit and exponent
 * @param[in] significand 64-bit significand including the integer bit
 * @returns the binary128 encoding of the value
 */
DDS_EXPORT dds_float128_t dds_float128_from_x87 (uint16_t sign_exponent, uint64_t significand);

/**
 * @ingroup implementation
 * @brief Converts a binary128 number to the nearest x87 80-bit extended precision number
 *
 * Rounds the significand to 64 bits, to nearest, ties to even. Values too
 * small for a normal x87 number become denormal or zero, values that round
 * beyond the largest x87 number become an infinity. A NaN becomes a quiet
 * NaN with the same sign and with the upper bits of the fraction.
 *
 * @param[in] v the value to convert
 * @param[out] sign_exponent sign bit and exponent
 * @param[out] significand 64-bit significand including the integer bit
 */
DDS_EXPORT void dds_float128_to_x87 (dds_float128_t v, uint16_t *sign_exponent, uint64_t *significand);

#if defined (LDBL_MANT_DIG) && LDBL_MANT_DIG == 113
/** @brief Defined if conversions between `long double` and @ref dds_float128_t exist: from `long double` is exact, to `long double` rounds to nearest, ties to even */
#define DDS_FLOAT128_HAS_LONG_DOUBLE 1

/** @brief Converts a `long double` to binary128 (here `long double` is binary128) */
static inline dds_float128_t dds_float128_from_long_double (long double v)
{
  dds_float128_t r;
  memcpy (&r, &v, sizeof (r));
  return r;
}

/** @brief Converts binary128 to `long double` (here `long double` is binary128) */
static inline long double dds_float128_to_long_double (dds_float128_t v)
{
  long double r;
  memcpy (&r, &v, sizeof (r));
  return r;
}
#elif defined (LDBL_MANT_DIG) && LDBL_MANT_DIG == 64 && DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN && \
  (defined (__i386__) || defined (__x86_64__) || defined (__ia64__))
#define DDS_FLOAT128_HAS_LONG_DOUBLE 1

/** @brief Converts a `long double` to binary128 (here `long double` is the x87 format), which is exact */
static inline dds_float128_t dds_float128_from_long_double (long double v)
{
  unsigned char b[sizeof (long double)];
  uint64_t significand;
  uint16_t sign_exponent;
  memcpy (b, &v, sizeof (b));
  memcpy (&significand, b, sizeof (significand));
  memcpy (&sign_exponent, b + sizeof (significand), sizeof (sign_exponent));
  return dds_float128_from_x87 (sign_exponent, significand);
}

/** @brief Converts binary128 to the nearest `long double` (here `long double` is the x87 format) */
static inline long double dds_float128_to_long_double (dds_float128_t v)
{
  unsigned char b[sizeof (long double)] = { 0 };
  uint64_t significand;
  uint16_t sign_exponent;
  long double r;
  dds_float128_to_x87 (v, &sign_exponent, &significand);
  memcpy (b, &significand, sizeof (significand));
  memcpy (b + sizeof (significand), &sign_exponent, sizeof (sign_exponent));
  memcpy (&r, b, sizeof (r));
  return r;
}
#elif defined (LDBL_MANT_DIG) && LDBL_MANT_DIG == DBL_MANT_DIG
#define DDS_FLOAT128_HAS_LONG_DOUBLE 1

/** @brief Converts a `long double` to binary128 (here `long double` is a double), which is exact */
static inline dds_float128_t dds_float128_from_long_double (long double v)
{
  return dds_float128_from_double ((double) v);
}

/** @brief Converts binary128 to the nearest `long double` (here `long double` is a double) */
static inline long double dds_float128_to_long_double (dds_float128_t v)
{
  return (long double) dds_float128_to_double (v);
}
#endif

/* Both are extensions to ISO C and C++ that GCC diagnoses with -Wpedantic */
#if defined (__FLT128_MANT_DIG__) && __FLT128_MANT_DIG__ == 113 && !defined (__cplusplus)
/** @brief Defined if the compiler has a binary128 type, @ref dds_native_float128_t */
#define DDS_FLOAT128_HAS_NATIVE 1
/** @brief The binary128 type of the compiler */
__extension__ typedef _Float128 dds_native_float128_t;
#elif defined (__SIZEOF_FLOAT128__) && __SIZEOF_FLOAT128__ == 16 && defined (__GNUC__)
#define DDS_FLOAT128_HAS_NATIVE 1
__extension__ typedef __float128 dds_native_float128_t;
#endif

#ifdef DDS_FLOAT128_HAS_NATIVE
/** @brief Converts a value of the binary128 type of the compiler to a @ref dds_float128_t */
static inline dds_float128_t dds_float128_from_native (dds_native_float128_t v)
{
  dds_float128_t r;
  memcpy (&r, &v, sizeof (r));
  return r;
}

/** @brief Converts a @ref dds_float128_t to the binary128 type of the compiler */
static inline dds_native_float128_t dds_float128_to_native (dds_float128_t v)
{
  dds_native_float128_t r;
  memcpy (&r, &v, sizeof (r));
  return r;
}
#endif

#if defined (__cplusplus)
}
#endif

#endif /* DDS_FLOAT128_H */
